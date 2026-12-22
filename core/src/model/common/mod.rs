use ave_common::SchemaType;
use borsh::{BorshDeserialize, BorshSerialize};
use rand::SeedableRng;
use rand::rng;
use rand::rngs::StdRng;
use rand::seq::IteratorRandom;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Debug;
use std::slice;
use std::sync::Arc;
use tracing::{debug, error, info, warn};

use ave_actors::{
    Actor, ActorContext, ActorError, ActorPath, ActorRef, Handler,
    PersistentActor, Store, StoreCommand, StoreResponse, SystemRef,
};

use ave_common::identity::{DigestIdentifier, PublicKey};
use ave_common::response::SubjectDB;

use crate::governance::model::Quorum;
use crate::governance::role_register::{
    RoleDataRegister, RoleRegister, RoleRegisterMessage, RoleRegisterResponse,
    SearchRole,
};
use crate::governance::subject_register::{
    SubjectRegister, SubjectRegisterMessage,
};
use crate::governance::transfer_verification_register::{
    TransferVerificationRegister, TransferVerificationRegisterMessage,
    TransferVerificationRegisterResponse,
};
use crate::governance::witnesses_register::{
    WitnessStatus, WitnessesRegister, WitnessesRegisterMessage,
    WitnessesRegisterResponse,
};
use crate::helpers::db::{ExternalDB, ReadStore};
use crate::model::event::Ledger;
use crate::request::manager::{
    RebootType, RequestManager, RequestManagerMessage,
};
use crate::request::tracking::{RequestTracking, RequestTrackingMessage};
use std::ops::Bound::{Included, Unbounded};

pub mod distribution_plan;
pub mod node;
pub mod subject;
pub mod viewpoints;

pub struct TrackerIdentity {
    pub namespace: String,
    pub schema_id: SchemaType,
}

pub struct OwnerContext {
    pub owner: Option<PublicKey>,
    pub gov_version: Option<u64>,
}

pub struct TrackerPeers {
    pub node: PublicKey,
    pub sender: PublicKey,
}

pub struct TrackerParams {
    pub namespace: String,
    pub schema_id: SchemaType,
    pub actual_sn: Option<u64>,
}

pub fn check_quorum_signers(
    signers: &HashSet<PublicKey>,
    quorum: &Quorum,
    workers: &HashSet<PublicKey>,
) -> bool {
    // Set sizes can not overflow `u32` on any real node, but never truncate
    // them with `as` in consensus code.
    let total = u32::try_from(workers.len()).unwrap_or(u32::MAX);
    let signed = u32::try_from(signers.len()).unwrap_or(u32::MAX);
    signers.is_subset(workers) && quorum.check_quorum(total, signed)
}

pub async fn get_actual_roles_register<A>(
    ctx: &mut ActorContext<A>,
    governance_id: &DigestIdentifier,
    evaluation: SearchRole,
    approval: bool,
    compilation: bool,
    version: u64,
) -> Result<
    (
        RoleDataRegister,
        Option<RoleDataRegister>,
        Option<RoleDataRegister>,
    ),
    ActorError,
>
where
    A: Actor + Handler<A>,
{
    let path = ActorPath::from(format!(
        "/user/node/subject_manager/{}/role_register",
        governance_id
    ));
    let actor = ctx.system().get_actor::<RoleRegister>(&path).await?;

    let response = actor
        .ask(RoleRegisterMessage::SearchActualRoles {
            version,
            evaluation,
            approval,
            compilation,
        })
        .await?;

    match response {
        RoleRegisterResponse::ActualRoles {
            evaluation,
            approval,
            compilation,
        } => Ok((evaluation, approval, compilation)),
        other => Err(ActorError::UnexpectedResponse {
            path,
            expected: format!(
                "RolesRegisterResponse::ActualRoles, got {other:?}"
            ),
        }),
    }
}

pub async fn get_validation_roles_register<A>(
    ctx: &mut ActorContext<A>,
    governance_id: &DigestIdentifier,
    search: SearchRole,
    version: u64,
) -> Result<RoleDataRegister, ActorError>
where
    A: Actor + Handler<A>,
{
    let path = ActorPath::from(format!(
        "/user/node/subject_manager/{}/role_register",
        governance_id
    ));
    let actor = ctx.system().get_actor::<RoleRegister>(&path).await?;

    let response = actor
        .ask(RoleRegisterMessage::SearchValidators { search, version })
        .await?;

    match response {
        RoleRegisterResponse::Validation(validation) => Ok(validation),
        other => Err(ActorError::UnexpectedResponse {
            path,
            expected: format!(
                "RolesRegisterResponse::Validation, got {other:?}"
            ),
        }),
    }
}

pub async fn check_subject_creation<A>(
    ctx: &ActorContext<A>,
    governance_id: &DigestIdentifier,
    creator: PublicKey,
    gov_version: u64,
    namespace: String,
    schema_id: SchemaType,
) -> Result<(), ActorError>
where
    A: Actor + Handler<A>,
{
    let actor_path = ActorPath::from(format!(
        "/user/node/subject_manager/{}/subject_register",
        governance_id
    ));

    let actor: ActorRef<SubjectRegister> =
        ctx.system().get_actor(&actor_path).await.map_err(|_| {
            ActorError::Functional {
                description: "Governance has not been found".to_string(),
            }
        })?;

    let _ = actor
        .ask(SubjectRegisterMessage::Check {
            creator,
            gov_version,
            namespace,
            schema_id,
        })
        .await?;

    Ok(())
}

pub async fn check_witness_status<A>(
    ctx: &mut ActorContext<A>,
    governance_id: &DigestIdentifier,
    node: PublicKey,
    subject_id: Option<DigestIdentifier>,
    identity: TrackerIdentity,
    owner_ctx: OwnerContext,
) -> Result<WitnessStatus, ActorError>
where
    A: Actor + Handler<A>,
{
    let actor_path = ActorPath::from(format!(
        "/user/node/subject_manager/{}/witnesses_register",
        governance_id
    ));

    let actor: ActorRef<WitnessesRegister> =
        ctx.system().get_actor(&actor_path).await?;

    let response = actor
        .ask(WitnessesRegisterMessage::QueryWitnessStatus {
            subject_id,
            node,
            namespace: identity.namespace,
            schema_id: identity.schema_id,
            owner: owner_ctx.owner,
            owner_gov_version: owner_ctx.gov_version,
        })
        .await?;

    match response {
        WitnessesRegisterResponse::WitnessStatus(status) => Ok(status),
        _ => Err(ActorError::UnexpectedResponse {
            path: actor_path,
            expected: "WitnessesRegisterResponse::WitnessStatus".to_string(),
        }),
    }
}

pub async fn get_verified_transfer_sn<A>(
    ctx: &mut ActorContext<A>,
    governance_id: &DigestIdentifier,
    subject_id: &DigestIdentifier,
) -> Result<Option<(u64, PublicKey)>, ActorError>
where
    A: Actor + Handler<A>,
{
    let actor_path = ActorPath::from(format!(
        "/user/node/subject_manager/{}/transfer_verification_register",
        governance_id
    ));

    let actor: ActorRef<TransferVerificationRegister> =
        ctx.system().get_actor(&actor_path).await?;

    let response = actor
        .ask(TransferVerificationRegisterMessage::GetVerifiedTransferSn {
            subject_id: subject_id.to_owned(),
        })
        .await?;

    match response {
        TransferVerificationRegisterResponse::VerifiedTransferSn(result) => {
            Ok(result)
        }
        _ => Err(ActorError::UnexpectedResponse {
            path: actor_path,
            expected:
                "TransferVerificationRegisterResponse::VerifiedTransferSn"
                    .to_string(),
        }),
    }
}

pub async fn record_verified_transfer<A>(
    ctx: &mut ActorContext<A>,
    governance_id: &DigestIdentifier,
    subject_id: &DigestIdentifier,
    transfer_sn: u64,
    sender: PublicKey,
    transfer_hash: DigestIdentifier,
) -> Result<(), ActorError>
where
    A: Actor + Handler<A>,
{
    let actor_path = ActorPath::from(format!(
        "/user/node/subject_manager/{}/transfer_verification_register",
        governance_id
    ));

    let actor: ActorRef<TransferVerificationRegister> =
        ctx.system().get_actor(&actor_path).await?;

    let response = actor
        .ask(
            TransferVerificationRegisterMessage::RecordVerifiedTransferV2 {
                subject_id: subject_id.to_owned(),
                transfer_sn,
                sender,
                transfer_hash,
            },
        )
        .await?;

    match response {
        TransferVerificationRegisterResponse::Ok => Ok(()),
        _ => Err(ActorError::UnexpectedResponse {
            path: actor_path,
            expected: "TransferVerificationRegisterResponse::Ok".to_string(),
        }),
    }
}

/// Records an unverified passage hint as speculative: it never
/// counts as validated evidence, but a later batch rechecks it and
/// either firms it or rolls the subject back.
pub async fn record_speculative_transfer<A>(
    ctx: &mut ActorContext<A>,
    governance_id: &DigestIdentifier,
    subject_id: &DigestIdentifier,
    transfer_sn: u64,
    sender: PublicKey,
) -> Result<(), ActorError>
where
    A: Actor + Handler<A>,
{
    let actor_path = ActorPath::from(format!(
        "/user/node/subject_manager/{}/transfer_verification_register",
        governance_id
    ));

    let actor: ActorRef<TransferVerificationRegister> =
        ctx.system().get_actor(&actor_path).await?;

    let response = actor
        .ask(
            TransferVerificationRegisterMessage::RecordSpeculativeTransfer {
                subject_id: subject_id.to_owned(),
                transfer_sn,
                sender,
            },
        )
        .await?;

    match response {
        TransferVerificationRegisterResponse::Ok => Ok(()),
        _ => Err(ActorError::UnexpectedResponse {
            path: actor_path,
            expected: "TransferVerificationRegisterResponse::Ok".to_string(),
        }),
    }
}

/// Reads back the stored transfer proof with its speculative flag:
/// only a firm proof counts as validated evidence.
pub async fn get_verified_transfer_detail<A>(
    ctx: &mut ActorContext<A>,
    governance_id: &DigestIdentifier,
    subject_id: &DigestIdentifier,
) -> Result<Option<(u64, PublicKey, Option<DigestIdentifier>, bool)>, ActorError>
where
    A: Actor + Handler<A>,
{
    let actor_path = ActorPath::from(format!(
        "/user/node/subject_manager/{}/transfer_verification_register",
        governance_id
    ));

    let actor: ActorRef<TransferVerificationRegister> =
        ctx.system().get_actor(&actor_path).await?;

    let response = actor
        .ask(
            TransferVerificationRegisterMessage::GetVerifiedTransferDetail {
                subject_id: subject_id.to_owned(),
            },
        )
        .await?;

    match response {
        TransferVerificationRegisterResponse::VerifiedTransferDetail(
            result,
        ) => Ok(result),
        _ => Err(ActorError::UnexpectedResponse {
            path: actor_path,
            expected:
                "TransferVerificationRegisterResponse::VerifiedTransferDetail"
                    .to_string(),
        }),
    }
}

/// Reads back the stored transfer proof only when it was recorded
/// with validated evidence.
///
/// Speculative hints (recorded without evidence) never count: callers must keep requesting the aux so
/// it can be verified or refuted once its chain is available.
pub async fn get_verified_transfer_sn_firm<A>(
    ctx: &mut ActorContext<A>,
    governance_id: &DigestIdentifier,
    subject_id: &DigestIdentifier,
) -> Result<Option<(u64, PublicKey)>, ActorError>
where
    A: Actor + Handler<A>,
{
    Ok(get_verified_transfer_detail(ctx, governance_id, subject_id)
        .await?
        .filter(|(_, _, _, speculative)| !speculative)
        .map(|(sn, sender, _, _)| (sn, sender)))
}

pub async fn remove_verified_transfer<A>(
    ctx: &mut ActorContext<A>,
    governance_id: &DigestIdentifier,
    subject_id: &DigestIdentifier,
) -> Result<(), ActorError>
where
    A: Actor + Handler<A>,
{
    let actor_path = ActorPath::from(format!(
        "/user/node/subject_manager/{}/transfer_verification_register",
        governance_id
    ));

    let actor: ActorRef<TransferVerificationRegister> =
        ctx.system().get_actor(&actor_path).await?;

    let response = actor
        .ask(TransferVerificationRegisterMessage::Remove {
            subject_id: subject_id.to_owned(),
        })
        .await?;

    match response {
        TransferVerificationRegisterResponse::Ok => Ok(()),
        _ => Err(ActorError::UnexpectedResponse {
            path: actor_path,
            expected: "TransferVerificationRegisterResponse::Ok".to_string(),
        }),
    }
}

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    BorshDeserialize,
    BorshSerialize,
)]
pub struct Interval {
    pub lo: u64,
    pub hi: u64, // inclusivo
}

impl Interval {
    pub const fn new(a: u64, b: u64) -> Self {
        if a <= b {
            Self { lo: a, hi: b }
        } else {
            Self { lo: b, hi: a }
        }
    }

    pub const fn contains(&self, value: u64) -> bool {
        value >= self.lo && value <= self.hi
    }

    /// Membership `[from, version)` as a closed range, or `None` when it
    /// never held (opened and closed in the same version): callers must
    /// not fabricate inverted ranges — `new` swaps them into a
    /// retroactively active grant.
    pub const fn closed_before(from: u64, version: u64) -> Option<Self> {
        if from < version {
            Some(Self {
                lo: from,
                hi: version.saturating_sub(1),
            })
        } else {
            None
        }
    }
}

#[derive(
    Default,
    Debug,
    Clone,
    Serialize,
    Deserialize,
    BorshDeserialize,
    BorshSerialize,
)]
pub struct IntervalSet {
    // Invariante: ordenados por lo, disjuntos y ya "mergeados" (hi < siguiente.lo)
    intervals: Vec<Interval>,
}

impl IntervalSet {
    pub const fn new() -> Self {
        Self {
            intervals: Vec::new(),
        }
    }

    /// Highest closed end across intervals, if any. Read-only helper
    /// for boot reconciliation tail bounding.
    pub fn max_hi(&self) -> Option<u64> {
        self.intervals.iter().map(|iv| iv.hi).max()
    }

    // Devuelve true si `x` está dentro de algún intervalo (extremos inclusivos).
    pub fn contains(&self, x: u64) -> bool {
        if self.intervals.is_empty() {
            return false;
        }

        match self.intervals.binary_search_by(|iv| iv.lo.cmp(&x)) {
            Ok(_) => true, // existe un intervalo con lo == x => contenido seguro
            Err(pos) => {
                if pos == 0 {
                    return false; // x es menor que el lo del primer intervalo
                }
                let iv = self.intervals[pos - 1];
                iv.hi >= x
            }
        }
    }

    /// Closes a membership opened at `open_from` as of `version`
    /// (`[open_from, version - 1]`), ignoring memberships that never
    /// held (opened and closed in the same version).
    pub fn close_open(&mut self, open_from: u64, version: u64) {
        if let Some(closed) = Interval::closed_before(open_from, version) {
            self.insert(closed);
        }
    }

    // Inserta un intervalo inclusivo y fusiona solapes (incluye tocar por extremo: [1,4] + [4,7] => [1,7]).
    pub fn insert(&mut self, mut iv: Interval) {
        // Posición donde iv.lo podría insertarse manteniendo orden
        let mut i = match self.intervals.binary_search_by(|x| x.lo.cmp(&iv.lo))
        {
            Ok(pos) | Err(pos) => pos,
        };

        // Si puede fusionar con el anterior, retrocede uno
        if i > 0 && self.intervals[i - 1].hi >= iv.lo {
            i -= 1;
        }

        // Fusiona hacia delante todo lo que solape/toque (condición inclusiva: next.lo <= iv.hi)
        while i < self.intervals.len() && self.intervals[i].lo <= iv.hi {
            let cur = self.intervals[i];
            iv.lo = iv.lo.min(cur.lo);
            iv.hi = iv.hi.max(cur.hi);
            self.intervals.remove(i); // O(n) pero muy compacto en memoria
        }

        self.intervals.insert(i, iv);
    }

    // Consulta: devuelve el máximo valor cubierto dentro de [ql, qh], o None.
    pub fn max_covered_in(&self, ql: u64, qh: u64) -> Option<u64> {
        let (ql, qh) = if ql <= qh { (ql, qh) } else { (qh, ql) };
        if self.intervals.is_empty() {
            return None;
        }

        // Queremos el intervalo más a la derecha con lo <= qh
        let idx = match self.intervals.binary_search_by(|iv| iv.lo.cmp(&qh)) {
            Ok(pos) => pos, // lo == qh
            Err(pos) => {
                if pos == 0 {
                    return None;
                }
                pos - 1
            }
        };

        let iv = self.intervals[idx];
        // Hay intersección si iv.hi >= ql (ya sabemos iv.lo <= qh)
        if iv.hi >= ql {
            Some(iv.hi.min(qh))
        } else {
            None
        }
    }

    pub fn as_slice(&self) -> &[Interval] {
        &self.intervals
    }

    pub fn iter(&self) -> slice::Iter<'_, Interval> {
        self.intervals.iter()
    }

    pub fn iter_mut(&mut self) -> slice::IterMut<'_, Interval> {
        self.intervals.iter_mut()
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    BorshDeserialize,
    BorshSerialize,
)]
pub enum TrackerVisibilityMode {
    Full,
    Opaque,
}

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    BorshDeserialize,
    BorshSerialize,
)]
pub enum TrackerStoredVisibility {
    Full,
    Only(BTreeSet<String>),
    None,
}

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    BorshDeserialize,
    BorshSerialize,
)]
pub struct TrackerStoredVisibilityRange {
    pub from_sn: u64,
    pub to_sn: Option<u64>,
    pub visibility: TrackerStoredVisibility,
}

#[derive(Debug, Clone, Copy)]
pub struct TrackerStoredVisibilitySpan<'a> {
    pub interval: Interval,
    pub visibility: &'a TrackerStoredVisibility,
}

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    BorshDeserialize,
    BorshSerialize,
)]
pub enum TrackerEventVisibility {
    NonFact,
    Fact(BTreeSet<String>),
}

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    BorshDeserialize,
    BorshSerialize,
)]
pub struct TrackerEventVisibilityRange {
    pub from_sn: u64,
    pub to_sn: Option<u64>,
    pub visibility: TrackerEventVisibility,
}

#[derive(Debug, Clone, Copy)]
pub struct TrackerEventVisibilitySpan<'a> {
    pub interval: Interval,
    pub visibility: &'a TrackerEventVisibility,
}

#[derive(
    Debug, Clone, Serialize, Deserialize, BorshDeserialize, BorshSerialize,
)]
pub struct TrackerVisibilityState {
    pub mode: TrackerVisibilityMode,
    // Invariante:
    // - ordenado por from_sn
    // - sin solapes
    // - como mucho un rango abierto al final (to_sn = None)
    pub stored_ranges: Vec<TrackerStoredVisibilityRange>,
    // Invariante:
    // - ordenado por from_sn
    // - sin solapes
    // - como mucho un rango abierto al final (to_sn = None)
    pub event_ranges: Vec<TrackerEventVisibilityRange>,
}

pub struct TrackerStoredVisibilityIter<'a> {
    ranges: &'a [TrackerStoredVisibilityRange],
    index: usize,
    from_sn: u64,
    to_sn: u64,
}

pub struct TrackerEventVisibilityIter<'a> {
    ranges: &'a [TrackerEventVisibilityRange],
    index: usize,
    from_sn: u64,
    to_sn: u64,
}

impl Default for TrackerVisibilityState {
    fn default() -> Self {
        Self {
            mode: TrackerVisibilityMode::Full,
            stored_ranges: Vec::new(),
            event_ranges: Vec::new(),
        }
    }
}

impl TrackerVisibilityState {
    pub const fn is_full(&self) -> bool {
        matches!(self.mode, TrackerVisibilityMode::Full)
    }

    pub const fn set_mode(&mut self, mode: TrackerVisibilityMode) {
        self.mode = mode;
    }

    pub fn record_event(
        &mut self,
        sn: u64,
        stored_visibility: TrackerStoredVisibility,
        event_visibility: TrackerEventVisibility,
    ) {
        self.push_stored(sn, stored_visibility);
        self.push_event(sn, event_visibility);
    }

    fn push_stored(&mut self, sn: u64, visibility: TrackerStoredVisibility) {
        if let Some(last) = self.stored_ranges.last_mut() {
            if last.visibility == visibility {
                return;
            }

            // Stale resend (replay tail behind the recorded tip):
            // closing here would set `end < start` and appending
            // would break the ordered/non-overlapping invariant.
            if sn <= last.from_sn {
                return;
            }

            if last.to_sn.is_none() {
                last.to_sn = Some(sn.saturating_sub(1));
            }
        }

        self.stored_ranges.push(TrackerStoredVisibilityRange {
            from_sn: sn,
            to_sn: None,
            visibility,
        });
    }

    fn push_event(&mut self, sn: u64, visibility: TrackerEventVisibility) {
        if let Some(last) = self.event_ranges.last_mut() {
            if last.visibility == visibility {
                return;
            }

            // Stale resend (replay tail behind the recorded tip):
            // closing here would set `end < start` and appending
            // would break the ordered/non-overlapping invariant.
            if sn <= last.from_sn {
                return;
            }

            if last.to_sn.is_none() {
                last.to_sn = Some(sn.saturating_sub(1));
            }
        }

        self.event_ranges.push(TrackerEventVisibilityRange {
            from_sn: sn,
            to_sn: None,
            visibility,
        });
    }

    fn first_overlapping_stored_index(&self, from_sn: u64) -> Option<usize> {
        if self.stored_ranges.is_empty() {
            return None;
        }

        match self
            .stored_ranges
            .binary_search_by(|range| range.from_sn.cmp(&from_sn))
        {
            Ok(index) => Some(index),
            Err(pos) => {
                if pos == 0 {
                    return Some(0);
                }

                let index = pos - 1;
                if self.stored_ranges[index].contains(from_sn) {
                    Some(index)
                } else if pos < self.stored_ranges.len() {
                    Some(pos)
                } else {
                    None
                }
            }
        }
    }

    fn first_overlapping_event_index(&self, from_sn: u64) -> Option<usize> {
        if self.event_ranges.is_empty() {
            return None;
        }

        match self
            .event_ranges
            .binary_search_by(|range| range.from_sn.cmp(&from_sn))
        {
            Ok(index) => Some(index),
            Err(pos) => {
                if pos == 0 {
                    return Some(0);
                }

                let index = pos - 1;
                if self.event_ranges[index].contains(from_sn) {
                    Some(index)
                } else if pos < self.event_ranges.len() {
                    Some(pos)
                } else {
                    None
                }
            }
        }
    }

    pub fn iter_stored(
        &self,
        from_sn: u64,
        to_sn: u64,
    ) -> TrackerStoredVisibilityIter<'_> {
        let index = self
            .first_overlapping_stored_index(from_sn)
            .unwrap_or(self.stored_ranges.len());

        TrackerStoredVisibilityIter {
            ranges: &self.stored_ranges,
            index,
            from_sn,
            to_sn,
        }
    }

    pub fn iter_events(
        &self,
        from_sn: u64,
        to_sn: u64,
    ) -> TrackerEventVisibilityIter<'_> {
        let index = self
            .first_overlapping_event_index(from_sn)
            .unwrap_or(self.event_ranges.len());

        TrackerEventVisibilityIter {
            ranges: &self.event_ranges,
            index,
            from_sn,
            to_sn,
        }
    }
}

impl<'a> Iterator for TrackerStoredVisibilityIter<'a> {
    type Item = TrackerStoredVisibilitySpan<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let range = self.ranges.get(self.index)?;
        if range.from_sn > self.to_sn {
            return None;
        }

        self.index += 1;

        let lo = range.from_sn.max(self.from_sn);
        let hi = range.to_sn.unwrap_or(self.to_sn).min(self.to_sn);
        if hi < lo {
            return self.next();
        }

        Some(TrackerStoredVisibilitySpan {
            interval: Interval::new(lo, hi),
            visibility: &range.visibility,
        })
    }
}

impl<'a> Iterator for TrackerEventVisibilityIter<'a> {
    type Item = TrackerEventVisibilitySpan<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let range = self.ranges.get(self.index)?;
        if range.from_sn > self.to_sn {
            return None;
        }

        self.index += 1;

        let lo = range.from_sn.max(self.from_sn);
        let hi = range.to_sn.unwrap_or(self.to_sn).min(self.to_sn);
        if hi < lo {
            return self.next();
        }

        Some(TrackerEventVisibilitySpan {
            interval: Interval::new(lo, hi),
            visibility: &range.visibility,
        })
    }
}

impl TrackerStoredVisibilityRange {
    fn contains(&self, sn: u64) -> bool {
        self.from_sn <= sn && self.to_sn.is_none_or(|to_sn| sn <= to_sn)
    }
}

impl TrackerEventVisibilityRange {
    fn contains(&self, sn: u64) -> bool {
        self.from_sn <= sn && self.to_sn.is_none_or(|to_sn| sn <= to_sn)
    }
}

impl<'a> IntoIterator for &'a IntervalSet {
    type Item = &'a Interval;
    type IntoIter = slice::Iter<'a, Interval>;

    fn into_iter(self) -> Self::IntoIter {
        self.intervals.iter()
    }
}

impl<'a> IntoIterator for &'a mut IntervalSet {
    type Item = &'a mut Interval;
    type IntoIter = slice::IterMut<'a, Interval>;

    fn into_iter(self) -> Self::IntoIter {
        self.intervals.iter_mut()
    }
}

impl IntoIterator for IntervalSet {
    type Item = Interval;
    type IntoIter = std::vec::IntoIter<Interval>;

    fn into_iter(self) -> Self::IntoIter {
        self.intervals.into_iter()
    }
}

#[derive(
    Debug,
    Clone,
    Serialize,
    Deserialize,
    Default,
    BorshDeserialize,
    BorshSerialize,
)]
pub struct CeilingMap<T> {
    inner: BTreeMap<u64, T>,
}

impl<T> CeilingMap<T>
where
    T: Debug + Clone + Serialize,
{
    pub const fn new() -> Self {
        Self {
            inner: BTreeMap::new(),
        }
    }

    pub fn last(&self) -> Option<(&u64, &T)> {
        self.inner.last_key_value()
    }

    pub fn insert(&mut self, key: u64, value: T) {
        self.inner.insert(key, value);
    }

    pub fn iter(&self) -> impl Iterator<Item = (&u64, &T)> {
        self.inner.iter()
    }

    pub fn get_prev_or_equal(&self, key: u64) -> Option<T> {
        self.inner
            .range((Unbounded, Included(&key)))
            .next_back()
            .map(|x| x.1.clone())
    }
}

pub async fn send_to_tracking<A>(
    ctx: &mut ActorContext<A>,
    message: RequestTrackingMessage,
) -> Result<(), ActorError>
where
    A: Actor + Handler<A>,
{
    let tracking_path = ActorPath::from("/user/request/tracking");
    let tracking_actor = ctx
        .system()
        .get_actor::<RequestTracking>(&tracking_path)
        .await?;
    tracking_actor.tell(message).await
}

pub async fn crash_system<A>(
    ctx: &mut ActorContext<A>,
    error: ActorError,
) -> ActorError
where
    A: Actor + Handler<A>,
{
    error!("Crashing system, error: {}, actor: {}", error, ctx.path());
    ctx.system().crash_system();

    error
}

/// Governance version sync between this node and an incoming request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovVersionSync {
    /// Same version: the request can be served.
    Current,
    /// This node is behind the request's governance version: it can not
    /// serve the request — the worker answers `Unavailable` so the
    /// requester replaces it from its pending pool.
    NodeBehind,
    /// The requester is behind this node's governance version: the
    /// worker answers `Reboot` so the requester syncs and retries.
    RequesterBehind,
}

/// Compares the local governance version with the request's one.
pub fn gov_version_sync(local: u64, request: u64) -> GovVersionSync {
    match local.cmp(&request) {
        std::cmp::Ordering::Less => GovVersionSync::NodeBehind,
        std::cmp::Ordering::Equal => GovVersionSync::Current,
        std::cmp::Ordering::Greater => GovVersionSync::RequesterBehind,
    }
}

pub fn take_random_signers(
    signers: HashSet<PublicKey>,
    quantity: usize,
) -> (HashSet<PublicKey>, HashSet<PublicKey>) {
    if quantity == signers.len() {
        return (signers, HashSet::new());
    }

    let mut rng = rng();

    let random_signers: HashSet<PublicKey> = signers
        .iter()
        .sample(&mut rng, quantity)
        .into_iter()
        .cloned()
        .collect();

    let signers = signers
        .difference(&random_signers)
        .cloned()
        .collect::<HashSet<PublicKey>>();

    (random_signers, signers)
}

fn seed_u64(seed: &DigestIdentifier) -> u64 {
    borsh::to_vec(seed)
        .unwrap_or_default()
        .iter()
        .rev()
        .take(8)
        .enumerate()
        .fold(0u64, |acc, (i, &byte)| acc | (u64::from(byte) << (8 * i)))
}

/// Deterministic variant of `take_random_signers` for owner-side
/// initial picks.
///
/// Every participant can recompute the subset from `seed` (a phase
/// request hash), so the draw is auditable instead of trusting the
/// picker's RNG. Failover replacements and probe batches
/// keep the local CSPRNG (`take_random_signers`).
pub fn take_seeded_signers(
    signers: HashSet<PublicKey>,
    quantity: usize,
    seed: &DigestIdentifier,
) -> (HashSet<PublicKey>, HashSet<PublicKey>) {
    if quantity >= signers.len() {
        if quantity > signers.len() {
            warn!(
                quantity = quantity,
                signers = signers.len(),
                "Signer draw quantity exceeds eligible signers; taking all"
            );
        }
        return (signers, HashSet::new());
    }

    // HashSet iteration order is per-process random: sort first so the
    // same seed always draws the same subset on every node.
    let mut ordered: Vec<PublicKey> = signers.into_iter().collect();
    ordered.sort_by(|a, b| {
        borsh::to_vec(a)
            .unwrap_or_default()
            .cmp(&borsh::to_vec(b).unwrap_or_default())
    });

    let mut rng = StdRng::seed_from_u64(seed_u64(seed));

    let chosen: HashSet<PublicKey> = ordered
        .iter()
        .sample(&mut rng, quantity)
        .into_iter()
        .cloned()
        .collect();

    let rest = ordered
        .into_iter()
        .filter(|signer| !chosen.contains(signer))
        .collect::<HashSet<PublicKey>>();

    (chosen, rest)
}

/// Hedging spares for quorum collection: contact a few extra signers
/// beyond the quorum quantity so one dead or slow signer does not
/// stall the round to timeout plus replenish.
///
/// Returns `(spares, rest)`: `ceil(quantity / 10)` signers moved from
/// `pending` (at least 1 while anyone is spare, at most what exists).
/// Deterministic like [`take_seeded_signers`] (borsh-byte order), so
/// every node derives the same spare set from the same pool. Spare
/// votes are ordinary authorized votes: they count toward quorum when
/// they arrive first and are ignored after close like any straggler.
pub fn take_hedge_spares(
    pending: HashSet<PublicKey>,
    quantity: usize,
) -> (HashSet<PublicKey>, HashSet<PublicKey>) {
    if quantity == 0 || pending.is_empty() {
        return (HashSet::new(), pending);
    }
    let mut ordered: Vec<PublicKey> = pending.into_iter().collect();
    ordered.sort_by(|a, b| {
        borsh::to_vec(a)
            .unwrap_or_default()
            .cmp(&borsh::to_vec(b).unwrap_or_default())
    });
    let spare_count = quantity.div_ceil(10).min(ordered.len());
    let rest = ordered.split_off(spare_count);
    (ordered.into_iter().collect(), rest.into_iter().collect())
}

pub async fn send_reboot_to_req<A>(
    ctx: &mut ActorContext<A>,
    request_id: DigestIdentifier,
    governance_id: DigestIdentifier,
    reboot_type: RebootType,
) -> Result<(), ActorError>
where
    A: Actor + Handler<A>,
{
    let req_actor = ctx.get_parent::<RequestManager>().await?;
    req_actor
        .tell(RequestManagerMessage::Reboot {
            governance_id,
            reboot_type,
            request_id,
        })
        .await
}

#[cfg(test)]
mod tests {
    use ave_common::identity::{KeyPair, keys::Ed25519Signer};

    use super::*;

    #[test]
    fn split_page_fresh_keeps_only_past_frontier() {
        // Empty table: everything is fresh, frontier jumps to max.
        let mut done = None;
        assert_eq!(
            split_page_fresh(&[0, 1, 2], &mut done),
            vec![true, true, true]
        );
        assert_eq!(done, Some(2));

        // Overlapping boundary (inclusive range): the repeated
        // event is dropped, never re-inserted.
        let mut done = Some(2);
        assert_eq!(
            split_page_fresh(&[2, 3, 4], &mut done),
            vec![false, true, true]
        );
        assert_eq!(done, Some(4));

        // Fully covered page (stale re-read): nothing fresh, the
        // caller stops paging.
        let mut done = Some(4);
        assert_eq!(split_page_fresh(&[4], &mut done), vec![false]);
        assert_eq!(done, Some(4));

        // Duplicates inside one page collapse to a single insert.
        let mut done = Some(4);
        assert_eq!(
            split_page_fresh(&[5, 5, 6], &mut done),
            vec![true, false, true]
        );
        assert_eq!(done, Some(6));

        // Empty page leaves the frontier untouched.
        let mut done = Some(6);
        assert!(split_page_fresh(&[], &mut done).is_empty());
        assert_eq!(done, Some(6));
    }

    fn sample_keys(n: usize) -> HashSet<PublicKey> {
        (0..n)
            .map(|_| {
                KeyPair::Ed25519(Ed25519Signer::generate().expect("keygen"))
                    .public_key()
            })
            .collect()
    }

    #[test]
    fn quorum_table() {
        use ave_common::governance::Quorum;

        let workers = sample_keys(3);
        let two: HashSet<PublicKey> = workers.iter().take(2).cloned().collect();
        assert!(check_quorum_signers(&two, &Quorum::Majority, &workers));
        assert!(check_quorum_signers(&two, &Quorum::Fixed(2), &workers));
        assert!(!check_quorum_signers(&two, &Quorum::Fixed(3), &workers));
        assert!(!check_quorum_signers(
            &HashSet::new(),
            &Quorum::Majority,
            &workers
        ));
        // Count reached but not a subset: still no quorum.
        let mut outsider = two.clone();
        outsider.insert(sample_keys(1).into_iter().next().expect("key"));
        assert!(!check_quorum_signers(
            &outsider,
            &Quorum::Fixed(3),
            &workers
        ));
    }

    #[test]
    fn seeded_draw_is_deterministic_and_partitions() {
        let seed = DigestIdentifier::default();
        let all = sample_keys(5);
        let (chosen_a, rest_a) = take_seeded_signers(all.clone(), 2, &seed);
        let (chosen_b, rest_b) = take_seeded_signers(all.clone(), 2, &seed);
        assert_eq!(chosen_a, chosen_b);
        assert_eq!(rest_a, rest_b);
        assert_eq!(chosen_a.len(), 2);
        assert_eq!(rest_a.len(), 3);
        assert!(chosen_a.is_disjoint(&rest_a));
        let union: HashSet<PublicKey> =
            chosen_a.union(&rest_a).cloned().collect();
        assert_eq!(union, all);
    }

    #[test]
    fn hedge_spares_math_and_determinism() {
        // ceil(10%), at least 1 while anyone is spare.
        let (spares, rest) = take_hedge_spares(sample_keys(8), 8);
        assert_eq!(spares.len(), 1);
        assert_eq!(rest.len(), 7);
        let (spares, rest) = take_hedge_spares(sample_keys(12), 12);
        assert_eq!(spares.len(), 2);
        assert_eq!(rest.len(), 10);
        // Capped by availability, empty stays empty.
        let (spares, rest) = take_hedge_spares(sample_keys(2), 30);
        assert_eq!(spares.len(), 2);
        assert!(rest.is_empty());
        let (spares, rest) = take_hedge_spares(HashSet::new(), 8);
        assert!(spares.is_empty());
        assert!(rest.is_empty());
        let (spares, rest) = take_hedge_spares(sample_keys(5), 0);
        assert!(spares.is_empty());
        assert_eq!(rest.len(), 5);
        // Deterministic and disjoint.
        let pool = sample_keys(20);
        let (a, _) = take_hedge_spares(pool.clone(), 12);
        let (b, _) = take_hedge_spares(pool.clone(), 12);
        assert_eq!(a, b);
        assert_eq!(a.len(), 2);
    }
}

pub async fn abort_req<A>(
    ctx: &mut ActorContext<A>,
    request_id: DigestIdentifier,
    who: PublicKey,
    reason: String,
    sn: u64,
) -> Result<(), ActorError>
where
    A: Actor + Handler<A>,
{
    let req_actor = ctx.get_parent::<RequestManager>().await?;
    req_actor
        .tell(RequestManagerMessage::Abort {
            request_id,
            who,
            reason,
            sn,
        })
        .await
}

pub async fn purge_storage<A>(
    ctx: &mut ActorContext<A>,
) -> Result<(), ActorError>
where
    A: PersistentActor,
    A::Event: BorshSerialize + BorshDeserialize,
{
    let store = ctx.get_child::<Store<A>>("store").await?;
    let _ = store.ask(StoreCommand::Purge).await?;
    drop(store);

    Ok(())
}

pub async fn get_last_event<A>(
    ctx: &mut ActorContext<A>,
) -> Result<Option<A::Event>, ActorError>
where
    A: PersistentActor,
    A::Event: BorshSerialize + BorshDeserialize,
{
    let store = ctx.get_child::<Store<A>>("store").await?;
    let response = store.ask(StoreCommand::LastEvent).await?;
    drop(store);

    match response {
        StoreResponse::LastEvent(event) => Ok(event),
        _ => Err(ActorError::UnexpectedResponse {
            path: ActorPath::from(format!("{}/store", ctx.path())),
            expected: "StoreResponse::LastEvent".to_owned(),
        }),
    }
}

pub async fn get_n_events<A>(
    ctx: &mut ActorContext<A>,
    last_sn: u64,
    quantity: u64,
) -> Result<Vec<A::Event>, ActorError>
where
    A: PersistentActor,
    A::Event: BorshSerialize + BorshDeserialize,
{
    let store = ctx.get_child::<Store<A>>("store").await?;
    let response = store
        .ask(StoreCommand::GetEvents {
            from: last_sn,
            to: last_sn.saturating_add(quantity),
        })
        .await?;
    drop(store);

    match response {
        StoreResponse::Events(events) => Ok(events),
        _ => Err(ActorError::UnexpectedResponse {
            path: ActorPath::from(format!("{}/store", ctx.path())),
            expected: "StoreResponse::Events".to_owned(),
        }),
    }
}

/// Asks a sink manager to compare its persisted delivery cursor
/// against the subject's ledger tip.
///
/// Catches up where behind (boot backstop for quiet subjects:
/// without fresh traffic the gap would never be noticed), including
/// a missing cursor at SN 0. Pure map reads on the manager side; the
/// catch-up chain lifts the subject itself only when delivery is
/// actually needed. Unknown manager (no sinks configured) is a clean
/// no-op. Only call with tips of ledgers that have history: a
/// history-less subject must skip the review, never report tip 0.
pub async fn review_sink_cursor(
    system: &SystemRef,
    manager_path: ActorPath,
    subject_id: &DigestIdentifier,
    tip_sn: u64,
) -> Result<(), ActorError> {
    use crate::sink::manager::{
        SinkManager, SinkManagerMessage, SinkManagerResponse,
    };
    let manager = match system.get_actor::<SinkManager>(&manager_path).await {
        Ok(manager) => manager,
        Err(ActorError::NotFound { .. }) => return Ok(()),
        Err(e) => return Err(e),
    };
    match manager
        .ask(SinkManagerMessage::ReviewSubject {
            subject_id: subject_id.to_string(),
            tip_sn,
        })
        .await?
    {
        SinkManagerResponse::SubjectReview(_) => Ok(()),
        _ => Err(ActorError::Functional {
            description: "unexpected sink review response".to_owned(),
        }),
    }
}

/// Splits one inclusive-range ledger page against the projection
/// frontier, advancing it past every kept event. Everything at or
/// below `done` is already projected (including the overlapping
/// boundary event and any in-page duplicate): only strictly newer
/// sns are kept, so a plain `INSERT` never collides. Pages arrive
/// ordered by sn. Pure: unit-tested below.
fn split_page_fresh(sns: &[u64], done: &mut Option<u64>) -> Vec<bool> {
    let mut mask = Vec::with_capacity(sns.len());
    for sn in sns {
        if done.is_none_or(|cut| *sn > cut) {
            mask.push(true);
            *done = Some(*sn);
        } else {
            mask.push(false);
        }
    }
    mask
}

/// Replays ledger events above the query-DB projection watermark.
///
/// Refreshes the subject state row (crash backstop: events
/// persisted to the ledger but never projected after a power cut,
/// including a subject missing entirely on first event).
/// Exact-range: events at or below the watermark are skipped, so
/// the plain `INSERT` never collides, and the state row is an
/// upsert. Callers gate this on dirty boot; the watermark check
/// itself makes clean runs a single indexed query.
/// Returns events written.
pub async fn fill_projection_gap<A>(
    ctx: &mut ActorContext<A>,
    subject_id: &DigestIdentifier,
    tip_sn: u64,
    state: SubjectDB,
) -> Result<u64, ActorError>
where
    A: PersistentActor<Event = Ledger>,
{
    let Some(ext_db): Option<Arc<ExternalDB>> =
        ctx.system().get_helper("ext_db")
    else {
        // No projection configured (unit-test systems): nothing to
        // fill. Production nodes always register this helper at
        // build, so a missing helper never hides a real gap there.
        debug!("Skipping projection gap-fill: no ext_db helper registered");
        return Ok(0);
    };
    let watermark = ext_db
        .max_event_sn(&subject_id.to_string())
        .await
        .map_err(|e| ActorError::Functional {
            description: e.to_string(),
        })?;
    // No ledger history (unknown subject lifted manually): nothing
    // persisted, so no projection row may exist either.
    if get_last_event(ctx).await?.is_none() {
        return Ok(0);
    }
    info!(
        msg_type = "FillProjectionGapCheck",
        subject_id = %subject_id,
        watermark = ?watermark,
        tip_sn,
        "Checking query projection against ledger tip"
    );
    let floor = watermark.unwrap_or(0);
    // No early return when the event watermark already reached the
    // tip: reaching the tip in `events` does not prove `subjects`
    // is current (the row is written separately and may have been
    // cut in between), so the state upsert below always runs. The
    // loop itself still skips when there is nothing new to copy.
    // Paged reads overlap at the boundary (inclusive range), so the
    // frontier is what is already projected, not the page start:
    // re-inserting a boundary event would collide on its primary key.
    let mut done: Option<u64> = watermark;
    let mut from = floor;
    let mut filled = 0;
    // A missing watermark with journal history still walks from sn
    // 0: the genesis event counts as fillable, not as already done.
    while done.is_none_or(|cut| cut < tip_sn) {
        let events: Vec<Ledger> = get_n_events(ctx, from, 256).await?;
        if events.is_empty() {
            break;
        }
        let sns: Vec<u64> = events.iter().map(|event| event.sn).collect();
        if let Some(page_max) = sns.iter().max() {
            from = from.max(*page_max);
        }
        let mask = split_page_fresh(&sns, &mut done);
        if !mask.iter().any(|keep| *keep) {
            break;
        }
        let fresh: Vec<Ledger> = events
            .into_iter()
            .zip(mask)
            .filter(|(_, keep)| *keep)
            .map(|(event, _)| event)
            .collect();
        filled += ext_db.fill_event_gap(fresh).await.map_err(|e| {
            ActorError::Functional {
                description: e.to_string(),
            }
        })?;
    }
    ext_db.upsert_subject_state(state).await.map_err(|e| {
        ActorError::Functional {
            description: e.to_string(),
        }
    })?;
    if filled > 0 {
        info!(
            msg_type = "FillProjectionGap",
            subject_id = %subject_id,
            watermark = ?watermark,
            tip_sn,
            filled,
            "Replayed ledger events missed by the query projection"
        );
    }
    Ok(filled)
}
