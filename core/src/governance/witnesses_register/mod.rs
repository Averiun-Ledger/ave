use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use crate::governance::sn_register::{
    SnLimit, SnRegister, SnRegisterMessage, SnRegisterResponse,
};

use crate::model::common::{
    Interval, IntervalSet, OwnerContext, TrackerEventVisibility,
    TrackerIdentity, TrackerParams, TrackerStoredVisibility,
    TrackerVisibilityMode, TrackerVisibilityState, crash_system, purge_storage,
};
use crate::model::event::Ledger;
use crate::model::event::Protocols;
use async_trait::async_trait;
use ave_actors::PersistentActor;
use ave_actors::{
    Actor, ActorContext, ActorError, ActorPath, Event, Handler, Message,
    Response,
};
use ave_common::identity::{DigestIdentifier, PublicKey};
use ave_common::request::EventRequest;
use ave_common::{Namespace, SchemaType};
use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use tracing::{Span, debug, error, info_span};

use crate::db::Storable;

mod access_engine;
pub(crate) mod subject_ownership;
mod sync_support;
mod witness_policy;

#[derive(
    Debug,
    Clone,
    Serialize,
    Deserialize,
    Default,
    BorshDeserialize,
    BorshSerialize,
)]
pub struct WitnessesRegister {
    pub(crate) gov_sn: u64,
    pub(crate) subjects: HashMap<DigestIdentifier, TransferData>,
    pub(crate) witnesses:
        HashMap<(PublicKey, SchemaType), HashMap<Namespace, IntervalData>>,
    pub(crate) creator_witnesses:
        HashMap<(PublicKey, String, SchemaType), CreatorWitnessEntry>,
    /// Índice invertido: nodo → creators donde es witness explícito.
    /// No incluye witnesses de schema (WitnessesType::Witnesses) porque
    /// dependen del nodo que pregunta y se evalúan dinámicamente.
    #[serde(skip)]
    pub(crate) node_creator_index:
        HashMap<PublicKey, HashSet<(PublicKey, String, SchemaType)>>,
}

pub type IntervalData = (IntervalSet, Option<u64>);

pub enum ActualSearch {
    End(SnLimit),
    Continue { gov_version: Option<u64> },
}

#[derive(
    Debug,
    Clone,
    Serialize,
    Deserialize,
    BorshDeserialize,
    BorshSerialize,
    Hash,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
)]
pub enum WitnessesType {
    User(PublicKey),
    Witnesses,
}

#[derive(
    Debug,
    Clone,
    Serialize,
    Deserialize,
    BorshDeserialize,
    BorshSerialize,
    Hash,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
)]
pub enum CreatorWitnessGrant {
    Hash,
    Clear(BTreeSet<String>),
    Full,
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
pub struct CreatorWitnessRegistration {
    pub witnesses: Vec<WitnessesType>,
    pub grants: Vec<(WitnessesType, CreatorWitnessGrant)>,
}

#[derive(
    Debug, Clone, Serialize, Deserialize, BorshDeserialize, BorshSerialize,
)]
pub struct CreatorWitnessGrantRange {
    pub interval: Interval,
    pub grant: CreatorWitnessGrant,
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
pub struct CreatorWitnessGrantHistory {
    pub closed: Vec<CreatorWitnessGrantRange>,
    pub current_from: Option<u64>,
    pub current_grant: Option<CreatorWitnessGrant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TrackerDeliveryMode {
    Clear,
    Opaque,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackerDeliveryRange {
    pub from_sn: u64,
    pub to_sn: u64,
    pub mode: TrackerDeliveryMode,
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
pub struct TransferData {
    pub(crate) actual_owner: PublicKey,
    pub(crate) actual_new_owner_data: Option<(PublicKey, u64)>,
    pub(crate) sn: u64,
    pub(crate) gov_version: u64,
    pub(crate) old_owners: HashMap<PublicKey, OldOwnerData>,
    pub(crate) ownership_transitions: Vec<OwnershipStint>,
    pub(crate) visibility_state: TrackerVisibilityState,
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
pub struct OldOwnerData {
    pub(crate) sn: u64,
    pub(crate) interval_gov_version: IntervalSet,
}

/// One confirmed ownership stint: who owned the subject, the transfer
/// that closed the stint (the event right before its end, which
/// installed the successor), and where the stint ended.
///
/// For the latest confirmed stint this closing transfer coincides with the current
/// owner's own installing transfer. Rejected proposals are logged too,
/// marked as such: the rejected node still needs its own transfer to
/// copy, but a rejection must never serve as another owner's link.
/// The log is append-only; stints are identified by position, so
/// repeated ownership keeps every stint. A close with an sn at or
/// below an already recorded exit can only be a boot-recovery
/// re-send (serial numbers grow live), so the register ignores it
/// instead of duplicating the log.
#[derive(
    Debug, Clone, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub struct OwnershipStint {
    pub(crate) owner: PublicKey,
    pub(crate) incoming_transfer_sn: u64,
    pub(crate) exit_sn: u64,
    pub(crate) outcome: OwnershipStintOutcome,
    /// First SN owned in this reign: the previous stint exit plus one,
    /// or genesis when this is the first closed stint. Selects the
    /// fallback by the reign holding `sn`, never by a merged set.
    pub(crate) from_sn: u64,
    /// Governance versions bracketing this reign: the reign start at
    /// close time and the closing version. Bounds the grant fallback
    /// so a later reign cannot inherit an earlier one.
    pub(crate) gov_lo: u64,
    pub(crate) gov_hi: u64,
}

/// How a stint ended: installed successor or rejected proposal.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
)]
pub enum OwnershipStintOutcome {
    Confirmed,
    Rejected,
}

/// First SN owned by the reign a new stint closes: the previous
/// `Confirmed` exit plus one, or genesis when no `Confirmed` stint
/// exists yet. Only the tail is inspected: stints stay ordered by
/// exit, and every `Rejected` stint already carries the `from_sn` of
/// the latest `Confirmed` one, so the tail alone decides. The `visit`
/// callback observes each inspected stint so tests can count the work
/// without measuring time; production passes a no-op.
pub(crate) fn next_from_sn(
    stints: &[OwnershipStint],
    mut visit: impl FnMut(&OwnershipStint),
) -> u64 {
    // A new stint continues the latest Confirmed reign, never a
    // Rejected proposal. The tail holds the answer: a Confirmed tail
    // extends past its exit, a Rejected tail reuses its own recorded
    // start from the latest Confirmed reign.
    let Some(tail) = stints.last() else {
        return 0;
    };
    visit(tail);
    match tail.outcome {
        OwnershipStintOutcome::Confirmed => tail.exit_sn.saturating_add(1),
        OwnershipStintOutcome::Rejected => tail.from_sn,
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
pub struct CreatorWitnessEntry {
    pub intervals: HashMap<WitnessesType, IntervalData>,
    pub grants: HashMap<WitnessesType, CreatorWitnessGrantHistory>,
}

#[derive(Debug, Clone)]
pub enum WitnessesRegisterMessage {
    PurgeStorage,
    /// Read-only tip marker for boot reconciliation tail bounding.
    GetMaxVersion,
    GetSnGov,
    GetTrackerSnOwner {
        subject_id: DigestIdentifier,
    },
    ListCurrentWitnessSubjects {
        node: PublicKey,
        governance_version: u64,
        local_version: u64,
        after_subject_id: Option<DigestIdentifier>,
        limit: usize,
    },
    UpdateCreatorsWitnessesFact {
        version: u64,
        new_creator: HashMap<
            (SchemaType, String, PublicKey),
            CreatorWitnessRegistration,
        >,
        remove_creator: HashSet<(SchemaType, String, PublicKey)>,
        update_creator_witnesses: HashMap<
            (SchemaType, String, PublicKey),
            CreatorWitnessRegistration,
        >,

        new_witnesses: HashMap<(SchemaType, PublicKey), Vec<Namespace>>,
        remove_witnesses: HashMap<(SchemaType, PublicKey), Vec<Namespace>>,
    },
    UpdateCreatorsWitnessesConfirm {
        version: u64,
        remove_creator: HashSet<(SchemaType, String, PublicKey)>,
        remove_witnesses: HashMap<(SchemaType, PublicKey), Vec<Namespace>>,
    },
    UpdateSn {
        subject_id: DigestIdentifier,
        sn: u64,
    },
    UpdateSnGov {
        sn: u64,
    },
    Create {
        subject_id: DigestIdentifier,
        owner: PublicKey,
        gov_version: u64,
    },
    Transfer {
        subject_id: DigestIdentifier,
        sn: u64,
        new_owner: PublicKey,
        gov_version: u64,
    },
    Confirm {
        subject_id: DigestIdentifier,
        sn: u64,
        gov_version: u64,
    },
    DeleteSubject {
        subject_id: DigestIdentifier,
    },
    UpdateTrackerVisibility {
        subject_id: DigestIdentifier,
        sn: u64,
        mode: TrackerVisibilityMode,
        stored_visibility: TrackerStoredVisibility,
        event_visibility: TrackerEventVisibility,
    },
    /// Test-only bulk visibility seeding: carries many per-SN spans
    /// in one message so a wide suffix fixture applies through a
    /// single journaled batch event instead of one event per SN.
    /// The applied state is identical to sending each span alone.
    #[cfg(feature = "test")]
    UpdateTrackerVisibilityBatch {
        subject_id: DigestIdentifier,
        spans: Vec<(
            u64,
            TrackerVisibilityMode,
            TrackerStoredVisibility,
            TrackerEventVisibility,
        )>,
    },
    Reject {
        subject_id: DigestIdentifier,
        sn: u64,
        gov_version: u64,
    },
    GetTrackerVisibilityState {
        subject_id: DigestIdentifier,
    },
    /// Test-only ownership introspection: actual owner, pending new
    /// owner, old owners with their last sn, and how many stints the
    /// log holds. Read-only; used to pin replay idempotency.
    GetOwnership {
        subject_id: DigestIdentifier,
    },
    /// Test-only stored base for receipt replay, built from a real
    /// ledger prefix by the API helper before this message is sent.
    #[cfg(feature = "test")]
    SeedTransferData {
        subject_id: DigestIdentifier,
        data: TransferData,
    },
    GetTrackerDeliveryModes {
        subject_id: DigestIdentifier,
        node: PublicKey,
        namespace: String,
        schema_id: SchemaType,
        ledger: Vec<Ledger>,
    },
    GetTrackerWindow {
        subject_id: DigestIdentifier,
        node: PublicKey,
        sender: PublicKey,
        namespace: String,
        schema_id: SchemaType,
        actual_sn: Option<u64>,
    },
    /// Test-only read of the three numeric limits for a node, without
    /// building a window: access sn, hi sn and gov version caps.
    GetTrackerLimits {
        subject_id: DigestIdentifier,
        node: PublicKey,
        namespace: String,
        schema_id: SchemaType,
    },
    SimulateTransferHiSnLimit {
        subject_id: DigestIdentifier,
        transfer_event: Box<Ledger>,
        node: PublicKey,
        namespace: String,
        schema_id: SchemaType,
    },
    QueryWitnessStatusAndWindow {
        subject_id: DigestIdentifier,
        transfer_data: Option<TransferData>,
        node: PublicKey,
        sender: PublicKey,
        namespace: String,
        schema_id: SchemaType,
        actual_sn: Option<u64>,
        owner: Option<PublicKey>,
        owner_gov_version: Option<u64>,
    },
    QueryWitnessStatus {
        subject_id: Option<DigestIdentifier>,
        node: PublicKey,
        namespace: String,
        schema_id: SchemaType,
        owner: Option<PublicKey>,
        owner_gov_version: Option<u64>,
    },
}

impl Message for WitnessesRegisterMessage {
    fn is_critical(&self) -> bool {
        #[cfg(feature = "test")]
        if matches!(self, Self::UpdateTrackerVisibilityBatch { .. }) {
            return true;
        }
        matches!(
            self,
            Self::PurgeStorage
                | Self::UpdateCreatorsWitnessesFact { .. }
                | Self::UpdateCreatorsWitnessesConfirm { .. }
                | Self::UpdateSn { .. }
                | Self::UpdateSnGov { .. }
                | Self::Create { .. }
                | Self::Transfer { .. }
                | Self::Confirm { .. }
                | Self::UpdateTrackerVisibility { .. }
                | Self::DeleteSubject { .. }
                | Self::Reject { .. }
        )
    }
}

#[derive(
    Debug, Clone, Serialize, Deserialize, BorshDeserialize, BorshSerialize,
)]
pub enum WitnessesRegisterEvent {
    UpdateCreatorsWitnessesFact {
        version: u64,
        new_creator: HashMap<
            (SchemaType, String, PublicKey),
            CreatorWitnessRegistration,
        >,
        remove_creator: HashSet<(SchemaType, String, PublicKey)>,
        update_creator_witnesses: HashMap<
            (SchemaType, String, PublicKey),
            CreatorWitnessRegistration,
        >,

        new_witnesses: HashMap<(SchemaType, PublicKey), Vec<Namespace>>,
        remove_witnesses: HashMap<(SchemaType, PublicKey), Vec<Namespace>>,
    },
    UpdateCreatorsWitnessesConfirm {
        version: u64,
        remove_creator: HashSet<(SchemaType, String, PublicKey)>,
        remove_witnesses: HashMap<(SchemaType, PublicKey), Vec<Namespace>>,
    },
    UpdateSn {
        subject_id: DigestIdentifier,
        sn: u64,
    },
    UpdateSnGov {
        sn: u64,
    },
    Create {
        subject_id: DigestIdentifier,
        owner: PublicKey,
        gov_version: u64,
    },
    Transfer {
        subject_id: DigestIdentifier,
        sn: u64,
        new_owner: PublicKey,
        gov_version: u64,
    },
    Confirm {
        subject_id: DigestIdentifier,
        sn: u64,
        gov_version: u64,
    },
    DeleteSubject {
        subject_id: DigestIdentifier,
    },
    UpdateTrackerVisibility {
        subject_id: DigestIdentifier,
        sn: u64,
        mode: TrackerVisibilityMode,
        stored_visibility: TrackerStoredVisibility,
        event_visibility: TrackerEventVisibility,
    },
    Reject {
        subject_id: DigestIdentifier,
        sn: u64,
        gov_version: u64,
    },
    /// Test-only bulk visibility seeding, appended last so persisted
    /// indexes stay stable. Replays exactly like each span alone.
    #[cfg(feature = "test")]
    UpdateTrackerVisibilityBatch {
        subject_id: DigestIdentifier,
        spans: Vec<(
            u64,
            TrackerVisibilityMode,
            TrackerStoredVisibility,
            TrackerEventVisibility,
        )>,
    },
}

impl Event for WitnessesRegisterEvent {}

pub enum WitnessesRegisterResponse {
    GovSn {
        sn: u64,
    },
    TrackerOwnerSn {
        data: Option<(PublicKey, u64)>,
    },
    CurrentWitnessSubjects {
        governance_version: u64,
        items: Vec<CurrentWitnessSubject>,
        next_cursor: Option<DigestIdentifier>,
    },
    TrackerVisibilityState {
        state: TrackerVisibilityState,
    },
    TrackerDeliveryModes {
        modes: Vec<TrackerDeliveryMode>,
    },
    TrackerWindow {
        sn: Option<u64>,
        transfer_sn: Option<u64>,
        clear_sn: Option<u64>,
        ranges: Vec<TrackerDeliveryRange>,
    },
    WitnessStatusAndWindow {
        status: WitnessStatus,
        sn: Option<u64>,
        transfer_sn: Option<u64>,
        clear_sn: Option<u64>,
        ranges: Vec<TrackerDeliveryRange>,
    },
    WitnessStatus(WitnessStatus),
    MaxVersion(u64),
    /// Test-only numeric limits: access sn, hi sn cap and gov
    /// version cap for a node over a subject.
    TrackerLimits {
        access: Option<u64>,
        hi_sn: HiSnLimit,
        gov_version: GovVersionLimit,
    },
    /// Test-only ownership snapshot: actual owner, pending new
    /// owner, old owners with their last sn, and every stint with its
    /// outcome and boundaries.
    Ownership {
        owner: Option<PublicKey>,
        pending: Option<PublicKey>,
        old_owners: Vec<(PublicKey, u64)>,
        stints: Vec<(PublicKey, u64, u64, u64, String, u64, u64)>,
    },
    Ok,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessStatus {
    pub access_sn: Option<u64>,
    pub hi_sn_limit: HiSnLimit,
    pub gov_version_limit: GovVersionLimit,
    pub create_access: bool,
    pub create_gov_version_limit: GovVersionLimit,
}

impl Response for WitnessesRegisterResponse {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum HiSnLimit {
    None,
    Sn(u64),
    Infinity,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum GovVersionLimit {
    None,
    Version(u64),
    Infinity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurrentWitnessSubject {
    pub subject_id: DigestIdentifier,
    pub target_sn: u64,
}

impl CreatorWitnessGrantHistory {
    pub(crate) fn apply_version(
        &mut self,
        version: u64,
        grant: Option<CreatorWitnessGrant>,
    ) {
        match (&self.current_from, &self.current_grant, &grant) {
            (Some(current_from), Some(current_grant), Some(next_grant))
                if current_grant != next_grant =>
            {
                // A grant created and changed in the same version never
                // held: pushing `[version - 1, version]` would make it
                // retroactively active.
                if let Some(interval) =
                    Interval::closed_before(*current_from, version)
                {
                    self.closed.push(CreatorWitnessGrantRange {
                        interval,
                        grant: current_grant.clone(),
                    });
                }
                self.current_from = Some(version);
                self.current_grant = Some(next_grant.clone());
            }
            (Some(_), Some(_), Some(_)) => {}
            (Some(current_from), Some(current_grant), None) => {
                if let Some(interval) =
                    Interval::closed_before(*current_from, version)
                {
                    self.closed.push(CreatorWitnessGrantRange {
                        interval,
                        grant: current_grant.clone(),
                    });
                }
                self.current_from = None;
                self.current_grant = None;
            }
            (None, None, Some(next_grant)) => {
                self.current_from = Some(version);
                self.current_grant = Some(next_grant.clone());
            }
            _ => {}
        }
    }
}

impl WitnessesRegister {
    fn merge_grant(
        actual: Option<CreatorWitnessGrant>,
        next: &CreatorWitnessGrant,
    ) -> CreatorWitnessGrant {
        match (actual, next) {
            (Some(CreatorWitnessGrant::Full), ..)
            | (_, CreatorWitnessGrant::Full) => CreatorWitnessGrant::Full,
            (
                Some(CreatorWitnessGrant::Clear(mut left)),
                CreatorWitnessGrant::Clear(right),
            ) => {
                left.extend(right.iter().cloned());
                CreatorWitnessGrant::Clear(left)
            }
            (
                Some(CreatorWitnessGrant::Clear(left)),
                CreatorWitnessGrant::Hash,
            ) => CreatorWitnessGrant::Clear(left),
            (
                Some(CreatorWitnessGrant::Hash),
                CreatorWitnessGrant::Clear(right),
            ) => CreatorWitnessGrant::Clear(right.clone()),
            (Some(CreatorWitnessGrant::Hash), CreatorWitnessGrant::Hash)
            | (None, CreatorWitnessGrant::Hash) => CreatorWitnessGrant::Hash,
            (None, CreatorWitnessGrant::Clear(right)) => {
                CreatorWitnessGrant::Clear(right.clone())
            }
        }
    }

    fn interval_overlaps_owner(
        current_from: Option<u64>,
        intervals: &IntervalSet,
        owner_lo: u64,
        owner_hi: u64,
    ) -> bool {
        current_from.is_some_and(|from| from <= owner_hi)
            || intervals.max_covered_in(owner_lo, owner_hi).is_some()
    }

    /// Coverage of one membership (closed intervals plus an open
    /// tail) clamped to `[lo, hi]`: the versions where this exact
    /// membership held inside the queried range.
    fn coverage_in(
        current_from: Option<u64>,
        intervals: &IntervalSet,
        lo: u64,
        hi: u64,
    ) -> IntervalSet {
        let mut out = IntervalSet::new();
        for iv in intervals.iter() {
            if iv.hi < lo {
                continue;
            }
            if iv.lo > hi {
                break;
            }
            out.insert(Interval {
                lo: iv.lo.max(lo),
                hi: iv.hi.min(hi),
            });
        }
        if let Some(from) = current_from
            && from <= hi
        {
            out.insert(Interval {
                lo: from.max(lo),
                hi,
            });
        }
        out
    }

    /// Intersection of two sorted disjoint interval sets.
    fn intersect_sets(
        first: &IntervalSet,
        second: &IntervalSet,
    ) -> IntervalSet {
        let mut out = IntervalSet::new();
        let (mut i, mut j) = (0, 0);
        let (first, second) = (first.as_slice(), second.as_slice());
        while i < first.len() && j < second.len() {
            let lo = first[i].lo.max(second[j].lo);
            let hi = first[i].hi.min(second[j].hi);
            if lo <= hi {
                out.insert(Interval { lo, hi });
            }
            if first[i].hi < second[j].hi {
                i += 1;
            } else {
                j += 1;
            }
        }
        out
    }

    /// Versions inside `[owner_lo, owner_hi]` where `node` held the
    /// schema witness role for this namespace (either the exact
    /// schema or the tracker-wide fallback): union over every
    /// matching namespace entry.
    fn schema_role_coverage_in(
        &self,
        node: &PublicKey,
        schema_id: &SchemaType,
        namespace: &Namespace,
        owner_lo: u64,
        owner_hi: u64,
    ) -> IntervalSet {
        let mut out = IntervalSet::new();
        for key in [
            (node.clone(), schema_id.clone()),
            (node.clone(), SchemaType::TrackerSchemas),
        ] {
            let Some(witness_data) = self.witnesses.get(&key) else {
                continue;
            };
            for (current_namespace, (intervals, current_from)) in witness_data {
                if !current_namespace.is_ancestor_or_equal_of(namespace) {
                    continue;
                }
                for iv in Self::coverage_in(
                    *current_from,
                    intervals,
                    owner_lo,
                    owner_hi,
                )
                .iter()
                {
                    out.insert(*iv);
                }
            }
        }
        out
    }

    fn covered_old_owner_intervals(
        current_from: Option<u64>,
        intervals: &IntervalSet,
        old_owner: &OldOwnerData,
    ) -> IntervalSet {
        let mut covered = IntervalSet::new();

        let owners: Vec<&Interval> =
            old_owner.interval_gov_version.iter().collect();
        let witnesses: Vec<&Interval> = intervals.iter().collect();

        let mut i = 0;
        let mut j = 0;
        while i < owners.len() && j < witnesses.len() {
            let owner = owners[i];
            let witness = witnesses[j];

            if witness.hi < owner.lo {
                j += 1;
            } else if owner.hi < witness.lo {
                i += 1;
            } else {
                let lo = witness.lo.max(owner.lo);
                let hi = witness.hi.min(owner.hi);
                if lo <= hi {
                    covered.insert(Interval { lo, hi });
                }

                if witness.hi < owner.hi {
                    j += 1;
                } else {
                    i += 1;
                }
            }
        }

        if let Some(from) = current_from {
            let start = owners.partition_point(|owner| owner.hi < from);
            for owner in &owners[start..] {
                let lo = from.max(owner.lo);
                covered.insert(Interval { lo, hi: owner.hi });
            }
        }

        covered
    }

    fn max_covered_old_owner_gov_version(
        current_from: Option<u64>,
        intervals: &IntervalSet,
        old_owner: &OldOwnerData,
    ) -> Option<u64> {
        Self::covered_old_owner_intervals(current_from, intervals, old_owner)
            .iter()
            .last()
            .map(|range| range.hi)
    }

    fn grant_for_owner_interval(
        history: &CreatorWitnessGrantHistory,
        owner_lo: u64,
        owner_hi: u64,
    ) -> Option<&CreatorWitnessGrant> {
        if let (Some(current_from), Some(current_grant)) =
            (history.current_from, history.current_grant.as_ref())
            && current_from <= owner_hi
        {
            return Some(current_grant);
        }

        // `closed` intervals are disjoint and sorted by `lo` because they are
        // pushed in ascending governance-version order. We can locate the
        // candidate with a binary search instead of a linear scan.
        let idx = history
            .closed
            .partition_point(|range| range.interval.lo <= owner_hi);
        if idx > 0 {
            let range = &history.closed[idx - 1];
            if range.interval.hi >= owner_lo {
                return Some(&range.grant);
            }
        }
        None
    }

    fn creator_grant_for_owner_interval(
        &self,
        node: &PublicKey,
        creator: &PublicKey,
        schema_id: &SchemaType,
        namespace: &Namespace,
        owner_lo: u64,
        owner_hi: u64,
    ) -> Option<CreatorWitnessGrant> {
        let entry = self.creator_witnesses.get(&(
            creator.clone(),
            namespace.to_string(),
            schema_id.clone(),
        ))?;
        let grants = &entry.grants;
        let intervals = &entry.intervals;

        let mut out = None;

        if let (Some(history), Some((creator_intervals, creator_current_from))) = (
            grants.get(&WitnessesType::User(node.clone())),
            intervals.get(&WitnessesType::User(node.clone())),
        ) && Self::interval_overlaps_owner(
            *creator_current_from,
            creator_intervals,
            owner_lo,
            owner_hi,
        ) && let Some(grant) =
            Self::grant_for_owner_interval(history, owner_lo, owner_hi)
        {
            out = Some(Self::merge_grant(out, grant));
        }

        if let (
            Some(history),
            Some((creator_intervals, creator_current_from)),
        ) = (
            grants.get(&WitnessesType::Witnesses),
            intervals.get(&WitnessesType::Witnesses),
        ) {
            // The generic grant only applies where creator membership
            // and schema role actually coexisted inside the ownership:
            // each condition may overlap the ownership on its own while
            // the three never hold together. The grant history must
            // overlap that triple intersection, not just the ownership.
            let creator_cov = Self::coverage_in(
                *creator_current_from,
                creator_intervals,
                owner_lo,
                owner_hi,
            );
            let role_cov = self.schema_role_coverage_in(
                node, schema_id, namespace, owner_lo, owner_hi,
            );
            let mut generic = None;
            for iv in Self::intersect_sets(&creator_cov, &role_cov).iter() {
                if let Some(grant) =
                    Self::grant_for_owner_interval(history, iv.lo, iv.hi)
                {
                    generic = Some(Self::merge_grant(generic, grant));
                }
            }
            if let Some(grant) = generic {
                out = Some(Self::merge_grant(out, &grant));
            }
        }

        out
    }

    fn creator_grant_for_event_or_current_owner(
        &self,
        node: &PublicKey,
        creator: &PublicKey,
        schema_id: &SchemaType,
        namespace: &Namespace,
        event_gov_version: u64,
        owner_from_gov_version: u64,
    ) -> Option<CreatorWitnessGrant> {
        // Grants are capabilities over the ownership, not per-event
        // tickets: a witness trusted at any point of the ownership
        // keeps reading its viewpoints across it. The exact version
        // is consulted first; the fallback covers the whole ownership
        // the grant overlaps.
        self.creator_grant_for_owner_interval(
            node,
            creator,
            schema_id,
            namespace,
            event_gov_version,
            event_gov_version,
        )
        .or_else(|| {
            self.creator_grant_for_owner_interval(
                node,
                creator,
                schema_id,
                namespace,
                owner_from_gov_version,
                u64::MAX,
            )
        })
    }

    fn grant_allows_clear(
        grant: Option<CreatorWitnessGrant>,
        viewpoints: &BTreeSet<String>,
    ) -> bool {
        match grant {
            Some(CreatorWitnessGrant::Full) => true,
            Some(CreatorWitnessGrant::Clear(allowed)) => {
                viewpoints.is_empty() || viewpoints.is_subset(&allowed)
            }
            Some(CreatorWitnessGrant::Hash) | None => false,
        }
    }

    async fn get_gov_version_window(
        &self,
        ctx: &ActorContext<Self>,
        subject_id: &DigestIdentifier,
        from_sn: u64,
        to_sn: u64,
    ) -> Result<Vec<(Interval, u64)>, ActorError> {
        let path = ActorPath::from(format!(
            "/user/node/subject_manager/{}/sn_register",
            ctx.path().parent().key()
        ));
        let sn_register = ctx.system().get_actor::<SnRegister>(&path).await?;
        let response = sn_register
            .ask(SnRegisterMessage::GetGovVersionWindow {
                subject_id: subject_id.clone(),
                from_sn,
                to_sn,
            })
            .await?;

        match response {
            SnRegisterResponse::GovVersionWindow(ranges) => Ok(ranges
                .into_iter()
                .map(|range| {
                    (
                        Interval::new(range.from_sn, range.to_sn),
                        range.gov_version,
                    )
                })
                .collect()),
            _ => Err(ActorError::UnexpectedResponse {
                path,
                expected: "SnRegisterResponse::GovVersionWindow".to_owned(),
            }),
        }
    }

    async fn get_sns(
        &self,
        ctx: &ActorContext<Self>,
        subject_id: DigestIdentifier,
        gov_versions: Vec<u64>,
    ) -> Result<Vec<SnLimit>, ActorError> {
        let path = ActorPath::from(format!(
            "/user/node/subject_manager/{}/sn_register",
            ctx.path().parent().key()
        ));
        let sn_register = ctx.system().get_actor::<SnRegister>(&path).await?;
        let response = sn_register
            .ask(SnRegisterMessage::GetSns {
                subject_id,
                gov_versions,
            })
            .await?;

        match response {
            SnRegisterResponse::Sns(results) => Ok(results),
            _ => Err(ActorError::UnexpectedResponse {
                path,
                expected: "SnRegisterResponse::Sns".to_owned(),
            }),
        }
    }
    fn search_in_schema(
        witness_data: &HashMap<Namespace, (IntervalSet, Option<u64>)>,
        parse_namespace: &Namespace,
        data: &OldOwnerData,
        mut better_gov_version: Option<u64>,
    ) -> Option<u64> {
        for (namespace, (interval, actual_lo)) in witness_data.iter() {
            if !namespace.is_ancestor_or_equal_of(parse_namespace) {
                continue;
            }

            if let Some(gov_version) = Self::max_covered_old_owner_gov_version(
                *actual_lo, interval, data,
            ) {
                better_gov_version = better_gov_version.max(Some(gov_version));
            }
        }

        better_gov_version
    }

    async fn search_in_schema_actual(
        witness_data: &HashMap<Namespace, (IntervalSet, Option<u64>)>,
        parse_namespace: &Namespace,
        gov_version: u64,
        mut better_gov_version: Option<u64>,
        witnesses_window: Option<(u64, u64)>,
    ) -> ActualSearch {
        for (namespace, (interval, actual_lo)) in witness_data.iter() {
            if namespace.is_ancestor_or_equal_of(parse_namespace) {
                // Currently witnessing for the owner
                if actual_lo.is_some() {
                    // LastSn only when the creator-Witnesses side is open
                    // too: an open schema role alone must not extend a
                    // closed witnesses membership up to the tip. Two open
                    // sides always overlap at the tip.
                    match witnesses_window {
                        None => {
                            return ActualSearch::End(SnLimit::LastSn);
                        }
                        Some((_, hi)) if hi == u64::MAX => {
                            return ActualSearch::End(SnLimit::LastSn);
                        }
                        Some((_, hi)) => {
                            // The open schema role must have started
                            // at or before the Witnesses closure to
                            // share a version with it.
                            if matches!(actual_lo, Some(lo) if *lo <= hi) {
                                better_gov_version =
                                    better_gov_version.max(Some(hi));
                            }
                        }
                    }
                }

                // Closed intervals are checked oldest first and every
                // overlapping one counts: only the last interval was
                // consulted before, so a newer grant without overlap
                // hid an older valid prefix behind a denial. A role
                // fully before the Witnesses opening shares no version
                // with it and never yields a candidate.
                for range in interval.iter() {
                    if gov_version > range.hi
                        || witnesses_window.is_some_and(|(_, hi)| range.lo > hi)
                        || witnesses_window.is_some_and(|(lo, _)| range.hi < lo)
                    {
                        continue;
                    }
                    // range.hi is the top reachable gov_version;
                    // resolve its sn. The witnesses side caps it when
                    // it closed earlier.
                    let hi = witnesses_window
                        .map_or(range.hi, |(_, hi)| hi.min(range.hi));
                    better_gov_version = better_gov_version.max(Some(hi));
                }
            }
        }
        ActualSearch::Continue {
            gov_version: better_gov_version,
        }
    }

    /// Busca en los testigos de schema para ambos tipos (específico y TrackerSchemas) usando search_in_schema_actual
    async fn search_schemas_actual(
        &self,
        node: &PublicKey,
        schema_id: &SchemaType,
        parse_namespace: &Namespace,
        gov_version: u64,
        better_gov_version: Option<u64>,
        witnesses_window: Option<(u64, u64)>,
    ) -> ActualSearch {
        // el esquema específico
        let better_gov_version = if let Some(witness_data) =
            self.witnesses.get(&(node.clone(), schema_id.clone()))
        {
            match Self::search_in_schema_actual(
                witness_data,
                parse_namespace,
                gov_version,
                better_gov_version,
                witnesses_window,
            )
            .await
            {
                ActualSearch::End(sn_limit) => {
                    return ActualSearch::End(sn_limit);
                }
                ActualSearch::Continue { gov_version } => gov_version,
            }
        } else {
            better_gov_version
        };

        // all schemas
        if let Some(witness_data) = self
            .witnesses
            .get(&(node.clone(), SchemaType::TrackerSchemas))
        {
            return Self::search_in_schema_actual(
                witness_data,
                parse_namespace,
                gov_version,
                better_gov_version,
                witnesses_window,
            )
            .await;
        }
        ActualSearch::Continue {
            gov_version: better_gov_version,
        }
    }

    /// Busca en los testigos de schema para ambos tipos (específico y TrackerSchemas) usando search_in_schema para old owners
    fn search_schemas_old(
        &self,
        node: &PublicKey,
        schema_id: &SchemaType,
        parse_namespace: &Namespace,
        data: &OldOwnerData,
        better_gov_version: Option<u64>,
    ) -> Option<u64> {
        // el esquema específico
        let better_gov_version = self
            .witnesses
            .get(&(node.clone(), schema_id.clone()))
            .map_or(better_gov_version, |witness_data| {
                Self::search_in_schema(
                    witness_data,
                    parse_namespace,
                    data,
                    better_gov_version,
                )
            });

        // all schemas
        if let Some(witness_data) = self
            .witnesses
            .get(&(node.clone(), SchemaType::TrackerSchemas))
        {
            return Self::search_in_schema(
                witness_data,
                parse_namespace,
                data,
                better_gov_version,
            );
        }

        better_gov_version
    }

    /// Busca testigos para un owner actual (actual_owner o new_owner en transferencia)
    async fn check_current_owner(
        &self,
        witnesses_creator: &HashMap<WitnessesType, (IntervalSet, Option<u64>)>,
        node: &PublicKey,
        schema_id: &SchemaType,
        parse_namespace: &Namespace,
        owner_better_gov_version: (u64, Option<u64>),
    ) -> ActualSearch {
        let (owner_gov_version, mut better_gov_version) =
            owner_better_gov_version;

        // Si el nodo es testigo explicito
        if let Some((interval, actual_lo)) =
            witnesses_creator.get(&WitnessesType::User(node.clone()))
        {
            // Currently witnessing for the owner
            if actual_lo.is_some() {
                return ActualSearch::End(SnLimit::LastSn);
            }
            // No longer their witness: look at my last interval; if I
            // witnessed when they became owner I can still receive the
            // copy up to when I stopped, my range.hi.
            if let Some(range) = interval.iter().last()
                && owner_gov_version <= range.hi
            {
                // range.hi is the top reachable gov_version; resolve its sn
                better_gov_version = better_gov_version.max(Some(range.hi));
            }
        }

        // When the Witnesses role is currently active, schema witnesses
        // may request the current tracker. For closed intervals the
        // covering of the moment this owner became owner must still
        // hold. The intersection only reaches the tip while both sides
        // stay open; otherwise the Witnesses closure is propagated so
        // the schema side cannot extend it.
        if let Some((interval, actual_lo)) =
            witnesses_creator.get(&WitnessesType::Witnesses)
        {
            if let Some(open_lo) = actual_lo {
                return self
                    .search_schemas_actual(
                        node,
                        schema_id,
                        parse_namespace,
                        owner_gov_version,
                        better_gov_version,
                        Some((*open_lo, u64::MAX)),
                    )
                    .await;
            }

            for range in interval.iter() {
                if owner_gov_version > range.hi {
                    continue;
                }
                match self
                    .search_schemas_actual(
                        node,
                        schema_id,
                        parse_namespace,
                        owner_gov_version,
                        better_gov_version,
                        Some((range.lo, range.hi)),
                    )
                    .await
                {
                    ActualSearch::End(sn_limit) => {
                        return ActualSearch::End(sn_limit);
                    }
                    ActualSearch::Continue { gov_version } => {
                        better_gov_version = gov_version;
                    }
                }
            }
        }

        ActualSearch::Continue {
            gov_version: better_gov_version,
        }
    }

    fn interval_active_at_version(
        current_from: Option<u64>,
        intervals: &IntervalSet,
        gov_version: u64,
    ) -> bool {
        current_from.is_some_and(|from| from <= gov_version)
            || intervals.contains(gov_version)
    }
}

#[async_trait]
impl Actor for WitnessesRegister {
    type Event = WitnessesRegisterEvent;
    type Message = WitnessesRegisterMessage;
    type Response = WitnessesRegisterResponse;
    type SinkEvent = ();
    type ChildError = ActorError;
    type ChildFault = ActorError;

    fn get_span(_id: &str, parent_span: Option<Span>) -> tracing::Span {
        parent_span.map_or_else(
            || info_span!("WitnessesRegister"),
            |parent_span| info_span!(parent: parent_span, "WitnessesRegister"),
        )
    }

    async fn pre_start(
        &mut self,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), ActorError> {
        if let Err(e) = self
            .init_store(
                "witnesses_register",
                Some(ctx.path().parent().key().to_owned()),
                false,
                ctx,
            )
            .await
        {
            error!(
                msg_type = "Init",
                error = %e,
                "Failed to initialize witnesses_register store"
            );
            return Err(e);
        }
        self.rebuild_node_creator_index();
        Ok(())
    }
}

#[async_trait]
impl Handler<Self> for WitnessesRegister {
    async fn handle_message(
        &mut self,
        _: ActorPath,
        msg: WitnessesRegisterMessage,
        ctx: &mut ActorContext<Self>,
    ) -> Result<WitnessesRegisterResponse, ActorError> {
        match msg {
            WitnessesRegisterMessage::PurgeStorage => {
                purge_storage(ctx).await?;

                debug!(
                    msg_type = "PurgeStorage",
                    "Witnesses register storage purged"
                );

                return Ok(WitnessesRegisterResponse::Ok);
            }
            WitnessesRegisterMessage::ListCurrentWitnessSubjects {
                node,
                governance_version,
                local_version,
                after_subject_id,
                limit,
            } => {
                let (items, next_cursor) = self
                    .list_current_witness_subjects(
                        ctx,
                        &node,
                        governance_version,
                        local_version,
                        after_subject_id,
                        limit,
                    )
                    .await?;

                // Tag with this node's actual version: the ledger tip
                // (`gov_sn`) counts every event while versions count
                // successes, so tagging the tip makes the requester
                // adopt an sn as its version, and echoing the
                // requester's version lets a stale page pass as
                // current. The requester discards higher versions and
                // updates governance first.
                return Ok(WitnessesRegisterResponse::CurrentWitnessSubjects {
                    governance_version: local_version,
                    items,
                    next_cursor,
                });
            }
            WitnessesRegisterMessage::GetTrackerSnOwner { subject_id } => {
                let data = self
                    .subjects
                    .get(&subject_id)
                    .map(|data| (data.actual_owner.clone(), data.sn));

                debug!(
                    msg_type = "GetTrackerSnOwner",
                    subject_id = %subject_id,
                    found = data.is_some(),
                    "Tracker sn owner lookup completed"
                );

                return Ok(WitnessesRegisterResponse::TrackerOwnerSn { data });
            }
            WitnessesRegisterMessage::GetSnGov => {
                debug!(
                    msg_type = "GetSnGov",
                    sn = self.gov_sn,
                    "Governance sn retrieved"
                );
                return Ok(WitnessesRegisterResponse::GovSn {
                    sn: self.gov_sn,
                });
            }
            WitnessesRegisterMessage::GetMaxVersion => {
                // Highest version present across witness/creator
                // interval maps: a processed prefix marker (single
                // ordered sender, so everything below it landed;
                // removals only lower it, which widens the replay
                // tail — safe direction). Transfer-state entries are
                // ask-confirmed live and excluded from replay, so
                // they stay out of the walk.
                let mut max = 0u64;
                for namespaces in self.witnesses.values() {
                    for (intervals, _) in namespaces.values() {
                        if let Some(hi) = intervals.max_hi() {
                            max = max.max(hi);
                        }
                    }
                }
                for entry in self.creator_witnesses.values() {
                    for (intervals, _) in entry.intervals.values() {
                        if let Some(hi) = intervals.max_hi() {
                            max = max.max(hi);
                        }
                    }
                }
                return Ok(WitnessesRegisterResponse::MaxVersion(max));
            }
            WitnessesRegisterMessage::UpdateSnGov { sn } => {
                self.on_event(WitnessesRegisterEvent::UpdateSnGov { sn }, ctx)
                    .await;

                debug!(
                    msg_type = "UpdateSnGov",
                    sn = sn,
                    "Governance sn updated"
                );
            }
            WitnessesRegisterMessage::UpdateCreatorsWitnessesConfirm {
                version,
                remove_creator,
                remove_witnesses,
            } => {
                let remove_creator_count = remove_creator.len();
                let remove_witnesses_count = remove_witnesses.len();
                self.on_event(
                    WitnessesRegisterEvent::UpdateCreatorsWitnessesConfirm {
                        version,
                        remove_creator,
                        remove_witnesses,
                    },
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "UpdateCreatorsWitnessesConfirm",
                    version = version,
                    remove_creator_count = remove_creator_count,
                    remove_witnesses_count = remove_witnesses_count,
                    "Creators and witnesses confirm updated"
                );
            }
            WitnessesRegisterMessage::UpdateCreatorsWitnessesFact {
                version,
                new_creator,
                remove_creator,
                update_creator_witnesses,
                new_witnesses,
                remove_witnesses,
            } => {
                let new_creator_count = new_creator.len();
                let remove_creator_count = remove_creator.len();
                self.on_event(
                    WitnessesRegisterEvent::UpdateCreatorsWitnessesFact {
                        version,
                        new_creator,
                        remove_creator,
                        update_creator_witnesses,
                        new_witnesses,
                        remove_witnesses,
                    },
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "UpdateCreatorsWitnessesFact",
                    version = version,
                    new_creator_count = new_creator_count,
                    remove_creator_count = remove_creator_count,
                    "Creators and witnesses updated"
                );
            }
            WitnessesRegisterMessage::UpdateSn { sn, subject_id } => {
                self.on_event(
                    WitnessesRegisterEvent::UpdateSn {
                        sn,
                        subject_id: subject_id.clone(),
                    },
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "UpdateSn",
                    subject_id = %subject_id,
                    sn = sn,
                    "Sequence number updated"
                );
            }
            WitnessesRegisterMessage::UpdateTrackerVisibility {
                subject_id,
                sn,
                mode,
                stored_visibility,
                event_visibility,
            } => {
                self.on_event(
                    WitnessesRegisterEvent::UpdateTrackerVisibility {
                        subject_id: subject_id.clone(),
                        sn,
                        mode,
                        stored_visibility: stored_visibility.clone(),
                        event_visibility: event_visibility.clone(),
                    },
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "UpdateTrackerVisibility",
                    subject_id = %subject_id,
                    sn = sn,
                    "Tracker visibility updated"
                );
            }
            #[cfg(feature = "test")]
            WitnessesRegisterMessage::UpdateTrackerVisibilityBatch {
                subject_id,
                spans,
            } => {
                let span_count = spans.len();
                self.on_event(
                    WitnessesRegisterEvent::UpdateTrackerVisibilityBatch {
                        subject_id: subject_id.clone(),
                        spans,
                    },
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "UpdateTrackerVisibilityBatch",
                    subject_id = %subject_id,
                    spans = span_count,
                    "Tracker visibility batch applied"
                );
            }
            WitnessesRegisterMessage::Create {
                subject_id,
                owner,
                gov_version,
            } => {
                self.on_event(
                    WitnessesRegisterEvent::Create {
                        subject_id: subject_id.clone(),
                        owner: owner.clone(),
                        gov_version,
                    },
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "Create",
                    subject_id = %subject_id,
                    owner = %owner,
                    gov_version = gov_version,
                    "Transfer entry created"
                );
            }
            WitnessesRegisterMessage::Transfer {
                subject_id,
                sn,
                new_owner,
                gov_version,
            } => {
                self.on_event(
                    WitnessesRegisterEvent::Transfer {
                        subject_id: subject_id.clone(),
                        sn,
                        new_owner: new_owner.clone(),
                        gov_version,
                    },
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "Transfer",
                    subject_id = %subject_id,
                    new_owner = %new_owner,
                    gov_version = gov_version,
                    "New transfer registered"
                );
            }
            WitnessesRegisterMessage::Reject {
                subject_id,
                sn,
                gov_version,
            } => {
                self.on_event(
                    WitnessesRegisterEvent::Reject {
                        subject_id: subject_id.clone(),
                        sn,
                        gov_version,
                    },
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "Reject",
                    subject_id = %subject_id,
                    sn = sn,
                    gov_version = gov_version,
                    "The transfer was rejected"
                );
            }
            WitnessesRegisterMessage::Confirm {
                subject_id,
                sn,
                gov_version,
            } => {
                self.on_event(
                    WitnessesRegisterEvent::Confirm {
                        subject_id: subject_id.clone(),
                        sn,
                        gov_version,
                    },
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "Confirm",
                    subject_id = %subject_id,
                    sn = sn,
                    gov_version = gov_version,
                    "The transfer was confirmed"
                );
            }
            WitnessesRegisterMessage::DeleteSubject { subject_id } => {
                self.on_event(
                    WitnessesRegisterEvent::DeleteSubject {
                        subject_id: subject_id.clone(),
                    },
                    ctx,
                )
                .await;

                debug!(
                    msg_type = "DeleteSubject",
                    subject_id = %subject_id,
                    "Witness subject entry deleted"
                );
            }
            WitnessesRegisterMessage::GetTrackerVisibilityState {
                subject_id,
            } => {
                let state = self
                    .subjects
                    .get(&subject_id)
                    .map(|data| data.visibility_state.clone())
                    .unwrap_or_default();

                return Ok(WitnessesRegisterResponse::TrackerVisibilityState {
                    state,
                });
            }
            WitnessesRegisterMessage::GetOwnership { subject_id } => {
                let data = self.subjects.get(&subject_id);
                let mut old_owners: Vec<(PublicKey, u64)> = data
                    .map(|data| {
                        data.old_owners
                            .iter()
                            .map(|(owner, old)| (owner.clone(), old.sn))
                            .collect()
                    })
                    .unwrap_or_default();
                old_owners.sort_by_key(|a| a.0.to_string());
                let (owner, pending, stints) = data
                    .map(|data| {
                        (
                            Some(data.actual_owner.clone()),
                            data.actual_new_owner_data
                                .as_ref()
                                .map(|(new_owner, _)| new_owner.clone()),
                            data.ownership_transitions
                                .iter()
                                .map(|stint| {
                                    (
                                        stint.owner.clone(),
                                        stint.incoming_transfer_sn,
                                        stint.exit_sn,
                                        stint.from_sn,
                                        match stint.outcome {
                                            OwnershipStintOutcome::Confirmed => {
                                                "Confirmed".to_owned()
                                            }
                                            OwnershipStintOutcome::Rejected => {
                                                "Rejected".to_owned()
                                            }
                                        },
                                        stint.gov_lo,
                                        stint.gov_hi,
                                    )
                                })
                                .collect(),
                        )
                    })
                    .unwrap_or((None, None, Vec::new()));

                return Ok(WitnessesRegisterResponse::Ownership {
                    owner,
                    pending,
                    old_owners,
                    stints,
                });
            }
            #[cfg(feature = "test")]
            WitnessesRegisterMessage::SeedTransferData { subject_id, data } => {
                self.subjects.insert(subject_id, data);
                return Ok(WitnessesRegisterResponse::Ok);
            }
            WitnessesRegisterMessage::GetTrackerDeliveryModes {
                subject_id,
                node,
                namespace,
                schema_id,
                ledger,
            } => {
                let ns = Namespace::from(namespace);
                let modes = self
                    .tracker_delivery_modes_for_receipt(
                        ctx,
                        &subject_id,
                        &node,
                        &ns,
                        &schema_id,
                        &ledger,
                    )
                    .await?;
                return Ok(WitnessesRegisterResponse::TrackerDeliveryModes {
                    modes,
                });
            }
            WitnessesRegisterMessage::GetTrackerWindow {
                subject_id,
                node,
                namespace,
                schema_id,
                actual_sn,
                ..
            } => {
                let (sn, transfer_sn, clear_sn, ranges) = self
                    .build_tracker_window(
                        ctx,
                        &subject_id,
                        &node,
                        TrackerParams {
                            namespace,
                            schema_id,
                            actual_sn,
                        },
                    )
                    .await?;

                return Ok(WitnessesRegisterResponse::TrackerWindow {
                    sn,
                    transfer_sn,
                    clear_sn,
                    ranges,
                });
            }
            WitnessesRegisterMessage::GetTrackerLimits {
                subject_id,
                node,
                namespace,
                schema_id,
            } => {
                let mut cached = None;
                let access = self
                    .access_limit_for_node(
                        ctx,
                        &subject_id,
                        &node,
                        &namespace,
                        &schema_id,
                        &mut cached,
                    )
                    .await?;
                let mut cached = None;
                let hi_sn = self
                    .hi_sn_limit_for_node(
                        ctx,
                        &subject_id,
                        &node,
                        &namespace,
                        &schema_id,
                        &mut cached,
                    )
                    .await?;
                let gov_version = self
                    .gov_version_limit_for_node(
                        &subject_id,
                        &node,
                        &namespace,
                        &schema_id,
                    )
                    .await?;
                return Ok(WitnessesRegisterResponse::TrackerLimits {
                    access,
                    hi_sn,
                    gov_version,
                });
            }
            WitnessesRegisterMessage::SimulateTransferHiSnLimit {
                subject_id,
                transfer_event,
                node,
                namespace,
                schema_id,
            } => {
                let (new_owner, gov_version, evaluation_ok) = match (
                    &transfer_event.protocols,
                    transfer_event.get_event_request(),
                ) {
                    (
                        Protocols::Transfer { evaluation, .. },
                        Some(EventRequest::Transfer(req)),
                    ) => (
                        req.new_owner,
                        transfer_event.gov_version,
                        evaluation.is_ok(),
                    ),
                    _ => {
                        return Err(ActorError::Functional {
                                description:
                                    "SimulateTransferHiSnLimit called with non-Transfer event"
                                        .to_string(),
                            });
                    }
                };

                // Si ya tenemos TransferData para este subject (por gobernanza o
                // batches anteriores), lo usamos como base y solo actualizamos el
                // estado actual con el evento de transferencia. Así conservamos
                // el historial de old_owners que la simulación necesita.
                // A failed transfer changes nothing: forcing its pending
                // would open free passage on an event that grants none,
                // so only a successful evaluation installs it.
                let mut data = if let Some(existing) =
                    self.subjects.get(&subject_id)
                {
                    let mut data = existing.clone();
                    if evaluation_ok {
                        data.actual_owner =
                            transfer_event.ledger_seal_signature.signer.clone();
                        data.actual_new_owner_data =
                            Some((new_owner, gov_version));
                        data.sn = transfer_event.sn;
                        data.gov_version = gov_version;
                    }
                    data
                } else {
                    let mut data = TransferData {
                        actual_owner: transfer_event
                            .ledger_seal_signature
                            .signer
                            .clone(),
                        actual_new_owner_data: None,
                        sn: transfer_event.sn,
                        gov_version,
                        old_owners: HashMap::new(),
                        ownership_transitions: Vec::new(),
                        visibility_state: TrackerVisibilityState::default(),
                    };
                    if evaluation_ok {
                        data.actual_new_owner_data =
                            Some((new_owner, gov_version));
                    }
                    data
                };
                data.visibility_state.record_event(
                    0,
                    TrackerStoredVisibility::Full,
                    TrackerEventVisibility::NonFact,
                );

                let mut cached = None;
                let limit = self
                    .hi_sn_limit_for_transfer_data(
                        ctx,
                        &subject_id,
                        &node,
                        TrackerIdentity {
                            namespace,
                            schema_id,
                        },
                        &data,
                        &mut cached,
                    )
                    .await?;

                return Ok(WitnessesRegisterResponse::WitnessStatus(
                    WitnessStatus {
                        access_sn: None,
                        hi_sn_limit: limit,
                        gov_version_limit: GovVersionLimit::None,
                        create_access: false,
                        create_gov_version_limit: GovVersionLimit::None,
                    },
                ));
            }
            WitnessesRegisterMessage::QueryWitnessStatusAndWindow {
                subject_id,
                transfer_data,
                node,
                namespace,
                schema_id,
                actual_sn,
                owner,
                owner_gov_version,
                ..
            } => {
                let supplied = transfer_data.is_some();
                let data = match transfer_data {
                    Some(data) => data,
                    None => match self.subjects.get(&subject_id) {
                        Some(data) => data.clone(),
                        None => {
                            return Err(ActorError::Functional {
                                description: format!(
                                    "Subject data not found for {}",
                                    subject_id
                                ),
                            });
                        }
                    },
                };
                // Status, limits and cache come from the same ownership
                // the window is built on: a search over stored data
                // must never back a window over supplied data.
                let (status, sn, transfer_sn, clear_sn, ranges) = if supplied {
                    self.status_and_window_over_data(
                        ctx,
                        &subject_id,
                        &data,
                        node,
                        TrackerParams {
                            namespace,
                            schema_id,
                            actual_sn,
                        },
                        OwnerContext {
                            owner,
                            gov_version: owner_gov_version,
                        },
                    )
                    .await?
                } else {
                    let (status, cached) = self
                        .query_witness_status(
                            ctx,
                            Some(subject_id.clone()),
                            node.clone(),
                            TrackerIdentity {
                                namespace: namespace.clone(),
                                schema_id: schema_id.clone(),
                            },
                            OwnerContext {
                                owner,
                                gov_version: owner_gov_version,
                            },
                            None,
                        )
                        .await?;
                    let (sn, transfer_sn, clear_sn, ranges) = self
                        .build_tracker_window_from_data(
                            ctx,
                            &subject_id,
                            &data,
                            &node,
                            TrackerParams {
                                namespace,
                                schema_id,
                                actual_sn,
                            },
                            cached,
                        )
                        .await?;
                    (status, sn, transfer_sn, clear_sn, ranges)
                };

                return Ok(WitnessesRegisterResponse::WitnessStatusAndWindow {
                    status,
                    sn,
                    transfer_sn,
                    clear_sn,
                    ranges,
                });
            }
            WitnessesRegisterMessage::QueryWitnessStatus {
                subject_id,
                node,
                namespace,
                schema_id,
                owner,
                owner_gov_version,
            } => {
                let (status, _) = self
                    .query_witness_status(
                        ctx,
                        subject_id,
                        node,
                        TrackerIdentity {
                            namespace,
                            schema_id,
                        },
                        OwnerContext {
                            owner,
                            gov_version: owner_gov_version,
                        },
                        None,
                    )
                    .await?;

                return Ok(WitnessesRegisterResponse::WitnessStatus(status));
            }
        };

        Ok(WitnessesRegisterResponse::Ok)
    }

    async fn on_event(
        &mut self,
        event: WitnessesRegisterEvent,
        ctx: &mut ActorContext<Self>,
    ) {
        if let Err(e) = self.persist(event, ctx).await {
            error!(
                msg_type = "Persist",
                error = %e,
                "Failed to persist witnesses register event"
            );
            crash_system(ctx, e).await;
        }
    }
}

#[async_trait]
impl PersistentActor for WitnessesRegister {
    type InitParams = ();
    type State = Self;

    /// Pruned event log: only the latest snapshot plus pending
    /// events touch disk. History nobody replays is deleted with
    /// every snapshot instead of accumulating forever.
    fn prune_events_on_snapshot() -> bool {
        true
    }

    fn create_initial(_: Self::InitParams) -> Self {
        Self::default()
    }

    fn apply(
        state: Arc<Self::State>,
        event: &Self::Event,
    ) -> Result<Arc<Self::State>, ActorError> {
        let mut state = Arc::clone(&state);
        let inner = Arc::make_mut(&mut state);
        match event {
            WitnessesRegisterEvent::UpdateSnGov { sn } => {
                inner.gov_sn = *sn;

                debug!(
                    msg_type = "UpdateSnGov",
                    event_type = "UpdateSnGov",
                    sn = sn,
                    "Governance sn updated in state"
                );
            }
            WitnessesRegisterEvent::UpdateCreatorsWitnessesConfirm {
                version,
                remove_creator,
                remove_witnesses,
            } => {
                for (schema_id, ns, creator) in remove_creator.iter() {
                    inner.close_creator_registration(
                        schema_id, ns, creator, *version,
                    );
                }

                for ((schema_id, witness), namespace) in remove_witnesses {
                    if let Some(witness_namespace) = inner
                        .witnesses
                        .get_mut(&(witness.clone(), schema_id.clone()))
                    {
                        for ns in namespace.iter() {
                            if let Some((interval, last)) =
                                witness_namespace.get_mut(ns)
                                && let Some(last) = last.take()
                            {
                                interval.close_open(last, *version);
                            }
                        }
                    }
                }

                inner.rebuild_node_creator_index();

                debug!(
                    msg_type = "UpdateCreatorsWitnessesConfirm",
                    event_type = "UpdateCreatorsWitnessesConfirm",
                    version = version,
                    remove_witnesses_count = remove_witnesses.len(),
                    remove_creator_count = remove_creator.len(),
                    "Creators and witnesses updated in state"
                );
            }
            WitnessesRegisterEvent::UpdateCreatorsWitnessesFact {
                version,
                new_creator,
                remove_creator,
                update_creator_witnesses,
                new_witnesses,
                remove_witnesses,
            } => {
                for ((schema_id, ns, creator), registration) in
                    new_creator.iter()
                {
                    inner.apply_creator_registration(
                        schema_id,
                        ns,
                        creator,
                        registration,
                        *version,
                    );
                }

                for (schema_id, ns, creator) in remove_creator.iter() {
                    inner.close_creator_registration(
                        schema_id, ns, creator, *version,
                    );
                }

                for ((schema_id, ns, creator), registration) in
                    update_creator_witnesses.iter()
                {
                    inner.apply_creator_registration(
                        schema_id,
                        ns,
                        creator,
                        registration,
                        *version,
                    );
                }

                for ((schema_id, witness), namespace) in new_witnesses {
                    for ns in namespace.iter() {
                        inner
                            .witnesses
                            .entry((witness.clone(), schema_id.clone()))
                            .or_default()
                            .entry(ns.clone())
                            .or_default()
                            .1 = Some(*version);
                    }
                }

                for ((schema_id, witness), namespace) in remove_witnesses {
                    if let Some(witness_namespace) = inner
                        .witnesses
                        .get_mut(&(witness.clone(), schema_id.clone()))
                    {
                        for ns in namespace.iter() {
                            if let Some((interval, last)) =
                                witness_namespace.get_mut(ns)
                                && let Some(last) = last.take()
                            {
                                interval.close_open(last, *version);
                            }
                        }
                    }
                }

                inner.rebuild_node_creator_index();

                debug!(
                    msg_type = "UpdateCreatorsWitnessesFact",
                    event_type = "UpdateCreatorsWitnessesFact",
                    version = version,
                    remove_creator_count = remove_creator.len(),
                    update_creator_witnesses_count =
                        update_creator_witnesses.len(),
                    new_witnesses_count = new_witnesses.len(),
                    new_creator_count = new_creator.len(),
                    remove_creator_count = remove_creator.len(),
                    "Creators and witnesses updated in state"
                );
            }
            WitnessesRegisterEvent::UpdateSn { subject_id, sn } => {
                if let Some(data) = inner.subjects.get_mut(subject_id) {
                    data.sn = *sn;

                    debug!(
                        msg_type = "UpdateSn",
                        event_type = "UpdateSn",
                        subject_id = %subject_id,
                        sn = sn,
                        "Sequence number updated"
                    );
                } else {
                    error!(
                        msg_type = "UpdateSn",
                        event_type = "UpdateSn",
                        subject_id = %subject_id,
                        "Subject not found in register"
                    );
                };
            }
            WitnessesRegisterEvent::UpdateTrackerVisibility {
                subject_id,
                sn,
                mode,
                stored_visibility,
                event_visibility,
            } => {
                if let Some(data) = inner.subjects.get_mut(subject_id) {
                    data.visibility_state.set_mode(*mode);
                    data.visibility_state.record_event(
                        *sn,
                        stored_visibility.clone(),
                        event_visibility.clone(),
                    );
                } else {
                    error!(
                        msg_type = "UpdateTrackerVisibility",
                        event_type = "UpdateTrackerVisibility",
                        subject_id = %subject_id,
                        sn = sn,
                        "Tracker visibility update ignored because subject was not found"
                    );
                }
            }
            WitnessesRegisterEvent::Create {
                subject_id,
                owner,
                gov_version,
            } => {
                use std::collections::hash_map::Entry;
                match inner.subjects.entry(subject_id.clone()) {
                    Entry::Vacant(vacant) => {
                        let data = vacant.insert(TransferData::default());
                        data.actual_owner = owner.clone();
                        data.gov_version = *gov_version;
                        data.visibility_state =
                            TrackerVisibilityState::default();
                        data.visibility_state.record_event(
                            0,
                            TrackerStoredVisibility::Full,
                            TrackerEventVisibility::NonFact,
                        );
                        debug!(
                            msg_type = "Create",
                            event_type = "Create",
                            subject_id = %subject_id,
                            owner = %owner,
                            gov_version = gov_version,
                            "Transfer entry created"
                        );
                    }
                    Entry::Occupied(mut occupied) => {
                        // A replayed genesis must not reset live
                        // ownership once transfers closed: keep the
                        // actual owner, history and visibility. An
                        // entry without any closed stint or old owner
                        // is still only refreshable at genesis: any
                        // applied event (fact or pending transfer)
                        // advances the tip, and a late create must
                        // leave owner, pending, governance and
                        // visibility alone.
                        let data = occupied.get_mut();
                        if data.ownership_transitions.is_empty()
                            && data.old_owners.is_empty()
                            && data.sn == 0
                        {
                            data.actual_owner = owner.clone();
                            data.gov_version = *gov_version;
                            data.visibility_state =
                                TrackerVisibilityState::default();
                            data.visibility_state.record_event(
                                0,
                                TrackerStoredVisibility::Full,
                                TrackerEventVisibility::NonFact,
                            );
                            debug!(
                                msg_type = "Create",
                                event_type = "Create",
                                subject_id = %subject_id,
                                owner = %owner,
                                gov_version = gov_version,
                                "Transfer entry refreshed at genesis"
                            );
                        } else {
                            debug!(
                                msg_type = "Create",
                                event_type = "Create",
                                subject_id = %subject_id,
                                owner = %owner,
                                gov_version = gov_version,
                                "Duplicate create ignored, entry has history"
                            );
                        }
                    }
                }
            }
            WitnessesRegisterEvent::Transfer {
                subject_id,
                sn,
                new_owner,
                gov_version,
            } => {
                if let Some(data) = inner.subjects.get_mut(subject_id) {
                    // Idempotent replay: serial numbers only grow
                    // live, so a transfer whose sn already closed a
                    // stint can only be a boot-recovery re-send and
                    // must not reopen any pending transfer. A live
                    // transfer never lands while another is pending
                    // (the request layer rejects every tracker event
                    // meanwhile) and never targets the current owner
                    // (evaluation rejects self-transfers); both cases
                    // below are re-sends too and keep the pending.
                    let already_recorded = data
                        .ownership_transitions
                        .iter()
                        .any(|stint| stint.incoming_transfer_sn == *sn);
                    let duplicate = already_recorded
                        || data.actual_new_owner_data.is_some()
                        || data.actual_owner == *new_owner;
                    if !duplicate {
                        data.actual_new_owner_data =
                            Some((new_owner.clone(), *gov_version));

                        debug!(
                            msg_type = "Transfer",
                            event_type = "Transfer",
                            subject_id = %subject_id,
                            new_owner = %new_owner,
                            gov_version = gov_version,
                            "Transfer initiated"
                        );
                    } else {
                        debug!(
                            msg_type = "Transfer",
                            event_type = "Transfer",
                            subject_id = %subject_id,
                            new_owner = %new_owner,
                            gov_version = gov_version,
                            "Duplicate transfer ignored, pending unchanged"
                        );
                    }
                } else {
                    error!(
                        msg_type = "Transfer",
                        event_type = "Transfer",
                        subject_id = %subject_id,
                        new_owner = %new_owner,
                        "Subject not found in register"
                    );
                };
            }
            WitnessesRegisterEvent::Confirm {
                subject_id,
                sn,
                gov_version,
            } => {
                if let Some(data) = inner.subjects.get_mut(subject_id) {
                    // Serial numbers only grow live, so a stint that
                    // already closed at or after this sn can only
                    // come from a boot-recovery re-send. Skip it
                    // before touching the pending transfer: the live
                    // pending (if any) belongs to a newer transfer
                    // the replay must not consume.
                    let already_closed = data
                        .ownership_transitions
                        .iter()
                        .any(|stint| stint.exit_sn >= *sn);
                    if already_closed {
                        debug!(
                            msg_type = "Confirm",
                            event_type = "Confirm",
                            subject_id = %subject_id,
                            sn = sn,
                            "Duplicate confirm ignored, pending unchanged"
                        );
                    } else if let Some((new_owner, new_owner_gov_version)) =
                        data.actual_new_owner_data.take()
                    {
                        let entry = data
                            .old_owners
                            .entry(data.actual_owner.clone())
                            .or_default();
                        entry.sn = *sn;
                        entry.interval_gov_version.insert(Interval {
                            lo: data.gov_version,
                            hi: *gov_version,
                        });

                        // The incoming transfer is the immediately preceding
                        // event: with a pending new owner the request layer
                        // rejects every Fact/Transfer/EOL, so no tracker
                        // event can interleave between Transfer and Confirm.
                        let from_sn =
                            next_from_sn(&data.ownership_transitions, |_| {});
                        data.ownership_transitions.push(OwnershipStint {
                            owner: data.actual_owner.clone(),
                            incoming_transfer_sn: sn.saturating_sub(1),
                            exit_sn: *sn,
                            outcome: OwnershipStintOutcome::Confirmed,
                            from_sn,
                            gov_lo: data.gov_version,
                            gov_hi: *gov_version,
                        });

                        data.actual_owner = new_owner;
                        data.gov_version = new_owner_gov_version;

                        debug!(
                            msg_type = "Confirm",
                            event_type = "Confirm",
                            subject_id = %subject_id,
                            sn = sn,
                            gov_version = gov_version,
                            "Transfer confirmed"
                        );
                    } else {
                        error!(
                            msg_type = "Confirm",
                            event_type = "Confirm",
                            subject_id = %subject_id,
                            sn = sn,
                            "No pending new owner to confirm"
                        );
                    };
                } else {
                    error!(
                        msg_type = "Confirm",
                        event_type = "Confirm",
                        subject_id = %subject_id,
                        sn = sn,
                        "Subject not found in register"
                    );
                };
            }
            WitnessesRegisterEvent::DeleteSubject { subject_id } => {
                inner.subjects.remove(subject_id);

                debug!(
                    msg_type = "DeleteSubject",
                    event_type = "DeleteSubject",
                    subject_id = %subject_id,
                    "Witness subject entry deleted from state"
                );
            }
            WitnessesRegisterEvent::Reject {
                subject_id,
                sn,
                gov_version,
            } => {
                if let Some(data) = inner.subjects.get_mut(subject_id) {
                    // Same replay rule as Confirm: serial numbers only
                    // grow live, so a stint already closed at or after
                    // this sn can only be a boot-recovery re-send.
                    // Skip it before touching the pending transfer.
                    // Clear the pending only when it matches the
                    // duplicated close: that is the replay's own
                    // transfer residue. A newer live pending has a
                    // different owner and must be kept (its own
                    // transfer still follows later in the replay).
                    let already_closed = data
                        .ownership_transitions
                        .iter()
                        .any(|stint| stint.exit_sn >= *sn);
                    if already_closed {
                        let is_residue = data
                            .actual_new_owner_data
                            .as_ref()
                            .is_some_and(|(pending_owner, _)| {
                                data.ownership_transitions.iter().any(|stint| {
                                    stint.exit_sn == *sn
                                        && stint.owner == *pending_owner
                                })
                            });
                        if is_residue {
                            data.actual_new_owner_data = None;
                        }
                        debug!(
                            msg_type = "Reject",
                            event_type = "Reject",
                            subject_id = %subject_id,
                            sn = sn,
                            "Duplicate reject ignored"
                        );
                    } else if let Some((new_owner, new_owner_gov_version)) =
                        data.actual_new_owner_data.take()
                    {
                        let entry = data
                            .old_owners
                            .entry(new_owner.clone())
                            .or_default();
                        entry.sn = *sn;
                        entry.interval_gov_version.insert(Interval {
                            lo: new_owner_gov_version,
                            hi: *gov_version,
                        });

                        // The rejected proposal still needs its own
                        // transfer to copy, so it is logged, marked as
                        // rejected: it must never serve as another
                        // owner's link. No tracker event can interleave
                        // between Transfer and Reject while a new owner
                        // is pending, so the rejected transfer is the
                        // immediately preceding SN.
                        let from_sn =
                            next_from_sn(&data.ownership_transitions, |_| {});
                        data.ownership_transitions.push(OwnershipStint {
                            owner: new_owner,
                            incoming_transfer_sn: sn.saturating_sub(1),
                            exit_sn: *sn,
                            outcome: OwnershipStintOutcome::Rejected,
                            from_sn,
                            gov_lo: new_owner_gov_version,
                            gov_hi: *gov_version,
                        });

                        debug!(
                            msg_type = "Reject",
                            event_type = "Reject",
                            subject_id = %subject_id,
                            sn = sn,
                            gov_version = gov_version,
                            "Transfer rejected"
                        );
                    } else {
                        error!(
                            msg_type = "Reject",
                            event_type = "Reject",
                            subject_id = %subject_id,
                            sn = sn,
                            "No pending new owner to reject"
                        );
                    };
                } else {
                    error!(
                        msg_type = "Reject",
                        event_type = "Reject",
                        subject_id = %subject_id,
                        sn = sn,
                        "Subject not found in register"
                    );
                };
            }
            #[cfg(feature = "test")]
            WitnessesRegisterEvent::UpdateTrackerVisibilityBatch {
                subject_id,
                spans,
            } => {
                if let Some(data) = inner.subjects.get_mut(subject_id) {
                    for (sn, mode, stored_visibility, event_visibility) in spans
                    {
                        data.visibility_state.set_mode(*mode);
                        data.visibility_state.record_event(
                            *sn,
                            stored_visibility.clone(),
                            event_visibility.clone(),
                        );
                    }
                } else {
                    error!(
                        msg_type = "UpdateTrackerVisibilityBatch",
                        event_type = "UpdateTrackerVisibilityBatch",
                        subject_id = %subject_id,
                        "Tracker visibility batch ignored because subject was not found"
                    );
                }
            }
        };

        Ok(state)
    }

    fn state(&self) -> Arc<Self::State> {
        Arc::new(self.clone())
    }

    fn set_state(&mut self, state: Arc<Self::State>) {
        *self = (*state).clone();
    }
}

impl Storable for WitnessesRegister {}

#[cfg(test)]
mod ownership_tests {
    use super::*;
    use ave_common::identity::DSAlgorithm;

    fn owner(byte: u8) -> PublicKey {
        PublicKey::new(DSAlgorithm::Ed25519, vec![byte; 32]).expect("test key")
    }

    fn stint(
        exit_sn: u64,
        outcome: OwnershipStintOutcome,
        from_sn: u64,
    ) -> OwnershipStint {
        OwnershipStint {
            owner: owner(1),
            incoming_transfer_sn: exit_sn.saturating_sub(1),
            exit_sn,
            outcome,
            from_sn,
            gov_lo: 0,
            gov_hi: exit_sn,
        }
    }

    #[test]
    fn next_from_sn_inspects_one_stint_per_close() {
        let confirmed = stint(4, OwnershipStintOutcome::Confirmed, 0);
        let rejects: Vec<OwnershipStint> = (5..=9)
            .map(|sn| stint(sn, OwnershipStintOutcome::Rejected, 5))
            .collect();
        let mut log = vec![confirmed.clone()];
        log.extend(rejects.iter().cloned());
        let mut per_close = Vec::new();
        for _ in 0..5 {
            let mut visits = 0u64;
            let from = next_from_sn(&log, |_| visits += 1);
            assert_eq!(from, 5);
            per_close.push(visits);
            log.push(stint(
                log.len() as u64 + 4,
                OwnershipStintOutcome::Rejected,
                from,
            ));
        }
        assert!(
            per_close.iter().all(|visits| *visits == 1),
            "every close must inspect exactly one stint, got {per_close:?}"
        );
        assert_eq!(
            per_close.iter().sum::<u64>(),
            5,
            "five closes must total five inspections, not triangular"
        );
    }
}
