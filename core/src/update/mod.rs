use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use ave_actors::{
    Actor, ActorContext, ActorError, ActorPath, Handler, Message,
    NotPersistentActor, TimerKey,
};

use async_trait::async_trait;
use ave_common::identity::{DigestIdentifier, PublicKey};
use ave_network::ComunicateInfo;
use serde::{Deserialize, Serialize};
use tracing::{Span, debug, error, info_span, warn};
use updater::{Updater, UpdaterMessage};

use crate::{
    NetworkMessage,
    distribution::worker::{DistriWorker, DistriWorkerMessage},
    governance::{
        Governance, GovernanceMessage,
        witnesses_register::{TrackerDeliveryMode, TrackerDeliveryRange},
    },
    helpers::network::{ActorMessage, delivery_of, service::NetworkSender},
    model::common::{
        crash_system, get_verified_transfer_sn, get_verified_transfer_sn_firm,
        node::get_subject_data, subject::get_local_subject_sn,
    },
    node::SubjectData,
    request::manager::{RequestManager, RequestManagerMessage},
};

pub mod updater;

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub enum UpdateSubjectKind {
    Governance,
    Tracker,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct UpdateWitnessOffer {
    pub kind: UpdateSubjectKind,
    pub sn: u64,
    pub clear_sn: Option<u64>,
    pub ranges: Vec<TrackerDeliveryRange>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdateStartMode {
    Sweep,
    Empty,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum UpdateType {
    Auth,
    Request {
        subject_id: DigestIdentifier,
        id: DigestIdentifier,
    },
}

pub struct UpdateNew {
    pub subject_id: DigestIdentifier,
    pub witnesses: HashSet<PublicKey>,
    pub update_type: UpdateType,
    pub network: Arc<NetworkSender>,
    pub our_sn: Option<u64>,
    pub subject_kind_hint: Option<UpdateSubjectKind>,
    pub round_retry_interval_secs: u64,
    pub max_round_retries: usize,
    pub witness_retry_count: usize,
    pub witness_retry_interval_secs: u64,
}

#[derive(Clone, Debug)]
pub struct Update {
    subject_id: DigestIdentifier,
    witnesses: HashSet<PublicKey>,
    all_witnesses: HashSet<PublicKey>,
    offers: HashMap<PublicKey, UpdateWitnessOffer>,
    our_sn: Option<u64>,
    update_type: UpdateType,
    network: Arc<NetworkSender>,
    retry_round: u64,
    retry_token: u64,
    retry_attempt: usize,
    pending_retry: Option<TimerKey>,
    subject_kind_hint: Option<UpdateSubjectKind>,
    round_retry_interval_secs: u64,
    max_round_retries: usize,
    witness_retry_count: usize,
    witness_retry_interval_secs: u64,
    pending_target_sn: Option<u64>,
}

impl Update {
    pub fn new(data: UpdateNew) -> Self {
        Self {
            network: data.network,
            subject_id: data.subject_id,
            witnesses: data.witnesses.clone(),
            all_witnesses: data.witnesses,
            update_type: data.update_type,
            our_sn: data.our_sn,
            offers: HashMap::new(),
            retry_round: 0,
            retry_token: 0,
            retry_attempt: 0,
            pending_retry: None,
            subject_kind_hint: data.subject_kind_hint,
            round_retry_interval_secs: data.round_retry_interval_secs,
            max_round_retries: data.max_round_retries,
            witness_retry_count: data.witness_retry_count,
            witness_retry_interval_secs: data.witness_retry_interval_secs,
            pending_target_sn: None,
        }
    }

    const fn should_retry_auth_rounds(&self) -> bool {
        matches!(self.update_type, UpdateType::Auth)
    }

    fn has_progress(&self, sn: u64) -> bool {
        self.our_sn.is_none_or(|our_sn| sn > our_sn)
    }

    fn next_needed_sn(&self) -> u64 {
        self.our_sn.map_or(0, |sn| sn.saturating_add(1))
    }

    fn next_tracker_range<'a>(
        &self,
        ranges: &'a [TrackerDeliveryRange],
    ) -> Option<&'a TrackerDeliveryRange> {
        let next_sn = self.next_needed_sn();
        ranges
            .iter()
            .find(|range| range.from_sn <= next_sn && next_sn <= range.to_sn)
    }

    const fn tracker_range_rank(mode: &TrackerDeliveryMode) -> u8 {
        match mode {
            TrackerDeliveryMode::Clear => 1,
            TrackerDeliveryMode::Opaque => 0,
        }
    }

    fn insert_offer(
        &mut self,
        sender: PublicKey,
        offer: Option<UpdateWitnessOffer>,
    ) {
        if let Some(offer) = offer
            && self.has_progress(offer.sn)
        {
            self.offers.insert(sender, offer);
        }
    }

    fn select_tracker_offer(
        &self,
    ) -> Option<(PublicKey, UpdateWitnessOffer, u64)> {
        self.offers
            .iter()
            .filter(|(_, offer)| offer.kind == UpdateSubjectKind::Tracker)
            .filter_map(|(sender, offer)| {
                if !self.has_progress(offer.sn) {
                    return None;
                }

                let range = self.next_tracker_range(&offer.ranges)?;
                let target_sn = range.to_sn.min(offer.sn);
                Some((
                    sender.clone(),
                    offer.clone(),
                    target_sn,
                    (
                        Self::tracker_range_rank(&range.mode),
                        target_sn,
                        offer.sn,
                    ),
                ))
            })
            .max_by_key(|(.., rank)| *rank)
            .map(|(sender, offer, target_sn, _)| (sender, offer, target_sn))
    }

    fn select_governance_offer(
        &self,
    ) -> Option<(PublicKey, UpdateWitnessOffer, u64)> {
        self.offers
            .iter()
            .filter(|(_, offer)| offer.kind == UpdateSubjectKind::Governance)
            .filter(|(_, offer)| self.has_progress(offer.sn))
            .max_by_key(|(_, offer)| offer.sn)
            .map(|(sender, offer)| (sender.clone(), offer.clone(), offer.sn))
    }

    fn select_next_request(
        &self,
    ) -> Option<(PublicKey, UpdateWitnessOffer, u64)> {
        self.select_tracker_offer()
            .or_else(|| self.select_governance_offer())
    }

    fn check_witness(&mut self, witness: PublicKey) -> bool {
        self.witnesses.remove(&witness)
    }

    fn reset_round(&mut self) {
        self.witnesses = self.all_witnesses.clone();
        self.offers.clear();
        self.pending_target_sn = None;
    }

    #[cfg(feature = "test")]
    fn note_pending_target(&self, ctx: &ActorContext<Self>) {
        if let Some(faults) = ctx
            .system()
            .get_helper::<crate::helpers::network::test_faults::SharedFaultRegistry>(
                "test_faults",
            )
            && let Ok(mut faults) = faults.lock()
        {
            faults.note_update_pending_target(
                self.subject_id.to_string(),
                self.pending_target_sn,
            );
        }
    }

    async fn stop_active_updaters(
        &self,
        ctx: &ActorContext<Self>,
    ) -> Result<(), ActorError> {
        let children = ctx.system().children(ctx.path());
        for child_path in children {
            let Ok(child) =
                ctx.system().get_actor::<Updater>(&child_path).await
            else {
                continue;
            };

            if let Err(e) = child.ask_stop().await {
                warn!(
                    subject_id = %self.subject_id,
                    child = %child_path,
                    error = %e,
                    "Failed to stop stale updater child before starting next round"
                );
            }
        }

        Ok(())
    }

    async fn already_verified_transfer_sn(
        &self,
        ctx: &mut ActorContext<Self>,
        peer: &PublicKey,
    ) -> Option<u64> {
        let data = get_subject_data(ctx, &self.subject_id)
            .await
            .ok()
            .flatten()?;
        let governance_id = match data {
            SubjectData::Tracker { governance_id, .. } => governance_id,
            SubjectData::Governance { .. } => self.subject_id.clone(),
        };
        // Only reuse a verification attributed to this exact peer: the
        // receiver drops any transfer proof from another sender, so
        // advertising it would make the sender omit the transfer event
        // the receiver still needs (same filter as request_ledger_from_sender).
        get_verified_transfer_sn_firm(ctx, &governance_id, &self.subject_id)
            .await
            .ok()
            .flatten()
            .filter(|(_, verified_sender)| verified_sender == peer)
            .map(|(sn, _)| sn)
    }

    async fn request_distribution(
        &self,
        ctx: &ActorContext<Self>,
        witness: PublicKey,
        target_sn: Option<u64>,
        already_verified_transfer_sn: Option<u64>,
    ) -> Result<(), ActorError> {
        let info = ComunicateInfo {
            receiver: witness,
            request_id: String::default(),
            // A Request copy never supervises: generation zero marks
            // an unsupervised copy whose fallback runs directly at
            // the worker. An Auth sweep propagates its own round so
            // the completion can only stop this round, never a
            // restarted one.
            version: match &self.update_type {
                UpdateType::Request { .. } => 0,
                UpdateType::Auth => self.retry_round,
            },
            receiver_actor: format!(
                "/user/node/distributor_{}",
                self.subject_id
            ),
        };

        // Scope the copy to our own governance: the receiver
        // rejects any Create outside it before writing.
        let expected_governance_id = match get_subject_data(
            ctx,
            &self.subject_id,
        )
        .await
        .ok()
        .flatten()
        {
            Some(SubjectData::Tracker { governance_id, .. }) => {
                Some(governance_id)
            }
            Some(SubjectData::Governance { .. }) => {
                Some(self.subject_id.clone())
            }
            None => None,
        };

        let message = ActorMessage::DistributionLedgerReq {
            actual_sn: self.our_sn,
            target_sn,
            subject_id: self.subject_id.clone(),
            already_verified_transfer_sn,
            expected_governance_id,
        };
        self.network
            .send_command(ave_network::CommandHelper::SendMessage {
                delivery: delivery_of(&message),
                message: NetworkMessage::new(info, message),
            })
            .await
    }

    async fn create_updates(
        &mut self,
        ctx: &mut ActorContext<Self>,
    ) -> Result<UpdateStartMode, ActorError> {
        self.stop_active_updaters(ctx).await?;

        for witness in self.witnesses.clone() {
            let updater = Updater::new(
                witness.clone(),
                self.retry_round,
                self.network.clone(),
                self.witness_retry_count,
                self.witness_retry_interval_secs,
            );
            let child_name = format!("{}_{}", witness, self.retry_round);
            let child = ctx.create_child(&child_name, updater).await?;
            let message = UpdaterMessage::NetworkLastSn {
                subject_id: self.subject_id.clone(),
                actual_sn: self.our_sn,
            };

            if let Err(e) = child.tell(message).await {
                warn!(
                    subject_id = %self.subject_id,
                    witness = %witness,
                    error = %e,
                    "Updater child rejected round start message, skipping this witness in current round"
                );
                self.witnesses.remove(&witness);
                continue;
            }
        }
        if self.witnesses.is_empty() {
            Ok(UpdateStartMode::Empty)
        } else {
            Ok(UpdateStartMode::Sweep)
        }
    }

    /// Stops on an empty updater set: a request-driven update still
    /// wakes its manager, or the request hangs in reboot forever.
    async fn stop_empty(&self, ctx: &ActorContext<Self>) {
        if let UpdateType::Request { id, subject_id } = &self.update_type {
            let request_path =
                ActorPath::from(format!("/user/request/{}", subject_id));
            match ctx
                .system()
                .get_actor::<RequestManager>(&request_path)
                .await
            {
                Ok(request_actor) => {
                    if let Err(e) = request_actor
                        .tell(RequestManagerMessage::FinishReboot {
                            request_id: id.clone(),
                        })
                        .await
                    {
                        warn!(
                            subject_id = %self.subject_id,
                            error = %e,
                            "Failed to wake request manager on empty update"
                        );
                    }
                }
                Err(e) => {
                    warn!(
                        subject_id = %self.subject_id,
                        error = %e,
                        "Request manager gone on empty update"
                    );
                }
            }
        }
        ctx.stop(None).await;
    }

    fn schedule_retry(
        &mut self,
        ctx: &ActorContext<Self>,
        expected_target_sn: u64,
        attempt: usize,
    ) -> Result<(), ActorError> {
        if let Some(key) = self.pending_retry.take() {
            ctx.cancel_timer(key);
        }
        let round = self.retry_round;
        let token = self.retry_token.saturating_add(1);
        self.retry_token = token;
        let retry_interval_secs = self.round_retry_interval_secs.max(1);
        let key = ctx.schedule_once(
            std::time::Duration::from_secs(retry_interval_secs),
            UpdateMessage::RetryRound {
                expected_target_sn,
                round,
                attempt,
                token,
            },
        )?;
        self.pending_retry = Some(key);
        Ok(())
    }

    async fn trigger_deferred_if_governance(&self, ctx: &ActorContext<Self>) {
        if self.subject_kind_hint != Some(UpdateSubjectKind::Governance) {
            return;
        }
        let path = ActorPath::from(format!(
            "/user/node/subject_manager/{}",
            self.subject_id
        ));
        let Ok(governance) = ctx.system().get_actor::<Governance>(&path).await
        else {
            debug!(
                msg_type = "DistributionDone",
                subject_id = %self.subject_id,
                "Governance actor not found for deferred acquisition"
            );
            return;
        };
        if let Err(e) = governance
            .tell(GovernanceMessage::RunDeferredAcquisition)
            .await
        {
            warn!(
                msg_type = "DistributionDone",
                subject_id = %self.subject_id,
                error = %e,
                "Failed to trigger deferred acquisition on certified tip"
            );
        }
    }

    /// Test-only exhausted-round barrier hit: an `Auth` round that
    /// reached its retry budget with the target still ahead parks
    /// here, so a test can interleave the final response before the
    /// stop drains it. Production never arms it.
    #[cfg(feature = "test")]
    fn update_retry_exhausted_paused(ctx: &ActorContext<Self>) -> bool {
        use crate::helpers::network::test_faults::SharedFaultRegistry;
        ctx.system()
            .get_helper::<SharedFaultRegistry>("test_faults")
            .and_then(|registry| {
                registry
                    .lock()
                    .ok()
                    .map(|faults| faults.update_retry_exhausted_paused())
            })
            .unwrap_or(false)
    }

    /// Test-only record of an exhausted-round barrier hit: proves
    /// the parked round really reached its retry budget instead of
    /// passing vacuously on an early stop.
    #[cfg(feature = "test")]
    fn note_update_retry_exhausted_hold(ctx: &ActorContext<Self>) {
        use crate::helpers::network::test_faults::SharedFaultRegistry;
        if let Some(registry) = ctx
            .system()
            .get_helper::<SharedFaultRegistry>("test_faults")
            && let Ok(mut faults) = registry.lock()
        {
            faults.note_update_retry_exhausted_hold();
        }
    }
}

#[derive(Debug, Clone)]
pub enum UpdateMessage {
    Run {
        witnesses: HashSet<PublicKey>,
        our_sn: Option<u64>,
        subject_kind_hint: Option<UpdateSubjectKind>,
    },
    RetryRound {
        expected_target_sn: u64,
        round: u64,
        attempt: usize,
        token: u64,
    },
    Response {
        sender: PublicKey,
        offer: Option<UpdateWitnessOffer>,
        round: u64,
    },
    DistributionDone {
        sn: u64,
        round: u64,
    },
}

impl Message for UpdateMessage {
    fn is_critical(&self) -> bool {
        // A completion accepted before the stop must still certify
        // the supervised SN: dropping it here would skip the single
        // deferred acquisition it triggers.
        matches!(self, Self::DistributionDone { .. })
    }
}

#[async_trait]
impl Actor for Update {
    type Event = ();
    type Message = UpdateMessage;
    type Response = ();
    type SinkEvent = ();
    type ChildError = ActorError;
    type ChildFault = ActorError;

    fn get_span(id: &str, parent_span: Option<Span>) -> tracing::Span {
        parent_span.map_or_else(
            || info_span!("Update", id),
            |parent_span| info_span!(parent: parent_span, "Update", id),
        )
    }
}

impl NotPersistentActor for Update {}

#[async_trait]
impl Handler<Self> for Update {
    async fn handle_message(
        &mut self,
        _: ActorPath,
        msg: UpdateMessage,
        ctx: &mut ActorContext<Self>,
    ) -> Result<(), ActorError> {
        match msg {
            UpdateMessage::Run {
                witnesses,
                our_sn,
                subject_kind_hint,
            } => {
                self.retry_attempt = 0;
                // A restart must not inherit the previous round's
                // timer: drop it and invalidate its token, or a stale
                // retry could stop a sweep that just started.
                if let Some(key) = self.pending_retry.take() {
                    ctx.cancel_timer(key);
                }
                self.retry_token = self.retry_token.saturating_add(1);
                // Every run opens a new generation, restarts included:
                // child names, offer rounds, copy versions and
                // completions all move together, so a retained answer
                // from the previous sweep never passes the new
                // filters. Dead records from previous incarnations are
                // cleared so a reused generation number cannot collide;
                // their late batches become unknown and stay fail-closed.
                for path in [
                    ActorPath::from("/user/node/distributor".to_owned()),
                    ActorPath::from(format!(
                        "/user/node/distributor_{}",
                        self.subject_id
                    )),
                ] {
                    if let Ok(worker) =
                        ctx.system().get_actor::<DistriWorker>(&path).await
                    {
                        if let Err(e) = worker
                            .tell(
                                DistriWorkerMessage::ClearDeadSupervisedRounds {
                                    subject_id: self.subject_id.clone(),
                                },
                            )
                            .await
                        {
                            debug!(
                                msg_type = "Run",
                                subject_id = %self.subject_id,
                                error = %e,
                                "Clear of dead rounds found no worker"
                            );
                        }
                    }
                }
                self.retry_round = self.retry_round.saturating_add(1);
                self.all_witnesses = witnesses;
                self.our_sn = our_sn;
                self.subject_kind_hint = subject_kind_hint;
                self.reset_round();
                let start_mode = match self.create_updates(ctx).await {
                    Ok(start_mode) => start_mode,
                    Err(e) => {
                        error!(
                            msg_type = "Run",
                            error = %e,
                            "Failed to create updates"
                        );
                        return Err(crash_system(ctx, e).await);
                    }
                };

                match start_mode {
                    UpdateStartMode::Empty => {
                        self.stop_empty(ctx).await;
                        return Ok(());
                    }
                    UpdateStartMode::Sweep => {}
                }

                debug!(
                    msg_type = "Run",
                    witnesses_count = self.witnesses.len(),
                    "Updates created successfully"
                );
            }
            UpdateMessage::RetryRound {
                expected_target_sn,
                round,
                attempt,
                token,
            } => {
                if round != self.retry_round || token != self.retry_token {
                    return Ok(());
                }

                let current_sn =
                    get_local_subject_sn(ctx, &self.subject_id).await?;
                if current_sn.is_some_and(|sn| sn >= expected_target_sn) {
                    debug!(
                        msg_type = "RetryRound",
                        subject_id = %self.subject_id,
                        current_sn = ?current_sn,
                        expected_target_sn = expected_target_sn,
                        "Update target already reached before retry round restart"
                    );
                    self.trigger_deferred_if_governance(ctx).await;
                    ctx.stop(None).await;
                    return Ok(());
                }

                if attempt >= self.max_round_retries {
                    #[cfg(feature = "test")]
                    {
                        // Test-only barrier: park the exhausted round
                        // after its target check read, so a test can
                        // interleave the final response before the stop
                        // drains it. Production never arms it.
                        if Self::update_retry_exhausted_paused(ctx) {
                            Self::note_update_retry_exhausted_hold(ctx);
                            while Self::update_retry_exhausted_paused(ctx) {
                                tokio::time::sleep(
                                    std::time::Duration::from_millis(100),
                                )
                                .await;
                            }
                        }
                    }
                    if let Some(metrics) = crate::metrics::try_core_metrics() {
                        metrics.observe_update_retries_exceeded();
                    }
                    warn!(
                        msg_type = "RetryRound",
                        subject_id = %self.subject_id,
                        current_sn = ?current_sn,
                        expected_target_sn = expected_target_sn,
                        attempt = attempt,
                        "Update retry round exhausted before reaching target"
                    );
                    // The round dies uncertified: record every
                    // generation that can still answer late, so none
                    // is mistaken for an unsupervised copy. The window
                    // covers the last eight generations; older ones are
                    // fail-closed as unknown. Both workers can process
                    // a late batch, so both must confirm the record
                    // before the supervisor stops.
                    let target =
                        self.pending_target_sn.unwrap_or(expected_target_sn);
                    let first = self.retry_round.saturating_sub(7).max(1);
                    let global_path =
                        ActorPath::from("/user/node/distributor".to_owned());
                    let per_path = ActorPath::from(format!(
                        "/user/node/distributor_{}",
                        self.subject_id
                    ));
                    match ctx
                        .system()
                        .get_actor::<DistriWorker>(&global_path)
                        .await
                    {
                        Ok(worker) => {
                            for generation in first..=self.retry_round {
                                if let Err(e) = worker
                                    .ask(
                                        DistriWorkerMessage::NoteDeadSupervisedRound {
                                            subject_id: self.subject_id.clone(),
                                            generation,
                                            target_sn: target,
                                        },
                                    )
                                    .await
                                {
                                    error!(
                                        msg_type = "RetryRound",
                                        subject_id = %self.subject_id,
                                        generation = generation,
                                        error = %e,
                                        "Failed to record dead supervised round"
                                    );
                                    return Err(crash_system(ctx, e).await);
                                }
                            }
                        }
                        Err(e) => {
                            error!(
                                msg_type = "RetryRound",
                                subject_id = %self.subject_id,
                                error = %e,
                                "Global distributor missing for dead-round record"
                            );
                            return Err(crash_system(ctx, e).await);
                        }
                    }
                    match ctx
                        .system()
                        .get_actor::<DistriWorker>(&per_path)
                        .await
                    {
                        Ok(worker) => {
                            for generation in first..=self.retry_round {
                                if let Err(e) = worker
                                    .ask(
                                        DistriWorkerMessage::NoteDeadSupervisedRound {
                                            subject_id: self.subject_id.clone(),
                                            generation,
                                            target_sn: target,
                                        },
                                    )
                                    .await
                                {
                                    warn!(
                                        msg_type = "RetryRound",
                                        subject_id = %self.subject_id,
                                        generation = generation,
                                        error = %e,
                                        "Per-subject dead-round record failed"
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            warn!(
                                msg_type = "RetryRound",
                                subject_id = %self.subject_id,
                                error = %e,
                                "Per-subject distributor missing for dead-round record"
                            );
                        }
                    }
                    ctx.stop(None).await;
                    return Ok(());
                }

                self.our_sn = current_sn;
                self.retry_round = self.retry_round.saturating_add(1);
                self.retry_attempt = attempt.saturating_add(1);
                self.reset_round();

                let start_mode = match self.create_updates(ctx).await {
                    Ok(start_mode) => start_mode,
                    Err(e) => {
                        error!(
                            msg_type = "RetryRound",
                            subject_id = %self.subject_id,
                            current_sn = ?current_sn,
                            expected_target_sn = expected_target_sn,
                            error = %e,
                            "Failed to restart update round"
                        );
                        return Err(crash_system(ctx, e).await);
                    }
                };

                match start_mode {
                    UpdateStartMode::Empty => {
                        self.stop_empty(ctx).await;
                        return Ok(());
                    }
                    UpdateStartMode::Sweep => {}
                }
            }
            UpdateMessage::Response {
                sender,
                offer,
                round,
            } => {
                if round != self.retry_round {
                    return Ok(());
                }

                if self.check_witness(sender.clone()) {
                    self.insert_offer(sender, offer);

                    if self.witnesses.is_empty() {
                        let selected_request = self.select_next_request();
                        let mut keep_running = false;

                        if let Some((better_node, offer, target_sn)) =
                            selected_request.clone()
                        {
                            // A first copy has no local metadata from
                            // which to infer the subject kind. The selected
                            // offer is the first authoritative kind and
                            // governs completion and deferred acquisition.
                            let selected_kind = offer.kind;
                            self.subject_kind_hint = Some(selected_kind);
                            // Only offers covering our next sn count:
                            // a stale witness must not inflate the
                            // target beyond the selected peer's reach.
                            // Tracker offers need a range covering the
                            // next sn; governance offers only need to be
                            // ahead of us. Offers of another kind cannot
                            // move this subject's target.
                            let mut expected_target_sn = target_sn;
                            for candidate in self.offers.values() {
                                if candidate.kind != selected_kind {
                                    continue;
                                }
                                let covered = match candidate.kind {
                                    UpdateSubjectKind::Tracker => self
                                        .next_tracker_range(&candidate.ranges)
                                        .is_some(),
                                    UpdateSubjectKind::Governance => {
                                        self.has_progress(candidate.sn)
                                    }
                                };
                                if covered {
                                    expected_target_sn =
                                        expected_target_sn.max(candidate.sn);
                                }
                            }

                            let verified_sn = self
                                .already_verified_transfer_sn(ctx, &better_node)
                                .await;
                            // A verified transfer is a floor even when
                            // offers are stale: completing below it would
                            // accept a premature `is_all` as done.
                            if let Some(data) =
                                get_subject_data(ctx, &self.subject_id)
                                    .await
                                    .ok()
                                    .flatten()
                            {
                                let gov_id = match &data {
                                    SubjectData::Tracker {
                                        governance_id,
                                        ..
                                    } => Some(governance_id.clone()),
                                    SubjectData::Governance { .. } => {
                                        Some(self.subject_id.clone())
                                    }
                                };
                                if let Some(gov_id) = gov_id
                                    && let Ok(Some((sn, _))) =
                                        get_verified_transfer_sn(
                                            ctx,
                                            &gov_id,
                                            &self.subject_id,
                                        )
                                        .await
                                {
                                    expected_target_sn =
                                        expected_target_sn.max(sn);
                                }
                            }
                            if let Err(e) = self
                                .request_distribution(
                                    ctx,
                                    better_node.clone(),
                                    Some(target_sn),
                                    verified_sn,
                                )
                                .await
                            {
                                error!(
                                    msg_type = "Response",
                                    error = %e,
                                    node = %better_node,
                                    "Failed to send request to network"
                                );
                                return Err(crash_system(ctx, e).await);
                            } else {
                                debug!(
                                    msg_type = "Response",
                                    node = %better_node,
                                    subject_id = %self.subject_id,
                                    offer_kind = ?offer.kind,
                                    offer_sn = offer.sn,
                                    offer_clear_sn = ?offer.clear_sn,
                                    target_sn = target_sn,
                                    "Request sent to better node"
                                );
                            }

                            if self.should_retry_auth_rounds() {
                                keep_running = true;
                                self.pending_target_sn =
                                    Some(expected_target_sn);
                                #[cfg(feature = "test")]
                                self.note_pending_target(ctx);
                                // A running actor without its retry timer
                                // waits for a round that never comes: timer
                                // scheduling is local infrastructure, fail
                                // loud instead of leaking the actor.
                                if let Err(e) = self.schedule_retry(
                                    ctx,
                                    expected_target_sn,
                                    self.retry_attempt,
                                ) {
                                    error!(
                                        msg_type = "ScheduleRetry",
                                        subject_id = %self.subject_id,
                                        error = %e,
                                        "Failed to schedule update retry"
                                    );
                                    return Err(crash_system(ctx, e).await);
                                }
                            }
                        }

                        // No selectable offer left: without a retry the
                        // actor stops and the round never repeats. Keep
                        // a supervised round with the last known target
                        // (or the next sn we need) as its floor.
                        if selected_request.is_none()
                            && self.should_retry_auth_rounds()
                        {
                            let floor = self
                                .pending_target_sn
                                .max(Some(self.next_needed_sn()))
                                .unwrap_or(0);
                            if let Err(e) = self.schedule_retry(
                                ctx,
                                floor,
                                self.retry_attempt,
                            ) {
                                error!(
                                    msg_type = "ScheduleRetry",
                                    subject_id = %self.subject_id,
                                    error = %e,
                                    "Failed to schedule update retry"
                                );
                                return Err(crash_system(ctx, e).await);
                            }
                            keep_running = true;
                            self.pending_target_sn = Some(floor);
                            #[cfg(feature = "test")]
                            self.note_pending_target(ctx);
                        }

                        if let UpdateType::Request { id, subject_id } =
                            &self.update_type
                        {
                            let request_path = ActorPath::from(format!(
                                "/user/request/{}",
                                subject_id
                            ));
                            match ctx
                                .system()
                                .get_actor::<RequestManager>(&request_path)
                                .await
                            {
                                Ok(request_actor) => {
                                    let request = if self.offers.is_empty()
                                        && !keep_running
                                    {
                                        RequestManagerMessage::FinishReboot {
                                            request_id: id.clone(),
                                        }
                                    } else {
                                        RequestManagerMessage::RebootWait {
                                            request_id: id.clone(),
                                            governance_id: self
                                                .subject_id
                                                .clone(),
                                        }
                                    };

                                    if let Err(e) =
                                        request_actor.tell(request).await
                                    {
                                        error!(
                                            msg_type = "Response",
                                            error = %e,
                                            subject_id = %self.subject_id,
                                            "Failed to send response to request actor"
                                        );
                                        return Err(crash_system(ctx, e).await);
                                    }
                                }
                                Err(e) => {
                                    error!(
                                        msg_type = "Response",
                                        error = %e,
                                        path = %request_path,
                                        subject_id = %self.subject_id,
                                        "Request actor not found"
                                    );
                                    return Err(crash_system(ctx, e).await);
                                }
                            };
                        };

                        debug!(
                            msg_type = "Response",
                            subject_id = %self.subject_id,
                            has_better = selected_request.is_some(),
                            "All witnesses responded, update complete"
                        );

                        if !self.should_retry_auth_rounds() || !keep_running {
                            ctx.stop(None).await;
                        }
                    }
                } else {
                    warn!(
                        msg_type = "Response",
                        subject_id = %self.subject_id,
                        sender = %sender,
                        has_offer = self.offers.contains_key(&sender),
                        "Ignoring response from unexpected or already-processed witness"
                    );
                }
            }
            UpdateMessage::DistributionDone { sn, round } => {
                // A completion from another generation must not blindly
                // close this round — but it must not lose a reached
                // target either. The round may have exhausted its
                // retries just before the batch landed: re-read the
                // persisted tip and certify now if the objective is
                // already fulfilled, exactly once, instead of
                // abandoning the acquisition. A mailbox delivery that
                // arrives after the stop drains the same way.
                if round != self.retry_round {
                    let current_sn = match get_local_subject_sn(
                        ctx,
                        &self.subject_id,
                    )
                    .await
                    {
                        Ok(current_sn) => current_sn,
                        Err(e) => {
                            error!(
                                msg_type = "DistributionDone",
                                subject_id = %self.subject_id,
                                error = %e,
                                "Stale completion cannot read local tip"
                            );
                            #[cfg(any(test, feature = "test"))]
                            if let Some(faults) = ctx.system().get_helper::<
                                crate::helpers::network::test_faults::SharedFaultRegistry,
                            >(
                                "test_faults",
                            ) && let Ok(mut faults) = faults.lock()
                            {
                                faults.note_stale_read_error(
                                    self.subject_id.to_string(),
                                );
                            }
                            return Err(e);
                        }
                    };
                    if self
                        .pending_target_sn
                        .is_some_and(|t| current_sn.is_some_and(|s| s >= t))
                    {
                        if let Some(key) = self.pending_retry.take() {
                            ctx.cancel_timer(key);
                        }
                        self.pending_target_sn = None;
                        #[cfg(feature = "test")]
                        self.note_pending_target(ctx);
                        self.trigger_deferred_if_governance(ctx).await;
                        ctx.stop(None).await;
                    }
                    return Ok(());
                }
                // Fast stop on proven completion: the distributor
                // reached the supervised target, so the retry timer
                // is moot. Anything below the target is a partial
                // round the timer still supervises. Same stop as the
                // timer path, just without waiting for it.
                if !self.pending_target_sn.is_some_and(|t| sn >= t) {
                    return Ok(());
                }
                if let Some(key) = self.pending_retry.take() {
                    ctx.cancel_timer(key);
                }
                self.pending_target_sn = None;
                #[cfg(feature = "test")]
                self.note_pending_target(ctx);
                self.trigger_deferred_if_governance(ctx).await;
                ctx.stop(None).await;
            }
        };

        Ok(())
    }
}
