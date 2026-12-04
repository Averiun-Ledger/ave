//! Test-only fault injection and network control (feature `test`).
//!
//! Deterministic hooks for the e2e suites: rules installed from the test
//! match on message kind, direction and peer, and act on the traffic at
//! the node's single network chokepoint (the intermediary). Held
//! messages are delivered only when the test releases them, so the test
//! drives the exact interleaving — no sleeps, no log tracing. The whole
//! module is compiled out of production builds.

use super::{ActorMessage, NetworkMessage, delivery_of};
use crate::compilation::artifact::{ArtifactData, ArtifactFetchResult};
use crate::governance::witnesses_register::TrackerDeliveryRange;
use ave_common::identity::{DigestIdentifier, PublicKey};
use ave_network::CommandHelper as Command;
use bytes::Bytes;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Direction of the traffic a rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultDirection {
    /// Messages this node sends.
    Outbound,
    /// Messages this node receives.
    Inbound,
}

/// The network message a rule matches: one unit per `ActorMessage`
/// variant, so adding a protocol variant forces a decision here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultMessage {
    ValidationReq,
    ValidationRes,
    EvaluationReq,
    EvaluationRes,
    ApprovalReq,
    ApprovalHashPing,
    ApprovalRes,
    ApprovalVoteReport,
    ApprovalStatusReq,
    ApprovalStatusRes,
    ApprovalCollectReq,
    ApprovalCollectAck,
    DistributionLastEventReq,
    DistributionLastEventRes,
    DistributionLedgerReq,
    DistributionLedgerRes,
    DistributionLedgerFrag,
    DistributionGetLastSn,
    UpdateNoOffer,
    UpdateOffer,
    GovernanceVersionReq,
    GovernanceVersionRes,
    TrackerSyncReq,
    TrackerSyncRes,
    CompilationReq,
    CompilationRes,
    ArtifactProbeReq,
    ArtifactProbeRes,
    ArtifactReq,
    ArtifactRes,
}

pub(crate) fn classify(message: &ActorMessage) -> FaultMessage {
    match message {
        ActorMessage::ValidationReq { .. } => FaultMessage::ValidationReq,
        ActorMessage::ValidationRes { .. } => FaultMessage::ValidationRes,
        ActorMessage::EvaluationReq { .. } => FaultMessage::EvaluationReq,
        ActorMessage::EvaluationRes { .. } => FaultMessage::EvaluationRes,
        ActorMessage::ApprovalReq { .. } => FaultMessage::ApprovalReq,
        ActorMessage::ApprovalHashPing { .. } => FaultMessage::ApprovalHashPing,
        ActorMessage::ApprovalRes { .. } => FaultMessage::ApprovalRes,
        ActorMessage::ApprovalVoteReport { .. } => {
            FaultMessage::ApprovalVoteReport
        }
        ActorMessage::ApprovalStatusReq { .. } => {
            FaultMessage::ApprovalStatusReq
        }
        ActorMessage::ApprovalStatusRes { .. } => {
            FaultMessage::ApprovalStatusRes
        }
        ActorMessage::ApprovalCollectReq { .. } => {
            FaultMessage::ApprovalCollectReq
        }
        ActorMessage::ApprovalCollectAck { .. } => {
            FaultMessage::ApprovalCollectAck
        }
        ActorMessage::DistributionLastEventReq { .. } => {
            FaultMessage::DistributionLastEventReq
        }
        ActorMessage::DistributionLastEventRes { .. } => {
            FaultMessage::DistributionLastEventRes
        }
        ActorMessage::DistributionLedgerReq { .. } => {
            FaultMessage::DistributionLedgerReq
        }
        ActorMessage::DistributionLedgerRes { .. } => {
            FaultMessage::DistributionLedgerRes
        }
        ActorMessage::DistributionLedgerFrag { .. } => {
            FaultMessage::DistributionLedgerFrag
        }
        ActorMessage::DistributionGetLastSn { .. } => {
            FaultMessage::DistributionGetLastSn
        }
        ActorMessage::UpdateNoOffer => FaultMessage::UpdateNoOffer,
        ActorMessage::UpdateOffer { .. } => FaultMessage::UpdateOffer,
        ActorMessage::GovernanceVersionReq { .. } => {
            FaultMessage::GovernanceVersionReq
        }
        ActorMessage::GovernanceVersionRes { .. } => {
            FaultMessage::GovernanceVersionRes
        }
        ActorMessage::GovernanceVersionResV2 { .. } => {
            FaultMessage::GovernanceVersionRes
        }
        ActorMessage::TrackerSyncReq { .. } => FaultMessage::TrackerSyncReq,
        ActorMessage::TrackerSyncRes { .. } => FaultMessage::TrackerSyncRes,
        ActorMessage::CompilationReq { .. } => FaultMessage::CompilationReq,
        ActorMessage::CompilationRes { .. } => FaultMessage::CompilationRes,
        ActorMessage::ArtifactProbeReq { .. } => FaultMessage::ArtifactProbeReq,
        ActorMessage::ArtifactProbeRes { .. } => FaultMessage::ArtifactProbeRes,
        ActorMessage::ArtifactReq { .. } => FaultMessage::ArtifactReq,
        ActorMessage::ArtifactRes { .. } => FaultMessage::ArtifactRes,
    }
}

/// What a matching rule does with the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultAction {
    /// The message never leaves / is never delivered. Outbound, the
    /// sender's `send_command` still succeeds — a silent loss.
    Drop,
    /// The message is kept aside until the test calls `release_held`.
    /// Releasing delivers everything held and removes every hold rule:
    /// to hold the next batch too, install the rule again.
    Hold,
    /// `ArtifactRes` carrying bytes only: the compressed payload is
    /// replaced with garbage — the receiver's decompression fails.
    CorruptCompressed,
    /// `ArtifactRes` carrying bytes only: the wasm inside is corrupted
    /// and recompressed — decompression succeeds, the hash does not
    /// match the anchor.
    CorruptWasm,
    /// Outbound only: the sender's `send_command` fails as if the
    /// network channel were closed. Ignored for inbound traffic.
    FailSend,
}

/// A fault rule: matching messages get `action` applied while it lasts.
#[derive(Debug, Clone)]
pub struct FaultRule {
    pub direction: FaultDirection,
    pub message: FaultMessage,
    /// Restrict to a peer (outbound receiver / inbound sender); `None`
    /// matches every peer.
    pub peer: Option<PublicKey>,
    /// How many messages the rule fires on; `None` fires until cleared.
    pub remaining: Option<usize>,
    pub action: FaultAction,
}

/// Verdict of the outbound check, applied by `NetworkSender`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboundVerdict {
    Pass,
    Drop,
    Held,
    FailSend,
}

/// Verdict of the inbound check, applied by the intermediary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundVerdict {
    Pass,
    Drop,
    Held,
}

/// A message kept aside by a hold rule, ready to be re-injected into
/// the node's normal flow on release.
#[derive(Debug)]
enum HeldMessage {
    Outbound { message: NetworkMessage },
    Inbound { sender: [u8; 32], raw: Bytes },
}

/// A point-in-time copy of one distributor's dead supervised rounds,
/// read directly from the worker state on demand. Lets a test prove
/// the eviction bounds without trusting the append-only record log.
#[derive(Debug, Clone)]
pub struct DeadSnapshot {
    /// Worker path that reported the snapshot.
    pub worker: String,
    /// (subject, generation, target) entries currently stored.
    pub entries: Vec<(String, u64, u64)>,
    /// Insertion order of subjects, oldest first.
    pub order: Vec<String>,
    /// Number of tracked subjects.
    pub total: usize,
}

/// A point-in-time copy of one distributor's untrimmed tracker
/// window, read directly from the worker state on demand. Lets a test
/// prove the real suffix exceeds the wire cap while the production
/// head offer stays below it, without hand-building ranges.
#[derive(Debug, Clone)]
pub struct WindowSnapshot {
    /// Worker path that reported the snapshot.
    pub worker: String,
    /// Untrimmed window as returned by the production constructor:
    /// (sn, transfer_sn, clear_sn, ranges), or None when the worker
    /// could not build it.
    pub window:
        Option<(u64, Option<u64>, Option<u64>, Vec<TrackerDeliveryRange>)>,
}

/// Public test representation of one ownership stint.
pub type OwnershipStintSnapshot = (PublicKey, u64, u64, u64, String, u64, u64);

/// The per-node fault registry: rules plus the held messages, with the
/// node's own command channels to re-inject releases and test-crafted
/// inbound messages. Both senders start as the same channel; the
/// intermediary attaches the real inbound one.
#[derive(Debug)]
pub struct TestFaultRegistry {
    rules: Vec<FaultRule>,
    held: Vec<HeldMessage>,
    outbound: mpsc::Sender<Command<NetworkMessage>>,
    inbound: mpsc::Sender<Command<NetworkMessage>>,
    rollback_holds: u64,
    rollback_skips: u64,
    rollback_paused: bool,
    rollback_attempt: Option<u64>,
    before_apply_holds: u64,
    before_apply_paused: bool,
    before_apply_attempt: Option<u64>,
    before_apply_worker: Option<String>,
    after_acquire_holds: u64,
    after_acquire_paused: bool,
    post_success_holds: u64,
    post_success_paused: bool,
    post_success_attempt: Option<u64>,
    single_updated_holds: u64,
    single_updated_paused: bool,
    verify_before_sn_holds: u64,
    verify_before_sn_paused: bool,
    verify_before_sn_log: Vec<(String, String, String, u64)>,
    verify_before_sn_seq: u64,
    verify_before_sn_armed: std::collections::HashSet<(String, String, String)>,
    stale_pre_ack_log: Vec<(String, String, String, u64)>,
    stale_pre_ack_armed: std::collections::HashSet<(String, String, String)>,
    push_before_update_log: Vec<(String, String, String, u64)>,
    push_before_update_armed:
        std::collections::HashSet<(String, String, String)>,
    local_hash_after_acquire_paused: bool,
    local_hash_after_acquire_log: Vec<(String, String, String, u64, String)>,
    local_hash_after_acquire_armed:
        std::collections::HashSet<(String, String, String)>,
    single_push_attempts: std::collections::HashMap<String, u64>,
    pre_purge_holds: u64,
    pre_purge_paused: bool,
    get_ledger_up_holds: u64,
    get_ledger_up_paused: bool,
    aux_ledger_holds: Vec<(String, String, u64)>,
    aux_ledger_seq: u64,
    aux_ledger_paused_global: bool,
    aux_ledger_paused_subject: bool,
    fail_next_get_ledger_resolve: bool,
    update_retry_exhausted_holds: u64,
    update_retry_exhausted_paused: bool,
    tracker_sync_version_hold_nonces: Vec<u64>,
    tracker_sync_version_paused: bool,
    dead_supervised_rounds: Vec<(String, u64, u64)>,
    direct_request_origins: Vec<(String, String, String, String)>,
    receipt_ownership_replays:
        Vec<(String, String, bool, usize, Vec<OwnershipStintSnapshot>)>,
    fail_next_sink: bool,
    fail_next_node_register: bool,
    update_pending_targets: std::collections::HashMap<String, Option<u64>>,
    version_answers: Vec<(String, String, u64, u64, bool)>,
    fail_local_sn_read: std::collections::HashSet<String>,
    stale_read_errors: std::collections::HashMap<String, u64>,
    stale_read_faults: Vec<(String, String)>,
    copy_decisions: Vec<(String, u64, u64, bool, bool, bool)>,
    copy_decisions_detailed: Vec<(String, u64, u64, String, bool, bool, bool)>,
    copy_successes: Vec<(String, u64)>,
    copy_decision_holds: u64,
    copy_decision_paused: bool,
    dead_snapshots: std::collections::HashMap<u64, DeadSnapshot>,
    next_dead_snapshot_id: u64,
    dead_record_failures: Vec<(String, String, u64)>,
    window_snapshots: std::collections::HashMap<u64, WindowSnapshot>,
    next_window_snapshot_id: u64,
}

impl TestFaultRegistry {
    pub fn new(control: mpsc::Sender<Command<NetworkMessage>>) -> Self {
        Self {
            rules: Vec::new(),
            held: Vec::new(),
            outbound: control.clone(),
            inbound: control,
            rollback_holds: 0,
            rollback_skips: 0,
            rollback_paused: false,
            rollback_attempt: None,
            before_apply_holds: 0,
            before_apply_paused: false,
            before_apply_attempt: None,
            before_apply_worker: None,
            after_acquire_holds: 0,
            after_acquire_paused: false,
            post_success_holds: 0,
            post_success_paused: false,
            post_success_attempt: None,
            single_updated_holds: 0,
            single_updated_paused: false,
            verify_before_sn_holds: 0,
            verify_before_sn_paused: false,
            verify_before_sn_log: Vec::new(),
            verify_before_sn_seq: 0,
            verify_before_sn_armed: std::collections::HashSet::new(),
            stale_pre_ack_log: Vec::new(),
            stale_pre_ack_armed: std::collections::HashSet::new(),
            push_before_update_log: Vec::new(),
            push_before_update_armed: std::collections::HashSet::new(),
            local_hash_after_acquire_paused: false,
            local_hash_after_acquire_log: Vec::new(),
            local_hash_after_acquire_armed: std::collections::HashSet::new(),
            single_push_attempts: std::collections::HashMap::new(),
            pre_purge_holds: 0,
            pre_purge_paused: false,
            get_ledger_up_holds: 0,
            get_ledger_up_paused: false,
            aux_ledger_holds: Vec::new(),
            aux_ledger_seq: 0,
            aux_ledger_paused_global: false,
            aux_ledger_paused_subject: false,
            fail_next_get_ledger_resolve: false,
            update_retry_exhausted_holds: 0,
            update_retry_exhausted_paused: false,
            tracker_sync_version_hold_nonces: Vec::new(),
            tracker_sync_version_paused: false,
            dead_supervised_rounds: Vec::new(),
            direct_request_origins: Vec::new(),
            receipt_ownership_replays: Vec::new(),
            fail_next_sink: false,
            fail_next_node_register: false,
            update_pending_targets: std::collections::HashMap::new(),
            version_answers: Vec::new(),
            fail_local_sn_read: std::collections::HashSet::new(),
            stale_read_errors: std::collections::HashMap::new(),
            stale_read_faults: Vec::new(),
            copy_decisions: Vec::new(),
            copy_decisions_detailed: Vec::new(),
            copy_successes: Vec::new(),
            copy_decision_holds: 0,
            copy_decision_paused: false,
            dead_snapshots: std::collections::HashMap::new(),
            next_dead_snapshot_id: 0,
            dead_record_failures: Vec::new(),
            window_snapshots: std::collections::HashMap::new(),
            next_window_snapshot_id: 0,
        }
    }

    pub fn set_inbound_sender(
        &mut self,
        sender: mpsc::Sender<Command<NetworkMessage>>,
    ) {
        self.inbound = sender;
    }

    pub fn install(&mut self, rule: FaultRule) {
        self.rules.push(rule);
    }

    pub fn clear(&mut self) {
        self.rules.clear();
        self.held.clear();
    }

    pub fn held_count(&self) -> usize {
        self.held.len()
    }

    /// Records a first-copy rollback barrier hit, so a test can
    /// prove the interleaving really happened instead of passing
    /// vacuously when the rollback never ran. Keeps the latest
    /// attempt: a test with several parked rollbacks reads back the
    /// one that parked last.
    pub fn note_rollback_hold(&mut self, attempt: u64) {
        self.rollback_holds += 1;
        self.rollback_attempt = Some(attempt);
    }

    /// Attempt id captured when the rollback barrier last fired:
    /// lets a test prove which parked copy it is asserting on.
    pub fn rollback_attempt(&self) -> Option<u64> {
        self.rollback_attempt
    }

    /// How many times a rollback barrier was hit on this node.
    pub fn rollback_hold_count(&self) -> u64 {
        self.rollback_holds
    }

    /// Records a first-copy rollback that backed off instead of
    /// deleting: the concurrent valid copy it protected stayed
    /// registered. Read back by tests proving the interleaving.
    pub fn note_rollback_skip(&mut self) {
        self.rollback_skips += 1;
    }

    /// How many first-copy rollbacks backed off instead of deleting.
    pub fn rollback_skip_count(&self) -> u64 {
        self.rollback_skips
    }

    /// Parks or releases first-copy rollbacks: while paused, a
    /// failed first copy waits instead of deleting, so a test can
    /// interleave a valid copy. Read by the worker directly from
    /// this shared registry, never through its own mailbox (which
    /// stays blocked while parked).
    pub fn set_rollback_paused(&mut self, paused: bool) {
        self.rollback_paused = paused;
    }

    /// Whether first-copy rollbacks must wait for release.
    pub fn rollback_paused(&self) -> bool {
        self.rollback_paused
    }

    pub fn note_before_apply_hold(&mut self, attempt: u64, worker: String) {
        self.before_apply_holds += 1;
        self.before_apply_attempt.get_or_insert(attempt);
        self.before_apply_worker.get_or_insert(worker);
    }

    pub fn before_apply_worker(&self) -> Option<String> {
        self.before_apply_worker.clone()
    }

    pub fn before_apply_attempt(&self) -> Option<u64> {
        self.before_apply_attempt
    }

    pub fn before_apply_hold_count(&self) -> u64 {
        self.before_apply_holds
    }

    pub fn set_before_apply_paused(&mut self, paused: bool) {
        self.before_apply_paused = paused;
    }

    pub fn before_apply_paused(&self) -> bool {
        self.before_apply_paused
    }

    /// Records a post-acquire barrier hit: the copy owns its lease
    /// but has not applied anything yet. Lets a test interleave a
    /// concurrent attempt while the guard is provably held.
    pub fn note_after_acquire_hold(&mut self, _attempt: u64) {
        self.after_acquire_holds += 1;
    }

    pub fn after_acquire_hold_count(&self) -> u64 {
        self.after_acquire_holds
    }

    pub fn set_after_acquire_paused(&mut self, paused: bool) {
        self.after_acquire_paused = paused;
    }

    pub fn after_acquire_paused(&self) -> bool {
        self.after_acquire_paused
    }

    pub fn note_post_success_hold(&mut self, attempt: u64) {
        self.post_success_holds += 1;
        self.post_success_attempt.get_or_insert(attempt);
    }

    pub fn post_success_attempt(&self) -> Option<u64> {
        self.post_success_attempt
    }

    pub fn post_success_hold_count(&self) -> u64 {
        self.post_success_holds
    }

    pub fn set_post_success_paused(&mut self, paused: bool) {
        self.post_success_paused = paused;
    }

    pub fn post_success_paused(&self) -> bool {
        self.post_success_paused
    }

    pub fn note_single_updated_hold(&mut self) {
        self.single_updated_holds += 1;
    }

    pub fn single_updated_hold_count(&self) -> u64 {
        self.single_updated_holds
    }

    pub fn set_single_updated_paused(&mut self, paused: bool) {
        self.single_updated_paused = paused;
    }

    pub fn single_updated_paused(&self) -> bool {
        self.single_updated_paused
    }

    /// Records an identified pre-update hold: subject, transfer hash,
    /// worker path and a sequence number. A hold is only recorded when
    /// the matching pause is armed, so a concurrent winner can never
    /// be attributed to the parked hint.
    pub fn note_verify_before_sn_hold_for(
        &mut self,
        subject_id: String,
        hash: String,
        worker: String,
    ) {
        self.verify_before_sn_holds += 1;
        let seq = self.verify_before_sn_seq;
        self.verify_before_sn_seq += 1;
        self.verify_before_sn_log
            .push((subject_id, hash, worker, seq));
    }

    /// Every identified pre-update hold as
    /// (subject, transfer hash, worker, seq) in park order.
    pub fn verify_before_sn_holds(&self) -> Vec<(String, String, String, u64)> {
        self.verify_before_sn_log.clone()
    }

    /// Arms or releases the pre-update barrier for one transfer hash
    /// on one worker. A pause is always hash- and worker-specific;
    /// nothing is ever parked by a shared boolean alone.
    pub fn set_verify_before_sn_paused_for(
        &mut self,
        subject_id: String,
        hash: String,
        worker: String,
        paused: bool,
    ) {
        let key = (subject_id, hash, worker);
        if paused {
            self.verify_before_sn_armed.insert(key);
        } else {
            self.verify_before_sn_armed.remove(&key);
        }
    }

    /// Whether the pre-update barrier is armed for this transfer on
    /// this worker: either the legacy global pause or an exact armed
    /// entry. New regressions must use the armed form.
    pub fn verify_before_sn_paused_for(
        &self,
        subject_id: &str,
        hash: &str,
        worker: &str,
    ) -> bool {
        self.verify_before_sn_paused
            || self.verify_before_sn_armed.contains(&(
                subject_id.to_owned(),
                hash.to_owned(),
                worker.to_owned(),
            ))
    }

    /// Whether an exact per-hash pre-update arming exists for this
    /// transfer on this worker, ignoring the legacy global pause. The
    /// node-level worker is exempt from the legacy pause (it stays
    /// free for interleaved valid copies), but honors explicit
    /// per-hash arming.
    pub fn verify_before_sn_armed_exact(
        &self,
        subject_id: &str,
        hash: &str,
        worker: &str,
    ) -> bool {
        self.verify_before_sn_armed.contains(&(
            subject_id.to_owned(),
            hash.to_owned(),
            worker.to_owned(),
        ))
    }

    pub fn verify_before_sn_hold_count(&self) -> u64 {
        self.verify_before_sn_holds
    }

    pub fn set_verify_before_sn_paused(&mut self, paused: bool) {
        self.verify_before_sn_paused = paused;
    }

    /// Records an identified post-update hold: subject, received hash,
    /// worker path and the processing attempt. Recorded only when the
    /// matching pause is armed, so a winner that never parked can never
    /// satisfy another hint's barrier.
    pub fn note_stale_pre_ack_hold_for(
        &mut self,
        subject_id: String,
        hash: String,
        worker: String,
        attempt: u64,
    ) {
        self.stale_pre_ack_log
            .push((subject_id, hash, worker, attempt));
    }

    /// Every identified post-update hold as
    /// (subject, received hash, worker, attempt) in park order.
    pub fn stale_pre_ack_holds(&self) -> Vec<(String, String, String, u64)> {
        self.stale_pre_ack_log.clone()
    }

    /// Arms or releases the post-update barrier for one received hash
    /// on one worker.
    pub fn set_stale_pre_ack_paused_for(
        &mut self,
        subject_id: String,
        hash: String,
        worker: String,
        paused: bool,
    ) {
        let key = (subject_id, hash, worker);
        if paused {
            self.stale_pre_ack_armed.insert(key);
        } else {
            self.stale_pre_ack_armed.remove(&key);
        }
    }

    /// Whether the post-update barrier is armed for this hash on this
    /// worker.
    pub fn stale_pre_ack_paused_for(
        &self,
        subject_id: &str,
        hash: &str,
        worker: &str,
    ) -> bool {
        self.stale_pre_ack_armed.contains(&(
            subject_id.to_owned(),
            hash.to_owned(),
            worker.to_owned(),
        ))
    }

    /// Records an identified pre-update hold: subject, received hash,
    /// worker path and the processing attempt. Recorded only when the
    /// matching pause is armed, so the winner's flow can never satisfy
    /// a divergent hint's barrier.
    pub fn note_push_before_update_hold_for(
        &mut self,
        subject_id: String,
        hash: String,
        worker: String,
        attempt: u64,
    ) {
        self.push_before_update_log
            .push((subject_id, hash, worker, attempt));
    }

    /// Every identified pre-update hold as
    /// (subject, received hash, worker, attempt) in park order.
    pub fn push_before_update_holds(
        &self,
    ) -> Vec<(String, String, String, u64)> {
        self.push_before_update_log.clone()
    }

    /// Arms or releases the pre-update barrier for one received hash
    /// on one worker.
    pub fn set_push_before_update_paused_for(
        &mut self,
        subject_id: String,
        hash: String,
        worker: String,
        paused: bool,
    ) {
        let key = (subject_id, hash, worker);
        if paused {
            self.push_before_update_armed.insert(key);
        } else {
            self.push_before_update_armed.remove(&key);
        }
    }

    /// Whether the pre-update barrier is armed for this hash on this
    /// worker.
    pub fn push_before_update_paused_for(
        &self,
        subject_id: &str,
        hash: &str,
        worker: &str,
    ) -> bool {
        self.push_before_update_armed.contains(&(
            subject_id.to_owned(),
            hash.to_owned(),
            worker.to_owned(),
        ))
    }

    pub fn set_local_hash_after_acquire_paused(&mut self, paused: bool) {
        self.local_hash_after_acquire_paused = paused;
    }

    pub fn local_hash_after_acquire_paused(&self) -> bool {
        self.local_hash_after_acquire_paused
    }

    /// Records an identified after-acquire hold: subject, transfer
    /// hash, worker path, processing attempt and exact lease requester.
    pub fn note_local_hash_after_acquire_hold_for(
        &mut self,
        subject_id: String,
        hash: String,
        worker: String,
        attempt: u64,
        requester: String,
    ) {
        self.local_hash_after_acquire_log
            .push((subject_id, hash, worker, attempt, requester));
    }

    /// Every identified after-acquire hold as
    /// (subject, transfer hash, worker, attempt, requester), in park order.
    pub fn local_hash_after_acquire_holds(
        &self,
    ) -> Vec<(String, String, String, u64, String)> {
        self.local_hash_after_acquire_log.clone()
    }

    /// Arms or releases the after-acquire barrier for one transfer
    /// hash on one worker.
    pub fn set_local_hash_after_acquire_paused_for(
        &mut self,
        subject_id: String,
        hash: String,
        worker: String,
        paused: bool,
    ) {
        let key = (subject_id, hash, worker);
        if paused {
            self.local_hash_after_acquire_armed.insert(key);
        } else {
            self.local_hash_after_acquire_armed.remove(&key);
        }
    }

    /// Whether the after-acquire barrier is armed for this hash on
    /// this worker: legacy global pause or an exact armed entry.
    pub fn local_hash_after_acquire_paused_for(
        &self,
        subject_id: &str,
        hash: &str,
        worker: &str,
    ) -> bool {
        self.local_hash_after_acquire_paused
            || self.local_hash_after_acquire_armed.contains(&(
                subject_id.to_owned(),
                hash.to_owned(),
                worker.to_owned(),
            ))
    }

    /// Records the attempt a single-push entry point assigned for a
    /// subject, so a test can tell the skipped push apart from the
    /// parked batch it interleaves with. First assignment wins:
    /// retries reuse the recorded one.
    pub fn note_single_push_attempt(
        &mut self,
        subject_id: String,
        attempt: u64,
    ) {
        self.single_push_attempts
            .entry(subject_id)
            .or_insert(attempt);
    }

    /// Attempt assigned to the single push for a subject, if any.
    pub fn single_push_attempt(&self, subject_id: &str) -> Option<u64> {
        self.single_push_attempts.get(subject_id).copied()
    }

    pub fn note_pre_purge_hold(&mut self) {
        self.pre_purge_holds += 1;
    }

    pub fn pre_purge_hold_count(&self) -> u64 {
        self.pre_purge_holds
    }

    pub fn set_pre_purge_paused(&mut self, paused: bool) {
        self.pre_purge_paused = paused;
    }

    pub fn pre_purge_paused(&self) -> bool {
        self.pre_purge_paused
    }

    pub fn note_get_ledger_up_hold(&mut self) {
        self.get_ledger_up_holds += 1;
    }

    /// Records an aux-evidence ledger reload parked right after its
    /// lease acquisition and before its `GetLedger`: subject, worker
    /// path and a sequence number. Lets a test prove both the global
    /// and the per-subject readers reached `load_local_ledger`.
    pub fn note_aux_ledger_hold(&mut self, subject_id: String, worker: String) {
        let seq = self.aux_ledger_seq;
        self.aux_ledger_seq += 1;
        self.aux_ledger_holds.push((subject_id, worker, seq));
    }

    /// Every aux-ledger hold as (subject, worker, seq) in park order.
    pub fn aux_ledger_holds(&self) -> Vec<(String, String, u64)> {
        self.aux_ledger_holds.clone()
    }

    /// Parks only the node-level distributor inside `load_local_ledger`.
    pub fn set_aux_ledger_paused_global(&mut self, paused: bool) {
        self.aux_ledger_paused_global = paused;
    }

    /// Parks only per-subject distributors inside `load_local_ledger`.
    pub fn set_aux_ledger_paused_subject(&mut self, paused: bool) {
        self.aux_ledger_paused_subject = paused;
    }

    /// Whether the worker at this path must park inside
    /// `load_local_ledger`: global and per-subject pauses are
    /// independent, never a shared boolean.
    pub fn aux_ledger_paused_for(&self, worker_path: &str) -> bool {
        if worker_path.ends_with("/distributor") {
            self.aux_ledger_paused_global
        } else {
            self.aux_ledger_paused_subject
        }
    }

    pub fn get_ledger_up_hold_count(&self) -> u64 {
        self.get_ledger_up_holds
    }

    pub fn set_get_ledger_up_paused(&mut self, paused: bool) {
        self.get_ledger_up_paused = paused;
    }

    pub fn get_ledger_up_paused(&self) -> bool {
        self.get_ledger_up_paused
    }

    /// Arms a one-shot resolve failure for the next serving read:
    /// consumed by `get_ledger` right after its `Up`, before it
    /// resolves the tracker.
    pub fn arm_fail_get_ledger_resolve(&mut self) {
        self.fail_next_get_ledger_resolve = true;
    }

    /// Takes a pending resolve failure, if armed: only the serving
    /// read that finds it armed fails, the next ones proceed.
    pub fn take_fail_get_ledger_resolve(&mut self) -> bool {
        std::mem::replace(&mut self.fail_next_get_ledger_resolve, false)
    }

    /// Arms a one-shot sink-setup failure for the next subject
    /// creation on this node: consumed by the sink runner before it
    /// touches any state, so the child stays missing.
    pub fn arm_fail_next_sink(&mut self) {
        self.fail_next_sink = true;
    }

    /// Takes a pending sink-setup failure, if armed: only the
    /// creation that finds it armed fails, the next ones proceed.
    pub fn take_fail_next_sink(&mut self) -> bool {
        std::mem::replace(&mut self.fail_next_sink, false)
    }

    /// Arms a one-shot node-registration failure for the next
    /// subject creation on this node: consumed right before the
    /// node registration, so genesis already landed when it fires.
    pub fn arm_fail_next_node_register(&mut self) {
        self.fail_next_node_register = true;
    }

    /// Takes a pending node-registration failure, if armed: only
    /// the creation that finds it armed fails, the next ones
    /// proceed.
    pub fn take_fail_next_node_register(&mut self) -> bool {
        std::mem::replace(&mut self.fail_next_node_register, false)
    }

    pub fn note_update_retry_exhausted_hold(&mut self) {
        self.update_retry_exhausted_holds += 1;
    }

    pub fn update_retry_exhausted_hold_count(&self) -> u64 {
        self.update_retry_exhausted_holds
    }

    pub fn set_update_retry_exhausted_paused(&mut self, paused: bool) {
        self.update_retry_exhausted_paused = paused;
    }

    pub fn update_retry_exhausted_paused(&self) -> bool {
        self.update_retry_exhausted_paused
    }

    pub fn note_tracker_sync_version_hold(&mut self, nonce: u64) {
        self.tracker_sync_version_hold_nonces.push(nonce);
    }

    /// Nonces parked at the version/listing boundary, in park order.
    /// Lets a test prove its own request parked once per pass while
    /// background syncs interleave theirs.
    pub fn tracker_sync_version_hold_nonces(&self) -> Vec<u64> {
        self.tracker_sync_version_hold_nonces.clone()
    }

    /// Records a dead supervised round handled by a distributor, so
    /// a test can wait for the record before injecting the late
    /// batch instead of pacing it with a sleep. Entries are
    /// (subject, generation, target): the tell carrying them is
    /// fire-and-forget, so without this the test cannot prove the
    /// gate under test was armed.
    pub fn note_dead_supervised_round(
        &mut self,
        subject_id: String,
        generation: u64,
        target_sn: u64,
    ) {
        self.dead_supervised_rounds
            .push((subject_id, generation, target_sn));
    }

    /// Whether a dead supervised round was recorded for this
    /// subject and generation.
    pub fn has_dead_supervised_round(
        &self,
        subject_id: &str,
        generation: u64,
    ) -> bool {
        self.dead_supervised_rounds
            .iter()
            .any(|(subject, generation_, _)| {
                subject == subject_id && *generation_ == generation
            })
    }

    /// Records a direct single-witness Request origin handled by a
    /// request manager: request, governance, witness peer and the
    /// explicit origin mode. Lets a test prove the pull came from the
    /// direct single-witness branch of `init_update` instead of only
    /// matching its wire shape, which version-sync also emits.
    pub fn note_direct_request_origin(
        &mut self,
        request_id: String,
        governance_id: String,
        witness: String,
        mode: String,
    ) {
        self.direct_request_origins.push((
            request_id,
            governance_id,
            witness,
            mode,
        ));
    }

    /// Every recorded direct single-witness Request origin, in
    /// recording order.
    pub fn direct_request_origins(
        &self,
    ) -> Vec<(String, String, String, String)> {
        self.direct_request_origins.clone()
    }

    /// Records the ownership vector built by the receipt replay's first
    /// pass, before visibility is evaluated. This is the local `working`
    /// vector, not the register subsequently persisted by tracker messages.
    pub fn note_receipt_ownership_replay(
        &mut self,
        subject_id: String,
        node: String,
        stored_exists: bool,
        base_stints: usize,
        stints: Vec<OwnershipStintSnapshot>,
    ) {
        self.receipt_ownership_replays.push((
            subject_id,
            node,
            stored_exists,
            base_stints,
            stints,
        ));
    }

    /// Receipt replay snapshots for one subject, in recording order.
    pub fn receipt_ownership_replays(
        &self,
        subject_id: &str,
    ) -> Vec<(String, bool, usize, Vec<OwnershipStintSnapshot>)> {
        self.receipt_ownership_replays
            .iter()
            .filter(|(subject, _, _, _, _)| subject == subject_id)
            .map(|(_, node, stored_exists, base_stints, stints)| {
                (node.clone(), *stored_exists, *base_stints, stints.clone())
            })
            .collect()
    }

    pub fn set_tracker_sync_version_paused(&mut self, paused: bool) {
        self.tracker_sync_version_paused = paused;
    }

    pub fn tracker_sync_version_paused(&self) -> bool {
        self.tracker_sync_version_paused
    }

    /// Records the supervised target stored for a subject, so a test
    /// can prove the type pin selected the right objective instead of
    /// only reading the request on the wire.
    pub fn note_update_pending_target(
        &mut self,
        subject_id: String,
        target: Option<u64>,
    ) {
        self.update_pending_targets.insert(subject_id, target);
    }

    /// Last supervised target stored for a subject, if any round set
    /// one.
    pub fn update_pending_target(
        &self,
        subject_id: &str,
    ) -> Option<Option<u64>> {
        self.update_pending_targets.get(subject_id).copied()
    }

    /// Records a processed version-sync answer: governance, peer,
    /// reported generation, current round and whether the round
    /// consumed it. Lets a test prove a stale answer was delivered
    /// and discarded instead of passing on an already-true state.
    pub fn note_version_answer(
        &mut self,
        governance_id: String,
        peer: String,
        generation: u64,
        current_round: u64,
        accepted: bool,
    ) {
        self.version_answers.push((
            governance_id,
            peer,
            generation,
            current_round,
            accepted,
        ));
    }

    /// Every recorded version-sync answer for a subject, peer and
    /// generation, in processing order.
    pub fn version_answers(
        &self,
        governance_id: &str,
        peer: &str,
        generation: u64,
    ) -> Vec<(u64, bool)> {
        self.version_answers
            .iter()
            .filter(|(gov, answer_peer, answer_generation, _, _)| {
                gov == governance_id
                    && answer_peer == peer
                    && *answer_generation == generation
            })
            .map(|(_, _, _, current_round, accepted)| {
                (*current_round, *accepted)
            })
            .collect()
    }

    /// Arms a one-shot local SN read failure for one subject on
    /// this node. The stale path consumes it once instead of hiding
    /// the error behind a default.
    pub fn arm_fail_local_sn_read_for(&mut self, subject_id: String) {
        self.fail_local_sn_read.insert(subject_id);
    }

    /// Takes a pending local SN read failure for this subject: only
    /// the reader that finds it armed fails, the next ones proceed.
    /// Returns the arming alongside so the consumer is identified.
    pub fn take_fail_local_sn_read_for(
        &mut self,
        subject_id: &str,
        reader: &str,
    ) -> bool {
        if self.fail_local_sn_read.take(subject_id).is_some() {
            self.stale_read_faults
                .push((subject_id.to_owned(), reader.to_owned()));
            return true;
        }
        false
    }

    /// Records a surfaced stale-read error for one subject on this
    /// node, so a test can prove the error was not converted into a
    /// default certification.
    pub fn note_stale_read_error(&mut self, subject_id: String) {
        *self.stale_read_errors.entry(subject_id).or_insert(0) += 1;
    }

    /// How many stale-read errors surfaced for one subject on this
    /// node.
    pub fn stale_read_error_count(&self, subject_id: &str) -> u64 {
        self.stale_read_errors.get(subject_id).copied().unwrap_or(0)
    }

    pub fn note_copy_decision_hold(&mut self) {
        self.copy_decision_holds += 1;
    }

    pub fn copy_decision_hold_count(&self) -> u64 {
        self.copy_decision_holds
    }

    /// Records a successful copy step for one subject and attempt.
    /// Lets a test prove a divergent attempt never succeeded while
    /// the genuine one did.
    pub fn note_copy_success(&mut self, subject_id: String, attempt: u64) {
        self.copy_successes.push((subject_id, attempt));
    }

    /// Every recorded copy success as (subject, attempt) in order.
    pub fn copy_successes(&self) -> Vec<(String, u64)> {
        self.copy_successes.clone()
    }

    pub fn set_copy_decision_paused(&mut self, paused: bool) {
        self.copy_decision_paused = paused;
    }

    pub fn copy_decision_paused(&self) -> bool {
        self.copy_decision_paused
    }

    /// Records a processed copy decision: subject, applied tip and
    /// generation, whether an updater was notified, whether the late answer was
    /// classified as a dead supervised round below target and whether
    /// the direct fallback ran. Lets a test wait for the decision
    /// itself instead of asserting between apply and notify.
    pub fn note_copy_decision(
        &mut self,
        subject_id: String,
        tip: u64,
        generation: u64,
        notified: bool,
        late_supervised: bool,
        fallback: bool,
    ) {
        self.copy_decisions.push((
            subject_id.clone(),
            tip,
            generation,
            notified,
            late_supervised,
            fallback,
        ));
        self.copy_decisions_detailed.push((
            subject_id,
            tip,
            generation,
            String::new(),
            notified,
            late_supervised,
            fallback,
        ));
    }

    /// Records a processed copy decision with the worker path that
    /// ran it, so a test can prove global vs per-subject ordering
    /// without relying on scheduling.
    pub fn note_copy_decision_for(
        &mut self,
        subject_id: String,
        tip: u64,
        generation: u64,
        worker: String,
        notified: bool,
        late_supervised: bool,
        fallback: bool,
    ) {
        self.copy_decisions.push((
            subject_id.clone(),
            tip,
            generation,
            notified,
            late_supervised,
            fallback,
        ));
        self.copy_decisions_detailed.push((
            subject_id,
            tip,
            generation,
            worker,
            notified,
            late_supervised,
            fallback,
        ));
    }

    /// Every processed copy decision for one subject and tip.
    pub fn copy_decisions(
        &self,
        subject_id: &str,
        tip: u64,
    ) -> Vec<(u64, bool, bool, bool)> {
        self.copy_decisions
            .iter()
            .filter(|(subject, decision_tip, _, _, _, _)| {
                subject == subject_id && *decision_tip == tip
            })
            .map(|(_, _, generation, notified, late_supervised, fallback)| {
                (*generation, *notified, *late_supervised, *fallback)
            })
            .collect()
    }

    /// Every processed copy decision for one subject and tip with
    /// the worker that ran it: (generation, worker, notified, late,
    /// fallback).
    pub fn copy_decisions_with_worker(
        &self,
        subject_id: &str,
        tip: u64,
    ) -> Vec<(u64, String, bool, bool, bool)> {
        self.copy_decisions_detailed
            .iter()
            .filter(|(subject, decision_tip, _, _, _, _, _)| {
                subject == subject_id && *decision_tip == tip
            })
            .map(
                |(
                    _,
                    _,
                    generation,
                    worker,
                    notified,
                    late_supervised,
                    fallback,
                )| {
                    (
                        *generation,
                        worker.clone(),
                        *notified,
                        *late_supervised,
                        *fallback,
                    )
                },
            )
            .collect()
    }

    /// Stores a snapshot read directly from one distributor worker:
    /// proves the bounded memory contents, not the record log.
    pub fn note_dead_snapshot(
        &mut self,
        id: u64,
        worker: String,
        entries: Vec<(String, u64, u64)>,
        order: Vec<String>,
    ) {
        let total = order.len();
        self.dead_snapshots.insert(
            id,
            DeadSnapshot {
                worker,
                entries,
                order,
                total,
            },
        );
    }

    /// Allocates a snapshot id for one distributor read.
    pub fn next_dead_snapshot_id(&mut self) -> u64 {
        let id = self.next_dead_snapshot_id;
        self.next_dead_snapshot_id += 1;
        id
    }

    /// Snapshot stored under one id, if the worker already reported it.
    pub fn dead_snapshot(&mut self, id: u64) -> Option<DeadSnapshot> {
        self.dead_snapshots.remove(&id)
    }

    /// Records a one-shot dead-round record fault consumed by one
    /// worker: worker path, subject and generation. Lets a test prove
    /// the `ask` really failed with the worker alive instead of
    /// passing on a missing record.
    pub fn note_dead_record_failure(
        &mut self,
        worker: String,
        subject_id: String,
        generation: u64,
    ) {
        self.dead_record_failures
            .push((worker, subject_id, generation));
    }

    /// Every consumed dead-round record fault, in consumption order.
    pub fn dead_record_failures(&self) -> Vec<(String, String, u64)> {
        self.dead_record_failures.clone()
    }

    /// Stores an untrimmed window read directly from one distributor
    /// worker: proves the real suffix contents, not a hand-made copy.
    pub fn note_window_snapshot(
        &mut self,
        id: u64,
        worker: String,
        window: Option<(
            u64,
            Option<u64>,
            Option<u64>,
            Vec<TrackerDeliveryRange>,
        )>,
    ) {
        self.window_snapshots
            .insert(id, WindowSnapshot { worker, window });
    }

    /// Allocates a snapshot id for one distributor window read.
    pub fn next_window_snapshot_id(&mut self) -> u64 {
        let id = self.next_window_snapshot_id;
        self.next_window_snapshot_id += 1;
        id
    }

    /// Window snapshot stored under one id, if the worker reported it.
    pub fn window_snapshot(&mut self, id: u64) -> Option<WindowSnapshot> {
        self.window_snapshots.remove(&id)
    }

    /// Records a stale-read fault consumed on this node: subject and
    /// the reader that read it. Lets a test prove the updater stale
    /// branch consumed exactly one armed fault instead of passing on
    /// a global counter.
    pub fn take_stale_read_fault(
        &mut self,
        subject_id: &str,
    ) -> Option<String> {
        self.stale_read_faults
            .iter()
            .find(|(subject, _)| subject == subject_id)
            .map(|(_, reader)| reader.clone())
    }

    /// Clones of the outbound messages currently held, so a test can
    /// inspect what the node tried to send and craft a signed answer
    /// to it.
    pub fn held_outbound_messages(&self) -> Vec<NetworkMessage> {
        self.held
            .iter()
            .filter_map(|held| match held {
                HeldMessage::Outbound { message } => Some(message.clone()),
                HeldMessage::Inbound { .. } => None,
            })
            .collect()
    }

    /// Real ledger responses currently held inbound: generation, ledger
    /// tip and event count. Decoding happens only for this test query;
    /// releases reinject the original bytes unchanged.
    pub fn held_ledger_response_rounds(
        &self,
        subject_id: &DigestIdentifier,
    ) -> Vec<(u64, Option<u64>, usize)> {
        self.held
            .iter()
            .filter_map(|held| {
                let HeldMessage::Inbound { raw, .. } = held else {
                    return None;
                };
                let message: NetworkMessage =
                    rmp_serde::from_slice(raw).ok()?;
                let ActorMessage::DistributionLedgerRes { ledger, .. } =
                    message.message
                else {
                    return None;
                };
                if ledger.first().map(|event| event.get_subject_id()).as_ref()
                    != Some(subject_id)
                {
                    return None;
                }
                let tip = ledger.last().map(|event| event.sn);
                Some((message.info.version, tip, ledger.len()))
            })
            .collect()
    }

    /// Releases one held request generation without touching the other
    /// held messages. Its Hold rule is removed so the same wire message
    /// cannot be captured again during re-injection.
    pub fn take_held_ledger_request(
        &mut self,
        subject_id: &DigestIdentifier,
        generation: u64,
    ) -> Option<Command<NetworkMessage>> {
        let index = self.held.iter().position(|held| {
            let HeldMessage::Outbound { message } = held else {
                return false;
            };
            message.info.version == generation
                && matches!(
                    &message.message,
                    ActorMessage::DistributionLedgerReq {
                        subject_id: request_subject,
                        ..
                    } if request_subject == subject_id
                )
        })?;
        self.rules.retain(|rule| {
            !(rule.direction == FaultDirection::Outbound
                && rule.message == FaultMessage::DistributionLedgerReq
                && rule.action == FaultAction::Hold)
        });
        let HeldMessage::Outbound { message } = self.held.remove(index) else {
            return None;
        };
        Some(Command::SendMessage {
            delivery: delivery_of(&message.message),
            message,
        })
    }

    /// Releases one held response generation as the original inbound
    /// bytes. Other requests and responses stay parked.
    pub fn take_held_ledger_response(
        &mut self,
        subject_id: &DigestIdentifier,
        generation: u64,
    ) -> Option<Command<NetworkMessage>> {
        let index = self.held.iter().position(|held| {
            let HeldMessage::Inbound { raw, .. } = held else {
                return false;
            };
            let Ok(message) = rmp_serde::from_slice::<NetworkMessage>(raw)
            else {
                return false;
            };
            message.info.version == generation
                && matches!(
                    &message.message,
                    ActorMessage::DistributionLedgerRes { ledger, .. }
                        if ledger
                            .first()
                            .map(|event| event.get_subject_id())
                            .as_ref()
                            == Some(subject_id)
                )
        })?;
        self.rules.retain(|rule| {
            !(rule.direction == FaultDirection::Inbound
                && rule.message == FaultMessage::DistributionLedgerRes
                && rule.action == FaultAction::Hold)
        });
        let HeldMessage::Inbound { sender, raw } = self.held.remove(index)
        else {
            return None;
        };
        Some(Command::ReceivedMessage {
            sender,
            message: raw,
        })
    }

    /// Finds the first live rule matching the traffic and consumes one
    /// of its occurrences.
    fn take_matching(
        &mut self,
        direction: FaultDirection,
        kind: FaultMessage,
        peer: &PublicKey,
    ) -> Option<FaultAction> {
        let index = self.rules.iter().position(|rule| {
            rule.direction == direction
                && rule.message == kind
                && rule.peer.as_ref().is_none_or(|p| p == peer)
                && rule.remaining != Some(0)
        })?;
        let action = self.rules[index].action;
        if let Some(remaining) = &mut self.rules[index].remaining {
            *remaining -= 1;
            if *remaining == 0 {
                self.rules.remove(index);
            }
        }
        Some(action)
    }

    /// Outbound check, run by `NetworkSender` before the command
    /// channel so `FailSend` can fail the send itself.
    pub(crate) fn check_outbound(
        &mut self,
        message: &mut NetworkMessage,
    ) -> OutboundVerdict {
        let Some(action) = self.take_matching(
            FaultDirection::Outbound,
            classify(&message.message),
            &message.info.receiver,
        ) else {
            return OutboundVerdict::Pass;
        };
        match action {
            FaultAction::Drop => OutboundVerdict::Drop,
            FaultAction::Hold => {
                self.held.push(HeldMessage::Outbound {
                    message: message.clone(),
                });
                OutboundVerdict::Held
            }
            FaultAction::CorruptCompressed | FaultAction::CorruptWasm => {
                corrupt_artifact(message, action);
                OutboundVerdict::Pass
            }
            FaultAction::FailSend => OutboundVerdict::FailSend,
        }
    }

    /// Inbound check, run by the intermediary after deserialization.
    /// Held messages are stored raw for a faithful re-injection.
    pub(crate) fn check_inbound(
        &mut self,
        sender_key: &PublicKey,
        sender: [u8; 32],
        raw: &Bytes,
        message: &mut NetworkMessage,
    ) -> InboundVerdict {
        let Some(action) = self.take_matching(
            FaultDirection::Inbound,
            classify(&message.message),
            sender_key,
        ) else {
            return InboundVerdict::Pass;
        };
        match action {
            FaultAction::Drop => InboundVerdict::Drop,
            FaultAction::Hold => {
                self.held.push(HeldMessage::Inbound {
                    sender,
                    raw: raw.clone(),
                });
                InboundVerdict::Held
            }
            FaultAction::CorruptCompressed | FaultAction::CorruptWasm => {
                corrupt_artifact(message, action);
                InboundVerdict::Pass
            }
            // There is no `send_command` on the receiving side.
            FaultAction::FailSend => InboundVerdict::Pass,
        }
    }

    /// Drops every held message without delivering it, keeping the
    /// rules: lets a test reset the observable traffic right before
    /// the stimulus it actually asserts on.
    pub fn clear_held(&mut self) {
        self.held.clear();
    }

    /// Takes every held message out as re-injection commands and
    /// removes the hold rules: released messages must flow. The caller
    /// sends the commands AFTER dropping the lock.
    pub fn take_held_commands(&mut self) -> Vec<Command<NetworkMessage>> {
        self.rules.retain(|rule| rule.action != FaultAction::Hold);
        std::mem::take(&mut self.held)
            .into_iter()
            .map(|held| match held {
                HeldMessage::Outbound { message } => Command::SendMessage {
                    delivery: delivery_of(&message.message),
                    message,
                },
                HeldMessage::Inbound { sender, raw } => {
                    Command::ReceivedMessage {
                        sender,
                        message: raw,
                    }
                }
            })
            .collect()
    }

    /// The node's own inbound command channel.
    pub fn inbound_sender(&self) -> mpsc::Sender<Command<NetworkMessage>> {
        self.inbound.clone()
    }

    /// The channel matching the command direction: releases and
    /// crafted messages re-enter through their own lane.
    pub fn control_sender_for(
        &self,
        command: &Command<NetworkMessage>,
    ) -> mpsc::Sender<Command<NetworkMessage>> {
        match command {
            Command::SendMessage { .. } => self.outbound.clone(),
            Command::ReceivedMessage { .. } => self.inbound.clone(),
        }
    }

    /// Builds the inbound command that delivers a test-crafted message
    /// to this node as if it came from `from` over the network.
    pub fn inject_command(
        message: NetworkMessage,
        from: &PublicKey,
    ) -> Result<Command<NetworkMessage>, String> {
        let raw = rmp_serde::to_vec(&message)
            .map_err(|e| format!("can not serialize message: {}", e))?;
        let sender: [u8; 32] = from
            .as_bytes()
            .try_into()
            .map_err(|_| "public key is not 32 bytes".to_owned())?;
        Ok(Command::ReceivedMessage {
            sender,
            message: Bytes::from(raw),
        })
    }
}

/// The registry handle shared by the network sender, the intermediary
/// and the test-facing API.
pub type SharedFaultRegistry = Arc<Mutex<TestFaultRegistry>>;

/// Applies a corruption action to an `ArtifactRes` payload; any other
/// message passes through untouched.
fn corrupt_artifact(message: &mut NetworkMessage, action: FaultAction) {
    let ActorMessage::ArtifactRes { result, .. } = &mut message.message else {
        return;
    };
    let ArtifactFetchResult::Artifact(data) = result else {
        return;
    };
    match action {
        FaultAction::CorruptCompressed => {
            // Not valid zstd: the receiver's decompression fails.
            data.compressed_wasm = vec![0xFF; 64];
        }
        FaultAction::CorruptWasm => {
            // Valid zstd over wrong bytes: the receiver's hash check
            // against the anchor fails.
            let Ok(mut wasm) = data.decompress() else {
                return;
            };
            if let Some(byte) = wasm.first_mut() {
                *byte ^= 0xFF;
            }
            if let Ok(corrupted) = ArtifactData::from_wasm(
                &wasm,
                data.toolchain_fingerprint.clone(),
            ) {
                *data = corrupted;
            }
        }
        _ => {}
    }
}
