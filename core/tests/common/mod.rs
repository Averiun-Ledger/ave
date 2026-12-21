use ave_common::{
    Namespace, SchemaType, ValueWrapper,
    bridge::request::{
        AbortsQuery, ApprovalStateRes, EventsQuery, SinkEventsQuery,
    },
    identity::{
        DigestIdentifier, HashAlgorithm, KeyPairAlgorithm, PublicKey,
        Signature, Signed,
        keys::{Ed25519Signer, KeyPair},
    },
    request::{
        ConfirmRequest, CreateRequest, EOLRequest, EventRequest, FactRequest,
        RejectRequest, TransferRequest,
    },
    response::{
        LedgerDB, MonitorNetworkState, PaginatorAborts, RequestEventDB,
        RequestState, SubjectDB, TrackerEventVisibilityRangeDB,
        TrackerStoredVisibilityRangeDB, TrackerVisibilityModeDB,
    },
    sink::DataToSink,
};
#[cfg(feature = "test")]
use ave_core::config::CompilerNodeConfig;
use ave_core::{
    Api,
    config::{
        ApprovalConfig, AveExternalDBConfig, AveExternalDBFeatureConfig,
        AveInternalDBConfig, AveInternalDBFeatureConfig, Config,
        GovernanceSyncConfig, RebootSyncConfig, SinkConfigEntry, SyncConfig,
        TrackerSyncConfig, UpdateSyncConfig,
    },
    governance::data::GovernanceData,
};
use ave_network::{Config as NetworkConfig, RoutingNode};
use prometheus_client::registry::Registry;
use serde_json::{Value, from_value};
use std::{
    collections::BTreeSet,
    env,
    error::Error,
    fs,
    path::PathBuf,
    process,
    str::FromStr,
    sync::atomic::{AtomicU16, AtomicU64, Ordering},
    time::Duration,
};
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub static PORT_COUNTER: AtomicU16 = AtomicU16::new(45000);
pub static CONTRACTS_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Hard ceiling for any polling wait in the integration suites: a
/// regression must fail with the observed state/error instead of
/// hanging behind an unbounded helper.
const WAIT_TIMEOUT: Duration = Duration::from_secs(180);

/// Local rustup toolchain name building for `pin`: tests vote and
/// validate exactly like production, so pins resolve to the real
/// installed toolchains they name (never system cargo).
#[allow(dead_code)]
pub fn toolchain_name(pin: &str) -> String {
    ave_common::governance::toolchain_info(pin)
        .map(|entry| entry.rustc_version.to_owned())
        .unwrap_or_default()
}

/// Fast update retry timing for tests that wait on genuine retry
/// exhaustion or held-then-retried rounds: same budgets (3 round
/// retries, 1 witness retry), only the cadence shortens, so the
/// proof stays real while the test stops paying the full
/// production intervals.
#[allow(dead_code)]
pub fn fast_update_sync() -> UpdateSyncConfig {
    UpdateSyncConfig {
        round_retry_interval_secs: 1,
        witness_retry_interval_secs: 1,
        ..Default::default()
    }
}

/// Test nodes vote and validate exactly like production, so they need
/// the pinned toolchain installed (`rustup toolchain install 1.95.0`
/// plus the wasm32 target): the default map below points `DEFAULT_PIN`
/// at it. Tests simulating missing capacity pass their own map
/// (unknown pins or an explicitly empty one) instead of `None`.
#[allow(dead_code)]
pub fn pinned_toolchains() -> std::collections::BTreeMap<String, String> {
    let default = ave_common::governance::DEFAULT_PIN.to_owned();
    let name = toolchain_name(&default);
    let name = if name.is_empty() {
        "1.95.0".to_owned()
    } else {
        name
    };
    std::collections::BTreeMap::from([(default, name)])
}

/// Helper to set an environment variable for the duration of a test and clean
/// it up afterwards. `std::env::set_var`/`remove_var` are unsafe in Rust 2024
/// because concurrent mutation of the process environment is UB; tests that
/// use distinct variable names and short-lived scopes are safe in practice.
#[allow(dead_code)]
pub struct TempEnvVar {
    name: &'static str,
}

impl TempEnvVar {
    #[allow(dead_code)]
    pub fn set(name: &'static str, value: &str) -> Self {
        unsafe { std::env::set_var(name, value) };
        Self { name }
    }
}

impl Drop for TempEnvVar {
    fn drop(&mut self) {
        unsafe { std::env::remove_var(self.name) };
    }
}

#[allow(dead_code)]
pub mod grpc_test_sink;
#[allow(dead_code)]
pub mod kafka_setup;
#[allow(dead_code)]
pub mod oidc_idp;
pub mod sink_setup;

#[allow(dead_code)]
pub mod test_sink;

pub struct NodeData {
    pub api: Api,
    #[allow(dead_code)]
    pub handler: Vec<JoinHandle<()>>,
    #[allow(dead_code)]
    pub token: CancellationToken,
    #[allow(dead_code)]
    pub keys: KeyPair,
    #[allow(dead_code)]
    pub listen_address: String,
}

#[derive(Default)]
pub struct CreateNodesAndConnectionsConfig {
    pub bootstrap: Vec<Vec<usize>>,
    pub addressable: Vec<Vec<usize>>,
    pub ephemeral: Vec<Vec<usize>>,
    pub always_accept: bool,
    pub is_service: bool,
    pub only_clear_events: bool,
    pub ledger_batch_size: Option<usize>,
    /// Explicit tracker reconcile page size; `None` uses the
    /// production default (256). Tests that cross page boundaries
    /// set a small page to avoid hundreds of events per case.
    pub reconcile_page: Option<u64>,
    /// Uniform toolchain map for every node; per-node differences need
    /// `create_node` directly.
    pub toolchains: Option<std::collections::BTreeMap<String, String>>,
    /// Explicit tracker sync timing; `None` uses the default test
    /// values. Tests that assert per-event visibility pin the serving
    /// projection to explicit updates: a background tick racing a
    /// mid-transition copy can apply a stale projection first.
    pub tracker_sync: Option<TrackerSyncConfig>,
    /// Explicit update retry timing; `None` uses the production
    /// default (8s round interval, 3 retries). Needed by tests that
    /// wait on genuine retry exhaustion so they do not pay the full
    /// production budget: the count stays, only the cadence shortens.
    pub update_sync: Option<UpdateSyncConfig>,
}

#[derive(Default)]
pub struct CreateNodeConfig {
    pub node_type: ave_network::NodeType,
    pub listen_address: String,
    pub peers: Vec<RoutingNode>,
    pub always_accept: bool,
    pub is_service: bool,
    pub only_clear_events: bool,
    pub keys: Option<KeyPair>,
    pub local_db: Option<PathBuf>,
    pub ext_db: Option<PathBuf>,
    pub ledger_batch_size: Option<usize>,
    /// Explicit tracker reconcile page size; `None` uses the
    /// production default (256). Tests that cross page boundaries
    /// set a small page to avoid hundreds of events per case.
    pub reconcile_page: Option<u64>,
    pub safe_mode: bool,
    pub sinks: Vec<SinkConfigEntry>,
    /// Explicit compiler configuration; `None` uses the default (in tests,
    /// the auto-injected embedded compiler). Only exists in test builds:
    /// production nodes compile in-process and have no pool config.
    #[cfg(feature = "test")]
    pub compiler: Option<CompilerNodeConfig>,
    /// Explicit contracts directory; `None` generates a fresh one. Needed
    /// by tests that manipulate the on-disk artifacts (permissions,
    /// deletions) to exercise boot-time failures.
    pub contracts_path: Option<PathBuf>,
    /// Explicit toolchain map pin → local name; `None` uses
    /// [`pinned_toolchains`] (same votes as production). Tests that
    /// simulate partial capacity (nodes standing down on unknown
    /// pins) pass their own map instead.
    pub toolchains: Option<std::collections::BTreeMap<String, String>>,
    /// Pinned reproducible cargo binary; wired straight into
    /// `Config::cargo_bin`. Needed by tests that prove nodes build
    /// through the patched cargo (cross-architecture byte identity).
    pub cargo_bin: Option<PathBuf>,
    /// Explicit governance sync timing; `None` uses the default test
    /// values. Needed by tests that wait on idle sync rounds so they do
    /// not pay the full default interval.
    pub governance_sync: Option<GovernanceSyncConfig>,
    /// Explicit tracker sync timing; `None` uses the default test
    /// values (10s interval). Needed by tests that wait on the fetch
    /// tick so they do not pay the full default interval.
    pub tracker_sync: Option<TrackerSyncConfig>,
    /// Explicit update retry timing; `None` uses the production
    /// default (8s round interval, 3 retries). Needed by tests that
    /// wait on genuine retry exhaustion so they do not pay the full
    /// production budget: the count stays, only the cadence shortens.
    pub update_sync: Option<UpdateSyncConfig>,
    /// Explicit app-message wire cap in bytes; `None` uses the
    /// default (`ave_network::MAX_APP_MESSAGE_BYTES`). Needed by
    /// tests that prove byte-capped batching and fragment reassembly
    /// without moving megabytes per case.
    pub network_max_message_bytes: Option<usize>,
    /// Explicit approval timing; `None` uses the default test values
    /// (long window, fast early probes). Needed by tests that exercise
    /// the approval deadline: they set a short window explicitly.
    pub approval: Option<ApprovalConfig>,
}

pub async fn create_node(config: CreateNodeConfig) -> (NodeData, Vec<TempDir>) {
    try_create_node(config).await.unwrap()
}

/// Fallible variant of [`create_node`] for tests that expect the node boot
/// to fail (fatal contract artifact errors surface as `Api::build` errors).
#[allow(dead_code)]
pub async fn try_create_node(
    config: CreateNodeConfig,
) -> Result<(NodeData, Vec<TempDir>), ave_core::error::Error> {
    let CreateNodeConfig {
        node_type,
        listen_address,
        peers,
        always_accept,
        is_service,
        only_clear_events,
        keys,
        local_db,
        ext_db,
        ledger_batch_size,
        #[cfg(feature = "test")]
        reconcile_page,
        safe_mode,
        sinks,
        #[cfg(feature = "test")]
        compiler,
        contracts_path,
        governance_sync,
        tracker_sync,
        update_sync,
        approval,
        toolchains,
        cargo_bin,
        network_max_message_bytes,
    } = config;

    let keys =
        keys.unwrap_or(KeyPair::Ed25519(Ed25519Signer::generate().unwrap()));

    let mut vec_dirs = vec![];
    let local_db = local_db.unwrap_or_else(|| {
        let dir =
            tempfile::tempdir().expect("Can not create temporal directory");
        let local_db = dir.path().to_path_buf();
        vec_dirs.push(dir);

        local_db
    });

    let ext_db = ext_db.unwrap_or_else(|| {
        let dir =
            tempfile::tempdir().expect("Can not create temporal directory");
        let ext_db = dir.path().to_path_buf();
        vec_dirs.push(dir);

        ext_db
    });

    let mut network_config = NetworkConfig::new(
        node_type,
        vec![listen_address.clone()],
        vec![],
        peers,
    );
    if let Some(cap) = network_max_message_bytes {
        network_config.max_app_message_bytes = cap;
    }

    let contracts_path = contracts_path.unwrap_or_else(|| {
        env::temp_dir().join(format!(
            "ave-test-contracts-{}-{}",
            process::id(),
            CONTRACTS_COUNTER.fetch_add(1, Ordering::SeqCst)
        ))
    });
    fs::create_dir_all(&contracts_path)
        .expect("Can not create contracts directory");

    let config = Config {
        is_service,
        only_clear_events,
        keypair_algorithm: KeyPairAlgorithm::Ed25519,
        hash_algorithm: HashAlgorithm::Blake3,
        internal_db: AveInternalDBConfig {
            db: AveInternalDBFeatureConfig::build(&local_db),
            ..Default::default()
        },
        external_db: AveExternalDBConfig {
            db: AveExternalDBFeatureConfig::build(&ext_db),
            ..Default::default()
        },
        network: network_config,
        contracts_path,
        safe_mode,
        always_accept,
        approval: approval.unwrap_or_default(),
        tracking_size: 100,
        #[cfg(feature = "test")]
        reconcile_page: reconcile_page.unwrap_or(256),
        sync: SyncConfig {
            ledger_batch_size: ledger_batch_size.unwrap_or(100),
            governance: governance_sync.unwrap_or(GovernanceSyncConfig {
                interval_secs: 10,
                sample_size: 3,
                response_timeout_secs: 5,
            }),
            tracker: tracker_sync.unwrap_or(TrackerSyncConfig {
                interval_secs: 10,
                page_size: 10,
                response_timeout_secs: 5,
                update_batch_size: 2,
                update_timeout_secs: 5,
            }),
            update: update_sync.unwrap_or_default(),
            reboot: RebootSyncConfig::default(),
        },
        // The field only exists in test builds (production nodes
        // compile in-process and have no compiler pool config).
        #[cfg(feature = "test")]
        compiler: compiler.unwrap_or_default(),
        toolchains: toolchains.unwrap_or_else(pinned_toolchains),
        cargo_bin,
        spec: None,
    };

    let crash_token = CancellationToken::new();
    let graceful_token = CancellationToken::new();
    let mut registry = Registry::default();

    let (api, runners) = Api::build(
        keys.clone(),
        config,
        sinks,
        &mut registry,
        "ave",
        graceful_token.clone(),
        crash_token,
    )
    .await?;

    Ok((
        NodeData {
            api,
            handler: runners,
            token: graceful_token,
            keys,
            listen_address,
        },
        vec_dirs,
    ))
}

#[allow(dead_code)]
pub async fn create_nodes_and_connections(
    config: CreateNodesAndConnectionsConfig,
) -> (Vec<NodeData>, Vec<TempDir>) {
    let CreateNodesAndConnectionsConfig {
        bootstrap,
        addressable,
        ephemeral,
        always_accept,
        is_service,
        only_clear_events,
        ledger_batch_size,
        reconcile_page,
        toolchains,
        tracker_sync,
        update_sync,
    } = config;

    let mut nodes: Vec<NodeData> = Vec::new();
    let mut dirs = vec![];

    let mut bootstrap_address = vec![];

    // Create Bootstrap nodes
    for connections in bootstrap.iter() {
        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let listen_address = format!("/memory/{}", port);

        bootstrap_address.push(listen_address.clone());

        let peers = connections
            .iter()
            .map(|&peer_idx| RoutingNode {
                peer_id: nodes[peer_idx].api.peer_id().to_string(),
                address: vec![bootstrap_address[peer_idx].clone()],
            })
            .collect();

        let (node, .., mut vec_dirs) = create_node(CreateNodeConfig {
            node_type: ave_network::NodeType::Bootstrap,
            listen_address: listen_address.clone(),
            peers,
            always_accept,
            is_service,
            only_clear_events,
            ledger_batch_size,
            reconcile_page,
            toolchains: toolchains.clone(),
            tracker_sync: tracker_sync.clone(),
            update_sync: update_sync.clone(),
            ..Default::default()
        })
        .await;
        dirs.append(&mut vec_dirs);

        node_running(&node.api).await.unwrap();
        nodes.push(node);
    }

    for connections in addressable.iter() {
        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let listen_address = format!("/memory/{}", port);

        let peers = connections
            .iter()
            .map(|&peer_idx| RoutingNode {
                peer_id: nodes[peer_idx].api.peer_id().to_string(),
                address: vec![bootstrap_address[peer_idx].clone()],
            })
            .collect();

        let (node, .., mut vec_dirs) = create_node(CreateNodeConfig {
            node_type: ave_network::NodeType::Addressable,
            listen_address: listen_address.clone(),
            peers,
            always_accept,
            is_service,
            only_clear_events,
            ledger_batch_size,
            reconcile_page,
            toolchains: toolchains.clone(),
            tracker_sync: tracker_sync.clone(),
            update_sync: update_sync.clone(),
            ..Default::default()
        })
        .await;
        dirs.append(&mut vec_dirs);

        node_running(&node.api).await.unwrap();
        nodes.push(node);
    }

    for connections in ephemeral.iter() {
        let port = PORT_COUNTER.fetch_add(1, Ordering::SeqCst);
        let listen_address = format!("/memory/{}", port);

        let peers = connections
            .iter()
            .map(|&peer_idx| RoutingNode {
                peer_id: nodes[peer_idx].api.peer_id().to_string(),
                address: vec![bootstrap_address[peer_idx].clone()],
            })
            .collect();

        let (node, .., mut vec_dirs) = create_node(CreateNodeConfig {
            node_type: ave_network::NodeType::Ephemeral,
            listen_address: listen_address.clone(),
            peers,
            always_accept,
            is_service,
            only_clear_events,
            ledger_batch_size,
            reconcile_page,
            toolchains: toolchains.clone(),
            tracker_sync: tracker_sync.clone(),
            update_sync: update_sync.clone(),
            ..Default::default()
        })
        .await;
        dirs.append(&mut vec_dirs);

        node_running(&node.api).await.unwrap();
        nodes.push(node);
    }

    (nodes, dirs)
}

/// Crea una governance en `owner_node` y lo autoriza en `other_nodes`.
/// Retorna el `governance_id` generado.
/// Correcto
#[allow(dead_code)]
pub async fn create_and_authorize_governance(
    owner_node: &Api,
    other_nodes: Vec<&Api>,
) -> DigestIdentifier {
    let request = EventRequest::Create(CreateRequest {
        name: Some("Governance Tests".to_owned()),
        description: Some("A description for Governance Tests".to_owned()),
        governance_id: DigestIdentifier::default(),
        schema_id: SchemaType::Governance,
        namespace: Namespace::new(),
    });
    let data = owner_node.own_request(request).await.unwrap();
    let governance_id = data.subject_id;
    wait_request(owner_node, data.request_id).await.unwrap();

    for node in other_nodes {
        node.authorize_governance(
            governance_id.clone(),
            ave_core::auth::AuthWitness::One(
                PublicKey::from_str(owner_node.public_key()).unwrap(),
            ),
        )
        .await
        .unwrap();
    }

    governance_id
}

#[allow(dead_code)]
pub async fn create_subject(
    node: &Api,
    governance_id: DigestIdentifier,
    schema_id: &str,
    namespace: &str,
    wait_request_state: bool,
) -> Result<(DigestIdentifier, DigestIdentifier), Box<dyn std::error::Error>> {
    let request = EventRequest::Create(CreateRequest {
        name: Some("A Subject".to_owned()),
        description: Some("A description for Subject".to_owned()),
        governance_id,
        schema_id: SchemaType::Type(schema_id.to_owned()),
        namespace: Namespace::from(namespace),
    });
    let response = node.own_request(request).await?;
    let subject_id = response.subject_id;

    if !wait_request_state {
        return Ok((subject_id, response.request_id));
    }

    let request_id = response.request_id;
    wait_request(node, request_id.clone()).await.unwrap();

    Ok((subject_id, request_id))
}

#[allow(dead_code)]
pub async fn emit_fact(
    node: &Api,
    subject_id: DigestIdentifier,
    payload_json: serde_json::Value,
    wait_request_state: bool,
) -> Result<DigestIdentifier, Box<dyn std::error::Error>> {
    let request = EventRequest::Fact(FactRequest {
        subject_id,
        payload: ValueWrapper(payload_json),
        viewpoints: Default::default(),
    });

    let response = node.own_request(request).await?;
    // state of request
    let request_id = response.request_id;

    if !wait_request_state {
        return Ok(request_id);
    }

    wait_request(node, request_id.clone()).await.unwrap();

    Ok(request_id)
}

#[allow(dead_code)]
pub async fn emit_fact_viewpoints(
    node: &Api,
    subject_id: DigestIdentifier,
    payload_json: serde_json::Value,
    viewpoints: BTreeSet<String>,
    wait_request_state: bool,
) -> Result<DigestIdentifier, Box<dyn std::error::Error>> {
    let request = EventRequest::Fact(FactRequest {
        subject_id,
        payload: ValueWrapper(payload_json),
        viewpoints,
    });

    let response = node.own_request(request).await?;
    // state of request
    let request_id = response.request_id;

    if !wait_request_state {
        return Ok(request_id);
    }

    wait_request(node, request_id.clone()).await.unwrap();

    Ok(request_id)
}

#[allow(dead_code)]
pub fn assert_tracker_fact_full(
    event: &RequestEventDB,
    expected_payload: serde_json::Value,
    expected_viewpoints: &[&str],
) {
    match event {
        RequestEventDB::TrackerFactFull {
            payload,
            viewpoints,
            ..
        } => {
            assert_eq!(payload, &expected_payload);
            assert_eq!(
                viewpoints,
                &expected_viewpoints
                    .iter()
                    .map(|viewpoint| viewpoint.to_string())
                    .collect::<Vec<_>>()
            );
        }
        event => panic!("unexpected fact event: {event:?}"),
    }
}

#[allow(dead_code)]
pub async fn emit_fact_signed(
    node: &Api,
    keys: &KeyPair,
    subject_id: DigestIdentifier,
    payload_json: serde_json::Value,
    wait_request_state: bool,
) -> Result<DigestIdentifier, Box<dyn std::error::Error>> {
    let request = EventRequest::Fact(FactRequest {
        subject_id,
        payload: ValueWrapper(payload_json),
        viewpoints: Default::default(),
    });

    let signature = Signature::new(&request, keys).unwrap();
    let signed_event = Signed::from_parts(request, signature);

    let response = node.external_request(signed_event).await?;
    // state of request
    let request_id = response.request_id;

    if !wait_request_state {
        return Ok(request_id);
    }

    wait_request(node, request_id.clone()).await.unwrap();

    Ok(request_id)
}

#[allow(dead_code)]
pub async fn get_subject(
    node: &Api,
    subject_id: DigestIdentifier,
    sn: Option<u64>,
    timeout: bool,
) -> Result<SubjectDB, Box<dyn std::error::Error>> {
    // Iterations without progress (same sn or node unreachable).
    // Advancing toward the target resets the budget, so slowness
    // under load never fails: only a stuck subject times out.
    let mut count = 0;
    let mut last_sn: Option<u64> = None;
    let started = tokio::time::Instant::now();
    loop {
        if let Ok(state) = node.get_subject_state(subject_id.clone()).await {
            if let Some(sn) = sn {
                if sn == state.sn {
                    return Ok(state);
                }
                if last_sn.is_some_and(|last| last != state.sn) {
                    count = 0;
                }
                last_sn = Some(state.sn);
                if (timeout && count > 100) || started.elapsed() >= WAIT_TIMEOUT
                {
                    return Err(format!(
                        "timeout waiting for subject {} at sn {}, actual sn {}",
                        subject_id, sn, state.sn
                    )
                    .into());
                }
            } else {
                return Ok(state);
            }
        } else if (timeout && count > 100) || started.elapsed() >= WAIT_TIMEOUT
        {
            return Err(format!(
                "timeout waiting for subject {} at sn {:?}",
                subject_id, sn
            )
            .into());
        }

        tokio::time::sleep(Duration::from_millis(300)).await;
        count += 1;
    }
}

#[allow(dead_code)]
pub async fn get_events(
    node: &Api,
    subject_id: DigestIdentifier,
    expected_len: usize,
    timeout: bool,
) -> Result<Vec<LedgerDB>, Box<dyn std::error::Error>> {
    // Iterations without progress (same event count). Appends reset
    // the budget: slowness under load never fails, only a stuck
    // ledger times out.
    let mut count = 0;
    let mut last_len: Option<usize> = None;
    let started = tokio::time::Instant::now();
    loop {
        if let Ok(state) = node
            .get_events(
                subject_id.clone(),
                EventsQuery {
                    quantity: Some(expected_len.max(1000) as u64),
                    ..Default::default()
                },
            )
            .await
        {
            if state.events.len() == expected_len {
                return Ok(state.events);
            }
            if last_len.is_some_and(|last| last != state.events.len()) {
                count = 0;
            }
            last_len = Some(state.events.len());
            if (timeout && count > 100) || started.elapsed() >= WAIT_TIMEOUT {
                return Err(format!(
                    "timeout waiting for events {} at len {}, actual len {}",
                    subject_id,
                    expected_len,
                    state.events.len()
                )
                .into());
            }
        } else if (timeout && count > 100) || started.elapsed() >= WAIT_TIMEOUT
        {
            return Err(format!(
                "timeout waiting for events {} at len {}",
                subject_id, expected_len
            )
            .into());
        }

        tokio::time::sleep(Duration::from_millis(300)).await;
        count += 1;
    }
}

#[allow(dead_code)]
pub async fn get_abort_request(
    node: &Api,
    subject_id: DigestIdentifier,
    request_id: DigestIdentifier,
) -> Result<PaginatorAborts, Box<dyn std::error::Error>> {
    let started = tokio::time::Instant::now();
    loop {
        let last_error = match node
            .get_aborts(
                subject_id.clone(),
                AbortsQuery {
                    request_id: Some(request_id.to_string()),
                    sn: None,
                    quantity: None,
                    page: None,
                    reverse: None,
                },
            )
            .await
        {
            Ok(state) => return Ok(state),
            Err(error) => error.to_string(),
        };
        if started.elapsed() >= WAIT_TIMEOUT {
            return Err(format!(
                "timeout waiting for abort query of {request_id}: {last_error}"
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

#[allow(dead_code)]
pub async fn wait_request_state(
    node: &Api,
    request_id: DigestIdentifier,
    request_state: Option<RequestState>,
) -> Result<RequestState, Box<dyn std::error::Error>> {
    let started = tokio::time::Instant::now();
    let mut last_state = None;
    let mut last_error: Option<String> = None;
    loop {
        match node.get_request_state(request_id.clone()).await {
            Ok(state) => {
                last_state = Some(state.state.clone());
                if let Some(request_state) = request_state.clone() {
                    match (request_state.clone(), state.state.clone()) {
                        (RequestState::InQueue, RequestState::InQueue)
                        | (RequestState::Handling, RequestState::Handling)
                        | (
                            RequestState::Invalid { .. },
                            RequestState::Invalid { .. },
                        )
                        | (
                            RequestState::Abort { .. },
                            RequestState::Abort { .. },
                        )
                        | (RequestState::Reboot, RequestState::Reboot)
                        | (
                            RequestState::RebootDiff { .. },
                            RequestState::RebootDiff { .. },
                        )
                        | (
                            RequestState::RebootTimeOut { .. },
                            RequestState::RebootTimeOut { .. },
                        )
                        | (
                            RequestState::Evaluation,
                            RequestState::Evaluation,
                        )
                        | (RequestState::Approval, RequestState::Approval)
                        | (
                            RequestState::Validation,
                            RequestState::Validation,
                        )
                        | (
                            RequestState::Distribution,
                            RequestState::Distribution,
                        )
                        | (RequestState::Finish, RequestState::Finish) => {
                            return Ok(state.state);
                        }
                        // Terminal states never transition: waiting for
                        // anything else while the request already finished,
                        // aborted or was invalidated can not succeed no
                        // matter the load — fail fast instead of hanging
                        // forever and hiding the real outcome.
                        (_, RequestState::Finish)
                        | (_, RequestState::Abort { .. })
                        | (_, RequestState::Invalid { .. }) => {
                            panic!(
                                "request {:?} ended in {:?}, waited for {:?}",
                                request_id, state.state, request_state
                            );
                        }
                        _ => {}
                    }
                } else {
                    return Ok(state.state);
                }
            }
            Err(error) => last_error = Some(error.to_string()),
        }
        if started.elapsed() >= WAIT_TIMEOUT {
            return Err(format!(
                "timeout waiting for request {request_id} at {:?}; last state: {last_state:?}; last error: {}",
                request_state,
                last_error.as_deref().unwrap_or("<none>")
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/*
    Abort,
    InQueue,
    Invalid,
    Finish,
    Reboot,
    Evaluation,
    Approval,
    Validation,
    Distribution
*/
pub async fn wait_request(
    node: &Api,
    request_id: DigestIdentifier,
) -> Result<(), Box<dyn std::error::Error>> {
    let started = tokio::time::Instant::now();
    let mut last_state = None;
    let mut last_error: Option<String> = None;
    loop {
        match node.get_request_state(request_id.clone()).await {
            Ok(state) => {
                last_state = Some(state.state.clone());
                match state.state {
                    RequestState::Abort { .. }
                    | RequestState::Invalid { .. }
                    | RequestState::Finish => break,
                    _ => {}
                }
            }
            Err(error) => last_error = Some(error.to_string()),
        }
        if started.elapsed() >= WAIT_TIMEOUT {
            return Err(format!(
                "timeout waiting for request {request_id}; last state: {last_state:?}; last error: {}",
                last_error.as_deref().unwrap_or("<none>")
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    // Side effects ordered before Finish are already durable when the
    // tracking state becomes terminal; callers that inspect a sink poll
    // for the concrete event instead of sleeping here.
    Ok(())
}

#[allow(dead_code)]
pub async fn node_running(
    node: &Api,
) -> Result<(), Box<dyn std::error::Error>> {
    let started = tokio::time::Instant::now();
    let mut last_error: Option<String> = None;
    loop {
        match node.get_network_state().await {
            Ok(MonitorNetworkState::Running) => break,
            Ok(_) => {}
            Err(error) => last_error = Some(error.to_string()),
        }
        if started.elapsed() >= WAIT_TIMEOUT {
            return Err(format!(
                "timeout waiting for network Running: {}",
                last_error.as_deref().unwrap_or("<none>")
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    Ok(())
}

#[allow(dead_code)]
pub async fn emit_transfer(
    node: &Api,
    subject_id: DigestIdentifier,
    new_owner: PublicKey,
    wait_request_state: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let request = EventRequest::Transfer(TransferRequest {
        subject_id,
        new_owner,
    });

    let response = node.own_request(request).await?;
    // state of request
    if !wait_request_state {
        return Ok(());
    }

    let request_id = response.request_id;
    wait_request(node, request_id.clone()).await.unwrap();

    Ok(())
}

#[allow(dead_code)]
pub async fn emit_approve(
    node: &Api,
    governance_id: DigestIdentifier,
    res: ApprovalStateRes,
    request_id: DigestIdentifier,
    wait_request_state: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Bind the vote to the exact pending request: fetch its
    // collection coordinates first (poll: the collecting validator
    // registers it asynchronously), then approve with them so a
    // replaced request conflicts instead of receiving the vote.
    // Concurrent collections can supersede the stored request
    // between fetch and vote; that is a stale read, not a lost
    // vote, so re-fetch and retry a few times (compare-and-swap).
    let mut attempts_left = 10usize;
    loop {
        let stored = {
            let started = tokio::time::Instant::now();
            loop {
                let last_seen = match node
                    .get_approval(governance_id.clone(), None)
                    .await
                {
                    Ok(Some(stored))
                        if stored.request_id == request_id.to_string() =>
                    {
                        break stored;
                    }
                    Ok(Some(other)) => format!(
                        "request {} in state {:?}",
                        other.request_id, other.state
                    ),
                    Ok(None) => "<none>".to_owned(),
                    Err(error) => error.to_string(),
                };
                if started.elapsed() >= Duration::from_secs(30) {
                    return Err(format!(
                        "approval collection for request {request_id} not registered in time; last seen: {last_seen}"
                    )
                    .into());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        match node
            .approve(
                governance_id.clone(),
                res.clone(),
                stored.request_id,
                stored.version,
                stored.request.issued_at.as_nanos(),
            )
            .await
        {
            Ok(_) => break,
            Err(e)
                if attempts_left > 0
                    && matches!(
                        &e,
                        ave_core::error::Error::InvalidApprovalState(
                            description
                        ) if description.starts_with(
                            ave_core::request::error::APPROVAL_CONFLICT_PREFIX
                        )
                    ) =>
            {
                attempts_left -= 1;
                continue;
            }
            Err(e) => return Err(e.into()),
        }
    }

    // state of request
    if !wait_request_state {
        return Ok(());
    }

    let started = tokio::time::Instant::now();
    let mut last_state = None;
    let mut last_error: Option<String> = None;
    loop {
        match node.get_request_state(request_id.clone()).await {
            Ok(state) => {
                last_state = Some(state.state.clone());
                match state.state {
                    RequestState::Approval
                    | RequestState::Abort { .. }
                    | RequestState::Invalid { .. }
                    | RequestState::Finish => break,
                    _ => {}
                }
            }
            Err(error) => last_error = Some(error.to_string()),
        }
        if started.elapsed() >= WAIT_TIMEOUT {
            return Err(format!(
                "timeout after approve for request {request_id}; last state: {last_state:?}; last error: {}",
                last_error.as_deref().unwrap_or("<none>")
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    Ok(())
}

#[allow(dead_code)]
pub async fn emit_confirm(
    node: &Api,
    subject_id: DigestIdentifier,
    new_name: Option<String>,
    wait_request_state: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let request = EventRequest::Confirm(ConfirmRequest {
        subject_id,
        name_old_owner: new_name,
    });
    let response = node.own_request(request).await?;
    // state of request
    if !wait_request_state {
        return Ok(());
    }

    let request_id = response.request_id;
    wait_request(node, request_id.clone()).await.unwrap();

    Ok(())
}

#[allow(dead_code)]
pub async fn emit_reject(
    node: &Api,
    subject_id: DigestIdentifier,
    wait_request_state: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let request = EventRequest::Reject(RejectRequest { subject_id });
    let response = node.own_request(request).await?;
    // state of request
    if !wait_request_state {
        return Ok(());
    }

    let request_id = response.request_id;
    wait_request(node, request_id.clone()).await.unwrap();

    Ok(())
}

#[allow(dead_code)]
pub async fn emit_eol(
    node: &Api,
    subject_id: DigestIdentifier,
    wait_request_state: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let request = EventRequest::EOL(EOLRequest { subject_id });
    let response = node.own_request(request).await?;
    // state of request
    if !wait_request_state {
        return Ok(());
    }

    let request_id = response.request_id;
    wait_request(node, request_id.clone()).await.unwrap();

    Ok(())
}

#[allow(dead_code)]
pub fn assert_tracker_fact_opaque(
    event: &RequestEventDB,
    expected_viewpoints: &[&str],
) -> Result<(), String> {
    match event {
        RequestEventDB::TrackerFactOpaque { viewpoints, .. } => {
            let expected = expected_viewpoints
                .iter()
                .map(|viewpoint| viewpoint.to_string())
                .collect::<Vec<_>>();
            if viewpoints != &expected {
                return Err(format!(
                    "unexpected opaque viewpoints: got {:?}, expected {:?}",
                    viewpoints, expected
                ));
            }
            Ok(())
        }
        event => Err(format!("unexpected opaque fact event: {event:?}")),
    }
}

#[allow(dead_code)]
pub fn assert_tracker_visibility(
    state: &SubjectDB,
    expected_mode: TrackerVisibilityModeDB,
    expected_stored: Vec<TrackerStoredVisibilityRangeDB>,
    expected_events: Vec<TrackerEventVisibilityRangeDB>,
) -> Result<(), String> {
    let visibility = state.tracker_visibility.as_ref().ok_or_else(|| {
        "tracker subjects must expose tracker_visibility".to_owned()
    })?;

    if visibility.mode != expected_mode {
        return Err(format!(
            "unexpected tracker visibility mode: got {:?}, expected {:?}",
            visibility.mode, expected_mode
        ));
    }

    if visibility.stored_ranges != expected_stored {
        return Err(format!(
            "unexpected stored visibility ranges: got {:?}, expected {:?}",
            visibility.stored_ranges, expected_stored
        ));
    }

    if visibility.event_ranges != expected_events {
        return Err(format!(
            "unexpected event visibility ranges: got {:?}, expected {:?}",
            visibility.event_ranges, expected_events
        ));
    }

    Ok(())
}

// Contract fixtures live in `ave_core::test_contracts` (single source
// of truth, shared with unit tests); re-exported here so suites keep
// using `common::EXAMPLE_CONTRACT` etc.
#[allow(unused_imports)]
pub use ave_core::test_contracts::*;

#[track_caller]
#[allow(dead_code)]
pub fn assert_governance_properties_eq(
    actual: Value,
    expected: GovernanceData,
) {
    let actual: GovernanceData = from_value(actual).unwrap();
    assert_eq!(actual, expected);
}

#[track_caller]
#[allow(dead_code)]
pub fn governance_properties(actual: Value) -> GovernanceData {
    from_value(actual).unwrap()
}

#[allow(dead_code)]
pub async fn wait_sink_events(
    node: &ave_core::Api,
    subject_id: DigestIdentifier,
    expected_len: usize,
) -> Result<Vec<DataToSink>, Box<dyn Error>> {
    let started = tokio::time::Instant::now();
    loop {
        let page = node
            .get_sink_events(
                subject_id.clone(),
                SinkEventsQuery {
                    from_sn: Some(0),
                    to_sn: None,
                    limit: Some(100),
                },
            )
            .await?;

        if page.events.len() == expected_len {
            return Ok(page.events);
        }

        if started.elapsed() >= WAIT_TIMEOUT {
            return Err(format!(
                "timeout waiting for sink events for subject {} at len {}, actual len {}",
                subject_id,
                expected_len,
                page.events.len()
            )
            .into());
        }

        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// Espera acotada a que el artefacto wasm de un schema exista en disco y
// devuelve sus bytes.
#[allow(dead_code)]
pub async fn wait_artifact_bytes(
    contracts_path: &std::path::Path,
    artifact_name: &str,
) -> Vec<u8> {
    // persist_artifact (compilation/pipeline.rs) escribe contract.wasm
    // PRIMERO y contract.cwasm después: un wasm legible puede ser un
    // prefijo en plena escritura. Exigir el cwasm garantiza que la
    // escritura del wasm ya terminó.
    let dir = contracts_path.join("contracts").join(artifact_name);
    let path = dir.join("contract.wasm");
    let precompiled = dir.join("contract.cwasm");
    let started = tokio::time::Instant::now();
    loop {
        if precompiled.exists()
            && let Ok(bytes) = fs::read(&path)
        {
            return bytes;
        }
        assert!(
            started.elapsed() < WAIT_TIMEOUT,
            "timeout waiting for artifact {}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

// Espera acotada a que el artefacto wasm de un schema exista en disco
// con exactamente los bytes esperados (cubre el caso tampered: el
// fichero existe con basura hasta que el refetch lo reemplaza).
#[allow(dead_code)]
pub async fn wait_artifact_bytes_eq(
    contracts_path: &std::path::Path,
    artifact_name: &str,
    expected: &[u8],
) {
    // Misma carrera que wait_artifact_bytes: exigir el cwasm (escrito
    // después del wasm) antes de comparar.
    let dir = contracts_path.join("contracts").join(artifact_name);
    let path = dir.join("contract.wasm");
    let precompiled = dir.join("contract.cwasm");
    let started = tokio::time::Instant::now();
    loop {
        if precompiled.exists()
            && let Ok(bytes) = fs::read(&path)
            && bytes == expected
        {
            return;
        }
        assert!(
            started.elapsed() < WAIT_TIMEOUT,
            "timeout waiting for artifact {} with expected bytes",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}
