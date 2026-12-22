use ave_common::Error as CommonError;
use libp2p::{
    Multiaddr, PeerId,
    swarm::{CloseConnection, ConnectionDenied, NetworkBehaviour, ToSwarm},
};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt,
    pin::Pin,
    str::FromStr,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::{
    sync::mpsc::{self, Receiver},
    time::{Instant, MissedTickBehavior, interval},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::{
    RoutingNode, metrics::NetworkMetrics, utils::request_update_lists,
};

const TARGET: &str = "ave::network::control";
const fn default_request_timeout() -> Duration {
    Duration::from_secs(5)
}
const fn default_max_concurrent_requests() -> usize {
    8
}

/// Configuration for the control list behaviour.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    /// Activate allow and block lists
    enable: bool,

    /// Nodes allowed to make and receive connections
    allow_list: Vec<String>,

    /// Nodes that are not allowed to make and receive connections
    block_list: Vec<String>,

    /// Services where the node will go to query the list of allowed nodes.
    service_allow_list: Vec<String>,

    /// Servicse where the node will go to query the list of blocked nodes.
    service_block_list: Vec<String>,

    /// Time interval to be used for queries updating the lists
    #[serde(deserialize_with = "deserialize_duration_secs")]
    interval_request: Duration,

    /// Timeout for each allow/block list HTTP request.
    #[serde(
        default = "default_request_timeout",
        deserialize_with = "deserialize_duration_secs"
    )]
    request_timeout: Duration,

    /// Maximum number of concurrent HTTP requests when refreshing control lists.
    /// `0` is treated as `1` (sequential requests).
    #[serde(default = "default_max_concurrent_requests")]
    max_concurrent_requests: usize,
}

fn deserialize_duration_secs<'de, D>(
    deserializer: D,
) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    let u: u64 = u64::deserialize(deserializer)?;
    Ok(Duration::from_secs(u))
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enable: Default::default(),
            allow_list: Default::default(),
            block_list: Default::default(),
            service_allow_list: Default::default(),
            service_block_list: Default::default(),
            interval_request: Duration::from_secs(60),
            request_timeout: default_request_timeout(),
            max_concurrent_requests: default_max_concurrent_requests(),
        }
    }
}

impl Config {
    /// Validates the control list configuration, returning an error describing
    /// the first invalid value found.
    pub fn validate(&self) -> Result<(), CommonError> {
        if self.interval_request.as_secs() == 0 {
            return Err(CommonError::InvalidConfiguration {
                component: "control_list.interval_request".to_string(),
                reason: "must be greater than zero seconds".to_string(),
            });
        }
        if self.request_timeout.as_secs() == 0 {
            return Err(CommonError::InvalidConfiguration {
                component: "control_list.request_timeout".to_string(),
                reason: "must be greater than zero seconds".to_string(),
            });
        }
        if self.request_timeout > self.interval_request {
            return Err(CommonError::InvalidConfiguration {
                component: "control_list.request_timeout".to_string(),
                reason: format!(
                    "must be <= control_list.interval_request ({:?})",
                    self.interval_request
                ),
            });
        }

        for (i, peer_id) in self.allow_list.iter().enumerate() {
            if peer_id.is_empty() {
                return Err(CommonError::InvalidConfiguration {
                    component: format!("control_list.allow_list[{i}]"),
                    reason: "must not be empty".to_string(),
                });
            }
            if peer_id.parse::<PeerId>().is_err() {
                return Err(CommonError::InvalidConfiguration {
                    component: format!("control_list.allow_list[{i}]"),
                    reason: format!("not a valid peer id: {peer_id}"),
                });
            }
        }

        for (i, peer_id) in self.block_list.iter().enumerate() {
            if peer_id.is_empty() {
                return Err(CommonError::InvalidConfiguration {
                    component: format!("control_list.block_list[{i}]"),
                    reason: "must not be empty".to_string(),
                });
            }
            if peer_id.parse::<PeerId>().is_err() {
                return Err(CommonError::InvalidConfiguration {
                    component: format!("control_list.block_list[{i}]"),
                    reason: format!("not a valid peer id: {peer_id}"),
                });
            }
        }

        for (i, url) in self.service_allow_list.iter().enumerate() {
            if url.is_empty() {
                return Err(CommonError::InvalidConfiguration {
                    component: format!("control_list.service_allow_list[{i}]"),
                    reason: "must not be empty".to_string(),
                });
            }
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(CommonError::InvalidConfiguration {
                    component: format!("control_list.service_allow_list[{i}]"),
                    reason: format!("must be an http/https URL, got {url}"),
                });
            }
        }

        for (i, url) in self.service_block_list.iter().enumerate() {
            if url.is_empty() {
                return Err(CommonError::InvalidConfiguration {
                    component: format!("control_list.service_block_list[{i}]"),
                    reason: "must not be empty".to_string(),
                });
            }
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(CommonError::InvalidConfiguration {
                    component: format!("control_list.service_block_list[{i}]"),
                    reason: format!("must be an http/https URL, got {url}"),
                });
            }
        }

        let allow: HashSet<&str> =
            self.allow_list.iter().map(|peer| peer.trim()).collect();
        let block: HashSet<&str> =
            self.block_list.iter().map(|peer| peer.trim()).collect();
        if let Some(peer) = allow.intersection(&block).next() {
            return Err(CommonError::InvalidConfiguration {
                component: "control_list".to_string(),
                reason: format!(
                    "peer present in both allow_list and block_list: {peer}"
                ),
            });
        }

        Ok(())
    }
}

/// Control List Settings
impl Config {
    /// Set enable
    pub const fn with_enable(mut self, enable: bool) -> Self {
        self.enable = enable;
        self
    }

    /// Set allow list
    pub fn with_allow_list(mut self, allow_list: Vec<String>) -> Self {
        self.allow_list = allow_list;
        self
    }

    /// Set block list
    pub fn with_block_list(mut self, block_list: Vec<String>) -> Self {
        self.block_list = block_list;
        self
    }

    /// Set Service list to consult allow list
    pub fn with_service_allow_list(
        mut self,
        service_allow_list: Vec<String>,
    ) -> Self {
        self.service_allow_list = service_allow_list;
        self
    }

    /// Set Service list to consult block list
    pub fn with_service_block_list(
        mut self,
        service_block_list: Vec<String>,
    ) -> Self {
        self.service_block_list = service_block_list;
        self
    }

    /// Set interval request
    pub const fn with_interval_request(mut self, interval: Duration) -> Self {
        self.interval_request = interval;
        self
    }

    /// Set request timeout.
    pub const fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Set max concurrent requests. `0` is treated as `1` at runtime.
    pub const fn with_max_concurrent_requests(mut self, value: usize) -> Self {
        self.max_concurrent_requests = value;
        self
    }

    /// Set interval request
    pub const fn get_interval_request(&self) -> Duration {
        self.interval_request
    }

    /// Get request timeout
    pub const fn get_request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Get max concurrent requests configured value.
    /// Runtime uses at least one concurrent request.
    pub const fn get_max_concurrent_requests(&self) -> usize {
        self.max_concurrent_requests
    }

    /// Get enable
    pub const fn get_enable(&self) -> bool {
        self.enable
    }

    /// Get allow list
    pub fn get_allow_list(&self) -> Vec<String> {
        self.allow_list.clone()
    }

    /// Get block list
    pub fn get_block_list(&self) -> Vec<String> {
        self.block_list.clone()
    }

    /// Get Service list to consult allow list
    pub fn get_service_allow_list(&self) -> Vec<String> {
        self.service_allow_list.clone()
    }
    /// Get Service list to consult block list
    pub fn get_service_block_list(&self) -> Vec<String> {
        self.service_block_list.clone()
    }
}

/// Merges fresh service results into per-source memory: successes
/// replace that source, failures retain the previous value.
fn merge_last_good(
    memory: &mut HashMap<String, Vec<String>>,
    detailed: Vec<(String, Option<Vec<String>>)>,
) -> Vec<String> {
    for (service, result) in detailed {
        if let Some(peers) = result {
            memory.insert(service, peers);
        }
    }
    memory.values().flat_map(|peers| peers.clone()).collect()
}

pub fn build_control_lists_updaters(
    config: &Config,
    graceful_token: CancellationToken,
    crash_token: CancellationToken,
    metrics: Option<Arc<NetworkMetrics>>,
) -> Option<Receiver<Event>> {
    if config.enable {
        debug!(
            target: TARGET,
            msg_type = "ControlList",
            "control list enabled"
        );

        let (sender, receiver) = mpsc::channel(8);
        let update_interval = config.interval_request;
        let service_allow = config.service_allow_list.clone();
        let service_block = config.service_block_list.clone();
        let metrics_updater = metrics;
        let request_timeout = config.request_timeout;
        let max_concurrent_requests = config.max_concurrent_requests;

        tokio::spawn(async move {
            let client = match reqwest::Client::builder()
                .connect_timeout(request_timeout)
                .build()
            {
                Ok(client) => client,
                Err(e) => {
                    warn!(
                        target: TARGET,
                        msg_type = "ControlList",
                        error = %e,
                        "failed to build control-list http client,
                        falling back to default client"
                    );
                    reqwest::Client::new()
                }
            };

            let mut last_allow_success: Option<Instant> = None;
            let mut last_block_success: Option<Instant> = None;
            let mut last_allow: HashMap<String, Vec<String>> = HashMap::new();
            let mut last_block: HashMap<String, Vec<String>> = HashMap::new();
            let mut ticker = interval(update_interval);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            // Keep previous semantics: first update happens after `interval`.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let started_at = Instant::now();
                        let (
                    (detailed_allow, detailed_block),
                    (successful_allow, successful_block),
                ) = request_update_lists(
                    client.clone(),
                    service_allow.clone(),
                    service_block.clone(),
                    request_timeout,
                    max_concurrent_requests,
                    graceful_token.clone(),
                    crash_token.clone()
                )
                .await;
                        if let Some(metrics) = metrics_updater.as_deref() {
                            metrics.observe_control_list_updater_duration_seconds(
                                started_at.elapsed().as_secs_f64(),
                            );
                        }

                        let now = Instant::now();

                // Keep last good value per source: a failed source
                // retains its previous entries instead of clearing them.
                // If at least 1 update of the list was possible
                if successful_allow != 0 {
                    let vec_allow_peers =
                        merge_last_good(&mut last_allow, detailed_allow);
                    last_allow_success = Some(now);
                    if let Err(e) = sender.send(Event::AllowListUpdated(vec_allow_peers)).await {
                        debug!(
                            target: TARGET,
                            msg_type = "ControlList",
                            error = %e,
                            "allow-list update dropped: channel closed"
                        );
                    }
                } else {
                    warn!(
                        target: TARGET,
                        msg_type = "ControlList",
                        "allow-list not updated: no service responded"
                    );
                }

                // If at least 1 update of the list was possible
                if successful_block != 0 {
                    let vec_block_peers =
                        merge_last_good(&mut last_block, detailed_block);
                    last_block_success = Some(now);
                    if let Err(e) = sender.send(Event::BlockListUpdated(vec_block_peers)).await {
                        debug!(
                            target: TARGET,
                            msg_type = "ControlList",
                            error = %e,
                            "block-list update dropped: channel closed"
                        );
                    }
                } else {
                    warn!(
                        target: TARGET,
                        msg_type = "ControlList",
                        "block-list not updated: no service responded"
                    );
                }

                if let Some(metrics) = metrics_updater.as_deref() {
                    let allow_age = last_allow_success
                        .map_or(-1, |t| now.duration_since(t).as_secs() as i64);
                    metrics
                        .set_control_list_allow_last_success_age_seconds(allow_age);

                    let block_age = last_block_success
                        .map_or(-1, |t| now.duration_since(t).as_secs() as i64);
                    metrics
                        .set_control_list_block_last_success_age_seconds(block_age);
                }
                    }
                    _ = graceful_token.clone().cancelled_owned() => {
                        debug!(
                            target: TARGET,
                            msg_type = "ControlList",
                            "control list updater stopped"
                        );
                        break;
                    }
                    _ = crash_token.clone().cancelled_owned() => {
                        debug!(
                            target: TARGET,
                            msg_type = "ControlList",
                            "control list updater stopped"
                        );
                        break;
                    }
                };
            }
        });

        Some(receiver)
    } else {
        None
    }
}

#[derive(Default, Debug)]
pub struct Behaviour {
    allow_peers: HashSet<PeerId>,
    block_peers: HashSet<PeerId>,
    local_allow: HashSet<PeerId>,
    local_block: HashSet<PeerId>,
    remote_allow: HashSet<PeerId>,
    remote_block: HashSet<PeerId>,
    close_connections: VecDeque<PeerId>,
    enable: bool,
    receiver: Option<Receiver<Event>>,
    metrics: Option<Arc<NetworkMetrics>>,
}

impl Behaviour {
    /// Creates a new control list `Behaviour`.
    pub fn new(
        config: Config,
        boot_nodes: &[RoutingNode],
        receiver: Option<Receiver<Event>>,
        metrics: Option<Arc<NetworkMetrics>>,
    ) -> Self {
        if config.enable {
            let mut full_allow_list = config.allow_list.clone();
            for node in boot_nodes {
                full_allow_list.push(node.peer_id.clone());
            }

            let local_allow: HashSet<PeerId> = HashSet::from_iter(
                full_allow_list
                    .iter()
                    .filter_map(|e| PeerId::from_str(e).ok()),
            );
            let local_block: HashSet<PeerId> = HashSet::from_iter(
                config
                    .block_list
                    .iter()
                    .filter_map(|e| PeerId::from_str(e).ok()),
            );
            let behaviour = Self {
                enable: true,
                allow_peers: local_allow.clone(),
                block_peers: local_block.clone(),
                local_allow,
                local_block,
                receiver,
                metrics,
                ..Default::default()
            };

            if let Some(metrics) = behaviour.metrics.as_deref() {
                metrics.set_control_list_allow_peers(
                    behaviour.allow_peers.len() as i64,
                );
                metrics.set_control_list_block_peers(
                    behaviour.block_peers.len() as i64,
                );
                metrics.set_control_list_allow_last_success_age_seconds(-1);
                metrics.set_control_list_block_last_success_age_seconds(-1);
            }

            behaviour
        } else {
            let behaviour = Self {
                metrics,
                ..Default::default()
            };

            if let Some(metrics) = behaviour.metrics.as_deref() {
                metrics.set_control_list_allow_peers(0);
                metrics.set_control_list_block_peers(0);
                metrics.set_control_list_allow_last_success_age_seconds(-1);
                metrics.set_control_list_block_last_success_age_seconds(-1);
            }

            behaviour
        }
    }

    /// Method that update allow list
    fn update_allow_peers(&mut self, new_list: &[String]) {
        // Remote peers are merged with local entries, never replacing them.
        let remote: HashSet<PeerId> = HashSet::from_iter(
            new_list
                .to_vec()
                .iter()
                .filter_map(|e| PeerId::from_str(e).ok()),
        );

        let effective: HashSet<PeerId> =
            self.local_allow.union(&remote).cloned().collect();
        let close_peers: Vec<PeerId> =
            self.allow_peers.difference(&effective).cloned().collect();
        self.close_connections.extend(close_peers);
        self.remote_allow = remote;
        self.allow_peers = effective;
        if let Some(metrics) = self.metrics.as_deref() {
            metrics.set_control_list_allow_peers(self.allow_peers.len() as i64);
        }
    }

    /// Method that update block list
    fn update_block_peers(&mut self, new_list: &[String]) {
        // Remote blocks are merged with local entries, never replacing them.
        let remote: HashSet<PeerId> = HashSet::from_iter(
            new_list
                .to_vec()
                .iter()
                .filter_map(|e| PeerId::from_str(e).ok()),
        );

        let effective: HashSet<PeerId> =
            self.local_block.union(&remote).cloned().collect();
        let new_blocked: Vec<PeerId> =
            effective.difference(&self.block_peers).cloned().collect();
        self.close_connections.extend(new_blocked);
        self.remote_block = remote;
        self.block_peers = effective;
        if let Some(metrics) = self.metrics.as_deref() {
            metrics.set_control_list_block_peers(self.block_peers.len() as i64);
        }
    }

    /// Method that check if a peer is in allow list
    fn check_allow(&self, peer: &PeerId) -> Result<(), ConnectionDenied> {
        if self.allow_peers.contains(peer) {
            return Ok(());
        }

        if let Some(metrics) = &self.metrics {
            metrics.observe_control_list_denied("not_allowed");
        }
        debug!(
            target: TARGET,
            msg_type = "ControlList",
            peer_id = %peer,
            "connection denied: peer not in allow list"
        );
        Err(ConnectionDenied::new(NotAllowed { peer: *peer }))
    }

    /// Method that check if a peer is in block list
    fn check_block(&self, peer: &PeerId) -> Result<(), ConnectionDenied> {
        if !self.block_peers.contains(peer) {
            return Ok(());
        }

        if let Some(metrics) = &self.metrics {
            metrics.observe_control_list_denied("blocked");
        }
        debug!(
            target: TARGET,
            msg_type = "ControlList",
            peer_id = %peer,
            "connection denied: peer is blocked"
        );
        Err(ConnectionDenied::new(Blocked { peer: *peer }))
    }

    /// Method that check all List
    fn check_lists(&self, peer: &PeerId) -> Result<(), ConnectionDenied> {
        if self.enable {
            self.check_block(peer)?;
            self.check_allow(peer)?;
        }

        Ok(())
    }
}

/// A connection to this peer is not explicitly allowed and was thus [`denied`](ConnectionDenied).
#[derive(Debug)]
pub struct NotAllowed {
    peer: PeerId,
}

impl fmt::Display for NotAllowed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer {} is not in the allow list", self.peer)
    }
}

impl std::error::Error for NotAllowed {}

/// A connection to this peer was explicitly blocked and was thus [`denied`](ConnectionDenied).
#[derive(Debug)]
pub struct Blocked {
    peer: PeerId,
}

impl fmt::Display for Blocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer {} is in the block list", self.peer)
    }
}

impl std::error::Error for Blocked {}

/// Event Struct for implement control list Behaviour in main Behaviour
#[derive(Debug)]
pub enum Event {
    AllowListUpdated(Vec<String>),
    BlockListUpdated(Vec<String>),
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = crate::utils::InertConnectionHandler;
    type ToSwarm = Event;

    fn handle_established_inbound_connection(
        &mut self,
        _connection_id: libp2p::swarm::ConnectionId,
        peer: PeerId,
        _: &libp2p::Multiaddr,
        _: &libp2p::Multiaddr,
    ) -> Result<libp2p::swarm::THandler<Self>, ConnectionDenied> {
        self.check_lists(&peer)?;

        Ok(crate::utils::InertConnectionHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        _: libp2p::swarm::ConnectionId,
        peer: Option<PeerId>,
        _: &[libp2p::Multiaddr],
        _: libp2p::core::Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        if let Some(peer) = peer {
            self.check_lists(&peer)?;
        }

        Ok(vec![])
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: libp2p::swarm::ConnectionId,
        peer: PeerId,
        _: &libp2p::Multiaddr,
        _: libp2p::core::Endpoint,
        _: libp2p::core::transport::PortUse,
    ) -> Result<libp2p::swarm::THandler<Self>, ConnectionDenied> {
        self.check_lists(&peer)?;

        Ok(crate::utils::InertConnectionHandler)
    }

    fn on_swarm_event(&mut self, _: libp2p::swarm::FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: libp2p::swarm::ConnectionId,
        _: libp2p::swarm::THandlerOutEvent<Self>,
    ) {
    }

    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<
        libp2p::swarm::ToSwarm<
            Self::ToSwarm,
            libp2p::swarm::THandlerInEvent<Self>,
        >,
    > {
        let mut receiver_opt = self.receiver.take();
        if let Some(mut rx) = receiver_opt.as_mut() {
            let mut cx = std::task::Context::from_waker(cx.waker());
            while let Poll::Ready(Some(event)) =
                Pin::new(&mut rx).poll_recv(&mut cx)
            {
                match event {
                    Event::AllowListUpdated(items) => {
                        self.update_allow_peers(&items)
                    }
                    Event::BlockListUpdated(items) => {
                        self.update_block_peers(&items)
                    }
                }
            }
        }

        self.receiver = receiver_opt;

        if let Some(peer) = self.close_connections.pop_front() {
            return Poll::Ready(ToSwarm::CloseConnection {
                peer_id: peer,
                connection: CloseConnection::All,
            });
        }

        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use futures::StreamExt;
    use libp2p::{
        Swarm,
        swarm::{
            ConnectionError, DialError, ListenError, SwarmEvent,
            dial_opts::DialOpts,
        },
    };
    use libp2p_swarm_test::SwarmExt;
    use prometheus_client::{encoding::text::encode, registry::Registry};
    use serial_test::serial;
    use test_log::test;
    use tokio::{io::AsyncWriteExt, net::TcpListener, time::timeout};

    use super::*;

    fn metric_value(metrics: &str, name: &str) -> f64 {
        metrics
            .lines()
            .find_map(|line| {
                if line.starts_with(name) {
                    line.split_whitespace().nth(1)?.parse::<f64>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0.0)
    }

    impl Behaviour {
        pub fn block_peer(&mut self, peer: PeerId) {
            self.block_peers.insert(peer);
            self.close_connections.push_back(peer);
        }

        pub fn allow_peer(&mut self, peer: PeerId) {
            self.allow_peers.insert(peer);
        }
        pub fn set_enable(&mut self, enable: bool) {
            self.enable = enable;
        }
    }

    fn dial(
        dialer: &mut Swarm<Behaviour>,
        listener: &Swarm<Behaviour>,
    ) -> Result<(), DialError> {
        dialer.dial(
            DialOpts::peer_id(*listener.local_peer_id())
                .addresses(listener.external_addresses().cloned().collect())
                .build(),
        )
    }

    fn build_behaviours() -> (Swarm<Behaviour>, Swarm<Behaviour>) {
        let mut behaviour = Behaviour::default();
        behaviour.set_enable(true);
        let dialer = Swarm::new_ephemeral_tokio(|_| behaviour);

        let mut behaviour = Behaviour::default();
        behaviour.set_enable(true);
        let listener = Swarm::new_ephemeral_tokio(|_| behaviour);

        (dialer, listener)
    }

    async fn spawn_slow_json_service(
        delay: Duration,
    ) -> (String, CancellationToken) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind slow service");
        let addr = listener.local_addr().expect("local addr");
        let stop = CancellationToken::new();
        let stop_task = stop.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_task.cancelled() => break,
                    incoming = listener.accept() => {
                        let Ok((mut socket, _)) = incoming else {
                            break;
                        };
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let response = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n[]";
                            let _ = socket.write_all(response).await;
                            let _ = socket.shutdown().await;
                        });
                    }
                }
            }
        });

        (format!("http://{addr}/list"), stop)
    }

    async fn spawn_json_list_service(
        peers: Vec<String>,
        delay: Duration,
    ) -> (String, CancellationToken) {
        let body = serde_json::to_string(&peers).expect("encode peer list");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind list service");
        let addr = listener.local_addr().expect("local addr");
        let stop = CancellationToken::new();
        let stop_task = stop.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_task.cancelled() => break,
                    incoming = listener.accept() => {
                        let Ok((mut socket, _)) = incoming else {
                            break;
                        };
                        let body = body.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let response = format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = socket.write_all(response.as_bytes()).await;
                            let _ = socket.shutdown().await;
                        });
                    }
                }
            }
        });

        (format!("http://{addr}/list"), stop)
    }

    #[test(tokio::test)]
    #[serial]
    async fn cannot_dial_blocked_peer() {
        let (mut dialer, mut listener) = build_behaviours();

        listener.listen().with_memory_addr_external().await;

        dialer.behaviour_mut().block_peer(*listener.local_peer_id());

        let DialError::Denied { cause } =
            dial(&mut dialer, &listener).unwrap_err()
        else {
            panic!("unexpected dial error")
        };
        assert!(cause.downcast::<Blocked>().is_ok());
    }

    #[test(tokio::test)]
    #[serial]
    async fn cannot_dial_not_allowed_peer() {
        let (mut dialer, mut listener) = build_behaviours();

        listener.listen().with_memory_addr_external().await;

        let DialError::Denied { cause } =
            dial(&mut dialer, &listener).unwrap_err()
        else {
            panic!("unexpected dial error")
        };
        assert!(cause.downcast::<NotAllowed>().is_ok());
    }

    #[test(tokio::test)]
    #[serial]
    async fn can_dial_allowed_not_blocked_peer() {
        let (mut dialer, mut listener) = build_behaviours();

        listener.listen().with_memory_addr_external().await;

        dialer.behaviour_mut().allow_peer(*listener.local_peer_id());

        dial(&mut dialer, &listener).unwrap();
    }

    #[test(tokio::test)]
    #[serial]
    async fn cannot_dial_allowed_blocked_peer() {
        let (mut dialer, mut listener) = build_behaviours();
        listener.listen().with_memory_addr_external().await;

        dialer.behaviour_mut().block_peer(*listener.local_peer_id());
        dialer.behaviour_mut().allow_peer(*listener.local_peer_id());

        let DialError::Denied { cause } =
            dial(&mut dialer, &listener).unwrap_err()
        else {
            panic!("unexpected dial error")
        };
        assert!(cause.downcast::<Blocked>().is_ok());
    }

    #[test(tokio::test)]
    #[serial]
    async fn blocked_peer_cannot_dial_us() {
        let (mut dialer, mut listener) = build_behaviours();
        listener.listen().with_memory_addr_external().await;

        dialer.behaviour_mut().allow_peer(*listener.local_peer_id());
        listener.behaviour_mut().block_peer(*dialer.local_peer_id());

        dial(&mut dialer, &listener).unwrap();
        tokio::spawn(dialer.loop_on_next());

        let cause = listener
            .wait(|e| match e {
                SwarmEvent::IncomingConnectionError {
                    error: ListenError::Denied { cause },
                    ..
                } => Some(cause),
                _ => None,
            })
            .await;
        assert!(cause.downcast::<Blocked>().is_ok());
    }

    #[test(tokio::test)]
    #[serial]
    async fn not_allowed_peer_cannot_dial_us() {
        let (mut dialer, mut listener) = build_behaviours();
        listener.listen().with_memory_addr_external().await;

        dialer.behaviour_mut().allow_peer(*listener.local_peer_id());

        dial(&mut dialer, &listener).unwrap();

        let listener_loop = async move {
            loop {
                if let SwarmEvent::IncomingConnectionError { error, .. } =
                    listener.select_next_some().await
                {
                    let ListenError::Denied { cause } = error else {
                        panic!("Invalid Error")
                    };
                    assert!(cause.downcast::<NotAllowed>().is_ok());
                    break;
                }
            }
        };

        let dialer_loop = async move {
            loop {
                if let SwarmEvent::ConnectionClosed { cause, .. } =
                    dialer.select_next_some().await
                {
                    if let Some(error) = cause {
                        match error {
                            ConnectionError::IO(e) => {
                                assert_eq!(
                                    e.to_string(),
                                    "Right(Io(Kind(BrokenPipe)))"
                                );
                                break;
                            }
                            _ => {
                                panic!("Invalid error");
                            }
                        }
                    } else {
                        panic!("Missing error");
                    };
                }
            }
        };
        tokio::task::spawn(Box::pin(dialer_loop));
        listener_loop.await;
    }

    #[test(tokio::test)]
    #[serial]
    async fn connections_get_closed_upon_disallow() {
        let (mut dialer, mut listener) = build_behaviours();
        listener.listen().with_memory_addr_external().await;

        dialer.behaviour_mut().allow_peer(*listener.local_peer_id());
        listener.behaviour_mut().allow_peer(*dialer.local_peer_id());
        let dialer_peer = *dialer.local_peer_id();

        dial(&mut dialer, &listener).unwrap();

        let listener_loop = async move {
            loop {
                match listener.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { .. } => {
                        listener.behaviour_mut().block_peer(dialer_peer);
                    }
                    SwarmEvent::ConnectionClosed { .. } => {
                        break;
                    }
                    _ => {}
                }
            }
        };

        let dialer_loop = async move {
            loop {
                match dialer.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { .. } => {}
                    SwarmEvent::ConnectionClosed { cause, .. } => {
                        if let Some(error) = cause {
                            match error {
                                ConnectionError::IO(e) => {
                                    assert_eq!(e.to_string(), "Right(Closed)");
                                    break;
                                }
                                _ => {
                                    panic!("Invalid error");
                                }
                            }
                        } else {
                            panic!("Missing error");
                        };
                    }
                    _ => {}
                }
            }
        };

        tokio::task::spawn(Box::pin(dialer_loop));
        listener_loop.await;
    }

    #[test]
    fn control_list_denied_metrics_by_reason() {
        let mut registry = Registry::default();
        let metrics = crate::metrics::register(&mut registry);

        let config = Config::default().with_enable(true);
        let behaviour = Behaviour::new(config, &[], None, Some(metrics));

        let blocked_peer = PeerId::random();
        let not_allowed_peer = PeerId::random();

        let mut behaviour = behaviour;
        behaviour.block_peers.insert(blocked_peer);

        let _ = behaviour.check_block(&blocked_peer);
        let _ = behaviour.check_allow(&not_allowed_peer);

        let mut text = String::new();
        encode(&mut text, &registry).expect("encode metrics");

        assert_eq!(
            metric_value(
                &text,
                "network_control_list_denied_total{reason=\"blocked\"}"
            ),
            1.0
        );
        assert_eq!(
            metric_value(
                &text,
                "network_control_list_denied_total{reason=\"not_allowed\"}"
            ),
            1.0
        );
    }

    #[test(tokio::test)]
    #[serial]
    async fn slow_services_timeout_without_emitting_updates() {
        let (url, slow_server_stop) =
            spawn_slow_json_service(Duration::from_millis(250)).await;
        let mut registry = Registry::default();
        let metrics = crate::metrics::register(&mut registry);
        let cancel = CancellationToken::new();

        let config = Config::default()
            .with_enable(true)
            .with_interval_request(Duration::from_millis(20))
            .with_request_timeout(Duration::from_millis(30))
            .with_max_concurrent_requests(1)
            .with_service_allow_list(vec![url.clone()])
            .with_service_block_list(vec![url]);

        let mut receiver = build_control_lists_updaters(
            &config,
            cancel.clone(),
            CancellationToken::new(),
            Some(metrics),
        )
        .expect("control-list updater receiver");

        tokio::time::sleep(Duration::from_millis(170)).await;

        let next_event =
            timeout(Duration::from_millis(50), receiver.recv()).await;
        assert!(
            next_event.is_err(),
            "slow timed-out services should not emit list updates"
        );

        let mut text = String::new();
        encode(&mut text, &registry).expect("encode metrics");

        assert_eq!(
            metric_value(
                &text,
                "network_control_list_allow_last_success_age_seconds"
            ),
            -1.0
        );
        assert_eq!(
            metric_value(
                &text,
                "network_control_list_block_last_success_age_seconds"
            ),
            -1.0
        );
        assert!(
            metric_value(
                &text,
                "network_control_list_updater_duration_seconds_count"
            ) >= 1.0
        );

        cancel.cancel();
        slow_server_stop.cancel();
    }

    #[test(tokio::test)]
    #[serial]
    async fn zero_max_concurrent_requests_is_treated_as_one() {
        let (url, server_stop) =
            spawn_slow_json_service(Duration::from_millis(1)).await;
        let mut registry = Registry::default();
        let metrics = crate::metrics::register(&mut registry);
        let cancel = CancellationToken::new();

        let config = Config::default()
            .with_enable(true)
            .with_interval_request(Duration::from_millis(20))
            .with_request_timeout(Duration::from_millis(200))
            .with_max_concurrent_requests(0)
            .with_service_allow_list(vec![url.clone()])
            .with_service_block_list(vec![url]);

        let mut receiver = build_control_lists_updaters(
            &config,
            cancel.clone(),
            CancellationToken::new(),
            Some(metrics),
        )
        .expect("control-list updater receiver");

        let mut got_allow = false;
        let mut got_block = false;
        for _ in 0..20 {
            let event =
                timeout(Duration::from_millis(60), receiver.recv()).await;
            if let Ok(Some(event)) = event {
                match event {
                    Event::AllowListUpdated(_) => got_allow = true,
                    Event::BlockListUpdated(_) => got_block = true,
                }
            }
            if got_allow && got_block {
                break;
            }
        }

        assert!(got_allow, "allow-list update should be emitted");
        assert!(got_block, "block-list update should be emitted");

        let mut text = String::new();
        encode(&mut text, &registry).expect("encode metrics");
        assert!(
            metric_value(
                &text,
                "network_control_list_updater_duration_seconds_count"
            ) >= 1.0
        );

        cancel.cancel();
        server_stop.cancel();
    }

    #[test(tokio::test)]
    #[serial]
    async fn cancellation_stops_updater_during_slow_requests() {
        let (url, server_stop) =
            spawn_slow_json_service(Duration::from_secs(2)).await;
        let cancel = CancellationToken::new();

        let config = Config::default()
            .with_enable(true)
            .with_interval_request(Duration::from_millis(10))
            .with_request_timeout(Duration::from_secs(5))
            .with_max_concurrent_requests(1)
            .with_service_allow_list(vec![url.clone()])
            .with_service_block_list(vec![url]);

        let mut receiver = build_control_lists_updaters(
            &config,
            cancel.clone(),
            CancellationToken::new(),
            None,
        )
        .expect("control-list updater receiver");

        tokio::time::sleep(Duration::from_millis(40)).await;
        cancel.cancel();

        let closed = timeout(Duration::from_secs(1), async {
            loop {
                if receiver.recv().await.is_none() {
                    break;
                }
            }
        })
        .await;

        assert!(
            closed.is_ok(),
            "updater should stop and close channel after cancellation"
        );

        server_stop.cancel();
    }

    #[test]
    fn merge_last_good_retains_failed_source() {
        let mut memory = HashMap::new();
        let first = vec![
            ("b1".to_owned(), Some(vec!["p".to_owned()])),
            ("b2".to_owned(), Some(vec![])),
        ];
        let merged = merge_last_good(&mut memory, first);
        assert!(merged.contains(&"p".to_owned()));

        let second =
            vec![("b1".to_owned(), None), ("b2".to_owned(), Some(vec![]))];
        let merged = merge_last_good(&mut memory, second);
        assert!(merged.contains(&"p".to_owned()));
    }

    #[test]
    fn behaviour_update_allow_peers() {
        let mut registry = Registry::default();
        let metrics = crate::metrics::register(&mut registry);
        let local = PeerId::random();
        let mut behaviour = Behaviour::new(
            Config::default()
                .with_enable(true)
                .with_allow_list(vec![local.to_string()]),
            &[],
            None,
            Some(metrics),
        );
        let remote = PeerId::random();
        behaviour.update_allow_peers(&[remote.to_string()]);
        assert!(behaviour.check_allow(&local).is_ok());
        assert!(behaviour.check_allow(&remote).is_ok());
        behaviour.update_allow_peers(&[]);
        assert!(behaviour.check_allow(&local).is_ok());
    }

    #[test]
    fn behaviour_update_block_peers() {
        let mut registry = Registry::default();
        let metrics = crate::metrics::register(&mut registry);
        let local = PeerId::random();
        let mut behaviour = Behaviour::new(
            Config::default()
                .with_enable(true)
                .with_block_list(vec![local.to_string()]),
            &[],
            None,
            Some(metrics),
        );
        let remote = PeerId::random();
        behaviour.update_block_peers(&[remote.to_string()]);
        assert!(behaviour.check_block(&local).is_err());
        assert!(behaviour.check_block(&remote).is_err());
        behaviour.update_block_peers(&[]);
        assert!(behaviour.check_block(&local).is_err());
    }

    #[test(tokio::test)]
    #[serial]
    async fn remote_block_update_keeps_local_block() {
        let other = PeerId::random();
        let (url, server_stop) = spawn_json_list_service(
            vec![other.to_string()],
            Duration::from_millis(1),
        )
        .await;

        let mut listener_behaviour = Behaviour::default();
        listener_behaviour.set_enable(true);
        let mut listener = Swarm::new_ephemeral_tokio(|_| listener_behaviour);
        listener.listen().with_memory_addr_external().await;
        let listener_peer = *listener.local_peer_id();

        let cancel = CancellationToken::new();
        let config = Config::default()
            .with_enable(true)
            .with_allow_list(vec![listener_peer.to_string()])
            .with_block_list(vec![listener_peer.to_string()])
            .with_service_block_list(vec![url])
            .with_interval_request(Duration::from_millis(20))
            .with_request_timeout(Duration::from_secs(5))
            .with_max_concurrent_requests(1);
        let receiver = build_control_lists_updaters(
            &config,
            cancel.clone(),
            CancellationToken::new(),
            None,
        )
        .expect("control-list updater receiver");
        let mut dialer = Swarm::new_ephemeral_tokio(|_| {
            Behaviour::new(config, &[], Some(receiver), None)
        });

        // Pump the swarm until the remote update flows through the real
        // updater channel into the behaviour.
        timeout(Duration::from_secs(5), async {
            while !dialer.behaviour().block_peers.contains(&other) {
                tokio::select! {
                    _ = dialer.select_next_some() => {}
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await
        .expect("remote block update applied");

        // The local block survived the remote refresh: still denied as
        // blocked instead of allowed through.
        let DialError::Denied { cause } =
            dial(&mut dialer, &listener).unwrap_err()
        else {
            panic!("locally blocked peer must stay denied after update")
        };
        assert!(cause.downcast::<Blocked>().is_ok());

        cancel.cancel();
        server_stop.cancel();
    }

    #[test]
    fn behaviour_check_allow_and_block() {
        let allowed_peer = PeerId::random();
        let blocked_peer = PeerId::random();
        let other_peer = PeerId::random();

        let behaviour = Behaviour::new(
            Config::default()
                .with_enable(true)
                .with_allow_list(vec![allowed_peer.to_string()])
                .with_block_list(vec![blocked_peer.to_string()]),
            &[],
            None,
            None,
        );

        assert!(behaviour.check_allow(&allowed_peer).is_ok());
        assert!(behaviour.check_allow(&other_peer).is_err());
        assert!(behaviour.check_block(&other_peer).is_ok());
        assert!(behaviour.check_block(&blocked_peer).is_err());
        assert!(behaviour.check_lists(&allowed_peer).is_ok());
        assert!(behaviour.check_lists(&blocked_peer).is_err());
        assert!(behaviour.check_lists(&other_peer).is_err());
    }

    #[test]
    fn behaviour_check_lists_when_disabled() {
        let peer = PeerId::random();
        let behaviour = Behaviour::new(
            Config::default().with_enable(false),
            &[],
            None,
            None,
        );
        assert!(behaviour.check_lists(&peer).is_ok());
    }

    #[test]
    fn behaviour_new_with_boot_nodes_in_allow_list() {
        let boot_peer = PeerId::random();
        let boot_node = RoutingNode {
            peer_id: boot_peer.to_string(),
            address: vec![],
        };
        let behaviour = Behaviour::new(
            Config::default().with_enable(true),
            &[boot_node],
            None,
            None,
        );
        assert!(behaviour.check_allow(&boot_peer).is_ok());
    }

    #[test]
    fn deserialize_duration_secs_accepts_positive_integer() {
        let raw: u64 = serde_json::from_str("42").unwrap();
        assert_eq!(raw, 42);
        // The function itself is invoked via serde attribute on Config fields;
        // verify that Config deserialization uses it correctly.
        let config: Config =
            serde_json::from_str(r#"{"interval_request": 300}"#).unwrap();
        assert_eq!(config.get_interval_request(), Duration::from_secs(300));
    }

    #[test]
    fn deserialize_duration_secs_rejects_non_integer() {
        let result = serde_json::from_str::<Config>(
            r#"{"interval_request": "not-a-number"}"#,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_config_deserialize_complete() {
        let json = r#"{
            "enable": true,
            "allow_list": ["a", "b"],
            "block_list": ["c"],
            "service_allow_list": ["d"],
            "service_block_list": ["e"],
            "interval_request": 120,
            "request_timeout": 10,
            "max_concurrent_requests": 5
        }"#;
        let config: Config = serde_json::from_str(json).unwrap();
        assert!(config.get_enable());
        assert_eq!(config.get_allow_list(), vec!["a", "b"]);
        assert_eq!(config.get_block_list(), vec!["c"]);
        assert_eq!(config.get_service_allow_list(), vec!["d"]);
        assert_eq!(config.get_service_block_list(), vec!["e"]);
        assert_eq!(config.get_interval_request(), Duration::from_secs(120));
        assert_eq!(config.get_request_timeout(), Duration::from_secs(10));
        assert_eq!(config.get_max_concurrent_requests(), 5);
    }

    #[test]
    fn config_validate_rejects_request_timeout_greater_than_interval() {
        let config = Config::default()
            .with_interval_request(Duration::from_secs(30))
            .with_request_timeout(Duration::from_secs(40));
        let err = config.validate().expect_err("should fail");
        assert!(
            err.to_string().contains("control_list.request_timeout"),
            "unexpected error: {err}"
        );
    }
}
