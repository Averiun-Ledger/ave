use crate::{Error as NetworkError, NodeType, routing::RoutingNode};
use bytes::Bytes;
use futures::{StreamExt, stream};
use libp2p::{
    Multiaddr, PeerId,
    core::upgrade::DeniedUpgrade,
    identity::{self},
    multihash::Multihash,
    swarm::{
        ConnectionHandler, ConnectionHandlerEvent, ConnectionId,
        SubstreamProtocol, handler::ConnectionEvent,
    },
};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet, VecDeque},
    str::FromStr,
    task::{Context, Poll},
    time::Duration,
};

use ip_network::IpNetwork;
use libp2p::multiaddr::Protocol;

const TARGET: &str = "ave::network::utils";

/// Connection handler that neither negotiates protocols nor emits events.
pub struct InertConnectionHandler;

impl ConnectionHandler for InertConnectionHandler {
    type FromBehaviour = ();
    type ToBehaviour = ();
    type InboundProtocol = DeniedUpgrade;
    type OutboundProtocol = DeniedUpgrade;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(
        &self,
    ) -> SubstreamProtocol<Self::InboundProtocol, Self::InboundOpenInfo> {
        SubstreamProtocol::new(DeniedUpgrade, ())
    }

    fn poll(
        &mut self,
        _cx: &mut Context<'_>,
    ) -> Poll<
        ConnectionHandlerEvent<
            Self::OutboundProtocol,
            Self::OutboundOpenInfo,
            Self::ToBehaviour,
        >,
    > {
        Poll::Pending
    }

    fn on_behaviour_event(&mut self, _event: Self::FromBehaviour) {}

    fn on_connection_event(
        &mut self,
        _event: ConnectionEvent<
            Self::InboundProtocol,
            Self::OutboundProtocol,
            Self::InboundOpenInfo,
            Self::OutboundOpenInfo,
        >,
    ) {
    }
}
pub const NOISE_PROTOCOL: &str = "ave-p2p-v1";
pub const REQRES_PROTOCOL: &str = "/ave/reqres/1.0.0";
pub const ROUTING_PROTOCOL: &str = "/ave/routing/1.0.0";
pub const IDENTIFY_PROTOCOL: &str = "/ave/1.0.0";
pub const USER_AGENT: &str = "ave/0.8.0";
/// Default application-level message size cap (both directions).
/// `ave-core` binds its artifact wire budget against this constant at
/// compile time.
pub const MAX_APP_MESSAGE_BYTES: usize = 1024 * 1024; // 1 MiB
pub const DEFAULT_MAX_PENDING_OUTBOUND_BYTES_PER_PEER: usize = 8 * 1024 * 1024; // 8 MiB
pub const DEFAULT_MAX_PENDING_INBOUND_BYTES_PER_PEER: usize = 8 * 1024 * 1024; // 8 MiB
pub const DEFAULT_MAX_PENDING_OUTBOUND_BYTES_TOTAL: usize = 128 * 1024 * 1024; // 128 MiB
pub const DEFAULT_MAX_PENDING_INBOUND_BYTES_TOTAL: usize = 128 * 1024 * 1024; // 128 MiB
/// Default cap on queued messages per peer (count, not bytes).
pub const DEFAULT_MAX_PENDING_MESSAGES_PER_PEER: usize = 100;
/// Maximum accepted body size of a control-list service response.
/// 1 MiB holds ~18k peer ids — ample for any realistic deployment, and it
/// implicitly bounds the parsed entry count.
const MAX_CONTROL_LIST_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum PeerIdToEd25519Error {
    #[error(
        "peer id is not an identity multihash (public key is not recoverable)"
    )]
    NotIdentityMultihash,
    #[error("multihash digest is empty or invalid")]
    InvalidDigest,
    #[error("failed to decode protobuf-encoded public key: {0}")]
    Protobuf(#[from] identity::DecodingError),
    #[error("public key is not ed25519: {0}")]
    NotEd25519(#[from] identity::OtherVariantError),
}

pub fn peer_id_to_ed25519_pubkey_bytes(
    peer_id: &PeerId,
) -> Result<[u8; 32], PeerIdToEd25519Error> {
    // PeerId: AsRef<Multihash<64>>
    let mh: &Multihash<64> = peer_id.as_ref();

    // multihash identity = 0x00
    if mh.code() != 0x00 {
        return Err(PeerIdToEd25519Error::NotIdentityMultihash);
    }

    let digest = mh.digest();
    if digest.is_empty() {
        return Err(PeerIdToEd25519Error::InvalidDigest);
    }

    // digest == protobuf-encoded public key
    let pk = identity::PublicKey::try_decode_protobuf(digest)?;
    let ed_pk = pk.try_into_ed25519()?;
    Ok(ed_pk.to_bytes())
}

#[derive(Clone)]
pub struct LimitsConfig {
    pub yamux_max_num_streams: usize,
    #[cfg_attr(any(test, feature = "test"), allow(dead_code))]
    pub tcp_listen_backlog: u32,
    #[cfg_attr(any(test, feature = "test"), allow(dead_code))]
    pub tcp_nodelay: bool,
    pub reqres_max_concurrent_streams: usize,
    pub reqres_request_timeout: u64,
    pub identify_cache: usize,
    pub kademlia_query_timeout: u64,
    pub conn_limmits_max_pending_incoming: Option<u32>,
    pub conn_limmits_max_pending_outgoing: Option<u32>,
    pub conn_limmits_max_established_incoming: Option<u32>,
    pub conn_limmits_max_established_outgoing: Option<u32>,
    pub conn_limmits_max_established_per_peer: Option<u32>,
    pub conn_limmits_max_established_total: Option<u32>,
}

impl LimitsConfig {
    /// Build network limits from the total machine RAM and CPU count.
    ///
    /// `ram_mb` and `cpu_cores` are **total machine specs** shared by all components
    /// (DB backends, actor runtime, libp2p, OS).
    ///
    /// ## Resource split
    ///
    /// - **RAM-driven**: connection counts. Each established connection ≈ 50 KB
    ///   (TCP state ~20 KB + yamux ~4 KB + Noise ~3 KB + bookkeeping ~3 KB).
    ///   Budget: 10 % of total RAM. Split: 80 % inbound / 20 % outbound for
    ///   serving nodes (`Bootstrap`, `Addressable`), flipped for `Ephemeral`
    ///   nodes, which dial out and barely serve inbound.
    ///
    /// - **CPU-driven**: stream concurrency and pending handshakes.
    ///   Noise handshakes (pending connections) are asymmetric-crypto intensive.
    ///   ReqRes concurrent streams are tokio tasks — more cores = more parallelism.
    ///
    /// - **RAM-capped streams**: in the worst case every concurrent stream
    ///   holds a full `max_msg_bytes` message, so streams are additionally
    ///   capped so that `streams * max_msg_bytes` fits in 25 % of total RAM.
    ///   This only bites small machines; on large ones the CPU bound wins.
    pub fn build(
        ram_mb: u64,
        cpu_cores: usize,
        max_msg_bytes: usize,
        node_type: &NodeType,
    ) -> Self {
        let cores = cpu_cores.max(1);
        let max_msg = max_msg_bytes.max(1);

        // Ephemeral nodes consume; serving nodes are dialed.
        let (in_share, out_share, per_peer) = match node_type {
            NodeType::Ephemeral => (20, 80, 1),
            NodeType::Bootstrap | NodeType::Addressable => (80, 20, 2),
        };

        // ── Connection limits (RAM) ──────────────────────────────────────────────
        let budget_bytes =
            ram_mb.saturating_mul(1024 * 1024).saturating_mul(10) / 100;
        let bytes_per_conn: u64 = 50 * 1024; // ~50 KB per established connection

        // Total connections: floor 50, cap 9 000 (file-descriptor & kernel limits)
        let max_total =
            ((budget_bytes / bytes_per_conn) as u32).clamp(50, 9_000);

        // Split driven by node role (see above).
        let max_incoming = (max_total * in_share / 100).clamp(30, 8_000);
        let max_outgoing = (max_total * out_share / 100).clamp(20, 1_000);

        // ── Pending connections (CPU) ────────────────────────────────────────────
        // Each pending connection performs a Noise handshake (X25519 + ChaCha20).
        // ~64 parallel handshakes per core is a practical bound.
        let pending_incoming = (max_incoming / 10)
            .max(10)
            .min((cores as u32) * 64)
            .min(512);
        let pending_outgoing = (max_outgoing / 4).clamp(20, 128);

        // ── Stream concurrency (CPU, RAM-capped) ──────────────────────────────────
        // Each concurrent ReqRes stream is a tokio task. More cores → more tasks
        // that run in true parallel. ~512 concurrent tasks per core is sensible.
        let cpu_streams = (cores * 512).clamp(64, 4_032);
        // Worst-case stream buffers must fit in 25 % of total RAM.
        let ram_bytes = ram_mb.saturating_mul(1024 * 1024);
        let ram_streams =
            ((ram_bytes * 25 / 100 / max_msg as u64) as usize).clamp(64, 4_032);
        let reqres_streams = cpu_streams.min(ram_streams);

        // Yamux per-connection stream limit: must cover the worst case where a
        // single peer saturates the full ReqRes budget, plus routing/kad overhead.
        // Hard ceiling 4 096 = 1 GiB / 256 KiB (yamux 0.14 default window over
        // per-stream credit; the libp2p wrapper exposes no window setter).
        let yamux_streams =
            (reqres_streams.saturating_add(64)).clamp(256, 4_096);

        // ── TCP listen backlog (kernel-managed) ──────────────────────────────────
        // Sized for SYN bursts: 1/8 of max_incoming, floor 128, cap 8 192.
        let tcp_backlog = (max_incoming / 8).clamp(128, 8_192);

        // ── Identify cache (RAM) ─────────────────────────────────────────────────
        // Metadata for frequently-contacted peers: 1/4 of total, cap 1 024.
        let identify_cache = ((max_total / 4) as usize).min(1_024);

        Self {
            yamux_max_num_streams: yamux_streams,
            tcp_listen_backlog: tcp_backlog,
            tcp_nodelay: true,
            reqres_max_concurrent_streams: reqres_streams,
            reqres_request_timeout: 30,
            identify_cache,
            kademlia_query_timeout: 25,
            conn_limmits_max_pending_incoming: Some(pending_incoming),
            conn_limmits_max_pending_outgoing: Some(pending_outgoing),
            conn_limmits_max_established_incoming: Some(max_incoming),
            conn_limmits_max_established_outgoing: Some(max_outgoing),
            conn_limmits_max_established_per_peer: Some(per_peer),
            conn_limmits_max_established_total: Some(max_total),
        }
    }
}

pub enum ScheduleType {
    Discover,
    Dial(Vec<Multiaddr>),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Discover,
    Dial,
    Identified(ConnectionId),
}

impl From<RetryKind> for Action {
    fn from(value: RetryKind) -> Self {
        match value {
            RetryKind::Discover => Self::Discover,
            RetryKind::Dial => Self::Dial,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RetryKind {
    Discover,
    Dial,
}

#[derive(Clone, Debug)]
pub struct RetryState {
    pub attempts: u8,
    pub when: Instant,
    pub kind: RetryKind,
    pub addrs: Vec<Multiaddr>,
}

#[derive(Eq, Clone, Debug)]
pub struct Due(pub PeerId, pub Instant);
impl PartialEq for Due {
    fn eq(&self, o: &Self) -> bool {
        self.1.eq(&o.1)
    }
}
impl Ord for Due {
    fn cmp(&self, o: &Self) -> Ordering {
        o.1.cmp(&self.1)
    }
}
impl PartialOrd for Due {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

/// Network state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkState {
    /// Start.
    Start,
    /// Dial.
    Dial,
    /// Dialing boot node.
    Dialing,
    /// Running.
    Running,
    /// Disconnected.
    Disconnected,
}

pub enum MessagesHelper {
    Single(Bytes),
    Vec(VecDeque<Bytes>),
}

/// Method that update allow and block lists
/// Why a control-list response body could not be accepted.
#[derive(Debug)]
enum ListBodyError {
    /// The body exceeded the byte cap. The response is rejected whole: a
    /// truncated list must never be applied.
    TooLarge,
    /// Transport error while reading the body.
    Read(reqwest::Error),
}

/// Read a control-list response body up to `max_bytes`. Unlike the sink
/// error bodies (which truncate), a control list is rejected whole when the
/// cap is exceeded: applying a partial list could isolate the node.
async fn read_bounded_body(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ListBodyError> {
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(ListBodyError::Read)?;
        if body.len() + chunk.len() > max_bytes {
            return Err(ListBodyError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn request_peer_list(
    client: reqwest::Client,
    service: String,
    request_timeout: Duration,
    graceful_token: CancellationToken,
    crash_token: CancellationToken,
    list_kind: &'static str,
) -> Option<Vec<String>> {
    let response = tokio::select! {
        _ = graceful_token.clone().cancelled_owned() => return None,
        _ = crash_token.clone().cancelled_owned() => return None,
        response = client.get(&service).timeout(request_timeout).send() => response,
    };

    match response {
        Ok(res) => {
            if !res.status().is_success() {
                warn!(
                    target: TARGET,
                    msg_type = "ControlList",
                    list_kind = list_kind,
                    url = service,
                    status = %res.status(),
                    "control-list service returned error status"
                );
                return None;
            }

            let body = tokio::select! {
                _ = graceful_token.clone().cancelled_owned() => return None,
                _ = crash_token.clone().cancelled_owned() => return None,
                body = read_bounded_body(res, MAX_CONTROL_LIST_BODY_BYTES) => body,
            };

            let bytes = match body {
                Ok(bytes) => bytes,
                Err(ListBodyError::TooLarge) => {
                    warn!(
                        target: TARGET,
                        msg_type = "ControlList",
                        list_kind = list_kind,
                        url = service,
                        max_bytes = MAX_CONTROL_LIST_BODY_BYTES,
                        "control-list service response too large; rejected whole"
                    );
                    return None;
                }
                Err(ListBodyError::Read(e)) => {
                    warn!(
                        target: TARGET,
                        msg_type = "ControlList",
                        list_kind = list_kind,
                        url = service,
                        error = %e,
                        "control-list service body read failed"
                    );
                    return None;
                }
            };

            match serde_json::from_slice::<Vec<String>>(&bytes) {
                Ok(peers) => Some(peers),
                Err(e) => {
                    warn!(
                        target: TARGET,
                        msg_type = "ControlList",
                        list_kind = list_kind,
                        url = service,
                        error = %e,
                        "control-list service returned unexpected body"
                    );
                    None
                }
            }
        }
        Err(e) => {
            if e.is_timeout() {
                warn!(
                    target: TARGET,
                    msg_type = "ControlList",
                    list_kind = list_kind,
                    url = service,
                    timeout_secs = request_timeout.as_secs_f64(),
                    "control-list service timed out"
                );
            } else {
                warn!(
                    target: TARGET,
                    msg_type = "ControlList",
                    list_kind = list_kind,
                    url = service,
                    error = %e,
                    "control-list service unreachable"
                );
            }
            None
        }
    }
}

pub async fn request_peer_lists_by_service(
    client: reqwest::Client,
    services: Vec<String>,
    request_timeout: Duration,
    max_concurrent_requests: usize,
    graceful_token: CancellationToken,
    crash_token: CancellationToken,
    list_kind: &'static str,
) -> Vec<(String, Option<Vec<String>>)> {
    if services.is_empty()
        || graceful_token.is_cancelled()
        || crash_token.is_cancelled()
    {
        return vec![];
    }

    stream::iter(services.into_iter().map(|service| {
        let client = client.clone();
        let graceful_token = graceful_token.clone();
        let crash_token = crash_token.clone();

        async move {
            let result = request_peer_list(
                client.clone(),
                service.clone(),
                request_timeout,
                graceful_token,
                crash_token,
                list_kind,
            )
            .await;
            (service, result)
        }
    }))
    .buffer_unordered(max_concurrent_requests.max(1))
    .collect::<Vec<(String, Option<Vec<String>>)>>()
    .await
}

pub async fn request_update_lists(
    client: reqwest::Client,
    service_allow: Vec<String>,
    service_block: Vec<String>,
    request_timeout: Duration,
    max_concurrent_requests: usize,
    graceful_token: CancellationToken,
    crash_token: CancellationToken,
) -> (
    (
        Vec<(String, Option<Vec<String>>)>,
        Vec<(String, Option<Vec<String>>)>,
    ),
    (u16, u16),
) {
    let (
        (detailed_allow, detailed_block),
        (successful_allow, successful_block),
    ) = {
        let (detailed_allow, detailed_block) = tokio::join!(
            request_peer_lists_by_service(
                client.clone(),
                service_allow,
                request_timeout,
                max_concurrent_requests,
                graceful_token.clone(),
                crash_token.clone(),
                "allow"
            ),
            request_peer_lists_by_service(
                client,
                service_block,
                request_timeout,
                max_concurrent_requests,
                graceful_token.clone(),
                crash_token.clone(),
                "block"
            )
        );
        let successful_allow = detailed_allow
            .iter()
            .filter(|(_, result)| result.is_some())
            .count()
            .min(u16::MAX as usize) as u16;
        let successful_block = detailed_block
            .iter()
            .filter(|(_, result)| result.is_some())
            .count()
            .min(u16::MAX as usize) as u16;
        (
            (detailed_allow, detailed_block),
            (successful_allow, successful_block),
        )
    };

    (
        (detailed_allow, detailed_block),
        (successful_allow, successful_block),
    )
}

/// Convert boot nodes to `PeerId` and `Multiaddr`.
pub fn convert_boot_nodes(
    boot_nodes: &[RoutingNode],
) -> HashMap<PeerId, Vec<Multiaddr>> {
    let mut boot_nodes_aux = HashMap::new();

    for node in boot_nodes {
        let Ok(peer) = bs58::decode(node.peer_id.clone()).into_vec() else {
            continue;
        };

        let Ok(peer) = PeerId::from_bytes(peer.as_slice()) else {
            continue;
        };

        let mut aux_addrs = vec![];
        for addr in node.address.iter() {
            let Ok(addr) = Multiaddr::from_str(addr) else {
                continue;
            };

            aux_addrs.push(addr);
        }

        if !aux_addrs.is_empty() {
            boot_nodes_aux.insert(peer, aux_addrs);
        }
    }

    boot_nodes_aux
}

/// Gets the list of external (public) addresses for the node from string array.
pub fn convert_addresses(
    addresses: &[String],
) -> Result<HashSet<Multiaddr>, NetworkError> {
    let mut addrs = HashSet::new();
    for address in addresses {
        if let Some(value) = multiaddr(address) {
            addrs.insert(value);
        } else {
            return Err(NetworkError::InvalidAddress(address.clone()));
        }
    }
    Ok(addrs)
}

/// Parses a string into a `Multiaddr` if possible.
fn multiaddr(addr: &str) -> Option<Multiaddr> {
    addr.parse::<Multiaddr>().ok()
}

/// Check if the given `Multiaddr` is reachable.
///
/// This test is successful only for global IP addresses and DNS names.
// NB: Currently all DNS names are allowed and no check for TLD suffixes is done
// because the set of valid domains is highly dynamic and would require frequent
// updates, for example by utilising publicsuffix.org or IANA.
#[cfg_attr(any(test, feature = "test"), allow(dead_code))]
pub fn is_global(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| match p {
        Protocol::Ip4(ip) => IpNetwork::from(ip).is_global(),
        Protocol::Ip6(ip) => IpNetwork::from(ip).is_global(),
        _ => false,
    })
}

#[cfg(not(any(test, feature = "test")))]
pub fn is_private(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| match p {
        Protocol::Ip4(ip) => ip.is_private(),
        Protocol::Ip6(ip) => ip.is_unique_local(),
        _ => false,
    })
}

#[cfg(not(any(test, feature = "test")))]
pub fn is_loop_back(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| match p {
        Protocol::Ip4(ip) => ip.is_loopback(),
        Protocol::Ip6(ip) => ip.is_loopback(),
        _ => false,
    })
}

#[cfg(not(any(test, feature = "test")))]
pub fn is_dns(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| {
        matches!(p, Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_))
    })
}

/// Chech if the given `Multiaddr` is a memory address.
#[cfg(not(any(test, feature = "test")))]
pub fn is_tcp(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| matches!(p, Protocol::Tcp(_)))
}

/// The configuration for a `Behaviour` protocol.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ReqResConfig {
    /// message timeout
    #[serde(deserialize_with = "deserialize_duration_secs")]
    pub message_timeout: Duration,
    /// max concurrent streams
    pub max_concurrent_streams: usize,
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

impl ReqResConfig {
    /// Create a ReqRes Confing
    pub const fn new(
        message_timeout: Duration,
        max_concurrent_streams: usize,
    ) -> Self {
        Self {
            message_timeout,
            max_concurrent_streams,
        }
    }
}

impl Default for ReqResConfig {
    fn default() -> Self {
        Self {
            message_timeout: Duration::from_secs(10),
            max_concurrent_streams: 100,
        }
    }
}

impl ReqResConfig {
    /// Sets the timeout for inbound and outbound requests.
    pub const fn with_message_timeout(mut self, timeout: Duration) -> Self {
        self.message_timeout = timeout;
        self
    }

    /// Sets the upper bound for the number of concurrent inbound + outbound streams.
    pub const fn with_max_concurrent_streams(
        mut self,
        num_streams: usize,
    ) -> Self {
        self.max_concurrent_streams = num_streams;
        self
    }

    /// Get message timeout
    pub const fn get_message_timeout(&self) -> Duration {
        self.message_timeout
    }

    /// Get max concurrent streams
    pub const fn get_max_concurrent_streams(&self) -> usize {
        self.max_concurrent_streams
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RoutingNode;
    use std::time::Duration;

    #[test]
    fn peer_id_to_ed25519_not_identity_multihash() {
        // SHA-256 multihash (code 0x12) — not identity
        let mh = Multihash::<64>::wrap(0x12, &[0u8; 32]).expect("wrap sha256");
        let peer_id = PeerId::from_multihash(mh).expect("peer from multihash");
        let result = peer_id_to_ed25519_pubkey_bytes(&peer_id);
        assert!(
            matches!(result, Err(PeerIdToEd25519Error::NotIdentityMultihash)),
            "expected NotIdentityMultihash, got {:?}",
            result
        );
    }

    #[test]
    fn peer_id_to_ed25519_invalid_digest() {
        // Build a PeerId from an identity multihash with empty digest.
        // Multihash code 0x00 with empty digest.
        let mh = Multihash::<64>::wrap(0x00, &[]).expect("wrap empty digest");
        let peer_id = PeerId::from_multihash(mh).expect("peer from multihash");
        let result = peer_id_to_ed25519_pubkey_bytes(&peer_id);
        assert!(
            matches!(result, Err(PeerIdToEd25519Error::InvalidDigest)),
            "expected InvalidDigest, got {:?}",
            result
        );
    }

    #[test]
    fn peer_id_to_ed25519_success() {
        let keypair = identity::Keypair::generate_ed25519();
        let peer_id = keypair.public().to_peer_id();
        let result = peer_id_to_ed25519_pubkey_bytes(&peer_id);
        assert!(result.is_ok());
        let bytes = result.unwrap();
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn due_ordering() {
        use std::time::Duration;
        let now = Instant::now();
        let a = Due(PeerId::random(), now + Duration::from_secs(1));
        let b = Due(PeerId::random(), now + Duration::from_secs(2));
        // Due orders by Instant descending (earlier = greater)
        assert!(a > b);
        assert!(b < a);
        assert_eq!(a.partial_cmp(&b), Some(std::cmp::Ordering::Greater));
    }

    #[test]
    fn due_equality() {
        let now = Instant::now();
        let a = Due(PeerId::random(), now);
        let b = Due(PeerId::random(), now);
        assert_eq!(a, b);
    }

    #[test]
    fn convert_boot_nodes_skips_invalid() {
        let nodes = vec![
            RoutingNode {
                peer_id: "not-valid-peer-id".to_string(),
                address: vec!["/memory/1".to_string()],
            },
            RoutingNode {
                peer_id: PeerId::random().to_base58(),
                address: vec!["not-a-valid-address".to_string()],
            },
            RoutingNode {
                peer_id: PeerId::random().to_base58(),
                address: vec!["/memory/2".to_string()],
            },
        ];
        let result = convert_boot_nodes(&nodes);
        assert_eq!(result.len(), 1);
    }

    #[test]
    fn convert_addresses_invalid() {
        let result = convert_addresses(&["not-a-valid-address".to_string()]);
        assert!(matches!(result, Err(NetworkError::InvalidAddress(_))));
    }

    #[test]
    fn convert_addresses_ok() {
        let result = convert_addresses(&["/memory/1".to_string()]);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().len(), 1);
    }

    #[test]
    fn req_res_config_deserialize_duration_secs() {
        let cfg: ReqResConfig =
            serde_json::from_str(r#"{"message_timeout": 5}"#).unwrap();
        assert_eq!(cfg.message_timeout, Duration::from_secs(5));
    }

    #[test]
    fn req_res_config_builder_chaining() {
        let cfg = ReqResConfig::default()
            .with_message_timeout(Duration::from_secs(3))
            .with_max_concurrent_streams(50);
        assert_eq!(cfg.get_message_timeout(), Duration::from_secs(3));
        assert_eq!(cfg.get_max_concurrent_streams(), 50);
    }

    /// Serve one HTTP response with the given body on an ephemeral port and
    /// return its URL.
    async fn start_list_server(body: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener should bind");
        let addr = listener.local_addr().expect("listener has local address");
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            // Drain enough of the request to avoid RST on some platforms.
            let mut tmp = [0u8; 1024];
            let _ = stream.read(&mut tmp).await;
            let _ = stream.write_all(headers.as_bytes()).await;
            // Chunked writes; the client may close early when the body
            // exceeds the cap (broken pipe is expected then).
            for chunk in body.chunks(64 * 1024) {
                if stream.write_all(chunk).await.is_err() {
                    break;
                }
            }
            let _ = stream.shutdown().await;
        });
        format!("http://{addr}/list")
    }

    #[tokio::test]
    async fn request_peer_list_accepts_bounded_body() {
        let url = start_list_server(br#"["peer1","peer2"]"#.to_vec()).await;

        let peers = request_peer_list(
            reqwest::Client::new(),
            url,
            Duration::from_secs(5),
            CancellationToken::new(),
            CancellationToken::new(),
            "allow",
        )
        .await
        .expect("a small valid list must be accepted");

        assert_eq!(peers, vec!["peer1".to_owned(), "peer2".to_owned()]);
    }

    #[tokio::test]
    async fn request_peer_list_rejects_oversized_body() {
        let url =
            start_list_server(vec![b'x'; MAX_CONTROL_LIST_BODY_BYTES + 1])
                .await;

        let peers = request_peer_list(
            reqwest::Client::new(),
            url,
            Duration::from_secs(5),
            CancellationToken::new(),
            CancellationToken::new(),
            "allow",
        )
        .await;

        assert!(
            peers.is_none(),
            "an oversized body must be rejected whole, never truncated"
        );
    }
}
