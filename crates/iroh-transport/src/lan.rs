//! Signed ephemeral UDP LAN peer discovery & local interface hinting.
//!
//! Devices broadcast Ed25519-signed [`LanBeacon`] packets signed with their `iroh::SecretKey`.
//! Receivers verify the signature against the claimed `EndpointId` and freshness window before
//! updating [`TransportCascade`] with `(sender_ip, quic_port)` — eliminating manual IP entry
//! on Wi-Fi, Ethernet, and USB-C NCM links while rejecting spoofed or replayed packets.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use iroh::{EndpointId, PublicKey, SecretKey, Signature};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

use crate::{TransportCascade, TransportError, now_unix_ms};

/// Magic 4-byte wire prefix identifying an `iroh-transport` LAN beacon packet.
pub const LAN_BEACON_MAGIC: [u8; 4] = *b"OMLB";

/// Current LAN beacon schema version.
pub const LAN_BEACON_VERSION: u8 = 1;

/// Default IPv4 multicast group for zero-config LAN discovery.
pub const DEFAULT_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);

/// Default UDP port for zero-config LAN discovery.
pub const DEFAULT_MULTICAST_PORT: u16 = 47777;

/// Default periodic beacon broadcast interval in milliseconds.
pub const DEFAULT_BEACON_INTERVAL_MS: u64 = 3_000;

/// Default maximum permitted timestamp skew for replay protection (60 seconds).
pub const DEFAULT_MAX_SKEW_MS: u64 = 60_000;

const SIGNING_DOMAIN: &[u8] = b"omesh-lan-beacon-v1\0";

/// Signed ephemeral UDP beacon advertising a local Iroh endpoint on the LAN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanBeacon {
    /// Protocol version (`1`).
    pub version: u8,
    /// Lowercase hex `iroh::EndpointId` (Ed25519 public key).
    pub endpoint_id: String,
    /// Local QUIC/TCP listening port for direct connections.
    pub tcp_or_quic_port: u16,
    /// Human-friendly device or user label.
    pub display_name: String,
    /// Sender wall-clock timestamp in milliseconds since UNIX epoch.
    pub timestamp_ms: u64,
    /// Standard base64-encoded 64-byte Ed25519 signature over canonical beacon fields.
    pub signature: String,
}

impl LanBeacon {
    /// Create and sign a new LAN beacon using the local node's `iroh::SecretKey`.
    pub fn new_signed(
        secret_key: &SecretKey,
        tcp_or_quic_port: u16,
        display_name: impl Into<String>,
    ) -> Self {
        Self::new_signed_at(secret_key, tcp_or_quic_port, display_name, now_unix_ms())
    }

    /// Deterministic timestamp variant of [`Self::new_signed`].
    pub fn new_signed_at(
        secret_key: &SecretKey,
        tcp_or_quic_port: u16,
        display_name: impl Into<String>,
        timestamp_ms: u64,
    ) -> Self {
        let mut beacon = Self {
            version: LAN_BEACON_VERSION,
            endpoint_id: secret_key.public().to_string(),
            tcp_or_quic_port,
            display_name: display_name.into(),
            timestamp_ms,
            signature: String::new(),
        };
        let payload = beacon.signing_payload();
        let sig = secret_key.sign(&payload);
        beacon.signature = BASE64.encode(sig.to_bytes());
        beacon
    }

    /// Build the canonical domain-separated byte vector covered by the Ed25519 signature.
    pub fn signing_payload(&self) -> Vec<u8> {
        let ep_bytes = self.endpoint_id.as_bytes();
        let name_bytes = self.display_name.as_bytes();
        let mut out = Vec::with_capacity(
            SIGNING_DOMAIN.len() + 1 + 4 + ep_bytes.len() + 2 + 4 + name_bytes.len() + 8,
        );
        out.extend_from_slice(SIGNING_DOMAIN);
        out.push(self.version);
        out.extend_from_slice(&(ep_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(ep_bytes);
        out.extend_from_slice(&self.tcp_or_quic_port.to_be_bytes());
        out.extend_from_slice(&(name_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out
    }

    /// Verify beacon version, timestamp freshness, and Ed25519 signature against `endpoint_id`.
    pub fn verify(&self, max_clock_skew_ms: u64) -> Result<EndpointId, TransportError> {
        self.verify_at(now_unix_ms(), max_clock_skew_ms)
    }

    /// Deterministic timestamp variant of [`Self::verify`].
    pub fn verify_at(
        &self,
        now_ms: u64,
        max_clock_skew_ms: u64,
    ) -> Result<EndpointId, TransportError> {
        if self.version != LAN_BEACON_VERSION {
            return Err(TransportError::InvalidBeacon(format!(
                "unsupported beacon version {}",
                self.version
            )));
        }
        if self.tcp_or_quic_port == 0 {
            return Err(TransportError::InvalidBeacon(
                "tcp_or_quic_port must be non-zero".to_owned(),
            ));
        }

        let skew = now_ms.abs_diff(self.timestamp_ms);
        if skew > max_clock_skew_ms {
            return Err(TransportError::ExpiredBeacon {
                timestamp_ms: self.timestamp_ms,
                now_ms,
                max_skew_ms: max_clock_skew_ms,
            });
        }

        let public_key = PublicKey::from_str(&self.endpoint_id).map_err(|err| {
            TransportError::InvalidBeacon(format!("invalid endpoint_id '{}': {err}", self.endpoint_id))
        })?;

        let sig_bytes = BASE64
            .decode(self.signature.as_bytes())
            .map_err(|err| TransportError::InvalidSignature(format!("base64 decode failed: {err}")))?;
        let sig_array: [u8; Signature::LENGTH] = sig_bytes.try_into().map_err(|_| {
            TransportError::InvalidSignature("signature must be exactly 64 bytes".to_owned())
        })?;
        let signature = Signature::from_bytes(&sig_array);

        let payload = self.signing_payload();
        public_key
            .verify(&payload, &signature)
            .map_err(|err| TransportError::InvalidSignature(format!("Ed25519 verify failed: {err}")))?;

        Ok(public_key)
    }

    /// Serialize to wire format (`LAN_BEACON_MAGIC` + compact JSON).
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, TransportError> {
        let json = serde_json::to_vec(self)
            .map_err(|err| TransportError::Serialization(err.to_string()))?;
        let mut buf = Vec::with_capacity(LAN_BEACON_MAGIC.len() + json.len());
        buf.extend_from_slice(&LAN_BEACON_MAGIC);
        buf.extend_from_slice(&json);
        Ok(buf)
    }

    /// Parse from wire format (`LAN_BEACON_MAGIC` + JSON).
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, TransportError> {
        if bytes.len() < LAN_BEACON_MAGIC.len() || bytes[..4] != LAN_BEACON_MAGIC {
            return Err(TransportError::InvalidBeacon(
                "missing OMLB wire magic".to_owned(),
            ));
        }
        serde_json::from_slice(&bytes[4..])
            .map_err(|err| TransportError::Serialization(err.to_string()))
    }
}

/// Socket transport mode for [`LanDiscovery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanDiscoveryMode {
    /// Production zero-config IPv4 multicast (`239.255.77.77:47777` by default).
    Multicast {
        /// Multicast IPv4 group address.
        group: Ipv4Addr,
        /// Shared UDP port.
        port: u16,
    },
    /// Deterministic loopback/unicast mode for sandboxed environments and unit tests.
    UnicastLoopback {
        /// Local UDP bind address (use `127.0.0.1:0` for ephemeral port).
        bind_addr: SocketAddr,
        /// Explicit peer UDP listener addresses to send beacons to.
        targets: Vec<SocketAddr>,
    },
}

impl Default for LanDiscoveryMode {
    fn default() -> Self {
        Self::Multicast {
            group: DEFAULT_MULTICAST_ADDR,
            port: DEFAULT_MULTICAST_PORT,
        }
    }
}

/// Configuration for [`LanDiscovery`].
#[derive(Debug, Clone)]
pub struct LanDiscoveryConfig {
    /// Local Iroh QUIC port advertised inside signed beacons.
    pub quic_port: u16,
    /// Human-readable device name advertised in beacons.
    pub display_name: String,
    /// Multicast or unicast loopback socket mode.
    pub mode: LanDiscoveryMode,
    /// Interval between automatic periodic beacon broadcasts.
    pub beacon_interval: Duration,
    /// Maximum allowed clock skew for verifying incoming beacons.
    pub max_clock_skew_ms: u64,
    /// Ignore beacons signed by our own `EndpointId` (default `true`).
    pub ignore_self: bool,
}

impl LanDiscoveryConfig {
    /// Default multicast configuration for a local QUIC port and device name.
    pub fn multicast(quic_port: u16, display_name: impl Into<String>) -> Self {
        Self {
            quic_port,
            display_name: display_name.into(),
            mode: LanDiscoveryMode::default(),
            beacon_interval: Duration::from_millis(DEFAULT_BEACON_INTERVAL_MS),
            max_clock_skew_ms: DEFAULT_MAX_SKEW_MS,
            ignore_self: true,
        }
    }

    /// Loopback/unicast configuration suitable for sandboxes and automated tests.
    pub fn loopback(
        quic_port: u16,
        display_name: impl Into<String>,
        bind_addr: SocketAddr,
        targets: Vec<SocketAddr>,
    ) -> Self {
        Self {
            quic_port,
            display_name: display_name.into(),
            mode: LanDiscoveryMode::UnicastLoopback { bind_addr, targets },
            beacon_interval: Duration::from_millis(DEFAULT_BEACON_INTERVAL_MS),
            max_clock_skew_ms: DEFAULT_MAX_SKEW_MS,
            ignore_self: true,
        }
    }
}

/// Verified peer discovery event emitted by [`LanDiscovery`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredLanPeer {
    /// Verified peer `EndpointId` (hex).
    pub endpoint_id: String,
    /// Direct socket address `(sender_ip, beacon.tcp_or_quic_port)`.
    pub addr: SocketAddr,
    /// Friendly display name from the verified beacon.
    pub display_name: String,
    /// Sender beacon timestamp in milliseconds since UNIX epoch.
    pub timestamp_ms: u64,
}

/// Async LAN peer discovery service backed by `socket2` + `tokio::net::UdpSocket`.
pub struct LanDiscovery {
    local_addr: SocketAddr,
    socket: Arc<UdpSocket>,
    secret_key: SecretKey,
    config: LanDiscoveryConfig,
    targets: Arc<RwLock<Vec<SocketAddr>>>,
    events_tx: broadcast::Sender<DiscoveredLanPeer>,
    invalid_beacons_rejected: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl LanDiscovery {
    /// Bind the discovery socket and spawn the background beacon broadcaster & listener task.
    pub async fn start(
        secret_key: SecretKey,
        config: LanDiscoveryConfig,
        cascade: TransportCascade,
    ) -> Result<Self, TransportError> {
        let (std_socket, initial_targets) = match &config.mode {
            LanDiscoveryMode::Multicast { group, port } => {
                let sock = bind_reusable_udp(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), *port),
                    true,
                )?;
                // Best-effort multicast group join: sandboxes without multicast routing can still bind cleanly.
                let _ = sock.join_multicast_v4(group, &Ipv4Addr::UNSPECIFIED);
                let _ = sock.set_multicast_loop_v4(true);
                (sock, vec![SocketAddr::new(IpAddr::V4(*group), *port)])
            }
            LanDiscoveryMode::UnicastLoopback { bind_addr, targets } => {
                let sock = bind_reusable_udp(*bind_addr, false)?;
                (sock, targets.clone())
            }
        };

        let socket = Arc::new(UdpSocket::from_std(std_socket)?);
        let local_addr = socket.local_addr()?;
        let targets = Arc::new(RwLock::new(initial_targets));
        let (events_tx, _) = broadcast::channel(64);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let invalid_beacons_rejected = Arc::new(AtomicU64::new(0));

        let task_socket = Arc::clone(&socket);
        let task_key = secret_key.clone();
        let task_cfg = config.clone();
        let task_targets = Arc::clone(&targets);
        let task_events = events_tx.clone();
        let task_rejected = Arc::clone(&invalid_beacons_rejected);
        let self_endpoint_id = secret_key.public().to_string();

        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(task_cfg.beacon_interval.max(Duration::from_millis(50)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut recv_buf = [0u8; 2048];

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let _ = send_signed_beacon(
                            &task_socket,
                            &task_key,
                            task_cfg.quic_port,
                            &task_cfg.display_name,
                            &task_targets,
                        ).await;
                    }
                    recv = task_socket.recv_from(&mut recv_buf) => {
                        let Ok((len, src_addr)) = recv else {
                            continue;
                        };
                        match handle_incoming_packet(
                            &recv_buf[..len],
                            src_addr,
                            &self_endpoint_id,
                            task_cfg.ignore_self,
                            task_cfg.max_clock_skew_ms,
                            &cascade,
                        ) {
                            Ok(Some(peer)) => {
                                let _ = task_events.send(peer);
                            }
                            Ok(None) => {}
                            Err(_) => {
                                task_rejected.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            socket,
            secret_key,
            config,
            targets,
            events_tx,
            invalid_beacons_rejected,
            shutdown_tx,
            task,
        })
    }

    /// Bound local UDP socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Add a dynamic unicast target (useful for loopback tests or USB-C NCM peer hints).
    pub fn add_target(&self, target: SocketAddr) {
        if let Ok(mut guard) = self.targets.write()
            && !guard.contains(&target)
        {
            guard.push(target);
        }
    }

    /// Immediately broadcast a fresh signed [`LanBeacon`] to all configured targets.
    pub async fn broadcast_now(&self) -> Result<(), TransportError> {
        send_signed_beacon(
            &self.socket,
            &self.secret_key,
            self.config.quic_port,
            &self.config.display_name,
            &self.targets,
        )
        .await
    }

    /// Subscribe to verified LAN peer discovery events.
    pub fn subscribe(&self) -> broadcast::Receiver<DiscoveredLanPeer> {
        self.events_tx.subscribe()
    }

    /// Total number of invalid, forged, or expired UDP packets rejected so far.
    pub fn invalid_beacons_rejected(&self) -> u64 {
        self.invalid_beacons_rejected.load(Ordering::Relaxed)
    }

    /// Stop the background discovery loop gracefully.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for LanDiscovery {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }
}

fn bind_reusable_udp(addr: SocketAddr, reuse_port: bool) -> Result<StdUdpSocket, TransportError> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        let _ = socket.set_reuse_port(true);
    }
    #[cfg(not(unix))]
    let _ = reuse_port;

    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(addr))?;
    Ok(StdUdpSocket::from(socket))
}

async fn send_signed_beacon(
    socket: &UdpSocket,
    secret_key: &SecretKey,
    quic_port: u16,
    display_name: &str,
    targets: &Arc<RwLock<Vec<SocketAddr>>>,
) -> Result<(), TransportError> {
    let beacon = LanBeacon::new_signed(secret_key, quic_port, display_name);
    let wire = beacon.to_wire_bytes()?;
    let dests: Vec<SocketAddr> = targets.read().map(|g| g.clone()).unwrap_or_default();
    let mut sent = 0usize;
    let mut last_err = None;
    for dest in dests {
        match socket.send_to(&wire, dest).await {
            Ok(_) => sent += 1,
            Err(err) => last_err = Some(err),
        }
    }
    if sent == 0
        && let Some(err) = last_err
    {
        return Err(TransportError::Io(err));
    }
    Ok(())
}

fn handle_incoming_packet(
    packet: &[u8],
    src_addr: SocketAddr,
    self_endpoint_id: &str,
    ignore_self: bool,
    max_clock_skew_ms: u64,
    cascade: &TransportCascade,
) -> Result<Option<DiscoveredLanPeer>, TransportError> {
    let beacon = LanBeacon::from_wire_bytes(packet)?;
    beacon.verify(max_clock_skew_ms)?;

    if ignore_self && beacon.endpoint_id == self_endpoint_id {
        return Ok(None);
    }

    let peer_addr = SocketAddr::new(src_addr.ip(), beacon.tcp_or_quic_port);
    cascade.record_lan_peer(&beacon.endpoint_id, peer_addr, Some(&beacon.display_name));

    Ok(Some(DiscoveredLanPeer {
        endpoint_id: beacon.endpoint_id,
        addr: peer_addr,
        display_name: beacon.display_name,
        timestamp_ms: beacon.timestamp_ms,
    }))
}

/// Hint describing a detected local LAN or USB-C NCM network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalInterfaceHint {
    /// Interface name (e.g. `wlan0`, `usb0`, `ncm0`, `en0`, or `primary-ipv4`).
    pub name: String,
    /// `true` if the interface matches USB-C NCM / USB gadget ethernet naming.
    pub is_usb_ncm: bool,
    /// `true` if an RFC1918 private IPv4 address (`10/8`, `172.16/12`, `192.168/16`) was detected.
    pub is_rfc1918: bool,
    /// `true` if an IPv4 link-local (`169.254/16`) address was detected (common on USB-C NCM).
    pub is_link_local: bool,
    /// Whether the interface appears administratively/operationally up.
    pub is_up: bool,
    /// Optional detected local IPv4 address hint.
    pub ipv4_hint: Option<Ipv4Addr>,
}

/// Returns `true` if an IPv4 address lies inside RFC1918 private space.
pub const fn is_rfc1918(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (b >= 16 && b <= 31)) || (a == 192 && b == 168)
}

/// Returns `true` if an interface name matches common Linux/macOS USB-C NCM naming patterns.
pub fn is_usb_ncm_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("usb")
        || lower.starts_with("ncm")
        || lower.starts_with("rndis")
        || lower.starts_with("enx")
}

/// Detect local USB-C NCM and RFC1918 interface hints cross-platform safely.
pub fn detect_local_interface_hints() -> Vec<LocalInterfaceHint> {
    let mut hints = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "lo" {
                    continue;
                }
                let operstate = std::fs::read_to_string(entry.path().join("operstate"))
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                let is_up = operstate == "up" || operstate == "unknown";
                let is_usb_ncm = is_usb_ncm_interface_name(&name);
                if is_usb_ncm || name.starts_with("wlan") || name.starts_with("eth") || name.starts_with("en") || name.starts_with("wl") {
                    hints.push(LocalInterfaceHint {
                        name,
                        is_usb_ncm,
                        is_rfc1918: false,
                        is_link_local: false,
                        is_up,
                        ipv4_hint: None,
                    });
                }
            }
        }
    }

    // Cross-platform kernel routing table probe (zero packets transmitted) for primary IPv4 hint.
    if let Some(local_ip) = probe_primary_ipv4() {
        let rfc1918 = is_rfc1918(local_ip);
        let link_local = local_ip.is_link_local();
        hints.push(LocalInterfaceHint {
            name: "primary-ipv4".to_owned(),
            is_usb_ncm: link_local,
            is_rfc1918: rfc1918,
            is_link_local: link_local,
            is_up: true,
            ipv4_hint: Some(local_ip),
        });
    }

    hints
}

fn probe_primary_ipv4() -> Option<Ipv4Addr> {
    let sock = StdUdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // UDP connect on a non-routed documentation/private destination queries the OS route table
    // without sending any packets on the wire.
    for target in ["10.255.255.254:80", "192.0.2.1:80"] {
        if sock.connect(target).is_ok()
            && let Ok(SocketAddr::V4(v4)) = sock.local_addr()
            && !v4.ip().is_unspecified()
            && !v4.ip().is_loopback()
        {
            return Some(*v4.ip());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PrivacyPolicy;

    #[test]
    fn lan_beacon_ed25519_sign_verify_and_tamper_rejection() {
        let key = SecretKey::generate();
        let now = 1_700_000_000_000;
        let beacon = LanBeacon::new_signed_at(&key, 49152, "Pixel 8a", now);

        let verified_id = beacon.verify_at(now + 1_000, DEFAULT_MAX_SKEW_MS).unwrap();
        assert_eq!(verified_id, key.public());

        // Wire roundtrip succeeds.
        let wire = beacon.to_wire_bytes().unwrap();
        let decoded = LanBeacon::from_wire_bytes(&wire).unwrap();
        assert_eq!(decoded, beacon);
        assert!(decoded.verify_at(now + 500, DEFAULT_MAX_SKEW_MS).is_ok());

        // Tampering with port MUST fail signature check.
        let mut tampered_port = beacon.clone();
        tampered_port.tcp_or_quic_port = 1337;
        assert!(matches!(
            tampered_port.verify_at(now, DEFAULT_MAX_SKEW_MS),
            Err(TransportError::InvalidSignature(_))
        ));

        // Tampering with display_name MUST fail signature check.
        let mut tampered_name = beacon.clone();
        tampered_name.display_name = "Evil Spoofer".to_owned();
        assert!(matches!(
            tampered_name.verify_at(now, DEFAULT_MAX_SKEW_MS),
            Err(TransportError::InvalidSignature(_))
        ));

        // Spoofing endpoint_id with another key MUST fail signature check.
        let other_key = SecretKey::generate();
        let mut spoofed_id = beacon.clone();
        spoofed_id.endpoint_id = other_key.public().to_string();
        assert!(matches!(
            spoofed_id.verify_at(now, DEFAULT_MAX_SKEW_MS),
            Err(TransportError::InvalidSignature(_))
        ));

        // Replayed / stale beacon outside skew window MUST be rejected.
        assert!(matches!(
            beacon.verify_at(now + DEFAULT_MAX_SKEW_MS + 1, DEFAULT_MAX_SKEW_MS),
            Err(TransportError::ExpiredBeacon { .. })
        ));
    }

    #[test]
    fn rfc1918_and_usb_ncm_helpers() {
        assert!(is_rfc1918(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(is_rfc1918(Ipv4Addr::new(172, 16, 4, 1)));
        assert!(is_rfc1918(Ipv4Addr::new(172, 31, 255, 254)));
        assert!(!is_rfc1918(Ipv4Addr::new(172, 32, 0, 1)));
        assert!(is_rfc1918(Ipv4Addr::new(192, 168, 1, 42)));
        assert!(!is_rfc1918(Ipv4Addr::new(8, 8, 8, 8)));

        assert!(is_usb_ncm_interface_name("usb0"));
        assert!(is_usb_ncm_interface_name("ncm0"));
        assert!(is_usb_ncm_interface_name("enx0242ac110002"));
        assert!(!is_usb_ncm_interface_name("wlan0"));
    }

    #[tokio::test]
    async fn live_loopback_udp_beacon_exchange_updates_cascade() {
        let key_a = SecretKey::generate();
        let key_b = SecretKey::generate();
        let cascade_a = TransportCascade::new(PrivacyPolicy::CascadeAll);
        let cascade_b = TransportCascade::new(PrivacyPolicy::CascadeAll);

        let bind_ephemeral: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut cfg_a = LanDiscoveryConfig::loopback(51001, "Node-A", bind_ephemeral, vec![]);
        cfg_a.beacon_interval = Duration::from_secs(60);
        let mut cfg_b = LanDiscoveryConfig::loopback(51002, "Node-B", bind_ephemeral, vec![]);
        cfg_b.beacon_interval = Duration::from_secs(60);

        let disc_a = LanDiscovery::start(key_a.clone(), cfg_a, cascade_a.clone())
            .await
            .unwrap();
        let disc_b = LanDiscovery::start(key_b.clone(), cfg_b, cascade_b.clone())
            .await
            .unwrap();

        // First send a tampered beacon to Node A (before adding Node B's real target)
        // to verify live cryptographic rejection on the UDP socket.
        let mut forged = LanBeacon::new_signed(&key_b, 9999, "Forged-B");
        forged.tcp_or_quic_port = 6666;
        let forged_wire = forged.to_wire_bytes().unwrap();
        let attacker_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        attacker_sock
            .send_to(&forged_wire, disc_a.local_addr())
            .await
            .unwrap();

        // Wait briefly for Node A's listener to process and reject the forged packet.
        for _ in 0..40 {
            if disc_a.invalid_beacons_rejected() >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(disc_a.invalid_beacons_rejected() >= 1);
        assert!(cascade_a.peer_reachability(&key_b.public().to_string()).is_none());

        // Now connect targets and broadcast valid signed beacons both ways.
        disc_a.add_target(disc_b.local_addr());
        disc_b.add_target(disc_a.local_addr());

        let mut rx_a = disc_a.subscribe();
        let mut rx_b = disc_b.subscribe();

        disc_a.broadcast_now().await.unwrap();
        disc_b.broadcast_now().await.unwrap();

        let peer_seen_by_a = tokio::time::timeout(Duration::from_secs(2), rx_a.recv())
            .await
            .expect("Node A timed out waiting for Node B beacon")
            .unwrap();
        let peer_seen_by_b = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .expect("Node B timed out waiting for Node A beacon")
            .unwrap();

        assert_eq!(peer_seen_by_a.endpoint_id, key_b.public().to_string());
        assert_eq!(
            peer_seen_by_a.addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51002)
        );
        assert_eq!(peer_seen_by_a.display_name, "Node-B");

        assert_eq!(peer_seen_by_b.endpoint_id, key_a.public().to_string());
        assert_eq!(
            peer_seen_by_b.addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51001)
        );

        // Verify TransportCascade PeerReachability was updated automatically!
        let reach_b = cascade_a
            .peer_reachability(&key_b.public().to_string())
            .expect("Node B must be registered in cascade A");
        assert_eq!(
            reach_b.direct_addrs,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51002)]
        );
        assert_eq!(reach_b.display_name.as_deref(), Some("Node-B"));
        assert!(disc_a.invalid_beacons_rejected() >= 1);

        disc_a.shutdown();
        disc_b.shutdown();
    }
}
