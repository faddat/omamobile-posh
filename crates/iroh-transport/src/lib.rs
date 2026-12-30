//! Pluggable multi-radio transport cascade for resilient mobile & desktop Iroh networking.
//!
//! `iroh-transport` coordinates ordered transport fallback across:
//! 1. [`TransportKind::LanDirect`] (priority 10) — direct IPv4/IPv6 QUIC over Wi-Fi, Ethernet, or USB-C NCM
//! 2. [`TransportKind::WifiMesh`] (priority 20) — OS-level 802.11s / Wi-Fi Direct AP-less mesh
//! 3. [`TransportKind::Bluetooth`] (priority 30) — BlueZ RFCOMM / BLE GATT framed envelope link
//! 4. [`TransportKind::LoRa`] (priority 40) — Meshtastic TCP/Serial low-bandwidth off-grid link
//! 5. [`TransportKind::IrohRelay`] (priority 50) — automatic Iroh Relay QUIC fallback
//! 6. [`TransportKind::BlindSwarm`] (priority 60) — async zero-knowledge store-and-forward fallback

pub mod bluetooth;
pub mod cascade;
pub mod lan;
pub mod lora;
pub mod wifi_mesh;

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub use bluetooth::{
    BT_HEADER_LEN, BT_MAGIC, BT_MAX_CHUNK_PAYLOAD, BT_MTU_BYTES, BluetoothTransport, BtFrame,
    BtReassembler, chunk_payload as chunk_bt_payload,
};
pub use cascade::{
    CircuitBreakerConfig, CircuitSnapshot, PayloadKind, PeerReachability, PrivacyPolicy,
    ResolvedRoute, TransportCascade,
};
pub use lan::{
    DEFAULT_BEACON_INTERVAL_MS, DEFAULT_MAX_SKEW_MS, DEFAULT_MULTICAST_ADDR,
    DEFAULT_MULTICAST_PORT, DiscoveredLanPeer, LAN_BEACON_MAGIC, LAN_BEACON_VERSION, LanBeacon,
    LanDiscovery, LanDiscoveryConfig, LanDiscoveryMode, LocalInterfaceHint,
    detect_local_interface_hints, is_rfc1918, is_usb_ncm_interface_name,
};
pub use lora::{
    DEFAULT_MESHTASTIC_TCP_PORT, LORA_HEADER_LEN, LORA_MAGIC, LORA_MAX_CHUNK_PAYLOAD,
    LORA_MAX_FRAME_BYTES, LoraChunk, LoraEndpointConfig, LoraReassembler, LoraReassemblyStatus,
    LoraTransport, MESHTASTIC_STREAM_MAGIC, chunk_lora_payload, decode_meshtastic_frame,
    encode_meshtastic_frame, lora_msg_id,
};
pub use wifi_mesh::{
    HandoffReport, MeshInterfaceInfo, MeshInterfaceKind, WifiMeshAdapter, is_mesh_interface_name,
};

/// Ordered radio and overlay transport tiers supported by the cascade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TransportKind {
    /// Priority 10 — direct IPv4/IPv6 QUIC over Wi-Fi, Ethernet, or USB-C NCM.
    LanDirect,
    /// Priority 20 — OS-level 802.11s / Wi-Fi Direct AP-less mesh.
    WifiMesh,
    /// Priority 30 — BlueZ RFCOMM / BLE GATT framed envelope link.
    Bluetooth,
    /// Priority 40 — Meshtastic TCP/Serial low-bandwidth off-grid link.
    LoRa,
    /// Priority 50 — automatic Iroh Relay QUIC fallback.
    IrohRelay,
    /// Priority 60 — async zero-knowledge store-and-forward fallback.
    BlindSwarm,
}

impl TransportKind {
    /// All transport kinds in canonical cascade priority order.
    pub const ALL: [TransportKind; 6] = [
        TransportKind::LanDirect,
        TransportKind::WifiMesh,
        TransportKind::Bluetooth,
        TransportKind::LoRa,
        TransportKind::IrohRelay,
        TransportKind::BlindSwarm,
    ];

    /// Numeric cascade priority (lower value = preferred earlier).
    pub const fn priority(self) -> u8 {
        match self {
            TransportKind::LanDirect => 10,
            TransportKind::WifiMesh => 20,
            TransportKind::Bluetooth => 30,
            TransportKind::LoRa => 40,
            TransportKind::IrohRelay => 50,
            TransportKind::BlindSwarm => 60,
        }
    }

    /// Static transport capability envelope used by the scheduler.
    pub const fn capabilities(self) -> TransportCapabilities {
        match self {
            TransportKind::LanDirect => TransportCapabilities {
                max_payload_bytes: usize::MAX,
                supports_streams: true,
                supports_files: true,
                typical_rtt_ms: 3,
            },
            TransportKind::WifiMesh => TransportCapabilities {
                max_payload_bytes: usize::MAX,
                supports_streams: true,
                supports_files: true,
                typical_rtt_ms: 15,
            },
            TransportKind::Bluetooth => TransportCapabilities {
                max_payload_bytes: 256 * 1024,
                supports_streams: false,
                supports_files: false,
                typical_rtt_ms: 60,
            },
            TransportKind::LoRa => TransportCapabilities {
                max_payload_bytes: 2_048,
                supports_streams: false,
                supports_files: false,
                typical_rtt_ms: 2_500,
            },
            TransportKind::IrohRelay => TransportCapabilities {
                max_payload_bytes: usize::MAX,
                supports_streams: true,
                supports_files: true,
                typical_rtt_ms: 45,
            },
            TransportKind::BlindSwarm => TransportCapabilities {
                max_payload_bytes: 16 * 1024 * 1024,
                supports_streams: false,
                supports_files: true,
                typical_rtt_ms: 500,
            },
        }
    }

    /// Returns `true` if this transport exposes direct local/home IP addresses.
    pub const fn is_ip_direct(self) -> bool {
        matches!(self, TransportKind::LanDirect | TransportKind::WifiMesh)
    }

    /// Stable human-readable identifier for logs, telemetry, and JSON APIs.
    pub const fn as_str(self) -> &'static str {
        match self {
            TransportKind::LanDirect => "lan_direct",
            TransportKind::WifiMesh => "wifi_mesh",
            TransportKind::Bluetooth => "bluetooth",
            TransportKind::LoRa => "lora",
            TransportKind::IrohRelay => "iroh_relay",
            TransportKind::BlindSwarm => "blind_swarm",
        }
    }
}

impl fmt::Display for TransportKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Static capability profile of a transport tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportCapabilities {
    /// Maximum recommended single-message payload size in bytes.
    pub max_payload_bytes: usize,
    /// Whether this transport natively supports long-lived bidirectional streams.
    pub supports_streams: bool,
    /// Whether this transport is eligible for multi-megabyte file transfers.
    pub supports_files: bool,
    /// Typical round-trip latency in milliseconds under healthy conditions.
    pub typical_rtt_ms: u32,
}

/// Live health and availability snapshot reported by a transport adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportHealth {
    /// Transport tier represented by this health snapshot.
    pub kind: TransportKind,
    /// Whether the underlying radio/link is currently usable.
    pub available: bool,
    /// Number of active or recently seen peers on this transport.
    pub active_peers: usize,
    /// Most recent error string if degraded or probing failed.
    pub last_error: Option<String>,
    /// Measured or estimated round-trip latency in milliseconds.
    pub rtt_ms: Option<u32>,
    /// Actionable status detail suitable for CLI/UI display.
    pub detail: String,
}

impl TransportHealth {
    /// Construct a healthy, available snapshot.
    pub fn available(kind: TransportKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            available: true,
            active_peers: 0,
            last_error: None,
            rtt_ms: Some(kind.capabilities().typical_rtt_ms),
            detail: detail.into(),
        }
    }

    /// Construct an unavailable snapshot with actionable status text.
    pub fn unavailable(kind: TransportKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            available: false,
            active_peers: 0,
            last_error: None,
            rtt_ms: None,
            detail: detail.into(),
        }
    }
}

/// Pluggable trait implemented by radio/network adapters feeding [`TransportCascade`].
pub trait TransportAdapter: Send + Sync {
    /// The transport tier handled by this adapter.
    fn kind(&self) -> TransportKind;

    /// Capability profile for this adapter (defaults to [`TransportKind::capabilities`]).
    fn capabilities(&self) -> TransportCapabilities {
        self.kind().capabilities()
    }

    /// Return the adapter's current health snapshot.
    fn health(&self) -> TransportHealth;

    /// Actively re-probe local hardware/OS state and return updated health.
    fn refresh(&self) -> TransportHealth {
        self.health()
    }
}

/// Unified error type across all `iroh-transport` modules.
#[derive(Debug)]
pub enum TransportError {
    /// Underlying OS/network I/O failure.
    Io(std::io::Error),
    /// Wire/JSON serialization or deserialization failure.
    Serialization(String),
    /// Malformed beacon framing or unsupported protocol version.
    InvalidBeacon(String),
    /// Ed25519 signature verification failed on a beacon.
    InvalidSignature(String),
    /// Beacon timestamp exceeded the allowed replay/skew window.
    ExpiredBeacon {
        /// Beacon timestamp in milliseconds since UNIX epoch.
        timestamp_ms: u64,
        /// Current verification timestamp in milliseconds since UNIX epoch.
        now_ms: u64,
        /// Maximum permitted skew in milliseconds.
        max_skew_ms: u64,
    },
    /// Frame or payload exceeded the transport's MTU or chunk ceiling.
    FrameTooLarge {
        /// Actual byte length or chunk count.
        actual: usize,
        /// Maximum permitted byte length or chunk count.
        max: usize,
    },
    /// Integrity checksum/tag verification failed on a received frame.
    CorruptedFrame(String),
    /// Structural error in a binary frame (bad magic, out-of-range index, truncated header).
    InvalidFrame(String),
    /// Requested transport is unavailable or unconfigured.
    Unavailable(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Io(err) => write!(f, "transport I/O error: {err}"),
            TransportError::Serialization(msg) => write!(f, "serialization error: {msg}"),
            TransportError::InvalidBeacon(msg) => write!(f, "invalid LAN beacon: {msg}"),
            TransportError::InvalidSignature(msg) => write!(f, "invalid beacon signature: {msg}"),
            TransportError::ExpiredBeacon {
                timestamp_ms,
                now_ms,
                max_skew_ms,
            } => write!(
                f,
                "expired LAN beacon (timestamp_ms={timestamp_ms}, now_ms={now_ms}, max_skew_ms={max_skew_ms})"
            ),
            TransportError::FrameTooLarge { actual, max } => {
                write!(f, "frame/payload too large ({actual} > max {max})")
            }
            TransportError::CorruptedFrame(msg) => write!(f, "corrupted frame: {msg}"),
            TransportError::InvalidFrame(msg) => write!(f, "invalid frame: {msg}"),
            TransportError::Unavailable(msg) => write!(f, "transport unavailable: {msg}"),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TransportError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for TransportError {
    fn from(value: std::io::Error) -> Self {
        TransportError::Io(value)
    }
}

/// Current wall-clock timestamp in milliseconds since UNIX epoch.
pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}
