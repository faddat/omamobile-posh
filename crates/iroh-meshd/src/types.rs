//! Core data models, share URIs, safety numbers, and event types for `iroh-meshd`.

use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use iroh::{EndpointAddr, EndpointId, RelayUrl};
use iroh_swarm::SwarmStats;
use iroh_transport::{PrivacyPolicy, TransportHealth, TransportKind};
use serde::{Deserialize, Serialize};

use crate::error::{MeshError, Result};

/// ALPN identifier for omaMobile v2 QUIC messaging, resumable file transfers, and file drops.
pub const MSG_ALPN: &[u8] = b"omamobile/msg/2";

/// Chunk size for BLAKE3-verified resumable file transfers (256 KiB).
pub const CHUNK_SIZE: usize = 256 * 1024;

/// URI prefix for encoded peer share cards.
pub const SHARE_CARD_URI_PREFIX: &str = "omesh://peer/";

/// URI prefix for encoded pure-Iroh file drop tickets.
pub const FILE_TICKET_URI_PREFIX: &str = "omesh://file/";

const SAFETY_NUMBER_DOMAIN: &[u8] = b"omamobile-safety-v1";

/// Shareable peer contact card (`omesh://peer/<base64url>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareCard {
    pub version: u8,
    pub endpoint_id: String,
    pub display_name: String,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub swarm_nodes: Vec<String>,
}

impl ShareCard {
    /// Current ShareCard schema version.
    pub const CURRENT_VERSION: u8 = 1;

    /// Encode this share card into a compact `omesh://peer/<base64url>` URI.
    pub fn encode_uri(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        let encoded = URL_SAFE_NO_PAD.encode(json);
        format!("{SHARE_CARD_URI_PREFIX}{encoded}")
    }

    /// Decode an `omesh://peer/<base64url>` URI, or gracefully parse a raw 64-hex `EndpointId`.
    pub fn decode_uri(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(MeshError::InvalidInput("empty peer URI or EndpointId".into()));
        }

        if let Some(payload) = trimmed.strip_prefix(SHARE_CARD_URI_PREFIX) {
            let bytes = URL_SAFE_NO_PAD
                .decode(payload.trim())
                .map_err(|e| MeshError::InvalidInput(format!("invalid share card base64url: {e}")))?;
            let card: ShareCard = serde_json::from_slice(&bytes)
                .map_err(|e| MeshError::InvalidInput(format!("invalid share card JSON: {e}")))?;
            if card.version == 0 || card.version > Self::CURRENT_VERSION {
                return Err(MeshError::InvalidInput(format!(
                    "unsupported share card version {}",
                    card.version
                )));
            }
            EndpointId::from_str(&card.endpoint_id).map_err(|e| {
                MeshError::InvalidInput(format!(
                    "invalid endpoint_id '{}' in share card: {e}",
                    card.endpoint_id
                ))
            })?;
            return Ok(card);
        }

        // Graceful fallback: raw 64-hex EndpointId string.
        let endpoint_id = EndpointId::from_str(trimmed).map_err(|e| {
            MeshError::InvalidInput(format!(
                "expected 'omesh://peer/...' URI or valid EndpointId: {e}"
            ))
        })?;
        let id_str = endpoint_id.to_string();
        let display_name = format!("peer-{}", &id_str[..id_str.len().min(8)]);
        Ok(Self {
            version: Self::CURRENT_VERSION,
            endpoint_id: id_str,
            display_name,
            direct_addrs: Vec::new(),
            relay_url: None,
            swarm_nodes: Vec::new(),
        })
    }

    /// Parse the card's `endpoint_id` into an [`EndpointId`].
    pub fn parsed_endpoint_id(&self) -> Result<EndpointId> {
        EndpointId::from_str(&self.endpoint_id).map_err(|e| {
            MeshError::InvalidInput(format!("invalid endpoint_id '{}': {e}", self.endpoint_id))
        })
    }

    /// Build an [`EndpointAddr`] from this share card, optionally omitting direct IPs.
    pub fn to_endpoint_addr(&self, include_direct_addrs: bool) -> Result<EndpointAddr> {
        let id = self.parsed_endpoint_id()?;
        let mut addr = EndpointAddr::new(id);
        if include_direct_addrs {
            for raw in &self.direct_addrs {
                if let Ok(sock) = raw.parse::<SocketAddr>() {
                    addr = addr.with_ip_addr(sock);
                }
            }
        }
        if let Some(ref relay) = self.relay_url
            && let Ok(parsed) = relay.parse::<RelayUrl>()
        {
            addr = addr.with_relay_url(parsed);
        }
        Ok(addr)
    }
}

/// Encrypted persisted contact entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRecord {
    pub endpoint_id: String,
    pub nickname: String,
    pub safety_number: String,
    pub verified: bool,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
    #[serde(default)]
    pub swarm_nodes: Vec<String>,
    #[serde(default)]
    pub unread_count: u32,
    #[serde(default)]
    pub last_transport: Option<TransportKind>,
    pub last_seen_ms: u64,
    pub created_at_ms: u64,
}

/// Direction of a chat message or file transfer relative to the local node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageDirection {
    Outgoing,
    Incoming,
}

/// Lifecycle delivery status of a chat message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageStatus {
    Queued,
    SwarmStored,
    Delivered,
    Read,
    Failed,
}

/// High-level message kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    Text,
    File,
}

/// File attachment metadata embedded in a [`MessageRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub transfer_id: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub blake3_root: String,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub mime_type: String,
    #[serde(default)]
    pub local_path: Option<String>,
}

/// Encrypted persisted message record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRecord {
    pub id: String,
    pub peer_id: String,
    pub direction: MessageDirection,
    pub kind: MessageKind,
    pub text: String,
    #[serde(default)]
    pub file: Option<FileMeta>,
    pub status: MessageStatus,
    #[serde(default)]
    pub transport_used: Option<TransportKind>,
    pub timestamp_ms: u64,
}

/// Progress state of a resumable BLAKE3 file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Offering,
    Transferring,
    Paused,
    Completed,
    Failed,
}

/// Encrypted persisted transfer tracking record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferRecord {
    pub transfer_id: String,
    pub peer_id: String,
    pub direction: MessageDirection,
    pub file_name: String,
    pub size_bytes: u64,
    pub blake3_root: String,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub completed_chunks: u32,
    pub state: TransferState,
    #[serde(default)]
    pub local_path: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    pub updated_at_ms: u64,
}

/// Public wire payload encoded inside an `omesh://file/<base64url>` drop ticket URI.
///
/// Intentionally excludes the host's private `local_path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileTicket {
    pub version: u8,
    pub token: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub blake3_root: String,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub endpoint_id: String,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
}

impl FileTicket {
    pub const CURRENT_VERSION: u8 = 1;

    /// Encode this file ticket to an `omesh://file/<base64url>` URI.
    pub fn encode_uri(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        let encoded = URL_SAFE_NO_PAD.encode(json);
        format!("{FILE_TICKET_URI_PREFIX}{encoded}")
    }

    /// Decode an `omesh://file/<base64url>` URI.
    pub fn decode_uri(uri: &str) -> Result<Self> {
        let trimmed = uri.trim();
        let Some(payload) = trimmed.strip_prefix(FILE_TICKET_URI_PREFIX) else {
            return Err(MeshError::InvalidInput(
                "file ticket URI must start with 'omesh://file/'".into(),
            ));
        };
        let bytes = URL_SAFE_NO_PAD
            .decode(payload.trim())
            .map_err(|e| MeshError::InvalidInput(format!("invalid file ticket base64url: {e}")))?;
        let ticket: FileTicket = serde_json::from_slice(&bytes)
            .map_err(|e| MeshError::InvalidInput(format!("invalid file ticket JSON: {e}")))?;
        if ticket.version == 0 || ticket.version > Self::CURRENT_VERSION {
            return Err(MeshError::InvalidInput(format!(
                "unsupported file ticket version {}",
                ticket.version
            )));
        }
        EndpointId::from_str(&ticket.endpoint_id).map_err(|e| {
            MeshError::InvalidInput(format!("invalid endpoint_id in file ticket: {e}"))
        })?;
        if ticket.token.is_empty() || ticket.blake3_root.len() != 64 {
            return Err(MeshError::InvalidInput(
                "invalid token or blake3_root in file ticket".into(),
            ));
        }
        Ok(ticket)
    }

    /// Parse `endpoint_id` into an [`EndpointId`].
    pub fn parsed_endpoint_id(&self) -> Result<EndpointId> {
        EndpointId::from_str(&self.endpoint_id).map_err(|e| {
            MeshError::InvalidInput(format!("invalid endpoint_id '{}': {e}", self.endpoint_id))
        })
    }
}

/// Persisted local pure-Iroh file drop ticket (`omesh://file/<base64url>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropTicket {
    pub ticket_id: String,
    pub token: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub blake3_root: String,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub endpoint_id: String,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
    pub uri: String,
    pub local_path: String,
    pub created_at_ms: u64,
}

impl DropTicket {
    /// Decode an `omesh://file/<base64url>` URI into its wire [`FileTicket`].
    pub fn decode_uri(uri: &str) -> Result<FileTicket> {
        FileTicket::decode_uri(uri)
    }
}

/// Verified LAN peer discovered via signed ephemeral UDP beacons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanPeerInfo {
    pub endpoint_id: String,
    pub addr: String,
    pub display_name: String,
    pub last_seen_ms: u64,
}

/// Live status snapshot of the local [`crate::MeshNode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatus {
    pub endpoint_id: String,
    pub display_name: String,
    pub share_uri: String,
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
    pub privacy_policy: PrivacyPolicy,
    pub swarm_enabled: bool,
    pub swarm_nodes: Vec<String>,
    pub swarm_stats: Option<SwarmStats>,
    pub transports: Vec<TransportHealth>,
    pub lan_peers: Vec<LanPeerInfo>,
    pub outbox_pending: usize,
}

/// Real-time event stream emitted to UI/SSE/CLI/IPC subscribers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MeshEvent {
    Message(MessageRecord),
    Delivery {
        msg_id: String,
        peer_id: String,
        status: MessageStatus,
    },
    Transfer(TransferRecord),
    ContactUpdated(ContactRecord),
    LanPeer(LanPeerInfo),
    StatusChanged,
}

/// Derive a deterministic, symmetric 60-digit grouped safety number (12 groups of 5 digits,
/// Signal/Session-style) from `BLAKE3(b"omamobile-safety-v1" || min(a, b) || max(a, b))`.
pub fn safety_number(a: &EndpointId, b: &EndpointId) -> String {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    let (first, second) = if a_bytes <= b_bytes {
        (a_bytes, b_bytes)
    } else {
        (b_bytes, a_bytes)
    };

    let mut hasher = blake3::Hasher::new();
    hasher.update(SAFETY_NUMBER_DOMAIN);
    hasher.update(first);
    hasher.update(second);

    let mut xof = hasher.finalize_xof();
    let mut raw = [0u8; 48];
    xof.fill(&mut raw);

    let mut out = String::with_capacity(71);
    for (idx, chunk) in raw.chunks_exact(4).enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let val = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) % 100_000;
        let _ = write!(&mut out, "{val:05}");
    }
    out
}

/// Current wall-clock timestamp in milliseconds since UNIX epoch.
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Generate `num_bytes` of cryptographic randomness formatted as lowercase hex.
pub fn random_hex(num_bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf)
        .map_err(|e| MeshError::Io(std::io::Error::other(format!("getrandom failed: {e}"))))?;
    let mut hex = String::with_capacity(num_bytes * 2);
    for b in buf {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Sanitize an untrusted remote filename so it cannot escape the downloads directory.
pub fn sanitize_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file.bin");

    let mut cleaned: String = base
        .chars()
        .filter(|&c| c != '\0' && c != '/' && c != '\\' && !c.is_control())
        .collect();

    while cleaned.starts_with('.') {
        cleaned.remove(0);
    }
    cleaned = cleaned.replace("..", "_");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "received_file.bin".to_string()
    } else if trimmed.len() > 180 {
        trimmed[..180].to_string()
    } else {
        trimmed.to_string()
    }
}

/// Best-effort MIME type inference from a filename extension.
pub fn guess_mime_type(file_name: &str) -> String {
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("txt") | Some("md") | Some("log") => "text/plain",
        Some("json") => "application/json",
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("ogg") | Some("opus") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("zip") => "application/zip",
        Some("gz") | Some("tgz") => "application/gzip",
        Some("tar") => "application/x-tar",
        Some("apk") => "application/vnd.android.package-archive",
        _ => "application/octet-stream",
    }
    .to_string()
}

/// Compute `(blake3_root_hex, size_bytes, total_chunks)` by streaming a file from disk.
pub fn compute_file_blake3(path: &Path, chunk_size: usize) -> Result<(String, u64, u32)> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(MeshError::InvalidInput(format!(
            "path is not a regular file: {}",
            path.display()
        )));
    }
    let size_bytes = meta.len();
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let root = hasher.finalize().to_hex().to_string();
    let total_chunks = if size_bytes == 0 {
        0
    } else {
        u32::try_from(size_bytes.div_ceil(chunk_size as u64)).map_err(|_| {
            MeshError::InvalidInput("file too large for chunk index space".to_string())
        })?
    };
    Ok((root, size_bytes, total_chunks))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    #[test]
    fn safety_number_symmetry_and_share_card_roundtrip() {
        let alice = SecretKey::generate().public();
        let bob = SecretKey::generate().public();
        let carol = SecretKey::generate().public();

        let sn_ab = safety_number(&alice, &bob);
        let sn_ba = safety_number(&bob, &alice);
        let sn_ac = safety_number(&alice, &carol);

        assert_eq!(sn_ab, sn_ba, "safety number must be symmetric");
        assert_ne!(sn_ab, sn_ac, "distinct peers must have distinct safety numbers");

        let groups: Vec<&str> = sn_ab.split(' ').collect();
        assert_eq!(groups.len(), 12, "must contain 12 groups of 5 digits");
        for g in &groups {
            assert_eq!(g.len(), 5);
            assert!(g.bytes().all(|b| b.is_ascii_digit()));
        }

        let card = ShareCard {
            version: ShareCard::CURRENT_VERSION,
            endpoint_id: alice.to_string(),
            display_name: "Alice Pixel 8a".to_string(),
            direct_addrs: vec!["192.168.1.42:49152".to_string()],
            relay_url: Some("https://use1-1.relay.n0.iroh-canary.iroh.link./".to_string()),
            swarm_nodes: vec![carol.to_string()],
        };
        let uri = card.encode_uri();
        assert!(uri.starts_with(SHARE_CARD_URI_PREFIX));
        let decoded = ShareCard::decode_uri(&uri).expect("decode ShareCard URI");
        assert_eq!(decoded, card);

        // Raw 64-hex EndpointId fallback must also decode cleanly.
        let raw_card = ShareCard::decode_uri(&bob.to_string()).expect("decode raw EndpointId");
        assert_eq!(raw_card.endpoint_id, bob.to_string());
        assert_eq!(raw_card.version, ShareCard::CURRENT_VERSION);
    }

    #[test]
    fn sanitize_filename_blocks_traversal() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename(".hidden..file.txt"), "hidden_file.txt");
        assert_eq!(sanitize_filename("normal_photo.jpg"), "normal_photo.jpg");
        assert_eq!(sanitize_filename("..."), "received_file.bin");
    }
}
