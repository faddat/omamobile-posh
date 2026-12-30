//! LoRa / Meshtastic ultra-compact off-grid envelope codec and TCP/Serial transport adapter.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::{TransportAdapter, TransportError, TransportHealth, TransportKind};

/// 1-byte magic prefix for LoRa off-grid envelope chunks (`'L'`).
pub const LORA_MAGIC: u8 = b'L';

/// Maximum LoRa packet size in bytes (fits Meshtastic `DATA_PAYLOAD_LEN` with margin).
pub const LORA_MAX_FRAME_BYTES: usize = 200;

/// Fixed binary header size:
/// `magic(1) + msg_id(4) + chunk_idx(1) + chunk_total(1) + payload_len(1) + tag(4) = 12`.
pub const LORA_HEADER_LEN: usize = 12;

/// Maximum payload bytes per LoRa chunk (`200 - 12 = 188`).
pub const LORA_MAX_CHUNK_PAYLOAD: usize = LORA_MAX_FRAME_BYTES - LORA_HEADER_LEN;

/// Default Meshtastic TCP protobuf stream port (`4403`).
pub const DEFAULT_MESHTASTIC_TCP_PORT: u16 = 4403;

/// Standard Meshtastic TCP/Serial stream framing magic (`0x94, 0xC3`).
pub const MESHTASTIC_STREAM_MAGIC: [u8; 2] = [0x94, 0xC3];

const LORA_TAG_DOMAIN: &[u8] = b"omesh-lora-chunk-v1";
const MESHTASTIC_MAX_STREAM_LEN: usize = 512;

/// Ultra-compact LoRa envelope chunk (`<= 200` bytes encoded on the wire).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoraChunk {
    /// 4-byte message identifier hash correlating chunks of one off-grid message.
    pub msg_id: [u8; 4],
    /// Zero-based chunk index (`0..chunk_total`).
    pub chunk_idx: u8,
    /// Total number of chunks (`1..=255`).
    pub chunk_total: u8,
    /// Truncated BLAKE3-32 integrity tag over header + payload.
    pub tag: [u8; 4],
    /// Chunk payload bytes (`<= 188` bytes).
    pub payload: Vec<u8>,
}

impl LoraChunk {
    /// Create a new BLAKE3-32 authenticated [`LoraChunk`].
    pub fn new(
        msg_id: [u8; 4],
        chunk_idx: u8,
        chunk_total: u8,
        payload: Vec<u8>,
    ) -> Result<Self, TransportError> {
        if chunk_total == 0 {
            return Err(TransportError::InvalidFrame(
                "chunk_total must be >= 1".to_owned(),
            ));
        }
        if chunk_idx >= chunk_total {
            return Err(TransportError::InvalidFrame(format!(
                "chunk_idx {chunk_idx} >= chunk_total {chunk_total}"
            )));
        }
        if payload.len() > LORA_MAX_CHUNK_PAYLOAD {
            return Err(TransportError::FrameTooLarge {
                actual: payload.len(),
                max: LORA_MAX_CHUNK_PAYLOAD,
            });
        }
        let tag = compute_lora_tag(msg_id, chunk_idx, chunk_total, &payload);
        Ok(Self {
            msg_id,
            chunk_idx,
            chunk_total,
            tag,
            payload,
        })
    }

    /// Encode chunk to compact binary wire format (`<= 200` bytes).
    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        if self.payload.len() > LORA_MAX_CHUNK_PAYLOAD {
            return Err(TransportError::FrameTooLarge {
                actual: self.payload.len(),
                max: LORA_MAX_CHUNK_PAYLOAD,
            });
        }
        let mut out = Vec::with_capacity(LORA_HEADER_LEN + self.payload.len());
        out.push(LORA_MAGIC);
        out.extend_from_slice(&self.msg_id);
        out.push(self.chunk_idx);
        out.push(self.chunk_total);
        out.push(self.payload.len() as u8);
        out.extend_from_slice(&self.tag);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode and verify BLAKE3-32 integrity of a raw LoRa chunk.
    pub fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        if bytes.len() < LORA_HEADER_LEN {
            return Err(TransportError::InvalidFrame(format!(
                "truncated LoraChunk ({} < {LORA_HEADER_LEN})",
                bytes.len()
            )));
        }
        if bytes.len() > LORA_MAX_FRAME_BYTES {
            return Err(TransportError::FrameTooLarge {
                actual: bytes.len(),
                max: LORA_MAX_FRAME_BYTES,
            });
        }
        if bytes[0] != LORA_MAGIC {
            return Err(TransportError::InvalidFrame(
                "invalid LoraChunk magic byte".to_owned(),
            ));
        }

        let msg_id = [bytes[1], bytes[2], bytes[3], bytes[4]];
        let chunk_idx = bytes[5];
        let chunk_total = bytes[6];
        let payload_len = bytes[7] as usize;
        let tag = [bytes[8], bytes[9], bytes[10], bytes[11]];

        if chunk_total == 0 || chunk_idx >= chunk_total {
            return Err(TransportError::InvalidFrame(format!(
                "invalid LoraChunk indices (idx={chunk_idx}, total={chunk_total})"
            )));
        }
        if bytes.len() != LORA_HEADER_LEN + payload_len {
            return Err(TransportError::InvalidFrame(format!(
                "LoraChunk payload length mismatch (header={payload_len}, actual={})",
                bytes.len() - LORA_HEADER_LEN
            )));
        }

        let payload = bytes[LORA_HEADER_LEN..].to_vec();
        let expected = compute_lora_tag(msg_id, chunk_idx, chunk_total, &payload);
        if tag != expected {
            return Err(TransportError::CorruptedFrame(
                "LoraChunk BLAKE3-32 integrity tag mismatch".to_owned(),
            ));
        }

        Ok(Self {
            msg_id,
            chunk_idx,
            chunk_total,
            tag,
            payload,
        })
    }
}

/// Derive a deterministic 4-byte message ID hash from payload and salt via BLAKE3.
pub fn lora_msg_id(payload: &[u8], salt: u64) -> [u8; 4] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"omesh-lora-msgid-v1");
    hasher.update(&salt.to_be_bytes());
    hasher.update(payload);
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    [b[0], b[1], b[2], b[3]]
}

fn compute_lora_tag(msg_id: [u8; 4], chunk_idx: u8, chunk_total: u8, payload: &[u8]) -> [u8; 4] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LORA_TAG_DOMAIN);
    hasher.update(&[LORA_MAGIC]);
    hasher.update(&msg_id);
    hasher.update(&[chunk_idx, chunk_total, payload.len() as u8]);
    hasher.update(payload);
    let digest = hasher.finalize();
    let b = digest.as_bytes();
    [b[0], b[1], b[2], b[3]]
}

/// Split an off-grid payload into `<= 200`-byte [`LoraChunk`]s.
pub fn chunk_lora_payload(msg_id: [u8; 4], payload: &[u8]) -> Result<Vec<LoraChunk>, TransportError> {
    if payload.is_empty() {
        return Ok(vec![LoraChunk::new(msg_id, 0, 1, Vec::new())?]);
    }
    let total = payload.len().div_ceil(LORA_MAX_CHUNK_PAYLOAD);
    if total > u8::MAX as usize {
        return Err(TransportError::FrameTooLarge {
            actual: total,
            max: u8::MAX as usize,
        });
    }
    let total_u8 = total as u8;
    let mut chunks = Vec::with_capacity(total);
    for (idx, slice) in payload.chunks(LORA_MAX_CHUNK_PAYLOAD).enumerate() {
        chunks.push(LoraChunk::new(msg_id, idx as u8, total_u8, slice.to_vec())?);
    }
    Ok(chunks)
}

/// Outcome of feeding one [`LoraChunk`] into [`LoraReassembler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoraReassemblyStatus {
    /// Additional chunks are still required to complete this message.
    Incomplete {
        /// 4-byte message ID.
        msg_id: [u8; 4],
        /// Number of unique chunks received so far.
        received: u8,
        /// Total chunks expected.
        total: u8,
    },
    /// Chunk was a duplicate of an already-received chunk or recently completed message.
    Duplicate {
        /// 4-byte message ID.
        msg_id: [u8; 4],
    },
    /// All chunks received and reassembled in index order.
    Complete {
        /// 4-byte message ID.
        msg_id: [u8; 4],
        /// Reassembled original payload bytes.
        payload: Vec<u8>,
    },
}

struct InFlightLoraMessage {
    total: u8,
    chunks: BTreeMap<u8, Vec<u8>>,
}

/// Stateful LoRa reassembler supporting out-of-order delivery and duplicate suppression.
pub struct LoraReassembler {
    max_in_flight: usize,
    max_completed_history: usize,
    in_flight: HashMap<[u8; 4], InFlightLoraMessage>,
    completed_ids: VecDeque<[u8; 4]>,
}

impl Default for LoraReassembler {
    fn default() -> Self {
        Self::new(64, 256)
    }
}

impl LoraReassembler {
    /// Create a reassembler with bounded in-flight and deduplication history sizes.
    pub fn new(max_in_flight: usize, max_completed_history: usize) -> Self {
        Self {
            max_in_flight: max_in_flight.max(1),
            max_completed_history: max_completed_history.max(1),
            in_flight: HashMap::new(),
            completed_ids: VecDeque::new(),
        }
    }

    /// Push a verified [`LoraChunk`] into the reassembler.
    pub fn push(&mut self, chunk: LoraChunk) -> Result<LoraReassemblyStatus, TransportError> {
        // Suppress retransmissions of already-delivered messages.
        if self.completed_ids.contains(&chunk.msg_id) {
            return Ok(LoraReassemblyStatus::Duplicate {
                msg_id: chunk.msg_id,
            });
        }

        if chunk.chunk_total == 1 {
            self.mark_completed(chunk.msg_id);
            return Ok(LoraReassemblyStatus::Complete {
                msg_id: chunk.msg_id,
                payload: chunk.payload,
            });
        }

        if !self.in_flight.contains_key(&chunk.msg_id)
            && self.in_flight.len() >= self.max_in_flight
            && let Some(evict) = self.in_flight.keys().next().copied()
        {
            self.in_flight.remove(&evict);
        }

        let entry = self
            .in_flight
            .entry(chunk.msg_id)
            .or_insert_with(|| InFlightLoraMessage {
                total: chunk.chunk_total,
                chunks: BTreeMap::new(),
            });

        if entry.total != chunk.chunk_total {
            return Err(TransportError::InvalidFrame(format!(
                "conflicting chunk_total for msg_id {:02x?} ({} vs {})",
                chunk.msg_id, entry.total, chunk.chunk_total
            )));
        }

        // Suppress duplicate chunk within an in-flight message.
        if entry.chunks.contains_key(&chunk.chunk_idx) {
            return Ok(LoraReassemblyStatus::Duplicate {
                msg_id: chunk.msg_id,
            });
        }

        entry.chunks.insert(chunk.chunk_idx, chunk.payload);
        let received = entry.chunks.len() as u8;
        let total = entry.total;

        if received == total {
            let done = self.in_flight.remove(&chunk.msg_id).expect("just inserted");
            let total_len: usize = done.chunks.values().map(|c| c.len()).sum();
            let mut payload = Vec::with_capacity(total_len);
            for idx in 0..done.total {
                if let Some(part) = done.chunks.get(&idx) {
                    payload.extend_from_slice(part);
                }
            }
            self.mark_completed(chunk.msg_id);
            return Ok(LoraReassemblyStatus::Complete {
                msg_id: chunk.msg_id,
                payload,
            });
        }

        Ok(LoraReassemblyStatus::Incomplete {
            msg_id: chunk.msg_id,
            received,
            total,
        })
    }

    /// Decode raw wire bytes (verifying BLAKE3-32 integrity) and feed into [`Self::push`].
    pub fn push_bytes(&mut self, raw: &[u8]) -> Result<LoraReassemblyStatus, TransportError> {
        let chunk = LoraChunk::decode(raw)?;
        self.push(chunk)
    }

    fn mark_completed(&mut self, msg_id: [u8; 4]) {
        if self.completed_ids.len() >= self.max_completed_history {
            self.completed_ids.pop_front();
        }
        self.completed_ids.push_back(msg_id);
    }
}

/// Encode a payload with the standard Meshtastic TCP/Serial stream header (`0x94 0xC3 LEN_HI LEN_LO`).
pub fn encode_meshtastic_frame(payload: &[u8]) -> Result<Vec<u8>, TransportError> {
    if payload.len() > MESHTASTIC_MAX_STREAM_LEN {
        return Err(TransportError::FrameTooLarge {
            actual: payload.len(),
            max: MESHTASTIC_MAX_STREAM_LEN,
        });
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&MESHTASTIC_STREAM_MAGIC);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode one Meshtastic stream frame, returning `(payload, consumed_bytes)`.
pub fn decode_meshtastic_frame(buf: &[u8]) -> Result<(Vec<u8>, usize), TransportError> {
    if buf.len() < 4 {
        return Err(TransportError::InvalidFrame(
            "truncated Meshtastic stream header".to_owned(),
        ));
    }
    if buf[0..2] != MESHTASTIC_STREAM_MAGIC {
        return Err(TransportError::InvalidFrame(
            "invalid Meshtastic stream magic (expected 0x94 0xC3)".to_owned(),
        ));
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if len > MESHTASTIC_MAX_STREAM_LEN {
        return Err(TransportError::FrameTooLarge {
            actual: len,
            max: MESHTASTIC_MAX_STREAM_LEN,
        });
    }
    if buf.len() < 4 + len {
        return Err(TransportError::InvalidFrame(format!(
            "truncated Meshtastic stream payload (need {}, have {})",
            4 + len,
            buf.len()
        )));
    }
    Ok((buf[4..4 + len].to_vec(), 4 + len))
}

/// Configuration for [`LoraTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoraEndpointConfig {
    /// Optional Meshtastic TCP endpoint (defaults to `127.0.0.1:4403`).
    pub tcp_addr: Option<SocketAddr>,
    /// Optional explicit USB serial device path (if `None`, auto-probes `/dev`).
    pub serial_device: Option<PathBuf>,
    /// Timeout for TCP reachability probes and frame writes.
    pub probe_timeout: Duration,
}

impl Default for LoraEndpointConfig {
    fn default() -> Self {
        Self {
            tcp_addr: Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                DEFAULT_MESHTASTIC_TCP_PORT,
            )),
            serial_device: None,
            probe_timeout: Duration::from_millis(250),
        }
    }
}

/// Pluggable LoRa / Meshtastic transport adapter supporting TCP (`:4403`) and USB serial probing.
pub struct LoraTransport {
    config: LoraEndpointConfig,
    dev_dir: PathBuf,
    cached_health: RwLock<TransportHealth>,
}

impl Default for LoraTransport {
    fn default() -> Self {
        Self::new(LoraEndpointConfig::default())
    }
}

impl LoraTransport {
    /// Create a LoRa transport adapter with the given TCP/Serial config.
    pub fn new(config: LoraEndpointConfig) -> Self {
        Self::with_dev_dir(config, PathBuf::from("/dev"))
    }

    /// Create a LoRa adapter pointing its serial probe at a custom directory (for tests).
    pub fn with_dev_dir(config: LoraEndpointConfig, dev_dir: PathBuf) -> Self {
        let initial = build_static_health(&config, &dev_dir, None, None);
        Self {
            config,
            dev_dir,
            cached_health: RwLock::new(initial),
        }
    }

    /// Return the configured Meshtastic TCP endpoint, if any.
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.config.tcp_addr
    }

    /// Probe standard Linux & macOS USB serial paths (`/dev/ttyUSB*`, `/dev/ttyACM*`, `/dev/cu.usbserial*`).
    pub fn probe_serial_devices() -> Vec<PathBuf> {
        Self::probe_serial_devices_in(Path::new("/dev"))
    }

    /// Probe USB serial device names inside a specific directory.
    pub fn probe_serial_devices_in(dev_dir: &Path) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(dev_dir) else {
            return Vec::new();
        };
        let mut devices = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if is_meshtastic_serial_name(&name) {
                devices.push(entry.path());
            }
        }
        devices.sort();
        devices
    }

    /// Actively probe the configured Meshtastic TCP endpoint (e.g. `127.0.0.1:4403`),
    /// returning connect RTT in milliseconds and updating cached [`TransportHealth`].
    pub async fn probe_tcp(&self) -> Result<u32, TransportError> {
        let Some(addr) = self.config.tcp_addr else {
            let health = build_static_health(&self.config, &self.dev_dir, None, None);
            if let Ok(mut guard) = self.cached_health.write() {
                *guard = health;
            }
            return Err(TransportError::Unavailable(
                "no Meshtastic TCP endpoint configured".to_owned(),
            ));
        };

        let started = Instant::now();
        match tokio::time::timeout(self.config.probe_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(_stream)) => {
                let rtt_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                let health =
                    build_static_health(&self.config, &self.dev_dir, Some(rtt_ms), None);
                if let Ok(mut guard) = self.cached_health.write() {
                    *guard = health;
                }
                Ok(rtt_ms)
            }
            Ok(Err(err)) => {
                let msg = format!("Meshtastic TCP {addr} connect failed: {err}");
                let health =
                    build_static_health(&self.config, &self.dev_dir, None, Some(msg.clone()));
                if let Ok(mut guard) = self.cached_health.write() {
                    *guard = health;
                }
                Err(TransportError::Unavailable(msg))
            }
            Err(_) => {
                let msg = format!(
                    "Meshtastic TCP {addr} probe timed out after {}ms",
                    self.config.probe_timeout.as_millis()
                );
                let health =
                    build_static_health(&self.config, &self.dev_dir, None, Some(msg.clone()));
                if let Ok(mut guard) = self.cached_health.write() {
                    *guard = health;
                }
                Err(TransportError::Unavailable(msg))
            }
        }
    }

    /// Transmit encoded [`LoraChunk`]s over Meshtastic TCP framing (`0x94 0xC3 LEN PAYLOAD`).
    /// Returns total bytes written on the TCP stream.
    pub async fn send_tcp_chunks(&self, chunks: &[LoraChunk]) -> Result<usize, TransportError> {
        let Some(addr) = self.config.tcp_addr else {
            return Err(TransportError::Unavailable(
                "no Meshtastic TCP endpoint configured".to_owned(),
            ));
        };
        let mut stream = tokio::time::timeout(self.config.probe_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                TransportError::Unavailable(format!("Meshtastic TCP {addr} connect timed out"))
            })??;

        let mut total_bytes = 0usize;
        for chunk in chunks {
            let raw_chunk = chunk.encode()?;
            let framed = encode_meshtastic_frame(&raw_chunk)?;
            stream.write_all(&framed).await?;
            total_bytes += framed.len();
        }
        stream.flush().await?;
        Ok(total_bytes)
    }
}

impl TransportAdapter for LoraTransport {
    fn kind(&self) -> TransportKind {
        TransportKind::LoRa
    }

    fn health(&self) -> TransportHealth {
        self.cached_health
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| build_static_health(&self.config, &self.dev_dir, None, None))
    }

    fn refresh(&self) -> TransportHealth {
        let updated = build_static_health(&self.config, &self.dev_dir, None, None);
        if let Ok(mut guard) = self.cached_health.write() {
            *guard = updated.clone();
        }
        updated
    }
}

fn is_meshtastic_serial_name(name: &str) -> bool {
    name.starts_with("ttyUSB")
        || name.starts_with("ttyACM")
        || name.starts_with("cu.usbserial")
        || name.starts_with("cu.usbmodem")
}

fn build_static_health(
    config: &LoraEndpointConfig,
    dev_dir: &Path,
    tcp_rtt_ms: Option<u32>,
    tcp_err: Option<String>,
) -> TransportHealth {
    let mut serials = LoraTransport::probe_serial_devices_in(dev_dir);
    if let Some(explicit) = &config.serial_device
        && explicit.exists()
        && !serials.contains(explicit)
    {
        serials.insert(0, explicit.clone());
    }

    if let Some(rtt) = tcp_rtt_ms {
        let tcp_str = config
            .tcp_addr
            .map(|a| a.to_string())
            .unwrap_or_else(|| "tcp".to_owned());
        let mut h = TransportHealth::available(
            TransportKind::LoRa,
            format!(
                "Meshtastic TCP online at {tcp_str} (serial devices: {})",
                serials.len()
            ),
        );
        h.rtt_ms = Some(rtt);
        return h;
    }

    if !serials.is_empty() {
        let first = serials[0].display().to_string();
        let mut h = TransportHealth::available(
            TransportKind::LoRa,
            format!(
                "Meshtastic USB serial device detected: {first} (total: {})",
                serials.len()
            ),
        );
        h.last_error = tcp_err;
        return h;
    }

    let tcp_hint = config
        .tcp_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| "disabled".to_owned());
    let mut h = TransportHealth::unavailable(
        TransportKind::LoRa,
        format!(
            "No Meshtastic USB serial device (/dev/ttyUSB*, /dev/ttyACM*, /dev/cu.usbserial*) and TCP {tcp_hint} not connected"
        ),
    );
    h.last_error = tcp_err;
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn lora_chunking_out_of_order_reassembly_and_duplicate_suppression() {
        let payload = b"Emergency off-grid message over LoRa Meshtastic link! ".repeat(12);
        assert!(payload.len() > LORA_MAX_CHUNK_PAYLOAD * 3);

        let msg_id = lora_msg_id(&payload, 99);
        let chunks = chunk_lora_payload(msg_id, &payload).unwrap();
        assert!(chunks.len() >= 4);

        let wire_chunks: Vec<Vec<u8>> = chunks
            .iter()
            .map(|c| {
                let raw = c.encode().unwrap();
                assert!(raw.len() <= LORA_MAX_FRAME_BYTES);
                raw
            })
            .collect();

        let mut reassembler = LoraReassembler::default();

        // Feed out-of-order: last, first, duplicate first, middle chunks...
        let last_idx = wire_chunks.len() - 1;
        assert!(matches!(
            reassembler.push_bytes(&wire_chunks[last_idx]).unwrap(),
            LoraReassemblyStatus::Incomplete { received: 1, .. }
        ));
        assert!(matches!(
            reassembler.push_bytes(&wire_chunks[0]).unwrap(),
            LoraReassemblyStatus::Incomplete { received: 2, .. }
        ));
        // Duplicate in-flight chunk is suppressed.
        assert_eq!(
            reassembler.push_bytes(&wire_chunks[0]).unwrap(),
            LoraReassemblyStatus::Duplicate { msg_id }
        );

        let mut final_payload = None;
        for raw in &wire_chunks[1..last_idx] {
            if let LoraReassemblyStatus::Complete {
                msg_id: done_id,
                payload: data,
            } = reassembler.push_bytes(raw).unwrap()
            {
                assert_eq!(done_id, msg_id);
                final_payload = Some(data);
            }
        }
        assert_eq!(final_payload.as_deref(), Some(payload.as_slice()));

        // Retransmission after completion is also suppressed!
        assert_eq!(
            reassembler.push_bytes(&wire_chunks[0]).unwrap(),
            LoraReassemblyStatus::Duplicate { msg_id }
        );
    }

    #[test]
    fn lora_chunk_rejects_bit_flip_corruption() {
        let msg_id = lora_msg_id(b"hello-offgrid", 1);
        let chunk = LoraChunk::new(msg_id, 0, 1, b"hello-offgrid".to_vec()).unwrap();
        let raw = chunk.encode().unwrap();

        // Flip 1 bit in payload -> rejected.
        let mut flipped_payload = raw.clone();
        let last = flipped_payload.len() - 1;
        flipped_payload[last] ^= 0x04;
        assert!(matches!(
            LoraChunk::decode(&flipped_payload),
            Err(TransportError::CorruptedFrame(_))
        ));

        // Flip 1 bit in msg_id -> rejected.
        let mut flipped_header = raw.clone();
        flipped_header[2] ^= 0x80;
        assert!(matches!(
            LoraChunk::decode(&flipped_header),
            Err(TransportError::CorruptedFrame(_))
        ));

        // Flip 1 bit in BLAKE3-32 tag -> rejected.
        let mut flipped_tag = raw;
        flipped_tag[9] ^= 0x01;
        assert!(matches!(
            LoraChunk::decode(&flipped_tag),
            Err(TransportError::CorruptedFrame(_))
        ));
    }

    #[tokio::test]
    async fn lora_meshtastic_tcp_probe_and_framing_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. Accept probe connection.
            let _ = listener.accept().await.unwrap();
            // 2. Accept chunk transmission connection and read framed bytes.
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).await.unwrap();
            buf
        });

        let cfg = LoraEndpointConfig {
            tcp_addr: Some(addr),
            serial_device: None,
            probe_timeout: Duration::from_secs(1),
        };
        let empty_dev = std::env::temp_dir().join(format!(
            "iroh-transport-lora-dev-empty-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&empty_dev);
        let transport = LoraTransport::with_dev_dir(cfg, empty_dev.clone());

        let rtt = transport.probe_tcp().await.unwrap();
        assert!(rtt < 1_000);
        assert!(transport.health().available);

        let payload = b"meshtastic tcp roundtrip test payload";
        let chunks = chunk_lora_payload(lora_msg_id(payload, 7), payload).unwrap();
        let sent_bytes = transport.send_tcp_chunks(&chunks).await.unwrap();
        assert!(sent_bytes > payload.len());

        let received_stream = server.await.unwrap();
        let (decoded_chunk_bytes, consumed) = decode_meshtastic_frame(&received_stream).unwrap();
        assert_eq!(consumed, received_stream.len());
        let decoded_chunk = LoraChunk::decode(&decoded_chunk_bytes).unwrap();
        assert_eq!(decoded_chunk.payload, payload);

        let _ = std::fs::remove_dir_all(&empty_dev);
    }

    #[test]
    fn lora_serial_device_probe_detects_usb_adapters() {
        let fake_dev = std::env::temp_dir().join(format!(
            "iroh-transport-lora-dev-serial-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&fake_dev);
        std::fs::create_dir_all(&fake_dev).unwrap();
        std::fs::write(fake_dev.join("ttyUSB0"), b"").unwrap();
        std::fs::write(fake_dev.join("cu.usbserial-0001"), b"").unwrap();
        std::fs::write(fake_dev.join("null"), b"").unwrap();

        let cfg = LoraEndpointConfig {
            tcp_addr: None,
            serial_device: None,
            probe_timeout: Duration::from_millis(100),
        };
        let transport = LoraTransport::with_dev_dir(cfg, fake_dev.clone());
        let health = transport.health();
        assert!(health.available);
        assert!(health.detail.contains("total: 2"));

        let _ = std::fs::remove_dir_all(&fake_dev);
    }
}
