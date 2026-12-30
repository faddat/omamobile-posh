//! Bluetooth (BlueZ RFCOMM / BLE GATT) framed envelope codec & host availability adapter.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{TransportAdapter, TransportError, TransportHealth, TransportKind};

/// 2-byte magic prefix for Bluetooth framed envelopes (`"OB"` = Omesh Bluetooth).
pub const BT_MAGIC: [u8; 2] = *b"OB";

/// Maximum Bluetooth GATT / RFCOMM frame size in bytes (512-byte MTU).
pub const BT_MTU_BYTES: usize = 512;

/// Fixed binary header length in bytes:
/// `magic(2) + msg_id(4) + sequence(2) + total_chunks(2) + payload_len(2) + checksum(4) = 16`.
pub const BT_HEADER_LEN: usize = 16;

/// Maximum payload bytes carried in a single [`BtFrame`] (`512 - 16 = 496`).
pub const BT_MAX_CHUNK_PAYLOAD: usize = BT_MTU_BYTES - BT_HEADER_LEN;

const BT_CHECKSUM_DOMAIN: &[u8] = b"omesh-bt-frame-v1";

/// Single BLE/RFCOMM framed chunk (`<= 512` bytes encoded on the wire).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtFrame {
    /// Wire magic (`BT_MAGIC`).
    pub magic: [u8; 2],
    /// Message identifier correlating chunks belonging to the same envelope.
    pub msg_id: u32,
    /// Zero-based chunk sequence index (`0..total_chunks`).
    pub sequence: u16,
    /// Total number of chunks in this message (`>= 1`).
    pub total_chunks: u16,
    /// Truncated BLAKE3-32 integrity tag over header fields and payload.
    pub checksum: [u8; 4],
    /// Chunk payload slice (`<= 496` bytes).
    pub payload: Vec<u8>,
}

impl BtFrame {
    /// Construct a new checksummed [`BtFrame`].
    pub fn new(
        msg_id: u32,
        sequence: u16,
        total_chunks: u16,
        payload: Vec<u8>,
    ) -> Result<Self, TransportError> {
        if total_chunks == 0 {
            return Err(TransportError::InvalidFrame(
                "total_chunks must be >= 1".to_owned(),
            ));
        }
        if sequence >= total_chunks {
            return Err(TransportError::InvalidFrame(format!(
                "sequence {sequence} >= total_chunks {total_chunks}"
            )));
        }
        if payload.len() > BT_MAX_CHUNK_PAYLOAD {
            return Err(TransportError::FrameTooLarge {
                actual: payload.len(),
                max: BT_MAX_CHUNK_PAYLOAD,
            });
        }
        let checksum = compute_bt_checksum(msg_id, sequence, total_chunks, &payload);
        Ok(Self {
            magic: BT_MAGIC,
            msg_id,
            sequence,
            total_chunks,
            checksum,
            payload,
        })
    }

    /// Encode this frame into wire bytes (guaranteed `<= 512` bytes).
    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        if self.payload.len() > BT_MAX_CHUNK_PAYLOAD {
            return Err(TransportError::FrameTooLarge {
                actual: self.payload.len(),
                max: BT_MAX_CHUNK_PAYLOAD,
            });
        }
        let mut out = Vec::with_capacity(BT_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.magic);
        out.extend_from_slice(&self.msg_id.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.total_chunks.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.checksum);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode and verify wire bytes into a [`BtFrame`].
    pub fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        if bytes.len() < BT_HEADER_LEN {
            return Err(TransportError::InvalidFrame(format!(
                "truncated BtFrame ({} < {BT_HEADER_LEN})",
                bytes.len()
            )));
        }
        if bytes.len() > BT_MTU_BYTES {
            return Err(TransportError::FrameTooLarge {
                actual: bytes.len(),
                max: BT_MTU_BYTES,
            });
        }
        let magic = [bytes[0], bytes[1]];
        if magic != BT_MAGIC {
            return Err(TransportError::InvalidFrame(
                "invalid BtFrame magic".to_owned(),
            ));
        }

        let msg_id = u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
        let sequence = u16::from_be_bytes([bytes[6], bytes[7]]);
        let total_chunks = u16::from_be_bytes([bytes[8], bytes[9]]);
        let payload_len = u16::from_be_bytes([bytes[10], bytes[11]]) as usize;
        let checksum = [bytes[12], bytes[13], bytes[14], bytes[15]];

        if total_chunks == 0 || sequence >= total_chunks {
            return Err(TransportError::InvalidFrame(format!(
                "invalid BtFrame chunk bounds (seq={sequence}, total={total_chunks})"
            )));
        }
        if bytes.len() != BT_HEADER_LEN + payload_len {
            return Err(TransportError::InvalidFrame(format!(
                "BtFrame length mismatch (declared payload {payload_len}, actual {})",
                bytes.len() - BT_HEADER_LEN
            )));
        }

        let payload = bytes[BT_HEADER_LEN..].to_vec();
        let expected = compute_bt_checksum(msg_id, sequence, total_chunks, &payload);
        if checksum != expected {
            return Err(TransportError::CorruptedFrame(
                "BtFrame BLAKE3-32 checksum mismatch".to_owned(),
            ));
        }

        Ok(Self {
            magic,
            msg_id,
            sequence,
            total_chunks,
            checksum,
            payload,
        })
    }
}

fn compute_bt_checksum(msg_id: u32, sequence: u16, total_chunks: u16, payload: &[u8]) -> [u8; 4] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BT_CHECKSUM_DOMAIN);
    hasher.update(&BT_MAGIC);
    hasher.update(&msg_id.to_be_bytes());
    hasher.update(&sequence.to_be_bytes());
    hasher.update(&total_chunks.to_be_bytes());
    hasher.update(&(payload.len() as u16).to_be_bytes());
    hasher.update(payload);
    let hash = hasher.finalize();
    let bytes = hash.as_bytes();
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

/// Split an arbitrary payload into MTU-sized [`BtFrame`]s (`<= 512` bytes each on wire).
pub fn chunk_payload(msg_id: u32, payload: &[u8]) -> Result<Vec<BtFrame>, TransportError> {
    if payload.is_empty() {
        return Ok(vec![BtFrame::new(msg_id, 0, 1, Vec::new())?]);
    }
    let total = payload.len().div_ceil(BT_MAX_CHUNK_PAYLOAD);
    if total > u16::MAX as usize {
        return Err(TransportError::FrameTooLarge {
            actual: total,
            max: u16::MAX as usize,
        });
    }
    let total_u16 = total as u16;
    let mut frames = Vec::with_capacity(total);
    for (idx, chunk) in payload.chunks(BT_MAX_CHUNK_PAYLOAD).enumerate() {
        frames.push(BtFrame::new(msg_id, idx as u16, total_u16, chunk.to_vec())?);
    }
    Ok(frames)
}

struct InFlightBtMessage {
    total_chunks: u16,
    chunks: BTreeMap<u16, Vec<u8>>,
}

/// Stateful reassembler for incoming [`BtFrame`] packets (supports out-of-order & duplicate delivery).
pub struct BtReassembler {
    max_in_flight: usize,
    in_flight: HashMap<u32, InFlightBtMessage>,
}

impl Default for BtReassembler {
    fn default() -> Self {
        Self::new(64)
    }
}

impl BtReassembler {
    /// Create a reassembler bounding the number of concurrent incomplete messages.
    pub fn new(max_in_flight: usize) -> Self {
        Self {
            max_in_flight: max_in_flight.max(1),
            in_flight: HashMap::new(),
        }
    }

    /// Push a decoded [`BtFrame`]; returns `Ok(Some((msg_id, full_payload)))` when complete.
    pub fn push(&mut self, frame: BtFrame) -> Result<Option<(u32, Vec<u8>)>, TransportError> {
        if frame.total_chunks == 1 {
            return Ok(Some((frame.msg_id, frame.payload)));
        }

        if !self.in_flight.contains_key(&frame.msg_id)
            && self.in_flight.len() >= self.max_in_flight
            && let Some(evict_id) = self.in_flight.keys().next().copied()
        {
            self.in_flight.remove(&evict_id);
        }

        let entry = self
            .in_flight
            .entry(frame.msg_id)
            .or_insert_with(|| InFlightBtMessage {
                total_chunks: frame.total_chunks,
                chunks: BTreeMap::new(),
            });

        if entry.total_chunks != frame.total_chunks {
            return Err(TransportError::InvalidFrame(format!(
                "conflicting total_chunks for msg_id {} ({} vs {})",
                frame.msg_id, entry.total_chunks, frame.total_chunks
            )));
        }

        entry.chunks.entry(frame.sequence).or_insert(frame.payload);

        if entry.chunks.len() == entry.total_chunks as usize {
            let completed = self.in_flight.remove(&frame.msg_id).expect("just verified");
            let total_bytes: usize = completed.chunks.values().map(|c| c.len()).sum();
            let mut assembled = Vec::with_capacity(total_bytes);
            for seq in 0..completed.total_chunks {
                if let Some(part) = completed.chunks.get(&seq) {
                    assembled.extend_from_slice(part);
                }
            }
            return Ok(Some((frame.msg_id, assembled)));
        }

        Ok(None)
    }

    /// Decode raw wire bytes and feed directly into [`Self::push`].
    pub fn push_bytes(&mut self, raw: &[u8]) -> Result<Option<(u32, Vec<u8>)>, TransportError> {
        let frame = BtFrame::decode(raw)?;
        self.push(frame)
    }
}

/// Pluggable Bluetooth transport adapter probing Linux BlueZ HCI and D-Bus availability.
pub struct BluetoothTransport {
    sys_bluetooth_dir: Option<PathBuf>,
    dbus_socket_paths: Vec<PathBuf>,
    bridge_socket_path: Option<PathBuf>,
}

impl Default for BluetoothTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl BluetoothTransport {
    /// Create a Bluetooth adapter configured for the current OS.
    pub fn new() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                sys_bluetooth_dir: Some(PathBuf::from("/sys/class/bluetooth")),
                dbus_socket_paths: vec![
                    PathBuf::from("/run/dbus/system_bus_socket"),
                    PathBuf::from("/var/run/dbus/system_bus_socket"),
                ],
                bridge_socket_path: std::env::var_os("OMESH_BT_BRIDGE_SOCKET").map(PathBuf::from),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self {
                sys_bluetooth_dir: None,
                dbus_socket_paths: Vec::new(),
                bridge_socket_path: std::env::var_os("OMESH_BT_BRIDGE_SOCKET").map(PathBuf::from),
            }
        }
    }

    /// Construct an adapter with explicit filesystem paths (for custom setups & unit tests).
    pub fn with_paths(
        sys_bluetooth_dir: Option<PathBuf>,
        dbus_socket_paths: Vec<PathBuf>,
        bridge_socket_path: Option<PathBuf>,
    ) -> Self {
        Self {
            sys_bluetooth_dir,
            dbus_socket_paths,
            bridge_socket_path,
        }
    }

    /// Probe BlueZ HCI devices and D-Bus/bridge sockets and return [`TransportHealth`].
    pub fn probe(&self) -> TransportHealth {
        let Some(bt_dir) = &self.sys_bluetooth_dir else {
            return TransportHealth::unavailable(
                TransportKind::Bluetooth,
                "BlueZ RFCOMM/BLE bridge requires Linux (/sys/class/bluetooth + D-Bus); unavailable on this host",
            );
        };

        let hci_adapters = find_hci_adapters(bt_dir);
        if hci_adapters.is_empty() {
            return TransportHealth::unavailable(
                TransportKind::Bluetooth,
                format!(
                    "No BlueZ HCI adapter found in {}; enable Bluetooth radio to activate BT fallback",
                    bt_dir.display()
                ),
            );
        }

        let dbus_present = self.dbus_socket_paths.iter().any(|p| p.exists());
        if !dbus_present {
            return TransportHealth::unavailable(
                TransportKind::Bluetooth,
                format!(
                    "BlueZ adapter(s) [{}] detected, but D-Bus system socket is unavailable (start bluetoothd & dbus)",
                    hci_adapters.join(", ")
                ),
            );
        }

        if let Some(bridge) = &self.bridge_socket_path
            && bridge.exists()
        {
            return TransportHealth::available(
                TransportKind::Bluetooth,
                format!(
                    "BlueZ HCI [{}] + active RFCOMM/BLE bridge at {}",
                    hci_adapters.join(", "),
                    bridge.display()
                ),
            );
        }

        // Without an active RFCOMM/GATT radio bridge socket, report unavailable with actionable guidance.
        TransportHealth::unavailable(
            TransportKind::Bluetooth,
            format!(
                "BlueZ HCI [{}] and D-Bus ready, but no active RFCOMM/GATT bridge socket (set OMESH_BT_BRIDGE_SOCKET or start omesh-bt-bridge)",
                hci_adapters.join(", ")
            ),
        )
    }
}

impl TransportAdapter for BluetoothTransport {
    fn kind(&self) -> TransportKind {
        TransportKind::Bluetooth
    }

    fn health(&self) -> TransportHealth {
        self.probe()
    }
}

fn find_hci_adapters(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut adapters = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("hci") {
            adapters.push(name);
        }
    }
    adapters.sort();
    adapters
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bluetooth_framing_chunking_and_out_of_order_reassembly() {
        // 1,600 bytes spans 4 BLE/RFCOMM MTU-512 frames.
        let payload: Vec<u8> = (0..1_600).map(|i| (i % 251) as u8).collect();
        let frames = chunk_payload(42, &payload).unwrap();
        assert_eq!(frames.len(), 4);

        let mut wire_frames: Vec<Vec<u8>> = frames
            .iter()
            .map(|f| {
                let encoded = f.encode().unwrap();
                assert!(encoded.len() <= BT_MTU_BYTES);
                encoded
            })
            .collect();

        // Deliver out of order + include a duplicate frame.
        wire_frames.reverse();
        let dup = wire_frames[1].clone();

        let mut reassembler = BtReassembler::default();
        assert_eq!(reassembler.push_bytes(&wire_frames[0]).unwrap(), None);
        assert_eq!(reassembler.push_bytes(&wire_frames[1]).unwrap(), None);
        assert_eq!(reassembler.push_bytes(&dup).unwrap(), None);
        assert_eq!(reassembler.push_bytes(&wire_frames[2]).unwrap(), None);

        let completed = reassembler
            .push_bytes(&wire_frames[3])
            .unwrap()
            .expect("should complete on final missing chunk");
        assert_eq!(completed.0, 42);
        assert_eq!(completed.1, payload);
    }

    #[test]
    fn bluetooth_frame_rejects_corrupted_payload() {
        let frame = BtFrame::new(7, 0, 1, b"encrypted-envelope".to_vec()).unwrap();
        let mut wire = frame.encode().unwrap();
        let last = wire.len() - 1;
        wire[last] ^= 0x01; // Flip 1 bit

        assert!(matches!(
            BtFrame::decode(&wire),
            Err(TransportError::CorruptedFrame(_))
        ));
    }

    #[test]
    fn bluetooth_adapter_probe_reports_actionable_status() {
        let temp_dir = std::env::temp_dir().join(format!(
            "iroh-transport-bt-probe-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let bt_dir = temp_dir.join("bluetooth");
        std::fs::create_dir_all(bt_dir.join("hci0")).unwrap();
        let dbus_sock = temp_dir.join("system_bus_socket");
        std::fs::write(&dbus_sock, b"").unwrap();
        let bridge_sock = temp_dir.join("bt-bridge.sock");

        // Without bridge socket: unavailable with actionable message.
        let adapter_no_bridge =
            BluetoothTransport::with_paths(Some(bt_dir.clone()), vec![dbus_sock.clone()], None);
        let h1 = adapter_no_bridge.probe();
        assert!(!h1.available);
        assert!(h1.detail.contains("hci0"));

        // With active bridge socket: available!
        std::fs::write(&bridge_sock, b"").unwrap();
        let adapter_ready = BluetoothTransport::with_paths(
            Some(bt_dir),
            vec![dbus_sock],
            Some(bridge_sock),
        );
        let h2 = adapter_ready.probe();
        assert!(h2.available);
        assert!(h2.detail.contains("hci0"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
