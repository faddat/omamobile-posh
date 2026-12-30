//! Multi-stream QUIC wire framing on [`crate::MSG_ALPN`].
//!
//! Each frame on the wire is encoded as:
//! `[1-byte frame tag][4-byte BE JSON header len][JSON header][4-byte BE binary len][raw binary]`
//!
//! Control frames carry `tag = 0x01` and `binary_len = 0`.
//! Binary chunk frames (`WireFrame::FileChunk`) carry `tag = 0x02` and raw chunk bytes with ZERO
//! base64 overhead, bounded to `MAX_FRAME_BYTES` (512 KiB).

use std::time::Duration;

use iroh::endpoint::{RecvStream, SendStream};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::error::{MeshError, Result};

const TAG_CONTROL: u8 = 0x01;
const TAG_BINARY_CHUNK: u8 = 0x02;

/// Maximum permitted JSON header size in bytes (64 KiB).
pub const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Maximum permitted binary payload size in bytes (512 KiB — accommodates 256 KiB chunks + margin).
pub const MAX_BINARY_BYTES: usize = 512 * 1024;

/// Default per-frame I/O timeout over QUIC streams.
pub const FRAME_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Application-level wire frames exchanged over [`crate::MSG_ALPN`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFrame {
    Text {
        msg_id: String,
        text: String,
        timestamp_ms: u64,
        display_name: String,
    },
    DeliveryAck {
        msg_id: String,
    },
    ReadReceipt {
        msg_id: String,
    },
    Typing {
        active: bool,
    },
    FileOffer {
        msg_id: String,
        transfer_id: String,
        file_name: String,
        size_bytes: u64,
        blake3_root: String,
        chunk_size: u32,
        total_chunks: u32,
        mime_type: String,
    },
    FileResume {
        transfer_id: String,
        next_chunk: u32,
    },
    FileChunk {
        transfer_id: String,
        chunk_index: u32,
        chunk_blake3: String,
        data: Vec<u8>,
    },
    FileAck {
        transfer_id: String,
        chunk_index: u32,
    },
    FileComplete {
        transfer_id: String,
        blake3_root: String,
    },
    TicketRequest {
        token: String,
        blake3_root: String,
        start_chunk: u32,
    },
    TicketMeta {
        file_name: String,
        size_bytes: u64,
        blake3_root: String,
        chunk_size: u32,
        total_chunks: u32,
    },
    VoiceSignal {
        call_id: String,
        kind: String,
        payload: String,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WireHeader {
    Text {
        msg_id: String,
        text: String,
        timestamp_ms: u64,
        display_name: String,
    },
    DeliveryAck {
        msg_id: String,
    },
    ReadReceipt {
        msg_id: String,
    },
    Typing {
        active: bool,
    },
    FileOffer {
        msg_id: String,
        transfer_id: String,
        file_name: String,
        size_bytes: u64,
        blake3_root: String,
        chunk_size: u32,
        total_chunks: u32,
        mime_type: String,
    },
    FileResume {
        transfer_id: String,
        next_chunk: u32,
    },
    FileChunk {
        transfer_id: String,
        chunk_index: u32,
        chunk_blake3: String,
    },
    FileAck {
        transfer_id: String,
        chunk_index: u32,
    },
    FileComplete {
        transfer_id: String,
        blake3_root: String,
    },
    TicketRequest {
        token: String,
        blake3_root: String,
        start_chunk: u32,
    },
    TicketMeta {
        file_name: String,
        size_bytes: u64,
        blake3_root: String,
        chunk_size: u32,
        total_chunks: u32,
    },
    VoiceSignal {
        call_id: String,
        kind: String,
        payload: String,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Encode a [`WireFrame`] into its binary wire representation.
pub fn encode_frame(frame: &WireFrame) -> Result<Vec<u8>> {
    let (tag, header, bin): (u8, WireHeader, &[u8]) = match frame {
        WireFrame::Text {
            msg_id,
            text,
            timestamp_ms,
            display_name,
        } => (
            TAG_CONTROL,
            WireHeader::Text {
                msg_id: msg_id.clone(),
                text: text.clone(),
                timestamp_ms: *timestamp_ms,
                display_name: display_name.clone(),
            },
            &[],
        ),
        WireFrame::DeliveryAck { msg_id } => (
            TAG_CONTROL,
            WireHeader::DeliveryAck {
                msg_id: msg_id.clone(),
            },
            &[],
        ),
        WireFrame::ReadReceipt { msg_id } => (
            TAG_CONTROL,
            WireHeader::ReadReceipt {
                msg_id: msg_id.clone(),
            },
            &[],
        ),
        WireFrame::Typing { active } => (TAG_CONTROL, WireHeader::Typing { active: *active }, &[]),
        WireFrame::FileOffer {
            msg_id,
            transfer_id,
            file_name,
            size_bytes,
            blake3_root,
            chunk_size,
            total_chunks,
            mime_type,
        } => (
            TAG_CONTROL,
            WireHeader::FileOffer {
                msg_id: msg_id.clone(),
                transfer_id: transfer_id.clone(),
                file_name: file_name.clone(),
                size_bytes: *size_bytes,
                blake3_root: blake3_root.clone(),
                chunk_size: *chunk_size,
                total_chunks: *total_chunks,
                mime_type: mime_type.clone(),
            },
            &[],
        ),
        WireFrame::FileResume {
            transfer_id,
            next_chunk,
        } => (
            TAG_CONTROL,
            WireHeader::FileResume {
                transfer_id: transfer_id.clone(),
                next_chunk: *next_chunk,
            },
            &[],
        ),
        WireFrame::FileChunk {
            transfer_id,
            chunk_index,
            chunk_blake3,
            data,
        } => (
            TAG_BINARY_CHUNK,
            WireHeader::FileChunk {
                transfer_id: transfer_id.clone(),
                chunk_index: *chunk_index,
                chunk_blake3: chunk_blake3.clone(),
            },
            data.as_slice(),
        ),
        WireFrame::FileAck {
            transfer_id,
            chunk_index,
        } => (
            TAG_CONTROL,
            WireHeader::FileAck {
                transfer_id: transfer_id.clone(),
                chunk_index: *chunk_index,
            },
            &[],
        ),
        WireFrame::FileComplete {
            transfer_id,
            blake3_root,
        } => (
            TAG_CONTROL,
            WireHeader::FileComplete {
                transfer_id: transfer_id.clone(),
                blake3_root: blake3_root.clone(),
            },
            &[],
        ),
        WireFrame::TicketRequest {
            token,
            blake3_root,
            start_chunk,
        } => (
            TAG_CONTROL,
            WireHeader::TicketRequest {
                token: token.clone(),
                blake3_root: blake3_root.clone(),
                start_chunk: *start_chunk,
            },
            &[],
        ),
        WireFrame::TicketMeta {
            file_name,
            size_bytes,
            blake3_root,
            chunk_size,
            total_chunks,
        } => (
            TAG_CONTROL,
            WireHeader::TicketMeta {
                file_name: file_name.clone(),
                size_bytes: *size_bytes,
                blake3_root: blake3_root.clone(),
                chunk_size: *chunk_size,
                total_chunks: *total_chunks,
            },
            &[],
        ),
        WireFrame::VoiceSignal {
            call_id,
            kind,
            payload,
        } => (
            TAG_CONTROL,
            WireHeader::VoiceSignal {
                call_id: call_id.clone(),
                kind: kind.clone(),
                payload: payload.clone(),
            },
            &[],
        ),
        WireFrame::Error { code, message } => (
            TAG_CONTROL,
            WireHeader::Error {
                code: code.clone(),
                message: message.clone(),
            },
            &[],
        ),
    };

    let json = serde_json::to_vec(&header)?;
    if json.len() > MAX_HEADER_BYTES {
        return Err(MeshError::Protocol(format!(
            "header length {} exceeds max {}",
            json.len(),
            MAX_HEADER_BYTES
        )));
    }
    if bin.len() > MAX_BINARY_BYTES {
        return Err(MeshError::Protocol(format!(
            "binary payload length {} exceeds max {}",
            bin.len(),
            MAX_BINARY_BYTES
        )));
    }

    let mut out = Vec::with_capacity(1 + 4 + json.len() + 4 + bin.len());
    out.push(tag);
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(&json);
    out.extend_from_slice(&(bin.len() as u32).to_be_bytes());
    out.extend_from_slice(bin);
    Ok(out)
}

/// Decode a [`WireFrame`] from tag + JSON header + binary payload bytes.
pub fn decode_frame_parts(tag: u8, json: &[u8], bin: Vec<u8>) -> Result<WireFrame> {
    if tag != TAG_CONTROL && tag != TAG_BINARY_CHUNK {
        return Err(MeshError::Protocol(format!("unknown frame tag 0x{tag:02x}")));
    }
    let header: WireHeader = serde_json::from_slice(json)?;
    let frame = match header {
        WireHeader::Text {
            msg_id,
            text,
            timestamp_ms,
            display_name,
        } => WireFrame::Text {
            msg_id,
            text,
            timestamp_ms,
            display_name,
        },
        WireHeader::DeliveryAck { msg_id } => WireFrame::DeliveryAck { msg_id },
        WireHeader::ReadReceipt { msg_id } => WireFrame::ReadReceipt { msg_id },
        WireHeader::Typing { active } => WireFrame::Typing { active },
        WireHeader::FileOffer {
            msg_id,
            transfer_id,
            file_name,
            size_bytes,
            blake3_root,
            chunk_size,
            total_chunks,
            mime_type,
        } => WireFrame::FileOffer {
            msg_id,
            transfer_id,
            file_name,
            size_bytes,
            blake3_root,
            chunk_size,
            total_chunks,
            mime_type,
        },
        WireHeader::FileResume {
            transfer_id,
            next_chunk,
        } => WireFrame::FileResume {
            transfer_id,
            next_chunk,
        },
        WireHeader::FileChunk {
            transfer_id,
            chunk_index,
            chunk_blake3,
        } => {
            if tag != TAG_BINARY_CHUNK {
                return Err(MeshError::Protocol(
                    "FileChunk header must use binary chunk tag".into(),
                ));
            }
            WireFrame::FileChunk {
                transfer_id,
                chunk_index,
                chunk_blake3,
                data: bin,
            }
        }
        WireHeader::FileAck {
            transfer_id,
            chunk_index,
        } => WireFrame::FileAck {
            transfer_id,
            chunk_index,
        },
        WireHeader::FileComplete {
            transfer_id,
            blake3_root,
        } => WireFrame::FileComplete {
            transfer_id,
            blake3_root,
        },
        WireHeader::TicketRequest {
            token,
            blake3_root,
            start_chunk,
        } => WireFrame::TicketRequest {
            token,
            blake3_root,
            start_chunk,
        },
        WireHeader::TicketMeta {
            file_name,
            size_bytes,
            blake3_root,
            chunk_size,
            total_chunks,
        } => WireFrame::TicketMeta {
            file_name,
            size_bytes,
            blake3_root,
            chunk_size,
            total_chunks,
        },
        WireHeader::VoiceSignal {
            call_id,
            kind,
            payload,
        } => WireFrame::VoiceSignal {
            call_id,
            kind,
            payload,
        },
        WireHeader::Error { code, message } => WireFrame::Error { code, message },
    };
    Ok(frame)
}

/// Write a single [`WireFrame`] to a QUIC [`SendStream`].
pub async fn write_frame(tx: &mut SendStream, frame: &WireFrame) -> Result<()> {
    let encoded = encode_frame(frame)?;
    timeout(FRAME_IO_TIMEOUT, tx.write_all(&encoded))
        .await
        .map_err(|_| MeshError::Timeout("timed out writing wire frame".into()))?
        .map_err(|e| MeshError::Protocol(format!("write frame failed: {e}")))?;
    Ok(())
}

/// Read a single [`WireFrame`] from a QUIC [`RecvStream`].
pub async fn read_frame(rx: &mut RecvStream) -> Result<WireFrame> {
    timeout(FRAME_IO_TIMEOUT, async {
        let mut prefix = [0u8; 5];
        rx.read_exact(&mut prefix)
            .await
            .map_err(|e| MeshError::Protocol(format!("read frame header failed: {e}")))?;

        let tag = prefix[0];
        let json_len = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
        if json_len == 0 || json_len > MAX_HEADER_BYTES {
            return Err(MeshError::Protocol(format!(
                "invalid JSON header length {json_len}"
            )));
        }

        let mut json_buf = vec![0u8; json_len];
        rx.read_exact(&mut json_buf)
            .await
            .map_err(|e| MeshError::Protocol(format!("read JSON header failed: {e}")))?;

        let mut bin_len_buf = [0u8; 4];
        rx.read_exact(&mut bin_len_buf)
            .await
            .map_err(|e| MeshError::Protocol(format!("read binary length failed: {e}")))?;
        let bin_len = u32::from_be_bytes(bin_len_buf) as usize;
        if bin_len > MAX_BINARY_BYTES {
            return Err(MeshError::Protocol(format!(
                "binary payload length {bin_len} exceeds max {MAX_BINARY_BYTES}"
            )));
        }

        let mut bin_buf = vec![0u8; bin_len];
        if bin_len > 0 {
            rx.read_exact(&mut bin_buf)
                .await
                .map_err(|e| MeshError::Protocol(format!("read binary payload failed: {e}")))?;
        }

        decode_frame_parts(tag, &json_buf, bin_buf)
    })
    .await
    .map_err(|_| MeshError::Timeout("timed out reading wire frame".into()))?
}

/// Gracefully finish a QUIC send stream, allowing the peer to drain buffered data.
pub async fn finish_send(tx: &mut SendStream) {
    if tx.finish().is_ok() {
        let _ = timeout(Duration::from_millis(500), tx.stopped()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_file_chunk_roundtrip_without_base64() {
        let payload = vec![0xABu8; 1024];
        let hash = blake3::hash(&payload).to_hex().to_string();
        let frame = WireFrame::FileChunk {
            transfer_id: "tx-123".into(),
            chunk_index: 3,
            chunk_blake3: hash.clone(),
            data: payload.clone(),
        };

        let wire = encode_frame(&frame).expect("encode");
        assert_eq!(wire[0], TAG_BINARY_CHUNK);
        let json_len = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize;
        let json_slice = &wire[5..5 + json_len];
        let bin_len_off = 5 + json_len;
        let bin_len = u32::from_be_bytes([
            wire[bin_len_off],
            wire[bin_len_off + 1],
            wire[bin_len_off + 2],
            wire[bin_len_off + 3],
        ]) as usize;
        assert_eq!(bin_len, 1024);
        let bin_slice = wire[bin_len_off + 4..].to_vec();
        let decoded = decode_frame_parts(wire[0], json_slice, bin_slice).expect("decode");
        assert_eq!(decoded, frame);
    }
}
