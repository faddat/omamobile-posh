//! Core Iroh 1.7 (`tls-ring-ml-kem` post-quantum QUIC) OS messaging, BLAKE3 resumable file
//! transfer, pure-Iroh file drop ticket, blind-swarming, and Unix-socket IPC daemon engine.

pub mod error;
pub mod ipc;
pub mod node;
pub mod protocol;
pub mod store;
pub mod types;

pub use error::{MeshError, Result};
pub use ipc::{IpcRequest, IpcResponse, ipc_call, start_ipc_server};
pub use node::{MeshConfig, MeshNode};
pub use protocol::{WireFrame, finish_send, read_frame, write_frame};
pub use store::{MeshStore, NodeSettings, OutboxItem};
pub use types::{
    CHUNK_SIZE, ContactRecord, DropTicket, FILE_TICKET_URI_PREFIX, FileMeta, FileTicket,
    LanPeerInfo, MSG_ALPN, MeshEvent, MessageDirection, MessageKind, MessageRecord, MessageStatus,
    NodeStatus, SHARE_CARD_URI_PREFIX, ShareCard, TransferRecord, TransferState,
    compute_file_blake3, guess_mime_type, now_millis, random_hex, safety_number,
    sanitize_filename,
};
