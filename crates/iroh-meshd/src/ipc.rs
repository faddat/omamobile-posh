//! Local Unix domain socket NDJSON IPC server and client (`0600` permissions).
//!
//! Enables OS network handoff hooks (`NetworkManager/dispatcher.d/90-omesh-handoff`) and CLI
//! subcommands (`omesh-cli`) to talk to a running `iroh-meshd` daemon with zero HTTP overhead.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::error::{MeshError, Result};
use crate::node::MeshNode;

const MAX_IPC_LINE_BYTES: usize = 256 * 1024;

/// NDJSON request sent to the local daemon over its Unix domain socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Status,
    Handoff {
        #[serde(default)]
        interface: Option<String>,
        #[serde(default)]
        action: Option<String>,
    },
    Contacts,
    SendText {
        peer: String,
        text: String,
    },
    SendFile {
        peer: String,
        path: String,
    },
    Drop {
        path: String,
    },
    Grab {
        uri: String,
        #[serde(default)]
        dest_dir: Option<String>,
    },
    SyncSwarm,
}

/// NDJSON response returned by the local daemon over its Unix domain socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl IpcResponse {
    pub fn ok_value<T: Serialize>(value: &T) -> Self {
        match serde_json::to_value(value) {
            Ok(data) => Self {
                ok: true,
                data: Some(data),
                error: None,
            },
            Err(e) => Self::err(format!("response serialization failed: {e}")),
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(message.into()),
        }
    }
}

/// Bind a mode-`0600` Unix domain socket listener and spawn the NDJSON handler task.
pub fn start_ipc_server(
    socket_path: PathBuf,
    node: MeshNode,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }

    let listener = UnixListener::bind(&socket_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    let Ok((stream, _)) = accept_res else {
                        continue;
                    };
                    let node_clone = node.clone();
                    tokio::spawn(async move {
                        let _ = handle_client(stream, node_clone).await;
                    });
                }
            }
        }
        let _ = std::fs::remove_file(&socket_path);
    });

    Ok(handle)
}

async fn handle_client(stream: UnixStream, node: MeshNode) -> Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        if line.len() > MAX_IPC_LINE_BYTES {
            let resp = IpcResponse::err("request exceeds maximum IPC line size");
            write_ndjson(&mut write_half, &resp).await?;
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let resp = match serde_json::from_str::<IpcRequest>(trimmed) {
            Ok(req) => dispatch_request(&node, req).await,
            Err(e) => IpcResponse::err(format!("invalid IPC request JSON: {e}")),
        };
        write_ndjson(&mut write_half, &resp).await?;
    }

    Ok(())
}

async fn dispatch_request(node: &MeshNode, req: IpcRequest) -> IpcResponse {
    match req {
        IpcRequest::Status => IpcResponse::ok_value(&node.status()),
        IpcRequest::Handoff { interface, action } => {
            let report = node
                .on_network_handoff(interface.as_deref(), action.as_deref())
                .await;
            IpcResponse::ok_value(&report)
        }
        IpcRequest::Contacts => match node.list_contacts() {
            Ok(contacts) => IpcResponse::ok_value(&contacts),
            Err(e) => IpcResponse::err(e.to_string()),
        },
        IpcRequest::SendText { peer, text } => match node.send_text(&peer, text).await {
            Ok(msg) => IpcResponse::ok_value(&msg),
            Err(e) => IpcResponse::err(e.to_string()),
        },
        IpcRequest::SendFile { peer, path } => match node.send_file(&peer, path).await {
            Ok(transfer) => IpcResponse::ok_value(&transfer),
            Err(e) => IpcResponse::err(e.to_string()),
        },
        IpcRequest::Drop { path } => match node.create_file_drop(path) {
            Ok(ticket) => IpcResponse::ok_value(&ticket),
            Err(e) => IpcResponse::err(e.to_string()),
        },
        IpcRequest::Grab { uri, dest_dir } => {
            match node.grab_file_drop(&uri, dest_dir.map(PathBuf::from)).await {
                Ok(transfer) => IpcResponse::ok_value(&transfer),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        IpcRequest::SyncSwarm => match node.sync_swarm_now().await {
            Ok(msgs) => IpcResponse::ok_value(&msgs),
            Err(e) => IpcResponse::err(e.to_string()),
        },
    }
}

async fn write_ndjson(
    write_half: &mut tokio::net::unix::OwnedWriteHalf,
    resp: &IpcResponse,
) -> Result<()> {
    let mut bytes = serde_json::to_vec(resp)?;
    bytes.push(b'\n');
    write_half.write_all(&bytes).await?;
    write_half.flush().await?;
    Ok(())
}

/// Send a single NDJSON [`IpcRequest`] to a running daemon's Unix socket and decode [`IpcResponse`].
pub async fn ipc_call(socket_path: &Path, req: &IpcRequest) -> Result<IpcResponse> {
    let stream = UnixStream::connect(socket_path).await?;
    let (read_half, mut write_half) = stream.into_split();

    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    write_half.write_all(&line).await?;
    write_half.flush().await?;

    let mut reader = BufReader::new(read_half);
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).await?;
    if n == 0 {
        return Err(MeshError::Protocol(
            "IPC socket closed before response was received".into(),
        ));
    }
    let resp: IpcResponse = serde_json::from_str(resp_line.trim())?;
    Ok(resp)
}
