//! Iroh QUIC store-and-forward swarm protocol over [`SWARM_ALPN`].
//!
//! Uses length-prefixed JSON frames (`[u32 BE length][JSON payload]`) over a bidirectional QUIC
//! stream. Mailbox reads (`Fetch`) and deletions (`AckDelete`) are cryptographically authorized by
//! the Iroh TLS 1.3 `conn.remote_id()` — a peer can ONLY access the mailbox whose `recipient_tag`
//! matches `recipient_tag(&conn.remote_id())`.

use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::error::{Result, SwarmError};
use crate::sealed::{SealedEnvelope, recipient_tag};
use crate::store::{FetchPage, SwarmStats, SwarmStore};

/// Application-Layer Protocol Negotiation (ALPN) identifier for the omaMobile Swarm protocol.
pub const SWARM_ALPN: &[u8] = b"omamobile/swarm/1";

const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(15);

fn default_fetch_limit() -> usize {
    64
}

/// Request sent from a peer to a swarm mailbox node over [`SWARM_ALPN`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SwarmRequest {
    /// Blindly deposit a [`SealedEnvelope`] into its `recipient_tag` mailbox.
    Deposit { envelope: SealedEnvelope },
    /// Fetch pending sealed envelopes for the authenticated connection's `EndpointId`.
    ///
    /// If `recipient_tag` is explicitly provided, the server verifies it equals
    /// `recipient_tag(&conn.remote_id())` and rejects mismatches with `unauthorized`.
    Fetch {
        #[serde(default)]
        recipient_tag: Option<String>,
        #[serde(default)]
        cursor: Option<String>,
        #[serde(default = "default_fetch_limit")]
        limit: usize,
    },
    /// Acknowledge and delete envelopes belonging to the authenticated connection's `EndpointId`.
    AckDelete { ids: Vec<String> },
    /// Query node mailbox statistics.
    Stats,
}

/// Response returned by a swarm mailbox node over [`SWARM_ALPN`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SwarmResponse {
    Stored {
        id: String,
    },
    Messages {
        envelopes: Vec<SealedEnvelope>,
        next_cursor: Option<String>,
        has_more: bool,
    },
    Deleted {
        count: usize,
    },
    Stats {
        stored_envelopes: usize,
        stored_bytes: usize,
        uptime_secs: u64,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Server-side handler for incoming [`SWARM_ALPN`] QUIC connections.
#[derive(Clone)]
pub struct SwarmServer {
    store: Arc<SwarmStore>,
}

impl SwarmServer {
    /// Create a new [`SwarmServer`] backed by `store`.
    pub fn new(store: Arc<SwarmStore>) -> Self {
        Self { store }
    }

    /// Borrow the underlying [`SwarmStore`].
    pub fn store(&self) -> &Arc<SwarmStore> {
        &self.store
    }

    /// Serve all bidirectional request streams on an accepted Iroh [`Connection`].
    pub async fn handle_connection(&self, conn: Connection) -> Result<()> {
        if conn.alpn() != SWARM_ALPN {
            return Err(SwarmError::Transport("unexpected ALPN on swarm connection".to_string()));
        }

        let remote_id = conn.remote_id();
        let authenticated_tag = recipient_tag(&remote_id);

        loop {
            let (mut tx, mut rx) = match conn.accept_bi().await {
                Ok(streams) => streams,
                Err(_) => return Ok(()),
            };

            let req: SwarmRequest = match read_frame(&mut rx).await {
                Ok(req) => req,
                Err(err) => {
                    let resp = error_response(&err);
                    let _ = write_frame(&mut tx, &resp).await;
                    finish_send(&mut tx).await;
                    return Err(err);
                }
            };

            let resp = self.dispatch(&authenticated_tag, req);
            write_frame(&mut tx, &resp).await?;
            finish_send(&mut tx).await;
        }
    }

    fn dispatch(&self, authenticated_tag: &str, req: SwarmRequest) -> SwarmResponse {
        match req {
            SwarmRequest::Deposit { envelope } => match self.store.deposit(envelope) {
                Ok(id) => SwarmResponse::Stored { id },
                Err(err) => error_response(&err),
            },
            SwarmRequest::Fetch {
                recipient_tag: requested_tag,
                cursor,
                limit,
            } => {
                if let Some(ref requested) = requested_tag
                    && requested != authenticated_tag
                {
                    return SwarmResponse::Error {
                        code: "unauthorized".to_string(),
                        message: "recipient_tag does not match authenticated EndpointId"
                            .to_string(),
                    };
                }
                match self.store.fetch(authenticated_tag, cursor.as_deref(), limit) {
                    Ok(page) => SwarmResponse::Messages {
                        envelopes: page.envelopes,
                        next_cursor: page.next_cursor,
                        has_more: page.has_more,
                    },
                    Err(err) => error_response(&err),
                }
            }
            SwarmRequest::AckDelete { ids } => {
                match self.store.ack_delete(authenticated_tag, &ids) {
                    Ok(count) => SwarmResponse::Deleted { count },
                    Err(err) => error_response(&err),
                }
            }
            SwarmRequest::Stats => {
                let st = self.store.stats();
                SwarmResponse::Stats {
                    stored_envelopes: st.stored_envelopes,
                    stored_bytes: st.stored_bytes,
                    uptime_secs: st.uptime_secs,
                }
            }
        }
    }
}

/// Client helpers for communicating with a remote [`SwarmServer`] over [`SWARM_ALPN`].
pub struct SwarmClient;

impl SwarmClient {
    /// Deposit a [`SealedEnvelope`] onto the swarm node at `addr`.
    pub async fn deposit(
        ep: &Endpoint,
        addr: EndpointAddr,
        envelope: SealedEnvelope,
    ) -> Result<String> {
        match Self::roundtrip(ep, addr, &SwarmRequest::Deposit { envelope }).await? {
            SwarmResponse::Stored { id } => Ok(id),
            SwarmResponse::Error { code, message } => Err(map_remote_error(code, message)),
            other => Err(SwarmError::Transport(format!(
                "unexpected response to Deposit: {other:?}"
            ))),
        }
    }

    /// Fetch pending envelopes for `ep`'s own [`iroh::EndpointId`] from the swarm node at `addr`.
    pub async fn fetch(
        ep: &Endpoint,
        addr: EndpointAddr,
        cursor: Option<String>,
        limit: usize,
    ) -> Result<FetchPage> {
        let my_tag = recipient_tag(&ep.id());
        Self::fetch_for_tag(ep, addr, my_tag, cursor, limit).await
    }

    /// Fetch pending envelopes while explicitly specifying `recipient_tag`.
    ///
    /// The remote swarm server verifies that `recipient_tag` matches this endpoint's TLS-authenticated
    /// `EndpointId` and rejects mismatches with [`SwarmError::Unauthorized`].
    pub async fn fetch_for_tag(
        ep: &Endpoint,
        addr: EndpointAddr,
        recipient_tag: String,
        cursor: Option<String>,
        limit: usize,
    ) -> Result<FetchPage> {
        let req = SwarmRequest::Fetch {
            recipient_tag: Some(recipient_tag),
            cursor,
            limit,
        };
        match Self::roundtrip(ep, addr, &req).await? {
            SwarmResponse::Messages {
                envelopes,
                next_cursor,
                has_more,
            } => Ok(FetchPage {
                envelopes,
                next_cursor,
                has_more,
            }),
            SwarmResponse::Error { code, message } => Err(map_remote_error(code, message)),
            other => Err(SwarmError::Transport(format!(
                "unexpected response to Fetch: {other:?}"
            ))),
        }
    }

    /// Acknowledge and delete envelopes belonging to `ep`'s `EndpointId` on the swarm node at `addr`.
    pub async fn ack_delete(
        ep: &Endpoint,
        addr: EndpointAddr,
        ids: Vec<String>,
    ) -> Result<usize> {
        match Self::roundtrip(ep, addr, &SwarmRequest::AckDelete { ids }).await? {
            SwarmResponse::Deleted { count } => Ok(count),
            SwarmResponse::Error { code, message } => Err(map_remote_error(code, message)),
            other => Err(SwarmError::Transport(format!(
                "unexpected response to AckDelete: {other:?}"
            ))),
        }
    }

    /// Fetch mailbox storage statistics from the swarm node at `addr`.
    pub async fn stats(ep: &Endpoint, addr: EndpointAddr) -> Result<SwarmStats> {
        match Self::roundtrip(ep, addr, &SwarmRequest::Stats).await? {
            SwarmResponse::Stats {
                stored_envelopes,
                stored_bytes,
                uptime_secs,
            } => Ok(SwarmStats {
                stored_envelopes,
                stored_bytes,
                uptime_secs,
            }),
            SwarmResponse::Error { code, message } => Err(map_remote_error(code, message)),
            other => Err(SwarmError::Transport(format!(
                "unexpected response to Stats: {other:?}"
            ))),
        }
    }

    async fn roundtrip(
        ep: &Endpoint,
        addr: EndpointAddr,
        req: &SwarmRequest,
    ) -> Result<SwarmResponse> {
        let conn = timeout(IO_TIMEOUT, ep.connect(addr, SWARM_ALPN))
            .await
            .map_err(|_| SwarmError::Timeout)?
            .map_err(|e| SwarmError::Transport(format!("connect failed: {e}")))?;

        let (mut tx, mut rx) = timeout(IO_TIMEOUT, conn.open_bi())
            .await
            .map_err(|_| SwarmError::Timeout)?
            .map_err(|e| SwarmError::Transport(format!("open_bi failed: {e}")))?;

        write_frame(&mut tx, req).await?;
        let _ = tx.finish();

        let resp: SwarmResponse = read_frame(&mut rx).await?;
        conn.close(0u32.into(), b"done");
        Ok(resp)
    }
}

async fn write_frame<T: Serialize>(tx: &mut SendStream, value: &T) -> Result<()> {
    let payload =
        serde_json::to_vec(value).map_err(|e| SwarmError::Serialization(e.to_string()))?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(SwarmError::InvalidInput(format!(
            "frame size {} exceeds max {}",
            payload.len(),
            MAX_FRAME_BYTES
        )));
    }
    let len_prefix = (payload.len() as u32).to_be_bytes();
    timeout(IO_TIMEOUT, async {
        tx.write_all(&len_prefix)
            .await
            .map_err(|e| SwarmError::Transport(format!("write length failed: {e}")))?;
        tx.write_all(&payload)
            .await
            .map_err(|e| SwarmError::Transport(format!("write payload failed: {e}")))?;
        Ok::<(), SwarmError>(())
    })
    .await
    .map_err(|_| SwarmError::Timeout)??;
    Ok(())
}

async fn read_frame<T: for<'de> Deserialize<'de>>(rx: &mut RecvStream) -> Result<T> {
    let bytes = timeout(IO_TIMEOUT, async {
        let mut len_buf = [0u8; 4];
        rx.read_exact(&mut len_buf)
            .await
            .map_err(|e| SwarmError::Transport(format!("read length failed: {e}")))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_FRAME_BYTES {
            return Err(SwarmError::InvalidInput(format!(
                "invalid frame length {len}"
            )));
        }
        let mut buf = vec![0u8; len];
        rx.read_exact(&mut buf)
            .await
            .map_err(|e| SwarmError::Transport(format!("read payload failed: {e}")))?;
        Ok::<Vec<u8>, SwarmError>(buf)
    })
    .await
    .map_err(|_| SwarmError::Timeout)??;

    serde_json::from_slice(&bytes).map_err(|e| SwarmError::Serialization(e.to_string()))
}

async fn finish_send(tx: &mut SendStream) {
    if tx.finish().is_ok() {
        let _ = timeout(Duration::from_millis(500), tx.stopped()).await;
    }
}

fn error_response(err: &SwarmError) -> SwarmResponse {
    let code = match err {
        SwarmError::Unauthorized(_) => "unauthorized",
        SwarmError::QuotaExceeded(_) => "quota_exceeded",
        SwarmError::InvalidInput(_) => "invalid_input",
        SwarmError::Timeout => "timeout",
        _ => "internal_error",
    };
    SwarmResponse::Error {
        code: code.to_string(),
        message: err.to_string(),
    }
}

fn map_remote_error(code: String, message: String) -> SwarmError {
    match code.as_str() {
        "unauthorized" => SwarmError::Unauthorized(message),
        "quota_exceeded" => SwarmError::QuotaExceeded(message),
        "invalid_input" => SwarmError::InvalidInput(message),
        _ => SwarmError::Remote { code, message },
    }
}
