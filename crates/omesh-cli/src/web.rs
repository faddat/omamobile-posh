//! Embedded Session-style dark Web UI, authenticated loopback REST API, and live Server-Sent
//! Events (SSE) stream for `omesh`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use iroh_meshd::{
    MeshError, MeshEvent, MeshNode, NodeStatus, Result as MeshResult, guess_mime_type, random_hex,
    sanitize_filename,
};
use iroh_transport::PrivacyPolicy;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;

/// Embedded zero-CDN single-page Session-style dark Web UI.
pub const INDEX_HTML: &str = include_str!("../assets/index.html");

/// Placeholder inside `assets/index.html` replaced at serve-time with the per-session token.
pub const TOKEN_PLACEHOLDER: &str = "/*__OMESH_TOKEN__*/\"\"";

/// Maximum accepted JSON request body size (2 MiB).
const MAX_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum accepted binary upload size for peer file sends and file drops (512 MiB).
const MAX_UPLOAD_BODY_BYTES: u64 = 512 * 1024 * 1024;

/// Keepalive comment interval for SSE clients.
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Header carrying the per-session CSRF/authentication token.
pub const TOKEN_HEADER: &str = "x-omesh-token";

type ResponseBody = BoxBody<Bytes, Infallible>;

#[derive(Clone)]
struct WebState {
    node: MeshNode,
    token: String,
    data_dir: PathBuf,
}

#[derive(Debug, Deserialize)]
struct AddContactBody {
    input: String,
    #[serde(default)]
    nickname: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VerifyContactBody {
    verified: bool,
}

#[derive(Debug, Deserialize)]
struct SendMessageBody {
    text: String,
}

#[derive(Debug, Deserialize)]
struct GrabDropBody {
    #[serde(alias = "uri")]
    ticket: String,
}

#[derive(Debug, Deserialize)]
struct AddSwarmNodeBody {
    input: String,
}

#[derive(Debug, Deserialize)]
struct SetPrivacyBody {
    policy: String,
}

#[derive(Debug, Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

/// Start the embedded Web UI + REST API + SSE server bound strictly to a loopback address.
///
/// Returns `(bound_addr, session_token, server_task_handle)`.
pub async fn start_web_server(
    node: MeshNode,
    bind_addr: SocketAddr,
) -> MeshResult<(SocketAddr, String, JoinHandle<()>)> {
    if !bind_addr.ip().is_loopback() {
        return Err(MeshError::InvalidInput(format!(
            "web server must bind strictly to a loopback address (127.0.0.1 or ::1), refused {bind_addr}"
        )));
    }

    let token = random_hex(32)?;
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let data_dir = node.store().vault().root_dir().to_path_buf();

    let state = Arc::new(WebState {
        node,
        token: token.clone(),
        data_dir,
    });

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer_addr)) = listener.accept().await else {
                continue;
            };
            let io = TokioIo::new(stream);
            let conn_state = state.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let req_state = conn_state.clone();
                    async move { Ok::<_, Infallible>(handle_request(req, req_state).await) }
                });
                let _ = http1::Builder::new()
                    .half_close(true)
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    Ok((local_addr, token, handle))
}

/// Inject the per-session token into the embedded `index.html`.
pub fn render_index_html(token: &str) -> String {
    let json_token = serde_json::to_string(token).unwrap_or_else(|_| "\"\"".to_string());
    INDEX_HTML.replacen(TOKEN_PLACEHOLDER, &json_token, 1)
}

/// RFC 3986 percent-decoding (does NOT convert `+` to space, matching JS `encodeURIComponent`).
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Constant-time byte-slice comparison for session token verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Check whether an incoming request carries the expected token in `X-Omesh-Token` or `?token=`.
pub fn is_authorized(headers: &http::HeaderMap, query: Option<&str>, expected_token: &str) -> bool {
    if let Some(val) = headers.get(TOKEN_HEADER).and_then(|v| v.to_str().ok())
        && constant_time_eq(val.trim().as_bytes(), expected_token.as_bytes())
    {
        return true;
    }
    if let Some(q) = query {
        for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
            if k == "token" && constant_time_eq(v.as_bytes(), expected_token.as_bytes()) {
                return true;
            }
        }
    }
    false
}

/// Serialize [`NodeStatus`] with `privacy_policy` normalized to snake_case (`cascade_all` /
/// `relay_only`) to match the embedded Web UI expectations.
pub fn status_to_json(status: &NodeStatus) -> serde_json::Value {
    let mut val = serde_json::to_value(status).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = val.as_object_mut() {
        let policy = match status.privacy_policy {
            PrivacyPolicy::CascadeAll => "cascade_all",
            PrivacyPolicy::RelayOnly => "relay_only",
        };
        obj.insert(
            "privacy_policy".to_string(),
            serde_json::Value::String(policy.to_string()),
        );
    }
    val
}

/// Serialize a [`MeshEvent`] into a JSON string for SSE delivery, adding a `message_id` alias on
/// `Delivery` events so both `msg_id` and `message_id` consumers match seamlessly.
pub fn event_to_sse_json(event: &MeshEvent) -> String {
    let mut val = serde_json::to_value(event)
        .unwrap_or_else(|_| serde_json::json!({ "type": "status_changed" }));
    if let MeshEvent::Delivery { msg_id, .. } = event
        && let Some(obj) = val.as_object_mut()
    {
        obj.insert(
            "message_id".to_string(),
            serde_json::Value::String(msg_id.clone()),
        );
    }
    serde_json::to_string(&val).unwrap_or_else(|_| "{\"type\":\"status_changed\"}".to_string())
}

/// Parse a privacy policy string accepted by `POST /api/settings/privacy`.
pub fn parse_privacy_policy(raw: &str) -> std::result::Result<PrivacyPolicy, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cascade_all" | "cascadeall" | "cascade" => Ok(PrivacyPolicy::CascadeAll),
        "relay_only" | "relayonly" | "relay" => Ok(PrivacyPolicy::RelayOnly),
        other => Err(format!(
            "invalid privacy policy '{other}' (expected 'cascade_all' or 'relay_only')"
        )),
    }
}

fn query_param(query: Option<&str>, name: &str) -> Option<String> {
    let q = query?;
    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
        if k == name {
            return Some(v.into_owned());
        }
    }
    None
}

async fn handle_request(req: Request<Incoming>, state: Arc<WebState>) -> Response<ResponseBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(ToOwned::to_owned);

    // Embedded Web UI entrypoint (unauthenticated; injects per-session token).
    if method == Method::GET && (path == "/" || path == "/index.html") {
        let html = render_index_html(&state.token);
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header("x-content-type-options", "nosniff")
            .header("x-frame-options", "DENY")
            .body(full_body(html))
            .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build failed"));
    }

    // All `/api/*` endpoints require a valid session token.
    if path.starts_with("/api/") {
        if !is_authorized(req.headers(), query.as_deref(), &state.token) {
            return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
        }
        return route_api(req, method, &path, query.as_deref(), state).await;
    }

    error_response(StatusCode::NOT_FOUND, "not found")
}

async fn route_api(
    req: Request<Incoming>,
    method: Method,
    path: &str,
    query: Option<&str>,
    state: Arc<WebState>,
) -> Response<ResponseBody> {
    let segments: Vec<&str> = path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    match (method, segments.as_slice()) {
        // GET /api/status
        (Method::GET, ["api", "status"]) => json_ok(&status_to_json(&state.node.status())),

        // GET /api/contacts
        (Method::GET, ["api", "contacts"]) => match state.node.list_contacts() {
            Ok(contacts) => json_ok(&contacts),
            Err(e) => mesh_error_response(e),
        },

        // POST /api/contacts
        (Method::POST, ["api", "contacts"]) => {
            let body: AddContactBody = match read_json_body(req.into_body()).await {
                Ok(v) => v,
                Err((status, msg)) => return error_response(status, &msg),
            };
            match state
                .node
                .add_contact(&body.input, body.nickname.as_deref())
            {
                Ok(contact) => json_ok(&contact),
                Err(e) => mesh_error_response(e),
            }
        }

        // POST /api/contacts/{peer_id}/verify
        (Method::POST, ["api", "contacts", raw_peer_id, "verify"]) => {
            let peer_id = percent_decode(raw_peer_id);
            let body: VerifyContactBody = match read_json_body(req.into_body()).await {
                Ok(v) => v,
                Err((status, msg)) => return error_response(status, &msg),
            };
            match state.node.verify_contact(&peer_id, body.verified) {
                Ok(contact) => json_ok(&contact),
                Err(e) => mesh_error_response(e),
            }
        }

        // DELETE /api/contacts/{peer_id}
        (Method::DELETE, ["api", "contacts", raw_peer_id]) => {
            let peer_id = percent_decode(raw_peer_id);
            match state.node.delete_contact(&peer_id) {
                Ok(deleted) => json_ok(&serde_json::json!({ "deleted": deleted })),
                Err(e) => mesh_error_response(e),
            }
        }

        // GET /api/messages/{peer_id}
        (Method::GET, ["api", "messages", raw_peer_id]) => {
            let peer_id = percent_decode(raw_peer_id);
            let _ = state.node.mark_contact_read(&peer_id);
            let limit = query_param(query, "limit").and_then(|v| v.parse::<usize>().ok());
            match state.node.list_messages(&peer_id, limit) {
                Ok(msgs) => json_ok(&msgs),
                Err(e) => mesh_error_response(e),
            }
        }

        // POST /api/messages/{peer_id}
        (Method::POST, ["api", "messages", raw_peer_id]) => {
            let peer_id = percent_decode(raw_peer_id);
            let body: SendMessageBody = match read_json_body(req.into_body()).await {
                Ok(v) => v,
                Err((status, msg)) => return error_response(status, &msg),
            };
            match state.node.send_text(&peer_id, body.text).await {
                Ok(msg) => json_ok(&msg),
                Err(e) => mesh_error_response(e),
            }
        }

        // POST /api/files/{peer_id}
        (Method::POST, ["api", "files", raw_peer_id]) => {
            let peer_id = percent_decode(raw_peer_id);
            let file_name = extract_upload_filename(req.headers(), "upload.bin");
            let temp_path = match save_upload_body(
                req.into_body(),
                &state.data_dir.join("uploads"),
                &file_name,
            )
            .await
            {
                Ok(p) => p,
                Err((status, msg)) => return error_response(status, &msg),
            };
            match state.node.send_file(&peer_id, &temp_path).await {
                Ok(transfer) => json_ok(&transfer),
                Err(e) => mesh_error_response(e),
            }
        }

        // GET /api/transfers
        (Method::GET, ["api", "transfers"]) => match state.node.list_transfers() {
            Ok(transfers) => json_ok(&transfers),
            Err(e) => mesh_error_response(e),
        },

        // GET /api/transfers/{transfer_id}/download
        (Method::GET, ["api", "transfers", raw_transfer_id, "download"]) => {
            let transfer_id = percent_decode(raw_transfer_id);
            let inline = matches!(
                query_param(query, "inline").as_deref(),
                Some("1") | Some("true") | Some("yes")
            );
            handle_transfer_download(&state.node, &transfer_id, inline).await
        }

        // GET /api/drops
        (Method::GET, ["api", "drops"]) => match state.node.list_file_drops() {
            Ok(drops) => json_ok(&drops),
            Err(e) => mesh_error_response(e),
        },

        // POST /api/drops
        (Method::POST, ["api", "drops"]) => {
            let file_name = extract_upload_filename(req.headers(), "drop.bin");
            let saved_path = match save_upload_body(
                req.into_body(),
                &state.data_dir.join("drops"),
                &file_name,
            )
            .await
            {
                Ok(p) => p,
                Err((status, msg)) => return error_response(status, &msg),
            };
            match state.node.create_file_drop(&saved_path) {
                Ok(ticket) => json_ok(&ticket),
                Err(e) => mesh_error_response(e),
            }
        }

        // POST /api/drops/grab
        (Method::POST, ["api", "drops", "grab"]) => {
            let body: GrabDropBody = match read_json_body(req.into_body()).await {
                Ok(v) => v,
                Err((status, msg)) => return error_response(status, &msg),
            };
            match state.node.grab_file_drop(&body.ticket, None).await {
                Ok(transfer) => json_ok(&transfer),
                Err(e) => mesh_error_response(e),
            }
        }

        // POST /api/swarm/nodes
        (Method::POST, ["api", "swarm", "nodes"]) => {
            let body: AddSwarmNodeBody = match read_json_body(req.into_body()).await {
                Ok(v) => v,
                Err((status, msg)) => return error_response(status, &msg),
            };
            match state.node.add_swarm_node(&body.input) {
                Ok(_) => json_ok(&status_to_json(&state.node.status())),
                Err(e) => mesh_error_response(e),
            }
        }

        // POST /api/swarm/sync
        (Method::POST, ["api", "swarm", "sync"]) => match state.node.sync_swarm_now().await {
            Ok(messages) => json_ok(&serde_json::json!({
                "fetched": messages.len(),
                "messages": messages,
            })),
            Err(e) => mesh_error_response(e),
        },

        // POST /api/settings/privacy
        (Method::POST, ["api", "settings", "privacy"]) => {
            let body: SetPrivacyBody = match read_json_body(req.into_body()).await {
                Ok(v) => v,
                Err((status, msg)) => return error_response(status, &msg),
            };
            let policy = match parse_privacy_policy(&body.policy) {
                Ok(p) => p,
                Err(msg) => return error_response(StatusCode::BAD_REQUEST, &msg),
            };
            match state.node.set_privacy_policy(policy) {
                Ok(_) => json_ok(&status_to_json(&state.node.status())),
                Err(e) => mesh_error_response(e),
            }
        }

        // POST /api/handoff
        (Method::POST, ["api", "handoff"]) => {
            let _ = state.node.on_network_handoff(None, Some("manual")).await;
            json_ok(&serde_json::json!({
                "ok": true,
                "status": status_to_json(&state.node.status()),
            }))
        }

        // GET /api/events (Live Server-Sent Events)
        (Method::GET, ["api", "events"]) => handle_sse(&state.node),

        _ => error_response(StatusCode::NOT_FOUND, "API route not found"),
    }
}

async fn handle_transfer_download(
    node: &MeshNode,
    transfer_id: &str,
    inline: bool,
) -> Response<ResponseBody> {
    let transfer = match node.get_transfer(transfer_id) {
        Ok(Some(t)) => t,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "transfer not found"),
        Err(e) => return mesh_error_response(e),
    };

    let Some(local_path) = transfer.local_path else {
        return error_response(StatusCode::NOT_FOUND, "transfer file is not available locally");
    };

    let bytes = match tokio::fs::read(&local_path).await {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return error_response(StatusCode::NOT_FOUND, "file missing on disk");
        }
        Err(e) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("failed to read transfer file: {e}"),
            );
        }
    };

    let mime = guess_mime_type(&transfer.file_name);
    let safe_name = sanitize_header_filename(&transfer.file_name);
    let disposition_kind = if inline { "inline" } else { "attachment" };
    let disposition = format!("{disposition_kind}; filename=\"{safe_name}\"");

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, "private, no-store")
        .header("x-content-type-options", "nosniff");

    if let Ok(val) = HeaderValue::from_str(&disposition) {
        builder = builder.header(header::CONTENT_DISPOSITION, val);
    }

    builder
        .body(full_body(bytes))
        .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build failed"))
}

fn handle_sse(node: &MeshNode) -> Response<ResponseBody> {
    let mut events_rx = node.subscribe();
    let (tx, rx) = mpsc::channel::<std::result::Result<Frame<Bytes>, Infallible>>(64);

    tokio::spawn(async move {
        // Immediate comment so browser EventSource transitions to OPEN immediately.
        if tx
            .send(Ok(Frame::data(Bytes::from_static(b": connected\n\n"))))
            .await
            .is_err()
        {
            return;
        }

        let mut keepalive = tokio::time::interval(SSE_KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick.
        keepalive.tick().await;

        loop {
            tokio::select! {
                _ = keepalive.tick() => {
                    if tx.send(Ok(Frame::data(Bytes::from_static(b": ping\n\n")))).await.is_err() {
                        break;
                    }
                }
                recv = events_rx.recv() => {
                    match recv {
                        Ok(event) => {
                            let payload = format!("data: {}\n\n", event_to_sse_json(&event));
                            if tx.send(Ok(Frame::data(Bytes::from(payload)))).await.is_err() {
                                break;
                            }
                        }
                        Err(RecvError::Lagged(_)) => {
                            let refresh = Bytes::from_static(b"data: {\"type\":\"status_changed\"}\n\n");
                            if tx.send(Ok(Frame::data(refresh))).await.is_err() {
                                break;
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let body: ResponseBody = StreamBody::new(ReceiverStream::new(rx)).boxed();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONNECTION, "keep-alive")
        .header("x-accel-buffering", "no")
        .header("x-content-type-options", "nosniff")
        .body(body)
        .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "SSE build failed"))
}

fn extract_upload_filename(headers: &http::HeaderMap, fallback: &str) -> String {
    let raw = headers
        .get("x-filename")
        .and_then(|v| v.to_str().ok())
        .map(percent_decode)
        .unwrap_or_else(|| fallback.to_string());
    sanitize_filename(&raw)
}

fn sanitize_header_filename(raw: &str) -> String {
    let cleaned = sanitize_filename(raw);
    let ascii: String = cleaned
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' && c != ';' {
                c
            } else if c == ' ' {
                ' '
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = ascii.trim();
    if trimmed.is_empty() {
        "file.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

async fn read_json_body<T: serde::de::DeserializeOwned>(
    body: Incoming,
) -> std::result::Result<T, (StatusCode, String)> {
    let limited = Limited::new(body, MAX_JSON_BODY_BYTES);
    let collected = limited.collect().await.map_err(|e| {
        let msg = e.to_string();
        if msg.contains("length limit exceeded") {
            (StatusCode::PAYLOAD_TOO_LARGE, "JSON payload too large".to_string())
        } else {
            (StatusCode::BAD_REQUEST, format!("failed to read request body: {msg}"))
        }
    })?;
    let bytes = collected.to_bytes();
    serde_json::from_slice(&bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}")))
}

async fn save_upload_body(
    mut body: Incoming,
    base_dir: &Path,
    sanitized_name: &str,
) -> std::result::Result<PathBuf, (StatusCode, String)> {
    let subdir = random_hex(12)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("random dir error: {e}")))?;
    let target_dir = base_dir.join(subdir);
    tokio::fs::create_dir_all(&target_dir)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("failed to create upload dir: {e}")))?;

    let target_path = target_dir.join(sanitized_name);
    let mut file = tokio::fs::File::create(&target_path)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("failed to create upload file: {e}")))?;

    let mut written: u64 = 0;
    while let Some(frame_res) = body.frame().await {
        let frame = match frame_res {
            Ok(f) => f,
            Err(e) => {
                drop(file);
                let _ = tokio::fs::remove_dir_all(&target_dir).await;
                return Err((StatusCode::BAD_REQUEST, format!("upload stream error: {e}")));
            }
        };
        if let Some(chunk) = frame.data_ref() {
            written = written.saturating_add(chunk.len() as u64);
            if written > MAX_UPLOAD_BODY_BYTES {
                drop(file);
                let _ = tokio::fs::remove_dir_all(&target_dir).await;
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("upload exceeds maximum limit of {} MiB", MAX_UPLOAD_BODY_BYTES / (1024 * 1024)),
                ));
            }
            if let Err(e) = file.write_all(chunk).await {
                drop(file);
                let _ = tokio::fs::remove_dir_all(&target_dir).await;
                return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("upload write failed: {e}")));
            }
        }
    }

    if let Err(e) = file.flush().await {
        drop(file);
        let _ = tokio::fs::remove_dir_all(&target_dir).await;
        return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("upload flush failed: {e}")));
    }

    Ok(target_path)
}

fn full_body(data: impl Into<Bytes>) -> ResponseBody {
    Full::new(data.into()).boxed()
}

fn json_ok<T: Serialize>(value: &T) -> Response<ResponseBody> {
    match serde_json::to_vec(value) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header("x-content-type-options", "nosniff")
            .body(full_body(bytes))
            .unwrap_or_else(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "response build failed")),
        Err(e) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("JSON serialization failed: {e}"),
        ),
    }
}

fn error_response(status: StatusCode, message: &str) -> Response<ResponseBody> {
    let bytes = serde_json::to_vec(&ErrorBody { error: message })
        .unwrap_or_else(|_| b"{\"error\":\"internal error\"}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .body(full_body(bytes))
        .expect("static error response builder must succeed")
}

fn mesh_error_response(err: MeshError) -> Response<ResponseBody> {
    let status = match &err {
        MeshError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        MeshError::NotFound(_) => StatusCode::NOT_FOUND,
        MeshError::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
        MeshError::PeerUnreachable(_) => StatusCode::BAD_GATEWAY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    error_response(status, &err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_meshd::{MeshConfig, MessageStatus};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    #[test]
    fn render_index_html_injects_session_token() {
        let token = "0123456789abcdef0123456789abcdef";
        let rendered = render_index_html(token);
        assert!(
            !rendered.contains(TOKEN_PLACEHOLDER),
            "placeholder must be replaced"
        );
        assert!(
            rendered.contains(&format!("const OMESH_TOKEN = \"{token}\";")),
            "session token must be safely JSON-injected"
        );
    }

    #[test]
    fn percent_decode_preserves_plus_and_decodes_utf8() {
        assert_eq!(percent_decode("hello%20world%2B1.txt"), "hello world+1.txt");
        assert_eq!(percent_decode("a+b%20c.png"), "a+b c.png");
        assert_eq!(percent_decode("caf%C3%A9.pdf"), "café.pdf");
        assert_eq!(percent_decode("bad%ZZseq"), "bad%ZZseq");
    }

    #[test]
    fn auth_accepts_header_or_query_and_rejects_invalid() {
        let expected = "deadbeefcafebabe";

        // Missing auth -> rejected
        let empty = http::HeaderMap::new();
        assert!(!is_authorized(&empty, None, expected));
        assert!(!is_authorized(&empty, Some("token=wrong"), expected));

        // Valid header -> accepted
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(TOKEN_HEADER, HeaderValue::from_static(expected));
        assert!(is_authorized(&hdrs, None, expected));

        // Valid query param -> accepted (needed for EventSource & downloads)
        assert!(is_authorized(&empty, Some("foo=1&token=deadbeefcafebabe"), expected));

        // Wrong header -> rejected
        let mut bad_hdrs = http::HeaderMap::new();
        bad_hdrs.insert(TOKEN_HEADER, HeaderValue::from_static("deadbeefcafebab0"));
        assert!(!is_authorized(&bad_hdrs, None, expected));
    }

    #[test]
    fn status_and_sse_event_serialization_matches_web_ui() {
        let status = NodeStatus {
            endpoint_id: "aa".repeat(32),
            display_name: "Pixel 8a".to_string(),
            share_uri: "omesh://peer/test".to_string(),
            direct_addrs: vec![],
            relay_url: None,
            privacy_policy: PrivacyPolicy::RelayOnly,
            swarm_enabled: false,
            swarm_nodes: vec![],
            swarm_stats: None,
            transports: vec![],
            lan_peers: vec![],
            outbox_pending: 0,
        };
        let v = status_to_json(&status);
        assert_eq!(v["privacy_policy"], "relay_only");

        let ev = MeshEvent::Delivery {
            msg_id: "msg-123".to_string(),
            peer_id: "peer-1".to_string(),
            status: MessageStatus::Delivered,
        };
        let parsed: serde_json::Value =
            serde_json::from_str(&event_to_sse_json(&ev)).expect("valid json");
        assert_eq!(parsed["type"], "delivery");
        assert_eq!(parsed["msg_id"], "msg-123");
        assert_eq!(parsed["message_id"], "msg-123");
        assert_eq!(parsed["status"], "delivered");
    }

    #[test]
    fn parse_privacy_policy_variants() {
        assert_eq!(parse_privacy_policy("cascade_all").unwrap(), PrivacyPolicy::CascadeAll);
        assert_eq!(parse_privacy_policy("CascadeAll").unwrap(), PrivacyPolicy::CascadeAll);
        assert_eq!(parse_privacy_policy("relay_only").unwrap(), PrivacyPolicy::RelayOnly);
        assert_eq!(parse_privacy_policy("RelayOnly").unwrap(), PrivacyPolicy::RelayOnly);
        assert!(parse_privacy_policy("unknown").is_err());
    }

    #[test]
    fn filename_sanitization_and_constant_time_eq() {
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(
            "x-filename",
            HeaderValue::from_static("..%2F..%2Freport%20%2B%20v1.pdf"),
        );
        assert_eq!(extract_upload_filename(&hdrs, "fallback.bin"), "report + v1.pdf");

        let empty = http::HeaderMap::new();
        assert_eq!(extract_upload_filename(&empty, "fallback.bin"), "fallback.bin");

        assert_eq!(sanitize_header_filename("my \"quote\";name.txt"), "my _quote__name.txt");
        assert!(constant_time_eq(b"abc123", b"abc123"));
        assert!(!constant_time_eq(b"abc123", b"abc124"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    async fn send_raw_http(addr: SocketAddr, request: &[u8]) -> (u16, String, Vec<u8>) {
        let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
        stream.write_all(request).await.expect("write request");
        stream.shutdown().await.expect("shutdown write");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read response");
        let split = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        let head = String::from_utf8_lossy(&resp[..split]).into_owned();
        let body = resp[split + 4..].to_vec();
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .expect("HTTP status code");
        (status, head, body)
    }

    #[tokio::test]
    async fn live_http_api_smoke_test() {
        // Quick probe to verify loopback binding is permitted in this execution environment.
        let probe = TcpListener::bind("127.0.0.1:0").await;
        match probe {
            Ok(l) => drop(l),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("skipping live_http_api_smoke_test in restricted sandbox: {e}");
                return;
            }
            Err(e) => panic!("unexpected loopback bind error: {e}"),
        }

        let hex = random_hex(8).expect("hex");
        let tmp = std::env::temp_dir().join(format!("omesh-web-smoke-{hex}"));
        let mut cfg = MeshConfig::new(&tmp);
        cfg.display_name = "SmokeNode".to_string();
        cfg.enable_relay = false;
        cfg.enable_lan_discovery = false;
        cfg.bind_addr = Some("127.0.0.1:0".parse().unwrap());

        let node = match MeshNode::start(cfg).await {
            Ok(n) => n,
            Err(MeshError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("skipping live_http_api_smoke_test (iroh bind blocked): {e}");
                let _ = std::fs::remove_dir_all(&tmp);
                return;
            }
            Err(MeshError::Iroh(msg))
                if msg.contains("netmon")
                    || msg.contains("Operation not permitted")
                    || msg.contains("Permission denied") =>
            {
                eprintln!("skipping live_http_api_smoke_test in Seatbelt/sandbox: {msg}");
                let _ = std::fs::remove_dir_all(&tmp);
                return;
            }
            Err(e) => {
                let _ = std::fs::remove_dir_all(&tmp);
                panic!("MeshNode::start failed: {e}");
            }
        };

        // Refuse non-loopback bind
        let bad_bind: SocketAddr = "0.0.0.0:0".parse().unwrap();
        assert!(start_web_server(node.clone(), bad_bind).await.is_err());

        let (addr, token, handle) = start_web_server(node.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .expect("start web server");

        // 1. GET / injects token and sets security headers
        let (status, head, body) = send_raw_http(
            addr,
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 200);
        let head_lower = head.to_ascii_lowercase();
        assert!(head_lower.contains("cache-control: no-store"));
        assert!(head_lower.contains("x-frame-options: deny"));
        assert!(head_lower.contains("x-content-type-options: nosniff"));
        let html = String::from_utf8_lossy(&body);
        assert!(html.contains(&token));

        // 2. Unauthorized GET /api/status -> 401
        let (status, _, _) = send_raw_http(
            addr,
            b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, 401);

        // 3. Authorized GET /api/status -> 200 JSON
        let req = format!(
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Omesh-Token: {token}\r\nConnection: close\r\n\r\n"
        );
        let (status, _, body) = send_raw_http(addr, req.as_bytes()).await;
        assert_eq!(status, 200);
        let st: serde_json::Value = serde_json::from_slice(&body).expect("status json");
        assert_eq!(st["display_name"], "SmokeNode");
        assert_eq!(st["privacy_policy"], "cascade_all");

        // 4. POST /api/settings/privacy -> relay_only
        let pbody = r#"{"policy":"relay_only"}"#;
        let req = format!(
            "POST /api/settings/privacy HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Omesh-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            pbody.len(),
            pbody
        );
        let (status, _, body) = send_raw_http(addr, req.as_bytes()).await;
        assert_eq!(status, 200);
        let st: serde_json::Value = serde_json::from_slice(&body).expect("privacy json");
        assert_eq!(st["privacy_policy"], "relay_only");

        // 5. Contacts CRUD + verify + messages + handoff
        let peer_id = iroh::SecretKey::generate().public().to_string();
        let add_body = serde_json::json!({ "input": peer_id, "nickname": "Alice" }).to_string();
        let req = format!(
            "POST /api/contacts HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Omesh-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            add_body.len(),
            add_body
        );
        let (status, _, body) = send_raw_http(addr, req.as_bytes()).await;
        assert_eq!(status, 200);
        let contact: serde_json::Value = serde_json::from_slice(&body).expect("contact json");
        assert_eq!(contact["nickname"], "Alice");
        assert_eq!(contact["verified"], false);

        let verify_body = r#"{"verified":true}"#;
        let req = format!(
            "POST /api/contacts/{peer_id}/verify HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Omesh-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            verify_body.len(),
            verify_body
        );
        let (status, _, body) = send_raw_http(addr, req.as_bytes()).await;
        assert_eq!(status, 200);
        let contact: serde_json::Value = serde_json::from_slice(&body).expect("verified json");
        assert_eq!(contact["verified"], true);

        let req = format!(
            "DELETE /api/contacts/{peer_id} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Omesh-Token: {token}\r\nConnection: close\r\n\r\n"
        );
        let (status, _, body) = send_raw_http(addr, req.as_bytes()).await;
        assert_eq!(status, 200);
        let del: serde_json::Value = serde_json::from_slice(&body).expect("delete json");
        assert_eq!(del["deleted"], true);

        let req = format!(
            "POST /api/handoff HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Omesh-Token: {token}\r\nConnection: close\r\n\r\n"
        );
        let (status, _, body) = send_raw_http(addr, req.as_bytes()).await;
        assert_eq!(status, 200);
        let ho: serde_json::Value = serde_json::from_slice(&body).expect("handoff json");
        assert_eq!(ho["ok"], true);

        // 6. POST /api/drops -> creates BLAKE3 DropTicket
        let payload = b"omamobile-smoke-drop-payload";
        let req = format!(
            "POST /api/drops HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Omesh-Token: {token}\r\nX-Filename: smoke%20test.txt\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        let mut full_req = req.into_bytes();
        full_req.extend_from_slice(payload);
        let (status, _, body) = send_raw_http(addr, &full_req).await;
        assert_eq!(status, 200);
        let drop_json: serde_json::Value = serde_json::from_slice(&body).expect("drop json");
        assert_eq!(drop_json["file_name"], "smoke test.txt");
        assert!(
            drop_json["uri"]
                .as_str()
                .unwrap_or("")
                .starts_with("omesh://file/")
        );

        // 7. GET /api/events?token=<token> streams SSE
        let mut sse_stream = TcpStream::connect(addr).await.expect("connect sse");
        let sse_req = format!(
            "GET /api/events?token={token} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        );
        sse_stream
            .write_all(sse_req.as_bytes())
            .await
            .expect("write sse req");
        let mut reader = BufReader::new(sse_stream);
        let mut header_lines = String::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.expect("read sse header");
            assert!(n > 0);
            if line == "\r\n" {
                break;
            }
            header_lines.push_str(&line);
        }
        assert!(header_lines.starts_with("HTTP/1.1 200"));
        assert!(
            header_lines
                .to_ascii_lowercase()
                .contains("text/event-stream")
        );

        handle.abort();
        node.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
