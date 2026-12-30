//! Core `MeshNode` daemon engine: Iroh 1.7 QUIC (`tls-ring-ml-kem`), multi-radio transport
//! cascade, BLAKE3 resumable file transfers, pure-Iroh file drop tickets, blind-swarm mailboxes,
//! and Unix-socket IPC.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use iroh::dns::DnsResolver;
use iroh::endpoint::{
    Connection, NetReportConfig, PortmapperConfig, QuicTransportConfig, VarInt, presets,
};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey};
use iroh_swarm::{
    EnvelopePayload, SWARM_ALPN, StoreConfig, SwarmClient, SwarmServer, SwarmStats, SwarmStore,
    open_envelope, seal_envelope,
};
use iroh_transport::{
    BluetoothTransport, HandoffReport, LanDiscovery, LanDiscoveryConfig, LoraEndpointConfig,
    LoraTransport, PayloadKind, PrivacyPolicy, ResolvedRoute, TransportCascade, TransportKind,
    WifiMeshAdapter, detect_local_interface_hints,
};
use iroh_vault::Vault;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::error::{MeshError, Result};
use crate::ipc::start_ipc_server;
use crate::protocol::{WireFrame, finish_send, read_frame, write_frame};
use crate::store::{MeshStore, NodeSettings, OutboxItem};
use crate::types::{
    CHUNK_SIZE, ContactRecord, DropTicket, FileMeta, FileTicket, LanPeerInfo, MSG_ALPN, MeshEvent,
    MessageDirection, MessageKind, MessageRecord, MessageStatus, NodeStatus, ShareCard,
    TransferRecord, TransferState, compute_file_blake3, guess_mime_type, now_millis, random_hex,
    safety_number, sanitize_filename,
};

const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const SWARM_ENVELOPE_TTL_SECS: u64 = 7 * 24 * 3600;
const BACKGROUND_SYNC_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, Serialize, Deserialize)]
struct SwarmTextBody {
    text: String,
    #[serde(default)]
    display_name: String,
}

/// Runtime configuration for [`MeshNode`].
#[derive(Debug, Clone)]
pub struct MeshConfig {
    pub data_dir: PathBuf,
    pub downloads_dir: PathBuf,
    pub passphrase: Option<String>,
    pub display_name: String,
    pub bind_addr: Option<SocketAddr>,
    pub enable_relay: bool,
    pub enable_lan_discovery: bool,
    pub enable_swarm_server: bool,
    pub privacy_policy: PrivacyPolicy,
    pub unix_socket: Option<PathBuf>,
}

impl MeshConfig {
    /// Create a sensible default config rooted at `data_dir`.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        let data_dir = data_dir.into();
        let downloads_dir = data_dir.join("downloads");
        Self {
            data_dir,
            downloads_dir,
            passphrase: None,
            display_name: "omamobile-node".to_string(),
            bind_addr: None,
            enable_relay: true,
            enable_lan_discovery: true,
            enable_swarm_server: false,
            privacy_policy: PrivacyPolicy::CascadeAll,
            unix_socket: None,
        }
    }
}

impl Default for MeshConfig {
    fn default() -> Self {
        let base = std::env::temp_dir().join("iroh-meshd");
        Self::new(base)
    }
}

struct MeshNodeInner {
    config: MeshConfig,
    secret_key: SecretKey,
    endpoint: Endpoint,
    store: MeshStore,
    settings: RwLock<NodeSettings>,
    cascade: TransportCascade,
    wifi_mesh: Arc<WifiMeshAdapter>,
    swarm_server: Option<SwarmServer>,
    lan_peers: RwLock<HashMap<String, LanPeerInfo>>,
    lan_discovery: Mutex<Option<LanDiscovery>>,
    events_tx: broadcast::Sender<MeshEvent>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

/// Cheaply cloneable handle to a running Iroh 1.7 messaging, file-transfer, and swarm daemon.
#[derive(Clone)]
pub struct MeshNode {
    inner: Arc<MeshNodeInner>,
}

impl MeshNode {
    /// Boot the encrypted vault, bind the Iroh 1.7 post-quantum QUIC endpoint, start adapters,
    /// background accept/sync loops, and optional mode-`0600` Unix socket IPC server.
    pub async fn start(config: MeshConfig) -> Result<Self> {
        fs::create_dir_all(&config.data_dir)?;
        fs::create_dir_all(&config.downloads_dir)?;

        let vault = match &config.passphrase {
            Some(pass) => Arc::new(Vault::open_with_passphrase(&config.data_dir, pass)?),
            None => Arc::new(Vault::open_auto(&config.data_dir)?),
        };
        let store = MeshStore::new(vault.clone());
        let secret_key = store.load_or_create_secret_key()?;

        let default_settings = NodeSettings {
            display_name: config.display_name.clone(),
            privacy_policy: config.privacy_policy,
            swarm_nodes: Vec::new(),
        };
        let settings = store.load_or_init_settings(default_settings)?;

        let cascade = TransportCascade::new(settings.privacy_policy);
        let wifi_mesh = Arc::new(WifiMeshAdapter::new());
        let bt_adapter = Arc::new(BluetoothTransport::new());
        let lora_adapter = Arc::new(LoraTransport::new(LoraEndpointConfig::default()));
        cascade.register_adapter(wifi_mesh.clone());
        cascade.register_adapter(bt_adapter);
        cascade.register_adapter(lora_adapter);

        if !config.enable_relay {
            cascade.set_transport_available(
                TransportKind::IrohRelay,
                false,
                "Iroh Relay disabled by node configuration",
            );
        }

        // Seed cascade peer reachability from persisted contacts and swarm nodes.
        for contact in store.list_contacts()? {
            seed_cascade_from_addrs(
                &cascade,
                &contact.endpoint_id,
                &contact.direct_addrs,
                contact.relay_url.as_deref(),
                Some(&contact.nickname),
            );
        }
        for swarm_entry in &settings.swarm_nodes {
            if let Ok(card) = ShareCard::decode_uri(swarm_entry) {
                seed_cascade_from_addrs(
                    &cascade,
                    &card.endpoint_id,
                    &card.direct_addrs,
                    card.relay_url.as_deref(),
                    Some(&card.display_name),
                );
            }
        }

        let swarm_server = if config.enable_swarm_server {
            let swarm_store = Arc::new(SwarmStore::open(vault.clone(), StoreConfig::default())?);
            Some(SwarmServer::new(swarm_store))
        } else {
            None
        };

        let endpoint = bind_iroh_endpoint(&secret_key, &config).await?;
        let (events_tx, _) = broadcast::channel(256);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let inner = Arc::new(MeshNodeInner {
            config: config.clone(),
            secret_key,
            endpoint,
            store,
            settings: RwLock::new(settings),
            cascade,
            wifi_mesh,
            swarm_server,
            lan_peers: RwLock::new(HashMap::new()),
            lan_discovery: Mutex::new(None),
            events_tx,
            shutdown_tx,
            tasks: Mutex::new(Vec::new()),
        });

        let node = Self { inner };

        // Start QUIC accept loop (MSG_ALPN + optional SWARM_ALPN).
        let accept_handle = spawn_accept_loop(node.clone(), shutdown_rx.clone());
        node.push_task(accept_handle);

        // Start periodic blind-swarm sync + outbox retry loop.
        let sync_handle = spawn_background_sync_loop(node.clone(), shutdown_rx.clone());
        node.push_task(sync_handle);

        // Start optional signed UDP LAN discovery (best-effort; never fatal in restricted sandboxes).
        if config.enable_lan_discovery {
            let quic_port = node
                .inner
                .endpoint
                .bound_sockets()
                .first()
                .map(|s| s.port())
                .unwrap_or(0);
            if quic_port != 0 {
                let display_name = node.display_name();
                let lan_cfg = LanDiscoveryConfig::multicast(quic_port, display_name);
                if let Ok(disc) = LanDiscovery::start(
                    node.inner.secret_key.clone(),
                    lan_cfg,
                    node.inner.cascade.clone(),
                )
                .await
                {
                    let rx = disc.subscribe();
                    if let Ok(mut guard) = node.inner.lan_discovery.lock() {
                        *guard = Some(disc);
                    }
                    let lan_handle = spawn_lan_event_loop(node.clone(), rx, shutdown_rx.clone());
                    node.push_task(lan_handle);
                }
            }
        }

        // Start optional mode-0600 Unix socket IPC server.
        if let Some(ref sock_path) = config.unix_socket {
            let ipc_handle = start_ipc_server(sock_path.clone(), node.clone(), shutdown_rx)?;
            node.push_task(ipc_handle);
        }

        Ok(node)
    }

    fn push_task(&self, handle: JoinHandle<()>) {
        if let Ok(mut guard) = self.inner.tasks.lock() {
            guard.push(handle);
        }
    }

    fn emit(&self, event: MeshEvent) {
        let _ = self.inner.events_tx.send(event);
    }

    /// Local node's Ed25519 [`EndpointId`].
    pub fn endpoint_id(&self) -> EndpointId {
        self.inner.endpoint.id()
    }

    /// Borrow the underlying Iroh 1.7 [`Endpoint`].
    pub fn endpoint(&self) -> &Endpoint {
        &self.inner.endpoint
    }

    /// Borrow the encrypted [`MeshStore`].
    pub fn store(&self) -> &MeshStore {
        &self.inner.store
    }

    /// Borrow the live [`TransportCascade`].
    pub fn cascade(&self) -> &TransportCascade {
        &self.inner.cascade
    }

    /// Subscribe to real-time [`MeshEvent`]s for UI, SSE, or CLI streaming.
    pub fn subscribe(&self) -> broadcast::Receiver<MeshEvent> {
        self.inner.events_tx.subscribe()
    }

    /// Current local display name.
    pub fn display_name(&self) -> String {
        self.inner
            .settings
            .read()
            .map(|s| s.display_name.clone())
            .unwrap_or_else(|_| self.inner.config.display_name.clone())
    }

    /// Update and persist display name.
    pub fn set_display_name(&self, name: impl Into<String>) -> Result<NodeSettings> {
        let updated = {
            let mut guard = self
                .inner
                .settings
                .write()
                .map_err(|_| MeshError::Protocol("settings lock poisoned".into()))?;
            guard.display_name = name.into();
            guard.clone()
        };
        self.inner.store.save_settings(&updated)?;
        self.emit(MeshEvent::StatusChanged);
        Ok(updated)
    }

    /// Update and persist [`PrivacyPolicy`] (`CascadeAll` vs `RelayOnly`).
    pub fn set_privacy_policy(&self, policy: PrivacyPolicy) -> Result<NodeSettings> {
        let updated = {
            let mut guard = self
                .inner
                .settings
                .write()
                .map_err(|_| MeshError::Protocol("settings lock poisoned".into()))?;
            guard.privacy_policy = policy;
            guard.clone()
        };
        self.inner.cascade.set_privacy_policy(policy);
        self.inner.store.save_settings(&updated)?;
        self.emit(MeshEvent::StatusChanged);
        Ok(updated)
    }

    /// Current local bound / advertised direct socket address strings.
    pub fn direct_addrs(&self) -> Vec<String> {
        let ep_addr = self.inner.endpoint.addr();
        let mut addrs: Vec<String> = ep_addr.ip_addrs().map(|a| a.to_string()).collect();

        let primary_ip = detect_local_interface_hints()
            .into_iter()
            .find_map(|h| h.ipv4_hint);
        for sock in self.inner.endpoint.bound_sockets() {
            if sock.ip().is_unspecified() {
                if let Some(ip) = primary_ip {
                    addrs.push(SocketAddr::new(ip.into(), sock.port()).to_string());
                }
            } else if !sock.ip().is_loopback() || !self.inner.config.enable_relay {
                addrs.push(sock.to_string());
            }
        }
        addrs.sort();
        addrs.dedup();
        addrs
    }

    /// Current active Iroh Relay URL, if relay mode is enabled and connected.
    pub fn relay_url(&self) -> Option<String> {
        if !self.inner.config.enable_relay {
            return None;
        }
        self.inner
            .endpoint
            .addr()
            .relay_urls()
            .next()
            .map(|r| r.to_string())
    }

    /// Build a [`ShareCard`] representing this node (respects `PrivacyPolicy::RelayOnly`).
    pub fn share_card(&self) -> ShareCard {
        let settings = self
            .inner
            .settings
            .read()
            .map(|s| s.clone())
            .unwrap_or(NodeSettings {
                display_name: self.inner.config.display_name.clone(),
                privacy_policy: self.inner.config.privacy_policy,
                swarm_nodes: Vec::new(),
            });

        let direct_addrs = if settings.privacy_policy == PrivacyPolicy::RelayOnly {
            Vec::new()
        } else {
            self.direct_addrs()
        };

        ShareCard {
            version: ShareCard::CURRENT_VERSION,
            endpoint_id: self.endpoint_id().to_string(),
            display_name: settings.display_name,
            direct_addrs,
            relay_url: self.relay_url(),
            swarm_nodes: settings.swarm_nodes,
        }
    }

    /// Build a complete live [`NodeStatus`] snapshot.
    pub fn status(&self) -> NodeStatus {
        let card = self.share_card();
        let share_uri = card.encode_uri();
        let settings = self
            .inner
            .settings
            .read()
            .map(|s| s.clone())
            .unwrap_or(NodeSettings {
                display_name: card.display_name.clone(),
                privacy_policy: self.inner.cascade.privacy_policy(),
                swarm_nodes: Vec::new(),
            });

        let swarm_stats: Option<SwarmStats> = self
            .inner
            .swarm_server
            .as_ref()
            .map(|srv| srv.store().stats());

        let mut lan_peers: Vec<LanPeerInfo> = self
            .inner
            .lan_peers
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        lan_peers.sort_by(|a, b| b.last_seen_ms.cmp(&a.last_seen_ms));

        let outbox_pending = self
            .inner
            .store
            .list_outbox()
            .map(|v| v.len())
            .unwrap_or(0);

        NodeStatus {
            endpoint_id: self.endpoint_id().to_string(),
            display_name: settings.display_name,
            share_uri,
            direct_addrs: self.direct_addrs(),
            relay_url: self.relay_url(),
            privacy_policy: settings.privacy_policy,
            swarm_enabled: self.inner.swarm_server.is_some(),
            swarm_nodes: settings.swarm_nodes,
            swarm_stats,
            transports: self.inner.cascade.all_health(),
            lan_peers,
            outbox_pending,
        }
    }

    /// Handle OS network transitions (e.g. `NetworkManager/dispatcher.d/90-omesh-handoff`):
    /// refreshes mesh adapters, resets local circuit breakers, and notifies Iroh of the network
    /// change for instant multipath rebinding.
    pub async fn on_network_handoff(
        &self,
        interface: Option<&str>,
        action: Option<&str>,
    ) -> HandoffReport {
        let report = self
            .inner
            .wifi_mesh
            .on_network_handoff(&self.inner.cascade, interface, action);
        self.inner.endpoint.network_change().await;
        self.emit(MeshEvent::StatusChanged);
        report
    }

    // =========================================================================
    // Contacts
    // =========================================================================

    /// Add or update a contact from an `omesh://peer/...` share URI or raw 64-hex `EndpointId`.
    pub fn add_contact(
        &self,
        uri_or_id: &str,
        nickname_override: Option<&str>,
    ) -> Result<ContactRecord> {
        let card = ShareCard::decode_uri(uri_or_id)?;
        let peer_id = card.parsed_endpoint_id()?;
        let peer_str = peer_id.to_string();
        let now = now_millis();

        let contact = if let Some(mut existing) = self.inner.store.get_contact(&peer_str)? {
            if let Some(nick) = nickname_override
                && !nick.trim().is_empty()
            {
                existing.nickname = nick.trim().to_string();
            } else if !card.display_name.is_empty()
                && existing.nickname.starts_with("peer-")
            {
                existing.nickname = card.display_name.clone();
            }
            for addr in &card.direct_addrs {
                if !existing.direct_addrs.contains(addr) {
                    existing.direct_addrs.push(addr.clone());
                }
            }
            if card.relay_url.is_some() {
                existing.relay_url = card.relay_url.clone();
            }
            for sw in &card.swarm_nodes {
                if !existing.swarm_nodes.contains(sw) {
                    existing.swarm_nodes.push(sw.clone());
                }
            }
            existing.last_seen_ms = now;
            existing
        } else {
            let nickname = nickname_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| card.display_name.clone());
            ContactRecord {
                endpoint_id: peer_str.clone(),
                nickname,
                safety_number: safety_number(&self.endpoint_id(), &peer_id),
                verified: false,
                direct_addrs: card.direct_addrs.clone(),
                relay_url: card.relay_url.clone(),
                swarm_nodes: card.swarm_nodes.clone(),
                unread_count: 0,
                last_transport: None,
                last_seen_ms: now,
                created_at_ms: now,
            }
        };

        self.inner.store.save_contact(&contact)?;
        seed_cascade_from_addrs(
            &self.inner.cascade,
            &contact.endpoint_id,
            &contact.direct_addrs,
            contact.relay_url.as_deref(),
            Some(&contact.nickname),
        );
        self.emit(MeshEvent::ContactUpdated(contact.clone()));
        Ok(contact)
    }

    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>> {
        self.inner.store.list_contacts()
    }

    pub fn get_contact(&self, endpoint_id: &str) -> Result<Option<ContactRecord>> {
        self.inner.store.get_contact(endpoint_id)
    }

    pub fn verify_contact(&self, endpoint_id: &str, verified: bool) -> Result<ContactRecord> {
        let mut contact = self
            .inner
            .store
            .get_contact(endpoint_id)?
            .ok_or_else(|| MeshError::NotFound(format!("contact '{endpoint_id}' not found")))?;
        contact.verified = verified;
        self.inner.store.save_contact(&contact)?;
        self.emit(MeshEvent::ContactUpdated(contact.clone()));
        Ok(contact)
    }

    pub fn mark_contact_read(&self, endpoint_id: &str) -> Result<Option<ContactRecord>> {
        let Some(mut contact) = self.inner.store.get_contact(endpoint_id)? else {
            return Ok(None);
        };
        if contact.unread_count != 0 {
            contact.unread_count = 0;
            self.inner.store.save_contact(&contact)?;
            self.emit(MeshEvent::ContactUpdated(contact.clone()));
        }
        Ok(Some(contact))
    }

    pub fn delete_contact(&self, endpoint_id: &str) -> Result<bool> {
        self.inner.store.delete_contact(endpoint_id)
    }

    fn ensure_contact_for_peer(
        &self,
        peer_id: EndpointId,
        display_name_hint: Option<&str>,
        transport: Option<TransportKind>,
        increment_unread: bool,
    ) -> Result<ContactRecord> {
        let peer_str = peer_id.to_string();
        let now = now_millis();

        let contact = if let Some(mut existing) = self.inner.store.get_contact(&peer_str)? {
            if let Some(name) = display_name_hint
                && !name.trim().is_empty()
                && existing.nickname.starts_with("peer-")
            {
                existing.nickname = name.trim().to_string();
            }
            if transport.is_some() {
                existing.last_transport = transport;
            }
            if increment_unread {
                existing.unread_count = existing.unread_count.saturating_add(1);
            }
            existing.last_seen_ms = now;
            existing
        } else {
            let short = &peer_str[..peer_str.len().min(8)];
            let nickname = display_name_hint
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("peer-{short}"));
            ContactRecord {
                endpoint_id: peer_str,
                nickname,
                safety_number: safety_number(&self.endpoint_id(), &peer_id),
                verified: false,
                direct_addrs: Vec::new(),
                relay_url: None,
                swarm_nodes: Vec::new(),
                unread_count: if increment_unread { 1 } else { 0 },
                last_transport: transport,
                last_seen_ms: now,
                created_at_ms: now,
            }
        };

        self.inner.store.save_contact(&contact)?;
        self.emit(MeshEvent::ContactUpdated(contact.clone()));
        Ok(contact)
    }

    // =========================================================================
    // Swarm Configuration & Blind Store-and-Forward Sync
    // =========================================================================

    /// Configure a blind swarm mailbox node (accepts `omesh://peer/...` share URI or raw `EndpointId`).
    pub fn add_swarm_node(&self, uri_or_id: &str) -> Result<Vec<String>> {
        let card = ShareCard::decode_uri(uri_or_id)?;
        let normalized = if !card.direct_addrs.is_empty() || card.relay_url.is_some() {
            card.encode_uri()
        } else {
            card.endpoint_id.clone()
        };

        seed_cascade_from_addrs(
            &self.inner.cascade,
            &card.endpoint_id,
            &card.direct_addrs,
            card.relay_url.as_deref(),
            Some(&card.display_name),
        );

        let updated = {
            let mut guard = self
                .inner
                .settings
                .write()
                .map_err(|_| MeshError::Protocol("settings lock poisoned".into()))?;
            guard.swarm_nodes.retain(|existing| {
                ShareCard::decode_uri(existing)
                    .map(|c| c.endpoint_id != card.endpoint_id)
                    .unwrap_or(true)
            });
            guard.swarm_nodes.push(normalized);
            guard.clone()
        };
        self.inner.store.save_settings(&updated)?;
        self.emit(MeshEvent::StatusChanged);
        Ok(updated.swarm_nodes)
    }

    /// Remove a configured blind swarm mailbox node by URI or `EndpointId`.
    pub fn remove_swarm_node(&self, uri_or_id: &str) -> Result<Vec<String>> {
        let target_id = ShareCard::decode_uri(uri_or_id)
            .map(|c| c.endpoint_id)
            .unwrap_or_else(|_| uri_or_id.trim().to_string());

        let updated = {
            let mut guard = self
                .inner
                .settings
                .write()
                .map_err(|_| MeshError::Protocol("settings lock poisoned".into()))?;
            guard.swarm_nodes.retain(|existing| {
                ShareCard::decode_uri(existing)
                    .map(|c| c.endpoint_id != target_id)
                    .unwrap_or(existing != &target_id)
            });
            guard.clone()
        };
        self.inner.store.save_settings(&updated)?;
        self.emit(MeshEvent::StatusChanged);
        Ok(updated.swarm_nodes)
    }

    /// Return configured swarm node URIs / EndpointIds.
    pub fn swarm_nodes(&self) -> Vec<String> {
        self.inner
            .settings
            .read()
            .map(|s| s.swarm_nodes.clone())
            .unwrap_or_default()
    }

    /// Fetch, decrypt, verify Ed25519 sender signatures, persist, and ack-delete all pending
    /// blind-swarm envelopes across configured swarm mailbox nodes.
    pub async fn sync_swarm_now(&self) -> Result<Vec<MessageRecord>> {
        let swarm_nodes = self.swarm_nodes();
        if swarm_nodes.is_empty() {
            return Ok(Vec::new());
        }

        let mut received = Vec::new();
        for swarm_entry in swarm_nodes {
            let Ok(swarm_addr) = self.resolve_swarm_addr(&swarm_entry) else {
                continue;
            };

            let mut cursor: Option<String> = None;
            loop {
                let page = match SwarmClient::fetch(
                    &self.inner.endpoint,
                    swarm_addr.clone(),
                    cursor.clone(),
                    64,
                )
                .await
                {
                    Ok(p) => p,
                    Err(_) => break,
                };

                if page.envelopes.is_empty() {
                    break;
                }

                let mut ack_ids = Vec::with_capacity(page.envelopes.len());
                for env in &page.envelopes {
                    match open_envelope(&self.inner.secret_key, env) {
                        Ok((sender_id, payload)) => {
                            ack_ids.push(env.id.clone());
                            if let Ok(Some(msg)) =
                                self.ingest_swarm_payload(sender_id, payload)
                            {
                                received.push(msg);
                            }
                        }
                        Err(_) => {
                            // Keep unopenable/tampered envelopes out of ack_ids or drop?
                            // Do not ingest invalid signatures.
                        }
                    }
                }

                if !ack_ids.is_empty() {
                    let _ = SwarmClient::ack_delete(
                        &self.inner.endpoint,
                        swarm_addr.clone(),
                        ack_ids,
                    )
                    .await;
                }

                if !page.has_more || page.next_cursor.is_none() {
                    break;
                }
                cursor = page.next_cursor;
            }
        }

        Ok(received)
    }

    fn ingest_swarm_payload(
        &self,
        sender_id: EndpointId,
        payload: EnvelopePayload,
    ) -> Result<Option<MessageRecord>> {
        let peer_str = sender_id.to_string();
        if self
            .inner
            .store
            .get_message(&peer_str, &payload.msg_id)?
            .is_some()
        {
            return Ok(None);
        }

        let (text, display_name) = match serde_json::from_slice::<SwarmTextBody>(&payload.body) {
            Ok(parsed) => (
                parsed.text,
                (!parsed.display_name.is_empty()).then_some(parsed.display_name),
            ),
            Err(_) => (
                String::from_utf8_lossy(&payload.body).to_string(),
                None,
            ),
        };

        self.ensure_contact_for_peer(
            sender_id,
            display_name.as_deref(),
            Some(TransportKind::BlindSwarm),
            true,
        )?;

        let record = MessageRecord {
            id: payload.msg_id,
            peer_id: peer_str,
            direction: MessageDirection::Incoming,
            kind: MessageKind::Text,
            text,
            file: None,
            status: MessageStatus::Delivered,
            transport_used: Some(TransportKind::BlindSwarm),
            timestamp_ms: payload.timestamp_ms,
        };
        self.inner.store.save_message(&record)?;
        self.emit(MeshEvent::Message(record.clone()));
        Ok(Some(record))
    }

    // =========================================================================
    // Messaging
    // =========================================================================

    pub fn list_messages(
        &self,
        peer_id: &str,
        limit: Option<usize>,
    ) -> Result<Vec<MessageRecord>> {
        self.inner.store.list_messages(peer_id, limit)
    }

    /// Send an end-to-end encrypted text message to `peer_uri_or_id`.
    ///
    /// Persists the message (`Queued`) immediately in the encrypted vault, attempts ordered
    /// transports via [`TransportCascade`], and automatically seals & deposits to Blind Swarm
    /// mailboxes (`SwarmStored`) when the peer is offline.
    pub async fn send_text(
        &self,
        peer_uri_or_id: &str,
        text: impl Into<String>,
    ) -> Result<MessageRecord> {
        let contact = self.resolve_or_add_peer(peer_uri_or_id)?;
        let peer_id = EndpointId::from_str(&contact.endpoint_id)
            .map_err(|e| MeshError::InvalidInput(format!("invalid peer_id: {e}")))?;
        let text = text.into();
        let msg_id = random_hex(16)?;
        let timestamp_ms = now_millis();

        let mut record = MessageRecord {
            id: msg_id.clone(),
            peer_id: contact.endpoint_id.clone(),
            direction: MessageDirection::Outgoing,
            kind: MessageKind::Text,
            text: text.clone(),
            file: None,
            status: MessageStatus::Queued,
            transport_used: None,
            timestamp_ms,
        };

        let mut outbox_item = OutboxItem {
            msg_id: msg_id.clone(),
            peer_id: contact.endpoint_id.clone(),
            text: text.clone(),
            timestamp_ms,
            attempts: 0,
            swarm_deposited: false,
            last_error: None,
        };

        self.inner.store.save_message(&record)?;
        self.inner.store.save_outbox_item(&outbox_item)?;
        self.emit(MeshEvent::Message(record.clone()));

        self.deliver_text_record(peer_id, &contact, &mut record, &mut outbox_item)
            .await;

        Ok(record)
    }

    /// Retry pending outbox messages (both `Queued` and `SwarmStored` items).
    pub async fn flush_outbox(&self) -> Result<usize> {
        let items = self.inner.store.list_outbox()?;
        let mut delivered_count = 0usize;

        for mut item in items {
            let Ok(peer_id) = EndpointId::from_str(&item.peer_id) else {
                let _ = self.inner.store.delete_outbox_item(&item.msg_id);
                continue;
            };
            let contact = match self.inner.store.get_contact(&item.peer_id)? {
                Some(c) => c,
                None => self.ensure_contact_for_peer(peer_id, None, None, false)?,
            };
            let Some(mut record) = self.inner.store.get_message(&item.peer_id, &item.msg_id)?
            else {
                let _ = self.inner.store.delete_outbox_item(&item.msg_id);
                continue;
            };

            let prev_status = record.status;
            self.deliver_text_record(peer_id, &contact, &mut record, &mut item)
                .await;
            if record.status == MessageStatus::Delivered && prev_status != MessageStatus::Delivered
            {
                delivered_count += 1;
            }
        }
        Ok(delivered_count)
    }

    async fn deliver_text_record(
        &self,
        peer_id: EndpointId,
        contact: &ContactRecord,
        record: &mut MessageRecord,
        outbox_item: &mut OutboxItem,
    ) {
        let routes = self.inner.cascade.select_routes(
            &contact.endpoint_id,
            PayloadKind::Text,
            Some(record.text.len()),
        );
        let display_name = self.display_name();
        let mut swarm_allowed = false;

        for route in routes {
            match route.kind {
                TransportKind::LanDirect | TransportKind::WifiMesh | TransportKind::IrohRelay => {
                    let Some(addr) = self.build_route_addr(peer_id, contact, &route) else {
                        continue;
                    };
                    let started = Instant::now();
                    match self
                        .send_text_over_quic(
                            addr,
                            route.kind,
                            &record.id,
                            &record.text,
                            record.timestamp_ms,
                            &display_name,
                        )
                        .await
                    {
                        Ok(()) => {
                            let rtt = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                            self.inner.cascade.record_success(
                                &contact.endpoint_id,
                                route.kind,
                                Some(rtt),
                            );
                            record.status = MessageStatus::Delivered;
                            record.transport_used = Some(route.kind);
                            let _ = self.inner.store.save_message(record);
                            let _ = self.inner.store.delete_outbox_item(&record.id);
                            let _ = self.ensure_contact_for_peer(
                                peer_id,
                                None,
                                Some(route.kind),
                                false,
                            );
                            self.emit(MeshEvent::Delivery {
                                msg_id: record.id.clone(),
                                peer_id: contact.endpoint_id.clone(),
                                status: MessageStatus::Delivered,
                            });
                            return;
                        }
                        Err(err) => {
                            let err_str = err.to_string();
                            self.inner.cascade.record_failure(
                                &contact.endpoint_id,
                                route.kind,
                                err_str.clone(),
                            );
                            outbox_item.last_error = Some(err_str);
                        }
                    }
                }
                TransportKind::BlindSwarm => {
                    swarm_allowed = true;
                }
                TransportKind::Bluetooth | TransportKind::LoRa => {
                    // Low-bandwidth adapters are handled by external radio bridges when active.
                }
            }
        }

        // Direct/Relay delivery failed -> deposit sealed envelope to Blind Swarm if available.
        outbox_item.attempts = outbox_item.attempts.saturating_add(1);
        if swarm_allowed && !outbox_item.swarm_deposited {
            let mut swarm_targets = self.swarm_nodes();
            for peer_sw in &contact.swarm_nodes {
                if !swarm_targets.contains(peer_sw) {
                    swarm_targets.push(peer_sw.clone());
                }
            }

            if !swarm_targets.is_empty() {
                let body_bytes = serde_json::to_vec(&SwarmTextBody {
                    text: record.text.clone(),
                    display_name,
                })
                .unwrap_or_else(|_| record.text.as_bytes().to_vec());

                let payload = EnvelopePayload {
                    sender_id: self.endpoint_id().to_string(),
                    timestamp_ms: record.timestamp_ms,
                    msg_id: record.id.clone(),
                    kind: "chat/text".to_string(),
                    body: body_bytes,
                };

                if let Ok(env) = seal_envelope(
                    &self.inner.secret_key,
                    peer_id,
                    &payload,
                    SWARM_ENVELOPE_TTL_SECS,
                ) {
                    let mut deposited_any = false;
                    for sw in swarm_targets {
                        if let Ok(sw_addr) = self.resolve_swarm_addr(&sw)
                            && SwarmClient::deposit(&self.inner.endpoint, sw_addr, env.clone())
                                .await
                                .is_ok()
                        {
                            deposited_any = true;
                        }
                    }

                    if deposited_any {
                        outbox_item.swarm_deposited = true;
                        record.status = MessageStatus::SwarmStored;
                        record.transport_used = Some(TransportKind::BlindSwarm);
                        let _ = self.inner.store.save_message(record);
                        let _ = self.inner.store.save_outbox_item(outbox_item);
                        self.emit(MeshEvent::Delivery {
                            msg_id: record.id.clone(),
                            peer_id: contact.endpoint_id.clone(),
                            status: MessageStatus::SwarmStored,
                        });
                        return;
                    }
                }
            }
        }

        let _ = self.inner.store.save_outbox_item(outbox_item);
    }

    async fn send_text_over_quic(
        &self,
        addr: EndpointAddr,
        kind: TransportKind,
        msg_id: &str,
        text: &str,
        timestamp_ms: u64,
        display_name: &str,
    ) -> Result<()> {
        let conn = self.dial_msg(addr, kind).await?;
        let (mut tx, mut rx) = conn
            .open_bi()
            .await
            .map_err(|e| MeshError::Iroh(format!("open_bi failed: {e}")))?;

        write_frame(
            &mut tx,
            &WireFrame::Text {
                msg_id: msg_id.to_string(),
                text: text.to_string(),
                timestamp_ms,
                display_name: display_name.to_string(),
            },
        )
        .await?;
        let _ = tx.finish();

        let resp = read_frame(&mut rx).await?;
        conn.close(0u32.into(), b"done");

        match resp {
            WireFrame::DeliveryAck { msg_id: ack_id } if ack_id == msg_id => Ok(()),
            WireFrame::Error { code, message } => {
                Err(MeshError::Protocol(format!("peer error ({code}): {message}")))
            }
            other => Err(MeshError::Protocol(format!(
                "unexpected reply to Text: {other:?}"
            ))),
        }
    }

    /// Send a read receipt for a message to `peer_id`.
    pub async fn send_read_receipt(&self, peer_id: &str, msg_id: &str) -> Result<()> {
        self.send_control_frame(
            peer_id,
            WireFrame::ReadReceipt {
                msg_id: msg_id.to_string(),
            },
        )
        .await
    }

    /// Send a typing indicator control frame to `peer_id`.
    pub async fn send_typing(&self, peer_id: &str, active: bool) -> Result<()> {
        self.send_control_frame(peer_id, WireFrame::Typing { active })
            .await
    }

    /// Send a voice call signaling frame (`akita-iroh` integration hook) to `peer_id`.
    pub async fn send_voice_signal(
        &self,
        peer_id: &str,
        call_id: String,
        kind: String,
        payload: String,
    ) -> Result<()> {
        self.send_control_frame(
            peer_id,
            WireFrame::VoiceSignal {
                call_id,
                kind,
                payload,
            },
        )
        .await
    }

    async fn send_control_frame(&self, peer_uri_or_id: &str, frame: WireFrame) -> Result<()> {
        let contact = self.resolve_or_add_peer(peer_uri_or_id)?;
        let peer_id = EndpointId::from_str(&contact.endpoint_id)
            .map_err(|e| MeshError::InvalidInput(format!("invalid peer_id: {e}")))?;
        let (conn, _kind) = self
            .connect_best_route(peer_id, &contact, PayloadKind::Control)
            .await?;
        let (mut tx, _rx) = conn
            .open_bi()
            .await
            .map_err(|e| MeshError::Iroh(format!("open_bi failed: {e}")))?;
        write_frame(&mut tx, &frame).await?;
        finish_send(&mut tx).await;
        conn.close(0u32.into(), b"done");
        Ok(())
    }

    // =========================================================================
    // Resumable BLAKE3 File Transfers
    // =========================================================================

    pub fn list_transfers(&self) -> Result<Vec<TransferRecord>> {
        self.inner.store.list_transfers()
    }

    pub fn get_transfer(&self, transfer_id: &str) -> Result<Option<TransferRecord>> {
        self.inner.store.get_transfer(transfer_id)
    }

    /// Send a file with BLAKE3 per-chunk & full-file verification and automatic resume support.
    pub async fn send_file(
        &self,
        peer_uri_or_id: &str,
        path: impl AsRef<Path>,
    ) -> Result<TransferRecord> {
        let transfer_id = random_hex(16)?;
        self.send_file_with_transfer_id(peer_uri_or_id, path, transfer_id)
            .await
    }

    /// Send (or resume) a file transfer using an explicit `transfer_id`.
    ///
    /// The receiver inspects its encrypted vault for already-verified chunks under `transfer_id`
    /// and replies with `FileResume { next_chunk }`, resuming cleanly without re-sending chunks.
    pub async fn send_file_with_transfer_id(
        &self,
        peer_uri_or_id: &str,
        path: impl AsRef<Path>,
        transfer_id: String,
    ) -> Result<TransferRecord> {
        let path = path.as_ref();
        let contact = self.resolve_or_add_peer(peer_uri_or_id)?;
        let peer_id = EndpointId::from_str(&contact.endpoint_id)
            .map_err(|e| MeshError::InvalidInput(format!("invalid peer_id: {e}")))?;

        let (blake3_root, size_bytes, total_chunks) = compute_file_blake3(path, CHUNK_SIZE)?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_string();
        let mime_type = guess_mime_type(&file_name);
        let msg_id = random_hex(16)?;
        let now = now_millis();

        let mut transfer = TransferRecord {
            transfer_id: transfer_id.clone(),
            peer_id: contact.endpoint_id.clone(),
            direction: MessageDirection::Outgoing,
            file_name: file_name.clone(),
            size_bytes,
            blake3_root: blake3_root.clone(),
            chunk_size: CHUNK_SIZE as u32,
            total_chunks,
            completed_chunks: 0,
            state: TransferState::Offering,
            local_path: Some(path.display().to_string()),
            error: None,
            updated_at_ms: now,
        };
        let mut msg = MessageRecord {
            id: msg_id.clone(),
            peer_id: contact.endpoint_id.clone(),
            direction: MessageDirection::Outgoing,
            kind: MessageKind::File,
            text: file_name.clone(),
            file: Some(FileMeta {
                transfer_id: transfer_id.clone(),
                file_name: file_name.clone(),
                size_bytes,
                blake3_root: blake3_root.clone(),
                chunk_size: CHUNK_SIZE as u32,
                total_chunks,
                mime_type: mime_type.clone(),
                local_path: Some(path.display().to_string()),
            }),
            status: MessageStatus::Queued,
            transport_used: None,
            timestamp_ms: now,
        };

        self.inner.store.save_transfer(&transfer)?;
        self.inner.store.save_message(&msg)?;
        self.emit(MeshEvent::Transfer(transfer.clone()));
        self.emit(MeshEvent::Message(msg.clone()));

        let res: Result<TransportKind> = async {
            let (conn, used_kind) = self
                .connect_best_route(peer_id, &contact, PayloadKind::FileTransfer)
                .await?;
            let (mut tx, mut rx) = conn
                .open_bi()
                .await
                .map_err(|e| MeshError::Iroh(format!("open_bi failed: {e}")))?;

            write_frame(
                &mut tx,
                &WireFrame::FileOffer {
                    msg_id: msg_id.clone(),
                    transfer_id: transfer_id.clone(),
                    file_name: file_name.clone(),
                    size_bytes,
                    blake3_root: blake3_root.clone(),
                    chunk_size: CHUNK_SIZE as u32,
                    total_chunks,
                    mime_type,
                },
            )
            .await?;

            let next_chunk = match read_frame(&mut rx).await? {
                WireFrame::FileResume {
                    transfer_id: tid,
                    next_chunk,
                } if tid == transfer_id => next_chunk.min(total_chunks),
                WireFrame::Error { code, message } => {
                    return Err(MeshError::Protocol(format!(
                        "peer rejected FileOffer ({code}): {message}"
                    )));
                }
                other => {
                    return Err(MeshError::Protocol(format!(
                        "expected FileResume, got {other:?}"
                    )));
                }
            };

            transfer.state = TransferState::Transferring;
            transfer.completed_chunks = next_chunk;
            transfer.updated_at_ms = now_millis();
            self.inner.store.save_transfer(&transfer)?;
            self.emit(MeshEvent::Transfer(transfer.clone()));

            if next_chunk < total_chunks {
                let mut file = File::open(path)?;
                let start_offset = u64::from(next_chunk) * (CHUNK_SIZE as u64);
                file.seek(SeekFrom::Start(start_offset))?;

                let mut buf = vec![0u8; CHUNK_SIZE];
                for chunk_index in next_chunk..total_chunks {
                    let expected_len = expected_chunk_len(size_bytes, CHUNK_SIZE, chunk_index);
                    file.read_exact(&mut buf[..expected_len])?;
                    let chunk_slice = &buf[..expected_len];
                    let chunk_blake3 = blake3::hash(chunk_slice).to_hex().to_string();

                    write_frame(
                        &mut tx,
                        &WireFrame::FileChunk {
                            transfer_id: transfer_id.clone(),
                            chunk_index,
                            chunk_blake3,
                            data: chunk_slice.to_vec(),
                        },
                    )
                    .await?;

                    match read_frame(&mut rx).await? {
                        WireFrame::FileAck {
                            transfer_id: ack_tid,
                            chunk_index: ack_idx,
                        } if ack_tid == transfer_id && ack_idx == chunk_index => {
                            transfer.completed_chunks = chunk_index + 1;
                            transfer.updated_at_ms = now_millis();
                            self.inner.store.save_transfer(&transfer)?;
                            self.emit(MeshEvent::Transfer(transfer.clone()));
                        }
                        WireFrame::Error { code, message } => {
                            return Err(MeshError::Protocol(format!(
                                "peer aborted transfer ({code}): {message}"
                            )));
                        }
                        other => {
                            return Err(MeshError::Protocol(format!(
                                "expected FileAck for chunk {chunk_index}, got {other:?}"
                            )));
                        }
                    }
                }
            }

            let _ = tx.finish();

            match read_frame(&mut rx).await? {
                WireFrame::FileComplete {
                    transfer_id: done_tid,
                    blake3_root: done_root,
                } if done_tid == transfer_id && done_root == blake3_root => {
                    conn.close(0u32.into(), b"done");
                    Ok(used_kind)
                }
                WireFrame::Error { code, message } => Err(MeshError::VerificationFailed(format!(
                    "peer verification error ({code}): {message}"
                ))),
                other => Err(MeshError::Protocol(format!(
                    "expected FileComplete, got {other:?}"
                ))),
            }
        }
        .await;

        match res {
            Ok(used_kind) => {
                transfer.state = TransferState::Completed;
                transfer.completed_chunks = total_chunks;
                transfer.updated_at_ms = now_millis();
                self.inner.store.save_transfer(&transfer)?;

                msg.status = MessageStatus::Delivered;
                msg.transport_used = Some(used_kind);
                self.inner.store.save_message(&msg)?;

                let _ = self.ensure_contact_for_peer(peer_id, None, Some(used_kind), false);
                self.emit(MeshEvent::Transfer(transfer.clone()));
                self.emit(MeshEvent::Delivery {
                    msg_id,
                    peer_id: contact.endpoint_id,
                    status: MessageStatus::Delivered,
                });
                Ok(transfer)
            }
            Err(err) => {
                transfer.state = TransferState::Failed;
                transfer.error = Some(err.to_string());
                transfer.updated_at_ms = now_millis();
                let _ = self.inner.store.save_transfer(&transfer);

                msg.status = MessageStatus::Failed;
                let _ = self.inner.store.save_message(&msg);

                self.emit(MeshEvent::Transfer(transfer.clone()));
                self.emit(MeshEvent::Delivery {
                    msg_id,
                    peer_id: contact.endpoint_id,
                    status: MessageStatus::Failed,
                });
                Err(err)
            }
        }
    }

    // =========================================================================
    // Pure-Iroh File Drop Tickets (omesh://file/<base64url>)
    // =========================================================================

    /// Register a local file for pure-Iroh P2P retrieval via an `omesh://file/<base64url>` ticket.
    pub fn create_file_drop(&self, path: impl AsRef<Path>) -> Result<DropTicket> {
        let path = path.as_ref();
        let canonical = fs::canonicalize(path)?;
        let (blake3_root, size_bytes, total_chunks) = compute_file_blake3(&canonical, CHUNK_SIZE)?;
        let file_name = canonical
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("drop.bin")
            .to_string();

        let ticket_id = random_hex(16)?;
        let token = random_hex(32)?;
        let card = self.share_card();

        let wire_ticket = FileTicket {
            version: FileTicket::CURRENT_VERSION,
            token: token.clone(),
            file_name: file_name.clone(),
            size_bytes,
            blake3_root: blake3_root.clone(),
            chunk_size: CHUNK_SIZE as u32,
            total_chunks,
            endpoint_id: card.endpoint_id.clone(),
            direct_addrs: card.direct_addrs.clone(),
            relay_url: card.relay_url.clone(),
        };
        let uri = wire_ticket.encode_uri();

        let drop_ticket = DropTicket {
            ticket_id,
            token,
            file_name,
            size_bytes,
            blake3_root,
            chunk_size: CHUNK_SIZE as u32,
            total_chunks,
            endpoint_id: card.endpoint_id,
            direct_addrs: card.direct_addrs,
            relay_url: card.relay_url,
            uri,
            local_path: canonical.display().to_string(),
            created_at_ms: now_millis(),
        };

        self.inner.store.save_drop_ticket(&drop_ticket)?;
        Ok(drop_ticket)
    }

    pub fn list_file_drops(&self) -> Result<Vec<DropTicket>> {
        self.inner.store.list_drop_tickets()
    }

    pub fn revoke_file_drop(&self, ticket_id: &str) -> Result<bool> {
        self.inner.store.delete_drop_ticket(ticket_id)
    }

    /// Pull a BLAKE3-verified file directly from a remote peer using an `omesh://file/...` ticket.
    /// Supports automatic resume from encrypted staged vault chunks if previously interrupted.
    pub async fn grab_file_drop(
        &self,
        ticket_uri: &str,
        dest_dir: Option<PathBuf>,
    ) -> Result<TransferRecord> {
        let ticket = FileTicket::decode_uri(ticket_uri)?;
        let peer_id = ticket.parsed_endpoint_id()?;
        let out_dir = dest_dir.unwrap_or_else(|| self.inner.config.downloads_dir.clone());
        fs::create_dir_all(&out_dir)?;

        let transfer_id = format!("drop-{}", &ticket.blake3_root[..24]);
        let start_chunk = self
            .inner
            .store
            .contiguous_chunk_prefix(&transfer_id, ticket.total_chunks)?;

        let mut transfer = TransferRecord {
            transfer_id: transfer_id.clone(),
            peer_id: ticket.endpoint_id.clone(),
            direction: MessageDirection::Incoming,
            file_name: sanitize_filename(&ticket.file_name),
            size_bytes: ticket.size_bytes,
            blake3_root: ticket.blake3_root.clone(),
            chunk_size: ticket.chunk_size,
            total_chunks: ticket.total_chunks,
            completed_chunks: start_chunk,
            state: TransferState::Transferring,
            local_path: None,
            error: None,
            updated_at_ms: now_millis(),
        };
        self.inner.store.save_transfer(&transfer)?;
        self.emit(MeshEvent::Transfer(transfer.clone()));

        let policy = self.inner.cascade.privacy_policy();
        let mut addr = EndpointAddr::new(peer_id);
        let mut used_kind = TransportKind::IrohRelay;
        if policy != PrivacyPolicy::RelayOnly {
            for raw in &ticket.direct_addrs {
                if let Ok(sock) = raw.parse::<SocketAddr>() {
                    addr = addr.with_ip_addr(sock);
                    used_kind = TransportKind::LanDirect;
                }
            }
        }
        if self.inner.config.enable_relay
            && let Some(ref relay) = ticket.relay_url
            && let Ok(url) = relay.parse::<RelayUrl>()
        {
            addr = addr.with_relay_url(url);
        }

        let res: Result<PathBuf> = async {
            let conn = self.dial_msg(addr, used_kind).await?;
            let (mut tx, mut rx) = conn
                .open_bi()
                .await
                .map_err(|e| MeshError::Iroh(format!("open_bi failed: {e}")))?;

            write_frame(
                &mut tx,
                &WireFrame::TicketRequest {
                    token: ticket.token.clone(),
                    blake3_root: ticket.blake3_root.clone(),
                    start_chunk,
                },
            )
            .await?;

            let meta = match read_frame(&mut rx).await? {
                WireFrame::TicketMeta {
                    file_name,
                    size_bytes,
                    blake3_root,
                    chunk_size,
                    total_chunks,
                } => {
                    if blake3_root != ticket.blake3_root || size_bytes != ticket.size_bytes {
                        return Err(MeshError::VerificationFailed(
                            "remote TicketMeta disagrees with signed file ticket".into(),
                        ));
                    }
                    (file_name, size_bytes, blake3_root, chunk_size, total_chunks)
                }
                WireFrame::Error { code, message } => {
                    return Err(MeshError::Protocol(format!(
                        "remote rejected TicketRequest ({code}): {message}"
                    )));
                }
                other => {
                    return Err(MeshError::Protocol(format!(
                        "expected TicketMeta, got {other:?}"
                    )));
                }
            };

            let (file_name, _size_bytes, blake3_root, _chunk_size, total_chunks) = meta;

            for expected_idx in start_chunk..total_chunks {
                match read_frame(&mut rx).await? {
                    WireFrame::FileChunk {
                        transfer_id: chunk_tid,
                        chunk_index,
                        chunk_blake3,
                        data,
                    } => {
                        if chunk_index != expected_idx {
                            return Err(MeshError::Protocol(format!(
                                "out-of-order chunk {chunk_index}, expected {expected_idx}"
                            )));
                        }
                        let actual_hash = blake3::hash(&data).to_hex().to_string();
                        if actual_hash != chunk_blake3 {
                            return Err(MeshError::VerificationFailed(format!(
                                "chunk {chunk_index} BLAKE3 mismatch"
                            )));
                        }
                        self.inner
                            .store
                            .put_transfer_chunk(&transfer_id, chunk_index, &data)?;

                        write_frame(
                            &mut tx,
                            &WireFrame::FileAck {
                                transfer_id: chunk_tid,
                                chunk_index,
                            },
                        )
                        .await?;

                        transfer.completed_chunks = chunk_index + 1;
                        transfer.updated_at_ms = now_millis();
                        self.inner.store.save_transfer(&transfer)?;
                        self.emit(MeshEvent::Transfer(transfer.clone()));
                    }
                    WireFrame::Error { code, message } => {
                        return Err(MeshError::Protocol(format!(
                            "remote error during drop ({code}): {message}"
                        )));
                    }
                    other => {
                        return Err(MeshError::Protocol(format!(
                            "expected FileChunk {expected_idx}, got {other:?}"
                        )));
                    }
                }
            }

            let _ = tx.finish();

            match read_frame(&mut rx).await? {
                WireFrame::FileComplete {
                    blake3_root: done_root,
                    ..
                } if done_root == blake3_root => {}
                WireFrame::Error { code, message } => {
                    return Err(MeshError::Protocol(format!(
                        "remote drop failed ({code}): {message}"
                    )));
                }
                other => {
                    return Err(MeshError::Protocol(format!(
                        "expected FileComplete, got {other:?}"
                    )));
                }
            }
            conn.close(0u32.into(), b"done");

            let out_path = self.finalize_verified_file(
                &transfer_id,
                &file_name,
                total_chunks,
                &blake3_root,
                &out_dir,
            )?;
            Ok(out_path)
        }
        .await;

        match res {
            Ok(out_path) => {
                transfer.state = TransferState::Completed;
                transfer.completed_chunks = ticket.total_chunks;
                transfer.local_path = Some(out_path.display().to_string());
                transfer.updated_at_ms = now_millis();
                self.inner.store.save_transfer(&transfer)?;
                self.emit(MeshEvent::Transfer(transfer.clone()));
                Ok(transfer)
            }
            Err(err) => {
                transfer.state = TransferState::Failed;
                transfer.error = Some(err.to_string());
                transfer.updated_at_ms = now_millis();
                let _ = self.inner.store.save_transfer(&transfer);
                self.emit(MeshEvent::Transfer(transfer.clone()));
                Err(err)
            }
        }
    }

    // =========================================================================
    // Incoming Connection & Stream Handlers
    // =========================================================================

    async fn handle_incoming_connection(&self, conn: Connection) {
        let alpn = conn.alpn();
        if alpn == SWARM_ALPN {
            if let Some(ref srv) = self.inner.swarm_server {
                let _ = srv.handle_connection(conn).await;
            }
            return;
        }
        if alpn != MSG_ALPN {
            return;
        }

        let remote_id = conn.remote_id();
        loop {
            let (mut tx, mut rx) = match conn.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let node = self.clone();
            tokio::spawn(async move {
                if let Err(err) = node.handle_msg_stream(remote_id, &mut tx, &mut rx).await {
                    let _ = write_frame(
                        &mut tx,
                        &WireFrame::Error {
                            code: "stream_error".to_string(),
                            message: err.to_string(),
                        },
                    )
                    .await;
                    finish_send(&mut tx).await;
                }
            });
        }
    }

    async fn handle_msg_stream(
        &self,
        remote_id: EndpointId,
        tx: &mut iroh::endpoint::SendStream,
        rx: &mut iroh::endpoint::RecvStream,
    ) -> Result<()> {
        let first = read_frame(rx).await?;
        let remote_str = remote_id.to_string();

        match first {
            WireFrame::Text {
                msg_id,
                text,
                timestamp_ms,
                display_name,
            } => {
                let is_new = self
                    .inner
                    .store
                    .get_message(&remote_str, &msg_id)?
                    .is_none();

                if is_new {
                    let name_hint = (!display_name.is_empty()).then_some(display_name.as_str());
                    self.ensure_contact_for_peer(
                        remote_id,
                        name_hint,
                        Some(TransportKind::LanDirect),
                        true,
                    )?;
                    let record = MessageRecord {
                        id: msg_id.clone(),
                        peer_id: remote_str,
                        direction: MessageDirection::Incoming,
                        kind: MessageKind::Text,
                        text,
                        file: None,
                        status: MessageStatus::Delivered,
                        transport_used: Some(TransportKind::LanDirect),
                        timestamp_ms,
                    };
                    self.inner.store.save_message(&record)?;
                    self.emit(MeshEvent::Message(record));
                }

                write_frame(tx, &WireFrame::DeliveryAck { msg_id }).await?;
                finish_send(tx).await;
            }
            WireFrame::ReadReceipt { msg_id } => {
                if self
                    .inner
                    .store
                    .update_message_status(&remote_str, &msg_id, MessageStatus::Read)?
                    .is_some()
                {
                    self.emit(MeshEvent::Delivery {
                        msg_id,
                        peer_id: remote_str,
                        status: MessageStatus::Read,
                    });
                }
                finish_send(tx).await;
            }
            WireFrame::Typing { active: _ } => {
                let _ = self.ensure_contact_for_peer(remote_id, None, None, false);
                finish_send(tx).await;
            }
            WireFrame::VoiceSignal { .. } => {
                let _ = self.ensure_contact_for_peer(remote_id, None, None, false);
                finish_send(tx).await;
            }
            WireFrame::FileOffer {
                msg_id,
                transfer_id,
                file_name,
                size_bytes,
                blake3_root,
                chunk_size,
                total_chunks,
                mime_type,
            } => {
                self.handle_incoming_file_offer(
                    remote_id,
                    tx,
                    rx,
                    msg_id,
                    transfer_id,
                    file_name,
                    size_bytes,
                    blake3_root,
                    chunk_size,
                    total_chunks,
                    mime_type,
                )
                .await?;
            }
            WireFrame::TicketRequest {
                token,
                blake3_root,
                start_chunk,
            } => {
                self.handle_incoming_ticket_request(tx, rx, token, blake3_root, start_chunk)
                    .await?;
            }
            other => {
                write_frame(
                    tx,
                    &WireFrame::Error {
                        code: "unexpected_frame".to_string(),
                        message: format!("unexpected initial frame: {other:?}"),
                    },
                )
                .await?;
                finish_send(tx).await;
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_incoming_file_offer(
        &self,
        remote_id: EndpointId,
        tx: &mut iroh::endpoint::SendStream,
        rx: &mut iroh::endpoint::RecvStream,
        msg_id: String,
        transfer_id: String,
        file_name: String,
        size_bytes: u64,
        blake3_root: String,
        chunk_size: u32,
        total_chunks: u32,
        mime_type: String,
    ) -> Result<()> {
        let remote_str = remote_id.to_string();
        let safe_name = sanitize_filename(&file_name);
        let now = now_millis();

        self.ensure_contact_for_peer(remote_id, None, Some(TransportKind::LanDirect), true)?;

        let next_chunk = self
            .inner
            .store
            .contiguous_chunk_prefix(&transfer_id, total_chunks)?;

        let mut transfer = TransferRecord {
            transfer_id: transfer_id.clone(),
            peer_id: remote_str.clone(),
            direction: MessageDirection::Incoming,
            file_name: safe_name.clone(),
            size_bytes,
            blake3_root: blake3_root.clone(),
            chunk_size,
            total_chunks,
            completed_chunks: next_chunk,
            state: TransferState::Transferring,
            local_path: None,
            error: None,
            updated_at_ms: now,
        };
        let mut msg = MessageRecord {
            id: msg_id.clone(),
            peer_id: remote_str,
            direction: MessageDirection::Incoming,
            kind: MessageKind::File,
            text: safe_name.clone(),
            file: Some(FileMeta {
                transfer_id: transfer_id.clone(),
                file_name: safe_name.clone(),
                size_bytes,
                blake3_root: blake3_root.clone(),
                chunk_size,
                total_chunks,
                mime_type,
                local_path: None,
            }),
            status: MessageStatus::Queued,
            transport_used: Some(TransportKind::LanDirect),
            timestamp_ms: now,
        };

        self.inner.store.save_transfer(&transfer)?;
        self.inner.store.save_message(&msg)?;
        self.emit(MeshEvent::Transfer(transfer.clone()));

        write_frame(
            tx,
            &WireFrame::FileResume {
                transfer_id: transfer_id.clone(),
                next_chunk,
            },
        )
        .await?;

        for expected_idx in next_chunk..total_chunks {
            match read_frame(rx).await? {
                WireFrame::FileChunk {
                    transfer_id: tid,
                    chunk_index,
                    chunk_blake3,
                    data,
                } => {
                    if tid != transfer_id || chunk_index != expected_idx {
                        transfer.state = TransferState::Failed;
                        transfer.error = Some("unexpected transfer_id or chunk index".into());
                        let _ = self.inner.store.save_transfer(&transfer);
                        self.emit(MeshEvent::Transfer(transfer));
                        return Err(MeshError::Protocol(format!(
                            "expected chunk {expected_idx} for {transfer_id}, got {chunk_index} for {tid}"
                        )));
                    }
                    let actual_hash = blake3::hash(&data).to_hex().to_string();
                    if actual_hash != chunk_blake3 {
                        transfer.state = TransferState::Failed;
                        transfer.error = Some(format!("chunk {chunk_index} BLAKE3 mismatch"));
                        let _ = self.inner.store.save_transfer(&transfer);
                        self.emit(MeshEvent::Transfer(transfer));
                        return Err(MeshError::VerificationFailed(format!(
                            "chunk {chunk_index} BLAKE3 mismatch"
                        )));
                    }
                    self.inner
                        .store
                        .put_transfer_chunk(&transfer_id, chunk_index, &data)?;

                    transfer.completed_chunks = chunk_index + 1;
                    transfer.updated_at_ms = now_millis();
                    self.inner.store.save_transfer(&transfer)?;
                    self.emit(MeshEvent::Transfer(transfer.clone()));

                    write_frame(
                        tx,
                        &WireFrame::FileAck {
                            transfer_id: transfer_id.clone(),
                            chunk_index,
                        },
                    )
                    .await?;
                }
                other => {
                    transfer.state = TransferState::Failed;
                    transfer.error = Some(format!("unexpected frame {other:?}"));
                    let _ = self.inner.store.save_transfer(&transfer);
                    self.emit(MeshEvent::Transfer(transfer));
                    return Err(MeshError::Protocol(format!(
                        "expected FileChunk {expected_idx}, got {other:?}"
                    )));
                }
            }
        }

        let out_path = match self.finalize_verified_file(
            &transfer_id,
            &safe_name,
            total_chunks,
            &blake3_root,
            &self.inner.config.downloads_dir,
        ) {
            Ok(p) => p,
            Err(err) => {
                let _ = self.inner.store.delete_transfer_chunks(&transfer_id);
                transfer.state = TransferState::Failed;
                transfer.error = Some(err.to_string());
                transfer.updated_at_ms = now_millis();
                let _ = self.inner.store.save_transfer(&transfer);
                self.emit(MeshEvent::Transfer(transfer));
                return Err(err);
            }
        };

        let out_str = out_path.display().to_string();
        transfer.state = TransferState::Completed;
        transfer.completed_chunks = total_chunks;
        transfer.local_path = Some(out_str.clone());
        transfer.updated_at_ms = now_millis();
        self.inner.store.save_transfer(&transfer)?;

        if let Some(ref mut meta) = msg.file {
            meta.local_path = Some(out_str);
        }
        msg.status = MessageStatus::Delivered;
        self.inner.store.save_message(&msg)?;

        self.emit(MeshEvent::Transfer(transfer));
        self.emit(MeshEvent::Message(msg));

        write_frame(
            tx,
            &WireFrame::FileComplete {
                transfer_id,
                blake3_root,
            },
        )
        .await?;
        finish_send(tx).await;
        Ok(())
    }

    async fn handle_incoming_ticket_request(
        &self,
        tx: &mut iroh::endpoint::SendStream,
        rx: &mut iroh::endpoint::RecvStream,
        token: String,
        blake3_root: String,
        start_chunk: u32,
    ) -> Result<()> {
        let Some(ticket) = self
            .inner
            .store
            .find_drop_ticket_by_token(&token, &blake3_root)?
        else {
            write_frame(
                tx,
                &WireFrame::Error {
                    code: "not_found".to_string(),
                    message: "invalid or revoked file drop ticket".to_string(),
                },
            )
            .await?;
            finish_send(tx).await;
            return Ok(());
        };

        let path = PathBuf::from(&ticket.local_path);
        if !path.is_file() {
            write_frame(
                tx,
                &WireFrame::Error {
                    code: "file_missing".to_string(),
                    message: "dropped file is no longer available on sender".to_string(),
                },
            )
            .await?;
            finish_send(tx).await;
            return Ok(());
        }

        write_frame(
            tx,
            &WireFrame::TicketMeta {
                file_name: ticket.file_name.clone(),
                size_bytes: ticket.size_bytes,
                blake3_root: ticket.blake3_root.clone(),
                chunk_size: ticket.chunk_size,
                total_chunks: ticket.total_chunks,
            },
        )
        .await?;

        let chunk_size = ticket.chunk_size as usize;
        let resume_from = start_chunk.min(ticket.total_chunks);
        if resume_from < ticket.total_chunks {
            let mut file = File::open(&path)?;
            file.seek(SeekFrom::Start(u64::from(resume_from) * (chunk_size as u64)))?;

            let mut buf = vec![0u8; chunk_size];
            for chunk_index in resume_from..ticket.total_chunks {
                let expected_len = expected_chunk_len(ticket.size_bytes, chunk_size, chunk_index);
                file.read_exact(&mut buf[..expected_len])?;
                let slice = &buf[..expected_len];
                let chunk_blake3 = blake3::hash(slice).to_hex().to_string();

                write_frame(
                    tx,
                    &WireFrame::FileChunk {
                        transfer_id: ticket.ticket_id.clone(),
                        chunk_index,
                        chunk_blake3,
                        data: slice.to_vec(),
                    },
                )
                .await?;

                match read_frame(rx).await? {
                    WireFrame::FileAck {
                        chunk_index: ack_idx,
                        ..
                    } if ack_idx == chunk_index => {}
                    other => {
                        return Err(MeshError::Protocol(format!(
                            "expected FileAck for chunk {chunk_index}, got {other:?}"
                        )));
                    }
                }
            }
        }

        write_frame(
            tx,
            &WireFrame::FileComplete {
                transfer_id: ticket.ticket_id,
                blake3_root: ticket.blake3_root,
            },
        )
        .await?;
        finish_send(tx).await;
        Ok(())
    }

    fn finalize_verified_file(
        &self,
        transfer_id: &str,
        raw_file_name: &str,
        total_chunks: u32,
        expected_blake3_root: &str,
        dest_dir: &Path,
    ) -> Result<PathBuf> {
        fs::create_dir_all(dest_dir)?;
        let safe_name = sanitize_filename(raw_file_name);
        let final_path = non_colliding_path(dest_dir, &safe_name);
        let tmp_name = format!(".{}.part.{}", safe_name, random_hex(6)?);
        let tmp_path = dest_dir.join(tmp_name);

        let mut out_file = File::create(&tmp_path)?;
        let mut hasher = blake3::Hasher::new();

        for idx in 0..total_chunks {
            let Some(chunk) = self.inner.store.get_transfer_chunk(transfer_id, idx)? else {
                let _ = fs::remove_file(&tmp_path);
                return Err(MeshError::VerificationFailed(format!(
                    "missing chunk {idx} during file finalization"
                )));
            };
            hasher.update(&chunk);
            out_file.write_all(&chunk)?;
        }
        out_file.sync_all()?;
        drop(out_file);

        let actual_root = hasher.finalize().to_hex().to_string();
        if actual_root != expected_blake3_root {
            let _ = fs::remove_file(&tmp_path);
            return Err(MeshError::VerificationFailed(format!(
                "full-file BLAKE3 root mismatch: expected {expected_blake3_root}, got {actual_root}"
            )));
        }

        fs::rename(&tmp_path, &final_path)?;
        let _ = self.inner.store.delete_transfer_chunks(transfer_id);
        Ok(final_path)
    }

    // =========================================================================
    // Transport Dialing & Address Resolution Helpers
    // =========================================================================

    fn resolve_or_add_peer(&self, peer_uri_or_id: &str) -> Result<ContactRecord> {
        let card = ShareCard::decode_uri(peer_uri_or_id)?;
        if let Some(existing) = self.inner.store.get_contact(&card.endpoint_id)? {
            if !card.direct_addrs.is_empty() || card.relay_url.is_some() {
                return self.add_contact(peer_uri_or_id, None);
            }
            return Ok(existing);
        }
        self.add_contact(peer_uri_or_id, None)
    }

    fn resolve_swarm_addr(&self, uri_or_id: &str) -> Result<EndpointAddr> {
        let card = ShareCard::decode_uri(uri_or_id)?;
        let peer_id = card.parsed_endpoint_id()?;
        let allow_direct = self.inner.cascade.privacy_policy() != PrivacyPolicy::RelayOnly;
        let mut addr = card.to_endpoint_addr(allow_direct)?;

        if let Some(reach) = self.inner.cascade.peer_reachability(&card.endpoint_id) {
            if allow_direct {
                for sock in reach.direct_addrs {
                    addr = addr.with_ip_addr(sock);
                }
            }
            if self.inner.config.enable_relay {
                for relay in reach.relay_urls {
                    if let Ok(url) = relay.parse::<RelayUrl>() {
                        addr = addr.with_relay_url(url);
                    }
                }
            }
        }

        if let Some(contact) = self.inner.store.get_contact(&card.endpoint_id)? {
            if allow_direct {
                for raw in contact.direct_addrs {
                    if let Ok(sock) = raw.parse::<SocketAddr>() {
                        addr = addr.with_ip_addr(sock);
                    }
                }
            }
            if self.inner.config.enable_relay
                && let Some(relay) = contact.relay_url
                && let Ok(url) = relay.parse::<RelayUrl>()
            {
                addr = addr.with_relay_url(url);
            }
        }

        let _ = peer_id;
        Ok(addr)
    }

    fn build_route_addr(
        &self,
        peer_id: EndpointId,
        contact: &ContactRecord,
        route: &ResolvedRoute,
    ) -> Option<EndpointAddr> {
        match route.kind {
            TransportKind::LanDirect | TransportKind::WifiMesh => {
                let mut addrs = route.direct_addrs.clone();
                for raw in &contact.direct_addrs {
                    if let Ok(sock) = raw.parse::<SocketAddr>()
                        && !addrs.contains(&sock)
                    {
                        addrs.push(sock);
                    }
                }
                if addrs.is_empty() {
                    return None;
                }
                let mut addr = EndpointAddr::new(peer_id);
                for sock in addrs {
                    addr = addr.with_ip_addr(sock);
                }
                Some(addr)
            }
            TransportKind::IrohRelay => {
                if !self.inner.config.enable_relay {
                    return None;
                }
                let mut addr = EndpointAddr::new(peer_id);
                for relay in &route.relay_urls {
                    if let Ok(url) = relay.parse::<RelayUrl>() {
                        addr = addr.with_relay_url(url);
                    }
                }
                if let Some(ref relay) = contact.relay_url
                    && let Ok(url) = relay.parse::<RelayUrl>()
                {
                    addr = addr.with_relay_url(url);
                }
                Some(addr)
            }
            _ => None,
        }
    }

    async fn connect_best_route(
        &self,
        peer_id: EndpointId,
        contact: &ContactRecord,
        payload: PayloadKind,
    ) -> Result<(Connection, TransportKind)> {
        let routes = self
            .inner
            .cascade
            .select_routes(&contact.endpoint_id, payload, None);
        let mut last_err: Option<MeshError> = None;

        for route in routes {
            if !matches!(
                route.kind,
                TransportKind::LanDirect | TransportKind::WifiMesh | TransportKind::IrohRelay
            ) {
                continue;
            }
            let Some(addr) = self.build_route_addr(peer_id, contact, &route) else {
                continue;
            };
            let started = Instant::now();
            match self.dial_msg(addr, route.kind).await {
                Ok(conn) => {
                    let rtt = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                    self.inner
                        .cascade
                        .record_success(&contact.endpoint_id, route.kind, Some(rtt));
                    return Ok((conn, route.kind));
                }
                Err(err) => {
                    self.inner.cascade.record_failure(
                        &contact.endpoint_id,
                        route.kind,
                        err.to_string(),
                    );
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            MeshError::PeerUnreachable(format!(
                "no reachable transport route for peer {}",
                contact.endpoint_id
            ))
        }))
    }

    async fn dial_msg(&self, addr: EndpointAddr, kind: TransportKind) -> Result<Connection> {
        let dur = match kind {
            TransportKind::IrohRelay => RELAY_CONNECT_TIMEOUT,
            _ => DIRECT_CONNECT_TIMEOUT,
        };
        let conn = timeout(dur, self.inner.endpoint.connect(addr, MSG_ALPN))
            .await
            .map_err(|_| MeshError::Timeout(format!("connect over {kind} timed out")))?
            .map_err(|e| MeshError::Iroh(format!("connect over {kind} failed: {e}")))?;
        Ok(conn)
    }

    /// Gracefully shut down background loops, LAN discovery, IPC socket, and Iroh endpoint.
    pub async fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        if let Ok(mut guard) = self.inner.lan_discovery.lock()
            && let Some(disc) = guard.take()
        {
            disc.shutdown();
        }
        let handles: Vec<JoinHandle<()>> = self
            .inner
            .tasks
            .lock()
            .map(|mut g| g.drain(..).collect())
            .unwrap_or_default();
        for h in handles {
            h.abort();
        }
        if let Some(ref sock) = self.inner.config.unix_socket {
            let _ = fs::remove_file(sock);
        }
        let _ = timeout(Duration::from_secs(2), self.inner.endpoint.close()).await;
    }
}

async fn bind_iroh_endpoint(secret_key: &SecretKey, config: &MeshConfig) -> Result<Endpoint> {
    let mut alpns = vec![MSG_ALPN.to_vec()];
    if config.enable_swarm_server {
        alpns.push(SWARM_ALPN.to_vec());
    }

    let idle_timeout = Duration::from_secs(30)
        .try_into()
        .map_err(|e| MeshError::Iroh(format!("invalid idle timeout: {e}")))?;
    let transport_cfg = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(16))
        .stream_receive_window(VarInt::from_u32(4_194_304))
        .keep_alive_interval(Duration::from_secs(5))
        .max_idle_timeout(Some(idle_timeout))
        .build();

    if config.enable_relay {
        let mut builder = Endpoint::builder(presets::N0)
            .secret_key(secret_key.clone())
            .alpns(alpns)
            .transport_config(transport_cfg)
            .relay_mode(RelayMode::Default);
        if let Some(addr) = config.bind_addr {
            builder = builder
                .bind_addr(addr)
                .map_err(|e| MeshError::Iroh(format!("bind_addr failed: {e}")))?;
        }
        builder
            .bind()
            .await
            .map_err(|e| MeshError::Iroh(format!("failed to bind relay endpoint: {e}")))
    } else {
        let bind_addr = config
            .bind_addr
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
        Endpoint::builder(presets::Minimal)
            .secret_key(secret_key.clone())
            .alpns(alpns)
            .transport_config(transport_cfg)
            .clear_ip_transports()
            .clear_address_lookup()
            .portmapper_config(PortmapperConfig::Disabled)
            .bind_addr(bind_addr)
            .map_err(|e| MeshError::Iroh(format!("bind_addr failed: {e}")))?
            .relay_mode(RelayMode::Disabled)
            .dns_resolver(DnsResolver::builder().disable_fallback().build())
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .map_err(|e| MeshError::Iroh(format!("failed to bind local endpoint: {e}")))
    }
}

fn spawn_accept_loop(node: MeshNode, mut shutdown_rx: watch::Receiver<bool>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                incoming_opt = node.inner.endpoint.accept() => {
                    let Some(incoming) = incoming_opt else {
                        break;
                    };
                    let node_clone = node.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = incoming.await {
                            node_clone.handle_incoming_connection(conn).await;
                        }
                    });
                }
            }
        }
    })
}

fn spawn_background_sync_loop(
    node: MeshNode,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(BACKGROUND_SYNC_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip immediate first tick so startup remains snappy.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if !node.swarm_nodes().is_empty() {
                        let _ = node.sync_swarm_now().await;
                    }
                    let _ = node.flush_outbox().await;
                }
            }
        }
    })
}

fn spawn_lan_event_loop(
    node: MeshNode,
    mut rx: broadcast::Receiver<iroh_transport::DiscoveredLanPeer>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = rx.recv() => {
                    let Ok(peer) = res else {
                        continue;
                    };
                    let info = LanPeerInfo {
                        endpoint_id: peer.endpoint_id.clone(),
                        addr: peer.addr.to_string(),
                        display_name: peer.display_name,
                        last_seen_ms: peer.timestamp_ms,
                    };
                    if let Ok(mut guard) = node.inner.lan_peers.write() {
                        guard.insert(peer.endpoint_id, info.clone());
                    }
                    node.emit(MeshEvent::LanPeer(info));
                }
            }
        }
    })
}

fn seed_cascade_from_addrs(
    cascade: &TransportCascade,
    endpoint_id: &str,
    direct_addrs: &[String],
    relay_url: Option<&str>,
    display_name: Option<&str>,
) {
    let now = now_millis();
    cascade.update_peer(endpoint_id, |peer| {
        for raw in direct_addrs {
            if let Ok(sock) = raw.parse::<SocketAddr>() {
                peer.add_direct_addr(sock, now);
            }
        }
        if let Some(url) = relay_url
            && !url.is_empty()
        {
            peer.add_relay_url(url, now);
        }
        if let Some(name) = display_name
            && !name.is_empty()
        {
            peer.display_name = Some(name.to_string());
        }
    });
}

fn expected_chunk_len(total_size: u64, chunk_size: usize, chunk_index: u32) -> usize {
    let offset = u64::from(chunk_index) * (chunk_size as u64);
    let remaining = total_size.saturating_sub(offset);
    remaining.min(chunk_size as u64) as usize
}

fn non_colliding_path(dir: &Path, safe_name: &str) -> PathBuf {
    let candidate = dir.join(safe_name);
    if !candidate.exists() {
        return candidate;
    }
    let stem = Path::new(safe_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = Path::new(safe_name)
        .extension()
        .and_then(|s| s.to_str());
    for i in 1..10_000u32 {
        let name = match ext {
            Some(e) => format!("{stem}_{i}.{e}"),
            None => format!("{stem}_{i}"),
        };
        let next = dir.join(name);
        if !next.exists() {
            return next;
        }
    }
    dir.join(format!("{stem}_{}", now_millis()))
}
