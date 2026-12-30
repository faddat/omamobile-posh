//! Multi-radio transport cascade scheduler, reachability tracker, and per-peer circuit breaker.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::{TransportAdapter, TransportHealth, TransportKind, now_unix_ms};

/// Privacy posture controlling whether IP-exposing local transports may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PrivacyPolicy {
    /// Default: cascade across all available transports (LAN -> Mesh -> BT -> LoRa -> Relay -> Swarm).
    #[default]
    CascadeAll,
    /// Hide home/LAN IP: strictly skip `LanDirect` and `WifiMesh`, using `IrohRelay` and `BlindSwarm` only.
    RelayOnly,
}

impl PrivacyPolicy {
    /// Returns `true` if the given transport tier is permitted under this policy.
    pub const fn allows(self, kind: TransportKind) -> bool {
        match self {
            PrivacyPolicy::CascadeAll => true,
            PrivacyPolicy::RelayOnly => {
                matches!(kind, TransportKind::IrohRelay | TransportKind::BlindSwarm)
            }
        }
    }
}

/// High-level payload class used to filter incompatible low-bandwidth transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PayloadKind {
    /// Short interactive messages (eligible for all transports including BT & LoRa).
    Text,
    /// Bulk / multi-megabyte transfers (skips Bluetooth & LoRa, falling back straight to IrohRelay).
    FileTransfer,
    /// Lightweight control / presence / ACK frames.
    Control,
}

/// Tuning knobs for the per-`(endpoint_id, TransportKind)` circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    /// Consecutive failures needed to trip the circuit open (default `1` for instant failover).
    pub failure_threshold: u32,
    /// Initial backoff window in milliseconds when a circuit trips open.
    pub base_backoff_ms: u64,
    /// Maximum exponential backoff window in milliseconds.
    pub max_backoff_ms: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 1,
            base_backoff_ms: 5_000,
            max_backoff_ms: 120_000,
        }
    }
}

/// Observable snapshot of a `(peer, transport)` circuit breaker entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitSnapshot {
    /// Consecutive recorded failures since the last success or reset.
    pub consecutive_failures: u32,
    /// Last failure timestamp (ms since UNIX epoch).
    pub last_failure_ms: u64,
    /// Circuit remains open (suppressed) until this timestamp (ms since UNIX epoch).
    pub open_until_ms: u64,
    /// Last recorded error description.
    pub last_error: Option<String>,
}

/// Known reachability metadata and per-transport health scores for one `EndpointId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerReachability {
    /// Peer `EndpointId` encoded as lowercase hex string.
    pub endpoint_id: String,
    /// Known direct UDP/QUIC socket addresses (LAN, USB-C NCM, Wi-Fi Direct, etc.).
    pub direct_addrs: Vec<SocketAddr>,
    /// Known Iroh Relay URLs for this peer.
    pub relay_urls: Vec<String>,
    /// Known Bluetooth MAC addresses (e.g., `"AA:BB:CC:DD:EE:FF"`).
    pub bluetooth_macs: Vec<String>,
    /// Known Meshtastic / LoRa node IDs (e.g., `"!a1b2c3d4"`).
    pub lora_node_ids: Vec<String>,
    /// Optional friendly display name learned from signed beacons or contacts.
    pub display_name: Option<String>,
    /// Most recent timestamp (ms since UNIX epoch) this peer was seen on any transport.
    pub last_seen_ms: u64,
    /// Per-transport health score (`0..=100`, where `100` is fully healthy).
    pub health_scores: BTreeMap<TransportKind, u8>,
    /// Most recent timestamp (ms since UNIX epoch) seen per transport.
    pub last_seen_by_transport: BTreeMap<TransportKind, u64>,
}

impl PeerReachability {
    /// Create a new reachability record with default healthy scores (`100`).
    pub fn new(endpoint_id: impl Into<String>) -> Self {
        let mut health_scores = BTreeMap::new();
        for kind in TransportKind::ALL {
            health_scores.insert(kind, 100);
        }
        Self {
            endpoint_id: endpoint_id.into(),
            direct_addrs: Vec::new(),
            relay_urls: Vec::new(),
            bluetooth_macs: Vec::new(),
            lora_node_ids: Vec::new(),
            display_name: None,
            last_seen_ms: 0,
            health_scores,
            last_seen_by_transport: BTreeMap::new(),
        }
    }

    /// Add or refresh a direct `SocketAddr` (moves newest address to front without duplicates).
    pub fn add_direct_addr(&mut self, addr: SocketAddr, now_ms: u64) {
        self.direct_addrs.retain(|existing| existing != &addr);
        self.direct_addrs.insert(0, addr);
        self.touch(TransportKind::LanDirect, now_ms);
    }

    /// Add or refresh a `RelayUrl` string without duplicates.
    pub fn add_relay_url(&mut self, relay_url: impl Into<String>, now_ms: u64) {
        let url = relay_url.into();
        self.relay_urls.retain(|existing| existing != &url);
        self.relay_urls.insert(0, url);
        self.touch(TransportKind::IrohRelay, now_ms);
    }

    /// Add or refresh a Bluetooth MAC address without duplicates.
    pub fn add_bluetooth_mac(&mut self, mac: impl Into<String>, now_ms: u64) {
        let mac = mac.into();
        self.bluetooth_macs.retain(|existing| existing != &mac);
        self.bluetooth_macs.insert(0, mac);
        self.touch(TransportKind::Bluetooth, now_ms);
    }

    /// Add or refresh a LoRa/Meshtastic node ID without duplicates.
    pub fn add_lora_node_id(&mut self, node_id: impl Into<String>, now_ms: u64) {
        let node_id = node_id.into();
        self.lora_node_ids.retain(|existing| existing != &node_id);
        self.lora_node_ids.insert(0, node_id);
        self.touch(TransportKind::LoRa, now_ms);
    }

    /// Update last-seen timestamps for a transport.
    pub fn touch(&mut self, kind: TransportKind, now_ms: u64) {
        if now_ms > self.last_seen_ms {
            self.last_seen_ms = now_ms;
        }
        self.last_seen_by_transport.insert(kind, now_ms);
    }

    /// Return the peer's current health score for `kind` (`0..=100`, defaults to `100`).
    pub fn health_score(&self, kind: TransportKind) -> u8 {
        self.health_scores.get(&kind).copied().unwrap_or(100)
    }

    /// Returns `true` if concrete addressing info is known for this transport tier.
    pub fn has_known_route(&self, kind: TransportKind) -> bool {
        match kind {
            TransportKind::LanDirect | TransportKind::WifiMesh => !self.direct_addrs.is_empty(),
            TransportKind::Bluetooth => !self.bluetooth_macs.is_empty(),
            TransportKind::LoRa => !self.lora_node_ids.is_empty(),
            TransportKind::IrohRelay => !self.relay_urls.is_empty(),
            TransportKind::BlindSwarm => true,
        }
    }
}

/// A selected transport tier paired with concrete peer reachability metadata for dialing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRoute {
    /// Transport tier to attempt.
    pub kind: TransportKind,
    /// Known direct socket addresses (populated for `LanDirect` / `WifiMesh`).
    pub direct_addrs: Vec<SocketAddr>,
    /// Known relay URLs (populated for `IrohRelay`).
    pub relay_urls: Vec<String>,
    /// Known Bluetooth MACs (populated for `Bluetooth`).
    pub bluetooth_macs: Vec<String>,
    /// Known LoRa node IDs (populated for `LoRa`).
    pub lora_node_ids: Vec<String>,
    /// Current per-peer health score (`0..=100`).
    pub health_score: u8,
    /// `true` if this transport recently failed and is being retried in half-open recovery mode.
    pub half_open_probe: bool,
}

#[derive(Default)]
struct CascadeInner {
    policy: PrivacyPolicy,
    transports: BTreeMap<TransportKind, TransportHealth>,
    adapters: Vec<Arc<dyn TransportAdapter>>,
    peers: HashMap<String, PeerReachability>,
    circuits: HashMap<(String, TransportKind), CircuitSnapshot>,
    cb_config: CircuitBreakerConfig,
    handoff_generation: u64,
}

/// Thread-safe multi-radio transport cascade scheduler.
///
/// Cheaply `Clone`-able (backed by `Arc<RwLock<_>>`) so discovery services, OS handoff hooks,
/// and daemon send loops can share live reachability and circuit-breaker state seamlessly.
#[derive(Clone)]
pub struct TransportCascade {
    inner: Arc<RwLock<CascadeInner>>,
}

impl Default for TransportCascade {
    fn default() -> Self {
        Self::new(PrivacyPolicy::default())
    }
}

impl TransportCascade {
    /// Create a new transport cascade with sensible default transport availability:
    /// `LanDirect`, `IrohRelay`, and `BlindSwarm` start enabled; OS-probed radios
    /// (`WifiMesh`, `Bluetooth`, `LoRa`) start unavailable until reported healthy by an adapter.
    pub fn new(policy: PrivacyPolicy) -> Self {
        let mut transports = BTreeMap::new();
        transports.insert(
            TransportKind::LanDirect,
            TransportHealth::available(
                TransportKind::LanDirect,
                "Direct IPv4/IPv6 QUIC enabled",
            ),
        );
        transports.insert(
            TransportKind::WifiMesh,
            TransportHealth::unavailable(
                TransportKind::WifiMesh,
                "No active 802.11s or Wi-Fi Direct mesh interface probed yet",
            ),
        );
        transports.insert(
            TransportKind::Bluetooth,
            TransportHealth::unavailable(
                TransportKind::Bluetooth,
                "Bluetooth adapter not probed yet",
            ),
        );
        transports.insert(
            TransportKind::LoRa,
            TransportHealth::unavailable(
                TransportKind::LoRa,
                "LoRa/Meshtastic adapter not probed yet",
            ),
        );
        transports.insert(
            TransportKind::IrohRelay,
            TransportHealth::available(
                TransportKind::IrohRelay,
                "Automatic Iroh Relay QUIC fallback enabled",
            ),
        );
        transports.insert(
            TransportKind::BlindSwarm,
            TransportHealth::available(
                TransportKind::BlindSwarm,
                "Zero-knowledge store-and-forward fallback enabled",
            ),
        );

        Self {
            inner: Arc::new(RwLock::new(CascadeInner {
                policy,
                transports,
                adapters: Vec::new(),
                peers: HashMap::new(),
                circuits: HashMap::new(),
                cb_config: CircuitBreakerConfig::default(),
                handoff_generation: 0,
            })),
        }
    }

    /// Configure custom circuit-breaker thresholds and backoff bounds.
    pub fn with_circuit_breaker_config(self, config: CircuitBreakerConfig) -> Self {
        if let Ok(mut guard) = self.inner.write() {
            guard.cb_config = config;
        }
        self
    }

    /// Register a pluggable [`TransportAdapter`] and immediately sync its health snapshot.
    pub fn register_adapter(&self, adapter: Arc<dyn TransportAdapter>) {
        let health = adapter.health();
        if let Ok(mut guard) = self.inner.write() {
            guard.transports.insert(health.kind, health);
            guard.adapters.push(adapter);
        }
    }

    /// Re-probe every registered adapter and return all transport health snapshots in priority order.
    pub fn refresh_adapters(&self) -> Vec<TransportHealth> {
        let adapters: Vec<Arc<dyn TransportAdapter>> = self
            .inner
            .read()
            .map(|g| g.adapters.clone())
            .unwrap_or_default();

        let refreshed: Vec<TransportHealth> = adapters.iter().map(|a| a.refresh()).collect();

        if let Ok(mut guard) = self.inner.write() {
            for h in refreshed {
                guard.transports.insert(h.kind, h);
            }
            return TransportKind::ALL
                .iter()
                .filter_map(|k| guard.transports.get(k).cloned())
                .collect();
        }
        Vec::new()
    }

    /// Get the current [`PrivacyPolicy`].
    pub fn privacy_policy(&self) -> PrivacyPolicy {
        self.inner
            .read()
            .map(|g| g.policy)
            .unwrap_or(PrivacyPolicy::CascadeAll)
    }

    /// Update the [`PrivacyPolicy`] dynamically (e.g. toggling `RelayOnly` in UI/CLI).
    pub fn set_privacy_policy(&self, policy: PrivacyPolicy) {
        if let Ok(mut guard) = self.inner.write() {
            guard.policy = policy;
        }
    }

    /// Update a transport's live [`TransportHealth`].
    pub fn update_health(&self, health: TransportHealth) {
        if let Ok(mut guard) = self.inner.write() {
            guard.transports.insert(health.kind, health);
        }
    }

    /// Convenience helper to toggle a transport's availability and status detail.
    pub fn set_transport_available(
        &self,
        kind: TransportKind,
        available: bool,
        detail: impl Into<String>,
    ) {
        if let Ok(mut guard) = self.inner.write() {
            let entry = guard
                .transports
                .entry(kind)
                .or_insert_with(|| TransportHealth::unavailable(kind, ""));
            entry.available = available;
            entry.detail = detail.into();
            if available && entry.rtt_ms.is_none() {
                entry.rtt_ms = Some(kind.capabilities().typical_rtt_ms);
            }
            if !available {
                entry.rtt_ms = None;
            }
        }
    }

    /// Read health for a single transport tier.
    pub fn transport_health(&self, kind: TransportKind) -> Option<TransportHealth> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.transports.get(&kind).cloned())
    }

    /// Read all transport health snapshots in canonical priority order.
    pub fn all_health(&self) -> Vec<TransportHealth> {
        self.inner
            .read()
            .map(|g| {
                TransportKind::ALL
                    .iter()
                    .filter_map(|k| g.transports.get(k).cloned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Insert or replace a peer's reachability record.
    pub fn upsert_peer(&self, reachability: PeerReachability) {
        if let Ok(mut guard) = self.inner.write() {
            guard
                .peers
                .insert(reachability.endpoint_id.clone(), reachability);
            recount_lan_peers(&mut guard);
        }
    }

    /// Mutate or initialize a peer's reachability record in place.
    pub fn update_peer<F>(&self, endpoint_id: &str, update: F)
    where
        F: FnOnce(&mut PeerReachability),
    {
        if let Ok(mut guard) = self.inner.write() {
            let peer = guard
                .peers
                .entry(endpoint_id.to_owned())
                .or_insert_with(|| PeerReachability::new(endpoint_id));
            update(peer);
            recount_lan_peers(&mut guard);
        }
    }

    /// Record a LAN peer discovered via signed UDP beacon and restore its `LanDirect` health.
    pub fn record_lan_peer(
        &self,
        endpoint_id: &str,
        addr: SocketAddr,
        display_name: Option<&str>,
    ) {
        let now_ms = now_unix_ms();
        self.record_lan_peer_at(endpoint_id, addr, display_name, now_ms);
    }

    /// Deterministic timestamp variant of [`Self::record_lan_peer`].
    pub fn record_lan_peer_at(
        &self,
        endpoint_id: &str,
        addr: SocketAddr,
        display_name: Option<&str>,
        now_ms: u64,
    ) {
        if let Ok(mut guard) = self.inner.write() {
            let peer = guard
                .peers
                .entry(endpoint_id.to_owned())
                .or_insert_with(|| PeerReachability::new(endpoint_id));
            peer.add_direct_addr(addr, now_ms);
            if let Some(name) = display_name
                && !name.is_empty()
            {
                peer.display_name = Some(name.to_owned());
            }
            peer.health_scores.insert(TransportKind::LanDirect, 100);
            // A fresh signed LAN beacon proves the peer is currently reachable on LAN,
            // so clear any stale LanDirect circuit breaker immediately.
            guard
                .circuits
                .remove(&(endpoint_id.to_owned(), TransportKind::LanDirect));
            recount_lan_peers(&mut guard);
        }
    }

    /// Fetch a snapshot of one peer's reachability record.
    pub fn peer_reachability(&self, endpoint_id: &str) -> Option<PeerReachability> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.peers.get(endpoint_id).cloned())
    }

    /// List all known peers tracked by the cascade.
    pub fn peers(&self) -> Vec<PeerReachability> {
        self.inner
            .read()
            .map(|g| g.peers.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Record a transport failure for a peer, updating health score and circuit-breaker backoff.
    pub fn record_failure(
        &self,
        endpoint_id: &str,
        kind: TransportKind,
        error: impl Into<String>,
    ) {
        self.record_failure_at(endpoint_id, kind, error, now_unix_ms());
    }

    /// Deterministic timestamp variant of [`Self::record_failure`].
    pub fn record_failure_at(
        &self,
        endpoint_id: &str,
        kind: TransportKind,
        error: impl Into<String>,
        now_ms: u64,
    ) {
        let error = error.into();
        if let Ok(mut guard) = self.inner.write() {
            let cfg = guard.cb_config;
            let key = (endpoint_id.to_owned(), kind);
            let entry = guard.circuits.entry(key).or_insert(CircuitSnapshot {
                consecutive_failures: 0,
                last_failure_ms: 0,
                open_until_ms: 0,
                last_error: None,
            });
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            entry.last_failure_ms = now_ms;
            entry.last_error = Some(error.clone());

            if entry.consecutive_failures >= cfg.failure_threshold.max(1) {
                let exponent = entry
                    .consecutive_failures
                    .saturating_sub(cfg.failure_threshold.max(1))
                    .min(16);
                let factor = 1u64.checked_shl(exponent).unwrap_or(u64::MAX);
                let backoff = cfg
                    .base_backoff_ms
                    .saturating_mul(factor)
                    .min(cfg.max_backoff_ms);
                entry.open_until_ms = now_ms.saturating_add(backoff);
            }

            let peer = guard
                .peers
                .entry(endpoint_id.to_owned())
                .or_insert_with(|| PeerReachability::new(endpoint_id));
            let prev_score = peer.health_score(kind);
            peer.health_scores
                .insert(kind, prev_score.saturating_sub(40));

            if let Some(health) = guard.transports.get_mut(&kind) {
                health.last_error = Some(error);
            }
        }
    }

    /// Record a successful send/connect for a peer, closing its circuit and restoring health.
    pub fn record_success(&self, endpoint_id: &str, kind: TransportKind, rtt_ms: Option<u32>) {
        self.record_success_at(endpoint_id, kind, rtt_ms, now_unix_ms());
    }

    /// Deterministic timestamp variant of [`Self::record_success`].
    pub fn record_success_at(
        &self,
        endpoint_id: &str,
        kind: TransportKind,
        rtt_ms: Option<u32>,
        now_ms: u64,
    ) {
        if let Ok(mut guard) = self.inner.write() {
            guard.circuits.remove(&(endpoint_id.to_owned(), kind));
            let peer = guard
                .peers
                .entry(endpoint_id.to_owned())
                .or_insert_with(|| PeerReachability::new(endpoint_id));
            peer.health_scores.insert(kind, 100);
            peer.touch(kind, now_ms);
            if let Some(health) = guard.transports.get_mut(&kind) {
                health.last_error = None;
                if let Some(rtt) = rtt_ms {
                    health.rtt_ms = Some(rtt);
                }
            }
        }
    }

    /// Inspect a peer's circuit-breaker snapshot for a given transport.
    pub fn circuit_state(&self, endpoint_id: &str, kind: TransportKind) -> Option<CircuitSnapshot> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.circuits.get(&(endpoint_id.to_owned(), kind)).cloned())
    }

    /// Check whether a `(peer, transport)` circuit breaker is currently open (in backoff cooldown).
    pub fn is_circuit_open(&self, endpoint_id: &str, kind: TransportKind, now_ms: u64) -> bool {
        self.circuit_state(endpoint_id, kind)
            .map(|c| now_ms < c.open_until_ms)
            .unwrap_or(false)
    }

    /// Triggered by OS network handoff hooks (e.g. `NetworkManager/dispatcher.d/90-omesh-handoff`)
    /// to clear stale local-radio circuit breakers and force immediate cascade re-evaluation.
    ///
    /// Returns the new monotonic handoff generation counter.
    pub fn on_network_handoff(&self) -> u64 {
        let mut generation = 0;
        if let Ok(mut guard) = self.inner.write() {
            guard.handoff_generation = guard.handoff_generation.saturating_add(1);
            generation = guard.handoff_generation;

            // Reset LAN & Wi-Fi Mesh circuits so newly joined links are probed immediately.
            guard
                .circuits
                .retain(|(_, kind), _| !kind.is_ip_direct());
            for peer in guard.peers.values_mut() {
                peer.health_scores.insert(TransportKind::LanDirect, 100);
                peer.health_scores.insert(TransportKind::WifiMesh, 100);
            }
        }
        let _ = self.refresh_adapters();
        generation
    }

    /// Current network handoff generation counter.
    pub fn handoff_generation(&self) -> u64 {
        self.inner
            .read()
            .map(|g| g.handoff_generation)
            .unwrap_or(0)
    }

    /// Select the ordered fallback list of transports for `endpoint_id` and `payload`.
    pub fn select_transports(&self, endpoint_id: &str, payload: PayloadKind) -> Vec<TransportKind> {
        self.select_routes_internal(endpoint_id, payload, None, now_unix_ms())
            .into_iter()
            .map(|r| r.kind)
            .collect()
    }

    /// Select the ordered fallback list of transports enforcing a concrete payload byte size.
    pub fn select_transports_for_size(
        &self,
        endpoint_id: &str,
        payload: PayloadKind,
        payload_bytes: usize,
    ) -> Vec<TransportKind> {
        self.select_routes_internal(endpoint_id, payload, Some(payload_bytes), now_unix_ms())
            .into_iter()
            .map(|r| r.kind)
            .collect()
    }

    /// Deterministic timestamp variant of [`Self::select_transports`].
    pub fn select_transports_at(
        &self,
        endpoint_id: &str,
        payload: PayloadKind,
        now_ms: u64,
    ) -> Vec<TransportKind> {
        self.select_routes_internal(endpoint_id, payload, None, now_ms)
            .into_iter()
            .map(|r| r.kind)
            .collect()
    }

    /// Select ordered fallback routes paired with concrete peer addresses and health metadata.
    pub fn select_routes(
        &self,
        endpoint_id: &str,
        payload: PayloadKind,
        payload_bytes: Option<usize>,
    ) -> Vec<ResolvedRoute> {
        self.select_routes_internal(endpoint_id, payload, payload_bytes, now_unix_ms())
    }

    fn select_routes_internal(
        &self,
        endpoint_id: &str,
        payload: PayloadKind,
        payload_bytes: Option<usize>,
        now_ms: u64,
    ) -> Vec<ResolvedRoute> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };

        let peer = guard.peers.get(endpoint_id);
        let mut healthy: Vec<ResolvedRoute> = Vec::new();
        let mut half_open: Vec<ResolvedRoute> = Vec::new();

        for kind in TransportKind::ALL {
            // 1. Privacy policy filter (RelayOnly strictly blocks LanDirect & WifiMesh).
            if !guard.policy.allows(kind) {
                continue;
            }

            // 2. Live radio/link availability filter.
            let available = guard
                .transports
                .get(&kind)
                .map(|h| h.available)
                .unwrap_or(false);
            if !available {
                continue;
            }

            // 3. Payload class & byte-size capability filter.
            let caps = kind.capabilities();
            if payload == PayloadKind::FileTransfer && !caps.supports_files {
                continue;
            }
            if let Some(size) = payload_bytes
                && size > caps.max_payload_bytes
            {
                continue;
            }

            // 4. Circuit-breaker evaluation.
            let circuit = guard.circuits.get(&(endpoint_id.to_owned(), kind));
            let mut is_half_open = false;
            if let Some(c) = circuit {
                if now_ms < c.open_until_ms {
                    // Circuit is actively open: skip immediately for instantaneous failover.
                    continue;
                }
                if c.consecutive_failures > 0 {
                    // Backoff window elapsed: allow half-open retry, demoted behind healthy tiers.
                    is_half_open = true;
                }
            }

            let health_score = peer.map(|p| p.health_score(kind)).unwrap_or(100);
            let route = ResolvedRoute {
                kind,
                direct_addrs: if matches!(kind, TransportKind::LanDirect | TransportKind::WifiMesh)
                {
                    peer.map(|p| p.direct_addrs.clone()).unwrap_or_default()
                } else {
                    Vec::new()
                },
                relay_urls: if kind == TransportKind::IrohRelay {
                    peer.map(|p| p.relay_urls.clone()).unwrap_or_default()
                } else {
                    Vec::new()
                },
                bluetooth_macs: if kind == TransportKind::Bluetooth {
                    peer.map(|p| p.bluetooth_macs.clone()).unwrap_or_default()
                } else {
                    Vec::new()
                },
                lora_node_ids: if kind == TransportKind::LoRa {
                    peer.map(|p| p.lora_node_ids.clone()).unwrap_or_default()
                } else {
                    Vec::new()
                },
                health_score,
                half_open_probe: is_half_open,
            };

            if is_half_open {
                half_open.push(route);
            } else {
                healthy.push(route);
            }
        }

        // Healthy tiers strictly follow canonical priority (10 -> 20 -> 30 -> 40 -> 50 -> 60).
        healthy.sort_by_key(|r| r.kind.priority());
        // Half-open degraded tiers are demoted below all healthy tiers, ordered by priority.
        half_open.sort_by_key(|r| (std::cmp::Reverse(r.health_score), r.kind.priority()));

        healthy.extend(half_open);
        healthy
    }
}

fn recount_lan_peers(guard: &mut CascadeInner) {
    let lan_peer_count = guard
        .peers
        .values()
        .filter(|p| !p.direct_addrs.is_empty())
        .count();
    if let Some(health) = guard.transports.get_mut(&TransportKind::LanDirect) {
        health.active_peers = lan_peer_count;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_radios_cascade(policy: PrivacyPolicy) -> TransportCascade {
        let cascade = TransportCascade::new(policy);
        for kind in TransportKind::ALL {
            cascade.set_transport_available(kind, true, "online");
        }
        cascade
    }

    #[test]
    fn cascade_priority_ordering_text_vs_file_transfer() {
        let cascade = all_radios_cascade(PrivacyPolicy::CascadeAll);

        let text_plan = cascade.select_transports("peer-alpha", PayloadKind::Text);
        assert_eq!(
            text_plan,
            vec![
                TransportKind::LanDirect,
                TransportKind::WifiMesh,
                TransportKind::Bluetooth,
                TransportKind::LoRa,
                TransportKind::IrohRelay,
                TransportKind::BlindSwarm,
            ]
        );

        // FileTransfer MUST skip Bluetooth and LoRa and fall straight to IrohRelay (then BlindSwarm).
        let file_plan = cascade.select_transports("peer-alpha", PayloadKind::FileTransfer);
        assert_eq!(
            file_plan,
            vec![
                TransportKind::LanDirect,
                TransportKind::WifiMesh,
                TransportKind::IrohRelay,
                TransportKind::BlindSwarm,
            ]
        );

        // Huge file (e.g. 50 MiB) also skips BlindSwarm (16 MiB cap), keeping streaming QUIC tiers.
        let huge_file_plan = cascade.select_transports_for_size(
            "peer-alpha",
            PayloadKind::FileTransfer,
            50 * 1024 * 1024,
        );
        assert_eq!(
            huge_file_plan,
            vec![
                TransportKind::LanDirect,
                TransportKind::WifiMesh,
                TransportKind::IrohRelay,
            ]
        );
    }

    #[test]
    fn privacy_policy_relay_only_strictly_blocks_lan_and_mesh() {
        let cascade = all_radios_cascade(PrivacyPolicy::RelayOnly);

        let text_plan = cascade.select_transports("peer-private", PayloadKind::Text);
        assert!(!text_plan.contains(&TransportKind::LanDirect));
        assert!(!text_plan.contains(&TransportKind::WifiMesh));
        assert_eq!(
            text_plan,
            vec![TransportKind::IrohRelay, TransportKind::BlindSwarm]
        );

        let file_plan = cascade.select_transports("peer-private", PayloadKind::FileTransfer);
        assert!(!file_plan.contains(&TransportKind::LanDirect));
        assert!(!file_plan.contains(&TransportKind::WifiMesh));
        assert_eq!(
            file_plan,
            vec![TransportKind::IrohRelay, TransportKind::BlindSwarm]
        );
    }

    #[test]
    fn circuit_breaker_demotes_failed_transport_and_promotes_next_healthy() {
        let cascade = TransportCascade::new(PrivacyPolicy::CascadeAll)
            .with_circuit_breaker_config(CircuitBreakerConfig {
                failure_threshold: 1,
                base_backoff_ms: 5_000,
                max_backoff_ms: 60_000,
            });
        cascade.set_transport_available(TransportKind::Bluetooth, true, "bt ready");
        cascade.set_transport_available(TransportKind::LoRa, true, "lora ready");

        let t0 = 1_000_000;
        assert_eq!(
            cascade.select_transports_at("peer-1", PayloadKind::Text, t0),
            vec![
                TransportKind::LanDirect,
                TransportKind::Bluetooth,
                TransportKind::LoRa,
                TransportKind::IrohRelay,
                TransportKind::BlindSwarm,
            ]
        );

        // Fail LanDirect -> immediately promotes Bluetooth (then LoRa, IrohRelay, BlindSwarm).
        cascade.record_failure_at("peer-1", TransportKind::LanDirect, "connect timeout", t0);
        assert!(cascade.is_circuit_open("peer-1", TransportKind::LanDirect, t0 + 100));
        assert_eq!(
            cascade.select_transports_at("peer-1", PayloadKind::Text, t0 + 100),
            vec![
                TransportKind::Bluetooth,
                TransportKind::LoRa,
                TransportKind::IrohRelay,
                TransportKind::BlindSwarm,
            ]
        );

        // Fail Bluetooth, LoRa, and IrohRelay -> falls all the way to BlindSwarm.
        cascade.record_failure_at("peer-1", TransportKind::Bluetooth, "rfcomm reset", t0 + 100);
        cascade.record_failure_at("peer-1", TransportKind::LoRa, "no ack", t0 + 100);
        cascade.record_failure_at("peer-1", TransportKind::IrohRelay, "relay offline", t0 + 100);
        assert_eq!(
            cascade.select_transports_at("peer-1", PayloadKind::Text, t0 + 200),
            vec![TransportKind::BlindSwarm]
        );

        // After backoff expires, failed transports re-enter as half-open probes DEMOTED behind
        // healthy BlindSwarm until a success restores their priority.
        let after_backoff = t0 + 10_000;
        let recovered_plan =
            cascade.select_transports_at("peer-1", PayloadKind::Text, after_backoff);
        assert_eq!(recovered_plan[0], TransportKind::BlindSwarm);
        assert!(recovered_plan.contains(&TransportKind::LanDirect));

        // Recording a success on LanDirect restores it to priority #1!
        cascade.record_success_at("peer-1", TransportKind::LanDirect, Some(2), after_backoff);
        let restored = cascade.select_transports_at("peer-1", PayloadKind::Text, after_backoff);
        assert_eq!(restored[0], TransportKind::LanDirect);
    }

    #[test]
    fn network_handoff_clears_local_circuits_immediately() {
        let cascade = TransportCascade::new(PrivacyPolicy::CascadeAll);
        let t0 = 5_000_000;
        cascade.record_failure_at("peer-x", TransportKind::LanDirect, "wifi dropped", t0);
        assert!(cascade.is_circuit_open("peer-x", TransportKind::LanDirect, t0 + 10));

        let generation = cascade.on_network_handoff();
        assert_eq!(generation, 1);
        assert!(!cascade.is_circuit_open("peer-x", TransportKind::LanDirect, t0 + 10));
        assert_eq!(
            cascade.select_transports_at("peer-x", PayloadKind::Text, t0 + 10)[0],
            TransportKind::LanDirect
        );
    }
}
