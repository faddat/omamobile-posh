//! OS-level 802.11s / Wi-Fi Direct / USB-C NCM mesh adapter and NetworkManager handoff hook.

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::{TransportAdapter, TransportCascade, TransportHealth, TransportKind};

/// Classification of an OS-managed local mesh or peer-to-peer interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MeshInterfaceKind {
    /// Wi-Fi Direct peer-to-peer group interface (`p2p-*`).
    WifiDirect,
    /// IEEE 802.11s AP-less wireless mesh interface (`mesh*`).
    Mesh80211s,
    /// Direct USB-C NCM / USB gadget ethernet tether (`usb0`, `ncm*`).
    UsbNcm,
}

/// Detected OS mesh network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshInterfaceInfo {
    /// Kernel interface name.
    pub name: String,
    /// Classified mesh link type.
    pub kind: MeshInterfaceKind,
    /// Whether kernel `operstate` indicates the link is up.
    pub is_up: bool,
}

/// Result returned when [`WifiMeshAdapter::on_network_handoff`] executes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffReport {
    /// Monotonic cascade handoff generation counter after re-evaluation.
    pub generation: u64,
    /// Optional interface name supplied by NetworkManager dispatcher (`90-omesh-handoff`).
    pub interface: Option<String>,
    /// Optional NetworkManager action (`up`, `down`, `dhcp4-change`, `connectivity-change`).
    pub action: Option<String>,
    /// Refreshed `WifiMesh` transport health snapshot.
    pub mesh_health: TransportHealth,
    /// Currently detected mesh interfaces.
    pub active_mesh_interfaces: Vec<MeshInterfaceInfo>,
}

/// Returns `true` if `name` matches Linux 802.11s, Wi-Fi Direct, or USB-C NCM conventions
/// (`p2p-*`, `mesh*`, `usb0`, `usb*`, `ncm*`).
pub fn is_mesh_interface_name(name: &str) -> bool {
    classify_mesh_interface(name).is_some()
}

/// Classify a network interface name into a [`MeshInterfaceKind`] if it is a mesh/direct link.
pub fn classify_mesh_interface(name: &str) -> Option<MeshInterfaceKind> {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("p2p-") {
        Some(MeshInterfaceKind::WifiDirect)
    } else if lower.starts_with("mesh") {
        Some(MeshInterfaceKind::Mesh80211s)
    } else if lower == "usb0"
        || lower.starts_with("ncm")
        || (lower.starts_with("usb")
            && lower.len() > 3
            && lower[3..].chars().all(|c| c.is_ascii_digit()))
    {
        Some(MeshInterfaceKind::UsbNcm)
    } else {
        None
    }
}

/// Pluggable OS hook adapter for 802.11s / Wi-Fi Direct / USB-C NCM mesh links.
pub struct WifiMeshAdapter {
    sys_net_root: Option<PathBuf>,
    last_interfaces: RwLock<Vec<MeshInterfaceInfo>>,
}

impl Default for WifiMeshAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl WifiMeshAdapter {
    /// Create a new adapter probing `/sys/class/net` on Linux (gracefully unavailable on macOS/other OSes).
    pub fn new() -> Self {
        #[cfg(target_os = "linux")]
        let sys_net_root = Some(PathBuf::from("/sys/class/net"));
        #[cfg(not(target_os = "linux"))]
        let sys_net_root = None;

        let adapter = Self {
            sys_net_root,
            last_interfaces: RwLock::new(Vec::new()),
        };
        let _ = adapter.refresh();
        adapter
    }

    /// Create an adapter pointed at a custom sysfs network directory (for deterministic tests).
    pub fn with_sys_net_root(root: impl Into<PathBuf>) -> Self {
        let adapter = Self {
            sys_net_root: Some(root.into()),
            last_interfaces: RwLock::new(Vec::new()),
        };
        let _ = adapter.refresh();
        adapter
    }

    /// Return the most recently probed mesh interfaces.
    pub fn interfaces(&self) -> Vec<MeshInterfaceInfo> {
        self.last_interfaces
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Re-scan OS network interfaces and compute live [`TransportHealth`].
    pub fn probe(&self) -> (TransportHealth, Vec<MeshInterfaceInfo>) {
        let Some(root) = &self.sys_net_root else {
            return (
                TransportHealth::unavailable(
                    TransportKind::WifiMesh,
                    "802.11s / Wi-Fi Direct OS mesh hooks require Linux (/sys/class/net); unavailable on this platform",
                ),
                Vec::new(),
            );
        };

        let interfaces = scan_sys_net_dir(root);
        if let Ok(mut guard) = self.last_interfaces.write() {
            *guard = interfaces.clone();
        }

        let up_ifaces: Vec<&MeshInterfaceInfo> = interfaces.iter().filter(|i| i.is_up).collect();
        let health = if up_ifaces.is_empty() {
            if interfaces.is_empty() {
                TransportHealth::unavailable(
                    TransportKind::WifiMesh,
                    "No 802.11s (mesh*), Wi-Fi Direct (p2p-*), or USB-C NCM (usb0/ncm*) interfaces detected",
                )
            } else {
                let names: Vec<&str> = interfaces.iter().map(|i| i.name.as_str()).collect();
                TransportHealth::unavailable(
                    TransportKind::WifiMesh,
                    format!("Mesh interfaces present but down: {}", names.join(", ")),
                )
            }
        } else {
            let names: Vec<&str> = up_ifaces.iter().map(|i| i.name.as_str()).collect();
            let mut h = TransportHealth::available(
                TransportKind::WifiMesh,
                format!("Active OS mesh interfaces: {}", names.join(", ")),
            );
            h.active_peers = up_ifaces.len();
            h
        };

        (health, interfaces)
    }

    /// Handle an OS network transition event triggered by
    /// `NetworkManager/dispatcher.d/90-omesh-handoff`.
    ///
    /// Immediately re-probes local mesh interfaces, updates `WifiMesh` health in `cascade`,
    /// and invokes [`TransportCascade::on_network_handoff`] to force immediate re-evaluation.
    pub fn on_network_handoff(
        &self,
        cascade: &TransportCascade,
        interface: Option<&str>,
        action: Option<&str>,
    ) -> HandoffReport {
        let (mesh_health, active_mesh_interfaces) = self.probe();
        cascade.update_health(mesh_health.clone());
        let generation = cascade.on_network_handoff();

        HandoffReport {
            generation,
            interface: interface.map(ToOwned::to_owned),
            action: action.map(ToOwned::to_owned),
            mesh_health,
            active_mesh_interfaces,
        }
    }
}

impl TransportAdapter for WifiMeshAdapter {
    fn kind(&self) -> TransportKind {
        TransportKind::WifiMesh
    }

    fn health(&self) -> TransportHealth {
        self.probe().0
    }

    fn refresh(&self) -> TransportHealth {
        self.probe().0
    }
}

fn scan_sys_net_dir(root: &Path) -> Vec<MeshInterfaceInfo> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(kind) = classify_mesh_interface(&name) else {
            continue;
        };
        let operstate = std::fs::read_to_string(entry.path().join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let is_up = operstate == "up" || operstate == "unknown";
        out.push(MeshInterfaceInfo { name, kind, is_up });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PrivacyPolicy;

    #[test]
    fn mesh_interface_classification() {
        assert_eq!(
            classify_mesh_interface("p2p-wlan0-0"),
            Some(MeshInterfaceKind::WifiDirect)
        );
        assert_eq!(
            classify_mesh_interface("mesh0"),
            Some(MeshInterfaceKind::Mesh80211s)
        );
        assert_eq!(
            classify_mesh_interface("usb0"),
            Some(MeshInterfaceKind::UsbNcm)
        );
        assert_eq!(
            classify_mesh_interface("ncm0"),
            Some(MeshInterfaceKind::UsbNcm)
        );
        assert_eq!(classify_mesh_interface("wlan0"), None);
        assert_eq!(classify_mesh_interface("eth0"), None);
    }

    #[test]
    fn mock_sysfs_probe_and_network_handoff_updates_cascade() {
        let temp_dir = std::env::temp_dir().join(format!(
            "iroh-transport-wifi-mesh-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(temp_dir.join("mesh0")).unwrap();
        std::fs::write(temp_dir.join("mesh0/operstate"), "up\n").unwrap();
        std::fs::create_dir_all(temp_dir.join("p2p-wlan0-1")).unwrap();
        std::fs::write(temp_dir.join("p2p-wlan0-1/operstate"), "down\n").unwrap();
        std::fs::create_dir_all(temp_dir.join("wlan0")).unwrap();
        std::fs::write(temp_dir.join("wlan0/operstate"), "up\n").unwrap();

        let adapter = WifiMeshAdapter::with_sys_net_root(&temp_dir);
        let cascade = TransportCascade::new(PrivacyPolicy::CascadeAll);

        let report = adapter.on_network_handoff(&cascade, Some("mesh0"), Some("up"));
        assert_eq!(report.generation, 1);
        assert!(report.mesh_health.available);
        assert_eq!(report.active_mesh_interfaces.len(), 2);
        assert!(
            cascade
                .transport_health(TransportKind::WifiMesh)
                .unwrap()
                .available
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
