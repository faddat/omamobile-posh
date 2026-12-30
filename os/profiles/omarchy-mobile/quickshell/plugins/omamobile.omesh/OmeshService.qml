// SPDX-License-Identifier: MIT
import QtQuick
import Quickshell
import Quickshell.Io

// Background data & action service for the `omamobile.omesh` Quickshell plugin.
// Polls `/usr/local/bin/omesh status --socket /run/omesh/meshd.sock --json` every
// 3 seconds and exposes reactive transport, privacy, peer, and swarm controls.
QtObject {
    id: service

    property string omeshBin: Quickshell.env("OMESH_BIN") || "/usr/local/bin/omesh"
    property string socketPath: Quickshell.env("OMESH_SOCKET") || "/run/omesh/meshd.sock"
    property string uiLauncherBin: Quickshell.env("OMAMOBILE_OMESH_UI") || "/usr/local/bin/omamobile-omesh-ui"
    property string uiBaseUrl: Quickshell.env("OMESH_UI_URL") || "http://127.0.0.1:7474"
    property int pollIntervalMs: 3000

    // Live telemetry exposed to BarPill, QuickSettingsTile, and HomeWidget
    property string endpointId: ""
    readonly property string shortEndpointId: {
        if (!endpointId || endpointId.length < 14) {
            return endpointId || "initializing…"
        }
        return endpointId.slice(0, 8) + "…" + endpointId.slice(-6)
    }
    property string displayName: "Omamobile"
    property string activeTransport: "SWARM"
    property string privacyPolicy: "CascadeAll"
    readonly property bool relayOnly: privacyPolicy === "RelayOnly"
    property int outboxPending: 0
    property bool swarmEnabled: false
    property int lanPeerCount: 0
    property var transports: [
        { kind: "LanDirect", label: "LAN / USB Direct", available: false, activePeers: 0, rttMs: null, detail: "Probing…" },
        { kind: "WifiMesh", label: "Wi-Fi Mesh", available: false, activePeers: 0, rttMs: null, detail: "Probing…" },
        { kind: "Bluetooth", label: "Bluetooth", available: false, activePeers: 0, rttMs: null, detail: "Probing…" },
        { kind: "LoRa", label: "LoRa / Meshtastic", available: false, activePeers: 0, rttMs: null, detail: "Probing…" },
        { kind: "IrohRelay", label: "Iroh Relay", available: false, activePeers: 0, rttMs: null, detail: "Probing…" },
        { kind: "BlindSwarm", label: "Blind Swarm", available: false, activePeers: 0, rttMs: null, detail: "Probing…" }
    ]

    property bool online: false
    property bool syncing: false
    property bool togglingPrivacy: false
    property string lastError: ""

    readonly property color transportColor: {
        if (!online) return "#ef4444"
        if (activeTransport === "LAN" || activeTransport === "USB") return "#10b981"
        if (activeTransport === "RELAY") return "#f59e0b"
        if (activeTransport === "SWARM") return "#38bdf8"
        return "#ef4444"
    }

    function _labelForKind(kind) {
        switch (kind) {
        case "LanDirect": return "LAN / USB Direct"
        case "WifiMesh": return "Wi-Fi Mesh"
        case "Bluetooth": return "Bluetooth"
        case "LoRa": return "LoRa / Meshtastic"
        case "IrohRelay": return "Iroh Relay"
        case "BlindSwarm": return "Blind Swarm"
        default: return String(kind || "Unknown")
        }
    }

    function _resolveActiveTransport(statusObj, normalizedTransports) {
        const policy = statusObj.privacy_policy || "CascadeAll"
        let byKind = {}
        for (let i = 0; i < normalizedTransports.length; i++) {
            byKind[normalizedTransports[i].kind] = normalizedTransports[i]
        }

        if (policy === "RelayOnly") {
            if (byKind.IrohRelay && byKind.IrohRelay.available) return "RELAY"
            if ((byKind.BlindSwarm && byKind.BlindSwarm.available) || statusObj.swarm_enabled) return "SWARM"
            return "RELAY"
        }

        if (byKind.LanDirect && byKind.LanDirect.available) {
            const detail = String(byKind.LanDirect.detail || "").toLowerCase()
            if (detail.indexOf("usb") !== -1 || detail.indexOf("ncm") !== -1) {
                return "USB"
            }
            return "LAN"
        }
        if (byKind.WifiMesh && byKind.WifiMesh.available) return "LAN"
        if (byKind.IrohRelay && byKind.IrohRelay.available) return "RELAY"
        if ((byKind.BlindSwarm && byKind.BlindSwarm.available) || statusObj.swarm_enabled) return "SWARM"
        return "OFFLINE"
    }

    function _applyStatusJson(rawText) {
        const trimmed = String(rawText || "").trim()
        if (trimmed.length === 0) {
            service.online = false
            service.activeTransport = "OFFLINE"
            return
        }
        try {
            const data = JSON.parse(trimmed)
            service.endpointId = String(data.endpoint_id || "")
            service.displayName = String(data.display_name || "Omamobile")
            service.privacyPolicy = String(data.privacy_policy || "CascadeAll")
            service.outboxPending = Number(data.outbox_pending || 0)
            service.swarmEnabled = Boolean(data.swarm_enabled)
            service.lanPeerCount = Array.isArray(data.lan_peers) ? data.lan_peers.length : 0

            const rawTransports = Array.isArray(data.transports) ? data.transports : []
            let list = []
            for (let i = 0; i < rawTransports.length; i++) {
                const t = rawTransports[i]
                list.push({
                    kind: String(t.kind || ""),
                    label: _labelForKind(t.kind),
                    available: Boolean(t.available),
                    activePeers: Number(t.active_peers || 0),
                    rttMs: t.rtt_ms !== undefined && t.rtt_ms !== null ? Number(t.rtt_ms) : null,
                    detail: String(t.detail || (t.available ? "Ready" : "Unavailable"))
                })
            }
            if (list.length > 0) {
                service.transports = list
            }
            service.activeTransport = _resolveActiveTransport(data, service.transports)
            service.online = true
            service.lastError = ""
        } catch (err) {
            service.online = false
            service.activeTransport = "OFFLINE"
            service.lastError = "Invalid omesh status JSON"
        }
    }

    function refresh() {
        if (!_statusProc.running) {
            _statusProc.command = [service.omeshBin, "status", "--socket", service.socketPath, "--json"]
            _statusProc.running = true
        }
    }

    function togglePrivacy() {
        if (_privacyProc.running) return
        const nextPolicy = service.relayOnly ? "cascade_all" : "relay_only"
        service.togglingPrivacy = true
        // Authenticate cleanly against the local loopback omesh web API using the per-session token.
        _privacyProc.command = [
            "sh", "-c",
            "tok=$(curl -fsS \"" + service.uiBaseUrl + "/\" 2>/dev/null " +
            "| sed -n 's/.*const OMESH_TOKEN = \"\\([^\"]*\\)\".*/\\1/p' | head -n1); " +
            "[ -n \"$tok\" ] && curl -fsS -X POST \"" + service.uiBaseUrl + "/api/settings/privacy\" " +
            "-H \"Content-Type: application/json\" -H \"X-Omesh-Token: $tok\" " +
            "-d '{\"policy\":\"" + nextPolicy + "\"}' >/dev/null"
        ]
        _privacyProc.running = true
    }

    function syncSwarm() {
        if (_syncProc.running) return
        service.syncing = true
        _syncProc.command = [service.omeshBin, "sync", "--socket", service.socketPath, "--json"]
        _syncProc.running = true
    }

    function openChat() {
        _launchProc.command = [service.uiLauncherBin]
        _launchProc.running = true
    }

    function openDropFile() {
        _launchProc.command = [service.uiLauncherBin, "--drop"]
        _launchProc.running = true
    }

    property Timer _pollTimer: Timer {
        interval: service.pollIntervalMs
        running: true
        repeat: true
        triggeredOnStart: true
        onTriggered: service.refresh()
    }

    property Process _statusProc: Process {
        stdout: StdioCollector {
            onStreamFinished: service._applyStatusJson(this.text)
        }
        onExited: (code, status) => {
            if (code !== 0) {
                service.online = false
                service.activeTransport = "OFFLINE"
                service.lastError = "omesh daemon unreachable"
            }
        }
    }

    property Process _privacyProc: Process {
        onExited: (code, status) => {
            service.togglingPrivacy = false
            if (code === 0) {
                service.privacyPolicy = service.relayOnly ? "CascadeAll" : "RelayOnly"
                service.lastError = ""
            } else {
                service.lastError = "Privacy toggle failed"
            }
            service.refresh()
        }
    }

    property Process _syncProc: Process {
        onExited: (code, status) => {
            service.syncing = false
            if (code !== 0) {
                service.lastError = "Swarm sync failed"
            } else {
                service.lastError = ""
            }
            service.refresh()
        }
    }

    property Process _launchProc: Process {}
}
