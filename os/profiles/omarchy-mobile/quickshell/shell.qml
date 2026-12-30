import QtQuick
import QtQuick.Layouts
import Quickshell
import Quickshell.Io
import Quickshell.Wayland

// Omarchy Mobile Shell — Top Status Bar + Bottom App Dock
// Displays wall clock, battery state, live omesh transport pill (LAN / Relay / Swarm),
// and touch-friendly quick app launchers.
ShellRoot {
    id: root

    property string currentTime: Qt.formatTime(new Date(), "HH:mm")
    property string batteryText: "100%"
    property string transportMode: "LAN"
    property color transportColor: "#10b981" // Omarchy emerald

    function updateTransportColor(mode) {
        if (mode === "LAN" || mode === "USB") {
            root.transportColor = "#10b981" // Emerald: direct local link
        } else if (mode === "Relay") {
            root.transportColor = "#f59e0b" // Amber: Iroh DERP/QUIC relay
        } else if (mode === "Swarm") {
            root.transportColor = "#38bdf8" // Sky: store-and-forward blind swarm
        } else {
            root.transportColor = "#ef4444" // Red: offline / probing
        }
    }

    // Update wall clock every 15 seconds
    Timer {
        interval: 15000
        running: true
        repeat: true
        onTriggered: root.currentTime = Qt.formatTime(new Date(), "HH:mm")
    }

    // Poll omesh transport status over /run/omesh/meshd.sock
    Process {
        id: transportProbe
        command: ["sh", "-c", "omesh status --socket /run/omesh/meshd.sock --format transport 2>/dev/null || echo Swarm"]
        stdout: SplitParser {
            onRead: data => {
                const mode = data.trim()
                if (mode.length > 0) {
                    root.transportMode = mode
                    root.updateTransportColor(mode)
                }
            }
        }
    }

    // Poll battery percentage from Linux power_supply sysfs (falls back to AC in VMs)
    Process {
        id: batteryProbe
        command: ["sh", "-c", "for f in /sys/class/power_supply/BAT*/capacity /sys/class/power_supply/battery/capacity; do [ -r \"$f\" ] && echo \"$(cat \"$f\")%\" && exit 0; done; echo AC"]
        stdout: SplitParser {
            onRead: data => {
                const txt = data.trim()
                if (txt.length > 0) {
                    root.batteryText = txt
                }
            }
        }
    }

    Timer {
        interval: 5000
        running: true
        repeat: true
        triggeredOnStart: true
        onTriggered: {
            transportProbe.running = true
            batteryProbe.running = true
        }
    }

    function launchApp(cmd) {
        launcherProc.command = cmd
        launcherProc.running = true
    }

    Process {
        id: launcherProc
    }

    // -----------------------------------------------------------------------
    // Top Mobile Status Bar
    // -----------------------------------------------------------------------
    PanelWindow {
        id: topBar
        anchors {
            top: true
            left: true
            right: true
        }
        implicitHeight: 36
        color: "#e60b0f12" // Translucent obsidian

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 14
            anchors.rightMargin: 14
            spacing: 10

            Text {
                text: root.currentTime
                color: "#ecfdf5"
                font.pixelSize: 14
                font.bold: true
            }

            Item { Layout.fillWidth: true }

            // Live omesh transport cascade pill (LAN / Relay / Swarm)
            Rectangle {
                radius: 10
                color: "#111827"
                border.color: root.transportColor
                border.width: 1
                implicitHeight: 24
                implicitWidth: pillRow.implicitWidth + 16

                RowLayout {
                    id: pillRow
                    anchors.centerIn: parent
                    spacing: 6

                    Rectangle {
                        width: 8
                        height: 8
                        radius: 4
                        color: root.transportColor
                    }

                    Text {
                        text: "omesh: " + root.transportMode
                        color: "#f9fafb"
                        font.pixelSize: 12
                        font.bold: true
                    }
                }

                MouseArea {
                    anchors.fill: parent
                    onClicked: root.launchApp(["omesh", "ui"])
                }
            }

            Text {
                text: root.batteryText
                color: "#a7f3d0"
                font.pixelSize: 13
                font.bold: true
            }
        }
    }

    // -----------------------------------------------------------------------
    // Bottom Mobile App Launcher Dock
    // -----------------------------------------------------------------------
    PanelWindow {
        id: bottomDock
        anchors {
            bottom: true
            left: true
            right: true
        }
        implicitHeight: 64
        color: "#eb0b0f12"

        Rectangle {
            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right
            height: 1
            color: "#1f2937"
        }

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 10
            anchors.rightMargin: 10
            spacing: 8

            Repeater {
                model: [
                    { label: "Chat",     cmd: ["omesh", "ui"] },
                    { label: "Terminal", cmd: ["ghostty"] },
                    { label: "Files",    cmd: ["nautilus"] },
                    { label: "Browser",  cmd: ["firefox"] },
                    { label: "Settings", cmd: ["omesh", "settings"] }
                ]

                delegate: Rectangle {
                    required property var modelData
                    Layout.fillWidth: true
                    Layout.preferredHeight: 44
                    radius: 12
                    color: dockMouse.pressed ? "#065f46" : "#111827"
                    border.color: dockMouse.containsMouse ? "#10b981" : "#1f2937"
                    border.width: 1

                    Text {
                        anchors.centerIn: parent
                        text: modelData.label
                        color: "#ecfdf5"
                        font.pixelSize: 13
                        font.bold: true
                    }

                    MouseArea {
                        id: dockMouse
                        anchors.fill: parent
                        hoverEnabled: true
                        onClicked: root.launchApp(modelData.cmd)
                    }
                }
            }
        }
    }
}
