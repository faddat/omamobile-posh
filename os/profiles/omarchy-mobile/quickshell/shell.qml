// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Layouts
import Quickshell
import Quickshell.Io
import Quickshell.Wayland
import "plugins/omamobile.omesh" as OmeshPlugin

// Omarchy Mobile Shell — Top Status Bar, Pull-Down Quick Settings Drawer,
// Home Mesh Card, and Bottom Touch Dock powered by `omamobile.omesh`.
ShellRoot {
    id: root

    property string currentTime: Qt.formatTime(new Date(), "HH:mm")
    property string batteryText: "100%"
    property bool quickSettingsOpen: false
    property bool homeCardVisible: false

    // Shared reactive omesh daemon service (polls every 3s)
    OmeshPlugin.OmeshService {
        id: omeshService
    }

    // Update wall clock every 15 seconds
    Timer {
        interval: 15000
        running: true
        repeat: true
        onTriggered: root.currentTime = Qt.formatTime(new Date(), "HH:mm")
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
        onTriggered: batteryProbe.running = true
    }

    function launchApp(cmd) {
        launcherProc.command = cmd
        launcherProc.running = true
    }

    Process {
        id: launcherProc
    }

    // -----------------------------------------------------------------------
    // Top Mobile Status Bar (>=44px touch height, hosts omamobile.omesh BarPill)
    // -----------------------------------------------------------------------
    PanelWindow {
        id: topBar
        anchors {
            top: true
            left: true
            right: true
        }
        implicitHeight: 44
        color: "#e60b0f12" // Translucent obsidian

        RowLayout {
            anchors.fill: parent
            anchors.leftMargin: 14
            anchors.rightMargin: 14
            spacing: 10

            // Clock (tap toggles quick settings drawer)
            Text {
                text: root.currentTime
                color: "#ecfdf5"
                font.pixelSize: 15
                font.bold: true

                TapHandler {
                    onTapped: root.quickSettingsOpen = !root.quickSettingsOpen
                }
            }

            Item {
                Layout.fillWidth: true
                Layout.fillHeight: true

                TapHandler {
                    onTapped: root.quickSettingsOpen = !root.quickSettingsOpen
                }
            }

            // First-class omamobile.omesh live transport pill
            OmeshPlugin.BarPill {
                service: omeshService
            }

            // Battery readout (tap toggles quick settings drawer)
            Text {
                text: root.batteryText
                color: "#a7f3d0"
                font.pixelSize: 13
                font.bold: true

                TapHandler {
                    onTapped: root.quickSettingsOpen = !root.quickSettingsOpen
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Pull-Down Quick Settings Sheet (`omamobile.omesh` QuickSettingsTile)
    // -----------------------------------------------------------------------
    PanelWindow {
        id: quickSettingsDrawer
        visible: root.quickSettingsOpen
        anchors {
            top: true
            left: true
            right: true
        }
        margins.top: 48
        margins.left: 12
        margins.right: 12
        implicitHeight: qsTile.implicitHeight + 12
        color: "transparent"

        OmeshPlugin.QuickSettingsTile {
            id: qsTile
            anchors.horizontalCenter: parent.horizontalCenter
            width: Math.min(parent.width, 380)
            service: omeshService
        }
    }

    // -----------------------------------------------------------------------
    // Home Screen Mesh Widget Overlay (`omamobile.omesh` HomeWidget)
    // -----------------------------------------------------------------------
    PanelWindow {
        id: homeOverlay
        visible: root.homeCardVisible
        anchors {
            bottom: true
            left: true
            right: true
        }
        margins.bottom: 74
        margins.left: 12
        margins.right: 12
        implicitHeight: homeWidget.implicitHeight + 12
        color: "transparent"

        OmeshPlugin.HomeWidget {
            id: homeWidget
            anchors.horizontalCenter: parent.horizontalCenter
            width: Math.min(parent.width, 380)
            service: omeshService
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
                    { label: "Chat",     action: "chat" },
                    { label: "Mesh",     action: "home" },
                    { label: "Terminal", cmd: ["ghostty"] },
                    { label: "Files",    cmd: ["nautilus"] },
                    { label: "QS",       action: "qs" }
                ]

                delegate: Rectangle {
                    required property var modelData
                    Layout.fillWidth: true
                    Layout.preferredHeight: 46
                    radius: 12
                    color: dockTap.pressed ? "#065f46" : "#111827"
                    border.color: (modelData.action === "qs" && root.quickSettingsOpen)
                        || (modelData.action === "home" && root.homeCardVisible)
                        ? "#10b981" : "#1f2937"
                    border.width: 1

                    Text {
                        anchors.centerIn: parent
                        text: modelData.label
                        color: "#ecfdf5"
                        font.pixelSize: 13
                        font.bold: true
                    }

                    TapHandler {
                        id: dockTap
                        gesturePolicy: TapHandler.DragThreshold
                        cursorShape: Qt.PointingHandCursor
                        onTapped: {
                            if (modelData.action === "chat") {
                                omeshService.openChat()
                            } else if (modelData.action === "home") {
                                root.homeCardVisible = !root.homeCardVisible
                            } else if (modelData.action === "qs") {
                                root.quickSettingsOpen = !root.quickSettingsOpen
                            } else if (modelData.cmd) {
                                root.launchApp(modelData.cmd)
                            }
                        }
                    }
                }
            }
        }
    }
}
