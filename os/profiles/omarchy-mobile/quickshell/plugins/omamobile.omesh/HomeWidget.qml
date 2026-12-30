// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Layouts

// Home screen card for `omamobile.omesh`.
// Shows truncated Account ID, active transport, nearby LAN peers count,
// and 1-tap Open Omamobile Chat + Drop File buttons.
Rectangle {
    id: homeCard

    property var service: null

    readonly property string displayName: service ? service.displayName : "Omamobile"
    readonly property string accountId: service ? service.shortEndpointId : "initializing…"
    readonly property string transport: service ? service.activeTransport : "SWARM"
    readonly property color accentColor: service ? service.transportColor : "#10b981"
    readonly property int lanPeers: service ? service.lanPeerCount : 0
    readonly property int outboxCount: service ? service.outboxPending : 0
    readonly property bool isRelayOnly: service ? service.relayOnly : false

    implicitWidth: 340
    implicitHeight: layout.implicitHeight + 28
    radius: 18
    color: "#e60b0f12"
    border.color: "#10b98155"
    border.width: 1

    ColumnLayout {
        id: layout
        anchors.fill: parent
        anchors.margins: 14
        spacing: 12

        // Identity & active transport header
        RowLayout {
            Layout.fillWidth: true
            spacing: 10

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2

                Text {
                    text: homeCard.displayName
                    color: "#ecfdf5"
                    font.pixelSize: 16
                    font.bold: true
                    elide: Text.ElideRight
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                }

                Text {
                    text: "ID: " + homeCard.accountId
                    color: "#6ee7b7"
                    font.pixelSize: 12
                    font.family: "monospace"
                    elide: Text.ElideMiddle
                    Layout.fillWidth: true
                    textFormat: Text.PlainText
                }
            }

            Rectangle {
                radius: 12
                color: "#111827"
                border.color: homeCard.accentColor
                border.width: 1
                implicitHeight: 28
                implicitWidth: transportRow.implicitWidth + 16

                RowLayout {
                    id: transportRow
                    anchors.centerIn: parent
                    spacing: 6

                    Rectangle {
                        width: 7
                        height: 7
                        radius: 3.5
                        color: homeCard.accentColor
                    }

                    Text {
                        text: homeCard.transport
                        color: "#ecfdf5"
                        font.pixelSize: 11
                        font.bold: true
                        font.letterSpacing: 0.6
                        textFormat: Text.PlainText
                    }
                }
            }
        }

        // Live telemetry chips: Nearby LAN Peers + Privacy + Outbox
        RowLayout {
            Layout.fillWidth: true
            spacing: 8

            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 34
                radius: 10
                color: "#111827"

                Text {
                    anchors.centerIn: parent
                    text: "LAN Peers: " + homeCard.lanPeers
                    color: homeCard.lanPeers > 0 ? "#a7f3d0" : "#9ca3af"
                    font.pixelSize: 12
                    font.bold: true
                    textFormat: Text.PlainText
                }
            }

            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 34
                radius: 10
                color: "#111827"

                Text {
                    anchors.centerIn: parent
                    text: homeCard.outboxCount > 0
                        ? ("Queued: " + homeCard.outboxCount)
                        : (homeCard.isRelayOnly ? "Relay Only" : "Direct + Swarm")
                    color: homeCard.isRelayOnly ? "#fcd34d" : "#a7f3d0"
                    font.pixelSize: 12
                    font.bold: true
                    textFormat: Text.PlainText
                }
            }
        }

        // 1-tap Primary Buttons (>=48px touch height)
        RowLayout {
            Layout.fillWidth: true
            spacing: 10

            // Open Omamobile Chat
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 48
                radius: 12
                color: chatTap.pressed ? "#047857" : "#059669"
                border.color: "#10b981"
                border.width: 1

                Behavior on color { ColorAnimation { duration: 120 } }

                Text {
                    anchors.centerIn: parent
                    text: "Open Omamobile Chat"
                    color: "#ffffff"
                    font.pixelSize: 13
                    font.bold: true
                    textFormat: Text.PlainText
                }

                TapHandler {
                    id: chatTap
                    gesturePolicy: TapHandler.DragThreshold
                    cursorShape: Qt.PointingHandCursor
                    onTapped: {
                        if (homeCard.service) {
                            homeCard.service.openChat()
                        }
                    }
                }
            }

            // Drop File
            Rectangle {
                Layout.preferredWidth: 106
                Layout.preferredHeight: 48
                radius: 12
                color: dropTap.pressed ? "#064e3b" : "#111827"
                border.color: "#10b981"
                border.width: 1

                Behavior on color { ColorAnimation { duration: 120 } }

                Text {
                    anchors.centerIn: parent
                    text: "Drop File"
                    color: "#ecfdf5"
                    font.pixelSize: 13
                    font.bold: true
                    textFormat: Text.PlainText
                }

                TapHandler {
                    id: dropTap
                    gesturePolicy: TapHandler.DragThreshold
                    cursorShape: Qt.PointingHandCursor
                    onTapped: {
                        if (homeCard.service) {
                            homeCard.service.openDropFile()
                        }
                    }
                }
            }
        }
    }
}
