// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Layouts

// Pull-down Quick Settings card for `omamobile.omesh`.
// Provides 1-tap `Relay Only` privacy toggle, `Sync Swarm` trigger,
// and live multi-radio health rows with >=44px mobile touch targets.
Rectangle {
    id: qsCard

    property var service: null

    readonly property bool isRelayOnly: service ? service.relayOnly : false
    readonly property bool isSyncing: service ? service.syncing : false
    readonly property bool isToggling: service ? service.togglingPrivacy : false
    readonly property string activeTransport: service ? service.activeTransport : "SWARM"
    readonly property color accentColor: service ? service.transportColor : "#10b981"
    readonly property int outboxCount: service ? service.outboxPending : 0
    readonly property var transportList: service ? service.transports : []

    implicitWidth: 340
    implicitHeight: cardColumn.implicitHeight + 28
    radius: 16
    color: "#f00b0f12"
    border.color: "#1f2937"
    border.width: 1

    ColumnLayout {
        id: cardColumn
        anchors.fill: parent
        anchors.margins: 14
        spacing: 12

        // Header row: title + live active transport pill
        RowLayout {
            Layout.fillWidth: true
            spacing: 8

            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2

                Text {
                    text: "Omamobile Mesh"
                    color: "#ecfdf5"
                    font.pixelSize: 15
                    font.bold: true
                    textFormat: Text.PlainText
                }

                Text {
                    text: qsCard.outboxCount > 0
                        ? (qsCard.outboxCount + " queued for delivery")
                        : (qsCard.isRelayOnly ? "Relay Only privacy active" : "Multi-radio cascade active")
                    color: "#9ca3af"
                    font.pixelSize: 12
                    textFormat: Text.PlainText
                }
            }

            Rectangle {
                radius: 10
                color: "#111827"
                border.color: qsCard.accentColor
                border.width: 1
                implicitHeight: 26
                implicitWidth: transportBadge.implicitWidth + 16

                Text {
                    id: transportBadge
                    anchors.centerIn: parent
                    text: qsCard.activeTransport
                    color: "#ecfdf5"
                    font.pixelSize: 11
                    font.bold: true
                    font.letterSpacing: 0.6
                    textFormat: Text.PlainText
                }
            }
        }

        // Primary 1-tap action tiles (Relay Only + Sync Swarm)
        RowLayout {
            Layout.fillWidth: true
            spacing: 10

            // 1-tap Relay Only privacy toggle
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 52
                radius: 12
                color: privacyTap.pressed
                    ? "#064e3b"
                    : (qsCard.isRelayOnly ? "#065f46" : "#111827")
                border.color: qsCard.isRelayOnly ? "#10b981" : "#374151"
                border.width: 1
                opacity: qsCard.isToggling ? 0.65 : 1.0

                Behavior on color { ColorAnimation { duration: 140 } }

                ColumnLayout {
                    anchors.centerIn: parent
                    spacing: 2

                    Text {
                        Layout.alignment: Qt.AlignHCenter
                        text: "Relay Only"
                        color: "#ecfdf5"
                        font.pixelSize: 13
                        font.bold: true
                        textFormat: Text.PlainText
                    }

                    Text {
                        Layout.alignment: Qt.AlignHCenter
                        text: qsCard.isToggling
                            ? "Updating…"
                            : (qsCard.isRelayOnly ? "ON · IP hidden" : "OFF · Direct LAN")
                        color: qsCard.isRelayOnly ? "#a7f3d0" : "#9ca3af"
                        font.pixelSize: 11
                        textFormat: Text.PlainText
                    }
                }

                TapHandler {
                    id: privacyTap
                    gesturePolicy: TapHandler.DragThreshold
                    cursorShape: Qt.PointingHandCursor
                    onTapped: {
                        if (qsCard.service) {
                            qsCard.service.togglePrivacy()
                        }
                    }
                }
            }

            // 1-tap Sync Swarm action
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 52
                radius: 12
                color: syncTap.pressed ? "#064e3b" : "#111827"
                border.color: qsCard.isSyncing ? "#38bdf8" : "#374151"
                border.width: 1

                Behavior on color { ColorAnimation { duration: 140 } }

                ColumnLayout {
                    anchors.centerIn: parent
                    spacing: 2

                    Text {
                        Layout.alignment: Qt.AlignHCenter
                        text: "Sync Swarm"
                        color: "#ecfdf5"
                        font.pixelSize: 13
                        font.bold: true
                        textFormat: Text.PlainText
                    }

                    Text {
                        Layout.alignment: Qt.AlignHCenter
                        text: qsCard.isSyncing
                            ? "Syncing…"
                            : (qsCard.service && qsCard.service.swarmEnabled ? "Swarm ready" : "Pull inbox")
                        color: qsCard.isSyncing ? "#7dd3fc" : "#9ca3af"
                        font.pixelSize: 11
                        textFormat: Text.PlainText
                    }
                }

                TapHandler {
                    id: syncTap
                    gesturePolicy: TapHandler.DragThreshold
                    cursorShape: Qt.PointingHandCursor
                    onTapped: {
                        if (qsCard.service) {
                            qsCard.service.syncSwarm()
                        }
                    }
                }
            }
        }

        // Divider
        Rectangle {
            Layout.fillWidth: true
            height: 1
            color: "#1f2937"
        }

        // Live radio health rows
        ColumnLayout {
            Layout.fillWidth: true
            spacing: 6

            Repeater {
                model: qsCard.transportList

                delegate: Rectangle {
                    required property var modelData
                    Layout.fillWidth: true
                    Layout.preferredHeight: 34
                    radius: 8
                    color: "#0f172a"

                    RowLayout {
                        anchors.fill: parent
                        anchors.leftMargin: 10
                        anchors.rightMargin: 10
                        spacing: 8

                        Rectangle {
                            width: 8
                            height: 8
                            radius: 4
                            color: modelData.available ? "#10b981" : "#4b5563"
                        }

                        Text {
                            text: modelData.label || modelData.kind
                            color: modelData.available ? "#ecfdf5" : "#9ca3af"
                            font.pixelSize: 12
                            font.bold: modelData.available
                            textFormat: Text.PlainText
                        }

                        Item { Layout.fillWidth: true }

                        Text {
                            text: {
                                if (!modelData.available) return modelData.detail || "Offline"
                                if (modelData.rttMs !== null && modelData.rttMs !== undefined) {
                                    return modelData.rttMs + " ms"
                                }
                                return modelData.detail || "Ready"
                            }
                            color: modelData.available ? "#a7f3d0" : "#6b7280"
                            font.pixelSize: 11
                            elide: Text.ElideRight
                            Layout.maximumWidth: 140
                            textFormat: Text.PlainText
                        }
                    }
                }
            }
        }
    }
}
