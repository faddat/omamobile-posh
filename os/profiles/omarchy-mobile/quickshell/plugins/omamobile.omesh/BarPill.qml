// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Layouts

// Sleek obsidian + emerald top-bar status pill for `omamobile.omesh`.
// Shows live radio badge (LAN / USB / RELAY / SWARM) + pulsing emerald dot;
// tap to open Omamobile Chat in Wayland app mode.
Item {
    id: pillRoot

    property var service: null
    property bool compact: false

    readonly property string badgeText: service ? service.activeTransport : "SWARM"
    readonly property color badgeColor: service ? service.transportColor : "#10b981"
    readonly property bool isOnline: service ? service.online : false
    readonly property int pendingCount: service ? service.outboxPending : 0

    implicitHeight: 32
    implicitWidth: Math.max(76, pillFrame.implicitWidth)

    Rectangle {
        id: pillFrame
        anchors.centerIn: parent
        height: 28
        implicitWidth: pillContent.implicitWidth + 20
        width: implicitWidth
        radius: 14
        color: tap.pressed ? "#064e3b" : "#111827"
        border.color: pillRoot.badgeColor
        border.width: 1

        Behavior on color { ColorAnimation { duration: 120 } }
        Behavior on border.color { ColorAnimation { duration: 180 } }

        RowLayout {
            id: pillContent
            anchors.centerIn: parent
            spacing: 6

            // Pulsing live status dot
            Item {
                width: 10
                height: 10

                Rectangle {
                    id: pulseHalo
                    anchors.centerIn: parent
                    width: 10
                    height: 10
                    radius: 5
                    color: pillRoot.badgeColor
                    opacity: pillRoot.isOnline ? 0.35 : 0.0

                    SequentialAnimation on scale {
                        running: pillRoot.isOnline
                        loops: Animation.Infinite
                        NumberAnimation { from: 0.9; to: 1.55; duration: 950; easing.type: Easing.InOutSine }
                        NumberAnimation { from: 1.55; to: 0.9; duration: 950; easing.type: Easing.InOutSine }
                    }

                    SequentialAnimation on opacity {
                        running: pillRoot.isOnline
                        loops: Animation.Infinite
                        NumberAnimation { from: 0.45; to: 0.08; duration: 950; easing.type: Easing.InOutSine }
                        NumberAnimation { from: 0.08; to: 0.45; duration: 950; easing.type: Easing.InOutSine }
                    }
                }

                Rectangle {
                    anchors.centerIn: parent
                    width: 7
                    height: 7
                    radius: 3.5
                    color: pillRoot.badgeColor
                }
            }

            Text {
                text: pillRoot.badgeText
                color: "#ecfdf5"
                font.pixelSize: 11
                font.bold: true
                font.letterSpacing: 0.6
                textFormat: Text.PlainText
            }

            // Optional queued outbox counter badge
            Rectangle {
                visible: pillRoot.pendingCount > 0 && !pillRoot.compact
                radius: 7
                color: "#065f46"
                implicitHeight: 15
                implicitWidth: Math.max(16, pendingTxt.implicitWidth + 8)

                Text {
                    id: pendingTxt
                    anchors.centerIn: parent
                    text: String(pillRoot.pendingCount)
                    color: "#a7f3d0"
                    font.pixelSize: 10
                    font.bold: true
                    textFormat: Text.PlainText
                }
            }
        }
    }

    TapHandler {
        id: tap
        gesturePolicy: TapHandler.DragThreshold
        cursorShape: Qt.PointingHandCursor
        onTapped: {
            if (pillRoot.service) {
                pillRoot.service.openChat()
            }
        }
    }
}
