import QtQuick
import Quickshell
import Quickshell.Io
import Quickshell.Wayland
ShellRoot {
 id: root
 property string primary: ""
 Process {
  id: outputs
  command: ["/usr/bin/kscreen-doctor","-j"]
  running: true
  stdout: StdioCollector {
   onStreamFinished: {
    const best=JSON.parse(text).outputs.find(o=>o.enabled && o.priority===1)
    root.primary=best ? best.name : ""
   }
  }
 }
 Connections { target: Quickshell; function onScreensChanged() { refresh.restart() } }
 Timer { id: refresh; interval: 500; onTriggered: outputs.running=true }
 Process {
  id: worker
  command: ["/usr/bin/python3","-B",Quickshell.shellDir+"/alerts.py"]
  running: true
  stdinEnabled: true
  stdout: SplitParser { onRead: data=>panel.receive(JSON.parse(data)) }
  onExited: Qt.quit()
 }
 PanelWindow {
  id: panel
  screen: Quickshell.screens.find(s=>s.name===root.primary) ?? Quickshell.screens[0]
  anchors { top: true; left: true }
  margins { top: 24; left: 24 }
  implicitWidth: Math.min(720,screen ? screen.width-48 : 720)
  implicitHeight: 140
  exclusionMode: ExclusionMode.Ignore
  WlrLayershell.layer: WlrLayer.Overlay
  WlrLayershell.keyboardFocus: WlrKeyboardFocus.None
  WlrLayershell.namespace: "stink-sentry-transmission"
  color: "transparent"
  visible: false
  property var msg: ({})
  property bool thanked: false
  readonly property string level: msg.level || ""
  readonly property color accent: ["lost","critical"].includes(level) ? "#ff625a" : level==="warning" ? "#ffc263" : "#72edac"
  function send(action) { worker.write(action+" "+msg.id+"\n") }
  function receive(m) {
   if (visible && m.id && m.id===msg.id && !leave.running) { msg=m; return }
   expire.stop(); confirm.stop(); enter.stop(); leave.stop()
   if (!m.id) { if (visible) leave.start(); return }
   msg=m; thanked=false; visible=true; enter.start()
  }
  Timer { id: expire; onTriggered: panel.send("timeout") }
  Timer { id: confirm; interval: 750; onTriggered: panel.send("ack") }
  NumberAnimation {
   id: enter; target: slab; property: "x"; from: -panel.width; to: 0
   duration: 220; easing.type: Easing.OutCubic
   onFinished: {
    if (!panel.visible || !panel.screen) return
    console.log("SENTRY ready",panel.screen.name,panel.width,panel.height,panel.level)
    panel.send("shown")
    if (!["lost","critical"].includes(panel.level)) {
     expire.interval=panel.level==="warning" ? 12000 : 5000
     expire.start()
    }
   }
  }
  NumberAnimation {
   id: leave; target: slab; property: "x"; to: -panel.width
   duration: 180; easing.type: Easing.InCubic
   onFinished: panel.visible=false
  }
  component Mono: Text {
   font.family: "monospace"; font.pixelSize: 13
   textFormat: Text.PlainText
   color: panel.accent
   elide: Text.ElideRight
  }
  Rectangle {
   id: slab
   width: panel.width; height: 140
   color: "#07100e"; border.color: panel.accent
   Rectangle { width: 4; height: 140; color: panel.accent }
   Rectangle {
    id: criticalPulse
    anchors.fill: parent
    color: "transparent"
    border.width: 3
    border.color: "#ff3028"
    visible: panel.visible && !panel.thanked && !leave.running && ["critical", "lost"].includes(panel.level)
    opacity: 0
    SequentialAnimation on opacity {
     running: criticalPulse.visible
     loops: Animation.Infinite
     onStopped: criticalPulse.opacity = 0
     NumberAnimation { from: 0.08; to: 1; duration: 380; easing.type: Easing.InOutSine }
     NumberAnimation { from: 1; to: 0.08; duration: 620; easing.type: Easing.InOutSine }
    }
   }
   Rectangle { width: 40; height: 138; x: 4; y: 1; opacity: .11
    gradient: Gradient { orientation: Gradient.Horizontal
     GradientStop { position: 0; color: panel.accent }
     GradientStop { position: 1; color: "transparent" }
    }
   }
   Mono { x: 18; y: 8; font.bold: true
    text: "STINK.SENTRY // "+(panel.thanked ? "ACK_RECEIVED" : ({"notice":"01 / NOTICE","warning":"02 / WARNING","critical":"03 / CRIT","lost":"04 / SIGNAL LOST","recovery":"00 / RECOVERY"}[panel.level] || ""))
   }
   Mono { anchors.right: parent.right; anchors.rightMargin: 18; y: 8
    text: panel.thanked ? "" : panel.msg.active ? "● ACTIVE" : "● EVENT" }
   Repeater { model: [30,107]
    Rectangle { x: 18; y: modelData; width: slab.width-36; height: 1; color: panel.accent; opacity: .42 }
   }
   Mono { x: 18; y: 36; width: slab.width-36; font.pixelSize: 19; font.bold: true; color: "#edf7f2"
    text: panel.thanked ? "Transmission terminated. Monitoring continues. █" : panel.msg.title || "" }
   Mono { x: 18; y: 61; color: "#c1cec8"; visible: !panel.thanked
    text: panel.level==="lost" ? "Collector heartbeat missing or stale." :
          panel.level==="recovery" ? "Restoration confirmed by the collector." :
          panel.msg.title==="NETWORK DEFENCE DEGRADED" ? "Reputation enforcement incomplete or unverified." :
          "Open the console for evidence and current status." }
   Mono { x: 18; y: 84; visible: !panel.thanked
    text: ":: INCIDENT "+String(panel.msg.id || 0).padStart(5,"0")+" / "+(panel.level==="recovery" ? "RESTORED" : "REVIEW REQUIRED")+"    × "+(panel.msg.count || 1) }
   Repeater { model: ["ACKNOWLEDGE","OPEN CONSOLE"]
    Mono {
     y: 115; x: index ? slab.width-width-18 : 18
     visible: !panel.thanked; text: "[ "+modelData+" ]"; font.bold: true
     color: tap.containsMouse ? "white" : panel.accent
     MouseArea { id: tap; anchors.fill: parent; anchors.margins: -6; hoverEnabled: true
      onClicked: {
       if (index) panel.send("open")
       else { expire.stop(); panel.thanked=true; confirm.start() }
      }
     }
    }
   }
   Rectangle { width: parent.width; height: 2; y: parent.height*(1+slab.x/parent.width); visible: enter.running; color: panel.accent; opacity: .4 }
  }
 }
}
