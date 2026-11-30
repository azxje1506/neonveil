import SwiftUI
import AppKit
import GhostlineCore

@main
struct GhostlineApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var model = AppModel()

    var body: some Scene {
        Window("NeonVeil", id: "main") {
            MainView()
                .environmentObject(model)
                .preferredColorScheme(.dark)
        }
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }

        MenuBarExtra {
            SimpleView(context: .menuBar)
                .environmentObject(model)
        } label: {
            Image(systemName: model.connected ? "network.badge.shield.half.filled" : "network")
        }
        .menuBarExtraStyle(.window)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Closing the window keeps protection running (the service is separate) and keeps the menu bar icon.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

struct StateBadge: View {
    var state: ConnectionState?
    var reachable: Bool

    var body: some View {
        let (label, color): (String, Color) = {
            guard reachable, let state else { return (tr("OFFLINE"), Theme.dim) }
            switch state {
            case .connected: return (tr("PROTECTED"), Theme.neon)
            case .connecting: return (tr("CONNECTING"), Theme.warn)
            case .disconnecting: return (tr("STOPPING"), Theme.warn)
            case .error: return (tr("ERROR"), Theme.danger)
            case .disconnected: return (tr("UNPROTECTED"), Theme.dim)
            }
        }()
        HStack(spacing: 6) {
            Circle().fill(color).frame(width: 8, height: 8).shadow(color: color, radius: 4)
            Text(label).font(Theme.mono(10, .bold)).foregroundStyle(color)
        }
    }
}
