import Foundation
import SwiftUI
import AppKit
import UniformTypeIdentifiers
import GhostlineCore

enum AppSection: String, CaseIterable, Identifiable {
    case dashboard, servers, rules, dpi, proxy, network, tools, logs, settings
    var id: String { rawValue }

    var icon: String {
        switch self {
        case .dashboard: return "gauge.with.dots.needle.67percent"
        case .servers: return "server.rack"
        case .rules: return "list.bullet.rectangle"
        case .dpi: return "scissors"
        case .proxy: return "arrow.triangle.branch"
        case .network: return "wifi.router"
        case .tools: return "wrench.and.screwdriver"
        case .logs: return "terminal"
        case .settings: return "gearshape"
        }
    }

    var title: String {
        switch self {
        case .dashboard: return tr("Dashboard")
        case .servers: return tr("Servers")
        case .rules: return tr("Rules & lists")
        case .dpi: return tr("DPI bypass")
        case .proxy: return tr("Proxy")
        case .network: return tr("LAN DNS")
        case .tools: return tr("Tools")
        case .logs: return tr("Logs")
        case .settings: return tr("Settings")
        }
    }

    static let simple: [AppSection] = [.dashboard, .settings]
}

@MainActor
final class AppModel: ObservableObject {
    @Published var status: DaemonStatus?
    @Published var settings = GhostlineCore.Settings()          // last saved (from daemon)
    @Published var draft = GhostlineCore.Settings()             // being edited
    @Published var installed = DaemonInstaller.isInstalled
    @Published var reachable = false
    @Published var daemonVersion: String?
    @Published var busy = false
    @Published var busyLabel = ""
    @Published var toast: String?
    @Published var section: AppSection = .dashboard

    @Published var scanResults: [ScanResult] = []
    @Published var lookupReport: LookupReport?
    @Published var logs: [String] = []
    @Published var queries: [QueryLogEntry] = []
    @Published var cleanIPs: [CleanIPResult] = []
    @Published var autotune: [AutotuneResult] = []
    @Published var connections: [ProxyConnectionInfo] = []
    @Published var testOutput = ""

    private var pollTask: Task<Void, Never>?
    private var loadedSettings = false
    private var pollCount = 0
    private var pendingApply = false

    init() {
        L10n.language = .vi
        startPolling()
    }

    var dirty: Bool { loadedSettings && draft != settings }
    var connected: Bool { status?.state == .connected }
    var needsUpdate: Bool {
        guard let v = daemonVersion else { return false }
        return !v.contains(GhostlineVersion)
    }

    // MARK: IPC

    nonisolated func send(_ req: IPCRequest, timeout: Int = 60) async throws -> IPCResponse {
        try await Task.detached(priority: .userInitiated) {
            try IPCClient.send(req, timeoutSeconds: timeout)
        }.value
    }

    func startPolling() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refreshStatus()
                try? await Task.sleep(nanoseconds: 1_500_000_000)
            }
        }
    }

    func refreshStatus() async {
        installed = DaemonInstaller.isInstalled
        do {
            let r = try await send(IPCRequest(command: .status), timeout: 5)
            status = r.status
            if !reachable {
                reachable = true
                if let p = try? await send(IPCRequest(command: .ping), timeout: 5) {
                    daemonVersion = p.text
                }
            }
            pollCount += 1
            if !loadedSettings || (pollCount % 8 == 0 && !dirty && !busy) { await loadSettings() }
        } catch {
            reachable = false
            status = nil
        }
    }

    func loadSettings() async {
        do {
            let r = try await send(IPCRequest(command: .getSettings), timeout: 10)
            if let s = r.settings {
                settings = s
                draft = s
                loadedSettings = true
                L10n.language = s.language
                objectWillChange.send()
            }
        } catch {
            show(error)
        }
    }

    func show(_ error: Error) {
        let msg = (error as? LocalizedError)?.errorDescription ?? "\(error)"
        toast = "⚠︎ " + msg
    }

    func show(_ message: String) {
        toast = message
    }

    private func run(_ label: String, _ work: @escaping () async throws -> Void) {
        guard !busy else { return }
        busy = true
        busyLabel = label
        Task {
            do { try await work() } catch { show(error) }
            busy = false
            busyLabel = ""
            if pendingApply {
                pendingApply = false
                applyDraft()
            }
        }
    }

    // MARK: actions

    func toggleConnection() {
        if connected { disconnect() } else { connect() }
    }

    func connect() {
        run(tr("Connecting…")) {
            if self.dirty { try await self.saveDraftNow() }
            let r = try await self.send(IPCRequest(command: .connect), timeout: 120)
            self.status = r.status
            if let e = r.status?.lastError, r.status?.state != .connected { self.show("⚠︎ " + e) }
        }
    }

    func disconnect() {
        run(tr("Disconnecting…")) {
            let r = try await self.send(IPCRequest(command: .disconnect), timeout: 60)
            self.status = r.status
        }
    }

    private func saveDraftNow() async throws {
        let r = try await send(IPCRequest(command: .setSettings, settings: draft), timeout: 120)
        if let s = r.settings {
            settings = s
            draft = s
        }
        if let st = r.status { status = st }
        L10n.language = settings.language
        objectWillChange.send()
    }

    func applyDraft() {
        if busy { pendingApply = true; return }
        run(tr("Applying…")) {
            try await self.saveDraftNow()
            self.show(tr("Settings applied"))
        }
    }

    func revertDraft() {
        draft = settings
    }

    /// Change + save immediately (for simple toggles).
    func update(_ f: (inout GhostlineCore.Settings) -> Void) {
        f(&draft)
        applyDraft()
    }

    func setLanguage(_ l: AppLanguage) {
        draft.language = l
        L10n.language = l
        objectWillChange.send()
        applyDraft()
    }

    func install() {
        run(tr("Installing service…")) {
            try await DaemonInstaller.install()
            for _ in 0..<20 {
                try await Task.sleep(nanoseconds: 500_000_000)
                await self.refreshStatus()
                if self.reachable { break }
            }
            self.daemonVersion = nil
            self.reachable = false
            await self.refreshStatus()
            self.show(self.reachable ? tr("Service installed") : tr("Service installed but not responding yet"))
        }
    }

    func uninstall() {
        run(tr("Removing service…")) {
            try await DaemonInstaller.uninstall()
            self.installed = DaemonInstaller.isInstalled
            self.reachable = false
            self.status = nil
            self.loadedSettings = false
            self.show(tr("Service removed, DNS restored"))
        }
    }

    func emergencyRestore() {
        run(tr("Restoring DNS…")) {
            if self.reachable {
                _ = try await self.send(IPCRequest(command: .restoreDNS), timeout: 60)
            } else {
                try await DaemonInstaller.emergencyRestore()
            }
            self.show(tr("DNS restored"))
        }
    }

    func scan() {
        run(tr("Scanning servers…")) {
            let r = try await self.send(IPCRequest(command: .scan), timeout: 180)
            self.scanResults = r.scan ?? []
        }
    }

    func lookup(_ domain: String, _ type: String) {
        run(tr("Looking up…")) {
            let r = try await self.send(IPCRequest(command: .lookup, text: domain, text2: type), timeout: 90)
            self.lookupReport = r.lookup
        }
    }

    func leakCheck() {
        run(tr("Checking for leaks…")) {
            let r = try await self.send(IPCRequest(command: .leakCheck), timeout: 30)
            if let l = r.leak { self.status?.leak = l; self.show(l.passed ? tr("No DNS leak detected") : "⚠︎ " + l.details) }
        }
    }

    func loadLogs() {
        Task {
            if let r = try? await send(IPCRequest(command: .logs, number: 800), timeout: 10) { logs = r.logs ?? [] }
            if let r = try? await send(IPCRequest(command: .queries, number: 800), timeout: 10) { queries = r.queries ?? [] }
        }
    }

    func clearQueries() {
        Task {
            _ = try? await send(IPCRequest(command: .clearQueries), timeout: 10)
            queries = []
        }
    }

    func refreshLists() {
        run(tr("Updating lists…")) {
            if self.dirty { try await self.saveDraftNow() }
            let r = try await self.send(IPCRequest(command: .refreshLists), timeout: 600)
            if let s = r.settings { self.settings = s; self.draft = s }
        }
    }

    func findCleanIPs(count: Int) {
        run(tr("Testing Cloudflare IPs…")) {
            let r = try await self.send(IPCRequest(command: .cleanIP, number: count), timeout: 600)
            self.cleanIPs = r.cleanIPs ?? []
        }
    }

    func runAutotune(domains: String) {
        run(tr("Auto-tuning DPI strategy…")) {
            if self.dirty { try await self.saveDraftNow() }
            let r = try await self.send(IPCRequest(command: .autotune, text: domains), timeout: 600)
            self.autotune = r.autotune ?? []
        }
    }

    func useStrategy(_ s: DesyncStrategy) {
        update { $0.dpi.strategy = s }
    }

    func testDomain(_ d: String) {
        run(tr("Testing…")) {
            if self.dirty { try await self.saveDraftNow() }
            let r = try await self.send(IPCRequest(command: .testDomain, text: d), timeout: 120)
            self.testOutput = r.text ?? ""
        }
    }

    func clearDetected() {
        Task {
            if let r = try? await send(IPCRequest(command: .clearDetected), timeout: 10) { status = r.status }
        }
    }

    func loadConnections() {
        Task {
            if let r = try? await send(IPCRequest(command: .proxyConnections), timeout: 10) { connections = r.connections ?? [] }
        }
    }

    // MARK: backup

    func exportBackup() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "ghostline-backup.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let data = try JSONCoding.encoder(pretty: true).encode(settings.exportable())
            try data.write(to: url)
            show(tr("Backup saved"))
        } catch { show(error) }
    }

    func importBackup() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let data = try Data(contentsOf: url)
            let s = try JSONCoding.decoder().decode(GhostlineCore.Settings.self, from: data).sanitizedImport()
            draft = s
            applyDraft()
        } catch { show(error) }
    }
}
