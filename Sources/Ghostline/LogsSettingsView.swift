import SwiftUI
import AppKit
import GhostlineCore

struct LogsView: View {
    @EnvironmentObject var model: AppModel
    @State private var tab = 0
    @State private var filter = ""
    let timer = Timer.publish(every: 3, on: .main, in: .common).autoconnect()

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Picker("", selection: $tab) {
                    Text(tr("Service log")).tag(0)
                    Text(tr("Query log")).tag(1)
                }
                .pickerStyle(.segmented).labelsHidden().frame(width: 320)
                TextField(tr("Filter"), text: $filter).textFieldStyle(.roundedBorder)
                Button(tr("Refresh")) { model.loadLogs() }.buttonStyle(NeonButtonStyle(color: Theme.cyan))
                if tab == 1 { Button(tr("Clear")) { model.clearQueries() }.buttonStyle(NeonButtonStyle(color: Theme.dim)) }
            }
            if tab == 0 {
                Panel("ghostlined") {
                    let lines = model.logs.filter { filter.isEmpty || $0.localizedCaseInsensitiveContains(filter) }
                    Text(lines.suffix(400).joined(separator: "\n"))
                        .font(Theme.mono(11)).foregroundStyle(Theme.neon.opacity(0.9))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                Panel(tr("Queries (memory only)")) {
                    if !model.draft.queryLogEnabled {
                        HintText(tr("The query log is off. Enable it in Rules & lists → Blocking."))
                    }
                    let rows = model.queries.filter { filter.isEmpty || $0.domain.localizedCaseInsensitiveContains(filter) }
                    ForEach(rows.prefix(400)) { q in
                        HStack {
                            Text(q.time.formatted(date: .omitted, time: .standard)).foregroundStyle(Theme.dim).frame(width: 80, alignment: .leading)
                            Text(q.type).foregroundStyle(Theme.dim).frame(width: 50, alignment: .leading)
                            Text(q.domain).lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .leading)
                            Text(q.action).foregroundStyle(color(q.action)).frame(width: 70, alignment: .leading)
                            Text(q.upstream).foregroundStyle(Theme.dim).lineLimit(1).frame(width: 170, alignment: .leading)
                            Text(String(format: "%.0f ms", q.latencyMs)).foregroundStyle(Theme.dim).frame(width: 60, alignment: .trailing)
                        }
                        .font(Theme.mono(11))
                        .help(q.answers.joined(separator: ", "))
                    }
                }
            }
        }
        .onAppear { model.loadLogs() }
        .onReceive(timer) { _ in if model.section == .logs { model.loadLogs() } }
    }

    private func color(_ a: String) -> Color {
        switch a {
        case "blocked": return Theme.magenta
        case "servfail": return Theme.danger
        case "cache": return Theme.cyan
        case "rewrite": return Theme.warn
        default: return Theme.neon
        }
    }
}

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @State private var confirmUninstall = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Panel(tr("Interface")) {
                Picker(tr("Language"), selection: Binding(get: { model.draft.language }, set: { model.setLanguage($0) })) {
                    Text("Tiếng Việt").tag(AppLanguage.vi)
                    Text("English").tag(AppLanguage.en)
                }
                .pickerStyle(.segmented).frame(maxWidth: 360)
                Picker(tr("Mode"), selection: Binding(get: { model.draft.uiMode }, set: { v in model.update { $0.uiMode = v } })) {
                    Text(tr("Simple")).tag(UIMode.simple)
                    Text(tr("Full")).tag(UIMode.full)
                }
                .pickerStyle(.segmented).frame(maxWidth: 360)
            }

            Panel(tr("Behaviour")) {
                Toggle(tr("Connect automatically when the Mac starts"), isOn: $model.draft.autoConnect).toggleStyle(.switch)
                HintText(tr("The service starts at boot, so protection does not depend on the app being open."))
                Toggle(tr("Run a leak check after connecting"), isOn: $model.draft.leakCheckAfterConnect).toggleStyle(.switch)
            }

            Panel(tr("Backup")) {
                HintText(tr("Exports settings, rules, lists and servers to one file. Machine-specific values are left out, and importing never turns on LAN sharing."))
                HStack {
                    Button(tr("Export…")) { model.exportBackup() }.buttonStyle(NeonButtonStyle(color: Theme.cyan))
                    Button(tr("Import…")) { model.importBackup() }.buttonStyle(NeonButtonStyle(color: Theme.cyan))
                }
            }

            Panel(tr("Safety net")) {
                HintText(tr("Your original DNS/proxy settings are saved before every change and restored on disconnect, on crash (launchd restarts the service and restores first), at boot, and by a recovery job that checks every minute even if the app is deleted."))
                HStack {
                    Button(tr("Restore DNS now")) { model.emergencyRestore() }.buttonStyle(NeonButtonStyle(color: Theme.warn))
                    Button(tr("Reinstall service")) { model.install() }.buttonStyle(NeonButtonStyle(color: Theme.cyan))
                    Button(tr("Uninstall…")) { confirmUninstall = true }.buttonStyle(NeonButtonStyle(color: Theme.danger))
                }
                Text("\(tr("Data")): \(GhostlinePaths.supportDir)   \(tr("Logs")): \(GhostlinePaths.logDir)")
                    .font(Theme.mono(10)).foregroundStyle(Theme.dim).textSelection(.enabled)
            }

            Panel(tr("About")) {
                Text("NeonVeil for macOS \(GhostlineVersion) · service \(model.daemonVersion ?? "?")").font(Theme.mono(12))
                HintText(tr("A macOS take on hashcott/ghostline (GPL-3.0). For privacy, security and research. You are responsible for complying with local law and your provider's terms."))
                HintText(tr("No telemetry, no accounts. Visited domains are never written to disk."))
            }
        }
        .confirmationDialog(tr("Remove the NeonVeil service and restore DNS?"), isPresented: $confirmUninstall) {
            Button(tr("Uninstall"), role: .destructive) { model.uninstall() }
        }
    }
}
