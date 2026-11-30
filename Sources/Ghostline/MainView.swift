import SwiftUI
import AppKit
import GhostlineCore

struct MainView: View {
    @EnvironmentObject var model: AppModel

    var sections: [AppSection] { AppSection.allCases }

    @State private var window: NSWindow?

    var body: some View {
        ZStack(alignment: .bottom) {
            Theme.bg.ignoresSafeArea()
            if !model.reachable {
                SetupView()
            } else if model.draft.uiMode == .simple {
                SimpleView(context: .window)
            } else {
                VStack(spacing: 0) {
                    HeaderBar(inTitleBar: true,
                              onFull: {},
                              onSimple: { switchMode(.simple) })
                    HStack(spacing: 0) {
                        sidebar
                        Rectangle().fill(Theme.line).frame(width: 1)
                        VStack(spacing: 0) {
                            if model.needsUpdate { updateBanner }
                            ScrollView {
                                content
                                    .padding(20)
                                    .frame(maxWidth: .infinity, alignment: .topLeading)
                            }
                            if model.dirty { applyBar }
                        }
                    }
                }
            }
            if let t = model.toast {
                Text(t)
                    .font(Theme.mono(12))
                    .padding(.horizontal, 14).padding(.vertical, 8)
                    .background(Theme.panel)
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Theme.neon.opacity(0.6)))
                    .foregroundStyle(Theme.text)
                    .padding(.bottom, model.dirty && model.draft.uiMode == .full ? 70 : 20)
                    .padding(.horizontal, 12)
                    .onTapGesture { model.toast = nil }
                    .task(id: t) {
                        try? await Task.sleep(nanoseconds: 5_000_000_000)
                        if model.toast == t { model.toast = nil }
                    }
            }
        }
        .font(Theme.mono(13))
        .foregroundStyle(Theme.text)
        .tint(Theme.neon)
        .ignoresSafeArea(.container, edges: .top)   // header shares the title bar row
        .frame(minWidth: isCompact ? 360 : 900, minHeight: isCompact ? 620 : 600)
        .background(WindowAccessor { w in
            window = w
            resize(animate: false)
        })
        .onChange(of: isCompact) { _ in resize(animate: true) }
    }

    /// Simple mode (and first-run setup) use a narrow window like Ghostline.
    private var isCompact: Bool { !model.reachable || model.draft.uiMode == .simple }

    private func switchMode(_ m: UIMode) {
        guard model.draft.uiMode != m else { return }
        model.draft.uiMode = m
        model.applyDraft()
    }

    private func resize(animate: Bool) {
        guard let w = window else { return }
        let size = isCompact ? NSSize(width: 380, height: 700) : NSSize(width: 1100, height: 760)
        let target = w.frameRect(forContentRect: NSRect(origin: .zero, size: size))
        var f = w.frame
        f.origin.y += f.size.height - target.height
        f.size = target.size
        w.setFrame(f, display: true, animate: animate)
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 4) {
            Color.clear.frame(height: 10)

            ForEach(sections) { s in
                Button {
                    model.section = s
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: s.icon).frame(width: 18)
                        Text(s.title).font(Theme.mono(12, model.section == s ? .bold : .regular))
                        Spacer()
                    }
                    .padding(.vertical, 7).padding(.horizontal, 10)
                    .foregroundStyle(model.section == s ? Theme.neon : Theme.text.opacity(0.8))
                    .background(model.section == s ? Theme.neon.opacity(0.08) : Color.clear)
                    .overlay(alignment: .leading) {
                        if model.section == s { Rectangle().fill(Theme.neon).frame(width: 2) }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            Spacer()
            StateBadge(state: model.status?.state, reachable: model.reachable)
            Text("v\(GhostlineVersion)").font(Theme.mono(9)).foregroundStyle(Theme.dim)
        }
        .padding(.horizontal, 12)
        .padding(.bottom, 14)
        .frame(width: 210)
        .background(Theme.panel.opacity(0.5))
    }

    @ViewBuilder private var content: some View {
        switch model.section {
        case .dashboard: DashboardView()
        case .servers: ServersView()
        case .rules: RulesView()
        case .dpi: DPIView()
        case .proxy: ProxyView()
        case .network: NetworkView()
        case .tools: ToolsView()
        case .logs: LogsView()
        case .settings: SettingsView()
        }
    }

    private var applyBar: some View {
        HStack {
            Text(tr("Unsaved changes")).font(Theme.mono(12)).foregroundStyle(Theme.warn)
            Spacer()
            Button(tr("Revert")) { model.revertDraft() }.buttonStyle(NeonButtonStyle(color: Theme.dim))
            Button(tr("Apply")) { model.applyDraft() }.buttonStyle(NeonButtonStyle(filled: true)).disabled(model.busy)
        }
        .padding(.horizontal, 20).padding(.vertical, 12)
        .background(Theme.panel)
        .overlay(alignment: .top) { Rectangle().fill(Theme.warn.opacity(0.5)).frame(height: 1) }
    }

    private var updateBanner: some View {
        HStack {
            Text(tr("The installed service is a different version than this app."))
                .font(Theme.mono(11)).foregroundStyle(Theme.warn)
            Spacer()
            Button(tr("Update service")) { model.install() }.buttonStyle(NeonButtonStyle(color: Theme.warn))
        }
        .padding(10)
        .background(Theme.warn.opacity(0.08))
    }
}

struct SetupView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(spacing: 18) {
            Text(">_ NEONVEIL").font(Theme.mono(28, .heavy)).foregroundStyle(Theme.neon)
                .shadow(color: Theme.neon.opacity(0.7), radius: 12)
            Text(tr("Encrypted system-wide DNS, DPI bypass and a local proxy for macOS."))
                .font(Theme.mono(13)).foregroundStyle(Theme.dim)
            Panel(tr("One-time setup")) {
                HintText(tr("NeonVeil needs a small background service running as root to change system DNS, listen on port 53 and run the proxy. macOS will ask for your administrator password once."))
                HintText(tr("Before changing anything, your current DNS and proxy settings are saved. They are restored on disconnect, on crash, at the next boot, and by a recovery job that runs every minute."))
                HStack {
                    Button(model.installed ? tr("Reinstall service") : tr("Install service")) { model.install() }
                        .buttonStyle(NeonButtonStyle(filled: true))
                        .disabled(model.busy)
                    if model.installed {
                        Button(tr("Restore DNS now")) { model.emergencyRestore() }
                            .buttonStyle(NeonButtonStyle(color: Theme.warn))
                        Button(tr("Uninstall")) { model.uninstall() }
                            .buttonStyle(NeonButtonStyle(color: Theme.danger))
                    }
                    if model.busy { ProgressView().controlSize(.small); Text(model.busyLabel).font(Theme.mono(11)) }
                }
                if model.installed {
                    HintText(tr("The service is installed but not responding. Try reinstalling, or check /Library/Logs/Ghostline/ghostlined.log."))
                }
            }
            .frame(maxWidth: 620)
            Picker("", selection: Binding(get: { L10n.language }, set: { L10n.language = $0; model.objectWillChange.send() })) {
                Text("Tiếng Việt").tag(AppLanguage.vi)
                Text("English").tag(AppLanguage.en)
            }
            .pickerStyle(.segmented)
            .frame(width: 240)
        }
        .padding(24)
        .padding(.top, 20)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(GridBackground())
    }
}
