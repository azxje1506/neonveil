import SwiftUI
import AppKit
import GhostlineCore

// MARK: - Protection presets (Simple mode)

enum ProtectionPreset: String, CaseIterable, Identifiable {
    case dnsOnly, dpi, maximum, custom
    var id: String { rawValue }

    var title: String {
        switch self {
        case .dnsOnly: return tr("DNS only")
        case .dpi: return tr("DNS + DPI bypass")
        case .maximum: return tr("Maximum")
        case .custom: return tr("Custom")
        }
    }

    var blurb: String {
        switch self {
        case .dnsOnly: return tr("Encrypts DNS only. Nothing else changes.")
        case .dpi: return tr("Adds DPI bypass for sites that look blocked (recommended).")
        case .maximum: return tr("DPI bypass for every site, QUIC blocked, DoH fragmented.")
        case .custom: return tr("Your own settings — open Full to edit them.")
        }
    }

    var dpiLabel: String {
        switch self {
        case .dnsOnly: return tr("off")
        case .dpi: return tr("light") + " ✓"
        case .maximum: return tr("max") + " ✓"
        case .custom: return tr("custom")
        }
    }

    static func detect(_ s: GhostlineCore.Settings) -> ProtectionPreset {
        if !s.dpi.enabled && !s.proxy.enabled { return .dnsOnly }
        if s.dpi.enabled && s.proxy.enabled && s.proxy.setAsSystemProxy {
            if s.dpi.scope == .all && s.dpi.blockQUIC && s.dpi.fragmentDoH { return .maximum }
            if s.dpi.scope == .auto && !s.dpi.blockQUIC && !s.dpi.fragmentDoH { return .dpi }
        }
        return .custom
    }

    func apply(_ s: inout GhostlineCore.Settings) {
        switch self {
        case .dnsOnly:
            s.dpi.enabled = false
            s.proxy.enabled = false
        case .dpi:
            s.dpi.enabled = true
            s.dpi.scope = .auto
            s.dpi.autoDetectBlocked = true
            s.dpi.blockQUIC = false
            s.dpi.fragmentDoH = false
            s.proxy.enabled = true
            s.proxy.setAsSystemProxy = true
        case .maximum:
            s.dpi.enabled = true
            s.dpi.scope = .all
            s.dpi.autoDetectBlocked = true
            s.dpi.blockQUIC = true
            s.dpi.fragmentDoH = true
            s.proxy.enabled = true
            s.proxy.setAsSystemProxy = true
        case .custom:
            break
        }
    }
}

// MARK: - Building blocks

struct GridBackground: View {
    var body: some View {
        Canvas { ctx, size in
            var path = Path()
            let step: CGFloat = 18
            var x: CGFloat = 0
            while x <= size.width {
                path.move(to: CGPoint(x: x, y: 0))
                path.addLine(to: CGPoint(x: x, y: size.height))
                x += step
            }
            var y: CGFloat = 0
            while y <= size.height {
                path.move(to: CGPoint(x: 0, y: y))
                path.addLine(to: CGPoint(x: size.width, y: y))
                y += step
            }
            ctx.stroke(path, with: .color(Theme.line.opacity(0.35)), lineWidth: 0.5)
        }
        .background(Theme.bg)
    }
}

/// `>_ GHOSTLINE   [SIMPLE] FULL   EN/VI`
struct HeaderBar: View {
    @EnvironmentObject var model: AppModel
    /// true = the header sits in the macOS title bar row, next to the traffic lights
    var inTitleBar = false
    var showTabs = true
    var onFull: () -> Void
    var onSimple: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                Text(">_ NEONVEIL")
                    .font(Theme.mono(13, .heavy)).tracking(1.5)
                    .foregroundStyle(Theme.neon)
                    .shadow(color: Theme.neon.opacity(0.5), radius: 4)
                Spacer()
                LanguageButton()
            }
            .padding(.leading, inTitleBar ? 62 : 0)      // clear the red/yellow/green buttons
            .padding(.horizontal, 16)
            .frame(height: inTitleBar ? 30 : 40)
            if showTabs {
                HStack(spacing: 4) {
                    ModeTab(title: "SIMPLE", selected: model.draft.uiMode == .simple, action: onSimple)
                    ModeTab(title: "FULL", selected: model.draft.uiMode == .full, action: onFull)
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.top, 12)   // breathing room below the title row
            }
            Rectangle().fill(Theme.line).frame(height: 1)
        }
    }
}

struct ModeTab: View {
    var title: String
    var selected: Bool
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            VStack(spacing: 6) {
                Text(selected ? "[\(title)]" : title)
                    .font(Theme.mono(13, selected ? .bold : .regular))
                    .tracking(1)
                    .foregroundStyle(selected ? Theme.neon : Theme.text.opacity(0.75))
                    .padding(.horizontal, 10)
                Rectangle().fill(selected ? Theme.neon : Color.clear).frame(height: 2)
            }
            .fixedSize()
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

struct LanguageButton: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Button {
            let next: AppLanguage = L10n.language == .vi ? .en : .vi
            if model.reachable {
                model.setLanguage(next)
            } else {
                L10n.language = next
                model.objectWillChange.send()
            }
        } label: {
            HStack(spacing: 0) {
                Text("EN").foregroundStyle(L10n.language == .en ? Theme.neon : Theme.dim)
                Text("/").foregroundStyle(Theme.dim)
                Text("VI").foregroundStyle(L10n.language == .vi ? Theme.neon : Theme.dim)
            }
            .font(Theme.mono(11, .bold))
            .padding(.horizontal, 8).padding(.vertical, 3)
            .overlay(RoundedRectangle(cornerRadius: 3).stroke(Theme.neon.opacity(0.6), lineWidth: 1))
        }
        .buttonStyle(.plain)
        .help("English / Tiếng Việt")
    }
}

struct PowerButton: View {
    var state: ConnectionState?
    var busy: Bool
    var enabled: Bool
    var diameter: CGFloat = 170
    var action: () -> Void
    @State private var spin = false

    private var on: Bool { state == .connected }
    private var transitioning: Bool { busy || state == .connecting || state == .disconnecting }
    private var color: Color {
        if !enabled { return Theme.dim.opacity(0.5) }
        if transitioning { return Theme.warn }
        if on { return Theme.neon }
        if state == .error { return Theme.danger }
        return Theme.dim
    }

    var body: some View {
        Button(action: action) {
            ZStack {
                Circle()
                    .stroke(style: StrokeStyle(lineWidth: 1.2, dash: [2, 5]))
                    .foregroundStyle(color.opacity(0.55))
                    .frame(width: diameter + 30, height: diameter + 30)
                    .rotationEffect(.degrees(spin ? 360 : 0))
                Circle()
                    .fill(RadialGradient(colors: [color.opacity(on ? 0.14 : 0.04), .clear],
                                         center: .center, startRadius: 0, endRadius: diameter / 2))
                    .frame(width: diameter, height: diameter)
                Circle()
                    .stroke(color, lineWidth: 2.5)
                    .frame(width: diameter, height: diameter)
                    .shadow(color: color.opacity(on ? 0.9 : 0.25), radius: on ? 18 : 5)
                if transitioning {
                    ProgressView().controlSize(.large).tint(color)
                } else {
                    Image(systemName: "power")
                        .font(.system(size: diameter * 0.3, weight: .medium))
                        .foregroundStyle(color)
                        .shadow(color: color.opacity(on ? 0.8 : 0), radius: 10)
                }
            }
            .frame(width: diameter + 40, height: diameter + 40)
            .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .disabled(!enabled || transitioning)
        .onAppear {
            withAnimation(.linear(duration: 60).repeatForever(autoreverses: false)) { spin = true }
        }
    }
}

struct BlinkingStatus: View {
    var text: String
    var color: Color

    var body: some View {
        TimelineView(.periodic(from: .now, by: 0.55)) { ctx in
            let visible = Int(ctx.date.timeIntervalSinceReferenceDate / 0.55) % 2 == 0
            HStack(spacing: 2) {
                Text("[ \(text) ]")
                Text("_").opacity(visible ? 1 : 0)
            }
            .font(Theme.mono(18, .bold))
            .tracking(3)
            .foregroundStyle(color)
            .shadow(color: color.opacity(0.6), radius: 6)
        }
    }
}

struct PresetPicker: View {
    var selected: ProtectionPreset
    var enabled: Bool
    var pick: (ProtectionPreset) -> Void

    var body: some View {
        HStack(spacing: 0) {
            ForEach(ProtectionPreset.allCases) { p in
                Button { pick(p) } label: {
                    Text(p.title)
                        .font(Theme.mono(11, selected == p ? .bold : .regular))
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                        .foregroundStyle(selected == p ? Theme.neon : Theme.text.opacity(0.85))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 7)
                        .frame(maxWidth: .infinity)
                        .background(selected == p ? Theme.neon.opacity(0.12) : Color.clear)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(!enabled)
                if p != ProtectionPreset.allCases.last {
                    Rectangle().fill(Theme.line).frame(width: 1)
                }
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .overlay(RoundedRectangle(cornerRadius: 3).stroke(Theme.line, lineWidth: 1))
    }
}

struct InfoRow: View {
    var label: String
    var value: String
    var color: Color = Theme.text

    var body: some View {
        HStack {
            Text(">").foregroundStyle(Theme.cyan)
            Text(label).foregroundStyle(Theme.dim)
            Spacer()
            Text(value).foregroundStyle(color).lineLimit(1).truncationMode(.middle)
        }
        .font(Theme.mono(13))
    }
}

func formatUptime(_ since: Date?, now: Date) -> String {
    guard let since else { return "--:--:--" }
    let s = max(0, Int(now.timeIntervalSince(since)))
    return String(format: "%02d:%02d:%02d", s / 3600, (s / 60) % 60, s % 60)
}

// MARK: - Simple view (window in Simple mode + menu bar)

struct SimpleView: View {
    enum Context { case window, menuBar }
    var context: Context

    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    private var status: DaemonStatus? { model.status }
    private var state: ConnectionState? { model.reachable ? status?.state : nil }
    private var preset: ProtectionPreset { ProtectionPreset.detect(model.draft) }
    private var compact: Bool { context == .menuBar }

    private var statusText: String {
        guard model.reachable, let state else { return tr("OFFLINE") }
        if model.busy && state != .connected && state != .disconnecting { return tr("CONNECTING") }
        switch state {
        case .connected: return tr("PROTECTED")
        case .connecting: return tr("CONNECTING")
        case .disconnecting: return tr("STOPPING")
        case .error: return tr("ERROR")
        case .disconnected: return tr("UNPROTECTED")
        }
    }

    private var statusColor: Color {
        switch state {
        case .connected?: return Theme.neon
        case .connecting?, .disconnecting?: return Theme.warn
        case .error?: return Theme.danger
        default: return Theme.dim
        }
    }

    private var subtitle: String {
        guard model.reachable else {
            return model.installed ? tr("Service not responding") : tr("Service not installed")
        }
        switch state {
        case .connected?: return tr("every DNS query is encrypted")
        case .connecting?: return tr("finding the fastest resolver…")
        case .error?: return status?.lastError ?? tr("something went wrong")
        default: return tr("DNS is not encrypted")
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HeaderBar(inTitleBar: context == .window,
                      onFull: { goFull(nil) },
                      onSimple: {})
            VStack(spacing: compact ? 12 : 16) {
                PowerButton(state: state, busy: model.busy, enabled: model.reachable,
                            diameter: compact ? 140 : 170) {
                    model.toggleConnection()
                }
                .padding(.top, compact ? 8 : 18)

                VStack(spacing: 6) {
                    BlinkingStatus(text: statusText, color: statusColor)
                    Text(subtitle)
                        .font(Theme.mono(12))
                        .foregroundStyle(state == .error ? Theme.danger : Theme.dim)
                        .multilineTextAlignment(.center)
                        .lineLimit(3)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if model.reachable {
                    VStack(spacing: 8) {
                        PresetPicker(selected: preset, enabled: !model.busy) { p in choose(p) }
                        Text(preset.blurb)
                            .font(Theme.mono(11))
                            .foregroundStyle(Theme.dim)
                            .multilineTextAlignment(.center)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    infoBox
                } else {
                    Button(model.installed ? tr("Reinstall service") : tr("Install service")) {
                        if compact { openMain() } else { model.install() }
                    }
                    .buttonStyle(NeonButtonStyle(filled: true))
                }

                if compact { footer }
            }
            .padding(.horizontal, 18)
            .padding(.bottom, 16)
            if !compact { Spacer(minLength: 0) }
        }
        .frame(width: compact ? 340 : nil)
        .frame(maxWidth: compact ? nil : .infinity, maxHeight: compact ? nil : .infinity, alignment: .top)
        .background(GridBackground())
        .foregroundStyle(Theme.text)
        .preferredColorScheme(.dark)
    }

    private var infoBox: some View {
        TimelineView(.periodic(from: .now, by: 1)) { ctx in
            VStack(spacing: 9) {
                InfoRow(label: tr("server"), value: serverText,
                        color: state == .connected ? Theme.text : Theme.dim)
                InfoRow(label: tr("latency"),
                        value: state == .connected && (status?.avgLatencyMs ?? 0) > 0
                            ? "\(Int((status?.avgLatencyMs ?? 0).rounded())) ms" : "–")
                InfoRow(label: tr("dpi bypass"), value: dpiText,
                        color: model.draft.dpi.enabled ? Theme.neon : Theme.dim)
                InfoRow(label: tr("blocked"), value: state == .connected ? "\(status?.queriesBlocked ?? 0)" : "–",
                        color: Theme.magenta)
                InfoRow(label: tr("uptime"),
                        value: state == .connected ? formatUptime(status?.connectedSince, now: ctx.date) : "--:--:--")
            }
            .padding(14)
            .background(Theme.panel.opacity(0.85))
            .overlay(RoundedRectangle(cornerRadius: 3).stroke(Theme.line, lineWidth: 1))
        }
    }

    private var serverText: String {
        guard state == .connected, let name = status?.activeServerName else { return "–" }
        let extra = max(0, (status?.healthyServers ?? 1) - 1)
        return extra > 0 ? "\(name) +\(extra)" : name
    }

    private var dpiText: String {
        if preset == .custom { return model.draft.dpi.enabled ? tr("custom") + " ✓" : tr("off") }
        return preset.dpiLabel
    }

    private var footer: some View {
        VStack(spacing: 6) {
            Rectangle().fill(Theme.line).frame(height: 1)
            HStack {
                Button(tr("Open NeonVeil")) { openMain() }
                    .buttonStyle(NeonButtonStyle(color: Theme.cyan))
                Spacer()
                Button(tr("Quit")) { NSApp.terminate(nil) }
                    .buttonStyle(NeonButtonStyle(color: Theme.dim))
            }
            Text(tr("Quitting the app does not stop protection."))
                .font(Theme.mono(9)).foregroundStyle(Theme.dim)
        }
    }

    // MARK: actions

    private func choose(_ p: ProtectionPreset) {
        if p == .custom {
            goFull(.dpi)
            return
        }
        guard p != preset else { return }
        model.update { p.apply(&$0) }
    }

    private func goFull(_ section: AppSection?) {
        if let section { model.section = section }
        if model.draft.uiMode != .full {
            model.draft.uiMode = .full
            if model.reachable { model.applyDraft() }
        }
        if compact { openMain() }
    }

    private func openMain() {
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }
}

/// Gives access to the hosting NSWindow (for resizing between Simple and Full).
struct WindowAccessor: NSViewRepresentable {
    var onWindow: (NSWindow) -> Void

    func makeNSView(context: Context) -> NSView {
        let v = NSView()
        DispatchQueue.main.async {
            guard let w = v.window else { return }
            w.titlebarAppearsTransparent = true
            w.titleVisibility = .hidden
            w.styleMask.insert(.fullSizeContentView)
            w.isMovableByWindowBackground = true   // drag the window from the header
            onWindow(w)
        }
        return v
    }

    func updateNSView(_ nsView: NSView, context: Context) {}
}
