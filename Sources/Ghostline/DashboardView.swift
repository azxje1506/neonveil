import SwiftUI
import GhostlineCore

enum ListPresets {
    static let all: [(name: String, url: String)] = [
        ("AdGuard DNS filter", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"),
        ("StevenBlack hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
        ("OISD small", "https://small.oisd.nl/"),
        ("HaGeZi Pro", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"),
        ("hostsVN (Vietnam ads)", "https://raw.githubusercontent.com/bigdargon/hostsVN/master/hosts"),
    ]
    static let adsURL = all[0].url
}

struct DashboardView: View {
    @EnvironmentObject var model: AppModel

    private var adsEnabled: Bool {
        model.draft.lists.contains { $0.url == ListPresets.adsURL && $0.enabled }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            hero
            if let s = model.status, s.state == .connected {
                LatencyPanel(status: s)
            }
            if let s = model.status {
                HStack(spacing: 12) {
                    StatTile(label: tr("Queries"), value: "\(s.queriesTotal)")
                    StatTile(label: tr("Blocked"), value: "\(s.queriesBlocked)", color: Theme.magenta)
                    StatTile(label: tr("Cache hits"), value: "\(s.cacheHits)", color: Theme.neon)
                    StatTile(label: tr("Avg latency"), value: s.avgLatencyMs > 0 ? String(format: "%.0f ms", s.avgLatencyMs) : "–",
                             color: Theme.warn)
                }
                leakPanel(s)
            }
            quickToggles
            if let s = model.status, !s.detectedBlocked.isEmpty, model.draft.uiMode == .full {
                Panel(tr("Detected as blocked"), trailing: AnyView(
                    Button(tr("Clear")) { model.clearDetected() }.buttonStyle(NeonButtonStyle(color: Theme.dim))
                )) {
                    HintText(tr("Connections to these domains were cut right after the TLS ClientHello, so desync is applied to them automatically."))
                    Text(s.detectedBlocked.joined(separator: "  ")).font(Theme.mono(11)).foregroundStyle(Theme.magenta)
                        .textSelection(.enabled)
                }
            }
        }
    }

    private var hero: some View {
        let s = model.status
        let connected = s?.state == .connected
        let color = connected ? Theme.neon : (s?.state == .error ? Theme.danger : Theme.dim)
        return Panel(tr("Status")) {
            HStack(spacing: 24) {
                Button {
                    model.toggleConnection()
                } label: {
                    ZStack {
                        Circle().stroke(color.opacity(0.35), lineWidth: 10).frame(width: 130, height: 130)
                        Circle().stroke(color, lineWidth: 2).frame(width: 150, height: 150)
                            .shadow(color: color.opacity(0.8), radius: connected ? 14 : 0)
                        VStack(spacing: 4) {
                            Image(systemName: "power").font(.system(size: 34, weight: .bold))
                            Text(connected ? tr("ON") : tr("OFF")).font(Theme.mono(13, .bold))
                        }
                        .foregroundStyle(color)
                    }
                    .contentShape(Circle())
                }
                .buttonStyle(.plain)
                .disabled(model.busy)

                VStack(alignment: .leading, spacing: 8) {
                    StateBadge(state: s?.state, reachable: model.reachable)
                    if connected {
                        Text(s?.activeServerName ?? "").font(Theme.mono(16, .bold)).foregroundStyle(Theme.cyan)
                        Text("\(tr("Healthy servers")): \(s?.healthyServers ?? 0)").font(Theme.mono(11)).foregroundStyle(Theme.dim)
                        if let since = s?.connectedSince {
                            Text("\(tr("Since")) \(since.formatted(date: .omitted, time: .shortened))")
                                .font(Theme.mono(11)).foregroundStyle(Theme.dim)
                        }
                        HStack(spacing: 6) {
                            Tag(text: "DNS 127.0.0.1", color: Theme.neon)
                            if s?.dpiActive == true { Tag(text: "DPI", color: Theme.magenta) }
                            if s?.proxyRunning == true { Tag(text: "PROXY :\(s?.proxyPort ?? 0)", color: Theme.cyan) }
                            if s?.quicBlocked == true { Tag(text: "QUIC ✕", color: Theme.warn) }
                            if s?.lanDNS == true { Tag(text: "LAN", color: Theme.warn) }
                        }
                    } else {
                        Text(tr("System DNS is not encrypted.")).font(Theme.mono(13)).foregroundStyle(Theme.dim)
                        if let e = s?.lastError {
                            Text(e).font(Theme.mono(11)).foregroundStyle(Theme.danger).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    if model.busy {
                        HStack { ProgressView().controlSize(.small); Text(model.busyLabel).font(Theme.mono(11)) }
                    }
                }
                Spacer()
            }
        }
    }

    private func leakPanel(_ s: DaemonStatus) -> some View {
        Panel(tr("Leak check"), trailing: AnyView(
            Button(tr("Run again")) { model.leakCheck() }
                .buttonStyle(NeonButtonStyle(color: Theme.cyan))
                .disabled(s.state != .connected || model.busy)
        )) {
            if let l = s.leak {
                HStack(spacing: 8) {
                    Image(systemName: l.passed ? "checkmark.shield.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(l.passed ? Theme.neon : Theme.danger)
                    Text(l.passed ? tr("All DNS queries go through NeonVeil") : tr("Possible DNS leak"))
                        .font(Theme.mono(13, .bold)).foregroundStyle(l.passed ? Theme.neon : Theme.danger)
                }
                Text(l.details).font(Theme.mono(11)).foregroundStyle(Theme.dim)
            } else {
                HintText(s.state == .connected ? tr("Running…") : tr("Connect to verify that queries pass through NeonVeil."))
            }
        }
    }

    private var quickToggles: some View {
        Panel(tr("Quick settings")) {
            Toggle(isOn: Binding(get: { model.draft.dpi.enabled }, set: { v in model.update { $0.dpi.enabled = v; if v { $0.proxy.enabled = true } } })) {
                VStack(alignment: .leading) {
                    Text(tr("Bypass DPI"))
                    HintText(tr("Fragments TLS ClientHello through the local proxy (sets it as system proxy)."))
                }
            }
            Toggle(isOn: Binding(get: { model.draft.proxy.enabled }, set: { v in model.update { $0.proxy.enabled = v } })) {
                VStack(alignment: .leading) {
                    Text(tr("Local proxy"))
                    HintText("HTTP · HTTPS · SOCKS4/5 — 127.0.0.1:\(model.draft.proxy.port)")
                }
            }
            Toggle(isOn: Binding(get: { adsEnabled }, set: { v in toggleAds(v) })) {
                VStack(alignment: .leading) {
                    Text(tr("Block ads & trackers"))
                    HintText("AdGuard DNS filter")
                }
            }
            Toggle(isOn: Binding(get: { model.draft.autoConnect }, set: { v in model.update { $0.autoConnect = v } })) {
                Text(tr("Connect automatically at startup"))
            }
            if model.draft.dpi.enabled && !model.draft.proxy.enabled {
                HintText(tr("Tip: DPI bypass works through the proxy — enable “Local proxy” too."))
                    .foregroundStyle(Theme.warn)
            }
        }
        .toggleStyle(.switch)
    }

    private func toggleAds(_ on: Bool) {
        model.update { s in
            if let i = s.lists.firstIndex(where: { $0.url == ListPresets.adsURL }) {
                s.lists[i].enabled = on
            } else if on {
                s.lists.append(ListSource(name: ListPresets.all[0].name, url: ListPresets.adsURL))
            }
        }
    }
}
