import SwiftUI
import GhostlineCore

struct DPIView: View {
    @EnvironmentObject var model: AppModel
    @State private var tuneDomains = ""
    @State private var testDomain = "www.youtube.com"

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Panel(tr("DPI bypass")) {
                Toggle(tr("Enable DPI bypass"), isOn: $model.draft.dpi.enabled).toggleStyle(.switch)
                HintText(tr("Works like tpws/zapret: the local proxy splits the TLS ClientHello (and HTTP Host header) so filters that read the SNI cannot match it. Apps must use the system proxy — browsers do."))
                if model.draft.dpi.enabled && !model.draft.proxy.enabled {
                    HStack {
                        HintText(tr("The proxy is off, so only DoH fragmentation can take effect."))
                            .foregroundStyle(Theme.warn)
                        Button(tr("Enable proxy")) { model.draft.proxy.enabled = true }.buttonStyle(NeonButtonStyle(color: Theme.warn))
                    }
                }
                Picker(tr("Apply to"), selection: $model.draft.dpi.scope) {
                    Text(tr("All sites")).tag(DPIScope.all)
                    Text(tr("Only the list below")).tag(DPIScope.list)
                    Text(tr("List + automatically detected")).tag(DPIScope.auto)
                }
                .pickerStyle(.segmented)
                if model.draft.dpi.scope != .all {
                    Text(tr("Domains (one per line, subdomains included)")).font(Theme.mono(11)).foregroundStyle(Theme.dim)
                    CodeEditor(text: $model.draft.dpi.domainList, minHeight: 90)
                }
                Toggle(tr("Detect blocked sites automatically"), isOn: $model.draft.dpi.autoDetectBlocked).toggleStyle(.switch)
                Toggle(tr("Block QUIC (UDP 443) so YouTube/Google fall back to TCP"), isOn: $model.draft.dpi.blockQUIC).toggleStyle(.switch)
                Toggle(tr("Fragment NeonVeil's own DoH requests"), isOn: $model.draft.dpi.fragmentDoH).toggleStyle(.switch)
            }

            Panel(tr("Strategy"), trailing: AnyView(Tag(text: model.draft.dpi.strategy.summary, color: Theme.magenta))) {
                Toggle(tr("Split ClientHello into two TLS records"), isOn: $model.draft.dpi.strategy.tlsRecordSplit).toggleStyle(.switch)
                Picker(tr("TCP split"), selection: $model.draft.dpi.strategy.tcpSplit) {
                    Text(tr("none")).tag(TCPSplitMode.none)
                    Text(tr("inside SNI")).tag(TCPSplitMode.sni)
                    Text(tr("at position")).tag(TCPSplitMode.position)
                }
                .pickerStyle(.segmented)
                if model.draft.dpi.strategy.tcpSplit == .position {
                    Stepper("\(tr("Position")): \(model.draft.dpi.strategy.splitPosition)", value: $model.draft.dpi.strategy.splitPosition, in: 1...512)
                }
                Stepper("\(tr("Delay between segments")): \(model.draft.dpi.strategy.segmentDelayMs) ms",
                        value: $model.draft.dpi.strategy.segmentDelayMs, in: 0...500, step: 5)
                Toggle(tr("HTTP: mix case of Host header"), isOn: $model.draft.dpi.strategy.httpHostMixCase).toggleStyle(.switch)
                Toggle(tr("HTTP: remove space after Host:"), isOn: $model.draft.dpi.strategy.httpRemoveSpace).toggleStyle(.switch)
            }

            Panel(tr("Auto-tune")) {
                HintText(tr("Tries each strategy against test domains through a temporary proxy and ranks them. Save your settings first."))
                HStack {
                    TextField(model.draft.dpi.testDomains.joined(separator: ", "), text: $tuneDomains).textFieldStyle(.roundedBorder)
                    Button(tr("Run auto-tune")) { model.runAutotune(domains: tuneDomains) }
                        .buttonStyle(NeonButtonStyle(color: Theme.magenta)).disabled(model.busy)
                }
                ForEach(model.autotune) { r in
                    HStack {
                        Text("\(r.successes)/\(r.total)")
                            .foregroundStyle(r.successes == r.total ? Theme.neon : (r.successes > 0 ? Theme.warn : Theme.danger))
                            .frame(width: 50, alignment: .leading)
                        Text(r.strategy.summary).frame(maxWidth: .infinity, alignment: .leading)
                        Text(r.avgMs > 0 ? String(format: "%.0f ms", r.avgMs) : "–").foregroundStyle(Theme.dim).frame(width: 70)
                        Button(tr("Use")) { model.useStrategy(r.strategy) }.buttonStyle(NeonButtonStyle())
                            .disabled(r.successes == 0)
                    }
                    .font(Theme.mono(12))
                }
            }

            Panel(tr("Test a site")) {
                HStack {
                    TextField("www.youtube.com", text: $testDomain).textFieldStyle(.roundedBorder)
                    Button(tr("Test")) { model.testDomain(testDomain) }.buttonStyle(NeonButtonStyle(color: Theme.cyan)).disabled(model.busy)
                }
                if !model.testOutput.isEmpty {
                    Text(model.testOutput).font(Theme.mono(12)).foregroundStyle(Theme.text).textSelection(.enabled)
                }
            }

            if let s = model.status, !s.detectedBlocked.isEmpty {
                Panel(tr("Detected as blocked"), trailing: AnyView(
                    Button(tr("Clear")) { model.clearDetected() }.buttonStyle(NeonButtonStyle(color: Theme.dim))
                )) {
                    Text(s.detectedBlocked.joined(separator: "\n")).font(Theme.mono(11)).foregroundStyle(Theme.magenta)
                        .textSelection(.enabled)
                }
            }
        }
    }
}
