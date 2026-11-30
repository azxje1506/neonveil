import SwiftUI
import AppKit
import GhostlineCore

struct ToolsView: View {
    enum Tool: String, CaseIterable, Identifiable {
        case lookup, scanner, cleanIP, stamp
        var id: String { rawValue }
        var title: String {
            switch self {
            case .lookup: return tr("DNS lookup")
            case .scanner: return tr("Server scanner")
            case .cleanIP: return tr("Cloudflare clean IP")
            case .stamp: return tr("DNS stamp")
            }
        }
    }
    @State private var tool: Tool = .lookup

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Picker("", selection: $tool) {
                ForEach(Tool.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            switch tool {
            case .lookup: LookupTool()
            case .scanner: ScannerTool()
            case .cleanIP: CleanIPTool()
            case .stamp: StampTool()
            }
        }
    }
}

struct LookupTool: View {
    @EnvironmentObject var model: AppModel
    @State private var domain = "www.youtube.com"
    @State private var type = "A"

    var body: some View {
        Panel(tr("Compare answers from different sources")) {
            HStack {
                TextField("example.com", text: $domain).textFieldStyle(.roundedBorder)
                Picker("", selection: $type) {
                    ForEach(["A", "AAAA", "CNAME", "TXT", "MX", "NS", "HTTPS"], id: \.self) { Text($0).tag($0) }
                }
                .labelsHidden().frame(width: 100)
                Button(tr("Lookup")) { model.lookup(domain, type) }.buttonStyle(NeonButtonStyle()).disabled(model.busy)
            }
            if let r = model.lookupReport {
                if r.poisoningSuspected {
                    Text(tr("⚠︎ Possible DNS poisoning on plain DNS")).font(Theme.mono(13, .bold)).foregroundStyle(Theme.danger)
                } else {
                    Text(tr("✓ No poisoning detected")).font(Theme.mono(13, .bold)).foregroundStyle(Theme.neon)
                }
                ForEach(r.rows) { row in
                    HStack(alignment: .top) {
                        Text(row.source).foregroundStyle(row.suspicious ? Theme.danger : Theme.cyan).frame(width: 260, alignment: .leading)
                        VStack(alignment: .leading) {
                            if let e = row.error { Text(e).foregroundStyle(Theme.danger) }
                            ForEach(row.answers, id: \.self) { Text($0) }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        Text(row.latencyMs.map { String(format: "%.0f ms", $0) } ?? "–").foregroundStyle(Theme.dim).frame(width: 70, alignment: .trailing)
                    }
                    .font(Theme.mono(11))
                    .textSelection(.enabled)
                    Divider().overlay(Theme.line)
                }
                ForEach(r.notes, id: \.self) { HintText($0) }
            }
        }
    }
}

struct ScannerTool: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Panel(tr("Latency, loss, DNSSEC, ad filtering and poisoning"), trailing: AnyView(
            Button(tr("Scan all")) { model.scan() }.buttonStyle(NeonButtonStyle(color: Theme.cyan)).disabled(model.busy)
        )) {
            HStack {
                Text(tr("Server")).frame(maxWidth: .infinity, alignment: .leading)
                Text(tr("Latency")).frame(width: 70, alignment: .trailing)
                Text(tr("Loss")).frame(width: 50, alignment: .trailing)
                Text("DNSSEC").frame(width: 60)
                Text(tr("Ads")).frame(width: 50)
                Text(tr("Poison")).frame(width: 60)
            }
            .font(Theme.mono(10, .bold)).foregroundStyle(Theme.dim)
            ForEach(model.scanResults) { r in
                HStack {
                    Text("\(r.name) · \(r.proto.label)").frame(maxWidth: .infinity, alignment: .leading)
                    Text(r.latencyMs.map { String(format: "%.0f", $0) } ?? "–").frame(width: 70, alignment: .trailing)
                        .foregroundStyle(r.healthy ? Theme.neon : Theme.danger)
                    Text(String(format: "%.0f%%", r.loss * 100)).frame(width: 50, alignment: .trailing)
                    Text(mark(r.dnssec)).frame(width: 60)
                    Text(mark(r.adFiltering)).frame(width: 50)
                    Text(r.poisoned ? "✕" : "✓").foregroundStyle(r.poisoned ? Theme.danger : Theme.neon).frame(width: 60)
                }
                .font(Theme.mono(11))
                .help(r.error ?? "")
            }
            if model.scanResults.isEmpty { HintText(tr("Press “Scan all” to test every enabled resolver.")) }
        }
    }

    private func mark(_ b: Bool?) -> String { b == nil ? "–" : (b! ? "✓" : "·") }
}

struct CleanIPTool: View {
    @EnvironmentObject var model: AppModel
    @State private var count = 200
    @State private var domain = ""

    var body: some View {
        Panel(tr("Find fast, reachable Cloudflare edge IPs")) {
            HintText(tr("Tests random Cloudflare IPs with a TLS handshake and lists the fastest. Use them as `ip=` rules for sites behind Cloudflare."))
            HStack {
                Stepper("\(tr("IPs to test")): \(count)", value: $count, in: 50...2000, step: 50).frame(width: 260)
                Button(tr("Start")) { model.findCleanIPs(count: count) }.buttonStyle(NeonButtonStyle()).disabled(model.busy)
            }
            if !model.cleanIPs.isEmpty {
                HStack {
                    TextField(tr("domain for the rule, e.g. example.com"), text: $domain).textFieldStyle(.roundedBorder)
                    Button(tr("Add best as rule")) { addRule() }.buttonStyle(NeonButtonStyle(color: Theme.cyan)).disabled(domain.isEmpty)
                }
                ForEach(model.cleanIPs) { r in
                    HStack {
                        Text(r.ip).frame(width: 160, alignment: .leading)
                        Text(String(format: "%.0f ms", r.latencyMs)).foregroundStyle(Theme.neon)
                        Spacer()
                        Button(tr("Copy rule")) {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString("\(domain.isEmpty ? "example.com" : domain) ip=\(r.ip)", forType: .string)
                        }
                        .buttonStyle(NeonButtonStyle(color: Theme.dim))
                    }
                    .font(Theme.mono(12))
                }
            }
        }
    }

    private func addRule() {
        guard let best = model.cleanIPs.first else { return }
        let ips = model.cleanIPs.prefix(3).map { $0.ip }.joined(separator: ",")
        _ = best
        model.draft.customRules += (model.draft.customRules.hasSuffix("\n") ? "" : "\n") + "\(domain) ip=\(ips)\n"
        model.show(tr("Rule added — press Apply"))
    }
}

struct StampTool: View {
    @EnvironmentObject var model: AppModel
    @State private var input = ""
    @State private var decoded: DNSStamp?
    @State private var error: String?
    // builder
    @State private var kind: DNSStamp.Kind = .doh
    @State private var addr = ""
    @State private var host = ""
    @State private var path = "/dns-query"
    @State private var dnssec = true
    @State private var nolog = true
    @State private var nofilter = true

    var built: String {
        DNSStamp(kind: kind, dnssec: dnssec, noLog: nolog, noFilter: nofilter, address: addr, hostname: host,
                 path: kind == .doh ? path : "").encoded()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Panel(tr("Read a stamp")) {
                HStack {
                    TextField("sdns://…", text: $input).textFieldStyle(.roundedBorder)
                    Button(tr("Decode")) {
                        do { decoded = try DNSStamp.parse(input); error = nil } catch { decoded = nil; self.error = "\(error)" }
                    }
                    .buttonStyle(NeonButtonStyle())
                }
                if let e = error { Text(e).foregroundStyle(Theme.danger).font(Theme.mono(11)) }
                if let d = decoded {
                    VStack(alignment: .leading, spacing: 3) {
                        line(tr("Protocol"), d.kind.label)
                        line(tr("Address"), d.address)
                        if !d.hostname.isEmpty { line(tr("Host"), d.hostname) }
                        if !d.path.isEmpty { line(tr("Path"), d.path) }
                        if !d.providerName.isEmpty { line(tr("Provider"), d.providerName) }
                        line("DNSSEC", d.dnssec ? "✓" : "✕")
                        line("No log", d.noLog ? "✓" : "✕")
                        line("No filter", d.noFilter ? "✓" : "✕")
                        if !d.hashesHex.isEmpty { line(tr("Cert hashes"), d.hashesHex.joined(separator: "\n")) }
                        if !d.bootstrap.isEmpty { line("Bootstrap", d.bootstrap.joined(separator: ", ")) }
                    }
                    if let u = d.toUpstream() {
                        Button(tr("Add to resolvers")) {
                            if !model.draft.servers.contains(where: { $0.id == u.id }) { model.draft.servers.append(u) }
                            model.show(tr("Added — press Apply"))
                        }
                        .buttonStyle(NeonButtonStyle(color: Theme.cyan))
                    }
                }
            }
            Panel(tr("Build a stamp")) {
                Picker(tr("Protocol"), selection: $kind) {
                    Text("DoH").tag(DNSStamp.Kind.doh)
                    Text("DoT").tag(DNSStamp.Kind.dot)
                    Text("DoQ").tag(DNSStamp.Kind.doq)
                    Text("Plain").tag(DNSStamp.Kind.plain)
                }
                .pickerStyle(.segmented)
                TextField(tr("IP address (optional for DoH/DoT/DoQ)"), text: $addr).textFieldStyle(.roundedBorder)
                if kind != .plain { TextField(tr("Host name, e.g. dns.example.com"), text: $host).textFieldStyle(.roundedBorder) }
                if kind == .doh { TextField("/dns-query", text: $path).textFieldStyle(.roundedBorder) }
                HStack {
                    Toggle("DNSSEC", isOn: $dnssec)
                    Toggle("No log", isOn: $nolog)
                    Toggle("No filter", isOn: $nofilter)
                }
                .toggleStyle(.checkbox)
                HStack {
                    Text(built).font(Theme.mono(11)).foregroundStyle(Theme.neon).textSelection(.enabled).lineLimit(3)
                    Spacer()
                    Button(tr("Copy")) {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(built, forType: .string)
                    }
                    .buttonStyle(NeonButtonStyle(color: Theme.dim))
                }
            }
        }
    }

    private func line(_ k: String, _ v: String) -> some View {
        HStack(alignment: .top) {
            Text(k).foregroundStyle(Theme.dim).frame(width: 120, alignment: .leading)
            Text(v).textSelection(.enabled)
        }
        .font(Theme.mono(11))
    }
}
