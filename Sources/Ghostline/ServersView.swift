import SwiftUI
import GhostlineCore

struct ServersView: View {
    @EnvironmentObject var model: AppModel
    @State private var newName = ""
    @State private var newProto: UpstreamProtocol = .doh
    @State private var newAddress = ""
    @State private var newBootstrap = ""
    @State private var stamp = ""
    @State private var bootstrapText = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Panel(tr("Selection")) {
                Toggle(tr("Pick the fastest healthy server automatically (remembered per network)"), isOn: $model.draft.autoSelect)
                    .toggleStyle(.switch)
                if !model.draft.autoSelect {
                    Picker(tr("Preferred server"), selection: Binding(
                        get: { model.draft.preferredServerID ?? "" },
                        set: { model.draft.preferredServerID = $0.isEmpty ? nil : $0 })) {
                        Text("–").tag("")
                        ForEach(model.draft.servers.filter { $0.enabled }) { s in
                            Text("\(s.name) · \(s.proto.label)").tag(s.id)
                        }
                    }
                    HintText(tr("If the preferred server is unhealthy, NeonVeil falls back to the fastest one."))
                }
                HStack {
                    Text(tr("Bootstrap DNS")).frame(width: 140, alignment: .leading)
                    TextField("1.1.1.1, 8.8.8.8", text: Binding(
                        get: { model.draft.bootstrapDNS.joined(separator: ", ") },
                        set: { v in
                            model.draft.bootstrapDNS = v.split(whereSeparator: { $0 == "," || $0 == " " })
                                .map(String.init).filter { IPAddr.isIP($0) }
                        }))
                        .textFieldStyle(.roundedBorder)
                }
                HintText(tr("Plain DNS used only to find the IP of resolvers that have no fixed address."))
            }

            Panel(tr("Resolvers"), trailing: AnyView(
                HStack {
                    Button(tr("Reset to built-in")) { model.draft.servers = BuiltinServers.all }
                        .buttonStyle(NeonButtonStyle(color: Theme.dim))
                    Button(tr("Scan")) { model.scan() }.buttonStyle(NeonButtonStyle(color: Theme.cyan)).disabled(model.busy)
                }
            )) {
                HStack {
                    Text(tr("On")).frame(width: 40, alignment: .leading)
                    Text(tr("Name")).frame(width: 170, alignment: .leading)
                    Text(tr("Type")).frame(width: 50, alignment: .leading)
                    Text(tr("Address")).frame(maxWidth: .infinity, alignment: .leading)
                    Text(tr("Latency")).frame(width: 70, alignment: .trailing)
                    Text("").frame(width: 120)
                }
                .font(Theme.mono(10, .bold)).foregroundStyle(Theme.dim)
                ForEach(model.draft.servers) { srv in
                    serverRow(srv)
                }
                if model.scanResults.contains(where: { $0.poisoned }) {
                    HintText(tr("“poisoned” = the resolver returned private addresses or answered for a non-existent domain. It will not be used."))
                        .foregroundStyle(Theme.warn)
                }
            }

            Panel(tr("Add a resolver")) {
                HStack {
                    TextField(tr("Name"), text: $newName).textFieldStyle(.roundedBorder).frame(width: 160)
                    Picker("", selection: $newProto) {
                        ForEach(UpstreamProtocol.allCases, id: \.self) { Text($0.label).tag($0) }
                    }
                    .labelsHidden().frame(width: 90)
                    TextField(newProto == .doh ? "https://dns.example/dns-query" : "dns.example:853", text: $newAddress)
                        .textFieldStyle(.roundedBorder)
                }
                HStack {
                    TextField(tr("Fixed IPs (optional, comma separated)"), text: $newBootstrap).textFieldStyle(.roundedBorder)
                    Button(tr("Add")) { addServer() }
                        .buttonStyle(NeonButtonStyle())
                        .disabled(newAddress.isEmpty)
                }
                Divider().overlay(Theme.line)
                HStack {
                    TextField("sdns://…", text: $stamp).textFieldStyle(.roundedBorder)
                    Button(tr("Add from stamp")) { addStamp() }.buttonStyle(NeonButtonStyle(color: Theme.cyan)).disabled(stamp.isEmpty)
                }
                HintText(tr("DNSCrypt stamps are not supported on macOS yet; DoH, DoT, DoQ and plain stamps are."))
            }
        }
    }

    private func enabledBinding(_ id: String) -> Binding<Bool> {
        Binding(
            get: { model.draft.servers.first { $0.id == id }?.enabled ?? false },
            set: { v in
                if let i = model.draft.servers.firstIndex(where: { $0.id == id }) { model.draft.servers[i].enabled = v }
            })
    }

    @ViewBuilder
    private func latencyView(_ scan: ScanResult?) -> some View {
        if let s = scan {
            if let l = s.latencyMs, s.healthy {
                Text(String(format: "%.0f ms", l)).foregroundStyle(l < 80 ? Theme.neon : Theme.warn)
            } else {
                Text(s.poisoned ? tr("poisoned") : tr("fail")).foregroundStyle(Theme.danger)
            }
        } else {
            Text("–").foregroundStyle(Theme.dim)
        }
    }

    private func serverRow(_ srv: UpstreamServer) -> some View {
        let scan = model.scanResults.first { $0.serverID == srv.id }
        let active = model.status?.activeServerID == srv.id
        let id = srv.id
        return HStack {
            Toggle("", isOn: enabledBinding(id)).labelsHidden().toggleStyle(.checkbox).frame(width: 40, alignment: .leading)
            HStack(spacing: 4) {
                Text(srv.name).foregroundStyle(active ? Theme.neon : Theme.text)
                if srv.filtersAds { Tag(text: "ADS", color: Theme.magenta) }
            }
            .frame(width: 170, alignment: .leading)
            Tag(text: srv.proto.label, color: srv.proto == .udp ? Theme.warn : Theme.cyan).frame(width: 50, alignment: .leading)
            Text(srv.address).font(Theme.mono(11)).foregroundStyle(Theme.dim).lineLimit(1).truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
            latencyView(scan)
                .font(Theme.mono(11)).frame(width: 70, alignment: .trailing)
            HStack(spacing: 4) {
                if scan?.dnssec == true { Tag(text: "DNSSEC", color: Theme.neon) }
                if scan?.adFiltering == true { Tag(text: tr("filter"), color: Theme.magenta) }
                Button {
                    model.draft.servers.removeAll { $0.id == id }
                } label: { Image(systemName: "trash") }
                    .buttonStyle(.plain).foregroundStyle(Theme.dim)
            }
            .frame(width: 120, alignment: .trailing)
        }
        .padding(.vertical, 2)
        .help(scan?.error ?? "")
    }

    private func addServer() {
        let ips = newBootstrap.split(whereSeparator: { $0 == "," || $0 == " " }).map(String.init).filter { IPAddr.isIP($0) }
        var addr = newAddress.trimmingCharacters(in: .whitespaces)
        if newProto == .doh && !addr.lowercased().hasPrefix("https://") { addr = "https://" + addr }
        let s = UpstreamServer(name: newName.isEmpty ? addr : newName, proto: newProto, address: addr, bootstrapIPs: ips)
        guard !model.draft.servers.contains(where: { $0.id == s.id }) else { model.show(tr("Already in the list")); return }
        model.draft.servers.append(s)
        newName = ""; newAddress = ""; newBootstrap = ""
    }

    private func addStamp() {
        do {
            let st = try DNSStamp.parse(stamp)
            guard let u = st.toUpstream() else { model.show("⚠︎ " + st.kind.label + ": " + tr("not supported")); return }
            if !model.draft.servers.contains(where: { $0.id == u.id }) { model.draft.servers.append(u) }
            stamp = ""
        } catch {
            model.show(error)
        }
    }
}
