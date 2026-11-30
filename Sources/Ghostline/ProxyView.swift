import SwiftUI
import GhostlineCore

struct ProxyView: View {
    @EnvironmentObject var model: AppModel
    @State private var portText = ""
    let timer = Timer.publish(every: 2, on: .main, in: .common).autoconnect()

    var lanIP: String { model.status?.lanAddresses.first ?? "192.168.x.x" }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Panel(tr("Local proxy")) {
                Toggle(tr("Enable proxy (HTTP, HTTPS, SOCKS4, SOCKS5 on one port)"), isOn: $model.draft.proxy.enabled).toggleStyle(.switch)
                HStack {
                    Text(tr("Port")).frame(width: 140, alignment: .leading)
                    TextField("8881", text: Binding(
                        get: { String(model.draft.proxy.port) },
                        set: { if let p = UInt16($0), p > 0 { model.draft.proxy.port = p } }))
                        .textFieldStyle(.roundedBorder).frame(width: 100)
                }
                Toggle(tr("Set as system proxy (Wi-Fi, Ethernet…)"), isOn: $model.draft.proxy.setAsSystemProxy).toggleStyle(.switch)
                HintText(tr("Host names are resolved through NeonVeil's encrypted DNS. When a connection is cut based on SNI, ClientHello fragmentation is applied automatically (DPI → Detect blocked sites)."))
                HStack {
                    Text(tr("Upstream proxy")).frame(width: 140, alignment: .leading)
                    TextField("socks5://127.0.0.1:1080", text: $model.draft.proxy.upstreamProxy).textFieldStyle(.roundedBorder)
                }
                HintText(tr("Used for domains with a `proxy` rule (e.g. `example.com proxy`)."))
            }

            Panel(tr("Share on your network")) {
                Toggle(tr("Allow other devices on the LAN to use this proxy"), isOn: $model.draft.proxy.shareOnLAN).toggleStyle(.switch)
                HintText(tr("Anyone on the same network can then use your connection. Only enable on networks you trust."))
                    .foregroundStyle(Theme.warn)
                if model.settings.proxy.shareOnLAN && model.status?.proxyRunning == true {
                    HStack(alignment: .top, spacing: 30) {
                        QRView(text: "http://\(lanIP):\(model.settings.proxy.port)")
                        VStack(alignment: .leading, spacing: 6) {
                            Text(tr("On the phone")).font(Theme.mono(12, .bold))
                            HintText(tr("Wi-Fi → (i) → Configure Proxy → Manual"))
                            HintText("\(tr("Server")): \(lanIP)")
                            HintText("\(tr("Port")): \(model.settings.proxy.port)")
                            HintText("SOCKS5: socks5://\(lanIP):\(model.settings.proxy.port)")
                        }
                    }
                }
            }

            Panel(tr("Live connections"), trailing: AnyView(Text("\(model.connections.count)").font(Theme.mono(12)).foregroundStyle(Theme.cyan))) {
                if model.connections.isEmpty {
                    HintText(model.status?.proxyRunning == true ? tr("No active connections.") : tr("Proxy is not running."))
                }
                ForEach(model.connections.prefix(150)) { c in
                    HStack {
                        Tag(text: c.kind, color: Theme.cyan).frame(width: 70, alignment: .leading)
                        Text(c.target).lineLimit(1).truncationMode(.middle).frame(maxWidth: .infinity, alignment: .leading)
                        if c.desync { Tag(text: "DPI", color: Theme.magenta) }
                        if c.via != "direct" { Tag(text: c.via, color: Theme.warn) }
                        Text("↑\(fmt(c.bytesUp)) ↓\(fmt(c.bytesDown))").foregroundStyle(Theme.dim).frame(width: 150, alignment: .trailing)
                    }
                    .font(Theme.mono(11))
                }
                HintText(tr("Kept in memory only."))
            }
        }
        .onReceive(timer) { _ in
            if model.section == .proxy { model.loadConnections() }
        }
    }

    private func fmt(_ b: Int) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(b), countStyle: .binary)
    }
}

struct NetworkView: View {
    @EnvironmentObject var model: AppModel

    var lanIP: String { model.status?.lanAddresses.first ?? "192.168.x.x" }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Panel(tr("DNS server for your network")) {
                Toggle(tr("Let phones, TVs and routers on this network use NeonVeil on port 53"), isOn: $model.draft.lanDNS).toggleStyle(.switch)
                HintText(tr("Their queries are then encrypted by this Mac. If the Mac sleeps or turns off, those devices lose DNS — keep a secondary DNS on them."))
                    .foregroundStyle(Theme.warn)
                if model.status?.lanDNS == true {
                    HStack(alignment: .top, spacing: 30) {
                        QRView(text: lanIP)
                        VStack(alignment: .leading, spacing: 8) {
                            Text("iPhone / iPad").font(Theme.mono(12, .bold))
                            HintText(tr("Settings → Wi-Fi → (i) → Configure DNS → Manual → add") + " \(lanIP)")
                            Text("Android").font(Theme.mono(12, .bold))
                            HintText(tr("Wi-Fi → network → IP settings: Static → DNS 1:") + " \(lanIP)")
                            HintText(tr("Android “Private DNS” cannot use NeonVeil (it needs DNS-over-TLS on port 853)."))
                            Text(tr("Router")).font(Theme.mono(12, .bold))
                            HintText(tr("DHCP → DNS server:") + " \(lanIP)")
                        }
                    }
                    Text(tr("All LAN addresses:") + " " + (model.status?.lanAddresses.joined(separator: ", ") ?? ""))
                        .font(Theme.mono(11)).foregroundStyle(Theme.dim)
                } else if model.draft.lanDNS {
                    HintText(tr("Apply and connect to start the LAN DNS server."))
                }
                HintText(tr("macOS may ask whether ghostlined can accept incoming connections — allow it."))
            }
        }
    }
}
