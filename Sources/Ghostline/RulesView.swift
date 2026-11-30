import SwiftUI
import GhostlineCore

struct RulesView: View {
    @EnvironmentObject var model: AppModel
    @State private var listName = ""
    @State private var listURL = ""
    @State private var listAllow = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Panel(tr("Custom rules")) {
                HintText(tr("One rule per line. Matches the domain and all its subdomains unless prefixed with full:. Also accepts hosts, AdBlock, dnsmasq, Unbound, RPZ, Clash and v2ray lines."))
                CodeEditor(text: $model.draft.customRules, minHeight: 220)
                HStack(spacing: 6) {
                    ForEach(["block", "allow", "ip=1.2.3.4", "keyword:", "regexp:", "cidr:", "fragment", "proxy", "direct"], id: \.self) {
                        Tag(text: $0, color: Theme.cyan)
                    }
                }
            }

            Panel(tr("Blocking")) {
                Picker(tr("Blocked domains get"), selection: $model.draft.blockResponse) {
                    Text("0.0.0.0 / ::").tag(BlockResponse.zeroIP)
                    Text("NXDOMAIN").tag(BlockResponse.nxdomain)
                    Text("REFUSED").tag(BlockResponse.refused)
                }
                .frame(maxWidth: 420)
                Toggle(tr("Answer AAAA (IPv6) queries with nothing"), isOn: $model.draft.blockIPv6AAAA).toggleStyle(.switch)
                Toggle(tr("Cache answers"), isOn: $model.draft.cacheEnabled).toggleStyle(.switch)
                Toggle(tr("Keep a query log in memory (never written to disk)"), isOn: $model.draft.queryLogEnabled).toggleStyle(.switch)
            }

            Panel(tr("Lists"), trailing: AnyView(
                Button(tr("Update now")) { model.refreshLists() }.buttonStyle(NeonButtonStyle(color: Theme.cyan)).disabled(model.busy)
            )) {
                if model.draft.lists.isEmpty {
                    HintText(tr("No lists yet. Add one below or pick a preset."))
                }
                ForEach(model.draft.lists) { l in
                    listRow(l)
                }
                HStack {
                    Text(tr("Refresh every")).font(Theme.mono(12))
                    Stepper("\(model.draft.listRefreshHours) h", value: $model.draft.listRefreshHours, in: 1...168)
                        .frame(width: 120)
                }
            }

            Panel(tr("Add a list")) {
                HStack {
                    TextField(tr("Name"), text: $listName).textFieldStyle(.roundedBorder).frame(width: 180)
                    TextField("https://…", text: $listURL).textFieldStyle(.roundedBorder)
                    Toggle(tr("Allow list"), isOn: $listAllow).toggleStyle(.checkbox)
                    Button(tr("Add")) { addList(name: listName, url: listURL, allow: listAllow) }
                        .buttonStyle(NeonButtonStyle()).disabled(!listURL.lowercased().hasPrefix("http"))
                }
                HintText(tr("Formats: hosts, AdBlock/AdGuard, dnsmasq, Unbound, RPZ, Clash, v2ray, sing-box JSON, plain domains, CIDR."))
                Text(tr("Presets")).font(Theme.mono(11, .bold)).foregroundStyle(Theme.dim)
                FlowRow(items: ListPresets.all.map { $0.name }) { name in
                    if let p = ListPresets.all.first(where: { $0.name == name }) { addList(name: p.name, url: p.url, allow: false) }
                }
            }
        }
    }

    private func listRow(_ l: ListSource) -> some View {
        let id = l.id
        return HStack {
            Toggle("", isOn: Binding(
                get: { model.draft.lists.first { $0.id == id }?.enabled ?? false },
                set: { v in if let i = model.draft.lists.firstIndex(where: { $0.id == id }) { model.draft.lists[i].enabled = v } }
            )).labelsHidden().toggleStyle(.checkbox)
            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text(l.name)
                    if l.isAllowList { Tag(text: tr("allow"), color: Theme.neon) }
                }
                Text(l.url).font(Theme.mono(10)).foregroundStyle(Theme.dim).lineLimit(1).truncationMode(.middle)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 2) {
                Text("\(l.ruleCount) \(tr("rules"))").font(Theme.mono(11)).foregroundStyle(Theme.cyan)
                if let e = l.lastError {
                    Text(e).font(Theme.mono(10)).foregroundStyle(Theme.danger).lineLimit(1)
                } else if let d = l.lastUpdated {
                    Text(d.formatted(date: .abbreviated, time: .shortened)).font(Theme.mono(10)).foregroundStyle(Theme.dim)
                } else {
                    Text(tr("not downloaded yet")).font(Theme.mono(10)).foregroundStyle(Theme.warn)
                }
            }
            Button { model.draft.lists.removeAll { $0.id == id } } label: { Image(systemName: "trash") }
                .buttonStyle(.plain).foregroundStyle(Theme.dim)
        }
        .padding(.vertical, 3)
    }

    private func addList(name: String, url: String, allow: Bool) {
        let u = url.trimmingCharacters(in: .whitespaces)
        guard !u.isEmpty else { return }
        if model.draft.lists.contains(where: { $0.url == u }) { model.show(tr("Already in the list")); return }
        model.draft.lists.append(ListSource(name: name.isEmpty ? (URL(string: u)?.host ?? u) : name, url: u, isAllowList: allow))
        listName = ""; listURL = ""; listAllow = false
    }
}

/// Simple wrapping row of buttons.
struct FlowRow: View {
    var items: [String]
    var action: (String) -> Void

    var body: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), spacing: 8, alignment: .leading)], alignment: .leading, spacing: 8) {
            ForEach(items, id: \.self) { item in
                Button("+ " + item) { action(item) }.buttonStyle(NeonButtonStyle(color: Theme.cyan))
            }
        }
    }
}
