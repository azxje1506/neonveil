import Foundation
import GhostlineCore

/// Downloads rule lists (hosts / AdBlock / dnsmasq / Unbound / RPZ / Clash / v2ray / sing-box / CIDR) and caches them on disk.
enum ListManager {
    static func path(for list: ListSource) -> String {
        GhostlinePaths.listsDir + "/\(list.id.uuidString).txt"
    }

    static func cachedRules(_ list: ListSource) -> [Rule] {
        guard let text = try? String(contentsOfFile: path(for: list), encoding: .utf8) else { return [] }
        return ListParser.parse(text, format: list.format, isAllowList: list.isAllowList)
    }

    static func needsRefresh(_ list: ListSource, hours: Int) -> Bool {
        guard list.enabled else { return false }
        guard let last = list.lastUpdated else { return true }
        return Date().timeIntervalSince(last) > Double(max(1, hours)) * 3600
    }

    /// Blocking download of the given lists. Returns updated metadata.
    static func refresh(_ lists: [ListSource], force: Bool, hours: Int) -> [ListSource] {
        try? FileManager.default.createDirectory(atPath: GhostlinePaths.listsDir, withIntermediateDirectories: true)
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 30
        cfg.timeoutIntervalForResource = 120
        cfg.urlCache = nil
        cfg.connectionProxyDictionary = ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0]
        let session = URLSession(configuration: cfg)
        defer { session.finishTasksAndInvalidate() }

        var out = lists
        for i in out.indices where out[i].enabled && (force || needsRefresh(out[i], hours: hours)) {
            guard let url = URL(string: out[i].url), url.scheme == "https" || url.scheme == "http" else {
                out[i].lastError = "invalid URL"
                continue
            }
            let sem = DispatchSemaphore(value: 0)
            let box = Atomic<(Data?, String?)>((nil, "timeout"))
            session.dataTask(with: url) { data, resp, err in
                if let err { box.set((nil, err.localizedDescription)) }
                else if let http = resp as? HTTPURLResponse, http.statusCode != 200 { box.set((nil, "HTTP \(http.statusCode)")) }
                else { box.set((data, nil)) }
                sem.signal()
            }.resume()
            _ = sem.wait(timeout: .now() + 130)
            let (data, err) = box.get()
            guard let data, data.count < 80 * 1024 * 1024 else {
                out[i].lastError = err ?? "too large"
                Log.warn("list '\(out[i].name)' download failed: \(out[i].lastError ?? "")")
                continue
            }
            let text = String(decoding: data, as: UTF8.self)
            let rules = ListParser.parse(text, format: out[i].format, isAllowList: out[i].isAllowList)
            do {
                try text.write(toFile: path(for: out[i]), atomically: true, encoding: .utf8)
                out[i].ruleCount = rules.count
                out[i].lastUpdated = Date()
                out[i].lastError = rules.isEmpty ? "no rules recognised" : nil
                Log.info("list '\(out[i].name)': \(rules.count) rules")
            } catch {
                out[i].lastError = "\(error)"
            }
        }
        return out
    }

    static func deleteOrphans(keeping lists: [ListSource]) {
        let keep = Set(lists.map { "\($0.id.uuidString).txt" })
        let files = (try? FileManager.default.contentsOfDirectory(atPath: GhostlinePaths.listsDir)) ?? []
        for f in files where !keep.contains(f) {
            try? FileManager.default.removeItem(atPath: GhostlinePaths.listsDir + "/" + f)
        }
    }
}
