import Foundation
import GhostlineCore

struct ProxyState: Codable, Hashable {
    var enabled: Bool
    var server: String
    var port: Int
}

struct ServiceSnapshot: Codable, Hashable {
    var name: String
    var dns: [String]          // empty = DHCP ("Empty")
    var web: ProxyState?
    var secure: ProxyState?
    var socks: ProxyState?
}

/// Persisted in state.json before anything is changed.
struct SavedState: Codable {
    var services: [ServiceSnapshot] = []
    var dnsChanged = false
    var proxyChanged = false
    var pfToken: String?
    var cleanExit = true
    var date = Date()
    var detectedBlocked: [String] = []
}

/// macOS network configuration through `networksetup`.
enum SystemConfig {
    static let ourDNS = ["127.0.0.1", "::1"]

    static func services() -> [String] {
        let out = Shell.networksetup("-listallnetworkservices").out
        return out.split(separator: "\n").map(String.init).filter {
            !$0.isEmpty && !$0.hasPrefix("An asterisk") && !$0.hasPrefix("*")
        }
    }

    static func dns(of service: String) -> [String] {
        let out = Shell.networksetup("-getdnsservers", service).out
        if out.contains("There aren't any") || out.contains("Error") { return [] }
        return out.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { IPAddr.isIP($0) }
    }

    static func setDNS(_ service: String, _ servers: [String]) {
        if servers.isEmpty {
            Shell.run("/usr/sbin/networksetup", ["-setdnsservers", service, "Empty"])
        } else {
            Shell.run("/usr/sbin/networksetup", ["-setdnsservers", service] + servers)
        }
    }

    static func proxy(_ kind: String, of service: String) -> ProxyState? {
        // kind: web | secureweb | socksfirewall
        let out = Shell.networksetup("-get\(kind)proxy", service).out
        var enabled = false, server = "", port = 0
        for line in out.split(separator: "\n") {
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2 else { continue }
            switch parts[0] {
            case "Enabled": enabled = parts[1] == "Yes"
            case "Server": server = parts[1]
            case "Port": port = Int(parts[1]) ?? 0
            default: break
            }
        }
        return ProxyState(enabled: enabled, server: server, port: port)
    }

    static func setProxy(_ kind: String, _ service: String, _ st: ProxyState) {
        if !st.server.isEmpty && st.port > 0 {
            Shell.run("/usr/sbin/networksetup", ["-set\(kind)proxy", service, st.server, String(st.port)])
        }
        Shell.run("/usr/sbin/networksetup", ["-set\(kind)proxystate", service, st.enabled ? "on" : "off"])
    }

    static func flushCache() {
        Shell.run("/usr/bin/dscacheutil", ["-flushcache"])
        Shell.run("/usr/bin/killall", ["-HUP", "mDNSResponder"])
    }

    // MARK: snapshot

    /// Takes a snapshot, preserving values from an older snapshot when the current
    /// value is already ours (e.g. after a crash).
    static func snapshot(previous: SavedState?) -> [ServiceSnapshot] {
        var out: [ServiceSnapshot] = []
        let prev = Dictionary((previous?.services ?? []).map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
        for svc in services() {
            var snap = ServiceSnapshot(name: svc, dns: dns(of: svc),
                                       web: proxy("web", of: svc), secure: proxy("secureweb", of: svc),
                                       socks: proxy("socksfirewall", of: svc))
            if let p = prev[svc] {
                if Set(snap.dns).isSubset(of: Set(ourDNS)) && !snap.dns.isEmpty { snap.dns = p.dns }
                if snap.web?.server == "127.0.0.1" { snap.web = p.web }
                if snap.secure?.server == "127.0.0.1" { snap.secure = p.secure }
                if snap.socks?.server == "127.0.0.1" { snap.socks = p.socks }
            } else if Set(snap.dns).isSubset(of: Set(ourDNS)) && !snap.dns.isEmpty {
                snap.dns = []  // leftover from an old run with no snapshot: fall back to DHCP
            }
            out.append(snap)
        }
        return out
    }

    static func applyOurDNS() {
        for svc in services() where dns(of: svc) != ourDNS {
            setDNS(svc, ourDNS)
        }
        flushCache()
    }

    static func systemPointsToUs() -> Bool {
        // scutil --dns: first resolver's nameserver[0]
        let out = Shell.run("/usr/sbin/scutil", ["--dns"]).out
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("nameserver[0]") {
                return t.hasSuffix("127.0.0.1") || t.hasSuffix("::1")
            }
        }
        return false
    }

    static func applyProxy(port: UInt16) {
        let st = ProxyState(enabled: true, server: "127.0.0.1", port: Int(port))
        for svc in services() {
            setProxy("web", svc, st)
            setProxy("secureweb", svc, st)
            setProxy("socksfirewall", svc, st)
        }
    }

    static func restore(_ services: [ServiceSnapshot], dns: Bool, proxy: Bool) {
        let current = Set(self.services())
        for s in services where current.contains(s.name) {
            if dns { setDNS(s.name, s.dns) }
            if proxy {
                if let w = s.web { setProxy("web", s.name, w) }
                if let w = s.secure { setProxy("secureweb", s.name, w) }
                if let w = s.socks { setProxy("socksfirewall", s.name, w) }
            }
        }
        if dns {
            // services that appeared after connecting: give them back DHCP DNS if they point to us
            for svc in current where !services.contains(where: { $0.name == svc }) {
                if Set(self.dns(of: svc)).isSubset(of: Set(ourDNS)) && !self.dns(of: svc).isEmpty { setDNS(svc, []) }
            }
            flushCache()
        }
    }

    /// Shell script used by the recovery job when the daemon is gone.
    static func restoreScript(_ services: [ServiceSnapshot], proxy: Bool) -> String {
        func q(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
        var lines = ["#!/bin/sh", "# Generated by Ghostline — restores network settings saved before connecting.",
                     "NS=/usr/sbin/networksetup"]
        for s in services {
            let dnsArgs = s.dns.isEmpty ? "Empty" : s.dns.map(q).joined(separator: " ")
            lines.append("$NS -setdnsservers \(q(s.name)) \(dnsArgs) 2>/dev/null")
            if proxy {
                for (kind, st) in [("web", s.web), ("secureweb", s.secure), ("socksfirewall", s.socks)] {
                    guard let st else { continue }
                    if !st.server.isEmpty && st.port > 0 {
                        lines.append("$NS -set\(kind)proxy \(q(s.name)) \(q(st.server)) \(st.port) 2>/dev/null")
                    }
                    lines.append("$NS -set\(kind)proxystate \(q(s.name)) \(st.enabled ? "on" : "off") 2>/dev/null")
                }
            }
        }
        lines.append("/usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder 2>/dev/null")
        lines.append("exit 0")
        return lines.joined(separator: "\n") + "\n"
    }

    // MARK: network identity

    /// Identifies the current network (interface + gateway + gateway MAC).
    static func networkKey() -> String {
        let out = Shell.run("/sbin/route", ["-n", "get", "default"], timeout: 5).out
        var gw = "", iface = ""
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("gateway:") { gw = t.replacingOccurrences(of: "gateway:", with: "").trimmingCharacters(in: .whitespaces) }
            if t.hasPrefix("interface:") { iface = t.replacingOccurrences(of: "interface:", with: "").trimmingCharacters(in: .whitespaces) }
        }
        var mac = ""
        if IPAddr.isIP(gw) {
            let arp = Shell.run("/usr/sbin/arp", ["-n", gw], timeout: 5).out
            if let r = arp.range(of: " at ") {
                mac = String(arp[r.upperBound...].prefix(while: { $0 != " " }))
            }
        }
        if gw.isEmpty { return "offline" }
        return "\(iface)|\(gw)|\(mac)"
    }

    static func lanAddresses() -> [String] {
        var out: [String] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return [] }
        defer { freeifaddrs(ifaddr) }
        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = p {
            let ifa = cur.pointee
            let name = String(cString: ifa.ifa_name)
            if let addr = ifa.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET),
               (ifa.ifa_flags & UInt32(IFF_UP)) != 0, (ifa.ifa_flags & UInt32(IFF_LOOPBACK)) == 0,
               name.hasPrefix("en") || name.hasPrefix("bridge") {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    out.append(String(cString: host))
                }
            }
            p = ifa.ifa_next
        }
        return out
    }
}

/// Blocks QUIC (UDP/443) with a pf anchor so browsers fall back to TCP, where the desync proxy works.
enum PacketFilter {
    static let anchor = "com.apple/250.Ghostline"

    static func blockQUIC() -> String? {
        let rules = "block drop out quick proto udp from any to any port 443\n"
        let path = GhostlinePaths.supportDir + "/pf-quic.conf"
        try? rules.write(toFile: path, atomically: true, encoding: .utf8)
        let load = Shell.run("/sbin/pfctl", ["-a", anchor, "-f", path])
        if load.status != 0 { Log.warn("pfctl load: \(load.out)") }
        let en = Shell.run("/sbin/pfctl", ["-E"]).out
        var token: String? = nil
        for line in en.split(separator: "\n") where line.contains("Token") {
            token = line.split(separator: ":").last.map { $0.trimmingCharacters(in: .whitespaces) }
        }
        Log.info("QUIC blocked via pf (token \(token ?? "?"))")
        return token
    }

    static func unblockQUIC(token: String?) {
        Shell.run("/sbin/pfctl", ["-a", anchor, "-F", "rules"])
        if let t = token, !t.isEmpty {
            Shell.run("/sbin/pfctl", ["-X", t])
        }
    }
}
