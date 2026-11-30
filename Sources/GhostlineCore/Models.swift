import Foundation

public let GhostlineVersion = "0.2.1"

// MARK: - Upstream servers

public enum UpstreamProtocol: String, Codable, CaseIterable, Sendable {
    case doh, dot, doq, udp

    public var label: String {
        switch self {
        case .doh: return "DoH"
        case .dot: return "DoT"
        case .doq: return "DoQ"
        case .udp: return "UDP"
        }
    }
}

public struct UpstreamServer: Codable, Hashable, Identifiable, Sendable {
    public var id: String { "\(proto.rawValue)|\(address)" }
    public var name: String
    public var proto: UpstreamProtocol
    /// DoH: full URL (https://host/dns-query). DoT/DoQ/UDP: host[:port]
    public var address: String
    /// Optional fixed IPs for the server host (avoids bootstrap lookups).
    public var bootstrapIPs: [String]
    public var filtersAds: Bool
    public var enabled: Bool

    public init(name: String, proto: UpstreamProtocol, address: String,
                bootstrapIPs: [String] = [], filtersAds: Bool = false, enabled: Bool = true) {
        self.name = name
        self.proto = proto
        self.address = address
        self.bootstrapIPs = bootstrapIPs
        self.filtersAds = filtersAds
        self.enabled = enabled
    }

    /// Host name (or IP) of the server.
    public var host: String {
        if proto == .doh {
            return URL(string: address)?.host ?? address
        }
        return Self.splitHostPort(address, defaultPort: defaultPort).host
    }

    public var port: UInt16 {
        if proto == .doh {
            if let p = URL(string: address)?.port { return UInt16(p) }
            return 443
        }
        return Self.splitHostPort(address, defaultPort: defaultPort).port
    }

    public var defaultPort: UInt16 {
        switch proto {
        case .doh: return 443
        case .dot, .doq: return 853
        case .udp: return 53
        }
    }

    public static func splitHostPort(_ s: String, defaultPort: UInt16) -> (host: String, port: UInt16) {
        var str = s
        for prefix in ["tls://", "quic://", "udp://", "dns://"] where str.hasPrefix(prefix) {
            str.removeFirst(prefix.count)
        }
        // [v6]:port
        if str.hasPrefix("[") {
            if let close = str.firstIndex(of: "]") {
                let host = String(str[str.index(after: str.startIndex)..<close])
                let rest = str[str.index(after: close)...]
                if rest.hasPrefix(":"), let p = UInt16(rest.dropFirst()) { return (host, p) }
                return (host, defaultPort)
            }
        }
        let colonCount = str.filter { $0 == ":" }.count
        if colonCount == 1, let idx = str.lastIndex(of: ":") {
            let host = String(str[..<idx])
            if let p = UInt16(str[str.index(after: idx)...]) { return (host, p) }
            return (host, defaultPort)
        }
        return (str, defaultPort)
    }
}

// MARK: - Rules and lists

public enum ListFormat: String, Codable, CaseIterable, Sendable {
    case auto, hosts, adblock, dnsmasq, domains, clash, cidr
}

public struct ListSource: Codable, Hashable, Identifiable, Sendable {
    public var id: UUID
    public var name: String
    public var url: String
    public var enabled: Bool
    public var format: ListFormat
    /// true = entries are allow rules, false = block rules (adblock @@ entries are always allow)
    public var isAllowList: Bool
    public var lastUpdated: Date?
    public var ruleCount: Int
    public var lastError: String?

    public init(name: String, url: String, enabled: Bool = true, format: ListFormat = .auto, isAllowList: Bool = false) {
        self.id = UUID()
        self.name = name
        self.url = url
        self.enabled = enabled
        self.format = format
        self.isAllowList = isAllowList
        self.lastUpdated = nil
        self.ruleCount = 0
        self.lastError = nil
    }
}

// MARK: - DPI

public enum DPIScope: String, Codable, CaseIterable, Sendable {
    /// apply desync to every TLS/HTTP connection through the proxy
    case all
    /// only to domains in the list (+ `fragment` rules)
    case list
    /// only to domains detected as blocked (+ list)
    case auto
}

public enum TCPSplitMode: String, Codable, CaseIterable, Sendable {
    case none
    /// split TCP segment in the middle of the SNI host name
    case sni
    /// split at a fixed byte position
    case position
}

public struct DesyncStrategy: Codable, Hashable, Sendable {
    /// Split the TLS ClientHello into several TLS records.
    public var tlsRecordSplit: Bool
    /// Where to split TCP segments.
    public var tcpSplit: TCPSplitMode
    public var splitPosition: Int
    /// Delay between segments (ms). Helps against reassembling DPI.
    public var segmentDelayMs: Int
    /// HTTP: "Host:" -> "hoSt:" style tricks
    public var httpHostMixCase: Bool
    /// HTTP: remove the space after "Host:"
    public var httpRemoveSpace: Bool

    public init(tlsRecordSplit: Bool = true, tcpSplit: TCPSplitMode = .sni, splitPosition: Int = 2,
                segmentDelayMs: Int = 5, httpHostMixCase: Bool = true, httpRemoveSpace: Bool = false) {
        self.tlsRecordSplit = tlsRecordSplit
        self.tcpSplit = tcpSplit
        self.splitPosition = splitPosition
        self.segmentDelayMs = segmentDelayMs
        self.httpHostMixCase = httpHostMixCase
        self.httpRemoveSpace = httpRemoveSpace
    }

    public var summary: String {
        var parts: [String] = []
        if tlsRecordSplit { parts.append("tlsrec") }
        switch tcpSplit {
        case .none: break
        case .sni: parts.append("split@sni")
        case .position: parts.append("split@\(splitPosition)")
        }
        if segmentDelayMs > 0 { parts.append("delay \(segmentDelayMs)ms") }
        if httpHostMixCase { parts.append("hostcase") }
        if httpRemoveSpace { parts.append("hostspace") }
        return parts.isEmpty ? "none" : parts.joined(separator: " + ")
    }

    /// Candidates tried by auto-tune, from least to most aggressive.
    public static let candidates: [DesyncStrategy] = [
        DesyncStrategy(tlsRecordSplit: true, tcpSplit: .none, segmentDelayMs: 0),
        DesyncStrategy(tlsRecordSplit: false, tcpSplit: .sni, segmentDelayMs: 0),
        DesyncStrategy(tlsRecordSplit: true, tcpSplit: .sni, segmentDelayMs: 0),
        DesyncStrategy(tlsRecordSplit: false, tcpSplit: .position, splitPosition: 1, segmentDelayMs: 10),
        DesyncStrategy(tlsRecordSplit: true, tcpSplit: .sni, segmentDelayMs: 20),
        DesyncStrategy(tlsRecordSplit: true, tcpSplit: .position, splitPosition: 3, segmentDelayMs: 50),
    ]
}

public struct DPISettings: Codable, Hashable, Sendable {
    public var enabled: Bool
    public var scope: DPIScope
    public var strategy: DesyncStrategy
    /// Domains (one per line) to which desync applies when scope == .list/.auto
    public var domainList: String
    /// Block outgoing UDP/443 so browsers fall back from QUIC to TCP (YouTube/Google).
    public var blockQUIC: Bool
    /// Automatically remember domains whose connections get reset after ClientHello.
    public var autoDetectBlocked: Bool
    /// Send DoH requests through the desync proxy (fragments the DoH ClientHello).
    public var fragmentDoH: Bool
    /// Domains used by auto-tune
    public var testDomains: [String]

    public init() {
        enabled = false
        scope = .auto
        strategy = DesyncStrategy()
        domainList = ""
        blockQUIC = false
        autoDetectBlocked = true
        fragmentDoH = false
        testDomains = ["www.youtube.com", "www.google.com", "discord.com"]
    }
}

// MARK: - Proxy

public struct ProxySettings: Codable, Hashable, Sendable {
    public var enabled: Bool
    /// One port serves HTTP, HTTPS (CONNECT), SOCKS4 and SOCKS5.
    public var port: UInt16
    public var setAsSystemProxy: Bool
    public var shareOnLAN: Bool
    /// socks5://host:port or http://host:port — used by `proxy` rules
    public var upstreamProxy: String

    public init() {
        enabled = false
        port = 8881
        setAsSystemProxy = true
        shareOnLAN = false
        upstreamProxy = ""
    }
}

// MARK: - Settings

public enum BlockResponse: String, Codable, CaseIterable, Sendable {
    case zeroIP, nxdomain, refused
}

public enum UIMode: String, Codable, CaseIterable, Sendable {
    case simple, full
}

public enum AppLanguage: String, Codable, CaseIterable, Sendable {
    case en, vi
}

public struct Settings: Codable, Hashable, Sendable {
    public var servers: [UpstreamServer]
    public var autoSelect: Bool
    public var preferredServerID: String?
    public var bootstrapDNS: [String]
    public var cacheEnabled: Bool
    public var blockResponse: BlockResponse
    public var blockIPv6AAAA: Bool
    public var customRules: String
    public var lists: [ListSource]
    public var listRefreshHours: Int
    public var dpi: DPISettings
    public var proxy: ProxySettings
    public var lanDNS: Bool
    public var queryLogEnabled: Bool
    public var autoConnect: Bool
    public var leakCheckAfterConnect: Bool
    public var language: AppLanguage
    public var uiMode: UIMode
    /// Best server id per network key
    public var bestServerPerNetwork: [String: String]

    public init() {
        servers = BuiltinServers.all
        autoSelect = true
        preferredServerID = nil
        bootstrapDNS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        cacheEnabled = true
        blockResponse = .zeroIP
        blockIPv6AAAA = false
        customRules = """
        # Ghostline rules — one per line. Examples:
        # ads.example.com            -> block (and subdomains)
        # allow good.example.com     -> never block
        # example.org ip=1.2.3.4     -> answer with a fixed IP
        # keyword:tracker            -> block names containing "tracker"
        # regexp:^ad[0-9]+\\.        -> block by regular expression
        # cidr:203.0.113.0/24        -> block answers in this range
        # youtube.com fragment       -> always apply DPI desync
        # example.net proxy          -> route via upstream proxy

        """
        lists = []
        listRefreshHours = 24
        dpi = DPISettings()
        proxy = ProxySettings()
        lanDNS = false
        queryLogEnabled = false
        autoConnect = false
        leakCheckAfterConnect = true
        language = .vi
        uiMode = .simple
        bestServerPerNetwork = [:]
    }

    /// Copy suitable for export: drops machine-bound values.
    public func exportable() -> Settings {
        var s = self
        s.bestServerPerNetwork = [:]
        s.proxy.shareOnLAN = false
        s.lanDNS = false
        for i in s.lists.indices { s.lists[i].lastUpdated = nil; s.lists[i].lastError = nil }
        return s
    }

    /// Sanitize an imported backup: never enable LAN sharing on import.
    public func sanitizedImport() -> Settings {
        var s = self
        s.proxy.shareOnLAN = false
        s.lanDNS = false
        s.bestServerPerNetwork = [:]
        if s.servers.isEmpty { s.servers = BuiltinServers.all }
        return s
    }

    // Tolerant decoding so old/partial backups still load.
    enum CodingKeys: String, CodingKey {
        case servers, autoSelect, preferredServerID, bootstrapDNS, cacheEnabled, blockResponse,
             blockIPv6AAAA, customRules, lists, listRefreshHours, dpi, proxy, lanDNS,
             queryLogEnabled, autoConnect, leakCheckAfterConnect, language, uiMode, bestServerPerNetwork
    }

    public init(from decoder: Decoder) throws {
        let d = Settings()
        let c = try decoder.container(keyedBy: CodingKeys.self)
        servers = (try? c.decode([UpstreamServer].self, forKey: .servers)) ?? d.servers
        autoSelect = (try? c.decode(Bool.self, forKey: .autoSelect)) ?? d.autoSelect
        preferredServerID = try? c.decode(String.self, forKey: .preferredServerID)
        bootstrapDNS = (try? c.decode([String].self, forKey: .bootstrapDNS)) ?? d.bootstrapDNS
        cacheEnabled = (try? c.decode(Bool.self, forKey: .cacheEnabled)) ?? d.cacheEnabled
        blockResponse = (try? c.decode(BlockResponse.self, forKey: .blockResponse)) ?? d.blockResponse
        blockIPv6AAAA = (try? c.decode(Bool.self, forKey: .blockIPv6AAAA)) ?? d.blockIPv6AAAA
        customRules = (try? c.decode(String.self, forKey: .customRules)) ?? d.customRules
        lists = (try? c.decode([ListSource].self, forKey: .lists)) ?? d.lists
        listRefreshHours = (try? c.decode(Int.self, forKey: .listRefreshHours)) ?? d.listRefreshHours
        dpi = (try? c.decode(DPISettings.self, forKey: .dpi)) ?? d.dpi
        proxy = (try? c.decode(ProxySettings.self, forKey: .proxy)) ?? d.proxy
        lanDNS = (try? c.decode(Bool.self, forKey: .lanDNS)) ?? d.lanDNS
        queryLogEnabled = (try? c.decode(Bool.self, forKey: .queryLogEnabled)) ?? d.queryLogEnabled
        autoConnect = (try? c.decode(Bool.self, forKey: .autoConnect)) ?? d.autoConnect
        leakCheckAfterConnect = (try? c.decode(Bool.self, forKey: .leakCheckAfterConnect)) ?? d.leakCheckAfterConnect
        language = (try? c.decode(AppLanguage.self, forKey: .language)) ?? d.language
        uiMode = (try? c.decode(UIMode.self, forKey: .uiMode)) ?? d.uiMode
        bestServerPerNetwork = (try? c.decode([String: String].self, forKey: .bestServerPerNetwork)) ?? [:]
    }
}

// MARK: - Status & reports

public struct LeakCheckResult: Codable, Hashable, Sendable {
    public var passed: Bool
    public var systemResolverPointsToUs: Bool
    public var queryReachedUs: Bool
    public var details: String
    public var date: Date

    public init(passed: Bool, systemResolverPointsToUs: Bool, queryReachedUs: Bool, details: String) {
        self.passed = passed
        self.systemResolverPointsToUs = systemResolverPointsToUs
        self.queryReachedUs = queryReachedUs
        self.details = details
        self.date = Date()
    }
}

public enum ConnectionState: String, Codable, Sendable {
    case disconnected, connecting, connected, disconnecting, error
}

public struct DaemonStatus: Codable, Hashable, Sendable {
    public var state: ConnectionState
    public var activeServerID: String?
    public var activeServerName: String?
    public var healthyServers: Int
    public var queriesTotal: Int
    public var queriesBlocked: Int
    public var cacheHits: Int
    public var avgLatencyMs: Double
    public var leak: LeakCheckResult?
    public var proxyRunning: Bool
    public var proxyPort: UInt16
    public var proxyConnections: Int
    public var dpiActive: Bool
    public var dpiStrategy: String
    public var quicBlocked: Bool
    public var lanDNS: Bool
    public var lanAddresses: [String]
    public var networkKey: String
    public var lastError: String?
    public var version: String
    public var connectedSince: Date?
    public var detectedBlocked: [String]
    public var ruleCount: Int
    /// Upstream latency per second for the last 60 s (oldest first). nil when disconnected / older daemon.
    public var latencyHistory: [Double]?

    public init() {
        state = .disconnected
        activeServerID = nil
        activeServerName = nil
        healthyServers = 0
        queriesTotal = 0
        queriesBlocked = 0
        cacheHits = 0
        avgLatencyMs = 0
        leak = nil
        proxyRunning = false
        proxyPort = 0
        proxyConnections = 0
        dpiActive = false
        dpiStrategy = ""
        quicBlocked = false
        lanDNS = false
        lanAddresses = []
        networkKey = ""
        lastError = nil
        version = GhostlineVersion
        connectedSince = nil
        detectedBlocked = []
        ruleCount = 0
        latencyHistory = nil
    }
}

public struct ScanResult: Codable, Hashable, Identifiable, Sendable {
    public var id: String { serverID }
    public var serverID: String
    public var name: String
    public var proto: UpstreamProtocol
    public var latencyMs: Double?
    public var loss: Double
    public var dnssec: Bool?
    public var adFiltering: Bool?
    public var poisoned: Bool
    public var error: String?

    public init(serverID: String, name: String, proto: UpstreamProtocol) {
        self.serverID = serverID
        self.name = name
        self.proto = proto
        self.latencyMs = nil
        self.loss = 1
        self.dnssec = nil
        self.adFiltering = nil
        self.poisoned = false
        self.error = nil
    }

    public var healthy: Bool { latencyMs != nil && !poisoned && loss < 0.5 }
}

public struct LookupRow: Codable, Hashable, Identifiable, Sendable {
    public var id: String { source }
    public var source: String
    public var answers: [String]
    public var latencyMs: Double?
    public var error: String?
    public var suspicious: Bool

    public init(source: String, answers: [String], latencyMs: Double?, error: String?, suspicious: Bool = false) {
        self.source = source
        self.answers = answers
        self.latencyMs = latencyMs
        self.error = error
        self.suspicious = suspicious
    }
}

public struct LookupReport: Codable, Hashable, Sendable {
    public var domain: String
    public var type: String
    public var rows: [LookupRow]
    public var poisoningSuspected: Bool
    public var notes: [String]

    public init(domain: String, type: String, rows: [LookupRow], poisoningSuspected: Bool, notes: [String]) {
        self.domain = domain
        self.type = type
        self.rows = rows
        self.poisoningSuspected = poisoningSuspected
        self.notes = notes
    }
}

public struct QueryLogEntry: Codable, Hashable, Identifiable, Sendable {
    public var id: UUID
    public var time: Date
    public var domain: String
    public var type: String
    public var action: String
    public var upstream: String
    public var latencyMs: Double
    public var answers: [String]
    public var client: String

    public init(domain: String, type: String, action: String, upstream: String, latencyMs: Double, answers: [String], client: String) {
        self.id = UUID()
        self.time = Date()
        self.domain = domain
        self.type = type
        self.action = action
        self.upstream = upstream
        self.latencyMs = latencyMs
        self.answers = answers
        self.client = client
    }
}

public struct CleanIPResult: Codable, Hashable, Identifiable, Sendable {
    public var id: String { ip }
    public var ip: String
    public var latencyMs: Double

    public init(ip: String, latencyMs: Double) {
        self.ip = ip
        self.latencyMs = latencyMs
    }
}

public struct ProxyConnectionInfo: Codable, Hashable, Identifiable, Sendable {
    public var id: UUID
    public var target: String
    public var kind: String
    public var desync: Bool
    public var via: String
    public var started: Date
    public var bytesUp: Int
    public var bytesDown: Int

    public init(id: UUID, target: String, kind: String, desync: Bool, via: String, started: Date, bytesUp: Int, bytesDown: Int) {
        self.id = id
        self.target = target
        self.kind = kind
        self.desync = desync
        self.via = via
        self.started = started
        self.bytesUp = bytesUp
        self.bytesDown = bytesDown
    }
}
