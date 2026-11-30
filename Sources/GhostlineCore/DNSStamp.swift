import Foundation

/// DNS stamps (sdns://…) — https://dnscrypt.info/stamps-specifications
public struct DNSStamp: Hashable, Sendable {
    public enum Kind: UInt8, CaseIterable, Sendable {
        case plain = 0x00, dnscrypt = 0x01, doh = 0x02, dot = 0x03, doq = 0x04, odohTarget = 0x05
        case dnscryptRelay = 0x81, odohRelay = 0x85

        public var label: String {
            switch self {
            case .plain: return "Plain DNS"
            case .dnscrypt: return "DNSCrypt"
            case .doh: return "DNS-over-HTTPS"
            case .dot: return "DNS-over-TLS"
            case .doq: return "DNS-over-QUIC"
            case .odohTarget: return "Oblivious DoH target"
            case .dnscryptRelay: return "Anonymized DNSCrypt relay"
            case .odohRelay: return "Oblivious DoH relay"
            }
        }
    }

    public var kind: Kind
    public var dnssec: Bool
    public var noLog: Bool
    public var noFilter: Bool
    public var address: String
    public var hashes: [[UInt8]]
    public var hostname: String
    public var path: String
    public var bootstrap: [String]
    public var publicKey: [UInt8]
    public var providerName: String

    public init(kind: Kind, dnssec: Bool = false, noLog: Bool = false, noFilter: Bool = false,
                address: String = "", hashes: [[UInt8]] = [], hostname: String = "", path: String = "",
                bootstrap: [String] = [], publicKey: [UInt8] = [], providerName: String = "") {
        self.kind = kind
        self.dnssec = dnssec
        self.noLog = noLog
        self.noFilter = noFilter
        self.address = address
        self.hashes = hashes
        self.hostname = hostname
        self.path = path
        self.bootstrap = bootstrap
        self.publicKey = publicKey
        self.providerName = providerName
    }

    // MARK: parse

    public static func parse(_ stamp: String) throws -> DNSStamp {
        var s = stamp.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.lowercased().hasPrefix("sdns://") else { throw DNSError("stamp must start with sdns://") }
        s.removeFirst(7)
        guard let data = base64URLDecode(s) else { throw DNSError("invalid base64") }
        let b = [UInt8](data)
        guard !b.isEmpty, let kind = Kind(rawValue: b[0]) else { throw DNSError("unknown stamp type") }
        var off = 1
        var st = DNSStamp(kind: kind)

        func lp() throws -> [UInt8] {
            guard off < b.count else { throw DNSError("truncated stamp") }
            let len = Int(b[off]); off += 1
            guard off + len <= b.count else { throw DNSError("truncated stamp") }
            let v = Array(b[off..<(off + len)]); off += len
            return v
        }
        func vlp() throws -> [[UInt8]] {
            var out: [[UInt8]] = []
            while true {
                guard off < b.count else { throw DNSError("truncated stamp") }
                let raw = b[off]; off += 1
                let len = Int(raw & 0x7F)
                guard off + len <= b.count else { throw DNSError("truncated stamp") }
                let v = Array(b[off..<(off + len)]); off += len
                if !v.isEmpty { out.append(v) }
                if raw & 0x80 == 0 { break }
            }
            return out
        }
        func str(_ v: [UInt8]) -> String { String(decoding: v, as: UTF8.self) }

        if kind == .dnscryptRelay {
            st.address = try str(lp())
            return st
        }
        guard off + 8 <= b.count else { throw DNSError("truncated props") }
        var props: UInt64 = 0
        for i in 0..<8 { props |= UInt64(b[off + i]) << (8 * UInt64(i)) }
        off += 8
        st.dnssec = props & 1 != 0
        st.noLog = props & 2 != 0
        st.noFilter = props & 4 != 0

        switch kind {
        case .plain:
            st.address = try str(lp())
        case .dnscrypt:
            st.address = try str(lp())
            st.publicKey = try lp()
            st.providerName = try str(lp())
        case .doh, .odohRelay:
            st.address = try str(lp())
            st.hashes = try vlp()
            st.hostname = try str(lp())
            st.path = try str(lp())
            if off < b.count { st.bootstrap = try vlp().map(str) }
        case .dot, .doq:
            st.address = try str(lp())
            st.hashes = try vlp()
            st.hostname = try str(lp())
            if off < b.count { st.bootstrap = try vlp().map(str) }
        case .odohTarget:
            st.hostname = try str(lp())
            st.path = try str(lp())
        case .dnscryptRelay:
            break
        }
        return st
    }

    // MARK: build

    public func encoded() -> String {
        var b: [UInt8] = [kind.rawValue]
        func lp(_ v: [UInt8]) { b.append(UInt8(min(v.count, 255))); b += v.prefix(255) }
        func lps(_ s: String) { lp(Array(s.utf8)) }
        func vlp(_ items: [[UInt8]]) {
            if items.isEmpty { b.append(0); return }
            for (i, v) in items.enumerated() {
                let more: UInt8 = i < items.count - 1 ? 0x80 : 0
                b.append(UInt8(min(v.count, 127)) | more)
                b += v.prefix(127)
            }
        }
        if kind == .dnscryptRelay {
            lps(address)
            return "sdns://" + DNSStamp.base64URLEncode(Data(b))
        }
        var props: UInt64 = 0
        if dnssec { props |= 1 }
        if noLog { props |= 2 }
        if noFilter { props |= 4 }
        for i in 0..<8 { b.append(UInt8((props >> (8 * UInt64(i))) & 0xFF)) }
        switch kind {
        case .plain:
            lps(address)
        case .dnscrypt:
            lps(address); lp(publicKey); lps(providerName)
        case .doh, .odohRelay:
            lps(address); vlp(hashes); lps(hostname); lps(path)
            if !bootstrap.isEmpty { vlp(bootstrap.map { Array($0.utf8) }) }
        case .dot, .doq:
            lps(address); vlp(hashes); lps(hostname)
            if !bootstrap.isEmpty { vlp(bootstrap.map { Array($0.utf8) }) }
        case .odohTarget:
            lps(hostname); lps(path)
        case .dnscryptRelay:
            break
        }
        return "sdns://" + DNSStamp.base64URLEncode(Data(b))
    }

    /// Converts to an upstream Ghostline can use (DoH/DoT/DoQ/plain).
    public func toUpstream(name: String? = nil) -> UpstreamServer? {
        let ipOnly = UpstreamServer.splitHostPort(address, defaultPort: 0).host
        let boot = (IPAddr.isIP(ipOnly) ? [ipOnly] : []) + bootstrap.filter { IPAddr.isIP($0) }
        switch kind {
        case .doh:
            let host = hostname.isEmpty ? ipOnly : hostname
            let p = path.isEmpty ? "/dns-query" : path
            return UpstreamServer(name: name ?? host, proto: .doh, address: "https://\(host)\(p)", bootstrapIPs: boot,
                                  filtersAds: !noFilter)
        case .dot:
            let hp = UpstreamServer.splitHostPort(hostname, defaultPort: 853)
            let port = UpstreamServer.splitHostPort(address, defaultPort: hp.port).port
            return UpstreamServer(name: name ?? hp.host, proto: .dot, address: "\(hp.host):\(port)", bootstrapIPs: boot,
                                  filtersAds: !noFilter)
        case .doq:
            let hp = UpstreamServer.splitHostPort(hostname, defaultPort: 853)
            let port = UpstreamServer.splitHostPort(address, defaultPort: hp.port).port
            return UpstreamServer(name: name ?? hp.host, proto: .doq, address: "\(hp.host):\(port)", bootstrapIPs: boot,
                                  filtersAds: !noFilter)
        case .plain:
            let hp = UpstreamServer.splitHostPort(address, defaultPort: 53)
            return UpstreamServer(name: name ?? hp.host, proto: .udp, address: "\(hp.host):\(hp.port)")
        default:
            return nil
        }
    }

    public static func from(upstream u: UpstreamServer) -> DNSStamp {
        let addr = u.bootstrapIPs.first ?? ""
        switch u.proto {
        case .doh:
            let url = URL(string: u.address)
            var host = url?.host ?? u.host
            if let p = url?.port { host += ":\(p)" }
            return DNSStamp(kind: .doh, address: addr, hostname: host, path: url?.path.isEmpty == false ? url!.path : "/dns-query")
        case .dot:
            return DNSStamp(kind: .dot, address: addr, hostname: u.port == 853 ? u.host : "\(u.host):\(u.port)")
        case .doq:
            return DNSStamp(kind: .doq, address: addr, hostname: u.port == 853 ? u.host : "\(u.host):\(u.port)")
        case .udp:
            return DNSStamp(kind: .plain, address: u.address)
        }
    }

    public var hashesHex: [String] {
        hashes.map { $0.map { String(format: "%02x", $0) }.joined() }
    }

    // MARK: base64url

    public static func base64URLDecode(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }

    public static func base64URLEncode(_ d: Data) -> String {
        d.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
