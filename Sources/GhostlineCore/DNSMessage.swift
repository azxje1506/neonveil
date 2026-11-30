import Foundation

public enum DNSType {
    public static let A: UInt16 = 1
    public static let NS: UInt16 = 2
    public static let CNAME: UInt16 = 5
    public static let SOA: UInt16 = 6
    public static let PTR: UInt16 = 12
    public static let MX: UInt16 = 15
    public static let TXT: UInt16 = 16
    public static let AAAA: UInt16 = 28
    public static let SRV: UInt16 = 33
    public static let OPT: UInt16 = 41
    public static let DS: UInt16 = 43
    public static let RRSIG: UInt16 = 46
    public static let DNSKEY: UInt16 = 48
    public static let SVCB: UInt16 = 64
    public static let HTTPS: UInt16 = 65
    public static let ANY: UInt16 = 255

    public static func name(_ t: UInt16) -> String {
        switch t {
        case A: return "A"
        case NS: return "NS"
        case CNAME: return "CNAME"
        case SOA: return "SOA"
        case PTR: return "PTR"
        case MX: return "MX"
        case TXT: return "TXT"
        case AAAA: return "AAAA"
        case SRV: return "SRV"
        case OPT: return "OPT"
        case DS: return "DS"
        case RRSIG: return "RRSIG"
        case DNSKEY: return "DNSKEY"
        case SVCB: return "SVCB"
        case HTTPS: return "HTTPS"
        case ANY: return "ANY"
        default: return "TYPE\(t)"
        }
    }

    public static func from(_ s: String) -> UInt16? {
        let u = s.uppercased()
        for t: UInt16 in [A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV, DS, RRSIG, DNSKEY, SVCB, HTTPS, ANY] where name(t) == u {
            return t
        }
        if u.hasPrefix("TYPE"), let n = UInt16(u.dropFirst(4)) { return n }
        return nil
    }
}

public enum DNSRcode {
    public static let noError: UInt8 = 0
    public static let formErr: UInt8 = 1
    public static let servFail: UInt8 = 2
    public static let nxDomain: UInt8 = 3
    public static let notImp: UInt8 = 4
    public static let refused: UInt8 = 5

    public static func name(_ r: UInt8) -> String {
        switch r {
        case 0: return "NOERROR"
        case 1: return "FORMERR"
        case 2: return "SERVFAIL"
        case 3: return "NXDOMAIN"
        case 4: return "NOTIMP"
        case 5: return "REFUSED"
        default: return "RCODE\(r)"
        }
    }
}

public struct DNSError: Error, CustomStringConvertible {
    public let description: String
    public init(_ d: String) { description = d }
}

public struct DNSQuestion: Hashable, Sendable {
    public var name: String
    public var type: UInt16
    public var qclass: UInt16
}

public struct DNSRecord: Hashable, Sendable {
    public var name: String
    public var type: UInt16
    public var rclass: UInt16
    public var ttl: UInt32
    public var rdata: [UInt8]
    /// Absolute offset of the TTL field in the message (for TTL rewriting).
    public var ttlOffset: Int
    /// Decoded target for CNAME/NS/PTR
    public var target: String?

    public var ipString: String? {
        if type == DNSType.A, rdata.count == 4 {
            return rdata.map(String.init).joined(separator: ".")
        }
        if type == DNSType.AAAA, rdata.count == 16 {
            return IPAddr.format6(rdata)
        }
        return nil
    }

    public var displayValue: String {
        if let ip = ipString { return ip }
        if let t = target { return "\(DNSType.name(type)) \(t)" }
        return "\(DNSType.name(type)) (\(rdata.count) bytes)"
    }
}

public struct DNSMessage: Sendable {
    public var id: UInt16
    public var flags: UInt16
    public var questions: [DNSQuestion]
    public var answers: [DNSRecord]
    public var authority: [DNSRecord]
    public var additional: [DNSRecord]
    /// Byte offset of the end of the question section.
    public var questionEnd: Int

    public var isResponse: Bool { flags & 0x8000 != 0 }
    public var rcode: UInt8 { UInt8(flags & 0x000F) }
    public var authenticData: Bool { flags & 0x0020 != 0 }
    public var truncated: Bool { flags & 0x0200 != 0 }
    public var recursionDesired: Bool { flags & 0x0100 != 0 }

    public var firstQuestion: DNSQuestion? { questions.first }

    public var answerIPs: [String] { answers.compactMap { $0.ipString } }

    public var minTTL: UInt32 {
        let all = (answers + authority).filter { $0.type != DNSType.OPT }
        return all.map { $0.ttl }.min() ?? 0
    }

    public static func parse(_ b: [UInt8]) throws -> DNSMessage {
        guard b.count >= 12 else { throw DNSError("message too short") }
        let id = UInt16(b[0]) << 8 | UInt16(b[1])
        let flags = UInt16(b[2]) << 8 | UInt16(b[3])
        let qd = Int(UInt16(b[4]) << 8 | UInt16(b[5]))
        let an = Int(UInt16(b[6]) << 8 | UInt16(b[7]))
        let ns = Int(UInt16(b[8]) << 8 | UInt16(b[9]))
        let ar = Int(UInt16(b[10]) << 8 | UInt16(b[11]))
        guard qd <= 16, an <= 2048, ns <= 2048, ar <= 2048 else { throw DNSError("bad counts") }

        var off = 12
        var questions: [DNSQuestion] = []
        for _ in 0..<qd {
            let (name, next) = try readName(b, off)
            off = next
            guard off + 4 <= b.count else { throw DNSError("truncated question") }
            let t = UInt16(b[off]) << 8 | UInt16(b[off + 1])
            let c = UInt16(b[off + 2]) << 8 | UInt16(b[off + 3])
            off += 4
            questions.append(DNSQuestion(name: name, type: t, qclass: c))
        }
        let qEnd = off

        func readRecords(_ count: Int) throws -> [DNSRecord] {
            var out: [DNSRecord] = []
            for _ in 0..<count {
                let (name, next) = try readName(b, off)
                off = next
                guard off + 10 <= b.count else { throw DNSError("truncated record") }
                let t = UInt16(b[off]) << 8 | UInt16(b[off + 1])
                let c = UInt16(b[off + 2]) << 8 | UInt16(b[off + 3])
                let ttlOff = off + 4
                let ttl = UInt32(b[off + 4]) << 24 | UInt32(b[off + 5]) << 16 | UInt32(b[off + 6]) << 8 | UInt32(b[off + 7])
                let rdlen = Int(UInt16(b[off + 8]) << 8 | UInt16(b[off + 9]))
                off += 10
                guard off + rdlen <= b.count else { throw DNSError("truncated rdata") }
                let rdata = Array(b[off..<(off + rdlen)])
                var target: String? = nil
                if t == DNSType.CNAME || t == DNSType.NS || t == DNSType.PTR {
                    target = try? readName(b, off).0
                }
                off += rdlen
                out.append(DNSRecord(name: name, type: t, rclass: c, ttl: ttl, rdata: rdata, ttlOffset: ttlOff, target: target))
            }
            return out
        }

        let answers = try readRecords(an)
        let authority = try readRecords(ns)
        let additional = (try? readRecords(ar)) ?? []
        return DNSMessage(id: id, flags: flags, questions: questions, answers: answers,
                          authority: authority, additional: additional, questionEnd: qEnd)
    }

    /// Reads a (possibly compressed) domain name. Returns lowercase name without trailing dot.
    public static func readName(_ b: [UInt8], _ start: Int) throws -> (String, Int) {
        var labels: [String] = []
        var off = start
        var jumped = false
        var end = start
        var hops = 0
        var total = 0
        while true {
            guard off < b.count else { throw DNSError("name out of bounds") }
            let len = Int(b[off])
            if len == 0 {
                if !jumped { end = off + 1 }
                break
            }
            if len & 0xC0 == 0xC0 {
                guard off + 1 < b.count else { throw DNSError("bad pointer") }
                let ptr = (len & 0x3F) << 8 | Int(b[off + 1])
                if !jumped { end = off + 2 }
                jumped = true
                hops += 1
                guard hops < 64, ptr < b.count else { throw DNSError("pointer loop") }
                off = ptr
                continue
            }
            guard len <= 63, off + 1 + len <= b.count else { throw DNSError("bad label") }
            total += len + 1
            guard total <= 255 else { throw DNSError("name too long") }
            let bytes = b[(off + 1)..<(off + 1 + len)]
            labels.append(String(decoding: bytes, as: UTF8.self).lowercased())
            off += 1 + len
        }
        return (labels.joined(separator: "."), end)
    }
}

// MARK: - Building

public enum DNSBuilder {
    public static func encodeName(_ name: String) -> [UInt8] {
        var out: [UInt8] = []
        let trimmed = name.hasSuffix(".") ? String(name.dropLast()) : name
        if !trimmed.isEmpty {
            for label in trimmed.split(separator: ".", omittingEmptySubsequences: true) {
                let bytes = Array(label.utf8.prefix(63))
                out.append(UInt8(bytes.count))
                out.append(contentsOf: bytes)
            }
        }
        out.append(0)
        return out
    }

    /// Builds a standard recursive query. `dnssecOK` adds an EDNS0 OPT record with the DO bit.
    public static func query(name: String, type: UInt16, id: UInt16 = UInt16.random(in: 1...UInt16.max),
                             dnssecOK: Bool = false, edns: Bool = true) -> [UInt8] {
        var b: [UInt8] = []
        b += [UInt8(id >> 8), UInt8(id & 0xFF)]
        b += [0x01, dnssecOK ? 0x20 : 0x00]  // RD (+AD when asking for dnssec)
        b += [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, edns ? 0x01 : 0x00]
        b += encodeName(name)
        b += [UInt8(type >> 8), UInt8(type & 0xFF), 0x00, 0x01]
        if edns {
            // OPT: root name, type 41, udp size 1232, ext rcode 0, version 0, flags (DO), rdlen 0
            b += [0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, dnssecOK ? 0x80 : 0x00, 0x00, 0x00, 0x00]
        }
        return b
    }

    /// Builds a response to `query` that copies its question section.
    /// `answers` are (type, ttl, rdata) tuples with the owner name = question name.
    public static func response(to query: [UInt8], rcode: UInt8,
                                answers: [(type: UInt16, ttl: UInt32, rdata: [UInt8])] = []) -> [UInt8] {
        guard query.count >= 12 else { return [] }
        let qEnd: Int
        if let msg = try? DNSMessage.parse(query), msg.questions.count == 1 {
            qEnd = msg.questionEnd
        } else {
            // header only
            var h = Array(query[0..<12])
            h[2] = 0x80 | (query[2] & 0x79)
            h[3] = 0x80 | (rcode & 0x0F)
            for i in 4..<12 { h[i] = 0 }
            return h
        }
        var b = Array(query[0..<qEnd])
        // QR=1, keep opcode + RD, AA=0, TC=0
        b[2] = 0x80 | (query[2] & 0x79)
        b[3] = 0x80 | (rcode & 0x0F)  // RA=1
        b[4] = 0; b[5] = 1
        b[6] = UInt8(answers.count >> 8); b[7] = UInt8(answers.count & 0xFF)
        b[8] = 0; b[9] = 0; b[10] = 0; b[11] = 0
        for a in answers {
            b += [0xC0, 0x0C]
            b += [UInt8(a.type >> 8), UInt8(a.type & 0xFF), 0x00, 0x01]
            b += [UInt8(a.ttl >> 24 & 0xFF), UInt8(a.ttl >> 16 & 0xFF), UInt8(a.ttl >> 8 & 0xFF), UInt8(a.ttl & 0xFF)]
            b += [UInt8(a.rdata.count >> 8), UInt8(a.rdata.count & 0xFF)]
            b += a.rdata
        }
        return b
    }

    public static func setID(_ msg: inout [UInt8], _ id: UInt16) {
        guard msg.count >= 2 else { return }
        msg[0] = UInt8(id >> 8)
        msg[1] = UInt8(id & 0xFF)
    }

    public static func getID(_ msg: [UInt8]) -> UInt16 {
        guard msg.count >= 2 else { return 0 }
        return UInt16(msg[0]) << 8 | UInt16(msg[1])
    }

    /// Rewrites every TTL in `msg` (at `offsets`) to `max(0, original - elapsed)`.
    public static func ageTTLs(_ msg: inout [UInt8], offsets: [Int], elapsed: UInt32) {
        for o in offsets where o + 4 <= msg.count {
            let ttl = UInt32(msg[o]) << 24 | UInt32(msg[o + 1]) << 16 | UInt32(msg[o + 2]) << 8 | UInt32(msg[o + 3])
            let n = ttl > elapsed ? ttl - elapsed : 0
            msg[o] = UInt8(n >> 24 & 0xFF)
            msg[o + 1] = UInt8(n >> 16 & 0xFF)
            msg[o + 2] = UInt8(n >> 8 & 0xFF)
            msg[o + 3] = UInt8(n & 0xFF)
        }
    }

    /// Sets the TC bit and strips records (for UDP responses that exceed the client's buffer).
    public static func truncatedResponse(_ msg: [UInt8]) -> [UInt8] {
        guard let m = try? DNSMessage.parse(msg) else { return msg }
        var b = Array(msg[0..<m.questionEnd])
        b[2] |= 0x02
        b[6] = 0; b[7] = 0; b[8] = 0; b[9] = 0; b[10] = 0; b[11] = 0
        return b
    }
}

// MARK: - IP helpers

public enum IPAddr {
    public static func parse4(_ s: String) -> [UInt8]? {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var out: [UInt8] = []
        for p in parts {
            guard let v = UInt8(p) else { return nil }
            out.append(v)
        }
        return out
    }

    public static func parse6(_ s: String) -> [UInt8]? {
        var str = s
        if let pct = str.firstIndex(of: "%") { str = String(str[..<pct]) }
        guard str.contains(":") else { return nil }
        // embedded IPv4 tail
        var tail4: [UInt8] = []
        if let lastColon = str.lastIndex(of: ":"), str[str.index(after: lastColon)...].contains(".") {
            guard let v4 = parse4(String(str[str.index(after: lastColon)...])) else { return nil }
            tail4 = v4
            str = String(str[...lastColon]) + "0:0"
        }
        let halves = str.components(separatedBy: "::")
        guard halves.count <= 2 else { return nil }
        func groups(_ h: String) -> [UInt16]? {
            if h.isEmpty { return [] }
            var g: [UInt16] = []
            for part in h.split(separator: ":", omittingEmptySubsequences: false) {
                guard !part.isEmpty, part.count <= 4, let v = UInt16(part, radix: 16) else { return nil }
                g.append(v)
            }
            return g
        }
        guard let head = groups(halves[0]) else { return nil }
        var all: [UInt16]
        if halves.count == 2 {
            guard let tail = groups(halves[1]) else { return nil }
            let fill = 8 - head.count - tail.count
            guard fill >= 0 else { return nil }
            all = head + Array(repeating: 0, count: fill) + tail
        } else {
            all = head
        }
        guard all.count == 8 else { return nil }
        var out: [UInt8] = []
        for g in all { out += [UInt8(g >> 8), UInt8(g & 0xFF)] }
        if !tail4.isEmpty {
            out[12] = tail4[0]; out[13] = tail4[1]; out[14] = tail4[2]; out[15] = tail4[3]
        }
        return out
    }

    public static func parse(_ s: String) -> [UInt8]? {
        parse4(s) ?? parse6(s)
    }

    public static func format6(_ b: [UInt8]) -> String {
        guard b.count == 16 else { return "" }
        var groups: [UInt16] = []
        for i in stride(from: 0, to: 16, by: 2) { groups.append(UInt16(b[i]) << 8 | UInt16(b[i + 1])) }
        // longest zero run
        var bestStart = -1, bestLen = 0, curStart = -1, curLen = 0
        for (i, g) in groups.enumerated() {
            if g == 0 {
                if curStart < 0 { curStart = i; curLen = 0 }
                curLen += 1
                if curLen > bestLen { bestLen = curLen; bestStart = curStart }
            } else {
                curStart = -1; curLen = 0
            }
        }
        if bestLen < 2 { bestStart = -1 }
        var parts: [String] = []
        var i = 0
        while i < 8 {
            if i == bestStart {
                parts.append(i == 0 ? ":" : "")
                i += bestLen
                if i == 8 { parts.append("") }
                continue
            }
            parts.append(String(groups[i], radix: 16))
            i += 1
        }
        return parts.joined(separator: ":")
    }

    public static func isIP(_ s: String) -> Bool { parse(s) != nil }

    /// Private, loopback, link-local, unspecified, CGNAT, multicast, reserved…
    public static func isBogon(_ s: String) -> Bool {
        if let b = parse4(s) {
            switch b[0] {
            case 0, 10, 127: return true
            case 100: return b[1] >= 64 && b[1] <= 127
            case 169: return b[1] == 254
            case 172: return b[1] >= 16 && b[1] <= 31
            case 192: return (b[1] == 168) || (b[1] == 0 && b[2] == 0) || (b[1] == 0 && b[2] == 2)
            case 198: return b[1] == 18 || b[1] == 19 || (b[1] == 51 && b[2] == 100)
            case 203: return b[1] == 0 && b[2] == 113
            default: return b[0] >= 224
            }
        }
        if let b = parse6(s) {
            if b.allSatisfy({ $0 == 0 }) { return true }
            if b[0..<15].allSatisfy({ $0 == 0 }) && b[15] == 1 { return true }
            if b[0] == 0xFE && (b[1] & 0xC0) == 0x80 { return true }
            if (b[0] & 0xFE) == 0xFC { return true }
            if b[0] == 0xFF { return true }
            return false
        }
        return false
    }
}

public struct CIDR: Hashable, Sendable {
    public let network: [UInt8]
    public let prefix: Int

    public init?(_ s: String) {
        let parts = s.split(separator: "/")
        guard let ip = IPAddr.parse(String(parts[0])) else { return nil }
        let maxBits = ip.count * 8
        var p = maxBits
        if parts.count == 2 {
            guard let v = Int(parts[1]), v >= 0, v <= maxBits else { return nil }
            p = v
        }
        network = ip
        prefix = p
    }

    public func contains(_ ipStr: String) -> Bool {
        guard let ip = IPAddr.parse(ipStr), ip.count == network.count else { return false }
        return contains(bytes: ip)
    }

    public func contains(bytes ip: [UInt8]) -> Bool {
        guard ip.count == network.count else { return false }
        var bits = prefix
        var i = 0
        while bits > 0 {
            let mask: UInt8 = bits >= 8 ? 0xFF : UInt8(0xFF << (8 - bits) & 0xFF)
            if ip[i] & mask != network[i] & mask { return false }
            bits -= 8
            i += 1
        }
        return true
    }

    public var description: String {
        let ip = network.count == 4 ? network.map(String.init).joined(separator: ".") : IPAddr.format6(network)
        return "\(ip)/\(prefix)"
    }
}
