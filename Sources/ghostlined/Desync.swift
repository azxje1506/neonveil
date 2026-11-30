import Foundation
import GhostlineCore

/// TLS ClientHello / HTTP request manipulation used to slip past DPI (similar to tpws / zapret).
enum Desync {
    struct SNI {
        var start: Int   // absolute offset of the host name bytes
        var length: Int
        var host: String
    }

    static func isTLSClientHello(_ b: [UInt8]) -> Bool {
        b.count > 5 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01
    }

    static func isHTTPRequest(_ b: [UInt8]) -> Bool {
        guard b.count >= 4 else { return false }
        let head = String(decoding: b.prefix(8), as: UTF8.self)
        return ["GET ", "POST", "HEAD", "PUT ", "DELE", "OPTI", "PATC"].contains { head.hasPrefix($0) }
    }

    static func findSNI(_ b: [UInt8]) -> SNI? {
        guard isTLSClientHello(b), b.count >= 43 else { return nil }
        func u16(_ i: Int) -> Int { i + 1 < b.count ? Int(b[i]) << 8 | Int(b[i + 1]) : 0 }
        var p = 5 + 4 + 2 + 32
        guard p < b.count else { return nil }
        p += 1 + Int(b[p])                // session id
        guard p + 2 <= b.count else { return nil }
        p += 2 + u16(p)                   // cipher suites
        guard p < b.count else { return nil }
        p += 1 + Int(b[p])                // compression
        guard p + 2 <= b.count else { return nil }
        let extEnd = min(p + 2 + u16(p), b.count)
        p += 2
        while p + 4 <= extEnd {
            let type = u16(p)
            let len = u16(p + 2)
            p += 4
            if type == 0 {
                guard p + 5 <= extEnd else { return nil }
                let nameLen = u16(p + 3)
                let start = p + 5
                guard start + nameLen <= b.count else { return nil }
                let host = String(decoding: b[start..<(start + nameLen)], as: UTF8.self)
                return SNI(start: start, length: nameLen, host: host)
            }
            p += len
        }
        return nil
    }

    /// Splits the first client payload into TCP segments according to the strategy.
    static func segments(_ data: [UInt8], strategy st: DesyncStrategy) -> [[UInt8]] {
        if isTLSClientHello(data) { return tlsSegments(data, st) }
        if isHTTPRequest(data) { return httpSegments(data, st) }
        return [data]
    }

    private static func tlsSegments(_ data: [UInt8], _ st: DesyncStrategy) -> [[UInt8]] {
        let sni = findSNI(data)
        var buf = data
        var recordSplitAt: Int? = nil  // payload offset inside the first record
        let recLen = Int(data[3]) << 8 | Int(data[4])

        if st.tlsRecordSplit, 5 + recLen <= data.count, recLen > 2 {
            var at = 1
            if let s = sni { at = s.start - 5 + max(1, s.length / 2) }
            at = min(max(at, 1), recLen - 1)
            let payload = Array(data[5..<(5 + recLen)])
            let tail = Array(data[(5 + recLen)...])
            let r1: [UInt8] = [0x16, data[1], data[2], UInt8(at >> 8), UInt8(at & 0xFF)] + payload[0..<at]
            let rest = recLen - at
            let r2: [UInt8] = [0x16, data[1], data[2], UInt8(rest >> 8), UInt8(rest & 0xFF)] + payload[at...]
            buf = r1 + r2 + tail
            recordSplitAt = at
        }

        var cut: Int? = nil
        switch st.tcpSplit {
        case .none: cut = nil
        case .sni: cut = sni.map { $0.start + 1 } ?? 1
        case .position: cut = max(1, st.splitPosition)
        }
        if var c = cut {
            if let at = recordSplitAt, c >= 5 + at { c += 5 }
            if c > 0 && c < buf.count {
                return [Array(buf[0..<c]), Array(buf[c...])]
            }
        }
        if let at = recordSplitAt, st.segmentDelayMs > 0 {
            // send the two records as separate segments as well
            let boundary = 5 + at
            return [Array(buf[0..<boundary]), Array(buf[boundary...])]
        }
        return [buf]
    }

    private static func httpSegments(_ data: [UInt8], _ st: DesyncStrategy) -> [[UInt8]] {
        // locate "\r\nHost:" (case-insensitive) in the raw bytes
        let needle: [UInt8] = Array("\r\nhost:".utf8)
        var found: Int? = nil
        if data.count > needle.count {
            outer: for i in 0...(data.count - needle.count) {
                for j in 0..<needle.count {
                    var c = data[i + j]
                    if c >= 0x41 && c <= 0x5A { c += 0x20 }
                    if c != needle[j] { continue outer }
                }
                found = i
                break
            }
        }
        guard let at = found else { return [data] }
        var bytes = data
        let nameStart = at + 2                     // "Host"
        if st.httpHostMixCase {
            bytes.replaceSubrange(nameStart..<(nameStart + 4), with: Array("hoSt".utf8))
        }
        var valueStart = nameStart + 5             // after ':'
        if st.httpRemoveSpace {
            while valueStart < bytes.count && bytes[valueStart] == 0x20 { bytes.remove(at: valueStart) }
        } else if valueStart < bytes.count && bytes[valueStart] == 0x20 {
            valueStart += 1
        }
        guard st.tcpSplit != .none else { return [bytes] }
        let cut = st.tcpSplit == .position ? max(1, st.splitPosition) : valueStart + 2
        guard cut > 0 && cut < bytes.count else { return [bytes] }
        return [Array(bytes[0..<cut]), Array(bytes[cut...])]
    }
}
