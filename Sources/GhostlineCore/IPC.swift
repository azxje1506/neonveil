import Foundation
#if canImport(Darwin)
import Darwin
#endif

public enum GhostlinePaths {
    public static let daemonLabel = "com.ghostline.daemon"
    public static let recoveryLabel = "com.ghostline.recovery"
    public static let socketPath = "/var/run/com.ghostline.sock"
    public static let supportDir = "/Library/Application Support/Ghostline"
    public static let settingsFile = supportDir + "/settings.json"
    public static let stateFile = supportDir + "/state.json"
    public static let restoreScript = supportDir + "/restore.sh"
    public static let listsDir = supportDir + "/lists"
    public static let logDir = "/Library/Logs/Ghostline"
    public static let helperBinary = "/Library/PrivilegedHelperTools/com.ghostline.daemon"
    public static let daemonPlist = "/Library/LaunchDaemons/com.ghostline.daemon.plist"
    public static let recoveryPlist = "/Library/LaunchDaemons/com.ghostline.recovery.plist"
    public static let recoveryScript = "/Library/PrivilegedHelperTools/com.ghostline.recovery.sh"
}

public enum IPCCommand: String, Codable, Sendable {
    case ping, status, getSettings, setSettings
    case connect, disconnect, restoreDNS
    case scan, lookup, leakCheck
    case logs, queries, clearQueries
    case refreshLists
    case cleanIP
    case autotune, testDomain, clearDetected
    case proxyConnections
    case shutdown
}

public struct IPCRequest: Codable, Sendable {
    public var id: Int
    public var command: IPCCommand
    public var settings: Settings?
    public var text: String?
    public var text2: String?
    public var number: Int?

    public init(id: Int = Int.random(in: 1...Int(Int32.max)), command: IPCCommand, settings: Settings? = nil,
                text: String? = nil, text2: String? = nil, number: Int? = nil) {
        self.id = id
        self.command = command
        self.settings = settings
        self.text = text
        self.text2 = text2
        self.number = number
    }
}

public struct AutotuneResult: Codable, Hashable, Identifiable, Sendable {
    public var id: String { strategy.summary }
    public var strategy: DesyncStrategy
    public var successes: Int
    public var total: Int
    public var avgMs: Double

    public init(strategy: DesyncStrategy, successes: Int, total: Int, avgMs: Double) {
        self.strategy = strategy
        self.successes = successes
        self.total = total
        self.avgMs = avgMs
    }
}

public struct IPCResponse: Codable, Sendable {
    public var id: Int
    public var ok: Bool
    public var error: String?
    public var status: DaemonStatus?
    public var settings: Settings?
    public var scan: [ScanResult]?
    public var lookup: LookupReport?
    public var leak: LeakCheckResult?
    public var logs: [String]?
    public var queries: [QueryLogEntry]?
    public var cleanIPs: [CleanIPResult]?
    public var autotune: [AutotuneResult]?
    public var connections: [ProxyConnectionInfo]?
    public var text: String?

    public init(id: Int, ok: Bool = true, error: String? = nil) {
        self.id = id
        self.ok = ok
        self.error = error
    }
}

public struct IPCError: Error, LocalizedError {
    public let message: String
    public init(_ m: String) { message = m }
    public var errorDescription: String? { message }
}

// MARK: - Unix socket helpers (POSIX)

public enum UnixSocket {
    public static func makeAddress(_ path: String) -> sockaddr_un {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        #if canImport(Darwin)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        #endif
        let bytes = Array(path.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            let n = min(bytes.count, raw.count - 1)
            for i in 0..<n { raw[i] = bytes[i] }
            raw[n] = 0
        }
        return addr
    }

    public static func connect(_ path: String, timeoutSeconds: Int = 30) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw IPCError("socket() failed") }
        var tv = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = makeAddress(path)
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if r != 0 {
            close(fd)
            throw IPCError("daemon not reachable (\(String(cString: strerror(errno))))")
        }
        return fd
    }

    public static func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        var sent = 0
        let total = data.count
        return data.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> Bool in
            guard let base = raw.baseAddress else { return total == 0 }
            while sent < total {
                let n = write(fd, base + sent, total - sent)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    return false
                }
                sent += n
            }
            return true
        }
    }

    /// Reads until a newline (not included). Returns nil on EOF/error before any newline.
    public static func readLine(_ fd: Int32, maxBytes: Int = 64 * 1024 * 1024) -> Data? {
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 65536)
        while buffer.count < maxBytes {
            let n = chunk.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return buffer.isEmpty ? nil : buffer }
            if let nl = chunk[0..<n].firstIndex(of: 0x0A) {
                buffer.append(contentsOf: chunk[0..<nl])
                return buffer
            }
            buffer.append(contentsOf: chunk[0..<n])
        }
        return nil
    }
}

/// Client used by the app (synchronous; call off the main thread).
public enum IPCClient {
    public static func send(_ request: IPCRequest, timeoutSeconds: Int = 60) throws -> IPCResponse {
        let fd = try UnixSocket.connect(GhostlinePaths.socketPath, timeoutSeconds: timeoutSeconds)
        defer { close(fd) }
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        var data = try enc.encode(request)
        data.append(0x0A)
        guard UnixSocket.writeAll(fd, data) else { throw IPCError("write failed") }
        guard let line = UnixSocket.readLine(fd) else { throw IPCError("no response from daemon") }
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        let resp = try dec.decode(IPCResponse.self, from: line)
        if !resp.ok { throw IPCError(resp.error ?? "daemon error") }
        return resp
    }
}

public enum JSONCoding {
    public static func encoder(pretty: Bool = false) -> JSONEncoder {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        if pretty { e.outputFormatting = [.prettyPrinted, .sortedKeys] }
        return e
    }

    public static func decoder() -> JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }
}
