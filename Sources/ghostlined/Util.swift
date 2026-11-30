import Foundation
import Darwin
import GhostlineCore

// MARK: - Logging (RAM ring buffer + stdout, never logs visited domains)

final class Log {
    static let shared = Log()
    private let lock = NSLock()
    private var lines: [String] = []
    private let maxLines = 2000
    private let df: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f
    }()

    func write(_ level: String, _ msg: String) {
        let line = "\(df.string(from: Date())) [\(level)] \(msg)"
        lock.lock()
        lines.append(line)
        if lines.count > maxLines { lines.removeFirst(lines.count - maxLines) }
        lock.unlock()
        FileHandle.standardOutput.write((line + "\n").data(using: .utf8)!)
    }

    func recent(_ n: Int = 500) -> [String] {
        lock.lock(); defer { lock.unlock() }
        return Array(lines.suffix(n))
    }

    static func info(_ m: String) { shared.write("INFO", m) }
    static func warn(_ m: String) { shared.write("WARN", m) }
    static func error(_ m: String) { shared.write("ERROR", m) }
}

// MARK: - Process helper

enum Shell {
    @discardableResult
    static func run(_ path: String, _ args: [String], timeout: TimeInterval = 20) -> (status: Int32, out: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do {
            try p.run()
        } catch {
            return (-1, "\(error)")
        }
        let killer = DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer)
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        killer.cancel()
        return (p.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    static func networksetup(_ args: String...) -> (status: Int32, out: String) {
        run("/usr/sbin/networksetup", args)
    }
}

// MARK: - Misc

extension Data {
    var bytes: [UInt8] { [UInt8](self) }
}

func now() -> TimeInterval { Date().timeIntervalSince1970 }

func monotonicMs() -> Double {
    Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000
}

func randomHex(_ n: Int) -> String {
    (0..<n).map { _ in String(format: "%x", Int.random(in: 0..<16)) }.joined()
}

/// Thread-safe box
final class Atomic<T> {
    private let lock = NSLock()
    private var value: T
    init(_ v: T) { value = v }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
    func set(_ v: T) { lock.lock(); value = v; lock.unlock() }
    func mutate<R>(_ f: (inout T) -> R) -> R { lock.lock(); defer { lock.unlock() }; return f(&value) }
}

/// Calls `completion` exactly once.
final class Once<T> {
    private let lock = NSLock()
    private var done = false
    private let fn: (T) -> Void
    init(_ fn: @escaping (T) -> Void) { self.fn = fn }
    func callAsFunction(_ v: T) {
        lock.lock()
        if done { lock.unlock(); return }
        done = true
        lock.unlock()
        fn(v)
    }
    var isDone: Bool { lock.lock(); defer { lock.unlock() }; return done }
}

// MARK: - POSIX socket helpers

enum Sock {
    static func sockaddr4(_ ip: String, _ port: UInt16) -> sockaddr_in? {
        guard let b = IPAddr.parse4(ip) else { return nil }
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        a.sin_addr = in_addr(s_addr: UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24)
        return a
    }

    static func sockaddr6(_ ip: String, _ port: UInt16) -> sockaddr_in6? {
        guard let b = IPAddr.parse6(ip) else { return nil }
        var a = sockaddr_in6()
        a.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        a.sin6_family = sa_family_t(AF_INET6)
        a.sin6_port = port.bigEndian
        withUnsafeMutableBytes(of: &a.sin6_addr) { raw in
            for i in 0..<16 { raw[i] = b[i] }
        }
        return a
    }

    /// Creates and binds a socket. Returns fd or throws.
    static func bind(ip: String, port: UInt16, type: Int32) throws -> Int32 {
        let isV6 = ip.contains(":")
        let fd = socket(isV6 ? AF_INET6 : AF_INET, type, 0)
        guard fd >= 0 else { throw SockError("socket(): \(errnoString())") }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        if isV6 { setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, socklen_t(MemoryLayout<Int32>.size)) }
        var r: Int32
        if isV6 {
            guard var a = sockaddr6(ip, port) else { close(fd); throw SockError("bad address \(ip)") }
            r = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) } }
        } else {
            guard var a = sockaddr4(ip, port) else { close(fd); throw SockError("bad address \(ip)") }
            r = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        }
        if r != 0 {
            let e = errnoString()
            close(fd)
            throw SockError("bind \(ip):\(port): \(e)")
        }
        return fd
    }

    static func describe(_ storage: sockaddr_storage) -> String {
        var s = storage
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let len = socklen_t(s.ss_len)
        let r = withUnsafePointer(to: &s) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getnameinfo($0, len, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
            }
        }
        return r == 0 ? String(cString: host) : "?"
    }

    static func setTimeout(_ fd: Int32, seconds: Double) {
        var tv = timeval(tv_sec: Int(seconds), tv_usec: Int32((seconds - Double(Int(seconds))) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    static func errnoString() -> String { String(cString: strerror(errno)) }

    /// Plain DNS over UDP (used for bootstrap + diagnostics). Blocking; call off main.
    static func udpExchange(_ query: [UInt8], server: String, port: UInt16 = 53, timeout: Double = 2.0) throws -> [UInt8] {
        let isV6 = server.contains(":")
        let fd = socket(isV6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { throw SockError("socket(): \(errnoString())") }
        defer { close(fd) }
        setTimeout(fd, seconds: timeout)
        var sent: Int
        if isV6 {
            guard var a = sockaddr6(server, port) else { throw SockError("bad address") }
            sent = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                query.withUnsafeBytes { sendto(fd, $0.baseAddress, $0.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in6>.size)) } } }
        } else {
            guard var a = sockaddr4(server, port) else { throw SockError("bad address") }
            sent = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                query.withUnsafeBytes { sendto(fd, $0.baseAddress, $0.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size)) } } }
        }
        guard sent == query.count else { throw SockError("sendto: \(errnoString())") }
        var buf = [UInt8](repeating: 0, count: 65535)
        let qid = DNSBuilder.getID(query)
        let deadline = monotonicMs() + timeout * 1000
        while monotonicMs() < deadline {
            let n = buf.withUnsafeMutableBytes { recv(fd, $0.baseAddress, $0.count, 0) }
            if n < 0 {
                if errno == EINTR { continue }
                throw SockError("timeout")
            }
            let resp = Array(buf[0..<n])
            if DNSBuilder.getID(resp) == qid { return resp }
        }
        throw SockError("timeout")
    }
}

struct SockError: Error, CustomStringConvertible {
    let description: String
    init(_ d: String) { description = d }
}
