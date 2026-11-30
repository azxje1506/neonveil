import Foundation
import Darwin
import GhostlineCore

/// Local DNS server (UDP + TCP) on 127.0.0.1 / ::1 (or 0.0.0.0 for LAN sharing).
final class DNSServer {
    private let resolver: Resolver
    private var sources: [DispatchSourceRead] = []
    private let ioQueue = DispatchQueue(label: "dns.io")
    private(set) var boundAddresses: [String] = []

    init(resolver: Resolver) {
        self.resolver = resolver
    }

    var isRunning: Bool { !sources.isEmpty }

    func start(addresses: [String], port: UInt16 = 53) throws {
        stop()
        var opened: [String] = []
        for addr in addresses {
            do {
                try startUDP(addr, port)
                try startTCP(addr, port)
                opened.append(addr)
            } catch {
                // ::1 may be unavailable; 127.0.0.1 / 0.0.0.0 is mandatory
                if addr.contains(":") {
                    Log.warn("DNS server: \(error)")
                } else {
                    stop()
                    throw error
                }
            }
        }
        boundAddresses = opened
        Log.info("DNS server listening on \(opened.map { "\($0):\(port)" }.joined(separator: ", "))")
    }

    func stop() {
        for s in sources { s.cancel() }
        sources.removeAll()
        boundAddresses = []
    }

    private func setNonBlocking(_ fd: Int32, _ on: Bool) {
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK))
    }

    // MARK: UDP

    private func startUDP(_ addr: String, _ port: UInt16) throws {
        let fd = try Sock.bind(ip: addr, port: port, type: SOCK_DGRAM)
        setNonBlocking(fd, true)
        var bufSize: Int32 = 1 << 20
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        let resolver = self.resolver
        src.setEventHandler {
            var buf = [UInt8](repeating: 0, count: 4096)
            while true {
                var from = sockaddr_storage()
                var fromLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n = buf.withUnsafeMutableBytes { raw in
                    withUnsafeMutablePointer(to: &from) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            recvfrom(fd, raw.baseAddress, raw.count, 0, $0, &fromLen)
                        }
                    }
                }
                if n <= 0 { break }
                let packet = Array(buf[0..<n])
                let peer = from
                let peerLen = fromLen
                let client = Sock.describe(from)
                resolver.handle(packet, client: client, udp: true) { resp in
                    var p = peer
                    _ = resp.withUnsafeBytes { rb in
                        withUnsafePointer(to: &p) {
                            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                                sendto(fd, rb.baseAddress, rb.count, 0, $0, peerLen)
                            }
                        }
                    }
                }
            }
        }
        src.setCancelHandler { close(fd) }
        src.resume()
        sources.append(src)
    }

    // MARK: TCP

    private func startTCP(_ addr: String, _ port: UInt16) throws {
        let fd = try Sock.bind(ip: addr, port: port, type: SOCK_STREAM)
        guard listen(fd, 64) == 0 else {
            let e = Sock.errnoString()
            close(fd)
            throw SockError("listen: \(e)")
        }
        setNonBlocking(fd, true)
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        src.setEventHandler { [weak self] in
            while true {
                var from = sockaddr_storage()
                var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let cfd = withUnsafeMutablePointer(to: &from) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(fd, $0, &len) }
                }
                if cfd < 0 { break }
                self?.setNonBlocking(cfd, false)
                var one: Int32 = 1
                setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
                Sock.setTimeout(cfd, seconds: 10)
                let client = Sock.describe(from)
                DispatchQueue.global(qos: .userInitiated).async { self?.serveTCP(cfd, client: client) }
            }
        }
        src.setCancelHandler { close(fd) }
        src.resume()
        sources.append(src)
    }

    private func readN(_ fd: Int32, _ n: Int) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: n)
        var got = 0
        while got < n {
            let r = out.withUnsafeMutableBytes { read(fd, $0.baseAddress! + got, n - got) }
            if r < 0 && errno == EINTR { continue }
            if r <= 0 { return nil }
            got += r
        }
        return out
    }

    private func serveTCP(_ fd: Int32, client: String) {
        defer { close(fd) }
        for _ in 0..<100 {
            guard let l = readN(fd, 2) else { return }
            let len = Int(l[0]) << 8 | Int(l[1])
            guard len >= 12, let q = readN(fd, len) else { return }
            let sem = DispatchSemaphore(value: 0)
            let out = Atomic<[UInt8]>([])
            resolver.handle(q, client: client, udp: false) { resp in
                out.set(resp)
                sem.signal()
            }
            if sem.wait(timeout: .now() + 10) == .timedOut { return }
            let resp = out.get()
            var framed = [UInt8(resp.count >> 8 & 0xFF), UInt8(resp.count & 0xFF)]
            framed += resp
            guard UnixSocket.writeAll(fd, Data(framed)) else { return }
        }
    }
}
