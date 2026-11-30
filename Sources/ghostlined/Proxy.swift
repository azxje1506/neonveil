import Foundation
import Network
import GhostlineCore

/// Decides which connections get DPI desync, and remembers domains detected as blocked.
final class DesyncPolicy {
    private let lock = NSLock()
    private var dpi = DPISettings()
    private var listSet: Set<String> = []
    private var detected: Set<String> = []
    private var upstream = ""
    var onDetected: ((String) -> Void)?

    func update(dpi d: DPISettings, upstreamProxy: String) {
        var set: Set<String> = []
        for line in d.domainList.split(whereSeparator: { $0 == "\n" || $0 == "," || $0 == " " }) {
            if let c = ListParser.cleanDomain(String(line)) { set.insert(c) }
        }
        lock.lock()
        dpi = d
        listSet = set
        upstream = upstreamProxy
        lock.unlock()
    }

    var settings: DPISettings { lock.lock(); defer { lock.unlock() }; return dpi }
    var upstreamProxy: String { lock.lock(); defer { lock.unlock() }; return upstream }

    func setDetected(_ list: [String]) { lock.lock(); detected = Set(list); lock.unlock() }
    func detectedList() -> [String] { lock.lock(); defer { lock.unlock() }; return detected.sorted() }
    func clearDetected() { lock.lock(); detected.removeAll(); lock.unlock() }

    private func suffixMatch(_ host: String, _ set: Set<String>) -> Bool {
        var labels = host.lowercased().split(separator: ".")
        while labels.count >= 1 {
            if set.contains(labels.joined(separator: ".")) { return true }
            labels.removeFirst()
        }
        return false
    }

    func shouldDesync(host: String, decision: DomainDecision) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard dpi.enabled, !decision.direct else { return false }
        if decision.fragment { return true }
        switch dpi.scope {
        case .all: return true
        case .list: return suffixMatch(host, listSet)
        case .auto: return suffixMatch(host, listSet) || suffixMatch(host, detected)
        }
    }

    func reportPossibleBlock(_ host: String) {
        lock.lock()
        guard dpi.enabled, dpi.autoDetectBlocked, !host.isEmpty, !IPAddr.isIP(host), !detected.contains(host) else {
            lock.unlock(); return
        }
        detected.insert(host)
        lock.unlock()
        Log.info("DPI: a domain looks blocked (connection cut after ClientHello) — desync enabled for it")
        onDetected?(host)
    }
}

final class ProxyServer {
    struct Config {
        var port: UInt16
        var bindLAN: Bool
        var forceDesync: Bool
        var forcedStrategy: DesyncStrategy?
        var label: String
    }

    let config: Config
    let resolver: Resolver
    let policy: DesyncPolicy
    private var listener: NWListener?
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var sessions: [UUID: ProxySession] = [:]
    private(set) var actualPort: UInt16 = 0

    init(config: Config, resolver: Resolver, policy: DesyncPolicy) {
        self.config = config
        self.resolver = resolver
        self.policy = policy
        self.queue = DispatchQueue(label: "proxy.\(config.label)")
    }

    var strategy: DesyncStrategy { config.forcedStrategy ?? policy.settings.strategy }

    func start() throws {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcp)
        params.allowLocalEndpointReuse = true
        let port = config.port == 0 ? NWEndpoint.Port.any : (NWEndpoint.Port(rawValue: config.port) ?? .any)
        let l: NWListener
        if config.bindLAN {
            l = try NWListener(using: params, on: port)
        } else {
            params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: port)
            l = try NWListener(using: params)
        }
        let sem = DispatchSemaphore(value: 0)
        let failure = Atomic<Error?>(nil)
        let signalled = Atomic(false)
        l.stateUpdateHandler = { [label = config.label] st in
            switch st {
            case .ready:
                if !signalled.get() { signalled.set(true); sem.signal() }
            case .failed(let e):
                if !signalled.get() { failure.set(e); signalled.set(true); sem.signal() }
                else { Log.error("proxy \(label) failed: \(e)") }
            default: break
            }
        }
        l.newConnectionHandler = { [weak self] c in self?.accept(c) }
        l.start(queue: queue)
        if sem.wait(timeout: .now() + 3) == .timedOut {
            l.cancel()
            throw SockError("proxy listener did not start")
        }
        if let e = failure.get() {
            l.cancel()
            throw SockError("proxy port \(config.port): \(e)")
        }
        listener = l
        actualPort = l.port?.rawValue ?? config.port
        Log.info("proxy \(config.label) listening on \(config.bindLAN ? "0.0.0.0" : "127.0.0.1"):\(actualPort)")
    }

    func stop() {
        listener?.cancel()
        listener = nil
        lock.lock()
        let all = Array(sessions.values)
        sessions.removeAll()
        lock.unlock()
        for s in all { s.close() }
    }

    private func accept(_ c: NWConnection) {
        lock.lock()
        let count = sessions.count
        lock.unlock()
        if count > 4096 { c.cancel(); return }
        let s = ProxySession(client: c, server: self)
        lock.lock(); sessions[s.id] = s; lock.unlock()
        s.start()
    }

    func remove(_ id: UUID) {
        lock.lock(); sessions.removeValue(forKey: id); lock.unlock()
    }

    var connectionCount: Int { lock.lock(); defer { lock.unlock() }; return sessions.count }

    func connectionInfos() -> [ProxyConnectionInfo] {
        lock.lock()
        let all = Array(sessions.values)
        lock.unlock()
        return all.compactMap { $0.info() }.sorted { $0.started > $1.started }
    }
}

final class ProxySession {
    let id = UUID()
    private let client: NWConnection
    private weak var server: ProxyServer?
    private let q: DispatchQueue
    private var buffer = Data()
    private var remote: NWConnection?

    private var host = ""
    private var port: UInt16 = 0
    private var kind = ""
    private var desync = false
    private var via = "direct"
    private var up = 0
    private var down = 0
    private let started = Date()
    private var closed = false
    private var finishedDirections = 0
    private var gotServerBytes = false
    private var watchForBlock = false

    init(client: NWConnection, server: ProxyServer) {
        self.client = client
        self.server = server
        self.q = DispatchQueue(label: "proxy.session")
        q.setSpecific(key: ProxySession.key, value: ObjectIdentifier(self))
    }

    func info() -> ProxyConnectionInfo? {
        q.sync { () -> ProxyConnectionInfo? in
            guard !host.isEmpty else { return nil }
            return ProxyConnectionInfo(id: id, target: "\(host):\(port)", kind: kind, desync: desync, via: via,
                                       started: started, bytesUp: up, bytesDown: down)
        }
    }

    func start() {
        client.stateUpdateHandler = { [weak self] st in
            switch st {
            case .failed, .cancelled: self?.close()
            default: break
            }
        }
        client.start(queue: q)
        readMore { [weak self] in self?.detect() }
        // idle handshake guard
        q.asyncAfter(deadline: .now() + 30) { [weak self] in
            guard let self, self.remote == nil, !self.closed else { return }
            self.close()
        }
    }

    func close() {
        let work = { [self] in
            guard !closed else { return }
            closed = true
            client.cancel()
            remote?.cancel()
            server?.remove(id)
        }
        if DispatchQueue.getSpecific(key: ProxySession.key) == ObjectIdentifier(self) { work() } else { q.async(execute: work) }
    }
    private static let key = DispatchSpecificKey<ObjectIdentifier>()

    // MARK: reading helpers

    private func readMore(_ then: @escaping () -> Void) {
        client.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, complete, err in
            guard let self, !self.closed else { return }
            if let d = data, !d.isEmpty {
                self.buffer.append(d)
                then()
            } else if complete || err != nil {
                self.close()
            } else {
                self.readMore(then)
            }
        }
    }

    private func need(_ n: Int, _ then: @escaping () -> Void) {
        if buffer.count >= n { then() } else { readMore { [weak self] in self?.need(n, then) } }
    }

    private func byte(_ i: Int) -> UInt8 { buffer[buffer.startIndex + i] }

    private func consume(_ n: Int) {
        buffer = Data(buffer.dropFirst(n))
    }

    private func sendClient(_ bytes: [UInt8], then: (() -> Void)? = nil) {
        client.send(content: Data(bytes), completion: .contentProcessed { [weak self] err in
            if err != nil { self?.close(); return }
            then?()
        })
    }

    // MARK: protocol detection

    private func detect() {
        guard !buffer.isEmpty else { close(); return }
        switch byte(0) {
        case 0x05: socks5Greeting()
        case 0x04: socks4()
        default: http()
        }
    }

    // MARK: SOCKS5

    private func socks5Greeting() {
        need(2) { [weak self] in
            guard let self else { return }
            let n = Int(self.byte(1))
            self.need(2 + n) {
                self.consume(2 + n)
                self.sendClient([0x05, 0x00]) { self.socks5Request() }
            }
        }
    }

    private func socks5Request() {
        need(4) { [weak self] in
            guard let self else { return }
            let cmd = self.byte(1)
            let atyp = self.byte(3)
            func finish(_ host: String, _ total: Int) {
                let port = UInt16(self.byte(total - 2)) << 8 | UInt16(self.byte(total - 1))
                self.consume(total)
                guard cmd == 0x01 else {
                    self.sendClient([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]) { self.close() }
                    return
                }
                self.kind = "SOCKS5"
                self.connectTarget(host, port) { ok in
                    let rep: UInt8 = ok ? 0x00 : 0x05
                    self.sendClient([0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0]) {
                        if ok { self.startRelay(initial: Data()) } else { self.close() }
                    }
                }
            }
            switch atyp {
            case 0x01:
                self.need(10) {
                    let ip = (4..<8).map { String(self.byte($0)) }.joined(separator: ".")
                    finish(ip, 10)
                }
            case 0x03:
                self.need(5) {
                    let len = Int(self.byte(4))
                    self.need(5 + len + 2) {
                        let bytes = (5..<(5 + len)).map { self.byte($0) }
                        finish(String(decoding: bytes, as: UTF8.self).lowercased(), 5 + len + 2)
                    }
                }
            case 0x04:
                self.need(22) {
                    let ip = IPAddr.format6((4..<20).map { self.byte($0) })
                    finish(ip, 22)
                }
            default:
                self.close()
            }
        }
    }

    // MARK: SOCKS4 / 4a

    private func socks4() {
        need(9) { [weak self] in
            guard let self else { return }
            guard let nul = self.buffer.dropFirst(8).firstIndex(of: 0) else {
                if self.buffer.count > 1024 { self.close(); return }
                self.readMore { self.socks4() }
                return
            }
            let cmd = self.byte(1)
            let port = UInt16(self.byte(2)) << 8 | UInt16(self.byte(3))
            let ipb = (4..<8).map { self.byte($0) }
            var host = ipb.map(String.init).joined(separator: ".")
            var total = nul - self.buffer.startIndex + 1
            if ipb[0] == 0 && ipb[1] == 0 && ipb[2] == 0 && ipb[3] != 0 {
                guard let nul2 = self.buffer.dropFirst(total).firstIndex(of: 0) else {
                    if self.buffer.count > 1024 { self.close(); return }
                    self.readMore { self.socks4() }
                    return
                }
                let start = self.buffer.startIndex + total
                host = String(decoding: self.buffer[start..<nul2], as: UTF8.self).lowercased()
                total = nul2 - self.buffer.startIndex + 1
            }
            self.consume(total)
            guard cmd == 0x01 else { self.sendClient([0, 0x5B, 0, 0, 0, 0, 0, 0]) { self.close() }; return }
            self.kind = "SOCKS4"
            self.connectTarget(host, port) { ok in
                let status: UInt8 = ok ? 0x5A : 0x5B
                var reply: [UInt8] = [0x00, status, UInt8(port >> 8), UInt8(port & 0xFF)]
                reply += ipb
                self.sendClient(reply) {
                    if ok { self.startRelay(initial: Data()) } else { self.close() }
                }
            }
        }
    }

    // MARK: HTTP / HTTPS (CONNECT)

    private func http() {
        let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
        guard let r = buffer.range(of: sep) else {
            if buffer.count > 64 * 1024 { close(); return }
            readMore { [weak self] in self?.http() }
            return
        }
        let headerData = buffer[buffer.startIndex..<r.lowerBound]
        let headerText = String(decoding: headerData, as: UTF8.self)
        var lines = headerText.components(separatedBy: "\r\n")
        let reqLine = lines.removeFirst().split(separator: " ").map(String.init)
        guard reqLine.count >= 3 else { sendHTTPError(400); return }
        let method = reqLine[0].uppercased()
        let uri = reqLine[1]
        let version = reqLine[2]
        let bodyStart = r.upperBound - buffer.startIndex
        consume(bodyStart)

        if method == "CONNECT" {
            let hp = UpstreamServer.splitHostPort(uri, defaultPort: 443)
            kind = "HTTPS"
            connectTarget(hp.host.lowercased(), hp.port) { [weak self] ok in
                guard let self else { return }
                if ok {
                    self.sendClient(Array("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)) {
                        self.startRelay(initial: self.buffer)
                    }
                } else {
                    self.sendHTTPError(502)
                }
            }
            return
        }

        // plain HTTP forwarding
        var targetHost = ""
        var targetPort: UInt16 = 80
        var path = uri
        if uri.lowercased().hasPrefix("http://") {
            let rest = uri.dropFirst(7)
            let hostPart = rest.prefix(while: { $0 != "/" && $0 != "?" })
            path = String(rest.dropFirst(hostPart.count))
            if path.isEmpty { path = "/" }
            let hp = UpstreamServer.splitHostPort(String(hostPart), defaultPort: 80)
            targetHost = hp.host
            targetPort = hp.port
        } else if uri.lowercased().hasPrefix("https://") {
            sendHTTPError(400)
            return
        } else if let hostLine = lines.first(where: { $0.lowercased().hasPrefix("host:") }) {
            let hp = UpstreamServer.splitHostPort(hostLine.dropFirst(5).trimmingCharacters(in: .whitespaces), defaultPort: 80)
            targetHost = hp.host
            targetPort = hp.port
        }
        guard !targetHost.isEmpty else { sendHTTPError(400); return }
        let skip = ["proxy-connection", "proxy-authorization", "connection", "keep-alive"]
        var out = ["\(method) \(path) \(version)"]
        for l in lines where !l.isEmpty {
            let name = l.split(separator: ":", maxSplits: 1).first.map { $0.lowercased() } ?? ""
            if skip.contains(name) { continue }
            out.append(l)
        }
        out.append("Connection: close")
        var initial = Data((out.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        initial.append(buffer)
        buffer = Data()
        kind = "HTTP"
        connectTarget(targetHost.lowercased(), targetPort) { [weak self] ok in
            guard let self else { return }
            if ok { self.startRelay(initial: initial) } else { self.sendHTTPError(502) }
        }
    }

    private func sendHTTPError(_ code: Int) {
        let reason = code == 403 ? "Forbidden" : code == 400 ? "Bad Request" : "Bad Gateway"
        let body = "NeonVeil: \(code) \(reason)\n"
        let resp = "HTTP/1.1 \(code) \(reason)\r\nContent-Type: text/plain\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
        sendClient(Array(resp.utf8)) { [weak self] in self?.close() }
    }

    // MARK: connecting

    private func outboundParams() -> NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.connectionTimeout = 8
        let p = NWParameters(tls: nil, tcp: tcp)
        p.preferNoProxies = true
        return p
    }

    private func connectTarget(_ host: String, _ port: UInt16, completion: @escaping (Bool) -> Void) {
        guard let server else { completion(false); return }
        self.host = host
        self.port = port
        if (host == "127.0.0.1" || host == "localhost" || host == "::1") && port == server.actualPort {
            completion(false); return
        }
        let decision = server.resolver.decide(host)
        if decision.shouldBlock {
            completion(false); return
        }
        desync = server.config.forceDesync || server.policy.shouldDesync(host: host, decision: decision)
        let upstream = server.policy.upstreamProxy
        if decision.proxy, !upstream.isEmpty {
            connectViaUpstream(upstream, host, port, completion)
            return
        }
        server.resolver.resolveIPs(host) { [weak self] ips in
            guard let self else { return }
            self.q.async {
                let usable = ips.filter { $0 != "0.0.0.0" && $0 != "::" }
                guard !usable.isEmpty, !self.closed else { completion(false); return }
                self.tryConnect(Array(usable.prefix(3)), 0, completion)
            }
        }
    }

    private func tryConnect(_ ips: [String], _ i: Int, _ completion: @escaping (Bool) -> Void) {
        guard i < ips.count, !closed else { completion(false); return }
        let c = NWConnection(host: NWEndpoint.Host(ips[i]), port: NWEndpoint.Port(rawValue: port) ?? 443, using: outboundParams())
        let done = Once<Bool> { _ in }
        c.stateUpdateHandler = { [weak self] st in
            guard let self else { c.cancel(); return }
            switch st {
            case .ready:
                if !done.isDone { done(true); self.remote = c; completion(true) }
            case .failed, .waiting:
                if !done.isDone {
                    done(false)
                    c.stateUpdateHandler = nil
                    c.cancel()
                    self.tryConnect(ips, i + 1, completion)
                } else if self.remote === c {
                    self.close()
                }
            case .cancelled:
                if self.remote === c { self.close() }
            default: break
            }
        }
        c.start(queue: q)
    }

    private func connectViaUpstream(_ spec: String, _ host: String, _ port: UInt16, _ completion: @escaping (Bool) -> Void) {
        let lower = spec.lowercased()
        let isSocks = lower.hasPrefix("socks")
        var addr = spec
        if let r = addr.range(of: "://") { addr = String(addr[r.upperBound...]) }
        let hp = UpstreamServer.splitHostPort(addr, defaultPort: isSocks ? 1080 : 8080)
        via = "proxy \(hp.host):\(hp.port)"
        let c = NWConnection(host: NWEndpoint.Host(hp.host), port: NWEndpoint.Port(rawValue: hp.port) ?? 1080, using: outboundParams())
        let done = Once<Bool> { ok in completion(ok) }
        c.stateUpdateHandler = { [weak self] st in
            guard let self else { return }
            switch st {
            case .ready:
                if done.isDone { return }
                self.remote = c
                if isSocks { self.upstreamSocks(c, host, port, done) } else { self.upstreamHTTP(c, host, port, done) }
            case .failed, .waiting:
                if !done.isDone { c.cancel(); done(false) } else { self.close() }
            case .cancelled:
                if done.isDone { self.close() }
            default: break
            }
        }
        c.start(queue: q)
    }

    private func upstreamSocks(_ c: NWConnection, _ host: String, _ port: UInt16, _ done: Once<Bool>) {
        c.send(content: Data([0x05, 0x01, 0x00]), completion: .contentProcessed { _ in })
        nwReadExactly(c, 2) { r in
            guard let r, r.count == 2, r[r.startIndex + 1] == 0x00 else { done(false); return }
            let hb = Array(host.utf8.prefix(255))
            var req: [UInt8] = [0x05, 0x01, 0x00, 0x03, UInt8(hb.count)] + hb
            req += [UInt8(port >> 8), UInt8(port & 0xFF)]
            c.send(content: Data(req), completion: .contentProcessed { _ in })
            nwReadExactly(c, 4) { h in
                guard let h, h.count == 4, h[h.startIndex + 1] == 0x00 else { done(false); return }
                let atyp = h[h.startIndex + 3]
                let skip: Int
                switch atyp {
                case 0x01: skip = 4 + 2
                case 0x04: skip = 16 + 2
                default: skip = -1
                }
                if skip > 0 {
                    nwReadExactly(c, skip) { d in done(d != nil) }
                } else {
                    nwReadExactly(c, 1) { l in
                        guard let l else { done(false); return }
                        nwReadExactly(c, Int(l[l.startIndex]) + 2) { d in done(d != nil) }
                    }
                }
            }
        }
    }

    private func upstreamHTTP(_ c: NWConnection, _ host: String, _ port: UInt16, _ done: Once<Bool>) {
        let req = "CONNECT \(host):\(port) HTTP/1.1\r\nHost: \(host):\(port)\r\n\r\n"
        c.send(content: Data(req.utf8), completion: .contentProcessed { _ in })
        var acc = Data()
        func readHeader() {
            c.receive(minimumIncompleteLength: 1, maximumLength: 1) { d, _, complete, err in
                guard let d, !d.isEmpty, err == nil else { done(false); return }
                acc.append(d)
                if acc.count > 8192 { done(false); return }
                if acc.suffix(4) == Data([0x0D, 0x0A, 0x0D, 0x0A]) {
                    let line = String(decoding: acc.prefix(64), as: UTF8.self)
                    done(line.contains(" 200"))
                } else if complete {
                    done(false)
                } else {
                    readHeader()
                }
            }
        }
        readHeader()
    }

    // MARK: relaying

    private func startRelay(initial: Data) {
        buffer = Data()
        if initial.isEmpty {
            client.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, complete, err in
                guard let self, !self.closed else { return }
                if let d = data, !d.isEmpty {
                    self.collectHello(d)
                } else if complete || err != nil {
                    self.close()
                } else {
                    self.startRelay(initial: Data())
                }
            }
        } else {
            collectHello(initial)
        }
    }

    /// Makes sure the whole TLS ClientHello record is in hand before desync.
    private func collectHello(_ data: Data) {
        let b = [UInt8](data)
        if Desync.isTLSClientHello(b) {
            let recLen = Int(b[3]) << 8 | Int(b[4])
            if 5 + recLen > b.count && b.count < 16_389 {
                client.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] more, _, complete, err in
                    guard let self, !self.closed else { return }
                    var d = data
                    if let more { d.append(more) }
                    if (more == nil || more!.isEmpty) && (complete || err != nil) {
                        self.sendFirst(d)
                    } else {
                        self.collectHello(d)
                    }
                }
                return
            }
        }
        sendFirst(data)
    }

    private func sendFirst(_ data: Data) {
        guard let remote, let server else { close(); return }
        let bytes = [UInt8](data)
        up += bytes.count
        let isHello = Desync.isTLSClientHello(bytes)
        let afterSend = { [weak self] in
            guard let self else { return }
            self.pump(self.client, remote, upstream: true)
            self.pump(remote, self.client, upstream: false)
        }
        if desync && (isHello || Desync.isHTTPRequest(bytes)) {
            let segs = Desync.segments(bytes, strategy: server.strategy)
            sendSegments(segs, 0, delayMs: server.strategy.segmentDelayMs, afterSend)
            return
        }
        if isHello && !desync && server.policy.settings.enabled && server.policy.settings.autoDetectBlocked && !via.hasPrefix("proxy") {
            watchForBlock = true
            q.asyncAfter(deadline: .now() + 7) { [weak self] in
                guard let self, !self.closed, self.watchForBlock, !self.gotServerBytes else { return }
                server.policy.reportPossibleBlock(self.host)
            }
        }
        remote.send(content: data, completion: .contentProcessed { [weak self] err in
            if err != nil { self?.close(); return }
            afterSend()
        })
    }

    private func sendSegments(_ segs: [[UInt8]], _ i: Int, delayMs: Int, _ done: @escaping () -> Void) {
        guard let remote, i < segs.count else { done(); return }
        remote.send(content: Data(segs[i]), completion: .contentProcessed { [weak self] err in
            guard let self else { return }
            if err != nil { self.close(); return }
            if i + 1 < segs.count {
                let d = max(delayMs, 1)
                self.q.asyncAfter(deadline: .now() + .milliseconds(d)) {
                    self.sendSegments(segs, i + 1, delayMs: delayMs, done)
                }
            } else {
                done()
            }
        })
    }

    private func pump(_ from: NWConnection, _ to: NWConnection, upstream: Bool) {
        from.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, complete, err in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty {
                if upstream { self.up += data.count } else { self.down += data.count; self.gotServerBytes = true }
                to.send(content: data, completion: .contentProcessed { [weak self] e in
                    guard let self, !self.closed else { return }
                    if e != nil { self.close(); return }
                    if complete { self.halfClose(to) } else { self.pump(from, to, upstream: upstream) }
                })
                return
            }
            if complete || err != nil {
                if !upstream && self.watchForBlock && !self.gotServerBytes, let server = self.server {
                    server.policy.reportPossibleBlock(self.host)
                }
                if err != nil { self.close() } else { self.halfClose(to) }
                return
            }
            self.pump(from, to, upstream: upstream)
        }
    }

    private func halfClose(_ to: NWConnection) {
        to.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
        finishedDirections += 1
        if finishedDirections >= 2 { close() }
    }
}
