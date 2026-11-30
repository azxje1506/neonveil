import Foundation
import Darwin
import GhostlineCore

/// Local socket protocol between the app (user) and the daemon (root). One JSON request per line.
final class IPCServer {
    private let daemon: Daemon
    private var listenFD: Int32 = -1
    private var allowedUIDs: Set<uid_t> = [0]

    init(daemon: Daemon) {
        self.daemon = daemon
    }

    private func loadAllowedUIDs() {
        var set: Set<uid_t> = [0]
        if let text = try? String(contentsOfFile: GhostlinePaths.supportDir + "/owner", encoding: .utf8) {
            for line in text.split(whereSeparator: { $0 == "\n" || $0 == "," || $0 == " " }) {
                if let u = UInt32(line.trimmingCharacters(in: .whitespaces)) { set.insert(u) }
            }
        }
        allowedUIDs = set
    }

    func start() throws {
        loadAllowedUIDs()
        unlink(GhostlinePaths.socketPath)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SockError("socket: \(Sock.errnoString())") }
        var addr = UnixSocket.makeAddress(GhostlinePaths.socketPath)
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard r == 0 else { close(fd); throw SockError("bind socket: \(Sock.errnoString())") }
        // everyone may connect; the peer uid is verified per connection
        chmod(GhostlinePaths.socketPath, 0o666)
        guard listen(fd, 16) == 0 else { close(fd); throw SockError("listen: \(Sock.errnoString())") }
        listenFD = fd
        let t = Thread { [weak self] in self?.acceptLoop() }
        t.name = "ipc.accept"
        t.start()
        Log.info("IPC listening on \(GhostlinePaths.socketPath)")
    }

    private func acceptLoop() {
        while true {
            let c = accept(listenFD, nil, nil)
            if c < 0 {
                if errno == EINTR { continue }
                Log.error("IPC accept: \(Sock.errnoString())")
                sleep(1)
                continue
            }
            var uid: uid_t = 0
            var gid: gid_t = 0
            if getpeereid(c, &uid, &gid) != 0 || !allowedUIDs.contains(uid) {
                loadAllowedUIDs()
                if !allowedUIDs.contains(uid) {
                    _ = UnixSocket.writeAll(c, Data("{\"id\":0,\"ok\":false,\"error\":\"not authorised\"}\n".utf8))
                    close(c)
                    continue
                }
            }
            var one: Int32 = 1
            setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.serve(c)
            }
        }
    }

    private func serve(_ fd: Int32) {
        defer { close(fd) }
        guard let line = UnixSocket.readLine(fd, maxBytes: 32 * 1024 * 1024) else { return }
        let resp: IPCResponse
        do {
            let req = try JSONCoding.decoder().decode(IPCRequest.self, from: line)
            resp = handle(req)
        } catch {
            var r = IPCResponse(id: 0, ok: false, error: "bad request: \(error)")
            r.ok = false
            resp = r
        }
        if var data = try? JSONCoding.encoder().encode(resp) {
            data.append(0x0A)
            _ = UnixSocket.writeAll(fd, data)
        }
    }

    private func handle(_ req: IPCRequest) -> IPCResponse {
        var r = IPCResponse(id: req.id)
        switch req.command {
        case .ping:
            r.text = "pong \(GhostlineVersion)"
        case .status:
            r.status = daemon.status()
        case .getSettings:
            r.settings = daemon.settings
        case .setSettings:
            guard let s = req.settings else { return IPCResponse(id: req.id, ok: false, error: "missing settings") }
            daemon.q.sync { daemon.applySettings(s) }
            r.settings = daemon.settings
            r.status = daemon.status()
        case .connect:
            daemon.q.sync { daemon.connect() }
            r.status = daemon.status()
        case .disconnect:
            daemon.q.sync { daemon.disconnect() }
            r.status = daemon.status()
        case .restoreDNS:
            daemon.q.sync { daemon.disconnect() }
            r.status = daemon.status()
            r.text = "restored"
        case .scan:
            r.scan = daemon.scan(deep: true)
        case .lookup:
            r.lookup = daemon.lookup(req.text ?? "example.com", req.text2 ?? "A")
        case .leakCheck:
            r.leak = daemon.leakCheck()
        case .logs:
            r.logs = Log.shared.recent(req.number ?? 500)
        case .queries:
            r.queries = Array(daemon.resolver.recentQueries().prefix(req.number ?? 500))
        case .clearQueries:
            daemon.resolver.clearQueryLog()
        case .refreshLists:
            daemon.refreshLists(force: true)
            r.settings = daemon.settings
        case .cleanIP:
            r.cleanIPs = Diagnostics.findCleanIPs(count: req.number ?? 200, sni: req.text ?? "speed.cloudflare.com")
        case .autotune:
            daemon.ensureUpstreams()
            var domains = daemon.settings.dpi.testDomains
            if let t = req.text, !t.isEmpty {
                domains = t.split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\n" }).map(String.init)
            }
            r.autotune = Diagnostics.autotune(domains: domains, resolver: daemon.resolver)
        case .testDomain:
            daemon.ensureUpstreams()
            r.text = Diagnostics.testDomain(req.text ?? "www.youtube.com", strategy: daemon.settings.dpi.strategy,
                                            resolver: daemon.resolver)
        case .clearDetected:
            daemon.clearDetected()
            r.status = daemon.status()
        case .proxyConnections:
            r.connections = daemon.proxyConnections()
        case .shutdown:
            daemon.shutdown()
            r.text = "bye"
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) { exit(0) }
        }
        return r
    }
}
