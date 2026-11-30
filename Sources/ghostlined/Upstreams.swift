import Foundation
import Network
import GhostlineCore

protocol DNSUpstream: AnyObject {
    var server: UpstreamServer { get }
    func exchange(_ query: [UInt8], timeout: TimeInterval, completion: @escaping (Result<[UInt8], Error>) -> Void)
    func shutdown()
}

struct UpstreamEnvironment {
    /// When set, DoH goes through the local desync proxy on this port (DoH ClientHello fragmentation).
    var dohProxyPort: UInt16?
}

enum UpstreamFactory {
    static func make(_ s: UpstreamServer, env: UpstreamEnvironment) -> DNSUpstream {
        switch s.proto {
        case .doh: return DoHUpstream(server: s, proxyPort: env.dohProxyPort)
        case .dot: return DoTUpstream(server: s)
        case .doq: return DoQUpstream(server: s)
        case .udp: return UDPUpstream(server: s)
        }
    }
}

struct UpstreamError: Error, CustomStringConvertible {
    let description: String
    init(_ d: String) { description = d }
}

// MARK: - Helpers

func nwReadExactly(_ c: NWConnection, _ n: Int, _ done: @escaping (Data?) -> Void) {
    if n == 0 { done(Data()); return }
    c.receive(minimumIncompleteLength: n, maximumLength: n) { data, _, isComplete, error in
        if let d = data, d.count == n {
            done(d)
        } else if let d = data, !d.isEmpty, d.count < n, error == nil, !isComplete {
            nwReadExactly(c, n - d.count) { rest in done(rest.map { d + $0 }) }
        } else {
            done(nil)
        }
    }
}

func tlsOptions(serverName host: String, alpn: [String] = []) -> NWProtocolTLS.Options {
    let tls = NWProtocolTLS.Options()
    if !IPAddr.isIP(host) {
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, host)
    }
    for a in alpn {
        sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, a)
    }
    return tls
}

func endpointFor(_ s: UpstreamServer) -> NWEndpoint {
    let target = s.bootstrapIPs.first(where: { IPAddr.isIP($0) }) ?? s.host
    return .hostPort(host: NWEndpoint.Host(target), port: NWEndpoint.Port(rawValue: s.port) ?? 853)
}

private func framed(_ q: [UInt8]) -> Data {
    var d = Data([UInt8(q.count >> 8), UInt8(q.count & 0xFF)])
    d.append(contentsOf: q)
    return d
}

// MARK: - DNS-over-HTTPS (RFC 8484)

final class DoHUpstream: DNSUpstream {
    let server: UpstreamServer
    private let session: URLSession
    private let url: URL?

    init(server: UpstreamServer, proxyPort: UInt16?) {
        self.server = server
        self.url = URL(string: server.address)
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 6
        cfg.timeoutIntervalForResource = 10
        cfg.httpMaximumConnectionsPerHost = 4
        cfg.waitsForConnectivity = false
        cfg.urlCache = nil
        cfg.httpCookieStorage = nil
        cfg.httpShouldSetCookies = false
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        if let p = proxyPort {
            cfg.connectionProxyDictionary = [
                "HTTPEnable": 0,
                "HTTPSEnable": 1,
                "HTTPSProxy": "127.0.0.1",
                "HTTPSPort": Int(p),
                "SOCKSEnable": 0,
            ]
        } else {
            // never go through the system proxy (which may be Ghostline itself)
            cfg.connectionProxyDictionary = ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0]
        }
        session = URLSession(configuration: cfg)
    }

    func exchange(_ query: [UInt8], timeout: TimeInterval, completion: @escaping (Result<[UInt8], Error>) -> Void) {
        guard let url else { completion(.failure(UpstreamError("bad DoH URL"))); return }
        let origID = DNSBuilder.getID(query)
        var q = query
        DNSBuilder.setID(&q, 0)  // RFC 8484: use ID 0 for cache friendliness
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: timeout)
        req.httpMethod = "POST"
        req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        req.httpBody = Data(q)
        session.dataTask(with: req) { data, resp, err in
            if let err { completion(.failure(err)); return }
            guard let http = resp as? HTTPURLResponse else { completion(.failure(UpstreamError("no HTTP response"))); return }
            guard http.statusCode == 200, let data, data.count >= 12 else {
                completion(.failure(UpstreamError("HTTP \(http.statusCode)")))
                return
            }
            var out = [UInt8](data)
            DNSBuilder.setID(&out, origID)
            completion(.success(out))
        }.resume()
    }

    func shutdown() {
        session.invalidateAndCancel()
    }
}

// MARK: - DNS-over-TLS (RFC 7858) with a persistent, pipelined connection

final class DoTUpstream: DNSUpstream {
    let server: UpstreamServer
    private let queue: DispatchQueue
    private var conn: NWConnection?
    private var ready = false
    private var nextID: UInt16 = UInt16.random(in: 1...UInt16.max)

    private struct Pending {
        var origID: UInt16
        var frame: Data
        var retried: Bool
        var completion: (Result<[UInt8], Error>) -> Void
        var timer: DispatchWorkItem
    }
    private var pending: [UInt16: Pending] = [:]
    private var unsent: [UInt16] = []
    private var closed = false

    init(server: UpstreamServer) {
        self.server = server
        self.queue = DispatchQueue(label: "dot.\(server.host)")
    }

    func exchange(_ query: [UInt8], timeout: TimeInterval, completion: @escaping (Result<[UInt8], Error>) -> Void) {
        queue.async {
            guard !self.closed else { completion(.failure(UpstreamError("closed"))); return }
            var id = self.nextID
            while self.pending[id] != nil { id &+= 1 }
            self.nextID = id &+ 1
            var q = query
            let orig = DNSBuilder.getID(q)
            DNSBuilder.setID(&q, id)
            let timer = DispatchWorkItem { [weak self] in self?.finish(id, .failure(UpstreamError("timeout"))) }
            self.pending[id] = Pending(origID: orig, frame: framed(q), retried: false, completion: completion, timer: timer)
            self.queue.asyncAfter(deadline: .now() + timeout, execute: timer)
            self.unsent.append(id)
            if self.conn == nil { self.connect() } else if self.ready { self.flush() }
        }
    }

    private func connect() {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        tcp.connectionTimeout = 5
        let params = NWParameters(tls: tlsOptions(serverName: server.host), tcp: tcp)
        let c = NWConnection(to: endpointFor(server), using: params)
        conn = c
        ready = false
        c.stateUpdateHandler = { [weak self, weak c] st in
            guard let self, let c, self.conn === c else { return }
            switch st {
            case .ready:
                self.ready = true
                self.flush()
                self.readLoop(c)
            case .failed(let e):
                self.reset(error: e)
            case .waiting(let e):
                self.reset(error: e)
            case .cancelled:
                self.reset(error: UpstreamError("cancelled"))
            default: break
            }
        }
        c.start(queue: queue)
    }

    private func flush() {
        guard let c = conn, ready else { return }
        let ids = unsent
        unsent.removeAll()
        for id in ids {
            guard let p = pending[id] else { continue }
            c.send(content: p.frame, completion: .contentProcessed { _ in })
        }
    }

    private func readLoop(_ c: NWConnection) {
        nwReadExactly(c, 2) { [weak self] lenData in
            guard let self else { return }
            guard let lenData, lenData.count == 2 else {
                if self.conn === c { self.reset(error: UpstreamError("connection closed")) }
                return
            }
            let len = Int(lenData[lenData.startIndex]) << 8 | Int(lenData[lenData.startIndex + 1])
            nwReadExactly(c, len) { body in
                guard let body else {
                    if self.conn === c { self.reset(error: UpstreamError("connection closed")) }
                    return
                }
                var msg = [UInt8](body)
                let id = DNSBuilder.getID(msg)
                if let p = self.pending[id] {
                    DNSBuilder.setID(&msg, p.origID)
                    self.finish(id, .success(msg))
                }
                self.readLoop(c)
            }
        }
    }

    /// Connection died: retry in-flight queries once on a fresh connection.
    private func reset(error: Error) {
        conn?.stateUpdateHandler = nil
        conn?.cancel()
        conn = nil
        ready = false
        var retry: [UInt16] = []
        for (id, p) in pending {
            if p.retried {
                finish(id, .failure(error))
            } else {
                pending[id]?.retried = true
                retry.append(id)
            }
        }
        unsent = retry
        if !unsent.isEmpty && !closed { connect() }
    }

    private func finish(_ id: UInt16, _ r: Result<[UInt8], Error>) {
        guard let p = pending.removeValue(forKey: id) else { return }
        p.timer.cancel()
        unsent.removeAll { $0 == id }
        p.completion(r)
    }

    func shutdown() {
        queue.async {
            self.closed = true
            self.conn?.cancel()
            self.conn = nil
            for id in Array(self.pending.keys) { self.finish(id, .failure(UpstreamError("closed"))) }
        }
    }
}

// MARK: - DNS-over-QUIC (RFC 9250): one stream per query

final class DoQUpstream: DNSUpstream {
    let server: UpstreamServer
    private let queue: DispatchQueue

    init(server: UpstreamServer) {
        self.server = server
        self.queue = DispatchQueue(label: "doq.\(server.host)", attributes: .concurrent)
    }

    func exchange(_ query: [UInt8], timeout: TimeInterval, completion: @escaping (Result<[UInt8], Error>) -> Void) {
        let quic = NWProtocolQUIC.Options(alpn: ["doq"])
        if !IPAddr.isIP(server.host) {
            sec_protocol_options_set_tls_server_name(quic.securityProtocolOptions, server.host)
        }
        quic.idleTimeout = Int(timeout * 1000)
        let params = NWParameters(quic: quic)
        let c = NWConnection(to: endpointFor(server), using: params)
        let origID = DNSBuilder.getID(query)
        var q = query
        DNSBuilder.setID(&q, 0)  // RFC 9250 requires ID 0
        let done = Once<Result<[UInt8], Error>> { r in
            c.stateUpdateHandler = nil
            c.cancel()
            completion(r)
        }
        queue.asyncAfter(deadline: .now() + timeout) { done(.failure(UpstreamError("timeout"))) }
        c.stateUpdateHandler = { st in
            switch st {
            case .ready:
                c.send(content: framed(q), contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { err in
                    if let err { done(.failure(err)) }
                })
                nwReadExactly(c, 2) { lenData in
                    guard let lenData, lenData.count == 2 else { done(.failure(UpstreamError("no response"))); return }
                    let len = Int(lenData[lenData.startIndex]) << 8 | Int(lenData[lenData.startIndex + 1])
                    nwReadExactly(c, len) { body in
                        guard let body else { done(.failure(UpstreamError("short response"))); return }
                        var msg = [UInt8](body)
                        DNSBuilder.setID(&msg, origID)
                        done(.success(msg))
                    }
                }
            case .failed(let e), .waiting(let e):
                done(.failure(e))
            default: break
            }
        }
        c.start(queue: queue)
    }

    func shutdown() {}
}

// MARK: - Plain UDP (fallback, not encrypted)

final class UDPUpstream: DNSUpstream {
    let server: UpstreamServer

    init(server: UpstreamServer) { self.server = server }

    func exchange(_ query: [UInt8], timeout: TimeInterval, completion: @escaping (Result<[UInt8], Error>) -> Void) {
        let host = server.host
        let port = server.port
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                var resp = try Sock.udpExchange(query, server: host, port: port, timeout: timeout)
                if (try? DNSMessage.parse(resp))?.truncated == true {
                    resp = try TCPDNS.exchange(query, server: host, port: port, timeout: timeout)
                }
                completion(.success(resp))
            } catch {
                completion(.failure(error))
            }
        }
    }

    func shutdown() {}
}

enum TCPDNS {
    /// Blocking plain DNS over TCP.
    static func exchange(_ query: [UInt8], server: String, port: UInt16, timeout: Double) throws -> [UInt8] {
        let sem = DispatchSemaphore(value: 0)
        var result: Result<[UInt8], Error> = .failure(UpstreamError("timeout"))
        let c = NWConnection(host: NWEndpoint.Host(server), port: NWEndpoint.Port(rawValue: port)!, using: .tcp)
        let done = Once<Result<[UInt8], Error>> { r in result = r; c.stateUpdateHandler = nil; c.cancel(); sem.signal() }
        c.stateUpdateHandler = { st in
            switch st {
            case .ready:
                c.send(content: framed(query), completion: .contentProcessed { _ in })
                nwReadExactly(c, 2) { l in
                    guard let l, l.count == 2 else { done(.failure(UpstreamError("closed"))); return }
                    let len = Int(l[l.startIndex]) << 8 | Int(l[l.startIndex + 1])
                    nwReadExactly(c, len) { b in
                        if let b { done(.success([UInt8](b))) } else { done(.failure(UpstreamError("closed"))) }
                    }
                }
            case .failed(let e): done(.failure(e))
            default: break
            }
        }
        c.start(queue: DispatchQueue.global())
        if sem.wait(timeout: .now() + timeout) == .timedOut { done(.failure(UpstreamError("timeout"))) ; sem.wait() }
        return try result.get()
    }
}
