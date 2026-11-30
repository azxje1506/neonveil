import Foundation
import GhostlineCore

/// Core DNS pipeline: rules -> cache -> encrypted upstream (with failover).
final class Resolver {
    private let lock = NSLock()

    private var settings = Settings()
    private var rules = RuleSet()
    private var upstreams: [DNSUpstream] = []
    private var upstreamHosts: [String: UpstreamServer] = [:]
    private var allServerHosts: [String: UpstreamServer] = [:]

    private struct CacheEntry {
        var data: [UInt8]
        var stored: TimeInterval
        var expires: TimeInterval
        var ttlOffsets: [Int]
    }
    private var cache: [String: CacheEntry] = [:]
    private let maxCache = 20000

    // stats
    private(set) var total = 0
    private(set) var blocked = 0
    private(set) var cacheHits = 0
    private(set) var avgLatency: Double = 0
    private var failures: [String: Int] = [:]

    private var latencyBuckets: [Int: (sum: Double, count: Int)] = [:]
    private var queryLog: [QueryLogEntry] = []
    private var leakSeen: Set<String> = []
    static let leakSuffix = ".leak.example.com"

    /// Extra hosts that must always be answered via bootstrap (list URLs while disconnected, etc.)
    private var extraBootstrapHosts: Set<String> = []

    // MARK: configuration

    func configure(settings s: Settings, rules r: RuleSet) {
        lock.lock()
        settings = s
        rules = r
        var hosts: [String: UpstreamServer] = [:]
        for srv in s.servers where !IPAddr.isIP(srv.host) {
            hosts[srv.host.lowercased()] = srv
        }
        allServerHosts = hosts
        lock.unlock()
    }

    /// Ordered list: first = active.
    func setUpstreams(_ servers: [UpstreamServer], env: UpstreamEnvironment) {
        let newOnes = servers.map { UpstreamFactory.make($0, env: env) }
        lock.lock()
        let old = upstreams
        upstreams = newOnes
        var hosts: [String: UpstreamServer] = [:]
        for s in servers where !IPAddr.isIP(s.host) { hosts[s.host.lowercased()] = s }
        upstreamHosts = hosts
        failures = [:]
        lock.unlock()
        for u in old { u.shutdown() }
    }

    func clearCache() {
        lock.lock(); cache.removeAll(); lock.unlock()
    }

    var activeServer: UpstreamServer? {
        lock.lock(); defer { lock.unlock() }
        return upstreams.first?.server
    }

    func consecutiveFailures(of id: String) -> Int {
        lock.lock(); defer { lock.unlock() }
        return failures[id] ?? 0
    }

    func stats() -> (total: Int, blocked: Int, cacheHits: Int, avg: Double) {
        lock.lock(); defer { lock.unlock() }
        return (total, blocked, cacheHits, avgLatency)
    }

    func resetStats() {
        lock.lock(); total = 0; blocked = 0; cacheHits = 0; avgLatency = 0; latencyBuckets = [:]; lock.unlock()
    }

    /// Average upstream latency for each of the last `seconds` seconds (oldest first).
    /// Seconds without upstream queries repeat the previous value so the line stays continuous.
    func latencyHistory(seconds: Int = 60) -> [Double] {
        lock.lock(); defer { lock.unlock() }
        let nowSec = Int(now())
        let start = nowSec - seconds + 1
        // seed with the most recent sample before the window, else the running average
        var last = avgLatency
        if let k = latencyBuckets.keys.filter({ $0 < start }).max(), let b = latencyBuckets[k], b.count > 0 {
            last = b.sum / Double(b.count)
        }
        var out: [Double] = []
        out.reserveCapacity(seconds)
        for sec in start...nowSec {
            if let b = latencyBuckets[sec], b.count > 0 { last = b.sum / Double(b.count) }
            out.append(last)
        }
        return out
    }

    func recentQueries() -> [QueryLogEntry] {
        lock.lock(); defer { lock.unlock() }
        return queryLog.reversed()
    }

    func clearQueryLog() {
        lock.lock(); queryLog.removeAll(); lock.unlock()
    }

    func decide(_ name: String) -> DomainDecision {
        lock.lock(); let r = rules; lock.unlock()
        return r.decide(name)
    }

    // MARK: leak probe

    func newLeakProbeName() -> String {
        "gl-\(randomHex(16))" + Resolver.leakSuffix
    }

    func sawLeakProbe(_ name: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return leakSeen.contains(name.lowercased())
    }

    // MARK: main entry

    func handle(_ query: [UInt8], client: String, udp: Bool, reply: @escaping ([UInt8]) -> Void) {
        let started = monotonicMs()
        guard let msg = try? DNSMessage.parse(query), !msg.isResponse, let q = msg.firstQuestion else {
            if query.count >= 12 { reply(DNSBuilder.response(to: query, rcode: DNSRcode.formErr)) }
            return
        }
        let maxUDP: Int = {
            if let opt = msg.additional.first(where: { $0.type == DNSType.OPT }) { return max(512, Int(opt.rclass)) }
            return 512
        }()
        let send: ([UInt8]) -> Void = { resp in
            if udp && resp.count > maxUDP {
                reply(DNSBuilder.truncatedResponse(resp))
            } else {
                reply(resp)
            }
        }

        lock.lock()
        total += 1
        let s = settings
        let r = rules
        lock.unlock()

        let name = q.name
        let tname = DNSType.name(q.type)

        // 1. leak probe
        if name.hasSuffix(Resolver.leakSuffix) {
            lock.lock(); leakSeen.insert(name); if leakSeen.count > 100 { leakSeen.removeFirst() }; lock.unlock()
            let ans: [(type: UInt16, ttl: UInt32, rdata: [UInt8])] = q.type == DNSType.A ? [(DNSType.A, 0, [127, 0, 0, 2])] : []
            send(DNSBuilder.response(to: query, rcode: 0, answers: ans))
            return
        }

        // 2. upstream server host names -> bootstrap (avoids resolution loops)
        lock.lock()
        let upstreamServer = upstreamHosts[name] ?? allServerHosts[name]
        let isExtra = extraBootstrapHosts.contains(name)
        lock.unlock()
        if upstreamServer != nil || isExtra {
            bootstrapAnswer(query: query, q: q, server: upstreamServer, bootstrap: s.bootstrapDNS) { resp in
                send(resp)
            }
            return
        }

        // 3. rules
        let d = r.decide(name)
        if !d.allowed {
            if let ips = d.fakeIPs {
                let want = q.type
                var ans: [(type: UInt16, ttl: UInt32, rdata: [UInt8])] = []
                for ip in ips {
                    if want == DNSType.A, let b = IPAddr.parse4(ip) { ans.append((DNSType.A, 300, b)) }
                    if want == DNSType.AAAA, IPAddr.parse4(ip) == nil, let b = IPAddr.parse6(ip) { ans.append((DNSType.AAAA, 300, b)) }
                }
                log(s, name, tname, "rewrite", "rules", started, ips, client)
                send(DNSBuilder.response(to: query, rcode: 0, answers: ans))
                return
            }
            if d.shouldBlock {
                lock.lock(); blocked += 1; lock.unlock()
                log(s, name, tname, "blocked", d.matchedBy ?? "rule", started, [], client)
                send(blockResponse(query, q: q, mode: s.blockResponse))
                return
            }
        }
        if s.blockIPv6AAAA && q.type == DNSType.AAAA {
            send(DNSBuilder.response(to: query, rcode: 0))
            return
        }

        // 4. cache
        let doBit = msg.additional.first(where: { $0.type == DNSType.OPT }).map { $0.ttl & 0x8000 != 0 } ?? false
        let key = "\(name)|\(q.type)|\(q.qclass)|\(doBit ? 1 : 0)"
        if s.cacheEnabled {
            lock.lock()
            if var e = cache[key], e.expires > now() {
                cacheHits += 1
                lock.unlock()
                DNSBuilder.setID(&e.data, msg.id)
                DNSBuilder.ageTTLs(&e.data, offsets: e.ttlOffsets, elapsed: UInt32(max(0, now() - e.stored)))
                log(s, name, tname, "cache", "cache", started, (try? DNSMessage.parse(e.data))?.answerIPs ?? [], client)
                send(e.data)
                return
            }
            lock.unlock()
        }

        // 5. forward
        forward(query) { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(let (resp, via)):
                let parsed = try? DNSMessage.parse(resp)
                let ips = parsed?.answerIPs ?? []
                // CIDR rules on answers
                if !d.allowed, ips.contains(where: { r.ipAction($0) == .block }) {
                    self.lock.lock(); self.blocked += 1; self.lock.unlock()
                    self.log(s, name, tname, "blocked", "cidr", started, ips, client)
                    send(self.blockResponse(query, q: q, mode: s.blockResponse))
                    return
                }
                if s.cacheEnabled, let p = parsed, p.rcode == DNSRcode.noError || p.rcode == DNSRcode.nxDomain, !p.truncated {
                    var ttl = Double(p.minTTL)
                    if p.answers.isEmpty { ttl = min(max(ttl, 30), 300) }
                    ttl = min(max(ttl, 5), 86400)
                    let offsets = (p.answers + p.authority).filter { $0.type != DNSType.OPT }.map { $0.ttlOffset }
                    self.lock.lock()
                    if self.cache.count >= self.maxCache { self.pruneCache() }
                    self.cache[key] = CacheEntry(data: resp, stored: now(), expires: now() + ttl, ttlOffsets: offsets)
                    self.lock.unlock()
                }
                let ms = monotonicMs() - started
                self.lock.lock()
                self.avgLatency = self.avgLatency == 0 ? ms : self.avgLatency * 0.9 + ms * 0.1
                let sec = Int(now())
                let b = self.latencyBuckets[sec] ?? (sum: 0, count: 0)
                self.latencyBuckets[sec] = (sum: b.sum + ms, count: b.count + 1)
                if self.latencyBuckets.count > 180 {
                    self.latencyBuckets = self.latencyBuckets.filter { $0.key > sec - 120 }
                }
                self.lock.unlock()
                self.log(s, name, tname, "ok", via, started, ips, client)
                send(resp)
            case .failure:
                self.log(s, name, tname, "servfail", "-", started, [], client)
                send(DNSBuilder.response(to: query, rcode: DNSRcode.servFail))
            }
        }
    }

    private func pruneCache() {
        let t = now()
        cache = cache.filter { $0.value.expires > t }
        if cache.count >= maxCache { cache.removeAll() }
    }

    private func blockResponse(_ query: [UInt8], q: DNSQuestion, mode: BlockResponse) -> [UInt8] {
        switch mode {
        case .nxdomain: return DNSBuilder.response(to: query, rcode: DNSRcode.nxDomain)
        case .refused: return DNSBuilder.response(to: query, rcode: DNSRcode.refused)
        case .zeroIP:
            if q.type == DNSType.A { return DNSBuilder.response(to: query, rcode: 0, answers: [(DNSType.A, 60, [0, 0, 0, 0])]) }
            if q.type == DNSType.AAAA {
                return DNSBuilder.response(to: query, rcode: 0, answers: [(DNSType.AAAA, 60, [UInt8](repeating: 0, count: 16))])
            }
            return DNSBuilder.response(to: query, rcode: 0)
        }
    }

    private func log(_ s: Settings, _ name: String, _ type: String, _ action: String, _ via: String,
                     _ started: Double, _ answers: [String], _ client: String) {
        guard s.queryLogEnabled else { return }
        let e = QueryLogEntry(domain: name, type: type, action: action, upstream: via,
                              latencyMs: monotonicMs() - started, answers: answers, client: client)
        lock.lock()
        queryLog.append(e)
        if queryLog.count > 2000 { queryLog.removeFirst(queryLog.count - 2000) }
        lock.unlock()
    }

    // MARK: forwarding with failover

    func forward(_ query: [UInt8], completion: @escaping (Result<([UInt8], String), Error>) -> Void) {
        lock.lock()
        let list = Array(upstreams.prefix(3))
        lock.unlock()
        guard !list.isEmpty else { completion(.failure(UpstreamError("no upstream"))); return }
        attempt(query, list, 0, completion)
    }

    private func attempt(_ query: [UInt8], _ list: [DNSUpstream], _ i: Int,
                         _ completion: @escaping (Result<([UInt8], String), Error>) -> Void) {
        guard i < list.count else { completion(.failure(UpstreamError("all upstreams failed"))); return }
        let u = list[i]
        u.exchange(query, timeout: i == 0 ? 3.0 : 4.0) { [weak self] r in
            guard let self else { return }
            switch r {
            case .success(let resp):
                let rc = (try? DNSMessage.parse(resp))?.rcode ?? DNSRcode.servFail
                if rc == DNSRcode.servFail && i + 1 < list.count {
                    self.attempt(query, list, i + 1, completion)
                    return
                }
                self.lock.lock(); self.failures[u.server.id] = 0; self.lock.unlock()
                completion(.success((resp, "\(u.server.name) \(u.server.proto.label)")))
            case .failure:
                self.lock.lock(); self.failures[u.server.id, default: 0] += 1; self.lock.unlock()
                self.attempt(query, list, i + 1, completion)
            }
        }
    }

    // MARK: bootstrap

    private func bootstrapAnswer(query: [UInt8], q: DNSQuestion, server: UpstreamServer?, bootstrap: [String],
                                 reply: @escaping ([UInt8]) -> Void) {
        if let srv = server, !srv.bootstrapIPs.isEmpty, q.type == DNSType.A || q.type == DNSType.AAAA {
            var ans: [(type: UInt16, ttl: UInt32, rdata: [UInt8])] = []
            for ip in srv.bootstrapIPs {
                if q.type == DNSType.A, let b = IPAddr.parse4(ip) { ans.append((DNSType.A, 300, b)) }
                if q.type == DNSType.AAAA, IPAddr.parse4(ip) == nil, let b = IPAddr.parse6(ip) { ans.append((DNSType.AAAA, 300, b)) }
            }
            reply(DNSBuilder.response(to: query, rcode: 0, answers: ans))
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            for b in bootstrap {
                if let resp = try? Sock.udpExchange(query, server: b, timeout: 2.0) {
                    reply(resp)
                    return
                }
            }
            reply(DNSBuilder.response(to: query, rcode: DNSRcode.servFail))
        }
    }

    // MARK: internal resolution (proxy, diagnostics)

    /// Resolves a host through Ghostline (rules + encrypted upstream). IPv4 first.
    func resolveIPs(_ host: String, completion: @escaping ([String]) -> Void) {
        if IPAddr.isIP(host) { completion([host]); return }
        let qa = DNSBuilder.query(name: host, type: DNSType.A)
        handle(qa, client: "proxy", udp: false) { [weak self] resp in
            let v4 = ((try? DNSMessage.parse(resp))?.answerIPs ?? []).filter { $0 != "0.0.0.0" }
            if !v4.isEmpty { completion(v4); return }
            guard let self else { completion([]); return }
            let q6 = DNSBuilder.query(name: host, type: DNSType.AAAA)
            self.handle(q6, client: "proxy", udp: false) { resp6 in
                let v6 = ((try? DNSMessage.parse(resp6))?.answerIPs ?? []).filter { $0 != "::" }
                completion(v6)
            }
        }
    }

    func resolveIPsSync(_ host: String, timeout: Double = 5) -> [String] {
        let sem = DispatchSemaphore(value: 0)
        let out = Atomic<[String]>([])
        resolveIPs(host) { ips in out.set(ips); sem.signal() }
        _ = sem.wait(timeout: .now() + timeout)
        return out.get()
    }
}
