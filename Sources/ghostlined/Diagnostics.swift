import Foundation
import Network
import GhostlineCore

enum Scanner {
    /// Blocking exchange with timing.
    static func exchangeSync(_ u: DNSUpstream, _ q: [UInt8], timeout: Double = 3) -> (resp: [UInt8]?, ms: Double, error: String?) {
        let sem = DispatchSemaphore(value: 0)
        let box = Atomic<Result<[UInt8], Error>?>(nil)
        let t0 = monotonicMs()
        u.exchange(q, timeout: timeout) { r in box.set(r); sem.signal() }
        if sem.wait(timeout: .now() + timeout + 1) == .timedOut { return (nil, 0, "timeout") }
        let ms = monotonicMs() - t0
        switch box.get() {
        case .success(let r)?: return (r, ms, nil)
        case .failure(let e)?: return (nil, ms, "\(e)")
        case nil: return (nil, ms, "timeout")
        }
    }

    static func scanOne(_ s: UpstreamServer, env: UpstreamEnvironment, deep: Bool) -> ScanResult {
        var res = ScanResult(serverID: s.id, name: s.name, proto: s.proto)
        let u = UpstreamFactory.make(s, env: env)
        defer { u.shutdown() }
        var times: [Double] = []
        var lastErr: String? = nil
        let probes = ["www.google.com", "www.cloudflare.com", "example.com"]
        for name in probes {
            let r = exchangeSync(u, DNSBuilder.query(name: name, type: DNSType.A))
            if let resp = r.resp, let m = try? DNSMessage.parse(resp), m.rcode == DNSRcode.noError {
                times.append(r.ms)
                if m.answerIPs.contains(where: { IPAddr.isBogon($0) }) { res.poisoned = true }
            } else {
                lastErr = r.error ?? "bad answer"
            }
        }
        res.loss = Double(probes.count - times.count) / Double(probes.count)
        if !times.isEmpty {
            // first query includes connection setup; prefer the rest when available
            let warm = times.count > 1 ? Array(times.dropFirst()) : times
            res.latencyMs = warm.sorted()[warm.count / 2]
        } else {
            res.error = lastErr
            return res
        }
        // NXDOMAIN hijacking check
        let random = "gl-\(randomHex(20)).com"
        if let resp = exchangeSync(u, DNSBuilder.query(name: random, type: DNSType.A)).resp,
           let m = try? DNSMessage.parse(resp), m.rcode == DNSRcode.noError, !m.answerIPs.isEmpty {
            res.poisoned = true
            res.error = "NXDOMAIN hijacking"
        }
        if deep {
            if let resp = exchangeSync(u, DNSBuilder.query(name: "dnssec-failed.org", type: DNSType.A, dnssecOK: true)).resp,
               let m = try? DNSMessage.parse(resp) {
                res.dnssec = m.rcode == DNSRcode.servFail
            }
            if let resp = exchangeSync(u, DNSBuilder.query(name: "pagead2.googlesyndication.com", type: DNSType.A)).resp,
               let m = try? DNSMessage.parse(resp) {
                let ips = m.answerIPs
                res.adFiltering = m.rcode == DNSRcode.nxDomain || m.rcode == DNSRcode.refused
                    || ips.isEmpty || ips.allSatisfy { IPAddr.isBogon($0) }
            }
        }
        return res
    }

    static func scan(_ servers: [UpstreamServer], env: UpstreamEnvironment, deep: Bool = false) -> [ScanResult] {
        let list = servers.filter { $0.enabled }
        let results = Atomic<[ScanResult]>([])
        DispatchQueue.concurrentPerform(iterations: list.count) { i in
            let r = scanOne(list[i], env: env, deep: deep)
            results.mutate { $0.append(r) }
        }
        return results.get().sorted {
            switch ($0.healthy, $1.healthy) {
            case (true, false): return true
            case (false, true): return false
            default: return ($0.latencyMs ?? 1e9) < ($1.latencyMs ?? 1e9)
            }
        }
    }
}

enum Diagnostics {
    /// DNS servers the network hands out (ISP / router) — the ones most likely to be poisoned.
    static func networkDNSServers(snapshot: [ServiceSnapshot]) -> [String] {
        var out: [String] = []
        for s in snapshot { out += s.dns.filter { !SystemConfig.ourDNS.contains($0) } }
        if out.isEmpty {
            for iface in ["en0", "en1", "en2", "en3", "en4", "en5"] {
                let r = Shell.run("/usr/sbin/ipconfig", ["getoption", iface, "domain_name_server"], timeout: 3)
                let ip = r.out.trimmingCharacters(in: .whitespacesAndNewlines)
                if r.status == 0, IPAddr.isIP(ip) { out.append(ip); break }
            }
        }
        var seen = Set<String>()
        return out.filter { seen.insert($0).inserted }
    }

    static func lookup(domain: String, typeName: String, settings: Settings, resolver: Resolver,
                       snapshot: [ServiceSnapshot], env: UpstreamEnvironment) -> LookupReport {
        let name = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let type = DNSType.from(typeName) ?? DNSType.A
        let tname = DNSType.name(type)
        let q = DNSBuilder.query(name: name, type: type)

        struct Job { var label: String; var encrypted: Bool; var run: () -> LookupRow }
        var jobs: [Job] = []

        for ip in networkDNSServers(snapshot: snapshot).prefix(2) {
            jobs.append(Job(label: "Network DNS \(ip)", encrypted: false) {
                let t0 = monotonicMs()
                do {
                    let r = try Sock.udpExchange(q, server: ip, timeout: 3)
                    return Diagnostics.row("Network DNS \(ip) (plain)", r, monotonicMs() - t0)
                } catch {
                    return LookupRow(source: "Network DNS \(ip) (plain)", answers: [], latencyMs: nil, error: "\(error)")
                }
            })
        }
        for ip in settings.bootstrapDNS.prefix(2) {
            jobs.append(Job(label: "Plain \(ip)", encrypted: false) {
                let t0 = monotonicMs()
                do {
                    let r = try Sock.udpExchange(q, server: ip, timeout: 3)
                    return Diagnostics.row("Plain UDP \(ip)", r, monotonicMs() - t0)
                } catch {
                    return LookupRow(source: "Plain UDP \(ip)", answers: [], latencyMs: nil, error: "\(error)")
                }
            })
        }
        for s in settings.servers.filter({ $0.enabled && $0.proto != .udp }).prefix(6) {
            jobs.append(Job(label: s.name, encrypted: true) {
                let u = UpstreamFactory.make(s, env: env)
                defer { u.shutdown() }
                let r = Scanner.exchangeSync(u, q, timeout: 4)
                let label = "\(s.name) (\(s.proto.label))"
                if let resp = r.resp { return Diagnostics.row(label, resp, r.ms) }
                return LookupRow(source: label, answers: [], latencyMs: nil, error: r.error)
            })
        }
        jobs.append(Job(label: "NeonVeil", encrypted: true) {
            let sem = DispatchSemaphore(value: 0)
            let box = Atomic<[UInt8]>([])
            let t0 = monotonicMs()
            resolver.handle(q, client: "lookup", udp: false) { r in box.set(r); sem.signal() }
            if sem.wait(timeout: .now() + 6) == .timedOut {
                return LookupRow(source: "NeonVeil (rules + cache)", answers: [], latencyMs: nil, error: "timeout")
            }
            return Diagnostics.row("NeonVeil (rules + cache)", box.get(), monotonicMs() - t0)
        })

        let rows = Atomic<[Int: (LookupRow, Bool)]>([:])
        DispatchQueue.concurrentPerform(iterations: jobs.count) { i in
            let r = jobs[i].run()
            rows.mutate { $0[i] = (r, jobs[i].encrypted) }
        }
        var ordered = (0..<jobs.count).compactMap { rows.get()[$0] }
        let encryptedIPs = Set(ordered.filter { $0.1 }.flatMap { $0.0.answers.filter { IPAddr.isIP($0) } })
        var suspected = false
        var notes: [String] = []
        for i in ordered.indices where !ordered[i].1 {
            let ips = ordered[i].0.answers.filter { IPAddr.isIP($0) }
            if ips.contains(where: { IPAddr.isBogon($0) }) {
                ordered[i].0.suspicious = true
                notes.append("\(ordered[i].0.source): private/bogus address in answer")
            } else if !ips.isEmpty, !encryptedIPs.isEmpty, Set(ips).isDisjoint(with: encryptedIPs) {
                ordered[i].0.suspicious = true
                notes.append("\(ordered[i].0.source): answer shares no address with encrypted resolvers")
            }
            if ordered[i].0.suspicious { suspected = true }
        }
        if suspected {
            notes.append("CDNs can legitimately return different addresses per resolver; treat a mismatch as a hint, a private address as strong evidence.")
        }
        return LookupReport(domain: name, type: tname, rows: ordered.map { $0.0 }, poisoningSuspected: suspected, notes: notes)
    }

    private static func row(_ label: String, _ resp: [UInt8], _ ms: Double) -> LookupRow {
        guard let m = try? DNSMessage.parse(resp) else {
            return LookupRow(source: label, answers: [], latencyMs: ms, error: "unparseable")
        }
        var answers = m.answers.map { $0.displayValue }
        if m.rcode != DNSRcode.noError { answers.insert(DNSRcode.name(m.rcode), at: 0) }
        if m.authenticData { answers.append("(AD: DNSSEC validated)") }
        return LookupRow(source: label, answers: answers, latencyMs: ms, error: nil)
    }

    // MARK: Cloudflare clean IP finder

    static let cloudflareRanges = ["104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.158.0.0/15",
                                   "188.114.96.0/20", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20",
                                   "198.41.128.0/17", "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
                                   "103.31.4.0/22", "131.0.72.0/22"]

    static func randomIP(in cidr: CIDR) -> String {
        var b = cidr.network
        let hostBits = 32 - cidr.prefix
        let r = UInt32.random(in: 0..<(hostBits >= 32 ? UInt32.max : (UInt32(1) << UInt32(hostBits))))
        var v = UInt32(b[0]) << 24 | UInt32(b[1]) << 16 | UInt32(b[2]) << 8 | UInt32(b[3])
        let mask: UInt32 = hostBits >= 32 ? 0 : ~((UInt32(1) << UInt32(hostBits)) - 1)
        v = (v & mask) | r
        if v & 0xFF == 0 { v |= 1 }
        b = [UInt8(v >> 24 & 0xFF), UInt8(v >> 16 & 0xFF), UInt8(v >> 8 & 0xFF), UInt8(v & 0xFF)]
        return b.map(String.init).joined(separator: ".")
    }

    /// TLS handshake against random Cloudflare edge IPs; returns the fastest that work.
    static func findCleanIPs(count: Int, sni: String = "speed.cloudflare.com") -> [CleanIPResult] {
        let ranges = cloudflareRanges.compactMap { CIDR($0) }
        var ips = Set<String>()
        while ips.count < max(10, min(count, 2000)) {
            ips.insert(randomIP(in: ranges.randomElement()!))
        }
        let list = Array(ips)
        let results = Atomic<[CleanIPResult]>([])
        let limiter = DispatchSemaphore(value: 24)
        let group = DispatchGroup()
        let queue = DispatchQueue(label: "cleanip", attributes: .concurrent)
        for ip in list {
            limiter.wait()
            group.enter()
            let tcp = NWProtocolTCP.Options()
            tcp.connectionTimeout = 2
            let params = NWParameters(tls: tlsOptions(serverName: sni), tcp: tcp)
            params.preferNoProxies = true
            let c = NWConnection(host: NWEndpoint.Host(ip), port: 443, using: params)
            let t0 = monotonicMs()
            let done = Once<Double?> { ms in
                c.stateUpdateHandler = nil
                c.cancel()
                if let ms { results.mutate { $0.append(CleanIPResult(ip: ip, latencyMs: ms)) } }
                limiter.signal()
                group.leave()
            }
            c.stateUpdateHandler = { st in
                switch st {
                case .ready: done(monotonicMs() - t0)
                case .failed, .waiting, .cancelled: done(nil)
                default: break
                }
            }
            queue.asyncAfter(deadline: .now() + 2.5) { done(nil) }
            c.start(queue: queue)
        }
        group.wait()
        return Array(results.get().sorted { $0.latencyMs < $1.latencyMs }.prefix(20))
    }

    // MARK: DPI auto-tune / domain test

    /// Fetches https://domain/ through a temporary desync proxy. Returns latency or nil on failure.
    static func probeHTTPS(_ domain: String, proxyPort: UInt16, timeout: Double = 7) -> (ok: Bool, ms: Double, error: String?) {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout + 2
        cfg.urlCache = nil
        cfg.connectionProxyDictionary = ["HTTPEnable": 0, "HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1",
                                         "HTTPSPort": Int(proxyPort), "SOCKSEnable": 0]
        let session = URLSession(configuration: cfg)
        defer { session.invalidateAndCancel() }
        guard let url = URL(string: "https://\(domain)/") else { return (false, 0, "bad domain") }
        var req = URLRequest(url: url)
        req.httpMethod = "HEAD"
        let sem = DispatchSemaphore(value: 0)
        let box = Atomic<(Bool, String?)>((false, "timeout"))
        let t0 = monotonicMs()
        session.dataTask(with: req) { _, resp, err in
            if let err { box.set((false, err.localizedDescription)) }
            else { box.set((resp is HTTPURLResponse, nil)) }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + timeout + 3)
        let (ok, e) = box.get()
        return (ok, monotonicMs() - t0, e)
    }

    static func withTempProxy<T>(resolver: Resolver, strategy: DesyncStrategy?, _ body: (UInt16) -> T) -> T? {
        let policy = DesyncPolicy()  // disabled: only forced desync applies
        let cfg = ProxyServer.Config(port: 0, bindLAN: false, forceDesync: strategy != nil,
                                     forcedStrategy: strategy, label: "probe")
        let p = ProxyServer(config: cfg, resolver: resolver, policy: policy)
        do { try p.start() } catch { return nil }
        defer { p.stop() }
        return body(p.actualPort)
    }

    static func autotune(domains: [String], resolver: Resolver) -> [AutotuneResult] {
        var out: [AutotuneResult] = []
        let tests = domains.isEmpty ? ["www.youtube.com"] : Array(domains.prefix(5))
        for st in DesyncStrategy.candidates {
            let r: AutotuneResult? = withTempProxy(resolver: resolver, strategy: st) { (port: UInt16) -> AutotuneResult in
                var ok = 0
                var total: Double = 0
                for d in tests {
                    let p = probeHTTPS(d, proxyPort: port)
                    if p.ok { ok += 1; total += p.ms }
                }
                return AutotuneResult(strategy: st, successes: ok, total: tests.count, avgMs: ok > 0 ? total / Double(ok) : 0)
            }
            if let r { out.append(r) }
        }
        return out.sorted {
            if $0.successes != $1.successes { return $0.successes > $1.successes }
            return $0.avgMs < $1.avgMs
        }
    }

    static func testDomain(_ domain: String, strategy: DesyncStrategy, resolver: Resolver) -> String {
        let d = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let ips = resolver.resolveIPsSync(d)
        var lines = ["\(d) → \(ips.isEmpty ? "(no address)" : ips.prefix(3).joined(separator: ", "))"]
        if let direct = withTempProxy(resolver: resolver, strategy: nil, { probeHTTPS(d, proxyPort: $0) }) {
            lines.append("direct: \(direct.ok ? "OK \(Int(direct.ms)) ms" : "FAIL (\(direct.error ?? "?"))")")
        }
        if let des = withTempProxy(resolver: resolver, strategy: strategy, { probeHTTPS(d, proxyPort: $0) }) {
            lines.append("desync [\(strategy.summary)]: \(des.ok ? "OK \(Int(des.ms)) ms" : "FAIL (\(des.error ?? "?"))")")
        }
        return lines.joined(separator: "\n")
    }
}
