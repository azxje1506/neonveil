import Foundation
import Network
import GhostlineCore

/// Orchestrator: connect / disconnect, health checks, DPI, recovery.
final class Daemon {
    let q = DispatchQueue(label: "daemon.state")
    let resolver = Resolver()
    let policy = DesyncPolicy()
    private lazy var dns = DNSServer(resolver: resolver)

    private let settingsBox = Atomic(Settings())
    private let statusBox = Atomic(DaemonStatus())
    private var saved = SavedState()
    private let proxyBox = Atomic<ProxyServer?>(nil)
    private var proxy: ProxyServer? {
        get { proxyBox.get() }
        set { proxyBox.set(newValue) }
    }
    private var dohProxy: ProxyServer?
    private var healthTimer: DispatchSourceTimer?
    private var listTimer: DispatchSourceTimer?
    private var pathMonitor: NWPathMonitor?
    private var lastPathChange = Date.distantPast
    private let lastScanBox = Atomic<[ScanResult]>([])
    private var lastScan: [ScanResult] {
        get { lastScanBox.get() }
        set { lastScanBox.set(newValue) }
    }
    private var networkKey = ""

    var settings: Settings { settingsBox.get() }

    // MARK: persistence

    private func loadAll() {
        let fm = FileManager.default
        try? fm.createDirectory(atPath: GhostlinePaths.supportDir, withIntermediateDirectories: true)
        try? fm.createDirectory(atPath: GhostlinePaths.listsDir, withIntermediateDirectories: true)
        if let d = fm.contents(atPath: GhostlinePaths.settingsFile),
           let s = try? JSONCoding.decoder().decode(Settings.self, from: d) {
            settingsBox.set(s)
        }
        if let d = fm.contents(atPath: GhostlinePaths.stateFile),
           let st = try? JSONCoding.decoder().decode(SavedState.self, from: d) {
            saved = st
        }
    }

    private func saveSettings() {
        if let d = try? JSONCoding.encoder(pretty: true).encode(settingsBox.get()) {
            FileManager.default.createFile(atPath: GhostlinePaths.settingsFile, contents: d,
                                           attributes: [.posixPermissions: 0o644])
        }
    }

    private func saveState() {
        saved.date = Date()
        let quic = saved.pfToken != nil
        updateStatus { $0.quicBlocked = quic }
        if let d = try? JSONCoding.encoder(pretty: true).encode(saved) {
            FileManager.default.createFile(atPath: GhostlinePaths.stateFile, contents: d,
                                           attributes: [.posixPermissions: 0o600])
        }
        let script = SystemConfig.restoreScript(saved.services, proxy: true)
        FileManager.default.createFile(atPath: GhostlinePaths.restoreScript, contents: Data(script.utf8),
                                       attributes: [.posixPermissions: 0o700])
    }

    private func updateStatus(_ f: (inout DaemonStatus) -> Void) {
        statusBox.mutate { f(&$0) }
    }

    // MARK: boot

    func boot() {
        q.sync {
            loadAll()
            if saved.dnsChanged || saved.proxyChanged || saved.pfToken != nil {
                Log.warn("previous session did not exit cleanly — restoring saved network settings")
                restoreSystem()
            }
            policy.setDetected(saved.detectedBlocked)
            policy.onDetected = { [weak self] host in
                self?.q.async {
                    guard let self else { return }
                    if !self.saved.detectedBlocked.contains(host) {
                        self.saved.detectedBlocked.append(host)
                        self.saveState()
                    }
                }
            }
            rebuildRules()
            startListTimer()
            startPathMonitor()
        }
        if settings.autoConnect {
            q.async { self.connect() }
        }
    }

    private func env() -> UpstreamEnvironment {
        UpstreamEnvironment(dohProxyPort: dohProxy?.actualPort)
    }

    private func rebuildRules() {
        let s = settingsBox.get()
        let set = RuleSet()
        set.add(ListParser.parse(s.customRules))
        for l in s.lists where l.enabled {
            set.add(ListManager.cachedRules(l))
        }
        resolver.configure(settings: s, rules: set)
        policy.update(dpi: s.dpi, upstreamProxy: s.proxy.upstreamProxy)
        updateStatus { $0.ruleCount = set.count }
    }

    // MARK: connect / disconnect (call on q)

    private func fail(_ msg: String) {
        Log.error(msg)
        updateStatus { $0.state = .error; $0.lastError = msg }
    }

    func connect() {
        let st = statusBox.get().state
        guard st != .connected && st != .connecting else { return }
        updateStatus { $0.state = .connecting; $0.lastError = nil; $0.leak = nil }
        let s = settingsBox.get()
        rebuildRules()

        // internal desync proxy for DoH fragmentation
        startDoHProxyIfNeeded(s)

        Log.info("scanning \(s.servers.filter { $0.enabled }.count) resolvers…")
        let scan = Scanner.scan(s.servers, env: env())
        lastScan = scan
        let healthy = scan.filter { $0.healthy }
        guard !healthy.isEmpty else {
            dohProxy?.stop(); dohProxy = nil
            fail("No healthy encrypted resolver reachable. Check your connection or try DPI options.")
            return
        }
        networkKey = SystemConfig.networkKey()
        let order = chooseOrder(healthy, settings: s)
        resolver.setUpstreams(order, env: env())
        resolver.clearCache()
        resolver.resetStats()

        // local DNS server
        let addrs = s.lanDNS ? ["0.0.0.0", "::1"] : ["127.0.0.1", "::1"]
        do {
            try dns.start(addresses: addrs)
        } catch {
            dohProxy?.stop(); dohProxy = nil
            fail("Cannot start local DNS server on port 53: \(error). Is another DNS app (dnsmasq, Docker, VPN) using it?")
            return
        }
        // self-test before touching system settings
        let probe = DNSBuilder.query(name: "example.com", type: DNSType.A)
        guard (try? Sock.udpExchange(probe, server: "127.0.0.1", timeout: 6)) != nil else {
            dns.stop()
            dohProxy?.stop(); dohProxy = nil
            fail("Local DNS self-test failed; system DNS left unchanged.")
            return
        }

        // proxy
        if s.proxy.enabled {
            startProxy(s)
        }

        // snapshot + apply
        saved.services = SystemConfig.snapshot(previous: saved)
        saved.dnsChanged = true
        saved.proxyChanged = proxy != nil && s.proxy.setAsSystemProxy
        saved.cleanExit = false
        saveState()
        SystemConfig.applyOurDNS()
        if saved.proxyChanged, let p = proxy { SystemConfig.applyProxy(port: p.actualPort) }
        if s.dpi.enabled && s.dpi.blockQUIC {
            saved.pfToken = PacketFilter.blockQUIC()
            saveState()
        }

        updateStatus {
            $0.state = .connected
            $0.connectedSince = Date()
            $0.lanDNS = s.lanDNS
            $0.lanAddresses = SystemConfig.lanAddresses()
            $0.networkKey = networkKey
        }
        Log.info("connected via \(order.first?.name ?? "?") \(order.first?.proto.label ?? "")")
        startHealthTimer()

        if s.leakCheckAfterConnect {
            q.asyncAfter(deadline: .now() + 2) { [weak self] in
                guard let self, self.statusBox.get().state == .connected else { return }
                DispatchQueue.global().async {
                    let r = self.leakCheck()
                    self.updateStatus { $0.leak = r }
                }
            }
        }
    }

    func disconnect() {
        let st = statusBox.get().state
        updateStatus { $0.state = .disconnecting }
        healthTimer?.cancel(); healthTimer = nil
        restoreSystem()
        dns.stop()
        proxy?.stop(); proxy = nil
        dohProxy?.stop(); dohProxy = nil
        saved.cleanExit = true
        saveState()
        updateStatus {
            $0.state = .disconnected
            $0.connectedSince = nil
            $0.proxyRunning = false
            $0.quicBlocked = false
            $0.lanDNS = false
            $0.leak = nil
            if st == .error { $0.lastError = nil }
        }
        Log.info("disconnected, network settings restored")
    }

    /// Puts DNS / proxy / pf back the way they were.
    func restoreSystem() {
        if saved.dnsChanged || saved.proxyChanged {
            SystemConfig.restore(saved.services, dns: saved.dnsChanged, proxy: saved.proxyChanged)
        }
        if saved.pfToken != nil {
            PacketFilter.unblockQUIC(token: saved.pfToken)
            saved.pfToken = nil
        }
        saved.dnsChanged = false
        saved.proxyChanged = false
        saveState()
    }

    private func chooseOrder(_ healthy: [ScanResult], settings s: Settings) -> [UpstreamServer] {
        let byID = Dictionary(s.servers.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        var ids = healthy.map { $0.serverID }   // already sorted by latency
        if s.autoSelect {
            if let remembered = s.bestServerPerNetwork[networkKey], ids.contains(remembered),
               let rLat = healthy.first(where: { $0.serverID == remembered })?.latencyMs,
               let best = healthy.first?.latencyMs, rLat < best * 2 + 30 {
                ids.removeAll { $0 == remembered }
                ids.insert(remembered, at: 0)
            } else if let first = ids.first, !networkKey.isEmpty {
                settingsBox.mutate { $0.bestServerPerNetwork[networkKey] = first }
                saveSettings()
            }
        } else if let pref = s.preferredServerID, ids.contains(pref) {
            ids.removeAll { $0 == pref }
            ids.insert(pref, at: 0)
        }
        return ids.compactMap { byID[$0] }
    }

    private func startDoHProxyIfNeeded(_ s: Settings) {
        if s.dpi.enabled && s.dpi.fragmentDoH {
            if dohProxy == nil {
                let p = ProxyServer(config: .init(port: 0, bindLAN: false, forceDesync: true, forcedStrategy: nil, label: "doh"),
                                    resolver: resolver, policy: policy)
                do { try p.start(); dohProxy = p } catch { Log.warn("DoH fragmentation proxy: \(error)") }
            }
        } else {
            dohProxy?.stop()
            dohProxy = nil
        }
    }

    private func startProxy(_ s: Settings) {
        proxy?.stop()
        let p = ProxyServer(config: .init(port: s.proxy.port, bindLAN: s.proxy.shareOnLAN, forceDesync: false,
                                          forcedStrategy: nil, label: "main"),
                            resolver: resolver, policy: policy)
        do {
            try p.start()
            proxy = p
            updateStatus { $0.proxyRunning = true; $0.proxyPort = p.actualPort }
        } catch {
            proxy = nil
            Log.error("proxy: \(error)")
            updateStatus { $0.proxyRunning = false; $0.lastError = "Proxy: \(error)" }
        }
    }

    // MARK: health

    private func startHealthTimer() {
        healthTimer?.cancel()
        let t = DispatchSource.makeTimerSource(queue: q)
        t.schedule(deadline: .now() + 30, repeating: 30)
        t.setEventHandler { [weak self] in self?.healthTick() }
        t.resume()
        healthTimer = t
    }

    private func healthTick() {
        guard statusBox.get().state == .connected else { return }
        // keep system DNS pointed at us (DHCP renewals, new interfaces)
        var changed = false
        let known = Set(saved.services.map { $0.name })
        for svc in SystemConfig.services() {
            if !known.contains(svc) {
                let snap = SystemConfig.snapshot(previous: nil).first { $0.name == svc }
                if let snap { saved.services.append(snap); changed = true }
            }
        }
        if changed { saveState() }
        if SystemConfig.services().contains(where: { SystemConfig.dns(of: $0) != SystemConfig.ourDNS }) {
            Log.info("system DNS drifted — re-applying")
            SystemConfig.applyOurDNS()
        }
        // upstream health / network change
        let key = SystemConfig.networkKey()
        let active = resolver.activeServer
        let failing = active.map { resolver.consecutiveFailures(of: $0.id) >= 3 } ?? true
        if key != networkKey || failing {
            Log.info(failing ? "active resolver failing — rescanning" : "network changed — rescanning")
            networkKey = key
            rescan()
        }
        updateStatus { $0.networkKey = key }
    }

    private func rescan() {
        let s = settingsBox.get()
        let scan = Scanner.scan(s.servers, env: env())
        lastScan = scan
        let healthy = scan.filter { $0.healthy }
        guard !healthy.isEmpty else { Log.warn("rescan: no healthy resolver, keeping current list"); return }
        resolver.setUpstreams(chooseOrder(healthy, settings: s), env: env())
        resolver.clearCache()
    }

    private func startPathMonitor() {
        let m = NWPathMonitor()
        m.pathUpdateHandler = { [weak self] _ in
            guard let self else { return }
            self.q.asyncAfter(deadline: .now() + 3) {
                guard self.statusBox.get().state == .connected,
                      Date().timeIntervalSince(self.lastPathChange) > 10 else { return }
                self.lastPathChange = Date()
                self.healthTick()
            }
        }
        m.start(queue: DispatchQueue.global(qos: .utility))
        pathMonitor = m
    }

    // MARK: lists

    private func startListTimer() {
        let t = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        t.schedule(deadline: .now() + 20, repeating: 3600)
        t.setEventHandler { [weak self] in self?.refreshLists(force: false) }
        t.resume()
        listTimer = t
    }

    /// Blocking; do not call on q.
    func refreshLists(force: Bool) {
        let s = settingsBox.get()
        guard s.lists.contains(where: { $0.enabled && (force || ListManager.needsRefresh($0, hours: s.listRefreshHours)) }) else { return }
        let updated = ListManager.refresh(s.lists, force: force, hours: s.listRefreshHours)
        q.sync {
            settingsBox.mutate { cur in
                for u in updated {
                    if let i = cur.lists.firstIndex(where: { $0.id == u.id }) {
                        cur.lists[i].lastUpdated = u.lastUpdated
                        cur.lists[i].ruleCount = u.ruleCount
                        cur.lists[i].lastError = u.lastError
                    }
                }
            }
            saveSettings()
            rebuildRules()
            resolver.clearCache()
        }
    }

    // MARK: settings

    func applySettings(_ incoming: Settings) {
        let old = settingsBox.get()
        var new = incoming
        // never accept an empty server list
        if new.servers.isEmpty { new.servers = BuiltinServers.all }
        // the app may send stale metadata: keep what the daemon knows
        for i in new.lists.indices {
            if let o = old.lists.first(where: { $0.id == new.lists[i].id }), o.url == new.lists[i].url,
               (new.lists[i].lastUpdated ?? .distantPast) < (o.lastUpdated ?? .distantPast) {
                new.lists[i].lastUpdated = o.lastUpdated
                new.lists[i].ruleCount = o.ruleCount
                new.lists[i].lastError = o.lastError
            }
        }
        new.bestServerPerNetwork = old.bestServerPerNetwork.merging(new.bestServerPerNetwork) { cur, _ in cur }
        settingsBox.set(new)
        saveSettings()
        rebuildRules()
        resolver.clearCache()
        ListManager.deleteOrphans(keeping: new.lists)
        if new.lists.map({ "\($0.id)\($0.url)\($0.enabled)" }) != old.lists.map({ "\($0.id)\($0.url)\($0.enabled)" }) {
            DispatchQueue.global(qos: .utility).async { [weak self] in self?.refreshLists(force: false) }
        }

        guard statusBox.get().state == .connected else { return }

        if new.dpi.fragmentDoH != old.dpi.fragmentDoH || new.dpi.enabled != old.dpi.enabled {
            startDoHProxyIfNeeded(new)
        }
        if new.servers != old.servers || new.autoSelect != old.autoSelect || new.preferredServerID != old.preferredServerID
            || new.dpi.fragmentDoH != old.dpi.fragmentDoH || new.dpi.enabled != old.dpi.enabled {
            rescan()
        }
        if new.lanDNS != old.lanDNS {
            let addrs = new.lanDNS ? ["0.0.0.0", "::1"] : ["127.0.0.1", "::1"]
            do { try dns.start(addresses: addrs) } catch { fail("DNS server restart failed: \(error)") }
            updateStatus { $0.lanDNS = new.lanDNS; $0.lanAddresses = SystemConfig.lanAddresses() }
        }
        if new.proxy != old.proxy {
            if saved.proxyChanged {
                SystemConfig.restore(saved.services, dns: false, proxy: true)
                saved.proxyChanged = false
            }
            proxy?.stop(); proxy = nil
            updateStatus { $0.proxyRunning = false }
            if new.proxy.enabled {
                startProxy(new)
                if new.proxy.setAsSystemProxy, let p = proxy {
                    SystemConfig.applyProxy(port: p.actualPort)
                    saved.proxyChanged = true
                }
            }
            saveState()
        }
        let wantQUIC = new.dpi.enabled && new.dpi.blockQUIC
        if wantQUIC && saved.pfToken == nil {
            saved.pfToken = PacketFilter.blockQUIC(); saveState()
        } else if !wantQUIC && saved.pfToken != nil {
            PacketFilter.unblockQUIC(token: saved.pfToken); saved.pfToken = nil; saveState()
        }
    }

    // MARK: diagnostics

    /// Makes sure the resolver has upstreams even while disconnected (for lookups / tuning).
    func ensureUpstreams() {
        q.sync {
            guard resolver.activeServer == nil else { return }
            let s = settingsBox.get()
            let scan = Scanner.scan(s.servers, env: env())
            lastScan = scan
            let healthy = scan.filter { $0.healthy }
            if !healthy.isEmpty { resolver.setUpstreams(chooseOrder(healthy, settings: s), env: env()) }
        }
    }

    func leakCheck() -> LeakCheckResult {
        let points = SystemConfig.systemPointsToUs()
        let name = resolver.newLeakProbeName()
        let sem = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            var hints = addrinfo()
            hints.ai_family = AF_UNSPEC
            hints.ai_socktype = SOCK_STREAM
            var res: UnsafeMutablePointer<addrinfo>?
            if getaddrinfo(name, "443", &hints, &res) == 0, let res { freeaddrinfo(res) }
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 6)
        let reached = resolver.sawLeakProbe(name)
        var details: [String] = []
        details.append(points ? "System resolver → 127.0.0.1 (NeonVeil)" : "System resolver does NOT point to NeonVeil (VPN or MDM profile may override)")
        details.append(reached ? "Test query reached NeonVeil" : "Test query did not reach NeonVeil")
        return LeakCheckResult(passed: points && reached, systemResolverPointsToUs: points, queryReachedUs: reached,
                               details: details.joined(separator: "\n"))
    }

    func scan(deep: Bool) -> [ScanResult] {
        let r = Scanner.scan(settingsBox.get().servers, env: env(), deep: deep)
        q.async { self.lastScan = r }
        return r
    }

    func lookup(_ domain: String, _ type: String) -> LookupReport {
        ensureUpstreams()
        return Diagnostics.lookup(domain: domain, typeName: type, settings: settingsBox.get(), resolver: resolver,
                                  snapshot: q.sync { saved.services }, env: env())
    }

    func clearDetected() {
        policy.clearDetected()
        q.sync { saved.detectedBlocked = []; saveState() }
    }

    func proxyConnections() -> [ProxyConnectionInfo] {
        q.sync { proxy }?.connectionInfos() ?? []
    }

    func status() -> DaemonStatus {
        var s = statusBox.get()
        let st = resolver.stats()
        s.queriesTotal = st.total
        s.queriesBlocked = st.blocked
        s.cacheHits = st.cacheHits
        s.avgLatencyMs = st.avg
        if s.state == .connected, let a = resolver.activeServer {
            s.activeServerID = a.id
            s.activeServerName = "\(a.name) · \(a.proto.label)"
        } else {
            s.activeServerID = nil
            s.activeServerName = nil
        }
        s.healthyServers = lastScan.filter { $0.healthy }.count
        let set = settingsBox.get()
        s.dpiActive = s.state == .connected && set.dpi.enabled
        s.dpiStrategy = set.dpi.strategy.summary
        s.detectedBlocked = policy.detectedList()
        s.proxyConnections = proxy?.connectionCount ?? 0
        s.latencyHistory = s.state == .connected ? resolver.latencyHistory() : nil
        return s
    }

    /// `ghostlined --restore`: put saved settings back and exit (used by the uninstaller).
    func restoreOnly() {
        q.sync {
            loadAll()
            restoreSystem()
            saved.cleanExit = true
            saveState()
        }
    }

    /// SIGTERM / shutdown: always leave the network as we found it.
    func shutdown() {
        q.sync {
            if statusBox.get().state == .connected || saved.dnsChanged || saved.proxyChanged {
                disconnect()
            }
        }
    }
}
