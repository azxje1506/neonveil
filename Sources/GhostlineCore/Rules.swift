import Foundation

public enum RuleAction: Hashable, Sendable {
    case block
    case allow
    case fakeIP([String])
    case fragment
    case proxy
    case direct
}

public enum RuleMatcher: Sendable {
    case domain(String)     // domain and all subdomains
    case full(String)       // exact name only
    case keyword(String)
    case regex(String)
    case cidr(CIDR)
}

public struct Rule: Sendable {
    public var matcher: RuleMatcher
    public var action: RuleAction

    public init(_ matcher: RuleMatcher, _ action: RuleAction) {
        self.matcher = matcher
        self.action = action
    }
}

public struct DomainDecision: Sendable {
    public var blocked = false
    public var allowed = false
    public var fakeIPs: [String]? = nil
    public var fragment = false
    public var proxy = false
    public var direct = false
    public var matchedBy: String? = nil

    public init() {}

    /// Final DNS-level verdict (allow beats block).
    public var shouldBlock: Bool { blocked && !allowed }
}

/// Compiled rule set with fast suffix lookup.
public final class RuleSet: @unchecked Sendable {
    private var suffix: [String: [RuleAction]] = [:]
    private var full: [String: [RuleAction]] = [:]
    private var keywords: [(String, RuleAction)] = []
    private var regexes: [(NSRegularExpression, RuleAction, String)] = []
    private var cidrs: [(CIDR, RuleAction)] = []
    public private(set) var count = 0

    public init() {}

    public init(rules: [Rule]) {
        add(rules)
    }

    public func add(_ rules: [Rule]) {
        for r in rules { add(r) }
    }

    public func add(_ r: Rule) {
        count += 1
        switch r.matcher {
        case .domain(let d): suffix[d, default: []].append(r.action)
        case .full(let d): full[d, default: []].append(r.action)
        case .keyword(let k): keywords.append((k, r.action))
        case .regex(let pattern):
            if let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) {
                regexes.append((re, r.action, pattern))
            } else {
                count -= 1
            }
        case .cidr(let c): cidrs.append((c, r.action))
        }
    }

    private func apply(_ actions: [RuleAction], to d: inout DomainDecision, label: String) {
        for a in actions {
            switch a {
            case .block: d.blocked = true
            case .allow: d.allowed = true
            case .fakeIP(let ips): if d.fakeIPs == nil { d.fakeIPs = ips }
            case .fragment: d.fragment = true
            case .proxy: d.proxy = true
            case .direct: d.direct = true
            }
            if d.matchedBy == nil { d.matchedBy = label }
        }
    }

    public func decide(_ rawName: String) -> DomainDecision {
        var d = DomainDecision()
        let name = rawName.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if name.isEmpty { return d }
        if let a = full[name] { apply(a, to: &d, label: "full:\(name)") }
        // walk suffixes: a.b.c -> a.b.c, b.c, c
        var labels = name.split(separator: ".")
        while !labels.isEmpty {
            let key = labels.joined(separator: ".")
            if let a = suffix[key] { apply(a, to: &d, label: key) }
            labels.removeFirst()
        }
        for (k, a) in keywords where name.contains(k) { apply([a], to: &d, label: "keyword:\(k)") }
        if !regexes.isEmpty {
            let range = NSRange(name.startIndex..., in: name)
            for (re, a, p) in regexes where re.firstMatch(in: name, options: [], range: range) != nil {
                apply([a], to: &d, label: "regexp:\(p)")
            }
        }
        return d
    }

    /// Returns the CIDR action for an answer IP (block/allow) if any.
    public func ipAction(_ ip: String) -> RuleAction? {
        guard !cidrs.isEmpty, let bytes = IPAddr.parse(ip) else { return nil }
        var result: RuleAction? = nil
        for (c, a) in cidrs where c.contains(bytes: bytes) {
            if a == .allow { return .allow }
            result = a
        }
        return result
    }
}

// MARK: - Parsing

public enum ListParser {
    static let commentPrefixes = ["#", "!", "//", ";", "["]

    public static func cleanDomain(_ s: String) -> String? {
        var d = s.trimmingCharacters(in: .whitespaces).lowercased()
        d = d.trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
        if d.hasPrefix("*.") { d.removeFirst(2) }
        if d.hasPrefix("+.") { d.removeFirst(2) }
        while d.hasPrefix(".") { d.removeFirst() }
        while d.hasSuffix(".") || d.hasSuffix("^") { d.removeLast() }
        guard !d.isEmpty, d.count <= 253 else { return nil }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789-._")
        guard d.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return nil }
        guard d.contains(".") || d == "localhost" || d.count > 1 else { return nil }
        return d
    }

    static let sinkIPs: Set<String> = ["0.0.0.0", "127.0.0.1", "::", "::1", "0", "", "#", "::0"]
    static let hostsIgnore: Set<String> = ["localhost", "localhost.localdomain", "local", "broadcasthost",
                                           "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
                                           "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0"]

    /// Parses a whole list (any supported format).
    public static func parse(_ text: String, format: ListFormat = .auto, isAllowList: Bool = false) -> [Rule] {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if (format == .auto && trimmed.hasPrefix("{")), let data = trimmed.data(using: .utf8) {
            if let rules = parseSingBox(data, isAllowList: isAllowList) { return rules }
        }
        var out: [Rule] = []
        out.reserveCapacity(1024)
        text.enumerateLines { line, _ in
            out.append(contentsOf: parseLine(line, isAllowList: isAllowList))
        }
        return out
    }

    /// Parses Ghostline rule syntax as well as hosts / AdBlock / dnsmasq / Unbound / RPZ / Clash / v2ray lines.
    public static func parseLine(_ rawLine: String, isAllowList: Bool = false) -> [Rule] {
        var line = rawLine.trimmingCharacters(in: .whitespaces)
        if line.isEmpty { return [] }
        if line.hasPrefix("#") || line.hasPrefix("!") || line.hasPrefix("//") || line.hasPrefix(";") { return [] }
        if line.hasPrefix("[") && line.hasSuffix("]") { return [] }  // adblock header
        // inline comments (hosts style)
        if let hash = line.range(of: " #") { line = String(line[..<hash.lowerBound]).trimmingCharacters(in: .whitespaces) }
        let defaultAction: RuleAction = isAllowList ? .allow : .block

        // YAML list item (Clash payload)
        if line.hasPrefix("- ") { line = String(line.dropFirst(2)).trimmingCharacters(in: .whitespaces) }
        line = line.trimmingCharacters(in: CharacterSet(charactersIn: "'\""))
        if line == "payload:" { return [] }

        // AdBlock / AdGuard
        if line.contains("##") || line.contains("#@#") || line.contains("#$#") || line.contains("#?#") { return [] }
        if line.hasPrefix("@@||") || line.hasPrefix("||") {
            let allow = line.hasPrefix("@@")
            var body = String(line.dropFirst(allow ? 4 : 2))
            if let dollar = body.firstIndex(of: "$") {
                let opts = body[body.index(after: dollar)...]
                // DNS-irrelevant modifiers we can still honour
                if opts.contains("badfilter") { return [] }
                body = String(body[..<dollar])
            }
            if body.contains("/") || body.contains("*") { return [] }
            guard let d = cleanDomain(body) else { return [] }
            return [Rule(.domain(d), allow ? .allow : defaultAction)]
        }
        if line.hasPrefix("|") || line.hasPrefix("@@") { return [] }

        // dnsmasq
        if line.hasPrefix("address=/") || line.hasPrefix("local=/") || line.hasPrefix("server=/") {
            let parts = line.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
            guard parts.count >= 3 else { return [] }
            let isLocal = line.hasPrefix("local=")
            let isServer = line.hasPrefix("server=")
            let target = parts.count > 2 ? parts[parts.count - 1] : ""
            var rules: [Rule] = []
            for dom in parts[1..<(parts.count - 1)] {
                guard let d = cleanDomain(dom) else { continue }
                if isServer {
                    continue  // forwarding hints are not supported
                } else if isLocal || sinkIPs.contains(target) {
                    rules.append(Rule(.domain(d), defaultAction))
                } else if IPAddr.isIP(target) {
                    rules.append(Rule(.domain(d), .fakeIP([target])))
                }
            }
            return rules
        }

        // Unbound
        if line.hasPrefix("local-zone:") {
            let parts = line.dropFirst("local-zone:".count).split(separator: " ").map { String($0) }
            guard let first = parts.first, let d = cleanDomain(first) else { return [] }
            let kind = parts.count > 1 ? parts[1].lowercased() : "static"
            if kind.contains("transparent") || kind.contains("typetransparent") || kind == "nodefault" {
                return [Rule(.domain(d), .allow)]
            }
            return [Rule(.domain(d), defaultAction)]
        }
        if line.hasPrefix("local-data:") {
            let body = line.dropFirst("local-data:".count).trimmingCharacters(in: CharacterSet(charactersIn: " \"'"))
            let parts = body.split(separator: " ").map(String.init)
            if parts.count >= 3, let d = cleanDomain(parts[0]) {
                let ip = parts[parts.count - 1]
                if IPAddr.isIP(ip) { return [Rule(.full(d), sinkIPs.contains(ip) ? defaultAction : .fakeIP([ip]))] }
            }
            return []
        }

        // Clash / sing-box classic rules
        let upper = line.uppercased()
        for (prefix, kind) in [("DOMAIN-SUFFIX,", 0), ("DOMAIN,", 1), ("DOMAIN-KEYWORD,", 2),
                               ("IP-CIDR,", 3), ("IP-CIDR6,", 3), ("DOMAIN-REGEX,", 4)] where upper.hasPrefix(prefix) {
            let fields = line.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            guard fields.count >= 2 else { return [] }
            var action = defaultAction
            if fields.count >= 3 {
                let policy = fields[2].uppercased()
                if policy == "DIRECT" { action = .allow }
                else if policy == "REJECT" || policy == "REJECT-DROP" { action = .block }
                else if !isAllowList { action = .proxy }
            }
            let v = fields[1]
            switch kind {
            case 0: if let d = cleanDomain(v) { return [Rule(.domain(d), action)] }
            case 1: if let d = cleanDomain(v) { return [Rule(.full(d), action)] }
            case 2: return [Rule(.keyword(v.lowercased()), action)]
            case 3: if let c = CIDR(v) { return [Rule(.cidr(c), action)] }
            default: return [Rule(.regex(v), action)]
            }
            return []
        }

        // RPZ:  name CNAME .   /  name CNAME rpz-passthru.
        let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        if tokens.count >= 3, tokens[tokens.count - 2].uppercased() == "CNAME" {
            guard let d = cleanDomain(tokens[0]) else { return [] }
            let target = tokens[tokens.count - 1].lowercased()
            if target.hasPrefix("rpz-passthru") { return [Rule(.domain(d), .allow)] }
            if target == "." || target == "*." || target.hasPrefix("rpz-drop") { return [Rule(.domain(d), defaultAction)] }
            return []
        }
        if line.hasPrefix("$") || line.hasPrefix("@") { return [] }  // zone file directives

        // hosts:  IP name [name…]
        if tokens.count >= 2, IPAddr.isIP(tokens[0]) {
            let ip = tokens[0]
            var rules: [Rule] = []
            for name in tokens[1...] {
                if name.hasPrefix("#") { break }
                if hostsIgnore.contains(name.lowercased()) { continue }
                guard let d = cleanDomain(name) else { continue }
                if sinkIPs.contains(ip) {
                    rules.append(Rule(.full(d), defaultAction))
                } else {
                    rules.append(Rule(.full(d), .fakeIP([ip])))
                }
            }
            return rules
        }

        // Ghostline syntax: <pattern> [action…]
        var action: RuleAction? = nil
        var extra: [RuleAction] = []
        var pattern: String? = nil
        for tok in tokens {
            let lower = tok.lowercased()
            switch lower {
            case "block", "deny", "reject": action = .block
            case "allow", "whitelist": action = .allow
            case "fragment", "dpi", "desync": extra.append(.fragment)
            case "proxy": extra.append(.proxy)
            case "direct": extra.append(.direct)
            default:
                if lower.hasPrefix("ip=") {
                    let ips = tok.dropFirst(3).split(separator: ",").map(String.init).filter { IPAddr.isIP($0) }
                    if !ips.isEmpty { action = .fakeIP(ips) }
                } else if pattern == nil {
                    pattern = tok
                }
            }
        }
        guard var p = pattern else { return [] }
        // shorthand: domain=1.2.3.4
        if !p.hasPrefix("regexp:"), let eq = p.firstIndex(of: "=") {
            let ip = String(p[p.index(after: eq)...])
            if IPAddr.isIP(ip) { action = .fakeIP([ip]) }
            p = String(p[..<eq])
        }
        let actions: [RuleAction]
        if let a = action { actions = [a] + extra }
        else if extra.isEmpty { actions = [defaultAction] }
        else { actions = extra }

        func make(_ m: RuleMatcher) -> [Rule] { actions.map { Rule(m, $0) } }

        let lp = p.lowercased()
        if lp.hasPrefix("keyword:") { return make(.keyword(String(lp.dropFirst(8)))) }
        if lp.hasPrefix("regexp:") || lp.hasPrefix("regex:") {
            return make(.regex(String(p.drop(while: { $0 != ":" }).dropFirst())))
        }
        if lp.hasPrefix("full:") { if let d = cleanDomain(String(lp.dropFirst(5))) { return make(.full(d)) }; return [] }
        if lp.hasPrefix("domain:") { if let d = cleanDomain(String(lp.dropFirst(7))) { return make(.domain(d)) }; return [] }
        if lp.hasPrefix("cidr:") || lp.hasPrefix("ip-cidr:") {
            let v = String(lp.drop(while: { $0 != ":" }).dropFirst())
            if let c = CIDR(v) { return make(.cidr(c)) }
            return []
        }
        if lp.contains("/"), let c = CIDR(lp) { return make(.cidr(c)) }
        if let d = cleanDomain(lp) { return make(.domain(d)) }
        return []
    }

    /// sing-box source rule-set JSON.
    static func parseSingBox(_ data: Data, isAllowList: Bool) -> [Rule]? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let rules = obj["rules"] as? [[String: Any]] else { return nil }
        let action: RuleAction = isAllowList ? .allow : .block
        var out: [Rule] = []
        func strings(_ v: Any?) -> [String] {
            if let s = v as? String { return [s] }
            return (v as? [String]) ?? []
        }
        for r in rules {
            for d in strings(r["domain"]) { if let c = cleanDomain(d) { out.append(Rule(.full(c), action)) } }
            for d in strings(r["domain_suffix"]) { if let c = cleanDomain(d) { out.append(Rule(.domain(c), action)) } }
            for k in strings(r["domain_keyword"]) { out.append(Rule(.keyword(k.lowercased()), action)) }
            for re in strings(r["domain_regex"]) { out.append(Rule(.regex(re), action)) }
            for ip in strings(r["ip_cidr"]) { if let c = CIDR(ip) { out.append(Rule(.cidr(c), action)) } }
        }
        return out
    }
}
