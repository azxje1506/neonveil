import XCTest
@testable import GhostlineCore

final class CoreTests: XCTestCase {
    func testQueryRoundTrip() throws {
        let q = DNSBuilder.query(name: "www.Example.com", type: DNSType.A, id: 0x1234)
        let m = try DNSMessage.parse(q)
        XCTAssertEqual(m.id, 0x1234)
        XCTAssertEqual(m.questions.first?.name, "www.example.com")
        XCTAssertEqual(m.questions.first?.type, DNSType.A)
        XCTAssertFalse(m.isResponse)
    }

    func testResponseBuilder() throws {
        let q = DNSBuilder.query(name: "a.test", type: DNSType.A, id: 7, edns: false)
        let r = DNSBuilder.response(to: q, rcode: 0, answers: [(DNSType.A, 60, [1, 2, 3, 4])])
        let m = try DNSMessage.parse(r)
        XCTAssertTrue(m.isResponse)
        XCTAssertEqual(m.answerIPs, ["1.2.3.4"])
        XCTAssertEqual(m.answers.first?.ttl, 60)
        var aged = r
        DNSBuilder.ageTTLs(&aged, offsets: m.answers.map { $0.ttlOffset }, elapsed: 10)
        XCTAssertEqual(try DNSMessage.parse(aged).answers.first?.ttl, 50)
    }

    func testIPv6() {
        XCTAssertEqual(IPAddr.parse6("::1").map(IPAddr.format6), "::1")
        XCTAssertEqual(IPAddr.parse6("2001:db8::8a2e:370:7334").map(IPAddr.format6), "2001:db8::8a2e:370:7334")
        XCTAssertTrue(IPAddr.isBogon("192.168.1.1"))
        XCTAssertFalse(IPAddr.isBogon("1.1.1.1"))
        XCTAssertTrue(CIDR("10.0.0.0/8")!.contains("10.20.30.40"))
        XCTAssertFalse(CIDR("10.0.0.0/8")!.contains("11.0.0.1"))
    }

    func testRules() {
        let text = """
        ads.example.com
        allow ok.ads.example.com
        ||tracker.net^
        @@||good.tracker.net^
        0.0.0.0 bad.org
        1.2.3.4 pinned.org
        address=/dnsmasq.test/0.0.0.0
        DOMAIN-SUFFIX,clash.test,REJECT
        keyword:doubleclick
        example.org ip=9.9.9.9
        youtube.com fragment
        cidr:203.0.113.0/24
        """
        let set = RuleSet(rules: ListParser.parse(text))
        XCTAssertTrue(set.decide("x.ads.example.com").shouldBlock)
        XCTAssertFalse(set.decide("ok.ads.example.com").shouldBlock)
        XCTAssertTrue(set.decide("a.tracker.net").shouldBlock)
        XCTAssertFalse(set.decide("good.tracker.net").shouldBlock)
        XCTAssertTrue(set.decide("bad.org").shouldBlock)
        XCTAssertEqual(set.decide("pinned.org").fakeIPs, ["1.2.3.4"])
        XCTAssertTrue(set.decide("dnsmasq.test").shouldBlock)
        XCTAssertTrue(set.decide("www.clash.test").shouldBlock)
        XCTAssertTrue(set.decide("ad.doubleclick.net").shouldBlock)
        XCTAssertEqual(set.decide("www.example.org").fakeIPs, ["9.9.9.9"])
        XCTAssertTrue(set.decide("www.youtube.com").fragment)
        XCTAssertEqual(set.ipAction("203.0.113.9"), .block)
    }

    func testStampRoundTrip() throws {
        // Google DoH
        let stamp = DNSStamp(kind: .doh, dnssec: true, noLog: false, noFilter: true,
                             address: "8.8.8.8", hostname: "dns.google", path: "/dns-query")
        let s = stamp.encoded()
        let back = try DNSStamp.parse(s)
        XCTAssertEqual(back.hostname, "dns.google")
        XCTAssertEqual(back.path, "/dns-query")
        XCTAssertTrue(back.dnssec)
        XCTAssertEqual(back.toUpstream()?.address, "https://dns.google/dns-query")
    }
}
