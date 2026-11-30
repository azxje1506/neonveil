import Foundation

/// Built-in resolver list. Users can add their own (or paste sdns:// stamps).
public enum BuiltinServers {
    public static let all: [UpstreamServer] = [
        // Cloudflare
        UpstreamServer(name: "Cloudflare", proto: .doh, address: "https://cloudflare-dns.com/dns-query",
                       bootstrapIPs: ["1.1.1.1", "1.0.0.1"]),
        UpstreamServer(name: "Cloudflare (IP)", proto: .doh, address: "https://1.1.1.1/dns-query"),
        UpstreamServer(name: "Cloudflare", proto: .dot, address: "one.one.one.one:853",
                       bootstrapIPs: ["1.1.1.1", "1.0.0.1"]),
        UpstreamServer(name: "Cloudflare Security", proto: .doh, address: "https://security.cloudflare-dns.com/dns-query",
                       bootstrapIPs: ["1.1.1.2", "1.0.0.2"]),
        // Google
        UpstreamServer(name: "Google", proto: .doh, address: "https://dns.google/dns-query",
                       bootstrapIPs: ["8.8.8.8", "8.8.4.4"]),
        UpstreamServer(name: "Google", proto: .dot, address: "dns.google:853",
                       bootstrapIPs: ["8.8.8.8", "8.8.4.4"]),
        // Quad9
        UpstreamServer(name: "Quad9", proto: .doh, address: "https://dns.quad9.net/dns-query",
                       bootstrapIPs: ["9.9.9.9", "149.112.112.112"]),
        UpstreamServer(name: "Quad9", proto: .dot, address: "dns.quad9.net:853",
                       bootstrapIPs: ["9.9.9.9", "149.112.112.112"]),
        // AdGuard (ad filtering)
        UpstreamServer(name: "AdGuard", proto: .doh, address: "https://dns.adguard-dns.com/dns-query",
                       bootstrapIPs: ["94.140.14.14", "94.140.15.15"], filtersAds: true),
        UpstreamServer(name: "AdGuard", proto: .doq, address: "dns.adguard-dns.com:853",
                       bootstrapIPs: ["94.140.14.14", "94.140.15.15"], filtersAds: true),
        UpstreamServer(name: "AdGuard Unfiltered", proto: .doh, address: "https://unfiltered.adguard-dns.com/dns-query",
                       bootstrapIPs: ["94.140.14.140", "94.140.14.141"]),
        // Mullvad
        UpstreamServer(name: "Mullvad", proto: .doh, address: "https://dns.mullvad.net/dns-query",
                       bootstrapIPs: ["194.242.2.2"]),
        UpstreamServer(name: "Mullvad Adblock", proto: .doh, address: "https://adblock.dns.mullvad.net/dns-query",
                       bootstrapIPs: ["194.242.2.3"], filtersAds: true),
        // NextDNS (anycast, no config)
        UpstreamServer(name: "NextDNS", proto: .doh, address: "https://dns.nextdns.io/dns-query"),
        // Control D
        UpstreamServer(name: "Control D", proto: .doh, address: "https://freedns.controld.com/p0",
                       bootstrapIPs: ["76.76.2.0", "76.76.10.0"]),
        // DNS.SB
        UpstreamServer(name: "DNS.SB", proto: .doh, address: "https://doh.dns.sb/dns-query",
                       bootstrapIPs: ["185.222.222.222", "45.11.45.11"]),
        // OpenDNS
        UpstreamServer(name: "OpenDNS", proto: .doh, address: "https://doh.opendns.com/dns-query",
                       bootstrapIPs: ["208.67.222.222", "208.67.220.220"]),
        // Plain fallbacks (disabled by default — not encrypted)
        UpstreamServer(name: "Cloudflare (plain)", proto: .udp, address: "1.1.1.1:53", enabled: false),
        UpstreamServer(name: "Google (plain)", proto: .udp, address: "8.8.8.8:53", enabled: false),
    ]
}
