import CResolver
import Darwin
import Foundation
#if os(macOS)
import SystemConfiguration
#endif

/// Resolver configuration and blocking system lookups.
public enum SystemResolver {
    public struct Configuration: Sendable {
        public var nameServers: [IPv4] = []
        public var searchDomains: [String] = []
    }

    /// DNS servers and search domains from the dynamic store (replaces parsing
    /// `scutil --dns`). Only IPv4 servers are used for the raw UDP queries.
    public static func configuration() -> Configuration {
        var config = Configuration()
        #if os(macOS)
        config = dynamicStoreConfiguration()
        #endif
        if config.nameServers.isEmpty { config.nameServers = resolverNameServers() }
        return config
    }

    #if os(macOS)
    private static func dynamicStoreConfiguration() -> Configuration {
        var config = Configuration()
        guard let store = SCDynamicStoreCreate(nil, "MultiScan" as CFString, nil, nil) else { return config }
        var keys = ["State:/Network/Global/DNS", "Setup:/Network/Global/DNS"]
        if let services = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/DNS" as CFString) as? [String] {
            keys.append(contentsOf: services)
        }
        var servers = OrderedSet<IPv4>()
        var domains = OrderedSet<String>()
        for key in keys {
            guard let value = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any] else { continue }
            for text in value["ServerAddresses"] as? [String] ?? [] {
                if let ip = IPv4(text) { servers.insert(ip) }
            }
            for domain in value["SearchDomains"] as? [String] ?? [] { domains.insert(domain) }
            if let domain = value["DomainName"] as? String { domains.insert(domain) }
        }
        config.nameServers = Array(servers)
        config.searchDomains = Array(domains)
        return config
    }
    #endif

    /// Name servers from the libresolv configuration (iOS has no SystemConfiguration).
    static func resolverNameServers() -> [IPv4] {
        var raw = [UInt32](repeating: 0, count: 8)
        let count = Int(multiscan_ipv4_nameservers(&raw, Int32(raw.count)))
        return OrderedSet(raw.prefix(count).map { IPv4(in_addr(s_addr: $0)) }).elements
    }

    /// Reverse lookup through the system resolver (`InternetAddress.reverse()`).
    public static func reverseLookup(_ ip: IPv4, timeoutMs: Int) async -> String? {
        await Async.blocking(ms: timeoutMs, fallback: nil) {
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_addr = ip.inAddr
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let status = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getnameinfo($0, socklen_t(MemoryLayout<sockaddr_in>.size), &host, socklen_t(host.count), nil, 0, NI_NAMEREQD)
                }
            }
            guard status == 0 else { return nil }
            return String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }
    }

    /// Forward lookup returning IPv4 and IPv6 address strings (`InternetAddress.lookup`).
    public static func lookup(_ name: String, timeoutMs: Int) async -> [String] {
        await Async.blocking(ms: timeoutMs, fallback: []) {
            var hints = addrinfo()
            hints.ai_family = AF_UNSPEC
            hints.ai_socktype = SOCK_STREAM
            var result: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo(name, nil, &hints, &result) == 0, let first = result else { return [] }
            defer { freeaddrinfo(result) }
            var addresses: [String] = []
            for info in sequence(first: first, next: { $0.pointee.ai_next }) {
                guard let addr = info.pointee.ai_addr else { continue }
                switch Int32(addr.pointee.sa_family) {
                case AF_INET:
                    let ip = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { IPv4($0.pointee.sin_addr) }
                    addresses.append(ip.description)
                case AF_INET6:
                    let text = addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { IPAddressText.string(from: $0.pointee.sin6_addr) }
                    addresses.append(text)
                default:
                    break
                }
            }
            return addresses
        }
    }
}
