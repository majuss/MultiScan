import Foundation

/// Signal that contributed information about a host. Raw values match the labels
/// the Flutter app showed in its "Sources" column.
public enum HostSource: String, Sendable, Hashable, Codable, CaseIterable {
    case icmp = "ICMP"
    case icmpv6 = "ICMPv6"
    case tcp = "TCP"
    case arp = "ARP"
    case ndp = "NDP"
    case dns = "DNS"
    case dnsSuffix = "DNS-Suffix"
    case dnsSrv = "DNS-SRV"
    case mdns = "mDNS"
    case mdnsReverse = "mDNS-Rev"
    case nbns = "NBNS"
    case nbnsBroadcast = "NBNS-BCAST"
    case ssdp = "SSDP"
    case wsd = "WSD"
    case llmnr = "LLMNR"
    case http = "HTTP"
    case httpHint = "HTTP-HINT"
    case tls = "TLS"
    case ssh = "SSH"
    case telnet = "Telnet"
    case snmp = "SNMP"
    /// Host table of the router (TR-064 `Hosts` service, e.g. FRITZ!Box).
    case router = "TR-064"
    case offline = "OFFLINE"
}

public struct DiscoveredHost: Sendable, Hashable, Identifiable, Codable {
    /// Primary key. The IPv4 address, or the IPv6 address for IPv6-only neighbors
    /// (the Flutter app stored those in its `ipv4` field as a placeholder).
    public let address: String
    public var ipv6: String?
    public var hostname: String?
    public var otherNames: OrderedSet<String>
    public var macAddress: String?
    public var vendor: String?
    public var sources: OrderedSet<HostSource>
    /// Round-trip time in milliseconds.
    public var latencyMs: Double?

    public var id: String { address }

    public init(
        address: String,
        ipv6: String? = nil,
        hostname: String? = nil,
        otherNames: OrderedSet<String> = [],
        macAddress: String? = nil,
        vendor: String? = nil,
        sources: OrderedSet<HostSource> = [],
        latencyMs: Double? = nil
    ) {
        self.address = address
        self.ipv6 = ipv6
        self.hostname = hostname
        self.otherNames = otherNames
        self.macAddress = macAddress
        self.vendor = vendor
        self.sources = sources
        self.latencyMs = latencyMs
    }

    /// True for hosts only known through IPv6 neighbor discovery.
    public var isIPv6Only: Bool { address.contains(":") }

    /// IPv4 address, or nil for IPv6-only neighbors.
    public var ipv4: String? { isIPv6Only ? nil : address }

    /// IPv6 to display, falling back to the primary key for IPv6-only hosts.
    public var displayIPv6: String? {
        if let v6 = ipv6, !v6.isEmpty, v6 != "::1" { return v6 }
        if isIPv6Only, address != "::1" { return address }
        return nil
    }

    /// Numeric IPv4 value for sorting; IPv6-only hosts sort last.
    public var ipv4SortKey: UInt64 {
        guard let v4 = ipv4, let ip = IPv4(v4) else { return UInt64.max }
        return UInt64(ip.value)
    }
}
