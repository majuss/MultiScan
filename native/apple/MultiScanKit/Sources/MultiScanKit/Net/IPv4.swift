import Darwin

/// IPv4 address stored as a host-order 32-bit integer.
public struct IPv4: Sendable, Hashable, Comparable, CustomStringConvertible, Codable {
    public let value: UInt32

    public init(_ value: UInt32) { self.value = value }

    public init?(_ string: String) {
        var addr = in_addr()
        guard inet_pton(AF_INET, string, &addr) == 1 else { return nil }
        value = UInt32(bigEndian: addr.s_addr)
    }

    public init(_ addr: in_addr) { value = UInt32(bigEndian: addr.s_addr) }

    public var inAddr: in_addr { in_addr(s_addr: value.bigEndian) }

    public var octets: (UInt8, UInt8, UInt8, UInt8) {
        (UInt8(value >> 24), UInt8((value >> 16) & 0xFF), UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF))
    }

    public var description: String {
        let o = octets
        return "\(o.0).\(o.1).\(o.2).\(o.3)"
    }

    public var isMulticast: Bool { octets.0 >= 224 && octets.0 <= 239 }
    public var isLinkLocal: Bool { octets.0 == 169 && octets.1 == 254 }
    public var isLoopback: Bool { octets.0 == 127 }

    /// `d.c.b.a.in-addr.arpa` name used for PTR lookups.
    public var reversePointerName: String {
        let o = octets
        return "\(o.3).\(o.2).\(o.1).\(o.0).in-addr.arpa"
    }

    public static func < (lhs: IPv4, rhs: IPv4) -> Bool { lhs.value < rhs.value }

    public static let mdnsGroup = IPv4(0xE000_00FB) // 224.0.0.251
    public static let llmnrGroup = IPv4(0xE000_00FC) // 224.0.0.252
    public static let ssdpGroup = IPv4(0xEFFF_FFFA) // 239.255.255.250
}

public enum IPAddressText {
    public static func isIPv4(_ text: String) -> Bool { IPv4(text) != nil }

    public static func isIPv6(_ text: String) -> Bool {
        var addr = in6_addr()
        let bare = text.split(separator: "%", maxSplits: 1).first.map(String.init) ?? text
        return inet_pton(AF_INET6, bare, &addr) == 1
    }

    public static func isIPAddress(_ text: String) -> Bool { isIPv4(text) || isIPv6(text) }

    public static func string(from addr: in6_addr) -> String {
        var copy = addr
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &copy, &buffer, socklen_t(buffer.count))
        let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }
}

/// Subnet math for a configured interface address.
public struct IPv4Subnet: Sendable, Hashable {
    public let address: IPv4
    public let prefixLength: Int

    public init(address: IPv4, prefixLength: Int) {
        self.address = address
        self.prefixLength = max(0, min(32, prefixLength))
    }

    public var mask: UInt32 { prefixLength == 0 ? 0 : UInt32.max << UInt32(32 - prefixLength) }
    public var network: IPv4 { IPv4(address.value & mask) }
    public var broadcast: IPv4 { IPv4(network.value | ~mask) }

    public func contains(_ ip: IPv4) -> Bool { (ip.value & mask) == network.value }

    /// Host addresses to sweep. Subnets wider than /24 are narrowed to the /24 that
    /// contains our own address so large networks stay fast (the Flutter app capped
    /// these at the first 256 addresses of the network instead).
    public func sweepTargets(maxHosts: Int) -> [IPv4] {
        let effective = prefixLength < 24 ? IPv4Subnet(address: address, prefixLength: 24) : self
        guard effective.prefixLength < 31 else { return [effective.address] }
        let first = effective.network.value &+ 1
        let last = effective.broadcast.value &- 1
        guard last >= first else { return [] }
        let count = min(Int(last - first) + 1, maxHosts)
        return (0..<count).map { IPv4(first &+ UInt32($0)) }
    }
}
