import Darwin
import Foundation
#if os(macOS)
import SystemConfiguration
#endif

public struct NetworkInterface: Sendable, Hashable, Identifiable, Codable {
    /// BSD name (`en0`).
    public let name: String
    /// Localized name from SystemConfiguration (`Wi-Fi`, `Ethernet`), if known.
    public let displayName: String?
    public let address: IPv4
    public let prefixLength: Int
    public let index: UInt32
    /// Hardware address of this interface, if it has one.
    public let macAddress: String?

    public var id: String { name }
    public var subnet: IPv4Subnet { IPv4Subnet(address: address, prefixLength: prefixLength) }

    public init(name: String, displayName: String?, address: IPv4, prefixLength: Int, index: UInt32, macAddress: String? = nil) {
        self.name = name
        self.macAddress = macAddress
        self.displayName = displayName
        self.address = address
        self.prefixLength = prefixLength
        self.index = index
    }

    /// Up, running, non-loopback interfaces with a routable IPv4 address and room for
    /// neighbors (no VPN tunnels or /31–/32 links). The interface carrying the default
    /// route comes first when it qualifies.
    public static func list() -> [NetworkInterface] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }

        let names = localizedNames()
        var macs: [String: String] = [:]
        for pointer in sequence(first: first, next: { $0.pointee.ifa_next }) {
            guard let addr = pointer.pointee.ifa_addr, addr.pointee.sa_family == sa_family_t(AF_LINK) else { continue }
            let mac = addr.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { dl -> String? in
                guard dl.pointee.sdl_alen == 6 else { return nil }
                return UnsafeRawPointer(dl).withMemoryRebound(to: UInt8.self, capacity: 8 + Int(dl.pointee.sdl_nlen) + 6) { bytes in
                    let start = 8 + Int(dl.pointee.sdl_nlen)
                    return HostNames.macString(UnsafeBufferPointer(start: bytes + start, count: 6))
                }
            }
            if let mac, !NeighborTable.isRedacted(mac) { macs[String(cString: pointer.pointee.ifa_name)] = mac }
        }
        var seen = Set<String>()
        var result: [NetworkInterface] = []
        for pointer in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let entry = pointer.pointee
            let flags = Int32(entry.ifa_flags)
            // Point-to-point links (VPN tunnels) have no neighbors to sweep.
            guard flags & IFF_UP != 0, flags & IFF_RUNNING != 0, flags & IFF_LOOPBACK == 0, flags & IFF_POINTOPOINT == 0,
                  let addr = entry.ifa_addr, addr.pointee.sa_family == sa_family_t(AF_INET),
                  let maskPointer = entry.ifa_netmask else { continue }
            let ip = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { IPv4($0.pointee.sin_addr) }
            guard !ip.isLinkLocal, !ip.isLoopback else { continue }
            let mask = maskPointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { IPv4($0.pointee.sin_addr) }
            guard mask.value.nonzeroBitCount <= 30 else { continue }
            let name = String(cString: entry.ifa_name)
            #if os(iOS)
            // Wi-Fi (en*) and the hotspot bridge only; skip cellular (pdp_ip), VPN and AWDL.
            guard name.hasPrefix("en") || name.hasPrefix("bridge") else { continue }
            #endif
            guard seen.insert("\(name)/\(ip)").inserted else { continue }
            result.append(NetworkInterface(
                name: name,
                displayName: names[name],
                address: ip,
                prefixLength: mask.value.nonzeroBitCount,
                index: if_nametoindex(entry.ifa_name),
                macAddress: macs[name]
            ))
        }
        let primary = primaryInterfaceName()
        return result.sorted { lhs, rhs in
            let l = rank(lhs, primary: primary), r = rank(rhs, primary: primary)
            return l != r ? l < r : lhs.name.localizedStandardCompare(rhs.name) == .orderedAscending
        }
    }

    private static func rank(_ iface: NetworkInterface, primary: String?) -> Int {
        if iface.name == primary { return 0 }
        if iface.name.hasPrefix("en") { return 1 }
        if iface.name.hasPrefix("bridge") { return 3 }
        if iface.name.hasPrefix("utun") || iface.name.hasPrefix("ipsec") || iface.name.hasPrefix("ppp") { return 5 }
        return 4
    }

    /// Interface that carries the default IPv4 route.
    public static func primaryInterfaceName() -> String? {
        #if os(macOS)
        guard let store = SCDynamicStoreCreate(nil, "MultiScan" as CFString, nil, nil),
              let value = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any]
        else { return nil }
        return value["PrimaryInterface"] as? String
        #else
        return "en0"
        #endif
    }

    private static func localizedNames() -> [String: String] {
        #if os(macOS)
        guard let all = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else { return [:] }
        var names: [String: String] = [:]
        for iface in all {
            guard let bsd = SCNetworkInterfaceGetBSDName(iface) as String?,
                  let display = SCNetworkInterfaceGetLocalizedDisplayName(iface) as String? else { continue }
            names[bsd] = display
        }
        return names
        #else
        return ["en0": "Wi-Fi"]
        #endif
    }
}
