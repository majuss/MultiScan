import Foundation

/// Merge rules shared by the scan session and the UI.
public enum HostMerge {
    /// Combines two observations of the same device (port of `_upsertHostInternal`).
    /// Names without a domain win over FQDNs; the displaced name moves to other names.
    public static func merge(_ existing: DiscoveredHost, with incoming: DiscoveredHost) -> DiscoveredHost {
        let old = existing.hostname.flatMap { $0.isEmpty ? nil : $0 }
        let new = incoming.hostname.flatMap { $0.isEmpty ? nil : $0 }
        let hostname: String?
        switch (old, new) {
        case (nil, _): hostname = new
        case (_, nil): hostname = old
        case let (old?, new?) where old == new: hostname = old
        case let (old?, new?) where HostNames.isOpaqueIdentifier(old) != HostNames.isOpaqueIdentifier(new):
            hostname = HostNames.isOpaqueIdentifier(old) ? new : old
        case let (old?, new?) where old.contains(".") && !new.contains("."): hostname = new
        case let (old?, new?) where !old.contains(".") && new.contains("."): hostname = old
        default: hostname = new
        }
        var otherNames = existing.otherNames.union(incoming.otherNames)
        if let old, old != hostname { otherNames.insert(old) }
        if let new, new != hostname { otherNames.insert(new) }
        if let hostname { otherNames.remove(hostname) }

        var merged = existing
        merged.hostname = hostname
        merged.otherNames = otherNames
        merged.macAddress = incoming.macAddress ?? existing.macAddress
        merged.vendor = incoming.vendor ?? existing.vendor
        merged.ipv6 = incoming.ipv6 ?? existing.ipv6
        merged.sources = existing.sources.union(incoming.sources)
        if merged.latencyMs != nil || incoming.latencyMs != nil { merged.sources.remove(.offline) }
        merged.latencyMs = existing.latencyMs ?? incoming.latencyMs
        return merged
    }

    /// Folds IPv6-only placeholders into the IPv4 host with the same MAC address or
    /// IPv6 address. The UI keeps hosts across rescans, so placeholders from an
    /// earlier scan (created before ARP knew the MAC) would otherwise stay listed next
    /// to their IPv4 host. Distinct IPv4 hosts sharing a MAC are left alone.
    public static func foldIPv6Placeholders(_ list: inout [DiscoveredHost]) {
        var byMac: [String: Int] = [:]
        var byIPv6: [String: Int] = [:]
        for (i, host) in list.enumerated() where !host.isIPv6Only {
            if let mac = host.macAddress?.lowercased(), byMac[mac] == nil { byMac[mac] = i }
            if let v6 = host.ipv6?.lowercased(), byIPv6[v6] == nil { byIPv6[v6] = i }
        }
        guard !byMac.isEmpty || !byIPv6.isEmpty else { return }
        var removed = IndexSet()
        for (i, placeholder) in list.enumerated() where placeholder.isIPv6Only {
            guard let target = placeholder.macAddress.flatMap({ byMac[$0.lowercased()] }) ?? byIPv6[placeholder.address.lowercased()] else { continue }
            var host = list[target]
            host.ipv6 = host.ipv6 ?? placeholder.address
            host.hostname = host.hostname ?? placeholder.hostname
            host.vendor = host.vendor ?? placeholder.vendor
            host.latencyMs = host.latencyMs ?? placeholder.latencyMs
            host.otherNames.formUnion(placeholder.otherNames)
            host.sources.formUnion(placeholder.sources)
            if host.latencyMs != nil { host.sources.remove(.offline) }
            if let name = host.hostname { host.otherNames.remove(name) }
            list[target] = host
            removed.insert(i)
        }
        for i in removed.reversed() { list.remove(at: i) }
    }

    /// True when the host carries anything beyond a bare ICMP reply.
    public static func hasUsefulData(_ host: DiscoveredHost) -> Bool {
        host.latencyMs != nil || host.sources.contains(.icmp) || host.sources.contains(.icmpv6)
            || host.macAddress != nil || host.hostname != nil || !host.otherNames.isEmpty
            || host.vendor != nil || host.ipv6 != nil
            || (!host.sources.isEmpty && !host.sources.allSatisfy { $0 == .icmp || $0 == .icmpv6 })
    }

    /// Online heuristic used by the macOS build: ICMP, or any LAN discovery signal
    /// (many devices drop ICMP but still answer ARP/mDNS/NBNS/SSDP/WSD).
    public static func isOnline(_ host: DiscoveredHost) -> Bool {
        if host.latencyMs != nil || host.sources.contains(.icmp) || host.sources.contains(.icmpv6) { return true }
        let discovery: [HostSource] = [.arp, .mdns, .nbns, .nbnsBroadcast, .wsd, .ssdp, .tcp]
        return host.macAddress != nil || discovery.contains(where: host.sources.contains)
    }
}
