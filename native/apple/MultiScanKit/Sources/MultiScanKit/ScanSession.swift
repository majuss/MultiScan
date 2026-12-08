import Foundation

public enum ScanEvent: Sendable {
    case progress(String)
    case host(DiscoveredHost)
    /// A host was folded into another entry (IPv6-only placeholder deduplicated by MAC).
    case removed(address: String)
    /// Sweep and multicast merges are done; background enrichment continues.
    case sweepFinished([DiscoveredHost])
}

/// Owns the host list of one scan. All mutations go through the actor, so background
/// phases always merge into the current state instead of overwriting each other.
actor ScanSession {
    private var hosts: [DiscoveredHost] = []
    private var index: [String: Int] = [:]
    private let emit: @Sendable (ScanEvent) -> Void
    let advanced: Bool
    let oui: OUILookup

    init(advanced: Bool, oui: OUILookup, emit: @escaping @Sendable (ScanEvent) -> Void) {
        self.advanced = advanced
        self.oui = oui
        self.emit = emit
    }

    var snapshot: [DiscoveredHost] { hosts }

    func host(_ address: String) -> DiscoveredHost? { index[address].map { hosts[$0] } }

    func progress(_ message: String) { emit(.progress(message)) }

    func finishSweep() {
        hosts.sort { ($0.ipv4SortKey, $0.address) < ($1.ipv4SortKey, $1.address) }
        rebuildIndex()
        emit(.sweepFinished(hosts))
    }

    /// Inserts or union-merges an observation.
    func upsert(_ host: DiscoveredHost) {
        if let i = index[host.address] {
            let merged = HostMerge.merge(hosts[i], with: host)
            guard merged != hosts[i] else { return }
            hosts[i] = merged
            emit(.host(merged))
        } else {
            index[host.address] = hosts.count
            hosts.append(host)
            emit(.host(host))
        }
    }

    /// Applies `transform` to the current state of a host; emits when it changed.
    func mutate(_ address: String, _ transform: (inout DiscoveredHost) -> Void) {
        guard let i = index[address] else { return }
        var copy = hosts[i]
        transform(&copy)
        guard copy != hosts[i] else { return }
        hosts[i] = copy
        emit(.host(copy))
    }

    private func rebuildIndex() {
        index = Dictionary(uniqueKeysWithValues: hosts.enumerated().map { ($1.address, $0) })
    }

    // MARK: Merges (ports of the Dart `_merge*` helpers)

    /// Adds ARP neighbors that the sweep did not produce.
    func mergeArp(_ table: [IPv4: String]) async {
        for (ip, mac) in table.sorted(by: { $0.key < $1.key }) where index[ip.description] == nil && !ip.isMulticast {
            let vendor = await oui.vendor(for: mac)
            upsert(DiscoveredHost(address: ip.description, macAddress: mac, vendor: vendor, sources: [.arp]))
        }
    }

    /// Merges the router's host table: names (reverse DNS on routers often has gaps)
    /// and MACs for hosts we see, plus hosts the router reports active that the sweep
    /// missed. Generated IDs never become the display name.
    func mergeRouterHosts(_ entries: [RouterHost], subnet: IPv4Subnet) async {
        for entry in entries where subnet.contains(entry.ip) {
            let address = entry.ip.description
            let raw = HostNames.clean(entry.name)
            let name = raw.map(HostNames.stripLanDomain).flatMap { $0.isEmpty ? nil : $0 }
            let vendor = await oui.vendor(for: entry.mac)
            guard host(address) != nil else {
                guard entry.active, name != nil || entry.mac != nil else { continue }
                let opaque = name.map(HostNames.isOpaqueIdentifier) ?? false
                upsert(DiscoveredHost(
                    address: address,
                    hostname: opaque ? nil : name,
                    otherNames: opaque && advanced ? OrderedSet([name!]) : [],
                    macAddress: entry.mac,
                    vendor: vendor,
                    sources: [.router]
                ))
                continue
            }
            let advanced = self.advanced
            mutate(address) { host in
                if host.macAddress == nil, let mac = entry.mac {
                    host.macAddress = mac
                    host.vendor = host.vendor ?? vendor
                }
                if let name {
                    host.applyName(name, advanced: advanced)
                }
                host.sources.insert(.router)
            }
        }
    }

    /// Gives hosts without a MAC the one from a fresh ARP read.
    func attachMacs(_ table: [IPv4: String]) async {
        for host in hosts where host.macAddress == nil {
            guard let ip = host.ipv4.flatMap(IPv4.init), let mac = table[ip] else { continue }
            let vendor = await oui.vendor(for: mac)
            mutate(host.address) {
                $0.macAddress = mac
                $0.vendor = vendor ?? $0.vendor
                $0.sources.insert(.arp)
            }
        }
    }

    func mergeMdns(_ map: [String: MdnsInfo]) {
        for (address, info) in map.sorted(by: { $0.key < $1.key }) {
            let friendlyAlias = info.aliases.first { !HostNames.isOpaqueIdentifier($0) }
            // A generated ID (`9d22…-…ddcc.local`) is replaced by the friendly name.
            let raw = HostNames.clean(info.name).flatMap { HostNames.isOpaqueIdentifier($0) ? HostNames.clean(friendlyAlias) : $0 }
            let cleanName = raw.map(HostNames.stripLanDomain)
            let existing = host(address)
            var otherNames = existing?.otherNames ?? []
            if let raw, raw != cleanName, advanced { otherNames.insert(raw) }
            var hostname = cleanName
            if let existingName = existing?.hostname, !existingName.isEmpty {
                if HostNames.isWeak(existingName) {
                    hostname = cleanName ?? existingName
                } else if let cleanName, cleanName != existingName {
                    if existingName.contains("."), !cleanName.contains(".") {
                        otherNames.insert(existingName)
                        hostname = cleanName
                    } else {
                        hostname = existingName
                        otherNames.insert(cleanName)
                    }
                } else {
                    hostname = existingName
                }
            }
            for alias in info.aliases {
                if let clean = HostNames.clean(alias).map(HostNames.stripLanDomain), !clean.isEmpty { otherNames.insert(clean) }
            }
            if let hostname { otherNames.remove(hostname) }
            if existing != nil {
                mutate(address) { host in
                    host.hostname = hostname
                    host.otherNames = otherNames
                    host.ipv6 = info.ipv6 ?? host.ipv6
                    host.sources.insert(.mdns)
                }
            } else {
                upsert(DiscoveredHost(address: address, ipv6: info.ipv6, hostname: hostname, otherNames: otherNames, sources: [.mdns]))
            }
        }
    }

    func mergeNamed(_ names: [IPv4: String], source: HostSource) {
        for (ip, name) in names.sorted(by: { $0.key < $1.key }) {
            guard let clean = HostNames.clean(name) else { continue }
            let address = ip.description
            guard host(address) != nil else {
                upsert(DiscoveredHost(address: address, hostname: clean, sources: [source]))
                continue
            }
            mutate(address) { host in
                if host.hostname?.isEmpty ?? true {
                    host.hostname = clean
                } else if clean != host.hostname {
                    host.otherNames.insert(clean)
                }
                if let hostname = host.hostname { host.otherNames.remove(hostname) }
                host.sources.insert(source)
            }
        }
    }

    func mergeNamedSets(_ names: [IPv4: OrderedSet<String>], source: HostSource) {
        for (ip, set) in names.sorted(by: { $0.key < $1.key }) {
            let cleaned = OrderedSet(set.compactMap { HostNames.clean($0) })
            guard let primary = cleaned.first else { continue }
            let address = ip.description
            guard host(address) != nil else {
                var rest = cleaned
                rest.remove(primary)
                upsert(DiscoveredHost(address: address, hostname: primary, otherNames: rest, sources: [source]))
                continue
            }
            mutate(address) { host in
                for name in cleaned {
                    if host.hostname?.isEmpty ?? true {
                        host.hostname = name
                    } else if name != host.hostname {
                        host.otherNames.insert(name)
                    }
                }
                if let hostname = host.hostname { host.otherNames.remove(hostname) }
                host.sources.insert(source)
            }
        }
    }

    /// Attaches IPv6 neighbors to hosts by MAC, fills MACs by IPv6, and adds the
    /// remaining neighbors as IPv6-only entries.
    func mergeNdp(_ entries: [NeighborEntry]) async {
        guard !entries.isEmpty else { return }
        // Prefer global/ULA addresses over link-local ones for display.
        let ordered = entries.sorted { !$0.address.lowercased().hasPrefix("fe80") && $1.address.lowercased().hasPrefix("fe80") }
        var byMac: [String: [NeighborEntry]] = [:]
        for entry in ordered { byMac[entry.mac.lowercased(), default: []].append(entry) }

        var matchedMacs = Set<String>()
        for host in hosts {
            guard let mac = host.macAddress?.lowercased(), let matches = byMac[mac], let first = matches.first else { continue }
            matchedMacs.insert(mac)
            guard !(host.ipv6 == first.address && host.sources.contains(.ndp)) else { continue }
            mutate(host.address) {
                $0.ipv6 = first.address
                $0.sources.insert(.ndp)
            }
        }

        var byIPv6: [String: String] = [:]
        for host in hosts { if let v6 = host.ipv6, !v6.isEmpty { byIPv6[v6] = host.address } }

        for entry in ordered where !matchedMacs.contains(entry.mac.lowercased()) {
            if let address = byIPv6[entry.address] {
                if host(address)?.macAddress == nil {
                    let vendor = await oui.vendor(for: entry.mac)
                    mutate(address) {
                        $0.macAddress = entry.mac
                        $0.vendor = vendor ?? $0.vendor
                        $0.sources.insert(.ndp)
                    }
                }
                continue
            }
            guard host(entry.address) == nil else { continue }
            let vendor = await oui.vendor(for: entry.mac)
            upsert(DiscoveredHost(address: entry.address, ipv6: entry.address, macAddress: entry.mac, vendor: vendor, sources: [.ndp]))
        }
        dedupeByMac()
    }

    /// Folds IPv6-only placeholders into the IPv4 host with the same MAC. Distinct
    /// IPv4 hosts sharing a MAC (proxy ARP) are kept.
    func dedupeByMac() {
        var byMac: [String: [Int]] = [:]
        for (i, host) in hosts.enumerated() {
            if let mac = host.macAddress?.lowercased(), !mac.isEmpty { byMac[mac, default: []].append(i) }
        }
        var removed = Set<Int>()
        for (_, indexes) in byMac where indexes.count > 1 {
            let placeholders = indexes.filter { hosts[$0].isIPv6Only }
            guard !placeholders.isEmpty else { continue }
            // Only placeholders are folded in; real IPv4 hosts sharing a MAC stay separate.
            let primaryIndex = indexes.first { !hosts[$0].isIPv6Only } ?? placeholders[0]
            var merged = hosts[primaryIndex]
            merged.sources.insert(.ndp)
            for i in placeholders where i != primaryIndex {
                let other = hosts[i]
                merged.ipv6 = merged.ipv6 ?? other.ipv6 ?? (other.isIPv6Only ? other.address : nil)
                merged.hostname = merged.hostname ?? other.hostname
                merged.vendor = merged.vendor ?? other.vendor
                merged.latencyMs = merged.latencyMs ?? other.latencyMs
                merged.sources.formUnion(other.sources)
                merged.otherNames.formUnion(other.otherNames)
                removed.insert(i)
            }
            if let hostname = merged.hostname { merged.otherNames.remove(hostname) }
            hosts[primaryIndex] = merged
            emit(.host(merged))
        }
        guard !removed.isEmpty else { return }
        for i in removed.sorted(by: >) {
            emit(.removed(address: hosts[i].address))
            hosts.remove(at: i)
        }
        rebuildIndex()
    }

    // MARK: Background name merge

    /// Merge rule used by the LLMNR and mDNS-reverse refreshes: a short name replaces
    /// an FQDN, otherwise the new name becomes an alias.
    func applyRefreshName(_ rawName: String?, source: HostSource, to address: String) {
        guard let raw = HostNames.clean(rawName) else { return }
        let name = HostNames.stripLanDomain(raw)
        guard !name.isEmpty else { return }
        let advanced = self.advanced
        mutate(address) { host in
            if raw != name, advanced { host.otherNames.insert(raw) }
            if let existing = host.hostname, !existing.isEmpty {
                if existing.contains("."), !name.contains(".") {
                    host.otherNames.insert(existing)
                    host.hostname = name
                } else if name != existing {
                    host.otherNames.insert(name)
                }
            } else {
                host.hostname = name
            }
            if let hostname = host.hostname { host.otherNames.remove(hostname) }
            host.sources.insert(source)
        }
    }
}

extension DiscoveredHost {
    /// Adopts [name] as display name when there is none (or only a weak or generated
    /// one); otherwise keeps it as an alias unless it differs only in case.
    mutating func applyName(_ name: String, advanced: Bool) {
        let current = hostname ?? ""
        if current.isEmpty || HostNames.isWeak(current) || (HostNames.isOpaqueIdentifier(current) && !HostNames.isOpaqueIdentifier(name)) {
            if !current.isEmpty, advanced { otherNames.insert(current) }
            hostname = name
        } else if current.caseInsensitiveCompare(name) != .orderedSame,
                  !otherNames.contains(where: { $0.caseInsensitiveCompare(name) == .orderedSame }),
                  advanced || !HostNames.isOpaqueIdentifier(name) {
            otherNames.insert(name)
        }
        if let hostname { otherNames.remove(hostname) }
    }
}
