import Foundation

/// Background refresh phases that run after the first results are shown
/// (`_schedule*Refresh` in the Dart implementation). They run concurrently and
/// merge into the session's current state.
struct Enrichment: Sendable {
    let config: ScanConfiguration
    let session: ScanSession
    let services: ProbeServices
    let oui: OUILookup
    let searchDomains: [String]

    func run() async {
        let hosts = await session.snapshot
        await withTaskGroup(of: Void.self) { group in
            if config.enableIpv6Ping { group.addTask { await ipv6Ping(hosts) } }
            if config.enableArpCache { group.addTask { await macRefresh() } }
            if config.enableReverseDns || config.enableNbns { group.addTask { await hostnameRefresh(hosts) } }
            if config.enableLlmnr { group.addTask { await llmnrRefresh(hosts) } }
            if config.enableMdnsReverse { group.addTask { await mdnsReverseRefresh(hosts) } }
            if config.enableDnsSearchDomain, !searchDomains.isEmpty {
                group.addTask { await dnsSuffixRefresh(hosts) }
                group.addTask { await dnsSrvRefresh() }
            }
            if config.enableHttpScan, config.deferHttpScan { group.addTask { await httpRefresh(hosts) } }
        }
    }

    private func ipv4Targets(_ hosts: [DiscoveredHost]) -> [(String, IPv4)] {
        hosts.compactMap { host in host.ipv4.flatMap(IPv4.init).map { (host.address, $0) } }
    }

    // MARK: Phases

    private func ipv6Ping(_ hosts: [DiscoveredHost]) async {
        let targets = hosts.compactMap { host in host.displayIPv6.map { (host.address, $0) } }
        let timeout = config.nonHostnameTimeoutMs(config.pingTimeoutMs)
        let scope = config.interface.index
        let results = await Async.concurrentMap(targets, limit: 16) { target in
            await ICMPPinger.shared.ping6(target.1, scopeId: scope, timeoutMs: timeout)
        }
        for (target, rtt) in zip(targets, results) {
            guard let rtt else { continue }
            await session.mutate(target.0) { host in
                host.latencyMs = host.latencyMs ?? rtt
                host.sources.insert(.icmpv6)
                host.sources.remove(.offline)
            }
        }
    }

    private func macRefresh() async {
        let table = await services.neighbors.refresh()
        await session.mergeArp(table)
        await session.attachMacs(table)
        await session.dedupeByMac()
    }

    private func hostnameRefresh(_ hosts: [DiscoveredHost]) async {
        let advanced = config.includeAdvancedHostnames
        let dnsTimeout = config.timeout(ScanTimeouts.hostnameRefreshReverseDns)
        let nbnsTimeout = config.pingTimeoutMs
        let config = self.config
        let services = self.services
        let results = await Async.concurrentMap(ipv4Targets(hosts), limit: 16) { target -> (String, String?, String?) in
            async let dns = config.enableReverseDns ? Self.reverseLookup(target.1, services: services, timeoutMs: dnsTimeout) : nil
            async let nbns = config.enableNbns ? services.nbns.name(for: target.1, timeoutMs: nbnsTimeout) : nil
            return (target.0, await dns, await nbns)
        }
        for (address, dnsName, nbnsName) in results {
            await session.mutate(address) { host in
                if let raw = HostNames.clean(dnsName) {
                    let name = HostNames.stripLanDomain(raw)
                    if !name.isEmpty {
                        if raw != name, advanced { host.otherNames.insert(raw) }
                        if let current = host.hostname, !current.isEmpty {
                            if current.contains("."), !name.contains(".") {
                                host.otherNames.insert(current)
                                host.hostname = name
                            } else if name != current, advanced {
                                host.otherNames.insert(name)
                            }
                        } else {
                            host.hostname = name
                        }
                        host.sources.insert(.dns)
                    }
                }
                if let name = HostNames.clean(nbnsName) {
                    if host.hostname?.isEmpty ?? true {
                        host.hostname = name
                    } else if name != host.hostname, advanced {
                        host.otherNames.insert(name)
                    }
                    host.sources.insert(.nbns)
                }
                if let hostname = host.hostname { host.otherNames.remove(hostname) }
            }
        }
    }

    /// LAN resolver first (see `UnicastDNS.pointer`); the system resolver only when
    /// no configured server answered.
    private static func reverseLookup(_ ip: IPv4, services: ProbeServices, timeoutMs: Int) async -> String? {
        let result = await services.dns.pointer(for: ip, timeoutMs: timeoutMs)
        if result.answered { return result.name }
        return await SystemResolver.reverseLookup(ip, timeoutMs: timeoutMs)
    }

    private func llmnrRefresh(_ hosts: [DiscoveredHost]) async {
        let client = LLMNRClient(interface: config.interface)
        defer { client.close() }
        let timeout = config.timeout(ScanTimeouts.llmnr)
        let targets = ipv4Targets(hosts)
        let names = await Async.concurrentMap(targets, limit: 24) { await client.pointer(for: $0.1, timeoutMs: timeout) }
        for (target, name) in zip(targets, names) {
            await session.applyRefreshName(name, source: .llmnr, to: target.0)
        }
    }

    private func mdnsReverseRefresh(_ hosts: [DiscoveredHost]) async {
        let targets = ipv4Targets(hosts)
        guard !targets.isEmpty else { return }
        let client = MDNSClient(interface: config.interface)
        defer { client.close() }
        let names = await client.reverse(targets.map(\.1), timeoutMs: config.timeout(ScanTimeouts.mdnsReverse))
        for target in targets {
            await session.applyRefreshName(names[target.1], source: .mdnsReverse, to: target.0)
        }
    }

    private func dnsSuffixRefresh(_ hosts: [DiscoveredHost]) async {
        let timeout = config.scaled(ScanTimeouts.dnsSuffixLookupBase)
        let candidates = hosts.compactMap { host -> (DiscoveredHost, String)? in
            guard let name = host.hostname, !name.isEmpty, !name.contains(".") else { return nil }
            return (host, name)
        }
        let domains = searchDomains
        let matches = await Async.concurrentMap(candidates, limit: 16) { candidate -> [String] in
            var found: [String] = []
            for domain in domains {
                let fqdn = "\(candidate.1).\(domain)"
                let addresses = await SystemResolver.lookup(fqdn, timeoutMs: timeout)
                if addresses.contains(where: { $0 == candidate.0.ipv4 || $0 == candidate.0.ipv6 }) { found.append(fqdn) }
            }
            return found
        }
        for (candidate, fqdns) in zip(candidates, matches) where !fqdns.isEmpty {
            await session.mutate(candidate.0.address) { host in
                host.otherNames.formUnion(fqdns)
                host.sources.insert(.dnsSuffix)
            }
        }
    }

    private func dnsSrvRefresh() async {
        let queryTimeout = config.timeout(ScanTimeouts.dnsSrvQuery)
        let lookupTimeout = config.scaled(ScanTimeouts.dnsSrvLookupBase)
        for domain in searchDomains {
            for service in ["_http._tcp", "_https._tcp", "_ssh._tcp", "_smb._tcp"] {
                let records = await services.dns.service("\(service).\(domain)", timeoutMs: queryTimeout)
                for record in records where !record.target.isEmpty {
                    for address in await SystemResolver.lookup(record.target, timeoutMs: lookupTimeout) {
                        await session.mutate(address) { host in
                            host.otherNames.insert(record.target)
                            host.sources.insert(.dnsSrv)
                        }
                    }
                }
            }
        }
    }

    private func httpRefresh(_ hosts: [DiscoveredHost]) async {
        let config = self.config
        let targets = ipv4Targets(hosts)
        let results = await Async.concurrentMap(targets, limit: max(4, min(config.parallelRequests, 8))) { target -> (String, String?, OrderedSet<String>) in
            let title = await HTTPProbe.shared.title(target.1, includeFallbacks: config.includeAdvancedHostnames, timeoutMs: config.timeout(ScanTimeouts.httpTitle))
            let hints = config.includeAdvancedHostnames ? await HTTPProbe.shared.hints(target.1, timeoutMs: config.timeout(ScanTimeouts.httpHints)) : []
            return (target.0, title, hints)
        }
        let advanced = config.includeAdvancedHostnames
        for (address, title, hints) in results where title != nil || !hints.isEmpty {
            await session.mutate(address) { host in
                var state = ProbeState(address: address, hostname: host.hostname, otherNames: host.otherNames, sources: host.sources)
                state.record(title, source: .http, advanced: advanced)
                for hint in hints { state.record(hint, source: .httpHint, advanced: advanced) }
                if let hostname = state.hostname { state.otherNames.remove(hostname) }
                host.hostname = state.hostname
                host.otherNames = state.otherNames
                host.sources = state.sources
            }
        }
    }
}
