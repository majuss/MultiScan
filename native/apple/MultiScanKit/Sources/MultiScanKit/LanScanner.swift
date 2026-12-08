import Foundation

/// Runs one LAN scan. Mirrors the staged flow of the Flutter `LanScannerCore.scan`:
/// neighbor caches → multicast listeners → subnet sweep → merges → background
/// enrichment. Results stream out as `ScanEvent`s.
public final class LanScanner: Sendable {
    public let configuration: ScanConfiguration
    private let oui: OUILookup

    public init(configuration: ScanConfiguration, oui: OUILookup) {
        self.configuration = configuration
        self.oui = oui
    }

    /// Starts the scan. The stream finishes once background enrichment is done;
    /// cancelling the consuming task cancels the scan.
    public func events() -> AsyncStream<ScanEvent> {
        AsyncStream { continuation in
            let task = Task {
                let session = ScanSession(advanced: configuration.includeAdvancedHostnames, oui: oui) { continuation.yield($0) }
                await self.run(session)
                continuation.finish()
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    // MARK: Orchestration

    private func run(_ session: ScanSession) async {
        let config = configuration
        let iface = config.interface
        let clock = Stopwatch()
        func debug(_ message: @autoclosure () -> String) {
            if config.debugTiming { print("[LanScanner] \(String(format: "%6.0f", clock.elapsedMs)) ms  \(message())") }
        }

        await session.progress("Collecting interfaces")
        await session.progress("Interfaces ready (1)")
        debug("interface \(iface.name) \(iface.address)/\(iface.prefixLength) parallel=\(config.parallelRequests) factor=\(config.timeoutFactor)")

        let ndpTask: Task<[NeighborEntry], Never>? = config.enableNdp ? Task { await self.collectNdp() } : nil
        if config.enableNdp { await session.progress("Collecting IPv6 neighbors") }

        let neighbors = NeighborCache(interface: iface)
        var arpTable: [IPv4: String] = [:]
        if config.enableArpCache {
            await session.progress("Reading ARP cache")
            arpTable = await neighbors.refresh()
            await session.progress("ARP cache ready (\(arpTable.count))")
            await session.mergeArp(arpTable)
            debug("arp entries \(arpTable.count)")
        } else {
            await session.progress("ARP cache disabled")
        }

        let mdnsWindow = config.mdnsListenWindow / .milliseconds(1)
        let mdnsBudget = min(max(Int(mdnsWindow) * ScanTimeouts.mdnsServiceBudget.multiplier, ScanTimeouts.mdnsServiceBudget.min), ScanTimeouts.mdnsServiceBudget.max)
        let mdnsTask: Task<[String: MdnsInfo], Never>? = config.enableMdns ? Task {
            switch config.mdnsBackend {
            case .multicast:
                let client = MDNSClient(interface: iface)
                defer { client.close() }
                return await client.discover(listenWindowMs: Int(mdnsWindow), budgetMs: mdnsBudget, includeIPv6: config.enableIpv6Discovery)
            case .bonjour:
                let bonjour = BonjourDiscovery(interfaceIndex: iface.index, includeIPv6: config.enableIpv6Discovery)
                let records = await bonjour.discover(windowMs: Int(mdnsWindow) + mdnsBudget)
                if bonjour.policyDenied { debug("bonjour browse denied (local network permission or NSBonjourServices)") }
                return MDNSClient.buildHostMap(records, services: BonjourDiscovery.serviceNames, interface: iface, includeIPv6: config.enableIpv6Discovery)
            }
        } : nil
        if config.enableMdns { await session.progress("Listening for mDNS") }
        let ssdpTask = config.enableSsdp ? Task { await SSDPDiscovery.discover(interface: iface, config: config) } : nil
        if config.enableSsdp { await session.progress("Listening for SSDP") }
        let nbnsBroadcastTask = config.enableNbns && config.enableNbnsBroadcast
            ? Task { await NBNSClient.broadcast(interface: iface, windowMs: config.timeout(ScanTimeouts.nbnsBroadcastListen)) } : nil
        if nbnsBroadcastTask != nil { await session.progress("Listening for NBNS broadcast") }
        let wsdTask = config.enableWsDiscovery ? Task { await WSDiscovery.discover(interface: iface, config: config) } : nil
        if config.enableWsDiscovery { await session.progress("Listening for WS-Discovery") }

        var resolverConfig = SystemResolver.Configuration()
        if config.enableReverseDns || config.enableDnsSearchDomain {
            await session.progress("Collecting DNS servers")
            resolverConfig = SystemResolver.configuration()
            debug("dns servers \(resolverConfig.nameServers) domains \(resolverConfig.searchDomains)")
        }

        // The LAN's own resolver knows the PTR records for local addresses; a VPN's
        // resolvers usually do not and would only add timeouts, so ask it first.
        let lanFirst = resolverConfig.nameServers.filter { iface.subnet.contains($0) }
            + resolverConfig.nameServers.filter { !iface.subnet.contains($0) }
        let routerCandidates = RouterHostTable.candidates(subnet: iface.subnet, nameServers: resolverConfig.nameServers)
        let routerTimeout = config.timeout(ScanTimeouts.routerHostTable)
        let routerTask: Task<[RouterHost], Never>? = config.enableRouterHostTable ? Task {
            await RouterHostTable.fetch(candidates: routerCandidates, timeoutMs: routerTimeout)
        } : nil

        let services = ProbeServices(
            dns: UnicastDNS(servers: config.enableReverseDns ? lanFirst : []),
            nbns: NBNSClient(),
            neighbors: neighbors
        )
        defer { services.close() }

        // Subnet sweep.
        let targets = iface.subnet.sweepTargets(maxHosts: config.maxHostsPerInterface)
        await session.progress("Scanning \(targets.count) hosts on \(iface.address)/\(iface.prefixLength)")
        let prober = HostProber(config: config, services: services, arp: arpTable, oui: oui, session: session)
        _ = await Async.concurrentMap(targets, limit: config.parallelRequests) { ip in
            if let host = await prober.probe(ip) { await session.upsert(host) }
        }
        debug("sweep done")
        guard !Task.isCancelled else { return }

        // Multicast snapshots.
        if let mdnsTask {
            let map = await Async.withTimeout(ms: config.scaled(ScanTimeouts.mdnsAwaitBase) + mdnsBudget, fallback: [:]) { await mdnsTask.value }
            await session.progress("mDNS snapshot ready (\(map.count))")
            await session.mergeMdns(map)
            debug("mdns \(map.count)")
        }
        if let ssdpTask {
            let map = await Async.withTimeout(ms: config.scaled(ScanTimeouts.ssdpAwaitBase) + config.timeout(ScanTimeouts.ssdpFetch) * 2, fallback: [:]) { await ssdpTask.value }
            await session.progress("SSDP snapshot ready (\(map.count))")
            await session.mergeNamedSets(map, source: .ssdp)
            debug("ssdp \(map.count)")
        }
        if let nbnsBroadcastTask {
            let map = await Async.withTimeout(ms: config.scaled(ScanTimeouts.nbnsBroadcastAwaitBase), fallback: [:]) { await nbnsBroadcastTask.value }
            await session.progress("NBNS broadcast snapshot ready (\(map.count))")
            await session.mergeNamed(map, source: .nbnsBroadcast)
        }
        if let wsdTask {
            let map = await Async.withTimeout(ms: config.scaled(ScanTimeouts.wsDiscoveryAwaitBase), fallback: [:]) { await wsdTask.value }
            await session.progress("WS-Discovery snapshot ready (\(map.count))")
            await session.mergeNamed(map, source: .wsd)
        }
        if let routerTask {
            let entries = await Async.withTimeout(ms: 8000, fallback: []) { await routerTask.value }
            await session.progress("Router host table ready (\(entries.count))")
            await session.mergeRouterHosts(entries, subnet: iface.subnet)
            debug("router hosts \(entries.count)")
        }
        if let ndpTask {
            // The sweep has filled the ARP cache by now; with MACs attached, IPv6
            // neighbors land on their IPv4 host instead of becoming placeholders.
            if config.enableArpCache { await session.attachMacs(await neighbors.refresh()) }
            let before = await session.snapshot.filter { $0.ipv6 != nil }.count
            await session.mergeNdp(await ndpTask.value)
            let after = await session.snapshot.filter { $0.ipv6 != nil }.count
            await session.progress("IPv6 neighbors merged (+\(after - before))")
        } else {
            await session.progress("IPv6 neighbor scan disabled")
        }

        await session.progress("Sorting results")
        await session.finishSweep()
        let hostCount = await session.snapshot.count
        debug("sweep finished with \(hostCount) hosts")
        guard !Task.isCancelled else { return }

        // Background enrichment, all phases concurrently.
        let enrichment = Enrichment(config: config, session: session, services: services, oui: oui, searchDomains: resolverConfig.searchDomains)
        await enrichment.run()
        debug("enrichment done")
    }

    private func collectNdp() async -> [NeighborEntry] {
        let iface = configuration.interface
        ICMPPinger.shared.warmNeighbors6(interfaceIndex: iface.index)
        await Async.sleep(ms: ScanTimeouts.ndpWarmupDelay)
        var entries = await Async.blocking(ms: 2000, fallback: []) { NeighborTable.ndp(interface: iface) }
        if entries.isEmpty {
            await Async.sleep(ms: ScanTimeouts.ndpRetryDelay)
            ICMPPinger.shared.warmNeighbors6(interfaceIndex: iface.index)
            await Async.sleep(ms: ScanTimeouts.ndpWarmupDelay)
            entries = await Async.blocking(ms: 2000, fallback: []) { NeighborTable.ndp(interface: iface) }
        }
        return entries
    }
}

/// Shared multiplexed clients for one scan.
struct ProbeServices: Sendable {
    let dns: UnicastDNS
    let nbns: NBNSClient
    let neighbors: NeighborCache

    func close() {
        dns.close()
        nbns.close()
    }
}

/// ARP snapshot that is re-read at most every few hundred milliseconds, replacing
/// one `arp -n <ip>` process per host.
actor NeighborCache {
    private let interface: NetworkInterface
    private var table: [IPv4: String] = [:]
    private var readAt: ContinuousClock.Instant?
    private var inFlight: Task<[IPv4: String], Never>?

    init(interface: NetworkInterface) { self.interface = interface }

    func refresh() async -> [IPv4: String] {
        if let inFlight { return await inFlight.value }
        let iface = interface
        let task = Task { () -> [IPv4: String] in
            let entries = await Async.blocking(ms: 2000, fallback: []) { NeighborTable.arp(interface: iface) }
            var map: [IPv4: String] = [:]
            for entry in entries {
                guard let ip = IPv4(entry.address), iface.subnet.contains(ip), !ip.isMulticast,
                      ip != iface.subnet.broadcast else { continue }
                map[ip] = entry.mac
            }
            return map
        }
        inFlight = task
        let result = await task.value
        table = result
        readAt = .now
        inFlight = nil
        return result
    }

    func mac(for ip: IPv4) async -> String? {
        if let readAt, ContinuousClock.now - readAt < .milliseconds(400) { return table[ip] }
        return await refresh()[ip]
    }
}
