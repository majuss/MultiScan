import Foundation

/// Mutable observation of one address while it is being probed.
struct ProbeState {
    let address: String
    var hostname: String?
    var otherNames = OrderedSet<String>()
    var sources = OrderedSet<HostSource>()
    var mac: String?
    var vendor: String?
    var latencyMs: Double?

    var host: DiscoveredHost {
        DiscoveredHost(address: address, hostname: hostname, otherNames: otherNames, macAddress: mac, vendor: vendor, sources: sources, latencyMs: latencyMs)
    }

    /// Port of `emitIfChanged`'s guard: anything beyond a bare cached ARP entry.
    var isWorthEmitting: Bool {
        hostname != nil || !otherNames.isEmpty || mac != nil || latencyMs != nil
            || !(sources.isEmpty || sources.allSatisfy { $0 == .arp })
    }

    var hasDnsSignal: Bool { !(hostname?.isEmpty ?? true) || !otherNames.isEmpty || sources.contains(.dns) }

    /// Port of `recordName` in `_probeHost`.
    mutating func record(_ raw: String?, source: HostSource, advanced: Bool) {
        guard let clean = HostNames.clean(raw) else { return }
        if HostNames.shouldIgnoreWeak(clean, source: source, sources: sources, currentHostname: hostname) { return }
        // Generated IDs (`9d226853-…-ddcc.fritz.box`) are only kept as aliases.
        if HostNames.isOpaqueIdentifier(clean) {
            if advanced { otherNames.insert(clean) }
            sources.insert(source)
            return
        }
        var effective = clean
        if source == .dns {
            let stripped = HostNames.stripLanDomain(clean)
            if stripped != clean, !stripped.isEmpty {
                effective = stripped
                if advanced { otherNames.insert(clean) }
            }
        }
        if let current = hostname, !current.isEmpty {
            if effective != current {
                if source == .http {
                    hostname = effective
                    if advanced { otherNames.insert(current) }
                } else if source == .mdns || source == .nbns {
                    if current.contains("."), !effective.contains(".") {
                        otherNames.insert(current)
                        hostname = effective
                    } else if advanced {
                        otherNames.insert(effective)
                    }
                } else if advanced {
                    otherNames.insert(effective)
                }
            }
        } else {
            hostname = effective
        }
        sources.insert(source)
    }
}

private enum ProbeOutcome: Sendable {
    case latency(Double?)
    case tcp(Double?)
    case name(String?, HostSource)
    case names(OrderedSet<String>, HostSource)
}

/// Port of `_probeHost`.
struct HostProber: Sendable {
    let config: ScanConfiguration
    let services: ProbeServices
    let arp: [IPv4: String]
    let oui: OUILookup
    let session: ScanSession

    func probe(_ ip: IPv4) async -> DiscoveredHost? {
        if ip.octets.3 == 255 { return nil }
        let advanced = config.includeAdvancedHostnames
        var state = ProbeState(address: ip.description, mac: HostNames.normalizeMac(arp[ip]))
        // ICMP datagram sockets get no echo from our own address; we know our MAC.
        if ip == config.interface.address { state.mac = config.interface.macAddress }
        var lastEmitted: DiscoveredHost?
        var pingFailed = false

        func emitIfChanged() async {
            guard state.isWorthEmitting else { return }
            let host = state.host
            guard host != lastEmitted else { return }
            lastEmitted = host
            await session.upsert(host)
        }

        func applyLatency(_ rtt: Double?) async {
            if let rtt {
                state.sources.insert(.icmp)
                state.latencyMs = rtt
                pingFailed = false
            } else {
                pingFailed = true
            }
            if let mac = state.mac {
                state.sources.insert(.arp)
                if state.vendor == nil { state.vendor = await oui.vendor(for: mac) }
            }
            await emitIfChanged()
        }

        // Reverse DNS may gate everything else, as in the Dart implementation.
        let gateDns = config.enableReverseDns && (!config.allowReverseDnsFailure || config.requireReverseDnsForProbes)
        if gateDns {
            let name = await reverseDns(ip)
            if let name {
                state.record(name, source: .dns, advanced: advanced)
                await emitIfChanged()
            }
            if config.requireReverseDnsForProbes, name == nil { return nil }
        }
        if !config.allowPingFailure {
            let rtt = await ping(ip)
            if rtt == nil, !state.hasDnsSignal { return nil }
            await applyLatency(rtt)
        }
        guard !Task.isCancelled else { return nil }

        let config = self.config
        let services = self.services
        await withTaskGroup(of: (Int, ProbeOutcome).self) { group in
            // Negative slots apply immediately; name slots apply in Dart's fixed order.
            var order: [Int] = []
            func add(_ slot: Int, _ operation: @escaping @Sendable () async -> ProbeOutcome) {
                if slot >= 0 { order.append(slot) }
                group.addTask { (slot, await operation()) }
            }
            if config.allowPingFailure { add(-1) { .latency(await self.ping(ip)) } }
            if config.enableReverseDns, !gateDns { add(0) { .name(await self.reverseDns(ip), .dns) } }
            let eagerHttp = config.enableHttpScan && !config.deferHttpScan
            if eagerHttp {
                add(1) { .name(await HTTPProbe.shared.title(ip, includeFallbacks: config.includeAdvancedHostnames, timeoutMs: config.timeout(ScanTimeouts.httpTitle)), .http) }
            }
            if config.enableNbns { add(2) { .name(await services.nbns.name(for: ip, timeoutMs: config.pingTimeoutMs), .nbns) } }
            if config.enableSnmpNames { add(3) { .names(await SNMPProbe.names(ip, timeoutMs: config.timeout(ScanTimeouts.snmp)), .snmp) } }
            if config.enableSshBanner { add(4) { .name(await ServiceProbes.sshBannerName(ip, timeoutMs: config.timeout(ScanTimeouts.sshBanner)), .ssh) } }
            if config.enableTelnetBanner { add(5) { .name(await ServiceProbes.telnetBannerName(ip, timeoutMs: config.timeout(ScanTimeouts.telnetBanner)), .telnet) } }
            if config.enableTlsHostnames { add(6) { .name(await ServiceProbes.tlsCommonName(ip, timeoutMs: config.timeout(ScanTimeouts.tls)), .tls) } }
            if eagerHttp, config.includeAdvancedHostnames {
                add(7) { .names(await HTTPProbe.shared.hints(ip, timeoutMs: config.timeout(ScanTimeouts.httpHints)), .httpHint) }
            }

            var ready: [Int: ProbeOutcome] = [:]
            while let (slot, outcome) = await group.next() {
                switch outcome {
                case .latency(let rtt):
                    await applyLatency(rtt)
                    // TCP reachability is only the fallback when ICMP stays silent.
                    if rtt == nil, config.enableTcpReachability {
                        group.addTask { (-2, .tcp(await Self.tcpReachable(ip, config: config))) }
                    }
                case .tcp(let rtt):
                    if state.latencyMs == nil, let rtt {
                        state.sources.insert(.tcp)
                        state.latencyMs = rtt
                        await emitIfChanged()
                    }
                default:
                    ready[slot] = outcome
                }
                while let next = order.first, let outcome = ready.removeValue(forKey: next) {
                    order.removeFirst()
                    switch outcome {
                    case let .name(name, source):
                        state.record(name, source: source, advanced: advanced)
                    case let .names(names, source):
                        for name in names { state.record(name, source: source, advanced: advanced) }
                    default:
                        break
                    }
                    await emitIfChanged()
                }
            }
        }

        // MAC after network activity has warmed the ARP cache.
        if state.mac == nil, config.enableArpCache {
            state.mac = HostNames.normalizeMac(await services.neighbors.mac(for: ip))
        }
        if let mac = state.mac {
            state.sources.insert(.arp)
            if state.vendor == nil { state.vendor = await oui.vendor(for: mac) }
            await emitIfChanged()
        }

        // Drop hosts that only have weak signals and no metadata.
        let weak: Set<HostSource> = [.dns, .icmp, .icmpv6, .arp]
        let informative = state.sources.contains { !weak.contains($0) }
        if let hostname = state.hostname { state.otherNames.remove(hostname) }
        let namedByResolver = state.hostname != nil && (state.sources.contains(.mdns) || state.sources.contains(.nbns) || state.sources.contains(.dns))
        let hasSignal = state.mac != nil || informative || state.latencyMs != nil || namedByResolver || !state.otherNames.isEmpty
        guard hasSignal else { return nil }
        if pingFailed, state.latencyMs == nil, ip != config.interface.address { state.sources.insert(.offline) }
        return state.host
    }

    func ping(_ ip: IPv4) async -> Double? {
        await ICMPPinger.shared.ping(ip, timeoutMs: config.nonHostnameTimeoutMs(config.pingTimeoutMs))
    }

    /// Raw PTR against the configured servers; the system resolver is only asked
    /// when no server answered at all.
    func reverseDns(_ ip: IPv4) async -> String? {
        let timeout = config.reverseDnsTimeoutMs ?? config.timeout(ScanTimeouts.reverseDns)
        let result = await services.dns.pointer(for: ip, timeoutMs: timeout)
        if let name = HostNames.clean(result.name) { return name }
        if result.answered { return nil }
        return HostNames.clean(await SystemResolver.reverseLookup(ip, timeoutMs: timeout))
    }

    /// Probes the reachability ports in parallel; the first accepted or actively
    /// refused connection proves the host is up.
    static func tcpReachable(_ ip: IPv4, config: ScanConfiguration) async -> Double? {
        let timeoutMs = config.tcpReachabilityTimeoutMs ?? config.timeout(ScanTimeouts.tcpReachable)
        let clock = Stopwatch()
        return await withTaskGroup(of: Bool.self) { group in
            for port in config.tcpReachabilityPorts {
                group.addTask { await TCPConnection.probe(ip, port: port, timeoutMs: timeoutMs) }
            }
            for await connected in group where connected {
                group.cancelAll()
                return clock.elapsedMs
            }
            return nil
        }
    }
}
