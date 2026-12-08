package io.github.majuss.multiscan.core

import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.NeighborEntry
import io.github.majuss.multiscan.core.net.ScanPlatform
import io.github.majuss.multiscan.core.net.SystemResolver
import io.github.majuss.multiscan.core.protocols.HttpProbe
import io.github.majuss.multiscan.core.protocols.LlmnrClient
import io.github.majuss.multiscan.core.protocols.MdnsClient
import io.github.majuss.multiscan.core.protocols.MdnsInfo
import io.github.majuss.multiscan.core.protocols.NbnsClient
import io.github.majuss.multiscan.core.protocols.RouterHostTable
import io.github.majuss.multiscan.core.protocols.SsdpDiscovery
import io.github.majuss.multiscan.core.protocols.UnicastDns
import io.github.majuss.multiscan.core.protocols.WsDiscovery
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.buffer
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Runs one LAN scan, mirroring the staged flow of the Flutter `LanScannerCore.scan`:
 * neighbor caches → multicast listeners → subnet sweep → merges → background
 * enrichment. The flow completes when enrichment is done; cancelling collection
 * cancels the scan.
 */
class LanScanner(private val config: ScanConfiguration, private val platform: ScanPlatform, private val oui: OuiLookup) {
    /**
     * Runs on [Dispatchers.Default] whatever the collector's context: socket calls on
     * Android's main thread throw `NetworkOnMainThreadException`.
     */
    fun events(): Flow<ScanEvent> = channelFlow {
        val session = ScanSession(config.includeAdvancedHostnames, oui) { trySend(it) }
        platform.acquireMulticastLock().use { run(session) }
    }.buffer(Channel.UNLIMITED).flowOn(Dispatchers.Default)

    private fun debug(start: Long, message: String) {
        if (config.debugTiming) println("[LanScanner] %6d ms  %s".format((System.nanoTime() - start) / 1_000_000, message))
    }

    private suspend fun run(session: ScanSession) = coroutineScope {
        val start = System.nanoTime()
        val iface = config.iface
        session.progress("Collecting interfaces")
        session.progress("Interfaces ready (1)")
        debug(start, "interface ${iface.name} ${iface.address}/${iface.prefixLength} parallel=${config.parallelRequests} factor=${config.timeoutFactor}")

        val ndp: Deferred<List<NeighborEntry>>? = if (config.enableNdp) async { collectNdp() } else null
        if (config.enableNdp) session.progress("Collecting IPv6 neighbors")

        val neighbors = NeighborCache(platform, config)
        var arp = emptyMap<IPv4, String>()
        if (config.enableArpCache) {
            session.progress("Reading ARP cache")
            arp = neighbors.refresh()
            session.progress("ARP cache ready (${arp.size})")
            session.mergeArp(arp)
        } else {
            session.progress("ARP cache disabled")
        }

        val mdnsBudget = (config.mdnsListenWindowMs * 4).coerceIn(800, 2000)
        val mdns = if (config.enableMdns) async {
            MdnsClient(iface).use { it.discover(config.mdnsListenWindowMs, mdnsBudget, config.enableIpv6Discovery) }
        } else null
        if (mdns != null) session.progress("Listening for mDNS")
        val ssdp = if (config.enableSsdp) async { SsdpDiscovery.discover(config) } else null
        if (ssdp != null) session.progress("Listening for SSDP")
        val nbnsBroadcast = if (config.enableNbns && config.enableNbnsBroadcast) async {
            NbnsClient.broadcast(iface, config.timeout(ScanTimeouts.NBNS_BROADCAST_LISTEN))
        } else null
        if (nbnsBroadcast != null) session.progress("Listening for NBNS broadcast")
        val wsd = if (config.enableWsDiscovery) async { WsDiscovery.discover(config) } else null
        if (wsd != null) session.progress("Listening for WS-Discovery")

        session.progress("Collecting DNS servers")
        val dnsConfig = platform.dnsConfiguration()
        // The LAN's own resolver knows PTR records for local addresses; a VPN's
        // resolvers usually do not and would only add timeouts, so ask it first.
        val servers = dnsConfig.nameServers.filter { it in iface.subnet } + dnsConfig.nameServers.filterNot { it in iface.subnet }
        debug(start, "dns servers $servers domains ${dnsConfig.searchDomains}")

        val router = if (config.enableRouterHostTable) async {
            RouterHostTable.fetch(RouterHostTable.candidates(iface.subnet, dnsConfig.nameServers), config.timeout(ScanTimeouts.ROUTER_HOST_TABLE))
        } else null

        ProbeServices(UnicastDns(if (config.enableReverseDns) servers else emptyList()), NbnsClient(), neighbors).use { services ->
            val targets = iface.subnet.sweepTargets(config.maxHostsPerInterface)
            session.progress("Scanning ${targets.size} hosts on ${iface.address}/${iface.prefixLength}")
            val prober = HostProber(config, platform, services, arp, oui, session)
            concurrentMap(targets, config.parallelRequests) { ip -> prober.probe(ip)?.let { session.upsert(it) } }
            debug(start, "sweep done")

            mdns?.let {
                val map = withTimeoutOrNull(config.scaled(ScanTimeouts.MDNS_AWAIT_BASE).toLong() + mdnsBudget) { it.await() }.orEmpty()
                session.progress("mDNS snapshot ready (${map.size})")
                session.mergeMdns(map)
            }
            ssdp?.let {
                val map = withTimeoutOrNull(config.scaled(ScanTimeouts.SSDP_AWAIT_BASE).toLong() + config.timeout(ScanTimeouts.SSDP_FETCH) * 2) { it.await() }.orEmpty()
                session.progress("SSDP snapshot ready (${map.size})")
                session.mergeNamedSets(map, HostSource.SSDP)
            }
            nbnsBroadcast?.let {
                val map = withTimeoutOrNull(config.scaled(ScanTimeouts.NBNS_BROADCAST_AWAIT_BASE).toLong()) { it.await() }.orEmpty()
                session.progress("NBNS broadcast snapshot ready (${map.size})")
                session.mergeNamed(map, HostSource.NBNS_BROADCAST)
            }
            wsd?.let {
                val map = withTimeoutOrNull(config.scaled(ScanTimeouts.WSD_AWAIT_BASE).toLong()) { it.await() }.orEmpty()
                session.progress("WS-Discovery snapshot ready (${map.size})")
                session.mergeNamed(map, HostSource.WSD)
            }
            router?.let {
                val entries = withTimeoutOrNull(8000) { it.await() }.orEmpty()
                session.progress("Router host table ready (${entries.size})")
                session.mergeRouterHosts(entries, iface.subnet)
                debug(start, "router hosts ${entries.size}")
            }
            if (ndp != null) {
                // The sweep has filled the ARP cache; with MACs attached, IPv6 neighbors
                // land on their IPv4 host instead of becoming placeholders.
                if (config.enableArpCache) session.attachMacs(neighbors.refresh())
                val before = session.snapshot().count { it.ipv6 != null }
                session.mergeNdp(ndp.await())
                session.progress("IPv6 neighbors merged (+${session.snapshot().count { it.ipv6 != null } - before})")
            } else {
                session.progress("IPv6 neighbor scan disabled")
            }
            session.progress("Sorting results")
            session.finishSweep()
            debug(start, "sweep finished with ${session.snapshot().size} hosts")

            Enrichment(config, platform, session, services, oui, dnsConfig.searchDomains).run()
            debug(start, "enrichment done")
        }
    }

    private suspend fun collectNdp(): List<NeighborEntry> {
        val iface = config.iface
        platform.pinger.warmNeighbors6(iface.index)
        delay(ScanTimeouts.NDP_WARMUP_DELAY)
        var entries = blockingWithTimeout(2000) { platform.ndpTable(iface) }.orEmpty()
        if (entries.isEmpty()) {
            delay(ScanTimeouts.NDP_RETRY_DELAY)
            platform.pinger.warmNeighbors6(iface.index)
            delay(ScanTimeouts.NDP_WARMUP_DELAY)
            entries = blockingWithTimeout(2000) { platform.ndpTable(iface) }.orEmpty()
        }
        return entries
    }
}

/** Background refresh phases (`_schedule*Refresh`), run concurrently after the sweep. */
private class Enrichment(
    private val config: ScanConfiguration,
    private val platform: ScanPlatform,
    private val session: ScanSession,
    private val services: ProbeServices,
    private val oui: OuiLookup,
    private val searchDomains: List<String>,
) {
    suspend fun run() = coroutineScope {
        val hosts = session.snapshot()
        if (config.enableIpv6Ping) launch { ipv6Ping(hosts) }
        if (config.enableArpCache) launch { macRefresh() }
        if (config.enableReverseDns || config.enableNbns) launch { hostnameRefresh(hosts) }
        if (config.enableLlmnr) launch { llmnrRefresh(hosts) }
        if (config.enableMdnsReverse) launch { mdnsReverseRefresh(hosts) }
        if (config.enableDnsSearchDomain && searchDomains.isNotEmpty()) {
            launch { dnsSuffixRefresh(hosts) }
            launch { dnsSrvRefresh() }
        }
        if (config.enableHttpScan && config.deferHttpScan) launch { httpRefresh(hosts) }
    }

    private fun ipv4Targets(hosts: List<DiscoveredHost>) = hosts.mapNotNull { h -> h.ipv4?.let(IPv4::parse)?.let { h.address to it } }

    private suspend fun ipv6Ping(hosts: List<DiscoveredHost>) {
        val targets = hosts.mapNotNull { h -> h.displayIpv6?.let { h.address to it } }
        val timeout = config.nonHostnameTimeoutMs(config.pingTimeoutMs)
        val results = concurrentMap(targets, 16) { platform.pinger.ping6(it.second, config.iface.index, timeout) }
        targets.zip(results).forEach { (target, rtt) ->
            if (rtt != null) session.mutate(target.first) {
                it.copy(latencyMs = it.latencyMs ?: rtt, sources = it.sources + HostSource.ICMPV6 - HostSource.OFFLINE)
            }
        }
    }

    private suspend fun macRefresh() {
        val table = services.neighbors.refresh()
        session.mergeArp(table)
        session.attachMacs(table)
        session.dedupeByMac()
    }

    private suspend fun hostnameRefresh(hosts: List<DiscoveredHost>) {
        val advanced = config.includeAdvancedHostnames
        val dnsTimeout = config.timeout(ScanTimeouts.HOSTNAME_REFRESH_REVERSE_DNS)
        val results = concurrentMap(ipv4Targets(hosts), 16) { (address, ip) ->
            coroutineScope {
                val dns = async { if (config.enableReverseDns) reverseLookup(ip, dnsTimeout) else null }
                val nbns = async { if (config.enableNbns) services.nbns.name(ip, config.pingTimeoutMs) else null }
                Triple(address, dns.await(), nbns.await())
            }
        }
        for ((address, dnsName, nbnsName) in results) {
            session.mutate(address) { host ->
                var hostname = host.hostname
                val otherNames = LinkedHashSet(host.otherNames)
                val sources = LinkedHashSet(host.sources)
                HostNames.clean(dnsName)?.let { raw ->
                    val name = HostNames.stripLanDomain(raw)
                    if (name.isNotEmpty()) {
                        if (raw != name && advanced) otherNames += raw
                        val current = hostname
                        if (current.isNullOrEmpty()) hostname = name
                        else if ('.' in current && '.' !in name) { otherNames += current; hostname = name }
                        else if (name != current && advanced) otherNames += name
                        sources += HostSource.DNS
                    }
                }
                HostNames.clean(nbnsName)?.let { name ->
                    if (hostname.isNullOrEmpty()) hostname = name else if (name != hostname && advanced) otherNames += name
                    sources += HostSource.NBNS
                }
                hostname?.let(otherNames::remove)
                host.copy(hostname = hostname, otherNames = otherNames, sources = sources)
            }
        }
    }

    /** LAN resolver first; the system resolver only when no configured server answered. */
    private suspend fun reverseLookup(ip: IPv4, timeoutMs: Int): String? {
        val result = services.dns.pointer(ip, timeoutMs)
        if (result.answered) return result.name
        return blockingWithTimeout(timeoutMs) { SystemResolver.reverseLookup(ip) }
    }

    private suspend fun llmnrRefresh(hosts: List<DiscoveredHost>) {
        LlmnrClient(config.iface).use { client ->
            val targets = ipv4Targets(hosts)
            val names = concurrentMap(targets, 24) { client.pointer(it.second, config.timeout(ScanTimeouts.LLMNR)) }
            targets.zip(names).forEach { (target, name) -> session.applyRefreshName(name, HostSource.LLMNR, target.first) }
        }
    }

    private suspend fun mdnsReverseRefresh(hosts: List<DiscoveredHost>) {
        val targets = ipv4Targets(hosts)
        if (targets.isEmpty()) return
        MdnsClient(config.iface).use { client ->
            val names = client.reverse(targets.map { it.second }, config.timeout(ScanTimeouts.MDNS_REVERSE))
            targets.forEach { (address, ip) -> session.applyRefreshName(names[ip], HostSource.MDNS_REVERSE, address) }
        }
    }

    private suspend fun dnsSuffixRefresh(hosts: List<DiscoveredHost>) {
        val timeout = config.scaled(ScanTimeouts.DNS_SUFFIX_LOOKUP_BASE)
        val candidates = hosts.filter { !it.hostname.isNullOrEmpty() && '.' !in it.hostname }
        val matches = concurrentMap(candidates, 16) { host ->
            searchDomains.map { "${host.hostname}.$it" }.filter { fqdn ->
                val addresses = blockingWithTimeout(timeout) { SystemResolver.lookup(fqdn) }.orEmpty()
                addresses.any { it == host.ipv4 || it == host.ipv6 }
            }
        }
        candidates.zip(matches).filter { it.second.isNotEmpty() }.forEach { (host, fqdns) ->
            session.mutate(host.address) { it.copy(otherNames = it.otherNames + fqdns, sources = it.sources + HostSource.DNS_SUFFIX) }
        }
    }

    private suspend fun dnsSrvRefresh() {
        for (domain in searchDomains) for (service in listOf("_http._tcp", "_https._tcp", "_ssh._tcp", "_smb._tcp")) {
            for (record in services.dns.service("$service.$domain", config.timeout(ScanTimeouts.DNS_SRV_QUERY))) {
                if (record.target.isEmpty()) continue
                val addresses = blockingWithTimeout(config.scaled(ScanTimeouts.DNS_SRV_LOOKUP_BASE)) { SystemResolver.lookup(record.target) }.orEmpty()
                addresses.forEach { address ->
                    session.mutate(address) { it.copy(otherNames = it.otherNames + record.target, sources = it.sources + HostSource.DNS_SRV) }
                }
            }
        }
    }

    private suspend fun httpRefresh(hosts: List<DiscoveredHost>) {
        val advanced = config.includeAdvancedHostnames
        val targets = ipv4Targets(hosts)
        val results = concurrentMap(targets, config.parallelRequests.coerceIn(4, 8)) { (address, ip) ->
            Triple(
                address,
                HttpProbe.title(ip, advanced, config.timeout(ScanTimeouts.HTTP_TITLE)),
                if (advanced) HttpProbe.hints(ip, config.timeout(ScanTimeouts.HTTP_HINTS)) else emptySet(),
            )
        }
        for ((address, title, hints) in results) {
            if (title == null && hints.isEmpty()) continue
            session.mutate(address) { host ->
                val state = ProbeState(address).apply {
                    hostname = host.hostname
                    otherNames += host.otherNames
                    sources += host.sources
                }
                state.record(title, HostSource.HTTP, advanced)
                hints.forEach { state.record(it, HostSource.HTTP_HINT, advanced) }
                state.hostname?.let(state.otherNames::remove)
                host.copy(hostname = state.hostname, otherNames = LinkedHashSet(state.otherNames), sources = LinkedHashSet(state.sources))
            }
        }
    }
}
