package io.github.majuss.multiscan.core

import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.ScanPlatform
import io.github.majuss.multiscan.core.net.SystemResolver
import io.github.majuss.multiscan.core.protocols.HttpProbe
import io.github.majuss.multiscan.core.protocols.NbnsClient
import io.github.majuss.multiscan.core.protocols.ServiceProbes
import io.github.majuss.multiscan.core.protocols.SnmpProbe
import io.github.majuss.multiscan.core.protocols.UnicastDns
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** Mutable observation of one address while it is probed. */
class ProbeState(val address: String) {
    var hostname: String? = null
    val otherNames = LinkedHashSet<String>()
    val sources = LinkedHashSet<HostSource>()
    var mac: String? = null
    var vendor: String? = null
    var latencyMs: Double? = null

    fun host() = DiscoveredHost(address, hostname = hostname, otherNames = LinkedHashSet(otherNames), macAddress = mac,
        vendor = vendor, sources = LinkedHashSet(sources), latencyMs = latencyMs)

    /** Port of `emitIfChanged`'s guard: anything beyond a bare cached ARP entry. */
    val isWorthEmitting: Boolean
        get() = hostname != null || otherNames.isNotEmpty() || mac != null || latencyMs != null || sources.any { it != HostSource.ARP }

    /** Port of `recordName` in `_probeHost`. */
    fun record(raw: String?, source: HostSource, advanced: Boolean) {
        val clean = HostNames.clean(raw) ?: return
        if (HostNames.shouldIgnoreWeak(clean, source, sources, hostname)) return
        // Generated IDs (`9d226853-…-ddcc.fritz.box`) are only kept as aliases.
        if (HostNames.isOpaqueIdentifier(clean)) {
            if (advanced) otherNames += clean
            sources += source
            return
        }
        var effective = clean
        if (source == HostSource.DNS) {
            val stripped = HostNames.stripLanDomain(clean)
            if (stripped != clean && stripped.isNotEmpty()) {
                effective = stripped
                if (advanced) otherNames += clean
            }
        }
        val current = hostname
        if (current.isNullOrEmpty()) {
            hostname = effective
        } else if (effective != current) {
            when {
                source == HostSource.HTTP -> {
                    hostname = effective
                    if (advanced) otherNames += current
                }
                source == HostSource.MDNS || source == HostSource.NBNS ->
                    if ('.' in current && '.' !in effective) { otherNames += current; hostname = effective } else if (advanced) otherNames += effective
                advanced -> otherNames += effective
            }
        }
        sources += source
    }
}

class ProbeServices(val dns: UnicastDns, val nbns: NbnsClient, val neighbors: NeighborCache) : AutoCloseable {
    override fun close() {
        dns.close()
        nbns.close()
    }
}

/** ARP snapshot re-read at most every few hundred ms instead of once per host. */
class NeighborCache(private val platform: ScanPlatform, private val config: ScanConfiguration) {
    private val mutex = Mutex()
    private var table: Map<IPv4, String> = emptyMap()
    private var readAt = 0L

    suspend fun refresh(): Map<IPv4, String> = mutex.withLock { readLocked() }

    suspend fun mac(ip: IPv4): String? = mutex.withLock {
        if (System.nanoTime() - readAt < 400_000_000L) table[ip] else readLocked()[ip]
    }

    private suspend fun readLocked(): Map<IPv4, String> {
        val iface = config.iface
        val raw = blockingWithTimeout(2000) { platform.arpTable(iface) }.orEmpty()
        table = raw.filterKeys { it in iface.subnet && !it.isMulticast && it != iface.subnet.broadcast }
            .mapNotNull { (ip, mac) -> HostNames.normalizeMac(mac)?.let { ip to it } }.toMap()
        readAt = System.nanoTime()
        return table
    }
}

/** Port of `_probeHost`: all probes for one address run concurrently, names apply in Dart order. */
class HostProber(
    private val config: ScanConfiguration,
    private val platform: ScanPlatform,
    private val services: ProbeServices,
    private val arp: Map<IPv4, String>,
    private val oui: OuiLookup,
    private val session: ScanSession,
) {
    suspend fun probe(ip: IPv4): DiscoveredHost? = coroutineScope {
        if (ip.octets[3] == 255) return@coroutineScope null
        val advanced = config.includeAdvancedHostnames
        val state = ProbeState(ip.toString())
        state.mac = HostNames.normalizeMac(arp[ip])
        if (ip == config.iface.address) state.mac = config.iface.macAddress
        val lock = Mutex()
        var lastEmitted: DiscoveredHost? = null
        var pingFailed = false

        suspend fun emitIfChanged() {
            if (!state.isWorthEmitting) return
            val host = state.host()
            if (host == lastEmitted) return
            lastEmitted = host
            session.upsert(host)
        }

        suspend fun applyLatency(rtt: Double?) {
            if (rtt != null) {
                state.sources += HostSource.ICMP
                state.latencyMs = rtt
                pingFailed = false
            } else {
                pingFailed = true
            }
            state.mac?.let { mac ->
                state.sources += HostSource.ARP
                if (state.vendor == null) state.vendor = oui.vendor(mac)
            }
            emitIfChanged()
        }

        val gateDns = config.enableReverseDns && (!config.allowReverseDnsFailure || config.requireReverseDnsForProbes)
        if (gateDns) {
            val name = reverseDns(ip)
            if (name != null) {
                state.record(name, HostSource.DNS, advanced)
                emitIfChanged()
            }
            if (config.requireReverseDnsForProbes && name == null) return@coroutineScope null
        }
        if (!config.allowPingFailure) {
            val rtt = ping(ip)
            if (rtt == null && state.hostname.isNullOrEmpty() && state.otherNames.isEmpty() && HostSource.DNS !in state.sources) {
                return@coroutineScope null
            }
            applyLatency(rtt)
        }

        // Latency (ICMP, then TCP fallback) applies as soon as it is known.
        val reachability = launch {
            if (!config.allowPingFailure) return@launch
            val rtt = ping(ip)
            lock.withLock { applyLatency(rtt) }
            if (rtt == null && config.enableTcpReachability) {
                val tcp = ServiceProbes.tcpReachable(ip, config.tcpReachabilityPorts, config.tcpReachabilityTimeoutMs ?: config.timeout(ScanTimeouts.TCP_REACHABLE))
                if (tcp != null) lock.withLock {
                    if (state.latencyMs == null) {
                        state.sources += HostSource.TCP
                        state.latencyMs = tcp
                        emitIfChanged()
                    }
                }
            }
        }

        // Name probes start together and are recorded in the Dart order.
        val eagerHttp = config.enableHttpScan && !config.deferHttpScan
        val names = buildList {
            if (config.enableReverseDns && !gateDns) add(HostSource.DNS to async { listOfNotNull(reverseDns(ip)) })
            if (eagerHttp) add(HostSource.HTTP to async { listOfNotNull(HttpProbe.title(ip, advanced, config.timeout(ScanTimeouts.HTTP_TITLE))) })
            if (config.enableNbns) add(HostSource.NBNS to async { listOfNotNull(services.nbns.name(ip, config.pingTimeoutMs)) })
            if (config.enableSnmpNames) add(HostSource.SNMP to async { SnmpProbe.names(ip, config.timeout(ScanTimeouts.SNMP)).toList() })
            if (config.enableSshBanner) add(HostSource.SSH to async { listOfNotNull(ServiceProbes.sshBannerName(ip, config.timeout(ScanTimeouts.SSH_BANNER))) })
            if (config.enableTelnetBanner) add(HostSource.TELNET to async { listOfNotNull(ServiceProbes.telnetBannerName(ip, config.timeout(ScanTimeouts.TELNET_BANNER))) })
            if (config.enableTlsHostnames) add(HostSource.TLS to async { listOfNotNull(ServiceProbes.tlsCommonName(ip, config.timeout(ScanTimeouts.TLS))) })
            if (eagerHttp && advanced) add(HostSource.HTTP_HINT to async { HttpProbe.hints(ip, config.timeout(ScanTimeouts.HTTP_HINTS)).toList() })
        }
        for ((source, deferred) in names) {
            val found = deferred.await()
            lock.withLock {
                found.forEach { state.record(it, source, advanced) }
                emitIfChanged()
            }
        }
        reachability.join()

        lock.withLock {
            if (state.mac == null && config.enableArpCache) state.mac = HostNames.normalizeMac(services.neighbors.mac(ip))
            state.mac?.let { mac ->
                state.sources += HostSource.ARP
                if (state.vendor == null) state.vendor = oui.vendor(mac)
                emitIfChanged()
            }
            val weak = setOf(HostSource.DNS, HostSource.ICMP, HostSource.ICMPV6, HostSource.ARP)
            val informative = state.sources.any { it !in weak }
            state.hostname?.let(state.otherNames::remove)
            val namedByResolver = state.hostname != null &&
                (HostSource.MDNS in state.sources || HostSource.NBNS in state.sources || HostSource.DNS in state.sources)
            val hasSignal = state.mac != null || informative || state.latencyMs != null || namedByResolver || state.otherNames.isNotEmpty()
            if (!hasSignal) return@coroutineScope null
            if (pingFailed && state.latencyMs == null && ip != config.iface.address) state.sources += HostSource.OFFLINE
            state.host()
        }
    }

    suspend fun ping(ip: IPv4): Double? = platform.pinger.ping(ip, config.nonHostnameTimeoutMs(config.pingTimeoutMs))

    /** Raw PTR against the configured servers; the system resolver only if none answered. */
    suspend fun reverseDns(ip: IPv4): String? {
        val timeout = config.reverseDnsTimeoutMs ?: config.timeout(ScanTimeouts.REVERSE_DNS)
        val result = services.dns.pointer(ip, timeout)
        HostNames.clean(result.name)?.let { return it }
        if (result.answered) return null
        return HostNames.clean(blockingWithTimeout(timeout) { SystemResolver.reverseLookup(ip) })
    }
}
