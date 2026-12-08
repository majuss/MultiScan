package io.github.majuss.multiscan.core

import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.NeighborEntry
import io.github.majuss.multiscan.core.net.IPv4Subnet
import io.github.majuss.multiscan.core.protocols.MdnsInfo
import io.github.majuss.multiscan.core.protocols.RouterHost
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Owns the host list of one scan. Every mutation goes through the mutex, so background
 * phases merge into the current state instead of overwriting each other.
 */
class ScanSession(private val advanced: Boolean, private val oui: OuiLookup, private val emit: (ScanEvent) -> Unit) {
    private val mutex = Mutex()
    private val hosts = mutableListOf<DiscoveredHost>()
    private val index = mutableMapOf<String, Int>()

    suspend fun snapshot(): List<DiscoveredHost> = mutex.withLock { hosts.toList() }

    fun progress(message: String) = emit(ScanEvent.Progress(message))

    suspend fun finishSweep() = mutex.withLock {
        hosts.sortWith(compareBy({ it.ipv4SortKey }, { it.address }))
        rebuildIndex()
        emit(ScanEvent.SweepFinished(hosts.toList()))
    }

    suspend fun upsert(host: DiscoveredHost) = mutex.withLock { upsertLocked(host) }

    /** Applies [transform] to the current state of a host; emits when it changed. */
    suspend fun mutate(address: String, transform: (DiscoveredHost) -> DiscoveredHost) = mutex.withLock { mutateLocked(address, transform) }

    private fun upsertLocked(host: DiscoveredHost) {
        val i = index[host.address]
        if (i == null) {
            index[host.address] = hosts.size
            hosts += host
            emit(ScanEvent.Host(host))
        } else {
            val merged = HostMerge.merge(hosts[i], host)
            if (merged != hosts[i]) {
                hosts[i] = merged
                emit(ScanEvent.Host(merged))
            }
        }
    }

    private fun mutateLocked(address: String, transform: (DiscoveredHost) -> DiscoveredHost) {
        val i = index[address] ?: return
        val updated = transform(hosts[i])
        if (updated != hosts[i]) {
            hosts[i] = updated
            emit(ScanEvent.Host(updated))
        }
    }

    private fun rebuildIndex() {
        index.clear()
        hosts.forEachIndexed { i, h -> index[h.address] = i }
    }

    // Merges (ports of the Dart `_merge*` helpers)

    /** Adds ARP neighbors the sweep did not produce. */
    suspend fun mergeArp(table: Map<IPv4, String>) = mutex.withLock {
        for ((ip, mac) in table.entries.sortedBy { it.key }) {
            if (index[ip.toString()] != null || ip.isMulticast) continue
            upsertLocked(DiscoveredHost(ip.toString(), macAddress = mac, vendor = oui.vendor(mac), sources = setOf(HostSource.ARP)))
        }
    }

    /**
     * Merges the router's host table: names (reverse DNS on routers often has gaps) and
     * MACs for hosts we see, plus hosts the router reports active that the sweep missed.
     * Generated IDs never become the display name.
     */
    suspend fun mergeRouterHosts(entries: List<RouterHost>, subnet: IPv4Subnet) = mutex.withLock {
        for (entry in entries) {
            if (entry.ip !in subnet) continue
            val address = entry.ip.toString()
            val name = HostNames.clean(entry.name)?.let(HostNames::stripLanDomain)?.takeIf(String::isNotEmpty)
            val vendor = oui.vendor(entry.mac)
            if (index[address] == null) {
                if (!entry.active || (name == null && entry.mac == null)) continue
                val opaque = name?.let(HostNames::isOpaqueIdentifier) ?: false
                upsertLocked(DiscoveredHost(address, hostname = if (opaque) null else name,
                    otherNames = if (opaque && advanced) setOf(name!!) else emptySet(),
                    macAddress = entry.mac, vendor = vendor, sources = setOf(HostSource.ROUTER)))
                continue
            }
            mutateLocked(address) { host ->
                var updated = host
                if (updated.macAddress == null && entry.mac != null) updated = updated.copy(macAddress = entry.mac, vendor = updated.vendor ?: vendor)
                if (name != null) updated = updated.withName(name, advanced)
                updated.copy(sources = updated.sources + HostSource.ROUTER)
            }
        }
    }

    /** Gives hosts without a MAC the one from a fresh ARP read. */
    suspend fun attachMacs(table: Map<IPv4, String>) = mutex.withLock {
        for (host in hosts.toList()) {
            if (host.macAddress != null) continue
            val mac = host.ipv4?.let(IPv4::parse)?.let(table::get) ?: continue
            mutateLocked(host.address) { it.copy(macAddress = mac, vendor = oui.vendor(mac) ?: it.vendor, sources = it.sources + HostSource.ARP) }
        }
    }

    suspend fun mergeMdns(map: Map<String, MdnsInfo>) = mutex.withLock {
        for ((address, info) in map.entries.sortedBy { it.key }) {
            val friendly = info.aliases.firstOrNull { !HostNames.isOpaqueIdentifier(it) }
            // A generated ID (`9d22…-…ddcc.local`) is replaced by the friendly name.
            val raw = HostNames.clean(info.name)?.let { if (HostNames.isOpaqueIdentifier(it)) HostNames.clean(friendly) else it }
            val cleanName = raw?.let(HostNames::stripLanDomain)
            val existing = index[address]?.let { hosts[it] }
            val otherNames = LinkedHashSet(existing?.otherNames.orEmpty())
            if (raw != null && raw != cleanName && advanced) otherNames += raw
            var hostname = cleanName
            val existingName = existing?.hostname?.takeIf(String::isNotEmpty)
            if (existingName != null) {
                hostname = when {
                    HostNames.isWeak(existingName) -> cleanName ?: existingName
                    cleanName != null && cleanName != existingName ->
                        if ('.' in existingName && '.' !in cleanName) { otherNames += existingName; cleanName } else { otherNames += cleanName; existingName }
                    else -> existingName
                }
            }
            for (alias in info.aliases) HostNames.clean(alias)?.let(HostNames::stripLanDomain)?.takeIf(String::isNotEmpty)?.let(otherNames::add)
            hostname?.let(otherNames::remove)
            if (existing != null) {
                mutateLocked(address) { it.copy(hostname = hostname, otherNames = otherNames, ipv6 = info.ipv6 ?: it.ipv6, sources = it.sources + HostSource.MDNS) }
            } else {
                upsertLocked(DiscoveredHost(address, ipv6 = info.ipv6, hostname = hostname, otherNames = otherNames, sources = setOf(HostSource.MDNS)))
            }
        }
    }

    suspend fun mergeNamed(names: Map<IPv4, String>, source: HostSource) = mutex.withLock {
        for ((ip, name) in names.entries.sortedBy { it.key }) {
            val clean = HostNames.clean(name) ?: continue
            val address = ip.toString()
            if (index[address] == null) {
                upsertLocked(DiscoveredHost(address, hostname = clean, sources = setOf(source)))
                continue
            }
            mutateLocked(address) { host ->
                var hostname = host.hostname
                var otherNames = host.otherNames
                if (hostname.isNullOrEmpty()) hostname = clean else if (clean != hostname) otherNames = otherNames + clean
                host.copy(hostname = hostname, otherNames = otherNames - hostname!!, sources = host.sources + source)
            }
        }
    }

    suspend fun mergeNamedSets(names: Map<IPv4, Set<String>>, source: HostSource) = mutex.withLock {
        for ((ip, set) in names.entries.sortedBy { it.key }) {
            val cleaned = LinkedHashSet(set.mapNotNull(HostNames::clean))
            val primary = cleaned.firstOrNull() ?: continue
            val address = ip.toString()
            if (index[address] == null) {
                upsertLocked(DiscoveredHost(address, hostname = primary, otherNames = cleaned - primary, sources = setOf(source)))
                continue
            }
            mutateLocked(address) { host ->
                var hostname = host.hostname
                val otherNames = LinkedHashSet(host.otherNames)
                for (name in cleaned) {
                    if (hostname.isNullOrEmpty()) hostname = name else if (name != hostname) otherNames += name
                }
                hostname?.let(otherNames::remove)
                host.copy(hostname = hostname, otherNames = otherNames, sources = host.sources + source)
            }
        }
    }

    /** Attaches IPv6 neighbors by MAC, fills MACs by IPv6, adds the rest as IPv6-only entries. */
    suspend fun mergeNdp(entries: List<NeighborEntry>) {
        if (entries.isEmpty()) return
        mutex.withLock {
            val ordered = entries.sortedBy { if (it.address.lowercase().startsWith("fe80")) 1 else 0 }
            val byMac = ordered.groupBy { it.mac.lowercase() }
            val matchedMacs = mutableSetOf<String>()
            for (host in hosts.toList()) {
                val mac = host.macAddress?.lowercase() ?: continue
                val first = byMac[mac]?.firstOrNull() ?: continue
                matchedMacs += mac
                if (host.ipv6 == first.address && HostSource.NDP in host.sources) continue
                mutateLocked(host.address) { it.copy(ipv6 = first.address, sources = it.sources + HostSource.NDP) }
            }
            val byIpv6 = hosts.filter { !it.ipv6.isNullOrEmpty() }.associate { it.ipv6!! to it.address }
            for (entry in ordered) {
                if (entry.mac.lowercase() in matchedMacs) continue
                val address = byIpv6[entry.address]
                if (address != null) {
                    if (hosts[index[address]!!].macAddress == null) {
                        val vendor = oui.vendor(entry.mac)
                        mutateLocked(address) { it.copy(macAddress = entry.mac, vendor = vendor ?: it.vendor, sources = it.sources + HostSource.NDP) }
                    }
                    continue
                }
                if (index[entry.address] != null) continue
                upsertLocked(DiscoveredHost(entry.address, ipv6 = entry.address, macAddress = entry.mac, vendor = oui.vendor(entry.mac), sources = setOf(HostSource.NDP)))
            }
            dedupeByMacLocked()
        }
    }

    suspend fun dedupeByMac() = mutex.withLock { dedupeByMacLocked() }

    /** Folds IPv6-only placeholders into the IPv4 host with the same MAC; distinct IPv4 hosts stay. */
    private fun dedupeByMacLocked() {
        val removed = sortedSetOf<Int>()
        hosts.withIndex().filter { !it.value.macAddress.isNullOrEmpty() }.groupBy { it.value.macAddress!!.lowercase() }.values.forEach { group ->
            if (group.size < 2) return@forEach
            val placeholders = group.filter { it.value.isIpv6Only }.map { it.index }
            if (placeholders.isEmpty()) return@forEach
            val primary = group.firstOrNull { !it.value.isIpv6Only }?.index ?: placeholders.first()
            var merged = hosts[primary].copy(sources = hosts[primary].sources + HostSource.NDP)
            for (i in placeholders) {
                if (i == primary) continue
                val other = hosts[i]
                merged = merged.copy(
                    ipv6 = merged.ipv6 ?: other.ipv6 ?: other.address,
                    hostname = merged.hostname ?: other.hostname,
                    vendor = merged.vendor ?: other.vendor,
                    latencyMs = merged.latencyMs ?: other.latencyMs,
                    sources = merged.sources + other.sources,
                    otherNames = merged.otherNames + other.otherNames,
                )
                removed += i
            }
            merged = merged.copy(otherNames = merged.hostname?.let { merged.otherNames - it } ?: merged.otherNames)
            hosts[primary] = merged
            emit(ScanEvent.Host(merged))
        }
        if (removed.isEmpty()) return
        for (i in removed.descendingSet()) {
            emit(ScanEvent.Removed(hosts[i].address))
            hosts.removeAt(i)
        }
        rebuildIndex()
    }

    /** LLMNR/mDNS-reverse rule: a short name replaces an FQDN, otherwise the name becomes an alias. */
    suspend fun applyRefreshName(rawName: String?, source: HostSource, address: String) {
        val raw = HostNames.clean(rawName) ?: return
        val name = HostNames.stripLanDomain(raw).takeIf(String::isNotEmpty) ?: return
        mutate(address) { host ->
            val otherNames = LinkedHashSet(host.otherNames)
            if (raw != name && advanced) otherNames += raw
            var hostname = host.hostname
            if (!hostname.isNullOrEmpty()) {
                if ('.' in hostname && '.' !in name) {
                    otherNames += hostname
                    hostname = name
                } else if (name != hostname) {
                    otherNames += name
                }
            } else {
                hostname = name
            }
            otherNames.remove(hostname)
            host.copy(hostname = hostname, otherNames = otherNames, sources = host.sources + source)
        }
    }
}

/**
 * Adopts [name] as display name when there is none (or only a weak or generated one);
 * otherwise keeps it as an alias unless it differs only in case.
 */
fun DiscoveredHost.withName(name: String, advanced: Boolean): DiscoveredHost {
    val current = hostname.orEmpty()
    val otherNames = LinkedHashSet(otherNames)
    var hostname = hostname
    if (current.isEmpty() || HostNames.isWeak(current) || (HostNames.isOpaqueIdentifier(current) && !HostNames.isOpaqueIdentifier(name))) {
        if (current.isNotEmpty() && advanced) otherNames += current
        hostname = name
    } else if (!current.equals(name, ignoreCase = true) && otherNames.none { it.equals(name, ignoreCase = true) } &&
        (advanced || !HostNames.isOpaqueIdentifier(name))
    ) {
        otherNames += name
    }
    hostname?.let(otherNames::remove)
    return copy(hostname = hostname, otherNames = otherNames)
}
