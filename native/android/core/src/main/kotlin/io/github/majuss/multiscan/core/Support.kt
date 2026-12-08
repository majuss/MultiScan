package io.github.majuss.multiscan.core

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeoutOrNull
import java.io.InputStream

/** Ordered concurrent map with at most [limit] operations in flight. */
suspend fun <S, T> concurrentMap(items: List<S>, limit: Int, transform: suspend (S) -> T): List<T> = coroutineScope {
    val permits = Semaphore(limit.coerceAtLeast(1))
    items.map { item -> async { permits.withPermit { transform(item) } } }.map { it.await() }
}

/**
 * Pool for blocking calls (system resolver, HTTP, banners). Wider than the default
 * 64-thread IO view because a sweep keeps many slow lookups in flight.
 */
val BlockingIo = Dispatchers.IO.limitedParallelism(256)

private val blockingScope = CoroutineScope(BlockingIo + SupervisorJob())

/**
 * Runs a blocking call on [BlockingIo] and stops waiting after [timeoutMs]. The call
 * runs detached: `withTimeoutOrNull { withContext { block() } }` would still wait for
 * the blocked thread (a stuck system resolver lookup can take 30 s).
 */
suspend fun <T> blockingWithTimeout(timeoutMs: Int, block: () -> T): T? {
    val result = blockingScope.async { runCatching(block).getOrNull() }
    return withTimeoutOrNull(timeoutMs.toLong()) { result.await() }
}

/** MAC vendor lookup backed by the IEEE registry export (`oui.csv`). */
class OuiLookup(private val open: () -> InputStream?) {
    private val table: Map<Int, String> by lazy { load() }

    fun vendor(mac: String?): String? = mac?.let(::prefixKey)?.let { table[it] }

    private fun load(): Map<Int, String> {
        val stream = runCatching { open() }.getOrNull() ?: return emptyMap()
        val map = HashMap<Int, String>(40_000)
        stream.bufferedReader().useLines { lines ->
            lines.drop(1).forEach { line ->
                val fields = parseCsvLine(line)
                if (fields.size < 3) return@forEach
                val key = prefixKey(fields[1]) ?: return@forEach
                val organization = fields[2].trim()
                if (organization.isNotEmpty()) map[key] = organization
            }
        }
        return map
    }

    companion object {
        fun prefixKey(text: String): Int? {
            val hex = text.filter { it.isDigit() || it.lowercaseChar() in 'a'..'f' }
            return if (hex.length < 6) null else hex.take(6).toInt(16)
        }

        fun parseCsvLine(line: String): List<String> {
            val fields = mutableListOf<String>()
            val current = StringBuilder()
            var quoted = false
            var i = 0
            while (i < line.length) {
                val c = line[i]
                when {
                    c == '"' && quoted && i + 1 < line.length && line[i + 1] == '"' -> { current.append('"'); i++ }
                    c == '"' -> quoted = !quoted
                    c == ',' && !quoted -> { fields += current.toString(); current.clear() }
                    else -> current.append(c)
                }
                i++
            }
            fields += current.toString()
            return fields
        }
    }
}

/** Merge rules shared by the scan session and the UI. */
object HostMerge {
    /**
     * Combines two observations of the same device (port of `_upsertHostInternal`).
     * Names without a domain win over FQDNs; the displaced name moves to other names.
     */
    fun merge(existing: DiscoveredHost, incoming: DiscoveredHost): DiscoveredHost {
        val old = existing.hostname?.takeIf(String::isNotEmpty)
        val new = incoming.hostname?.takeIf(String::isNotEmpty)
        val hostname = when {
            old == null -> new
            new == null -> old
            old == new -> old
            HostNames.isOpaqueIdentifier(old) != HostNames.isOpaqueIdentifier(new) -> if (HostNames.isOpaqueIdentifier(old)) new else old
            '.' in old && '.' !in new -> new
            '.' !in old && '.' in new -> old
            else -> new
        }
        val otherNames = LinkedHashSet(existing.otherNames).apply {
            addAll(incoming.otherNames)
            if (old != null && old != hostname) add(old)
            if (new != null && new != hostname) add(new)
            hostname?.let(::remove)
        }
        var sources: Set<HostSource> = existing.sources + incoming.sources
        if (existing.latencyMs != null || incoming.latencyMs != null) sources = sources - HostSource.OFFLINE
        return existing.copy(
            hostname = hostname,
            otherNames = otherNames,
            macAddress = incoming.macAddress ?: existing.macAddress,
            vendor = incoming.vendor ?: existing.vendor,
            ipv6 = incoming.ipv6 ?: existing.ipv6,
            sources = sources,
            latencyMs = existing.latencyMs ?: incoming.latencyMs,
        )
    }

    /**
     * Folds IPv6-only placeholders into the IPv4 host with the same MAC or IPv6 address.
     * The UI keeps hosts across rescans, so placeholders from an earlier scan (created
     * before ARP knew the MAC) would otherwise stay listed next to their IPv4 host.
     */
    fun foldIpv6Placeholders(list: MutableList<DiscoveredHost>) {
        val byMac = mutableMapOf<String, Int>()
        val byIpv6 = mutableMapOf<String, Int>()
        list.forEachIndexed { i, host ->
            if (host.isIpv6Only) return@forEachIndexed
            host.macAddress?.lowercase()?.let { byMac.putIfAbsent(it, i) }
            host.ipv6?.lowercase()?.let { byIpv6.putIfAbsent(it, i) }
        }
        if (byMac.isEmpty() && byIpv6.isEmpty()) return
        val removed = sortedSetOf<Int>()
        list.forEachIndexed { i, placeholder ->
            if (!placeholder.isIpv6Only) return@forEachIndexed
            val target = placeholder.macAddress?.lowercase()?.let(byMac::get) ?: byIpv6[placeholder.address.lowercase()] ?: return@forEachIndexed
            val host = list[target]
            val latency = host.latencyMs ?: placeholder.latencyMs
            val hostname = host.hostname ?: placeholder.hostname
            var sources = host.sources + placeholder.sources
            if (latency != null) sources = sources - HostSource.OFFLINE
            list[target] = host.copy(
                ipv6 = host.ipv6 ?: placeholder.address,
                hostname = hostname,
                vendor = host.vendor ?: placeholder.vendor,
                latencyMs = latency,
                otherNames = (host.otherNames + placeholder.otherNames).let { names -> hostname?.let { names - it } ?: names },
                sources = sources,
            )
            removed += i
        }
        removed.descendingSet().forEach { list.removeAt(it) }
    }

    fun hasUsefulData(host: DiscoveredHost): Boolean =
        host.latencyMs != null || host.macAddress != null || host.hostname != null || host.otherNames.isNotEmpty() ||
            host.vendor != null || host.ipv6 != null || host.sources.isNotEmpty()

    /** Online: answered ICMP/TCP, or any LAN discovery signal (many devices drop ICMP). */
    fun isOnline(host: DiscoveredHost): Boolean {
        if (host.latencyMs != null || HostSource.ICMP in host.sources || HostSource.ICMPV6 in host.sources) return true
        val discovery = setOf(HostSource.ARP, HostSource.MDNS, HostSource.NBNS, HostSource.NBNS_BROADCAST, HostSource.WSD, HostSource.SSDP, HostSource.TCP)
        return host.macAddress != null || host.sources.any { it in discovery }
    }
}
