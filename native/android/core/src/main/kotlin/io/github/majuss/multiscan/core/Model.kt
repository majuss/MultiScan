package io.github.majuss.multiscan.core

import io.github.majuss.multiscan.core.net.IPv4

/** Signal that contributed information about a host (labels match the Flutter app). */
enum class HostSource(val label: String) {
    ICMP("ICMP"),
    ICMPV6("ICMPv6"),
    TCP("TCP"),
    ARP("ARP"),
    NDP("NDP"),
    DNS("DNS"),
    DNS_SUFFIX("DNS-Suffix"),
    DNS_SRV("DNS-SRV"),
    MDNS("mDNS"),
    MDNS_REVERSE("mDNS-Rev"),
    NBNS("NBNS"),
    NBNS_BROADCAST("NBNS-BCAST"),
    SSDP("SSDP"),
    WSD("WSD"),
    LLMNR("LLMNR"),
    HTTP("HTTP"),
    HTTP_HINT("HTTP-HINT"),
    TLS("TLS"),
    SSH("SSH"),
    TELNET("Telnet"),
    SNMP("SNMP"),
    /** Host table of the router (TR-064 `Hosts` service, e.g. FRITZ!Box). */
    ROUTER("TR-064"),
    OFFLINE("OFFLINE"),
}

/**
 * One device. Sets are insertion ordered (LinkedHashSet) so names keep a stable order.
 *
 * @property address primary key: the IPv4 address, or the IPv6 address for IPv6-only neighbors.
 */
data class DiscoveredHost(
    val address: String,
    val ipv6: String? = null,
    val hostname: String? = null,
    val otherNames: Set<String> = emptySet(),
    val macAddress: String? = null,
    val vendor: String? = null,
    val sources: Set<HostSource> = emptySet(),
    val latencyMs: Double? = null,
) {
    val isIpv6Only: Boolean get() = address.contains(':')
    val ipv4: String? get() = if (isIpv6Only) null else address

    val displayIpv6: String?
        get() = when {
            !ipv6.isNullOrEmpty() && ipv6 != "::1" -> ipv6
            isIpv6Only && address != "::1" -> address
            else -> null
        }

    /** Numeric IPv4 for sorting; IPv6-only hosts sort last. */
    val ipv4SortKey: Long get() = ipv4?.let(IPv4::parse)?.unsigned ?: Long.MAX_VALUE
}

sealed interface ScanEvent {
    data class Progress(val message: String) : ScanEvent
    data class Host(val host: DiscoveredHost) : ScanEvent
    /** A host was folded into another entry (IPv6-only placeholder deduplicated by MAC). */
    data class Removed(val address: String) : ScanEvent
    /** Sweep and multicast merges are done; background enrichment continues. */
    data class SweepFinished(val hosts: List<DiscoveredHost>) : ScanEvent
}

operator fun <T> Set<T>.plus(element: T): Set<T> = LinkedHashSet(this).also { it.add(element) }
operator fun <T> Set<T>.plus(elements: Iterable<T>): Set<T> = LinkedHashSet(this).also { it.addAll(elements) }
operator fun <T> Set<T>.minus(element: T): Set<T> = LinkedHashSet(this).also { it.remove(element) }
