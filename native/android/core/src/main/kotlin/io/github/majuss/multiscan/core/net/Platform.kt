package io.github.majuss.multiscan.core.net

import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

data class NetworkInterfaceInfo(
    /** Kernel name (`wlan0`, `en0`). */
    val name: String,
    /** Human-readable name (`Wi-Fi`), if known. */
    val displayName: String?,
    val address: IPv4,
    val prefixLength: Int,
    val index: Int,
    val macAddress: String? = null,
) {
    val subnet: IPv4Subnet get() = IPv4Subnet(address, prefixLength)
}

data class NeighborEntry(val address: String, val mac: String)

data class DnsConfiguration(val nameServers: List<IPv4> = emptyList(), val searchDomains: List<String> = emptyList())

/** Unprivileged ICMP echo. Implementations return the round-trip time in ms or null. */
interface Pinger {
    suspend fun ping(ip: IPv4, timeoutMs: Int): Double?
    suspend fun ping6(address: String, scopeId: Int, timeoutMs: Int): Double? = null
    /** Echo to ff02::1 so neighbors populate the NDP cache. */
    fun warmNeighbors6(interfaceIndex: Int) {}
}

/** Operating-system specific pieces of a scan (Android app, JVM CLI). */
interface ScanPlatform {
    val pinger: Pinger
    fun interfaces(): List<NetworkInterfaceInfo>
    fun dnsConfiguration(): DnsConfiguration
    /** IPv4 neighbor cache (IP → MAC); empty where the OS hides it. */
    fun arpTable(iface: NetworkInterfaceInfo): Map<IPv4, String> = emptyMap()
    fun ndpTable(iface: NetworkInterfaceInfo): List<NeighborEntry> = emptyList()
    /** Keeps multicast reception enabled while the returned handle is open (Wi-Fi lock on Android). */
    fun acquireMulticastLock(): AutoCloseable = AutoCloseable {}
}

object NetworkInterfaces {
    /**
     * Up, non-loopback, non point-to-point interfaces with a routable IPv4 address and
     * room for neighbors (no VPN tunnels or /31–/32 links), via `java.net`.
     */
    fun list(namePredicate: (String) -> Boolean = { true }, displayName: (String) -> String? = { null }): List<NetworkInterfaceInfo> {
        val result = mutableListOf<NetworkInterfaceInfo>()
        val all = runCatching { NetworkInterface.getNetworkInterfaces()?.toList().orEmpty() }.getOrDefault(emptyList())
        for (nic in all) {
            val usable = runCatching { nic.isUp && !nic.isLoopback && !nic.isPointToPoint }.getOrDefault(false)
            if (!usable || !namePredicate(nic.name)) continue
            for (entry in nic.interfaceAddresses) {
                val address = entry.address as? Inet4Address ?: continue
                val ip = IPv4.of(address) ?: continue
                if (ip.isLinkLocal || ip.isLoopback || entry.networkPrefixLength > 30) continue
                val mac = runCatching { nic.hardwareAddress }.getOrNull()?.takeIf { it.size == 6 }
                    ?.joinToString(":") { "%02X".format(it) }
                result += NetworkInterfaceInfo(
                    name = nic.name,
                    displayName = displayName(nic.name),
                    address = ip,
                    prefixLength = entry.networkPrefixLength.toInt(),
                    index = nic.index,
                    macAddress = io.github.majuss.multiscan.core.HostNames.normalizeMac(mac),
                )
            }
        }
        return result.distinctBy { "${it.name}/${it.address}" }
    }
}

/** Blocking system resolver calls (wrap them in `blockingWithTimeout`). */
object SystemResolver {
    fun reverseLookup(ip: IPv4): String? = runCatching {
        val name = InetAddress.getByAddress(ip.bytes).canonicalHostName
        name.takeUnless { it == ip.toString() }
    }.getOrNull()

    fun lookup(name: String): List<String> = runCatching {
        InetAddress.getAllByName(name).map { it.hostAddress.substringBefore('%') }
    }.getOrDefault(emptyList())
}
