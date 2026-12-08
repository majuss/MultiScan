package io.github.majuss.multiscan.cli

import io.github.majuss.multiscan.core.DiscoveredHost
import io.github.majuss.multiscan.core.ExtendedProbeOptions
import io.github.majuss.multiscan.core.HostMerge
import io.github.majuss.multiscan.core.LanScanner
import io.github.majuss.multiscan.core.OuiLookup
import io.github.majuss.multiscan.core.ScanConfiguration
import io.github.majuss.multiscan.core.ScanEvent
import io.github.majuss.multiscan.core.net.DnsConfiguration
import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.NetworkInterfaceInfo
import io.github.majuss.multiscan.core.net.NetworkInterfaces
import io.github.majuss.multiscan.core.net.Pinger
import io.github.majuss.multiscan.core.net.ScanPlatform
import io.github.majuss.multiscan.core.BlockingIo
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Runs the Kotlin scan engine on a desktop JVM so it can be checked against a real LAN
 * (the Android emulator sits behind NAT). Not shipped with the app.
 *
 * Usage: gradlew :cli:run --args="[--full] [--advanced] [--android] [--all-probes] [--debug] [--iface en0]"
 */
fun main(args: Array<String>) = runBlocking {
    val platform = JvmPlatform()
    val ifaceName = args.indexOf("--iface").takeIf { it >= 0 }?.let { args.getOrNull(it + 1) }
    val iface = platform.interfaces().firstOrNull { ifaceName == null || it.name == ifaceName }
        ?: error("No usable network interface")
    val extended = if ("--all-probes" in args) ExtendedProbeOptions(true, true, true, true, true) else ExtendedProbeOptions()
    val fast = "--full" !in args
    val advanced = "--advanced" in args
    val debug = "--debug" in args
    val config = if ("--android" in args) ScanConfiguration.android(iface, fast, advanced, extended, debug)
    else ScanConfiguration.desktop(iface, fast, advanced, extended, debug)
    val oui = OuiLookup { File("../../oui.csv").takeIf(File::exists)?.inputStream() }

    val start = System.nanoTime()
    fun elapsed() = "%5.1fs".format((System.nanoTime() - start) / 1e9)
    val hosts = linkedMapOf<String, DiscoveredHost>()
    LanScanner(config, platform, oui).events().collect { event ->
        when (event) {
            is ScanEvent.Progress -> System.err.println("${elapsed()}  ${event.message}")
            is ScanEvent.Host -> hosts[event.host.address] = hosts[event.host.address]?.let { HostMerge.merge(it, event.host) } ?: event.host
            is ScanEvent.Removed -> hosts.remove(event.address)
            is ScanEvent.SweepFinished -> System.err.println("${elapsed()}  sweep finished: ${event.hosts.size} hosts (${event.hosts.count(HostMerge::isOnline)} online)")
        }
    }
    System.err.println("${elapsed()}  enrichment finished")
    for (host in hosts.values.sortedWith(compareBy({ it.ipv4SortKey }, { it.address }))) {
        val online = if (HostMerge.isOnline(host)) "●" else "○"
        val latency = host.latencyMs?.let { "%.0f ms".format(it) } ?: "—"
        println("%s %-15s %-28s %-17s %-7s %s".format(online, host.ipv4 ?: "-", (host.hostname ?: "Unknown").take(28),
            host.macAddress ?: "—", latency, host.sources.joinToString(",") { it.label }))
        if (host.otherNames.isNotEmpty()) println("    other: ${host.otherNames.joinToString(", ")}")
        host.displayIpv6?.let { println("    ipv6:  $it") }
    }
}

/** macOS/Linux desktop JVM: resolv.conf, `arp -an`, and InetAddress reachability. */
private class JvmPlatform : ScanPlatform {
    override val pinger = object : Pinger {
        // Plain JVMs cannot open ICMP sockets; isReachable falls back to TCP echo (port 7),
        // where a refused connection still proves the host is up.
        override suspend fun ping(ip: IPv4, timeoutMs: Int): Double? = withContext(BlockingIo) {
            val start = System.nanoTime()
            if (runCatching { ip.toInetAddress().isReachable(timeoutMs) }.getOrDefault(false)) (System.nanoTime() - start) / 1e6 else null
        }
    }

    override fun interfaces(): List<NetworkInterfaceInfo> =
        NetworkInterfaces.list().sortedBy { if (it.name.startsWith("en") || it.name.startsWith("eth") || it.name.startsWith("wl")) 0 else 1 }

    override fun dnsConfiguration(): DnsConfiguration {
        val lines = runCatching { File("/etc/resolv.conf").readLines() }.getOrDefault(emptyList())
        val servers = lines.filter { it.startsWith("nameserver") }.mapNotNull { IPv4.parse(it.substringAfter("nameserver").trim()) }
        val domains = lines.filter { it.startsWith("search") || it.startsWith("domain") }.flatMap { it.split(Regex("\\s+")).drop(1) }
        return DnsConfiguration(servers.distinct(), domains.distinct())
    }

    override fun arpTable(iface: NetworkInterfaceInfo): Map<IPv4, String> {
        val output = runCatching { ProcessBuilder("/usr/sbin/arp", "-an").start().inputStream.bufferedReader().readText() }.getOrDefault("")
        val regex = Regex("""\(([\d.]+)\) at ([0-9a-fA-F:]+) on (\S+)""")
        return output.lines().mapNotNull { regex.find(it) }.filter { it.groupValues[3] == iface.name }
            .mapNotNull { m -> IPv4.parse(m.groupValues[1])?.let { it to m.groupValues[2] } }.toMap()
    }
}
