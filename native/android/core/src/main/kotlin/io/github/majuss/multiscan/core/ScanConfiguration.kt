package io.github.majuss.multiscan.core

import io.github.majuss.multiscan.core.net.NetworkInterfaceInfo
import kotlin.math.roundToInt

/** Timeout base in ms, scaled by `timeoutFactor` and clamped (Flutter `ScannerDefaults`). */
data class TimeoutRange(val base: Int, val min: Int, val max: Int)

object ScanTimeouts {
    val SSDP_LISTEN = TimeoutRange(1000, 700, 1800)
    val SSDP_FETCH = TimeoutRange(900, 500, 1600)
    val NBNS_BROADCAST_LISTEN = TimeoutRange(900, 600, 1600)
    val WSD_LISTEN = TimeoutRange(1000, 700, 1800)
    val MDNS_REVERSE = TimeoutRange(700, 400, 1200)
    val DNS_SRV_QUERY = TimeoutRange(900, 500, 1500)
    val HTTP_TITLE = TimeoutRange(600, 300, 1200)
    val HTTP_HINTS = TimeoutRange(600, 300, 1200)
    val HTTP_HINTS_FROM_URL = TimeoutRange(700, 400, 1400)
    val SSH_BANNER = TimeoutRange(800, 400, 1400)
    val TELNET_BANNER = TimeoutRange(900, 500, 1600)
    val TLS = TimeoutRange(800, 400, 1500)
    val LLMNR = TimeoutRange(900, 500, 1600)
    val TCP_REACHABLE = TimeoutRange(800, 400, 1500)
    val REVERSE_DNS = TimeoutRange(1800, 750, 2000)
    val HOSTNAME_REFRESH_REVERSE_DNS = TimeoutRange(1500, 500, 3000)
    val SNMP = TimeoutRange(800, 400, 1200)
    val ROUTER_HOST_TABLE = TimeoutRange(1000, 600, 2000)

    const val DNS_SUFFIX_LOOKUP_BASE = 900
    const val DNS_SRV_LOOKUP_BASE = 900
    const val MDNS_AWAIT_BASE = 1000
    const val SSDP_AWAIT_BASE = 1000
    const val NBNS_BROADCAST_AWAIT_BASE = 1500
    const val WSD_AWAIT_BASE = 1000
    const val NDP_WARMUP_DELAY = 400L
    const val NDP_RETRY_DELAY = 300L
    const val NON_HOSTNAME_FACTOR = 1.15
}

/** Opt-in probes the Flutter UI shipped disabled; exposed in the app settings. */
data class ExtendedProbeOptions(
    val httpScan: Boolean = false,
    val tlsHostnames: Boolean = false,
    val sshBanner: Boolean = false,
    val telnetBanner: Boolean = false,
    val snmpNames: Boolean = false,
)

data class ScanConfiguration(
    val iface: NetworkInterfaceInfo,
    val maxHostsPerInterface: Int = 256,
    val parallelRequests: Int = 32,
    val pingTimeoutMs: Int = 1800,
    val mdnsListenWindowMs: Int = 900,
    val timeoutFactor: Double = 1.1,
    val reverseDnsTimeoutMs: Int? = null,
    val enableMdns: Boolean = true,
    val enableNbns: Boolean = true,
    val enableReverseDns: Boolean = true,
    val enableIpv6Ping: Boolean = true,
    val enableSsdp: Boolean = true,
    val enableNbnsBroadcast: Boolean = true,
    val enableTlsHostnames: Boolean = false,
    val enableWsDiscovery: Boolean = true,
    val enableLlmnr: Boolean = true,
    val enableMdnsReverse: Boolean = true,
    val enableSshBanner: Boolean = false,
    val enableTelnetBanner: Boolean = false,
    val enableDnsSearchDomain: Boolean = true,
    val enableSnmpNames: Boolean = false,
    val includeAdvancedHostnames: Boolean = false,
    val enableArpCache: Boolean = true,
    val enableNdp: Boolean = true,
    val enableIpv6Discovery: Boolean = true,
    val enableHttpScan: Boolean = false,
    val deferHttpScan: Boolean = false,
    val allowReverseDnsFailure: Boolean = true,
    val allowPingFailure: Boolean = true,
    val enableTcpReachability: Boolean = false,
    val tcpReachabilityPorts: List<Int> = listOf(80, 443, 22, 53, 139, 445, 554, 8008, 8009, 8080, 8443, 9100, 9999),
    val tcpReachabilityTimeoutMs: Int? = null,
    val requireReverseDnsForProbes: Boolean = false,
    val debugTiming: Boolean = false,
    /** Read names and MACs from the router's TR-064 host table. */
    val enableRouterHostTable: Boolean = true,
) {
    fun timeout(range: TimeoutRange): Int = (range.base * timeoutFactor).roundToInt().coerceIn(range.min, range.max)
    fun scaled(baseMs: Int): Int = (baseMs * timeoutFactor).roundToInt()
    fun nonHostnameTimeoutMs(baseMs: Int): Int = (baseMs * ScanTimeouts.NON_HOSTNAME_FACTOR).roundToInt().coerceIn(1, 2000)

    companion object {
        private val cores get() = Runtime.getRuntime().availableProcessors().coerceAtLeast(1)

        /**
         * Android profile, derived from the `isAndroid` branches of `_createScanner`.
         * Unlike the Flutter build, ICMP uses real ping sockets, unicast NBNS stays on,
         * raw mDNS/SSDP/NBNS broadcast run under a Wi-Fi multicast lock, and hosts that
         * drop ping are found through TCP (a refused connection counts as alive).
         */
        fun android(
            iface: NetworkInterfaceInfo,
            fastStart: Boolean,
            includeAdvancedHostnames: Boolean,
            extended: ExtendedProbeOptions = ExtendedProbeOptions(),
            debugTiming: Boolean = false,
        ): ScanConfiguration {
            val factor = 1.2
            val base = maxOf(32, minOf(80, (cores - 1).coerceAtLeast(1) * 6))
            val parallel = if (fastStart) maxOf(32, base - 8) else base
            val pingMs = (600 * factor * if (fastStart) 0.70 else 0.85).roundToInt().coerceIn(250, 800)
            val mdnsMs = (600 * factor * 0.85).roundToInt().coerceIn(200, 700)
            return ScanConfiguration(
                iface = iface,
                maxHostsPerInterface = 254,
                parallelRequests = parallel,
                pingTimeoutMs = pingMs,
                mdnsListenWindowMs = mdnsMs,
                timeoutFactor = factor,
                reverseDnsTimeoutMs = if (fastStart) 600 else 800,
                enableNbnsBroadcast = !fastStart,
                enableWsDiscovery = false,
                enableLlmnr = !fastStart,
                enableMdnsReverse = !fastStart,
                enableDnsSearchDomain = false,
                includeAdvancedHostnames = includeAdvancedHostnames,
                enableHttpScan = extended.httpScan,
                deferHttpScan = true,
                enableTlsHostnames = extended.tlsHostnames,
                enableSshBanner = extended.sshBanner,
                enableTelnetBanner = extended.telnetBanner,
                enableSnmpNames = extended.snmpNames,
                enableTcpReachability = true,
                tcpReachabilityPorts = listOf(80, 443, 53, 22, 8080, 5353),
                tcpReachabilityTimeoutMs = 400,
                enableNdp = false,
                debugTiming = debugTiming,
            )
        }

        /** Desktop profile (macOS branch of `_createScanner`), used by the JVM CLI. */
        fun desktop(
            iface: NetworkInterfaceInfo,
            fastStart: Boolean,
            includeAdvancedHostnames: Boolean,
            extended: ExtendedProbeOptions = ExtendedProbeOptions(),
            debugTiming: Boolean = false,
        ): ScanConfiguration {
            val factor = 1.8
            val base = maxOf(32, minOf(128, (cores - 1).coerceAtLeast(1) * 8))
            val parallel = if (fastStart) maxOf(12, base / 2) else base
            return ScanConfiguration(
                iface = iface,
                parallelRequests = parallel,
                pingTimeoutMs = (600 * factor * if (fastStart) 0.70 else 0.85).roundToInt().coerceIn(350, 1200),
                mdnsListenWindowMs = (600 * factor * 0.85).roundToInt().coerceIn(300, 1500),
                timeoutFactor = factor,
                reverseDnsTimeoutMs = if (fastStart) 900 else 1200,
                enableNbnsBroadcast = !fastStart,
                enableWsDiscovery = !fastStart,
                enableLlmnr = !fastStart,
                enableMdnsReverse = !fastStart,
                enableDnsSearchDomain = !fastStart,
                includeAdvancedHostnames = includeAdvancedHostnames,
                enableHttpScan = extended.httpScan,
                enableTlsHostnames = extended.tlsHostnames,
                enableSshBanner = extended.sshBanner,
                enableTelnetBanner = extended.telnetBanner,
                enableSnmpNames = extended.snmpNames,
                debugTiming = debugTiming,
            )
        }
    }
}
