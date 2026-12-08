package io.github.majuss.multiscan.app

import android.app.Application
import android.content.Context
import android.content.pm.ApplicationInfo
import android.util.Log
import android.net.ConnectivityManager
import android.net.Network
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.majuss.multiscan.core.DiscoveredHost
import io.github.majuss.multiscan.core.ExtendedProbeOptions
import io.github.majuss.multiscan.core.HostMerge
import io.github.majuss.multiscan.core.HostSource
import io.github.majuss.multiscan.core.LanScanner
import io.github.majuss.multiscan.core.OuiLookup
import io.github.majuss.multiscan.core.ScanConfiguration
import io.github.majuss.multiscan.core.ScanEvent
import io.github.majuss.multiscan.core.concurrentMap
import io.github.majuss.multiscan.core.minus
import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.NetworkInterfaceInfo
import io.github.majuss.multiscan.core.plus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class SortField(val label: String) { ADDRESS("IP Address"), NAME("Name"), LATENCY("Latency"), ONLINE("Online") }

/** UI state of the scan screen (port of `_ScanPageState` / the Swift `ScanModel`). */
class ScanViewModel(application: Application) : AndroidViewModel(application) {
    private val prefs = application.getSharedPreferences("multiscan", Context.MODE_PRIVATE)
    private val platform = AndroidPlatform(application)
    private val oui = OuiLookup { application.assets.open("oui.csv") }

    var interfaces by mutableStateOf(emptyList<NetworkInterfaceInfo>()); private set
    var selectedInterface by mutableStateOf<NetworkInterfaceInfo?>(null); private set
    var hosts by mutableStateOf(emptyList<DiscoveredHost>()); private set
    var status by mutableStateOf("Loading interfaces…"); private set
    var isScanning by mutableStateOf(false); private set
    var isEnriching by mutableStateOf(false); private set
    var searchText by mutableStateOf("")
    var sortField by mutableStateOf(SortField.ADDRESS)
    var sortDescending by mutableStateOf(false)

    var showOffline by mutableStateOf(prefs.getBoolean("showOffline", false))
        private set
    var includeAdvancedHostnames by mutableStateOf(prefs.getBoolean("advancedHostnames", false))
        private set
    var constantPing by mutableStateOf(false)
        private set
    var probeOptions by mutableStateOf(loadProbeOptions())
        private set

    private var scanJob: Job? = null
    private var pingJob: Job? = null
    private var flushJob: Job? = null
    private val pending = mutableListOf<ScanEvent>()
    private val seenThisScan = mutableSetOf<String>()
    private var started = false

    val visibleHosts: List<DiscoveredHost> by derivedStateOf {
        val term = searchText.trim().lowercase()
        hosts.filter { host ->
            if (!showOffline && !HostMerge.isOnline(host)) return@filter false
            if (term.isEmpty()) return@filter true
            val fields = listOfNotNull(host.hostname, host.ipv4, host.displayIpv6, host.macAddress, host.vendor,
                host.sources.joinToString(", ") { it.label }, host.latencyMs?.toInt()?.toString()) +
                if (includeAdvancedHostnames) host.otherNames else emptySet()
            fields.any { it.lowercase().contains(term) }
        }.sortedWith(comparator())
    }

    val onlineCount: Int by derivedStateOf { hosts.count(HostMerge::isOnline) }

    private fun comparator(): Comparator<DiscoveredHost> {
        val primary: Comparator<DiscoveredHost> = when (sortField) {
            SortField.ADDRESS -> compareBy { it.ipv4SortKey }
            SortField.NAME -> compareBy { (it.hostname ?: it.address).lowercase() }
            SortField.LATENCY -> compareBy { it.latencyMs ?: Double.MAX_VALUE }
            SortField.ONLINE -> compareByDescending { HostMerge.isOnline(it) }
        }
        return (if (sortDescending) primary.reversed() else primary).thenBy { it.ipv4SortKey }
    }

    // Lifecycle

    /** Called once the local network permission is settled. */
    fun start() {
        if (started) return
        started = true
        reloadInterfaces()
        if (selectedInterface == null) {
            status = "No Wi-Fi or Ethernet connection"
        } else {
            status = "Ready. Starting quick scan…"
            startScan(fastStart = true)
        }
        val connectivity = getApplication<Application>().getSystemService(ConnectivityManager::class.java)
        connectivity.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) { viewModelScope.launch { reloadInterfaces() } }
            override fun onLost(network: Network) { viewModelScope.launch { reloadInterfaces() } }
        })
    }

    private fun reloadInterfaces() {
        val list = platform.interfaces()
        interfaces = list
        val current = selectedInterface
        if (current == null || list.none { it.name == current.name }) {
            selectedInterface = list.firstOrNull()
            if (current != null && selectedInterface != null) interfaceChanged()
        }
    }

    fun selectInterface(iface: NetworkInterfaceInfo) {
        if (iface.name == selectedInterface?.name) return
        selectedInterface = iface
        interfaceChanged()
    }

    /** Another network: start from an empty list with a quick scan. */
    private fun interfaceChanged() {
        cancelScan()
        hosts = emptyList()
        startScan(fastStart = true)
    }

    // Scanning

    fun startScan(fastStart: Boolean = false) {
        val iface = selectedInterface ?: run {
            status = "No Wi-Fi or Ethernet connection"
            return
        }
        cancelScan()
        isScanning = true
        isEnriching = true
        seenThisScan.clear()
        val keeping = if (hosts.isEmpty()) "" else " (keeping current hosts)"
        status = if (fastStart) "Preparing quick scan$keeping…" else "Preparing full scan$keeping…"
        val debuggable = getApplication<Application>().applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        val config = ScanConfiguration.android(iface, fastStart, includeAdvancedHostnames, probeOptions, debugTiming = debuggable)
        scanJob = viewModelScope.launch {
            try {
                LanScanner(config, platform, oui).events().collect(::enqueue)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e("MultiScan", "scan failed", e)
                status = "Scan failed: ${e.message}"
            }
            flush()
            isScanning = false
            isEnriching = false
            updateStatusCount()
        }
    }

    fun cancelScan() {
        scanJob?.cancel()
        scanJob = null
        flushJob?.cancel()
        flushJob = null
        pending.clear()
        if (isScanning || isEnriching) {
            isScanning = false
            isEnriching = false
            updateStatusCount()
        }
    }

    private fun enqueue(event: ScanEvent) {
        when (event) {
            is ScanEvent.Progress -> if (isScanning) status = event.message
            is ScanEvent.SweepFinished -> {
                pending += event
                flush()
            }
            else -> {
                pending += event
                if (flushJob == null) flushJob = viewModelScope.launch {
                    delay(FLUSH_INTERVAL_MS)
                    flushJob = null
                    flush()
                }
            }
        }
    }

    private fun flush() {
        flushJob?.cancel()
        flushJob = null
        if (pending.isEmpty()) return
        val list = hosts.toMutableList()
        var finished = false
        for (event in pending) {
            when (event) {
                is ScanEvent.Host -> {
                    seenThisScan += event.host.address
                    upsert(event.host, list)
                }
                is ScanEvent.Removed -> list.removeAll { it.address == event.address }
                is ScanEvent.SweepFinished -> {
                    event.hosts.forEach { seenThisScan += it.address; upsert(it, list) }
                    // Hosts kept from an earlier scan that did not answer this time.
                    for (i in list.indices) if (list[i].address !in seenThisScan) {
                        list[i] = list[i].copy(latencyMs = null, sources = list[i].sources - HostSource.ICMP - HostSource.ICMPV6 - HostSource.TCP)
                    }
                    finished = true
                }
                is ScanEvent.Progress -> Unit
            }
        }
        pending.clear()
        HostMerge.foldIpv6Placeholders(list)
        hosts = list
        if (finished) {
            isScanning = false
            if (constantPing) startConstantPing()
        }
        if (!isScanning) updateStatusCount()
    }

    private fun updateStatusCount() {
        if (!isScanning) status = "Found ${visibleHosts.size} hosts"
    }

    // Constant ping

    fun toggleConstantPing() {
        constantPing = !constantPing
        if (constantPing) startConstantPing() else { pingJob?.cancel(); pingJob = null }
    }

    private fun startConstantPing() {
        if (pingJob != null || isScanning) return
        pingJob = viewModelScope.launch {
            while (isActive) {
                refreshPings()
                delay(CONSTANT_PING_DELAY_MS)
            }
        }
    }

    /** Two echoes per host; the best round trip below the timeout wins. */
    private suspend fun refreshPings() {
        val timeoutMs = (600 * 1.5 * 1.2).toInt()
        val scope = selectedInterface?.index ?: 0
        val targets = hosts.map { it.address to it.isIpv6Only }
        val results = withContext(Dispatchers.Default) { concurrentMap(targets, 32) { (address, v6) ->
            var best: Double? = null
            repeat(2) { attempt ->
                if (attempt > 0) delay(200)
                val rtt = if (v6) AndroidPinger.ping6(address, scope, timeoutMs) else IPv4.parse(address)?.let { AndroidPinger.ping(it, timeoutMs) }
                if (rtt != null && rtt < timeoutMs) best = minOf(best ?: rtt, rtt)
            }
            address to best
        }.toMap() }
        hosts = hosts.map { host ->
            if (host.address !in results) return@map host
            val source = if (host.isIpv6Only) HostSource.ICMPV6 else HostSource.ICMP
            val rtt = results[host.address]
            if (rtt != null) host.copy(latencyMs = rtt, sources = host.sources + source - HostSource.OFFLINE)
            else host.copy(latencyMs = null, sources = host.sources - source)
        }
        if (!isScanning) updateStatusCount()
    }

    // Settings

    fun toggleShowOffline() {
        showOffline = !showOffline
        prefs.edit().putBoolean("showOffline", showOffline).apply()
        updateStatusCount()
    }

    fun toggleAdvancedHostnames() {
        includeAdvancedHostnames = !includeAdvancedHostnames
        prefs.edit().putBoolean("advancedHostnames", includeAdvancedHostnames).apply()
        if (!isScanning) startScan()
    }

    fun updateProbeOptions(options: ExtendedProbeOptions) {
        probeOptions = options
        prefs.edit()
            .putBoolean("probe.http", options.httpScan)
            .putBoolean("probe.tls", options.tlsHostnames)
            .putBoolean("probe.ssh", options.sshBanner)
            .putBoolean("probe.telnet", options.telnetBanner)
            .putBoolean("probe.snmp", options.snmpNames)
            .apply()
    }

    private fun loadProbeOptions() = ExtendedProbeOptions(
        httpScan = prefs.getBoolean("probe.http", false),
        tlsHostnames = prefs.getBoolean("probe.tls", false),
        sshBanner = prefs.getBoolean("probe.ssh", false),
        telnetBanner = prefs.getBoolean("probe.telnet", false),
        snmpNames = prefs.getBoolean("probe.snmp", false),
    )

    companion object {
        private const val FLUSH_INTERVAL_MS = 80L
        private const val CONSTANT_PING_DELAY_MS = 5_000L

        /**
         * Port of `_upsertHostInternal`: match by address, then by IPv6, and by MAC only
         * where an IPv6-only placeholder is involved (distinct IPv4 hosts may share a MAC).
         */
        fun upsert(host: DiscoveredHost, list: MutableList<DiscoveredHost>) {
            if (!HostMerge.hasUsefulData(host)) return
            var index = list.indexOfFirst { it.address == host.address }
            if (index < 0 && !host.ipv6.isNullOrEmpty()) index = list.indexOfFirst { it.ipv6 == host.ipv6 || (it.isIpv6Only && it.address == host.ipv6) }
            if (index < 0 && host.macAddress != null) {
                index = list.indexOfFirst { (it.isIpv6Only || host.isIpv6Only) && it.macAddress.equals(host.macAddress, ignoreCase = true) }
            }
            if (index < 0) {
                list += host
                return
            }
            val existing = list[index]
            val merged = HostMerge.merge(existing, host).copy(latencyMs = host.latencyMs ?: existing.latencyMs)
            list[index] = if (existing.isIpv6Only && !host.isIpv6Only) HostMerge.merge(host, existing).copy(latencyMs = merged.latencyMs) else merged
        }
    }
}

/** Other names without case-only duplicates (`Nest-Audio.fritz.box` / `nest-audio.fritz.box`). */
fun DiscoveredHost.otherNamesDeduped(): List<String> {
    val seen = mutableSetOf(hostname?.lowercase().orEmpty())
    return otherNames.filter { seen.add(it.lowercase()) }
}
