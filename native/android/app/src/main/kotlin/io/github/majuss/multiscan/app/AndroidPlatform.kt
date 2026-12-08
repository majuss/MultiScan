package io.github.majuss.multiscan.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.wifi.WifiManager
import android.system.Os
import android.system.OsConstants
import android.system.StructTimeval
import io.github.majuss.multiscan.core.net.DnsConfiguration
import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.NetworkInterfaceInfo
import io.github.majuss.multiscan.core.net.NetworkInterfaces
import io.github.majuss.multiscan.core.net.Pinger
import io.github.majuss.multiscan.core.net.ScanPlatform
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.io.FileDescriptor
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

class AndroidPlatform(private val context: Context) : ScanPlatform {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)

    override val pinger: Pinger = AndroidPinger

    /** Wi-Fi and Ethernet interfaces; the one of the active network comes first. */
    override fun interfaces(): List<NetworkInterfaceInfo> {
        val active = runCatching { connectivity.getLinkProperties(connectivity.activeNetwork)?.interfaceName }.getOrNull()
        return NetworkInterfaces.list(
            namePredicate = { it.startsWith("wlan") || it.startsWith("eth") || it.startsWith("swlan") || it.startsWith("ap") },
            displayName = { name -> if (name.startsWith("eth")) "Ethernet" else "Wi-Fi" },
        ).sortedBy { if (it.name == active) 0 else 1 }
    }

    /** Resolver configuration of the active network (Android has no usable resolv.conf). */
    override fun dnsConfiguration(): DnsConfiguration {
        val properties = runCatching { connectivity.getLinkProperties(connectivity.activeNetwork) }.getOrNull() ?: return DnsConfiguration()
        val servers = properties.dnsServers.filterIsInstance<Inet4Address>().mapNotNull(IPv4::of)
        val domains = properties.domains?.split(Regex("[\\s,]+"))?.filter(String::isNotEmpty).orEmpty()
        return DnsConfiguration(servers.distinct(), domains)
    }

    /** `/proc/net/arp` is readable up to Android 9; newer releases deny access. */
    override fun arpTable(iface: NetworkInterfaceInfo): Map<IPv4, String> = runCatching {
        File("/proc/net/arp").readLines().drop(1).mapNotNull { line ->
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size < 6 || parts[5] != iface.name || parts[2] == "0x0") return@mapNotNull null
            IPv4.parse(parts[0])?.let { it to parts[3] }
        }.toMap()
    }.getOrDefault(emptyMap())

    /** Without the lock most Wi-Fi drivers drop multicast (mDNS, SSDP) to save power. */
    override fun acquireMulticastLock(): AutoCloseable {
        val wifi = context.applicationContext.getSystemService(WifiManager::class.java) ?: return AutoCloseable {}
        val lock = wifi.createMulticastLock("multiscan").apply {
            setReferenceCounted(false)
            runCatching { acquire() }
        }
        return AutoCloseable { runCatching { lock.release() } }
    }
}

/**
 * ICMP echo over Linux "ping sockets" (SOCK_DGRAM + IPPROTO_ICMP), which Android
 * allows for apps without root. One socket per family; replies are matched by
 * sequence number (the kernel owns the identifier).
 */
object AndroidPinger : Pinger {
    private class Pending(val result: CompletableDeferred<Double>, val sentAt: Long)

    private val sequence = AtomicInteger((Math.random() * 0xFFFF).toInt())
    private val pending = ConcurrentHashMap<Int, Pending>()
    private val v4: FileDescriptor? by lazy { open(OsConstants.AF_INET, OsConstants.IPPROTO_ICMP, replyType = 0, familyKey = 4) }
    private val v6: FileDescriptor? by lazy { open(OsConstants.AF_INET6, OsConstants.IPPROTO_ICMPV6, replyType = 129, familyKey = 6) }

    override suspend fun ping(ip: IPv4, timeoutMs: Int): Double? = send(v4 ?: return null, 4, 8, ip.toInetAddress(), timeoutMs)

    override suspend fun ping6(address: String, scopeId: Int, timeoutMs: Int): Double? {
        val fd = v6 ?: return null
        val parsed = runCatching { InetAddress.getByName(address.substringBefore('%')) as? Inet6Address }.getOrNull() ?: return null
        val target = if (parsed.isLinkLocalAddress) Inet6Address.getByAddress(null, parsed.address, scopeId) else parsed
        return send(fd, 6, 128, target, timeoutMs)
    }

    private suspend fun send(fd: FileDescriptor, familyKey: Int, type: Int, target: InetAddress, timeoutMs: Int): Double? {
        var seq: Int
        do { seq = sequence.incrementAndGet() and 0xFFFF } while (pending.containsKey(familyKey shl 16 or seq))
        val key = familyKey shl 16 or seq
        val packet = ByteArray(8 + 48).also {
            it[0] = type.toByte()
            it[6] = (seq ushr 8).toByte()
            it[7] = seq.toByte()
            for (i in 8 until it.size) it[i] = i.toByte()
        }
        val entry = Pending(CompletableDeferred(), System.nanoTime())
        pending[key] = entry
        return try {
            Os.sendto(fd, packet, 0, packet.size, 0, target, 0)
            withTimeoutOrNull(timeoutMs.toLong().coerceAtLeast(1)) { entry.result.await() }
        } catch (_: Exception) {
            null
        } finally {
            pending.remove(key)
        }
    }

    private fun open(family: Int, protocol: Int, replyType: Int, familyKey: Int): FileDescriptor? {
        val fd = runCatching { Os.socket(family, OsConstants.SOCK_DGRAM, protocol) }.getOrNull() ?: return null
        runCatching { Os.setsockoptTimeval(fd, OsConstants.SOL_SOCKET, OsConstants.SO_RCVTIMEO, StructTimeval.fromMillis(1000)) }
        Thread({
            val buffer = ByteArray(2048)
            while (true) {
                // Times out every second (SO_RCVTIMEO); back off briefly on other errors.
                val count = try { Os.recvfrom(fd, buffer, 0, buffer.size, 0, null) } catch (e: Exception) {
                    if ((e as? android.system.ErrnoException)?.errno != OsConstants.EAGAIN) Thread.sleep(100)
                    continue
                }
                // Ping sockets deliver the ICMP message without the IP header.
                if (count < 8 || (buffer[0].toInt() and 0xFF) != replyType) continue
                val seq = (buffer[6].toInt() and 0xFF shl 8) or (buffer[7].toInt() and 0xFF)
                val entry = pending.remove(familyKey shl 16 or seq) ?: continue
                entry.result.complete((System.nanoTime() - entry.sentAt) / 1e6)
            }
        }, "multiscan-icmp$familyKey").apply { isDaemon = true }.start()
        return fd
    }
}
