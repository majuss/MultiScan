package io.github.majuss.multiscan.core.net

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.MulticastSocket
import java.net.NetworkInterface
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

class Datagram(val data: ByteArray, val source: IPv4, val port: Int)

/** UDP socket with a daemon receive thread. */
class UdpSocket(broadcast: Boolean = false, multicastInterface: String? = null) : AutoCloseable {
    private val socket: DatagramSocket = if (multicastInterface != null) {
        MulticastSocket(0).apply {
            runCatching { NetworkInterface.getByName(multicastInterface)?.let { networkInterface = it } }
            timeToLive = 255
        }
    } else {
        DatagramSocket(0)
    }

    @Volatile var onReceive: ((Datagram) -> Unit)? = null

    init {
        socket.broadcast = broadcast
        socket.receiveBufferSize = 1 shl 20
        Thread({
            val buffer = ByteArray(65_536)
            while (!socket.isClosed) {
                val packet = DatagramPacket(buffer, buffer.size)
                try {
                    socket.receive(packet)
                } catch (_: Exception) {
                    break
                }
                val source = IPv4.of(packet.address) ?: continue
                onReceive?.invoke(Datagram(packet.data.copyOf(packet.length), source, packet.port))
            }
        }, "multiscan-udp").apply { isDaemon = true }.start()
    }

    fun send(data: ByteArray, ip: IPv4, port: Int): Boolean = runCatching {
        socket.send(DatagramPacket(data, data.size, InetSocketAddress(ip.toInetAddress(), port)))
        true
    }.getOrDefault(false)

    override fun close() = socket.close()
}

/**
 * Request/response multiplexer over one UDP socket: hundreds of in-flight queries
 * share a socket instead of binding one per host.
 */
class UdpExchange(broadcast: Boolean = false, multicastInterface: String? = null) : AutoCloseable {
    private class Pending(val match: (Datagram) -> Boolean, val result: CompletableDeferred<Datagram>)

    private val socket = UdpSocket(broadcast, multicastInterface)
    private val pending = ConcurrentHashMap<Long, Pending>()
    private val counter = AtomicLong()

    init {
        socket.onReceive = { datagram ->
            val hit = pending.entries.firstOrNull { it.value.match(datagram) }
            if (hit != null && pending.remove(hit.key) != null) hit.value.result.complete(datagram)
        }
    }

    suspend fun request(payload: ByteArray, ip: IPv4, port: Int, timeoutMs: Int, match: (Datagram) -> Boolean): Datagram? {
        val id = counter.incrementAndGet()
        val result = CompletableDeferred<Datagram>()
        pending[id] = Pending(match, result)
        try {
            if (!socket.send(payload, ip, port)) return null
            return withTimeoutOrNull(timeoutMs.toLong().coerceAtLeast(1)) { result.await() }
        } finally {
            pending.remove(id)
        }
    }

    override fun close() = socket.close()
}

/** Sends packets and gathers every reply for a fixed window. */
object UdpCollector {
    suspend fun collect(
        packets: List<Triple<ByteArray, IPv4, Int>>,
        windowMs: Int,
        broadcast: Boolean = false,
        multicastInterface: String? = null,
        resendAfterMs: Int? = null,
    ): List<Datagram> {
        val socket = runCatching { UdpSocket(broadcast, multicastInterface) }.getOrNull() ?: return emptyList()
        socket.use {
            val received = java.util.Collections.synchronizedList(mutableListOf<Datagram>())
            it.onReceive = { datagram -> received += datagram }
            packets.forEach { (data, ip, port) -> it.send(data, ip, port) }
            if (resendAfterMs != null && resendAfterMs < windowMs) {
                delay(resendAfterMs.toLong())
                packets.forEach { (data, ip, port) -> it.send(data, ip, port) }
                delay((windowMs - resendAfterMs).toLong())
            } else {
                delay(windowMs.toLong())
            }
            return synchronized(received) { received.toList() }
        }
    }
}
