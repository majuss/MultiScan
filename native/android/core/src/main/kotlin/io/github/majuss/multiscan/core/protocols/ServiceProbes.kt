package io.github.majuss.multiscan.core.protocols

import io.github.majuss.multiscan.core.HostNames
import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.UdpExchange
import io.github.majuss.multiscan.core.BlockingIo
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.channels.AsynchronousSocketChannel
import java.nio.channels.CompletionHandler
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume
import java.security.cert.X509Certificate
import javax.net.ssl.SSLSocket
import kotlin.random.Random

/** TCP reachability, SSH/Telnet greetings and TLS certificate names. */
object ServiceProbes {
    /**
     * True if [port] answers at all: an accepted connection or an active refusal (RST).
     * Uses a non-blocking channel so hundreds of probes do not pin threads.
     */
    suspend fun tcpProbe(ip: IPv4, port: Int, timeoutMs: Int): Boolean {
        val channel = runCatching { AsynchronousSocketChannel.open() }.getOrNull() ?: return false
        return try {
            withTimeoutOrNull(timeoutMs.toLong()) {
                suspendCancellableCoroutine { continuation ->
                    channel.connect(InetSocketAddress(ip.toInetAddress(), port), null, object : CompletionHandler<Void?, Nothing?> {
                        override fun completed(result: Void?, attachment: Nothing?) = continuation.resume(true)
                        // Refused means the host is up and the port closed.
                        override fun failed(exc: Throwable, attachment: Nothing?) = continuation.resume(exc is ConnectException)
                    })
                }
            } ?: false
        } finally {
            runCatching { channel.close() }
        }
    }

    /** Probes [ports] in parallel; returns the fastest answering port's round trip. */
    suspend fun tcpReachable(ip: IPv4, ports: List<Int>, timeoutMs: Int): Double? = coroutineScope {
        ports.map { port ->
            async {
                val start = System.nanoTime()
                if (tcpProbe(ip, port, timeoutMs)) (System.nanoTime() - start) / 1e6 else null
            }
        }.awaitAll().filterNotNull().minOrNull()
    }

    suspend fun sshBannerName(ip: IPv4, timeoutMs: Int): String? = banner(ip, 22, timeoutMs, 80, sendNewline = true)?.let(HostNames::fromBanner)

    suspend fun telnetBannerName(ip: IPv4, timeoutMs: Int): String? = banner(ip, 23, timeoutMs, 120, sendNewline = false)?.let(HostNames::fromBanner)

    private suspend fun banner(ip: IPv4, port: Int, timeoutMs: Int, maxLength: Int, sendNewline: Boolean): String? =
        withContext(BlockingIo) {
            runCatching {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress(ip.toInetAddress(), port), timeoutMs)
                    socket.soTimeout = timeoutMs
                    if (sendNewline) socket.getOutputStream().write('\n'.code)
                    val input = socket.getInputStream()
                    val line = StringBuilder()
                    while (true) {
                        val b = try { input.read() } catch (_: Exception) { -1 }
                        if (b < 0 || b == 10 || b == 13) break
                        if (line.length < maxLength) line.append(b.toChar())
                    }
                    line.toString().ifEmpty { null }
                }
            }.getOrNull()
        }

    /** Common name of the certificate presented on port 443. */
    suspend fun tlsCommonName(ip: IPv4, timeoutMs: Int): String? = withContext(BlockingIo) {
        runCatching {
            Socket().use { plain ->
                plain.connect(InetSocketAddress(ip.toInetAddress(), 443), timeoutMs)
                plain.soTimeout = timeoutMs
                (HttpProbe.trustAllFactory.createSocket(plain, ip.toString(), 443, true) as SSLSocket).use { tls ->
                    tls.startHandshake()
                    val leaf = tls.session.peerCertificates.firstOrNull() as? X509Certificate
                    leaf?.subjectX500Principal?.name?.let { Regex("CN=([^,]+)").find(it)?.groupValues?.get(1)?.trim() }
                }
            }
        }.getOrNull()
    }
}

/** SNMP v2c/v1 GET of sysName and sysDescr with community `public`. */
object SnmpProbe {
    val SYS_NAME = intArrayOf(1, 3, 6, 1, 2, 1, 1, 5, 0)
    val SYS_DESCR = intArrayOf(1, 3, 6, 1, 2, 1, 1, 1, 0)

    suspend fun names(ip: IPv4, timeoutMs: Int): Set<String> {
        val exchange = runCatching { UdpExchange() }.getOrNull() ?: return emptySet()
        exchange.use {
            val names = LinkedHashSet<String>()
            for (version in listOf(1, 0)) {
                for (oid in listOf(SYS_NAME, SYS_DESCR)) {
                    val packet = getRequest(Random.nextInt(1, Int.MAX_VALUE), version, oid)
                    val reply = it.request(packet, ip, 161, timeoutMs) { d -> d.source == ip && d.port == 161 }
                    reply?.let { r -> parseString(r.data, oid) }?.takeIf(String::isNotEmpty)?.let(names::add)
                }
                if (names.isNotEmpty()) break
            }
            return names
        }
    }

    fun getRequest(requestId: Int, version: Int, oid: IntArray): ByteArray {
        val varBind = Ber.sequence(Ber.oid(oid) + byteArrayOf(0x05, 0x00))
        val pdu = Ber.sequence(Ber.integer(requestId.toLong()) + Ber.integer(0) + Ber.integer(0) + Ber.sequence(varBind), 0xA0)
        return Ber.sequence(Ber.integer(version.toLong()) + Ber.octetString("public".toByteArray()) + pdu)
    }

    /** Finds the OID in the response and decodes the OCTET STRING after it. */
    fun parseString(data: ByteArray, oid: IntArray): String? {
        val needle = Ber.oid(oid)
        for (start in 0..(data.size - needle.size)) {
            if (!data.copyOfRange(start, start + needle.size).contentEquals(needle)) continue
            var index = start + needle.size
            if (index >= data.size || data[index].toInt() != 0x04) continue
            index++
            if (index >= data.size) continue
            var length = data[index++].toInt() and 0xFF
            if (length and 0x80 != 0) {
                val count = length and 0x7F
                if (index + count > data.size) continue
                length = 0
                repeat(count) { length = length shl 8 or (data[index++].toInt() and 0xFF) }
            }
            if (index + length > data.size) continue
            return String(data, index, length, Charsets.UTF_8).trim()
        }
        return null
    }
}

/** ASN.1 BER helpers. */
object Ber {
    fun length(value: Int): ByteArray {
        if (value < 128) return byteArrayOf(value.toByte())
        val bytes = mutableListOf<Byte>()
        var remaining = value
        while (remaining > 0) {
            bytes.add(0, (remaining and 0xFF).toByte())
            remaining = remaining ushr 8
        }
        return byteArrayOf((0x80 or bytes.size).toByte()) + bytes.toByteArray()
    }

    fun sequence(content: ByteArray, tag: Int = 0x30): ByteArray = byteArrayOf(tag.toByte()) + length(content.size) + content

    fun integer(value: Long): ByteArray {
        val bytes = mutableListOf<Byte>()
        var remaining = value
        do {
            bytes.add(0, (remaining and 0xFF).toByte())
            remaining = remaining ushr 8
        } while (remaining > 0)
        if (bytes[0].toInt() and 0x80 != 0) bytes.add(0, 0)
        return byteArrayOf(0x02) + length(bytes.size) + bytes.toByteArray()
    }

    fun octetString(content: ByteArray): ByteArray = byteArrayOf(0x04) + length(content.size) + content

    fun oid(parts: IntArray): ByteArray {
        if (parts.size < 2) return byteArrayOf(0x06, 0x00)
        val body = ByteArrayOutputStream()
        body.write(40 * parts[0] + parts[1])
        for (part in parts.drop(2)) {
            val stack = mutableListOf(part and 0x7F)
            var value = part ushr 7
            while (value > 0) {
                stack.add(0x80 or (value and 0x7F))
                value = value ushr 7
            }
            stack.reversed().forEach(body::write)
        }
        val bytes = body.toByteArray()
        return byteArrayOf(0x06) + length(bytes.size) + bytes
    }
}
