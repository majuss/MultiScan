package io.github.majuss.multiscan.core.protocols

import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.NetworkInterfaceInfo
import io.github.majuss.multiscan.core.net.UdpCollector
import io.github.majuss.multiscan.core.net.UdpExchange
import java.io.ByteArrayOutputStream
import kotlin.random.Random

data class SrvRecord(val priority: Int, val weight: Int, val port: Int, val target: String)

data class PointerResult(val name: String?, val answered: Boolean)

/** Raw UDP DNS queries against the configured name servers (PTR and SRV). */
class UnicastDns(val servers: List<IPv4>) : AutoCloseable {
    private val exchange = runCatching { UdpExchange() }.getOrNull()
    private val answering = java.util.concurrent.ConcurrentHashMap.newKeySet<IPv4>()
    private val timeouts = java.util.concurrent.ConcurrentHashMap<IPv4, Int>()

    /** Servers that never answered after a few tries are skipped (e.g. resolvers that ignore PTR). */
    private fun usable(server: IPv4) = server in answering || (timeouts[server] ?: 0) < SILENT_LIMIT

    /**
     * PTR answer from the first server that replies. A negative answer is final:
     * asking further servers would pick up foreign records, e.g. from a VPN resolver
     * that knows another network using the same private range.
     */
    suspend fun pointer(ip: IPv4, timeoutMs: Int): PointerResult {
        for (server in servers.filter(::usable)) {
            val message = query(ip.reversePointerName, DnsType.PTR, server, timeoutMs) ?: continue
            val name = message.records.firstNotNullOfOrNull { (it.value as? DnsValue.Ptr)?.name?.takeIf(String::isNotEmpty) }
            return PointerResult(name, true)
        }
        return PointerResult(null, false)
    }

    suspend fun service(name: String, timeoutMs: Int): List<SrvRecord> {
        for (server in servers.filter(::usable)) {
            val message = query(name, DnsType.SRV, server, timeoutMs) ?: continue
            return message.records.mapNotNull { r -> (r.value as? DnsValue.Srv)?.let { SrvRecord(it.priority, it.weight, it.port, it.target) } }
        }
        return emptyList()
    }

    private suspend fun query(name: String, type: Int, server: IPv4, timeoutMs: Int): DnsMessage? {
        val exchange = exchange ?: return null
        val id = DnsMessage.nextId()
        val packet = DnsMessage.query(id, true, listOf(name to type))
        val reply = exchange.request(packet, server, 53, timeoutMs) { d ->
            d.source == server && d.port == 53 && DnsMessage.parse(d.data)?.answers(id, name) == true
        }
        if (reply == null) timeouts.merge(server, 1, Int::plus) else answering += server
        return reply?.let { DnsMessage.parse(it.data) }
    }

    override fun close() { exchange?.close() }

    private companion object {
        const val SILENT_LIMIT = 3
    }
}

/** Link-Local Multicast Name Resolution reverse lookups (RFC 4795). */
class LlmnrClient(iface: NetworkInterfaceInfo) : AutoCloseable {
    private val exchange = runCatching { UdpExchange(multicastInterface = iface.name) }.getOrNull()

    suspend fun pointer(ip: IPv4, timeoutMs: Int): String? {
        val exchange = exchange ?: return null
        val id = DnsMessage.nextId()
        val name = ip.reversePointerName
        val reply = exchange.request(DnsMessage.query(id, false, listOf(name to DnsType.PTR)), IPv4.LLMNR_GROUP, 5355, timeoutMs) { d ->
            DnsMessage.parse(d.data)?.answers(id, name) == true
        } ?: return null
        return DnsMessage.parse(reply.data)?.records?.firstNotNullOfOrNull { (it.value as? DnsValue.Ptr)?.name?.takeIf(String::isNotEmpty) }
    }

    override fun close() { exchange?.close() }
}

/** NetBIOS name service node-status (NBSTAT) queries. */
class NbnsClient : AutoCloseable {
    private val exchange = runCatching { UdpExchange(broadcast = true) }.getOrNull()

    suspend fun name(ip: IPv4, timeoutMs: Int): String? {
        val reply = exchange?.request(nodeStatusQuery(), ip, 137, timeoutMs) { it.source == ip } ?: return null
        return parseNodeStatus(reply.data)
    }

    override fun close() { exchange?.close() }

    companion object {
        /** Broadcasts one node-status query to the subnet and collects every answer. */
        suspend fun broadcast(iface: NetworkInterfaceInfo, windowMs: Int): Map<IPv4, String> {
            val replies = UdpCollector.collect(listOf(Triple(nodeStatusQuery(), iface.subnet.broadcast, 137)), windowMs, broadcast = true)
            val names = linkedMapOf<IPv4, String>()
            for (reply in replies) {
                if (reply.port != 137 || reply.source !in iface.subnet) continue
                parseNodeStatus(reply.data)?.let { names[reply.source] = it }
            }
            return names
        }

        fun nodeStatusQuery(): ByteArray {
            val out = ByteArrayOutputStream()
            out.write16(Random.nextInt(0, 0x10000))
            out.write16(0)
            out.write16(1)
            repeat(3) { out.write16(0) }
            out.write(encodeNetbiosName("*"))
            out.write16(0x21) // NBSTAT
            out.write16(1)
            return out.toByteArray()
        }

        fun encodeNetbiosName(name: String): ByteArray {
            val raw = name.toByteArray(Charsets.US_ASCII).take(15)
            val padded = raw + List(15 - raw.size) { 0x20.toByte() } + listOf(0.toByte())
            val out = ByteArrayOutputStream()
            out.write(0x20)
            for (b in padded) {
                val v = b.toInt() and 0xFF
                out.write((v ushr 4 and 0x0F) + 0x41)
                out.write((v and 0x0F) + 0x41)
            }
            out.write(0)
            return out.toByteArray()
        }

        /** Machine name from a node-status response; unique names win over group entries. */
        fun parseNodeStatus(data: ByteArray): String? {
            if (data.size < 12) return null
            val qd = data.u16(4)
            if (data.u16(6) == 0) return null
            var offset = 12
            repeat(qd) {
                val (_, next) = DnsMessage.readName(data, offset) ?: return null
                offset = next + 4
            }
            val (_, afterName) = DnsMessage.readName(data, offset) ?: return null
            if (afterName + 10 > data.size) return null
            val type = data.u16(afterName)
            val length = data.u16(afterName + 8)
            var index = afterName + 10
            if (type != 0x21 || length < 1 || index + length > data.size) return null
            val count = data[index].toInt() and 0xFF
            index++
            var fallback: String? = null
            repeat(count) {
                if (index + 18 > data.size) return fallback
                val name = String(data, index, 15, Charsets.US_ASCII).trim { it <= ' ' }
                val suffix = data[index + 15].toInt() and 0xFF
                val flags = data.u16(index + 16)
                index += 18
                if (name.isEmpty()) return@repeat
                val group = flags and 0x8000 != 0
                if (!group && (suffix == 0x00 || suffix == 0x20)) return name
                if (fallback == null) fallback = name
            }
            return fallback
        }
    }
}
