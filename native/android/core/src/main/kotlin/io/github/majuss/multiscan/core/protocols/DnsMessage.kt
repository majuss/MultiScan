package io.github.majuss.multiscan.core.protocols

import io.github.majuss.multiscan.core.net.IPv4
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger
import kotlin.random.Random

object DnsType {
    const val A = 1
    const val PTR = 12
    const val TXT = 16
    const val AAAA = 28
    const val SRV = 33
}

sealed interface DnsValue {
    data class A(val ip: IPv4) : DnsValue
    data class Aaaa(val address: String) : DnsValue
    data class Ptr(val name: String) : DnsValue
    data class Srv(val priority: Int, val weight: Int, val port: Int, val target: String) : DnsValue
    data class Txt(val strings: List<String>) : DnsValue
    data object Other : DnsValue
}

data class DnsRecord(val name: String, val type: Int, val value: DnsValue)

data class DnsMessage(
    val id: Int,
    val flags: Int,
    val questions: List<Pair<String, Int>>,
    /** Answer, authority and additional sections combined. */
    val records: List<DnsRecord>,
) {
    val isResponse: Boolean get() = flags and 0x8000 != 0

    /**
     * True if this answers query [id] for [name]. Checking the echoed question as well
     * as the ID keeps concurrent queries on one socket from taking each other's answers.
     */
    fun answers(id: Int, name: String): Boolean =
        isResponse && this.id == id && questions.firstOrNull()?.first?.equals(name, ignoreCase = true) == true

    companion object {
        private val idCounter = AtomicInteger(Random.nextInt(0, 0x10000))

        /** Sequential transaction IDs from a random start, unique among in-flight queries. */
        fun nextId(): Int = idCounter.incrementAndGet() and 0xFFFF

        fun query(id: Int, recursionDesired: Boolean, questions: List<Pair<String, Int>>): ByteArray {
            val out = ByteArrayOutputStream()
            out.write16(id)
            out.write16(if (recursionDesired) 0x0100 else 0)
            out.write16(questions.size)
            repeat(3) { out.write16(0) }
            for ((name, type) in questions) {
                out.write(encodeName(name))
                out.write16(type)
                out.write16(1)
            }
            return out.toByteArray()
        }

        fun encodeName(name: String): ByteArray {
            val out = ByteArrayOutputStream()
            for (label in name.split('.').filter { it.isNotEmpty() }) {
                val bytes = label.toByteArray(Charsets.UTF_8).take(63).toByteArray()
                out.write(bytes.size)
                out.write(bytes)
            }
            out.write(0)
            return out.toByteArray()
        }

        fun parse(data: ByteArray): DnsMessage? {
            if (data.size < 12) return null
            val qd = data.u16(4)
            val rrCount = data.u16(6) + data.u16(8) + data.u16(10)
            var offset = 12
            val questions = mutableListOf<Pair<String, Int>>()
            repeat(qd) {
                val (name, next) = readName(data, offset) ?: return null
                if (next + 4 > data.size) return null
                questions += name to data.u16(next)
                offset = next + 4
            }
            val records = mutableListOf<DnsRecord>()
            for (i in 0 until rrCount) {
                val (name, next) = readName(data, offset) ?: break
                if (next + 10 > data.size) break
                val type = data.u16(next)
                val length = data.u16(next + 8)
                val rdata = next + 10
                if (rdata + length > data.size) break
                records += DnsRecord(name, type, decode(data, type, rdata, length))
                offset = rdata + length
            }
            return DnsMessage(data.u16(0), data.u16(2), questions, records)
        }

        private fun decode(data: ByteArray, type: Int, offset: Int, length: Int): DnsValue = when {
            type == DnsType.A && length == 4 -> DnsValue.A(IPv4.fromBytes(data, offset))
            type == DnsType.AAAA && length == 16 ->
                DnsValue.Aaaa(InetAddress.getByAddress(data.copyOfRange(offset, offset + 16)).hostAddress.substringBefore('%'))
            type == DnsType.PTR -> readName(data, offset)?.let { DnsValue.Ptr(it.first) } ?: DnsValue.Other
            type == DnsType.SRV && length >= 6 ->
                DnsValue.Srv(data.u16(offset), data.u16(offset + 2), data.u16(offset + 4), readName(data, offset + 6)?.first ?: "")
            type == DnsType.TXT -> {
                val strings = mutableListOf<String>()
                var index = offset
                while (index < offset + length) {
                    val count = data[index].toInt() and 0xFF
                    val start = index + 1
                    if (start + count > offset + length) break
                    strings += String(data, start, count, Charsets.UTF_8)
                    index = start + count
                }
                DnsValue.Txt(strings)
            }
            else -> DnsValue.Other
        }

        /** Reads a possibly compressed name; returns it with the offset after it. */
        fun readName(data: ByteArray, start: Int): Pair<String, Int>? {
            val labels = mutableListOf<String>()
            var offset = start
            var end: Int? = null
            var jumps = 0
            while (offset < data.size) {
                val length = data[offset].toInt() and 0xFF
                if (length == 0) return labels.joinToString(".") to (end ?: (offset + 1))
                if (length and 0xC0 == 0xC0) {
                    if (offset + 1 >= data.size || jumps >= 16) return null
                    if (end == null) end = offset + 2
                    offset = (length and 0x3F shl 8) or (data[offset + 1].toInt() and 0xFF)
                    jumps++
                    continue
                }
                val labelStart = offset + 1
                if (labelStart + length > data.size) return null
                labels += String(data, labelStart, length, Charsets.UTF_8)
                offset = labelStart + length
            }
            return null
        }
    }
}

internal fun ByteArray.u16(offset: Int): Int = (this[offset].toInt() and 0xFF shl 8) or (this[offset + 1].toInt() and 0xFF)
internal fun ByteArray.u16le(offset: Int): Int = (this[offset].toInt() and 0xFF) or (this[offset + 1].toInt() and 0xFF shl 8)
internal fun ByteArrayOutputStream.write16(value: Int) {
    write(value ushr 8 and 0xFF)
    write(value and 0xFF)
}
