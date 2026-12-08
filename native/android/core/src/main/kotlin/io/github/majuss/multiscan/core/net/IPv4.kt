package io.github.majuss.multiscan.core.net

import java.net.Inet4Address
import java.net.InetAddress

/** IPv4 address as a 32-bit value (network order bits, compared unsigned). */
@JvmInline
value class IPv4(val value: Int) : Comparable<IPv4> {
    val unsigned: Long get() = value.toLong() and 0xFFFF_FFFFL
    val octets: IntArray get() = intArrayOf(value ushr 24 and 0xFF, value ushr 16 and 0xFF, value ushr 8 and 0xFF, value and 0xFF)
    val bytes: ByteArray get() = octets.map { it.toByte() }.toByteArray()
    val isMulticast: Boolean get() = octets[0] in 224..239
    val isLinkLocal: Boolean get() = octets[0] == 169 && octets[1] == 254
    val isLoopback: Boolean get() = octets[0] == 127

    /** `d.c.b.a.in-addr.arpa` name used for PTR lookups. */
    val reversePointerName: String
        get() = octets.let { "${it[3]}.${it[2]}.${it[1]}.${it[0]}.in-addr.arpa" }

    fun toInetAddress(): InetAddress = InetAddress.getByAddress(bytes)

    override fun compareTo(other: IPv4): Int = unsigned.compareTo(other.unsigned)
    override fun toString(): String = octets.joinToString(".")

    companion object {
        val MDNS_GROUP = IPv4(0xE00000FB.toInt())
        val LLMNR_GROUP = IPv4(0xE00000FC.toInt())
        val SSDP_GROUP = IPv4(0xEFFFFFFA.toInt())

        fun parse(text: String): IPv4? {
            val parts = text.split('.')
            if (parts.size != 4) return null
            var value = 0
            for (part in parts) {
                if (part.isEmpty() || part.length > 3 || !part.all(Char::isDigit)) return null
                val octet = part.toInt()
                if (octet > 255) return null
                value = value shl 8 or octet
            }
            return IPv4(value)
        }

        fun of(address: InetAddress): IPv4? =
            (address as? Inet4Address)?.address?.let { b ->
                IPv4((b[0].toInt() and 0xFF shl 24) or (b[1].toInt() and 0xFF shl 16) or (b[2].toInt() and 0xFF shl 8) or (b[3].toInt() and 0xFF))
            }

        fun fromBytes(bytes: ByteArray, offset: Int): IPv4 =
            IPv4((bytes[offset].toInt() and 0xFF shl 24) or (bytes[offset + 1].toInt() and 0xFF shl 16) or
                (bytes[offset + 2].toInt() and 0xFF shl 8) or (bytes[offset + 3].toInt() and 0xFF))
    }
}

/** Subnet math for an interface address. */
data class IPv4Subnet(val address: IPv4, val prefixLength: Int) {
    val mask: Int get() = if (prefixLength <= 0) 0 else (-1 shl (32 - prefixLength.coerceAtMost(32)))
    val network: IPv4 get() = IPv4(address.value and mask)
    val broadcast: IPv4 get() = IPv4(network.value or mask.inv())

    operator fun contains(ip: IPv4): Boolean = (ip.value and mask) == network.value

    /**
     * Host addresses to sweep. Subnets wider than /24 are narrowed to the /24 that
     * contains our own address so large networks stay fast.
     */
    fun sweepTargets(maxHosts: Int): List<IPv4> {
        val effective = if (prefixLength < 24) IPv4Subnet(address, 24) else this
        if (effective.prefixLength >= 31) return listOf(effective.address)
        val first = effective.network.unsigned + 1
        val last = effective.broadcast.unsigned - 1
        if (last < first) return emptyList()
        val count = minOf(last - first + 1, maxHosts.toLong()).toInt()
        return (0 until count).map { IPv4((first + it).toInt()) }
    }
}

object IpText {
    fun isIPv4(text: String): Boolean = IPv4.parse(text) != null

    fun isIPv6(text: String): Boolean {
        val bare = text.substringBefore('%')
        if (!bare.contains(':') || bare.any { !(it.isLetterOrDigit() || it == ':' || it == '.') }) return false
        return runCatching { InetAddress.getByName(bare) is java.net.Inet6Address }.getOrDefault(false)
    }

    fun isIPAddress(text: String): Boolean = isIPv4(text) || isIPv6(text)
}
