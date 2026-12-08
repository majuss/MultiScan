package io.github.majuss.multiscan.core

import io.github.majuss.multiscan.core.net.IpText

/** Hostname and MAC normalization rules shared by every discovery source. */
object HostNames {
    private val lanSuffix = Regex("""\.(fritz\.box|local|home|lan|localdomain|internal|box|router|gateway|modem)$""", RegexOption.IGNORE_CASE)
    private val bannerToken = Regex("""([a-z0-9][a-z0-9\-]{1,63})(?:\.[a-z0-9\-.]{1,63})?""")

    /** Removes well-known LAN suffixes (`printer.fritz.box` → `printer`). */
    fun stripLanDomain(name: String): String = name.replaceFirst(lanSuffix, "")

    /** Keeps printable ASCII, drops reverse-zone names and bare IP literals. */
    fun clean(raw: String?): String? {
        if (raw == null) return null
        var cleaned = raw.filter { it.code in 0x20..0x7E }.trim()
        if (cleaned.endsWith('.')) cleaned = cleaned.dropLast(1)
        if (cleaned.isEmpty()) return null
        val lower = cleaned.lowercase()
        if (lower.endsWith(".in-addr.arpa") || lower.endsWith(".ip6.arpa")) return null
        if (IpText.isIPAddress(cleaned)) return null
        return cleaned
    }

    /** Names that are placeholders rather than real hostnames. */
    fun isWeak(name: String): Boolean {
        val lower = name.lowercase()
        if (lower == "ssh-2" || lower.startsWith("ssh-2.")) return true
        return "login" in lower || "unknown" in lower
    }

    /** Weak banner/HTTP names must not displace names from DNS or mDNS. */
    fun shouldIgnoreWeak(clean: String, source: HostSource, sources: Set<HostSource>, current: String?): Boolean {
        if (!isWeak(clean) || current.isNullOrEmpty()) return false
        if (source != HostSource.SSH && source != HostSource.HTTP && source != HostSource.HTTP_HINT) return false
        return HostSource.DNS in sources || HostSource.MDNS in sources || HostSource.MDNS_REVERSE in sources
    }

    /**
     * Generated identifiers (UUIDs, hex serials, base64 tokens) that devices publish
     * as mDNS names; useless as display names.
     */
    fun isOpaqueIdentifier(name: String): Boolean {
        val label = name.substringBefore('.')
        if (' ' in label) return false
        var run = 0
        var longest = 0
        for (c in label) {
            if (c.isDigit() || c.lowercaseChar() in 'a'..'f') {
                run++
                longest = maxOf(longest, run)
            } else if (c != '-') {
                run = 0
            }
        }
        if (longest >= 16) return true
        val upper = label.count(Char::isUpperCase)
        val lower = label.count(Char::isLowerCase)
        val digits = label.count(Char::isDigit)
        return label.length >= 24 && '-' !in label && upper >= 4 && lower >= 4 && digits >= 2
    }

    /**
     * Normalizes MAC notations (`0:1a:2b:3:4:5`, `001a.2b03.0405`, `001A2B030405`) to
     * `00:1A:2B:03:04:05`. Returns null for all-zero, broadcast and redacted addresses.
     */
    fun normalizeMac(raw: String?): String? {
        if (raw.isNullOrEmpty()) return null
        val hex = "0123456789abcdefABCDEF"
        var bytes = mutableListOf<String>()
        if (raw.any { it == ':' || it == '-' || it == '.' }) {
            for (part in raw.split(Regex("[^0-9A-Fa-f]+"))) {
                if (part.isEmpty()) continue
                val chunk = if (part.length % 2 == 1) "0$part" else part
                chunk.chunked(2).forEach { bytes.add(it) }
            }
            bytes = if (bytes.size >= 6) bytes.take(6).toMutableList() else mutableListOf()
        }
        if (bytes.isEmpty()) {
            var cleaned = raw.filter { it in hex }
            if (cleaned.isEmpty()) return null
            if (cleaned.length % 2 == 1) cleaned = "0$cleaned"
            cleaned = cleaned.padStart(12, '0').take(12)
            bytes = cleaned.chunked(2).toMutableList()
        }
        val normalized = bytes.map { it.uppercase() }
        if (normalized.all { it == "00" } || normalized.all { it == "FF" }) return null
        val text = normalized.joinToString(":")
        return if (text == REDACTED_MAC) null else text
    }

    /** Placeholder Android/macOS report instead of a hidden hardware address. */
    const val REDACTED_MAC = "02:00:00:00:00:00"

    /** Extracts a hostname-looking token from an SSH/Telnet greeting. */
    fun fromBanner(line: String): String? {
        val cleaned = clean(line) ?: return null
        val lower = cleaned.lowercase()
        val generic = listOf("login", "username", "password", "welcome", "telnet", "ssh")
        if (generic.none { it in lower }) return cleaned
        return bannerToken.find(lower)?.value
    }
}
