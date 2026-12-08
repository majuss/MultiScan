package io.github.majuss.multiscan.core.protocols

import io.github.majuss.multiscan.core.ScanConfiguration
import io.github.majuss.multiscan.core.ScanTimeouts
import io.github.majuss.multiscan.core.concurrentMap
import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.IpText
import io.github.majuss.multiscan.core.net.UdpCollector
import java.net.URI
import java.net.URLDecoder
import java.util.UUID

/** UPnP / SSDP discovery: M-SEARCH, then the device description XML. */
object SsdpDiscovery {
    private val friendlyName = Regex("<friendlyName>([^<]{1,200})</friendlyName>", RegexOption.IGNORE_CASE)
    private val modelName = Regex("<modelName>([^<]{1,200})</modelName>", RegexOption.IGNORE_CASE)
    private val presentationUrl = Regex("<presentationURL>([^<]{1,300})</presentationURL>", RegexOption.IGNORE_CASE)

    suspend fun discover(config: ScanConfiguration): Map<IPv4, Set<String>> {
        val message = listOf(
            "M-SEARCH * HTTP/1.1", "HOST: 239.255.255.250:1900", "MAN: \"ssdp:discover\"", "MX: 1", "ST: ssdp:all", "", "",
        ).joinToString("\r\n")
        val window = config.timeout(ScanTimeouts.SSDP_LISTEN)
        val replies = UdpCollector.collect(
            listOf(Triple(message.toByteArray(), IPv4.SSDP_GROUP, 1900)), window,
            multicastInterface = config.iface.name, resendAfterMs = window / 3,
        )
        val locations = linkedMapOf<IPv4, String>()
        for (reply in replies) {
            if (reply.source !in config.iface.subnet) continue
            parseHeaders(String(reply.data, Charsets.UTF_8))["location"]?.let { locations[reply.source] = it }
        }
        val fetchTimeout = config.timeout(ScanTimeouts.SSDP_FETCH)
        val hintsTimeout = config.timeout(ScanTimeouts.HTTP_HINTS_FROM_URL)
        val entries = locations.entries.toList()
        val names = concurrentMap(entries, 8) { describe(it.value, fetchTimeout, hintsTimeout) }
        return entries.zip(names).filter { it.second.isNotEmpty() }.associate { it.first.key to it.second }
    }

    fun parseHeaders(payload: String): Map<String, String> {
        val headers = mutableMapOf<String, String>()
        for (line in payload.lines()) {
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val key = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()
            if (key.isNotEmpty() && value.isNotEmpty()) headers[key] = value
        }
        return headers
    }

    private suspend fun describe(location: String, timeoutMs: Int, hintsTimeoutMs: Int): Set<String> {
        val response = HttpProbe.fetch(location, timeoutMs = timeoutMs, maxBytes = 60_000, maxRedirects = 2) ?: return emptySet()
        val names = LinkedHashSet<String>()
        for (regex in listOf(friendlyName, modelName)) {
            regex.find(response.body)?.groupValues?.get(1)?.trim()?.takeIf(String::isNotEmpty)?.let(names::add)
        }
        presentationUrl.find(response.body)?.groupValues?.get(1)?.trim()?.takeIf(String::isNotEmpty)?.let { presentation ->
            runCatching { URI(location).resolve(presentation).toString() }.getOrNull()?.let { names += HttpProbe.hintsFromUrl(it, hintsTimeoutMs) }
        }
        return names
    }
}

/** WS-Discovery probe (Windows hosts, printers, cameras). */
object WsDiscovery {
    private val xaddrs = Regex("""<(?:\w+:)?XAddrs>([^<]+)</(?:\w+:)?XAddrs>""", RegexOption.IGNORE_CASE)
    private val scopes = Regex("""<(?:\w+:)?Scopes[^>]*>([^<]+)</(?:\w+:)?Scopes>""", RegexOption.IGNORE_CASE)

    suspend fun discover(config: ScanConfiguration): Map<IPv4, String> {
        val probe = """<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" """ +
            """xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">""" +
            """<e:Header><w:MessageID>uuid:${UUID.randomUUID()}</w:MessageID><w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>""" +
            """<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe/></e:Body></e:Envelope>"""
        val window = config.timeout(ScanTimeouts.WSD_LISTEN)
        val replies = UdpCollector.collect(
            listOf(Triple(probe.toByteArray(), IPv4.SSDP_GROUP, 3702)), window,
            multicastInterface = config.iface.name, resendAfterMs = window / 3,
        )
        return replies.filter { it.source in config.iface.subnet }
            .mapNotNull { r -> extractName(String(r.data, Charsets.UTF_8))?.let { r.source to it } }
            .toMap()
    }

    /** Host name from XAddrs (when not an IP literal) or a `hostname=` scope. */
    fun extractName(payload: String): String? {
        xaddrs.find(payload)?.groupValues?.get(1)?.split(Regex("\\s+"))?.forEach { entry ->
            val host = runCatching { URI(entry).host }.getOrNull()
            if (!host.isNullOrEmpty() && !IpText.isIPAddress(host)) return host
        }
        scopes.find(payload)?.groupValues?.get(1)?.split(Regex("\\s+"))?.forEach { token ->
            val index = token.indexOf("hostname=")
            if (index >= 0) {
                val name = token.substring(index + "hostname=".length).trim()
                if (name.isNotEmpty()) return runCatching { URLDecoder.decode(name, "UTF-8") }.getOrDefault(name)
            }
        }
        return null
    }
}
