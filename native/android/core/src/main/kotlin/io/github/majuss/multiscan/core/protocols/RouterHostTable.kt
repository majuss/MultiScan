package io.github.majuss.multiscan.core.protocols

import io.github.majuss.multiscan.core.HostNames
import io.github.majuss.multiscan.core.concurrentMap
import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.IPv4Subnet

/** One entry of the router's host table. */
data class RouterHost(val ip: IPv4, val mac: String?, val name: String?, val active: Boolean)

/**
 * Reads the host table of TR-064 routers (AVM FRITZ!Box and others) through the `Hosts`
 * service on port 49000. `GetGenericHostEntry` answers without login and returns name,
 * IP, MAC and an active flag for every device the router knows, which fills in names
 * when reverse DNS has gaps and MACs where Android hides ARP.
 */
object RouterHostTable {
    private const val SERVICE = "urn:dslforum-org:service:Hosts:1"

    suspend fun fetch(candidates: List<IPv4>, timeoutMs: Int): List<RouterHost> {
        for (router in candidates) {
            val count = call(router, "GetHostNumberOfEntries", "", timeoutMs)?.let { value("NewHostNumberOfEntries", it) }?.toIntOrNull()
            if (count == null || count <= 0) continue
            return concurrentMap((0 until minOf(count, 1024)).toList(), 8) { entry(router, it, timeoutMs) }.filterNotNull()
        }
        return emptyList()
    }

    private suspend fun entry(router: IPv4, index: Int, timeoutMs: Int): RouterHost? {
        val xml = call(router, "GetGenericHostEntry", "<NewIndex>$index</NewIndex>", timeoutMs) ?: return null
        val ip = value("NewIPAddress", xml)?.let(IPv4::parse) ?: return null
        return RouterHost(ip, HostNames.normalizeMac(value("NewMACAddress", xml)), value("NewHostName", xml), value("NewActive", xml) == "1")
    }

    private suspend fun call(router: IPv4, action: String, arguments: String, timeoutMs: Int): String? {
        val envelope = """<?xml version="1.0" encoding="utf-8"?>""" +
            """<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">""" +
            """<s:Body><u:$action xmlns:u="$SERVICE">$arguments</u:$action></s:Body></s:Envelope>"""
        val response = HttpProbe.fetch(
            "http://$router:49000/upnp/control/hosts", "POST", timeoutMs, 16_000, 0,
            body = envelope.toByteArray(),
            headers = mapOf("Content-Type" to "text/xml; charset=\"utf-8\"", "SOAPAction" to "$SERVICE#$action"),
        )
        return response?.takeIf { it.status == 200 }?.body
    }

    fun value(tag: String, xml: String): String? =
        xml.substringAfter("<$tag>", "").substringBefore("</$tag>", "").trim().ifEmpty { null }

    /** Routers worth asking: resolvers inside the subnet, then the first host address. */
    fun candidates(subnet: IPv4Subnet, nameServers: List<IPv4>): List<IPv4> =
        (nameServers.filter { it in subnet } + IPv4(subnet.network.value + 1)).distinct()
}
