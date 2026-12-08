package io.github.majuss.multiscan.core.protocols

import io.github.majuss.multiscan.core.HostNames
import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.NetworkInterfaceInfo
import io.github.majuss.multiscan.core.net.UdpSocket
import kotlinx.coroutines.delay

data class MdnsInfo(val name: String, val ipv6: String?, val aliases: Set<String>)

/** DNS-SD records keyed by lower-cased owner name. */
class MdnsRecords {
    val ptr = mutableMapOf<String, LinkedHashSet<String>>()
    val srv = mutableMapOf<String, String>()
    val txt = mutableMapOf<String, List<String>>()
    val a = mutableMapOf<String, LinkedHashSet<IPv4>>()
    val aaaa = mutableMapOf<String, LinkedHashSet<String>>()

    fun ingest(records: List<DnsRecord>) {
        for (record in records) {
            val key = record.name.lowercase()
            when (val v = record.value) {
                is DnsValue.Ptr -> ptr.getOrPut(key) { LinkedHashSet() }.add(v.name)
                is DnsValue.Srv -> srv[key] = v.target
                is DnsValue.Txt -> txt[key] = v.strings
                is DnsValue.A -> a.getOrPut(key) { LinkedHashSet() }.add(v.ip)
                is DnsValue.Aaaa -> aaaa.getOrPut(key) { LinkedHashSet() }.add(v.address)
                DnsValue.Other -> Unit
            }
        }
    }
}

/**
 * One-shot multicast DNS (legacy unicast queries from an ephemeral port, RFC 6762
 * §6.7). Records from all sections land in one store; follow-ups only ask for what
 * is still missing.
 */
class MdnsClient(private val iface: NetworkInterfaceInfo) : AutoCloseable {
    private val records = MdnsRecords()
    private val socket = runCatching { UdpSocket(multicastInterface = iface.name) }.getOrNull()

    init {
        socket?.onReceive = { d ->
            if (d.port == 5353) {
                DnsMessage.parse(d.data)?.takeIf { it.isResponse }?.let { m -> synchronized(records) { records.ingest(m.records) } }
            }
        }
    }

    private inline fun <T> snapshot(block: MdnsRecords.() -> T): T = synchronized(records) { records.block() }

    suspend fun discover(listenWindowMs: Int, budgetMs: Int, includeIpv6: Boolean): Map<String, MdnsInfo> {
        if (socket == null) return emptyMap()
        val enumeration = "_services._dns-sd._udp.local"
        send(listOf(enumeration to DnsType.PTR))
        delay(listenWindowMs / 2L)
        send(listOf(enumeration to DnsType.PTR))
        delay(listenWindowMs - listenWindowMs / 2L)

        val services = LinkedHashSet(snapshot { ptr[enumeration]?.toList().orEmpty() })
        services += FALLBACK_SERVICES
        send(services.map { it to DnsType.PTR })
        delay(budgetMs / 2L)

        val followUps = snapshot {
            services.flatMap { ptr[it.lowercase()].orEmpty() }.flatMap { instance ->
                buildList {
                    if (srv[instance.lowercase()] == null) add(instance to DnsType.SRV)
                    if (txt[instance.lowercase()] == null) add(instance to DnsType.TXT)
                }
            }
        }
        if (followUps.isNotEmpty()) {
            send(followUps)
            delay(budgetMs / 4L)
        }
        val addressQueries = snapshot {
            srv.values.map { it.lowercase() }.toSet().flatMap { target ->
                buildList {
                    if (a[target] == null) add(target to DnsType.A)
                    if (includeIpv6 && aaaa[target] == null) add(target to DnsType.AAAA)
                }
            }
        }
        if (addressQueries.isNotEmpty()) send(addressQueries)
        delay(budgetMs / 4L)
        return snapshot { buildHostMap(this, services, iface, includeIpv6) }
    }

    /** PTR lookups for `d.c.b.a.in-addr.arpa`, batched into a few packets. */
    suspend fun reverse(ips: List<IPv4>, timeoutMs: Int): Map<IPv4, String> {
        if (socket == null || ips.isEmpty()) return emptyMap()
        send(ips.map { it.reversePointerName to DnsType.PTR })
        delay(timeoutMs / 2L)
        send(snapshot { ips.filter { ptr[it.reversePointerName.lowercase()] == null } }.map { it.reversePointerName to DnsType.PTR })
        delay(timeoutMs - timeoutMs / 2L)
        return snapshot { ips.mapNotNull { ip -> ptr[ip.reversePointerName.lowercase()]?.firstOrNull()?.let { ip to it } }.toMap() }
    }

    private fun send(questions: List<Pair<String, Int>>) {
        val socket = socket ?: return
        val batch = mutableListOf<Pair<String, Int>>()
        var size = 12
        fun flush() {
            if (batch.isEmpty()) return
            socket.send(DnsMessage.query(0, false, batch.toList()), IPv4.MDNS_GROUP, 5353)
            batch.clear()
            size = 12
        }
        for (q in questions) {
            val cost = q.first.length + 6
            if (size + cost > 1200 || batch.size >= 24) flush()
            batch += q
            size += cost
        }
        flush()
    }

    override fun close() { socket?.close() }

    companion object {
        val FALLBACK_SERVICES = listOf(
            "_workstation._tcp.local", "_http._tcp.local", "_ssh._tcp.local", "_sftp-ssh._tcp.local",
            "_device-info._tcp.local", "_esphomelib._tcp.local", "_hap._tcp.local", "_googlecast._tcp.local",
        )

        /** Turns collected records into host info keyed by address text. */
        fun buildHostMap(data: MdnsRecords, services: Collection<String>, iface: NetworkInterfaceInfo, includeIpv6: Boolean): Map<String, MdnsInfo> {
            val aliasesByHost = mutableMapOf<String, LinkedHashSet<String>>()
            val displayName = linkedMapOf<String, String>()
            for (service in services) {
                for (instance in data.ptr[service.lowercase()].orEmpty()) {
                    val target = data.srv[instance.lowercase()] ?: continue
                    val key = target.lowercase()
                    displayName.putIfAbsent(key, target)
                    val aliases = aliasesByHost.getOrPut(key) { LinkedHashSet() }
                    instanceName(instance, service)?.takeIf(String::isNotEmpty)?.let(aliases::add)
                    aliases += txtNames(data.txt[instance.lowercase()].orEmpty())
                }
            }
            for (host in data.a.keys) displayName.putIfAbsent(host, host)

            // Several mDNS hosts can share one address (Home Assistant publishes a separate
            // `-hap.local` host for its HomeKit bridge); merge them per address.
            val namesByAddress = linkedMapOf<String, LinkedHashSet<String>>()
            val aliasesByAddress = mutableMapOf<String, LinkedHashSet<String>>()
            val ipv6ByAddress = mutableMapOf<String, String>()
            for ((key, name) in displayName.entries.sortedBy { it.key }) {
                val ipv6 = if (includeIpv6) data.aaaa[key]?.firstOrNull() else null
                val aliases = aliasesByHost[key].orEmpty().filterNot(HostNames::isOpaqueIdentifier)
                val ipv4 = data.a[key].orEmpty()
                val addresses = ipv4.filter { it in iface.subnet }.map(IPv4::toString)
                // IPv6 stands in only for hosts without any IPv4; hosts whose IPv4 lies in
                // another subnet (seen through bridges or VPNs) are not ours to list.
                for (address in if (ipv4.isEmpty()) listOfNotNull(ipv6) else addresses) {
                    namesByAddress.getOrPut(address) { LinkedHashSet() }.add(name)
                    aliasesByAddress.getOrPut(address) { LinkedHashSet() }.addAll(aliases)
                    if (ipv6 != null) ipv6ByAddress.putIfAbsent(address, ipv6)
                }
            }
            return namesByAddress.mapValues { (address, names) ->
                // Readable names first, then names that belong to this address alone
                // (shared ones like `mass.local` are service aliases), then shorter ones.
                fun shared(name: String) = (data.a[name.lowercase()]?.count { it in iface.subnet } ?: 0) > 1
                val ranked = names.sortedWith(compareBy({ HostNames.isOpaqueIdentifier(it) }, { shared(it) }, { it.length }))
                val aliases = LinkedHashSet(aliasesByAddress[address].orEmpty())
                ranked.drop(1).filterNot(HostNames::isOpaqueIdentifier).forEach { aliases += it.substringBefore('.') }
                MdnsInfo(ranked.first(), ipv6ByAddress[address], aliases)
            }
        }

        fun instanceName(instance: String, service: String): String? {
            val suffix = ".$service"
            if (!instance.lowercase().endsWith(suffix.lowercase())) return null
            return instance.dropLast(suffix.length).trim()
        }

        /** User-assigned name (`fn`/`name`) first, then the model (`md`/`model`). */
        fun txtNames(strings: List<String>): List<String> {
            val values = mutableMapOf<String, String>()
            for (entry in strings) {
                val parts = entry.split('=', limit = 2)
                if (parts.size != 2) continue
                val value = parts[1].trim()
                if (value.isNotEmpty() && value.any(Char::isLetter)) values[parts[0].lowercase()] = value
            }
            return listOfNotNull(values["fn"] ?: values["name"], values["md"] ?: values["model"]).distinct()
        }
    }
}
