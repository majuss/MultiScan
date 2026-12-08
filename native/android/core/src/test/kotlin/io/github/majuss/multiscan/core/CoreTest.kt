package io.github.majuss.multiscan.core

import io.github.majuss.multiscan.core.net.IPv4
import io.github.majuss.multiscan.core.net.IPv4Subnet
import io.github.majuss.multiscan.core.protocols.DnsMessage
import io.github.majuss.multiscan.core.protocols.DnsType
import io.github.majuss.multiscan.core.protocols.DnsValue
import io.github.majuss.multiscan.core.protocols.MdnsClient
import io.github.majuss.multiscan.core.protocols.NbnsClient
import io.github.majuss.multiscan.core.protocols.SnmpProbe
import io.github.majuss.multiscan.core.protocols.Ber
import io.github.majuss.multiscan.core.protocols.WsDiscovery
import io.github.majuss.multiscan.core.protocols.HtmlNames
import io.github.majuss.multiscan.core.protocols.RouterHost
import io.github.majuss.multiscan.core.protocols.RouterHostTable
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class HostNamesTest {
    @Test fun normalizesMacNotations() {
        mapOf(
            "0:1a:2b:3:4:5" to "00:1A:2B:03:04:05",
            "001a.2b03.0405" to "00:1A:2B:03:04:05",
            "00-1A-2B-03-04-05" to "00:1A:2B:03:04:05",
            "001A2B030405" to "00:1A:2B:03:04:05",
        ).forEach { (raw, expected) -> assertEquals(expected, HostNames.normalizeMac(raw)) }
        assertNull(HostNames.normalizeMac("00:00:00:00:00:00"))
        assertNull(HostNames.normalizeMac("ff:ff:ff:ff:ff:ff"))
        assertNull(HostNames.normalizeMac("02:00:00:00:00:00")) // Android's redacted MAC
    }

    @Test fun cleansAndStripsNames() {
        assertEquals("printer", HostNames.clean("  printer\u0000 "))
        assertNull(HostNames.clean("1.1.168.192.in-addr.arpa"))
        assertNull(HostNames.clean("192.168.1.1"))
        assertNull(HostNames.clean("fe80::1"))
        assertEquals("watch", HostNames.stripLanDomain("watch.fritz.box"))
        assertEquals("server.example.com", HostNames.stripLanDomain("server.example.com"))
    }

    @Test fun detectsOpaqueIdentifiers() {
        assertTrue(HostNames.isOpaqueIdentifier("9d226853-3fab-c721-34d6-86b88377ddcc.local"))
        assertTrue(HostNames.isOpaqueIdentifier("RR2HtQWldtyPdBjrpIpb8jSYws9NFVRKyXTMze_AEhQ"))
        assertFalse(HostNames.isOpaqueIdentifier("homeassistant11.local"))
        assertFalse(HostNames.isOpaqueIdentifier("shellymotionsensor-60A423DB1688"))
    }

    @Test fun bannerNames() {
        assertEquals("router01", HostNames.fromBanner("router01 login:"))
        assertTrue(HostNames.isWeak(HostNames.fromBanner("SSH-2.0-OpenSSH_9.6")!!))
    }
}

class AddressTest {
    @Test fun sweepsSlash24() {
        val targets = IPv4Subnet(IPv4.parse("192.168.1.202")!!, 24).sweepTargets(256)
        assertEquals(254, targets.size)
        assertEquals("192.168.1.1", targets.first().toString())
        assertEquals("192.168.1.254", targets.last().toString())
    }

    @Test fun narrowsWideSubnets() {
        val targets = IPv4Subnet(IPv4.parse("10.20.30.40")!!, 16).sweepTargets(256)
        assertEquals("10.20.30.1", targets.first().toString())
        assertEquals(254, targets.size)
    }

    @Test fun reversePointerName() = assertEquals("20.1.168.192.in-addr.arpa", IPv4.parse("192.168.1.20")!!.reversePointerName)
}

class ProtocolTest {
    @Test fun dnsRoundTripAndMatching() {
        val name = "34.1.168.192.in-addr.arpa"
        val bytes = DnsMessage.query(7, true, listOf(name to DnsType.PTR))
        bytes[2] = (bytes[2].toInt() or 0x80).toByte() // response flag
        val message = DnsMessage.parse(bytes)!!
        assertTrue(message.answers(7, name))
        assertFalse(message.answers(7, "1.1.168.192.in-addr.arpa")) // same ID, other question
        assertFalse(message.answers(8, name))
        assertNotEquals(DnsMessage.nextId(), DnsMessage.nextId())
    }

    @Test fun parsesCompressedAnswers() {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34, 0x84.toByte(), 0, 0, 0, 0, 2, 0, 0, 0, 0))
        val serviceOffset = out.size()
        out.write(DnsMessage.encodeName("_http._tcp.local"))
        out.write(byteArrayOf(0, 12, 0, 1, 0, 0, 0, 120))
        val instance = byteArrayOf(10) + "My Printer".toByteArray() + byteArrayOf(0xC0.toByte(), serviceOffset.toByte())
        out.write(byteArrayOf(0, instance.size.toByte()))
        out.write(instance)
        out.write(DnsMessage.encodeName("printer.local"))
        out.write(byteArrayOf(0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192.toByte(), 168.toByte(), 1, 50))
        val message = DnsMessage.parse(out.toByteArray())!!
        assertEquals(DnsValue.Ptr("My Printer._http._tcp.local"), message.records[0].value)
        assertEquals(DnsValue.A(IPv4.parse("192.168.1.50")!!), message.records[1].value)
    }

    @Test fun nodeStatus() {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0, 1, 0x84.toByte(), 0, 0, 0, 0, 1, 0, 0, 0, 0))
        out.write(NbnsClient.encodeNetbiosName("*"))
        out.write(byteArrayOf(0, 0x21, 0, 1, 0, 0, 0, 0))
        fun entry(name: String, group: Boolean) = name.padEnd(15).toByteArray() + byteArrayOf(0, if (group) 0x84.toByte() else 0x04, 0)
        val rdata = byteArrayOf(2) + entry("WORKGROUP", true) + entry("DESKTOP-42", false) + ByteArray(46)
        out.write(byteArrayOf(0, rdata.size.toByte()))
        out.write(rdata)
        assertEquals("DESKTOP-42", NbnsClient.parseNodeStatus(out.toByteArray()))
    }

    @Test fun mdnsTxtNames() {
        assertEquals(listOf("Kitchen", "HomePod"), MdnsClient.txtNames(listOf("rpBA=1", "md=HomePod", "fn=Kitchen")))
        assertEquals(emptyList<String>(), MdnsClient.txtNames(listOf("model=0,1,2")))
        assertEquals("Living Room", MdnsClient.instanceName("Living Room._airplay._tcp.local", "_airplay._tcp.local"))
    }

    @Test fun snmpString() {
        val response = Ber.sequence(Ber.oid(SnmpProbe.SYS_NAME) + Ber.octetString("switch-01".toByteArray()))
        assertEquals("switch-01", SnmpProbe.parseString(response, SnmpProbe.SYS_NAME))
        assertNull(SnmpProbe.parseString(response, SnmpProbe.SYS_DESCR))
    }

    @Test fun wsDiscoveryAndHtml() {
        assertEquals("nas-01.lan", WsDiscovery.extractName("<d:XAddrs>http://nas-01.lan:5357/x http://192.168.1.9/</d:XAddrs>"))
        assertEquals("Cam Garden", WsDiscovery.extractName("<d:Scopes>onvif://www.onvif.org/hostname=Cam%20Garden</d:Scopes>"))
        assertEquals("Router & AP", HtmlNames.title("<title> Router &amp; AP </title>"))
    }

    @Test fun csvAndOui() {
        assertEquals(listOf("MA-L", "286FB9", "Nokia Shanghai Bell Co., Ltd.", "x"), OuiLookup.parseCsvLine("MA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",x"))
        assertEquals(0x286FB9, OuiLookup.prefixKey("28:6f:b9:00:00:01"))
    }
}

class MergeTest {
    @Test fun shortNameWins() {
        val merged = HostMerge.merge(
            DiscoveredHost("192.168.1.5", hostname = "nas.example.com", sources = setOf(HostSource.DNS)),
            DiscoveredHost("192.168.1.5", hostname = "NAS", sources = setOf(HostSource.NBNS), latencyMs = 3.0),
        )
        assertEquals("NAS", merged.hostname)
        assertEquals(setOf("nas.example.com"), merged.otherNames)
        assertEquals(3.0, merged.latencyMs!!, 0.0)
    }

    @Test fun probeRecordRules() {
        val state = ProbeState("192.168.1.9")
        state.record("printer.fritz.box", HostSource.DNS, advanced = true)
        state.record("Device Login", HostSource.HTTP, advanced = true)
        assertEquals("printer", state.hostname)
        assertEquals(listOf("printer.fritz.box"), state.otherNames.toList())
    }

    @Test fun foldsLeftoverPlaceholders() {
        val list = mutableListOf(
            DiscoveredHost("192.168.1.127", ipv6 = "fe80::7ac5:7dff:fe6f:f2e3", hostname = "KraftwerkQuartier", macAddress = "78:C5:7D:6F:F2:E3", latencyMs = 28.0),
            DiscoveredHost("fe80::7ac5:7dff:fe6f:f2e3", ipv6 = "fe80::7ac5:7dff:fe6f:f2e3", macAddress = "78:c5:7d:6f:f2:e3", vendor = "Zyxel", sources = setOf(HostSource.NDP)),
            DiscoveredHost("fe80::99", ipv6 = "fe80::99", macAddress = "AA:AA:AA:AA:AA:AA", sources = setOf(HostSource.NDP)),
            DiscoveredHost("192.168.1.128", macAddress = "78:C5:7D:6F:F2:E3", sources = setOf(HostSource.ARP)),
        )
        HostMerge.foldIpv6Placeholders(list)
        assertEquals(listOf("192.168.1.127", "fe80::99", "192.168.1.128"), list.map { it.address })
        assertEquals("Zyxel", list[0].vendor)
    }

    @Test fun routerNamesFillGaps() = runBlocking {
        val session = ScanSession(false, OuiLookup { null }) { }
        val subnet = IPv4Subnet(IPv4.parse("192.168.1.202")!!, 24)
        session.upsert(DiscoveredHost("192.168.1.127", sources = setOf(HostSource.ICMP), latencyMs = 18.0))
        session.upsert(DiscoveredHost("192.168.1.12", hostname = "Badezimmer", sources = setOf(HostSource.MDNS)))
        session.mergeRouterHosts(listOf(
            RouterHost(IPv4.parse("192.168.1.127")!!, "78:C5:7D:6F:F2:E3", "KraftwerkQuartier", true),
            RouterHost(IPv4.parse("192.168.1.12")!!, null, "9d226853-3fab-c721-34d6-86b88377ddcc", true),
            RouterHost(IPv4.parse("192.168.1.50")!!, "AA:BB:CC:00:11:22", "gone", false),
        ), subnet)
        val hosts = session.snapshot()
        assertEquals(listOf("192.168.1.127", "192.168.1.12"), hosts.map { it.address })
        assertEquals("KraftwerkQuartier", hosts[0].hostname)
        assertEquals("78:C5:7D:6F:F2:E3", hosts[0].macAddress)
        assertEquals("Badezimmer", hosts[1].hostname)
        assertEquals("CRS354", RouterHostTable.value("NewHostName", "<NewHostName>CRS354</NewHostName><NewInterfaceType></NewInterfaceType>"))
        assertNull(RouterHostTable.value("NewInterfaceType", "<NewInterfaceType></NewInterfaceType>"))
    }

    @Test fun generatedDnsNameIsNotDisplayName() {
        val state = ProbeState("192.168.1.12")
        state.record("9d226853-3fab-c721-34d6-86b88377ddcc.fritz.box", HostSource.DNS, advanced = false)
        assertNull(state.hostname)
    }

    @Test fun dedupeKeepsDistinctIpv4Hosts() = runBlocking {
        val events = mutableListOf<ScanEvent>()
        val session = ScanSession(true, OuiLookup { null }) { events += it }
        session.upsert(DiscoveredHost("192.168.1.7", macAddress = "AA:BB:CC:00:11:22", sources = setOf(HostSource.ARP)))
        session.upsert(DiscoveredHost("fe80::1", ipv6 = "fe80::1", macAddress = "AA:BB:CC:00:11:22", sources = setOf(HostSource.NDP)))
        session.upsert(DiscoveredHost("192.168.1.8", macAddress = "AA:BB:CC:00:11:22", sources = setOf(HostSource.ARP)))
        session.dedupeByMac()
        val hosts = session.snapshot()
        assertEquals(listOf("192.168.1.7", "192.168.1.8"), hosts.map { it.address })
        assertEquals("fe80::1", hosts.first().ipv6)
        assertTrue(events.contains(ScanEvent.Removed("fe80::1")))
    }
}
