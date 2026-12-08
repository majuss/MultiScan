import Foundation
import Testing
@testable import MultiScanKit

@Suite("Host names and MACs")
struct HostNameTests {
    @Test(arguments: [
        ("0:1a:2b:3:4:5", "00:1A:2B:03:04:05"),
        ("8:b6:57:13:79:bc", "08:B6:57:13:79:BC"),
        ("001a.2b03.0405", "00:1A:2B:03:04:05"),
        ("00-1A-2B-03-04-05", "00:1A:2B:03:04:05"),
        ("001A2B030405", "00:1A:2B:03:04:05"),
    ])
    func normalizesMacNotations(raw: String, expected: String) {
        #expect(HostNames.normalizeMac(raw) == expected)
    }

    @Test func rejectsZeroAndBroadcastMacs() {
        #expect(HostNames.normalizeMac("00:00:00:00:00:00") == nil)
        #expect(HostNames.normalizeMac("ff:ff:ff:ff:ff:ff") == nil)
        #expect(HostNames.normalizeMac(nil) == nil)
    }

    @Test func cleansNames() {
        #expect(HostNames.clean("  printer\u{0}  ") == "printer")
        #expect(HostNames.clean("1.1.168.192.in-addr.arpa") == nil)
        #expect(HostNames.clean("192.168.1.1") == nil)
        #expect(HostNames.clean("fe80::1") == nil)
        #expect(HostNames.clean("host.example.") == "host.example")
    }

    @Test func stripsLanSuffixes() {
        #expect(HostNames.stripLanDomain("watch.fritz.box") == "watch")
        #expect(HostNames.stripLanDomain("nas.local") == "nas")
        #expect(HostNames.stripLanDomain("NAS.LAN") == "NAS")
        #expect(HostNames.stripLanDomain("server.example.com") == "server.example.com")
    }

    @Test func detectsOpaqueIdentifiers() {
        #expect(HostNames.isOpaqueIdentifier("9d226853-3fab-c721-34d6-86b88377ddcc.local"))
        #expect(HostNames.isOpaqueIdentifier("c88f27411d0c4e79a8d202c406cc3fc4-hap.local"))
        #expect(HostNames.isOpaqueIdentifier("RR2HtQWldtyPdBjrpIpb8jSYws9NFVRKyXTMze_AEhQ"))
        #expect(HostNames.isOpaqueIdentifier("F3A2CFF881BAFA8066A8FEC0F54800B2"))
        #expect(!HostNames.isOpaqueIdentifier("homeassistant11.local"))
        #expect(!HostNames.isOpaqueIdentifier("HASS Bridge 790EC8"))
        #expect(!HostNames.isOpaqueIdentifier("shellymotionsensor-60A423DB1688"))
    }

    @Test func extractsBannerNames() {
        #expect(HostNames.fromBanner("router01 login:") == "router01")
        let ssh = HostNames.fromBanner("SSH-2.0-OpenSSH_9.6")
        #expect(ssh == "ssh-2.0-openssh")
        #expect(ssh.map(HostNames.isWeak) == true)
        #expect(HostNames.fromBanner("core-switch") == "core-switch")
    }
}

@Suite("Addresses")
struct AddressTests {
    @Test func sweepTargetsForSlash24() {
        let subnet = IPv4Subnet(address: IPv4("192.168.1.202")!, prefixLength: 24)
        let targets = subnet.sweepTargets(maxHosts: 256)
        #expect(targets.count == 254)
        #expect(targets.first?.description == "192.168.1.1")
        #expect(targets.last?.description == "192.168.1.254")
        #expect(subnet.broadcast.description == "192.168.1.255")
    }

    @Test func wideSubnetsNarrowToOwnSlash24() {
        let subnet = IPv4Subnet(address: IPv4("10.20.30.40")!, prefixLength: 16)
        let targets = subnet.sweepTargets(maxHosts: 256)
        #expect(targets.count == 254)
        #expect(targets.first?.description == "10.20.30.1")
    }

    @Test func smallSubnetsStayExact() {
        let subnet = IPv4Subnet(address: IPv4("192.168.5.10")!, prefixLength: 28)
        #expect(subnet.sweepTargets(maxHosts: 256).map(\.description) == (1...14).map { "192.168.5.\($0)" })
    }

    @Test func reversePointerName() {
        #expect(IPv4("192.168.1.20")!.reversePointerName == "20.1.168.192.in-addr.arpa")
    }

    @Test func icmpChecksum() {
        // Echo request, id 0x1234, seq 1, no payload.
        let packet: [UInt8] = [8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01]
        #expect(ICMPPinger.checksum(packet) == 0xE5CA)
    }
}

@Suite("DNS")
struct DNSTests {
    @Test func buildsQuery() {
        let data = DNSMessage.query(id: 0xABCD, recursionDesired: true, questions: [("a.b", .ptr)])
        #expect([UInt8](data) == [0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0x61, 1, 0x62, 0, 0, 12, 0, 1])
    }

    @Test func parsesCompressedAnswers() throws {
        var bytes: [UInt8] = [0x12, 0x34, 0x84, 0x00, 0, 0, 0, 3, 0, 0, 0, 0]
        // PTR _http._tcp.local -> My Printer._http._tcp.local
        let serviceOffset = bytes.count
        bytes += DNSMessage.encodeName("_http._tcp.local")
        bytes += [0, 12, 0, 1, 0, 0, 0, 120]
        let instance: [UInt8] = [10] + Array("My Printer".utf8) + [0xC0, UInt8(serviceOffset)]
        bytes += [0, UInt8(instance.count)] + instance
        let instanceOffset = bytes.count - instance.count
        // SRV instance -> printer.local:631
        bytes += [0xC0, UInt8(instanceOffset), 0, 33, 0, 1, 0, 0, 0, 120]
        let target = DNSMessage.encodeName("printer.local")
        bytes += [0, UInt8(6 + target.count), 0, 0, 0, 0, 0x02, 0x77] + target
        // A printer.local -> 192.168.1.50
        bytes += DNSMessage.encodeName("printer.local") + [0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 50]

        let message = try #require(DNSMessage.parse(Data(bytes)))
        #expect(message.isResponse)
        #expect(message.records.count == 3)
        guard case .ptr(let name) = message.records[0].value else { Issue.record("expected PTR"); return }
        #expect(name == "My Printer._http._tcp.local")
        guard case .srv(_, _, let port, let host) = message.records[1].value else { Issue.record("expected SRV"); return }
        #expect(port == 631)
        #expect(host == "printer.local")
        #expect(message.records[1].name == "My Printer._http._tcp.local")
        guard case .a(let ip) = message.records[2].value else { Issue.record("expected A"); return }
        #expect(ip.description == "192.168.1.50")
    }

    @Test func matchesAnswersByIdAndQuestion() throws {
        func response(id: UInt16, name: String) throws -> DNSMessage {
            var bytes = [UInt8](DNSMessage.query(id: id, recursionDesired: true, questions: [(name, .ptr)]))
            bytes[2] |= 0x80 // QR: response
            return try #require(DNSMessage.parse(Data(bytes)))
        }
        let answer = try response(id: 7, name: "34.1.168.192.in-addr.arpa")
        #expect(answer.answers(id: 7, name: "34.1.168.192.in-addr.arpa"))
        #expect(!answer.answers(id: 7, name: "1.1.168.192.in-addr.arpa")) // same ID, other question
        #expect(!answer.answers(id: 8, name: "34.1.168.192.in-addr.arpa"))
        #expect(DNSMessage.nextID() != DNSMessage.nextID())
    }

    @Test func rejectsPointerLoops() {
        let bytes: [UInt8] = [0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12]
        #expect(DNSMessage.readName(bytes, at: 12) == nil)
    }

    @Test func mdnsHelpers() {
        #expect(MDNSClient.instanceName("Living Room._airplay._tcp.local", service: "_airplay._tcp.local") == "Living Room")
        #expect(MDNSClient.txtNames(["rpBA=1", "md=HomePod", "fn=Kitchen"]) == ["Kitchen", "HomePod"])
        #expect(MDNSClient.txtNames(["md=Nest Audio"]) == ["Nest Audio"])
        #expect(MDNSClient.txtNames(["model=0,1,2", "foo=bar"]).isEmpty)
    }
}

@Suite("NetBIOS, SNMP, WS-Discovery")
struct ProtocolTests {
    @Test func nodeStatusQueryLayout() {
        let bytes = [UInt8](NBNSClient.nodeStatusQuery())
        #expect(bytes.count == 50)
        #expect(Array(bytes[12...14]) == [0x20, 0x43, 0x4B]) // length, '*' encoded as "CK"
        #expect(Array(bytes[46...49]) == [0x00, 0x21, 0x00, 0x01])
    }

    @Test func parsesNodeStatusWithoutQuestion() throws {
        var bytes: [UInt8] = [0x00, 0x01, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]
        bytes += NBNSClient.encodeNetbiosName("*")
        bytes += [0, 0x21, 0, 1, 0, 0, 0, 0]
        func entry(_ name: String, suffix: UInt8, group: Bool) -> [UInt8] {
            Array(name.padding(toLength: 15, withPad: " ", startingAt: 0).utf8) + [suffix, group ? 0x84 : 0x04, 0x00]
        }
        let names = entry("WORKGROUP", suffix: 0x00, group: true) + entry("DESKTOP-42", suffix: 0x00, group: false)
        let rdata = [UInt8(2)] + names + [UInt8](repeating: 0, count: 46)
        bytes += [UInt8(rdata.count >> 8), UInt8(rdata.count & 0xFF)] + rdata
        #expect(NBNSClient.parseNodeStatus(Data(bytes)) == "DESKTOP-42")
    }

    @Test func snmpRoundTrip() {
        let request = [UInt8](SNMPProbe.getRequest(requestId: 7, version: 1, oid: SNMPProbe.sysName))
        #expect(request.first == 0x30)
        // Response varbind: OID followed by OCTET STRING "switch-01".
        let response = Data(BER.sequence(BER.oid(SNMPProbe.sysName) + BER.octetString(Array("switch-01".utf8))))
        #expect(SNMPProbe.parseString(response, oid: SNMPProbe.sysName) == "switch-01")
        #expect(SNMPProbe.parseString(response, oid: SNMPProbe.sysDescr) == nil)
    }

    @Test func wsDiscoveryNames() {
        let xaddrs = "<d:ProbeMatch><d:XAddrs>http://nas-01.lan:5357/abc http://192.168.1.9:5357/abc</d:XAddrs></d:ProbeMatch>"
        #expect(WSDiscovery.extractName(xaddrs) == "nas-01.lan")
        let scopes = "<d:XAddrs>http://192.168.1.9/</d:XAddrs><d:Scopes>onvif://www.onvif.org/hostname=Cam%20Garden</d:Scopes>"
        #expect(WSDiscovery.extractName(scopes) == "Cam Garden")
    }

    @Test func ssdpHeaders() {
        let headers = SSDPDiscovery.parseHeaders("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.5:80/desc.xml\r\nST: upnp:rootdevice\r\n\r\n")
        #expect(headers["location"] == "http://192.168.1.5:80/desc.xml")
    }

    @Test func htmlNames() {
        let html = #"<html><head><title> Router &amp; AP </title><meta name="application-name" content="EdgeOS"></head>"#
        #expect(HTTPNames.extractTitle(html) == "Router & AP")
        #expect(HTTPNames.htmlNames(html).elements == ["Router & AP", "EdgeOS"])
        let headers = HTTPNames.headerNames(["server": "lighttpd", "www-authenticate": #"Basic realm="NETGEAR GS108""#])
        #expect(headers.elements == ["lighttpd", "NETGEAR GS108"])
    }
}

@Suite("Neighbor tables and vendors")
struct NeighborTests {
    @Test func parsesArpOutput() {
        let output = """
        ? (169.254.169.254) at (incomplete) on en0 [ethernet]
        ? (192.168.1.1) at 8:b6:57:13:79:bc on en0 ifscope [ethernet]
        ? (10.0.0.2) at 0:11:22:33:44:55 on en7 ifscope [ethernet]
        """
        let iface = NetworkInterface(name: "en0", displayName: nil, address: IPv4("192.168.1.2")!, prefixLength: 24, index: 0)
        let entries = NeighborTable.parseArpOutput(output, interface: iface)
        #expect(entries.map(\.address) == ["192.168.1.1"])
        #expect(entries.first?.mac == "08:B6:57:13:79:BC")
    }

    @Test func parsesNdpOutputAndDropsRedacted() {
        let output = """
        Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
        fe80::1%en0                             8:b6:57:13:79:bc     en0 23h59m59s S  R
        2003:ea::1                              2:0:0:0:0:0          en0 permanent R
        """
        let entries = NeighborTable.parseNdpOutput(output, interface: nil)
        #expect(entries.map(\.address) == ["fe80::1"])
    }

    @Test func parsesQuotedCsv() {
        let fields = OUILookup.parseCSVLine(#"MA-L,286FB9,"Nokia Shanghai Bell Co., Ltd.","No.388 Road""#)
        #expect(fields == ["MA-L", "286FB9", "Nokia Shanghai Bell Co., Ltd.", "No.388 Road"])
        #expect(OUILookup.prefixKey("28:6f:b9:00:00:01") == 0x286FB9)
    }
}

@Suite("Merging")
struct MergeTests {
    @Test func shortNameWinsOverFqdn() {
        let existing = DiscoveredHost(address: "192.168.1.5", hostname: "nas.example.com", sources: [.dns])
        let incoming = DiscoveredHost(address: "192.168.1.5", hostname: "NAS", macAddress: "00:11:22:33:44:55", sources: [.nbns], latencyMs: 3)
        let merged = HostMerge.merge(existing, with: incoming)
        #expect(merged.hostname == "NAS")
        #expect(merged.otherNames.elements == ["nas.example.com"])
        #expect(merged.sources.elements == [.dns, .nbns])
        #expect(merged.macAddress == "00:11:22:33:44:55")
        #expect(merged.latencyMs == 3)
    }

    @Test func latencyClearsOfflineTag() {
        let existing = DiscoveredHost(address: "192.168.1.5", hostname: "a", sources: [.dns, .offline])
        let incoming = DiscoveredHost(address: "192.168.1.5", sources: [.icmp], latencyMs: 2)
        #expect(!HostMerge.merge(existing, with: incoming).sources.contains(.offline))
    }

    @Test func onlineHeuristic() {
        #expect(HostMerge.isOnline(DiscoveredHost(address: "1.2.3.4", sources: [.icmp], latencyMs: 1)))
        #expect(HostMerge.isOnline(DiscoveredHost(address: "1.2.3.4", macAddress: "00:11:22:33:44:55", sources: [.arp, .offline])))
        #expect(!HostMerge.isOnline(DiscoveredHost(address: "1.2.3.4", hostname: "x", sources: [.dns, .offline])))
    }

    @Test func probeRecordRules() {
        var state = ProbeState(address: "192.168.1.9")
        state.record("printer.fritz.box", source: .dns, advanced: true)
        #expect(state.hostname == "printer")
        #expect(state.otherNames.elements == ["printer.fritz.box"])
        state.record("Device Login", source: .http, advanced: true)
        #expect(state.hostname == "printer") // weak HTTP name ignored once DNS named it
        state.record("PRINTER-NB", source: .nbns, advanced: false)
        #expect(state.hostname == "printer")
        #expect(state.sources.elements == [.dns, .nbns])
    }

    @Test func routerHostTableParsing() {
        let xml = "<NewIPAddress>192.168.1.176</NewIPAddress><NewMACAddress>48:A9:8A:BB:8C:FC</NewMACAddress><NewActive>0</NewActive><NewHostName>CRS354</NewHostName><NewInterfaceType></NewInterfaceType>"
        #expect(RouterHostTable.value("NewHostName", in: xml) == "CRS354")
        #expect(RouterHostTable.value("NewInterfaceType", in: xml) == nil)
        let subnet = IPv4Subnet(address: IPv4("192.168.1.202")!, prefixLength: 24)
        #expect(RouterHostTable.candidates(subnet: subnet, nameServers: [IPv4("1.1.1.1")!, IPv4("192.168.1.1")!]).map(\.description) == ["192.168.1.1"])
    }

    @Test func routerNamesFillGapsButNeverPromoteGeneratedIDs() async {
        let session = ScanSession(advanced: false, oui: OUILookup(csvURL: nil)) { _ in }
        let subnet = IPv4Subnet(address: IPv4("192.168.1.202")!, prefixLength: 24)
        await session.upsert(DiscoveredHost(address: "192.168.1.127", sources: [.icmp], latencyMs: 18))
        await session.upsert(DiscoveredHost(address: "192.168.1.12", hostname: "Badezimmer", sources: [.mdns]))
        await session.mergeRouterHosts([
            RouterHost(ip: IPv4("192.168.1.127")!, mac: "78:C5:7D:6F:F2:E3", name: "KraftwerkQuartier", active: true),
            RouterHost(ip: IPv4("192.168.1.12")!, mac: nil, name: "9d226853-3fab-c721-34d6-86b88377ddcc", active: true),
            RouterHost(ip: IPv4("192.168.1.50")!, mac: "AA:BB:CC:00:11:22", name: "gone", active: false),
            RouterHost(ip: IPv4("10.0.0.5")!, mac: nil, name: "elsewhere", active: true),
        ], subnet: subnet)
        let hosts = await session.snapshot
        #expect(hosts.map(\.address) == ["192.168.1.127", "192.168.1.12"])
        #expect(hosts[0].hostname == "KraftwerkQuartier")
        #expect(hosts[0].macAddress == "78:C5:7D:6F:F2:E3")
        #expect(hosts[1].hostname == "Badezimmer")
        #expect(hosts[1].otherNames.isEmpty)
    }

    @Test func generatedDnsNameIsNotTheDisplayName() {
        var state = ProbeState(address: "192.168.1.12")
        state.record("9d226853-3fab-c721-34d6-86b88377ddcc.fritz.box", source: .dns, advanced: false)
        #expect(state.hostname == nil)
        #expect(state.sources.contains(.dns))
    }

    @Test func foldsLeftoverPlaceholdersInUIList() {
        // A rescan updates the IPv4 host but never mentions the old placeholders again.
        var list = [
            DiscoveredHost(address: "192.168.1.127", ipv6: "fe80::7ac5:7dff:fe6f:f2e3", hostname: "KraftwerkQuartier",
                           macAddress: "78:C5:7D:6F:F2:E3", sources: [.icmp, .arp, .ndp], latencyMs: 28),
            DiscoveredHost(address: "fe80::7ac5:7dff:fe6f:f2e3", ipv6: "fe80::7ac5:7dff:fe6f:f2e3",
                           macAddress: "78:c5:7d:6f:f2:e3", vendor: "Zyxel Communications Corporation", sources: [.ndp]),
            DiscoveredHost(address: "2003:ea::1", ipv6: "2003:ea::1", macAddress: "78:C5:7D:6F:F2:E3", sources: [.ndp]),
            DiscoveredHost(address: "fe80::99", ipv6: "fe80::99", macAddress: "AA:AA:AA:AA:AA:AA", sources: [.ndp]),
            DiscoveredHost(address: "192.168.1.128", macAddress: "78:C5:7D:6F:F2:E3", sources: [.arp]),
        ]
        HostMerge.foldIPv6Placeholders(&list)
        #expect(list.map(\.address) == ["192.168.1.127", "fe80::99", "192.168.1.128"])
        #expect(list[0].vendor == "Zyxel Communications Corporation")
        #expect(list[0].ipv6 == "fe80::7ac5:7dff:fe6f:f2e3")
    }

    @Test func sessionDedupesIPv6Placeholders() async {
        let events = Locked<[ScanEvent]>([])
        let session = ScanSession(advanced: true, oui: OUILookup(csvURL: nil)) { event in events.withLock { $0.append(event) } }
        await session.upsert(DiscoveredHost(address: "192.168.1.7", macAddress: "AA:BB:CC:00:11:22", sources: [.arp]))
        await session.upsert(DiscoveredHost(address: "fe80::1", ipv6: "fe80::1", macAddress: "AA:BB:CC:00:11:22", sources: [.ndp]))
        await session.upsert(DiscoveredHost(address: "192.168.1.8", macAddress: "AA:BB:CC:00:11:22", sources: [.arp]))
        await session.dedupeByMac()
        let hosts = await session.snapshot
        #expect(hosts.map(\.address) == ["192.168.1.7", "192.168.1.8"])
        #expect(hosts.first?.ipv6 == "fe80::1")
        #expect(events.value.contains { if case .removed("fe80::1") = $0 { true } else { false } })
    }
}
