import Foundation

/// One entry of the router's host table.
struct RouterHost: Sendable, Hashable {
    let ip: IPv4
    let mac: String?
    let name: String?
    let active: Bool
}

/// Reads the host table of TR-064 routers (AVM FRITZ!Box and others) through the
/// `Hosts` service on port 49000. `GetGenericHostEntry` answers without login and
/// returns name, IP, MAC and an active flag for every device the router knows, which
/// fills in names when reverse DNS has gaps and MACs where the OS hides ARP (iOS,
/// Android).
enum RouterHostTable {
    static func fetch(candidates: [IPv4], timeoutMs: Int) async -> [RouterHost] {
        for router in candidates {
            guard let countText = await call(router, action: "GetHostNumberOfEntries", arguments: "", timeoutMs: timeoutMs),
                  let count = Int(value("NewHostNumberOfEntries", in: countText) ?? ""), count > 0 else { continue }
            let entries = await Async.concurrentMap(Array(0..<min(count, 1024)), limit: 8) { index in
                await entry(router, index: index, timeoutMs: timeoutMs)
            }
            return entries.compactMap { $0 }
        }
        return []
    }

    private static func entry(_ router: IPv4, index: Int, timeoutMs: Int) async -> RouterHost? {
        guard let xml = await call(router, action: "GetGenericHostEntry", arguments: "<NewIndex>\(index)</NewIndex>", timeoutMs: timeoutMs),
              let ip = value("NewIPAddress", in: xml).flatMap(IPv4.init) else { return nil }
        return RouterHost(
            ip: ip,
            mac: HostNames.normalizeMac(value("NewMACAddress", in: xml)),
            name: value("NewHostName", in: xml),
            active: value("NewActive", in: xml) == "1"
        )
    }

    private static func call(_ router: IPv4, action: String, arguments: String, timeoutMs: Int) async -> String? {
        guard let url = URL(string: "http://\(router):49000/upnp/control/hosts") else { return nil }
        let service = "urn:dslforum-org:service:Hosts:1"
        let envelope = """
        <?xml version="1.0" encoding="utf-8"?>\
        <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">\
        <s:Body><u:\(action) xmlns:u="\(service)">\(arguments)</u:\(action)></s:Body></s:Envelope>
        """
        let response = await HTTPProbe.shared.fetch(
            url,
            method: "POST",
            body: Data(envelope.utf8),
            headers: ["Content-Type": "text/xml; charset=\"utf-8\"", "SOAPAction": "\(service)#\(action)"],
            timeoutMs: timeoutMs,
            maxBytes: 16_000,
            maxRedirects: 0
        )
        guard let response, response.status == 200 else { return nil }
        return response.body
    }

    static func value(_ tag: String, in xml: String) -> String? {
        guard let start = xml.range(of: "<\(tag)>"), let end = xml.range(of: "</\(tag)>", range: start.upperBound..<xml.endIndex) else { return nil }
        let text = xml[start.upperBound..<end.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
        return text.isEmpty ? nil : text
    }

    /// Routers worth asking: resolvers inside the subnet, then the first host address.
    static func candidates(subnet: IPv4Subnet, nameServers: [IPv4]) -> [IPv4] {
        OrderedSet(nameServers.filter(subnet.contains) + [IPv4(subnet.network.value &+ 1)]).elements
    }
}
