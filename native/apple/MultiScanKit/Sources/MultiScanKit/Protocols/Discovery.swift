import Foundation

/// UPnP / SSDP discovery: M-SEARCH, then the device description XML.
enum SSDPDiscovery {
    static func discover(interface: NetworkInterface, config: ScanConfiguration) async -> [IPv4: OrderedSet<String>] {
        let message = [
            "M-SEARCH * HTTP/1.1",
            "HOST: 239.255.255.250:1900",
            "MAN: \"ssdp:discover\"",
            "MX: 1",
            "ST: ssdp:all",
            "", "",
        ].joined(separator: "\r\n")
        let window = config.timeout(ScanTimeouts.ssdpListen)
        let replies = await UDPCollector.collect(
            packets: [(Data(message.utf8), .ssdpGroup, 1900)],
            windowMs: window,
            multicastInterface: interface.address,
            resendAfterMs: window / 3
        )
        var locations: [IPv4: URL] = [:]
        for reply in replies where interface.subnet.contains(reply.source) {
            let headers = parseHeaders(String(decoding: reply.data, as: UTF8.self))
            if let location = headers["location"], let url = URL(string: location) { locations[reply.source] = url }
        }
        let entries = Array(locations)
        let fetchTimeout = config.timeout(ScanTimeouts.ssdpFetch)
        let hintsTimeout = config.timeout(ScanTimeouts.httpHintsFromURL)
        let names = await Async.concurrentMap(entries, limit: 8) { entry in
            await describe(entry.value, timeoutMs: fetchTimeout, hintsTimeoutMs: hintsTimeout)
        }
        var result: [IPv4: OrderedSet<String>] = [:]
        for (entry, set) in zip(entries, names) where !set.isEmpty { result[entry.key] = set }
        return result
    }

    static func parseHeaders(_ payload: String) -> [String: String] {
        var headers: [String: String] = [:]
        for line in payload.split(whereSeparator: \.isNewline) {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if !key.isEmpty, !value.isEmpty { headers[key] = value }
        }
        return headers
    }

    private static let friendlyName = try! NSRegularExpression(pattern: #"<friendlyName>([^<]{1,200})</friendlyName>"#, options: .caseInsensitive)
    private static let modelName = try! NSRegularExpression(pattern: #"<modelName>([^<]{1,200})</modelName>"#, options: .caseInsensitive)
    private static let presentationURL = try! NSRegularExpression(pattern: #"<presentationURL>([^<]{1,300})</presentationURL>"#, options: .caseInsensitive)

    private static func describe(_ location: URL, timeoutMs: Int, hintsTimeoutMs: Int) async -> OrderedSet<String> {
        guard let response = await HTTPProbe.shared.fetch(location, timeoutMs: timeoutMs, maxBytes: 60_000, maxRedirects: 2) else { return [] }
        var names = OrderedSet<String>()
        for regex in [friendlyName, modelName] {
            if let value = HTTPNames.firstGroup(regex, in: response.body)?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
                names.insert(value)
            }
        }
        if let presentation = HTTPNames.firstGroup(presentationURL, in: response.body)?.trimmingCharacters(in: .whitespacesAndNewlines),
           !presentation.isEmpty,
           let url = URL(string: presentation, relativeTo: location)?.absoluteURL {
            names.formUnion(await HTTPProbe.shared.hints(from: url, timeoutMs: hintsTimeoutMs))
        }
        return names
    }
}

/// WS-Discovery probe (Windows hosts, printers, cameras).
enum WSDiscovery {
    static func discover(interface: NetworkInterface, config: ScanConfiguration) async -> [IPv4: String] {
        let probe = """
        <?xml version="1.0" encoding="UTF-8"?>\
        <e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" \
        xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" \
        xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">\
        <e:Header><w:MessageID>uuid:\(UUID().uuidString.lowercased())</w:MessageID>\
        <w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>\
        <w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>\
        <e:Body><d:Probe/></e:Body></e:Envelope>
        """
        let window = config.timeout(ScanTimeouts.wsDiscoveryListen)
        let replies = await UDPCollector.collect(
            packets: [(Data(probe.utf8), .ssdpGroup, 3702)],
            windowMs: window,
            multicastInterface: interface.address,
            resendAfterMs: window / 3
        )
        var names: [IPv4: String] = [:]
        for reply in replies where interface.subnet.contains(reply.source) {
            if let name = extractName(String(decoding: reply.data, as: UTF8.self)) { names[reply.source] = name }
        }
        return names
    }

    private static let xaddrs = try! NSRegularExpression(pattern: #"<(?:\w+:)?XAddrs>([^<]+)</(?:\w+:)?XAddrs>"#, options: .caseInsensitive)
    private static let scopes = try! NSRegularExpression(pattern: #"<(?:\w+:)?Scopes[^>]*>([^<]+)</(?:\w+:)?Scopes>"#, options: .caseInsensitive)

    /// Host name from XAddrs (when not an IP literal) or a `hostname=` scope.
    static func extractName(_ payload: String) -> String? {
        if let list = HTTPNames.firstGroup(xaddrs, in: payload) {
            for entry in list.split(whereSeparator: \.isWhitespace) {
                if let host = URL(string: String(entry))?.host, !host.isEmpty, !IPAddressText.isIPAddress(host) {
                    return host
                }
            }
        }
        if let list = HTTPNames.firstGroup(scopes, in: payload) {
            for token in list.split(whereSeparator: \.isWhitespace) {
                guard let range = token.range(of: "hostname=") else { continue }
                let name = token[range.upperBound...].trimmingCharacters(in: .whitespaces)
                if !name.isEmpty { return name.removingPercentEncoding ?? name }
            }
        }
        return nil
    }
}
