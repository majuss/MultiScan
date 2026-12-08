import Foundation

/// Hostname and MAC normalization rules shared by every discovery source.
public enum HostNames {
    private static let lanSuffix = try! NSRegularExpression(
        pattern: #"\.(fritz\.box|local|home|lan|localdomain|internal|box|router|gateway|modem)$"#,
        options: [.caseInsensitive]
    )

    /// Removes well-known LAN suffixes (`printer.fritz.box` → `printer`).
    public static func stripLanDomain(_ name: String) -> String {
        let range = NSRange(name.startIndex..., in: name)
        return lanSuffix.stringByReplacingMatches(in: name, range: range, withTemplate: "")
    }

    /// Keeps printable ASCII, drops reverse-zone names and bare IP literals.
    public static func clean(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let printable = String(String.UnicodeScalarView(raw.unicodeScalars.filter { $0.value >= 0x20 && $0.value <= 0x7E }))
        var cleaned = printable.trimmingCharacters(in: .whitespaces)
        if cleaned.hasSuffix(".") { cleaned.removeLast() }
        guard !cleaned.isEmpty else { return nil }
        let lower = cleaned.lowercased()
        if lower.hasSuffix(".in-addr.arpa") || lower.hasSuffix(".ip6.arpa") { return nil }
        if IPAddressText.isIPAddress(cleaned) { return nil }
        return cleaned
    }

    /// Generated identifiers (UUIDs, hex serials, base64 tokens) that devices
    /// publish as mDNS names; useless as display names.
    public static func isOpaqueIdentifier(_ name: String) -> Bool {
        let label = name.split(separator: ".").first.map(String.init) ?? name
        guard !label.contains(" ") else { return false }
        var hexRun = 0, longestHexRun = 0
        for char in label {
            if char.isHexDigit { hexRun += 1; longestHexRun = max(longestHexRun, hexRun) }
            else if char != "-" { hexRun = 0 }
        }
        if longestHexRun >= 16 { return true }
        // Long dash-free tokens mixing case and digits (base64-like).
        let upper = label.filter(\.isUppercase).count
        let lower = label.filter(\.isLowercase).count
        let digits = label.filter(\.isNumber).count
        return label.count >= 24 && !label.contains("-") && upper >= 4 && lower >= 4 && digits >= 2
    }

    /// Names that are placeholders rather than real hostnames.
    public static func isWeak(_ name: String) -> Bool {
        let lower = name.lowercased()
        if lower == "ssh-2" || lower.hasPrefix("ssh-2.") { return true }
        return lower.contains("login") || lower.contains("unknown")
    }

    /// Weak banner/HTTP names must not displace names from DNS or mDNS.
    static func shouldIgnoreWeak(
        _ clean: String,
        source: HostSource,
        sources: OrderedSet<HostSource>,
        currentHostname: String?
    ) -> Bool {
        guard isWeak(clean), let current = currentHostname, !current.isEmpty else { return false }
        guard source == .ssh || source == .http || source == .httpHint else { return false }
        return sources.contains(.dns) || sources.contains(.mdns) || sources.contains(.mdnsReverse)
    }

    /// Normalizes MAC notations (`0:1a:2b:3:4:5`, `001a.2b03.0405`, `001A2B030405`) to
    /// `00:1A:2B:03:04:05`. Returns nil for all-zero or broadcast addresses.
    public static func normalizeMac(_ raw: String?) -> String? {
        guard let raw, !raw.isEmpty else { return nil }
        let hexDigits = Set("0123456789abcdefABCDEF")
        var bytes: [String] = []

        if raw.contains(where: { $0 == ":" || $0 == "-" || $0 == "." }) {
            let chunks = raw.split(whereSeparator: { !hexDigits.contains($0) }).map(String.init)
            for var chunk in chunks where !chunk.isEmpty {
                if chunk.count % 2 == 1 { chunk = "0" + chunk }
                var index = chunk.startIndex
                while index < chunk.endIndex {
                    let next = chunk.index(index, offsetBy: 2)
                    bytes.append(String(chunk[index..<next]))
                    index = next
                }
            }
            bytes = bytes.count >= 6 ? Array(bytes.prefix(6)) : []
        }

        if bytes.isEmpty {
            var cleaned = String(raw.filter { hexDigits.contains($0) })
            guard !cleaned.isEmpty else { return nil }
            if cleaned.count % 2 == 1 { cleaned = "0" + cleaned }
            if cleaned.count < 12 { cleaned = String(repeating: "0", count: 12 - cleaned.count) + cleaned }
            cleaned = String(cleaned.prefix(12))
            var index = cleaned.startIndex
            while index < cleaned.endIndex {
                let next = cleaned.index(index, offsetBy: 2)
                bytes.append(String(cleaned[index..<next]))
                index = next
            }
        }

        let normalized = bytes.map { $0.uppercased() }
        if normalized.allSatisfy({ $0 == "00" }) || normalized.allSatisfy({ $0 == "FF" }) { return nil }
        return normalized.joined(separator: ":")
    }

    static func macString(_ bytes: some Collection<UInt8>) -> String? {
        guard bytes.count == 6 else { return nil }
        return normalizeMac(bytes.map { String(format: "%02X", $0) }.joined(separator: ":"))
    }

    /// Extracts a hostname-looking token from an SSH/Telnet greeting.
    static func fromBanner(_ line: String) -> String? {
        guard let cleaned = clean(line) else { return nil }
        let lower = cleaned.lowercased()
        let generic = ["login", "username", "password", "welcome", "telnet", "ssh"]
        guard generic.contains(where: lower.contains) else { return cleaned }
        let regex = try! NSRegularExpression(pattern: #"([a-z0-9][a-z0-9\-]{1,63})(?:\.[a-z0-9\-\.]{1,63})?"#)
        guard let match = regex.firstMatch(in: lower, range: NSRange(lower.startIndex..., in: lower)),
              let range = Range(match.range, in: lower) else { return nil }
        return String(lower[range])
    }
}
