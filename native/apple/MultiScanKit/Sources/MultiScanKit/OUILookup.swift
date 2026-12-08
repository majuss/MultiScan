import Foundation

/// MAC vendor lookup backed by the IEEE registry export (`oui.csv`).
public final class OUILookup: Sendable {
    private let table: Task<[UInt32: String], Never>

    /// Starts loading in the background; lookups wait for the table on first use.
    public init(csvURL: URL?) {
        table = Task.detached(priority: .utility) { Self.load(csvURL) }
    }

    public func vendor(for mac: String?) async -> String? {
        guard let mac, let key = Self.prefixKey(mac) else { return nil }
        return await table.value[key]
    }

    static func prefixKey(_ text: String) -> UInt32? {
        let hex = text.unicodeScalars.filter { CharacterSet(charactersIn: "0123456789abcdefABCDEF").contains($0) }
        guard hex.count >= 6 else { return nil }
        return UInt32(String(String.UnicodeScalarView(hex.prefix(6))), radix: 16)
    }

    static func load(_ url: URL?) -> [UInt32: String] {
        guard let url, let data = try? Data(contentsOf: url) else { return [:] }
        var table: [UInt32: String] = [:]
        table.reserveCapacity(40_000)
        let text = String(decoding: data, as: UTF8.self)
        for line in text.split(whereSeparator: \.isNewline).dropFirst() {
            let fields = parseCSVLine(line)
            guard fields.count >= 3, let key = prefixKey(fields[1]) else { continue }
            let organization = fields[2].trimmingCharacters(in: .whitespaces)
            if !organization.isEmpty { table[key] = organization }
        }
        return table
    }

    static func parseCSVLine(_ line: Substring) -> [String] {
        var fields: [String] = []
        var current = ""
        var quoted = false
        var iterator = line.makeIterator()
        while let char = iterator.next() {
            switch char {
            case "\"":
                if quoted, let next = iterator.next() {
                    if next == "\"" {
                        current.append("\"")
                    } else {
                        quoted = false
                        if next == "," {
                            fields.append(current)
                            current = ""
                        } else {
                            current.append(next)
                        }
                    }
                } else {
                    quoted.toggle()
                }
            case "," where !quoted:
                fields.append(current)
                current = ""
            default:
                current.append(char)
            }
        }
        fields.append(current)
        return fields
    }
}
