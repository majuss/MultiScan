import Foundation

enum DNSType: UInt16 {
    case a = 1
    case ptr = 12
    case txt = 16
    case aaaa = 28
    case srv = 33
    case any = 255
}

struct DNSRecord: Sendable {
    enum Value: Sendable {
        case a(IPv4)
        case aaaa(String)
        case ptr(String)
        case srv(priority: UInt16, weight: UInt16, port: UInt16, target: String)
        case txt([String])
        case other(Data)
    }

    let name: String
    let type: UInt16
    let value: Value
}

struct DNSMessage: Sendable {
    let id: UInt16
    let flags: UInt16
    let questions: [(name: String, type: UInt16)]
    let records: [DNSRecord] // answers, authority and additional sections combined

    var isResponse: Bool { flags & 0x8000 != 0 }

    /// True if this is the response to query `id` for `name`. Checking the echoed
    /// question as well as the ID keeps hundreds of concurrent queries on one socket
    /// from picking up each other's answers when IDs collide.
    func answers(id: UInt16, name: String) -> Bool {
        guard isResponse, self.id == id, let question = questions.first else { return false }
        return question.name.caseInsensitiveCompare(name) == .orderedSame
    }

    private static let idCounter = Locked(UInt16.random(in: 0...UInt16.max))

    /// Sequential transaction IDs from a random start, unique among in-flight queries.
    static func nextID() -> UInt16 {
        idCounter.withLock { value -> UInt16 in
            value &+= 1
            return value
        }
    }

    // MARK: Building

    static func query(id: UInt16, recursionDesired: Bool, questions: [(String, DNSType)], unicastResponse: Bool = false) -> Data {
        var bytes: [UInt8] = []
        bytes.append16(id)
        bytes.append16(recursionDesired ? 0x0100 : 0)
        bytes.append16(UInt16(questions.count))
        bytes.append16(0)
        bytes.append16(0)
        bytes.append16(0)
        for (name, type) in questions {
            bytes.append(contentsOf: encodeName(name))
            bytes.append16(type.rawValue)
            bytes.append16(unicastResponse ? 0x8001 : 0x0001)
        }
        return Data(bytes)
    }

    static func encodeName(_ name: String) -> [UInt8] {
        var bytes: [UInt8] = []
        for label in name.split(separator: ".", omittingEmptySubsequences: true) {
            let utf8 = Array(label.utf8.prefix(63))
            bytes.append(UInt8(utf8.count))
            bytes.append(contentsOf: utf8)
        }
        bytes.append(0)
        return bytes
    }

    // MARK: Parsing

    static func parse(_ data: Data) -> DNSMessage? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return nil }
        let id = bytes.read16(0)
        let flags = bytes.read16(2)
        let qd = Int(bytes.read16(4))
        let rrCount = Int(bytes.read16(6)) + Int(bytes.read16(8)) + Int(bytes.read16(10))
        var offset = 12
        var questions: [(String, UInt16)] = []
        for _ in 0..<qd {
            guard let (name, next) = readName(bytes, at: offset), next + 4 <= bytes.count else { return nil }
            questions.append((name, bytes.read16(next)))
            offset = next + 4
        }
        var records: [DNSRecord] = []
        for _ in 0..<rrCount {
            guard let (name, next) = readName(bytes, at: offset), next + 10 <= bytes.count else { break }
            let type = bytes.read16(next)
            let length = Int(bytes.read16(next + 8))
            let rdata = next + 10
            guard rdata + length <= bytes.count else { break }
            records.append(DNSRecord(name: name, type: type, value: decodeValue(bytes, type: type, at: rdata, length: length)))
            offset = rdata + length
        }
        return DNSMessage(id: id, flags: flags, questions: questions, records: records)
    }

    private static func decodeValue(_ bytes: [UInt8], type: UInt16, at offset: Int, length: Int) -> DNSRecord.Value {
        switch DNSType(rawValue: type) {
        case .a where length == 4:
            return .a(IPv4(UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16 | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])))
        case .aaaa where length == 16:
            var addr = in6_addr()
            withUnsafeMutableBytes(of: &addr) { $0.copyBytes(from: bytes[offset..<offset + 16]) }
            return .aaaa(IPAddressText.string(from: addr))
        case .ptr:
            return readName(bytes, at: offset).map { .ptr($0.0) } ?? .other(Data())
        case .srv where length >= 6:
            let target = readName(bytes, at: offset + 6)?.0 ?? ""
            return .srv(priority: bytes.read16(offset), weight: bytes.read16(offset + 2), port: bytes.read16(offset + 4), target: target)
        case .txt:
            var strings: [String] = []
            var index = offset
            while index < offset + length {
                let count = Int(bytes[index])
                let start = index + 1
                guard start + count <= offset + length else { break }
                strings.append(String(decoding: bytes[start..<start + count], as: UTF8.self))
                index = start + count
            }
            return .txt(strings)
        default:
            return .other(Data(bytes[offset..<offset + length]))
        }
    }

    /// Reads a possibly compressed name. Returns the name and the offset after it.
    static func readName(_ bytes: [UInt8], at start: Int) -> (String, Int)? {
        var labels: [String] = []
        var offset = start
        var end: Int?
        var jumps = 0
        while offset < bytes.count {
            let length = Int(bytes[offset])
            if length == 0 {
                return (labels.joined(separator: "."), end ?? offset + 1)
            }
            if length & 0xC0 == 0xC0 {
                guard offset + 1 < bytes.count, jumps < 16 else { return nil }
                if end == nil { end = offset + 2 }
                offset = (length & 0x3F) << 8 | Int(bytes[offset + 1])
                jumps += 1
                continue
            }
            let labelStart = offset + 1
            guard labelStart + length <= bytes.count else { return nil }
            labels.append(String(decoding: bytes[labelStart..<labelStart + length], as: UTF8.self))
            offset = labelStart + length
        }
        return nil
    }
}

extension Array where Element == UInt8 {
    mutating func append16(_ value: UInt16) {
        append(UInt8(value >> 8))
        append(UInt8(value & 0xFF))
    }

    mutating func append16LE(_ value: UInt16) {
        append(UInt8(value & 0xFF))
        append(UInt8(value >> 8))
    }

    mutating func append32LE(_ value: UInt32) {
        for shift in stride(from: 0, to: 32, by: 8) { append(UInt8((value >> UInt32(shift)) & 0xFF)) }
    }

    func read16(_ offset: Int) -> UInt16 { UInt16(self[offset]) << 8 | UInt16(self[offset + 1]) }
    func read16LE(_ offset: Int) -> UInt16 { UInt16(self[offset]) | UInt16(self[offset + 1]) << 8 }
    func read32LE(_ offset: Int) -> UInt32 {
        UInt32(self[offset]) | UInt32(self[offset + 1]) << 8 | UInt32(self[offset + 2]) << 16 | UInt32(self[offset + 3]) << 24
    }
}
