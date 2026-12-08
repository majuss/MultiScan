import Foundation

struct SRVRecord: Sendable, Hashable {
    let priority: UInt16
    let weight: UInt16
    let port: UInt16
    let target: String
}

/// Raw UDP DNS queries against the configured name servers (PTR and SRV).
final class UnicastDNS: Sendable {
    private let exchange: UDPExchange?
    let servers: [IPv4]
    private let health = Locked<(answering: Set<IPv4>, timeouts: [IPv4: Int])>(([], [:]))
    private static let silentLimit = 3

    /// Servers that never answered after a few tries are skipped (e.g. resolvers that ignore PTR).
    private var usableServers: [IPv4] {
        let state = health.value
        return servers.filter { state.answering.contains($0) || state.timeouts[$0, default: 0] < Self.silentLimit }
    }

    init(servers: [IPv4]) {
        self.servers = servers
        exchange = try? UDPExchange()
    }

    func close() { exchange?.close() }

    /// PTR answer from the first server that replies. A negative answer (NXDOMAIN)
    /// is final: asking further servers would pick up foreign records, e.g. a VPN
    /// resolver that knows another network using the same private range.
    func pointer(for ip: IPv4, timeoutMs: Int) async -> (name: String?, answered: Bool) {
        for server in usableServers {
            guard let message = await query(ip.reversePointerName, type: .ptr, server: server, timeoutMs: timeoutMs) else { continue }
            for record in message.records {
                if case .ptr(let name) = record.value, !name.isEmpty { return (name, true) }
            }
            return (nil, true)
        }
        return (nil, false)
    }

    func service(_ name: String, timeoutMs: Int) async -> [SRVRecord] {
        for server in usableServers {
            guard let message = await query(name, type: .srv, server: server, timeoutMs: timeoutMs) else { continue }
            let records = message.records.compactMap { record -> SRVRecord? in
                guard case let .srv(priority, weight, port, target) = record.value else { return nil }
                return SRVRecord(priority: priority, weight: weight, port: port, target: target)
            }
            return records
        }
        return []
    }

    private func query(_ name: String, type: DNSType, server: IPv4, timeoutMs: Int) async -> DNSMessage? {
        guard let exchange else { return nil }
        let id = DNSMessage.nextID()
        let packet = DNSMessage.query(id: id, recursionDesired: true, questions: [(name, type)])
        let reply = await exchange.request(packet, to: server, port: 53, timeoutMs: timeoutMs) { datagram in
            guard datagram.source == server, datagram.port == 53, let message = DNSMessage.parse(datagram.data) else { return false }
            return message.answers(id: id, name: name)
        }
        health.withLock { state in
            if reply == nil { state.timeouts[server, default: 0] += 1 } else { state.answering.insert(server) }
        }
        return reply.flatMap { DNSMessage.parse($0.data) }
    }
}

/// Link-Local Multicast Name Resolution reverse lookups (RFC 4795).
final class LLMNRClient: Sendable {
    private let exchange: UDPExchange?

    init(interface: NetworkInterface) {
        exchange = try? UDPExchange(multicastInterface: interface.address)
    }

    func close() { exchange?.close() }

    func pointer(for ip: IPv4, timeoutMs: Int) async -> String? {
        guard let exchange else { return nil }
        let id = DNSMessage.nextID()
        let name = ip.reversePointerName.lowercased()
        let packet = DNSMessage.query(id: id, recursionDesired: false, questions: [(name, .ptr)])
        let reply = await exchange.request(packet, to: .llmnrGroup, port: 5355, timeoutMs: timeoutMs) { datagram in
            guard let message = DNSMessage.parse(datagram.data) else { return false }
            return message.answers(id: id, name: name)
        }
        guard let reply, let message = DNSMessage.parse(reply.data) else { return nil }
        for record in message.records {
            if case .ptr(let host) = record.value, !host.isEmpty { return host }
        }
        return nil
    }
}

/// NetBIOS name service node-status (NBSTAT) queries.
final class NBNSClient: Sendable {
    private let exchange: UDPExchange?

    init() {
        exchange = try? UDPExchange(broadcast: true)
    }

    func close() { exchange?.close() }

    func name(for ip: IPv4, timeoutMs: Int) async -> String? {
        guard let exchange else { return nil }
        let reply = await exchange.request(Self.nodeStatusQuery(), to: ip, port: 137, timeoutMs: timeoutMs) { datagram in
            datagram.source == ip
        }
        return reply.flatMap { Self.parseNodeStatus($0.data) }
    }

    /// Broadcasts one node-status query per subnet and collects every answer.
    static func broadcast(interface: NetworkInterface, windowMs: Int) async -> [IPv4: String] {
        let packets = [(nodeStatusQuery(), interface.subnet.broadcast, UInt16(137))]
        let replies = await UDPCollector.collect(packets: packets, windowMs: windowMs, broadcast: true)
        var names: [IPv4: String] = [:]
        for reply in replies where reply.port == 137 && interface.subnet.contains(reply.source) {
            if let name = parseNodeStatus(reply.data) { names[reply.source] = name }
        }
        return names
    }

    static func nodeStatusQuery() -> Data {
        var bytes: [UInt8] = []
        bytes.append16(UInt16.random(in: 0...UInt16.max))
        bytes.append16(0x0000) // flags
        bytes.append16(1) // QDCOUNT
        bytes.append16(0)
        bytes.append16(0)
        bytes.append16(0)
        bytes.append(contentsOf: encodeNetbiosName("*"))
        bytes.append16(0x0021) // NBSTAT
        bytes.append16(0x0001) // IN
        return Data(bytes)
    }

    static func encodeNetbiosName(_ name: String) -> [UInt8] {
        let padded = Array(name.utf8.prefix(15)) + Array(repeating: UInt8(0x20), count: max(0, 15 - name.utf8.count)) + [0x00]
        var encoded: [UInt8] = [0x20]
        for byte in padded {
            encoded.append(((byte >> 4) & 0x0F) + 0x41)
            encoded.append((byte & 0x0F) + 0x41)
        }
        encoded.append(0x00)
        return encoded
    }

    /// Returns the machine name from a node-status response. Prefers unique
    /// workstation/server names over group (workgroup) entries.
    static func parseNodeStatus(_ data: Data) -> String? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return nil }
        let qd = Int(bytes.read16(4))
        let an = Int(bytes.read16(6))
        guard an > 0 else { return nil }
        var offset = 12
        for _ in 0..<qd {
            guard let (_, next) = DNSMessage.readName(bytes, at: offset) else { return nil }
            offset = next + 4
        }
        guard let (_, afterName) = DNSMessage.readName(bytes, at: offset), afterName + 10 <= bytes.count else { return nil }
        let type = bytes.read16(afterName)
        let length = Int(bytes.read16(afterName + 8))
        var index = afterName + 10
        guard type == 0x21, length >= 1, index + length <= bytes.count else { return nil }
        let count = Int(bytes[index])
        index += 1

        var fallback: String?
        for _ in 0..<count {
            guard index + 18 <= bytes.count else { break }
            let raw = bytes[index..<index + 15]
            let suffix = bytes[index + 15]
            let flags = bytes.read16(index + 16)
            index += 18
            let name = String(decoding: raw, as: UTF8.self).trimmingCharacters(in: .whitespaces.union(.controlCharacters))
            guard !name.isEmpty else { continue }
            let isGroup = flags & 0x8000 != 0
            if !isGroup && (suffix == 0x00 || suffix == 0x20) { return name }
            if fallback == nil { fallback = name }
        }
        return fallback
    }
}
