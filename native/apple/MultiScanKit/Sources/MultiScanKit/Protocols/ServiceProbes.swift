import Foundation
import Network
import Security

/// SSH/Telnet greetings and TLS certificate names.
enum ServiceProbes {
    static func sshBannerName(_ ip: IPv4, timeoutMs: Int) async -> String? {
        guard let connection = await TCPConnection.connect(ip, port: 22, timeoutMs: timeoutMs) else { return nil }
        defer { connection.close() }
        _ = await connection.send(Data("\n".utf8))
        guard let line = await connection.readLine(maxLength: 80, timeoutMs: timeoutMs) else { return nil }
        return HostNames.fromBanner(line)
    }

    static func telnetBannerName(_ ip: IPv4, timeoutMs: Int) async -> String? {
        guard let connection = await TCPConnection.connect(ip, port: 23, timeoutMs: timeoutMs) else { return nil }
        defer { connection.close() }
        guard let line = await connection.readLine(maxLength: 120, timeoutMs: timeoutMs) else { return nil }
        return HostNames.fromBanner(line)
    }

    /// Common name of the certificate presented on port 443.
    static func tlsCommonName(_ ip: IPv4, timeoutMs: Int) async -> String? {
        let captured = Locked<String?>(nil)
        let options = NWProtocolTLS.Options()
        sec_protocol_options_set_verify_block(options.securityProtocolOptions, { _, trust, complete in
            let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
            if let chain = SecTrustCopyCertificateChain(secTrust) as? [SecCertificate], let leaf = chain.first {
                var name: CFString?
                if SecCertificateCopyCommonName(leaf, &name) == errSecSuccess, let name = name as String? {
                    captured.withLock { $0 = name }
                } else if let summary = SecCertificateCopySubjectSummary(leaf) as String? {
                    captured.withLock { $0 = summary }
                }
            }
            complete(true)
        }, DispatchQueue.global())
        let connection = await TCPConnection.connect(ip, port: 443, timeoutMs: timeoutMs, tls: options)
        connection?.close()
        return captured.value?.trimmingCharacters(in: .whitespaces)
    }
}

/// SNMP v2c/v1 GET of sysName and sysDescr with community `public`.
enum SNMPProbe {
    static let sysName: [UInt32] = [1, 3, 6, 1, 2, 1, 1, 5, 0]
    static let sysDescr: [UInt32] = [1, 3, 6, 1, 2, 1, 1, 1, 0]

    static func names(_ ip: IPv4, timeoutMs: Int) async -> OrderedSet<String> {
        guard let exchange = try? UDPExchange() else { return [] }
        defer { exchange.close() }
        var names = OrderedSet<String>()
        for version in [1, 0] {
            for oid in [sysName, sysDescr] {
                let packet = getRequest(requestId: UInt32.random(in: 1...0x7FFF_FFFF), version: version, oid: oid)
                let reply = await exchange.request(packet, to: ip, port: 161, timeoutMs: timeoutMs) { $0.source == ip && $0.port == 161 }
                if let reply, let value = parseString(reply.data, oid: oid), !value.isEmpty { names.insert(value) }
            }
            if !names.isEmpty { break }
        }
        return names
    }

    static func getRequest(requestId: UInt32, version: Int, oid: [UInt32]) -> Data {
        let varBind = BER.sequence(BER.oid(oid) + [0x05, 0x00])
        let pdu = BER.sequence(BER.integer(Int(requestId)) + BER.integer(0) + BER.integer(0) + BER.sequence(varBind), tag: 0xA0)
        return Data(BER.sequence(BER.integer(version) + BER.octetString(Array("public".utf8)) + pdu))
    }

    /// Finds the OID in the response and decodes the OCTET STRING that follows it.
    static func parseString(_ data: Data, oid: [UInt32]) -> String? {
        let bytes = [UInt8](data)
        let needle = BER.oid(oid)
        guard bytes.count >= needle.count else { return nil }
        for start in 0...(bytes.count - needle.count) where Array(bytes[start..<start + needle.count]) == needle {
            var index = start + needle.count
            guard index < bytes.count, bytes[index] == 0x04 else { continue }
            index += 1
            guard index < bytes.count else { continue }
            var length = Int(bytes[index])
            index += 1
            if length & 0x80 != 0 {
                let count = length & 0x7F
                guard index + count <= bytes.count else { continue }
                length = bytes[index..<index + count].reduce(0) { $0 << 8 | Int($1) }
                index += count
            }
            guard index + length <= bytes.count else { continue }
            return String(decoding: bytes[index..<index + length], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return nil
    }
}

/// ASN.1 BER helpers shared by SNMP and SPNEGO.
enum BER {
    static func length(_ value: Int) -> [UInt8] {
        guard value >= 128 else { return [UInt8(value)] }
        var bytes: [UInt8] = []
        var remaining = value
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        return [0x80 | UInt8(bytes.count)] + bytes
    }

    static func sequence(_ content: [UInt8], tag: UInt8 = 0x30) -> [UInt8] { [tag] + length(content.count) + content }

    static func integer(_ value: Int) -> [UInt8] {
        var bytes: [UInt8] = []
        var remaining = value
        repeat {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        } while remaining > 0
        if bytes[0] & 0x80 != 0 { bytes.insert(0, at: 0) }
        return [0x02] + length(bytes.count) + bytes
    }

    static func octetString(_ content: [UInt8]) -> [UInt8] { [0x04] + length(content.count) + content }

    static func oid(_ parts: [UInt32]) -> [UInt8] {
        guard parts.count >= 2 else { return [0x06, 0x00] }
        var body: [UInt8] = [UInt8(40 * parts[0] + parts[1])]
        for part in parts.dropFirst(2) {
            var stack: [UInt8] = [UInt8(part & 0x7F)]
            var value = part >> 7
            while value > 0 {
                stack.append(0x80 | UInt8(value & 0x7F))
                value >>= 7
            }
            body.append(contentsOf: stack.reversed())
        }
        return [0x06] + length(body.count) + body
    }
}
