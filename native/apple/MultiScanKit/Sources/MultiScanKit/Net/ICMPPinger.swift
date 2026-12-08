import Darwin
import Foundation

/// Unprivileged ICMP echo (SOCK_DGRAM) for IPv4 and IPv6. One socket per family is
/// shared by all in-flight pings; replies are matched by identifier and sequence.
public final class ICMPPinger: @unchecked Sendable {
    public static let shared = ICMPPinger()

    private struct Pending {
        let target: [UInt8]
        let sentAt: ContinuousClock.Instant
        let once: OnceContinuation<Double?>
    }

    private struct Family {
        let fd: Int32
        let source: DispatchSourceRead
    }

    private let identifier = UInt16.random(in: 1...UInt16.max)
    private let pending = Locked<[UInt32: Pending]>([:]) // key: family << 16 | sequence
    private let sequence = Locked<UInt16>(UInt16.random(in: 0...UInt16.max))
    private var v4: Family?
    private var v6: Family?
    private static let queue = DispatchQueue(label: "multiscan.icmp")

    private init() {
        v4 = makeSocket(family: AF_INET, proto: IPPROTO_ICMP)
        v6 = makeSocket(family: AF_INET6, proto: IPPROTO_ICMPV6)
    }

    public var isAvailable: Bool { v4 != nil }

    // MARK: Public API

    /// Round-trip time in milliseconds, or nil on timeout.
    public func ping(_ ip: IPv4, timeoutMs: Int) async -> Double? {
        guard let v4 else { return nil }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr = ip.inAddr
        let target = withUnsafeBytes(of: ip.inAddr) { Array($0) }
        let fd = v4.fd
        let destination = addr
        return await send(fd: fd, familyKey: 4, type: 8, target: target, timeoutMs: timeoutMs, checksum: true) { packet in
            Self.transmit(fd, packet, to: destination)
        }
    }

    /// Pings an IPv6 address. Link-local addresses need `scopeId` (interface index)
    /// unless the text carries a `%iface` suffix.
    public func ping6(_ address: String, scopeId: UInt32, timeoutMs: Int) async -> Double? {
        guard let v6, let addr = Self.sockaddr6(address, scopeId: scopeId) else { return nil }
        let target = withUnsafeBytes(of: addr.sin6_addr) { Array($0) }
        let fd = v6.fd
        let destination = addr
        return await send(fd: fd, familyKey: 6, type: 128, target: target, timeoutMs: timeoutMs, checksum: false) { packet in
            Self.transmit(fd, packet, to: destination)
        }
    }

    /// Sends an echo request to the all-nodes group so neighbors populate the NDP
    /// cache (replaces `ping6 -c 1 -I <iface> ff02::1`).
    public func warmNeighbors6(interfaceIndex: UInt32) {
        guard let v6, let addr = Self.sockaddr6("ff02::1", scopeId: interfaceIndex) else { return }
        var hops: Int32 = 1
        setsockopt(v6.fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, socklen_t(MemoryLayout<Int32>.size))
        var index = interfaceIndex
        setsockopt(v6.fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &index, socklen_t(MemoryLayout<UInt32>.size))
        let packet = makeEcho(type: 128, sequence: nextSequence(familyKey: 6), checksum: false)
        _ = Self.transmit(v6.fd, packet, to: addr)
    }

    // MARK: Internals

    private func send(
        fd: Int32,
        familyKey: UInt32,
        type: UInt8,
        target: [UInt8],
        timeoutMs: Int,
        checksum: Bool,
        transmit: @escaping @Sendable (Data) -> Int
    ) async -> Double? {
        let seq = nextSequence(familyKey: familyKey)
        let key = familyKey << 16 | UInt32(seq)
        let packet = makeEcho(type: type, sequence: seq, checksum: checksum)
        let pending = self.pending
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let once = OnceContinuation(continuation)
                pending.withLock { $0[key] = Pending(target: target, sentAt: .now, once: once) }
                guard transmit(packet) == packet.count else {
                    pending.withLock { _ = $0.removeValue(forKey: key) }
                    once.resume(nil)
                    return
                }
                DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(max(1, timeoutMs))) {
                    pending.withLock { _ = $0.removeValue(forKey: key) }
                    once.resume(nil)
                }
            }
        } onCancel: {
            pending.withLock { $0.removeValue(forKey: key) }?.once.resume(nil)
        }
    }

    private func nextSequence(familyKey: UInt32) -> UInt16 {
        let inFlight = pending.withLock { Set($0.keys) }
        return sequence.withLock { seq -> UInt16 in
            repeat { seq &+= 1 } while inFlight.contains(familyKey << 16 | UInt32(seq))
            return seq
        }
    }

    private func makeEcho(type: UInt8, sequence: UInt16, checksum: Bool) -> Data {
        var bytes = [UInt8](repeating: 0, count: 8 + 48)
        bytes[0] = type
        bytes[4] = UInt8(identifier >> 8)
        bytes[5] = UInt8(identifier & 0xFF)
        bytes[6] = UInt8(sequence >> 8)
        bytes[7] = UInt8(sequence & 0xFF)
        for i in 8..<bytes.count { bytes[i] = UInt8(truncatingIfNeeded: i) }
        if checksum {
            let sum = Self.checksum(bytes)
            bytes[2] = UInt8(sum >> 8)
            bytes[3] = UInt8(sum & 0xFF)
        }
        return Data(bytes)
    }

    static func transmit<Address>(_ fd: Int32, _ packet: Data, to address: Address) -> Int {
        var copy = address
        return withUnsafePointer(to: &copy) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                packet.withUnsafeBytes { buffer in
                    sendto(fd, buffer.baseAddress, buffer.count, 0, sa, socklen_t(MemoryLayout<Address>.size))
                }
            }
        }
    }

    static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < bytes.count {
            sum &+= UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
            i += 2
        }
        if i < bytes.count { sum &+= UInt32(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) &+ (sum >> 16) }
        return ~UInt16(sum)
    }

    private func makeSocket(family: Int32, proto: Int32) -> Family? {
        let fd = socket(family, SOCK_DGRAM, proto)
        guard fd >= 0 else { return nil }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        var bufferSize: Int32 = 1 << 20
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufferSize, socklen_t(MemoryLayout<Int32>.size))
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: Self.queue)
        let isV6 = family == AF_INET6
        source.setEventHandler { [weak self] in self?.drain(fd: fd, isV6: isV6) }
        source.resume()
        return Family(fd: fd, source: source)
    }

    private func drain(fd: Int32, isV6: Bool) {
        var buffer = [UInt8](repeating: 0, count: 2048)
        while true {
            var from = sockaddr_storage()
            var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let count = withUnsafeMutablePointer(to: &from) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buffer, buffer.count, 0, $0, &length) }
            }
            guard count > 0 else { return }
            handleReply(Array(buffer[0..<count]), from: from, isV6: isV6)
        }
    }

    private func handleReply(_ data: [UInt8], from: sockaddr_storage, isV6: Bool) {
        var offset = 0
        // Darwin delivers the IPv4 header on ICMP datagram sockets.
        if !isV6, let first = data.first, first >> 4 == 4 { offset = Int(first & 0x0F) * 4 }
        guard data.count >= offset + 8 else { return }
        let type = data[offset]
        guard type == (isV6 ? 129 : 0) else { return }
        let ident = UInt16(data[offset + 4]) << 8 | UInt16(data[offset + 5])
        guard ident == identifier else { return }
        let seq = UInt16(data[offset + 6]) << 8 | UInt16(data[offset + 7])
        let key = UInt32(isV6 ? 6 : 4) << 16 | UInt32(seq)

        var source = from
        let sourceBytes: [UInt8] = withUnsafePointer(to: &source) { pointer in
            if isV6 {
                return pointer.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { withUnsafeBytes(of: $0.pointee.sin6_addr) { Array($0) } }
            }
            return pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { withUnsafeBytes(of: $0.pointee.sin_addr) { Array($0) } }
        }
        let entry = pending.withLock { table -> Pending? in
            guard let entry = table[key], entry.target == sourceBytes else { return nil }
            table.removeValue(forKey: key)
            return entry
        }
        guard let entry else { return }
        entry.once.resume((ContinuousClock.now - entry.sentAt) / .milliseconds(1))
    }

    static func sockaddr6(_ text: String, scopeId: UInt32) -> sockaddr_in6? {
        let parts = text.split(separator: "%", maxSplits: 1).map(String.init)
        guard let host = parts.first else { return nil }
        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        guard inet_pton(AF_INET6, host, &addr.sin6_addr) == 1 else { return nil }
        if parts.count > 1 {
            addr.sin6_scope_id = if_nametoindex(parts[1])
        } else {
            let first = withUnsafeBytes(of: addr.sin6_addr) { ($0[0], $0[1]) }
            let linkScoped = (first.0 == 0xFE && first.1 & 0xC0 == 0x80) || (first.0 == 0xFF && first.1 & 0x0F == 0x02)
            if linkScoped { addr.sin6_scope_id = scopeId }
        }
        return addr
    }
}
