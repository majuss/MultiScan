import Darwin
import Foundation

struct Datagram: Sendable {
    let data: Data
    let source: IPv4
    let port: UInt16
}

/// Non-blocking IPv4 UDP socket with a dispatch-source receive loop.
final class UDPSocket: @unchecked Sendable {
    let fd: Int32
    private let source: DispatchSourceRead
    private let handler = Locked<(@Sendable (Datagram) -> Void)?>(nil)
    private let closed = Locked(false)

    private static let queue = DispatchQueue(label: "multiscan.udp", attributes: .concurrent)

    /// - Parameters:
    ///   - multicastInterface: address of the interface that multicast packets leave on.
    init(port: UInt16 = 0, broadcast: Bool = false, multicastInterface: IPv4? = nil) throws {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw POSIXError(.init(rawValue: errno) ?? .EIO) }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        var bufferSize: Int32 = 1 << 20
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufferSize, socklen_t(MemoryLayout<Int32>.size))
        if broadcast {
            setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, socklen_t(MemoryLayout<Int32>.size))
        }
        if let multicastInterface {
            var addr = multicastInterface.inAddr
            setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &addr, socklen_t(MemoryLayout<in_addr>.size))
            var ttl: UInt8 = 255
            setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, socklen_t(MemoryLayout<UInt8>.size))
            var loop: UInt8 = 1
            setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, socklen_t(MemoryLayout<UInt8>.size))
        }
        var bindAddr = sockaddr_in()
        bindAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        bindAddr.sin_family = sa_family_t(AF_INET)
        bindAddr.sin_port = port.bigEndian
        bindAddr.sin_addr = in_addr(s_addr: INADDR_ANY)
        let bound = withUnsafePointer(to: &bindAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            let code = errno
            Darwin.close(fd)
            throw POSIXError(.init(rawValue: code) ?? .EIO)
        }

        self.fd = fd
        source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: Self.queue)
        let handler = self.handler
        source.setEventHandler {
            var buffer = [UInt8](repeating: 0, count: 65_536)
            while true {
                var from = sockaddr_in()
                var fromLength = socklen_t(MemoryLayout<sockaddr_in>.size)
                let count = withUnsafeMutablePointer(to: &from) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        recvfrom(fd, &buffer, buffer.count, 0, $0, &fromLength)
                    }
                }
                guard count > 0 else { break }
                let datagram = Datagram(
                    data: Data(buffer[0..<count]),
                    source: IPv4(from.sin_addr),
                    port: UInt16(bigEndian: from.sin_port)
                )
                handler.value?(datagram)
            }
        }
        source.setCancelHandler { Darwin.close(fd) }
        source.resume()
    }

    deinit { close() }

    func onReceive(_ body: @escaping @Sendable (Datagram) -> Void) {
        handler.withLock { $0 = body }
    }

    @discardableResult
    func send(_ data: Data, to ip: IPv4, port: UInt16) -> Bool {
        guard !closed.value else { return false }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = ip.inAddr
        let sent = data.withUnsafeBytes { bytes in
            withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, bytes.baseAddress, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        return sent == data.count
    }

    func close() {
        let wasClosed = closed.withLock { state -> Bool in
            defer { state = true }
            return state
        }
        guard !wasClosed else { return }
        handler.withLock { $0 = nil }
        source.cancel()
    }
}

/// Request/response multiplexer over one UDP socket. Many in-flight queries share a
/// socket instead of binding one socket per host as the Dart version did.
final class UDPExchange: @unchecked Sendable {
    private struct Pending {
        let match: @Sendable (Datagram) -> Bool
        let once: OnceContinuation<Datagram?>
    }

    private let socket: UDPSocket
    private let pending = Locked<[UInt64: Pending]>([:])
    private let counter = Locked<UInt64>(0)

    init(broadcast: Bool = false, multicastInterface: IPv4? = nil) throws {
        socket = try UDPSocket(broadcast: broadcast, multicastInterface: multicastInterface)
        let pending = self.pending
        socket.onReceive { datagram in
            let hit = pending.withLock { table -> Pending? in
                guard let entry = table.first(where: { $0.value.match(datagram) }) else { return nil }
                table.removeValue(forKey: entry.key)
                return entry.value
            }
            hit?.once.resume(datagram)
        }
    }

    func close() { socket.close() }

    /// Sends `payload` and waits for the first datagram accepted by `match`.
    func request(
        _ payload: Data,
        to ip: IPv4,
        port: UInt16,
        timeoutMs: Int,
        match: @escaping @Sendable (Datagram) -> Bool
    ) async -> Datagram? {
        let id = counter.withLock { value -> UInt64 in
            value &+= 1
            return value
        }
        let pending = self.pending
        let socket = self.socket
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let once = OnceContinuation(continuation)
                pending.withLock { $0[id] = Pending(match: match, once: once) }
                guard !Task.isCancelled, socket.send(payload, to: ip, port: port) else {
                    pending.withLock { _ = $0.removeValue(forKey: id) }
                    once.resume(nil)
                    return
                }
                DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(max(1, timeoutMs))) {
                    pending.withLock { _ = $0.removeValue(forKey: id) }
                    once.resume(nil)
                }
            }
        } onCancel: {
            let entry = pending.withLock { $0.removeValue(forKey: id) }
            entry?.once.resume(nil)
        }
    }
}

/// Sends one or more packets and gathers every reply for a fixed window.
enum UDPCollector {
    static func collect(
        packets: [(Data, IPv4, UInt16)],
        windowMs: Int,
        broadcast: Bool = false,
        multicastInterface: IPv4? = nil,
        resendAfterMs: Int? = nil
    ) async -> [Datagram] {
        guard let socket = try? UDPSocket(broadcast: broadcast, multicastInterface: multicastInterface) else { return [] }
        defer { socket.close() }
        let received = Locked<[Datagram]>([])
        socket.onReceive { datagram in received.withLock { $0.append(datagram) } }
        for (payload, ip, port) in packets { socket.send(payload, to: ip, port: port) }
        if let resendAfterMs, resendAfterMs < windowMs {
            await Async.sleep(ms: resendAfterMs)
            for (payload, ip, port) in packets { socket.send(payload, to: ip, port: port) }
            await Async.sleep(ms: windowMs - resendAfterMs)
        } else {
            await Async.sleep(ms: windowMs)
        }
        return received.value
    }
}
