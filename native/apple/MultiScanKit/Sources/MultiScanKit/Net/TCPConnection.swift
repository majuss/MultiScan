import Foundation
import Network

/// Minimal async wrapper around `NWConnection` with connect and read deadlines.
final class TCPConnection: @unchecked Sendable {
    private let connection: NWConnection
    private let buffer = Locked(Data())
    private let eof = Locked(false)
    private static let queue = DispatchQueue(label: "multiscan.tcp", attributes: .concurrent)

    private init(_ connection: NWConnection) { self.connection = connection }

    static func connect(_ ip: IPv4, port: UInt16, timeoutMs: Int, tls: NWProtocolTLS.Options? = nil) async -> TCPConnection? {
        guard let address = IPv4Address(ip.description), let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = max(1, (timeoutMs + 999) / 1000)
        tcp.noDelay = true
        let parameters = NWParameters(tls: tls, tcp: tcp)
        let connection = NWConnection(host: .ipv4(address), port: nwPort, using: parameters)
        let ready: Bool = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let once = OnceContinuation(continuation)
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready: once.resume(true)
                    case .failed, .cancelled, .waiting: once.resume(false)
                    default: break
                    }
                }
                connection.start(queue: queue)
                queue.asyncAfter(deadline: .now() + .milliseconds(timeoutMs)) { once.resume(false) }
            }
        } onCancel: {
            connection.cancel()
        }
        guard ready else {
            connection.stateUpdateHandler = nil
            connection.cancel()
            return nil
        }
        connection.stateUpdateHandler = nil
        return TCPConnection(connection)
    }

    /// True if the host answers on `port` at all: an accepted connection or an
    /// active refusal (TCP RST) both prove it is up.
    static func probe(_ ip: IPv4, port: UInt16, timeoutMs: Int) async -> Bool {
        guard let address = IPv4Address(ip.description), let nwPort = NWEndpoint.Port(rawValue: port) else { return false }
        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = max(1, (timeoutMs + 999) / 1000)
        let connection = NWConnection(host: .ipv4(address), port: nwPort, using: NWParameters(tls: nil, tcp: tcp))
        let alive: Bool = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let once = OnceContinuation(continuation)
                connection.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        once.resume(true)
                    case .waiting(let error), .failed(let error):
                        if case .posix(let code) = error, code == .ECONNREFUSED { once.resume(true) } else { once.resume(false) }
                    case .cancelled:
                        once.resume(false)
                    default:
                        break
                    }
                }
                connection.start(queue: queue)
                queue.asyncAfter(deadline: .now() + .milliseconds(timeoutMs)) { once.resume(false) }
            }
        } onCancel: {
            connection.cancel()
        }
        connection.stateUpdateHandler = nil
        connection.cancel()
        return alive
    }

    func send(_ data: Data) async -> Bool {
        await withCheckedContinuation { continuation in
            connection.send(content: data, completion: .contentProcessed { error in
                continuation.resume(returning: error == nil)
            })
        }
    }

    /// Reads exactly `count` bytes or returns nil on timeout/EOF.
    func read(exactly count: Int, timeoutMs: Int) async -> Data? {
        let deadline = ContinuousClock.now + .milliseconds(timeoutMs)
        while buffer.value.count < count {
            let remaining = (deadline - ContinuousClock.now) / .milliseconds(1)
            guard remaining > 0, !eof.value else { return nil }
            guard await fill(timeoutMs: Int(remaining)) else { return nil }
        }
        return buffer.withLock { data in
            let chunk = data.prefix(count)
            data.removeFirst(count)
            return Data(chunk)
        }
    }

    /// Reads until CR/LF, EOF or timeout; returns what was read (nil if nothing).
    func readLine(maxLength: Int, timeoutMs: Int) async -> String? {
        let deadline = ContinuousClock.now + .milliseconds(timeoutMs)
        while true {
            let current = buffer.value
            if let end = current.firstIndex(where: { $0 == 10 || $0 == 13 }) {
                return String(decoding: current[current.startIndex..<end].prefix(maxLength), as: UTF8.self)
            }
            let remaining = (deadline - ContinuousClock.now) / .milliseconds(1)
            let filled = remaining > 0 && !eof.value ? await fill(timeoutMs: Int(remaining)) : false
            if !filled {
                return eof.value && !current.isEmpty ? String(decoding: current.prefix(maxLength), as: UTF8.self) : nil
            }
        }
    }

    private func fill(timeoutMs: Int) async -> Bool {
        let connection = self.connection
        let buffer = self.buffer
        let eof = self.eof
        return await withCheckedContinuation { continuation in
            let once = OnceContinuation(continuation)
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, isComplete, error in
                if let data, !data.isEmpty { buffer.withLock { $0.append(data) } }
                if isComplete || error != nil { eof.withLock { $0 = true } }
                once.resume(data?.isEmpty == false)
            }
            Self.queue.asyncAfter(deadline: .now() + .milliseconds(max(1, timeoutMs))) { once.resume(false) }
        }
    }

    func close() { connection.cancel() }
}
