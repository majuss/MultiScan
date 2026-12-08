import Foundation
import os

/// Lock-protected mutable box for state shared with C callbacks and dispatch sources.
final class Locked<State: Sendable>: @unchecked Sendable {
    private let lock: OSAllocatedUnfairLock<State>

    init(_ initial: State) { lock = OSAllocatedUnfairLock(initialState: initial) }

    func withLock<R: Sendable>(_ body: @Sendable (inout State) -> R) -> R { lock.withLock(body) }

    var value: State { lock.withLock { $0 } }
}

/// Resumes a continuation at most once (first of result, timeout or cancellation wins).
final class OnceContinuation<T: Sendable>: @unchecked Sendable {
    private let state: OSAllocatedUnfairLock<CheckedContinuation<T, Never>?>

    init(_ continuation: CheckedContinuation<T, Never>) {
        state = OSAllocatedUnfairLock(initialState: continuation)
    }

    @discardableResult
    func resume(_ value: T) -> Bool {
        let continuation = state.withLock { current -> CheckedContinuation<T, Never>? in
            defer { current = nil }
            return current
        }
        continuation?.resume(returning: value)
        return continuation != nil
    }
}

enum Async {
    static func sleep(ms: Int) async {
        try? await Task.sleep(for: .milliseconds(max(0, ms)))
    }

    /// Runs `operation`, returning `fallback` if it does not finish within `ms`.
    static func withTimeout<T: Sendable>(
        ms: Int,
        fallback: T,
        _ operation: @escaping @Sendable () async -> T
    ) async -> T {
        await withTaskGroup(of: T?.self) { group in
            group.addTask { await operation() }
            group.addTask {
                await sleep(ms: ms)
                return nil
            }
            let first = await group.next() ?? nil
            group.cancelAll()
            return first ?? fallback
        }
    }

    /// Runs a blocking call on a GCD worker and stops waiting after `ms`. The call
    /// itself keeps running in the background if it ignores the deadline.
    static func blocking<T: Sendable>(ms: Int, fallback: T, _ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            let once = OnceContinuation(continuation)
            DispatchQueue.global(qos: .userInitiated).async { once.resume(work()) }
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(ms)) { once.resume(fallback) }
        }
    }

    /// Ordered concurrent map with at most `limit` operations in flight.
    static func concurrentMap<S: Sendable, T: Sendable>(
        _ items: [S],
        limit: Int,
        _ transform: @escaping @Sendable (S) async -> T
    ) async -> [T] {
        guard !items.isEmpty else { return [] }
        return await withTaskGroup(of: (Int, T).self) { group in
            var results = [T?](repeating: nil, count: items.count)
            var next = 0
            let width = max(1, limit)
            while next < min(width, items.count) {
                let index = next
                group.addTask { (index, await transform(items[index])) }
                next += 1
            }
            while let (index, value) = await group.next() {
                results[index] = value
                if next < items.count, !Task.isCancelled {
                    let index = next
                    group.addTask { (index, await transform(items[index])) }
                    next += 1
                }
            }
            return results.compactMap { $0 }
        }
    }
}

/// Monotonic stopwatch.
struct Stopwatch {
    private let start = ContinuousClock.now
    var elapsedMs: Double { (ContinuousClock.now - start) / .milliseconds(1) }
}
