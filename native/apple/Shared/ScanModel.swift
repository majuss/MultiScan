import Foundation
import MultiScanKit
import Network
import Observation

/// UI state for the scan window (port of `_ScanPageState`).
@MainActor
@Observable
final class ScanModel {
    private(set) var interfaces: [NetworkInterface] = []
    var selectedInterfaceID: String?
    private(set) var hosts: [DiscoveredHost] = []
    private(set) var status = "Loading interfaces..."
    private(set) var isScanning = false
    private(set) var isEnriching = false

    var showOffline = UserDefaults.standard.bool(forKey: "showOffline") {
        didSet { UserDefaults.standard.set(showOffline, forKey: "showOffline"); updateStatusCount() }
    }
    var includeAdvancedHostnames = UserDefaults.standard.bool(forKey: "includeAdvancedHostnames") {
        didSet { UserDefaults.standard.set(includeAdvancedHostnames, forKey: "includeAdvancedHostnames") }
    }
    var constantPing = false {
        didSet { constantPing ? startConstantPing() : stopConstantPing() }
    }
    var searchText = ""
    var sortOrder: [KeyPathComparator<DiscoveredHost>] = [KeyPathComparator(\.ipv4SortKey)]

    /// Sort choices for the iOS menu (macOS sorts through the table headers).
    enum SortField: String, CaseIterable, Identifiable {
        case address = "IP Address"
        case name = "Name"
        case latency = "Latency"
        case online = "Online"

        var id: Self { self }
    }

    var sortField: SortField = .address {
        didSet { applySortField() }
    }
    var sortDescending = false {
        didSet { applySortField() }
    }

    private func applySortField() {
        let order: SortOrder = sortDescending ? .reverse : .forward
        switch sortField {
        case .address: sortOrder = [KeyPathComparator(\.ipv4SortKey, order: order)]
        case .name: sortOrder = [KeyPathComparator(\.nameSortKey, order: order)]
        case .latency: sortOrder = [KeyPathComparator(\.latencySortKey, order: order)]
        case .online: sortOrder = [KeyPathComparator(\.onlineSortKey, order: sortDescending ? .forward : .reverse)]
        }
    }

    private let oui = OUILookup(csvURL: Bundle.main.url(forResource: "oui", withExtension: "csv"))
    private var scanTask: Task<Void, Never>?
    private var pingTask: Task<Void, Never>?
    private var pendingEvents: [ScanEvent] = []
    private var flushTask: Task<Void, Never>?
    private var seenThisScan = Set<String>()
    private var pathMonitor: NWPathMonitor?
    private var didStart = false

    static let flushInterval: Duration = .milliseconds(80)
    static let constantPingDelay: Duration = .seconds(5)

    var selectedInterface: NetworkInterface? { interfaces.first { $0.id == selectedInterfaceID } }

    // MARK: Lifecycle

    func start() {
        guard !didStart else { return }
        didStart = true
        reloadInterfaces()
        status = interfaces.isEmpty ? "No network interface found" : "Ready. Starting quick scan..."
        if !interfaces.isEmpty { startScan(fastStart: true) }

        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] _ in
            Task { @MainActor in self?.reloadInterfaces() }
        }
        monitor.start(queue: DispatchQueue(label: "multiscan.path"))
        pathMonitor = monitor
    }

    func reloadInterfaces() {
        let list = NetworkInterface.list()
        interfaces = list
        if selectedInterfaceID == nil || !list.contains(where: { $0.id == selectedInterfaceID }) {
            selectedInterfaceID = list.first?.id
        }
    }

    /// Called when the user picks another interface: a different network, so start
    /// from an empty table with a quick scan.
    func interfaceChanged() {
        guard selectedInterface != nil else { return }
        cancelScan()
        hosts.removeAll()
        startScan(fastStart: true)
    }

    // MARK: Scanning

    func startScan(fastStart: Bool = false) {
        guard let interface = selectedInterface else {
            status = "No network interface found"
            return
        }
        cancelScan()
        isScanning = true
        isEnriching = true
        seenThisScan.removeAll()
        let keeping = hosts.isEmpty ? "" : " (keeping current hosts)"
        status = fastStart ? "Preparing quick scan\(keeping)..." : "Preparing full scan\(keeping)..."

        #if os(iOS)
        let config = ScanConfiguration.mobile(
            interface: interface,
            fastStart: fastStart,
            includeAdvancedHostnames: includeAdvancedHostnames,
            extended: ProbeSettings.current,
            debugTiming: ProbeSettings.debugTiming
        )
        #else
        let config = ScanConfiguration.desktop(
            interface: interface,
            fastStart: fastStart,
            includeAdvancedHostnames: includeAdvancedHostnames,
            extended: ProbeSettings.current,
            debugTiming: ProbeSettings.debugTiming
        )
        #endif
        let scanner = LanScanner(configuration: config, oui: oui)
        scanTask = Task { [weak self] in
            for await event in scanner.events() {
                guard let self, !Task.isCancelled else { break }
                self.enqueue(event)
            }
            guard let self, !Task.isCancelled else { return }
            self.flush()
            self.isEnriching = false
            self.isScanning = false
            self.updateStatusCount()
        }
    }

    /// Full scan that returns once the sweep is done (pull to refresh).
    func refresh() async {
        startScan()
        while isScanning, !Task.isCancelled {
            try? await Task.sleep(for: .milliseconds(100))
        }
    }

    func cancelScan() {
        scanTask?.cancel()
        scanTask = nil
        flushTask?.cancel()
        flushTask = nil
        pendingEvents.removeAll()
        if isScanning || isEnriching {
            isScanning = false
            isEnriching = false
            updateStatusCount()
        }
    }

    private func enqueue(_ event: ScanEvent) {
        switch event {
        case .progress(let message):
            if isScanning { status = message }
        case .sweepFinished:
            pendingEvents.append(event)
            flush()
        default:
            pendingEvents.append(event)
            guard flushTask == nil else { return }
            flushTask = Task { [weak self] in
                try? await Task.sleep(for: Self.flushInterval)
                guard !Task.isCancelled else { return }
                self?.flush()
            }
        }
    }

    private func flush() {
        flushTask?.cancel()
        flushTask = nil
        let events = pendingEvents
        pendingEvents.removeAll()
        guard !events.isEmpty else { return }
        var list = hosts
        var finishedSweep = false
        for event in events {
            switch event {
            case .host(let host):
                seenThisScan.insert(host.address)
                Self.upsert(host, into: &list)
            case .removed(let address):
                list.removeAll { $0.address == address }
            case .sweepFinished(let result):
                for host in result {
                    seenThisScan.insert(host.address)
                    Self.upsert(host, into: &list)
                }
                // Hosts kept from an earlier scan that did not answer this time.
                for i in list.indices where !seenThisScan.contains(list[i].address) {
                    list[i].latencyMs = nil
                    list[i].sources.remove(.icmp)
                    list[i].sources.remove(.icmpv6)
                }
                finishedSweep = true
            case .progress:
                break
            }
        }
        HostMerge.foldIPv6Placeholders(&list)
        hosts = list
        if finishedSweep {
            isScanning = false
            if constantPing { startConstantPing() }
        }
        if !isScanning { updateStatusCount() }
    }

    /// Port of `_upsertHostInternal`, matching by address, then by IPv6, and by MAC
    /// only where an IPv6-only placeholder is involved.
    static func upsert(_ host: DiscoveredHost, into list: inout [DiscoveredHost]) {
        guard HostMerge.hasUsefulData(host) else { return }
        var index = list.firstIndex { $0.address == host.address }
        if index == nil, let v6 = host.ipv6, !v6.isEmpty {
            index = list.firstIndex { $0.ipv6 == v6 || ($0.isIPv6Only && $0.address == v6) }
        }
        if index == nil, let mac = host.macAddress?.lowercased() {
            index = list.firstIndex { ($0.isIPv6Only || host.isIPv6Only) && $0.macAddress?.lowercased() == mac }
        }
        guard let index else {
            list.append(host)
            return
        }
        var merged = HostMerge.merge(list[index], with: host)
        merged.latencyMs = host.latencyMs ?? list[index].latencyMs
        if list[index].isIPv6Only, !host.isIPv6Only {
            // Promote the placeholder to the real IPv4 entry.
            var promoted = HostMerge.merge(host, with: list[index])
            promoted.latencyMs = merged.latencyMs
            list[index] = promoted
        } else {
            list[index] = merged
        }
    }

    // MARK: Constant ping

    private func startConstantPing() {
        guard pingTask == nil, !isScanning else { return }
        pingTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refreshPings()
                try? await Task.sleep(for: Self.constantPingDelay)
            }
        }
    }

    private func stopConstantPing() {
        pingTask?.cancel()
        pingTask = nil
    }

    /// Two echoes per host, best RTT below the timeout wins (port of `_pingHost`).
    private func refreshPings() async {
        let targets = hosts.map { ($0.address, $0.isIPv6Only) }
        let scope = selectedInterface?.index ?? 0
        #if os(iOS)
        let timeoutMs = Int(600 * 1.5 * 1.2)
        #else
        let timeoutMs = Int(600 * 1.5 * 1.8)
        #endif
        let results = await withTaskGroup(of: (String, Double?).self) { group in
            for (address, isV6) in targets {
                group.addTask {
                    var best: Double?
                    for attempt in 0..<2 {
                        if attempt > 0 { try? await Task.sleep(for: .milliseconds(200)) }
                        let rtt: Double? = isV6
                            ? await ICMPPinger.shared.ping6(address, scopeId: scope, timeoutMs: timeoutMs)
                            : await IPv4(address).asyncFlatMap { await ICMPPinger.shared.ping($0, timeoutMs: timeoutMs) }
                        if let rtt, rtt < Double(timeoutMs) { best = min(best ?? rtt, rtt) }
                    }
                    return (address, best)
                }
            }
            var results: [String: Double?] = [:]
            for await (address, rtt) in group { results[address] = rtt }
            return results
        }
        guard !Task.isCancelled else { return }
        for i in hosts.indices {
            guard let entry = results[hosts[i].address] else { continue }
            let source: HostSource = hosts[i].isIPv6Only ? .icmpv6 : .icmp
            if let rtt = entry {
                hosts[i].latencyMs = rtt
                hosts[i].sources.insert(source)
                hosts[i].sources.remove(.offline)
            } else {
                hosts[i].latencyMs = nil
                hosts[i].sources.remove(source)
            }
        }
        if !isScanning { updateStatusCount() }
    }

    // MARK: Presentation

    var visibleHosts: [DiscoveredHost] {
        let term = searchText.trimmingCharacters(in: .whitespaces).lowercased()
        let filtered = hosts.filter { host in
            if !showOffline, !HostMerge.isOnline(host) { return false }
            guard !term.isEmpty else { return true }
            var fields: [String?] = [host.hostname, host.ipv4, host.displayIPv6, host.macAddress, host.vendor,
                          host.sources.map(\.rawValue).joined(separator: ", "),
                          host.latencyMs.map { String(Int($0)) }]
            if includeAdvancedHostnames { fields.append(host.otherNames.elements.joined(separator: ", ")) }
            return fields.contains { $0?.lowercased().contains(term) == true }
        }
        return filtered.sorted(using: sortOrder + [KeyPathComparator(\.ipv4SortKey)])
    }

    var onlineCount: Int { hosts.filter(HostMerge.isOnline).count }

    private func updateStatusCount() {
        guard !isScanning else { return }
        status = "Found \(visibleHosts.count) hosts"
    }
}

private extension Optional {
    func asyncFlatMap<U>(_ transform: (Wrapped) async -> U?) async -> U? {
        guard let value = self else { return nil }
        return await transform(value)
    }
}

/// Sort keys for table columns (`nil` sorts last when ascending).
extension DiscoveredHost {
    var nameSortKey: String { (hostname ?? address).lowercased() }
    var onlineSortKey: Int { HostMerge.isOnline(self) ? 1 : 0 }
    var macSortKey: String { macAddress?.lowercased() ?? "\u{10FFFF}" }
    var vendorSortKey: String { vendor?.lowercased() ?? "" }
    var latencySortKey: Double { latencyMs ?? .infinity }
    var ipv6SortKey: String { displayIPv6 ?? "\u{10FFFF}" }
    var sourcesText: String { sources.isEmpty ? "—" : sources.map(\.rawValue).joined(separator: ", ") }
    /// Other names without case-only duplicates (`Nest-Audio.fritz.box` / `nest-audio.fritz.box`).
    var otherNamesText: String {
        var seen: Set<String> = [hostname?.lowercased() ?? ""]
        let names = otherNames.filter { seen.insert($0.lowercased()).inserted }
        return names.isEmpty ? "—" : names.joined(separator: ", ")
    }
}
