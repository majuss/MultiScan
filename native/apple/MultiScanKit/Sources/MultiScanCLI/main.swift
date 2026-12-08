import Foundation
import MultiScanKit

// Headless scanner for testing: multiscan-cli [--full] [--advanced] [--mobile] [--all-probes] [--json] [--debug] [--iface en0] [--oui path]
let arguments = CommandLine.arguments
func value(after flag: String) -> String? {
    guard let i = arguments.firstIndex(of: flag), i + 1 < arguments.count else { return nil }
    return arguments[i + 1]
}

let interfaces = NetworkInterface.list()
guard let interface = value(after: "--iface").flatMap({ name in interfaces.first { $0.name == name } }) ?? interfaces.first else {
    FileHandle.standardError.write(Data("No usable network interface\n".utf8))
    exit(1)
}

var extended = ExtendedProbeOptions()
if arguments.contains("--all-probes") {
    extended.httpScan = true
    extended.tlsHostnames = true
    extended.sshBanner = true
    extended.telnetBanner = true
    extended.snmpNames = true
}
// --mobile runs the iOS profile (Bonjour mDNS, TCP fallback, no ARP/NDP/multicast).
let config = arguments.contains("--mobile")
    ? ScanConfiguration.mobile(
        interface: interface,
        fastStart: !arguments.contains("--full"),
        includeAdvancedHostnames: arguments.contains("--advanced"),
        extended: extended,
        debugTiming: arguments.contains("--debug")
    )
    : ScanConfiguration.desktop(
        interface: interface,
        fastStart: !arguments.contains("--full"),
        includeAdvancedHostnames: arguments.contains("--advanced"),
        extended: extended,
        debugTiming: arguments.contains("--debug")
    )
let ouiPath = value(after: "--oui") ?? "../../../oui.csv"
let scanner = LanScanner(configuration: config, oui: OUILookup(csvURL: URL(fileURLWithPath: ouiPath)))

let clock = ContinuousClock.now
var hosts: [String: DiscoveredHost] = [:]
func elapsed() -> String { String(format: "%5.1fs", (ContinuousClock.now - clock) / .seconds(1)) }

for await event in scanner.events() {
    switch event {
    case .progress(let message):
        FileHandle.standardError.write(Data("\(elapsed())  \(message)\n".utf8))
    case .host(let host):
        hosts[host.address] = hosts[host.address].map { HostMerge.merge($0, with: host) } ?? host
    case .removed(let address):
        hosts.removeValue(forKey: address)
    case .sweepFinished(let list):
        FileHandle.standardError.write(Data("\(elapsed())  sweep finished: \(list.count) hosts (\(list.filter(HostMerge.isOnline).count) online)\n".utf8))
    }
}
FileHandle.standardError.write(Data("\(elapsed())  enrichment finished\n".utf8))

let sorted = hosts.values.sorted { ($0.ipv4SortKey, $0.address) < ($1.ipv4SortKey, $1.address) }
if arguments.contains("--json") {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    print(String(decoding: try encoder.encode(sorted), as: UTF8.self))
} else {
    for host in sorted {
        let online = HostMerge.isOnline(host) ? "●" : "○"
        let latency = host.latencyMs.map { String(format: "%.0f ms", $0) } ?? "—"
        let columns = [
            online,
            (host.ipv4 ?? "-").padding(toLength: 15, withPad: " ", startingAt: 0),
            (host.hostname ?? "Unknown").padding(toLength: 28, withPad: " ", startingAt: 0),
            (host.macAddress ?? "—").padding(toLength: 17, withPad: " ", startingAt: 0),
            String((host.vendor ?? "—").prefix(24)).padding(toLength: 24, withPad: " ", startingAt: 0),
            latency.padding(toLength: 7, withPad: " ", startingAt: 0),
            host.sources.map(\.rawValue).joined(separator: ","),
        ]
        print(columns.joined(separator: " "))
        if !host.otherNames.isEmpty { print("    other: \(host.otherNames.elements.joined(separator: ", "))") }
        if let v6 = host.displayIPv6 { print("    ipv6:  \(v6)") }
    }
}
