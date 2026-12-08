import Foundation
import Testing
@testable import MultiScanKit

@Test(.enabled(if: ProcessInfo.processInfo.environment["MULTISCAN_LIVE"] != nil))
func liveMdnsDump() async {
    let iface = NetworkInterface.list().first!
    let client = MDNSClient(interface: iface)
    let map = await client.discover(listenWindowMs: 918, budgetMs: 2000, includeIPv6: true)
    for (ip, info) in map.sorted(by: { $0.key < $1.key }) { print("MDNS", ip, info.name, info.aliases.elements) }
    client.close()
}
