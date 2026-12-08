# MultiScan — native Apple apps

Native Swift rewrite of the Flutter scanner. The scan engine lives in a Swift
package that the macOS and iOS apps share.

```
native/apple/
├── project.yml            XcodeGen spec: MultiScan-macOS and MultiScan-iOS targets
├── MultiScanKit/          Swift package: scan engine, CLI, tests
│   ├── Sources/MultiScanKit/
│   │   ├── LanScanner.swift      orchestration (port of scanner_core.dart)
│   │   ├── HostProber.swift      per-address probe (_probeHost)
│   │   ├── Enrichment.swift      background refresh phases (_schedule*Refresh)
│   │   ├── ScanSession.swift     host state actor + merge rules (_merge*, _dedupeByMac)
│   │   ├── HostMerge.swift       merge/online rules shared with the UI
│   │   ├── Net/                  sockets, ICMP, interfaces, ARP/NDP, resolver
│   │   └── Protocols/            DNS, mDNS (raw + Bonjour), NBNS, LLMNR, SSDP, WSD, HTTP, TLS, SNMP
│   ├── Sources/CResolver/        libresolv shim for DNS servers on iOS
│   ├── Sources/MultiScanCLI/     headless scanner for testing
│   └── Tests/
├── Shared/                ScanModel, probe settings, logo (both apps)
├── macOS/MultiScan/       SwiftUI app: table, toolbar, settings window
└── iOS/MultiScan/         SwiftUI app: list + detail (split view on iPad)
```

## Build and run

Requires Xcode 16+ (Swift 6) and [XcodeGen](https://github.com/yonaskolb/XcodeGen).
If `xcode-select` points at the Command Line Tools, prefix commands with
`DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer`.

```bash
cd native/apple && xcodegen generate && open MultiScan.xcodeproj
```

```bash
cd native/apple && xcodegen generate && xcodebuild -scheme MultiScan-macOS -configuration Release -derivedDataPath build build
```

```bash
cd native/apple && xcodegen generate && xcodebuild -scheme MultiScan-iOS -destination 'platform=iOS Simulator,name=iPhone 18 Pro' -derivedDataPath build build
```

The iOS target signs automatically with the personal team `U5CFYM262B`; change
`DEVELOPMENT_TEAM` in `project.yml` for another account.

Engine tests and the CLI:

```bash
cd native/apple/MultiScanKit && swift test
```

```bash
cd native/apple/MultiScanKit && swift run multiscan-cli --full --advanced --debug
```

CLI flags: `--full` (full instead of quick scan), `--advanced` (other names),
`--mobile` (iOS profile: Bonjour, TCP fallback, no ARP/NDP/raw multicast),
`--all-probes` (HTTP/TLS/SSH/Telnet/SNMP), `--iface en0`, `--json`, `--debug`,
`--oui <path to oui.csv>`.

## Local Network permission

macOS asks once whether MultiScan may access the local network
(`NSLocalNetworkUsageDescription`). Without it, ICMP and multicast are blocked
and the kernel hides the ARP/NDP caches. Processes launched outside an app
bundle (the CLI) inherit the permission of the terminal that started them; the
neighbor caches stay hidden for them, so the CLI shows no MAC addresses.

## iOS specifics

- No ARP/NDP access, so no MAC addresses or vendors (an iOS restriction).
- Raw multicast/broadcast (SSDP, WS-Discovery, LLMNR, NBNS broadcast, raw mDNS)
  needs the `com.apple.developer.networking.multicast` entitlement, which Apple
  grants on request. Without it, mDNS goes through Bonjour (`dns_sd`) for the
  service types in `BonjourDiscovery.serviceTypes`; each one must also be listed in
  `NSBonjourServices` in `iOS/MultiScan/Info.plist`.
- Reachability: ICMP, then TCP to common ports; a refused connection (RST) also
  counts as alive, which finds devices that drop ping.
- Unicast DNS (PTR) and NBNS work once the Local Network permission is granted,
  so Windows/NAS names show up (the Flutter build had NBNS off on iOS).
- DNS servers come from libresolv (`CResolver`), not SystemConfiguration.

## Differences from the Flutter implementation

- No helper processes: interfaces via `getifaddrs`, ARP/NDP via the routing
  sysctl (with a one-shot `arp -an` / `ndp -an` fallback if the kernel redacts
  entries), DNS servers via SystemConfiguration, ICMP via unprivileged
  datagram sockets. One shared socket each for ICMP, DNS and NBNS instead of a
  socket or `ping` process per host.
- Probes for one address run concurrently; names are still recorded in the Dart
  order (DNS, HTTP, NBNS, SNMP, SSH, Telnet, TLS, HTTP hints), so results are
  deterministic.
- mDNS collects records from answer and additional sections and only sends
  follow-up queries for missing data; reverse mDNS lookups are batched.
- Background phases merge into the current host state (an actor) instead of
  overwriting each other's updates.
- Fixed while porting: doubly escaped raw-string regexes (WS-Discovery, banners),
  NBNS node-status parsing offset, `_dedupeByMac` merging distinct IPv4 hosts
  that share a MAC, the mDNS snapshot never reaching `_probeHost`.
- Subnets wider than /24 sweep the /24 that contains the interface address; iOS
  sweeps the full /24 (Flutter stopped at 160/220 hosts).
- Concurrent DNS/LLMNR answers are matched by transaction ID *and* question name,
  so ID collisions cannot swap host names.
- Hosts answering only ICMP are not hidden (they are real devices, especially on
  iOS where no MAC address is available).
- Router host table: TR-064 routers (FRITZ!Box) answer `Hosts#GetGenericHostEntry`
  on port 49000 without login. Names fill gaps in reverse DNS and MACs fill in where
  the OS hides ARP (iOS, Android). Generated IDs (UUID-like DHCP names) never become
  the display name.
- SMB name probing is not ported.
