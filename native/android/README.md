# MultiScan — native Android app

Kotlin + Jetpack Compose rewrite of the Flutter scanner. The scan engine is a plain
Kotlin/JVM module ported from the Swift engine in `native/apple/MultiScanKit`
(same flow, merge rules and fixes).

```
native/android/
├── core/   Kotlin/JVM scan engine (no Android dependencies) + JUnit tests
│   └── src/main/kotlin/io/github/majuss/multiscan/core/
│       ├── LanScanner.kt     orchestration + background enrichment
│       ├── HostProber.kt     per-address probe, ARP snapshot cache
│       ├── ScanSession.kt    host state + merge rules (mutex-guarded)
│       ├── net/              IPv4 math, UDP multiplexer, platform interface
│       └── protocols/        DNS, mDNS, NBNS, LLMNR, SSDP, WSD, HTTP, TLS, SNMP, TCP
├── app/    Android app: Compose UI, ViewModel, Android platform (ping sockets, LinkProperties)
└── cli/    Runs the engine on a desktop JVM against a real LAN (testing only)
```

## Build and run

Requires JDK 21 and the Android SDK (platform 37). `local.properties` points at the SDK.

```bash
cd native/android && JAVA_HOME=/opt/homebrew/opt/openjdk@21 ./gradlew :app:installDebug
```

```bash
cd native/android && JAVA_HOME=/opt/homebrew/opt/openjdk@21 ./gradlew :app:assembleRelease
```

The release build is minified with R8 and, until a release keystore is configured,
signed with the debug key.

Engine tests and the desktop CLI:

```bash
cd native/android && JAVA_HOME=/opt/homebrew/opt/openjdk@21 ./gradlew :core:test
```

```bash
cd native/android && JAVA_HOME=/opt/homebrew/opt/openjdk@21 ./gradlew :cli:installDist && cli/build/install/cli/bin/cli --android --advanced --debug
```

CLI flags: `--android` (Android profile instead of desktop), `--full`, `--advanced`,
`--all-probes`, `--debug`, `--iface en0`. The emulator sits behind NAT
(10.0.2.0/24), so the CLI is the way to check the engine against a real network.

## Android specifics

- ICMP uses Linux "ping sockets" (`android.system.Os`, `SOCK_DGRAM` + `IPPROTO_ICMP`),
  which apps may open without root; one socket per family, replies matched by
  sequence number. The Flutter build used TCP connects and a `ping` process.
- Hosts that drop ping are found through TCP to common ports; a refused connection
  (RST) also counts as alive. Probes use non-blocking `AsynchronousSocketChannel`.
- DNS servers and search domains come from `LinkProperties` of the active network.
- Raw mDNS, SSDP and NBNS broadcast run while a Wi-Fi `MulticastLock` is held.
- `/proc/net/arp` is blocked by SELinux since Android 10, so there are no MAC
  addresses or vendors on current devices (read when available on older ones).
- Android 17 (API 37) adds the runtime permission `ACCESS_LOCAL_NETWORK`; the app
  requests it on start and explains what is missing if it is denied.
- The scan runs on `Dispatchers.Default`: socket calls on the main thread throw
  `NetworkOnMainThreadException`.
- Router host table: TR-064 routers (FRITZ!Box) answer `Hosts#GetGenericHostEntry`
  on port 49000 without login. Names fill gaps in reverse DNS and MACs fill in where
  the OS hides ARP (iOS, Android). Generated IDs (UUID-like DHCP names) never become
  the display name.
- Blocking system lookups run detached (`blockingWithTimeout`) so a stuck resolver
  cannot stall a probe beyond its timeout.
