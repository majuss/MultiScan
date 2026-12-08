import Foundation

/// Timeout bases in milliseconds. Each is multiplied by `timeoutFactor` and clamped,
/// mirroring `ScannerDefaults` in the Flutter implementation.
public enum ScanTimeouts {
    public struct Range: Sendable {
        public let base: Int, min: Int, max: Int
    }

    public static let ssdpListen = Range(base: 1000, min: 700, max: 1800)
    public static let ssdpFetch = Range(base: 900, min: 500, max: 1600)
    public static let nbnsBroadcastListen = Range(base: 900, min: 600, max: 1600)
    public static let wsDiscoveryListen = Range(base: 1000, min: 700, max: 1800)
    public static let mdnsReverse = Range(base: 700, min: 400, max: 1200)
    public static let dnsSrvQuery = Range(base: 900, min: 500, max: 1500)
    public static let httpTitle = Range(base: 600, min: 300, max: 1200)
    public static let httpHints = Range(base: 600, min: 300, max: 1200)
    public static let httpHintsFromURL = Range(base: 700, min: 400, max: 1400)
    public static let sshBanner = Range(base: 800, min: 400, max: 1400)
    public static let telnetBanner = Range(base: 900, min: 500, max: 1600)
    public static let tls = Range(base: 800, min: 400, max: 1500)
    public static let llmnr = Range(base: 900, min: 500, max: 1600)
    public static let tcpReachable = Range(base: 800, min: 400, max: 1500)
    public static let reverseDns = Range(base: 1800, min: 750, max: 2000)
    public static let hostnameRefreshReverseDns = Range(base: 1500, min: 500, max: 3000)
    public static let snmp = Range(base: 800, min: 400, max: 1200)
    public static let routerHostTable = Range(base: 1000, min: 600, max: 2000)

    public static let dnsSuffixLookupBase = 900
    public static let dnsSrvLookupBase = 900
    public static let netbiosRead = 1200
    public static let mdnsServiceBudget = (multiplier: 4, min: 800, max: 2000)
    public static let mdnsAwaitBase = 1000
    public static let ssdpAwaitBase = 1000
    public static let nbnsBroadcastAwaitBase = 1500
    public static let wsDiscoveryAwaitBase = 1000
    public static let dnsSearchDomainsAwaitBase = 1200
    public static let ndpWarmupDelay = 400
    public static let ndpRetryDelay = 300
    public static let nonHostnameFactor = 1.15
}

/// How mDNS is queried.
public enum MdnsBackend: Sendable {
    /// Raw multicast queries on our own socket (macOS).
    case multicast
    /// The system Bonjour daemon (iOS, where raw multicast needs a special entitlement).
    case bonjour
}

public struct ScanConfiguration: Sendable {
    public var interface: NetworkInterface
    public var maxHostsPerInterface = 256
    public var parallelRequests = 32
    public var pingTimeout: Duration = .milliseconds(1800)
    public var mdnsListenWindow: Duration = .milliseconds(900)
    public var timeoutFactor = 1.1
    public var reverseDnsTimeoutMs: Int?

    public var enableMdns = true
    public var enableNbns = true
    public var enableReverseDns = true
    public var enableIpv6Ping = true
    public var enableSsdp = true
    public var enableNbnsBroadcast = true
    public var enableTlsHostnames = true
    public var enableWsDiscovery = true
    public var enableLlmnr = true
    public var enableMdnsReverse = true
    public var enableSshBanner = true
    public var enableTelnetBanner = true
    public var enableDnsSearchDomain = true
    public var enableSnmpNames = true
    public var includeAdvancedHostnames = true
    public var enableArpCache = true
    public var enableNdp = true
    public var enableIpv6Discovery = true
    public var enableHttpScan = true
    public var deferHttpScan = false
    public var allowReverseDnsFailure = false
    public var allowPingFailure = false
    public var enableTcpReachability = false
    public var requireReverseDnsForProbes = false
    public var debugTiming = false
    /// Read names and MACs from the router's TR-064 host table.
    public var enableRouterHostTable = true
    public var mdnsBackend = MdnsBackend.multicast
    /// Ports tried when ICMP fails and `enableTcpReachability` is on.
    public var tcpReachabilityPorts: [UInt16] = [80, 443, 22, 53, 139, 445, 554, 8008, 8009, 8080, 8443, 9100, 9999]
    /// Connect timeout for the reachability ports; nil uses the scaled default.
    public var tcpReachabilityTimeoutMs: Int?

    public init(interface: NetworkInterface) {
        self.interface = interface
    }

    /// Scaled and clamped timeout in milliseconds.
    public func timeout(_ range: ScanTimeouts.Range) -> Int {
        min(max(Int((Double(range.base) * timeoutFactor).rounded()), range.min), range.max)
    }

    public func scaled(_ baseMs: Int) -> Int { Int((Double(baseMs) * timeoutFactor).rounded()) }

    /// Timeout for non-hostname operations (ICMP, neighbor tables), as in the Dart
    /// `_nonHostnameTimeout` helper.
    public func nonHostnameTimeoutMs(_ baseMs: Int) -> Int {
        min(max(Int((Double(baseMs) * ScanTimeouts.nonHostnameFactor).rounded()), 1), 2000)
    }

    public var pingTimeoutMs: Int { Int(pingTimeout / .milliseconds(1)) }
}

/// Opt-in probes the Flutter UI shipped disabled. Exposed in the macOS settings window.
public struct ExtendedProbeOptions: Sendable, Hashable, Codable {
    public var httpScan = false
    public var tlsHostnames = false
    public var sshBanner = false
    public var telnetBanner = false
    public var snmpNames = false

    public init() {}
}

extension ScanConfiguration {
    /// Desktop profile derived from `_createScanner` in the Flutter `main.dart`, using
    /// the macOS branches (timeout bump 1.8, desktop parallelism, no TCP reachability).
    public static func desktop(
        interface: NetworkInterface,
        fastStart: Bool,
        includeAdvancedHostnames: Bool,
        extended: ExtendedProbeOptions = ExtendedProbeOptions(),
        doubleTimeouts: Bool = false,
        debugTiming: Bool = false
    ) -> ScanConfiguration {
        let timeoutBump = 1.8
        let basePingMs = 600.0
        let baseMdnsMs = 600.0
        let factor = (doubleTimeouts ? 2.0 : 1.0) * timeoutBump

        let cores = max(1, ProcessInfo.processInfo.activeProcessorCount)
        let reserved = max(1, cores - 1)
        let parallelBase = max(32, min(128, reserved * 8))
        let parallel = fastStart ? max(12, parallelBase / 2) : parallelBase

        let pingScale = fastStart ? 0.70 : 0.85
        let pingMs = min(max(Int((basePingMs * factor * pingScale).rounded()), 350), 1200)
        let mdnsMs = min(max(Int((baseMdnsMs * factor * 0.85).rounded()), 300), 1500)
        let enrichment = !fastStart

        var config = ScanConfiguration(interface: interface)
        config.debugTiming = debugTiming
        config.maxHostsPerInterface = 256
        config.parallelRequests = parallel
        config.timeoutFactor = factor
        config.pingTimeout = .milliseconds(pingMs)
        config.mdnsListenWindow = .milliseconds(mdnsMs)
        config.reverseDnsTimeoutMs = fastStart ? 900 : 1200

        config.enableMdns = true
        config.enableNbns = true
        config.enableReverseDns = true
        config.enableSsdp = true
        config.enableNbnsBroadcast = enrichment
        config.enableWsDiscovery = enrichment
        config.enableLlmnr = enrichment
        config.enableMdnsReverse = enrichment
        config.enableDnsSearchDomain = !fastStart
        config.includeAdvancedHostnames = includeAdvancedHostnames

        config.enableHttpScan = extended.httpScan
        config.deferHttpScan = false
        config.enableTlsHostnames = extended.tlsHostnames
        config.enableSshBanner = extended.sshBanner
        config.enableTelnetBanner = extended.telnetBanner
        config.enableSnmpNames = extended.snmpNames

        config.allowReverseDnsFailure = true
        config.allowPingFailure = true
        config.enableTcpReachability = false
        config.enableArpCache = true
        config.enableNdp = true
        config.enableIpv6Discovery = true
        config.enableIpv6Ping = true
        return config
    }
}

extension ScanConfiguration {
    /// iOS profile derived from the `isIOS` branches of `_createScanner` and the
    /// Flutter `scanner_ios.dart` wrapper. Raw multicast (SSDP, WS-Discovery, LLMNR,
    /// NBNS broadcast) is off because iOS blocks it without the multicast
    /// entitlement; mDNS goes through Bonjour. Unlike the Flutter build, unicast
    /// NBNS stays on and the whole /24 is swept.
    public static func mobile(
        interface: NetworkInterface,
        fastStart: Bool,
        includeAdvancedHostnames: Bool,
        extended: ExtendedProbeOptions = ExtendedProbeOptions(),
        debugTiming: Bool = false
    ) -> ScanConfiguration {
        let factor = 1.2
        let cores = max(1, ProcessInfo.processInfo.activeProcessorCount)
        let parallelBase = max(16, min(96, max(1, cores - 1) * 4))
        let parallel = fastStart ? max(32, min(96, parallelBase)) : max(24, min(80, parallelBase))
        let pingMs = min(max(Int((600 * factor * (fastStart ? 0.70 : 0.85)).rounded()), 320), 1050)
        let mdnsMs = min(max(Int((600 * factor * 0.85).rounded()), 300), 1500)

        var config = ScanConfiguration(interface: interface)
        config.debugTiming = debugTiming
        config.maxHostsPerInterface = 254
        config.parallelRequests = parallel
        config.timeoutFactor = factor
        config.pingTimeout = .milliseconds(pingMs)
        config.mdnsListenWindow = .milliseconds(mdnsMs)
        config.reverseDnsTimeoutMs = fastStart ? 900 : 1200
        config.mdnsBackend = .bonjour

        config.enableMdns = true
        config.enableNbns = true
        config.enableReverseDns = true
        config.enableSsdp = false
        config.enableNbnsBroadcast = false
        config.enableWsDiscovery = false
        config.enableLlmnr = false
        config.enableMdnsReverse = false
        config.enableDnsSearchDomain = false
        config.includeAdvancedHostnames = includeAdvancedHostnames

        config.enableHttpScan = extended.httpScan
        config.enableTlsHostnames = extended.tlsHostnames
        config.enableSshBanner = extended.sshBanner
        config.enableTelnetBanner = extended.telnetBanner
        config.enableSnmpNames = extended.snmpNames

        config.allowReverseDnsFailure = true
        config.allowPingFailure = true
        config.enableTcpReachability = true
        config.tcpReachabilityPorts = [80, 443, 22, 53, 8080, 8443]
        config.tcpReachabilityTimeoutMs = 300
        config.enableArpCache = false
        config.enableNdp = false
        config.enableIpv6Discovery = true
        config.enableIpv6Ping = true
        return config
    }
}
