import dnssd
import Foundation

/// mDNS discovery through the system Bonjour daemon (`dns_sd`). iOS blocks raw
/// multicast sockets unless the app holds the multicast entitlement, but browsing
/// is allowed for service types listed in the app's `NSBonjourServices`.
///
/// Browse → resolve (SRV/TXT) → address lookup run as callbacks on one serial
/// queue and fill the same `MdnsRecords` the raw multicast client produces.
final class BonjourDiscovery: @unchecked Sendable {
    /// Service types to browse. Every entry must also appear in `NSBonjourServices`
    /// of the iOS app's Info.plist, otherwise the browse is denied.
    public static let serviceTypes = [
        "_http._tcp", "_https._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_smb._tcp",
        "_afpovertcp._tcp", "_nfs._tcp", "_webdav._tcp", "_ftp._tcp", "_rfb._tcp",
        "_device-info._tcp", "_workstation._tcp", "_adisk._tcp",
        "_airplay._tcp", "_raop._tcp", "_companion-link._tcp", "_sleep-proxy._udp",
        "_googlecast._tcp", "_spotify-connect._tcp", "_sonos._tcp", "_amzn-wplay._tcp",
        "_androidtvremote2._tcp", "_daap._tcp", "_hap._tcp", "_hap._udp", "_homekit._tcp",
        "_matter._tcp", "_matterc._udp", "_meshcop._udp", "_home-assistant._tcp",
        "_esphomelib._tcp", "_mqtt._tcp", "_hue._tcp", "_shelly._tcp", "_wled._tcp",
        "_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_uscan._tcp", "_scanner._tcp",
    ]

    private final class Context {
        enum Kind {
            case browse
            case resolve(instance: String)
            case address
        }

        unowned let owner: BonjourDiscovery
        let kind: Kind

        init(owner: BonjourDiscovery, kind: Kind) {
            self.owner = owner
            self.kind = kind
        }
    }

    private let queue = DispatchQueue(label: "multiscan.bonjour")
    private let interfaceIndex: UInt32
    private let includeIPv6: Bool
    // Confined to `queue`.
    private var refs: [DNSServiceRef] = []
    private var contexts: [Context] = []
    private var records = MdnsRecords()
    private var resolving = Set<String>()
    private var lookingUp = Set<String>()
    private var stopped = false
    private(set) var policyDenied = false

    init(interfaceIndex: UInt32, includeIPv6: Bool) {
        self.interfaceIndex = interfaceIndex
        self.includeIPv6 = includeIPv6
    }

    /// Browses all known service types for `windowMs` and returns what was found.
    func discover(windowMs: Int) async -> MdnsRecords {
        queue.async { self.startBrowsing() }
        await Async.sleep(ms: windowMs)
        return await withCheckedContinuation { continuation in
            queue.async {
                self.stop()
                continuation.resume(returning: self.records)
            }
        }
    }

    static var serviceNames: OrderedSet<String> { OrderedSet(serviceTypes.map { "\($0).local" }) }

    // MARK: Queue-confined steps

    private func startBrowsing() {
        for type in Self.serviceTypes {
            let context = Context(owner: self, kind: .browse)
            var ref: DNSServiceRef?
            let error = DNSServiceBrowse(&ref, 0, interfaceIndex, type, "local.", { _, flags, index, error, name, regtype, domain, raw in
                guard let raw else { return }
                let context = Unmanaged<Context>.fromOpaque(raw).takeUnretainedValue()
                context.owner.browsed(flags: flags, interfaceIndex: index, error: error, name: name, regtype: regtype, domain: domain)
            }, Unmanaged.passUnretained(context).toOpaque())
            register(ref, context: context, error: error)
        }
    }

    private func browsed(
        flags: DNSServiceFlags,
        interfaceIndex: UInt32,
        error: DNSServiceErrorType,
        name: UnsafePointer<CChar>?,
        regtype: UnsafePointer<CChar>?,
        domain: UnsafePointer<CChar>?
    ) {
        guard !stopped else { return }
        if error == DNSServiceErrorType(kDNSServiceErr_PolicyDenied) { policyDenied = true }
        guard error == DNSServiceErrorType(kDNSServiceErr_NoError),
              flags & DNSServiceFlags(kDNSServiceFlagsAdd) != 0,
              let name, let regtype, let domain else { return }
        let service = Self.trimDot(String(cString: regtype) + String(cString: domain))
        let instance = "\(String(cString: name)).\(service)"
        records.ptr[service.lowercased(), default: []].insert(instance)
        guard resolving.insert(instance.lowercased()).inserted else { return }

        let context = Context(owner: self, kind: .resolve(instance: instance))
        var ref: DNSServiceRef?
        let status = DNSServiceResolve(&ref, 0, interfaceIndex, name, regtype, domain, { _, _, index, error, _, host, _, txtLength, txt, raw in
            guard let raw else { return }
            let context = Unmanaged<Context>.fromOpaque(raw).takeUnretainedValue()
            let txtBytes = txt.map { Array(UnsafeBufferPointer(start: $0, count: Int(txtLength))) } ?? []
            context.owner.resolved(context, interfaceIndex: index, error: error, host: host, txt: txtBytes)
        }, Unmanaged.passUnretained(context).toOpaque())
        register(ref, context: context, error: status)
    }

    private func resolved(_ context: Context, interfaceIndex: UInt32, error: DNSServiceErrorType, host: UnsafePointer<CChar>?, txt: [UInt8]) {
        guard !stopped, error == DNSServiceErrorType(kDNSServiceErr_NoError),
              case .resolve(let instance) = context.kind, let host else { return }
        let target = Self.trimDot(String(cString: host))
        records.srv[instance.lowercased()] = target
        records.txt[instance.lowercased()] = Self.txtStrings(txt)
        guard lookingUp.insert(target.lowercased()).inserted else { return }

        let lookup = Context(owner: self, kind: .address)
        var ref: DNSServiceRef?
        let protocols = DNSServiceProtocol(kDNSServiceProtocol_IPv4) | (includeIPv6 ? DNSServiceProtocol(kDNSServiceProtocol_IPv6) : 0)
        let status = DNSServiceGetAddrInfo(&ref, 0, interfaceIndex, protocols, target, { _, _, _, error, hostname, address, _, raw in
            guard let raw else { return }
            let context = Unmanaged<Context>.fromOpaque(raw).takeUnretainedValue()
            context.owner.addressed(error: error, hostname: hostname, address: address)
        }, Unmanaged.passUnretained(lookup).toOpaque())
        register(ref, context: lookup, error: status)
    }

    private func addressed(error: DNSServiceErrorType, hostname: UnsafePointer<CChar>?, address: UnsafePointer<sockaddr>?) {
        guard !stopped, error == DNSServiceErrorType(kDNSServiceErr_NoError), let hostname, let address else { return }
        let key = Self.trimDot(String(cString: hostname)).lowercased()
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            let ip = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { IPv4($0.pointee.sin_addr) }
            records.a[key, default: []].insert(ip)
        case AF_INET6:
            let text = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { IPAddressText.string(from: $0.pointee.sin6_addr) }
            records.aaaa[key, default: []].insert(text)
        default:
            break
        }
    }

    private func register(_ ref: DNSServiceRef?, context: Context, error: DNSServiceErrorType) {
        if error == DNSServiceErrorType(kDNSServiceErr_PolicyDenied) { policyDenied = true }
        guard error == DNSServiceErrorType(kDNSServiceErr_NoError), let ref else { return }
        guard DNSServiceSetDispatchQueue(ref, queue) == DNSServiceErrorType(kDNSServiceErr_NoError) else {
            DNSServiceRefDeallocate(ref)
            return
        }
        refs.append(ref)
        contexts.append(context)
    }

    private func stop() {
        stopped = true
        for ref in refs { DNSServiceRefDeallocate(ref) }
        refs.removeAll()
        contexts.removeAll()
    }

    // MARK: Helpers

    static func trimDot(_ name: String) -> String {
        name.hasSuffix(".") ? String(name.dropLast()) : name
    }

    /// Splits a TXT record (length-prefixed strings) into its entries.
    static func txtStrings(_ bytes: [UInt8]) -> [String] {
        var strings: [String] = []
        var index = 0
        while index < bytes.count {
            let length = Int(bytes[index])
            let start = index + 1
            guard start + length <= bytes.count else { break }
            if length > 0 { strings.append(String(decoding: bytes[start..<start + length], as: UTF8.self)) }
            index = start + length
        }
        return strings
    }
}
