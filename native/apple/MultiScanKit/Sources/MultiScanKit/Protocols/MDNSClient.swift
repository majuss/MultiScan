import Foundation

struct MdnsInfo: Sendable {
    let name: String
    var ipv6: String?
    var aliases: OrderedSet<String>
}

/// DNS-SD records collected by either mDNS backend, keyed by lower-cased owner name.
struct MdnsRecords: Sendable {
    var ptr: [String: OrderedSet<String>] = [:]
    var srv: [String: String] = [:]
    var txt: [String: [String]] = [:]
    var a: [String: OrderedSet<IPv4>] = [:]
    var aaaa: [String: OrderedSet<String>] = [:]
}

/// One-shot multicast DNS (legacy unicast queries from an ephemeral port, RFC 6762
/// §6.7). Every record from answer and additional sections lands in a shared store,
/// so follow-up queries are only sent for data that is still missing.
final class MDNSClient: Sendable {
    static let fallbackServices = [
        "_workstation._tcp.local",
        "_http._tcp.local",
        "_ssh._tcp.local",
        "_sftp-ssh._tcp.local",
        "_device-info._tcp.local",
        "_esphomelib._tcp.local",
        "_hap._tcp.local",
    ]

    private let socket: UDPSocket?
    private let store = Locked(MdnsRecords())
    private let interface: NetworkInterface

    init(interface: NetworkInterface) {
        self.interface = interface
        socket = try? UDPSocket(multicastInterface: interface.address)
        let store = self.store
        socket?.onReceive { datagram in
            guard datagram.port == 5353, let message = DNSMessage.parse(datagram.data), message.isResponse else { return }
            store.withLock { Self.ingest(message.records, into: &$0) }
        }
    }

    func close() { socket?.close() }

    // MARK: Discovery

    /// Browses DNS-SD services and returns host info keyed by address text.
    func discover(listenWindowMs: Int, budgetMs: Int, includeIPv6: Bool) async -> [String: MdnsInfo] {
        guard socket != nil else { return [:] }
        let enumeration = "_services._dns-sd._udp.local"
        send([(enumeration, .ptr)])
        await Async.sleep(ms: listenWindowMs / 2)
        send([(enumeration, .ptr)])
        await Async.sleep(ms: listenWindowMs - listenWindowMs / 2)

        var services = OrderedSet(store.value.ptr[enumeration] ?? [])
        services.formUnion(Self.fallbackServices)
        send(services.map { ($0, DNSType.ptr) })
        await Async.sleep(ms: budgetMs / 2)

        // Ask for SRV/TXT of instances that did not include them, then for addresses.
        let snapshot = store.value
        let instances = services.flatMap { snapshot.ptr[$0.lowercased()] ?? [] }
        var followUps: [(String, DNSType)] = []
        for instance in instances {
            if snapshot.srv[instance.lowercased()] == nil { followUps.append((instance, .srv)) }
            if snapshot.txt[instance.lowercased()] == nil { followUps.append((instance, .txt)) }
        }
        if !followUps.isEmpty {
            send(followUps)
            await Async.sleep(ms: budgetMs / 4)
        }
        let afterSrv = store.value
        var addressQueries: [(String, DNSType)] = []
        for target in Set(afterSrv.srv.values.map { $0.lowercased() }) {
            if afterSrv.a[target] == nil { addressQueries.append((target, .a)) }
            if includeIPv6, afterSrv.aaaa[target] == nil { addressQueries.append((target, .aaaa)) }
        }
        if !addressQueries.isEmpty { send(addressQueries) }
        await Async.sleep(ms: budgetMs / 4)

        return Self.buildHostMap(store.value, services: services, interface: interface, includeIPv6: includeIPv6)
    }

    /// Turns collected records into host info keyed by address text.
    static func buildHostMap(
        _ data: MdnsRecords,
        services: OrderedSet<String>,
        interface: NetworkInterface,
        includeIPv6: Bool
    ) -> [String: MdnsInfo] {
        var aliasesByHost: [String: OrderedSet<String>] = [:]
        var displayName: [String: String] = [:]
        for service in services {
            for instance in data.ptr[service.lowercased()] ?? [] {
                guard let target = data.srv[instance.lowercased()] else { continue }
                let key = target.lowercased()
                displayName[key] = displayName[key] ?? target
                if let friendly = Self.instanceName(instance, service: service), !friendly.isEmpty {
                    aliasesByHost[key, default: []].insert(friendly)
                }
                aliasesByHost[key, default: []].formUnion(Self.txtNames(data.txt[instance.lowercased()] ?? []))
            }
        }
        // Hosts that answered address queries without a service record still count.
        for host in data.a.keys where displayName[host] == nil { displayName[host] = host }

        // Several mDNS hosts can share one address (e.g. Home Assistant publishes a
        // separate `-hap.local` host for its HomeKit bridge); merge them per address.
        var namesByAddress: [String: OrderedSet<String>] = [:]
        var aliasesByAddress: [String: OrderedSet<String>] = [:]
        var ipv6ByAddress: [String: String] = [:]
        for (key, name) in displayName.sorted(by: { $0.key < $1.key }) {
            let ipv6 = includeIPv6 ? data.aaaa[key]?.first : nil
            let aliases = (aliasesByHost[key] ?? []).filter { !HostNames.isOpaqueIdentifier($0) }
            let ipv4 = data.a[key] ?? []
            let addresses = ipv4.filter { interface.subnet.contains($0) }.map(\.description)
            // IPv6 stands in only for hosts without any IPv4; hosts whose IPv4 lies in
            // another subnet (seen through bridges or VPNs) are not ours to list.
            for address in ipv4.isEmpty ? (ipv6.map { [$0] } ?? []) : addresses {
                namesByAddress[address, default: []].insert(name)
                aliasesByAddress[address, default: []].formUnion(aliases)
                if ipv6ByAddress[address] == nil { ipv6ByAddress[address] = ipv6 }
            }
        }
        var result: [String: MdnsInfo] = [:]
        for (address, names) in namesByAddress {
            // Prefer readable names over generated IDs, then names that belong to this
            // address alone (shared ones like `mass.local` are service aliases), then
            // shorter ones.
            func rank(_ name: String) -> (Int, Int, Int) {
                let shared = (data.a[name.lowercased()]?.filter { interface.subnet.contains($0) }.count ?? 0) > 1
                return (HostNames.isOpaqueIdentifier(name) ? 1 : 0, shared ? 1 : 0, name.count)
            }
            let ranked = names.sorted { rank($0) < rank($1) }
            var aliases = aliasesByAddress[address] ?? []
            for other in ranked.dropFirst() where !HostNames.isOpaqueIdentifier(other) {
                aliases.insert(String(other.prefix { $0 != "." }))
            }
            result[address] = MdnsInfo(name: ranked[0], ipv6: ipv6ByAddress[address], aliases: aliases)
        }
        return result
    }

    // MARK: Reverse lookups

    /// PTR lookups for `d.c.b.a.in-addr.arpa`, batched into a few packets.
    func reverse(_ ips: [IPv4], timeoutMs: Int) async -> [IPv4: String] {
        guard socket != nil, !ips.isEmpty else { return [:] }
        let questions = ips.map { ($0.reversePointerName, DNSType.ptr) }
        send(questions)
        await Async.sleep(ms: timeoutMs / 2)
        let pending = ips.filter { store.value.ptr[$0.reversePointerName.lowercased()] == nil }
        send(pending.map { ($0.reversePointerName, DNSType.ptr) })
        await Async.sleep(ms: timeoutMs - timeoutMs / 2)

        let data = store.value
        var result: [IPv4: String] = [:]
        for ip in ips {
            if let name = data.ptr[ip.reversePointerName.lowercased()]?.first { result[ip] = name }
        }
        return result
    }

    // MARK: Helpers

    private func send(_ questions: [(String, DNSType)]) {
        guard let socket else { return }
        var batch: [(String, DNSType)] = []
        var size = 12
        func flush() {
            guard !batch.isEmpty else { return }
            socket.send(DNSMessage.query(id: 0, recursionDesired: false, questions: batch), to: .mdnsGroup, port: 5353)
            batch.removeAll()
            size = 12
        }
        for question in questions {
            let cost = question.0.utf8.count + 6
            if size + cost > 1200 || batch.count >= 24 { flush() }
            batch.append(question)
            size += cost
        }
        flush()
    }

    private static func ingest(_ records: [DNSRecord], into store: inout MdnsRecords) {
        for record in records {
            let key = record.name.lowercased()
            switch record.value {
            case .ptr(let target): store.ptr[key, default: []].insert(target)
            case .srv(_, _, _, let target): store.srv[key] = target
            case .txt(let strings): store.txt[key] = strings
            case .a(let ip): store.a[key, default: []].insert(ip)
            case .aaaa(let ip): store.aaaa[key, default: []].insert(ip)
            case .other: break
            }
        }
    }

    static func instanceName(_ instance: String, service: String) -> String? {
        let suffix = "." + service
        guard instance.lowercased().hasSuffix(suffix.lowercased()) else { return nil }
        return String(instance.dropLast(suffix.count)).trimmingCharacters(in: .whitespaces)
    }

    /// Names from TXT keys: the user-assigned name (`fn`/`name`, e.g. "Badezimmer")
    /// first, then the model (`md`/`model`, e.g. "Nest Audio").
    static func txtNames(_ strings: [String]) -> [String] {
        var values: [String: String] = [:]
        for entry in strings {
            let parts = entry.split(separator: "=", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { continue }
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            if !value.isEmpty, value.contains(where: \.isLetter) { values[parts[0].lowercased()] = value }
        }
        let friendly = values["fn"] ?? values["name"]
        let model = values["md"] ?? values["model"]
        return Array(OrderedSet([friendly, model].compactMap { $0 }))
    }
}
