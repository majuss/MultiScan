import Darwin
import Foundation

public struct NeighborEntry: Sendable, Hashable {
    /// IPv4 dotted quad or IPv6 text without scope suffix.
    public let address: String
    public let mac: String
    public let interfaceIndex: UInt32
}

/// Reads the kernel ARP (IPv4) and NDP (IPv6) caches.
///
/// The routing sysctl is tried first. Recent macOS releases filter neighbor entries
/// and redact link-layer addresses (`02:00:00:00:00:00`) for ordinary processes, so
/// when that yields nothing usable we fall back to one run of the platform tools
/// `arp -an` / `ndp -an`, which are exempt from the filter.
public enum NeighborTable {
    /// iOS hides the neighbor caches from apps entirely, so both tables are empty there.
    public static func arp(interface: NetworkInterface? = nil) -> [NeighborEntry] {
        #if os(macOS)
        let kernel = read(family: AF_INET, interfaceIndex: interface?.index)
        if !kernel.isEmpty { return kernel }
        return parseArpOutput(run("/usr/sbin/arp", ["-an"]), interface: interface)
        #else
        return []
        #endif
    }

    public static func ndp(interface: NetworkInterface? = nil) -> [NeighborEntry] {
        #if os(macOS)
        let kernel = read(family: AF_INET6, interfaceIndex: interface?.index)
        if !kernel.isEmpty { return kernel }
        return parseNdpOutput(run("/usr/sbin/ndp", ["-an"]), interface: interface)
        #else
        return []
        #endif
    }

    /// `? (192.168.1.1) at 8:b6:57:13:79:bc on en0 ifscope [ethernet]`
    static func parseArpOutput(_ output: String, interface: NetworkInterface?) -> [NeighborEntry] {
        let regex = try! NSRegularExpression(pattern: #"\(([0-9.]+)\) at ([0-9a-fA-F:]{11,17}) on (\S+)"#)
        var entries: [NeighborEntry] = []
        for line in output.split(separator: "\n") {
            let text = String(line)
            guard let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
                  let ipRange = Range(match.range(at: 1), in: text),
                  let macRange = Range(match.range(at: 2), in: text),
                  let ifRange = Range(match.range(at: 3), in: text) else { continue }
            let ifName = String(text[ifRange])
            if let interface, ifName != interface.name { continue }
            guard let mac = HostNames.normalizeMac(String(text[macRange])), !isRedacted(mac) else { continue }
            entries.append(NeighborEntry(address: String(text[ipRange]), mac: mac, interfaceIndex: if_nametoindex(ifName)))
        }
        return entries
    }

    /// `fe80::1%en0   8:b6:57:13:79:bc   en0 23h59m59s S R`
    static func parseNdpOutput(_ output: String, interface: NetworkInterface?) -> [NeighborEntry] {
        var entries: [NeighborEntry] = []
        for line in output.split(separator: "\n").dropFirst() {
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard parts.count >= 3 else { continue }
            let ifName = parts[2]
            if let interface, ifName != interface.name { continue }
            let address = parts[0].split(separator: "%").first.map(String.init) ?? parts[0]
            guard IPAddressText.isIPv6(address),
                  let mac = HostNames.normalizeMac(parts[1]), !isRedacted(mac) else { continue }
            entries.append(NeighborEntry(address: address, mac: mac, interfaceIndex: if_nametoindex(ifName)))
        }
        return entries
    }

    static func isRedacted(_ mac: String) -> Bool { mac == "02:00:00:00:00:00" }

    #if os(macOS)
    private static func run(_ path: String, _ arguments: [String]) -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { return "" }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return String(decoding: data, as: UTF8.self)
    }
    #endif

    #if os(macOS)
    private static func read(family: Int32, interfaceIndex: UInt32?) -> [NeighborEntry] {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, family, NET_RT_FLAGS, RTF_LLINFO]
        var needed = 0
        guard sysctl(&mib, UInt32(mib.count), nil, &needed, nil, 0) == 0, needed > 0 else { return [] }
        var buffer = [UInt8](repeating: 0, count: needed + 4096)
        needed = buffer.count
        guard sysctl(&mib, UInt32(mib.count), &buffer, &needed, nil, 0) == 0 else { return [] }

        var entries: [NeighborEntry] = []
        buffer.withUnsafeBytes { raw in
            var offset = 0
            let headerSize = MemoryLayout<rt_msghdr>.size
            while offset + headerSize <= needed {
                let header = raw.loadUnaligned(fromByteOffset: offset, as: rt_msghdr.self)
                let length = Int(header.rtm_msglen)
                guard length > 0, offset + length <= needed else { break }
                defer { offset += length }
                if let interfaceIndex, UInt32(header.rtm_index) != interfaceIndex { continue }

                let addrOffset = offset + headerSize
                guard addrOffset + 2 <= offset + length else { continue }
                let addrLength = Int(raw[addrOffset])
                let dlOffset = addrOffset + roundUp(addrLength)
                guard dlOffset + MemoryLayout<sockaddr_dl>.size <= offset + length else { continue }

                let address: String
                if family == AF_INET {
                    let sin = raw.loadUnaligned(fromByteOffset: addrOffset, as: sockaddr_in.self)
                    address = IPv4(sin.sin_addr).description
                } else {
                    var sin6 = raw.loadUnaligned(fromByteOffset: addrOffset, as: sockaddr_in6.self)
                    clearEmbeddedScope(&sin6.sin6_addr)
                    address = IPAddressText.string(from: sin6.sin6_addr)
                }

                let dl = raw.loadUnaligned(fromByteOffset: dlOffset, as: sockaddr_dl.self)
                guard dl.sdl_family == sa_family_t(AF_LINK), dl.sdl_alen == 6 else { continue }
                let macStart = dlOffset + 8 + Int(dl.sdl_nlen) // sdl_data begins at byte 8
                guard macStart + 6 <= offset + length else { continue }
                guard let mac = HostNames.macString(raw[macStart..<macStart + 6]), !isRedacted(mac) else { continue }
                entries.append(NeighborEntry(address: address, mac: mac, interfaceIndex: UInt32(header.rtm_index)))
            }
        }
        return entries
    }

    private static func roundUp(_ length: Int) -> Int {
        length > 0 ? 1 + ((length - 1) | (MemoryLayout<UInt32>.size - 1)) : MemoryLayout<UInt32>.size
    }

    /// KAME stores the scope id of link-local addresses in bytes 2–3 inside the kernel.
    private static func clearEmbeddedScope(_ addr: inout in6_addr) {
        withUnsafeMutableBytes(of: &addr) { bytes in
            let linkLocal = bytes[0] == 0xFE && bytes[1] & 0xC0 == 0x80
            let multicastLinkLocal = bytes[0] == 0xFF && bytes[1] & 0x0F == 0x02
            if linkLocal || multicastLinkLocal {
                bytes[2] = 0
                bytes[3] = 0
            }
        }
    }
    #endif
}
