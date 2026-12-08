import MultiScanKit
import SwiftUI

struct HostRow: View {
    let host: DiscoveredHost
    let showOtherNames: Bool

    var body: some View {
        HStack(spacing: 12) {
            OnlineDot(online: HostMerge.isOnline(host))
            VStack(alignment: .leading, spacing: 2) {
                Text(host.hostname ?? "Unknown")
                    .font(.body.weight(.medium))
                    .foregroundStyle(host.hostname == nil ? .secondary : .primary)
                    .lineLimit(1)
                Text(subtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 8)
            if let latency = host.latencyMs {
                Text("\(Int(latency.rounded())) ms")
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }

    private var subtitle: String {
        var parts = [host.ipv4 ?? host.displayIPv6 ?? host.address]
        if let vendor = host.vendor { parts.append(vendor) }
        if showOtherNames, host.otherNamesText != "—" { parts.append(host.otherNamesText) }
        return parts.joined(separator: " · ")
    }
}

struct OnlineDot: View {
    let online: Bool

    var body: some View {
        Circle()
            .fill(online ? Color.green : Color.red)
            .frame(width: 9, height: 9)
            .accessibilityLabel(online ? "Online" : "Offline")
    }
}

/// Copy and open actions shared by the context menu and the detail view.
struct HostActions: View {
    let host: DiscoveredHost
    @Environment(\.openURL) private var openURL

    var body: some View {
        Button("Copy Name", systemImage: "doc.on.doc") { UIPasteboard.general.string = host.hostname ?? "Unknown" }
        if let ip = host.ipv4 {
            Button("Copy IPv4", systemImage: "doc.on.doc") { UIPasteboard.general.string = ip }
        }
        if let v6 = host.displayIPv6 {
            Button("Copy IPv6", systemImage: "doc.on.doc") { UIPasteboard.general.string = v6 }
        }
        if let mac = host.macAddress {
            Button("Copy MAC", systemImage: "doc.on.doc") { UIPasteboard.general.string = mac }
        }
        if let ip = host.ipv4, let url = URL(string: "http://\(ip)") {
            Divider()
            Button("Open in Browser", systemImage: "safari") { openURL(url) }
        }
    }
}

struct HostDetailView: View {
    @Environment(ScanModel.self) private var model
    @Environment(\.openURL) private var openURL
    let address: String

    var body: some View {
        if let host = model.hosts.first(where: { $0.address == address }) {
            List {
                Section {
                    HStack(spacing: 12) {
                        OnlineDot(online: HostMerge.isOnline(host))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(host.hostname ?? "Unknown").font(.title2.weight(.semibold))
                            Text(HostMerge.isOnline(host) ? "Online" : "Offline").foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }

                Section("Addresses") {
                    CopyableRow("IPv4", host.ipv4)
                    CopyableRow("IPv6", host.displayIPv6)
                    CopyableRow("MAC", host.macAddress ?? "Not available on iOS")
                    if let vendor = host.vendor { CopyableRow("Vendor", vendor) }
                }

                if !host.otherNames.isEmpty {
                    Section("Other Names") {
                        ForEach(host.otherNames.elements, id: \.self) { name in
                            Text(name).textSelection(.enabled)
                        }
                    }
                }

                Section("Discovery") {
                    CopyableRow("Latency", host.latencyMs.map { "\(Int($0.rounded())) ms" })
                    CopyableRow("Sources", host.sourcesText)
                }

                if let ip = host.ipv4 {
                    Section {
                        Button("Open http://\(ip)", systemImage: "safari") {
                            if let url = URL(string: "http://\(ip)") { openURL(url) }
                        }
                        Button("Open https://\(ip)", systemImage: "lock") {
                            if let url = URL(string: "https://\(ip)") { openURL(url) }
                        }
                    }
                }
            }
            .navigationTitle(host.hostname ?? host.address)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu { HostActions(host: host) } label: { Label("Share", systemImage: "square.and.arrow.up") }
                }
            }
        } else {
            ContentUnavailableView("Host Gone", systemImage: "network.slash")
        }
    }
}

private struct CopyableRow: View {
    let label: String
    let value: String?

    init(_ label: String, _ value: String?) {
        self.label = label
        self.value = value
    }

    var body: some View {
        LabeledContent(label) {
            Text(value ?? "—")
                .foregroundStyle(value == nil ? .tertiary : .secondary)
                .textSelection(.enabled)
                .multilineTextAlignment(.trailing)
        }
        .contextMenu {
            if let value { Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = value } }
        }
    }
}
