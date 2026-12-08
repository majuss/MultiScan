import AppKit
import MultiScanKit
import SwiftUI

struct HostTableView: View {
    @Environment(ScanModel.self) private var model
    @State private var selection = Set<DiscoveredHost.ID>()
    /// Column visibility, order and widths. Kept in user defaults because scene
    /// storage is lost when macOS closes windows on quit (the system default).
    @AppStorage("HostTableColumns") private var storedColumns = Data()
    @State private var columns = TableColumnCustomization<DiscoveredHost>()
    @FocusState private var tableFocused: Bool

    var body: some View {
        @Bindable var model = model
        let rows = model.visibleHosts
        Table(rows, selection: $selection, sortOrder: $model.sortOrder, columnCustomization: $columns) {
            TableColumn("Name", value: \.nameSortKey) { host in
                Text(host.hostname ?? "Unknown")
                    .foregroundStyle(host.hostname == nil ? .secondary : .primary)
                    .help(host.otherNames.isEmpty ? "" : host.otherNamesText)
            }
            .width(min: 140, ideal: 200)
            .customizationID("name")
            .disabledCustomizationBehavior(.visibility)

            TableColumn("Other Names") { host in
                Text(host.otherNamesText).foregroundStyle(.secondary).help(host.otherNamesText)
            }
            .width(min: 120, ideal: 220)
            .customizationID("other")
            .defaultVisibility(.hidden)

            TableColumn("Online", value: \.onlineSortKey) { host in
                Image(systemName: "circle.fill")
                    .font(.system(size: 9))
                    .foregroundStyle(HostMerge.isOnline(host) ? .green : .red)
                    .accessibilityLabel(HostMerge.isOnline(host) ? "Online" : "Offline")
                    .frame(maxWidth: .infinity)
            }
            .width(min: 44, ideal: 52, max: 70)
            .customizationID("online")

            TableColumn("IPv4", value: \.ipv4SortKey) { host in
                Text(host.ipv4 ?? "—").monospacedDigit()
            }
            .width(min: 100, ideal: 120)
            .customizationID("ipv4")

            TableColumn("IPv6", value: \.ipv6SortKey) { host in
                Text(host.displayIPv6 ?? "—").foregroundStyle(.secondary).help(host.displayIPv6 ?? "")
            }
            .width(min: 120, ideal: 220)
            .customizationID("ipv6")

            TableColumn("MAC", value: \.macSortKey) { host in
                Text(host.macAddress ?? "Unavailable")
                    .font(.system(.body, design: .monospaced))
                    .foregroundStyle(host.macAddress == nil ? .secondary : .primary)
            }
            .width(min: 130, ideal: 150)
            .customizationID("mac")

            TableColumn("Vendor", value: \.vendorSortKey) { host in
                Text(host.vendor ?? "Unknown").foregroundStyle(host.vendor == nil ? .secondary : .primary).help(host.vendor ?? "")
            }
            .width(min: 120, ideal: 200)
            .customizationID("vendor")

            TableColumn("Sources") { host in
                Text(host.sourcesText).foregroundStyle(.secondary).help(host.sourcesText)
            }
            .width(min: 100, ideal: 170)
            .customizationID("sources")

            TableColumn("Latency", value: \.latencySortKey) { host in
                Text(host.latencyMs.map { "\(Int($0.rounded())) ms" } ?? "—")
                    .monospacedDigit()
                    .frame(maxWidth: .infinity, alignment: .trailing)
            }
            .width(min: 60, ideal: 76, max: 110)
            .customizationID("latency")
        }
        .contextMenu(forSelectionType: DiscoveredHost.ID.self) { ids in
            contextMenu(for: ids)
        } primaryAction: { ids in
            if let host = host(ids.first), let ip = host.ipv4 { open("http://\(ip)") }
        }
        .onCopyCommand { copyItems(selection) }
        // Take keyboard focus so the selection uses the emphasized (accent) highlight
        // instead of the gray one shown while the search field holds focus.
        .focused($tableFocused)
        .onAppear {
            tableFocused = true
            if let saved = try? JSONDecoder().decode(TableColumnCustomization<DiscoveredHost>.self, from: storedColumns) {
                columns = saved
            }
            columns[visibility: "other"] = model.includeAdvancedHostnames ? .visible : .hidden
        }
        .onChange(of: columns) { _, newValue in
            if let data = try? JSONEncoder().encode(newValue) { storedColumns = data }
        }
        .onChange(of: model.includeAdvancedHostnames) { _, advanced in
            columns[visibility: "other"] = advanced ? .visible : .hidden
        }
    }

    private func host(_ id: DiscoveredHost.ID?) -> DiscoveredHost? {
        guard let id else { return nil }
        return model.hosts.first { $0.id == id }
    }

    @ViewBuilder
    private func contextMenu(for ids: Set<DiscoveredHost.ID>) -> some View {
        if ids.count == 1, let host = host(ids.first) {
            Button("Copy Name") { copy(host.hostname ?? "Unknown") }
            Button("Copy IPv4") { copy(host.ipv4 ?? "") }.disabled(host.ipv4 == nil)
            Button("Copy IPv6") { copy(host.displayIPv6 ?? "") }.disabled(host.displayIPv6 == nil)
            Button("Copy MAC") { copy(host.macAddress ?? "") }.disabled(host.macAddress == nil)
            Divider()
            Button("Open in Browser") { open("http://\(host.ipv4 ?? "")") }.disabled(host.ipv4 == nil)
        } else if !ids.isEmpty {
            Button("Copy \(ids.count) Rows") { copy(rowsText(ids)) }
        }
    }

    /// Tab-separated rows for ⌘C.
    private func copyItems(_ ids: Set<DiscoveredHost.ID>) -> [NSItemProvider] {
        let text = rowsText(ids)
        return text.isEmpty ? [] : [NSItemProvider(object: text as NSString)]
    }

    private func rowsText(_ ids: Set<DiscoveredHost.ID>) -> String {
        let lines = model.visibleHosts.filter { ids.contains($0.id) }.map { host in
            [host.hostname ?? "Unknown", host.ipv4 ?? "", host.displayIPv6 ?? "", host.macAddress ?? "", host.vendor ?? "",
             host.sources.map(\.rawValue).joined(separator: ","), host.latencyMs.map { String(Int($0.rounded())) } ?? ""]
                .joined(separator: "\t")
        }
        return lines.joined(separator: "\n")
    }

    private func copy(_ value: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
    }

    private func open(_ string: String) {
        if let url = URL(string: string) { NSWorkspace.shared.open(url) }
    }
}
