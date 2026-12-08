import MultiScanKit
import SwiftUI

struct ContentView: View {
    @Environment(ScanModel.self) private var model
    @State private var selection: DiscoveredHost.ID?
    @State private var showingSettings = false

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            List(model.visibleHosts, selection: $selection) { host in
                HostRow(host: host, showOtherNames: model.includeAdvancedHostnames)
                    .tag(host.id)
                    .contextMenu { HostActions(host: host) }
                    .swipeActions(edge: .trailing) {
                        if let ip = host.ipv4 {
                            Button("Copy IP", systemImage: "doc.on.doc") { UIPasteboard.general.string = ip }
                                .tint(.blue)
                        }
                    }
            }
            .listStyle(.plain)
            .overlay { if model.hosts.isEmpty || model.visibleHosts.isEmpty { emptyState } }
            .navigationTitle("MultiScan")
            .searchable(text: $model.searchText, prompt: "Search hosts")
            .refreshable { await model.refresh() }
            .toolbar { toolbar }
            .safeAreaInset(edge: .bottom, spacing: 0) { StatusBar() }
        } detail: {
            if let selection, model.hosts.contains(where: { $0.id == selection }) {
                HostDetailView(address: selection)
            } else {
                ContentUnavailableView("Select a Host", systemImage: "network", description: Text("Pick a device to see its details."))
            }
        }
        .task { model.start() }
        .sheet(isPresented: $showingSettings) {
            NavigationStack {
                SettingsView()
                    .navigationTitle("Probe Settings")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .confirmationAction) { Button("Done") { showingSettings = false } }
                    }
            }
        }
    }

    @ViewBuilder
    private var emptyState: some View {
        if model.hosts.isEmpty {
            ContentUnavailableView {
                Label {
                    Text(model.isScanning ? "Scanning…" : "No Hosts Found")
                } icon: {
                    MultiScanLogo().frame(width: 64, height: 64).foregroundStyle(.secondary)
                }
            } description: {
                if !model.isScanning { Text("Pull down to scan again or check the Wi-Fi connection.") }
            }
        } else if !model.searchText.isEmpty {
            ContentUnavailableView.search(text: model.searchText)
        } else if !model.isScanning {
            ContentUnavailableView("No Online Hosts", systemImage: "eye.slash", description: Text("Turn on “Show Offline” to see all known devices."))
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        @Bindable var model = model
        ToolbarItem(placement: .topBarTrailing) {
            Menu {
                Picker("Sort By", selection: $model.sortField) {
                    ForEach(ScanModel.SortField.allCases) { Text($0.rawValue).tag($0) }
                }
                Toggle("Descending", isOn: $model.sortDescending)
                Divider()
                Toggle("Show Offline", systemImage: "eye", isOn: $model.showOffline)
                Toggle("Constant Ping", systemImage: "waveform.path.ecg", isOn: $model.constantPing)
                Toggle("Advanced Hostnames", systemImage: "text.badge.plus", isOn: $model.includeAdvancedHostnames)
                if model.interfaces.count > 1 {
                    Picker("Interface", selection: $model.selectedInterfaceID) {
                        ForEach(model.interfaces) { iface in
                            Text("\(iface.displayName ?? iface.name) — \(iface.address.description)").tag(Optional(iface.id))
                        }
                    }
                }
                Divider()
                Button("Probe Settings…", systemImage: "slider.horizontal.3") { showingSettings = true }
            } label: {
                Label("Options", systemImage: "ellipsis.circle")
            }
        }
        ToolbarItem(placement: .topBarTrailing) {
            if model.isScanning {
                Button("Stop", systemImage: "stop.fill") { model.cancelScan() }
            } else {
                Button("Scan", systemImage: "arrow.clockwise") { model.startScan() }
                    .disabled(model.selectedInterface == nil)
            }
        }
    }
}

private struct StatusBar: View {
    @Environment(ScanModel.self) private var model

    var body: some View {
        HStack(spacing: 8) {
            if model.isScanning || model.isEnriching { ProgressView().controlSize(.small) }
            Text(model.status).lineLimit(1).truncationMode(.middle)
            Spacer(minLength: 8)
            if !model.hosts.isEmpty {
                Text("\(model.onlineCount) online · \(model.hosts.count)").monospacedDigit()
            }
        }
        .font(.footnote)
        .foregroundStyle(.secondary)
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(.bar)
    }
}
