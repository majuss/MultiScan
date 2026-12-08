import MultiScanKit
import SwiftUI

struct ContentView: View {
    @Environment(ScanModel.self) private var model

    var body: some View {
        @Bindable var model = model
        VStack(spacing: 0) {
            if model.hosts.isEmpty {
                emptyState
            } else {
                HostTableView()
            }
        }
        .frame(minWidth: 820, minHeight: 420)
        .safeAreaInset(edge: .bottom, spacing: 0) { StatusBar() }
        .searchable(text: $model.searchText, placement: .toolbar, prompt: "Search hosts")
        .navigationTitle("MultiScan")
        .navigationSubtitle(subtitle)
        .toolbar { toolbar }
        .onChange(of: model.selectedInterfaceID) { old, new in
            if old != nil, old != new { model.interfaceChanged() }
        }
        .onChange(of: model.includeAdvancedHostnames) {
            if !model.isScanning { model.startScan() }
        }
        .task { model.start() }
    }

    private var subtitle: String {
        guard let iface = model.selectedInterface else { return "" }
        return "\(iface.name) · \(iface.subnet.network.description)/\(iface.prefixLength)"
    }

    private var emptyState: some View {
        ContentUnavailableView {
            Label {
                Text(model.isScanning ? "Scanning…" : "No Hosts Found")
            } icon: {
                MultiScanLogo().frame(width: 64, height: 64).foregroundStyle(.secondary)
            }
        } description: {
            if !model.isScanning { Text("Try again or check your network connection.") }
        } actions: {
            if !model.isScanning { Button("Scan LAN") { model.startScan() } }
        }
    }

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        @Bindable var model = model
        ToolbarItem(placement: .navigation) {
            Picker("Interface", selection: $model.selectedInterfaceID) {
                if model.interfaces.isEmpty { Text("No interfaces").tag(String?.none) }
                ForEach(model.interfaces) { iface in
                    Text(interfaceLabel(iface)).tag(Optional(iface.id))
                }
            }
            .pickerStyle(.menu)
            .frame(minWidth: 200)
            .disabled(model.interfaces.isEmpty)
            .help("Network interface to scan")
        }
        ToolbarItemGroup(placement: .primaryAction) {
            Toggle(isOn: $model.constantPing) {
                Label("Constant Ping", systemImage: "waveform.path.ecg")
            }
            .help("Re-ping all hosts every 5 seconds")
            Toggle(isOn: $model.showOffline) {
                Label("Show Offline", systemImage: model.showOffline ? "eye" : "eye.slash")
            }
            .help("Show hosts that did not answer")
            Menu {
                Toggle("Include Advanced Hostnames", isOn: $model.includeAdvancedHostnames)
                Divider()
                SettingsLink { Text("Probe Settings…") }
            } label: {
                Label("Options", systemImage: "slider.horizontal.3")
            }
            .help("Options")
            if model.isScanning {
                Button { model.cancelScan() } label: { Label("Stop", systemImage: "stop.fill") }
                    .help("Stop scanning")
            } else {
                Button { model.startScan() } label: { Label("Scan LAN", systemImage: "arrow.clockwise") }
                    .help("Full scan (⌘R)")
                    .disabled(model.selectedInterface == nil)
            }
        }
    }

    private func interfaceLabel(_ iface: NetworkInterface) -> String {
        let name = iface.displayName.map { "\($0) (\(iface.name))" } ?? iface.name
        return "\(name) — \(iface.address)"
    }
}

private struct StatusBar: View {
    @Environment(ScanModel.self) private var model

    var body: some View {
        HStack(spacing: 8) {
            if model.isScanning || model.isEnriching {
                ProgressView().controlSize(.small)
            }
            Text(model.status)
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer()
            if !model.isScanning, model.isEnriching {
                Text("Enriching names…").foregroundStyle(.secondary)
            }
            if !model.hosts.isEmpty {
                Text("\(model.onlineCount) online · \(model.hosts.count) total")
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }
        }
        .font(.callout)
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
    }
}
