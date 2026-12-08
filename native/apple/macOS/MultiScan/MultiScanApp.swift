import SwiftUI

@main
struct MultiScanApp: App {
    @State private var model = ScanModel()

    var body: some Scene {
        Window("MultiScan", id: "main") {
            ContentView()
                .environment(model)
        }
        .defaultSize(width: 1240, height: 720)
        .commands {
            CommandGroup(after: .newItem) {
                Button("Scan LAN") { model.startScan() }
                    .keyboardShortcut("r")
                    .disabled(model.isScanning || model.selectedInterface == nil)
                Button("Quick Scan") { model.startScan(fastStart: true) }
                    .keyboardShortcut("r", modifiers: [.command, .shift])
                    .disabled(model.isScanning || model.selectedInterface == nil)
                Button("Stop Scan") { model.cancelScan() }
                    .keyboardShortcut(".")
                    .disabled(!model.isScanning)
            }
            CommandGroup(after: .toolbar) {
                Toggle("Show Offline Hosts", isOn: Binding(get: { model.showOffline }, set: { model.showOffline = $0 }))
                    .keyboardShortcut("o", modifiers: [.command, .option])
                Toggle("Include Advanced Hostnames", isOn: Binding(
                    get: { model.includeAdvancedHostnames },
                    set: { model.includeAdvancedHostnames = $0 }
                ))
            }
        }

        Settings {
            SettingsView()
        }
    }
}
