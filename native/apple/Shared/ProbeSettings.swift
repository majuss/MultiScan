import MultiScanKit
import SwiftUI

/// Opt-in probes and diagnostics, persisted in user defaults.
enum ProbeSettings {
    static let httpKey = "probe.http"
    static let tlsKey = "probe.tls"
    static let sshKey = "probe.ssh"
    static let telnetKey = "probe.telnet"
    static let snmpKey = "probe.snmp"
    static let debugKey = "debug.timing"

    static var current: ExtendedProbeOptions {
        let defaults = UserDefaults.standard
        var options = ExtendedProbeOptions()
        options.httpScan = defaults.bool(forKey: httpKey)
        options.tlsHostnames = defaults.bool(forKey: tlsKey)
        options.sshBanner = defaults.bool(forKey: sshKey)
        options.telnetBanner = defaults.bool(forKey: telnetKey)
        options.snmpNames = defaults.bool(forKey: snmpKey)
        return options
    }

    static var debugTiming: Bool { UserDefaults.standard.bool(forKey: debugKey) }
}

struct SettingsView: View {
    @AppStorage(ProbeSettings.httpKey) private var http = false
    @AppStorage(ProbeSettings.tlsKey) private var tls = false
    @AppStorage(ProbeSettings.sshKey) private var ssh = false
    @AppStorage(ProbeSettings.telnetKey) private var telnet = false
    @AppStorage(ProbeSettings.snmpKey) private var snmp = false
    @AppStorage(ProbeSettings.debugKey) private var debugTiming = false

    var body: some View {
        Form {
            Section {
                Toggle("HTTP titles and headers", isOn: $http)
                Toggle("TLS certificate names (port 443)", isOn: $tls)
                Toggle("SSH banners (port 22)", isOn: $ssh)
                Toggle("Telnet banners (port 23)", isOn: $telnet)
                Toggle("SNMP sysName / sysDescr (community “public”)", isOn: $snmp)
            } header: {
                Text("Additional name probes")
            } footer: {
                Text("These probes contact services on every host and make scans slower. They apply to the next scan.")
                    .foregroundStyle(.secondary)
            }
            Section("Diagnostics") {
                Toggle("Log scan timing to the console", isOn: $debugTiming)
            }
        }
        .formStyle(.grouped)
        #if os(macOS)
        .frame(width: 460)
        .fixedSize(horizontal: false, vertical: true)
        #endif
    }
}
