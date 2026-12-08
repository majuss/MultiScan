package io.github.majuss.multiscan.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.OpenInBrowser
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.github.majuss.multiscan.core.DiscoveredHost
import io.github.majuss.multiscan.core.ExtendedProbeOptions
import io.github.majuss.multiscan.core.HostMerge
import kotlinx.coroutines.launch

private val OnlineGreen = Color(0xFF34C759)
private val OfflineRed = Color(0xFFFF3B30)

@Composable
fun MultiScanApp(viewModel: ScanViewModel, permissionDenied: Boolean, onRequestPermission: () -> Unit) {
    var selected by rememberSaveable { mutableStateOf<String?>(null) }
    val snackbar = remember { SnackbarHostState() }
    val host = selected?.let { address -> viewModel.hosts.firstOrNull { it.address == address } }
    if (host != null) {
        BackHandler { selected = null }
        HostDetailScreen(host, snackbar, onBack = { selected = null })
    } else {
        HostListScreen(viewModel, snackbar, permissionDenied, onRequestPermission, onOpen = { selected = it.address })
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HostListScreen(
    viewModel: ScanViewModel,
    snackbar: SnackbarHostState,
    permissionDenied: Boolean,
    onRequestPermission: () -> Unit,
    onOpen: (DiscoveredHost) -> Unit,
) {
    val scrollBehavior = TopAppBarDefaults.pinnedScrollBehavior()
    var searching by rememberSaveable { mutableStateOf(false) }
    var showSettings by remember { mutableStateOf(false) }
    // The pull indicator is only for scans the user pulled for; others show the status bar.
    var pulled by remember { mutableStateOf(false) }
    LaunchedEffect(viewModel.isScanning) { if (!viewModel.isScanning) pulled = false }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    Scaffold(
        modifier = Modifier.nestedScroll(scrollBehavior.nestedScrollConnection),
        topBar = {
            TopAppBar(
                title = {
                    if (searching) {
                        TextField(
                            value = viewModel.searchText,
                            onValueChange = { viewModel.searchText = it },
                            placeholder = { Text("Search hosts") },
                            singleLine = true,
                            colors = TextFieldDefaults.colors(
                                focusedContainerColor = Color.Transparent,
                                unfocusedContainerColor = Color.Transparent,
                            ),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        Column {
                            Text("MultiScan")
                            viewModel.selectedInterface?.let {
                                Text("${it.displayName ?: it.name} · ${it.subnet.network}/${it.prefixLength}",
                                    style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                },
                actions = {
                    if (searching) {
                        IconButton(onClick = { searching = false; viewModel.searchText = "" }) { Icon(Icons.Default.Close, "Close search") }
                    } else {
                        IconButton(onClick = { searching = true }) { Icon(Icons.Default.Search, "Search") }
                    }
                    if (viewModel.isScanning) {
                        IconButton(onClick = viewModel::cancelScan) { Icon(Icons.Default.Stop, "Stop scan") }
                    } else {
                        IconButton(onClick = { viewModel.startScan() }, enabled = viewModel.selectedInterface != null) { Icon(Icons.Default.Refresh, "Scan") }
                    }
                    OptionsMenu(viewModel, onProbeSettings = { showSettings = true })
                },
                scrollBehavior = scrollBehavior,
            )
        },
        bottomBar = { StatusBar(viewModel) },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        PullToRefreshBox(
            isRefreshing = pulled && viewModel.isScanning,
            onRefresh = { pulled = true; viewModel.startScan() },
            modifier = Modifier.fillMaxSize().padding(padding),
        ) {
            val hosts = viewModel.visibleHosts
            when {
                permissionDenied -> EmptyState("Local network access is off", "MultiScan needs it to find devices on your Wi-Fi.") {
                    FilledTonalButton(onClick = onRequestPermission) { Text("Allow access") }
                }
                hosts.isEmpty() -> EmptyState(
                    title = when {
                        viewModel.hosts.isEmpty() && viewModel.isScanning -> "Scanning…"
                        viewModel.hosts.isEmpty() -> "No hosts found"
                        viewModel.searchText.isNotBlank() -> "No results for “${viewModel.searchText}”"
                        else -> "No online hosts"
                    },
                    message = if (viewModel.hosts.isNotEmpty() && viewModel.searchText.isBlank()) "Turn on “Show offline” to see all known devices."
                    else "Pull down to scan again or check the Wi-Fi connection.",
                )
                else -> LazyColumn(Modifier.fillMaxSize()) {
                    items(hosts, key = { it.address }) { host ->
                        HostRow(
                            host = host,
                            showOtherNames = viewModel.includeAdvancedHostnames,
                            onClick = { onOpen(host) },
                            onLongClick = {
                                host.ipv4?.let { ip ->
                                    copy(context, ip)
                                    scope.launch { snackbar.showSnackbar("Copied $ip") }
                                }
                            },
                        )
                        HorizontalDivider(Modifier.padding(start = 40.dp))
                    }
                }
            }
        }
    }
    if (showSettings) ProbeSettingsDialog(viewModel.probeOptions, onDismiss = { showSettings = false }, onChange = viewModel::updateProbeOptions)
}

@Composable
private fun OptionsMenu(viewModel: ScanViewModel, onProbeSettings: () -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    IconButton(onClick = { expanded = true }) { Icon(Icons.Default.MoreVert, "Options") }
    DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
        Text("Sort by", style = MaterialTheme.typography.labelMedium, modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
        SortField.entries.forEach { field ->
            DropdownMenuItem(
                text = { Text(field.label) },
                leadingIcon = { RadioButton(selected = viewModel.sortField == field, onClick = null) },
                onClick = { viewModel.sortField = field },
            )
        }
        CheckItem("Descending", viewModel.sortDescending) { viewModel.sortDescending = !viewModel.sortDescending }
        HorizontalDivider()
        CheckItem("Show offline", viewModel.showOffline, viewModel::toggleShowOffline)
        CheckItem("Constant ping", viewModel.constantPing, viewModel::toggleConstantPing)
        CheckItem("Advanced hostnames", viewModel.includeAdvancedHostnames, viewModel::toggleAdvancedHostnames)
        if (viewModel.interfaces.size > 1) {
            HorizontalDivider()
            viewModel.interfaces.forEach { iface ->
                DropdownMenuItem(
                    text = { Text("${iface.displayName ?: iface.name} (${iface.name}) — ${iface.address}") },
                    leadingIcon = { RadioButton(selected = viewModel.selectedInterface?.name == iface.name, onClick = null) },
                    onClick = { viewModel.selectInterface(iface); expanded = false },
                )
            }
        }
        HorizontalDivider()
        DropdownMenuItem(text = { Text("Probe settings…") }, onClick = { expanded = false; onProbeSettings() })
    }
}

@Composable
private fun CheckItem(label: String, checked: Boolean, onToggle: () -> Unit) {
    DropdownMenuItem(text = { Text(label) }, leadingIcon = { Checkbox(checked = checked, onCheckedChange = null) }, onClick = onToggle)
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun HostRow(host: DiscoveredHost, showOtherNames: Boolean, onClick: () -> Unit, onLongClick: () -> Unit) {
    val subtitle = buildList {
        add(host.ipv4 ?: host.displayIpv6 ?: host.address)
        host.vendor?.let(::add)
        if (showOtherNames) host.otherNamesDeduped().takeIf { it.isNotEmpty() }?.let { add(it.joinToString(", ")) }
    }.joinToString(" · ")
    ListItem(
        modifier = Modifier.combinedClickable(onClick = onClick, onLongClick = onLongClick),
        leadingContent = { OnlineDot(HostMerge.isOnline(host)) },
        headlineContent = {
            Text(host.hostname ?: "Unknown", maxLines = 1, overflow = TextOverflow.Ellipsis,
                color = if (host.hostname == null) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface)
        },
        supportingContent = { Text(subtitle, maxLines = 1, overflow = TextOverflow.Ellipsis) },
        trailingContent = { host.latencyMs?.let { Text("${it.toInt()} ms", style = MaterialTheme.typography.bodyMedium) } },
    )
}

@Composable
private fun OnlineDot(online: Boolean) {
    Box(Modifier.size(10.dp).background(if (online) OnlineGreen else OfflineRed, CircleShape))
}

@Composable
private fun StatusBar(viewModel: ScanViewModel) {
    Surface(tonalElevation = 3.dp) {
        Column(Modifier.navigationBarsPadding()) {
            if (viewModel.isScanning || viewModel.isEnriching) LinearProgressIndicator(Modifier.fillMaxWidth())
            Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(viewModel.status, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                if (viewModel.hosts.isNotEmpty()) {
                    Text("${viewModel.onlineCount} online · ${viewModel.hosts.size}", style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}

@Composable
private fun EmptyState(title: String, message: String, action: (@Composable () -> Unit)? = null) {
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        MultiScanLogo(Modifier.size(72.dp), MaterialTheme.colorScheme.secondary)
        Spacer(Modifier.size(16.dp))
        Text(title, style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.size(4.dp))
        Text(message, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        action?.let { Spacer(Modifier.size(16.dp)); it() }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HostDetailScreen(host: DiscoveredHost, snackbar: SnackbarHostState, onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    fun copyValue(value: String) {
        copy(context, value)
        scope.launch { snackbar.showSnackbar("Copied $value") }
    }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(host.hostname ?: host.address, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Column(
            Modifier.fillMaxSize().padding(padding).verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Card(Modifier.fillMaxWidth()) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    OnlineDot(HostMerge.isOnline(host))
                    Spacer(Modifier.width(12.dp))
                    Column {
                        Text(host.hostname ?: "Unknown", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                        Text(if (HostMerge.isOnline(host)) "Online" else "Offline", color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            DetailCard("Addresses") {
                DetailRow("IPv4", host.ipv4, ::copyValue)
                DetailRow("IPv6", host.displayIpv6, ::copyValue)
                DetailRow("MAC", host.macAddress ?: "Hidden by Android", ::copyValue, monospace = host.macAddress != null, copyable = host.macAddress != null)
                host.vendor?.let { DetailRow("Vendor", it, ::copyValue) }
            }
            val names = host.otherNamesDeduped()
            if (names.isNotEmpty()) DetailCard("Other names") { names.forEach { DetailRow(null, it, ::copyValue) } }
            DetailCard("Discovery") {
                DetailRow("Latency", host.latencyMs?.let { "${it.toInt()} ms" }, ::copyValue, copyable = false)
                DetailRow("Sources", host.sources.joinToString(", ") { it.label }.ifEmpty { null }, ::copyValue, copyable = false)
            }
            host.ipv4?.let { ip ->
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { open(context, "http://$ip") }) {
                        Icon(Icons.Default.OpenInBrowser, null)
                        Spacer(Modifier.width(8.dp))
                        Text("http://$ip")
                    }
                    OutlinedButton(onClick = { open(context, "https://$ip") }) { Text("HTTPS") }
                }
            }
        }
    }
}

@Composable
private fun DetailCard(title: String, content: @Composable () -> Unit) {
    Column {
        Text(title, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(start = 4.dp, bottom = 4.dp))
        Card(Modifier.fillMaxWidth()) { Column(Modifier.padding(vertical = 4.dp)) { content() } }
    }
}

@Composable
private fun DetailRow(label: String?, value: String?, onCopy: (String) -> Unit, monospace: Boolean = false, copyable: Boolean = true) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        if (label != null) {
            Text(label, modifier = Modifier.width(88.dp), style = MaterialTheme.typography.bodyMedium)
        }
        SelectionContainer(Modifier.weight(1f)) {
            Text(value ?: "—", style = MaterialTheme.typography.bodyMedium,
                fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default,
                color = if (value == null) MaterialTheme.colorScheme.outline else MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (copyable && value != null) {
            IconButton(onClick = { onCopy(value) }) { Icon(Icons.Default.ContentCopy, "Copy", Modifier.size(18.dp)) }
        }
    }
}

@Composable
private fun ProbeSettingsDialog(options: ExtendedProbeOptions, onDismiss: () -> Unit, onChange: (ExtendedProbeOptions) -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = { TextButton(onClick = onDismiss) { Text("Done") } },
        title = { Text("Additional name probes") },
        text = {
            Column {
                Text("These probes contact services on every host and make scans slower. They apply to the next scan.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.size(8.dp))
                SwitchRow("HTTP titles and headers", options.httpScan) { onChange(options.copy(httpScan = it)) }
                SwitchRow("TLS certificate names", options.tlsHostnames) { onChange(options.copy(tlsHostnames = it)) }
                SwitchRow("SSH banners", options.sshBanner) { onChange(options.copy(sshBanner = it)) }
                SwitchRow("Telnet banners", options.telnetBanner) { onChange(options.copy(telnetBanner = it)) }
                SwitchRow("SNMP sysName (public)", options.snmpNames) { onChange(options.copy(snmpNames = it)) }
            }
        },
    )
}

@Composable
private fun SwitchRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

/** Ethernet-plug logo (port of `_EthernetLogoPainter`). */
@Composable
fun MultiScanLogo(modifier: Modifier, color: Color) {
    Canvas(modifier) {
        val w = size.width
        val h = size.height
        drawRoundRect(color.copy(alpha = 0.92f), Offset(w * 0.16f, h * 0.12f), Size(w * 0.68f, h * 0.50f), CornerRadius(w * 0.08f))
        drawRoundRect(Color.White.copy(alpha = 0.92f), Offset(w * 0.22f, h * 0.19f), Size(w * 0.56f, h * 0.10f), CornerRadius(w * 0.02f))
        var x = w * 0.24f
        repeat(6) {
            drawRoundRect(Color.White.copy(alpha = 0.35f), Offset(x, h * 0.31f), Size(w * 0.05f, h * 0.14f), CornerRadius(w * 0.01f))
            x += w * 0.09f
        }
        val stroke = (w * 0.08f).coerceIn(1f, 6f)
        drawLine(color, Offset(w * 0.5f, h * 0.62f), Offset(w * 0.5f, h * 0.92f), stroke, StrokeCap.Round)
        drawLine(color, Offset(w * 0.5f, h * 0.92f), Offset(w * 0.32f, h * 0.92f), stroke, StrokeCap.Round)
    }
}

private fun copy(context: Context, value: String) {
    context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("MultiScan", value))
}

private fun open(context: Context, url: String) {
    runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
}
