package io.github.majuss.multiscan.app

import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat

class MainActivity : ComponentActivity() {
    private val viewModel: ScanViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setContent {
            MultiScanTheme {
                LocalNetworkPermission(onSettled = viewModel::start) { granted, request ->
                    MultiScanApp(viewModel, permissionDenied = !granted, onRequestPermission = request)
                }
            }
        }
    }
}

/** Material You colors on Android 12+, a blue-grey palette (as in the Flutter app) before. */
@Composable
fun MultiScanTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val context = LocalContext.current
    val colors = when {
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        dark -> darkColorScheme()
        else -> lightColorScheme()
    }
    MaterialTheme(colorScheme = colors, content = content)
}

/**
 * Android 17 makes local network access a runtime permission (`ACCESS_LOCAL_NETWORK`).
 * Earlier releases grant it at install time, so the scan starts right away there.
 */
@Composable
private fun LocalNetworkPermission(onSettled: () -> Unit, content: @Composable (granted: Boolean, request: () -> Unit) -> Unit) {
    val context = LocalContext.current
    val needsRuntimePermission = Build.VERSION.SDK_INT >= 37
    fun isGranted() = !needsRuntimePermission ||
        ContextCompat.checkSelfPermission(context, LOCAL_NETWORK_PERMISSION) == PackageManager.PERMISSION_GRANTED
    var granted by remember { mutableStateOf(isGranted()) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { result ->
        granted = result
        onSettled()
    }
    LaunchedEffect(Unit) {
        if (granted) onSettled() else launcher.launch(LOCAL_NETWORK_PERMISSION)
    }
    content(granted) { launcher.launch(LOCAL_NETWORK_PERMISSION) }
}

private const val LOCAL_NETWORK_PERMISSION = "android.permission.ACCESS_LOCAL_NETWORK"
