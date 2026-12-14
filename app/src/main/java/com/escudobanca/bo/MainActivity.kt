package com.escudobanca.bo

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.escudobanca.bo.data.ShieldRepository
import com.escudobanca.bo.firewall.BankingFirewallVpnService
import com.escudobanca.bo.scanner.DeviceSecurityScanner
import com.escudobanca.bo.scanner.FullDeviceAudit
import com.escudobanca.bo.ui.screens.BoliviaGuideScreen
import com.escudobanca.bo.ui.screens.FirewallScreen
import com.escudobanca.bo.ui.screens.InspectorScreen
import com.escudobanca.bo.ui.screens.ShieldDashboardScreen
import com.escudobanca.bo.ui.screens.openAppDetailsSettings
import com.escudobanca.bo.ui.theme.EscudoBancaTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        ShieldRepository.init(applicationContext)
        setContent {
            EscudoBancaTheme {
                EscudoBancaApp()
            }
        }
    }
}

private data class ShieldTab(val label: String, val icon: ImageVector)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun EscudoBancaApp() {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()

    val firewallRunning by ShieldRepository.firewallRunning.collectAsState()
    val strictMode by ShieldRepository.strictBankingMode.collectAsState()
    val manualBlocked by ShieldRepository.manualBlockedPackages.collectAsState()
    val trappedCount by ShieldRepository.activeTrappedAppCount.collectAsState()
    val blockedTotal by ShieldRepository.blockedPacketsTotal.collectAsState()
    val sshBlocked by ShieldRepository.sshBlockedCount.collectAsState()
    val ratBlocked by ShieldRepository.ratBlockedCount.collectAsState()
    val blockedLogs by ShieldRepository.blockedLogs.collectAsState()
    val installAlerts by ShieldRepository.recentInstallAlerts.collectAsState()

    var audit by remember { mutableStateOf<FullDeviceAudit?>(null) }
    var isScanning by remember { mutableStateOf(false) }
    var selectedTab by remember { mutableIntStateOf(0) }

    fun triggerScan() {
        scope.launch {
            isScanning = true
            audit = withContext(Dispatchers.IO) {
                DeviceSecurityScanner.runFullAudit(context)
            }
            isScanning = false
        }
    }

    fun startFirewallService() {
        val intent = Intent(context, BankingFirewallVpnService::class.java).apply {
            action = BankingFirewallVpnService.ACTION_START
        }
        ContextCompat.startForegroundService(context, intent)
    }

    fun stopFirewallService() {
        val intent = Intent(context, BankingFirewallVpnService::class.java).apply {
            action = BankingFirewallVpnService.ACTION_STOP
        }
        context.startService(intent)
    }

    val notifPermLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ -> }

    val vpnLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            startFirewallService()
        }
    }

    fun toggleFirewall() {
        if (firewallRunning) {
            stopFirewallService()
        } else {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnLauncher.launch(prepareIntent)
            } else {
                startFirewallService()
            }
        }
    }

    LaunchedEffect(Unit) {
        triggerScan()
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                triggerScan()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val tabs = remember {
        listOf(
            ShieldTab("Escudo", Icons.Default.Home),
            ShieldTab("Cortafuegos", Icons.Default.Lock),
            ShieldTab("Apps / Archivos", Icons.Default.Search),
            ShieldTab("Guía Bolivia", Icons.Default.Info)
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    val title = when (selectedTab) {
                        0 -> "EscudoBanca BO"
                        1 -> "Cortafuegos SSH y Red"
                        2 -> "Auditor de Apps y WhatsApp"
                        else -> "Protección Bancaria Bolivia"
                    }
                    Text(title)
                }
            )
        },
        bottomBar = {
            NavigationBar {
                tabs.forEachIndexed { idx, tab ->
                    NavigationBarItem(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
                        icon = { Icon(tab.icon, contentDescription = tab.label) },
                        label = { Text(tab.label) }
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.padding(innerPadding)) {
            when (selectedTab) {
                0 -> ShieldDashboardScreen(
                    audit = audit,
                    isScanning = isScanning,
                    firewallRunning = firewallRunning,
                    trappedAppsCount = trappedCount,
                    sshBlockedCount = sshBlocked,
                    installAlerts = installAlerts,
                    onToggleFirewall = ::toggleFirewall,
                    onRescan = ::triggerScan,
                    onOpenAppDetails = { pkg -> openAppDetailsSettings(context, pkg) }
                )

                1 -> FirewallScreen(
                    firewallRunning = firewallRunning,
                    strictBankingMode = strictMode,
                    trappedAppsCount = trappedCount,
                    manualBlockedCount = manualBlocked.size,
                    blockedTotal = blockedTotal,
                    sshBlocked = sshBlocked,
                    ratBlocked = ratBlocked,
                    logs = blockedLogs,
                    auditedApps = audit?.auditedApps.orEmpty(),
                    onToggleFirewall = ::toggleFirewall,
                    onRestartFirewallIfRunning = {
                        if (firewallRunning) startFirewallService()
                    }
                )

                2 -> InspectorScreen(
                    auditedApps = audit?.auditedApps.orEmpty(),
                    manualBlockedPackages = manualBlocked,
                    onOpenAppDetails = { pkg -> openAppDetailsSettings(context, pkg) },
                    onFirewallListChanged = {
                        if (firewallRunning) startFirewallService()
                    }
                )

                else -> BoliviaGuideScreen(
                    verifiedBanks = audit?.verifiedBankApps.orEmpty(),
                    suspectedClones = audit?.auditedApps?.filter { it.isSuspectedBankClone }.orEmpty()
                )
            }
        }
    }
}
