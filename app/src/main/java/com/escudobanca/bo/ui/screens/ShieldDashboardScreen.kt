package com.escudobanca.bo.ui.screens

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.escudobanca.bo.domain.AuditedApp
import com.escudobanca.bo.domain.RiskLevel
import com.escudobanca.bo.scanner.FullDeviceAudit

@Composable
fun ShieldDashboardScreen(
    audit: FullDeviceAudit?,
    isScanning: Boolean,
    firewallRunning: Boolean,
    trappedAppsCount: Int,
    sshBlockedCount: Int,
    installAlerts: List<String>,
    onToggleFirewall: () -> Unit,
    onRescan: () -> Unit,
    onOpenAppDetails: (String) -> Unit
) {
    val context = LocalContext.current
    val criticalApps = audit?.auditedApps?.filter { it.riskLevel == RiskLevel.CRITICAL }.orEmpty()
    val highApps = audit?.auditedApps?.filter { it.riskLevel == RiskLevel.HIGH }.orEmpty()
    val score = audit?.securityScore ?: 100

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Security Score + Safe Banking Firewall Hero Card
        Card(
            colors = CardDefaults.cardColors(
                containerColor = when {
                    criticalApps.isNotEmpty() -> MaterialTheme.colorScheme.errorContainer
                    firewallRunning -> MaterialTheme.colorScheme.primaryContainer
                    else -> MaterialTheme.colorScheme.secondaryContainer
                }
            ),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(18.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (firewallRunning) "MODO BANCA SEGURA: ACTIVO" else "Cortafuegos Desactivado",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "Nivel de Protección: $score / 100",
                            style = MaterialTheme.typography.headlineSmall,
                            fontWeight = FontWeight.ExtraBold
                        )
                    }
                    Icon(
                        imageVector = if (criticalApps.isEmpty()) Icons.Default.CheckCircle else Icons.Default.Warning,
                        contentDescription = null
                    )
                }

                Spacer(Modifier.height(8.dp))
                Text(
                    text = if (firewallRunning) {
                        "Bloqueando internet, SSH y conexiones en segundo plano a $trappedAppsCount app(s) no confiables. Tus bancos oficiales de Google Play funcionan con conexión directa."
                    } else {
                        "Actívalo antes de abrir tu app bancaria (Banco FIE, UNImóvil, BNB, BancoSol, Mercantil, BCP/Yape) para cortar túneles SSH, RATs y apps externas."
                    },
                    style = MaterialTheme.typography.bodyMedium
                )

                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Button(
                        onClick = onToggleFirewall,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(Icons.Default.Lock, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(if (firewallRunning) "Apagar Escudo" else "Activar Modo Banca Segura")
                    }
                    FilledTonalButton(onClick = onRescan, enabled = !isScanning) {
                        Icon(Icons.Default.Refresh, contentDescription = "Reescanear")
                    }
                }
            }
        }

        // Quick KPI Counters
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            KpiTile(
                title = "Riesgo Crítico",
                value = criticalApps.size.toString(),
                isAlert = criticalApps.isNotEmpty(),
                modifier = Modifier.weight(1f)
            )
            KpiTile(
                title = "SSH Bloqueados",
                value = sshBlockedCount.toString(),
                isAlert = sshBlockedCount > 0,
                modifier = Modifier.weight(1f)
            )
            KpiTile(
                title = "Bancos Oficiales",
                value = (audit?.verifiedBankApps?.size ?: 0).toString(),
                isAlert = false,
                modifier = Modifier.weight(1f)
            )
        }

        // Real-time New Install Alerts
        if (installAlerts.isNotEmpty()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "Nuevas instalaciones sospechosas detectadas",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    installAlerts.forEach { alert ->
                        Text("• $alert", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        // System Findings (ADB, Proxy, Root, External VPN)
        val sysFindings = audit?.systemFindings.orEmpty()
        if (sysFindings.isNotEmpty()) {
            Text(
                text = "Alertas del Sistema y Red (${sysFindings.size})",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
            sysFindings.forEach { finding ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            RiskBadge(finding.level)
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = finding.title,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        Text(finding.description, style = MaterialTheme.typography.bodySmall)
                        if (finding.actionType == "DEV_OPTIONS") {
                            OutlinedButton(
                                onClick = { openSystemSetting(context, Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS) }
                            ) {
                                Icon(Icons.Default.Settings, contentDescription = null)
                                Spacer(Modifier.width(6.dp))
                                Text("Abrir Opciones de Desarrollador")
                            }
                        }
                    }
                }
            }
        }

        // Critical & High Risk Apps (Trojans, Clones, Accessibility, Remote Desktop)
        val topThreats = (criticalApps + highApps).take(8)
        if (topThreats.isNotEmpty()) {
            Text(
                text = "Aplicaciones que requieren tu atención (${criticalApps.size + highApps.size})",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold
            )
            topThreats.forEach { app ->
                ThreatAppCard(
                    app = app,
                    onOpenDetails = { onOpenAppDetails(app.packageName) },
                    onOpenAccessibility = {
                        openSystemSetting(context, Settings.ACTION_ACCESSIBILITY_SETTINGS)
                    }
                )
            }
        } else if (audit != null) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "Sin troyanos de Accesibilidad ni clones bancarios detectados",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Ninguna aplicación externa sospechosa tiene control de tu pantalla ni suplanta bancos bolivianos.",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        }
    }
}

@Composable
private fun KpiTile(
    title: String,
    value: String,
    isAlert: Boolean,
    modifier: Modifier = Modifier
) {
    Card(modifier = modifier) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = value,
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
                color = if (isAlert) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
            )
            Text(
                text = title,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun ThreatAppCard(
    app: AuditedApp,
    onOpenDetails: () -> Unit,
    onOpenAccessibility: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(app.appName, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text(
                        text = app.packageName,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                RiskBadge(app.riskLevel)
            }
            app.riskReasons.forEach { reason ->
                Text("• $reason", style = MaterialTheme.typography.bodySmall)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(onClick = onOpenDetails) {
                    Text("Ver / Desinstalar")
                }
                if (app.hasAccessibilityActive) {
                    OutlinedButton(onClick = onOpenAccessibility) {
                        Text("Quitar Accesibilidad")
                    }
                }
            }
        }
    }
}

@Composable
fun RiskBadge(level: RiskLevel) {
    val bg = when (level) {
        RiskLevel.CRITICAL -> MaterialTheme.colorScheme.errorContainer
        RiskLevel.HIGH -> MaterialTheme.colorScheme.secondaryContainer
        RiskLevel.MEDIUM -> MaterialTheme.colorScheme.surfaceVariant
        RiskLevel.SAFE -> MaterialTheme.colorScheme.primaryContainer
    }
    Surface(color = bg, shape = MaterialTheme.shapes.small) {
        Text(
            text = level.label,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}

fun openSystemSetting(context: Context, action: String) {
    runCatching {
        context.startActivity(Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}

fun openAppDetailsSettings(context: Context, packageName: String) {
    runCatching {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }
}
