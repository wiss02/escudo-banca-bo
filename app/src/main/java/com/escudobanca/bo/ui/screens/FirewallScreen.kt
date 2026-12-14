package com.escudobanca.bo.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.escudobanca.bo.data.ShieldRepository
import com.escudobanca.bo.domain.AuditedApp
import com.escudobanca.bo.domain.BlockedPacketInfo
import com.escudobanca.bo.domain.PacketThreatCategory
import com.escudobanca.bo.domain.RiskLevel
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun FirewallScreen(
    firewallRunning: Boolean,
    strictBankingMode: Boolean,
    trappedAppsCount: Int,
    manualBlockedCount: Int,
    blockedTotal: Long,
    sshBlocked: Int,
    ratBlocked: Int,
    logs: List<BlockedPacketInfo>,
    auditedApps: List<AuditedApp>,
    onToggleFirewall: () -> Unit,
    onRestartFirewallIfRunning: () -> Unit
) {
    val context = LocalContext.current
    val timeFmt = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = if (firewallRunning) {
                        MaterialTheme.colorScheme.primaryContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceVariant
                    }
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (firewallRunning) "Cortafuegos ACTIVO" else "Cortafuegos INACTIVO",
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = if (firewallRunning) {
                                    "$trappedAppsCount app(s) aisladas sin acceso a red ni túneles SSH"
                                } else {
                                    "100% local en tu teléfono (no envía tus datos a ningún servidor externo)"
                                },
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Button(onClick = onToggleFirewall) {
                            Icon(Icons.Default.Lock, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text(if (firewallRunning) "Detener" else "Iniciar")
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                            Text(
                                text = "Aislar automáticamente apps fuera de Play Store y remotas",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "Corta internet a APKs externos, AnyDesk/TeamViewer y apps con riesgo alto mientras tus bancos oficiales operan libres.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                        Switch(
                            checked = strictBankingMode,
                            onCheckedChange = { enabled ->
                                ShieldRepository.setStrictBankingMode(context, enabled)
                                onRestartFirewallIfRunning()
                            }
                        )
                    }

                    val riskyPkgs = auditedApps
                        .filter { it.riskLevel == RiskLevel.CRITICAL || it.riskLevel == RiskLevel.HIGH || !it.isFromTrustedStore }
                        .map { it.packageName }

                    if (riskyPkgs.isNotEmpty()) {
                        FilledTonalButton(
                            onClick = {
                                ShieldRepository.blockAllRiskyPackages(context, riskyPkgs)
                                onRestartFirewallIfRunning()
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Agregar ${riskyPkgs.size} app(s) sospechosas a la lista negra ($manualBlockedCount actuales)")
                        }
                    }
                }
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                CounterCard("Paquetes cortados", blockedTotal.toString(), Modifier.weight(1f))
                CounterCard("Intentos SSH (22)", sshBlocked.toString(), Modifier.weight(1f))
                CounterCard("Puertos RAT/ADB", ratBlocked.toString(), Modifier.weight(1f))
            }
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Conexiones bloqueadas en tiempo real (${logs.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                if (logs.isNotEmpty()) {
                    TextButton(onClick = { ShieldRepository.clearFirewallLogs() }) {
                        Icon(Icons.Default.Delete, contentDescription = null)
                        Text("Limpiar")
                    }
                }
            }
        }

        if (logs.isEmpty()) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text(
                            text = if (firewallRunning) {
                                "Escuchando intentos de salida... Cualquier conexión SSH (puerto 22), RAT o tráfico de apps bloqueadas aparecerá aquí al instante."
                            } else {
                                "Enciende el Cortafuegos para interceptar y bloquear conexiones no reconocidas."
                            },
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
            }
        } else {
            items(logs, key = { "${it.timestamp}-${it.destinationIp}-${it.destinationPort}" }) { entry ->
                val isHighThreat = entry.category != PacketThreatCategory.BLOCKED_APP_TRAFFIC
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Surface(
                                color = if (isHighThreat) {
                                    MaterialTheme.colorScheme.errorContainer
                                } else {
                                    MaterialTheme.colorScheme.secondaryContainer
                                },
                                shape = MaterialTheme.shapes.small
                            ) {
                                Text(
                                    text = entry.category.label,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                                )
                            }
                            Text(
                                text = timeFmt.format(Date(entry.timestamp)),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Text(
                            text = "${entry.protocol} -> ${entry.destinationIp}:${entry.destinationPort} (BLOQUEADO)",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun CounterCard(title: String, value: String, modifier: Modifier = Modifier) {
    Card(modifier = modifier) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = value,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary
            )
            Text(
                text = title,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
