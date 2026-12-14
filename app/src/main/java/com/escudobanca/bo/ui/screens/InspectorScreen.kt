package com.escudobanca.bo.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.escudobanca.bo.data.ShieldRepository
import com.escudobanca.bo.domain.AuditedApp
import com.escudobanca.bo.domain.ScannedFileResult
import com.escudobanca.bo.scanner.DeviceSecurityScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun InspectorScreen(
    auditedApps: List<AuditedApp>,
    manualBlockedPackages: Set<String>,
    onOpenAppDetails: (String) -> Unit,
    onFirewallListChanged: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var section by remember { mutableIntStateOf(0) } // 0 = Apps, 1 = WhatsApp/Files
    var searchQuery by remember { mutableStateOf("") }
    var onlyRisky by remember { mutableStateOf(false) }
    var scannedFiles by remember { mutableStateOf<List<ScannedFileResult>>(emptyList()) }
    var scanningFiles by remember { mutableStateOf(false) }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments()
    ) { uris: List<Uri> ->
        if (uris.isNotEmpty()) {
            scope.launch {
                scanningFiles = true
                val analyzed = withContext(Dispatchers.IO) {
                    uris.mapNotNull { DeviceSecurityScanner.scanDocumentUri(context, it) }
                }
                scannedFiles = (analyzed + scannedFiles).distinctBy { "${it.fileName}-${it.sizeBytes}" }
                scanningFiles = false
            }
        }
    }

    Column(modifier = Modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChip(
                selected = section == 0,
                onClick = { section = 0 },
                label = { Text("Apps Instaladas (${auditedApps.size})") }
            )
            FilterChip(
                selected = section == 1,
                onClick = { section = 1 },
                label = { Text("Stickers / Archivos WhatsApp") }
            )
        }

        if (section == 0) {
            val filtered = remember(auditedApps, searchQuery, onlyRisky) {
                auditedApps.filter { app ->
                    val matchesQuery = searchQuery.isBlank() ||
                        app.appName.contains(searchQuery, ignoreCase = true) ||
                        app.packageName.contains(searchQuery, ignoreCase = true)
                    val matchesRisk = !onlyRisky || !app.isFromTrustedStore || app.riskReasons.isNotEmpty()
                    matchesQuery && matchesRisk
                }
            }

            Column(modifier = Modifier.padding(horizontal = 16.dp)) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    label = { Text("Buscar app o paquete") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Mostrar solo con alertas o fuera de Play Store", style = MaterialTheme.typography.bodySmall)
                    Switch(checked = onlyRisky, onCheckedChange = { onlyRisky = it })
                }
            }

            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                items(filtered, key = { it.packageName }) { app ->
                    val isBlocked = app.packageName in manualBlockedPackages
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(app.appName, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                                    val origin = if (app.isFromTrustedStore) "Tienda oficial" else "APK externo (${app.installerPackage ?: "manual"})"
                                    Text(
                                        text = "$origin · ${app.packageName}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                RiskBadge(app.riskLevel)
                            }

                            app.riskReasons.forEach { r ->
                                Text("• $r", style = MaterialTheme.typography.bodySmall)
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                FilledTonalButton(onClick = { onOpenAppDetails(app.packageName) }) {
                                    Text("Detalles / Desinstalar")
                                }
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text("Bloquear red", style = MaterialTheme.typography.labelMedium)
                                    Spacer(Modifier.width(6.dp))
                                    Switch(
                                        checked = isBlocked,
                                        onCheckedChange = {
                                            ShieldRepository.toggleBlockedPackage(context, app.packageName)
                                            onFirewallListChanged()
                                        }
                                    )
                                }
                            }
                        }
                    }
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = "¿Los stickers con audio de WhatsApp roban cuentas?",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "Un sticker (.webp) o nota de voz (.opus) real NO puede vaciar tu banco. La trampa real ocurre cuando envían un instalador .APK o ejecutable disfrazado de comprobante PDF, foto o pack de stickers (ej. Comprobante_BancoFie.pdf.apk). Usa este verificador binario para analizar el interior real de cualquier archivo sin abrirlo.",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                }

                item {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Button(
                            onClick = { filePicker.launch(arrayOf("*/*")) },
                            enabled = !scanningFiles,
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Default.Search, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text("Elegir archivo(s)")
                        }
                        FilledTonalButton(
                            onClick = {
                                scope.launch {
                                    scanningFiles = true
                                    val dl = withContext(Dispatchers.IO) {
                                        DeviceSecurityScanner.scanDownloadsDirectory()
                                    }
                                    scannedFiles = (dl + scannedFiles).distinctBy { "${it.fileName}-${it.sizeBytes}" }
                                    scanningFiles = false
                                }
                            },
                            enabled = !scanningFiles,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Revisar Descargas")
                        }
                    }
                }

                if (scannedFiles.isEmpty()) {
                    item {
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.padding(16.dp)) {
                                Text(
                                    text = "Toca \"Elegir archivo(s)\" para inspeccionar cualquier comprobante, sticker, audio o archivo recibido por WhatsApp sin riesgo de ejecutarlo.",
                                    style = MaterialTheme.typography.bodyMedium
                                )
                            }
                        }
                    }
                } else {
                    items(scannedFiles, key = { "${it.fileName}-${it.sizeBytes}" }) { item ->
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = item.fileName,
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.Bold,
                                        modifier = Modifier.weight(1f)
                                    )
                                    RiskBadge(item.riskLevel)
                                }
                                Text(
                                    text = "Firma binaria real: ${item.detectedFormat} (${item.sizeBytes / 1024} KB)",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                Spacer(Modifier.height(2.dp))
                                Text(item.verdict, style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }
        }
    }
}
