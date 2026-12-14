package com.escudobanca.bo.ui.screens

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
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.escudobanca.bo.domain.AuditedApp

@Composable
fun BoliviaGuideScreen(
    verifiedBanks: List<AuditedApp>,
    suspectedClones: List<AuditedApp>
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // Alert if any suspected bank clone exists
        if (suspectedClones.isNotEmpty()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Warning, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "¡POSIBLE APP BANCARIA CLONADA DETECTADA!",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                    }
                    suspectedClones.forEach { clone ->
                        Text(
                            text = "• ${clone.appName} (${clone.packageName}) NO proviene de Google Play oficial. No ingreses tu contraseña y desinstálala de inmediato.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }
        }

        // Verified Official Bolivian Financial Apps Card
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Default.CheckCircle,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "Tus Apps Financieras Verificadas (${verifiedBanks.size})",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )
                }
                if (verifiedBanks.isEmpty()) {
                    Text(
                        text = "No se detectaron apps bancarias bolivianas instaladas en este momento (compatible con Banco FIE, Banco Unión/UNImóvil, BNB, Mercantil Santa Cruz, BancoSol, BCP/Yape, Bisa, Ganadero, Económico, Fortaleza y Tigo Money).",
                        style = MaterialTheme.typography.bodySmall
                    )
                } else {
                    verifiedBanks.forEach { bank ->
                        Text(
                            text = "✓ ${bank.appName} — Tienda oficial verificada",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }
            }
        }

        // Warning Sign Explained (The exact Banco FIE pattern!)
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "Señal de Alerta Roja: \"No me dejó entrar con huella\"",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "Muchos robos recientes en Bolivia (transferencias ACH desde \"IB\" / Banca por Internet) ocurren porque una pantalla superpuesta (Overlay) o enlace falso desactiva la huella para obligarte a ESCRIBIR tu usuario y contraseña. Si tu app del banco de repente rechaza tu huella y pide usuario, clave y Token al mismo tiempo:",
                    style = MaterialTheme.typography.bodySmall
                )
                Text("1. NO escribas tu clave todavía.", style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.Bold)
                Text("2. Activa el Modo Banca Segura de EscudoBanca BO y revisa que ninguna app tenga Accesibilidad activa.", style = MaterialTheme.typography.bodySmall)
                Text("3. Abre tu banco únicamente buscándolo en Google Play Store oficial.", style = MaterialTheme.typography.bodySmall)
            }
        }

        // Emergency Protocol in Bolivia (ASFI & FELCC)
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Protocolo de Emergencia en Bolivia (Si sospechas robo)",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "1. Corta la conexión del celular sospechoso: Activa Modo Avión o apaga Wi-Fi/Datos para cortar cualquier sesión remota activa.",
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    text = "2. Bloquea Banca por Internet (IB) y tarjetas de inmediato: Llama a la línea gratuita de tu banco desde OTRO teléfono y pide el bloqueo total de Banca por Internet, Banca Móvil y rastreo del destinatario ACH.",
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    text = "3. NO formatees el celular antes de denunciar: Formatear borra los registros del troyano o APK que prueban que fuiste víctima de delito informático.",
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    text = "4. Reclamo formal Punto de Reclamo (PR) y ASFI: Exige número de reclamo escrito en el Punto de Reclamo del banco. Con esa constancia puedes elevar reclamo en segunda instancia ante ASFI (Defensoría del Consumidor Financiero).",
                    style = MaterialTheme.typography.bodySmall
                )
                Text(
                    text = "5. Denuncia inmediata en FELCC (División Cibercrimen) y Fiscalía: Presenta el número de referencia ACH, hora exacta y banco destino para que ordenen congelamiento preventivo de la cuenta receptora.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }

        Spacer(Modifier.height(12.dp))
    }
}
