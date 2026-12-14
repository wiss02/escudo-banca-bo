package com.escudobanca.bo.domain

enum class RiskLevel(val label: String, val penalty: Int) {
    CRITICAL("CRÍTICO", 35),
    HIGH("ALTO", 20),
    MEDIUM("MEDIO", 10),
    SAFE("SEGURO", 0)
}

enum class PacketThreatCategory(val label: String) {
    SSH_TUNNEL("Intento SSH / Túnel Remoto (Puerto 22)"),
    ADB_DEBUG("Puerto Depuración ADB Remoto (5555)"),
    RAT_BACKDOOR("Puerto Sospechoso RAT / Control Remoto"),
    BLOCKED_APP_TRAFFIC("Conexión No Autorizada Bloqueada")
}

data class BlockedPacketInfo(
    val timestamp: Long,
    val protocol: String,
    val destinationIp: String,
    val destinationPort: Int,
    val category: PacketThreatCategory
)

data class SystemFinding(
    val id: String,
    val title: String,
    val description: String,
    val level: RiskLevel,
    val actionType: String = "" // "ACCESSIBILITY", "DEV_OPTIONS", "NOTIF_ACCESS"
)

data class AuditedApp(
    val packageName: String,
    val appName: String,
    val installerPackage: String?,
    val isFromTrustedStore: Boolean,
    val hasAccessibilityActive: Boolean,
    val hasNotificationListenerActive: Boolean,
    val requestsOverlay: Boolean,
    val canDrawOverlaysNow: Boolean,
    val hasSmsPermissions: Boolean,
    val isRemoteControlTool: Boolean,
    val matchedBolivianBank: String?,
    val isSuspectedBankClone: Boolean,
    val riskLevel: RiskLevel,
    val riskReasons: List<String>
)

data class ScannedFileResult(
    val fileName: String,
    val sizeBytes: Long,
    val detectedFormat: String,
    val riskLevel: RiskLevel,
    val verdict: String
)
