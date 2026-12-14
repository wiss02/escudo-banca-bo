package com.escudobanca.bo.domain

import java.text.Normalizer
import java.util.Locale

data class BolivianEntityBrand(
    val displayName: String,
    val nameKeywords: List<String>
)

/**
 * Catalog of major Bolivian banks & mobile wallets plus remote-control RAT/support packages
 * abused in Bolivian social-engineering & overlay attacks.
 */
object BolivianBanksCatalog {

    val trustedAppStores = setOf(
        "com.android.vending", // Google Play Store
        "com.sec.android.app.samsungapps", // Samsung Galaxy Store
        "com.huawei.appmarket", // Huawei AppGallery
        "com.xiaomi.mipicks" // Xiaomi GetApps
    )

    val remoteAccessPackages = mapOf(
        "com.anydesk.anydeskandroid" to "AnyDesk Control Remoto",
        "com.teamviewer.quicksupport.market" to "TeamViewer QuickSupport",
        "com.teamviewer.teamviewer.market.mobile" to "TeamViewer Remote Control",
        "com.carriez.flutter_hbb" to "RustDesk Control Remoto",
        "com.hoptodesk.app" to "HopToDesk",
        "com.sand.airdroid" to "AirDroid Control Remoto",
        "com.nanosystems.supremo" to "SupRemo Remote Desktop"
    )

    val bolivianFinancialBrands = listOf(
        BolivianEntityBrand("Banco FIE", listOf("banco fie", "fie movil", "bancofie")),
        BolivianEntityBrand("Banco Unión (UNImóvil)", listOf("banco union", "unimovil", "unimovil plus")),
        BolivianEntityBrand("Banco Mercantil Santa Cruz", listOf("mercantil santa cruz", "bmsc")),
        BolivianEntityBrand("Banco Nacional de Bolivia (BNB)", listOf("bnb movil", "banco nacional de bolivia")),
        BolivianEntityBrand("BancoSol (AppSol)", listOf("bancosol", "appsol", "banco sol")),
        BolivianEntityBrand("Banco de Crédito BCP / Yape Bolivia", listOf("banca movil bcp", "yape")),
        BolivianEntityBrand("Banco Bisa", listOf("banco bisa", "bisa movil", "e-bisa")),
        BolivianEntityBrand("Banco Ganadero (GanaMóvil)", listOf("banco ganadero", "ganamovil")),
        BolivianEntityBrand("Banco Económico", listOf("banco economico", "baneco")),
        BolivianEntityBrand("Banco Fortaleza", listOf("banco fortaleza", "fortaleza movil")),
        BolivianEntityBrand("Tigo Money Bolivia", listOf("tigo money"))
    )

    fun matchBolivianBrand(appLabel: String, packageName: String): String? {
        val normLabel = normalize(appLabel)
        val normPkg = packageName.lowercase(Locale.ROOT)
        for (brand in bolivianFinancialBrands) {
            if (brand.nameKeywords.any { kw -> normLabel.contains(kw) || normPkg.contains(kw.replace(" ", "")) }) {
                return brand.displayName
            }
        }
        return null
    }

    fun evaluateAppRisk(
        packageName: String,
        appName: String,
        installerPackage: String?,
        hasAccessibilityActive: Boolean,
        hasNotificationListenerActive: Boolean,
        requestsOverlay: Boolean,
        canDrawOverlaysNow: Boolean,
        hasSmsPermissions: Boolean
    ): AuditedApp {
        val isFromTrustedStore = installerPackage != null && installerPackage in trustedAppStores
        val remoteToolName = remoteAccessPackages[packageName]
        val isRemoteTool = remoteToolName != null
        val matchedBank = matchBolivianBrand(appName, packageName)

        // A legitimate banking app is NEVER sideloaded as a raw APK and NEVER asks for Accessibility Service!
        val isSuspectedBankClone = matchedBank != null && (!isFromTrustedStore || hasAccessibilityActive)

        val reasons = mutableListOf<String>()
        var level = RiskLevel.SAFE

        fun escalate(newLevel: RiskLevel) {
            if (newLevel.penalty > level.penalty) level = newLevel
        }

        if (isSuspectedBankClone) {
            escalate(RiskLevel.CRITICAL)
            reasons.add("¡ALERTA DE CLON! Usa el nombre de $matchedBank pero NO se instaló desde Google Play o pide Accesibilidad.")
        }

        if (hasAccessibilityActive) {
            escalate(RiskLevel.CRITICAL)
            reasons.add("Servicio de Accesibilidad ACTIVO: puede leer tu pantalla, capturar claves y tocar botones solo.")
        }

        if (isRemoteTool) {
            escalate(if (isFromTrustedStore) RiskLevel.HIGH else RiskLevel.CRITICAL)
            reasons.add("App de Control Remoto ($remoteToolName): permite que otra persona vea y controle tu celular.")
        }

        if (!isFromTrustedStore && (canDrawOverlaysNow || hasSmsPermissions || hasNotificationListenerActive)) {
            escalate(RiskLevel.CRITICAL)
            reasons.add("APK instalado fuera de Play Store con permisos para interceptar pantalla o códigos SMS/Token.")
        } else {
            if (canDrawOverlaysNow) {
                escalate(RiskLevel.HIGH)
                reasons.add("Puede dibujar sobre otras apps (riesgo de pantalla falsa encima de tu banco).")
            } else if (requestsOverlay && !isFromTrustedStore) {
                escalate(RiskLevel.MEDIUM)
                reasons.add("Solicita permiso de superposición de pantalla.")
            }

            if (hasSmsPermissions && matchedBank == null) {
                escalate(if (isFromTrustedStore) RiskLevel.MEDIUM else RiskLevel.HIGH)
                reasons.add("Tiene acceso a leer/recibir SMS (puede ver códigos OTP de verificación bancaria).")
            }

            if (hasNotificationListenerActive) {
                escalate(RiskLevel.HIGH)
                reasons.add("Lee todas tus notificaciones entrantes en tiempo real.")
            }
        }

        if (!isFromTrustedStore && reasons.isEmpty()) {
            escalate(RiskLevel.MEDIUM)
            val src = installerPackage ?: "APK manual / desconocido"
            reasons.add("Instalada fuera de tiendas oficiales (origen: $src).")
        }

        if (matchedBank != null && !isSuspectedBankClone && reasons.isEmpty()) {
            reasons.add("App financiera verificada desde tienda oficial ($matchedBank).")
        }

        return AuditedApp(
            packageName = packageName,
            appName = appName,
            installerPackage = installerPackage,
            isFromTrustedStore = isFromTrustedStore,
            hasAccessibilityActive = hasAccessibilityActive,
            hasNotificationListenerActive = hasNotificationListenerActive,
            requestsOverlay = requestsOverlay,
            canDrawOverlaysNow = canDrawOverlaysNow,
            hasSmsPermissions = hasSmsPermissions,
            isRemoteControlTool = isRemoteTool,
            matchedBolivianBank = matchedBank,
            isSuspectedBankClone = isSuspectedBankClone,
            riskLevel = level,
            riskReasons = reasons
        )
    }

    private fun normalize(text: String): String {
        val nfd = Normalizer.normalize(text, Normalizer.Form.NFD)
        return nfd.replace(Regex("\\p{InCombiningDiacriticalMarks}+"), "").lowercase(Locale.ROOT).trim()
    }
}
