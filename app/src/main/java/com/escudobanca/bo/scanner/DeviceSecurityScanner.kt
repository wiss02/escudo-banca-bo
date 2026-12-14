package com.escudobanca.bo.scanner

import android.Manifest
import android.app.AppOpsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.database.Cursor
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.OpenableColumns
import android.provider.Settings
import com.escudobanca.bo.data.ShieldRepository
import com.escudobanca.bo.domain.AuditedApp
import com.escudobanca.bo.domain.BolivianBanksCatalog
import com.escudobanca.bo.domain.FileSignatureScanner
import com.escudobanca.bo.domain.RiskLevel
import com.escudobanca.bo.domain.ScannedFileResult
import com.escudobanca.bo.domain.SystemFinding
import java.io.File

data class FullDeviceAudit(
    val securityScore: Int,
    val systemFindings: List<SystemFinding>,
    val auditedApps: List<AuditedApp>,
    val verifiedBankApps: List<AuditedApp>
)

object DeviceSecurityScanner {

    private const val SAMPLE_BYTES = 65_536

    fun runFullAudit(context: Context): FullDeviceAudit {
        val sysFindings = checkSystemEnvironment(context)
        val apps = scanInstalledApps(context)

        val riskyApps = apps.filter { it.riskLevel != RiskLevel.SAFE }
        val verifiedBanks = apps.filter { it.matchedBolivianBank != null && !it.isSuspectedBankClone }

        var penalty: Int = sysFindings.sumOf { it.level.penalty }
        for (app in riskyApps) {
            penalty += when (app.riskLevel) {
                RiskLevel.CRITICAL -> 28
                RiskLevel.HIGH -> 14
                RiskLevel.MEDIUM -> 5
                RiskLevel.SAFE -> 0
            }
        }
        val score = (100 - penalty).coerceIn(5, 100)

        return FullDeviceAudit(
            securityScore = score,
            systemFindings = sysFindings,
            auditedApps = apps,
            verifiedBankApps = verifiedBanks
        )
    }

    fun checkSystemEnvironment(context: Context): List<SystemFinding> {
        val findings = mutableListOf<SystemFinding>()
        val cr = context.contentResolver

        val adbEnabled = runCatching {
            Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1
        }.getOrDefault(false)
        if (adbEnabled) {
            findings.add(
                SystemFinding(
                    id = "adb-enabled",
                    title = "Depuración USB / ADB Activa",
                    description = "Permite ejecutar comandos remotos o inyectar APKs si conectan tu celular o activan ADB inalámbrico. Desactívala antes de entrar a tu banco.",
                    level = RiskLevel.HIGH,
                    actionType = "DEV_OPTIONS"
                )
            )
        }

        val devEnabled = runCatching {
            Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        }.getOrDefault(false)
        if (devEnabled && !adbEnabled) {
            findings.add(
                SystemFinding(
                    id = "dev-options",
                    title = "Opciones de Desarrollador Activas",
                    description = "No es un virus, pero conviene apagarlas si no eres programador para evitar activaciones accidentales de ADB.",
                    level = RiskLevel.MEDIUM,
                    actionType = "DEV_OPTIONS"
                )
            )
        }

        val proxyHost = System.getProperty("http.proxyHost")
        if (!proxyHost.isNullOrBlank()) {
            findings.add(
                SystemFinding(
                    id = "http-proxy",
                    title = "Proxy de Red Detectado ($proxyHost)",
                    description = "Tu tráfico pasa por un servidor proxy intermedio. Podría interceptar conexiones si no lo configuraste tú.",
                    level = RiskLevel.CRITICAL
                )
            )
        }

        if (!ShieldRepository.firewallRunning.value && isThirdPartyVpnActive(context)) {
            findings.add(
                SystemFinding(
                    id = "external-vpn",
                    title = "Túnel VPN de Terceros Activo",
                    description = "Hay otra VPN activa redirigiendo tu internet. Verifica que sea una VPN confiable antes de abrir tu banco.",
                    level = RiskLevel.MEDIUM
                )
            )
        }

        if (isDeviceRooted()) {
            findings.add(
                SystemFinding(
                    id = "root-detected",
                    title = "Acceso Root / Sistema Modificado Detectado",
                    description = "Un equipo con Root permite que malware avanzado lea memoria de otras apps sin pedir permiso.",
                    level = RiskLevel.CRITICAL
                )
            )
        }

        return findings
    }

    fun scanInstalledApps(context: Context): List<AuditedApp> {
        val pm = context.packageManager
        val myPkg = context.packageName
        val enabledA11y = getEnabledPackagesFromSecureSetting(context, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        val enabledNotif = getEnabledPackagesFromSecureSetting(context, "enabled_notification_listeners")

        val packages: List<PackageInfo> = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            }
        }.getOrDefault(emptyList())

        val results = mutableListOf<AuditedApp>()
        for (pkgInfo in packages) {
            val pkg = pkgInfo.packageName ?: continue
            if (pkg == myPkg) continue

            val appInfo = pkgInfo.applicationInfo ?: continue
            val isPureSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0

            val hasA11y = pkg in enabledA11y
            val hasNotif = pkg in enabledNotif
            val isRemote = pkg in BolivianBanksCatalog.remoteAccessPackages

            // Skip built-in unmodified OS packages unless they hold active Accessibility or remote control
            if (isPureSystem && !hasA11y && !isRemote) continue

            val label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkg)
            val installer = getInstallerPackage(pm, pkg)

            // Skip updated official Google core components installed via Play Store without A11y
            if ((appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                installer in BolivianBanksCatalog.trustedAppStores &&
                !hasA11y && !isRemote
            ) {
                continue
            }

            val reqPerms = pkgInfo.requestedPermissions?.toSet().orEmpty()
            val reqFlags = pkgInfo.requestedPermissionsFlags

            val requestsOverlay = Manifest.permission.SYSTEM_ALERT_WINDOW in reqPerms
            val canDrawOverlay = requestsOverlay && checkOverlayAllowed(context, appInfo.uid, pkg)

            val hasSms = isPermissionGranted(pkgInfo, reqPerms, reqFlags, Manifest.permission.READ_SMS) ||
                isPermissionGranted(pkgInfo, reqPerms, reqFlags, Manifest.permission.RECEIVE_SMS)

            val audited = BolivianBanksCatalog.evaluateAppRisk(
                packageName = pkg,
                appName = label,
                installerPackage = installer,
                hasAccessibilityActive = hasA11y,
                hasNotificationListenerActive = hasNotif,
                requestsOverlay = requestsOverlay,
                canDrawOverlaysNow = canDrawOverlay,
                hasSmsPermissions = hasSms
            )
            results.add(audited)
        }

        return results.sortedWith(
            compareByDescending<AuditedApp> { it.riskLevel.penalty }
                .thenByDescending { !it.isFromTrustedStore }
                .thenBy { it.appName.lowercase() }
        )
    }

    fun auditSinglePackage(context: Context, targetPkg: String): AuditedApp? {
        return scanInstalledApps(context).firstOrNull { it.packageName == targetPkg }
    }

    fun scanDownloadsDirectory(): List<ScannedFileResult> {
        val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        if (dir == null || !dir.isDirectory || !dir.canRead()) return emptyList()

        val files = dir.listFiles()?.filter { it.isFile && it.canRead() }
            ?.sortedByDescending { it.lastModified() }
            ?.take(60)
            .orEmpty()

        return files.mapNotNull { file ->
            runCatching {
                val sample = file.inputStream().use { inp ->
                    val buf = ByteArray(SAMPLE_BYTES)
                    val read = inp.read(buf)
                    if (read <= 0) ByteArray(0) else buf.copyOf(read)
                }
                FileSignatureScanner.analyzeBytes(file.name, sample, file.length())
            }.getOrNull()
        }.sortedByDescending { it.riskLevel.penalty }
    }

    fun scanDocumentUri(context: Context, uri: Uri): ScannedFileResult? {
        return runCatching {
            val cr = context.contentResolver
            var displayName = uri.lastPathSegment ?: "archivo_desconocido"
            var size = 0L

            val cursor: Cursor? = cr.query(uri, null, null, null, null)
            cursor?.use { c ->
                if (c.moveToFirst()) {
                    val nameIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = c.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0) displayName = c.getString(nameIdx) ?: displayName
                    if (sizeIdx >= 0) size = c.getLong(sizeIdx)
                }
            }

            val sample = cr.openInputStream(uri)?.use { inp ->
                val buf = ByteArray(SAMPLE_BYTES)
                val read = inp.read(buf)
                if (read <= 0) ByteArray(0) else buf.copyOf(read)
            } ?: ByteArray(0)

            FileSignatureScanner.analyzeBytes(displayName, sample, size)
        }.getOrNull()
    }

    private fun getEnabledPackagesFromSecureSetting(context: Context, key: String): Set<String> {
        val raw = runCatching {
            Settings.Secure.getString(context.contentResolver, key)
        }.getOrNull().orEmpty()
        if (raw.isBlank()) return emptySet()

        return raw.split(":", ";")
            .mapNotNull { entry -> entry.substringBefore('/').takeIf { it.isNotBlank() } }
            .toSet()
    }

    private fun getInstallerPackage(pm: PackageManager, pkg: String): String? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(pkg).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(pkg)
            }
        }.getOrNull()
    }

    private fun checkOverlayAllowed(context: Context, uid: Int, pkg: String): Boolean {
        return runCatching {
            val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, pkg)
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, uid, pkg)
            }
            mode == AppOpsManager.MODE_ALLOWED
        }.getOrDefault(false)
    }

    private fun isPermissionGranted(
        pkgInfo: PackageInfo,
        reqPerms: Set<String>,
        reqFlags: IntArray?,
        perm: String
    ): Boolean {
        if (perm !in reqPerms) return false
        val permsArray = pkgInfo.requestedPermissions ?: return false
        val idx = permsArray.indexOf(perm)
        if (idx < 0 || reqFlags == null || idx >= reqFlags.size) return false
        return (reqFlags[idx] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
    }

    private fun isThirdPartyVpnActive(context: Context): Boolean {
        return runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val active = cm.activeNetwork ?: return false
            val caps = cm.getNetworkCapabilities(active) ?: return false
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        }.getOrDefault(false)
    }

    private fun isDeviceRooted(): Boolean {
        val tags = Build.TAGS
        if (tags != null && tags.contains("test-keys")) return true
        val suPaths = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su"
        )
        return suPaths.any { File(it).exists() }
    }
}
