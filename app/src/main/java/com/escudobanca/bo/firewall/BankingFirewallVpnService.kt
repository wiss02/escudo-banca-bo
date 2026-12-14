package com.escudobanca.bo.firewall

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.escudobanca.bo.MainActivity
import com.escudobanca.bo.data.ShieldRepository
import com.escudobanca.bo.domain.PacketInspector
import com.escudobanca.bo.domain.RiskLevel
import com.escudobanca.bo.scanner.DeviceSecurityScanner
import java.io.FileInputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Local zero-server sinkhole firewall using Android's official VpnService.
 * Routes untrusted, sideloaded, remote-control, and user-blocked apps into a local
 * non-forwarding TUN interface so all unauthorized outgoing traffic (SSH port 22,
 * ADB 5555, RAT C2 sockets, spyware uploads) is inspected, logged, and dropped —
 * while official Google Play banking apps bypass the sinkhole with full direct speed.
 */
class BankingFirewallVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.escudobanca.bo.firewall.START"
        const val ACTION_STOP = "com.escudobanca.bo.firewall.STOP"
        private const val CHANNEL_ID = "escudo_firewall_channel"
        private const val NOTIF_ID = 1001
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private val running = AtomicBoolean(false)
    private val recentEndpoints = ConcurrentHashMap<String, Long>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ShieldRepository.init(applicationContext)
        if (intent?.action == ACTION_STOP) {
            stopFirewall()
            return START_NOT_STICKY
        }

        startFirewall()
        return START_STICKY
    }

    override fun onRevoke() {
        stopFirewall()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopFirewall()
        super.onDestroy()
    }

    private fun startFirewall() {
        stopTunnelOnly()

        val packagesToTrap = computePackagesToBlock()
        val trappedExternalCount = packagesToTrap.count { it != packageName }

        createNotificationChannel()
        val notif = buildForegroundNotification(trappedExternalCount)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }

        val builder = Builder()
            .setSession("EscudoBanca BO - Cortafuegos")
            .setMtu(1500)
            .addAddress("10.254.254.1", 32)
            .addRoute("0.0.0.0", 0)
            .addAddress("fd00:ec5d:ba4c::1", 128)
            .addRoute("::", 0)
            .setBlocking(true)

        // CRITICAL SAFETY: Always add at least 1 allowed application so Android VpnService
        // NEVER defaults to trapping all apps on the phone (which would block official banks).
        for (pkg in packagesToTrap) {
            runCatching { builder.addAllowedApplication(pkg) }
        }

        val established = runCatching { builder.establish() }.getOrNull()
        if (established == null) {
            ShieldRepository.setFirewallRunning(false, 0)
            stopSelf()
            return
        }

        vpnInterface = established
        running.set(true)
        ShieldRepository.setFirewallRunning(true, trappedExternalCount)

        readerThread = Thread({ inspectAndDropLoop(established) }, "EscudoFirewallReader").apply {
            isDaemon = true
            start()
        }
    }

    private fun computePackagesToBlock(): Set<String> {
        val targets = mutableSetOf<String>()
        // Always include our own 100%-offline package as the safe anchor
        targets.add(packageName)

        targets.addAll(ShieldRepository.manualBlockedPackages.value)

        if (ShieldRepository.strictBankingMode.value) {
            val audited = DeviceSecurityScanner.scanInstalledApps(applicationContext)
            for (app in audited) {
                // Never block verified official Google Play Bolivian banking apps!
                val isVerifiedOfficialBank = app.matchedBolivianBank != null &&
                    !app.isSuspectedBankClone &&
                    app.isFromTrustedStore &&
                    app.riskLevel == RiskLevel.SAFE

                if (isVerifiedOfficialBank) continue

                val shouldIsolate = !app.isFromTrustedStore ||
                    app.isRemoteControlTool ||
                    app.isSuspectedBankClone ||
                    app.riskLevel == RiskLevel.CRITICAL ||
                    app.riskLevel == RiskLevel.HIGH

                if (shouldIsolate) {
                    targets.add(app.packageName)
                }
            }
        }
        return targets
    }

    private fun inspectAndDropLoop(pfd: ParcelFileDescriptor) {
        val buffer = ByteArray(32_767)
        try {
            FileInputStream(pfd.fileDescriptor).use { input ->
                while (running.get()) {
                    val length = input.read(buffer)
                    if (length <= 0) continue

                    val parsed = PacketInspector.parseIpPacket(buffer, length) ?: continue
                    val key = "${parsed.protocol}:${parsed.destinationIp}:${parsed.destinationPort}"
                    val now = parsed.timestamp
                    val lastSeen = recentEndpoints[key] ?: 0L
                    val showInLog = (now - lastSeen) >= 3_000L
                    if (showInLog) {
                        if (recentEndpoints.size > 200) recentEndpoints.clear()
                        recentEndpoints[key] = now
                    }
                    // Record & drop packet (never forwarded -> connection blocked!)
                    ShieldRepository.recordBlockedPacket(parsed, addToVisibleLog = showInLog)
                }
            }
        } catch (_: Exception) {
            // Expected when ParcelFileDescriptor closes on firewall stop
        }
    }

    private fun stopTunnelOnly() {
        running.set(false)
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        readerThread?.interrupt()
        readerThread = null
        recentEndpoints.clear()
    }

    private fun stopFirewall() {
        stopTunnelOnly()
        ShieldRepository.setFirewallRunning(false, 0)
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Cortafuegos EscudoBanca BO",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Mantiene activo el bloqueo de conexiones no reconocidas, SSH y apps riesgosas."
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildForegroundNotification(blockedAppCount: Int): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, BankingFirewallVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Modo Banca Segura ACTIVO")
            .setContentText("Aislando $blockedAppCount app(s) riesgosas y bloqueando túneles SSH/RAT.")
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Desactivar", stopIntent)
            .build()
    }
}
