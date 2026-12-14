package com.escudobanca.bo.receiver

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import com.escudobanca.bo.MainActivity
import com.escudobanca.bo.data.ShieldRepository
import com.escudobanca.bo.domain.RiskLevel
import com.escudobanca.bo.scanner.DeviceSecurityScanner

/**
 * Monitors newly installed packages in real time and warns the user immediately
 * if a sideloaded APK, remote-access tool, SMS spy, or cloned banking app is installed.
 */
class PackageInstallReceiver : BroadcastReceiver() {

    companion object {
        private const val ALERT_CHANNEL_ID = "escudo_install_alerts"
    }

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_PACKAGE_ADDED) return
        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return

        val pkg = intent.data?.schemeSpecificPart ?: return
        if (pkg == context.packageName) return

        ShieldRepository.init(context)
        val audited = DeviceSecurityScanner.auditSinglePackage(context, pkg) ?: return

        if (audited.riskLevel == RiskLevel.CRITICAL || audited.riskLevel == RiskLevel.HIGH || !audited.isFromTrustedStore) {
            val summary = "${audited.appName} (${audited.riskLevel.label}): " +
                (audited.riskReasons.firstOrNull() ?: "Instalación fuera de Play Store")
            ShieldRepository.addInstallAlert(summary)
            postSecurityNotification(context, audited.appName, summary)
        }
    }

    private fun postSecurityNotification(context: Context, appName: String, message: String) {
        runCatching {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                ALERT_CHANNEL_ID,
                "Alertas de Apps Sospechosas",
                NotificationManager.IMPORTANCE_HIGH
            )
            nm.createNotificationChannel(channel)

            val openIntent = PendingIntent.getActivity(
                context,
                appName.hashCode(),
                Intent(context, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )

            val notif = NotificationCompat.Builder(context, ALERT_CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("EscudoBanca: Revisar nueva app ($appName)")
                .setContentText(message)
                .setStyle(NotificationCompat.BigTextStyle().bigText(message))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setContentIntent(openIntent)
                .setAutoCancel(true)
                .build()

            nm.notify(appName.hashCode(), notif)
        }
    }
}
