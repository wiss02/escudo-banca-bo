package com.escudobanca.bo.data

import android.content.Context
import android.content.SharedPreferences
import com.escudobanca.bo.domain.BlockedPacketInfo
import com.escudobanca.bo.domain.PacketThreatCategory
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

object ShieldRepository {
    private const val PREFS_NAME = "escudo_banca_prefs"
    private const val KEY_STRICT_MODE = "strict_banking_mode"
    private const val KEY_BLOCKED_PKGS = "manual_blocked_pkgs"
    private const val MAX_LOGS = 120

    private var prefs: SharedPreferences? = null

    private val _firewallRunning = MutableStateFlow(false)
    val firewallRunning: StateFlow<Boolean> = _firewallRunning.asStateFlow()

    private val _strictBankingMode = MutableStateFlow(true)
    val strictBankingMode: StateFlow<Boolean> = _strictBankingMode.asStateFlow()

    private val _manualBlockedPackages = MutableStateFlow<Set<String>>(emptySet())
    val manualBlockedPackages: StateFlow<Set<String>> = _manualBlockedPackages.asStateFlow()

    private val _activeTrappedAppCount = MutableStateFlow(0)
    val activeTrappedAppCount: StateFlow<Int> = _activeTrappedAppCount.asStateFlow()

    private val _blockedPacketsTotal = MutableStateFlow(0L)
    val blockedPacketsTotal: StateFlow<Long> = _blockedPacketsTotal.asStateFlow()

    private val _sshBlockedCount = MutableStateFlow(0)
    val sshBlockedCount: StateFlow<Int> = _sshBlockedCount.asStateFlow()

    private val _ratBlockedCount = MutableStateFlow(0)
    val ratBlockedCount: StateFlow<Int> = _ratBlockedCount.asStateFlow()

    private val _blockedLogs = MutableStateFlow<List<BlockedPacketInfo>>(emptyList())
    val blockedLogs: StateFlow<List<BlockedPacketInfo>> = _blockedLogs.asStateFlow()

    private val _recentInstallAlerts = MutableStateFlow<List<String>>(emptyList())
    val recentInstallAlerts: StateFlow<List<String>> = _recentInstallAlerts.asStateFlow()

    @Synchronized
    fun init(context: Context) {
        if (prefs != null) return
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs = sp
        _strictBankingMode.value = sp.getBoolean(KEY_STRICT_MODE, true)
        _manualBlockedPackages.value = sp.getStringSet(KEY_BLOCKED_PKGS, emptySet())?.toSet().orEmpty()
    }

    fun setFirewallRunning(running: Boolean, trappedApps: Int = 0) {
        _firewallRunning.value = running
        _activeTrappedAppCount.value = if (running) trappedApps else 0
    }

    @Synchronized
    fun setStrictBankingMode(context: Context, enabled: Boolean) {
        init(context)
        _strictBankingMode.value = enabled
        prefs?.edit()?.putBoolean(KEY_STRICT_MODE, enabled)?.apply()
    }

    @Synchronized
    fun toggleBlockedPackage(context: Context, packageName: String) {
        init(context)
        val updated = _manualBlockedPackages.value.toMutableSet()
        if (!updated.add(packageName)) {
            updated.remove(packageName)
        }
        _manualBlockedPackages.value = updated
        prefs?.edit()?.putStringSet(KEY_BLOCKED_PKGS, updated)?.apply()
    }

    @Synchronized
    fun blockAllRiskyPackages(context: Context, packages: Collection<String>) {
        init(context)
        val updated = (_manualBlockedPackages.value + packages).toSet()
        _manualBlockedPackages.value = updated
        prefs?.edit()?.putStringSet(KEY_BLOCKED_PKGS, updated)?.apply()
    }

    fun recordBlockedPacket(info: BlockedPacketInfo, addToVisibleLog: Boolean) {
        _blockedPacketsTotal.value += 1L
        when (info.category) {
            PacketThreatCategory.SSH_TUNNEL -> _sshBlockedCount.value += 1
            PacketThreatCategory.ADB_DEBUG, PacketThreatCategory.RAT_BACKDOOR -> _ratBlockedCount.value += 1
            PacketThreatCategory.BLOCKED_APP_TRAFFIC -> Unit
        }
        if (addToVisibleLog) {
            _blockedLogs.value = (listOf(info) + _blockedLogs.value).take(MAX_LOGS)
        }
    }

    fun clearFirewallLogs() {
        _blockedLogs.value = emptyList()
        _blockedPacketsTotal.value = 0L
        _sshBlockedCount.value = 0
        _ratBlockedCount.value = 0
    }

    fun addInstallAlert(message: String) {
        _recentInstallAlerts.value = (listOf(message) + _recentInstallAlerts.value).take(20)
    }
}
