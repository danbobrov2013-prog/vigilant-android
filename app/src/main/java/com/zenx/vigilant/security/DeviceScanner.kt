package com.zenx.vigilant.security

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.security.MessageDigest

/**
 * Local, heuristic scanner. Findings are indicators for manual review, not malware verdicts.
 * Launcher visibility is used deliberately; this build does not request QUERY_ALL_PACKAGES.
 */
class DeviceScanner(private val context: Context) {
    @Suppress("DEPRECATION")
    fun scan(): List<AppFinding> {
        val pm = context.packageManager
        val launchIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val packages = if (Build.VERSION.SDK_INT >= 33) {
            pm.queryIntentActivities(launchIntent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            pm.queryIntentActivities(launchIntent, 0)
        }

        return packages.mapNotNull { resolve ->
            val packageName = resolve.activityInfo?.packageName ?: return@mapNotNull null
            if (packageName == context.packageName) return@mapNotNull null
            val info = try {
                if (Build.VERSION.SDK_INT >= 33) {
                    pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
                } else {
                    pm.getPackageInfo(packageName, PackageManager.GET_PERMISSIONS)
                }
            } catch (_: PackageManager.NameNotFoundException) {
                return@mapNotNull null
            }

            val requested = info.requestedPermissions?.toSet().orEmpty()
            val indicators = mutableListOf<String>()
            if ("android.permission.REQUEST_INSTALL_PACKAGES" in requested) indicators += "может запрашивать установку APK"
            if ("android.permission.SYSTEM_ALERT_WINDOW" in requested) indicators += "запрашивает показ поверх других приложений"
            if ("android.permission.READ_SMS" in requested || "android.permission.RECEIVE_SMS" in requested) indicators += "запрашивает доступ к SMS"
            if ("android.permission.READ_CALL_LOG" in requested) indicators += "запрашивает доступ к журналу вызовов"
            if ("android.permission.RECORD_AUDIO" in requested) indicators += "запрашивает запись звука"

            val highSignal = requested.contains("android.permission.REQUEST_INSTALL_PACKAGES") &&
                (requested.contains("android.permission.SYSTEM_ALERT_WINDOW") || requested.contains("android.permission.READ_SMS"))
            val level = when {
                highSignal -> "Внимание"
                indicators.isNotEmpty() -> "Внимание"
                else -> "Норма"
            }
            val reason = when {
                indicators.isEmpty() -> "По базовым эвристикам подозрительных разрешений не отмечено"
                else -> indicators.distinct().joinToString("; ")
            }
            val label = runCatching { resolve.loadLabel(pm).toString() }.getOrDefault(packageName)
            val apkPath = info.applicationInfo?.sourceDir
            val hash = apkPath?.let(::sha256File).orEmpty()

            AppFinding(label, packageName, level, reason, hash)
        }.distinctBy { it.packageName }.sortedWith(
            compareByDescending<AppFinding> { it.riskLevel == "Высокий" }
                .thenByDescending { it.riskLevel == "Внимание" }
                .thenBy { it.label.lowercase() }
        )
    }

    private fun sha256File(path: String): String = runCatching {
        val digest = MessageDigest.getInstance("SHA-256")
        File(path).inputStream().buffered().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    }.getOrDefault("")
}
