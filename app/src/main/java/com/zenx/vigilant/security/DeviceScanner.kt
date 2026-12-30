package com.zenx.vigilant.security

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.content.pm.ApplicationInfo
import java.io.File
import java.security.MessageDigest

/**
 * Local heuristic scanner. Permission indicators are not malware verdicts.
 * System packages are identified separately and are never flagged solely for
 * requesting permissions commonly required by Android or preinstalled apps.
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

            val appInfo = info.applicationInfo ?: return@mapNotNull null
            val isSystemApp = appInfo.flags and ApplicationInfo.FLAG_SYSTEM != 0 ||
                appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0

            val requested = info.requestedPermissions?.toSet().orEmpty()
            val indicators = mutableListOf<String>()
            if ("android.permission.REQUEST_INSTALL_PACKAGES" in requested) indicators += "может запрашивать установку APK"
            if ("android.permission.SYSTEM_ALERT_WINDOW" in requested) indicators += "запрашивает показ поверх других приложений"
            if ("android.permission.READ_SMS" in requested || "android.permission.RECEIVE_SMS" in requested) indicators += "запрашивает доступ к SMS"
            if ("android.permission.READ_CALL_LOG" in requested) indicators += "запрашивает доступ к журналу вызовов"
            if ("android.permission.RECORD_AUDIO" in requested) indicators += "запрашивает запись звука"

            val level: String
            val reason: String
            if (isSystemApp) {
                level = "Системное"
                reason = "Предустановленное или обновлённое системное приложение. Разрешения не используются как самостоятельное основание для предупреждения."
            } else {
                level = if (indicators.isNotEmpty()) "Внимание" else "Норма"
                reason = if (indicators.isEmpty()) {
                    "По базовым эвристикам отмеченные разрешения не обнаружены"
                } else {
                    indicators.distinct().joinToString("; ") + ". Это индикаторы для проверки, а не доказательство вредоносности."
                }
            }

            val label = runCatching { resolve.loadLabel(pm).toString() }.getOrDefault(packageName)
            val hash = appInfo.sourceDir?.let(::sha256File).orEmpty()
            AppFinding(label, packageName, level, reason, hash)
        }.distinctBy { it.packageName }.sortedWith(
            compareBy<AppFinding> { when (it.riskLevel) {
                "Высокий" -> 0
                "Внимание" -> 1
                "Норма" -> 2
                else -> 3
            } }.thenBy { it.label.lowercase() }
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
