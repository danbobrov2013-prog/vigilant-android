package com.zenx.vigilant.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.security.MessageDigest

/**
 * Local heuristic scanner for packages visible to this app.
 * QUERY_ALL_PACKAGES is declared because broad package inventory is core
 * functionality of this sideloadable security utility. Permission indicators
 * are not malware verdicts.
 */
class DeviceScanner(private val context: Context) {
    @Suppress("DEPRECATION")
    fun scan(): List<AppFinding> {
        val pm = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
        val packages = if (Build.VERSION.SDK_INT >= 33) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getInstalledPackages(flags)
        }

        return packages.mapNotNull { info ->
            val packageName = info.packageName
            if (packageName == context.packageName) return@mapNotNull null

            val appInfo = info.applicationInfo ?: return@mapNotNull null
            val isSystemApp = appInfo.flags and ApplicationInfo.FLAG_SYSTEM != 0 ||
                appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0

            val requested = info.requestedPermissions?.toSet().orEmpty()
            val servicePermissions = info.services.orEmpty()
                .mapNotNull { it.permission?.takeIf(String::isNotBlank) }
                .toSet()
            val assessment = PermissionRiskAnalyzer.assess(requested, servicePermissions)

            val level: String
            val reason: String
            val score: Int
            if (isSystemApp) {
                level = "Системное"
                score = 0
                reason = "Системное приложение"
            } else {
                level = assessment.level
                score = assessment.score
                reason = if (assessment.indicators.isEmpty()) {
                    "По локальным правилам явных сигналов нет"
                } else {
                    assessment.indicators.take(3).joinToString(" · ") +
                        if (assessment.indicators.size > 3) " · +${assessment.indicators.size - 3}" else ""
                }
            }

            val label = runCatching { appInfo.loadLabel(pm).toString() }.getOrDefault(packageName)
            val hash = appInfo.sourceDir?.let(::sha256File).orEmpty()
            AppFinding(
                label = label,
                packageName = packageName,
                riskLevel = level,
                reason = reason,
                sha256 = hash,
                riskScore = score
            )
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
