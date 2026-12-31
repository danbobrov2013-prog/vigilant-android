package com.zenx.vigilant.security

import android.content.Context
import android.content.pm.PackageInfo
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import java.io.File
import java.security.MessageDigest

data class ApkExportedComponent(
    val type: String,
    val name: String,
    val permission: String?,
    val isProtected: Boolean
)

data class ApkReport(
    val fileName: String,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val sha256: String,
    val permissions: List<String>,
    val indicators: List<String>,
    val minSdk: Int,
    val targetSdk: Int,
    val debuggable: Boolean,
    val allowBackup: Boolean,
    val certificateSha256: String,
    val signatureVerified: Boolean,
    val signatureSchemes: List<String>,
    val signatureSignerSha256: List<String>,
    val signatureIssues: List<String>,
    val exportedComponents: List<ApkExportedComponent>,
    val unprotectedExportedCount: Int
)

object ApkInspector {
    private const val MAX_APK_SIZE = 512L * 1024L * 1024L

    fun inspect(context: Context, uri: Uri): ApkReport {
        val resolver = context.contentResolver
        val fileName = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) cursor.getString(0) else null
            } ?: "selected.apk"

        val tempFile = File.createTempFile("vigilant_apk_", ".apk", context.cacheDir)
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            var totalBytes = 0L
            resolver.openInputStream(uri)?.use { input ->
                tempFile.outputStream().buffered().use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        totalBytes += count
                        require(totalBytes <= MAX_APK_SIZE) { "APK превышает допустимый размер 512 МБ" }
                        digest.update(buffer, 0, count)
                        output.write(buffer, 0, count)
                    }
                }
            } ?: error("Не удалось открыть выбранный файл")

            require(totalBytes > 0) { "Выбранный файл пуст" }
            val packageInfo = readPackageInfo(context, tempFile)
                ?: error("Android не смог прочитать манифест APK. Возможно, файл повреждён или не является APK.")

            val permissions = packageInfo.requestedPermissions?.toList().orEmpty().sorted()
            val indicators = buildList {
                if ("android.permission.REQUEST_INSTALL_PACKAGES" in permissions) add("Запрашивает установку других APK")
                if ("android.permission.SYSTEM_ALERT_WINDOW" in permissions) add("Запрашивает отображение поверх других приложений")
                if ("android.permission.READ_SMS" in permissions || "android.permission.RECEIVE_SMS" in permissions) add("Запрашивает доступ к SMS")
                if ("android.permission.READ_CALL_LOG" in permissions) add("Запрашивает доступ к журналу вызовов")
                if ("android.permission.RECORD_AUDIO" in permissions) add("Запрашивает запись звука")
                if ("android.permission.READ_CONTACTS" in permissions) add("Запрашивает доступ к контактам")
                if ("android.permission.ACCESS_FINE_LOCATION" in permissions) add("Запрашивает точную геолокацию")
                if ("android.permission.ACCESS_BACKGROUND_LOCATION" in permissions) add("Запрашивает фоновый доступ к геолокации")
                if ("android.permission.QUERY_ALL_PACKAGES" in permissions) add("Запрашивает видимость установленных приложений")
            }

            @Suppress("DEPRECATION")
            val versionCode = if (Build.VERSION.SDK_INT >= 28) packageInfo.longVersionCode else packageInfo.versionCode.toLong()
            val appInfo = packageInfo.applicationInfo
            val certHash = certificateSha256(packageInfo)
            val signatureReport = ApkSignatureVerifier.verify(tempFile)
            val exportedComponents = extractExportedComponents(packageInfo)

            ApkReport(
                fileName = fileName,
                packageName = packageInfo.packageName,
                versionName = packageInfo.versionName ?: "не указана",
                versionCode = versionCode,
                sha256 = digest.digest().joinToString("") { "%02x".format(it) },
                permissions = permissions,
                indicators = indicators,
                minSdk = appInfo?.minSdkVersion ?: 0,
                targetSdk = appInfo?.targetSdkVersion ?: 0,
                debuggable = appInfo != null && (appInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0,
                allowBackup = appInfo != null && (appInfo.flags and android.content.pm.ApplicationInfo.FLAG_ALLOW_BACKUP) != 0,
                certificateSha256 = certHash,
                signatureVerified = signatureReport.verified,
                signatureSchemes = signatureReport.schemes,
                signatureSignerSha256 = signatureReport.signerSha256,
                signatureIssues = signatureReport.issues,
                exportedComponents = exportedComponents,
                unprotectedExportedCount = exportedComponents.count { !it.isProtected }
            )
        } finally {
            tempFile.delete()
        }
    }


    private fun extractExportedComponents(info: PackageInfo): List<ApkExportedComponent> =
        buildList {
            info.activities.orEmpty().filter { it.exported }.forEach { component ->
                val permission = component.permission?.takeIf { it.isNotBlank() }
                add(
                    ApkExportedComponent(
                        type = "Activity",
                        name = component.name,
                        permission = permission,
                        isProtected = permission != null
                    )
                )
            }

            info.services.orEmpty().filter { it.exported }.forEach { component ->
                val permission = component.permission?.takeIf { it.isNotBlank() }
                add(
                    ApkExportedComponent(
                        type = "Service",
                        name = component.name,
                        permission = permission,
                        isProtected = permission != null
                    )
                )
            }

            info.receivers.orEmpty().filter { it.exported }.forEach { component ->
                val permission = component.permission?.takeIf { it.isNotBlank() }
                add(
                    ApkExportedComponent(
                        type = "Receiver",
                        name = component.name,
                        permission = permission,
                        isProtected = permission != null
                    )
                )
            }

            info.providers.orEmpty().filter { it.exported }.forEach { component ->
                val readPermission = component.readPermission?.takeIf { it.isNotBlank() }
                val writePermission = component.writePermission?.takeIf { it.isNotBlank() }
                val permission = listOfNotNull(
                    readPermission?.let { "чтение: $it" },
                    writePermission?.let { "запись: $it" }
                ).joinToString("; ").ifBlank { null }
                add(
                    ApkExportedComponent(
                        type = "Provider",
                        name = component.name,
                        permission = permission,
                        isProtected = readPermission != null && writePermission != null
                    )
                )
            }
        }

    @Suppress("DEPRECATION")
    private fun readPackageInfo(context: Context, file: File): PackageInfo? {
        val componentFlags =
            android.content.pm.PackageManager.GET_ACTIVITIES or
                android.content.pm.PackageManager.GET_SERVICES or
                android.content.pm.PackageManager.GET_RECEIVERS or
                android.content.pm.PackageManager.GET_PROVIDERS
        val signingFlags = if (Build.VERSION.SDK_INT >= 28) {
            android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            android.content.pm.PackageManager.GET_SIGNATURES
        }
        val flags = componentFlags or
            android.content.pm.PackageManager.GET_PERMISSIONS or
            signingFlags
        return if (Build.VERSION.SDK_INT >= 33) {
            context.packageManager.getPackageArchiveInfo(
                file.absolutePath,
                android.content.pm.PackageManager.PackageInfoFlags.of(flags.toLong())
            )
        } else {
            context.packageManager.getPackageArchiveInfo(file.absolutePath, flags)
        }
    }

    @Suppress("DEPRECATION")
    private fun certificateSha256(info: PackageInfo): String {
        val signatures = if (Build.VERSION.SDK_INT >= 28) {
            info.signingInfo?.apkContentsSigners
        } else {
            info.signatures
        }
        val signature = signatures?.firstOrNull() ?: return ""
        return MessageDigest.getInstance("SHA-256")
            .digest(signature.toByteArray())
            .joinToString("") { "%02x".format(it) }
    }
}
