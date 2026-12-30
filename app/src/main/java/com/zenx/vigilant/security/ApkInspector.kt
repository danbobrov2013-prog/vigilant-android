package com.zenx.vigilant.security

import android.content.Context
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import java.io.File
import java.security.MessageDigest

data class ApkReport(
    val fileName: String,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val sha256: String,
    val permissions: List<String>,
    val indicators: List<String>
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
            val packageInfo = if (Build.VERSION.SDK_INT >= 33) {
                context.packageManager.getPackageArchiveInfo(
                    tempFile.absolutePath,
                    android.content.pm.PackageManager.PackageInfoFlags.of(
                        android.content.pm.PackageManager.GET_PERMISSIONS.toLong()
                    )
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getPackageArchiveInfo(
                    tempFile.absolutePath,
                    android.content.pm.PackageManager.GET_PERMISSIONS
                )
            } ?: error("Android не смог прочитать манифест APK. Возможно, файл повреждён или не является APK.")

            val permissions = packageInfo.requestedPermissions?.toList().orEmpty().sorted()
            val indicators = buildList {
                if ("android.permission.REQUEST_INSTALL_PACKAGES" in permissions) add("Запрашивает установку других APK")
                if ("android.permission.SYSTEM_ALERT_WINDOW" in permissions) add("Запрашивает отображение поверх других приложений")
                if ("android.permission.READ_SMS" in permissions || "android.permission.RECEIVE_SMS" in permissions) add("Запрашивает доступ к SMS")
                if ("android.permission.READ_CALL_LOG" in permissions) add("Запрашивает доступ к журналу вызовов")
                if ("android.permission.RECORD_AUDIO" in permissions) add("Запрашивает запись звука")
                if ("android.permission.READ_CONTACTS" in permissions) add("Запрашивает доступ к контактам")
                if ("android.permission.ACCESS_FINE_LOCATION" in permissions) add("Запрашивает точную геолокацию")
            }

            @Suppress("DEPRECATION")
            val versionCode = if (Build.VERSION.SDK_INT >= 28) packageInfo.longVersionCode else packageInfo.versionCode.toLong()

            ApkReport(
                fileName = fileName,
                packageName = packageInfo.packageName,
                versionName = packageInfo.versionName ?: "не указана",
                versionCode = versionCode,
                sha256 = digest.digest().joinToString("") { "%02x".format(it) },
                permissions = permissions,
                indicators = indicators
            )
        } finally {
            tempFile.delete()
        }
    }
}
