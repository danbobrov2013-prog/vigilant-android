package com.zenx.vigilant.security

data class PermissionAssessment(
    val score: Int,
    val level: String,
    val indicators: List<String>
)

/**
 * Transparent local heuristic weights, not a probability of infection.
 * System applications are handled separately by DeviceScanner.
 */
object PermissionRiskAnalyzer {
    private const val SMS = "android.permission.READ_SMS"
    private const val RECEIVE_SMS = "android.permission.RECEIVE_SMS"
    private const val INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
    private const val OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
    private const val CALL_LOG = "android.permission.READ_CALL_LOG"
    private const val MICROPHONE = "android.permission.RECORD_AUDIO"
    private const val CONTACTS = "android.permission.READ_CONTACTS"
    private const val FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION"
    private const val BACKGROUND_LOCATION = "android.permission.ACCESS_BACKGROUND_LOCATION"
    private const val QUERY_PACKAGES = "android.permission.QUERY_ALL_PACKAGES"

    fun assess(permissions: Set<String>): PermissionAssessment {
        var score = 0
        val indicators = mutableListOf<String>()

        fun add(points: Int, message: String) {
            score += points
            indicators += message
        }

        val hasSms = SMS in permissions || RECEIVE_SMS in permissions
        val canInstallPackages = INSTALL_PACKAGES in permissions
        val canOverlay = OVERLAY in permissions
        val hasCallLog = CALL_LOG in permissions

        if (hasSms) add(18, "Запрашивает чтение или получение SMS")
        if (canInstallPackages) add(14, "Может запрашивать установку других APK")
        if (canOverlay) add(12, "Запрашивает отображение поверх других приложений")
        if (hasCallLog) add(12, "Запрашивает доступ к журналу вызовов")
        if (MICROPHONE in permissions) add(8, "Запрашивает доступ к микрофону")
        if (CONTACTS in permissions) add(6, "Запрашивает доступ к контактам")
        if (FINE_LOCATION in permissions) add(5, "Запрашивает точную геолокацию")
        if (BACKGROUND_LOCATION in permissions) add(8, "Запрашивает фоновую геолокацию")
        if (QUERY_PACKAGES in permissions) add(4, "Запрашивает видимость установленных приложений")

        if (hasSms && canInstallPackages) {
            add(15, "Сочетание доступа к SMS и установки APK требует повышенного внимания")
        }
        if (canOverlay && canInstallPackages) {
            add(10, "Сочетание наложения окон и установки APK требует дополнительной проверки")
        }
        if (hasSms && hasCallLog) {
            add(5, "Одновременно запрашивается доступ к SMS и журналу вызовов")
        }

        val boundedScore = score.coerceAtMost(100)
        val level = when {
            boundedScore >= 40 -> "Высокий"
            boundedScore >= 8 -> "Внимание"
            else -> "Норма"
        }
        return PermissionAssessment(boundedScore, level, indicators)
    }
}
