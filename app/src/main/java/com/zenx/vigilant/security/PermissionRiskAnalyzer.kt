package com.zenx.vigilant.security

data class PermissionAssessment(
    val score: Int,
    val level: String,
    val indicators: List<String>
)

/**
 * Local heuristic analysis. Scores are rule weights, not infection probabilities.
 * A single ordinary permission should not automatically create a warning.
 */
object PermissionRiskAnalyzer {
    private const val READ_SMS = "android.permission.READ_SMS"
    private const val RECEIVE_SMS = "android.permission.RECEIVE_SMS"
    private const val SEND_SMS = "android.permission.SEND_SMS"
    private const val INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES"
    private const val OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
    private const val CALL_LOG = "android.permission.READ_CALL_LOG"
    private const val MICROPHONE = "android.permission.RECORD_AUDIO"
    private const val CONTACTS = "android.permission.READ_CONTACTS"
    private const val FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION"
    private const val BACKGROUND_LOCATION = "android.permission.ACCESS_BACKGROUND_LOCATION"
    private const val QUERY_PACKAGES = "android.permission.QUERY_ALL_PACKAGES"
    private const val MANAGE_STORAGE = "android.permission.MANAGE_EXTERNAL_STORAGE"
    private const val PACKAGE_USAGE = "android.permission.PACKAGE_USAGE_STATS"
    private const val PHONE_STATE = "android.permission.READ_PHONE_STATE"
    private const val BOOT_COMPLETED = "android.permission.RECEIVE_BOOT_COMPLETED"
    private const val IGNORE_BATTERY = "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"

    private const val ACCESSIBILITY_SERVICE = "android.permission.BIND_ACCESSIBILITY_SERVICE"
    private const val DEVICE_ADMIN_SERVICE = "android.permission.BIND_DEVICE_ADMIN"
    private const val VPN_SERVICE = "android.permission.BIND_VPN_SERVICE"

    fun assess(
        permissions: Set<String>,
        servicePermissions: Set<String> = emptySet()
    ): PermissionAssessment {
        var score = 0
        val indicators = mutableListOf<String>()

        fun add(points: Int, message: String) {
            score += points
            indicators += message
        }

        val hasSms = READ_SMS in permissions || RECEIVE_SMS in permissions
        val canSendSms = SEND_SMS in permissions
        val canInstallPackages = INSTALL_PACKAGES in permissions
        val canOverlay = OVERLAY in permissions
        val hasCallLog = CALL_LOG in permissions
        val hasBackgroundLocation = BACKGROUND_LOCATION in permissions
        val hasAccessibility = ACCESSIBILITY_SERVICE in servicePermissions
        val hasDeviceAdmin = DEVICE_ADMIN_SERVICE in servicePermissions

        if (hasSms) add(18, "Доступ к SMS")
        if (canSendSms) add(25, "Отправка SMS")
        if (canInstallPackages) add(18, "Установка сторонних APK")
        if (canOverlay) add(14, "Наложение окон")
        if (hasCallLog) add(14, "Журнал вызовов")
        if (MICROPHONE in permissions) add(4, "Микрофон")
        if (CONTACTS in permissions) add(4, "Контакты")
        if (FINE_LOCATION in permissions) add(4, "Точная геолокация")
        if (hasBackgroundLocation) add(8, "Фоновая геолокация")
        if (QUERY_PACKAGES in permissions) add(2, "Обзор установленных пакетов")
        if (MANAGE_STORAGE in permissions) add(16, "Управление файлами устройства")
        if (PACKAGE_USAGE in permissions) add(8, "Статистика использования приложений")
        if (PHONE_STATE in permissions) add(4, "Сведения о телефоне")
        if (BOOT_COMPLETED in permissions) add(2, "Автозапуск после перезагрузки")
        if (IGNORE_BATTERY in permissions) add(3, "Исключение из оптимизации батареи")

        if (hasAccessibility) add(25, "Служба специальных возможностей")
        if (hasDeviceAdmin) add(18, "Администратор устройства")
        if (VPN_SERVICE in servicePermissions) add(12, "Локальная VPN-служба")

        if (hasSms && canInstallPackages) {
            add(20, "Сочетание SMS и установки APK")
        }
        if (canOverlay && canInstallPackages) {
            add(14, "Сочетание наложения окон и установки APK")
        }
        if (hasSms && hasCallLog) {
            add(10, "Сочетание SMS и журнала вызовов")
        }
        if (canSendSms && (canOverlay || canInstallPackages)) {
            add(12, "Отправка SMS вместе с расширенными возможностями")
        }
        if (hasAccessibility && (canOverlay || hasSms || canInstallPackages)) {
            add(15, "Служба доступности вместе с другими чувствительными возможностями")
        }
        if (hasDeviceAdmin && (canOverlay || canInstallPackages)) {
            add(10, "Администрирование устройства вместе с расширенными возможностями")
        }
        if (hasBackgroundLocation && (hasSms || canOverlay)) {
            add(8, "Фоновая геолокация вместе с другими чувствительными возможностями")
        }

        val boundedScore = score.coerceAtMost(100)
        val level = when {
            boundedScore >= 50 -> "Высокий"
            boundedScore >= 25 -> "Внимание"
            else -> "Норма"
        }
        return PermissionAssessment(boundedScore, level, indicators)
    }
}
