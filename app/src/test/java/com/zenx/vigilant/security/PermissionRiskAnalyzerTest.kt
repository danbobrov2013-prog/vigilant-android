package com.zenx.vigilant.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PermissionRiskAnalyzerTest {
    @Test
    fun emptyPermissionsHaveNoSignals() {
        val result = PermissionRiskAnalyzer.assess(emptySet())
        assertEquals(0, result.score)
        assertEquals("Норма", result.level)
        assertTrue(result.indicators.isEmpty())
    }

    @Test
    fun ordinaryMicrophonePermissionDoesNotCreateFalseAlarm() {
        val result = PermissionRiskAnalyzer.assess(setOf("android.permission.RECORD_AUDIO"))
        assertEquals(4, result.score)
        assertEquals("Норма", result.level)
    }

    @Test
    fun combinationsOfSmsAndApkInstallAreHighRiskSignals() {
        val result = PermissionRiskAnalyzer.assess(
            setOf(
                "android.permission.RECEIVE_SMS",
                "android.permission.REQUEST_INSTALL_PACKAGES"
            )
        )
        assertEquals(56, result.score)
        assertEquals("Высокий", result.level)
        assertTrue(result.indicators.any { it.contains("Сочетание SMS и установки APK") })
    }

    @Test
    fun duplicateSmsPermissionsAreNotDoubleCounted() {
        val result = PermissionRiskAnalyzer.assess(
            setOf("android.permission.READ_SMS", "android.permission.RECEIVE_SMS")
        )
        assertEquals(18, result.score)
    }

    @Test
    fun overlayAndApkInstallCombinationProducesAttention() {
        val result = PermissionRiskAnalyzer.assess(
            setOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.REQUEST_INSTALL_PACKAGES"
            )
        )
        assertEquals(46, result.score)
        assertEquals("Внимание", result.level)
    }

    @Test
    fun declaredAccessibilityServiceIsIncludedInRiskAssessment() {
        val result = PermissionRiskAnalyzer.assess(
            setOf("android.permission.SYSTEM_ALERT_WINDOW"),
            setOf("android.permission.BIND_ACCESSIBILITY_SERVICE")
        )
        assertEquals(54, result.score)
        assertEquals("Высокий", result.level)
    }

    @Test
    fun sendingSmsIsAnAttentionSignal() {
        val result = PermissionRiskAnalyzer.assess(setOf("android.permission.SEND_SMS"))
        assertEquals(25, result.score)
        assertEquals("Внимание", result.level)
    }

    @Test
    fun scoreIsBoundedAtOneHundred() {
        val allSignals = setOf(
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.READ_CALL_LOG",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_CONTACTS",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.QUERY_ALL_PACKAGES",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.PACKAGE_USAGE_STATS",
            "android.permission.READ_PHONE_STATE",
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"
        )
        val result = PermissionRiskAnalyzer.assess(
            allSignals,
            setOf(
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.BIND_DEVICE_ADMIN",
                "android.permission.BIND_VPN_SERVICE"
            )
        )
        assertEquals(100, result.score)
    }
}
