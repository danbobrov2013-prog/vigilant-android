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
    fun aSensitivePermissionProducesAnAttentionSignal() {
        val result = PermissionRiskAnalyzer.assess(setOf("android.permission.RECORD_AUDIO"))
        assertEquals(8, result.score)
        assertEquals("Внимание", result.level)
    }

    @Test
    fun combinationsOfSmsAndApkInstallAreHighRiskSignals() {
        val result = PermissionRiskAnalyzer.assess(
            setOf(
                "android.permission.RECEIVE_SMS",
                "android.permission.REQUEST_INSTALL_PACKAGES"
            )
        )
        assertEquals(47, result.score)
        assertEquals("Высокий", result.level)
        assertTrue(result.indicators.any { it.contains("Сочетание доступа к SMS") })
    }

    @Test
    fun duplicateSmsPermissionsAreNotDoubleCounted() {
        val result = PermissionRiskAnalyzer.assess(
            setOf("android.permission.READ_SMS", "android.permission.RECEIVE_SMS")
        )
        assertEquals(18, result.score)
    }

    @Test
    fun scoreIsBoundedAtOneHundred() {
        val allSignals = setOf(
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.READ_CALL_LOG",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_CONTACTS",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.QUERY_ALL_PACKAGES"
        )
        assertEquals(100, PermissionRiskAnalyzer.assess(allSignals).score)
    }
}
