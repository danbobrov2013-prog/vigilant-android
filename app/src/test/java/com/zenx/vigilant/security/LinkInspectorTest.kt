package com.zenx.vigilant.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkInspectorTest {
    @Test
    fun addsHttpsWhenSchemeIsMissing() {
        val report = LinkInspector.inspect("example.com")
        assertEquals("https://example.com", report.normalizedUrl)
        assertEquals("example.com", report.host)
    }

    @Test
    fun flagsUnencryptedHttp() {
        val report = LinkInspector.inspect("http://example.com")
        assertTrue(report.indicators.any { it.contains("HTTP") })
        assertTrue(report.score >= 20)
    }

    @Test
    fun flagsUserInfoInAuthority() {
        val report = LinkInspector.inspect("https://trusted.example@evil.example/login")
        assertTrue(report.indicators.any { it.contains("@") })
    }

    @Test
    fun flagsKnownUrlShorteners() {
        val report = LinkInspector.inspect("https://bit.ly/example")
        assertTrue(report.indicators.any { it.contains("сокращатель") })
    }

    @Test
    fun flagsPunycodeDomainsForReview() {
        val report = LinkInspector.inspect("https://xn--e1afmkfd.xn--p1ai")
        assertTrue(report.indicators.any { it.contains("Punycode") })
    }

    @Test
    fun acceptsHostWithPortWithoutMistakingPortForScheme() {
        val report = LinkInspector.inspect("example.com:8080/path")
        assertEquals("example.com", report.host)
        assertTrue(report.indicators.any { it.contains("порт") })
    }

    @Test
    fun rejectsJavascriptSchemeInsteadOfTreatingItAsAHost() {
        try {
            LinkInspector.inspect("javascript:alert(1)")
            throw AssertionError("Expected JavaScript URL to be rejected")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message.orEmpty().contains("HTTP"))
        }
    }

    @Test
    fun rejectsUnsupportedSchemes() {
        try {
            LinkInspector.inspect("file:///data/local/tmp/test")
            throw AssertionError("Expected unsupported scheme to be rejected")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message.orEmpty().contains("HTTP"))
        }
    }

    @Test
    fun zeroSignalsAreNotReportedAsSafe() {
        val report = LinkInspector.inspect("https://example.com")
        assertEquals(0, report.score)
        assertFalse(report.level.contains("безопас"))
        assertTrue(report.level.contains("Мало локальных сигналов"))
    }
}
