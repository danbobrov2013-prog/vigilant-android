package com.zenx.vigilant.security

import java.net.IDN
import java.net.URI
import java.util.Locale

data class LinkReport(
    val normalizedUrl: String,
    val host: String,
    val score: Int,
    val level: String,
    val indicators: List<String>
)

/**
 * Offline URL heuristics only. This class does not resolve DNS, fetch pages,
 * inspect TLS certificates, or consult a threat-intelligence database.
 */
object LinkInspector {
    private val knownShorteners = setOf(
        "bit.ly", "t.co", "tinyurl.com", "tiny.cc", "cutt.ly",
        "is.gd", "rb.gy", "rebrand.ly", "shorturl.at", "ow.ly"
    )

    fun inspect(input: String): LinkReport {
        val supplied = input.trim()
        require(supplied.isNotEmpty()) { "Введи ссылку для проверки" }
        require(supplied.length <= 2048) { "Ссылка слишком длинная (максимум 2048 символов)" }

        val explicitScheme = Regex("^[A-Za-z][A-Za-z0-9+.-]*:").containsMatchIn(supplied)
        val hostWithPort = Regex("^[A-Za-z0-9.-]+:\\d{1,5}([/?#]|$)").containsMatchIn(supplied)
        val candidate = when {
            "://" in supplied -> supplied
            explicitScheme && !hostWithPort -> supplied
            else -> "https://$supplied"
        }
        val uri = try {
            URI(candidate)
        } catch (_: Exception) {
            throw IllegalArgumentException("Не удалось разобрать ссылку. Проверь её формат.")
        }

        val scheme = uri.scheme?.lowercase(Locale.ROOT)
            ?: throw IllegalArgumentException("В ссылке не указан протокол")
        require(scheme == "http" || scheme == "https") {
            "Поддерживаются только ссылки HTTP и HTTPS"
        }

        val authority = uri.rawAuthority
            ?: throw IllegalArgumentException("В ссылке не найден домен")
        val authorityHost = authority.substringAfterLast('@')
        val hostFromUri = uri.host
        val rawHost = hostFromUri ?: extractHost(authorityHost)
        require(rawHost.isNotBlank()) { "В ссылке не найден домен" }

        val isIpv6 = rawHost.startsWith("[") || rawHost.contains(":")
        val canonicalHost = try {
            if (isIpv6) rawHost.lowercase(Locale.ROOT)
            else IDN.toASCII(rawHost.trimEnd('.'), IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT)
        } catch (_: Exception) {
            throw IllegalArgumentException("Домен имеет некорректный формат")
        }
        require(canonicalHost.isNotBlank()) { "В ссылке не найден домен" }

        val indicators = mutableListOf<String>()
        var score = 0

        fun flag(points: Int, message: String) {
            score += points
            indicators += message
        }

        if (scheme == "http") {
            flag(20, "Используется HTTP без шифрования соединения")
        }
        if ('@' in authority) {
            flag(30, "В адресе есть данные перед символом @ — проверь настоящий домен")
        }
        if (!isIpv6 && canonicalHost.split('.').any { it.startsWith("xn--") }) {
            flag(20, "Домен использует Punycode: внимательно проверь написание")
        }
        if (isIpAddress(canonicalHost)) {
            flag(15, "Вместо обычного доменного имени используется IP-адрес")
        }

        val port = uri.port.takeIf { it >= 0 } ?: extractPort(authorityHost)
        if (port != null && port !in setOf(80, 443)) {
            flag(10, "Используется нестандартный порт: $port")
        }

        val labels = canonicalHost.trim('[', ']').split('.')
        if (!isIpv6 && labels.size > 4) {
            flag(8, "У домена необычно много поддоменов")
        }
        if (canonicalHost.length > 50) {
            flag(8, "Домен необычно длинный")
        }
        if (knownShorteners.any { canonicalHost == it || canonicalHost.endsWith(".$it") }) {
            flag(10, "Ссылка использует сокращатель и скрывает конечный адрес")
        }
        if (candidate.length > 200) {
            flag(5, "Адрес очень длинный")
        }

        val queryKeys = uri.rawQuery.orEmpty()
            .split('&')
            .map { it.substringBefore('=').lowercase(Locale.ROOT) }
        if (queryKeys.any { it in setOf("redirect", "redirect_url", "url", "next", "return", "returnto", "continue") }) {
            flag(10, "В параметрах есть возможный переход на другой адрес")
        }

        val boundedScore = score.coerceAtMost(100)
        val level = when {
            boundedScore >= 40 -> "Много настораживающих признаков"
            boundedScore >= 20 -> "Есть признаки для осторожности"
            else -> "Мало локальных сигналов"
        }

        return LinkReport(
            normalizedUrl = candidate,
            host = canonicalHost,
            score = boundedScore,
            level = level,
            indicators = indicators.distinct()
        )
    }

    private fun extractHost(authorityHost: String): String {
        if (authorityHost.startsWith("[")) {
            val closingBracket = authorityHost.indexOf(']')
            return if (closingBracket >= 0) authorityHost.substring(0, closingBracket + 1) else authorityHost
        }
        val colonCount = authorityHost.count { it == ':' }
        return if (colonCount == 1) authorityHost.substringBeforeLast(':') else authorityHost
    }

    private fun extractPort(authorityHost: String): Int? {
        if (authorityHost.startsWith("[")) {
            val closingBracket = authorityHost.indexOf(']')
            if (closingBracket < 0) return null
            return authorityHost.substring(closingBracket + 1)
                .removePrefix(":")
                .toIntOrNull()
        }
        if (authorityHost.count { it == ':' } != 1) return null
        return authorityHost.substringAfterLast(':').toIntOrNull()
    }

    private fun isIpAddress(host: String): Boolean {
        if (host.startsWith("[") || host.contains(":")) return true
        val parts = host.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.all(Char::isDigit) &&
                part.toIntOrNull()?.let { it in 0..255 } == true
        }
    }
}
