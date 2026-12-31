package com.zenx.vigilant.security

import android.content.Context
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL

data class ThreatFeedLookupResult(
    val entry: ThreatFeedEntry?,
    val generatedAtMillis: Long,
    val expiresAtMillis: Long,
    val usedCache: Boolean
)

/**
 * Downloads the public feed and detached signature from this repository.
 * A response enters the local cache only after its signature and expiry verify.
 */
object SignedThreatFeedClient {
    private const val FEED_URL =
        "https://raw.githubusercontent.com/danbobrov2013-prog/vigilant-android/main/security/threat-feed.json"
    private const val SIGNATURE_URL =
        "https://raw.githubusercontent.com/danbobrov2013-prog/vigilant-android/main/security/threat-feed.sig"
    private const val PREFS_NAME = "vigilant_signed_feed_cache"
    private const val PAYLOAD_KEY = "verified_payload_b64"
    private const val SIGNATURE_KEY = "verified_signature_b64"
    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val READ_TIMEOUT_MS = 15_000
    private const val MAX_SIGNATURE_BYTES = 16 * 1024

    fun lookup(
        context: Context,
        sha256Input: String,
        publicKeyBase64: String
    ): ThreatFeedLookupResult {
        val hash = MalwareBazaarClient.normalizeSha256(sha256Input)
        require(publicKeyBase64.isNotBlank()) {
            "Публичный ключ подписанного фида не настроен в этой сборке"
        }

        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        var usedCache = false
        val verifiedFeed = try {
            val payload = download(FEED_URL, 2 * 1024 * 1024)
            val signature = download(SIGNATURE_URL, MAX_SIGNATURE_BYTES)
                .toString(Charsets.UTF_8).trim()
            val verified = SignedThreatFeedVerifier.verify(payload, signature, publicKeyBase64)
            prefs.edit()
                .putString(PAYLOAD_KEY, java.util.Base64.getEncoder().encodeToString(payload))
                .putString(SIGNATURE_KEY, signature)
                .apply()
            verified
        } catch (networkOrFeedError: Exception) {
            val cachedPayload = prefs.getString(PAYLOAD_KEY, null)
                ?: throw networkOrFeedError
            val cachedSignature = prefs.getString(SIGNATURE_KEY, null)
                ?: throw networkOrFeedError
            val payload = try {
                java.util.Base64.getDecoder().decode(cachedPayload)
            } catch (_: Exception) {
                throw networkOrFeedError
            }
            usedCache = true
            SignedThreatFeedVerifier.verify(payload, cachedSignature, publicKeyBase64)
        }

        return ThreatFeedLookupResult(
            entry = verifiedFeed.entries[hash],
            generatedAtMillis = verifiedFeed.generatedAtMillis,
            expiresAtMillis = verifiedFeed.expiresAtMillis,
            usedCache = usedCache
        )
    }

    private fun download(address: String, maxBytes: Int): ByteArray {
        val connection = (URL(address).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            useCaches = false
            instanceFollowRedirects = false
            setRequestProperty("Accept", "application/octet-stream")
        }
        try {
            val status = connection.responseCode
            if (status !in 200..299) {
                throw IllegalStateException("Не удалось загрузить подписанный фид: HTTP $status")
            }
            return connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    require(output.size() + count <= maxBytes) {
                        "Файл подписанного фида превышает допустимый размер"
                    }
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
        } finally {
            connection.disconnect()
        }
    }
}
