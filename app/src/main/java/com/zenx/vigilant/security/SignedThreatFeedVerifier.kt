package com.zenx.vigilant.security

import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale

data class ThreatFeedEntry(
    val sha256: String,
    val family: String,
    val tags: List<String>
)

data class VerifiedThreatFeed(
    val generatedAtMillis: Long,
    val expiresAtMillis: Long,
    val entries: Map<String, ThreatFeedEntry>
)

object SignedThreatFeedVerifier {
    private const val MAX_FEED_BYTES = 2 * 1024 * 1024
    private const val MAX_ENTRIES = 50_000
    private const val MAX_FUTURE_SKEW_MS = 5 * 60 * 1000L
    private const val MAX_FEED_LIFETIME_MS = 30L * 24 * 60 * 60 * 1000

    fun verifyDetachedSignature(
        payload: ByteArray,
        signatureBase64: String,
        publicKeyBase64: String
    ): Boolean {
        if (payload.isEmpty() || publicKeyBase64.isBlank() || signatureBase64.isBlank()) return false
        return runCatching {
            val keyBytes = Base64.getDecoder().decode(publicKeyBase64.trim())
            val signatureBytes = Base64.getDecoder().decode(signatureBase64.trim())
            val publicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(keyBytes))
            Signature.getInstance("SHA256withECDSA").run {
                initVerify(publicKey)
                update(payload)
                verify(signatureBytes)
            }
        }.getOrDefault(false)
    }

    fun verify(
        payload: ByteArray,
        signatureBase64: String,
        publicKeyBase64: String,
        nowMillis: Long = System.currentTimeMillis()
    ): VerifiedThreatFeed {
        require(payload.isNotEmpty() && payload.size <= MAX_FEED_BYTES) {
            "Размер фида пуст или превышает 2 МБ"
        }
        require(publicKeyBase64.isNotBlank()) {
            "Публичный ключ фида не настроен в этой сборке"
        }
        require(verifyDetachedSignature(payload, signatureBase64, publicKeyBase64)) {
            "Подпись фида недействительна. Данные не приняты."
        }

        val root = try {
            JSONObject(String(payload, StandardCharsets.UTF_8))
        } catch (_: Exception) {
            throw IllegalArgumentException("Подписанный фид имеет некорректный JSON")
        }
        require(root.optInt("schema", -1) == 1) { "Неизвестная версия схемы фида" }

        val generatedAt = root.optLong("generatedAtMillis", -1L)
        val expiresAt = root.optLong("expiresAtMillis", -1L)
        require(generatedAt > 0L && expiresAt > generatedAt) {
            "Некорректные даты создания или окончания срока действия фида"
        }
        require(generatedAt <= nowMillis + MAX_FUTURE_SKEW_MS) {
            "Дата создания фида находится в будущем"
        }
        require(expiresAt > nowMillis) {
            "Срок действия фида истёк. Старые данные не используются."
        }
        require(expiresAt - generatedAt <= MAX_FEED_LIFETIME_MS) {
            "Срок действия фида слишком большой"
        }

        val array = root.optJSONArray("entries")
            ?: throw IllegalArgumentException("В фиде отсутствует список entries")
        require(array.length() <= MAX_ENTRIES) { "В фиде слишком много записей" }

        val entries = LinkedHashMap<String, ThreatFeedEntry>(array.length())
        for (index in 0 until array.length()) {
            val item = array.optJSONObject(index)
                ?: throw IllegalArgumentException("Некорректная запись фида #${index + 1}")
            val hash = item.optString("sha256").lowercase(Locale.ROOT)
            require(hash.matches(Regex("^[a-f0-9]{64}$"))) {
                "Некорректный SHA-256 в записи #${index + 1}"
            }
            require(!entries.containsKey(hash)) { "Повторяющийся SHA-256 в фиде" }

            val tagsArray = item.optJSONArray("tags")
            val tags = if (tagsArray == null) emptyList() else
                (0 until minOf(tagsArray.length(), 20))
                    .map { tagsArray.optString(it).take(64) }
                    .filter { it.isNotBlank() }

            entries[hash] = ThreatFeedEntry(
                sha256 = hash,
                family = item.optString("family").take(128),
                tags = tags
            )
        }

        return VerifiedThreatFeed(generatedAt, expiresAt, entries)
    }
}
