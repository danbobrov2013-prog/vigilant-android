package com.zenx.vigilant.security

import com.android.apksig.ApkVerifier
import java.io.File
import java.security.MessageDigest

data class ApkSignatureReport(
    val verified: Boolean,
    val schemes: List<String>,
    val signerSha256: List<String>,
    val issues: List<String>
)

/**
 * Cryptographically verifies APK signatures with Google's apksig library.
 * This checks integrity and signer identity, not whether the signer is trustworthy.
 */
object ApkSignatureVerifier {
    fun verify(apk: File): ApkSignatureReport {
        if (!apk.isFile || apk.length() == 0L) {
            return ApkSignatureReport(
                verified = false,
                schemes = emptyList(),
                signerSha256 = emptyList(),
                issues = listOf("APK-файл отсутствует или пуст")
            )
        }

        return try {
            val result = ApkVerifier.Builder(apk).build().verify()
            val schemes = buildList {
                if (result.isVerifiedUsingV1Scheme) add("v1")
                if (result.isVerifiedUsingV2Scheme) add("v2")
                if (result.isVerifiedUsingV3Scheme) add("v3")
                if (result.isVerifiedUsingV31Scheme) add("v3.1")
                if (result.isVerifiedUsingV4Scheme) add("v4")
            }
            val fingerprints = result.signerCertificates.map { certificate ->
                MessageDigest.getInstance("SHA-256")
                    .digest(certificate.encoded)
                    .joinToString("") { byte -> "%02x".format(byte) }
            }.distinct()

            val issues = result.allErrors
                .take(10)
                .map { it.toString() }

            ApkSignatureReport(
                verified = result.isVerified,
                schemes = schemes,
                signerSha256 = fingerprints,
                issues = issues
            )
        } catch (exception: Exception) {
            ApkSignatureReport(
                verified = false,
                schemes = emptyList(),
                signerSha256 = emptyList(),
                issues = listOf(
                    exception.message?.take(240)
                        ?: "Не удалось выполнить криптографическую проверку подписи"
                )
            )
        }
    }
}
