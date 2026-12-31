package com.zenx.vigilant.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class SignedThreatFeedVerifierTest {
    private val keyPair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()

    @Test
    fun verifiesCorrectDetachedSignature() {
        val payload = "vigilant-feed-test".toByteArray()
        val signature = sign(payload)
        val publicKey = Base64.getEncoder().encodeToString(keyPair.public.encoded)

        assertTrue(
            SignedThreatFeedVerifier.verifyDetachedSignature(
                payload, signature, publicKey
            )
        )
    }

    @Test
    fun rejectsModifiedPayload() {
        val signature = sign("original".toByteArray())
        val publicKey = Base64.getEncoder().encodeToString(keyPair.public.encoded)

        assertFalse(
            SignedThreatFeedVerifier.verifyDetachedSignature(
                "modified".toByteArray(), signature, publicKey
            )
        )
    }

    @Test
    fun rejectsWrongPublicKey() {
        val payload = "vigilant-feed-test".toByteArray()
        val signature = sign(payload)
        val wrongPair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val wrongPublicKey = Base64.getEncoder().encodeToString(wrongPair.public.encoded)

        assertFalse(
            SignedThreatFeedVerifier.verifyDetachedSignature(
                payload, signature, wrongPublicKey
            )
        )
    }

    @Test
    fun rejectsMalformedSignature() {
        val publicKey = Base64.getEncoder().encodeToString(keyPair.public.encoded)
        assertFalse(
            SignedThreatFeedVerifier.verifyDetachedSignature(
                "payload".toByteArray(), "not-base64", publicKey
            )
        )
    }

    private fun sign(payload: ByteArray): String {
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(keyPair.private)
        signature.update(payload)
        return Base64.getEncoder().encodeToString(signature.sign())
    }
}
