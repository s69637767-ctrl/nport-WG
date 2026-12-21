package com.nport.wg.warp

import android.util.Base64
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.security.SecureRandom

/**
 * Generates WireGuard keys (Curve25519/X25519)
 * Uses Bouncy Castle for cryptographic operations
 */
object WarpKeyGenerator {

    private val secureRandom = SecureRandom()

    /**
     * Generate a new WireGuard key pair using X25519
     */
    fun generateKeyPair(): KeyPair {
        val privateBytes = ByteArray(32)
        secureRandom.nextBytes(privateBytes)
        privateBytes[0] = (privateBytes[0].toInt() and 248).toByte()
        privateBytes[31] = ((privateBytes[31].toInt() and 127) or 64).toByte()

        val privateKey = X25519PrivateKeyParameters(privateBytes, 0)
        val publicKey: X25519PublicKeyParameters = privateKey.generatePublicKey()

        return KeyPair(
            privateKey = Base64.encodeToString(privateKey.encoded, Base64.NO_WRAP),
            publicKey = Base64.encodeToString(publicKey.encoded, Base64.NO_WRAP)
        )
    }

    data class KeyPair(
        val privateKey: String,
        val publicKey: String
    )
}
