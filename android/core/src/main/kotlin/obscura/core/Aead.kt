package obscura.core

import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * ChaCha20-Poly1305 met dezelfde indeling als libsodium: de ciphertext is
 * `ciphertext || tag`. De JCE levert precies die volgorde, dus de blob op de
 * relay blijft `nonce(12) || ct || tag(16)`.
 */
object Aead {
    private const val TRANSFORMATION = "ChaCha20-Poly1305"

    fun seal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    fun open(key: ByteArray, nonce: ByteArray, sealed: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
        cipher.updateAAD(aad)
        return try {
            cipher.doFinal(sealed)
        } catch (error: GeneralSecurityException) {
            throw CryptoError.BadCiphertext
        }
    }
}
