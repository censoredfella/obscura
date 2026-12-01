package obscura.core

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer

/** Een ruwe curve-sleutel: 32 bytes publiek en 32 bytes privé. */
data class KeyPair(val publicKey: ByteArray, val privateKey: ByteArray) {
    override fun equals(other: Any?): Boolean =
        other is KeyPair && publicKey.contentEquals(other.publicKey) && privateKey.contentEquals(other.privateKey)

    override fun hashCode(): Int = 31 * publicKey.contentHashCode() + privateKey.contentHashCode()
}

sealed class CryptoError(message: String) : Exception(message) {
    data object InvalidKey : CryptoError("ongeldige sleutel")
    data object InvalidBundle : CryptoError("ongeldige prekey-bundel")
    data object TooManySkipped : CryptoError("te veel overgeslagen berichten")
    data object BadCiphertext : CryptoError("bericht kon niet ontsleuteld worden")
}

/**
 * X25519 (sleuteluitwisseling) en Ed25519 (ondertekening) via BouncyCastle. Dat
 * is dezelfde curve-wiskunde als libsodium in de browser en CryptoKit op iOS;
 * alleen de API eromheen verschilt.
 */
object Keys {
    fun generate(): KeyPair {
        val privateKey = Bytes.random(32)
        return KeyPair(publicKey = x25519Public(privateKey), privateKey = privateKey)
    }

    fun x25519Public(privateKey: ByteArray): ByteArray =
        X25519PrivateKeyParameters(privateKey, 0).generatePublicKey().encoded

    fun dh(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        if (privateKey.size != 32 || peerPublicKey.size != 32) throw CryptoError.InvalidKey
        val shared = ByteArray(32)
        try {
            X25519PrivateKeyParameters(privateKey, 0)
                .generateSecret(X25519PublicKeyParameters(peerPublicKey, 0), shared, 0)
        } catch (error: IllegalArgumentException) {
            throw CryptoError.InvalidKey
        }
        // Alle-nul betekent dat de ander een slechte sleutel stuurde (RFC 7748).
        if (shared.all { it == 0.toByte() }) throw CryptoError.InvalidKey
        return shared
    }

    fun dh(pair: KeyPair, peerPublicKey: ByteArray): ByteArray = dh(pair.privateKey, peerPublicKey)

    // MARK: - Ondertekening

    /**
     * Ed25519-sleutel, domein-gescheiden afgeleid uit de identiteitssleutel.
     * Dezelfde afleiding als in de web-client en de iOS-kern, anders kloppen de
     * handtekeningen op bestaande contacten niet meer.
     */
    fun signingSeed(identity: KeyPair): ByteArray = KDF.hkdf(
        ikm = identity.privateKey,
        salt = KDF.zeros(32),
        info = "Obscura signing v1".toByteArray(Charsets.UTF_8),
        length = 32,
    )

    fun signingKey(identity: KeyPair): KeyPair {
        val seed = signingSeed(identity)
        return KeyPair(
            publicKey = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded,
            privateKey = seed,
        )
    }

    fun signingPublicKey(identity: KeyPair): ByteArray = signingKey(identity).publicKey

    fun sign(identity: KeyPair, message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(signingSeed(identity), 0))
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        return runCatching {
            val verifier = Ed25519Signer()
            verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
            verifier.update(message, 0, message.size)
            verifier.verifySignature(signature)
        }.getOrDefault(false)
    }

    // MARK: - Prekey-bundel

    class PrekeyBundle(
        val identityKey: KeyPair,
        val signedPrekey: KeyPair,
        val oneTimePrekey: KeyPair,
        val signature: ByteArray,
        val sigPub: ByteArray,
    )

    fun buildPrekeyBundle(identity: KeyPair): PrekeyBundle {
        val spk = generate()
        val opk = generate()
        val sigPub = signingPublicKey(identity)
        val signature = sign(identity, Bytes.concat(spk.publicKey, opk.publicKey))
        return PrekeyBundle(identity, spk, opk, signature, sigPub)
    }

    /** Zonder deze controle kan de relay zich tussen twee mensen zetten. */
    fun verifyPrekeyBundle(bundle: PrekeyBundle): Boolean {
        if (bundle.signedPrekey.publicKey.size != 32 ||
            bundle.oneTimePrekey.publicKey.size != 32 ||
            bundle.sigPub.size != 32 ||
            bundle.signature.size != 64
        ) return false
        return verify(
            publicKey = bundle.sigPub,
            message = Bytes.concat(bundle.signedPrekey.publicKey, bundle.oneTimePrekey.publicKey),
            signature = bundle.signature,
        )
    }
}
