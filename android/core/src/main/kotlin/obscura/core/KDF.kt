package obscura.core

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * HKDF-SHA256 en HMAC-SHA256, precies zoals de web-client en de iOS-kern ze
 * gebruiken. Zonder deze gelijkheid kunnen de clients niet met elkaar praten.
 */
object KDF {
    fun hmacSHA256(key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(message)
    }

    /** RFC 5869. `prk = HMAC(salt, ikm)`, daarna uitbreiden met info en tellers. */
    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32) { "ongeldige HKDF-lengte" }
        val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val prk = hmacSHA256(effectiveSalt, ikm)
        var previous = ByteArray(0)
        val out = ByteArray(length)
        var offset = 0
        var counter = 1
        while (offset < length) {
            previous = hmacSHA256(prk, Bytes.concat(previous, info, byteArrayOf(counter.toByte())))
            val take = minOf(previous.size, length - offset)
            previous.copyInto(out, offset, 0, take)
            offset += take
            counter++
        }
        return out
    }

    /** De ratchet gebruikt dezelfde HKDF met een vaste info-string. */
    fun ratchet(rk: ByteArray, dhOut: ByteArray): Pair<ByteArray, ByteArray> {
        val out = hkdf(dhOut, rk, "Obscura Ratchet".toByteArray(Charsets.UTF_8), 64)
        return out.copyOfRange(0, 32) to out.copyOfRange(32, 64)
    }

    fun chain(ck: ByteArray): Pair<ByteArray, ByteArray> =
        hmacSHA256(ck, byteArrayOf(0x01)) to hmacSHA256(ck, byteArrayOf(0x02))

    fun zeros(count: Int): ByteArray = ByteArray(count)
}
