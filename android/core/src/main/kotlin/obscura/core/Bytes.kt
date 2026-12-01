package obscura.core

import java.security.SecureRandom
import java.util.Base64

/**
 * Kleine, expliciete byte-hulpjes. Alles wat met sleutels te maken heeft gaat
 * hier doorheen, zodat er nergens per ongeluk een tekstcodering tussen komt.
 */
object Bytes {
    private val random = SecureRandom()

    /** Cryptografisch sterke willekeur uit de kernel (`/dev/urandom` op Android). */
    fun random(count: Int): ByteArray {
        val out = ByteArray(count)
        random.nextBytes(out)
        return out
    }

    fun hex(data: ByteArray): String = buildString(data.size * 2) {
        for (byte in data) {
            val value = byte.toInt() and 0xff
            append(HEX[value ushr 4])
            append(HEX[value and 0x0f])
        }
    }

    private const val HEX = "0123456789abcdef"

    fun concat(vararg parts: ByteArray): ByteArray {
        val out = ByteArray(parts.sumOf { it.size })
        var offset = 0
        for (part in parts) {
            part.copyInto(out, offset)
            offset += part.size
        }
        return out
    }

    fun u32be(value: Long): ByteArray {
        val v = value and 0xffffffffL
        return byteArrayOf(
            ((v ushr 24) and 0xff).toByte(),
            ((v ushr 16) and 0xff).toByte(),
            ((v ushr 8) and 0xff).toByte(),
            (v and 0xff).toByte(),
        )
    }

    fun readU32be(data: ByteArray, offset: Int): Long {
        require(offset >= 0 && offset + 4 <= data.size) { "lees buiten de buffer" }
        return ((data[offset].toLong() and 0xff) shl 24) or
            ((data[offset + 1].toLong() and 0xff) shl 16) or
            ((data[offset + 2].toLong() and 0xff) shl 8) or
            (data[offset + 3].toLong() and 0xff)
    }

    fun u16be(value: Int): ByteArray {
        val v = value and 0xffff
        return byteArrayOf(((v ushr 8) and 0xff).toByte(), (v and 0xff).toByte())
    }

    fun readU16be(data: ByteArray, offset: Int): Int {
        require(offset >= 0 && offset + 2 <= data.size) { "lees buiten de buffer" }
        return ((data[offset].toInt() and 0xff) shl 8) or (data[offset + 1].toInt() and 0xff)
    }

    /** Vergelijkt twee waarden in tijd die niet van de inhoud afhangt. */
    fun constantTimeEqual(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
        return diff == 0
    }

    fun base64URL(data: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(data)

    fun fromBase64URL(text: String): ByteArray? = runCatching {
        Base64.getUrlDecoder().decode(text.trim())
    }.getOrNull()

    fun base64(data: ByteArray): String = Base64.getEncoder().encodeToString(data)

    fun fromBase64(text: String): ByteArray? = runCatching {
        Base64.getDecoder().decode(text.trim())
    }.getOrNull()
}
