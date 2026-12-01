package obscura.core

/**
 * Vaste wire-grootte: elke versleutelde blob is precies 1024 bytes, hoe lang het
 * bericht ook is. Dat verbergt de lengte voor de relay en voor iedereen die
 * meekijkt op het netwerk.
 */
object WireFormat {
    const val bucket = 1024
    const val nonceLength = 12
    const val tagLength = 16
    const val paddingLength = bucket - nonceLength - tagLength // 996
    const val maxPlaintext = paddingLength - 2 // 994

    fun pad(plaintext: ByteArray): ByteArray {
        if (plaintext.size > maxPlaintext) throw PaddingError.TooLong
        val out = ByteArray(paddingLength)
        Bytes.u16be(plaintext.size).copyInto(out, 0)
        plaintext.copyInto(out, 2)
        Bytes.random(paddingLength - 2 - plaintext.size).copyInto(out, 2 + plaintext.size)
        return out
    }

    fun unpad(padded: ByteArray): ByteArray {
        if (padded.size != paddingLength) throw PaddingError.Invalid
        val length = Bytes.readU16be(padded, 0)
        if (length > paddingLength - 2) throw PaddingError.Invalid
        return padded.copyOfRange(2, 2 + length)
    }
}

sealed class PaddingError(message: String) : Exception(message) {
    data object TooLong : PaddingError("bericht te lang")
    data object Invalid : PaddingError("ongeldige padding")
}

/**
 * De ratchet-header: welke DH-sleutel, hoeveel berichten in de vorige keten en
 * welke telling in deze keten. Gaat onversleuteld mee en zit als AEAD-data vast
 * aan de ciphertext, dus hij kan niet stiekem veranderd worden.
 */
data class Header(val dh: ByteArray, val pn: Long, val n: Long) {
    val encoded: ByteArray
        get() = Bytes.concat(dh, Bytes.u32be(pn), Bytes.u32be(n))

    /** De relay vervoert de header als `"<base64(dh)>:<pn>:<n>"`. */
    val wireString: String
        get() = "${Bytes.base64(dh)}:$pn:$n"

    companion object {
        fun parse(wireString: String): Header? {
            val parts = wireString.split(':')
            if (parts.size != 3) return null
            val dh = Bytes.fromBase64(parts[0]) ?: return null
            val pn = parts[1].toLongOrNull() ?: return null
            val n = parts[2].toLongOrNull() ?: return null
            if (pn < 0 || n < 0 || pn > 0xffffffffL || n > 0xffffffffL) return null
            return Header(dh, pn, n)
        }
    }

    override fun equals(other: Any?): Boolean =
        other is Header && dh.contentEquals(other.dh) && pn == other.pn && n == other.n

    override fun hashCode(): Int = (dh.contentHashCode() * 31 + pn.hashCode()) * 31 + n.hashCode()
}
