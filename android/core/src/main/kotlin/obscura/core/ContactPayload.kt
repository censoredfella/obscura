package obscura.core

/**
 * De deelbare code die je via QR of als tekst uitwisselt. Zelfde indeling als de
 * web-client en de iOS-kern, zodat een Android-telefoon en een PWA elkaar zonder
 * omweg kunnen toevoegen.
 *
 * `OB2:` = [versie][lengte][code][identiteit 32][spk 32][opk 32][handtekening 64][sigPub 32]
 */
class ContactPayload(
    val code: String,
    val identityKey: ByteArray,
    val signedPrekey: ByteArray,
    val oneTimePrekey: ByteArray,
    val signature: ByteArray,
    val sigPub: ByteArray,
) {
    fun encoded(): String {
        val codeBytes = code.toByteArray(Charsets.UTF_8)
        val raw = Bytes.concat(
            byteArrayOf(2, codeBytes.size.toByte()),
            codeBytes,
            identityKey,
            signedPrekey,
            oneTimePrekey,
            signature,
            sigPub,
        )
        return "OB2:" + Bytes.base64URL(raw)
    }

    /** De bundel die de ander nodig heeft. De handtekening wordt hier gecontroleerd. */
    val prekeyBundle: Keys.PrekeyBundle?
        get() {
            val bundle = Keys.PrekeyBundle(
                identityKey = KeyPair(identityKey, ByteArray(0)),
                signedPrekey = KeyPair(signedPrekey, ByteArray(0)),
                oneTimePrekey = KeyPair(oneTimePrekey, ByteArray(0)),
                signature = signature,
                sigPub = sigPub,
            )
            return if (Keys.verifyPrekeyBundle(bundle)) bundle else null
        }

    companion object {
        private const val expectedLength = 2 + 32 + 32 + 32 + 64 + 32

        fun decode(text: String): ContactPayload? {
            val trimmed = extract(text)
            if (trimmed.startsWith("OB2:")) {
                val raw = Bytes.fromBase64URL(trimmed.removePrefix("OB2:")) ?: return null
                if (raw.size <= 2) return null
                val length = raw[1].toInt() and 0xff
                if (raw[0].toInt() != 2 || length < 1 || length > 120) return null
                if (raw.size != expectedLength + length) return null
                var offset = 2
                val code = String(raw, offset, length, Charsets.UTF_8)
                offset += length
                fun take(count: Int): ByteArray {
                    val slice = raw.copyOfRange(offset, offset + count)
                    offset += count
                    return slice
                }
                return ContactPayload(
                    code = code,
                    identityKey = take(32),
                    signedPrekey = take(32),
                    oneTimePrekey = take(32),
                    signature = take(64),
                    sigPub = take(32),
                )
            }
            if (trimmed.startsWith("OB1:")) {
                val raw = Bytes.fromBase64URL(trimmed.removePrefix("OB1:")) ?: return null
                val root = Json.parseObject(String(raw, Charsets.UTF_8)) ?: return null
                fun bytes(key: String): ByteArray? =
                    (root[key] as? String)?.let { Bytes.fromBase64(it) }
                return ContactPayload(
                    code = root["code"] as? String ?: return null,
                    identityKey = bytes("id") ?: return null,
                    signedPrekey = bytes("spk") ?: return null,
                    oneTimePrekey = bytes("opk") ?: return null,
                    signature = bytes("sig") ?: return null,
                    sigPub = bytes("sigPub") ?: return null,
                )
            }
            return null
        }

        /**
         * De Camera-app geeft een link terug (`…/#add=OB2:…`), geen code. Ook
         * geplakte tekst kan uitleg of regeleinden bevatten.
         */
        fun extract(raw: String): String {
            var text = raw.trim()
            val marker = listOf("#add=", "&add=", "?add=")
                .mapNotNull { marker -> text.indexOf(marker).takeIf { it >= 0 }?.let { it + marker.length } }
                .minOrNull()
            if (marker != null) {
                val tail = text.substring(marker)
                val stop = tail.indexOfFirst { it == '#' || it == '&' || it.isWhitespace() }
                text = if (stop >= 0) tail.substring(0, stop) else tail
                text = percentDecode(text)
            }
            text = text.filterNot { it.isWhitespace() }
            val start = listOf("OB2:", "OB1:").mapNotNull { text.indexOf(it).takeIf { index -> index >= 0 } }
                .minOrNull()
            return if (start != null) text.substring(start) else text
        }

        private fun percentDecode(text: String): String {
            val out = StringBuilder()
            var index = 0
            while (index < text.length) {
                val character = text[index]
                if (character == '%' && index + 2 < text.length) {
                    val value = text.substring(index + 1, index + 3).toIntOrNull(16)
                    if (value != null) {
                        out.append(value.toChar())
                        index += 3
                        continue
                    }
                }
                out.append(character)
                index++
            }
            return out.toString()
        }
    }
}
