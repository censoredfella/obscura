package obscura.core

import java.security.MessageDigest

/**
 * Een contact zoals het op het toestel staat: alleen publieke sleutels, de naam
 * die jij er zelf aan gaf, en of je de safety number hebt vergeleken.
 */
data class Contact(
    val code: String,
    val identityKey: String,   // base64
    val signedPrekey: String,  // base64
    val oneTimePrekey: String, // base64
    val signature: String,     // base64
    val sigPub: String,        // base64
    val name: String = "",
    val verifiedFingerprint: String = "",
) {
    val bundle: Keys.PrekeyBundle?
        get() {
            val id = Bytes.fromBase64(identityKey) ?: return null
            val spk = Bytes.fromBase64(signedPrekey) ?: return null
            val opk = Bytes.fromBase64(oneTimePrekey) ?: return null
            val sig = Bytes.fromBase64(signature) ?: return null
            val sigPubBytes = Bytes.fromBase64(sigPub) ?: return null
            val bundle = Keys.PrekeyBundle(
                identityKey = KeyPair(id, ByteArray(0)),
                signedPrekey = KeyPair(spk, ByteArray(0)),
                oneTimePrekey = KeyPair(opk, ByteArray(0)),
                signature = sig,
                sigPub = sigPubBytes,
            )
            return if (Keys.verifyPrekeyBundle(bundle)) bundle else null
        }

    val displayName: String
        get() = if (name.isEmpty()) "Contact " + code.take(4).uppercase() else name

    companion object {
        fun from(payload: ContactPayload): Contact? {
            val bundle = payload.prekeyBundle ?: return null
            return Contact(
                code = payload.code,
                identityKey = Bytes.base64(bundle.identityKey.publicKey),
                signedPrekey = Bytes.base64(bundle.signedPrekey.publicKey),
                oneTimePrekey = Bytes.base64(bundle.oneTimePrekey.publicKey),
                signature = Bytes.base64(bundle.signature),
                sigPub = Bytes.base64(bundle.sigPub),
            )
        }
    }
}

data class PrekeyRecord(
    val spkPub: String,
    val spkPriv: String,
    val opkPub: String,
    val opkPriv: String,
    val signature: String,
) {
    val signedPrekey: KeyPair?
        get() {
            val pub = Bytes.fromBase64(spkPub) ?: return null
            val priv = Bytes.fromBase64(spkPriv) ?: return null
            return KeyPair(pub, priv)
        }

    val oneTimePrekey: KeyPair?
        get() {
            val pub = Bytes.fromBase64(opkPub) ?: return null
            val priv = Bytes.fromBase64(opkPriv) ?: return null
            return KeyPair(pub, priv)
        }
}

/**
 * Alles wat op het toestel staat, in één blob die met de hardware-sleutel
 * versleuteld is. Er is geen server die dit kan lezen en er is geen herstel.
 */
class Vault(
    val identityPub: String,
    val identityPriv: String,
    val sigPub: String,
    val code: String,
    val accessKey: String,
    val prekeys: PrekeyRecord,
    val contacts: MutableMap<String, Contact> = LinkedHashMap(),
    val sessions: MutableMap<String, String> = LinkedHashMap(),
    var ttlHours: Int = 24,
    var cursor: Int = 0,
    val createdAt: Long = System.currentTimeMillis() / 1000,
    val fingerprint: String = "",
) {
    val identity: KeyPair?
        get() {
            val pub = Bytes.fromBase64(identityPub) ?: return null
            val priv = Bytes.fromBase64(identityPriv) ?: return null
            return KeyPair(pub, priv)
        }

    /** De bundel die de relay publiceert en die in je QR-code staat. */
    val bundleJSON: String
        get() = Json.stringify(
            linkedMapOf(
                "spk" to prekeys.spkPub,
                "opk" to prekeys.opkPub,
                "sig" to prekeys.signature,
                "sigPub" to sigPub,
            )
        )

    val sharePayload: ContactPayload?
        get() {
            val pub = Bytes.fromBase64(identityPub) ?: return null
            val spk = Bytes.fromBase64(prekeys.spkPub) ?: return null
            val opk = Bytes.fromBase64(prekeys.opkPub) ?: return null
            val sig = Bytes.fromBase64(prekeys.signature) ?: return null
            val sigPubBytes = Bytes.fromBase64(sigPub) ?: return null
            return ContactPayload(code, pub, spk, opk, sig, sigPubBytes)
        }

    val ttlMilliseconds: Int
        get() = maxOf(1, ttlHours) * 3_600_000

    // MARK: - Opslag (de app versleutelt dit met de hardware-sleutel)

    fun exportJSON(): String = Json.stringify(
        linkedMapOf(
            "identityPub" to identityPub,
            "identityPriv" to identityPriv,
            "sigPub" to sigPub,
            "code" to code,
            "accessKey" to accessKey,
            "prekeys" to linkedMapOf(
                "spkPub" to prekeys.spkPub,
                "spkPriv" to prekeys.spkPriv,
                "opkPub" to prekeys.opkPub,
                "opkPriv" to prekeys.opkPriv,
                "signature" to prekeys.signature,
            ),
            "contacts" to contacts.mapValues { (_, contact) ->
                linkedMapOf(
                    "code" to contact.code,
                    "identityKey" to contact.identityKey,
                    "signedPrekey" to contact.signedPrekey,
                    "oneTimePrekey" to contact.oneTimePrekey,
                    "signature" to contact.signature,
                    "sigPub" to contact.sigPub,
                    "name" to contact.name,
                    "verifiedFingerprint" to contact.verifiedFingerprint,
                )
            },
            "sessions" to LinkedHashMap(sessions),
            "ttlHours" to ttlHours,
            "cursor" to cursor,
            "createdAt" to createdAt,
            "fingerprint" to fingerprint,
        )
    )

    companion object {
        fun importJSON(json: String): Vault? {
            val root = Json.parseObject(json) ?: return null
            fun text(key: String): String? = root[key] as? String
            val prekeysObject = root["prekeys"] as? Map<*, *> ?: return null
            fun prekey(key: String): String? = prekeysObject[key] as? String

            val vault = Vault(
                identityPub = text("identityPub") ?: return null,
                identityPriv = text("identityPriv") ?: return null,
                sigPub = text("sigPub") ?: return null,
                code = text("code") ?: return null,
                accessKey = text("accessKey") ?: return null,
                prekeys = PrekeyRecord(
                    spkPub = prekey("spkPub") ?: return null,
                    spkPriv = prekey("spkPriv") ?: return null,
                    opkPub = prekey("opkPub") ?: return null,
                    opkPriv = prekey("opkPriv") ?: return null,
                    signature = prekey("signature") ?: return null,
                ),
                ttlHours = root["ttlHours"].asInt() ?: 24,
                cursor = root["cursor"].asInt() ?: 0,
                createdAt = root["createdAt"].asLong() ?: System.currentTimeMillis() / 1000,
                fingerprint = text("fingerprint") ?: "",
            )
            (root["contacts"] as? Map<*, *>)?.forEach { (rawCode, rawContact) ->
                val contactObject = rawContact as? Map<*, *> ?: return@forEach
                val code = contactObject["code"] as? String ?: return@forEach
                vault.contacts[code] = Contact(
                    code = code,
                    identityKey = contactObject["identityKey"] as? String ?: return@forEach,
                    signedPrekey = contactObject["signedPrekey"] as? String ?: return@forEach,
                    oneTimePrekey = contactObject["oneTimePrekey"] as? String ?: return@forEach,
                    signature = contactObject["signature"] as? String ?: return@forEach,
                    sigPub = contactObject["sigPub"] as? String ?: return@forEach,
                    name = contactObject["name"] as? String ?: "",
                    verifiedFingerprint = contactObject["verifiedFingerprint"] as? String ?: "",
                )
            }
            (root["sessions"] as? Map<*, *>)?.forEach { (rawCode, rawSession) ->
                if (rawCode is String && rawSession is String) vault.sessions[rawCode] = rawSession
            }
            return vault
        }

        fun create(): Vault {
            val identity = Keys.generate()
            val bundle = Keys.buildPrekeyBundle(identity)
            val sigPub = bundle.sigPub
            val fingerprint = Bytes.base64(sha256(Bytes.base64(sigPub).toByteArray(Charsets.UTF_8)))
                .take(16)
            return Vault(
                identityPub = Bytes.base64(identity.publicKey),
                identityPriv = Bytes.base64(identity.privateKey),
                sigPub = Bytes.base64(sigPub),
                code = Bytes.base64URL(Bytes.random(9)),
                accessKey = Bytes.base64URL(Bytes.random(36)),
                prekeys = PrekeyRecord(
                    spkPub = Bytes.base64(bundle.signedPrekey.publicKey),
                    spkPriv = Bytes.base64(bundle.signedPrekey.privateKey),
                    opkPub = Bytes.base64(bundle.oneTimePrekey.publicKey),
                    opkPriv = Bytes.base64(bundle.oneTimePrekey.privateKey),
                    signature = Bytes.base64(bundle.signature),
                ),
                fingerprint = fingerprint,
            )
        }

        private fun sha256(data: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(data)
    }
}

/**
 * De cijfers die je via een ander kanaal vergelijkt. Zelfde berekening als de
 * web-client en de iOS-kern, dus een Android-telefoon, een iPhone en een PWA
 * laten hetzelfde nummer zien.
 */
object SafetyNumber {
    fun number(localIdentity: ByteArray, localSigPub: ByteArray, peerIdentity: ByteArray, peerSigPub: ByteArray): String {
        val ids = listOf(Bytes.base64(localIdentity), Bytes.base64(peerIdentity)).sorted().joinToString("|")
        val keys = listOf(Bytes.base64(localSigPub), Bytes.base64(peerSigPub)).sorted().joinToString("|")
        val input = "obscura-safety-v1|$ids|$keys".toByteArray(Charsets.UTF_8)
        val digest = MessageDigest.getInstance("SHA-256").digest(input)
        // De web-client rekent per hex-cijfer (64 nibbles), niet per byte: alleen
        // zo komt er hetzelfde nummer uit als in de PWA.
        val digits = Bytes.hex(digest).map { Character.digit(it, 16) % 10 }.joinToString("").take(60)
        val out = StringBuilder()
        digits.forEachIndexed { index, character ->
            if (index > 0 && index % 5 == 0) out.append(' ')
            out.append(character)
        }
        return out.toString()
    }

    fun fingerprint(number: String): String =
        Bytes.base64(MessageDigest.getInstance("SHA-256").digest(number.toByteArray(Charsets.UTF_8))).take(12)
}
