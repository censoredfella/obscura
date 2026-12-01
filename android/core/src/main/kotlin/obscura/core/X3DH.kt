package obscura.core

/**
 * Een live sessie: de ratchetstaat plus de X3DH-binding en de signeersleutel van
 * de ander (die laatste is wat je in de safety number vergelijkt).
 */
class Session internal constructor(
    val state: RatchetState,
    val associatedData: ByteArray,
    val sigPub: ByteArray,
) {
    fun encrypt(text: String): Pair<Header, ByteArray> =
        encrypt(text.toByteArray(Charsets.UTF_8))

    fun encrypt(bytes: ByteArray): Pair<Header, ByteArray> =
        Ratchet.encrypt(state, bytes, associatedData)

    fun decrypt(header: Header, ciphertext: ByteArray): ByteArray =
        Ratchet.decrypt(state, header, ciphertext, associatedData)

    fun decryptText(header: Header, ciphertext: ByteArray): String =
        decrypt(header, ciphertext).toString(Charsets.UTF_8)

    // MARK: - Opslaan van sessies (versleuteld, op het toestel)

    fun exportJSON(): String {
        val skipped = state.skipped.map { (key, value) -> listOf(key, Bytes.base64(value)) }
        return Json.stringify(
            linkedMapOf(
                "ad" to Bytes.base64(associatedData),
                "sigPub" to Bytes.base64(sigPub),
                "rk" to Bytes.base64(state.rk),
                "cks" to state.cks?.let { Bytes.base64(it) },
                "ckr" to state.ckr?.let { Bytes.base64(it) },
                "dhs" to mapOf(
                    "pub" to Bytes.base64(state.dhs.publicKey),
                    "priv" to Bytes.base64(state.dhs.privateKey),
                ),
                "dhr" to state.dhr?.let { Bytes.base64(it) },
                "ns" to state.ns,
                "nr" to state.nr,
                "pn" to state.pn,
                "skipped" to skipped,
            )
        )
    }

    /** Een kopie, om een bericht tegen meerdere contacten te proberen. */
    fun clone(): Session = importJSON(exportJSON()) ?: this

    companion object {
        fun importJSON(json: String): Session? {
            val root = Json.parseObject(json) ?: return null
            val ad = (root["ad"] as? String)?.let { Bytes.fromBase64(it) } ?: return null
            val sigPub = (root["sigPub"] as? String)?.let { Bytes.fromBase64(it) } ?: return null
            val rk = (root["rk"] as? String)?.let { Bytes.fromBase64(it) } ?: return null
            val dhsObject = root["dhs"] as? Map<*, *> ?: return null
            val dhsPub = (dhsObject["pub"] as? String)?.let { Bytes.fromBase64(it) } ?: return null
            val dhsPriv = (dhsObject["priv"] as? String)?.let { Bytes.fromBase64(it) } ?: return null

            val state = RatchetState(rk = rk, dhs = KeyPair(dhsPub, dhsPriv), dhr = null)
            state.cks = (root["cks"] as? String)?.let { Bytes.fromBase64(it) }
            state.ckr = (root["ckr"] as? String)?.let { Bytes.fromBase64(it) }
            state.dhr = (root["dhr"] as? String)?.let { Bytes.fromBase64(it) }
            state.ns = root["ns"].asLong() ?: 0
            state.nr = root["nr"].asLong() ?: 0
            state.pn = root["pn"].asLong() ?: 0
            (root["skipped"] as? List<*>)?.forEach { entry ->
                val pair = entry as? List<*> ?: return@forEach
                if (pair.size == 2) {
                    val key = pair[0] as? String ?: return@forEach
                    val value = (pair[1] as? String)?.let { Bytes.fromBase64(it) } ?: return@forEach
                    state.skipped[key] = value
                }
            }
            return Session(state, ad, sigPub)
        }
    }
}

object X3DH {
    /**
     * De handshake. De initiator gebruikt de bundel van de ander (die hij uit de
     * QR-code of van de relay heeft en waarvan de handtekening klopt); de
     * ontvanger gebruikt zijn eigen prekeys.
     */
    fun initiator(identity: KeyPair, bundle: Keys.PrekeyBundle): Session {
        if (!Keys.verifyPrekeyBundle(bundle)) throw CryptoError.InvalidBundle
        val ephemeral = Keys.generate()
        val ikm = Bytes.concat(
            Keys.dh(identity, bundle.signedPrekey.publicKey),
            Keys.dh(ephemeral, bundle.identityKey.publicKey),
            Keys.dh(ephemeral, bundle.signedPrekey.publicKey),
            Keys.dh(ephemeral, bundle.oneTimePrekey.publicKey),
        )
        val shared = KDF.hkdf(
            ikm = ikm,
            salt = KDF.zeros(32),
            info = Bytes.concat(
                "Obscura X3DH".toByteArray(Charsets.UTF_8),
                identity.publicKey,
                bundle.identityKey.publicKey,
            ),
            length = 32,
        )
        val ad = Bytes.concat(identity.publicKey, bundle.identityKey.publicKey)
        val state = Ratchet.initial(
            sharedSecret = shared,
            role = Role.Initiator,
            own = ephemeral,
            their = bundle.signedPrekey.publicKey,
        )
        return Session(state, ad, bundle.sigPub)
    }

    fun responder(
        bundle: Keys.PrekeyBundle,
        initiatorIdentity: ByteArray,
        initiatorEphemeral: ByteArray,
    ): Session {
        val ikm = Bytes.concat(
            Keys.dh(bundle.signedPrekey, initiatorIdentity),
            Keys.dh(bundle.identityKey, initiatorEphemeral),
            Keys.dh(bundle.signedPrekey, initiatorEphemeral),
            Keys.dh(bundle.oneTimePrekey, initiatorEphemeral),
        )
        val shared = KDF.hkdf(
            ikm = ikm,
            salt = KDF.zeros(32),
            info = Bytes.concat(
                "Obscura X3DH".toByteArray(Charsets.UTF_8),
                initiatorIdentity,
                bundle.identityKey.publicKey,
            ),
            length = 32,
        )
        val ad = Bytes.concat(initiatorIdentity, bundle.identityKey.publicKey)
        val state = Ratchet.initial(
            sharedSecret = shared,
            role = Role.Responder,
            own = bundle.signedPrekey,
            their = initiatorEphemeral,
        )
        return Session(state, ad, ByteArray(0))
    }

    /**
     * De header van het eerste bericht bevat de efemere sleutel van de
     * initiator; die hebben we nodig om de sessie af te ronden.
     */
    fun responderEphemeral(initialHeader: Header): ByteArray = initialHeader.dh
}
