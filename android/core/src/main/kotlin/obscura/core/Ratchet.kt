package obscura.core

enum class Role { Initiator, Responder }

/**
 * De Double Ratchet-staat. Eén per contact, op het toestel opgeslagen in de
 * versleutelde kluis; nooit op de server.
 */
class RatchetState(
    var rk: ByteArray,
    var dhs: KeyPair,
    var dhr: ByteArray?,
) {
    var cks: ByteArray? = null
    var ckr: ByteArray? = null
    var ns: Long = 0
    var nr: Long = 0
    var pn: Long = 0

    /** Invoegvolgorde, zodat bij de bovengrens de oudste sleutel verdwijnt. */
    val skipped: LinkedHashMap<String, ByteArray> = LinkedHashMap()
}

object Ratchet {
    /**
     * Per keten hooguit 1000 berichten overslaan; over de hele sessie nooit meer
     * dan 2000 bewaarde sleutels. Zonder die tweede grens kan iemand die veel
     * berichten laat aankomen maar er geen enkele opent het geheugen laten
     * vollopen.
     */
    const val maxSkip = 1000
    const val maxSkippedTotal = 2000

    fun initial(sharedSecret: ByteArray, role: Role, own: KeyPair, their: ByteArray): RatchetState {
        val state = RatchetState(rk = sharedSecret, dhs = own, dhr = their)
        val (rk, ck) = KDF.ratchet(state.rk, Keys.dh(state.dhs, their))
        state.rk = rk
        if (role == Role.Initiator) state.cks = ck else state.ckr = ck
        return state
    }

    fun encrypt(state: RatchetState, plaintext: ByteArray, associatedData: ByteArray): Pair<Header, ByteArray> {
        if (state.cks == null) {
            val dhr = state.dhr ?: throw CryptoError.InvalidKey
            state.dhs = Keys.generate()
            val (rk, ck) = KDF.ratchet(state.rk, Keys.dh(state.dhs, dhr))
            state.rk = rk
            state.cks = ck
            state.pn = state.ns
            state.ns = 0
        }
        val cks = state.cks ?: throw CryptoError.InvalidKey
        val (nextCk, mk) = KDF.chain(cks)
        state.cks = nextCk
        val header = Header(state.dhs.publicKey, state.pn, state.ns)
        val nonce = Bytes.random(WireFormat.nonceLength)
        val sealed = Aead.seal(
            key = mk,
            nonce = nonce,
            plaintext = WireFormat.pad(plaintext),
            aad = Bytes.concat(associatedData, header.encoded),
        )
        state.ns += 1
        return header to Bytes.concat(nonce, sealed)
    }

    fun decrypt(state: RatchetState, header: Header, ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
        if (ciphertext.size != WireFormat.bucket) throw CryptoError.BadCiphertext
        val mk = takeSkipped(state, header) ?: deriveChainKey(state, header)
        val nonce = ciphertext.copyOfRange(0, WireFormat.nonceLength)
        val sealed = ciphertext.copyOfRange(WireFormat.nonceLength, ciphertext.size)
        return Aead.open(
            key = mk,
            nonce = nonce,
            sealed = sealed,
            aad = Bytes.concat(associatedData, header.encoded),
        ).let { WireFormat.unpad(it) }
    }

    private fun takeSkipped(state: RatchetState, header: Header): ByteArray? =
        state.skipped.remove("${Bytes.hex(header.dh)}:${header.n}")

    private fun skipMessageKeys(state: RatchetState, until: Long) {
        val ckr = state.ckr ?: return
        if (state.nr + maxSkip < until) throw CryptoError.TooManySkipped
        var chain = ckr
        while (state.nr < until) {
            val (next, mk) = KDF.chain(chain)
            chain = next
            state.skipped["${Bytes.hex(state.dhr ?: ByteArray(0))}:${state.nr}"] = mk
            while (state.skipped.size > maxSkippedTotal) {
                val oldest = state.skipped.keys.firstOrNull() ?: break
                state.skipped.remove(oldest)
            }
            state.nr += 1
        }
        state.ckr = chain
    }

    private fun deriveChainKey(state: RatchetState, header: Header): ByteArray {
        val currentDh = state.dhr
        if (currentDh == null || !header.dh.contentEquals(currentDh)) {
            skipMessageKeys(state, header.pn)
            state.pn = state.ns
            state.ns = 0
            state.nr = 0
            state.dhr = header.dh
            val recv = KDF.ratchet(state.rk, Keys.dh(state.dhs, header.dh))
            state.rk = recv.first
            state.ckr = recv.second
            state.dhs = Keys.generate()
            val send = KDF.ratchet(state.rk, Keys.dh(state.dhs, header.dh))
            state.rk = send.first
            state.cks = send.second
        }
        skipMessageKeys(state, header.n)
        val ckr = state.ckr ?: throw CryptoError.InvalidKey
        val (next, mk) = KDF.chain(ckr)
        state.ckr = next
        state.nr += 1
        return mk
    }
}
