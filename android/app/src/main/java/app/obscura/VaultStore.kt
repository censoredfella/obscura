package app.obscura

import android.content.Context
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import obscura.core.Bytes
import obscura.core.Contact
import obscura.core.ContactPayload
import obscura.core.CryptoError
import obscura.core.Header
import obscura.core.Json
import obscura.core.RelayClient
import obscura.core.SafetyNumber
import obscura.core.Session
import obscura.core.Vault
import obscura.core.WireFormat
import obscura.core.X3DH
import java.io.File
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class MediaRef(val bytes: ByteArray, val kind: String, val name: String, val mime: String) {
    override fun equals(other: Any?): Boolean = other is MediaRef && bytes.contentEquals(other.bytes)
    override fun hashCode(): Int = bytes.contentHashCode()
}

data class ChatMessage(
    val id: String = UUID.randomUUID().toString(),
    val mine: Boolean,
    val text: String,
    val at: Long = System.currentTimeMillis(),
    val expiresAt: Long,
    val media: MediaRef? = null,
)

data class UiState(
    val locked: Boolean = true,
    val busy: Boolean = false,
    val status: String? = null,
    val relayOnline: Boolean = false,
    val code: String = "",
    val contacts: Map<String, Contact> = emptyMap(),
    val chats: Map<String, List<ChatMessage>> = emptyMap(),
    val ttlHours: Int = 24,
)

/**
 * Alles wat de app nodig heeft: de versleutelde kluis op schijf, de sessies in
 * het geheugen, de relay en de berichten (die nergens bewaard worden).
 *
 * Zelfde werking als de iOS-app en de PWA: één kluis, één code, geen account,
 * geen naam en geen geschiedenis op de relay.
 */
class VaultStore(context: Context) {
    private val appContext = context.applicationContext
    private val keyStore = VaultKeyStore(appContext)
    private val prefs = appContext.getSharedPreferences("obscura", Context.MODE_PRIVATE)
    private val vaultFile = File(appContext.filesDir, "vault.bin")
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val random = SecureRandom()

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    private var dek: ByteArray? = null
    private var vault: Vault? = null
    private var relay: RelayClient? = null
    private val sessions = mutableMapOf<String, Session>()
    private var pollJob: Job? = null

    var relayURL: String
        get() = prefs.getString("relay", DEFAULT_RELAY) ?: DEFAULT_RELAY
        set(value) {
            val clean = value.trim().trimEnd('/')
            prefs.edit().putString("relay", clean).apply()
            relay = RelayClient(clean, vault?.accessKey)
        }

    val hasVault: Boolean get() = keyStore.hasWrappedKey

    // MARK: - Ontgrendelen

    suspend fun unlock(activity: FragmentActivity): Boolean = withContext(Dispatchers.Main) {
        _state.update { it.copy(busy = true, status = null) }
        try {
            val existing = keyStore.hasWrappedKey
            val cipher = if (existing) keyStore.cipherForUnlock() else keyStore.cipherForCreate()
            val authorized = authenticateCipher(
                activity,
                cipher,
                title = "Ontgrendel Obscura",
                subtitle = "Je kluis blijft op dit toestel",
            )
            if (authorized == null) {
                _state.update { it.copy(busy = false, status = "Geannuleerd.") }
                return@withContext false
            }
            val key = if (existing) {
                keyStore.unwrap(authorized)
            } else {
                keyStore.newDek().also { keyStore.wrapAndStore(authorized, it) }
            }
            dek = key
            openVault()
            val current = vault ?: return@withContext false
            sessions.clear()
            current.sessions.forEach { (code, json) -> Session.importJSON(json)?.let { sessions[code] = it } }
            relay = RelayClient(relayURL, current.accessKey)
            register()
            _state.update {
                it.copy(
                    locked = false,
                    busy = false,
                    code = current.code,
                    contacts = current.contacts.toMap(),
                    ttlHours = current.ttlHours,
                    status = null,
                )
            }
            startPolling()
            true
        } catch (error: Exception) {
            _state.update { it.copy(busy = false, status = messageFor(error)) }
            false
        }
    }

    fun lock() {
        pollJob?.cancel()
        pollJob = null
        dek?.fill(0)
        dek = null
        vault = null
        relay = null
        sessions.clear()
        _state.value = UiState(ttlHours = _state.value.ttlHours)
    }

    // MARK: - Kluis opslaan

    private fun openVault() {
        val key = dek ?: return
        if (vaultFile.exists() && vaultFile.length() > 0) {
            val data = aesOpen(key, vaultFile.readBytes())
            vault = Vault.importJSON(String(data, Charsets.UTF_8))
        } else {
            val created = Vault.create()
            vault = created
            saveNow()
        }
    }

    private fun saveNow() {
        val current = vault ?: return
        val key = dek ?: return
        current.sessions.clear()
        current.sessions.putAll(sessions.mapValues { it.value.exportJSON() })
        val plain = current.exportJSON().toByteArray(Charsets.UTF_8)
        vaultFile.writeBytes(aesSeal(key, plain))
    }

    private fun register() {
        val connection = relay ?: return
        val current = vault ?: return
        val pubkey = Bytes.fromBase64(current.identityPub) ?: return
        scope.launch {
            try {
                connection.register(current.code, current.accessKey, pubkey, current.bundleJSON)
                _state.update { it.copy(relayOnline = true) }
            } catch (error: Exception) {
                _state.update { it.copy(relayOnline = false, status = "Relay niet bereikbaar.") }
            }
        }
    }

    // MARK: - Ophalen

    private fun startPolling() {
        pollJob?.cancel()
        pollJob = scope.launch {
            while (isActive) {
                pollOnce()
                delay(2_500)
            }
        }
    }

    private suspend fun pollOnce() {
        val connection = relay ?: return
        val current = vault ?: return
        try {
            val (messages, cursor) = withContext(Dispatchers.IO) { connection.fetch(current.cursor) }
            _state.update { it.copy(relayOnline = true) }
            for (message in messages) {
                val header = Header.parse(message.header) ?: continue
                val blob = Bytes.fromBase64(message.blob) ?: continue
                val hit = decryptAny(header, blob) ?: continue
                handle(hit.first, hit.second)
            }
            if (cursor != current.cursor) {
                current.cursor = cursor
                saveNow()
            }
            prune()
        } catch (error: Exception) {
            _state.update { it.copy(relayOnline = false) }
        }
    }

    /**
     * De relay weet niet wie het bericht stuurde, dus proberen we het op kopieën
     * van alle sessies. Past het nergens, dan kan het een eerste bericht zijn:
     * dan maken we de responder-kant van de handshake.
     */
    private fun decryptAny(header: Header, blob: ByteArray): Pair<String, String>? {
        for ((code, session) in sessions.toList()) {
            val clone = session.clone()
            val plain = runCatching { clone.decryptText(header, blob) }.getOrNull() ?: continue
            sessions[code] = clone
            saveNow()
            return code to plain
        }
        val current = vault ?: return null
        for ((code, contact) in current.contacts.toList()) {
            if (sessions.containsKey(code)) continue
            val bundle = contact.bundle ?: continue
            val identity = Bytes.fromBase64(contact.identityKey) ?: continue
            val responder = runCatching {
                X3DH.responder(bundle, identity, header.dh)
            }.getOrNull() ?: continue
            val plain = runCatching { responder.decryptText(header, blob) }.getOrNull() ?: continue
            sessions[code] = responder
            saveNow()
            return code to plain
        }
        return null
    }

    private fun prune() {
        val now = System.currentTimeMillis()
        _state.update { state ->
            state.copy(chats = state.chats.mapValues { (_, messages) -> messages.filter { it.expiresAt > now } })
        }
    }

    // MARK: - Versturen

    suspend fun send(code: String, text: String) {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return
        val connection = relay ?: return
        val current = vault ?: return
        val session = ensureSession(code)
        if (session == null) {
            _state.update { it.copy(status = "Nog geen sessie met dit contact.") }
            return
        }
        try {
            val (header, blob) = session.encrypt(trimmed)
            withContext(Dispatchers.IO) {
                connection.send(to = code, header = header, blob = blob, ttlMs = current.ttlMilliseconds)
            }
            saveNow()
            append(code, ChatMessage(mine = true, text = trimmed, expiresAt = expiry()))
        } catch (error: Exception) {
            _state.update { it.copy(status = "Versturen mislukt: ${error.message}") }
        }
    }

    private suspend fun ensureSession(code: String): Session? {
        sessions[code]?.let { return it }
        val current = vault ?: return null
        val contact = current.contacts[code] ?: return null
        val bundle = contact.bundle ?: return null
        val identity = current.identity ?: return null
        // Alleen de app met de laagste code start de handshake; de andere kant
        // wacht op het eerste bericht. Zo ontstaan er nooit twee sessies.
        if (current.code >= code) return null
        return try {
            val session = X3DH.initiator(identity, bundle)
            sessions[code] = session
            saveNow()
            val (header, blob) = session.encrypt("\u0000HS")
            withContext(Dispatchers.IO) {
                relay?.send(to = code, header = header, blob = blob, ttlMs = current.ttlMilliseconds)
            }
            session
        } catch (error: Exception) {
            _state.update { it.copy(status = "Kon geen sessie maken: ${error.message}") }
            null
        }
    }

    private suspend fun handle(code: String, text: String) {
        if (text == "\u0000HS") return
        val envelope = if (text.startsWith("{")) Json.parseObject(text) else null
        val type = envelope?.get("t") as? String
        if (envelope != null && (type == "media" || type == "memo")) {
            receiveMedia(code, envelope)
            return
        }
        append(code, ChatMessage(mine = false, text = text, expiresAt = expiry()))
    }

    // MARK: - Foto's, spraakberichten en bestanden

    suspend fun sendAttachment(code: String, data: ByteArray, mime: String, kind: String, name: String) {
        val connection = relay ?: return
        val current = vault ?: return
        if (data.size > MAX_UPLOAD) {
            _state.update { it.copy(status = "Te groot (max 8 MB).") }
            return
        }
        val session = ensureSession(code) ?: return
        try {
            val key = ByteArray(32).also { random.nextBytes(it) }
            val iv = ByteArray(12).also { random.nextBytes(it) }
            val sealed = aesSeal(key, iv, padBytes(data))
            val blobId = withContext(Dispatchers.IO) {
                connection.uploadBlob(to = code, data = sealed, ttlMs = current.ttlMilliseconds)
            }
            val envelope = Json.stringify(
                linkedMapOf(
                    "t" to "media",
                    "kind" to kind,
                    "blobId" to blobId,
                    "iv" to iv.map { it.toInt() and 0xff },
                    "mime" to mime,
                    "name" to name.take(60),
                    "key" to Bytes.base64(key),
                    "plen" to data.size,
                ),
            )
            val (header, blob) = session.encrypt(envelope)
            withContext(Dispatchers.IO) {
                connection.send(to = code, header = header, blob = blob, ttlMs = current.ttlMilliseconds)
            }
            saveNow()
            append(
                code,
                ChatMessage(
                    mine = true,
                    text = label(kind, name),
                    expiresAt = expiry(),
                    media = MediaRef(data, kind, name, mime),
                ),
            )
        } catch (error: Exception) {
            _state.update { it.copy(status = "Versturen mislukt: ${error.message}") }
        }
    }

    private suspend fun receiveMedia(code: String, envelope: Map<String, Any?>) {
        val connection = relay ?: return
        val blobId = envelope["blobId"] as? String ?: return
        val rawKey = (envelope["key"] as? String)?.let { Bytes.fromBase64(it) } ?: return
        val iv = (envelope["iv"] as? List<*>)?.map { (it as? Number)?.toInt()?.toByte() ?: 0 }?.toByteArray()
            ?: return
        if (iv.size != 12) return
        val sealed = runCatching { withContext(Dispatchers.IO) { connection.downloadBlob(blobId) } }.getOrNull()
            ?: return
        val plain = runCatching { aesOpen(rawKey, iv, sealed) }.getOrNull() ?: run {
            _state.update { it.copy(status = "Bijlage kon niet worden ontsleuteld.") }
            return
        }
        val length = (envelope["plen"] as? Number)?.toInt() ?: plain.size
        val body = plain.copyOfRange(0, maxOf(0, minOf(length, plain.size)))
        val kind = envelope["kind"] as? String ?: "file"
        val mime = envelope["mime"] as? String ?: "application/octet-stream"
        val name = envelope["name"] as? String ?: "bijlage"
        append(
            code,
            ChatMessage(
                mine = false,
                text = label(kind, name),
                expiresAt = expiry(),
                media = MediaRef(body, kind, name, mime),
            ),
        )
    }

    /** Zelfde grootteklassen als de web-client: de relay ziet niet hoe groot je bestand echt is. */
    private fun padBytes(data: ByteArray): ByteArray {
        val size = PAD_STEPS.firstOrNull { data.size <= it } ?: PAD_STEPS.last()
        val out = ByteArray(size)
        data.copyInto(out)
        return out
    }

    private fun label(kind: String, name: String): String = when (kind) {
        "image" -> "📷 Foto"
        "memo" -> "🎙 Spraakbericht"
        else -> "📎 " + name.ifEmpty { "Bestand" }
    }

    // MARK: - Contacten

    suspend fun addContact(text: String): String? {
        val payload = ContactPayload.decode(text) ?: return "Deze code is niet leesbaar."
        val current = vault ?: return null
        if (payload.code == current.code) return "Dat is je eigen code."
        val contact = Contact.from(payload) ?: return "De handtekening op deze code klopt niet — niet toegevoegd."
        val existing = current.contacts[contact.code]
        if (existing != null && existing.identityKey != contact.identityKey) {
            return "De sleutel van dit contact is veranderd. Voeg alleen toe als je zeker weet dat het klopt."
        }
        val merged = contact.copy(
            name = existing?.name ?: contact.name,
            verifiedFingerprint = existing?.verifiedFingerprint ?: "",
        )
        current.contacts[contact.code] = merged
        saveNow()
        _state.update { it.copy(contacts = current.contacts.toMap(), status = "Toegevoegd: ${merged.displayName}") }
        // Laat de ander weten dat je bestaat, zodat hij jou kan accepteren.
        runCatching {
            withContext(Dispatchers.IO) {
                relay?.sendSignal(to = contact.code, data = "hello", push = true, ttlMs = 7 * 24 * 3_600_000)
            }
        }
        return null
    }

    fun renameContact(code: String, name: String) {
        val current = vault ?: return
        val contact = current.contacts[code] ?: return
        current.contacts[code] = contact.copy(name = name.trim().take(40))
        saveNow()
        _state.update { it.copy(contacts = current.contacts.toMap()) }
    }

    fun safetyNumber(code: String): String? {
        val current = vault ?: return null
        val myIdentity = Bytes.fromBase64(current.identityPub) ?: return null
        val mySig = Bytes.fromBase64(current.sigPub) ?: return null
        val contact = current.contacts[code] ?: return null
        val theirIdentity = Bytes.fromBase64(contact.identityKey) ?: return null
        val theirSig = Bytes.fromBase64(contact.sigPub) ?: return null
        return SafetyNumber.number(myIdentity, mySig, theirIdentity, theirSig)
    }

    fun fingerprintOf(code: String): String? = safetyNumber(code)?.let { SafetyNumber.fingerprint(it) }

    fun setVerified(code: String, fingerprint: String?) {
        val current = vault ?: return
        val contact = current.contacts[code] ?: return
        current.contacts[code] = contact.copy(verifiedFingerprint = fingerprint ?: "")
        saveNow()
        _state.update { it.copy(contacts = current.contacts.toMap()) }
    }

    fun myPayload(): String? = vault?.sharePayload?.encoded()

    fun setTtlHours(hours: Int) {
        val current = vault ?: return
        current.ttlHours = hours.coerceIn(1, 168)
        saveNow()
        _state.update { it.copy(ttlHours = current.ttlHours) }
    }

    fun deleteContact(code: String) {
        val current = vault ?: return
        current.contacts.remove(code)
        current.sessions.remove(code)
        sessions.remove(code)
        saveNow()
        _state.update { it.copy(contacts = current.contacts.toMap(), chats = it.chats - code) }
    }

    // MARK: - Wissen

    suspend fun wipe() {
        pollJob?.cancelAndJoin()
        pollJob = null
        runCatching { vaultFile.delete() }
        keyStore.deleteAll()
        dek?.fill(0)
        dek = null
        vault = null
        relay = null
        sessions.clear()
        _state.value = UiState()
    }

    // MARK: - Hulpjes

    private fun append(code: String, message: ChatMessage) {
        _state.update { state ->
            state.copy(chats = state.chats + (code to ((state.chats[code] ?: emptyList()) + message)))
        }
    }

    private fun expiry(): Long = System.currentTimeMillis() + MESSAGE_LIFETIME

    private fun aesSeal(key: ByteArray, plaintext: ByteArray): ByteArray {
        val iv = ByteArray(12).also { random.nextBytes(it) }
        return iv + aesSeal(key, iv, plaintext)
    }

    private fun aesSeal(key: ByteArray, iv: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        return cipher.doFinal(plaintext)
    }

    private fun aesOpen(key: ByteArray, sealed: ByteArray): ByteArray {
        require(sealed.size > 12 + 16) { "de kluis is beschadigd" }
        return aesOpen(key, sealed.copyOfRange(0, 12), sealed.copyOfRange(12, sealed.size))
    }

    private fun aesOpen(key: ByteArray, iv: ByteArray, sealed: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        return cipher.doFinal(sealed)
    }

    private fun messageFor(error: Exception): String = when (error) {
        is CryptoError -> "Ontgrendelen mislukt: ${error.message}"
        else -> "Ontgrendelen mislukt: ${error.message ?: "onbekende fout"}"
    }

    companion object {
        const val DEFAULT_RELAY = "https://obscura-mzc4.onrender.com"
        private const val MESSAGE_LIFETIME = 24 * 3_600_000L
        private const val MAX_UPLOAD = 8 * 1024 * 1024
        private val PAD_STEPS = listOf(64, 128, 256, 512, 1024, 2048, 4096, 8192).map { it * 1024 }
    }
}
