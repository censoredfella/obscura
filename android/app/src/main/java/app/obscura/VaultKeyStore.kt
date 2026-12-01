package app.obscura

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * De kluissleutel, opgeslagen in de hardware van de telefoon.
 *
 * Er is geen PIN en niets om te raden: de app maakt één random datumsleutel
 * (DEK) van 32 bytes, en die wordt verpakt door een AES-256-GCM-sleutel in de
 * Android Keystore. Die keystore-sleutel is alleen te gebruiken na jouw
 * vingerafdruk of gezicht (of de toestelcode), en alleen op dit toestel: hij
 * verlaat de hardware nooit en zit in geen enkele back-up (`allowBackup=false`).
 *
 * Waarom een DEK en niet direct de kluis met de keystore-sleutel: dan zou elke
 * keer dat er iets verandert opnieuw om je vingerafdruk gevraagd worden. Nu
 * vraagt de app er één keer om bij het ontgrendelen, precies als op iOS.
 *
 * StrongBox wordt gebruikt als het toestel het heeft (eigen beveiligingschip);
 * anders valt de app terug op de TEE van de processor.
 */
class VaultKeyStore(private val context: Context) {
    private val prefs = context.getSharedPreferences("obscura-key", Context.MODE_PRIVATE)
    private val keyStore: KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }
    private val dekFile = File(context.filesDir, "vault.dek")
    private val random = SecureRandom()

    val hasWrappedKey: Boolean get() = dekFile.exists()

    /** Cipher om de bewaarde DEK te ontsleutelen. Pas bruikbaar na biometrie. */
    fun cipherForUnlock(): Cipher {
        val wrapped = dekFile.readBytes()
        require(wrapped.size > IV_LENGTH + TAG_LENGTH) { "de bewaarde sleutel is beschadigd" }
        val iv = wrapped.copyOfRange(0, IV_LENGTH)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, existingKey(), GCMParameterSpec(TAG_BITS, iv))
        return cipher
    }

    /** Cipher om een nieuwe DEK te verpakken. Pas bruikbaar na biometrie. */
    fun cipherForCreate(): Cipher {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, ensureKey())
        return cipher
    }

    /** Alleen aanroepen met de cipher die de biometrie heeft vrijgegeven. */
    fun unwrap(cipher: Cipher): ByteArray {
        val wrapped = dekFile.readBytes()
        val body = wrapped.copyOfRange(IV_LENGTH, wrapped.size)
        val dek = cipher.doFinal(body)
        require(dek.size == 32) { "onverwachte sleutellengte" }
        return dek
    }

    fun wrapAndStore(cipher: Cipher, dek: ByteArray) {
        val sealed = cipher.doFinal(dek)
        dekFile.writeBytes(cipher.iv.copyOfRange(0, IV_LENGTH) + sealed)
    }

    fun newDek(): ByteArray = ByteArray(32).also { random.nextBytes(it) }

    fun deleteAll() {
        runCatching { dekFile.delete() }
        prefs.getString(ALIAS, null)?.let { alias ->
            runCatching { keyStore.deleteEntry(alias) }
        }
        prefs.edit().remove(ALIAS).apply()
    }

    private fun existingKey(): SecretKey {
        val alias = prefs.getString(ALIAS, null)
            ?: throw IllegalStateException("geen kluissleutel op dit toestel")
        return (keyStore.getEntry(alias, null) as? KeyStore.SecretKeyEntry)?.secretKey
            ?: throw IllegalStateException("de kluissleutel is niet meer beschikbaar")
    }

    private fun ensureKey(): SecretKey {
        val existing = prefs.getString(ALIAS, null)
        if (existing != null) {
            (keyStore.getEntry(existing, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        }
        val alias = existing ?: "obscura-vault-" + UUID.randomUUID()
        prefs.edit().putString(ALIAS, alias).apply()
        return try {
            generate(alias, strongBox = true)
        } catch (error: Exception) {
            // Geen StrongBox op dit toestel (of de chip weigert): TEE is ook
            // hardware, alleen zonder aparte beveiligingschip.
            generate(alias, strongBox = false)
        }
    }

    private fun generate(alias: String, strongBox: Boolean): SecretKey {
        val builder = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
            )
        if (strongBox) builder.setIsStrongBoxBacked(true)
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        generator.init(builder.build())
        return generator.generateKey()
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val ALIAS = "vaultKeyAlias"
        const val IV_LENGTH = 12
        const val TAG_LENGTH = 16
        const val TAG_BITS = 128
    }
}
