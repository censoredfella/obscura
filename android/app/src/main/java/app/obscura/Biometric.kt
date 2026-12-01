package app.obscura

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.suspendCancellableCoroutine
import javax.crypto.Cipher
import kotlin.coroutines.resume

/**
 * Vraagt om jouw vingerafdruk of gezicht en geeft de cipher terug die daarbij
 * door de hardware is vrijgegeven. Zonder die vrijgave kan de cipher niets
 * ontsleutelen — de app kan de kluissleutel dus niet "stiekem" gebruiken.
 *
 * `BIOMETRIC_STRONG or DEVICE_CREDENTIAL`: op GrapheneOS werkt dit met de
 * vingerafdruklezer; valt die uit, dan kun je altijd nog met je toestelcode
 * verder, zodat je jezelf nooit buitensluit.
 */
suspend fun authenticateCipher(
    activity: FragmentActivity,
    cipher: Cipher,
    title: String,
    subtitle: String,
): Cipher? = suspendCancellableCoroutine { continuation ->
    val executor = ContextCompat.getMainExecutor(activity)
    val prompt = BiometricPrompt(
        activity,
        executor,
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (continuation.isActive) continuation.resume(result.cryptoObject?.cipher ?: cipher)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (continuation.isActive) continuation.resume(null)
            }
        },
    )
    val promptInfo = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle(subtitle)
        .setAllowedAuthenticators(
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL,
        )
        .build()
    prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
}

/** Of dit toestel überhaupt een ontgrendeling heeft die de app kan gebruiken. */
fun canAuthenticate(activity: FragmentActivity): Boolean =
    BiometricManager.from(activity).canAuthenticate(
        BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL,
    ) == BiometricManager.BIOMETRIC_SUCCESS
