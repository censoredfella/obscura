package app.obscura

import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.fragment.app.FragmentActivity

class MainActivity : FragmentActivity() {
    private val store by lazy { VaultStore(applicationContext) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Geen schermafdruk in de recente-apps-lijst: de app toont daar geen
        // gesprekken, niet wie je bent en met wie je praat.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }
        setContent {
            ObscuraApp(store, this)
        }
    }

    override fun onStop() {
        super.onStop()
        // Bij naar de achtergrond gaan verdwijnt de sleutel en alle sessies uit
        // het geheugen; terugkomen vraagt opnieuw om je vingerafdruk.
        store.lock()
    }
}
