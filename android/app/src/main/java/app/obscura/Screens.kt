package app.obscura

import android.graphics.BitmapFactory
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.launch

@Composable
fun ObscuraTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = Color(0xFF8FD6C4),
            onPrimary = Color(0xFF06231D),
            secondary = Color(0xFF9CB8B0),
            background = Color(0xFF0B0F0E),
            onBackground = Color(0xFFE3EAE7),
            surface = Color(0xFF121A18),
            onSurface = Color(0xFFE3EAE7),
            surfaceVariant = Color(0xFF1B2624),
            onSurfaceVariant = Color(0xFFB4C4BF),
        ),
        content = content,
    )
}

@Composable
fun ObscuraApp(store: VaultStore, activity: FragmentActivity) {
    val state by store.state.collectAsStateWithLifecycle()
    ObscuraTheme {
        Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            if (state.locked) {
                LockScreen(store, state, activity)
            } else {
                UnlockedApp(store, state)
            }
        }
    }
}

// MARK: - Ontgrendelen

@Composable
fun LockScreen(store: VaultStore, state: UiState, activity: FragmentActivity) {
    val scope = rememberCoroutineScope()
    val usable = remember { canAuthenticate(activity) }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(28.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("Obscura", style = MaterialTheme.typography.headlineLarge)
        Spacer(Modifier.height(12.dp))
        Text(
            if (state.code.isEmpty()) {
                "Alles wat je stuurt en bewaart is versleuteld. De sleutel zit in de hardware van dit toestel en komt vrij met je vingerafdruk of gezicht."
            } else {
                "Je kluis opent met je vingerafdruk of gezicht. Zonder dat komt niemand erbij — ook jij niet."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(28.dp))
        if (!usable) {
            Text(
                "Dit toestel heeft geen vingerafdruk of schermvergrendeling die de app kan gebruiken. Stel er eerst een in bij de beveiliging van je toestel.",
                color = MaterialTheme.colorScheme.error,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(16.dp))
        }
        Button(
            onClick = { scope.launch { store.unlock(activity) } },
            enabled = usable && !state.busy,
        ) {
            Text(if (state.busy) "Bezig…" else "Ontgrendel")
        }
        if (state.busy) {
            Spacer(Modifier.height(16.dp))
            CircularProgressIndicator(modifier = Modifier.size(24.dp))
        }
        state.status?.let { message ->
            Spacer(Modifier.height(16.dp))
            Text(message, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        }
    }
}

// MARK: - Ontgrendelde app

private sealed interface Screen {
    data object Chats : Screen
    data object Add : Screen
    data object Settings : Screen
    data class Conversation(val code: String) : Screen
}

@Composable
fun UnlockedApp(store: VaultStore, state: UiState) {
    var screen by remember { mutableStateOf<Screen>(Screen.Chats) }
    when (val current = screen) {
        is Screen.Chats -> ChatsScreen(
            state = state,
            onOpen = { screen = Screen.Conversation(it) },
            onAdd = { screen = Screen.Add },
            onSettings = { screen = Screen.Settings },
        )
        is Screen.Conversation -> ConversationScreen(
            store = store,
            state = state,
            code = current.code,
            onBack = { screen = Screen.Chats },
        )
        is Screen.Add -> AddContactScreen(store, state, onBack = { screen = Screen.Chats })
        is Screen.Settings -> SettingsScreen(
            store = store,
            state = state,
            onLock = { store.lock(); screen = Screen.Chats },
            onBack = { screen = Screen.Chats },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatsScreen(state: UiState, onOpen: (String) -> Unit, onAdd: () -> Unit, onSettings: () -> Unit) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Obscura") },
                actions = {
                    TextButton(onClick = onAdd) { Text("Contact") }
                    TextButton(onClick = onSettings) { Text("Instellingen") }
                },
            )
        },
    ) { padding ->
        val contacts = state.contacts.values.sortedBy { it.displayName }
        Column(modifier = Modifier.padding(padding).fillMaxSize()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .background(
                            if (state.relayOnline) Color(0xFF58C39F) else Color(0xFF8A6A3A),
                            RoundedCornerShape(50),
                        ),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    if (state.relayOnline) "Relay bereikbaar" else "Relay niet bereikbaar — berichten wachten",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.weight(1f))
                Text(
                    "jouw code " + state.code.take(6).uppercase(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            HorizontalDivider()
            if (contacts.isEmpty()) {
                Text(
                    "Nog geen contacten. Voeg iemand toe met de code uit zijn app of met de QR-code.",
                    modifier = Modifier.padding(20.dp),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                LazyColumn(modifier = Modifier.fillMaxSize()) {
                    items(contacts, key = { it.code }) { contact ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 20.dp, vertical = 14.dp),
                        ) {
                            Text(contact.displayName, style = MaterialTheme.typography.titleMedium)
                            Text(
                                if (contact.verifiedFingerprint.isEmpty()) {
                                    "Nog niet vergeleken — open het gesprek om de cijfers te controleren"
                                } else {
                                    "Sleutel vergeleken"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(Modifier.height(6.dp))
                            TextButton(onClick = { onOpen(contact.code) }) { Text("Open gesprek") }
                        }
                        HorizontalDivider()
                    }
                }
            }
            state.status?.let { message ->
                Text(
                    message,
                    modifier = Modifier.padding(16.dp),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConversationScreen(store: VaultStore, state: UiState, code: String, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    var draft by remember { mutableStateOf("") }
    var showSafety by remember { mutableStateOf(false) }
    var picked by remember { mutableStateOf<Pair<String, ByteArray>?>(null) }
    val messages = state.chats[code] ?: emptyList()
    val listState = rememberLazyListState()
    val contact = state.contacts[code]

    val context = LocalContext.current
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        val resolver = context.contentResolver
        scope.launch { picked = readAttachment(resolver, uri) }
    }

    LaunchedEffect(picked) {
        val payload = picked ?: return@LaunchedEffect
        picked = null
        store.sendAttachment(code, payload.second, "image/jpeg", "image", payload.first)
    }

    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) listState.animateScrollToItem(messages.size - 1)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(contact?.displayName ?: "Gesprek") },
                navigationIcon = { TextButton(onClick = onBack) { Text("Terug") } },
                actions = { TextButton(onClick = { showSafety = true }) { Text("Veiligheid") } },
            )
        },
        bottomBar = {
            Row(
                modifier = Modifier.fillMaxWidth().padding(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TextButton(onClick = { picker.launch("image/*") }) { Text("Foto") }
                OutlinedTextField(
                    value = draft,
                    onValueChange = { draft = it },
                    placeholder = { Text("Bericht") },
                    modifier = Modifier.weight(1f),
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences),
                    maxLines = 4,
                )
                Spacer(Modifier.width(8.dp))
                Button(
                    onClick = {
                        val text = draft
                        draft = ""
                        scope.launch { store.send(code, text) }
                    },
                    enabled = draft.isNotBlank(),
                ) { Text("Stuur") }
            }
        },
    ) { padding ->
        LazyColumn(
            state = listState,
            modifier = Modifier.padding(padding).fillMaxSize().padding(horizontal = 12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            items(messages, key = { it.id }) { message ->
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = if (message.mine) Alignment.End else Alignment.Start,
                ) {
                    Column(
                        modifier = Modifier
                            .background(
                                if (message.mine) MaterialTheme.colorScheme.primary.copy(alpha = 0.18f)
                                else MaterialTheme.colorScheme.surfaceVariant,
                                RoundedCornerShape(12.dp),
                            )
                            .padding(10.dp),
                    ) {
                        message.media?.let { media ->
                            if (media.kind == "image") {
                                val bitmap = remember(message.id) {
                                    BitmapFactory.decodeByteArray(media.bytes, 0, media.bytes.size)
                                }
                                if (bitmap != null) {
                                    Image(
                                        bitmap = bitmap.asImageBitmap(),
                                        contentDescription = "Foto",
                                        modifier = Modifier.width(220.dp),
                                    )
                                    Spacer(Modifier.height(4.dp))
                                }
                            }
                        }
                        Text(message.text)
                    }
                }
            }
        }
    }

    if (showSafety) {
        val number = store.safetyNumber(code)
        AlertDialog(
            onDismissRequest = { showSafety = false },
            confirmButton = {
                TextButton(onClick = {
                    store.setVerified(code, store.fingerprintOf(code))
                    showSafety = false
                }) { Text("Vergeleken") }
            },
            dismissButton = { TextButton(onClick = { showSafety = false }) { Text("Sluiten") } },
            title = { Text("Veiligheid") },
            text = {
                Column {
                    Text(
                        "Vergelijk deze cijfers via een ander kanaal (naast elkaar, of hardop). Alleen dan weet je dat je met de juiste persoon praat en niet met iemand die de relay ertussen heeft gezet.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(12.dp))
                    Text(
                        number ?: "Nog geen sleutel van dit contact.",
                        fontFamily = FontFamily.Monospace,
                    )
                }
            },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AddContactScreen(store: VaultStore, state: UiState, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf("") }
    var message by remember { mutableStateOf<String?>(null) }
    var scanning by remember { mutableStateOf(false) }
    val payload = remember(state.code) { store.myPayload() }
    val bitmap = remember(payload) { payload?.let { qrBitmap(it, 640) } }

    if (scanning) {
        QrScanner(
            onResult = { scanned ->
                scanning = false
                text = scanned
            },
            onClose = { scanning = false },
        )
        return
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Contact toevoegen") },
                navigationIcon = { TextButton(onClick = onBack) { Text("Terug") } },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
        ) {
            Text("Jouw code", style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(8.dp))
            if (bitmap != null) {
                Image(
                    bitmap = bitmap.asImageBitmap(),
                    contentDescription = "Jouw QR-code",
                    modifier = Modifier.size(240.dp),
                )
            } else {
                Text("Je kluis is nog niet geopend.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Spacer(Modifier.height(8.dp))
            Text(
                payload ?: "",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(24.dp))
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                label = { Text("Code of link van de ander") },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2,
            )
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(onClick = { scanning = true }) { Text("Scan QR") }
                Button(
                    onClick = {
                        scope.launch {
                            message = store.addContact(text)
                            if (message == null) text = ""
                        }
                    },
                    enabled = text.isNotBlank(),
                ) { Text("Toevoegen") }
            }
            message?.let {
                Spacer(Modifier.height(12.dp))
                Text(it, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Spacer(Modifier.height(24.dp))
            Text(
                "De handtekening op de code wordt gecontroleerd: klopt die niet, dan wordt niemand toegevoegd. Dat is wat een man-in-the-middle op de relay tegenhoudt.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(store: VaultStore, state: UiState, onLock: () -> Unit, onBack: () -> Unit) {
    val scope = rememberCoroutineScope()
    var confirmingWipe by remember { mutableStateOf(false) }
    var relayDraft by remember { mutableStateOf(store.relayURL) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Instellingen") },
                navigationIcon = { TextButton(onClick = onBack) { Text("Terug") } },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .padding(padding)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
        ) {
            Text("Hoe lang berichten leven", style = MaterialTheme.typography.titleMedium)
            Text(
                "De relay bewaart een bericht hooguit zo lang; daarna is het weg, ook als je het nooit opende. De app zelf bewaart niets op schijf.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf(1, 6, 24, 72).forEach { hours ->
                    OutlinedButton(
                        onClick = { store.setTtlHours(hours) },
                        enabled = state.ttlHours != hours,
                    ) { Text("$hours u") }
                }
            }
            Spacer(Modifier.height(8.dp))
            Text("Nu: ${state.ttlHours} uur", style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(24.dp))

            Text("Relay", style = MaterialTheme.typography.titleMedium)
            OutlinedTextField(
                value = relayDraft,
                onValueChange = { relayDraft = it },
                label = { Text("Adres van je eigen relay") },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
            )
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = { store.relayURL = relayDraft },
                enabled = relayDraft.startsWith("https://"),
            ) { Text("Bewaren") }
            Spacer(Modifier.height(24.dp))

            Text("Toestel", style = MaterialTheme.typography.titleMedium)
            Text(
                "Op dit toestel: ${state.contacts.size} contacten. De sleutel zit in de hardware achter je vingerafdruk of gezicht.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            OutlinedButton(onClick = onLock) { Text("Vergrendelen") }
            Spacer(Modifier.height(24.dp))

            Text("Wissen", style = MaterialTheme.typography.titleMedium)
            Text(
                "Wist de kluis en de sleutel op dit toestel. Er is geen herstel: zonder de kluis ben je de gesprekken kwijt. Contacten kunnen je opnieuw toevoegen met een nieuwe code.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = { confirmingWipe = true },
                colors = androidx.compose.material3.ButtonDefaults.outlinedButtonColors(
                    contentColor = MaterialTheme.colorScheme.error,
                ),
            ) { Text("Alles wissen") }
            Spacer(Modifier.height(32.dp))
            Text(
                "Obscura 1.0 — geen account, geen nummer, geen geschiedenis op de relay. De relay ziet wel wie met wie praat, wanneer en hoeveel.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }

    if (confirmingWipe) {
        AlertDialog(
            onDismissRequest = { confirmingWipe = false },
            title = { Text("Alles wissen?") },
            text = { Text("De kluis en de sleutel op dit toestel worden gewist. Dit kan niet ongedaan worden gemaakt.") },
            confirmButton = {
                TextButton(onClick = {
                    confirmingWipe = false
                    scope.launch {
                        store.wipe()
                        onLock()
                    }
                }) { Text("Wissen") }
            },
            dismissButton = { TextButton(onClick = { confirmingWipe = false }) { Text("Annuleren") } },
        )
    }
}

/** Leest de gekozen foto in het geheugen — nooit naar schijf. */
private fun readAttachment(resolver: android.content.ContentResolver, uri: android.net.Uri): Pair<String, ByteArray>? {
    val bytes = runCatching {
        resolver.openInputStream(uri)?.use { it.readBytes() }
    }.getOrNull() ?: return null
    if (bytes.size > 8 * 1024 * 1024) return null
    val name = uri.lastPathSegment?.substringAfterLast('/') ?: "foto.jpg"
    return name to bytes
}
