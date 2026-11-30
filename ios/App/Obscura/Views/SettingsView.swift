import SwiftUI
import ObscuraCore

struct SettingsView: View {
    @EnvironmentObject private var store: VaultStore
    @Environment(\.dismiss) private var dismiss
    @State private var confirmWipe = false

    var body: some View {
        NavigationStack {
            List {
                Section("Deze kluis") {
                    LabeledContent("Code", value: store.vault?.code ?? "—")
                    LabeledContent("Relay", value: store.relayOnline ? "bereikbaar" : "niet bereikbaar")
                    LabeledContent("Ontgrendeling", value: "Face ID / toestelcode (Keychain)")
                }

                Section {
                    Text("De sleutel van de kluis staat in de Keychain achter je gezicht en is ThisDeviceOnly: hij gaat niet mee in een back-up en verdwijnt als je je gezicht opnieuw instelt. Er is geen cijfercode en dus ook niets om te raden. Verlies je de toegang tot Face ID, dan is de kluis weg — dat is de prijs van geen herstel.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                if store.vault?.contacts.isEmpty == false {
                    Section("Contacten verifiëren") {
                        ForEach(store.contacts, id: \.code) { entry in
                            NavigationLink {
                                SafetyView(code: entry.code)
                            } label: {
                                HStack {
                                    Text(entry.contact.displayName)
                                    Spacer()
                                    Image(systemName: entry.contact.verifiedFingerprint.isEmpty ? "exclamationmark.triangle" : "checkmark.shield.fill")
                                        .foregroundStyle(entry.contact.verifiedFingerprint.isEmpty ? .orange : .green)
                                }
                            }
                        }
                    }
                }

                Section {
                    Text("Meldingen: nog niet gekoppeld. De relay verstuurt web push, en een native app heeft APNs nodig; dat vraagt een aparte serverstap. Zolang die ontbreekt, haalt de app berichten op terwijl hij open is.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section {
                    Button("Op slot") {
                        store.lock()
                        dismiss()
                    }
                    Button("Wis alles op dit toestel", role: .destructive) { confirmWipe = true }
                }
            }
            .navigationTitle("Instellingen")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) { Button("Klaar") { dismiss() } }
            }
            .alert("Alles wissen?", isPresented: $confirmWipe) {
                Button("Wis alles", role: .destructive) {
                    store.wipe()
                    dismiss()
                }
                Button("Annuleer", role: .cancel) {}
            } message: {
                Text("Identiteit, contacten, sessies en de kluissleutel verdwijnen. Dit kan niet terug.")
            }
        }
    }
}

struct SafetyView: View {
    @EnvironmentObject private var store: VaultStore
    let code: String

    var body: some View {
        let number = store.safetyNumber(for: code) ?? "—"
        let contact = store.vault?.contacts[code]
        let verified = !(contact?.verifiedFingerprint.isEmpty ?? true)

        List {
            Section("Safety number") {
                Text(number)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                Text(verified
                     ? "Geverifieerd — je hebt deze cijfers zelf met dit contact vergeleken."
                     : "Niet geverifieerd. Vergelijk de cijfers via een ander kanaal (bellen, in persoon).")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Section {
                Button(verified ? "Verificatie intrekken" : "Deze cijfers kloppen") {
                    store.setVerified(code, fingerprint: verified ? nil : SafetyNumber.fingerprint(number))
                }
            }
            Section {
                Text("De cijfers komen uit beide identiteiten en beide signeersleutels. Verandert er een sleutel, dan verandert dit nummer — en dat zie je meteen.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle(contact?.displayName ?? "Contact")
        .navigationBarTitleDisplayMode(.inline)
    }
}
