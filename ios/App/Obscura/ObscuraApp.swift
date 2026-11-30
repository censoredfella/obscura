import SwiftUI
import UIKit
import ObscuraCore

@main
struct ObscuraApp: App {
    @StateObject private var store = VaultStore()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(store)
                .preferredColorScheme(.dark)
        }
    }
}

struct RootView: View {
    @EnvironmentObject private var store: VaultStore
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        Group {
            if store.locked {
                LockView()
            } else {
                ChatsView()
            }
        }
        .tint(Color(red: 0.45, green: 0.85, blue: 0.55))
        .onChange(of: scenePhase) { phase in
            // Naar de achtergrond = op slot: de kluissleutel en alle sessies
            // verdwijnen uit het geheugen en komen pas terug na Face ID.
            if phase == .background, !store.locked { store.lock() }
        }
    }
}

extension VaultStore {
    var contacts: [(code: String, contact: Contact)] {
        guard let vault else { return [] }
        return vault.contacts.map { ($0.key, $0.value) }.sorted { $0.1.displayName < $1.1.displayName }
    }
}
