import SwiftUI

struct LockView: View {
    @EnvironmentObject private var store: VaultStore

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            VStack(spacing: 22) {
                Spacer()
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 64))
                    .foregroundStyle(.green)
                Text("Obscura")
                    .font(.largeTitle.bold())
                Text("Je kluis opent met je gezicht. Er is geen code om te raden en geen herstel.")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 36)

                Button {
                    Task { await store.unlock() }
                } label: {
                    Label("Ontgrendel met Face ID", systemImage: "faceid")
                        .font(.headline)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.busy)
                .padding(.horizontal, 36)
                .padding(.top, 8)

                if let status = store.status {
                    Text(status)
                        .font(.footnote)
                        .foregroundStyle(.orange)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 36)
                }
                Spacer()
                Text("Geen account · geen nummer · geen geschiedenis op de server")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
                    .padding(.bottom, 24)
            }
        }
        .task {
            // Meteen om je gezicht vragen, net als de web-app deed.
            await store.unlock()
        }
    }
}
