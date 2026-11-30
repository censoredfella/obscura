import SwiftUI
import UIKit

struct ChatsView: View {
    @EnvironmentObject private var store: VaultStore
    @State private var showAdd = false
    @State private var showSettings = false

    var body: some View {
        NavigationStack {
            List {
                if store.contacts.isEmpty {
                    Section {
                        Text("Nog geen contacten. Voeg iemand toe met de ＋ en deel je code of QR.")
                            .foregroundStyle(.secondary)
                    }
                }
                ForEach(store.contacts, id: \.code) { entry in
                    NavigationLink {
                        ConversationView(code: entry.code)
                    } label: {
                        row(code: entry.code, contact: entry.contact)
                    }
                }
            }
            .navigationTitle("Obscura")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button { store.lock() } label: { Image(systemName: "lock") }
                }
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button { showAdd = true } label: { Image(systemName: "plus") }
                    Button { showSettings = true } label: { Image(systemName: "gearshape") }
                }
            }
            .sheet(isPresented: $showAdd) { AddContactView() }
            .sheet(isPresented: $showSettings) { SettingsView() }
            .overlay(alignment: .bottom) {
                if let status = store.status {
                    Text(status)
                        .font(.footnote)
                        .padding(10)
                        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 10))
                        .padding(.bottom, 12)
                }
            }
        }
    }

    private func row(code: String, contact: Contact) -> some View {
        let last = store.chats[code]?.last
        return HStack(spacing: 12) {
            ZStack {
                Circle().fill(Color.green.opacity(0.18)).frame(width: 40, height: 40)
                Text(String(contact.displayName.prefix(1)).uppercased()).font(.headline)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(contact.displayName).font(.body.weight(.semibold))
                Text(last?.text ?? "nieuw gesprek")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            if contact.verifiedFingerprint.isEmpty {
                Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
            } else {
                Image(systemName: "checkmark.shield.fill").foregroundStyle(.green)
            }
        }
    }
}

struct ConversationView: View {
    @EnvironmentObject private var store: VaultStore
    let code: String
    @State private var text = ""
    @State private var pickerItem: PhotosPickerItem?
    @FocusState private var focused: Bool

    private var messages: [ChatMessage] { store.chats[code] ?? [] }

    var body: some View {
        VStack(spacing: 0) {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(spacing: 8) {
                        ForEach(messages) { message in
                            bubble(message).id(message.id)
                        }
                    }
                    .padding(12)
                }
                .onChange(of: messages.count) { _, _ in
                    if let last = messages.last { withAnimation { proxy.scrollTo(last.id, anchor: .bottom) } }
                }
            }
            HStack(spacing: 8) {
                PhotosPicker(selection: $pickerItem, matching: .images) {
                    Image(systemName: "paperclip")
                }
                TextField("Bericht", text: $text, axis: .vertical)
                    .textFieldStyle(.roundedBorder)
                    .focused($focused)
                Button {
                    let value = text
                    text = ""
                    Task { await store.send(value, to: code) }
                } label: { Image(systemName: "arrow.up.circle.fill").font(.title2) }
                    .disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            .padding(10)
        }
        .navigationTitle(store.vault?.contacts[code]?.displayName ?? "Gesprek")
        .navigationBarTitleDisplayMode(.inline)
        .onChange(of: pickerItem) { item in
            guard let item else { return }
            pickerItem = nil
            Task {
                guard let data = try? await item.loadTransferable(type: Data.self) else { return }
                await store.sendAttachment(data, name: "foto.jpg", mime: "image/jpeg", kind: "image", to: code)
            }
        }
        .overlay(alignment: .bottom) {
            Text("Berichten verdwijnen na 24 uur en staan niet op de server")
                .font(.caption2)
                .foregroundStyle(.tertiary)
                .padding(.bottom, 2)
        }
    }

    @ViewBuilder
    private func bubble(_ message: ChatMessage) -> some View {
        HStack {
            if message.mine { Spacer(minLength: 40) }
            VStack(alignment: message.mine ? .trailing : .leading, spacing: 4) {
                if let url = message.mediaURL, message.mediaKind == "image", let image = UIImage(contentsOfFile: url.path) {
                    Image(uiImage: image).resizable().scaledToFit().frame(maxHeight: 220).clipShape(RoundedRectangle(cornerRadius: 12))
                } else if let url = message.mediaURL {
                    ShareLink(item: url) { Label(message.mediaName ?? "Bijlage", systemImage: "doc") }
                        .font(.callout)
                }
                Text(message.text)
                Text(message.date, style: .time).font(.caption2).foregroundStyle(.secondary)
            }
            .padding(10)
            .background(message.mine ? Color.green.opacity(0.22) : Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 14))
            if !message.mine { Spacer(minLength: 40) }
        }
    }
}
