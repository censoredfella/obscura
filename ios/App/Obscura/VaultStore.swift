import Foundation
import CryptoKit
import UIKit
import ObscuraCore

struct ChatMessage: Identifiable, Equatable {
    let id = UUID()
    var mine: Bool
    var text: String
    var date: Date
    var expiresAt: Date
    var mediaURL: URL?
    var mediaKind: String? // "image", "memo", "file"
    var mediaName: String?
}

/// Alles wat de app nodig heeft: de versleutelde kluis op schijf, de sessies in
/// het geheugen, de relay en de berichten (die nergens bewaard worden).
@MainActor
final class VaultStore: ObservableObject {
    @Published private(set) var vault: Vault?
    @Published var chats: [String: [ChatMessage]] = [:]
    @Published var locked = true
    @Published var busy = false
    @Published var status: String?
    @Published var relayOnline = false

    static let relayURL = URL(string: "https://obscura-mzc4.onrender.com")!
    private static let messageLifetime: TimeInterval = 24 * 3600

    private var key: SymmetricKey?
    private var sessions: [String: Session] = [:]
    private var relay: RelayClient?
    private var pollTask: Task<Void, Never>?

    private var vaultFile: URL {
        let directory = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory.appendingPathComponent("obscura.vault")
    }

    // MARK: - Ontgrendelen

    func unlock() async {
        busy = true
        defer { busy = false }
        do {
            let rawKey = try VaultKeychain.loadOrCreate()
            key = SymmetricKey(data: rawKey)
            try openVaultFile()
            guard let current = vault else { return }
            sessions = current.sessions.compactMapValues { Session.importJSON($0) }
            relay = RelayClient(baseURL: Self.relayURL, accessKey: current.accessKey)
            try await register()
            locked = false
            startPolling()
        } catch VaultKeychain.KeychainError.status(let code) {
            status = code == errSecUserCanceled
                ? "Geannuleerd. Ontgrendel opnieuw met Face ID."
                : "De kluissleutel is niet beschikbaar (fout \(code))."
        } catch {
            status = "Ontgrendelen mislukt: \(error.localizedDescription)"
        }
    }

    private func openVaultFile() throws {
        guard let key else { return }
        if let data = try? Data(contentsOf: vaultFile), !data.isEmpty {
            let box = try AES.GCM.SealedBox(combined: data)
            let plain = try AES.GCM.open(box, using: key)
            vault = try JSONDecoder().decode(Vault.self, from: plain)
        } else {
            let created = try Vault.create()
            vault = created
            try save()
        }
    }

    func lock() {
        pollTask?.cancel()
        pollTask = nil
        sessions = [:]
        vault = nil
        key = nil
        relay = nil
        chats = [:]
        locked = true
        status = nil
    }

    // MARK: - Kluis opslaan

    func save() throws {
        guard var current = vault, let key else { return }
        current.sessions = sessions.mapValues { $0.exportJSON() }
        let data = try JSONEncoder().encode(current)
        let box = try AES.GCM.seal(data, using: key)
        guard let combined = box.combined else { return }
        // `completeFileProtection`: het bestand is onleesbaar zolang het toestel
        // vergrendeld is, ook voor een proces met root binnen iOS.
        try combined.write(to: vaultFile, options: [.atomic, .completeFileProtection])
        vault = current
    }

    // MARK: - Relay

    private func register() async throws {
        guard let relay, let current = vault, let pubkey = Bytes.fromBase64(current.identityPub) else { return }
        try await relay.register(
            userId: current.code,
            accessKey: current.accessKey,
            pubkey: pubkey,
            bundleJSON: current.bundleJSON
        )
        relayOnline = true
    }

    private func startPolling() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.pollOnce()
                try? await Task.sleep(nanoseconds: 2_500_000_000)
            }
        }
    }

    private func pollOnce() async {
        guard let relay, var current = vault else { return }
        do {
            let (messages, cursor) = try await relay.fetch(since: current.cursor)
            relayOnline = true
            for message in messages {
                guard let header = Header(wireString: message.header),
                      let blob = Data(base64Encoded: message.blob)
                else { continue }
                if let hit = decryptAny(header: header, blob: blob) {
                    handle(code: hit.code, text: hit.text)
                }
            }
            if cursor != current.cursor {
                current.cursor = cursor
                vault = current
                try? save()
            }
        } catch {
            relayOnline = false
        }
    }

    /// De relay weet niet wie het bericht stuurde, dus proberen we het op kopieën
    /// van alle sessies. Past het nergens, dan kan het een eerste bericht zijn:
    /// dan maken we de responder-kant van de handshake.
    private func decryptAny(header: Header, blob: Data) -> (code: String, text: String)? {
        for (code, session) in sessions {
            let clone = session.clone()
            if let plain = try? clone.decrypt(header: header, ciphertext: blob) {
                sessions[code] = clone
                try? save()
                return (code, String(decoding: plain, as: UTF8.self))
            }
        }
        guard let current = vault else { return nil }
        for (code, contact) in current.contacts where sessions[code] == nil {
            guard let bundle = contact.bundle,
                  let identity = Bytes.fromBase64(contact.identityKey),
                  let responder = try? X3DH.responder(bundle: bundle, initiatorIdentity: identity, initiatorEphemeral: header.dh)
            else { continue }
            if let plain = try? responder.decrypt(header: header, ciphertext: blob) {
                sessions[code] = responder
                try? save()
                return (code, String(decoding: plain, as: UTF8.self))
            }
        }
        return nil
    }

    // MARK: - Versturen

    func send(_ text: String, to code: String) async {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        guard let relay else { return }
        guard let session = await ensureSession(code) else {
            status = "Nog geen sessie met dit contact."
            return
        }
        do {
            let (header, blob) = try session.encrypt(trimmed)
            try await relay.send(to: code, header: header, blob: blob, ttlMs: vault?.ttlMilliseconds ?? 86_400_000)
            try save()
            append(code, ChatMessage(mine: true, text: trimmed, date: Date(), expiresAt: Date().addingTimeInterval(Self.messageLifetime)))
        } catch {
            status = "Versturen mislukt: \(error.localizedDescription)"
        }
    }

    private func ensureSession(_ code: String) async -> Session? {
        if let existing = sessions[code] { return existing }
        guard let current = vault,
              let contact = current.contacts[code],
              let bundle = contact.bundle,
              let identity = current.identity
        else { return nil }
        // Alleen de app met de laagste code start de handshake; de andere kant
        // wacht op het eerste bericht. Zo ontstaan er nooit twee sessies.
        guard current.code < code else { return nil }
        do {
            let session = try X3DH.initiator(identity: identity, bundle: bundle)
            sessions[code] = session
            try save()
            let handshake = try session.encrypt("\u{0}HS")
            if let relay {
                try await relay.send(to: code, header: handshake.0, blob: handshake.1, ttlMs: current.ttlMilliseconds)
            }
            return session
        } catch {
            status = "Kon geen sessie maken: \(error.localizedDescription)"
            return nil
        }
    }

    private func append(_ code: String, _ message: ChatMessage) {
        chats[code, default: []].append(message)
    }

    // MARK: - Ontvangen

    private func handle(code: String, text: String) {
        if text == "\u{0}HS" { return }
        if text.hasPrefix("{"), let data = text.data(using: .utf8),
           let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           (object["t"] as? String) == "media" || (object["t"] as? String) == "memo"
        {
            Task { await receiveMedia(code: code, envelope: object) }
            return
        }
        append(code, ChatMessage(mine: false, text: text, date: Date(), expiresAt: Date().addingTimeInterval(Self.messageLifetime)))
    }

    private func receiveMedia(code: String, envelope: [String: Any]) async {
        guard let relay,
              let blobId = envelope["blobId"] as? String,
              let keyText = envelope["key"] as? String,
              let rawKey = Bytes.fromBase64(keyText),
              let ivArray = (envelope["iv"] as? [NSNumber])?.map({ $0.uint8Value }),
              let data = try? await relay.downloadBlob(id: blobId)
        else { return }
        do {
            let iv = Data(ivArray)
            guard data.count > 16, iv.count == 12 else { return }
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: iv),
                ciphertext: data.dropLast(16),
                tag: data.suffix(16)
            )
            let plain = try AES.GCM.open(box, using: SymmetricKey(data: rawKey))
            let length = envelope["plen"] as? Int ?? plain.count
            let body = plain.prefix(max(0, min(length, plain.count)))
            let kind = envelope["kind"] as? String ?? "file"
            let mime = envelope["mime"] as? String ?? "application/octet-stream"
            let url = try writeTemporary(Data(body), name: envelope["name"] as? String ?? "bijlage", mime: mime)
            append(code, ChatMessage(
                mine: false,
                text: kind == "image" ? "📷 Foto" : kind == "memo" ? "🎙 Spraakbericht" : "📎 \(envelope["name"] as? String ?? "Bestand")",
                date: Date(),
                expiresAt: Date().addingTimeInterval(Self.messageLifetime),
                mediaURL: url,
                mediaKind: kind,
                mediaName: envelope["name"] as? String
            ))
        } catch {
            status = "Bijlage kon niet worden ontsleuteld."
        }
    }

    func sendAttachment(_ data: Data, name: String, mime: String, kind: String, to code: String) async {
        guard let relay, let session = await ensureSession(code) else { return }
        guard data.count <= 8 * 1024 * 1024 else {
            status = "Te groot (max 8 MB)."
            return
        }
        do {
            let padded = Self.pad(data)
            let symmetricKey = SymmetricKey(size: .bits256)
            let iv = Data((0..<12).map { _ in UInt8.random(in: 0...255) })
            let box = try AES.GCM.seal(padded, using: symmetricKey, nonce: AES.GCM.Nonce(data: iv))
            guard let combined = box.combined else { return }
            // `combined` is nonce + ciphertext + tag; de relay verwacht alleen
            // ciphertext + tag, met de iv apart in de envelop.
            let body = combined.dropFirst(12)
            let blobId = try await relay.uploadBlob(to: code, data: Data(body), ttlMs: vault?.ttlMilliseconds ?? 86_400_000)
            let rawKey = symmetricKey.withUnsafeBytes { Data($0) }
            let envelope: [String: Any] = [
                "t": "media",
                "kind": kind,
                "blobId": blobId,
                "iv": Array(iv),
                "mime": mime,
                "name": String(name.prefix(60)),
                "key": Bytes.base64(rawKey),
                "plen": data.count,
            ]
            let json = String(decoding: try JSONSerialization.data(withJSONObject: envelope), as: UTF8.self)
            let (header, ciphertext) = try session.encrypt(json)
            try await relay.send(to: code, header: header, blob: ciphertext, ttlMs: vault?.ttlMilliseconds ?? 86_400_000)
            try save()
            append(code, ChatMessage(
                mine: true,
                text: kind == "image" ? "📷 Foto" : kind == "memo" ? "🎙 Spraakbericht" : "📎 \(name)",
                date: Date(),
                expiresAt: Date().addingTimeInterval(Self.messageLifetime),
                mediaURL: try writeTemporary(data, name: name, mime: mime),
                mediaKind: kind,
                mediaName: name
            ))
        } catch {
            status = "Versturen mislukt: \(error.localizedDescription)"
        }
    }

    /// Zelfde grootteklassen als de web-client: de relay ziet niet hoe groot je
    /// bestand echt is.
    static func pad(_ data: Data) -> Data {
        let steps = [64, 128, 256, 512, 1024, 2048, 4096, 8192].map { $0 * 1024 }
        let size = steps.first(where: { data.count <= $0 }) ?? steps[steps.count - 1]
        var out = data
        out.append(Data(count: max(0, size - data.count)))
        return out
    }

    private func writeTemporary(_ data: Data, name: String, mime: String) throws -> URL {
        let safeName = name.replacingOccurrences(of: "/", with: "_")
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(safeName.isEmpty ? "bijlage" : safeName)
        try data.write(to: url, options: [.atomic, .completeFileProtection])
        return url
    }

    // MARK: - Contacten

    @discardableResult
    func addContact(_ text: String) async -> String? {
        guard let payload = ContactPayload.decode(text) else { return "Deze code is niet leesbaar." }
        guard payload.code != vault?.code else { return "Dat is je eigen code." }
        guard let contact = Contact(payload: payload) else {
            return "De handtekening op deze code klopt niet — niet toegevoegd."
        }
        guard var current = vault else { return nil }
        if let existing = current.contacts[contact.code], existing.identityKey != contact.identityKey {
            return "De sleutel van dit contact is veranderd. Voeg alleen toe als je zeker weet dat het klopt."
        }
        var merged = contact
        merged.name = current.contacts[contact.code]?.name ?? contact.name
        merged.verifiedFingerprint = current.contacts[contact.code]?.verifiedFingerprint ?? ""
        current.contacts[contact.code] = merged
        vault = current
        try? save()
        // Laat de ander weten dat je bestaat, zodat hij jou kan accepteren.
        try? await relay?.sendSignal(to: contact.code, data: "hello", push: true, ttlMs: 7 * 24 * 3600_000)
        return "Toegevoegd: \(merged.displayName)"
    }

    func setVerified(_ code: String, fingerprint: String?) {
        guard var current = vault, var contact = current.contacts[code] else { return }
        contact.verifiedFingerprint = fingerprint ?? ""
        current.contacts[code] = contact
        vault = current
        try? save()
    }

    func safetyNumber(for code: String) -> String? {
        guard let current = vault,
              let myIdentity = Bytes.fromBase64(current.identityPub),
              let mySig = Bytes.fromBase64(current.sigPub),
              let contact = current.contacts[code],
              let theirIdentity = Bytes.fromBase64(contact.identityKey),
              let theirSig = Bytes.fromBase64(contact.sigPub)
        else { return nil }
        return SafetyNumber.number(
            localIdentity: myIdentity,
            localSigPub: mySig,
            peerIdentity: theirIdentity,
            peerSigPub: theirSig
        )
    }

    // MARK: - Wissen

    func wipe() {
        pollTask?.cancel()
        pollTask = nil
        try? FileManager.default.removeItem(at: vaultFile)
        VaultKeychain.delete()
        sessions = [:]
        vault = nil
        key = nil
        relay = nil
        chats = [:]
        locked = true
    }
}
