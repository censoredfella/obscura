import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Een contact zoals het op het toestel staat: alleen publieke sleutels, de
/// naam die jij er zelf aan gaf, en of je de safety number hebt vergeleken.
public struct Contact: Codable, Equatable {
    public var code: String
    public var identityKey: String   // base64
    public var signedPrekey: String  // base64
    public var oneTimePrekey: String // base64
    public var signature: String     // base64
    public var sigPub: String        // base64
    public var name: String
    public var verifiedFingerprint: String

    public init(
        code: String,
        identityKey: String,
        signedPrekey: String,
        oneTimePrekey: String,
        signature: String,
        sigPub: String,
        name: String = "",
        verifiedFingerprint: String = ""
    ) {
        self.code = code
        self.identityKey = identityKey
        self.signedPrekey = signedPrekey
        self.oneTimePrekey = oneTimePrekey
        self.signature = signature
        self.sigPub = sigPub
        self.name = name
        self.verifiedFingerprint = verifiedFingerprint
    }

    public init?(payload: ContactPayload) {
        guard let bundle = payload.prekeyBundle else { return nil }
        self.init(
            code: payload.code,
            identityKey: Bytes.base64(bundle.identityKey.publicKey),
            signedPrekey: Bytes.base64(bundle.signedPrekey.publicKey),
            oneTimePrekey: Bytes.base64(bundle.oneTimePrekey.publicKey),
            signature: Bytes.base64(bundle.signature),
            sigPub: Bytes.base64(bundle.sigPub)
        )
    }

    public var bundle: Keys.PrekeyBundle? {
        guard let id = Bytes.fromBase64(identityKey),
              let spk = Bytes.fromBase64(signedPrekey),
              let opk = Bytes.fromBase64(oneTimePrekey),
              let sig = Bytes.fromBase64(signature),
              let sigPub = Bytes.fromBase64(sigPub)
        else { return nil }
        let bundle = Keys.PrekeyBundle(
            identityKey: KeyPair(publicKey: id, privateKey: Data()),
            signedPrekey: KeyPair(publicKey: spk, privateKey: Data()),
            oneTimePrekey: KeyPair(publicKey: opk, privateKey: Data()),
            signature: sig,
            sigPub: sigPub
        )
        return Keys.verifyPrekeyBundle(bundle) ? bundle : nil
    }

    public var displayName: String {
        name.isEmpty ? "Contact " + String(code.prefix(4)).uppercased() : name
    }
}

public struct PrekeyRecord: Codable, Equatable {
    public var spkPub: String
    public var spkPriv: String
    public var opkPub: String
    public var opkPriv: String
    public var signature: String

    public init(spkPub: String, spkPriv: String, opkPub: String, opkPriv: String, signature: String) {
        self.spkPub = spkPub
        self.spkPriv = spkPriv
        self.opkPub = opkPub
        self.opkPriv = opkPriv
        self.signature = signature
    }

    public var signedPrekey: KeyPair? {
        guard let pub = Bytes.fromBase64(spkPub), let priv = Bytes.fromBase64(spkPriv) else { return nil }
        return KeyPair(publicKey: pub, privateKey: priv)
    }

    public var oneTimePrekey: KeyPair? {
        guard let pub = Bytes.fromBase64(opkPub), let priv = Bytes.fromBase64(opkPriv) else { return nil }
        return KeyPair(publicKey: pub, privateKey: priv)
    }
}

/// Alles wat op het toestel staat, in één blob die met de hardware-sleutel
/// versleuteld is. Er is geen server die dit kan lezen en er is geen herstel.
public struct Vault: Codable, Equatable {
    public var identityPub: String
    public var identityPriv: String
    public var sigPub: String
    public var code: String
    public var accessKey: String
    public var prekeys: PrekeyRecord
    public var contacts: [String: Contact]
    public var sessions: [String: String]  // code -> Session.exportJSON()
    public var ttlHours: Int
    public var cursor: Int
    public var createdAt: Int
    public var fingerprint: String

    public init(
        identityPub: String,
        identityPriv: String,
        sigPub: String,
        code: String,
        accessKey: String,
        prekeys: PrekeyRecord,
        contacts: [String: Contact] = [:],
        sessions: [String: String] = [:],
        ttlHours: Int = 24,
        cursor: Int = 0,
        createdAt: Int = Int(Date().timeIntervalSince1970),
        fingerprint: String = ""
    ) {
        self.identityPub = identityPub
        self.identityPriv = identityPriv
        self.sigPub = sigPub
        self.code = code
        self.accessKey = accessKey
        self.prekeys = prekeys
        self.contacts = contacts
        self.sessions = sessions
        self.ttlHours = ttlHours
        self.cursor = cursor
        self.createdAt = createdAt
        self.fingerprint = fingerprint
    }

    public var identity: KeyPair? {
        guard let pub = Bytes.fromBase64(identityPub), let priv = Bytes.fromBase64(identityPriv) else { return nil }
        return KeyPair(publicKey: pub, privateKey: priv)
    }

    /// De bundel die de relay publiceert en die in je QR-code staat.
    public var bundleJSON: String {
        let payload: [String: String] = [
            "spk": prekeys.spkPub,
            "opk": prekeys.opkPub,
            "sig": prekeys.signature,
            "sigPub": sigPub,
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: payload) else { return "{}" }
        return String(decoding: data, as: UTF8.self)
    }

    public var sharePayload: ContactPayload? {
        guard let pub = Bytes.fromBase64(identityPub),
              let spk = Bytes.fromBase64(prekeys.spkPub),
              let opk = Bytes.fromBase64(prekeys.opkPub),
              let sig = Bytes.fromBase64(prekeys.signature),
              let sigPubBytes = Bytes.fromBase64(sigPub)
        else { return nil }
        return ContactPayload(
            code: code,
            identityKey: pub,
            signedPrekey: spk,
            oneTimePrekey: opk,
            signature: sig,
            sigPub: sigPubBytes
        )
    }

    public var ttlMilliseconds: Int { max(1, ttlHours) * 3_600_000 }

    public static func create() throws -> Vault {
        let identity = Keys.generate()
        let bundle = Keys.buildPrekeyBundle(identity: identity)
        let sigPub = bundle.sigPub
        let fingerprint = Bytes.base64(Data(SHA256.hash(data: Data(Bytes.base64(sigPub).utf8)))).prefix(16)
        return Vault(
            identityPub: Bytes.base64(identity.publicKey),
            identityPriv: Bytes.base64(identity.privateKey),
            sigPub: Bytes.base64(sigPub),
            code: Bytes.base64URL(Bytes.random(9)),
            accessKey: Bytes.base64URL(Bytes.random(36)),
            prekeys: PrekeyRecord(
                spkPub: Bytes.base64(bundle.signedPrekey.publicKey),
                spkPriv: Bytes.base64(bundle.signedPrekey.privateKey),
                opkPub: Bytes.base64(bundle.oneTimePrekey.publicKey),
                opkPriv: Bytes.base64(bundle.oneTimePrekey.privateKey),
                signature: Bytes.base64(bundle.signature)
            ),
            fingerprint: String(fingerprint)
        )
    }
}

/// De cijfers die je via een ander kanaal vergelijkt. Zelfde berekening als de
/// web-client, dus een iPhone en een PWA laten hetzelfde nummer zien.
public enum SafetyNumber {
    public static func number(localIdentity: Data, localSigPub: Data, peerIdentity: Data, peerSigPub: Data) -> String {
        let ids = [Bytes.base64(localIdentity), Bytes.base64(peerIdentity)].sorted().joined(separator: "|")
        let keys = [Bytes.base64(localSigPub), Bytes.base64(peerSigPub)].sorted().joined(separator: "|")
        let input = Data("obscura-safety-v1|\(ids)|\(keys)".utf8)
        let digest = SHA256.hash(data: input)
        // De web-client rekent per hex-cijfer (64 nibbles), niet per byte. Zonder
        // deze regel geeft iOS een ander nummer dan de PWA.
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        let digits = hex.map { String(Int(String($0), radix: 16)! % 10) }.joined().prefix(60)
        var out = ""
        for (index, character) in digits.enumerated() {
            if index > 0 && index % 5 == 0 { out.append(" ") }
            out.append(character)
        }
        return out
    }

    public static func fingerprint(_ number: String) -> String {
        let digest = SHA256.hash(data: Data(number.utf8))
        return String(Bytes.base64(Data(digest)).prefix(12))
    }
}
