import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public struct KeyPair: Codable, Equatable {
    public var publicKey: Data
    public var privateKey: Data

    public init(publicKey: Data, privateKey: Data) {
        self.publicKey = publicKey
        self.privateKey = privateKey
    }

    public var json: KeyPairJSON { KeyPairJSON(pub: Bytes.base64(publicKey), priv: Bytes.base64(privateKey)) }
}

public struct KeyPairJSON: Codable {
    public var pub: String
    public var priv: String

    public var keyPair: KeyPair? {
        guard let pub = Bytes.fromBase64(pub), let priv = Bytes.fromBase64(priv) else { return nil }
        return KeyPair(publicKey: pub, privateKey: priv)
    }
}

public enum CryptoError: Error, Equatable {
    case invalidKey
    case invalidBundle
    case tooManySkipped
    case badCiphertext
}

public enum Keys {
    public static func generate() -> KeyPair {
        let privateKey = Bytes.random(32)
        let pub = x25519Public(from: privateKey)
        return KeyPair(publicKey: pub, privateKey: privateKey)
    }

    static func x25519Public(from privateKey: Data) -> Data {
        // CryptoKit klemt de scalar bij gebruik, net als libsodium; dezelfde
        // 32 ruwe bytes geven dus dezelfde publieke sleutel.
        (try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey))?.publicKey.rawRepresentation
            ?? Data()
    }

    public static func dh(privateKey: Data, peerPublicKey: Data) throws -> Data {
        guard peerPublicKey.count == 32 else { throw CryptoError.invalidKey }
        let priv = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        let pub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPublicKey)
        let shared = try priv.sharedSecretFromKeyAgreement(with: pub)
        return shared.withUnsafeBytes { Data($0) }
    }

    public static func dh(_ pair: KeyPair, _ peerPublicKey: Data) throws -> Data {
        try dh(privateKey: pair.privateKey, peerPublicKey: peerPublicKey)
    }

    // MARK: - Ondertekening

    /// Ed25519-sleutel, domein-gescheiden afgeleid uit de identiteitssleutel.
    /// Dezelfde afleiding als in de web-client, anders kloppen de handtekeningen
    /// op bestaande contacten niet meer.
    public static func signingKey(from identity: KeyPair) -> KeyPair {
        let seed = KDF.hkdf(
            ikm: identity.privateKey,
            salt: KDF.zeros(32),
            info: Data("Obscura signing v1".utf8),
            length: 32
        )
        guard let priv = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed) else {
            return KeyPair(publicKey: Data(), privateKey: Data())
        }
        return KeyPair(publicKey: priv.publicKey.rawRepresentation, privateKey: seed)
    }

    public static func signingPublicKey(from identity: KeyPair) -> Data {
        signingKey(from: identity).publicKey
    }

    public static func sign(_ identity: KeyPair, _ message: Data) -> Data {
        let priv = try? Curve25519.Signing.PrivateKey(rawRepresentation: signingKey(from: identity).privateKey)
        return (try? priv?.signature(for: message)) ?? Data()
    }

    public static func verify(publicKey: Data, message: Data, signature: Data) -> Bool {
        guard let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey) else { return false }
        return pub.isValidSignature(signature, for: message)
    }

    // MARK: - Prekey-bundel

    public struct PrekeyBundle {
        public var identityKey: KeyPair
        public var signedPrekey: KeyPair
        public var oneTimePrekey: KeyPair
        public var signature: Data
        public var sigPub: Data

        public init(identityKey: KeyPair, signedPrekey: KeyPair, oneTimePrekey: KeyPair, signature: Data, sigPub: Data) {
            self.identityKey = identityKey
            self.signedPrekey = signedPrekey
            self.oneTimePrekey = oneTimePrekey
            self.signature = signature
            self.sigPub = sigPub
        }
    }

    public static func buildPrekeyBundle(identity: KeyPair) -> PrekeyBundle {
        let spk = generate()
        let opk = generate()
        let sigPub = signingPublicKey(from: identity)
        let signature = sign(identity, Bytes.concat(spk.publicKey, opk.publicKey))
        return PrekeyBundle(
            identityKey: identity,
            signedPrekey: spk,
            oneTimePrekey: opk,
            signature: signature,
            sigPub: sigPub
        )
    }

    /// Zonder deze controle kan de relay zich tussen twee mensen zetten.
    public static func verifyPrekeyBundle(_ bundle: PrekeyBundle) -> Bool {
        guard bundle.signedPrekey.publicKey.count == 32,
              bundle.oneTimePrekey.publicKey.count == 32,
              bundle.sigPub.count == 32,
              bundle.signature.count == 64
        else { return false }
        return verify(
            publicKey: bundle.sigPub,
            message: Bytes.concat(bundle.signedPrekey.publicKey, bundle.oneTimePrekey.publicKey),
            signature: bundle.signature
        )
    }
}
