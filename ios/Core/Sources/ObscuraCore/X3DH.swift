import Foundation

/// Een live sessie: de ratchetstaat plus de X3DH-binding en de signeersleutel van
/// de ander (die laatste is wat je in de safety number vergelijkt).
public final class Session {
    public let state: RatchetState
    public let associatedData: Data
    public let sigPub: Data

    init(state: RatchetState, associatedData: Data, sigPub: Data) {
        self.state = state
        self.associatedData = associatedData
        self.sigPub = sigPub
    }

    public func encrypt(_ text: String) throws -> (Header, Data) {
        try Ratchet.encrypt(state, Data(text.utf8), associatedData: associatedData)
    }

    public func encrypt(_ bytes: Data) throws -> (Header, Data) {
        try Ratchet.encrypt(state, bytes, associatedData: associatedData)
    }

    public func decrypt(header: Header, ciphertext: Data) throws -> Data {
        try Ratchet.decrypt(state, header: header, ciphertext: ciphertext, associatedData: associatedData)
    }

    public func decryptText(header: Header, ciphertext: Data) throws -> String {
        String(decoding: try decrypt(header: header, ciphertext: ciphertext), as: UTF8.self)
    }
}

public enum X3DH {
    /// De handshake. De initiator gebruikt de bundel van de ander (die hij uit de
    /// QR-code of van de relay heeft en waarvan de handtekening klopt); de
    /// ontvanger gebruikt zijn eigen prekeys.
    public static func initiator(identity: KeyPair, bundle: Keys.PrekeyBundle) throws -> Session {
        guard Keys.verifyPrekeyBundle(bundle) else { throw CryptoError.invalidBundle }
        let ephemeral = Keys.generate()
        let ikm = Bytes.concat(
            try Keys.dh(identity, bundle.signedPrekey.publicKey),
            try Keys.dh(ephemeral, bundle.identityKey.publicKey),
            try Keys.dh(ephemeral, bundle.signedPrekey.publicKey),
            try Keys.dh(ephemeral, bundle.oneTimePrekey.publicKey)
        )
        let shared = KDF.hkdf(
            ikm: ikm,
            salt: KDF.zeros(32),
            info: Bytes.concat(Data("Obscura X3DH".utf8), identity.publicKey, bundle.identityKey.publicKey),
            length: 32
        )
        let ad = Bytes.concat(identity.publicKey, bundle.identityKey.publicKey)
        let state = try Ratchet.initial(
            sharedSecret: shared,
            role: .initiator,
            own: ephemeral,
            their: bundle.signedPrekey.publicKey
        )
        return Session(state: state, associatedData: ad, sigPub: bundle.sigPub)
    }

    public static func responder(bundle: Keys.PrekeyBundle, initiatorIdentity: Data, initiatorEphemeral: Data) throws -> Session {
        let ikm = Bytes.concat(
            try Keys.dh(bundle.signedPrekey, initiatorIdentity),
            try Keys.dh(bundle.identityKey, initiatorEphemeral),
            try Keys.dh(bundle.signedPrekey, initiatorEphemeral),
            try Keys.dh(bundle.oneTimePrekey, initiatorEphemeral)
        )
        let shared = KDF.hkdf(
            ikm: ikm,
            salt: KDF.zeros(32),
            info: Bytes.concat(Data("Obscura X3DH".utf8), initiatorIdentity, bundle.identityKey.publicKey),
            length: 32
        )
        let ad = Bytes.concat(initiatorIdentity, bundle.identityKey.publicKey)
        let state = try Ratchet.initial(
            sharedSecret: shared,
            role: .responder,
            own: bundle.signedPrekey,
            their: initiatorEphemeral
        )
        return Session(state: state, associatedData: ad, sigPub: Data())
    }

    /// De header van het eerste bericht bevat de efemere sleutel van de
    /// initiator; die hebben we nodig om de sessie af te ronden.
    public static func responderEphemeral(initialHeader: Header) -> Data { initialHeader.dh }
}

// MARK: - Opslaan van sessies (versleuteld, op het toestel)

extension Session {
    public func exportJSON() -> String {
        let st = state
        let object: [String: Any] = [
            "ad": Bytes.base64(associatedData),
            "sigPub": Bytes.base64(sigPub),
            "rk": Bytes.base64(st.rk),
            "cks": st.cks.map { Bytes.base64($0) } ?? NSNull(),
            "ckr": st.ckr.map { Bytes.base64($0) } ?? NSNull(),
            "dhs": ["pub": Bytes.base64(st.dhs.publicKey), "priv": Bytes.base64(st.dhs.privateKey)],
            "dhr": st.dhr.map { Bytes.base64($0) } ?? NSNull(),
            "ns": st.ns,
            "nr": st.nr,
            "pn": st.pn,
            "skipped": st.skipped.map { [$0.key, Bytes.base64($0.value)] },
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: object) else { return "{}" }
        return String(decoding: data, as: UTF8.self)
    }

    public static func importJSON(_ json: String) -> Session? {
        guard let data = json.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let ad = (object["ad"] as? String).flatMap(Bytes.fromBase64),
              let sigPub = (object["sigPub"] as? String).flatMap(Bytes.fromBase64),
              let rk = (object["rk"] as? String).flatMap(Bytes.fromBase64),
              let dhsObject = object["dhs"] as? [String: String],
              let dhsPub = dhsObject["pub"].flatMap(Bytes.fromBase64),
              let dhsPriv = dhsObject["priv"].flatMap(Bytes.fromBase64)
        else { return nil }
        let state = RatchetState(rk: rk, dhs: KeyPair(publicKey: dhsPub, privateKey: dhsPriv), dhr: nil)
        state.cks = (object["cks"] as? String).flatMap(Bytes.fromBase64)
        state.ckr = (object["ckr"] as? String).flatMap(Bytes.fromBase64)
        state.dhr = (object["dhr"] as? String).flatMap(Bytes.fromBase64)
        state.ns = (object["ns"] as? NSNumber)?.uint32Value ?? 0
        state.nr = (object["nr"] as? NSNumber)?.uint32Value ?? 0
        state.pn = (object["pn"] as? NSNumber)?.uint32Value ?? 0
        if let skipped = object["skipped"] as? [[String]] {
            for pair in skipped where pair.count == 2 {
                if let value = Bytes.fromBase64(pair[1]) { state.skipped[pair[0]] = value }
            }
        }
        return Session(state: state, associatedData: ad, sigPub: sigPub)
    }

    /// Een kopie om een bericht tegen meerdere contacten te proberen zonder de
    /// echte staat te breken als het niet past.
    public func clone() -> Session {
        Session.importJSON(exportJSON()) ?? self
    }
}
