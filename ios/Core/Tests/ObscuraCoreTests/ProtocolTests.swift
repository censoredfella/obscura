import XCTest
@testable import ObscuraCore

final class ProtocolTests: XCTestCase {
    private func handshake() throws -> (alice: KeyPair, bob: KeyPair, bundle: Keys.PrekeyBundle, a: Session, b: Session) {
        let alice = Keys.generate()
        let bob = Keys.generate()
        let bundle = Keys.buildPrekeyBundle(identity: bob)
        let initiator = try X3DH.initiator(identity: alice, bundle: bundle)
        let responder = try X3DH.responder(
            bundle: bundle,
            initiatorIdentity: alice.publicKey,
            initiatorEphemeral: initiator.state.dhs.publicKey
        )
        return (alice, bob, bundle, initiator, responder)
    }

    func testHandshakeBeideKantenOp() throws {
        let (_, _, _, a, b) = try handshake()
        let m1 = try a.encrypt("hoi bob")
        XCTAssertEqual(try b.decryptText(header: m1.0, ciphertext: m1.1), "hoi bob")
        let m2 = try b.encrypt("hoi alice")
        XCTAssertEqual(try a.decryptText(header: m2.0, ciphertext: m2.1), "hoi alice")
    }

    func testRatchetOverVeelBerichten() throws {
        let (_, _, _, a, b) = try handshake()
        for i in 0..<10 {
            let m = try a.encrypt("a\(i)")
            XCTAssertEqual(try b.decryptText(header: m.0, ciphertext: m.1), "a\(i)")
            let r = try b.encrypt("b\(i)")
            XCTAssertEqual(try a.decryptText(header: r.0, ciphertext: r.1), "b\(i)")
        }
    }

    func testElkeBlobIsPreciesBucketGroot() throws {
        let (_, _, _, a, _) = try handshake()
        for text in ["", "kort", String(repeating: "x", count: 900)] {
            let m = try a.encrypt(text)
            XCTAssertEqual(m.1.count, WireFormat.bucket)
        }
    }

    func testTeLangBerichtWordtGeweigerd() throws {
        let (_, _, _, a, _) = try handshake()
        XCTAssertThrowsError(try a.encrypt(String(repeating: "x", count: WireFormat.maxPlaintext + 1)))
    }

    func testGemanipuleerdeBundelWordtGeweigerd() throws {
        let alice = Keys.generate()
        let bob = Keys.generate()
        var bundle = Keys.buildPrekeyBundle(identity: bob)
        var spk = bundle.signedPrekey.publicKey
        spk[0] ^= 0xFF
        bundle.signedPrekey.publicKey = spk
        XCTAssertThrowsError(try X3DH.initiator(identity: alice, bundle: bundle)) { error in
            XCTAssertEqual(error as? CryptoError, .invalidBundle)
        }
    }

    func testVerkeerdeSigneersleutelWordtGeweigerd() throws {
        let alice = Keys.generate()
        let bob = Keys.generate()
        var bundle = Keys.buildPrekeyBundle(identity: bob)
        bundle.sigPub = Keys.signingPublicKey(from: Keys.generate())
        XCTAssertThrowsError(try X3DH.initiator(identity: alice, bundle: bundle))
    }

    func testAssociatedDataBindtDeSessie() throws {
        let (_, _, bundle, a, _) = try handshake()
        // Een derde partij met dezelfde bundel maar een andere identiteit hoort
        // het bericht niet te kunnen lezen.
        let mallory = Keys.generate()
        let other = try X3DH.initiator(identity: mallory, bundle: bundle)
        let m = try a.encrypt("geheim")
        XCTAssertThrowsError(try other.decrypt(header: m.0, ciphertext: m.1))
        _ = a
    }

    func testAangetasteCiphertextFaalt() throws {
        let (_, _, _, a, b) = try handshake()
        var m = try a.encrypt("geheim")
        m.1[20] ^= 0x01
        XCTAssertThrowsError(try b.decrypt(header: m.0, ciphertext: m.1))
    }

    func testAangetasteHeaderFaalt() throws {
        let (_, _, _, a, b) = try handshake()
        let m = try a.encrypt("geheim")
        var header = m.0
        header.n += 1
        XCTAssertThrowsError(try b.decrypt(header: header, ciphertext: m.1))
    }

    func testSessieExportEnImport() throws {
        let (_, _, _, a, b) = try handshake()
        let json = a.exportJSON()
        guard let restored = Session.importJSON(json) else { return XCTFail("import mislukt") }
        let m = try restored.encrypt("na herstart")
        XCTAssertEqual(try b.decryptText(header: m.0, ciphertext: m.1), "na herstart")
    }

    func testSkippedKeyMapBlijftBegrensd() throws {
        let (_, _, _, a, b) = try handshake()
        var last = try a.encrypt("x0")
        for i in 1..<1000 { last = try a.encrypt("x\(i)") }
        XCTAssertEqual(try b.decryptText(header: last.0, ciphertext: last.1), "x999")
        XCTAssertEqual(b.state.skipped.count, 999)

        let back = try b.encrypt("terug")
        XCTAssertEqual(try a.decryptText(header: back.0, ciphertext: back.1), "terug")

        var next = try a.encrypt("y0")
        for i in 1..<1000 { next = try a.encrypt("y\(i)") }
        XCTAssertEqual(try b.decryptText(header: next.0, ciphertext: next.1), "y999")
        XCTAssertLessThanOrEqual(b.state.skipped.count, 2000)
        XCTAssertGreaterThan(b.state.skipped.count, 1500)
    }

    func testContactPayloadRoundtrip() throws {
        let vault = try Vault.create()
        guard let payload = vault.sharePayload else { return XCTFail("geen payload") }
        let encoded = payload.encoded()
        guard let decoded = ContactPayload.decode(encoded) else { return XCTFail("niet leesbaar") }
        XCTAssertEqual(decoded, payload)
        XCTAssertNotNil(decoded.prekeyBundle)
        XCTAssertEqual(decoded.code, vault.code)

        // Uit een link met uitleg eromheen halen.
        let link = "https://example.org/#add=\(encoded.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "")"
        XCTAssertEqual(ContactPayload.decode(link), payload)
    }

    func testContactPayloadMetGemanipuleerdeSleutelWordtGeweigerd() throws {
        let vault = try Vault.create()
        var payload = try XCTUnwrap(vault.sharePayload)
        payload.oneTimePrekey[3] ^= 0xFF
        XCTAssertNil(ContactPayload.decode(payload.encoded())?.prekeyBundle)
    }

    func testVaultBundelIsGeldig() throws {
        let vault = try Vault.create()
        let object = try JSONSerialization.jsonObject(with: Data(vault.bundleJSON.utf8)) as? [String: String]
        let bundle = try XCTUnwrap(object)
        XCTAssertEqual(bundle["sigPub"], vault.sigPub)
        XCTAssertNotNil(vault.sharePayload?.prekeyBundle)
    }
}
