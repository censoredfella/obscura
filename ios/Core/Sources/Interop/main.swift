import Foundation
import ObscuraCore

// Leest een fixture van de web-client, ontsleutelt het bericht met de
// responder-kant van het protocol en schrijft een antwoord terug. Alleen voor
// `npm run interop`: bewijst dat iOS en de PWA hetzelfde protocol spreken.
//
// gebruik: Interop <fixture.json> <antwoord.json>

func readJSON(_ path: String) -> [String: Any] {
    guard let data = FileManager.default.contents(atPath: path),
          let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else {
        FileHandle.standardError.write(Data("kan \(path) niet lezen\n".utf8))
        exit(2)
    }
    return object
}

func base64(_ value: Any?) -> Data? {
    guard let text = value as? String else { return nil }
    return Data(base64Encoded: text)
}

let arguments = CommandLine.arguments
guard arguments.count == 3 else {
    FileHandle.standardError.write(Data("gebruik: Interop <fixture.json> <antwoord.json>\n".utf8))
    exit(2)
}

let fixture = readJSON(arguments[1])

guard let bobIdentity = base64(fixture["bobIdentityPub"]),
      let bobSpk = base64(fixture["bobSpkPub"]),
      let bobOpk = base64(fixture["bobOpkPub"]),
      let bobSpkPriv = base64(fixture["bobSpkPriv"]),
      let bobOpkPriv = base64(fixture["bobOpkPriv"]),
      let bobIdentityPriv = base64(fixture["bobIdentityPriv"]),
      let aliceIdentity = base64(fixture["aliceIdentityPub"]),
      let headerString = fixture["header"] as? String,
      let header = Header(wireString: headerString),
      let ciphertext = base64(fixture["ciphertext"])
else {
    FileHandle.standardError.write(Data("fixture onvolledig\n".utf8))
    exit(3)
}

let bundle = Keys.PrekeyBundle(
    identityKey: KeyPair(publicKey: bobIdentity, privateKey: bobIdentityPriv),
    signedPrekey: KeyPair(publicKey: bobSpk, privateKey: bobSpkPriv),
    oneTimePrekey: KeyPair(publicKey: bobOpk, privateKey: bobOpkPriv),
    signature: Data(repeating: 0, count: 64),
    sigPub: Data(repeating: 0, count: 32)
)

do {
    let responder = try X3DH.responder(
        bundle: bundle,
        initiatorIdentity: aliceIdentity,
        initiatorEphemeral: header.dh
    )
    let plaintext = try responder.decryptText(header: header, ciphertext: ciphertext)
    let reply = try responder.encrypt("terug van iOS")
    let out: [String: Any] = [
        "plaintext": plaintext,
        "header": reply.0.wireString,
        "ciphertext": Bytes.base64(reply.1),
        "session": responder.exportJSON(),
    ]
    let data = try JSONSerialization.data(withJSONObject: out)
    try data.write(to: URL(fileURLWithPath: arguments[2]))
    print("ontsleuteld: \(plaintext)")
} catch {
    FileHandle.standardError.write(Data("fout: \(error)\n".utf8))
    exit(4)
}
