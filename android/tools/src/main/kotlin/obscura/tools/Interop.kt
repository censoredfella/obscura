package obscura.tools

import obscura.core.Bytes
import obscura.core.ContactPayload
import obscura.core.Header
import obscura.core.Json
import obscura.core.KeyPair
import obscura.core.Keys
import obscura.core.SafetyNumber
import obscura.core.X3DH
import java.io.File

/**
 * Hulptool voor de interop-check (`npm run interop:android`).
 *
 * Leest een fixture die de web-client heeft gemaakt, doet de X3DH-responder-kant
 * met de prekeys uit de fixture, ontsleutelt het bericht en stuurt een antwoord
 * terug. Slaagt dit, dan spreken Android en de PWA hetzelfde protocol.
 */
fun main(args: Array<String>) {
    require(args.size == 2) { "gebruik: Interop <fixture.json> <reply.json>" }
    val fixture = Json.parseObject(File(args[0]).readText())
        ?: error("fixture onleesbaar")
    fun bytes(key: String): ByteArray =
        Bytes.fromBase64(fixture[key] as? String ?: error("veld $key ontbreekt"))
            ?: error("veld $key is geen base64")

    val bundle = Keys.PrekeyBundle(
        identityKey = KeyPair(bytes("bobIdentityPub"), bytes("bobIdentityPriv")),
        signedPrekey = KeyPair(bytes("bobSpkPub"), bytes("bobSpkPriv")),
        oneTimePrekey = KeyPair(bytes("bobOpkPub"), bytes("bobOpkPriv")),
        signature = ByteArray(0), // de responder controleert zijn eigen bundel niet
        sigPub = ByteArray(0),
    )
    val header = Header.parse(fixture["header"] as String ?: error("header ontbreekt"))
        ?: error("header onleesbaar")
    val ciphertext = bytes("ciphertext")

    val session = X3DH.responder(bundle, bytes("aliceIdentityPub"), header.dh)
    val plaintext = session.decryptText(header, ciphertext)
    val (replyHeader, replyBlob) = session.encrypt("terug van Android")

    File(args[1]).writeText(
        Json.stringify(
            linkedMapOf(
                "plaintext" to plaintext,
                "header" to replyHeader.wireString,
                "ciphertext" to Bytes.base64(replyBlob),
                "selfCheck" to (ContactPayload.decode(selfPayload()) != null),
                // Zelfde nummer als de PWA moet geven; de web-kant controleert dat.
                "safety" to SafetyNumber.number(
                    localIdentity = bytes("aliceIdentityPub"),
                    localSigPub = bytes("aliceSigPub"),
                    peerIdentity = bytes("bobIdentityPub"),
                    peerSigPub = bytes("bobSigPub"),
                ),
            )
        )
    )
}

/** Kleine zelfcontrole: een code die we zelf maken moeten we ook zelf lezen. */
private fun selfPayload(): String {
    val identity = Keys.generate()
    val bundle = Keys.buildPrekeyBundle(identity)
    return ContactPayload(
        code = "testcode",
        identityKey = identity.publicKey,
        signedPrekey = bundle.signedPrekey.publicKey,
        oneTimePrekey = bundle.oneTimePrekey.publicKey,
        signature = bundle.signature,
        sigPub = bundle.sigPub,
    ).encoded()
}
