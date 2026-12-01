package obscura.core

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class ProtocolTests {
    private fun hex(text: String): ByteArray =
        text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test
    fun `HKDF klopt met RFC 5869 testcase 1`() {
        val out = KDF.hkdf(
            ikm = ByteArray(22) { 0x0b },
            salt = hex("000102030405060708090a0b0c"),
            info = hex("f0f1f2f3f4f5f6f7f8f9"),
            length = 42,
        )
        assertEquals(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            Bytes.hex(out),
        )
    }

    @Test
    fun `X25519-sleutelpaar geeft dezelfde gedeelde sleutel aan beide kanten`() {
        val alice = Keys.generate()
        val bob = Keys.generate()
        assertArrayEquals(Keys.x25519Public(alice.privateKey), alice.publicKey)
        assertArrayEquals(Keys.dh(alice, bob.publicKey), Keys.dh(bob, alice.publicKey))
    }

    @Test
    fun `ondertekening met de afgeleide Ed25519-sleutel klopt en is deterministisch`() {
        val identity = Keys.generate()
        val message = "hallo".toByteArray()
        val signature = Keys.sign(identity, message)
        assertEquals(64, signature.size)
        assertTrue(Keys.verify(Keys.signingPublicKey(identity), message, signature))
        assertFalse(Keys.verify(Keys.signingPublicKey(identity), "iets anders".toByteArray(), signature))
        assertArrayEquals(signature, Keys.sign(identity, message))
    }

    @Test
    fun `padding geeft altijd 996 bytes terug`() {
        for (text in listOf("", "a", "x".repeat(994))) {
            val padded = WireFormat.pad(text.toByteArray())
            assertEquals(WireFormat.paddingLength, padded.size)
            assertEquals(text, String(WireFormat.unpad(padded)))
        }
        assertThrows(PaddingError.TooLong::class.java) {
            WireFormat.pad(ByteArray(WireFormat.maxPlaintext + 1))
        }
        assertThrows(PaddingError.Invalid::class.java) { WireFormat.unpad(ByteArray(12)) }
    }

    @Test
    fun `header wire-string heen en terug`() {
        val header = Header(Bytes.random(32), 7, 9)
        val parsed = Header.parse(header.wireString)
        assertEquals(header, parsed)
        assertEquals(40, header.encoded.size)
        assertNull(Header.parse("kapot"))
        assertNull(Header.parse("${Bytes.base64(Bytes.random(32))}:x:1"))
    }

    private fun handshake(): Triple<Session, Session, Keys.PrekeyBundle> {
        val alice = Keys.generate()
        val bob = Keys.generate()
        val bundle = Keys.buildPrekeyBundle(bob)
        val aliceSession = X3DH.initiator(alice, bundle)
        val first = aliceSession.encrypt("hoi")
        val bobSession = X3DH.responder(bundle, alice.publicKey, X3DH.responderEphemeral(first.first))
        return Triple(aliceSession, bobSession, bundle)
    }

    @Test
    fun `handshake en een gesprek in twee richtingen`() {
        val (alice, bob, _) = handshake()
        val (header, blob) = alice.encrypt("eerste bericht")
        assertEquals(WireFormat.bucket, blob.size)
        assertEquals("eerste bericht", bob.decryptText(header, blob))

        val (replyHeader, replyBlob) = bob.encrypt("antwoord")
        assertEquals(WireFormat.bucket, replyBlob.size)
        assertEquals("antwoord", alice.decryptText(replyHeader, replyBlob))

        for (index in 0 until 20) {
            val (h1, b1) = alice.encrypt("nog een $index")
            assertEquals("nog een $index", bob.decryptText(h1, b1))
            val (h2, b2) = bob.encrypt("terug $index")
            assertEquals("terug $index", alice.decryptText(h2, b2))
        }
    }

    @Test
    fun `berichten die in de verkeerde volgorde aankomen worden alsnog gelezen`() {
        val (alice, bob, _) = handshake()
        val first = alice.encrypt("een")
        val second = alice.encrypt("twee")
        val third = alice.encrypt("drie")
        assertEquals("drie", bob.decryptText(third.first, third.second))
        assertEquals("een", bob.decryptText(first.first, first.second))
        assertEquals("twee", bob.decryptText(second.first, second.second))
    }

    @Test
    fun `te veel overslaan wordt geweigerd`() {
        val (alice, bob, _) = handshake()
        var last: Pair<Header, ByteArray>? = null
        for (index in 0..Ratchet.maxSkip) last = alice.encrypt("bericht $index")
        val (header, blob) = last!!
        assertThrows(CryptoError.TooManySkipped::class.java) { bob.decryptText(header, blob) }
    }

    @Test
    fun `een blob met de verkeerde grootte of een kapotte tag wordt geweigerd`() {
        val (alice, bob, _) = handshake()
        val (header, blob) = alice.encrypt("test")
        assertThrows(CryptoError.BadCiphertext::class.java) { bob.decrypt(header, blob.copyOf(blob.size - 1)) }
        val broken = blob.copyOf()
        broken[broken.size - 1] = (broken[broken.size - 1].toInt() xor 0x01).toByte()
        assertThrows(CryptoError.BadCiphertext::class.java) { bob.decrypt(header, broken) }
        // De header zit in de AEAD-data: hem aanpassen moet ook falen.
        assertThrows(CryptoError.BadCiphertext::class.java) {
            bob.decrypt(Header(header.dh, header.pn, header.n + 1), blob)
        }
    }

    @Test
    fun `een gemanipuleerde prekey-bundel wordt geweigerd`() {
        val identity = Keys.generate()
        val bundle = Keys.buildPrekeyBundle(identity)
        assertTrue(Keys.verifyPrekeyBundle(bundle))
        val tampered = Keys.PrekeyBundle(
            identityKey = bundle.identityKey,
            signedPrekey = bundle.signedPrekey,
            oneTimePrekey = Keys.generate(),
            signature = bundle.signature,
            sigPub = bundle.sigPub,
        )
        assertFalse(Keys.verifyPrekeyBundle(tampered))
        assertThrows(CryptoError.InvalidBundle::class.java) { X3DH.initiator(Keys.generate(), tampered) }
    }

    @Test
    fun `contactcode heen en terug, ook uit een link`() {
        val identity = Keys.generate()
        val bundle = Keys.buildPrekeyBundle(identity)
        val payload = ContactPayload(
            code = "abc123",
            identityKey = identity.publicKey,
            signedPrekey = bundle.signedPrekey.publicKey,
            oneTimePrekey = bundle.oneTimePrekey.publicKey,
            signature = bundle.signature,
            sigPub = bundle.sigPub,
        )
        val encoded = payload.encoded()
        assertTrue(encoded.startsWith("OB2:"))
        val decoded = ContactPayload.decode(encoded)
        assertNotNull(decoded)
        assertEquals("abc123", decoded!!.code)
        assertArrayEquals(identity.publicKey, decoded.identityKey)
        assertNotNull(decoded.prekeyBundle)

        val fromLink = ContactPayload.decode("https://obscura.example/#add=$encoded")
        assertEquals("abc123", fromLink?.code)

        val contact = Contact.from(decoded)
        assertNotNull(contact)
        assertNotNull(contact!!.bundle)
    }

    @Test
    fun `sessie exporteren en weer importeren zet het gesprek voort`() {
        val (alice, bob, _) = handshake()
        val (header, blob) = alice.encrypt("voor de export")
        assertEquals("voor de export", bob.decryptText(header, blob))

        val restored = Session.importJSON(alice.exportJSON())
        assertNotNull(restored)
        val (nextHeader, nextBlob) = restored!!.encrypt("na de export")
        assertEquals("na de export", bob.decryptText(nextHeader, nextBlob))
    }

    @Test
    fun `kluis maken, bewaren en teruglezen`() {
        val vault = Vault.create()
        vault.contacts["abc"] = Contact(
            code = "abc",
            identityKey = Bytes.base64(Bytes.random(32)),
            signedPrekey = Bytes.base64(Bytes.random(32)),
            oneTimePrekey = Bytes.base64(Bytes.random(32)),
            signature = Bytes.base64(Bytes.random(64)),
            sigPub = Bytes.base64(Bytes.random(32)),
            name = "Test",
        )
        vault.sessions["abc"] = "{\"x\":1}"
        vault.ttlHours = 12
        val restored = Vault.importJSON(vault.exportJSON())
        assertNotNull(restored)
        assertEquals(vault.code, restored!!.code)
        assertEquals(vault.accessKey, restored.accessKey)
        assertEquals("Test", restored.contacts["abc"]?.name)
        assertEquals("{\"x\":1}", restored.sessions["abc"])
        assertEquals(12, restored.ttlHours)
        assertNotNull(vault.sharePayload)
        assertNotNull(ContactPayload.decode(vault.sharePayload!!.encoded()))
        assertTrue(vault.bundleJSON.contains("sigPub"))
    }

    @Test
    fun `safety number is gelijk aan beide kanten en verandert met de sleutels`() {
        val aliceIdentity = Bytes.random(32)
        val aliceSig = Bytes.random(32)
        val bobIdentity = Bytes.random(32)
        val bobSig = Bytes.random(32)
        val aliceView = SafetyNumber.number(aliceIdentity, aliceSig, bobIdentity, bobSig)
        val bobView = SafetyNumber.number(bobIdentity, bobSig, aliceIdentity, aliceSig)
        assertEquals(aliceView, bobView)
        assertTrue(aliceView.startsWith("0") || aliceView.first().isDigit())
        assertEquals(71, aliceView.length) // 60 cijfers + 11 spaties
        assertNotEquals(
            aliceView,
            SafetyNumber.number(aliceIdentity, aliceSig, Bytes.random(32), bobSig),
        )
        assertEquals(SafetyNumber.fingerprint(aliceView).length, 12)
    }

    @Test
    fun `json-lezer en schrijver zijn in balans`() {
        val value = linkedMapOf<String, Any?>(
            "tekst" to "a\"b\nc",
            "getal" to 42,
            "lijst" to listOf(1, "twee", true, null),
            "leeg" to null,
        )
        assertEquals(value, Json.parseObject(Json.stringify(value)))
        assertNull(Json.parse("null"))
        assertEquals(7, Json.parse("7"))
        assertThrows(IllegalArgumentException::class.java) { Json.parse("{kapot}") }
    }
}
