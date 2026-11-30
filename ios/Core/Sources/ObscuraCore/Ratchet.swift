import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum Role { case initiator, responder }

/// De Double Ratchet-staat. Eén per contact, op het toestel opgeslagen in de
/// versleutelde kluis; nooit op de server.
public final class RatchetState {
    var rk: Data
    var cks: Data?
    var ckr: Data?
    var dhs: KeyPair
    var dhr: Data?
    var ns: UInt32
    var nr: UInt32
    var pn: UInt32
    var skipped: [String: Data]

    init(rk: Data, dhs: KeyPair, dhr: Data?) {
        self.rk = rk
        self.dhs = dhs
        self.dhr = dhr
        self.ns = 0
        self.nr = 0
        self.pn = 0
        self.skipped = [:]
    }
}

public enum Ratchet {
    /// Per keten hooguit 1000 berichten overslaan; over de hele sessie nooit meer
    /// dan 2000 bewaarde sleutels. Zonder die tweede grens kan iemand die veel
    /// berichten laat aankomen maar er geen enkele opent het geheugen laten
    /// vollopen.
    static let maxSkip = 1000
    static let maxSkippedTotal = 2000

    static func initial(sharedSecret: Data, role: Role, own: KeyPair, their: Data) throws -> RatchetState {
        let state = RatchetState(rk: sharedSecret, dhs: own, dhr: their)
        let step = KDF.ratchet(state.rk, try Keys.dh(state.dhs, their))
        state.rk = step.rk
        if role == .initiator { state.cks = step.ck } else { state.ckr = step.ck }
        return state
    }

    static func encrypt(_ state: RatchetState, _ plaintext: Data, associatedData ad: Data) throws -> (Header, Data) {
        if state.cks == nil {
            guard let dhr = state.dhr else { throw CryptoError.invalidKey }
            state.dhs = Keys.generate()
            let step = KDF.ratchet(state.rk, try Keys.dh(state.dhs, dhr))
            state.rk = step.rk
            state.cks = step.ck
            state.pn = state.ns
            state.ns = 0
        }
        guard let cks = state.cks else { throw CryptoError.invalidKey }
        let (nextCk, mk) = KDF.chain(cks)
        state.cks = nextCk
        let header = Header(dh: state.dhs.publicKey, pn: state.pn, n: state.ns)
        let nonce = Bytes.random(WireFormat.nonceLength)
        let sealed = try ChaChaPoly.seal(
            try WireFormat.pad(plaintext),
            using: SymmetricKey(data: mk),
            nonce: try ChaChaPoly.Nonce(data: nonce),
            authenticating: Bytes.concat(ad, header.encoded)
        )
        state.ns += 1
        return (header, Bytes.concat(nonce, sealed.ciphertext, sealed.tag))
    }

    static func decrypt(_ state: RatchetState, header: Header, ciphertext: Data, associatedData ad: Data) throws -> Data {
        guard ciphertext.count == WireFormat.bucket else { throw CryptoError.badCiphertext }
        let mk: Data
        if let stored = takeSkipped(state, header) {
            mk = stored
        } else {
            mk = try deriveChainKey(state, header)
        }
        let nonce = ciphertext.prefix(WireFormat.nonceLength)
        let body = ciphertext.dropFirst(WireFormat.nonceLength)
        let box = try ChaChaPoly.SealedBox(
            nonce: try ChaChaPoly.Nonce(data: Data(nonce)),
            ciphertext: Data(body.dropLast(WireFormat.tagLength)),
            tag: Data(body.suffix(WireFormat.tagLength))
        )
        let plaintext = try ChaChaPoly.open(
            box,
            using: SymmetricKey(data: mk),
            authenticating: Bytes.concat(ad, header.encoded)
        )
        return try WireFormat.unpad(plaintext)
    }

    static func takeSkipped(_ state: RatchetState, _ header: Header) -> Data? {
        let key = "\(Bytes.hex(header.dh)):\(header.n)"
        return state.skipped.removeValue(forKey: key)
    }

    static func skipMessageKeys(_ state: RatchetState, until: UInt32) throws {
        guard let ckr = state.ckr else { return }
        if Int(state.nr) + maxSkip < Int(until) { throw CryptoError.tooManySkipped }
        var chain = ckr
        while state.nr < until {
            let (next, mk) = KDF.chain(chain)
            chain = next
            state.skipped["\(Bytes.hex(state.dhr ?? Data())):\(state.nr)"] = mk
            while state.skipped.count > maxSkippedTotal {
                guard let oldest = state.skipped.keys.first else { break }
                state.skipped.removeValue(forKey: oldest)
            }
            state.nr += 1
        }
        state.ckr = chain
    }

    static func deriveChainKey(_ state: RatchetState, _ header: Header) throws -> Data {
        if state.dhr == nil || header.dh != state.dhr! {
            try skipMessageKeys(state, until: header.pn)
            state.pn = state.ns
            state.ns = 0
            state.nr = 0
            state.dhr = header.dh
            let recv = KDF.ratchet(state.rk, try Keys.dh(state.dhs, header.dh))
            state.rk = recv.rk
            state.ckr = recv.ck
            state.dhs = Keys.generate()
            let send = KDF.ratchet(state.rk, try Keys.dh(state.dhs, header.dh))
            state.rk = send.rk
            state.cks = send.ck
        }
        try skipMessageKeys(state, until: header.n)
        guard let ckr = state.ckr else { throw CryptoError.invalidKey }
        let (next, mk) = KDF.chain(ckr)
        state.ckr = next
        state.nr += 1
        return mk
    }
}
