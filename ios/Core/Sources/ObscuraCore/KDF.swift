import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// HKDF-SHA256 en HMAC-SHA256, precies zoals de web-client ze gebruikt. Zonder
/// deze gelijkheid kunnen de twee clients niet met elkaar praten.
public enum KDF {
    static func hmacSHA256(key: Data, message: Data) -> Data {
        let code = HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key))
        return Data(code)
    }

    /// RFC 5869. `prk = HMAC(salt, ikm)`, daarna uitbreiden met info en tellers.
    public static func hkdf(ikm: Data, salt: Data, info: Data, length: Int) -> Data {
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: salt,
            info: info,
            outputByteCount: length
        )
        return key.withUnsafeBytes { Data($0) }
    }

    /// De ratchet gebruikt dezelfde HKDF met een vaste info-string.
    static func ratchet(_ rk: Data, _ dhOut: Data) -> (rk: Data, ck: Data) {
        let out = hkdf(ikm: dhOut, salt: rk, info: Data("Obscura Ratchet".utf8), length: 64)
        return (out.prefix(32), out.suffix(32))
    }

    static func chain(_ ck: Data) -> (next: Data, mk: Data) {
        (hmacSHA256(key: ck, message: Data([0x01])), hmacSHA256(key: ck, message: Data([0x02])))
    }

    public static func zeros(_ count: Int) -> Data { Data(repeating: 0, count: count) }
}
