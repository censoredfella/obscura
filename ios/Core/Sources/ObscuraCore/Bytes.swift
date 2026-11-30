import Foundation

#if canImport(Security)
import Security
#endif

/// Kleine, expliciete byte-hulpjes. Alles wat met sleutels te maken heeft gaat
/// hier doorheen, zodat er nergens per ongeluk een `String`-encoding tussen komt.
public enum Bytes {
    /// Cryptografisch sterke willekeur. Op iOS uit Security.framework, op Linux
    /// uit de systeem-RNG via `SystemRandomNumberGenerator`.
    public static func random(_ count: Int) -> Data {
        #if canImport(Security)
        var out = Data(count: count)
        let status = out.withUnsafeMutableBytes { buffer -> Int32 in
            guard let base = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        precondition(status == errSecSuccess, "geen willekeurigheid beschikbaar")
        return out
        #else
        var generator = SystemRandomNumberGenerator()
        var out = Data(capacity: count)
        for _ in 0..<count { out.append(UInt8.random(in: 0...255, using: &generator)) }
        return out
        #endif
    }

    public static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    public static func concat(_ parts: Data...) -> Data {
        var out = Data()
        out.reserveCapacity(parts.reduce(0) { $0 + $1.count })
        for part in parts { out.append(part) }
        return out
    }

    public static func u32be(_ value: UInt32) -> Data {
        var be = value.bigEndian
        return withUnsafeBytes(of: &be) { Data($0) }
    }

    public static func readU32be(_ data: Data, at offset: Int) -> UInt32 {
        precondition(offset + 4 <= data.count, "lees buiten de buffer")
        var value: UInt32 = 0
        for i in 0..<4 {
            value = (value << 8) | UInt32(data[data.startIndex + offset + i])
        }
        return value
    }

    public static func u16be(_ value: UInt16) -> Data {
        var be = value.bigEndian
        return withUnsafeBytes(of: &be) { Data($0) }
    }

    public static func readU16be(_ data: Data, at offset: Int) -> UInt16 {
        precondition(offset + 2 <= data.count, "lees buiten de buffer")
        return (UInt16(data[data.startIndex + offset]) << 8) | UInt16(data[data.startIndex + offset + 1])
    }

    /// Vergelijkt twee waarden in tijd die niet van de inhoud afhangt.
    public static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[a.startIndex + i] ^ b[b.startIndex + i] }
        return diff == 0
    }

    public static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func fromBase64URL(_ text: String) -> Data? {
        var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        s += String(repeating: "=", count: (4 - s.count % 4) % 4)
        return Data(base64Encoded: s)
    }

    public static func base64(_ data: Data) -> String { data.base64EncodedString() }
    public static func fromBase64(_ text: String) -> Data? { Data(base64Encoded: text) }
}
