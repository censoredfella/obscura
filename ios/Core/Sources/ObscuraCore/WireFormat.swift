import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum PaddingError: Error, Equatable {
    case tooLong
    case invalid
}

/// Vaste wire-grootte: elke versleutelde blob is precies 1024 bytes, hoe lang het
/// bericht ook is. Dat verbergt de lengte voor de relay en voor iedereen die
/// meekijkt op het netwerk.
public enum WireFormat {
    public static let bucket = 1024
    public static let nonceLength = 12
    public static let tagLength = 16
    public static let paddingLength = bucket - nonceLength - tagLength // 996
    public static let maxPlaintext = paddingLength - 2 // 994

    public static func pad(_ plaintext: Data) throws -> Data {
        guard plaintext.count <= maxPlaintext else { throw PaddingError.tooLong }
        var out = Data()
        out.append(Bytes.u16be(UInt16(plaintext.count)))
        out.append(plaintext)
        out.append(Bytes.random(paddingLength - 2 - plaintext.count))
        return out
    }

    public static func unpad(_ padded: Data) throws -> Data {
        guard padded.count == paddingLength else { throw PaddingError.invalid }
        let length = Int(Bytes.readU16be(padded, at: 0))
        guard length <= paddingLength - 2 else { throw PaddingError.invalid }
        return padded.subdata(in: 2..<(2 + length))
    }
}

/// De ratchet-header: welke DH-sleutel, hoeveel berichten in de vorige keten en
/// welke telling in deze keten. Gaat onversleuteld mee en zit als AEAD-data vast
/// aan de ciphertext, dus hij kan niet stiekem veranderd worden.
public struct Header: Codable, Equatable {
    public var dh: Data
    public var pn: UInt32
    public var n: UInt32

    public init(dh: Data, pn: UInt32, n: UInt32) {
        self.dh = dh
        self.pn = pn
        self.n = n
    }

    public var encoded: Data {
        Bytes.concat(dh, Bytes.u32be(pn), Bytes.u32be(n))
    }

    /// De relay vervoert de header als `"<base64(dh)>:<pn>:<n>"`.
    public var wireString: String {
        "\(Bytes.base64(dh)):\(pn):\(n)"
    }

    public init?(wireString: String) {
        let parts = wireString.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 3,
              let dh = Bytes.fromBase64(String(parts[0])),
              let pn = UInt32(parts[1]),
              let n = UInt32(parts[2])
        else { return nil }
        self.init(dh: dh, pn: pn, n: n)
    }
}
