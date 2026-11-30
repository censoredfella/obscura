import Foundation

/// De deelbare code die je via QR of als tekst uitwisselt. Zelfde indeling als de
/// web-client, zodat een iPhone en een PWA elkaar zonder omweg kunnen toevoegen.
///
/// `OB2:` = [versie][lengte][code][identiteit 32][spk 32][opk 32][handtekening 64][sigPub 32]
public struct ContactPayload: Equatable {
    public var code: String
    public var identityKey: Data
    public var signedPrekey: Data
    public var oneTimePrekey: Data
    public var signature: Data
    public var sigPub: Data

    public init(code: String, identityKey: Data, signedPrekey: Data, oneTimePrekey: Data, signature: Data, sigPub: Data) {
        self.code = code
        self.identityKey = identityKey
        self.signedPrekey = signedPrekey
        self.oneTimePrekey = oneTimePrekey
        self.signature = signature
        self.sigPub = sigPub
    }

    public func encoded() -> String {
        let codeBytes = Data(code.utf8)
        var raw = Data()
        raw.append(2)
        raw.append(UInt8(codeBytes.count))
        raw.append(codeBytes)
        raw.append(identityKey)
        raw.append(signedPrekey)
        raw.append(oneTimePrekey)
        raw.append(signature)
        raw.append(sigPub)
        return "OB2:" + Bytes.base64URL(raw)
    }

    public static func decode(_ text: String) -> ContactPayload? {
        let trimmed = extract(text)
        if trimmed.hasPrefix("OB2:") {
            guard let raw = Bytes.fromBase64URL(String(trimmed.dropFirst(4))), raw.count > 2 else { return nil }
            let length = Int(raw[raw.startIndex + 1])
            guard raw[0] == 2, length >= 1, length <= 120,
                  raw.count == 2 + length + 32 + 32 + 32 + 64 + 32
            else { return nil }
            var offset = 2
            let code = String(decoding: raw.subdata(in: offset..<(offset + length)), as: UTF8.self)
            offset += length
            func take(_ count: Int) -> Data {
                let slice = raw.subdata(in: offset..<(offset + count))
                offset += count
                return slice
            }
            return ContactPayload(
                code: code,
                identityKey: take(32),
                signedPrekey: take(32),
                oneTimePrekey: take(32),
                signature: take(64),
                sigPub: take(32)
            )
        }
        if trimmed.hasPrefix("OB1:"), let raw = Bytes.fromBase64URL(String(trimmed.dropFirst(4))),
           let object = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
           let code = object["code"] as? String,
           let id = (object["id"] as? String).flatMap(Bytes.fromBase64),
           let spk = (object["spk"] as? String).flatMap(Bytes.fromBase64),
           let opk = (object["opk"] as? String).flatMap(Bytes.fromBase64),
           let sig = (object["sig"] as? String).flatMap(Bytes.fromBase64),
           let sigPub = (object["sigPub"] as? String).flatMap(Bytes.fromBase64)
        {
            return ContactPayload(code: code, identityKey: id, signedPrekey: spk, oneTimePrekey: opk, signature: sig, sigPub: sigPub)
        }
        return nil
    }

    /// De Camera-app geeft een link terug (`…/#add=OB2:…`), geen code. Ook
    /// geplakte tekst kan uitleg of regeleinden bevatten.
    public static func extract(_ raw: String) -> String {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if let range = text.range(of: "#add=") ?? text.range(of: "&add=") ?? text.range(of: "?add=") {
            let tail = String(text[range.upperBound...])
            let stop = tail.firstIndex(where: { $0 == "#" || $0 == "&" || $0.isWhitespace }) ?? tail.endIndex
            text = String(tail[..<stop]).removingPercentEncoding ?? String(tail[..<stop])
        }
        text = text.filter { !$0.isWhitespace }
        if let start = text.range(of: "OB2:") ?? text.range(of: "OB1:") {
            return String(text[start.lowerBound...])
        }
        return text
    }

    /// De bundel die de ander nodig heeft. De handtekening wordt hier gecontroleerd.
    public var prekeyBundle: Keys.PrekeyBundle? {
        let bundle = Keys.PrekeyBundle(
            identityKey: KeyPair(publicKey: identityKey, privateKey: Data()),
            signedPrekey: KeyPair(publicKey: signedPrekey, privateKey: Data()),
            oneTimePrekey: KeyPair(publicKey: oneTimePrekey, privateKey: Data()),
            signature: signature,
            sigPub: sigPub
        )
        return Keys.verifyPrekeyBundle(bundle) ? bundle : nil
    }
}
