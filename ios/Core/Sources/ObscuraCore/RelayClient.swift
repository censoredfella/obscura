import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public enum RelayError: Error, Equatable {
    case badURL
    case unauthorized
    case codeInUse
    case unknownRecipient
    case expired
    case http(Int, String)
    case malformedResponse
}

public struct FetchedMessage: Codable, Equatable {
    public var id: String
    public var seq: Int
    public var header: String
    public var blob: String
    public var expiresAt: Int
}

/// Client voor dezelfde relay als de web-app: `/register`, `/send`, `/fetch`,
/// `/blob`, `/pubkey`, `/signal`. Geen account, geen naam, geen geschiedenis.
public struct RelayClient {
    public let baseURL: URL
    public var accessKey: String?
    private let urlSession: URLSession

    public init(baseURL: URL, accessKey: String? = nil, urlSession: URLSession = .shared) {
        self.baseURL = baseURL
        self.accessKey = accessKey
        self.urlSession = urlSession
    }

    // MARK: - Verzoeken

    private struct RegisterBody: Encodable {
        let userId: String
        let accessKey: String
        let pubkey: String
        let bundle: String
    }
    private struct SendBody: Encodable {
        let to: String
        let header: String
        let blob: String
        let ttlMs: Int
    }
    private struct BlobBody: Encodable {
        let to: String
        let data: String
        let ttlMs: Int
    }
    private struct SignalBody: Encodable {
        let to: String
        let data: String
        let ttlMs: Int
        let call: Bool?
        let push: Bool?
    }
    private struct FetchResponse: Decodable {
        let messages: [FetchedMessage]
        let cursor: Int
    }
    private struct BlobResponse: Decodable {
        let id: String
        let data: String?
    }
    private struct OKResponse: Decodable {
        let ok: Bool?
    }
    public struct PubkeyResponse: Decodable {
        public let userId: String
        public let pubkey: String
        public let bundle: String
    }
    private struct ErrorResponse: Decodable {
        let error: String?
    }

    private func request(_ path: String, method: String = "GET", query: [URLQueryItem] = [], body: Data? = nil) throws -> URLRequest {
        let cleanPath = path.hasPrefix("/") ? String(path.dropFirst()) : path
        guard var components = URLComponents(url: baseURL.appendingPathComponent(cleanPath), resolvingAgainstBaseURL: false) else {
            throw RelayError.badURL
        }
        if !query.isEmpty { components.queryItems = query }
        guard let url = components.url else { throw RelayError.badURL }
        var req = URLRequest(url: url)
        req.httpMethod = method
        if let accessKey { req.setValue(accessKey, forHTTPHeaderField: "x-access-key") }
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "content-type")
            req.httpBody = body
        }
        req.timeoutInterval = 20
        return req
    }

    private func perform(_ req: URLRequest) async throws -> Data {
        let (data, response) = try await urlSession.data(for: req)
        guard let http = response as? HTTPURLResponse else { throw RelayError.malformedResponse }
        switch http.statusCode {
        case 200...299: return data
        case 401: throw RelayError.unauthorized
        case 404:
            if let err = try? JSONDecoder().decode(ErrorResponse.self, from: data), err.error == "code is al in gebruik" {
                throw RelayError.codeInUse
            }
            throw RelayError.expired
        case 409: throw RelayError.codeInUse
        default:
            let message = (try? JSONDecoder().decode(ErrorResponse.self, from: data))?.error ?? ""
            throw RelayError.http(http.statusCode, message)
        }
    }

    // MARK: - Endpoints

    public func register(userId: String, accessKey: String, pubkey: Data, bundleJSON: String) async throws {
        let body = RegisterBody(
            userId: userId,
            accessKey: accessKey,
            pubkey: Bytes.base64(pubkey),
            bundle: bundleJSON
        )
        var req = try request("/register", method: "POST", body: JSONEncoder().encode(body))
        // Ook zonder bestaande accessKey insturen: registreren gebeurt vóór we
        // die in de kluis hebben.
        req.setValue(accessKey, forHTTPHeaderField: "x-access-key")
        _ = try await perform(req)
    }

    public func send(to: String, header: Header, blob: Data, ttlMs: Int) async throws {
        guard blob.count == WireFormat.bucket else { throw CryptoError.badCiphertext }
        let body = SendBody(
            to: to,
            header: header.wireString,
            blob: Bytes.base64(blob),
            ttlMs: ttlMs
        )
        _ = try await perform(try request("/send", method: "POST", body: JSONEncoder().encode(body)))
    }

    public func fetch(since: Int) async throws -> (messages: [FetchedMessage], cursor: Int) {
        let data = try await perform(try request("/fetch", query: [URLQueryItem(name: "since", value: String(since))]))
        let decoded = try JSONDecoder().decode(FetchResponse.self, from: data)
        return (decoded.messages, decoded.cursor)
    }

    public func uploadBlob(to: String, data: Data, ttlMs: Int) async throws -> String {
        let body = BlobBody(to: to, data: Bytes.base64(data), ttlMs: ttlMs)
        let response = try await perform(try request("/blob", method: "POST", body: JSONEncoder().encode(body)))
        guard let id = try? JSONDecoder().decode(BlobResponse.self, from: response).id else {
            throw RelayError.malformedResponse
        }
        return id
    }

    public func downloadBlob(id: String) async throws -> Data {
        let response = try await perform(try request("/blob", query: [URLQueryItem(name: "id", value: id)]))
        guard let base64 = try? JSONDecoder().decode(BlobResponse.self, from: response).data,
              let blob = Bytes.fromBase64(base64)
        else { throw RelayError.malformedResponse }
        return blob
    }

    public func pubkey(userId: String) async throws -> PubkeyResponse {
        let response = try await perform(try request("/pubkey", query: [URLQueryItem(name: "userId", value: userId)]))
        return try JSONDecoder().decode(PubkeyResponse.self, from: response)
    }

    public func sendSignal(to: String, data: String, call: Bool = false, push: Bool = false, ttlMs: Int = 120_000) async throws {
        let body = SignalBody(to: to, data: data, ttlMs: ttlMs, call: call ? true : nil, push: push ? true : nil)
        _ = try await perform(try request("/signal", method: "POST", body: JSONEncoder().encode(body)))
    }

    public func health() async throws -> Bool {
        let response = try await perform(try request("/health"))
        return (try? JSONDecoder().decode(OKResponse.self, from: response).ok) ?? false
    }

    /// Verbindingstest zonder inhoud: alleen kijken of de relay antwoordt.
    public func reachable() async -> Bool {
        (try? await health()) ?? false
    }
}
