import Foundation
import Security
import LocalAuthentication

/// De kluissleutel staat op iOS niet als losse bytes in de Keychain. Hij wordt
/// ingepakt door een P-256-sleutel die in de Secure Enclave is gemaakt en die
/// het toestel nooit verlaat. In de Keychain staat alleen de envelop; die is
/// zonder de Secure Enclave-sleutel en zonder jouw gezicht een paar
/// willekeurige bytes.
///
/// Wat dit wel is: de privésleutel bestaat niet in het geheugen van de app, is
/// niet te exporteren, en is alleen te gebruiken na Face ID of Touch ID. Nieuwe
/// biometrie inschrijven maakt de sleutel ongeldig; de kluis is dan weg.
///
/// Wat dit niet is: GrapheneOS. Apple beheert de hardware en de Secure Enclave.
/// Een iOS-app kan geen eigen secure element, geen eigen geheugenhardening en
/// geen netwerk- of sensortoestemming per app forceren. Dit is het hoogste wat
/// iOS aan een app geeft, niet het niveau van GrapheneOS.
enum VaultKeychain {
    private static let service = "com.obscura.vault-key"
    private static let account = "vault-envelope-v2"
    private static let legacyAccount = "vault-key-v1"
    private static let keyTag = Data("com.obscura.secure-enclave.vault-key".utf8)
    private static let dekBytes = 32

    enum KeychainError: Error, LocalizedError {
        case status(OSStatus)
        case unexpectedData
        case secureEnclaveUnavailable

        var errorDescription: String? {
            switch self {
            case .status(let code):
                switch code {
                case errSecUserCanceled, errSecAuthFailed:
                    return "Geannuleerd. Ontgrendel je kluis met Face ID."
                case errSecItemNotFound:
                    return "De sleutel van deze kluis staat niet meer op dit toestel."
                default:
                    return "De Secure Enclave gaf fout \(code)."
                }
            case .unexpectedData:
                return "De opgeslagen kluissleutel heeft een onverwachte vorm."
            case .secureEnclaveUnavailable:
                return "Dit toestel heeft geen Secure Enclave met biometrie. Obscura maakt geen sleutel zonder hardware."
            }
        }
    }

    /// Leest de kluissleutel, of maakt hem de eerste keer aan. Het openen van
    /// de envelop vraagt om biometrie; zonder gezicht komt er geen sleutel.
    static func loadOrCreate() throws -> Data {
        if let sealed = try storedEnvelope() {
            return try open(sealed)
        }

        // Eenmalige migratie: de oude versie zette 32 bytes los in de Keychain.
        // Die worden één keer ingepakt en daarna verwijderd.
        if let legacy = try legacyKey() {
            let sealed = try seal(legacy)
            try store(sealed)
            deleteLegacyKey()
            return legacy
        }

        var dek = Data(count: dekBytes)
        let status = dek.withUnsafeMutableBytes { buffer -> OSStatus in
            guard let base = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, dekBytes, base)
        }
        guard status == errSecSuccess else { throw KeychainError.status(status) }
        try store(try seal(dek, createIfMissing: true))
        return dek
    }

    static func delete() {
        try? removeEnvelope()
        deleteLegacyKey()
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
        ]
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - Secure Enclave

    /// De sleutel waarmee de kluissleutel wordt ingepakt. Alleen te gebruiken
    /// na biometrie, en alleen zolang de ingeschreven biometrie gelijk blijft.
    private static func sealingKey(createIfMissing: Bool) throws -> SecKey? {
        if let existing = try findSealingKey() { return existing }
        guard createIfMissing else { return nil }

        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &error
        ) else { throw KeychainError.status(errSecParam) }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: keyTag,
                kSecAttrAccessControl as String: access,
            ],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let code = error.map { CFErrorGetCode($0.takeRetainedValue()) } ?? Int(errSecParam)
            switch code {
            case Int(errSecUnimplemented), Int(errSecParam):
                throw KeychainError.secureEnclaveUnavailable
            default:
                throw KeychainError.status(OSStatus(code))
            }
        }
        return key
    }

    private static func findSealingKey() throws -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError.status(status) }
        guard let item, CFGetTypeID(item) == SecKeyGetTypeID() else {
            throw KeychainError.unexpectedData
        }
        return unsafeBitCast(item, to: SecKey.self)
    }

    private static func seal(_ dek: Data, createIfMissing: Bool = false) throws -> Data {
        guard let key = try sealingKey(createIfMissing: createIfMissing) else {
            throw KeychainError.status(errSecItemNotFound)
        }
        var error: Unmanaged<CFError>?
        guard let sealed = SecKeyCreateEncryptedData(
            key,
            .eciesEncryptionCofactorVariableIVX963SHA256AESGCM,
            dek as CFData,
            &error
        ) else { throw errorCode(error) }
        return sealed as Data
    }

    private static func open(_ sealed: Data) throws -> Data {
        guard let key = try sealingKey(createIfMissing: false) else {
            throw KeychainError.status(errSecItemNotFound)
        }
        var error: Unmanaged<CFError>?
        guard let plain = SecKeyCreateDecryptedData(
            key,
            .eciesEncryptionCofactorVariableIVX963SHA256AESGCM,
            sealed as CFData,
            &error
        ) else { throw errorCode(error) }
        let dek = plain as Data
        guard dek.count == dekBytes else { throw KeychainError.unexpectedData }
        return dek
    }

    private static func errorCode(_ error: Unmanaged<CFError>?) -> KeychainError {
        guard let error else { return KeychainError.status(errSecParam) }
        let code = CFErrorGetCode(error.takeRetainedValue())
        switch code {
        case Int(errSecUserCanceled), Int(errSecAuthFailed):
            return KeychainError.status(errSecUserCanceled)
        case Int(errSecItemNotFound):
            return KeychainError.status(errSecItemNotFound)
        default:
            return KeychainError.status(OSStatus(code))
        }
    }

    // MARK: - Envelop in de Keychain

    private static func storedEnvelope() throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError.status(status) }
        guard let data = item as? Data else { throw KeychainError.unexpectedData }
        return data
    }

    private static func store(_ sealed: Data) throws {
        try? removeEnvelope()
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrSynchronizable as String: false,
            kSecValueData as String: sealed,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.status(status) }
    }

    private static func removeEnvelope() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.status(status)
        }
    }

    // MARK: - Oude sleutel (migratie)

    private static func legacyKey() throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: legacyAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError.status(status) }
        guard let data = item as? Data, data.count == dekBytes else {
            throw KeychainError.unexpectedData
        }
        return data
    }

    private static func deleteLegacyKey() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: legacyAccount,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
