import Foundation
import Security
import LocalAuthentication

/// De sleutel van de kluis staat niet in een bestand en niet in het geheugen van
/// de app: hij zit in de Keychain achter Face ID / Touch ID (of de toestelcode),
/// ThisDeviceOnly, en is ongeldig zodra iemand nieuwe biometrie inschrijft.
///
/// Dat is het verschil met de PWA: daar moest een cijfercode de kluis openen en
/// was de sleutel af te leiden uit iets wat je typt. Hier is er geen code om te
/// raden — de hardware geeft de sleutel pas na je gezicht.
enum VaultKeychain {
    private static let service = "com.obscura.vault-key"
    private static let account = "vault-key-v1"

    enum KeychainError: Error {
        case status(OSStatus)
        case unexpectedData
    }

    /// Leest de kluissleutel, of maakt hem de eerste keer aan. Het lezen zelf
    /// vraagt om biometrie; zonder gezicht komt er geen sleutel.
    static func loadOrCreate() throws -> Data {
        if let existing = try read() { return existing }
        var key = Data(count: 32)
        let randomStatus = key.withUnsafeMutableBytes { buffer -> OSStatus in
            guard let base = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, 32, base)
        }
        guard randomStatus == errSecSuccess else { throw KeychainError.status(randomStatus) }

        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.userPresence],
            &error
        ) else {
            throw KeychainError.status(errSecParam)
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessControl as String: access,
            kSecValueData as String: key,
            kSecAttrSynchronizable as String: false,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem { return try read() ?? key }
        guard status == errSecSuccess else { throw KeychainError.status(status) }
        return key
    }

    static func read() throws -> Data? {
        let context = LAContext()
        context.localizedReason = "Ontgrendel je Obscura-kluis"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: context,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError.status(status) }
        guard let data = item as? Data, data.count == 32 else { throw KeychainError.unexpectedData }
        return data
    }

    static func delete() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
