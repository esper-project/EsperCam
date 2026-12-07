import Foundation
import CryptoKit
#if canImport(Security)
import Security
#endif

/// Error types for ephemeral session key operations.
public enum EphemeralKeyError: Error, LocalizedError {
    case keychainWriteFailed(OSStatus)
    case keyNotFound
    case encryptionFailed(String)
    case decryptionFailed(String)

    public var errorDescription: String? {
        switch self {
        case .keychainWriteFailed(let status):
            return "Failed to save ephemeral session key to Keychain (OSStatus: \(status))."
        case .keyNotFound:
            return "Ephemeral session key not found or already destroyed."
        case .encryptionFailed(let reason):
            return "Failed to encrypt media fragment: \(reason)"
        case .decryptionFailed(let reason):
            return "Failed to decrypt media fragment: \(reason)"
        }
    }
}

/// Ephemeral symmetric key storage backed by Apple Keychain (Effaceable Storage) for Profile 2 (Anonymous Whistleblower).
///
/// Keys are stored with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` so they survive sudden power loss / reboot,
/// but can be permanently and physically shredded on command via `SecItemDelete` upon redaction or finalization.
public enum EsperEphemeralKeyStore {
    private static let service = "org.esper.security.sessionkey"

    #if targetEnvironment(simulator) || os(macOS)
    // In-memory fallback for unit testing, simulator, and non-iOS platforms
    private static var inMemoryStore: [String: Data] = [:]
    private static let lock = NSLock()
    #endif

    /// Generates a fresh 256-bit AES symmetric key and saves it to the Keychain under the session UUID.
    @discardableResult
    public static func generateAndSaveKey(sessionId: UUID) throws -> SymmetricKey {
        let key = SymmetricKey(size: .bits256)
        let keyData = key.withUnsafeBytes { Data($0) }

        #if !targetEnvironment(simulator) && !os(macOS) && canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: sessionId.uuidString
        ]
        SecItemDelete(query as CFDictionary)

        var attributes = query
        attributes[kSecValueData as String] = keyData
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw EphemeralKeyError.keychainWriteFailed(status)
        }
        #else
        lock.lock()
        inMemoryStore[sessionId.uuidString] = keyData
        lock.unlock()
        #endif

        return key
    }

    /// Generates a fresh 256-bit AES symmetric key and saves it to the Keychain under the session UUID (non-throwing).
    @discardableResult
    public static func generateAndStoreKey(sessionId: UUID) -> SymmetricKey? {
        try? generateAndSaveKey(sessionId: sessionId)
    }

    /// Loads the ephemeral symmetric key for the given session UUID.
    public static func loadKey(sessionId: UUID) -> SymmetricKey? {
        #if !targetEnvironment(simulator) && !os(macOS) && canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: sessionId.uuidString,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else {
            return nil
        }
        return SymmetricKey(data: data)
        #else
        lock.lock()
        defer { lock.unlock() }
        guard let data = inMemoryStore[sessionId.uuidString] else { return nil }
        return SymmetricKey(data: data)
        #endif
    }

    /// Permanently destroys the ephemeral session key from Keychain / memory.
    /// Once deleted from Effaceable Storage, any ciphertext on flash is rendered irreversible random noise.
    public static func destroyKey(sessionId: UUID) {
        #if !targetEnvironment(simulator) && !os(macOS) && canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: sessionId.uuidString
        ]
        SecItemDelete(query as CFDictionary)
        #else
        lock.lock()
        inMemoryStore.removeValue(forKey: sessionId.uuidString)
        lock.unlock()
        #endif
    }

    /// Returns true if a key currently exists for the session UUID.
    public static func hasKey(sessionId: UUID) -> Bool {
        return loadKey(sessionId: sessionId) != nil
    }
}
