import Foundation
import CryptoKit
#if canImport(Darwin)
import Darwin
#endif
#if canImport(DeviceCheck)
import DeviceCheck
#endif
#if canImport(Security)
import Security
#endif
import EsperCore

private struct CachedTsaToken: Codable {
    let tokenDer: Data
    let genTimeUnixMs: UInt64
}

/// Status of hardware-backed Apple App Attest enrollment for a signer instance.
public enum EsperAttestationStatus: Equatable, Sendable {
    case mockTestMode
    case enrolledProduction(rpIdHashHex: String)
    case enrolledDevelopment(rpIdHashHex: String)
    case notEnrolled
    case unsupported

    public var displayLabel: String {
        switch self {
        case .mockTestMode:
            return "Simulator / Test Mock Key"
        case .enrolledProduction:
            return "Apple App Attest (Production)"
        case .enrolledDevelopment:
            return "Apple App Attest (Sandbox Debug)"
        case .notEnrolled:
            return "Not Enrolled (Online Setup Needed)"
        case .unsupported:
            return "Unsupported on This Device"
        }
    }
}

#if !targetEnvironment(simulator) && !os(macOS) && canImport(Security)
private enum AppAttestKeychainStore {
    private static let service = "org.esper.security.attestation"
    private static let legacyCertKey = "dsk_app_attest_certificate"
    private static let legacyKeyIdKey = "dsk_app_attest_key_id"
    private static let legacyBoundPubkeysHashKey = "dsk_bound_pubkeys_hash"
    private static let certProdKey = "dsk_app_attest_certificate_prod"
    private static let keyIdProdKey = "dsk_app_attest_key_id_prod"
    private static let boundPubkeysHashProdKey = "dsk_bound_pubkeys_hash_prod"
    private static let certDevKey = "dsk_app_attest_certificate_dev"
    private static let keyIdDevKey = "dsk_app_attest_key_id_dev"
    private static let boundPubkeysHashDevKey = "dsk_bound_pubkeys_hash_dev"
    private static let p256SeKey = "dsk_p256_se_data"
    private static let mldsaSeKey = "dsk_mldsa65_se_data"
    private static let mldsaSwKey = "dsk_mldsa65_sw_icr"
    private static let mldsaSeedKey = "dsk_mldsa65_seed"
    private static let tsaTokenV2Key = "dsk_cached_tsa_token_v2"
    private static let legacyTsaTokenKey = "dsk_cached_tsa_token"
    private static let legacyTsaTimestampKey = "dsk_cached_tsa_timestamp"

    @discardableResult
    private static func saveData(_ data: Data, account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let updateAttributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return true
        }
        if updateStatus != errSecItemNotFound {
            fputs("[EsperSecurity] Keychain SecItemUpdate failed for '\(account)': \(updateStatus)\n", stderr)
            return false
        }

        var attributes = query
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let addStatus = SecItemAdd(attributes as CFDictionary, nil)
        if addStatus != errSecSuccess {
            fputs("[EsperSecurity] Keychain SecItemAdd failed for '\(account)': \(addStatus)\n", stderr)
            return false
        }
        return true
    }

    private static func loadData(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else {
            return nil
        }
        return data
    }

    static func saveCertificate(_ data: Data, isProduction: Bool) {
        saveData(data, account: isProduction ? certProdKey : certDevKey)
    }

    static func loadCertificate(matchingPubkeysHash pubkeysHash: Data, isProduction: Bool) -> Data? {
        let cKey = isProduction ? certProdKey : certDevKey
        let hKey = isProduction ? boundPubkeysHashProdKey : boundPubkeysHashDevKey
        guard let cert = loadData(account: cKey),
              let storedHash = loadData(account: hKey),
              storedHash == pubkeysHash else {
            return nil
        }
        return cert
    }

    static func saveBoundPubkeysHash(_ data: Data, isProduction: Bool) {
        saveData(data, account: isProduction ? boundPubkeysHashProdKey : boundPubkeysHashDevKey)
    }

    static func clearAppAttestCertificates() {
        for account in [
            legacyCertKey, legacyKeyIdKey, legacyBoundPubkeysHashKey,
            certProdKey, keyIdProdKey, boundPubkeysHashProdKey,
            certDevKey, keyIdDevKey, boundPubkeysHashDevKey
        ] {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account
            ]
            SecItemDelete(query as CFDictionary)
        }
    }

    static func saveP256SeData(_ data: Data) {
        saveData(data, account: p256SeKey)
    }

    static func loadP256SeData() -> Data? {
        loadData(account: p256SeKey)
    }

    static func saveMldsaSeData(_ data: Data) {
        saveData(data, account: mldsaSeKey)
    }

    static func loadMldsaSeData() -> Data? {
        loadData(account: mldsaSeKey)
    }

    static func saveMldsaSwIcr(_ data: Data) {
        saveData(data, account: mldsaSwKey)
    }

    static func loadMldsaSwIcr() -> Data? {
        loadData(account: mldsaSwKey)
    }

    static func saveMldsaSeed(_ data: Data) {
        saveData(data, account: mldsaSeedKey)
    }

    static func loadMldsaSeed() -> Data? {
        loadData(account: mldsaSeedKey)
    }

    static func saveKeyId(_ keyId: String, isProduction: Bool) {
        guard let data = keyId.data(using: .utf8) else { return }
        saveData(data, account: isProduction ? keyIdProdKey : keyIdDevKey)
    }

    static func loadKeyId(isProduction: Bool) -> String? {
        guard let data = loadData(account: isProduction ? keyIdProdKey : keyIdDevKey),
              let str = String(data: data, encoding: .utf8) else {
            return nil
        }
        return str
    }

    static func saveTsaToken(_ tokenDer: Data, genTimeUnixMs: UInt64) {
        let entry = CachedTsaToken(tokenDer: tokenDer, genTimeUnixMs: genTimeUnixMs)
        if let encoded = try? JSONEncoder().encode(entry) {
            saveData(encoded, account: tsaTokenV2Key)
        }
    }

    static func loadCachedTsaToken(maxAge: TimeInterval = 79_200) -> Data? {
        guard let encoded = loadData(account: tsaTokenV2Key),
              let entry = try? JSONDecoder().decode(CachedTsaToken.self, from: encoded),
              !entry.tokenDer.isEmpty else {
            return nil
        }
        let tokenSec = TimeInterval(entry.genTimeUnixMs) / 1000.0
        let age = Date().timeIntervalSince1970 - tokenSec
        guard age >= -60.0 && age <= maxAge else {
            return nil
        }
        return entry.tokenDer
    }

    static func clearCachedTsaToken() {
        for account in [tsaTokenV2Key, legacyTsaTokenKey, legacyTsaTimestampKey] {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account
            ]
            SecItemDelete(query as CFDictionary)
        }
    }
}
#else
private enum AppAttestKeychainStore {
    private static let lock = NSLock()
    private static var inMemoryTsaToken: CachedTsaToken?

    static func saveTsaToken(_ tokenDer: Data, genTimeUnixMs: UInt64) {
        lock.withLock {
            inMemoryTsaToken = CachedTsaToken(tokenDer: tokenDer, genTimeUnixMs: genTimeUnixMs)
        }
    }

    static func loadCachedTsaToken(maxAge: TimeInterval = 79_200) -> Data? {
        let entry = lock.withLock { inMemoryTsaToken }
        guard let entry, !entry.tokenDer.isEmpty else {
            return nil
        }
        let tokenSec = TimeInterval(entry.genTimeUnixMs) / 1000.0
        let age = Date().timeIntervalSince1970 - tokenSec
        guard age >= -60.0 && age <= maxAge else {
            return nil
        }
        return entry.tokenDer
    }

    static func clearCachedTsaToken() {
        lock.withLock {
            inMemoryTsaToken = nil
        }
    }

    static func clearAppAttestCertificates() {}
}
#endif

/// Heap-allocated 32-byte secret seed container that wipes in place via `memset_s`
/// without sharing backing storage through Swift `Data` Copy-on-Write.
private final class ZeroizingSeedBox {
    private var storage: UnsafeMutableRawBufferPointer?
    private var wiped = false

    init?(copying data: Data) {
        guard data.count == 32 else { return nil }
        let buf = UnsafeMutableRawBufferPointer.allocate(byteCount: 32, alignment: 1)
        _ = data.copyBytes(to: buf.bindMemory(to: UInt8.self))
        self.storage = buf
    }

    /// Returns a fresh, unshared 32-byte `Data` copy, or `nil` if already wiped.
    func copyData() -> Data? {
        guard !wiped, let buf = storage, let base = buf.baseAddress else { return nil }
        return Data(bytes: base, count: buf.count)
    }

    func wipe() {
        guard !wiped else { return }
        wiped = true
        guard let buf = storage else { return }
        if let base = buf.baseAddress, buf.count > 0 {
            #if canImport(Darwin)
            _ = memset_s(base, buf.count, 0, buf.count)
            #else
            buf.initializeMemory(as: UInt8.self, repeating: 0)
            #endif
        }
        buf.deallocate()
        storage = nil
    }

    deinit {
        wipe()
    }
}

/// Hardware-backed or simulator fallback cryptographic signer for Esper.
///
/// Activates hybrid **ECDSA P-256 + FIPS 204 ML-DSA-65**:
/// - `0x0002` (`HARDWARE`): `SecureEnclave.P256` + `SecureEnclave.MLDSA65` (iOS 26+ on devices where `SecureEnclave.isAvailable` and `SecureEnclave.MLDSA65.PrivateKey()` succeed; verified on iPhone 15 / A16 Bionic).
/// - `0x0001` (`SOFTWARE`): `SecureEnclave.P256` (or SW P-256) + `CryptoKit.MLDSA65` (iOS/macOS 26+ when `SecureEnclave.MLDSA65` is unavailable) or Rust `ml-dsa` seed fallback (iOS 17–18 / macOS < 26).
public final class EsperHardwareSigner: HardwareSigner, @unchecked Sendable {
    private let stateLock = NSLock()
    private var softwareKey: P256.Signing.PrivateKey?
    #if !targetEnvironment(simulator) && !os(macOS)
    private var secureEnclaveKey: SecureEnclave.P256.Signing.PrivateKey?
    #endif
    private var mldsaSeKeyBox: Any?
    private var mldsaCryptoKitKeyBox: Any?
    private var mldsaRustSeedBox: ZeroizingSeedBox?

    public let isTestMode: Bool
    public let isEphemeral: Bool
    public let allowDevAttestation: Bool
    public let cryptoSuiteId: UInt16
    private var isDestroyed: Bool = false
    private let cachedPublicKeys: HardwarePublicKeys
    private var cachedCertificate: SignerCertificate?

    public static var defaultAllowDevAttestation: Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }

    private static func zeroizeData(_ data: inout Data) {
        let count = data.count
        if count > 0 {
            data.resetBytes(in: 0..<count)
        }
    }

    private static func randomSeed32() -> Data? {
        var seed = Data(count: 32)
        #if canImport(Security)
        let status = seed.withUnsafeMutableBytes { buf -> OSStatus in
            guard let base = buf.baseAddress else { return errSecAllocate }
            return SecRandomCopyBytes(kSecRandomDefault, 32, base)
        }
        guard status == errSecSuccess else {
            return nil
        }
        return seed
        #else
        var rng = SystemRandomNumberGenerator()
        seed.withUnsafeMutableBytes { buf in
            for i in 0..<buf.count {
                buf[i] = UInt8.random(in: UInt8.min...UInt8.max, using: &rng)
            }
        }
        return seed
        #endif
    }

    private static func pubkeysDigest(p256: Data, mldsa65: Data?) -> Data {
        var combined = Data(p256)
        if let mldsa65 {
            combined.append(mldsa65)
        }
        return Data(SHA256.hash(data: combined))
    }

    public init(
        testMode: Bool = false,
        ephemeral: Bool = false,
        allowDevAttestation: Bool = EsperHardwareSigner.defaultAllowDevAttestation
    ) {
        self.isTestMode = testMode
        self.isEphemeral = ephemeral
        self.allowDevAttestation = allowDevAttestation

        let p256Compressed: Data
        #if !targetEnvironment(simulator) && !os(macOS)
        if !testMode {
            if SecureEnclave.isAvailable {
                let loadedSeP256: SecureEnclave.P256.Signing.PrivateKey? = {
                    if !ephemeral, let saved = AppAttestKeychainStore.loadP256SeData(),
                       let restored = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: saved) {
                        return restored
                    }
                    if let created = try? SecureEnclave.P256.Signing.PrivateKey() {
                        if !ephemeral {
                            AppAttestKeychainStore.saveP256SeData(created.dataRepresentation)
                        }
                        return created
                    }
                    return nil
                }()

                if let seKey = loadedSeP256 {
                    self.secureEnclaveKey = seKey
                    self.softwareKey = nil
                    p256Compressed = seKey.publicKey.compressedRepresentation
                } else {
                    // Fail closed when Secure Enclave P-256 hardware key creation/restoration fails in non-test mode.
                    self.secureEnclaveKey = nil
                    self.softwareKey = nil
                    p256Compressed = Data()
                }
            } else {
                // Fail closed on non-test physical iOS builds when Secure Enclave is unavailable.
                self.secureEnclaveKey = nil
                self.softwareKey = nil
                p256Compressed = Data()
            }
        } else {
            let swKey = P256.Signing.PrivateKey()
            self.softwareKey = swKey
            p256Compressed = swKey.publicKey.compressedRepresentation
        }
        #else
        let swKey = P256.Signing.PrivateKey()
        self.softwareKey = swKey
        p256Compressed = swKey.publicKey.compressedRepresentation
        #endif

        var resolvedMldsaPubkey: Data? = nil
        var resolvedSuite: UInt16 = 0x0001

        #if !targetEnvironment(simulator) && !os(macOS)
        if !testMode && !p256Compressed.isEmpty {
            if #available(iOS 26.0, *) {
                var configuredHardwareMldsa = false
                if SecureEnclave.isAvailable && !p256Compressed.isEmpty {
                    let loadedSeMldsa: SecureEnclave.MLDSA65.PrivateKey? = {
                        if !ephemeral, let saved = AppAttestKeychainStore.loadMldsaSeData(),
                           let restored = try? SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: saved) {
                            return restored
                        }
                        if let created = try? SecureEnclave.MLDSA65.PrivateKey() {
                            if !ephemeral {
                                AppAttestKeychainStore.saveMldsaSeData(created.dataRepresentation)
                            }
                            return created
                        }
                        return nil
                    }()
                    if let seMldsa = loadedSeMldsa {
                        self.mldsaSeKeyBox = seMldsa
                        resolvedMldsaPubkey = seMldsa.publicKey.rawRepresentation
                        resolvedSuite = 0x0002
                        configuredHardwareMldsa = true
                    }
                }
                if !configuredHardwareMldsa {
                    let loadedSwMldsa: CryptoKit.MLDSA65.PrivateKey? = {
                        if !ephemeral, let saved = AppAttestKeychainStore.loadMldsaSwIcr(),
                           let restored = try? CryptoKit.MLDSA65.PrivateKey(integrityCheckedRepresentation: saved) {
                            return restored
                        }
                        if let created = try? CryptoKit.MLDSA65.PrivateKey() {
                            if !ephemeral {
                                AppAttestKeychainStore.saveMldsaSwIcr(created.integrityCheckedRepresentation)
                            }
                            return created
                        }
                        return nil
                    }()
                    if let ckMldsa = loadedSwMldsa {
                        self.mldsaCryptoKitKeyBox = ckMldsa
                        resolvedMldsaPubkey = ckMldsa.publicKey.rawRepresentation
                        resolvedSuite = 0x0001
                    }
                }
            } else {
                let candidateSeed: Data? = {
                    if !ephemeral, let saved = AppAttestKeychainStore.loadMldsaSeed(), saved.count == 32 {
                        return saved
                    }
                    if let created = Self.randomSeed32() {
                        if !ephemeral {
                            AppAttestKeychainStore.saveMldsaSeed(created)
                        }
                        return created
                    }
                    return nil
                }()
                if var seed = candidateSeed {
                    defer { Self.zeroizeData(&seed) }
                    if let pubkey = try? EsperCore.mldsa65Pubkey(fromSeed: seed),
                       let box = ZeroizingSeedBox(copying: seed) {
                        self.mldsaRustSeedBox = box
                        resolvedMldsaPubkey = pubkey
                        resolvedSuite = 0x0001
                    }
                }
            }
        } else {
            if #available(iOS 26.0, *), let ckMldsa = try? CryptoKit.MLDSA65.PrivateKey() {
                self.mldsaCryptoKitKeyBox = ckMldsa
                resolvedMldsaPubkey = ckMldsa.publicKey.rawRepresentation
                resolvedSuite = 0x0001
            } else if var seed = Self.randomSeed32() {
                defer { Self.zeroizeData(&seed) }
                if let pubkey = try? EsperCore.mldsa65Pubkey(fromSeed: seed),
                   let box = ZeroizingSeedBox(copying: seed) {
                    self.mldsaRustSeedBox = box
                    resolvedMldsaPubkey = pubkey
                    resolvedSuite = 0x0001
                }
            }
        }
        #else
        if #available(iOS 26.0, macOS 26.0, *), let ckMldsa = try? CryptoKit.MLDSA65.PrivateKey() {
            self.mldsaCryptoKitKeyBox = ckMldsa
            resolvedMldsaPubkey = ckMldsa.publicKey.rawRepresentation
            resolvedSuite = 0x0001
        } else if var seed = Self.randomSeed32() {
            defer { Self.zeroizeData(&seed) }
            if let pubkey = try? EsperCore.mldsa65Pubkey(fromSeed: seed),
               let box = ZeroizingSeedBox(copying: seed) {
                self.mldsaRustSeedBox = box
                resolvedMldsaPubkey = pubkey
                resolvedSuite = 0x0001
            }
        }
        #endif

        self.cryptoSuiteId = resolvedSuite
        self.cachedPublicKeys = HardwarePublicKeys(
            p256Compressed: p256Compressed,
            mldsa65: resolvedMldsaPubkey
        )
    }

    deinit {
        mldsaRustSeedBox?.wipe()
        mldsaRustSeedBox = nil
    }

    public func publicKeys() -> HardwarePublicKeys {
        return cachedPublicKeys
    }

    public func signerCertificate() -> SignerCertificate {
        stateLock.lock()
        if let cert = cachedCertificate {
            stateLock.unlock()
            return cert
        }
        stateLock.unlock()

        #if !targetEnvironment(simulator) && !os(macOS) && canImport(Security)
        let expectedDigest = Self.pubkeysDigest(
            p256: cachedPublicKeys.p256Compressed,
            mldsa65: cachedPublicKeys.mldsa65
        )
        // Retrieve and locally verify persistent App Attest attestation bound to active DSK pair.
        // Profile 2 ephemeral signers never read or overwrite persistent Keychain certificates.
        if !isTestMode,
           !isEphemeral,
           let mldsa = cachedPublicKeys.mldsa65,
           let storedData = AppAttestKeychainStore.loadCertificate(
               matchingPubkeysHash: expectedDigest,
               isProduction: !allowDevAttestation
           ),
           let _ = try? EsperCore.verifyAppAttestEnrollment(
               attestationCbor: storedData,
               dskP256Compressed: cachedPublicKeys.p256Compressed,
               dskMldsa65: mldsa,
               expectedAppId: nil,
               allowDevEnv: allowDevAttestation,
               allowTestRoots: false
           ) {
            let cert = SignerCertificate(certType: 0x01, bytes: storedData)
            stateLock.lock()
            self.cachedCertificate = cert
            stateLock.unlock()
            return cert
        }
        #endif

        if !isTestMode {
            // Non-test signer without active App Attest enrollment fails closed across all configurations:
            let unenrolledCert = SignerCertificate(certType: 0x01, bytes: Data())
            stateLock.lock()
            self.cachedCertificate = unenrolledCert
            stateLock.unlock()
            return unenrolledCert
        }

        let pubHex = cachedPublicKeys.p256Compressed.map { String(format: "%02x", $0) }.joined()
        let mockCert = SignerCertificate(
            certType: 0x01,
            bytes: Data("ESPER-MOCK-CERT:\(pubHex)".utf8)
        )
        stateLock.lock()
        self.cachedCertificate = mockCert
        stateLock.unlock()
        return mockCert
    }

    /// Returns the verified App Attest enrollment status for this signer.
    public func attestationStatus(allowDevEnv: Bool? = nil) -> EsperAttestationStatus {
        if isTestMode {
            return .mockTestMode
        }
        #if !targetEnvironment(simulator) && !os(macOS) && canImport(DeviceCheck)
        guard DCAppAttestService.shared.isSupported else {
            return .unsupported
        }
        let cert = signerCertificate()
        guard !cert.bytes.isEmpty, let mldsa = cachedPublicKeys.mldsa65 else {
            return .notEnrolled
        }
        let effectiveAllowDev = allowDevEnv ?? allowDevAttestation
        if let info = try? EsperCore.verifyAppAttestEnrollment(
            attestationCbor: cert.bytes,
            dskP256Compressed: cachedPublicKeys.p256Compressed,
            dskMldsa65: mldsa,
            expectedAppId: nil,
            allowDevEnv: effectiveAllowDev,
            allowTestRoots: false
        ) {
            return info.isProductionEnv
                ? .enrolledProduction(rpIdHashHex: info.rpIdHashHex)
                : .enrolledDevelopment(rpIdHashHex: info.rpIdHashHex)
        }
        return .notEnrolled
        #else
        return .unsupported
        #endif
    }

    /// Ensures the signer holds a locally verified App Attest certificate matching the active
    /// environment, triggering online enrollment only if missing or invalid.
    public func ensureEnrolledWithAppAttest(allowDevEnv: Bool? = nil) async throws -> SignerCertificate {
        if isTestMode {
            return signerCertificate()
        }
        let existing = signerCertificate()
        if !existing.bytes.isEmpty {
            return existing
        }
        return try await enrollWithAppAttest(allowDevEnv: allowDevEnv)
    }

    /// Clears cached App Attest certificates from Keychain and memory.
    public func clearAppAttestEnrollment() {
        stateLock.lock()
        cachedCertificate = nil
        stateLock.unlock()
        AppAttestKeychainStore.clearAppAttestCertificates()
    }

    /// Performs physical hardware App Attest enrollment (see `docs/format/cddl/esper-v1.cddl`).
    /// Binds Secure Enclave Device Signing Key (DSK) public keys into Apple App Attest attestation:
    /// `clientDataHash = SHA256("ESPER-v1-DSK-BIND" || dsk_p256_pub || dsk_mldsa_pub)`
    /// and verifies the returned Apple X.509 chain, nonce, and `rpIdHash` before caching.
    public func enrollWithAppAttest(allowDevEnv: Bool? = nil) async throws -> SignerCertificate {
        #if !targetEnvironment(simulator) && !os(macOS) && canImport(DeviceCheck) && canImport(Security)
        if isTestMode {
            return signerCertificate()
        }
        guard DCAppAttestService.shared.isSupported else {
            throw EsperError.SecurityError(reason: "Apple App Attest is not supported on this platform or device")
        }

        guard cachedPublicKeys.p256Compressed.count == 33 else {
            throw EsperError.SecurityError(reason: "Secure Enclave P-256 key unavailable")
        }
        guard let mldsa = cachedPublicKeys.mldsa65, mldsa.count == 1952 else {
            throw EsperError.SecurityError(reason: "ML-DSA-65 public key unavailable (1,952 bytes required)")
        }

        let effectiveAllowDev = allowDevEnv ?? allowDevAttestation
        let service = DCAppAttestService.shared
        let keyId = try await service.generateKey()

        var clientData = Data("ESPER-v1-DSK-BIND".utf8)
        clientData.append(cachedPublicKeys.p256Compressed)
        clientData.append(mldsa)
        let clientDataHash = Data(SHA256.hash(data: clientData))

        let attestationObject = try await service.attestKey(keyId, clientDataHash: clientDataHash)
        let verified = try EsperCore.verifyAppAttestEnrollment(
            attestationCbor: attestationObject,
            dskP256Compressed: cachedPublicKeys.p256Compressed,
            dskMldsa65: mldsa,
            expectedAppId: nil,
            allowDevEnv: effectiveAllowDev,
            allowTestRoots: false
        )

        let cert = SignerCertificate(certType: 0x01, bytes: attestationObject)
        setCertificate(cert)

        if !isEphemeral {
            let pubkeysHash = Self.pubkeysDigest(
                p256: cachedPublicKeys.p256Compressed,
                mldsa65: mldsa
            )
            let isProdSlot = verified.isProductionEnv
            AppAttestKeychainStore.saveKeyId(keyId, isProduction: isProdSlot)
            AppAttestKeychainStore.saveCertificate(attestationObject, isProduction: isProdSlot)
            AppAttestKeychainStore.saveBoundPubkeysHash(pubkeysHash, isProduction: isProdSlot)
        }
        return cert
        #else
        if isTestMode {
            return signerCertificate()
        }
        throw EsperError.SecurityError(reason: "Apple App Attest is not supported on this platform or device")
        #endif
    }

    public func setCertificate(_ cert: SignerCertificate) {
        stateLock.lock()
        self.cachedCertificate = cert
        stateLock.unlock()
    }

    public func signP256(message: Data) throws -> Data {
        stateLock.lock()
        let destroyed = isDestroyed
        let swKeySnapshot = softwareKey
        #if !targetEnvironment(simulator) && !os(macOS)
        let seKeySnapshot = secureEnclaveKey
        #endif
        stateLock.unlock()

        guard !destroyed else {
            throw SignerError.KeyDestroyed
        }

        #if !targetEnvironment(simulator) && !os(macOS)
        if let seKey = seKeySnapshot {
            do {
                let sig = try seKey.signature(for: message)
                return sig.rawRepresentation
            } catch {
                throw SignerError.SignatureFailed(reason: error.localizedDescription)
            }
        }
        #endif

        guard let swKey = swKeySnapshot else {
            #if !targetEnvironment(simulator) && !os(macOS)
            if !isTestMode {
                throw SignerError.HardwareUnavailable(reason: "Secure Enclave P-256 key unavailable")
            }
            #endif
            throw SignerError.KeyDestroyed
        }

        do {
            let sig = try swKey.signature(for: message)
            return sig.rawRepresentation
        } catch {
            throw SignerError.SignatureFailed(reason: error.localizedDescription)
        }
    }

    public func signMldsa65(message: Data) throws -> Data {
        stateLock.lock()
        let destroyed = isDestroyed
        let seBox = mldsaSeKeyBox
        let ckBox = mldsaCryptoKitKeyBox
        var rustSeedCopy = mldsaRustSeedBox?.copyData()
        stateLock.unlock()
        defer {
            if rustSeedCopy != nil {
                Self.zeroizeData(&rustSeedCopy!)
            }
        }

        guard !destroyed else {
            throw SignerError.KeyDestroyed
        }

        #if !targetEnvironment(simulator) && !os(macOS)
        if #available(iOS 26.0, *), let seMldsa = seBox as? SecureEnclave.MLDSA65.PrivateKey {
            do {
                return try seMldsa.signature(for: message)
            } catch {
                throw SignerError.SignatureFailed(reason: error.localizedDescription)
            }
        }
        #else
        _ = seBox
        #endif

        if #available(iOS 26.0, macOS 26.0, *), let ckMldsa = ckBox as? CryptoKit.MLDSA65.PrivateKey {
            do {
                return try ckMldsa.signature(for: message)
            } catch {
                throw SignerError.SignatureFailed(reason: error.localizedDescription)
            }
        }

        if let rustSeed = rustSeedCopy {
            do {
                return try EsperCore.mldsa65Sign(seed: rustSeed, message: message)
            } catch {
                throw SignerError.SignatureFailed(reason: error.localizedDescription)
            }
        }

        throw SignerError.HardwareUnavailable(
            reason: "ML-DSA-65 key unavailable; Esper v1 requires hybrid suite 0x0001 or 0x0002"
        )
    }

    public func destroy() throws {
        stateLock.lock()
        isDestroyed = true
        softwareKey = nil
        #if !targetEnvironment(simulator) && !os(macOS)
        secureEnclaveKey = nil
        #endif
        mldsaSeKeyBox = nil
        mldsaCryptoKitKeyBox = nil
        mldsaRustSeedBox?.wipe()
        mldsaRustSeedBox = nil
        stateLock.unlock()
    }
}

/// Security manager orchestrating hardware signing and TSA time-bounds synchronization.
public final class EsperSecurityManager {
    public init() {}

    /// Instantiates a hardware or software-fallback signer (`0x0002` SEP or `0x0001` hybrid ML-DSA-65).
    public func createSigner(
        testMode: Bool = false,
        ephemeral: Bool = false,
        allowDevAttestation: Bool = EsperHardwareSigner.defaultAllowDevAttestation
    ) -> EsperHardwareSigner {
        EsperHardwareSigner(
            testMode: testMode,
            ephemeral: ephemeral,
            allowDevAttestation: allowDevAttestation
        )
    }

    public static let defaultTSAURL = URL(string: "https://timestamp.acs.microsoft.com")!
    public static let fallbackTSAURL = URL(string: "https://zeitstempel.dfn.de")!
    public static let defaultTSAURLs: [URL] = [defaultTSAURL, fallbackTSAURL]
    public static let defaultTMinCacheMaxAge: TimeInterval = 79_200

    private static func randomSeed32() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        #if canImport(Security)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess {
            return Data(bytes)
        }
        #endif
        var rng = SystemRandomNumberGenerator()
        for idx in bytes.indices {
            bytes[idx] = UInt8.random(in: 0...255, using: &rng)
        }
        return Data(bytes)
    }

    /// Performs hardware App Attest enrollment using a production hardware signer.
    public func enrollWithAppAttest(allowDevEnv: Bool = EsperHardwareSigner.defaultAllowDevAttestation) async throws -> SignerCertificate {
        try await createSigner(testMode: false, allowDevAttestation: allowDevEnv)
            .enrollWithAppAttest(allowDevEnv: allowDevEnv)
    }

    /// Performs hardware App Attest enrollment for the given signer.
    public func enrollWithAppAttest(signer: EsperHardwareSigner, allowDevEnv: Bool? = nil) async throws -> SignerCertificate {
        try await signer.enrollWithAppAttest(allowDevEnv: allowDevEnv)
    }

    /// Silently pre-enrolls the device with Apple App Attest on launch if needed (no-op on Simulator).
    @discardableResult
    public func prefetchAppAttestIfNeeded(
        allowDevEnv: Bool = EsperHardwareSigner.defaultAllowDevAttestation
    ) async -> EsperAttestationStatus {
        #if !targetEnvironment(simulator) && !os(macOS)
        let signer = createSigner(testMode: false, ephemeral: false, allowDevAttestation: allowDevEnv)
        _ = try? await signer.ensureEnrolledWithAppAttest(allowDevEnv: allowDevEnv)
        return signer.attestationStatus(allowDevEnv: allowDevEnv)
        #else
        return .mockTestMode
        #endif
    }

    /// Fetches a `T_min` time-bound `TimeStampToken` from an RFC 3161 TSA server.
    ///
    /// 1. Queries RFC 3161 TSA server(s) with a 2.0s timeout and a fresh random SHA-256 `TimeStampReq`.
    /// 2. Verifies the returned `TimeStampResp` offline against trusted WebPKI roots (`allowTestRoots: false`)
    ///    and caches the unwrapped canonical `TimeStampToken` DER for up to 22 hours against its `genTime`.
    /// 3. If offline/timed out, returns cached token if `<= 22` hours old.
    /// 4. If no cached token is available:
    ///    - `isTestMode == true`: returns `tokenType: 0x00` (strictly marked test token, rejected by production verifiers).
    ///    - `isTestMode == false`: fails closed by throwing `EsperError.SecurityError`.
    public func fetchTMinToken(
        tsaURL: URL? = nil,
        timeout: TimeInterval = 2.0,
        isTestMode: Bool = false
    ) async throws -> TimeToken {
        let seed = Self.randomSeed32()
        let requestBody = try EsperCore.buildTsaRequest(digest: seed)
        let candidateURLs = tsaURL.map { [$0] } ?? Self.defaultTSAURLs

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        let deadline = Date().addingTimeInterval(max(0.05, timeout))
        var verifiedToken: VerifiedTsaToken? = nil
        for (index, candidateURL) in candidateURLs.enumerated() {
            let remaining = deadline.timeIntervalSinceNow
            guard remaining > 0.05 else { break }
            let budget: TimeInterval = (candidateURLs.count > 1 && index == 0)
                ? min(remaining, max(0.2, timeout * 0.6))
                : remaining

            var request = URLRequest(url: candidateURL, timeoutInterval: budget)
            request.httpMethod = "POST"
            request.setValue("application/timestamp-query", forHTTPHeaderField: "Content-Type")
            request.setValue("application/timestamp-reply", forHTTPHeaderField: "Accept")
            request.httpBody = requestBody

            if let (data, response) = try? await session.data(for: request),
               let http = response as? HTTPURLResponse,
               http.statusCode == 200,
               let verified = try? EsperCore.verifyTsaResponse(
                   respBytes: data,
                   expectedDigest: seed,
                   allowTestRoots: false
               ) {
                verifiedToken = verified
                break
            }
        }

        if let verified = verifiedToken {
            AppAttestKeychainStore.saveTsaToken(verified.tokenDer, genTimeUnixMs: verified.genTimeUnixMs)
            return TimeToken(tokenType: 0x01, bytes: verified.tokenDer)
        }

        if let cached = cachedTMinToken(maxAge: Self.defaultTMinCacheMaxAge) {
            return cached
        }

        if !isTestMode {
            throw EsperError.SecurityError(
                reason: "RFC 3161 TSA server unreachable and no valid cached token available within 22 hours"
            )
        }

        // Strictly mark test token as tokenType: 0x00 so production trust store rejects it
        return TimeToken(tokenType: 0x00, bytes: Data("ESPER-TEST-TSA-TOKEN".utf8))
    }

    /// Returns the cached `T_min` token if one is available and within `maxAge` (default 22h).
    public func cachedTMinToken(maxAge: TimeInterval = EsperSecurityManager.defaultTMinCacheMaxAge) -> TimeToken? {
        guard let cached = AppAttestKeychainStore.loadCachedTsaToken(maxAge: maxAge) else {
            return nil
        }
        return TimeToken(tokenType: 0x01, bytes: cached)
    }

    /// Explicitly seeds the `T_min` cache (primarily for deterministic testing).
    public func cacheTMinToken(
        _ tokenDer: Data,
        genTimeUnixMs: UInt64 = UInt64(Date().timeIntervalSince1970 * 1000)
    ) {
        AppAttestKeychainStore.saveTsaToken(tokenDer, genTimeUnixMs: genTimeUnixMs)
    }

    /// Clears the cached `T_min` token (primarily for deterministic testing).
    public func clearCachedTMinToken() {
        AppAttestKeychainStore.clearCachedTsaToken()
    }

    /// Silently pre-fetches and caches a `T_min` token on app launch if no fresh cached token exists.
    /// Never throws; returns the ready `TimeToken` if available or `nil` if offline.
    @discardableResult
    public func prefetchTMinIfNeeded(
        tsaURL: URL? = nil,
        timeout: TimeInterval = 2.0,
        isTestMode: Bool = false
    ) async -> TimeToken? {
        if let cached = cachedTMinToken(maxAge: Self.defaultTMinCacheMaxAge) {
            return cached
        }
        return try? await fetchTMinToken(tsaURL: tsaURL, timeout: timeout, isTestMode: isTestMode)
    }

    /// Fetches and cryptographically verifies a canonical `T_max` RFC 3161 `TimeStampToken` (DER)
    /// bound to a capture's 32-byte `Final_Chain_Hash` digest.
    ///
    /// Waits at most `timeout` seconds (default `1.5s` on capture stop per Esper v1 spec) across primary
    /// and fallback TSA servers. Returns `nil` if offline or timed out so the caller can save with
    /// `T_min` and enqueue the master in `EsperStorageManager` for delayed `T_max` attachment.
    public func fetchTMaxReceipt(
        forDigest digest: Data,
        tsaURL: URL? = nil,
        timeout: TimeInterval = 1.5
    ) async -> Data? {
        guard digest.count == 32, timeout > 0 else { return nil }
        guard let requestBody = try? EsperCore.buildTsaRequest(digest: digest) else { return nil }

        let deadline = Date().addingTimeInterval(timeout)

        func queryTSA(_ url: URL, budget: TimeInterval) async -> Data? {
            guard budget > 0.05 else { return nil }
            var req = URLRequest(url: url, timeoutInterval: budget)
            req.httpMethod = "POST"
            req.setValue("application/timestamp-query", forHTTPHeaderField: "Content-Type")
            req.setValue("application/timestamp-reply", forHTTPHeaderField: "Accept")
            req.httpBody = requestBody

            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest = budget
            config.timeoutIntervalForResource = budget
            let session = URLSession(configuration: config)
            defer { session.finishTasksAndInvalidate() }

            do {
                let (data, response) = try await session.data(for: req)
                if let http = response as? HTTPURLResponse,
                   http.statusCode == 200,
                   let verified = try? EsperCore.verifyTsaResponse(
                       respBytes: data,
                       expectedDigest: digest,
                       allowTestRoots: false
                   ) {
                    return verified.tokenDer
                }
            } catch {
                // Offline or timed out
            }
            return nil
        }

        let primaryURL = tsaURL ?? Self.defaultTSAURL
        let primaryBudget = tsaURL == nil ? min(timeout, max(0.2, timeout * 0.6)) : timeout
        if let tokenDer = await queryTSA(primaryURL, budget: primaryBudget) {
            return tokenDer
        }

        if tsaURL == nil {
            let remaining = deadline.timeIntervalSinceNow
            if remaining > 0.05, let fallbackTokenDer = await queryTSA(Self.fallbackTSAURL, budget: remaining) {
                return fallbackTokenDer
            }
        }

        return nil
    }
}

extension EsperError {
    public static func SecurityError(reason: String) -> EsperError {
        return .CryptoError(reason: reason)
    }
}
