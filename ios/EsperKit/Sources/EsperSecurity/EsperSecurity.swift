import Foundation
import CryptoKit
#if canImport(DeviceCheck)
import DeviceCheck
#endif
#if canImport(Security)
import Security
#endif
import EsperCore

#if !targetEnvironment(simulator) && !os(macOS) && canImport(Security)
private enum AppAttestKeychainStore {
    private static let service = "org.esper.security.attestation"
    private static let certKey = "dsk_app_attest_certificate"
    private static let keyIdKey = "dsk_app_attest_key_id"
    private static let boundPubkeysHashKey = "dsk_bound_pubkeys_hash"
    private static let p256SeKey = "dsk_p256_se_data"
    private static let mldsaSeKey = "dsk_mldsa65_se_data"
    private static let mldsaSwKey = "dsk_mldsa65_sw_icr"
    private static let mldsaSeedKey = "dsk_mldsa65_seed"
    private static let tsaTokenKey = "dsk_cached_tsa_token"
    private static let tsaTimestampKey = "dsk_cached_tsa_timestamp"

    private static func saveData(_ data: Data, account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)

        var attributes = query
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(attributes as CFDictionary, nil)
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

    static func saveCertificate(_ data: Data) {
        saveData(data, account: certKey)
    }

    static func loadCertificate(matchingPubkeysHash pubkeysHash: Data) -> Data? {
        guard let cert = loadData(account: certKey),
              let storedHash = loadData(account: boundPubkeysHashKey),
              storedHash == pubkeysHash else {
            return nil
        }
        return cert
    }

    static func saveBoundPubkeysHash(_ data: Data) {
        saveData(data, account: boundPubkeysHashKey)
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

    static func saveKeyId(_ keyId: String) {
        guard let data = keyId.data(using: .utf8) else { return }
        saveData(data, account: keyIdKey)
    }

    static func loadKeyId() -> String? {
        guard let data = loadData(account: keyIdKey),
              let str = String(data: data, encoding: .utf8) else {
            return nil
        }
        return str
    }

    static func saveTsaToken(_ data: Data) {
        saveData(data, account: tsaTokenKey)
        let now = String(Date().timeIntervalSince1970)
        if let tsData = now.data(using: .utf8) {
            saveData(tsData, account: tsaTimestampKey)
        }
    }

    static func loadCachedTsaToken(maxAge: TimeInterval = 86_400) -> Data? {
        guard let token = loadData(account: tsaTokenKey),
              let tsData = loadData(account: tsaTimestampKey),
              let tsStr = String(data: tsData, encoding: .utf8),
              let timestamp = Double(tsStr) else {
            return nil
        }
        let age = Date().timeIntervalSince1970 - timestamp
        guard age >= 0 && age <= maxAge else {
            return nil
        }
        return token
    }

    static func clearCachedTsaToken() {
        for account in [tsaTokenKey, tsaTimestampKey] {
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
    private static var inMemoryTsaToken: Data?
    private static var inMemoryTsaTimestamp: TimeInterval?

    static func saveTsaToken(_ data: Data) {
        inMemoryTsaToken = data
        inMemoryTsaTimestamp = Date().timeIntervalSince1970
    }

    static func loadCachedTsaToken(maxAge: TimeInterval = 86_400) -> Data? {
        guard let token = inMemoryTsaToken, let timestamp = inMemoryTsaTimestamp else {
            return nil
        }
        let age = Date().timeIntervalSince1970 - timestamp
        guard age >= 0 && age <= maxAge else {
            return nil
        }
        return token
    }

    static func clearCachedTsaToken() {
        inMemoryTsaToken = nil
        inMemoryTsaTimestamp = nil
    }
}
#endif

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
    private var mldsaRustSeed: Data?

    public let isTestMode: Bool
    /// When `true`, a non-test signer that has no App Attest enrollment emits an explicit
    /// `ESPER-MOCK-CERT:DEV-UNENROLLED:` certificate instead of empty certificate bytes.
    ///
    /// The signing keys stay unchanged (Secure Enclave on device). Only the certificate is a
    /// mock: strict verifiers reject it (`UntrustedRoot`), and `--allow-test-roots` verifiers
    /// report `SOFTWARE_MOCK_ROOT`. Callers must set this only in development builds.
    public let devMockCertificateWhenUnenrolled: Bool
    public let cryptoSuiteId: UInt16
    private var isDestroyed: Bool = false
    private let cachedPublicKeys: HardwarePublicKeys
    private var cachedCertificate: SignerCertificate?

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

    public init(testMode: Bool = false, ephemeral: Bool = false, devMockCertificateWhenUnenrolled: Bool = false) {
        self.isTestMode = testMode
        self.devMockCertificateWhenUnenrolled = devMockCertificateWhenUnenrolled

        let p256Compressed: Data
        #if !targetEnvironment(simulator) && !os(macOS)
        if !testMode && SecureEnclave.isAvailable {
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
        if !testMode {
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
                if let seed = candidateSeed, let pubkey = try? EsperCore.mldsa65Pubkey(fromSeed: seed) {
                    self.mldsaRustSeed = seed
                    resolvedMldsaPubkey = pubkey
                    resolvedSuite = 0x0001
                }
            }
        } else {
            if #available(iOS 26.0, *), let ckMldsa = try? CryptoKit.MLDSA65.PrivateKey() {
                self.mldsaCryptoKitKeyBox = ckMldsa
                resolvedMldsaPubkey = ckMldsa.publicKey.rawRepresentation
                resolvedSuite = 0x0001
            } else if let seed = Self.randomSeed32(),
                      let pubkey = try? EsperCore.mldsa65Pubkey(fromSeed: seed) {
                self.mldsaRustSeed = seed
                resolvedMldsaPubkey = pubkey
                resolvedSuite = 0x0001
            }
        }
        #else
        if #available(iOS 26.0, macOS 26.0, *), let ckMldsa = try? CryptoKit.MLDSA65.PrivateKey() {
            self.mldsaCryptoKitKeyBox = ckMldsa
            resolvedMldsaPubkey = ckMldsa.publicKey.rawRepresentation
            resolvedSuite = 0x0001
        } else if let seed = Self.randomSeed32(),
                  let pubkey = try? EsperCore.mldsa65Pubkey(fromSeed: seed) {
            self.mldsaRustSeed = seed
            resolvedMldsaPubkey = pubkey
            resolvedSuite = 0x0001
        }
        #endif

        self.cryptoSuiteId = resolvedSuite
        self.cachedPublicKeys = HardwarePublicKeys(
            p256Compressed: p256Compressed,
            mldsa65: resolvedMldsaPubkey
        )
    }

    deinit {
        if let count = mldsaRustSeed?.count, count > 0 {
            mldsaRustSeed?.resetBytes(in: 0..<count)
        }
        mldsaRustSeed = nil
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
        // Retrieve persistent App Attest attestation object bound to the active DSK pair
        if !isTestMode, let storedData = AppAttestKeychainStore.loadCertificate(matchingPubkeysHash: expectedDigest) {
            let cert = SignerCertificate(certType: 0x01, bytes: storedData)
            stateLock.lock()
            self.cachedCertificate = cert
            stateLock.unlock()
            return cert
        }
        #endif

        let pubHex = cachedPublicKeys.p256Compressed.map { String(format: "%02x", $0) }.joined()

        if !isTestMode && devMockCertificateWhenUnenrolled && !cachedPublicKeys.p256Compressed.isEmpty {
            // Development builds only: label the unenrolled hardware key with an explicit mock root.
            // Strict verifiers reject `ESPER-MOCK` certificates; they never claim hardware trust.
            let devCert = SignerCertificate(
                certType: 0x01,
                bytes: Data("ESPER-MOCK-CERT:DEV-UNENROLLED:\(pubHex)".utf8)
            )
            stateLock.lock()
            self.cachedCertificate = devCert
            stateLock.unlock()
            return devCert
        }

        if !isTestMode {
            // Non-test signer without active App Attest enrollment fails closed across all configurations:
            let unenrolledCert = SignerCertificate(certType: 0x01, bytes: Data())
            stateLock.lock()
            self.cachedCertificate = unenrolledCert
            stateLock.unlock()
            return unenrolledCert
        }

        let mockCert = SignerCertificate(
            certType: 0x01,
            bytes: Data("ESPER-MOCK-CERT:\(pubHex)".utf8)
        )
        stateLock.lock()
        self.cachedCertificate = mockCert
        stateLock.unlock()
        return mockCert
    }

    /// Performs physical hardware App Attest enrollment (see `docs/format/cddl/esper-v1.cddl`).
    /// Binds Secure Enclave Device Signing Key (DSK) public keys into Apple App Attest attestation:
    /// `clientDataHash = SHA256("ESPER-v1-DSK-BIND" || dsk_p256_pub [|| dsk_mldsa_pub])`
    public func enrollWithAppAttest() async throws -> SignerCertificate {
        #if !targetEnvironment(simulator) && !os(macOS) && canImport(DeviceCheck) && canImport(Security)
        if isTestMode {
            return signerCertificate()
        }
        guard DCAppAttestService.shared.isSupported else {
            throw EsperError.SecurityError(reason: "Apple App Attest is not supported on this platform or device")
        }

        guard !cachedPublicKeys.p256Compressed.isEmpty else {
            throw EsperError.SecurityError(reason: "Secure Enclave P-256 key unavailable")
        }

        let service = DCAppAttestService.shared
        // Always generate a fresh App Attest keyId when attesting a new or rotated public-key bundle.
        let keyId = try await service.generateKey()

        var clientData = Data("ESPER-v1-DSK-BIND".utf8)
        clientData.append(cachedPublicKeys.p256Compressed)
        if let mldsa = cachedPublicKeys.mldsa65 {
            clientData.append(mldsa)
        }
        let clientDataHash = Data(SHA256.hash(data: clientData))

        let attestationObject = try await service.attestKey(keyId, clientDataHash: clientDataHash)
        let cert = SignerCertificate(certType: 0x01, bytes: attestationObject)
        let pubkeysHash = Self.pubkeysDigest(
            p256: cachedPublicKeys.p256Compressed,
            mldsa65: cachedPublicKeys.mldsa65
        )

        setCertificate(cert)
        AppAttestKeychainStore.saveKeyId(keyId)
        AppAttestKeychainStore.saveCertificate(attestationObject)
        AppAttestKeychainStore.saveBoundPubkeysHash(pubkeysHash)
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
        let rustSeed = mldsaRustSeed
        stateLock.unlock()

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

        if let rustSeed {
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
        if let count = mldsaRustSeed?.count, count > 0 {
            mldsaRustSeed?.resetBytes(in: 0..<count)
        }
        mldsaRustSeed = nil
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
        devMockCertificateWhenUnenrolled: Bool = false
    ) -> EsperHardwareSigner {
        EsperHardwareSigner(
            testMode: testMode,
            ephemeral: ephemeral,
            devMockCertificateWhenUnenrolled: devMockCertificateWhenUnenrolled
        )
    }

    public static let defaultTSAURL = URL(string: "https://timestamp.sectigo.com")!
    public static let fallbackTSAURL = URL(string: "https://freetsa.org/tsr")!

    /// Performs hardware App Attest enrollment using a production hardware signer.
    public func enrollWithAppAttest() async throws -> SignerCertificate {
        try await createSigner(testMode: false).enrollWithAppAttest()
    }

    /// Performs hardware App Attest enrollment for the given signer.
    public func enrollWithAppAttest(signer: EsperHardwareSigner) async throws -> SignerCertificate {
        try await signer.enrollWithAppAttest()
    }

    /// Fetches a T_min time-bound token from an RFC 3161 TSA server.
    ///
    /// 1. Queries RFC 3161 TSA server with 2.0s timeout and genuine SHA-256 TimeStampReq.
    /// 2. If online fetch succeeds, caches the token for up to 24 hours.
    /// 3. If offline/timed out, returns cached token if <= 24 hours old.
    /// 4. If no cached token is available:
    ///    - `isTestMode == true`: returns tokenType: 0x00 (strictly marked test token, rejected by production verifiers).
    ///    - `isTestMode == false`: fails closed by throwing EsperError.SecurityError.
    public func fetchTMinToken(
        tsaURL: URL? = nil,
        timeout: TimeInterval = 2.0,
        isTestMode: Bool = false
    ) async throws -> TimeToken {
        let targetURL = tsaURL ?? Self.defaultTSAURL
        let dummyDigest = Data(repeating: 0xaa, count: 32)
        let requestBody = EsperCore.buildTsaRequest(digest: dummyDigest)

        var request = URLRequest(url: targetURL, timeoutInterval: timeout)
        request.httpMethod = "POST"
        request.setValue("application/timestamp-query", forHTTPHeaderField: "Content-Type")
        request.setValue("application/timestamp-reply", forHTTPHeaderField: "Accept")
        request.httpBody = requestBody

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        var fetchedData: Data? = nil
        do {
            let (data, response) = try await session.data(for: request)
            if let httpResponse = response as? HTTPURLResponse,
               httpResponse.statusCode == 200,
               Self.isValidRfc3161GrantedResponse(data) {
                fetchedData = data
            }
        } catch {
            // Primary TSA failed or timed out
        }

        // If primary default TSA failed, attempt fallback HTTPS TSA server
        if fetchedData == nil && tsaURL == nil {
            var fallbackReq = URLRequest(url: Self.fallbackTSAURL, timeoutInterval: timeout)
            fallbackReq.httpMethod = "POST"
            fallbackReq.setValue("application/timestamp-query", forHTTPHeaderField: "Content-Type")
            fallbackReq.setValue("application/timestamp-reply", forHTTPHeaderField: "Accept")
            fallbackReq.httpBody = requestBody
            if let (fbData, fbResp) = try? await session.data(for: fallbackReq),
               let fbHttp = fbResp as? HTTPURLResponse,
               fbHttp.statusCode == 200,
               Self.isValidRfc3161GrantedResponse(fbData) {
                fetchedData = fbData
            }
        }

        if let validData = fetchedData {
            AppAttestKeychainStore.saveTsaToken(validData)
            return TimeToken(tokenType: 0x01, bytes: validData)
        }

        if let cached = AppAttestKeychainStore.loadCachedTsaToken(maxAge: 86_400) {
            return TimeToken(tokenType: 0x01, bytes: cached)
        }

        if !isTestMode {
            throw EsperError.SecurityError(
                reason: "RFC 3161 TSA server unreachable and no valid cached token available within 24 hours"
            )
        }

        // Strictly mark test token as tokenType: 0x00 so production trust store rejects it
        return TimeToken(tokenType: 0x00, bytes: Data("ESPER-TEST-TSA-TOKEN".utf8))
    }

    /// Returns the cached `T_min` token if one is available and within `maxAge` (default 24h).
    public func cachedTMinToken(maxAge: TimeInterval = 86_400) -> TimeToken? {
        guard let cached = AppAttestKeychainStore.loadCachedTsaToken(maxAge: maxAge) else {
            return nil
        }
        return TimeToken(tokenType: 0x01, bytes: cached)
    }

    /// Explicitly seeds the `T_min` cache (primarily for deterministic testing).
    public func cacheTMinToken(_ bytes: Data) {
        AppAttestKeychainStore.saveTsaToken(bytes)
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
        if let cached = cachedTMinToken(maxAge: 86_400) {
            return cached
        }
        return try? await fetchTMinToken(tsaURL: tsaURL, timeout: timeout, isTestMode: isTestMode)
    }

    /// Fetches a `T_max` RFC 3161 timestamp receipt bound to a capture's 32-byte manifest/chain digest.
    ///
    /// Waits at most `timeout` seconds (default `1.5s` on capture stop per Esper v1 spec) across primary
    /// and fallback TSA servers. Returns `nil` if offline or timed out so the caller can save with
    /// `T_min` and enqueue the master in `EsperStorageManager` for delayed `T_max` attachment.
    public func fetchTMaxReceipt(
        forDigest digest: Data,
        tsaURL: URL? = nil,
        timeout: TimeInterval = 1.5
    ) async -> Data? {
        guard !digest.isEmpty, timeout > 0 else { return nil }

        let requestBody = EsperCore.buildTsaRequest(digest: digest)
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
                   Self.isValidRfc3161GrantedResponse(data) {
                    return data
                }
            } catch {
                // Offline or timed out
            }
            return nil
        }

        let primaryURL = tsaURL ?? Self.defaultTSAURL
        let primaryBudget = tsaURL == nil ? min(timeout, max(0.2, timeout * 0.6)) : timeout
        if let receipt = await queryTSA(primaryURL, budget: primaryBudget) {
            return receipt
        }

        if tsaURL == nil {
            let remaining = deadline.timeIntervalSinceNow
            if remaining > 0.05, let fallbackReceipt = await queryTSA(Self.fallbackTSAURL, budget: remaining) {
                return fallbackReceipt
            }
        }

        return nil
    }

    /// Parses an RFC 3161 DER `TimeStampResp` header (`SEQUENCE { PKIStatusInfo SEQUENCE { INTEGER status ... } ... }`)
    /// and returns `true` only if `PKIStatus` is `0` (`granted`) or `1` (`grantedWithMods`) with a non-empty token.
    private static func isValidRfc3161GrantedResponse(_ data: Data) -> Bool {
        func readTLV(at offset: Int, in bytes: Data) -> (tag: UInt8, valueStart: Int, valueEnd: Int)? {
            guard offset < bytes.count else { return nil }
            let tag = bytes[offset]
            let lenPos = offset + 1
            guard lenPos < bytes.count else { return nil }
            let firstLen = bytes[lenPos]
            var headerEnd = lenPos + 1
            let length: Int
            if firstLen < 0x80 {
                length = Int(firstLen)
            } else {
                let numBytes = Int(firstLen & 0x7f)
                guard numBytes >= 1, numBytes <= 4, headerEnd + numBytes <= bytes.count else { return nil }
                var acc = 0
                for i in 0..<numBytes {
                    acc = (acc << 8) | Int(bytes[headerEnd + i])
                }
                guard acc >= 0x80 else { return nil }
                headerEnd += numBytes
                length = acc
            }
            guard length >= 0, headerEnd + length <= bytes.count else { return nil }
            return (tag, headerEnd, headerEnd + length)
        }

        guard let outer = readTLV(at: 0, in: data),
              outer.tag == 0x30,
              outer.valueEnd == data.count,
              let statusInfo = readTLV(at: outer.valueStart, in: data),
              statusInfo.tag == 0x30,
              statusInfo.valueEnd <= outer.valueEnd,
              let statusInt = readTLV(at: statusInfo.valueStart, in: data),
              statusInt.tag == 0x02,
              statusInt.valueEnd - statusInt.valueStart == 1 else {
            return false
        }
        let status = data[statusInt.valueStart]
        // Require granted (0) or grantedWithMods (1) and a trailing TimeStampToken element.
        return (status == 0 || status == 1) && statusInfo.valueEnd < outer.valueEnd
    }
}

extension EsperError {
    public static func SecurityError(reason: String) -> EsperError {
        return .CryptoError(reason: reason)
    }
}
