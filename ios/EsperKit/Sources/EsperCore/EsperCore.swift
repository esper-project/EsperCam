import Foundation

private final class SendableBox<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}

/// EsperCore Swift ergonomics and typed wrappers.
public enum EsperCore {
    /// Returns the current specification version of the core engine.
    public static var version: String {
        esperVersion()
    }

    /// Verifies an Esper-protected media file asynchronously off the main thread.
    public static func verify(
        at url: URL,
        allowTestRoots: Bool = false,
        verifyRedacted: Bool = true,
        decoder: FrameDecoder? = nil,
        allowedAppIds: [String] = []
    ) async -> VerificationReport {
        let options = VerifyOptions(
            allowTestRoots: allowTestRoots,
            verifyRedacted: verifyRedacted,
            allowedAppIds: allowedAppIds
        )
        let path = url.path
        let boxedDecoder = SendableBox(decoder)
        return await Task.detached(priority: .userInitiated) {
            verifyFile(path: path, options: options, decoder: boxedDecoder.value)
        }.value
    }

    /// Verifies in-memory Esper media bytes (`fMP4` or `JPEG`) off the main thread.
    public static func verifyBytes(
        _ data: Data,
        allowTestRoots: Bool = false,
        verifyRedacted: Bool = true,
        decoder: FrameDecoder? = nil,
        allowedAppIds: [String] = []
    ) async -> VerificationReport {
        let options = VerifyOptions(
            allowTestRoots: allowTestRoots,
            verifyRedacted: verifyRedacted,
            allowedAppIds: allowedAppIds
        )
        let boxedDecoder = SendableBox(decoder)
        return await Task.detached(priority: .userInitiated) {
            verifyMediaBytes(bytes: data, options: options, decoder: boxedDecoder.value)
        }.value
    }

    /// Evaluates a canonical Leaf 0 CBOR slice (`<= 128` bytes) using the shared stateless `esper-l1-v1` evaluator.
    public static func evaluateLeaf0(_ cbor: Data) throws -> Leaf0EvalReport {
        try evaluateLeaf0Cbor(leaf0Cbor: cbor)
    }

    /// Decodes a canonical Leaf 0 CBOR slice (`<= 128` bytes) including raw fields, `6x4` tile map, and its `esper-l1-v1` verdict.
    public static func decodeLeaf0(_ cbor: Data) throws -> DecodedLeaf0Report {
        try decodeLeaf0Cbor(leaf0Cbor: cbor)
    }

    /// Recovers an interrupted capture session from its sidecar journal.
    public static func recover(
        journalURL: URL,
        mediaURL: URL
    ) throws -> RecoveryResult {
        try recoverSession(journalPath: journalURL.path, mediaPath: mediaURL.path)
    }

    /// Builds a deterministic RFC 3161 `TimeStampReq` (DER) for a 32-byte SHA-256 digest.
    public static func buildTsaRequest(digest: Data) throws -> Data {
        try esper_ffiFFI_buildTsaRequest(digest: digest)
    }

    /// Parses an RFC 3161 `TimeStampResp` (DER), extracts the canonical `TimeStampToken` (`ContentInfo`),
    /// and verifies its CMS signature, ESS signing-certificate hash, chain against trusted roots,
    /// `MessageImprint` (when `expectedDigest` is provided), and `TSTInfo.genTime`.
    public static func verifyTsaResponse(
        respBytes: Data,
        expectedDigest: Data?,
        allowTestRoots: Bool = false
    ) throws -> VerifiedTsaToken {
        try _verifyTsaResponseCore(
            respBytes: respBytes,
            expectedDigest: expectedDigest,
            allowTestRoots: allowTestRoots
        )
    }

    /// Builds a deterministic software-mock ML-DSA-65 `TimeStampToken` (DER) for tests only.
    public static func buildTestTsaToken(
        digest: Data,
        genTimeUnixMs: UInt64
    ) throws -> Data {
        try _buildTestTsaTokenMldsa65Core(digest: digest, genTimeUnixMs: genTimeUnixMs)
    }

    /// Captures a signed still photo bound to its `<= 128`-byte Layer 1 Leaf 0 payload.
    public static func capturePhoto(
        input: PhotoInput,
        signer: HardwareSigner,
        tMin: TimeToken
    ) throws -> Data {
        try _capturePhotoCore(input: input, signer: signer, tMin: tMin)
    }

    /// Attaches a delayed RFC 3161 `T_max` receipt (`TimeStampToken` DER) to a finalized fMP4 (`uuid`) or JPEG (`APP11`) file.
    public static func attachTmaxReceipt(at url: URL, receipt: Data) throws {
        try _attachTmaxReceiptCore(path: url.path, receipt: receipt)
    }

    /// Attaches a delayed RFC 3161 `T_max` receipt with explicit test-root policy (`allowTestRoots`).
    public static func attachTmaxReceiptWithOptions(
        at url: URL,
        receipt: Data,
        allowTestRoots: Bool
    ) throws {
        try _attachTmaxReceiptWithOptionsCore(
            path: url.path,
            receipt: receipt,
            allowTestRoots: allowTestRoots
        )
    }

    /// Computes `Final_Chain_Hash` from an `.mp4` or `.jpg` container's embedded manifest.
    public static func extractFinalChainHash(from data: Data) throws -> Data {
        try _extractFinalChainHashCore(mediaBytes: data)
    }

    /// Verifies an Apple App Attest CBOR attestation envelope against the pinned Apple App
    /// Attestation Root CA (or Esper's test PKI root when `allowTestRoots = true`) and the
    /// caller's hybrid DSK public keys.
    public static func verifyAppAttestEnrollment(
        attestationCbor: Data,
        dskP256Compressed: Data,
        dskMldsa65: Data,
        expectedAppId: String? = nil,
        allowDevEnv: Bool = false,
        allowTestRoots: Bool = false
    ) throws -> VerifiedAppAttestInfo {
        try _verifyAppAttestEnrollmentCore(
            attestationCbor: attestationCbor,
            dskP256Compressed: dskP256Compressed,
            dskMldsa65: dskMldsa65,
            expectedAppId: expectedAppId,
            allowDevEnv: allowDevEnv,
            allowTestRoots: allowTestRoots
        )
    }

    /// Builds a deterministic X.509 App Attest CBOR attestation envelope signed by the
    /// Esper Test App Attestation PKI (permitted only under `allowTestRoots = true`).
    public static func buildTestAppAttestEnvelope(
        dskP256Compressed: Data,
        dskMldsa65: Data,
        appId: String,
        productionAaguid: Bool = true,
        notBeforeMs: UInt64 = 1_700_000_000_000,
        notAfterMs: UInt64 = 1_700_259_200_000
    ) throws -> Data {
        try _buildTestAppAttestEnvelopeCore(
            dskP256Compressed: dskP256Compressed,
            dskMldsa65: dskMldsa65,
            appId: appId,
            productionAaguid: productionAaguid,
            notBeforeMs: notBeforeMs,
            notAfterMs: notAfterMs
        )
    }

    /// Derives a 1,952-byte FIPS 204 ML-DSA-65 public key from a 32-byte seed.
    public static func mldsa65Pubkey(fromSeed seed: Data) throws -> Data {
        try _mldsa65PubkeyFromSeedCore(seed)
    }

    /// Signs `message` with a 32-byte FIPS 204 ML-DSA-65 seed (empty context `""`),
    /// returning the 3,309-byte encoded signature.
    public static func mldsa65Sign(seed: Data, message: Data) throws -> Data {
        try _mldsa65SignWithSeedCore(seed, message: message)
    }
}

private func _capturePhotoCore(
    input: PhotoInput,
    signer: HardwareSigner,
    tMin: TimeToken
) throws -> Data {
    try capturePhoto(input: input, signer: signer, tMin: tMin)
}

private func _attachTmaxReceiptCore(path: String, receipt: Data) throws {
    try attachTmaxReceipt(path: path, receipt: receipt)
}

private func _attachTmaxReceiptWithOptionsCore(
    path: String,
    receipt: Data,
    allowTestRoots: Bool
) throws {
    try attachTmaxReceiptWithOptions(path: path, receipt: receipt, allowTestRoots: allowTestRoots)
}

private func _verifyTsaResponseCore(
    respBytes: Data,
    expectedDigest: Data?,
    allowTestRoots: Bool
) throws -> VerifiedTsaToken {
    try verifyTsaResponse(
        respBytes: respBytes,
        expectedDigest: expectedDigest,
        allowTestRoots: allowTestRoots
    )
}

private func _buildTestTsaTokenMldsa65Core(
    digest: Data,
    genTimeUnixMs: UInt64
) throws -> Data {
    try buildTestTsaTokenMldsa65(digest: digest, genTimeUnixMs: genTimeUnixMs)
}

private func _extractFinalChainHashCore(mediaBytes: Data) throws -> Data {
    try extractFinalChainHash(mediaBytes: mediaBytes)
}

private func _mldsa65PubkeyFromSeedCore(_ seed: Data) throws -> Data {
    try mldsa65PubkeyFromSeed(seed: seed)
}

private func _verifyAppAttestEnrollmentCore(
    attestationCbor: Data,
    dskP256Compressed: Data,
    dskMldsa65: Data,
    expectedAppId: String?,
    allowDevEnv: Bool,
    allowTestRoots: Bool
) throws -> VerifiedAppAttestInfo {
    try verifyAppAttestEnrollment(
        attestationCbor: attestationCbor,
        dskP256Compressed: dskP256Compressed,
        dskMldsa65: dskMldsa65,
        expectedAppId: expectedAppId,
        allowDevEnv: allowDevEnv,
        allowTestRoots: allowTestRoots
    )
}

private func _buildTestAppAttestEnvelopeCore(
    dskP256Compressed: Data,
    dskMldsa65: Data,
    appId: String,
    productionAaguid: Bool,
    notBeforeMs: UInt64,
    notAfterMs: UInt64
) throws -> Data {
    try buildTestAppAttestEnvelope(
        dskP256Compressed: dskP256Compressed,
        dskMldsa65: dskMldsa65,
        appId: appId,
        productionAaguid: productionAaguid,
        notBeforeMs: notBeforeMs,
        notAfterMs: notAfterMs
    )
}

private func _mldsa65SignWithSeedCore(_ seed: Data, message: Data) throws -> Data {
    try mldsa65SignWithSeed(seed: seed, message: message)
}

// MARK: - Media Classification & Report Ergonomics

/// Three-state cryptographic authenticity classification for imported or captured media.
public enum EsperMediaClassification: String, CaseIterable, Equatable, Sendable {
    case authentic = "Authentic Esper"
    case altered = "Altered Esper"
    case incompatible = "Incompatible (Non-Esper)"

    public var badgeColor: String {
        switch self {
        case .authentic: return "green"
        case .altered: return "red"
        case .incompatible: return "gray"
        }
    }

    public var statusDescription: String {
        switch self {
        case .authentic:
            return "Valid Esper cryptographic proof chain; inspect verification details for session completeness, trust root, and Layer 1 physical context."
        case .altered:
            return "Esper manifest detected, but media content, signatures, or Leaf 0 commitments were tampered with."
        case .incompatible:
            return "Standard photo or video. No Esper authenticity manifest or Layer 1 telemetry was found."
        }
    }
}

extension VerificationReport {
    public var isVerifiedExact: Bool {
        authenticityStatus == "VERIFIED_EXACT"
    }

    public var isVerifiedIncomplete: Bool {
        authenticityStatus == "VERIFIED_INCOMPLETE"
    }

    public var isVerifiedRedactedExact: Bool {
        authenticityStatus == "VERIFIED_REDACTED_EXACT"
    }

    public var isTampered: Bool {
        authenticityStatus == "TAMPERED_INVALID"
    }

    public var isUnverifiable: Bool {
        authenticityStatus == "UNVERIFIABLE_NO_MANIFEST"
    }

    public var isVerified3D: Bool {
        overallVerdict == "3D_VERIFIED"
    }

    public var isPlanarConsistent: Bool {
        overallVerdict == "PLANAR_CONSISTENT"
    }

    public var isInconclusiveTelemetry: Bool {
        overallVerdict == "INCONCLUSIVE"
    }

    public var isTelemetryAbsent: Bool {
        overallVerdict == "TELEMETRY_ABSENT"
    }

    public var mediaClassification: EsperMediaClassification {
        if isVerifiedExact || isVerifiedRedactedExact || isVerifiedIncomplete {
            return .authentic
        } else if isUnverifiable {
            return .incompatible
        } else {
            return .altered
        }
    }
}

extension CaptureSession {
    public static func create(
        config: SessionConfig,
        signer: HardwareSigner,
        tMin: TimeToken,
        journalURL: URL
    ) throws -> CaptureSession {
        try CaptureSession.start(
            config: config,
            signer: signer,
            tMin: tMin,
            journalPath: journalURL.path
        )
    }
}

extension SessionConfig {
    public static func standard1080p(
        fps: UInt32 = 30,
        deviceModel: String = EsperDeviceModel.currentIdentifier(),
        cryptoSuiteId: UInt16 = 0x0001
    ) -> SessionConfig {
        SessionConfig(
            profileId: 0x01,
            cryptoSuiteId: cryptoSuiteId,
            frameWidth: 1920,
            frameHeight: 1080,
            fps: fps,
            deviceModel: deviceModel
        )
    }

    public static func anonymous1080p(
        fps: UInt32 = 30,
        deviceModel: String = EsperDeviceModel.currentIdentifier(),
        cryptoSuiteId: UInt16 = 0x0001
    ) -> SessionConfig {
        SessionConfig(
            profileId: 0x02,
            cryptoSuiteId: cryptoSuiteId,
            frameWidth: 1920,
            frameHeight: 1080,
            fps: fps,
            deviceModel: deviceModel
        )
    }

    public static func portrait1080p(
        fps: UInt32 = 30,
        deviceModel: String = EsperDeviceModel.currentIdentifier(),
        cryptoSuiteId: UInt16 = 0x0001
    ) -> SessionConfig {
        SessionConfig(
            profileId: 0x01,
            cryptoSuiteId: cryptoSuiteId,
            frameWidth: 1080,
            frameHeight: 1920,
            fps: fps,
            deviceModel: deviceModel
        )
    }

    public static func synthetic(
        width: UInt32 = 64,
        height: UInt32 = 64,
        fps: UInt32 = 30,
        deviceModel: String = EsperDeviceModel.currentIdentifier(),
        cryptoSuiteId: UInt16 = 0x0001
    ) -> SessionConfig {
        SessionConfig(
            profileId: 0x01,
            cryptoSuiteId: cryptoSuiteId,
            frameWidth: width,
            frameHeight: height,
            fps: fps,
            deviceModel: deviceModel
        )
    }

    /// Standard Profile 0x01 session configured for Esper's 64×64 downscaled planar tile-digest stream.
    public static func standardAnalysis(
        fps: UInt32 = 30,
        analysisWidth: UInt32 = 64,
        analysisHeight: UInt32 = 64,
        deviceModel: String = EsperDeviceModel.currentIdentifier(),
        cryptoSuiteId: UInt16 = 0x0001
    ) -> SessionConfig {
        SessionConfig(
            profileId: 0x01,
            cryptoSuiteId: cryptoSuiteId,
            frameWidth: analysisWidth,
            frameHeight: analysisHeight,
            fps: fps,
            deviceModel: deviceModel
        )
    }

    /// Anonymous Profile 0x02 session configured for Esper's 64×64 downscaled planar tile-digest stream.
    public static func anonymousAnalysis(
        fps: UInt32 = 30,
        analysisWidth: UInt32 = 64,
        analysisHeight: UInt32 = 64,
        deviceModel: String = EsperDeviceModel.currentIdentifier(),
        cryptoSuiteId: UInt16 = 0x0001
    ) -> SessionConfig {
        SessionConfig(
            profileId: 0x02,
            cryptoSuiteId: cryptoSuiteId,
            frameWidth: analysisWidth,
            frameHeight: analysisHeight,
            fps: fps,
            deviceModel: deviceModel
        )
    }
}

private func esper_ffiFFI_buildTsaRequest(digest: Data) throws -> Data {
    try buildTsaRequest(digest: digest)
}

extension TimeBoundsInfo: @unchecked Sendable {}
extension VerifiedTsaToken: @unchecked Sendable {}
extension VerifiedAppAttestInfo: @unchecked Sendable {}

extension Leaf0EvalReport: @unchecked Sendable {}
extension DecodedLeaf0Report: @unchecked Sendable {}
extension VerificationReport: @unchecked Sendable {}
extension SessionConfig: @unchecked Sendable {}
extension PhotoInput: @unchecked Sendable {}
extension PlanarFrame: @unchecked Sendable {}
extension PcmBlock: @unchecked Sendable {}
extension SegmentReport: @unchecked Sendable {}
