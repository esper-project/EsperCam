import XCTest
@testable import EsperCore
@testable import EsperCapture
@testable import EsperSensors
@testable import EsperSecurity
@testable import EsperStorage
@testable import EsperEditing

/// Comprehensive unit tests for media import evaluation and 3-state classification:
/// - Authentic / Unaltered Esper (with valid telemetry and signatures)
/// - Altered Esper (tampered or invalid telemetry)
/// - Incompatible (standard non-Esper media)
final class MediaImportClassificationTests: XCTestCase {
    private let esperUuid = Data([
        0x45, 0x53, 0x50, 0x45, 0x52, 0x76, 0x31, 0x2d, 0x6a, 0x75, 0x6d, 0x62, 0x66, 0x00, 0x00, 0x00
    ])

    // MARK: - Classification Enum Tests

    func testMediaClassificationEnumModel() {
        XCTAssertEqual(EsperMediaClassification.allCases.count, 3)
        XCTAssertEqual(EsperMediaClassification.authentic.rawValue, "Authentic Esper")
        XCTAssertEqual(EsperMediaClassification.altered.rawValue, "Altered Esper")
        XCTAssertEqual(EsperMediaClassification.incompatible.rawValue, "Incompatible (Non-Esper)")

        XCTAssertEqual(EsperMediaClassification.authentic.badgeColor, "green")
        XCTAssertEqual(EsperMediaClassification.altered.badgeColor, "red")
        XCTAssertEqual(EsperMediaClassification.incompatible.badgeColor, "gray")

        XCTAssertFalse(EsperMediaClassification.authentic.statusDescription.isEmpty)
        XCTAssertFalse(EsperMediaClassification.altered.statusDescription.isEmpty)
        XCTAssertFalse(EsperMediaClassification.incompatible.statusDescription.isEmpty)
    }

    // MARK: - Video Classification Tests

    func testMediaImportClassificationAuthenticVideo() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)

        let config = SessionConfig.synthetic(width: 64, height: 64, fps: 30)
        let session = try CaptureSession.create(
            config: config,
            signer: signer,
            tMin: tMin,
            journalURL: paths.journalURL
        )

        let driver = SyntheticCaptureDriver()
        try driver.driveSession(
            session: session,
            segmentCount: 3,
            mediaOutputURL: paths.captureURL,
            width: config.frameWidth,
            height: config.frameHeight,
            fps: config.fps
        )

        let summary = try session.stop()
        XCTAssertTrue(summary.complete)

        let recovery = try storage.finalizeSession(paths: paths)
        XCTAssertTrue(recovery.isComplete)

        // Evaluate imported video
        let report = await EsperCore.verify(
            at: paths.finalizedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertTrue(report.isVerifiedExact, "Expected VERIFIED_EXACT, got \(report.authenticityStatus)")
        XCTAssertEqual(report.mediaClassification, .authentic)
        XCTAssertEqual(report.mediaClassification.badgeColor, "green")
    }

    func testMediaImportClassificationAlteredVideo() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)

        let config = SessionConfig.synthetic(width: 64, height: 64, fps: 30)
        let session = try CaptureSession.create(
            config: config,
            signer: signer,
            tMin: tMin,
            journalURL: paths.journalURL
        )

        let driver = SyntheticCaptureDriver()
        try driver.driveSession(
            session: session,
            segmentCount: 3,
            mediaOutputURL: paths.captureURL,
            width: config.frameWidth,
            height: config.frameHeight,
            fps: config.fps
        )

        _ = try session.stop()
        _ = try storage.finalizeSession(paths: paths)

        // Alter mdat video payload bytes
        var finalizedBytes = try Data(contentsOf: paths.finalizedURL)
        let mdatTag = Data("mdat".utf8)
        guard let mdatRange = finalizedBytes.range(of: mdatTag) else {
            XCTFail("mdat box not found")
            return
        }

        let flipOffset = mdatRange.upperBound + 32
        finalizedBytes[flipOffset] ^= 0xFF

        let alteredURL = paths.sessionDirectory.appendingPathComponent("altered_video.mp4")
        try finalizedBytes.write(to: alteredURL)

        // Evaluate imported altered video
        let report = await EsperCore.verify(
            at: alteredURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertTrue(report.isTampered, "Expected TAMPERED_INVALID, got \(report.authenticityStatus)")
        XCTAssertEqual(report.mediaClassification, .altered)
        XCTAssertEqual(report.mediaClassification.badgeColor, "red")
    }

    func testMediaImportClassificationIncompatibleVideo() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)

        let config = SessionConfig.synthetic(width: 64, height: 64, fps: 30)
        let session = try CaptureSession.create(
            config: config,
            signer: signer,
            tMin: tMin,
            journalURL: paths.journalURL
        )

        let driver = SyntheticCaptureDriver()
        try driver.driveSession(
            session: session,
            segmentCount: 2,
            mediaOutputURL: paths.captureURL,
            width: config.frameWidth,
            height: config.frameHeight,
            fps: config.fps
        )

        _ = try session.stop()

        // paths.captureURL is standard fMP4 without Esper JUMBF UUID box
        let plainVideoBytes = try Data(contentsOf: paths.captureURL)
        XCTAssertNil(plainVideoBytes.range(of: esperUuid))

        let report = await EsperCore.verify(
            at: paths.captureURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertTrue(report.isUnverifiable, "Expected UNVERIFIABLE_NO_MANIFEST, got \(report.authenticityStatus)")
        XCTAssertEqual(report.mediaClassification, .incompatible)
        XCTAssertEqual(report.mediaClassification.badgeColor, "gray")
    }

    func testMediaImportClassificationPhotosRemuxedVideo() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)

        let config = SessionConfig.synthetic(width: 64, height: 64, fps: 30)
        let session = try CaptureSession.create(
            config: config,
            signer: signer,
            tMin: tMin,
            journalURL: paths.journalURL
        )

        let driver = SyntheticCaptureDriver()
        try driver.driveSession(
            session: session,
            segmentCount: 2,
            mediaOutputURL: paths.captureURL,
            width: config.frameWidth,
            height: config.frameHeight,
            fps: config.fps
        )

        _ = try session.stop()
        _ = try storage.finalizeSession(paths: paths)

        // Sealed export URL preserves the finalized container verbatim without flattening moof/mdat
        let photosURL = await storage.preparePhotosExport(paths: paths)
        XCTAssertEqual(photosURL, paths.finalizedURL)
        XCTAssertTrue(FileManager.default.fileExists(atPath: photosURL.path))

        // Verify that the exported container keeps the embedded Esper JUMBF UUID box
        let photosBytes = try Data(contentsOf: photosURL)
        XCTAssertNotNil(photosBytes.range(of: esperUuid))

        // When verified, the Photos export container retains the full Esper manifest and verifies authentic
        let report = await EsperCore.verify(
            at: photosURL,
            allowTestRoots: true,
            verifyRedacted: true
        )
        XCTAssertTrue(report.isVerifiedExact, "Expected VERIFIED_EXACT, got \(report.authenticityStatus)")
        XCTAssertEqual(report.mediaClassification, .authentic)
        XCTAssertEqual(report.mediaClassification.badgeColor, "green")
    }

    // MARK: - Photo Classification Tests

    func testMediaImportClassificationAuthenticPhoto() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()
        let photoURL = paths.sessionDirectory.appendingPathComponent("authentic_photo.jpg")

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)

        let engine = EsperCaptureEngine()
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)
        let leaf0 = EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: 1_000_000)
        let signedData = try engine.capturePhoto(
            signer: signer,
            tMin: tMin,
            outputURL: photoURL,
            leaf0Cbor: leaf0,
            rawJpegBytes: rawJpeg
        )
        XCTAssertFalse(signedData.isEmpty)

        // Evaluate imported authentic photo
        let report = await EsperCore.verify(
            at: photoURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertTrue(report.isVerifiedExact, "Expected VERIFIED_EXACT, got \(report.authenticityStatus)")
        XCTAssertEqual(report.mediaClassification, .authentic)
        XCTAssertEqual(report.mediaClassification.badgeColor, "green")
    }

    func testMediaImportClassificationAlteredPhoto() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()
        let photoURL = paths.sessionDirectory.appendingPathComponent("source_photo.jpg")

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)

        let engine = EsperCaptureEngine()
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)
        let leaf0 = EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: 2_000_000)
        var signedData = try engine.capturePhoto(
            signer: signer,
            tMin: tMin,
            outputURL: photoURL,
            leaf0Cbor: leaf0,
            rawJpegBytes: rawJpeg
        )
        XCTAssertFalse(signedData.isEmpty)

        // Alter scan data / payload byte near end of file
        let tamperIndex = signedData.count - 40
        signedData[tamperIndex] ^= 0xAA

        let alteredPhotoURL = paths.sessionDirectory.appendingPathComponent("altered_photo.jpg")
        try signedData.write(to: alteredPhotoURL)

        // Evaluate imported altered photo
        let report = await EsperCore.verify(
            at: alteredPhotoURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertTrue(report.isTampered, "Expected TAMPERED_INVALID, got \(report.authenticityStatus)")
        XCTAssertEqual(report.mediaClassification, .altered)
        XCTAssertEqual(report.mediaClassification.badgeColor, "red")
    }

    func testMediaImportClassificationIncompatiblePhoto() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()
        let plainPhotoURL = paths.sessionDirectory.appendingPathComponent("plain_photo.jpg")

        // Standard non-Esper JPEG (SOI + APP0 JFIF + basic empty scan + EOI, NO APP11 JUMBF)
        let plainJpegBytes = Data([
            0xFF, 0xD8, // SOI
            0xFF, 0xE0, 0x00, 0x10, // APP0 JFIF
            0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
            0xFF, 0xDB, 0x00, 0x43, 0x00, // DQT
            0x08, 0x06, 0x06, 0x07, 0x06, 0x05, 0x08, 0x07, 0x07, 0x07, 0x09, 0x09, 0x08, 0x0A, 0x0C, 0x14,
            0x0D, 0x0C, 0x0B, 0x0B, 0x0C, 0x19, 0x12, 0x13, 0x0F, 0x14, 0x1D, 0x1A, 0x1F, 0x1E, 0x1D, 0x1A,
            0x1C, 0x1C, 0x20, 0x24, 0x2E, 0x27, 0x20, 0x22, 0x2C, 0x23, 0x1C, 0x1C, 0x28, 0x37, 0x29, 0x2C,
            0x30, 0x31, 0x34, 0x34, 0x34, 0x1F, 0x27, 0x39, 0x3D, 0x38, 0x32, 0x3C, 0x2E, 0x33, 0x34, 0x32,
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x08, 0x00, 0x08, 0x01, 0x01, 0x11, 0x00, // SOF0 (8x8)
            0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, // SOS
            0x7F, 0x00, // Entropy data
            0xFF, 0xD9  // EOI
        ])
        try plainJpegBytes.write(to: plainPhotoURL)

        // Evaluate imported standard non-Esper photo
        let report = await EsperCore.verify(
            at: plainPhotoURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertTrue(report.isUnverifiable, "Expected UNVERIFIABLE_NO_MANIFEST, got \(report.authenticityStatus)")
        XCTAssertEqual(report.mediaClassification, .incompatible)
        XCTAssertEqual(report.mediaClassification.badgeColor, "gray")
    }

    // MARK: - Interrupted Session Classification Test

    func testMediaImportClassificationInterruptedVideo() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)

        let config = SessionConfig.synthetic(width: 64, height: 64, fps: 30)
        var session: CaptureSession? = try CaptureSession.create(
            config: config,
            signer: signer,
            tMin: tMin,
            journalURL: paths.journalURL
        )

        let driver = SyntheticCaptureDriver()
        try driver.driveSession(
            session: session!,
            segmentCount: 3,
            mediaOutputURL: paths.captureURL,
            width: config.frameWidth,
            height: config.frameHeight,
            fps: config.fps
        )

        // Interrupted session: no stop(), recovered from journal
        session = nil

        let recovery = try storage.recoverSession(
            journalURL: paths.journalURL,
            mediaURL: paths.captureURL
        )
        XCTAssertEqual(recovery.recoveredSegments, 3)

        let report = await EsperCore.verify(
            at: paths.captureURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertTrue(report.isVerifiedIncomplete, "Expected VERIFIED_INCOMPLETE, got \(report.authenticityStatus)")
        XCTAssertEqual(report.mediaClassification, .authentic)
        XCTAssertEqual(report.mediaClassification.badgeColor, "green")
    }
}
