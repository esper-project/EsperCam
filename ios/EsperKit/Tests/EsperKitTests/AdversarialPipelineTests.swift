import XCTest
import CoreMedia
import CryptoKit
@testable import EsperCore
@testable import EsperCapture
@testable import EsperSensors
@testable import EsperSecurity
@testable import EsperStorage
@testable import EsperEditing

/// Adversarial challenge test suite targeting container finalization, JUMBF sealing,
/// cryptographic chain verification, tamper detection, and export integrity in Esper.
final class AdversarialPipelineTests: XCTestCase {
    private let esperUuid = Data([
        0x45, 0x53, 0x50, 0x45, 0x52, 0x76, 0x31, 0x2d, 0x6a, 0x75, 0x6d, 0x62, 0x66, 0x00, 0x00, 0x00
    ])

    // MARK: - Helper Methods

    private func createAuthenticSession(segmentCount: Int = 3) async throws -> (SessionPaths, EsperStorageManager, SessionSummary) {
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
            segmentCount: segmentCount,
            mediaOutputURL: paths.captureURL,
            width: config.frameWidth,
            height: config.frameHeight,
            fps: config.fps
        )

        let summary = try session.stop()
        return (paths, storage, summary)
    }

    // MARK: - Task 1: Authentic JUMBF Finalization & Sealing

    func testAuthenticFinalizationAndJumbfSealing() async throws {
        let (paths, storage, summary) = try await createAuthenticSession(segmentCount: 3)
        XCTAssertTrue(summary.complete)
        XCTAssertEqual(summary.totalSegments, 3)

        // Pre-finalization check: capture.mp4 must NOT yet contain the Esper JUMBF UUID box
        let rawCaptureBytes = try Data(contentsOf: paths.captureURL)
        XCTAssertNil(
            rawCaptureBytes.range(of: esperUuid),
            "Pre-finalization capture.mp4 must not contain the Esper JUMBF UUID box before finalizeSession"
        )
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: paths.finalizedURL.path),
            "finalized.mp4 must not exist before finalizeSession is called"
        )

        // Execute finalizeSession (reconstructs manifest from journal and embeds JUMBF UUID box)
        let recoveryRes = try storage.finalizeSession(paths: paths)
        XCTAssertTrue(recoveryRes.isComplete, "RecoveryResult must indicate complete session")
        XCTAssertEqual(recoveryRes.recoveredSegments, 3, "RecoveryResult must match segment count")

        // Post-finalization check: finalized.mp4 must exist and contain the signed JUMBF UUID box
        XCTAssertTrue(
            FileManager.default.fileExists(atPath: paths.finalizedURL.path),
            "finalized.mp4 must exist after finalizeSession"
        )
        let finalizedBytes = try Data(contentsOf: paths.finalizedURL)
        XCTAssertGreaterThan(
            finalizedBytes.count,
            rawCaptureBytes.count,
            "finalized.mp4 must be larger than raw capture due to JUMBF UUID box insertion"
        )
        XCTAssertNotNil(
            finalizedBytes.range(of: esperUuid),
            "finalized.mp4 must contain the canonical Esper JUMBF UUID box"
        )

        // capture.mp4 is also sealed in-place by the embedding engine
        let updatedCaptureBytes = try Data(contentsOf: paths.captureURL)
        XCTAssertEqual(
            finalizedBytes,
            updatedCaptureBytes,
            "finalized.mp4 must be an exact byte copy of the finalized capture.mp4 container"
        )
    }

    // MARK: - Task 2: In-App Verification Pipeline & Tamper Detection

    func testInAppVerificationAuthenticReturnsVerifiedExact() async throws {
        let (paths, storage, _) = try await createAuthenticSession(segmentCount: 3)
        _ = try storage.finalizeSession(paths: paths)

        // Verify with EsperCore.verify
        let report = await EsperCore.verify(
            at: paths.finalizedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertEqual(report.authenticityStatus, "VERIFIED_EXACT")
        XCTAssertTrue(report.isVerifiedExact)
        XCTAssertFalse(report.isTampered)
        XCTAssertFalse(report.isVerifiedIncomplete)
        XCTAssertFalse(report.isUnverifiable)
        XCTAssertEqual(report.hardwareTrustRoot, "SOFTWARE_MOCK_ROOT")
        XCTAssertTrue(
            report.cryptoSuite.hasPrefix("0x0001"),
            "Expected cryptoSuite to be 0x0001, got \(report.cryptoSuite)"
        )
        XCTAssertEqual(report.pqProtection, "SOFTWARE")
    }

    func testTamperedInvalidOnMdatPayloadModification() async throws {
        let (paths, storage, _) = try await createAuthenticSession(segmentCount: 3)
        _ = try storage.finalizeSession(paths: paths)

        var finalizedBytes = try Data(contentsOf: paths.finalizedURL)

        // Locate "mdat" fourcc and tamper with payload byte
        let mdatTag = Data("mdat".utf8)
        guard let mdatRange = finalizedBytes.range(of: mdatTag) else {
            XCTFail("mdat box not found in finalized fMP4")
            return
        }

        // Corrupt first byte of media payload (offset by 4 bytes past "mdat" tag)
        let payloadOffset = mdatRange.upperBound + 2
        finalizedBytes[payloadOffset] ^= 0xFF

        let tamperedURL = paths.sessionDirectory.appendingPathComponent("tampered_mdat.mp4")
        try finalizedBytes.write(to: tamperedURL)

        let report = await EsperCore.verify(
            at: tamperedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertEqual(
            report.authenticityStatus,
            "TAMPERED_INVALID",
            "Tampered mdat payload must produce TAMPERED_INVALID"
        )
        XCTAssertTrue(report.isTampered)
        XCTAssertFalse(report.isVerifiedExact)
    }

    func testTamperedInvalidOnMoofSequenceNumberModification() async throws {
        let (paths, storage, _) = try await createAuthenticSession(segmentCount: 3)
        _ = try storage.finalizeSession(paths: paths)

        var finalizedBytes = try Data(contentsOf: paths.finalizedURL)

        // Locate "mfhd" inside "moof"
        let mfhdTag = Data("mfhd".utf8)
        guard let mfhdRange = finalizedBytes.range(of: mfhdTag) else {
            XCTFail("mfhd box not found in finalized fMP4")
            return
        }

        // Sequence number is 4 bytes after flags (mfhd header: 4 bytes tag + 4 bytes version/flags + 4 bytes seq_num)
        let seqOffset = mfhdRange.upperBound + 7
        finalizedBytes[seqOffset] ^= 0x01

        let tamperedURL = paths.sessionDirectory.appendingPathComponent("tampered_seq.mp4")
        try finalizedBytes.write(to: tamperedURL)

        let report = await EsperCore.verify(
            at: tamperedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertEqual(
            report.authenticityStatus,
            "TAMPERED_INVALID",
            "Modified sequence number in moof must produce TAMPERED_INVALID"
        )
        XCTAssertTrue(report.isTampered)
        XCTAssertFalse(report.isVerifiedExact)
    }

    func testTamperedInvalidOnJumbfSignatureCorruption() async throws {
        let (paths, storage, _) = try await createAuthenticSession(segmentCount: 3)
        _ = try storage.finalizeSession(paths: paths)

        var finalizedBytes = try Data(contentsOf: paths.finalizedURL)

        // Locate Esper UUID box
        guard let uuidRange = finalizedBytes.range(of: esperUuid) else {
            XCTFail("Esper UUID box not found")
            return
        }

        // Tamper with bytes inside the JUMBF manifest payload (16 bytes past the UUID)
        let manifestPayloadOffset = uuidRange.upperBound + 16
        if manifestPayloadOffset < finalizedBytes.count {
            finalizedBytes[manifestPayloadOffset] ^= 0xAA
        }

        let tamperedURL = paths.sessionDirectory.appendingPathComponent("tampered_jumbf.mp4")
        try finalizedBytes.write(to: tamperedURL)

        let report = await EsperCore.verify(
            at: tamperedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertTrue(
            report.authenticityStatus == "TAMPERED_INVALID" || report.authenticityStatus == "UNVERIFIABLE_NO_MANIFEST",
            "Corrupt JUMBF signature/manifest must produce TAMPERED_INVALID or UNVERIFIABLE_NO_MANIFEST, got: \(report.authenticityStatus)"
        )
        XCTAssertFalse(report.isVerifiedExact)
    }

    func testStripJumbfReturnsUnverifiableOrTampered() async throws {
        let (paths, storage, _) = try await createAuthenticSession(segmentCount: 3)
        _ = try storage.finalizeSession(paths: paths)

        let finalizedBytes = try Data(contentsOf: paths.finalizedURL)
        guard let uuidRange = finalizedBytes.range(of: esperUuid) else {
            XCTFail("Esper UUID box not found")
            return
        }

        // UUID box begins 8 bytes before the UUID (4 bytes size + 4 bytes "uuid")
        let boxStart = uuidRange.lowerBound - 8
        let strippedBytes = finalizedBytes.subdata(in: 0..<boxStart)

        let strippedURL = paths.sessionDirectory.appendingPathComponent("stripped_jumbf.mp4")
        try strippedBytes.write(to: strippedURL)

        let report = await EsperCore.verify(
            at: strippedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertEqual(
            report.authenticityStatus,
            "UNVERIFIABLE_NO_MANIFEST",
            "MP4 stripped of JUMBF manifest must return UNVERIFIABLE_NO_MANIFEST"
        )
        XCTAssertTrue(report.isUnverifiable)
        XCTAssertFalse(report.isVerifiedExact)
    }

    func testCrashInterruptionReturnsVerifiedIncomplete() async throws {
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
            segmentCount: 4,
            mediaOutputURL: paths.captureURL,
            width: config.frameWidth,
            height: config.frameHeight,
            fps: config.fps
        )

        // Simulate sudden process termination / crash (session.stop() is never called)
        session = nil

        // Recover session from journal
        let recoveryRes = try storage.recoverSession(
            journalURL: paths.journalURL,
            mediaURL: paths.captureURL
        )
        XCTAssertEqual(recoveryRes.recoveredSegments, 4)
        XCTAssertFalse(recoveryRes.isComplete, "Recovered crashed session must have isComplete == false")

        // Verify recovered media container
        let report = await EsperCore.verify(
            at: paths.captureURL,
            allowTestRoots: true,
            verifyRedacted: true
        )

        XCTAssertEqual(
            report.authenticityStatus,
            "VERIFIED_INCOMPLETE",
            "Recovered incomplete session must verify as VERIFIED_INCOMPLETE"
        )
        XCTAssertTrue(report.isVerifiedIncomplete)
        XCTAssertFalse(report.isVerifiedExact)
    }

    func testZeroLengthAndCorruptInputsGracefullyHandled() async throws {
        let tempDir = URL(fileURLWithPath: NSTemporaryDirectory())

        // 1. Zero-length file
        let zeroURL = tempDir.appendingPathComponent("adversarial_zero_\(UUID().uuidString).mp4")
        try Data().write(to: zeroURL)
        defer { try? FileManager.default.removeItem(at: zeroURL) }

        let zeroReport = await EsperCore.verify(at: zeroURL, allowTestRoots: true)
        XCTAssertTrue(
            zeroReport.authenticityStatus == "UNVERIFIABLE_NO_MANIFEST" || zeroReport.authenticityStatus == "TAMPERED_INVALID",
            "Zero length file must be rejected as UNVERIFIABLE_NO_MANIFEST or TAMPERED_INVALID"
        )
        XCTAssertFalse(zeroReport.isVerifiedExact)

        // 2. Random garbage file
        let garbageURL = tempDir.appendingPathComponent("adversarial_garbage_\(UUID().uuidString).mp4")
        let randomBytes = (0..<256).map { _ in UInt8.random(in: 0...255) }
        try Data(randomBytes).write(to: garbageURL)
        defer { try? FileManager.default.removeItem(at: garbageURL) }

        let garbageReport = await EsperCore.verify(at: garbageURL, allowTestRoots: true)
        XCTAssertTrue(
            garbageReport.authenticityStatus == "UNVERIFIABLE_NO_MANIFEST" || garbageReport.authenticityStatus == "TAMPERED_INVALID",
            "Garbage file must be rejected as UNVERIFIABLE_NO_MANIFEST or TAMPERED_INVALID"
        )
        XCTAssertFalse(garbageReport.isVerifiedExact)
    }

    // MARK: - Task 3: Share Sheet Export Target Integrity

    func testShareSheetExportTargetIntegrity() async throws {
        let (paths, storage, _) = try await createAuthenticSession(segmentCount: 2)
        _ = try storage.finalizeSession(paths: paths)

        // 1. The export target must be finalizedURL, not captureURL or journalURL
        XCTAssertTrue(paths.finalizedURL.lastPathComponent == "finalized.mp4")
        XCTAssertTrue(FileManager.default.fileExists(atPath: paths.finalizedURL.path))

        let finalizedData = try Data(contentsOf: paths.finalizedURL)
        XCTAssertGreaterThan(finalizedData.count, 0, "Exported file must not be empty")

        // 2. The exported file must contain the sealed JUMBF manifest
        XCTAssertNotNil(
            finalizedData.range(of: esperUuid),
            "Exported container must contain the sealed Esper JUMBF UUID box"
        )

        // 3. The exported file must pass verification directly
        let exportReport = await EsperCore.verify(
            at: paths.finalizedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )
        XCTAssertEqual(
            exportReport.authenticityStatus,
            "VERIFIED_EXACT",
            "Export file must verify as VERIFIED_EXACT"
        )
    }

    // MARK: - Edge Cases & Idempotence

    func testInstantaneousStopEdgeCase() async throws {
        // Simulates immediate stop guard in CaptureViewModel (0 ticks elapsed -> emit segment 1 fallback)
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

        // Write init segment
        let initSegment = SyntheticCaptureDriver.makeInitSegment()
        try initSegment.write(to: paths.captureURL)
        try session.onInitSegment(bytes: initSegment)

        let handle = try FileHandle(forWritingTo: paths.captureURL)
        handle.seekToEndOfFile()

        // Immediate stop: generate 1 segment fallback
        let frame = SyntheticCaptureDriver.makePlanarFrame(width: 64, height: 64, frameIndex: 1, fps: 30)
        session.pushVideoFrame(frame: frame)
        let mediaSegment = SyntheticCaptureDriver.makeMediaSegment(index: 1)
        handle.write(mediaSegment)
        let report = SegmentReport(segmentIndex: 1, durationMs: 1000, isIdr: true)
        _ = try session.onMediaSegment(bytes: mediaSegment, report: report)

        try handle.close()
        let summary = try session.stop()
        XCTAssertTrue(summary.complete)
        XCTAssertEqual(summary.totalSegments, 1)

        let recoveryRes = try storage.finalizeSession(paths: paths)
        XCTAssertTrue(recoveryRes.isComplete)
        XCTAssertEqual(recoveryRes.recoveredSegments, 1)

        let verifyReport = await EsperCore.verify(
            at: paths.finalizedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )
        XCTAssertEqual(verifyReport.authenticityStatus, "VERIFIED_EXACT")
        XCTAssertTrue(verifyReport.isVerifiedExact)
    }

    func testReFinalizationVerification() async throws {
        let (paths, storage, _) = try await createAuthenticSession(segmentCount: 2)

        // First finalization
        let res1 = try storage.finalizeSession(paths: paths)
        XCTAssertTrue(res1.isComplete)

        // Second finalization on the same session (simulates user retry or recovery re-run)
        let res2 = try storage.finalizeSession(paths: paths)
        XCTAssertTrue(res2.isComplete)

        // Verify that the re-finalized container remains VERIFIED_EXACT
        let verifyReport = await EsperCore.verify(
            at: paths.finalizedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )
        XCTAssertEqual(verifyReport.authenticityStatus, "VERIFIED_EXACT")
        XCTAssertTrue(verifyReport.isVerifiedExact)
    }

    // MARK: - Court-Defensibility & Fail-Closed Sensor Invariants

    func testSensorManagerValidatedGyroSampleEnforcesMonotonicityAndPhysicalBounds() {
        // 1. Valid reading succeeds
        let valid1 = EsperSensorManager.validatedGyroSample(
            timestampSeconds: 100.0,
            x: 0.12,
            y: -0.08,
            z: 0.03,
            lastTimestampNs: 0
        )
        XCTAssertNotNil(valid1)
        XCTAssertEqual(valid1?.timestampNs, 100_000_000_000)

        // 2. Non-monotonic or duplicate timestamp fails closed
        XCTAssertNil(
            EsperSensorManager.validatedGyroSample(
                timestampSeconds: 100.0,
                x: 0.1,
                y: 0.1,
                z: 0.1,
                lastTimestampNs: 100_000_000_000
            )
        )
        XCTAssertNil(
            EsperSensorManager.validatedGyroSample(
                timestampSeconds: 99.999,
                x: 0.1,
                y: 0.1,
                z: 0.1,
                lastTimestampNs: 100_000_000_000
            )
        )

        // 3. Zero, negative, or non-finite timestamp fails closed (never falls back to systemUptime)
        XCTAssertNil(EsperSensorManager.validatedGyroSample(timestampSeconds: 0.0, x: 0.0, y: 0.0, z: 0.0))
        XCTAssertNil(EsperSensorManager.validatedGyroSample(timestampSeconds: -1.0, x: 0.0, y: 0.0, z: 0.0))
        XCTAssertNil(EsperSensorManager.validatedGyroSample(timestampSeconds: .nan, x: 0.0, y: 0.0, z: 0.0))
        XCTAssertNil(EsperSensorManager.validatedGyroSample(timestampSeconds: .infinity, x: 0.0, y: 0.0, z: 0.0))

        // 4. Non-finite or saturated MEMS angular velocity (> 35.0 rad/s) fails closed
        XCTAssertNil(EsperSensorManager.validatedGyroSample(timestampSeconds: 101.0, x: .nan, y: 0.0, z: 0.0))
        XCTAssertNil(EsperSensorManager.validatedGyroSample(timestampSeconds: 101.0, x: 35.1, y: 0.0, z: 0.0))
        XCTAssertNil(EsperSensorManager.validatedGyroSample(timestampSeconds: 101.0, x: 0.0, y: -40.0, z: 0.0))
    }

    func testCaptureControllerValidatedLensPositionAndHardwareTimestampFailClosed() {
        // Lens position validation
        XCTAssertEqual(EsperCaptureController.validatedLensPosition(0.45, isFocusSupported: true), 0.45)
        XCTAssertNil(EsperCaptureController.validatedLensPosition(0.52, isFocusSupported: false))
        XCTAssertNil(EsperCaptureController.validatedLensPosition(nil, isFocusSupported: true))
        XCTAssertNil(EsperCaptureController.validatedLensPosition(-0.01, isFocusSupported: true))
        XCTAssertNil(EsperCaptureController.validatedLensPosition(1.01, isFocusSupported: true))
        XCTAssertNil(EsperCaptureController.validatedLensPosition(.nan, isFocusSupported: true))

        // Hardware CMTime validation
        XCTAssertNil(EsperCaptureController.extractHardwareTimestampNs(from: .invalid))
        XCTAssertNil(EsperCaptureController.extractHardwareTimestampNs(from: .indefinite))
        XCTAssertNil(EsperCaptureController.extractHardwareTimestampNs(from: .zero))
        XCTAssertNil(EsperCaptureController.extractHardwareTimestampNs(from: CMTime(value: -10, timescale: 600)))

        let validPts = CMTime(value: 1500, timescale: 600) // 2.5 seconds
        XCTAssertEqual(EsperCaptureController.extractHardwareTimestampNs(from: validPts), 2_500_000_000)
    }

    func testNonPlanarPixelBufferAndLeaf0CborBoundsFailClosed() throws {
        // 1. Non-planar BGRA CVPixelBuffer must fail closed (return nil), never fabricate 128-filled gray planes
        var bgraBuffer: CVPixelBuffer?
        let status = CVPixelBufferCreate(
            kCFAllocatorDefault,
            64,
            64,
            kCVPixelFormatType_32BGRA,
            nil,
            &bgraBuffer
        )
        XCTAssertEqual(status, kCVReturnSuccess)
        if let bgra = bgraBuffer {
            XCTAssertNil(EsperCaptureEngine.planarFrame(from: bgra, ptsNs: 1_000_000_000))
            XCTAssertNil(
                EsperCaptureEngine.downscaledPlanarFrame(
                    from: bgra,
                    targetWidth: 64,
                    targetHeight: 64,
                    ptsNs: 1_000_000_000
                )
            )
        }

        // 2. Oversized (> 128 B) or malformed Leaf 0 CBOR must fail closed across both C-ABI and UniFFI.
        let oversized = Data(repeating: 0x00, count: 129)
        XCTAssertNil(EsperL1Bridge.evaluateLeaf0(oversized))
        XCTAssertThrowsError(try EsperCore.evaluateLeaf0(oversized))
        XCTAssertThrowsError(try EsperCore.decodeLeaf0(oversized))
    }

    func testCapturePhotoFailsClosedWithoutJpegOrValidLeaf0() async throws {
        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)
        let engine = EsperCaptureEngine()

        // 1. Missing rawJpegBytes must throw CaptureError
        XCTAssertThrowsError(
            try engine.capturePhoto(
                signer: signer,
                tMin: tMin,
                rawJpegBytes: nil
            )
        )

        // 2. Explicit empty or > 128-byte Leaf 0 must throw CaptureError
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)
        XCTAssertThrowsError(
            try engine.capturePhoto(
                signer: signer,
                tMin: tMin,
                leaf0Cbor: Data(),
                rawJpegBytes: rawJpeg
            )
        )
        XCTAssertThrowsError(
            try engine.capturePhoto(
                signer: signer,
                tMin: tMin,
                leaf0Cbor: Data(repeating: 0xFF, count: 129),
                rawJpegBytes: rawJpeg
            )
        )
    }

    func testFrontTrueDepthFilteringViolationFlatAnd3DReliefDeterminism() throws {
        let w = 80
        let h = 60
        let imu = EsperImuWindowMetrics(
            hardwareAvailable: true,
            samplesPresent: true,
            sampleCount: 100,
            meanRotUrps: 15_000,
            maxExcessSkewUs: 0
        )
        let kTd = EsperL1Intrinsics(fx: 100.0, fy: 100.0, cx: 40.0, cy: 30.0)

        // 1. Real 3D relief: background wall 1.20m + foreground step 0.45m across 6x4 tiles
        var relief = [UInt16](repeating: 0, count: w * h)
        for y in 0..<h {
            for x in 0..<w {
                let inFg = (x >= 18 && x < 62 && y >= 12 && y < 48)
                relief[y * w + x] = Float16(inFg ? 0.45 : 1.20).bitPattern
            }
        }
        let reliefCbor = try XCTUnwrap(
            EsperL1Bridge.processFrontPhoto(
                captureUs: 5_000_000,
                trueDepthAvailable: true,
                trueDepthSupportedMode: true,
                trueDepthDropped: false,
                imuMetrics: imu,
                tdIsFiltered: false,
                tdAccuracyAbs: true,
                tdQualityHigh: true,
                depthSkewUs: 100,
                depthF16: relief,
                depthWidth: w,
                depthHeight: h,
                depthStrideElems: w,
                kDepth: kTd
            )
        )
        XCTAssertLessThanOrEqual(reliefCbor.count, 128)
        let reliefDecoded = try EsperCore.decodeLeaf0(reliefCbor)
        XCTAssertEqual(reliefDecoded.captureStatusCode, 0)
        XCTAssertEqual(reliefDecoded.eval.verdict, "3D_VERIFIED")
        XCTAssertEqual(reliefDecoded.tileMap6x4.count, 24)

        // 2. Same depth buffer marked isDepthDataFiltered == true MUST trigger CALIBRATION_VIOLATION (6) -> INCONCLUSIVE.
        let filteredCbor = try XCTUnwrap(
            EsperL1Bridge.processFrontPhoto(
                captureUs: 5_000_000,
                trueDepthAvailable: true,
                trueDepthSupportedMode: true,
                trueDepthDropped: false,
                imuMetrics: imu,
                tdIsFiltered: true,
                tdAccuracyAbs: true,
                tdQualityHigh: true,
                depthSkewUs: 100,
                depthF16: relief,
                depthWidth: w,
                depthHeight: h,
                depthStrideElems: w,
                kDepth: kTd
            )
        )
        XCTAssertLessThanOrEqual(filteredCbor.count, 128)
        let filteredDecoded = try EsperCore.decodeLeaf0(filteredCbor)
        XCTAssertEqual(filteredDecoded.captureStatusCode, 6)
        XCTAssertEqual(filteredDecoded.captureStatus, "CALIBRATION_VIOLATION")
        XCTAssertEqual(filteredDecoded.pNonplanarBp, 0)
        XCTAssertEqual(filteredDecoded.eval.verdict, "INCONCLUSIVE")

        // 3. Flat plane -> PLANAR_CONSISTENT
        let flat = [UInt16](repeating: Float16(0.55).bitPattern, count: w * h)
        let flatCbor = try XCTUnwrap(
            EsperL1Bridge.processFrontPhoto(
                captureUs: 6_000_000,
                trueDepthAvailable: true,
                trueDepthSupportedMode: true,
                trueDepthDropped: false,
                imuMetrics: imu,
                tdIsFiltered: false,
                tdAccuracyAbs: true,
                tdQualityHigh: true,
                depthSkewUs: 100,
                depthF16: flat,
                depthWidth: w,
                depthHeight: h,
                depthStrideElems: w,
                kDepth: kTd
            )
        )
        let flatDecoded = try EsperCore.decodeLeaf0(flatCbor)
        XCTAssertEqual(flatDecoded.eval.verdict, "PLANAR_CONSISTENT")
        XCTAssertLessThan(flatDecoded.pNonplanarBp, 1000)
    }

    func testAnimatedZoomPillUpdatesActiveZoomFactor() async throws {
        let controller = EsperCaptureController()
        XCTAssertEqual(controller.activeZoomFactor, 1.0, accuracy: 0.001)

        // Tapping a zoom pill calls setZoomFactor(..., animated: true)
        controller.setZoomFactor(2.0, animated: true)
        try await Task.sleep(nanoseconds: 50_000_000)

        XCTAssertEqual(controller.currentZoomFactor(), 2.0, accuracy: 0.001)
        XCTAssertEqual(
            controller.activeZoomFactor,
            2.0,
            accuracy: 0.001,
            "activeZoomFactor must update immediately for animated pill taps so the 2x pill highlights yellow"
        )
    }

    func testSwitchCameraFromUltraWideRearToFrontResetsZoomToOneX() async throws {
        let controller = EsperCaptureController()
        controller.configureSession(position: .back, startRunning: false)
        try await Task.sleep(nanoseconds: 50_000_000)

        controller.setZoomFactor(0.5, animated: false)
        try await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(controller.currentZoomFactor(), 0.5, accuracy: 0.001)
        XCTAssertEqual(controller.activeZoomFactor, 0.5, accuracy: 0.001)

        controller.switchCamera()
        try await Task.sleep(nanoseconds: 50_000_000)

        XCTAssertEqual(controller.activePosition, .front)
        XCTAssertEqual(controller.currentZoomFactor(), 1.0, accuracy: 0.001)
        XCTAssertEqual(controller.activeZoomFactor, 1.0, accuracy: 0.001)
        XCTAssertEqual(controller.minZoomFactor, 1.0, accuracy: 0.001)
        XCTAssertEqual(controller.maxZoomFactor, 1.0, accuracy: 0.001)
        XCTAssertEqual(controller.availableZoomPills.map(\.factor), [1.0])

        // Zoom requests on front camera must clamp to 1.0x.
        controller.setZoomFactor(0.5, animated: false)
        try await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(controller.currentZoomFactor(), 1.0, accuracy: 0.001)
        XCTAssertEqual(controller.activeZoomFactor, 1.0, accuracy: 0.001)

        // Switching back to rear restores rear pills and keeps 1.0x.
        controller.switchCamera()
        try await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(controller.activePosition, .back)
        XCTAssertEqual(controller.currentZoomFactor(), 1.0, accuracy: 0.001)
        XCTAssertEqual(controller.activeZoomFactor, 1.0, accuracy: 0.001)
        XCTAssertEqual(controller.availableZoomPills.first?.factor, 0.5)
    }

    func testStorageManagerRebasesMasterURLAcrossContainerRotation() throws {
        let tempRoot = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("esper_rebase_\(UUID().uuidString)", isDirectory: true)
        let newSessionsDir = tempRoot
            .appendingPathComponent("Containers/NEW-UUID/Documents/Sessions", isDirectory: true)
        try FileManager.default.createDirectory(at: newSessionsDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let photosDir = newSessionsDir.appendingPathComponent("Photos", isDirectory: true)
        try FileManager.default.createDirectory(at: photosDir, withIntermediateDirectories: true)
        let actualPhotoURL = photosDir.appendingPathComponent("sample-photo.jpg")
        try Data([0xFF, 0xD8, 0xFF, 0xD9]).write(to: actualPhotoURL)

        // Simulate an index written under a previous app container UUID
        let staleOldURL = tempRoot
            .appendingPathComponent("Containers/OLD-UUID/Documents/Sessions/Photos/sample-photo.jpg")
        let staleRecord = EsperStorageManager.AssetMasterRecord(
            masterURL: staleOldURL,
            sessionId: "sample-photo",
            assetLocalId: "PH-ASSET-123"
        )
        let storage = EsperStorageManager(baseURL: newSessionsDir)
        let indexData = try JSONEncoder().encode([staleRecord])
        try indexData.write(to: storage.assetMasterIndexURL)

        let resolved = storage.resolveMasterURL(for: nil, assetLocalId: "PH-ASSET-123")
        XCTAssertEqual(resolved?.path, actualPhotoURL.path)
    }
}



