import XCTest
import AVFoundation
import CoreMedia
import CoreVideo
import CryptoKit
import simd
@testable import EsperCore
@testable import EsperCapture
@testable import EsperSensors
@testable import EsperSecurity
@testable import EsperStorage
import CoreVideo
@testable import EsperEditing

final class EsperKitTests: XCTestCase {
    func testModuleInstantiation() {
        _ = EsperCaptureEngine()
        _ = EsperSensorManager()
        _ = EsperSecurityManager()
        _ = EsperStorageManager()
        _ = EsperEditingManager()
        XCTAssertEqual(EsperCore.version, "1.0")
    }

    func testEndToEndRecordingINT01() async throws {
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
            segmentCount: 5,
            mediaOutputURL: paths.captureURL,
            width: config.frameWidth,
            height: config.frameHeight,
            fps: config.fps
        )

        let summary = try session.stop()
        XCTAssertTrue(summary.complete)
        XCTAssertEqual(summary.totalSegments, 5)

        // Finalize MP4: embed manifest reconstructed from journal
        let recoveryRes = try storage.finalizeSession(paths: paths)
        XCTAssertTrue(recoveryRes.isComplete)
        XCTAssertEqual(recoveryRes.recoveredSegments, 5)

        // Verify the finalized MP4
        let options = VerifyOptions(allowTestRoots: true, verifyRedacted: true)
        let report = verifyFile(path: paths.finalizedURL.path, options: options, decoder: nil)

        XCTAssertEqual(report.authenticityStatus, "VERIFIED_EXACT")
        XCTAssertTrue(report.isVerifiedExact)
        XCTAssertEqual(report.hardwareTrustRoot, "SOFTWARE_MOCK_ROOT")
    }

    func testCrashRecoveryINT02() async throws {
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

        // Simulate sudden process termination / crash without calling session.stop()
        session = nil

        // Recover session from journal
        let recoveryRes = try storage.recoverSession(
            journalURL: paths.journalURL,
            mediaURL: paths.captureURL
        )
        XCTAssertEqual(recoveryRes.recoveredSegments, 3)
        XCTAssertFalse(recoveryRes.isComplete)

        // Verify recovered media
        let options = VerifyOptions(allowTestRoots: true, verifyRedacted: true)
        let report = verifyFile(path: paths.captureURL.path, options: options, decoder: nil)

        XCTAssertEqual(report.authenticityStatus, "VERIFIED_INCOMPLETE")
        XCTAssertTrue(report.isVerifiedIncomplete)
    }

    func testHardwareSignerP256Roundtrip() throws {
        let signer = EsperHardwareSigner(testMode: true)
        let message = Data("Test signing message".utf8)
        let signatureBytes = try signer.signP256(message: message)
        XCTAssertEqual(signatureBytes.count, 64)

        let pubKeys = signer.publicKeys()
        let pubKey = try P256.Signing.PublicKey(compressedRepresentation: pubKeys.p256Compressed)
        let ecdsaSig = try P256.Signing.ECDSASignature(rawRepresentation: signatureBytes)
        XCTAssertTrue(pubKey.isValidSignature(ecdsaSig, for: message))
    }

    func testRealAVAssetWriterFmp4PlayabilityAndVerification() async throws {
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

        var sealedSegments = 0
        let writer = EsperFmp4SegmentWriter(
            captureURL: paths.captureURL,
            session: session,
            analysisWidth: 64,
            analysisHeight: 64,
            fps: 30,
            onSegmentSealed: { count in
                sealedSegments = count
            }
        )

        writer.startSyntheticFeed(width: 640, height: 360)
        let reachedDuration = await writer.waitForAppendedVideoDuration(seconds: 2.3, timeout: 90)
        XCTAssertTrue(reachedDuration, "Synthetic feed must append >= 2.3 s of video (got \(writer.appendedVideoDurationSeconds) s)")

        let totalSegments = await writer.finish()
        XCTAssertGreaterThanOrEqual(totalSegments, 2)
        XCTAssertGreaterThanOrEqual(sealedSegments, 2)

        let summary = try session.stop()
        XCTAssertTrue(summary.complete)
        XCTAssertEqual(Int(summary.totalSegments), totalSegments)

        let recoveryRes = try storage.finalizeSession(paths: paths)
        XCTAssertTrue(recoveryRes.isComplete)
        XCTAssertEqual(Int(recoveryRes.recoveredSegments), totalSegments)

        // 1. Cryptographic verification of finalized.mp4 must return VERIFIED_EXACT
        let report = await EsperCore.verify(
            at: paths.finalizedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )
        XCTAssertEqual(report.authenticityStatus, "VERIFIED_EXACT")
        XCTAssertTrue(report.isVerifiedExact)

        // 2. QuickTime / AVFoundation playability verification on finalized.mp4
        let asset = AVURLAsset(url: paths.finalizedURL)
        let isPlayable = try await asset.load(.isPlayable)
        let tracks = try await asset.load(.tracks)
        let duration = try await asset.load(.duration)
        XCTAssertTrue(isPlayable, "finalized.mp4 must be playable in QuickTime / AVFoundation")
        XCTAssertGreaterThanOrEqual(tracks.count, 1)
        XCTAssertGreaterThan(duration.seconds, 1.5)

        let generator = AVAssetImageGenerator(asset: asset)
        let cgImage = try generator.copyCGImage(at: CMTime(seconds: 0.5, preferredTimescale: 600), actualTime: nil)
        XCTAssertEqual(cgImage.width, 640)
        XCTAssertEqual(cgImage.height, 360)

        // 3. Export URL preserves the sealed finalized fMP4 verbatim and verifies exact
        let photosURL = await storage.preparePhotosExport(paths: paths)
        XCTAssertEqual(photosURL, paths.finalizedURL)
        XCTAssertTrue(FileManager.default.fileExists(atPath: photosURL.path))
        let photosAsset = AVURLAsset(url: photosURL)
        let photosPlayable = try await photosAsset.load(.isPlayable)
        XCTAssertTrue(photosPlayable, "sealed export must remain playable for iOS Photos import")
        let photosReport = await EsperCore.verify(
            at: photosURL,
            allowTestRoots: true,
            verifyRedacted: true
        )
        XCTAssertTrue(photosReport.isVerifiedExact)
    }

    func test1080pDownscaledPlanarFramePerformance() throws {
        guard let pb = EsperFmp4SegmentWriter.makeSyntheticPixelBuffer(width: 1920, height: 1080, frameIndex: 1) else {
            XCTFail("Failed to allocate 1080p pixel buffer")
            return
        }

        let start = ProcessInfo.processInfo.systemUptime
        for i in 0..<30 {
            guard let frame = EsperCaptureEngine.downscaledPlanarFrame(
                from: pb,
                targetWidth: 64,
                targetHeight: 64,
                ptsNs: UInt64(i) * 33_333_333
            ) else {
                XCTFail("Failed to downscale 1080p frame")
                return
            }
            XCTAssertEqual(frame.width, 64)
            XCTAssertEqual(frame.height, 64)
            XCTAssertEqual(frame.yPlane.count, 64 * 64)
            XCTAssertEqual(frame.cbPlane.count, 32 * 32)
            XCTAssertEqual(frame.crPlane.count, 32 * 32)
        }
        let elapsedMs = (ProcessInfo.processInfo.systemUptime - start) * 1000.0
        // 30 frames of 1080p downscaling should complete well under 100ms even in Debug mode
        XCTAssertLessThan(elapsedMs, 100.0, "30 frames of 1080p analysis downscaling took \(elapsedMs)ms")
    }

    func testCapturePhotoAndVerify() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()
        let photoURL = paths.sessionDirectory.appendingPathComponent("capture.jpg")

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)

        let engine = EsperCaptureEngine()
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)
        let leaf0 = EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: 1_000_000)
        let signedJpegData = try engine.capturePhoto(
            signer: signer,
            tMin: tMin,
            outputURL: photoURL,
            leaf0Cbor: leaf0,
            rawJpegBytes: rawJpeg
        )

        XCTAssertFalse(signedJpegData.isEmpty)
        XCTAssertTrue(FileManager.default.fileExists(atPath: photoURL.path))

        let report = await EsperCore.verify(at: photoURL, allowTestRoots: true)
        XCTAssertTrue(report.isVerifiedExact, "Expected VERIFIED_EXACT for signed JPEG photo, got \(report.authenticityStatus)")
        XCTAssertFalse(report.physicalContextSummary.isEmpty, "Expected non-empty physical context summary")
        XCTAssertEqual(report.overallVerdict, "INCONCLUSIVE")
        XCTAssertEqual(report.ruleSetId, "esper-l1-v1")
    }

    func testPhotoCaptureWithRollingLeaf0RingBuffer() async throws {
        let engine = EsperCaptureEngine()
        let imu = EsperImuWindowMetrics(
            hardwareAvailable: true,
            samplesPresent: true,
            sampleCount: 100,
            meanRotUrps: 25_000,
            maxExcessSkewUs: 0
        )
        let w = 80
        let h = 60
        var relief = [UInt16](repeating: 0, count: w * h)
        for y in 0..<h {
            for x in 0..<w {
                let inFg = (x >= 18 && x < 62 && y >= 12 && y < 48)
                relief[y * w + x] = Float16(inFg ? 0.45 : 1.25).bitPattern
            }
        }
        let leaf0 = try XCTUnwrap(
            EsperL1Bridge.processFrontPhoto(
                captureUs: 1_000_000,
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
                kDepth: EsperL1Intrinsics(fx: 100.0, fy: 100.0, cx: 40.0, cy: 30.0)
            )
        )
        engine.activeCameraPosition = .front
        let decoded = try XCTUnwrap(engine.pushFinalizedLeaf0(leaf0, hostEndUs: 2_000_000))
        XCTAssertLessThanOrEqual(decoded.cborLen, UInt32(EsperL1Bridge.maxLeaf0Bytes))
        XCTAssertEqual(decoded.eval.verdict, "3D_VERIFIED")
        XCTAssertEqual(decoded.tileMap6x4.count, 24)

        let tempBase = FileManager.default.temporaryDirectory
            .appendingPathComponent("EsperKitTests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempBase) }
        let storage = EsperStorageManager(baseURL: tempBase)
        let paths = try storage.createSessionPaths()
        let photoURL = paths.sessionDirectory.appendingPathComponent("capture_telemetry.jpg")

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)

        let signedData = try engine.capturePhoto(
            signer: signer,
            tMin: tMin,
            outputURL: photoURL,
            rawJpegBytes: rawJpeg
        )
        XCTAssertFalse(signedData.isEmpty)
        let report = await EsperCore.verify(at: photoURL, allowTestRoots: true)
        XCTAssertTrue(report.isVerifiedExact)
        XCTAssertEqual(report.overallVerdict, "3D_VERIFIED")
        XCTAssertEqual(report.latestLeaf0?.eval.verdict, "3D_VERIFIED")
    }

    func testSensorManagerHostClockAlignmentAndSkewReanchoring() {
        final class SkewBox: @unchecked Sendable {
            private let lock = NSLock()
            private var values: [Int64] = []
            func append(_ v: Int64) { lock.withLock { values.append(v) } }
            func last() -> Int64? { lock.withLock { values.last } }
        }
        let manager = EsperSensorManager()
        let reportedSkews = SkewBox()
        manager.onClockSkewUpdate = { skew in
            reportedSkews.append(skew)
        }

        let s1 = manager.ingestGyroReading(
            timestampSeconds: 100.0,
            x: 0.1,
            y: -0.05,
            z: 0.02,
            referenceHostTimeNs: 150_000_000_000
        )
        XCTAssertNotNil(s1)
        XCTAssertEqual(s1?.timestampNs, 150_000_000_000)
        XCTAssertEqual(manager.clockReanchorCount, 0)

        let s2 = manager.ingestGyroReading(
            timestampSeconds: 100.02,
            x: 0.1,
            y: -0.05,
            z: 0.02,
            referenceHostTimeNs: 150_021_000_000
        )
        XCTAssertNotNil(s2)
        XCTAssertEqual(manager.clockReanchorCount, 0)
        XCTAssertEqual(manager.currentClockSkewNs, 1_000_000)

        let s3 = manager.ingestGyroReading(
            timestampSeconds: 100.04,
            x: 0.1,
            y: -0.05,
            z: 0.02,
            referenceHostTimeNs: 150_065_000_000
        )
        XCTAssertNotNil(s3)
        XCTAssertEqual(manager.clockReanchorCount, 1)
        XCTAssertEqual(s3?.timestampNs, 150_065_000_000)
        XCTAssertEqual(reportedSkews.last(), 25_000_000)
    }

    func testZeroShutterFailClosed() async throws {
        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)
        let engine = EsperCaptureEngine()

        // Zero shutterPtsNs or preFlashShutterPtsNs == 0 must fail closed.
        engine.recordPreFlashShutterTimestampNs(999_999_999)
        do {
            _ = try engine.capturePhoto(
                signer: signer,
                tMin: tMin,
                rawJpegBytes: rawJpeg,
                shutterPtsNs: 0
            )
            XCTFail("capturePhoto(shutterPtsNs: 0) must fail closed")
        } catch EsperError.CaptureError(let reason) {
            XCTAssertTrue(reason.contains("zero shutter"))
        }
        XCTAssertNil(engine.currentPreFlashShutterTimestampNs())

        engine.recordPreFlashShutterTimestampNs(0)
        do {
            _ = try engine.capturePhoto(
                signer: signer,
                tMin: tMin,
                rawJpegBytes: rawJpeg
            )
            XCTFail("capturePhoto(preFlash=0) must fail closed")
        } catch EsperError.CaptureError(let reason) {
            XCTAssertTrue(reason.contains("zero shutter"))
        }
        XCTAssertNil(engine.currentPreFlashShutterTimestampNs())
    }

    func testSensorManagerAvailabilityAndFailClosedStreaming() {
        let manager = EsperSensorManager()
        let available = manager.isAvailable

        final class FlagBox: @unchecked Sendable {
            private let lock = NSLock()
            private var value = false
            func set() { lock.withLock { value = true } }
            func get() -> Bool { lock.withLock { value } }
        }
        let unavailableCalled = FlagBox()
        manager.onUnavailable = {
            unavailableCalled.set()
        }

        let started = manager.startGyroscopeStreaming(frequencyHz: 100.0)
        if available {
            XCTAssertTrue(started, "Available sensor manager should successfully start streaming")
            manager.stopGyroscopeStreaming()
        } else {
            XCTAssertFalse(started, "Unavailable sensor manager must fail-closed and return false")
            XCTAssertTrue(unavailableCalled.get(), "onUnavailable handler must be invoked when hardware sensors are unavailable")
            XCTAssertTrue(manager.getRecentGyroSamples().isEmpty, "No synthetic motion samples should be generated when sensors are unavailable")
        }
    }

    // MARK: - Profile 2 Ephemeral Disk Encryption & Crash-Recovery Key Burn Tests

    func testProfile2EphemeralKeyStoreGenerationAndShred() throws {
        let sessionId = UUID()
        let key = try EsperEphemeralKeyStore.generateAndSaveKey(sessionId: sessionId)
        XCTAssertTrue(EsperEphemeralKeyStore.hasKey(sessionId: sessionId))

        let loaded = EsperEphemeralKeyStore.loadKey(sessionId: sessionId)
        XCTAssertNotNil(loaded)
        XCTAssertEqual(key.withUnsafeBytes { Data($0) }, loaded?.withUnsafeBytes { Data($0) })

        // Destroy key (crypto-shred)
        EsperEphemeralKeyStore.destroyKey(sessionId: sessionId)
        XCTAssertFalse(EsperEphemeralKeyStore.hasKey(sessionId: sessionId))
        XCTAssertNil(EsperEphemeralKeyStore.loadKey(sessionId: sessionId))
    }

    func testProfile2StreamChunkEncryptionRoundtrip() throws {
        let storage = EsperStorageManager()
        let sessionId = UUID()
        let paths = try storage.createSessionPaths(sessionId: sessionId, isProfile2: true)
        let key = try EsperEphemeralKeyStore.generateAndSaveKey(sessionId: sessionId)

        // Generate 3 synthetic fMP4 chunk buffers
        let chunk1 = Data("FRAGMENT_001_HEADER_MOOF_MDAT_BYTES".utf8)
        let chunk2 = Data("FRAGMENT_002_SECOND_1_KEYFRAME_PIXELS".utf8)
        let chunk3 = Data("FRAGMENT_003_FINAL_TRAILING_GOP_PAYLOAD".utf8)
        let expectedStream = chunk1 + chunk2 + chunk3

        // Encrypt and append chunks sequentially with authenticated ESP1 framing
        try EsperStorageManager.encryptAndAppendChunk(
            data: chunk1, key: key, sessionId: sessionId, chunkIndex: 0, isFinal: false, to: paths.encryptedCaptureURL
        )
        try EsperStorageManager.encryptAndAppendChunk(
            data: chunk2, key: key, sessionId: sessionId, chunkIndex: 1, isFinal: false, to: paths.encryptedCaptureURL
        )
        try EsperStorageManager.encryptAndAppendChunk(
            data: chunk3, key: key, sessionId: sessionId, chunkIndex: 2, isFinal: true, to: paths.encryptedCaptureURL
        )

        XCTAssertTrue(FileManager.default.fileExists(atPath: paths.encryptedCaptureURL.path))

        // Decrypt stream back to captureURL
        let decryptedURL = paths.sessionDirectory.appendingPathComponent("decrypted_test.mp4")
        try EsperStorageManager.decryptStream(
            from: paths.encryptedCaptureURL,
            key: key,
            sessionId: sessionId,
            to: decryptedURL,
            requireFinalSentinel: true
        )

        let decryptedData = try Data(contentsOf: decryptedURL)
        XCTAssertEqual(decryptedData, expectedStream, "Decrypted stream must match original plaintext chunks bit-for-bit")

        // Wrong sessionId AAD must fail closed
        let wrongSessionURL = paths.sessionDirectory.appendingPathComponent("wrong_session.mp4")
        XCTAssertThrowsError(
            try EsperStorageManager.decryptStream(
                from: paths.encryptedCaptureURL,
                key: key,
                sessionId: UUID(),
                to: wrongSessionURL,
                requireFinalSentinel: true
            )
        )

        // Swapped chunk order must fail closed (both sequence check & AAD check)
        let swappedURL = paths.sessionDirectory.appendingPathComponent("swapped.enc")
        try EsperStorageManager.encryptAndAppendChunk(
            data: chunk2, key: key, sessionId: sessionId, chunkIndex: 1, isFinal: false, to: swappedURL
        )
        XCTAssertThrowsError(
            try EsperStorageManager.decryptStream(
                from: swappedURL,
                key: key,
                sessionId: sessionId,
                to: wrongSessionURL,
                requireFinalSentinel: false
            )
        )

        // Missing final sentinel fails when requireFinalSentinel == true, succeeds as crash prefix when false
        let partialURL = paths.sessionDirectory.appendingPathComponent("partial.enc")
        try EsperStorageManager.encryptAndAppendChunk(
            data: chunk1, key: key, sessionId: sessionId, chunkIndex: 0, isFinal: false, to: partialURL
        )
        XCTAssertThrowsError(
            try EsperStorageManager.decryptStream(
                from: partialURL,
                key: key,
                sessionId: sessionId,
                to: wrongSessionURL,
                requireFinalSentinel: true
            )
        )
        let prefixOutURL = paths.sessionDirectory.appendingPathComponent("prefix.mp4")
        try EsperStorageManager.decryptStream(
            from: partialURL,
            key: key,
            sessionId: sessionId,
            to: prefixOutURL,
            requireFinalSentinel: false
        )
        XCTAssertEqual(try Data(contentsOf: prefixOutURL), chunk1)

        // Clean up
        EsperEphemeralKeyStore.destroyKey(sessionId: sessionId)
        try? FileManager.default.removeItem(at: paths.sessionDirectory)
    }

    func testProfile2CrashRecoverySentinelAndKeyBurn() throws {
        let storage = EsperStorageManager()
        let sessionId = UUID()
        let paths = try storage.createSessionPaths(sessionId: sessionId, isProfile2: true)
        let key = try EsperEphemeralKeyStore.generateAndSaveKey(sessionId: sessionId)

        // Simulate an interrupted session by writing encrypted capture and mock journal
        let chunk = Data("SIMULATED_INTERRUPTED_CRASH_SEGMENT_001".utf8)
        try EsperStorageManager.encryptAndAppendChunk(
            data: chunk, key: key, sessionId: sessionId, chunkIndex: 0, isFinal: false, to: paths.encryptedCaptureURL
        )

        // Create a mock signer representing the single-use Secure Enclave key
        let mockSigner = EsperHardwareSigner(testMode: true)

        let sentinel = EsperRecoverySentinel(storageManager: storage)
        let report = sentinel.processInterruptedSessions(hardwareSigner: mockSigner, autoFinalize: true)

        // Verify keys were burned, encrypted and temporary plaintext captures removed, and unsealed capture not promoted
        XCTAssertFalse(EsperEphemeralKeyStore.hasKey(sessionId: sessionId), "Ephemeral session key must be destroyed from store")
        XCTAssertFalse(FileManager.default.fileExists(atPath: paths.encryptedCaptureURL.path), "Encrypted capture must be purged after recovery")
        XCTAssertFalse(FileManager.default.fileExists(atPath: paths.captureURL.path), "Decrypted capture.mp4 must be deleted after Profile 2 recovery")
        XCTAssertFalse(FileManager.default.fileExists(atPath: paths.finalizedURL.path), "Unsealed capture without journal must not be promoted to finalized.mp4")
        XCTAssertGreaterThanOrEqual(report.keysBurnedCount, 1, "At least 1 key should be burned")

        // Clean up
        try? FileManager.default.removeItem(at: paths.sessionDirectory)
    }

    func testProfile1ZeroRegression() throws {
        let storage = EsperStorageManager()
        let sessionId = UUID()
        let paths = try storage.createSessionPaths(sessionId: sessionId, isProfile2: false)

        XCTAssertFalse(paths.isProfile2, "Profile 1 paths must have isProfile2 == false")
        XCTAssertFalse(EsperEphemeralKeyStore.hasKey(sessionId: sessionId), "Profile 1 must not create ephemeral Keychain key")

        // Clean up
        try? FileManager.default.removeItem(at: paths.sessionDirectory)
    }

    // MARK: - Audio Telemetry & Stereo Provenance Tests

    func testAudioPcmBlockExtractionFullFrameNoDecimationInterleavedAndNonInterleaved() throws {
        let frameCount = 1024
        let sampleRate: Double = 48_000

        // 1. Interleaved Float32 Stereo CMSampleBuffer (1024 frames = 2048 samples)
        var interleavedAsbd = AudioStreamBasicDescription(
            mSampleRate: sampleRate,
            mFormatID: kAudioFormatLinearPCM,
            mFormatFlags: kAudioFormatFlagIsFloat | kAudioFormatFlagIsPacked,
            mBytesPerPacket: 8,
            mFramesPerPacket: 1,
            mBytesPerFrame: 8,
            mChannelsPerFrame: 2,
            mBitsPerChannel: 32,
            mReserved: 0
        )
        var interleavedDesc: CMAudioFormatDescription?
        XCTAssertEqual(
            CMAudioFormatDescriptionCreate(
                allocator: kCFAllocatorDefault,
                asbd: &interleavedAsbd,
                layoutSize: 0,
                layout: nil,
                magicCookieSize: 0,
                magicCookie: nil,
                extensions: nil,
                formatDescriptionOut: &interleavedDesc
            ),
            noErr
        )
        let iDesc = try XCTUnwrap(interleavedDesc)

        var interleavedFloats = [Float32](repeating: 0, count: frameCount * 2)
        for i in 0..<frameCount {
            interleavedFloats[i * 2] = 0.25
            interleavedFloats[i * 2 + 1] = -0.50
        }
        let byteLen = interleavedFloats.count * MemoryLayout<Float32>.size
        var blockBufOpt: CMBlockBuffer?
        XCTAssertEqual(
            CMBlockBufferCreateWithMemoryBlock(
                allocator: kCFAllocatorDefault,
                memoryBlock: nil,
                blockLength: byteLen,
                blockAllocator: kCFAllocatorDefault,
                customBlockSource: nil,
                offsetToData: 0,
                dataLength: byteLen,
                flags: kCMBlockBufferAssureMemoryNowFlag,
                blockBufferOut: &blockBufOpt
            ),
            noErr
        )
        let blockBuf = try XCTUnwrap(blockBufOpt)
        _ = interleavedFloats.withUnsafeBytes { raw in
            CMBlockBufferReplaceDataBytes(
                with: raw.baseAddress!,
                blockBuffer: blockBuf,
                offsetIntoDestination: 0,
                dataLength: byteLen
            )
        }
        var interleavedSbOpt: CMSampleBuffer?
        XCTAssertEqual(
            CMAudioSampleBufferCreateReadyWithPacketDescriptions(
                allocator: kCFAllocatorDefault,
                dataBuffer: blockBuf,
                formatDescription: iDesc,
                sampleCount: frameCount,
                presentationTimeStamp: CMTime(value: 1, timescale: 1),
                packetDescriptions: nil,
                sampleBufferOut: &interleavedSbOpt
            ),
            noErr
        )
        let interleavedSb = try XCTUnwrap(interleavedSbOpt)
        let extractedInterleaved = try XCTUnwrap(
            EsperCaptureEngine.pcmBlock(from: interleavedSb, ptsNs: 1_000_000_000)
        )
        XCTAssertEqual(extractedInterleaved.sampleRate, 48_000)
        XCTAssertEqual(extractedInterleaved.channels, 2)
        XCTAssertEqual(extractedInterleaved.samples.count, frameCount * 2)
        XCTAssertEqual(extractedInterleaved.samples[0], 0.25, accuracy: 1e-5)
        XCTAssertEqual(extractedInterleaved.samples[1], -0.50, accuracy: 1e-5)
        XCTAssertEqual(extractedInterleaved.samples[frameCount * 2 - 2], 0.25, accuracy: 1e-5)
        XCTAssertEqual(extractedInterleaved.samples[frameCount * 2 - 1], -0.50, accuracy: 1e-5)

        // 2. Non-interleaved 2-buffer Float32 Stereo CMSampleBuffer (1024 frames across 2 AudioBuffers)
        var nonInterleavedAsbd = AudioStreamBasicDescription(
            mSampleRate: sampleRate,
            mFormatID: kAudioFormatLinearPCM,
            mFormatFlags: kAudioFormatFlagIsFloat | kAudioFormatFlagIsPacked | kAudioFormatFlagIsNonInterleaved,
            mBytesPerPacket: 4,
            mFramesPerPacket: 1,
            mBytesPerFrame: 4,
            mChannelsPerFrame: 2,
            mBitsPerChannel: 32,
            mReserved: 0
        )
        var nonInterleavedDesc: CMAudioFormatDescription?
        XCTAssertEqual(
            CMAudioFormatDescriptionCreate(
                allocator: kCFAllocatorDefault,
                asbd: &nonInterleavedAsbd,
                layoutSize: 0,
                layout: nil,
                magicCookieSize: 0,
                magicCookie: nil,
                extensions: nil,
                formatDescriptionOut: &nonInterleavedDesc
            ),
            noErr
        )
        let niDesc = try XCTUnwrap(nonInterleavedDesc)

        var leftChannel = [Float32](repeating: 0.40, count: frameCount)
        var rightChannel = [Float32](repeating: -0.75, count: frameCount)
        var timing = CMSampleTimingInfo(
            duration: CMTime(value: 1, timescale: 48_000),
            presentationTimeStamp: CMTime(value: 2, timescale: 1),
            decodeTimeStamp: .invalid
        )
        var niSbOpt: CMSampleBuffer?
        XCTAssertEqual(
            CMSampleBufferCreate(
                allocator: kCFAllocatorDefault,
                dataBuffer: nil,
                dataReady: false,
                makeDataReadyCallback: nil,
                refcon: nil,
                formatDescription: niDesc,
                sampleCount: frameCount,
                sampleTimingEntryCount: 1,
                sampleTimingArray: &timing,
                sampleSizeEntryCount: 0,
                sampleSizeArray: nil,
                sampleBufferOut: &niSbOpt
            ),
            noErr
        )
        let niSb = try XCTUnwrap(niSbOpt)

        let ablByteCount = MemoryLayout<AudioBufferList>.size + MemoryLayout<AudioBuffer>.size
        let ablRaw = UnsafeMutableRawPointer.allocate(
            byteCount: ablByteCount,
            alignment: MemoryLayout<AudioBufferList>.alignment
        )
        defer { ablRaw.deallocate() }
        let ablPtr = ablRaw.assumingMemoryBound(to: AudioBufferList.self)
        ablPtr.pointee.mNumberBuffers = 2
        let ablWrapper = UnsafeMutableAudioBufferListPointer(ablPtr)
        let chByteSize = UInt32(frameCount * MemoryLayout<Float32>.size)

        leftChannel.withUnsafeMutableBytes { lBuf in
            rightChannel.withUnsafeMutableBytes { rBuf in
                ablWrapper[0] = AudioBuffer(mNumberChannels: 1, mDataByteSize: chByteSize, mData: lBuf.baseAddress)
                ablWrapper[1] = AudioBuffer(mNumberChannels: 1, mDataByteSize: chByteSize, mData: rBuf.baseAddress)
                XCTAssertEqual(
                    CMSampleBufferSetDataBufferFromAudioBufferList(
                        niSb,
                        blockBufferAllocator: kCFAllocatorDefault,
                        blockBufferMemoryAllocator: kCFAllocatorDefault,
                        flags: 0,
                        bufferList: ablPtr
                    ),
                    noErr
                )
            }
        }

        let extractedNonInterleaved = try XCTUnwrap(
            EsperCaptureEngine.pcmBlock(from: niSb, ptsNs: 2_000_000_000)
        )
        XCTAssertEqual(extractedNonInterleaved.channels, 2)
        XCTAssertEqual(extractedNonInterleaved.samples.count, frameCount * 2)
        XCTAssertEqual(extractedNonInterleaved.samples[0], 0.40, accuracy: 1e-5)
        XCTAssertEqual(extractedNonInterleaved.samples[1], -0.75, accuracy: 1e-5)
        XCTAssertEqual(extractedNonInterleaved.samples[frameCount * 2 - 2], 0.40, accuracy: 1e-5)
        XCTAssertEqual(extractedNonInterleaved.samples[frameCount * 2 - 1], -0.75, accuracy: 1e-5)
    }

    func testAudioTransientBlankingPreservesTimestampAndZerosTransientWindow() {
        let frames = 480 // 10ms at 48kHz
        var samples = [Float](repeating: 0.35, count: frames * 2)
        for i in 0..<samples.count {
            if i % 2 == 1 { samples[i] = -0.25 }
        }
        let block = PcmBlock(
            timestampNs: 1_000_000_000,
            sampleRate: 48_000,
            channels: 2,
            samples: samples
        )
        // Blank first 5ms (240 frames = 480 interleaved floats)
        let blanked = EsperCaptureController.applyAudioTransientBlanking(
            block: block,
            blankUntilNs: 1_005_000_000
        )
        XCTAssertEqual(blanked.timestampNs, block.timestampNs)
        XCTAssertEqual(blanked.sampleRate, 48_000)
        XCTAssertEqual(blanked.channels, 2)
        XCTAssertEqual(blanked.samples.count, samples.count)
        XCTAssertEqual(blanked.samples[0], 0.0)
        XCTAssertEqual(blanked.samples[479], 0.0)
        XCTAssertEqual(blanked.samples[480], 0.35, accuracy: 1e-5)
        XCTAssertEqual(blanked.samples[481], -0.25, accuracy: 1e-5)
    }

    func testSensorManagerClockAlignmentIgnoresCallbackDeliveryLatency() throws {
        let manager = EsperSensorManager()
        let s1 = manager.ingestGyroReading(
            timestampSeconds: 100.000,
            x: 0.1,
            y: -0.05,
            z: 0.02,
            referenceHostTimeNs: 150_015_000_000,
            referenceSystemUptimeNs: 100_015_000_000
        )
        XCTAssertNotNil(s1)
        XCTAssertEqual(s1?.timestampNs, 150_000_000_000)
        XCTAssertEqual(manager.clockReanchorCount, 0)
        XCTAssertEqual(manager.currentClockSkewNs, 0)

        let s2 = manager.ingestGyroReading(
            timestampSeconds: 100.020,
            x: 0.1,
            y: -0.05,
            z: 0.02,
            referenceHostTimeNs: 150_045_000_000,
            referenceSystemUptimeNs: 100_045_000_000
        )
        XCTAssertNotNil(s2)
        XCTAssertEqual(s2?.timestampNs, 150_020_000_000)
        XCTAssertEqual(manager.clockReanchorCount, 0)
        XCTAssertEqual(manager.currentClockSkewNs, 0)
    }

    func testLiveLayer1TelemetrySnapshotFallbackReportsExplicitStatus() throws {
        let controller = EsperCaptureController()
        controller.captureMode = .video
        let videoSnap = controller.evaluateCurrentLiveTelemetry()
        XCTAssertEqual(videoSnap.position, .back)
        XCTAssertEqual(videoSnap.decodedLeaf0.extId, 0)
        XCTAssertEqual(videoSnap.decodedLeaf0.eval.ruleSetId, "esper-l1-v1")
        XCTAssertEqual(videoSnap.decodedLeaf0.eval.verdict, "TELEMETRY_ABSENT")

        controller.captureMode = .photo
        let photoSnap = controller.evaluateCurrentLiveTelemetry()
        XCTAssertEqual(photoSnap.decodedLeaf0.eval.ruleSetId, "esper-l1-v1")
        XCTAssertEqual(photoSnap.decodedLeaf0.eval.verdict, "INCONCLUSIVE")
        XCTAssertLessThanOrEqual(photoSnap.decodedLeaf0.cborLen, UInt32(EsperL1Bridge.maxLeaf0Bytes))
        XCTAssertEqual(photoSnap.decodedLeaf0.captureStatus, "UNAVAILABLE_HARDWARE")
    }

    func testWideInverseLutUserDefaultsCacheRoundtrip() throws {
        let model = "TestDevice-\(UUID().uuidString)"
        XCTAssertFalse(EsperWideInverseLut.wasProbed(deviceModel: model))
        XCTAssertNil(EsperWideInverseLut.loadCached(deviceModel: model))

        let lut = EsperWideInverseLut(
            deviceModel: model,
            lut: [0.0, -0.01, -0.02, -0.03],
            centerX: 2016.0,
            centerY: 1512.0,
            refW: 4032.0,
            refH: 3024.0
        )
        EsperWideInverseLut.save(lut)
        XCTAssertTrue(EsperWideInverseLut.wasProbed(deviceModel: model))
        let loaded = try XCTUnwrap(EsperWideInverseLut.loadCached(deviceModel: model))
        XCTAssertEqual(loaded, lut)
    }

    func testSecurityNonTestModeFailsClosedAcrossConfigurations() async throws {
        let security = EsperSecurityManager()
        security.clearCachedTMinToken()
        defer { security.clearCachedTMinToken() }

        // 1. Non-test signer without App Attest enrollment must fail closed with empty cert bytes.
        let prodSigner = EsperHardwareSigner(testMode: false, ephemeral: true)
        let prodCert = prodSigner.signerCertificate()
        XCTAssertEqual(prodCert.certType, 0x01)
        XCTAssertTrue(prodCert.bytes.isEmpty, "Non-test signer must never emit ESPER-MOCK-CERT")

        // 2. Offline T_min fetch with isTestMode: false must throw EsperError (never return test token).
        let unreachableTSA = URL(string: "http://127.0.0.1:1")!
        do {
            _ = try await security.fetchTMinToken(tsaURL: unreachableTSA, timeout: 0.2, isTestMode: false)
            XCTFail("fetchTMinToken(isTestMode: false) must throw when TSA is unreachable and uncached")
        } catch is EsperError {
            // Expected fail-closed error
        }

        // 3. Offline T_min prefetch with isTestMode: false must return nil (never return test token).
        let prefetched = await security.prefetchTMinIfNeeded(
            tsaURL: unreachableTSA,
            timeout: 0.2,
            isTestMode: false
        )
        XCTAssertNil(prefetched, "prefetchTMinIfNeeded(isTestMode: false) must return nil when offline and uncached")

        // 4. Positive counterpart: explicit testMode: true / isTestMode: true emits isolated test artifacts.
        let testSigner = EsperHardwareSigner(testMode: true, ephemeral: true)
        let testCert = testSigner.signerCertificate()
        XCTAssertEqual(testCert.certType, 0x01)
        XCTAssertTrue(
            String(data: testCert.bytes, encoding: .utf8)?.hasPrefix("ESPER-MOCK-CERT:") == true,
            "Explicit testMode: true signer must emit ESPER-MOCK-CERT"
        )

        let testToken = try await security.fetchTMinToken(
            tsaURL: unreachableTSA,
            timeout: 0.2,
            isTestMode: true
        )
        XCTAssertEqual(testToken.tokenType, 0x00)
        XCTAssertEqual(testToken.bytes, Data("ESPER-TEST-TSA-TOKEN".utf8))
    }

    func testProfile2FinalizeCleanupOnErrorAndSuccess() throws {
        let tmpRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("EsperP2CleanupTests-\(UUID().uuidString)", isDirectory: true)
        let storage = EsperStorageManager(baseURL: tmpRoot)
        defer { try? FileManager.default.removeItem(at: tmpRoot) }

        let sessionId = UUID()
        let paths = try storage.createSessionPaths(sessionId: sessionId, isProfile2: true)
        let key = try EsperEphemeralKeyStore.generateAndSaveKey(sessionId: sessionId)
        defer { EsperEphemeralKeyStore.destroyKey(sessionId: sessionId) }

        // Write valid encrypted stream (without a matching journal.esper so recoverSession throws)
        try EsperStorageManager.encryptAndAppendChunk(
            data: Data("FAKE_MP4".utf8),
            key: key,
            sessionId: sessionId,
            chunkIndex: 0,
            isFinal: true,
            to: paths.encryptedCaptureURL
        )

        XCTAssertThrowsError(try storage.finalizeSession(paths: paths))
        XCTAssertFalse(
            FileManager.default.fileExists(atPath: paths.captureURL.path),
            "Temporary decrypted capture.mp4 MUST be cleaned up on Profile 2 finalization error"
        )
    }

    func testPhotoRedactionVerifiesRedactedExactAndVideoRedactionPlaceholderFailsClosed() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()
        defer { try? FileManager.default.removeItem(at: paths.sessionDirectory) }

        let photoURL = paths.sessionDirectory.appendingPathComponent("capture.jpg")
        let redactedURL = paths.sessionDirectory.appendingPathComponent("redacted.jpg")

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)

        let engine = EsperCaptureEngine()
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)
        let leaf0 = EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: 1_000_000)
        _ = try engine.capturePhoto(
            signer: signer,
            tMin: tMin,
            outputURL: photoURL,
            leaf0Cbor: leaf0,
            rawJpegBytes: rawJpeg
        )

        let editing = EsperEditingManager()
        try editing.redactPhoto(sourceURL: photoURL, wipedTiles: [0, 1], outputURL: redactedURL)

        let report = await EsperCore.verify(
            at: redactedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )
        XCTAssertEqual(report.authenticityStatus, "VERIFIED_REDACTED_EXACT")
        XCTAssertTrue(report.isVerifiedRedactedExact)

        let placeholderOutURL = paths.sessionDirectory.appendingPathComponent("video_redacted.mp4")
        XCTAssertThrowsError(try editing.redactVideo(sourceURL: paths.finalizedURL, outputURL: placeholderOutURL)) { error in
            XCTAssertEqual(error as? EsperEditingError, .videoRedactionNotImplemented)
        }
    }

    func testEsperHardwareSignerDestroyWipesMldsa65AndFailsClosed() throws {
        let signer = EsperHardwareSigner(testMode: true, ephemeral: true)
        let message = Data("esper-zeroize-destroy-check".utf8)
        let pubkeys = signer.publicKeys()
        XCTAssertEqual(pubkeys.mldsa65?.count, 1952)

        let sig = try signer.signMldsa65(message: message)
        XCTAssertEqual(sig.count, 3309)

        try signer.destroy()

        do {
            _ = try signer.signMldsa65(message: message)
            XCTFail("signMldsa65 must throw KeyDestroyed after destroy()")
        } catch let error as SignerError {
            if case .KeyDestroyed = error {
                // Expected
            } else {
                XCTFail("Expected SignerError.KeyDestroyed, got \(error)")
            }
        }
    }

    func testAppAttestEnvelopeSelfVerificationAndPhotoRoundtrip() async throws {
        let signer = EsperHardwareSigner(testMode: true, ephemeral: true)
        let pubkeys = signer.publicKeys()
        let mldsa = try XCTUnwrap(pubkeys.mldsa65)
        XCTAssertEqual(pubkeys.p256Compressed.count, 33)
        XCTAssertEqual(mldsa.count, 1952)

        let appId = "TESTTEAM00.org.esper.app"
        let notBeforeMs: UInt64 = 1_700_000_000_000
        let notAfterMs: UInt64 = 1_700_259_200_000

        let prodEnvelope = try EsperCore.buildTestAppAttestEnvelope(
            dskP256Compressed: pubkeys.p256Compressed,
            dskMldsa65: mldsa,
            appId: appId,
            productionAaguid: true,
            notBeforeMs: notBeforeMs,
            notAfterMs: notAfterMs
        )
        let verified = try EsperCore.verifyAppAttestEnrollment(
            attestationCbor: prodEnvelope,
            dskP256Compressed: pubkeys.p256Compressed,
            dskMldsa65: mldsa,
            expectedAppId: appId,
            allowDevEnv: false,
            allowTestRoots: true
        )
        XCTAssertTrue(verified.isProductionEnv)
        XCTAssertTrue(verified.usedTestRoot)

        // Strict verification without test roots must reject test PKI root
        XCTAssertThrowsError(
            try EsperCore.verifyAppAttestEnrollment(
                attestationCbor: prodEnvelope,
                dskP256Compressed: pubkeys.p256Compressed,
                dskMldsa65: mldsa,
                expectedAppId: appId,
                allowDevEnv: false,
                allowTestRoots: false
            )
        )

        // Sandbox dev AAGUID must fail when allowDevEnv is false
        let devEnvelope = try EsperCore.buildTestAppAttestEnvelope(
            dskP256Compressed: pubkeys.p256Compressed,
            dskMldsa65: mldsa,
            appId: appId,
            productionAaguid: false,
            notBeforeMs: notBeforeMs,
            notAfterMs: notAfterMs
        )
        XCTAssertThrowsError(
            try EsperCore.verifyAppAttestEnrollment(
                attestationCbor: devEnvelope,
                dskP256Compressed: pubkeys.p256Compressed,
                dskMldsa65: mldsa,
                expectedAppId: appId,
                allowDevEnv: false,
                allowTestRoots: true
            )
        )

        // Swapped public key must fail nonce binding
        let otherSigner = EsperHardwareSigner(testMode: true, ephemeral: true)
        let otherMldsa = try XCTUnwrap(otherSigner.publicKeys().mldsa65)
        XCTAssertThrowsError(
            try EsperCore.verifyAppAttestEnrollment(
                attestationCbor: prodEnvelope,
                dskP256Compressed: otherSigner.publicKeys().p256Compressed,
                dskMldsa65: otherMldsa,
                expectedAppId: appId,
                allowDevEnv: true,
                allowTestRoots: true
            )
        )

        // Full photo capture + verify roundtrip with real X.509 App Attest test chain
        signer.setCertificate(SignerCertificate(certType: 0x01, bytes: prodEnvelope))
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)
        let tmpURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("EsperAppAttestPhoto-\(UUID().uuidString).jpg")
        defer { try? FileManager.default.removeItem(at: tmpURL) }
        let tMin = TimeToken(tokenType: 0x00, bytes: Data("ESPER-TEST-TSA-TOKEN".utf8))
        let engine = EsperCaptureEngine()
        _ = try engine.capturePhoto(
            signer: signer,
            tMin: tMin,
            outputURL: tmpURL,
            rawJpegBytes: rawJpeg,
            cryptoSuiteId: signer.cryptoSuiteId
        )

        let devReport = await EsperCore.verify(at: tmpURL, allowTestRoots: true, verifyRedacted: false)
        XCTAssertEqual(devReport.authenticityStatus, "VERIFIED_EXACT")
        XCTAssertEqual(devReport.hardwareTrustRoot, "SOFTWARE_MOCK_ROOT")

        let strictReport = await EsperCore.verify(at: tmpURL, allowTestRoots: false, verifyRedacted: false)
        XCTAssertEqual(strictReport.authenticityStatus, "TAMPERED_INVALID")
    }

    func testDeleteMasterRemovesIndexedFilesPendingTMaxAndProtectsExternalPaths() throws {
        let fm = FileManager.default
        let tempRoot = fm.temporaryDirectory.appendingPathComponent("EsperDeleteMasterTest-\(UUID().uuidString)", isDirectory: true)
        let sessionsBase = tempRoot.appendingPathComponent("Sessions", isDirectory: true)
        let externalFile = tempRoot.appendingPathComponent("external_keep.jpg")
        try fm.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempRoot) }

        let storage = EsperStorageManager(baseURL: sessionsBase)

        // 1. Photo master inside Sessions/Photos/
        let photoURL = try storage.storePhotoMaster(data: Data("photo-bytes".utf8), id: UUID())
        storage.registerMaster(masterURL: photoURL, sessionId: "photo-sess", assetLocalId: "asset-photo-1")
        storage.enqueuePendingTMax(assetLocalId: "asset-photo-1", masterURL: photoURL, manifestDigest: Data([0x01, 0x02]))

        // 2. Video master inside Sessions/<UUID>/finalized.mp4
        let videoPaths = try storage.createSessionPaths(sessionId: UUID(), isProfile2: false)
        try Data("video-bytes".utf8).write(to: videoPaths.finalizedURL)
        storage.registerMaster(masterURL: videoPaths.finalizedURL, sessionId: videoPaths.sessionId.uuidString, assetLocalId: "asset-video-1")
        storage.enqueuePendingTMax(assetLocalId: "asset-video-1", masterURL: videoPaths.finalizedURL, manifestDigest: Data([0x03, 0x04]))

        // 3. Unrelated asset that must remain untouched
        let keepPhotoURL = try storage.storePhotoMaster(data: Data("keep-bytes".utf8), id: UUID())
        storage.registerMaster(masterURL: keepPhotoURL, sessionId: "keep-sess", assetLocalId: "asset-keep-1")
        storage.enqueuePendingTMax(assetLocalId: "asset-keep-1", masterURL: keepPhotoURL, manifestDigest: Data([0x05, 0x06]))

        // 4. External file outside baseURL must NEVER be deleted
        try Data("external-bytes".utf8).write(to: externalFile)
        storage.registerMaster(masterURL: externalFile, sessionId: nil, assetLocalId: "asset-external-1")

        // Delete photo, video, and external index records
        storage.deleteMaster(forAssetLocalId: "asset-photo-1")
        storage.deleteMaster(forAssetLocalId: "asset-video-1")
        storage.deleteMaster(forAssetLocalId: "asset-external-1")

        XCTAssertFalse(fm.fileExists(atPath: photoURL.path), "Deleted photo master must be removed from disk")
        XCTAssertFalse(fm.fileExists(atPath: videoPaths.finalizedURL.path), "Deleted video master must be removed from disk")
        XCTAssertFalse(fm.fileExists(atPath: videoPaths.sessionDirectory.path), "Empty UUID session folder must be removed")
        XCTAssertTrue(fm.fileExists(atPath: keepPhotoURL.path), "Unrelated photo master must remain intact")
        XCTAssertTrue(fm.fileExists(atPath: externalFile.path), "External file outside baseURL must never be deleted")

        let remainingQueue = storage.pendingTMaxItems()
        XCTAssertEqual(remainingQueue.count, 1)
        XCTAssertEqual(remainingQueue.first?.assetLocalId, "asset-keep-1")

        XCTAssertNil(storage.resolveMasterURL(for: nil, assetLocalId: "asset-photo-1"))
        XCTAssertNil(storage.resolveMasterURL(for: nil, assetLocalId: "asset-video-1"))
        XCTAssertNil(storage.resolveMasterURL(for: nil, assetLocalId: "asset-external-1"))
        XCTAssertEqual(storage.resolveMasterURL(for: nil, assetLocalId: "asset-keep-1")?.path, keepPhotoURL.path)
    }

    func testDeviceModelMarketingNameMappingAndFallback() {
        XCTAssertEqual(EsperDeviceModel.marketingName(for: "iPhone15,4"), "iPhone 15")
        XCTAssertEqual(EsperDeviceModel.marketingName(for: "iPhone17,1"), "iPhone 16 Pro")
        XCTAssertEqual(EsperDeviceModel.marketingName(for: "arm64"), "iOS Simulator")
        XCTAssertEqual(EsperDeviceModel.marketingName(for: "x86_64"), "iOS Simulator")
        XCTAssertEqual(EsperDeviceModel.marketingName(for: "UnknownDevice"), "Unknown Device")
        XCTAssertEqual(EsperDeviceModel.marketingName(for: ""), "Unknown Device")
        XCTAssertEqual(EsperDeviceModel.marketingName(for: "iPhone99,9"), "iPhone99,9")
    }

    func testRedactionBrushStatePaintEraseUndoAndReset() {
        var brush = EsperRedactionBrushState()
        XCTAssertFalse(brush.canUndo)
        XCTAssertFalse(brush.canReset)

        // Out-of-bounds indices are ignored safely
        XCTAssertFalse(brush.beginStroke(at: -1))
        XCTAssertFalse(brush.beginStroke(at: 64))
        XCTAssertFalse(brush.canUndo)

        // Paint stroke across tiles 0, 1, 2 (duplicate tile returns false)
        XCTAssertTrue(brush.beginStroke(at: 0))
        XCTAssertFalse(brush.continueStroke(at: 0))
        XCTAssertTrue(brush.continueStroke(at: 1))
        XCTAssertTrue(brush.continueStroke(at: 2))
        XCTAssertFalse(brush.continueStroke(at: 64))
        brush.endStroke()
        XCTAssertEqual(brush.selectedTiles, Set([0, 1, 2]))
        XCTAssertTrue(brush.canUndo)
        XCTAssertTrue(brush.canReset)

        // Single undo reverts the entire paint stroke
        brush.undo()
        XCTAssertEqual(brush.selectedTiles, Set())
        XCTAssertFalse(brush.canUndo)

        // Paint tiles 5, 6, 7 then erase 6 and 7 while crossing unselected 8
        XCTAssertTrue(brush.beginStroke(at: 5))
        XCTAssertTrue(brush.continueStroke(at: 6))
        XCTAssertTrue(brush.continueStroke(at: 7))
        brush.endStroke()
        XCTAssertEqual(brush.selectedTiles, Set([5, 6, 7]))

        XCTAssertTrue(brush.beginStroke(at: 6))
        XCTAssertEqual(brush.activeStrokeMode, .erase)
        XCTAssertTrue(brush.continueStroke(at: 7))
        XCTAssertFalse(brush.continueStroke(at: 8))
        brush.endStroke()
        XCTAssertEqual(brush.selectedTiles, Set([5]))

        // Reset clears selection and is undoable
        brush.reset()
        XCTAssertTrue(brush.selectedTiles.isEmpty)
        XCTAssertTrue(brush.canUndo)
        brush.undo()
        XCTAssertEqual(brush.selectedTiles, Set([5]))
    }

    func testRedactionRegionGeometryShapesAndBadgeAnchors() {
        // Empty & out-of-range tiles
        XCTAssertTrue(EsperRedactionRegionGeometry.regions(for: []).isEmpty)
        XCTAssertTrue(EsperRedactionRegionGeometry.regions(for: [-1, 64, 100]).isEmpty)

        // Single tile [9] -> (row 1, col 1)
        let single = EsperRedactionRegionGeometry.regions(for: [9])
        XCTAssertEqual(single.count, 1)
        XCTAssertEqual(single[0].outerEdges.count, 4)
        XCTAssertEqual(single[0].badgeCenterNormalized.x, 1.5 / 8.0, accuracy: 0.0001)
        XCTAssertEqual(single[0].badgeCenterNormalized.y, 1.5 / 8.0, accuracy: 0.0001)
        XCTAssertEqual(single[0].badgeSpanCols, 1)

        // 2x2 rectangle [9, 10, 17, 18] -> zero internal seams (8 outer edges)
        let rect2x2 = EsperRedactionRegionGeometry.regions(for: [9, 10, 17, 18])
        XCTAssertEqual(rect2x2.count, 1)
        XCTAssertEqual(rect2x2[0].outerEdges.count, 8)
        XCTAssertEqual(rect2x2[0].badgeCenterNormalized.x, 2.0 / 8.0, accuracy: 0.0001)
        XCTAssertEqual(rect2x2[0].badgeCenterNormalized.y, 2.0 / 8.0, accuracy: 0.0001)
        XCTAssertEqual(rect2x2[0].badgeSpanCols, 2)

        // L-shape [45, 46, 54] -> (5,5), (5,6), (6,6)
        let lShape = EsperRedactionRegionGeometry.regions(for: [45, 46, 54])
        XCTAssertEqual(lShape.count, 1)
        XCTAssertEqual(lShape[0].outerEdges.count, 8)
        XCTAssertEqual(lShape[0].badgeCenterNormalized.x, 6.0 / 8.0, accuracy: 0.0001)
        XCTAssertEqual(lShape[0].badgeCenterNormalized.y, 5.5 / 8.0, accuracy: 0.0001)
        XCTAssertEqual(lShape[0].badgeSpanCols, 2)

        // U-shape [0, 2, 8, 9, 10] -> badge lands inside row 1 contiguous run, not the gap at (0, 1)
        let uShape = EsperRedactionRegionGeometry.regions(for: [0, 2, 8, 9, 10])
        XCTAssertEqual(uShape.count, 1)
        XCTAssertEqual(uShape[0].badgeCenterNormalized.x, 1.5 / 8.0, accuracy: 0.0001)
        XCTAssertEqual(uShape[0].badgeCenterNormalized.y, 1.5 / 8.0, accuracy: 0.0001)
        XCTAssertEqual(uShape[0].badgeSpanCols, 3)

        // Disjoint components ordered by smallest tile index
        let disjoint = EsperRedactionRegionGeometry.regions(for: [54, 9, 10, 17, 18])
        XCTAssertEqual(disjoint.count, 2)
        XCTAssertEqual(disjoint[0].tiles, Set([9, 10, 17, 18]))
        XCTAssertEqual(disjoint[1].tiles, Set([54]))
    }

    func testRedactionTileGridExactMcuBreaksAndExifOrientations() {
        // 1080x1440 4:2:0 (68x90 MCUs, neither divisible by 8), EXIF 1
        let portrait = EsperRedactionTileGrid.fromRawJpegHeader(
            width: 1080,
            height: 1440,
            maxHSamp: 2,
            maxVSamp: 2,
            exifOrientation: 1
        )
        XCTAssertEqual(portrait.colBreaks[1], 128.0 / 1080.0, accuracy: 0.0001)
        XCTAssertEqual(portrait.colBreaks[6], 816.0 / 1080.0, accuracy: 0.0001)
        XCTAssertEqual(portrait.rowBreaks[1], 176.0 / 1440.0, accuracy: 0.0001)
        XCTAssertEqual(portrait.rowBreaks[2], 352.0 / 1440.0, accuracy: 0.0001)
        XCTAssertEqual(portrait.rowBreaks[4], 720.0 / 1440.0, accuracy: 0.0001)

        // 1920x1080 4:2:0 (120x68 MCUs), EXIF 6 (90° CW -> rawRows reversed into UI cols, rawCols into UI rows)
        let rotated = EsperRedactionTileGrid.fromRawJpegHeader(
            width: 1920,
            height: 1080,
            maxHSamp: 2,
            maxVSamp: 2,
            exifOrientation: 6
        )
        XCTAssertEqual(rotated.colBreaks[1], 136.0 / 1080.0, accuracy: 0.0001)
        XCTAssertEqual(rotated.colBreaks[7], 1.0 - 128.0 / 1080.0, accuracy: 0.0001)
        XCTAssertEqual(rotated.rowBreaks[1], 240.0 / 1920.0, accuracy: 0.0001)

        // Hit-testing strictly inside non-uniform MCU tiles
        XCTAssertEqual(portrait.tileIndex(atNormalizedX: 120.0 / 1080.0, y: 170.0 / 1440.0), 0)
        XCTAssertEqual(portrait.tileIndex(atNormalizedX: 132.0 / 1080.0, y: 180.0 / 1440.0), 9)

        // Minimal synthetic SOF0 JPEG header (1080x1440, 3 components 4:2:0)
        let syntheticJpeg = Data([
            0xFF, 0xD8,
            0xFF, 0xC0, 0x00, 0x11, 0x08,
            0x05, 0xA0, // height = 1440
            0x04, 0x38, // width = 1080
            0x03,       // 3 components
            0x01, 0x22, 0x00, // Y 2x2
            0x02, 0x11, 0x01, // Cb 1x1
            0x03, 0x11, 0x01, // Cr 1x1
            0xFF, 0xDA, 0x00, 0x02
        ])
        XCTAssertEqual(EsperRedactionTileGrid.fromJpeg(data: syntheticJpeg, exifOrientation: 1), portrait)

        // Malformed / non-JPEG bytes fall back safely to uniform
        XCTAssertEqual(EsperRedactionTileGrid.fromJpeg(data: Data([0x00, 0x01, 0x02])), .uniform)
        XCTAssertEqual(EsperRedactionTileGrid.fromJpeg(data: Data([0xFF, 0xD8, 0xFF, 0xC0, 0x00])), .uniform)

        // Verify exact bijective EXIF orientation symmetry for all 8 orientations (1...8)
        for exif in UInt32(1)...UInt32(8) {
            let uiGrid = EsperRedactionTileGrid.fromRawJpegHeader(
                width: 1080, height: 1440, maxHSamp: 2, maxVSamp: 2, exifOrientation: exif
            )
            XCTAssertEqual(uiGrid.colBreaks.first, 0.0)
            XCTAssertEqual(uiGrid.colBreaks.last, 1.0)
            XCTAssertEqual(uiGrid.rowBreaks.first, 0.0)
            XCTAssertEqual(uiGrid.rowBreaks.last, 1.0)
            for i in 0..<8 {
                XCTAssertLessThan(uiGrid.colBreaks[i], uiGrid.colBreaks[i + 1])
                XCTAssertLessThan(uiGrid.rowBreaks[i], uiGrid.rowBreaks[i + 1])
            }
            // Verify raw tile 0 (row 0, col 0) maps to a UI tile with the exact matching MCU dimensions
            let uiIdx = EsperTileOrientationMapper.bufferToUiIndex(bufIndex: 0, exifOrientation: exif)
            let uiRect = uiGrid.tileRect(for: uiIdx, in: CGSize(width: 1, height: 1))
            let rawRect = portrait.tileRect(for: 0, in: CGSize(width: 1, height: 1))
            if exif >= 5 {
                XCTAssertEqual(uiRect.width, rawRect.height, accuracy: 0.0001, "EXIF \(exif)")
                XCTAssertEqual(uiRect.height, rawRect.width, accuracy: 0.0001, "EXIF \(exif)")
            } else {
                XCTAssertEqual(uiRect.width, rawRect.width, accuracy: 0.0001, "EXIF \(exif)")
                XCTAssertEqual(uiRect.height, rawRect.height, accuracy: 0.0001, "EXIF \(exif)")
            }
        }
    }
}
