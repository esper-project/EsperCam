import XCTest
import CryptoKit
@testable import EsperCore
@testable import EsperCapture
@testable import EsperSecurity
@testable import EsperStorage

final class SessionLifecycleStressTests: XCTestCase {

    /// Tests zero-duration / minimal recording session lifecycle and in-app verification.
    func testZeroDurationRecordingSession() async throws {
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

        // Handle immediate stop edge case (same logic as CaptureViewModel)
        let fileHandle = try FileHandle(forWritingTo: paths.captureURL)
        fileHandle.seekToEndOfFile()

        let frame = SyntheticCaptureDriver.makePlanarFrame(width: 64, height: 64, frameIndex: 1, fps: 30)
        session.pushVideoFrame(frame: frame)
        let mediaSegment = SyntheticCaptureDriver.makeMediaSegment(index: 1)
        fileHandle.write(mediaSegment)
        let report = SegmentReport(segmentIndex: 1, durationMs: 1000, isIdr: true)
        _ = try session.onMediaSegment(bytes: mediaSegment, report: report)

        try fileHandle.close()

        let summary = try session.stop()
        XCTAssertTrue(summary.complete)
        XCTAssertEqual(summary.totalSegments, 1)

        let recovery = try storage.finalizeSession(paths: paths)
        XCTAssertTrue(recovery.isComplete)
        XCTAssertEqual(recovery.recoveredSegments, 1)

        let verifyReport = await EsperCore.verify(at: paths.finalizedURL, allowTestRoots: true, verifyRedacted: true)
        XCTAssertTrue(verifyReport.isVerifiedExact)
        XCTAssertEqual(verifyReport.authenticityStatus, "VERIFIED_EXACT")
        XCTAssertEqual(verifyReport.hardwareTrustRoot, "SOFTWARE_MOCK_ROOT")
    }

    /// Tests sequential rapid creation, sealing, and verification across 10 consecutive sessions.
    func testRapidSuccessiveSessions() async throws {
        let storage = EsperStorageManager()
        let security = EsperSecurityManager()

        for i in 1...10 {
            let paths = try storage.createSessionPaths()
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
                segmentCount: 1,
                mediaOutputURL: paths.captureURL,
                width: config.frameWidth,
                height: config.frameHeight,
                fps: config.fps
            )

            let summary = try session.stop()
            XCTAssertTrue(summary.complete, "Session #\(i) summary complete")
            XCTAssertEqual(summary.totalSegments, 1)

            let recovery = try storage.finalizeSession(paths: paths)
            XCTAssertTrue(recovery.isComplete, "Session #\(i) finalize complete")

            let verifyReport = await EsperCore.verify(at: paths.finalizedURL, allowTestRoots: true, verifyRedacted: true)
            XCTAssertTrue(verifyReport.isVerifiedExact, "Session #\(i) verified as VERIFIED_EXACT")
        }
    }

    /// Tests high concurrency frame and audio block delivery into an active capture session.
    func testConcurrentFrameAndPcmIngestionStress() async throws {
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

        let initSegment = SyntheticCaptureDriver.makeInitSegment()
        try initSegment.write(to: paths.captureURL)
        try session.onInitSegment(bytes: initSegment)

        let fileHandle = try FileHandle(forWritingTo: paths.captureURL)
        fileHandle.seekToEndOfFile()

        // Concurrent feeding of 100 frames and 100 PCM blocks across 10 parallel tasks
        await withTaskGroup(of: Void.self) { group in
            for t in 0..<10 {
                group.addTask {
                    for f in 0..<10 {
                        let frameIdx = UInt32(t * 10 + f)
                        let frame = SyntheticCaptureDriver.makePlanarFrame(
                            width: config.frameWidth,
                            height: config.frameHeight,
                            frameIndex: frameIdx,
                            fps: config.fps
                        )
                        session.pushVideoFrame(frame: frame)

                        let pcm = PcmBlock(
                            timestampNs: UInt64(frameIdx) * 33_333_333,
                            sampleRate: 44100,
                            channels: 2,
                            samples: Array(repeating: 0.0, count: 512)
                        )
                        session.pushAudioPcm(block: pcm)
                    }
                }
            }
        }

        // Commit 2 media segments
        for seg in 1...2 {
            let segData = SyntheticCaptureDriver.makeMediaSegment(index: UInt32(seg))
            fileHandle.write(segData)
            let report = SegmentReport(segmentIndex: UInt32(seg), durationMs: 1000, isIdr: true)
            _ = try session.onMediaSegment(bytes: segData, report: report)
        }

        try fileHandle.close()

        let summary = try session.stop()
        XCTAssertTrue(summary.complete)
        XCTAssertEqual(summary.totalSegments, 2)

        let recovery = try storage.finalizeSession(paths: paths)
        XCTAssertTrue(recovery.isComplete)
        XCTAssertEqual(recovery.recoveredSegments, 2)

        let verifyReport = await EsperCore.verify(at: paths.finalizedURL, allowTestRoots: true, verifyRedacted: true)
        XCTAssertTrue(verifyReport.isVerifiedExact)
        XCTAssertEqual(verifyReport.authenticityStatus, "VERIFIED_EXACT")
    }

    /// Tests concurrent hardware signer invocation and signature validity.
    func testHardwareSignerConcurrencyAndKeyIntegrity() async throws {
        let signer = EsperHardwareSigner(testMode: true)
        let pubKeys = signer.publicKeys()
        let pubKey = try P256.Signing.PublicKey(compressedRepresentation: pubKeys.p256Compressed)

        await withTaskGroup(of: Void.self) { group in
            for i in 0..<50 {
                group.addTask {
                    let message = Data("Stress message \(i)".utf8)
                    guard let sigBytes = try? signer.signP256(message: message),
                          let ecdsaSig = try? P256.Signing.ECDSASignature(rawRepresentation: sigBytes) else {
                        XCTFail("Failed to sign or decode signature for task \(i)")
                        return
                    }
                    XCTAssertTrue(pubKey.isValidSignature(ecdsaSig, for: message))
                }
            }
        }
    }

    /// Tests tamper detection when a segment's media payload is altered.
    func testCorruptedMediaSegmentFailsVerification() async throws {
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

        let initSegment = SyntheticCaptureDriver.makeInitSegment()
        try initSegment.write(to: paths.captureURL)
        try session.onInitSegment(bytes: initSegment)

        let fileHandle = try FileHandle(forWritingTo: paths.captureURL)
        fileHandle.seekToEndOfFile()

        // Write segment 1 (authentic)
        let seg1 = SyntheticCaptureDriver.makeMediaSegment(index: 1)
        fileHandle.write(seg1)
        let rep1 = SegmentReport(segmentIndex: 1, durationMs: 1000, isIdr: true)
        _ = try session.onMediaSegment(bytes: seg1, report: rep1)

        // Write segment 2 (corrupted on disk)
        var seg2 = SyntheticCaptureDriver.makeMediaSegment(index: 2)
        let rep2 = SegmentReport(segmentIndex: 2, durationMs: 1000, isIdr: true)
        _ = try session.onMediaSegment(bytes: seg2, report: rep2)
        // Corrupt the mdat payload on disk
        if seg2.count > 40 {
            seg2[35] ^= 0xff
            seg2[36] ^= 0xff
        }
        fileHandle.write(seg2)

        try fileHandle.close()

        let summary = try session.stop()
        XCTAssertTrue(summary.complete)

        // Finalize
        _ = try storage.finalizeSession(paths: paths)

        // Verify: must NOT be VERIFIED_EXACT
        let verifyReport = await EsperCore.verify(at: paths.finalizedURL, allowTestRoots: true, verifyRedacted: true)
        XCTAssertFalse(verifyReport.isVerifiedExact, "Corrupted segment must not verify exact")
    }
}
