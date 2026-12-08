import XCTest
#if canImport(AVFoundation) && canImport(CoreImage)
import AVFoundation
@testable import EsperCore
@testable import EsperCapture
@testable import EsperSecurity
@testable import EsperStorage
@testable import EsperEditing

final class VideoRedactionEndToEndTests: XCTestCase {
    private func recordSyntheticDualTrackVideo() async throws -> (storage: EsperStorageManager, paths: SessionPaths) {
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
        XCTAssertNil(writer.captureError, "Segment writer must finish with nil captureError")
        XCTAssertGreaterThanOrEqual(totalSegments, 2)
        XCTAssertGreaterThanOrEqual(sealedSegments, 2)

        let summary = try session.stop()
        XCTAssertTrue(summary.complete)

        let recoveryRes = try storage.finalizeSession(paths: paths)
        XCTAssertTrue(recoveryRes.isComplete)

        let asset = AVURLAsset(url: paths.finalizedURL)
        let videoTracks = try await asset.loadTracks(withMediaType: .video)
        let audioTracks = try await asset.loadTracks(withMediaType: .audio)
        XCTAssertFalse(videoTracks.isEmpty, "Synthetic recording must include a video track")
        XCTAssertFalse(audioTracks.isEmpty, "Synthetic recording must include an AAC audio track")

        let report = await EsperCore.verify(
            at: paths.finalizedURL,
            allowTestRoots: true,
            verifyRedacted: true
        )
        XCTAssertTrue(report.isVerifiedExact, "Initial recording must verify VERIFIED_EXACT, got \(report.authenticityStatus)")
        return (storage, paths)
    }

    func testVideoTileBlurAndEraseAudioMuteAndBeepVerifyRedactedExact() async throws {
        let (storage, paths) = try await recordSyntheticDualTrackVideo()
        defer { try? FileManager.default.removeItem(at: paths.sessionDirectory) }

        let editing = EsperEditingManager()
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("EsperVideoRedactE2E-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // 1. Tile Blur on segment 1 (exercises EsperVideoSegmentReencoder video-only HLS + Rust audio splice)
        let blurURL = tempDir.appendingPathComponent("blur.mp4")
        try editing.redactVideoSegments(
            sourceURL: paths.finalizedURL,
            segments: [
                VideoSegmentRedactionSpec(
                    segmentIndex: 1,
                    tiles: [TileId(row: 1, col: 2), TileId(row: 2, col: 2)],
                    audioActions: []
                )
            ],
            style: .blur,
            outputURL: blurURL
        )

        let blurAsset = AVURLAsset(url: blurURL)
        let blurPlayable = try await blurAsset.load(.isPlayable)
        let blurAudioTracks = try await blurAsset.loadTracks(withMediaType: .audio)
        XCTAssertTrue(blurPlayable, "Tile-blurred video must be playable")
        XCTAssertFalse(blurAudioTracks.isEmpty, "Tile-blurred video must preserve AAC audio track")

        let blurReport = await EsperCore.verify(
            at: blurURL,
            allowTestRoots: true,
            verifyRedacted: true,
            decoder: EsperVideoFrameDecoder()
        )
        XCTAssertEqual(
            blurReport.authenticityStatus,
            "VERIFIED_REDACTED_EXACT",
            "Tile-blurred video must verify VERIFIED_REDACTED_EXACT, report=\(blurReport.reportJson)"
        )
        XCTAssertTrue(blurReport.isVerifiedRedactedExact)

        // 2. Audio-Only Mute & Beep across segment 1 & segment 2
        let audioOnlyURL = tempDir.appendingPathComponent("audio_only.mp4")
        try editing.redactVideoSegments(
            sourceURL: paths.finalizedURL,
            segments: [
                VideoSegmentRedactionSpec(
                    segmentIndex: 1,
                    tiles: [],
                    audioActions: [
                        AudioRedactionSlice(sliceIndex: 0, action: .mute),
                        AudioRedactionSlice(sliceIndex: 1, action: .mute),
                        AudioRedactionSlice(sliceIndex: 4, action: .beep),
                    ]
                ),
                VideoSegmentRedactionSpec(
                    segmentIndex: 2,
                    tiles: [],
                    audioActions: [
                        AudioRedactionSlice(sliceIndex: 2, action: .beep),
                        AudioRedactionSlice(sliceIndex: 3, action: .mute),
                    ]
                ),
            ],
            style: .blur,
            outputURL: audioOnlyURL
        )

        let audioOnlyReport = await EsperCore.verify(
            at: audioOnlyURL,
            allowTestRoots: true,
            verifyRedacted: true,
            decoder: EsperVideoFrameDecoder()
        )
        XCTAssertEqual(
            audioOnlyReport.authenticityStatus,
            "VERIFIED_REDACTED_EXACT",
            "Audio Mute/Beep video must verify VERIFIED_REDACTED_EXACT, report=\(audioOnlyReport.reportJson)"
        )
        XCTAssertTrue(audioOnlyReport.isVerifiedRedactedExact)

        // 3. Combined Tile Erase + Audio Mute + Audio Beep
        let combinedURL = tempDir.appendingPathComponent("erase_and_audio.mp4")
        try editing.redactVideoSegments(
            sourceURL: paths.finalizedURL,
            segments: [
                VideoSegmentRedactionSpec(
                    segmentIndex: 1,
                    tiles: [TileId(row: 0, col: 0)],
                    audioActions: [
                        AudioRedactionSlice(sliceIndex: 0, action: .mute),
                        AudioRedactionSlice(sliceIndex: 5, action: .beep),
                    ]
                ),
                VideoSegmentRedactionSpec(
                    segmentIndex: 2,
                    tiles: [TileId(row: 3, col: 4)],
                    audioActions: [
                        AudioRedactionSlice(sliceIndex: 1, action: .beep),
                    ]
                ),
            ],
            style: .erase,
            outputURL: combinedURL
        )

        let combinedAsset = AVURLAsset(url: combinedURL)
        let combinedPlayable = try await combinedAsset.load(.isPlayable)
        XCTAssertTrue(combinedPlayable, "Combined tile-erased + audio-redacted video must be playable")

        let combinedReport = await EsperCore.verify(
            at: combinedURL,
            allowTestRoots: true,
            verifyRedacted: true,
            decoder: EsperVideoFrameDecoder()
        )
        XCTAssertEqual(
            combinedReport.authenticityStatus,
            "VERIFIED_REDACTED_EXACT",
            "Combined Tile Erase + Audio Mute + Audio Beep must verify VERIFIED_REDACTED_EXACT, report=\(combinedReport.reportJson)"
        )
        XCTAssertTrue(combinedReport.isVerifiedRedactedExact)
        _ = storage
    }

    func testStandardAnalysisConfigAndAsyncRedactionVerifyRedactedExact() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()
        defer { try? FileManager.default.removeItem(at: paths.sessionDirectory) }

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)

        let config = SessionConfig.standardAnalysis(fps: 30, analysisWidth: 64, analysisHeight: 64)
        let session = try CaptureSession.create(
            config: config,
            signer: signer,
            tMin: tMin,
            journalURL: paths.journalURL
        )

        let writer = EsperFmp4SegmentWriter(
            captureURL: paths.captureURL,
            session: session,
            analysisWidth: 64,
            analysisHeight: 64,
            fps: 30
        )
        writer.startSyntheticFeed(width: 640, height: 360)
        let reachedDuration = await writer.waitForAppendedVideoDuration(seconds: 2.3, timeout: 90)
        XCTAssertTrue(reachedDuration, "Synthetic feed must append >= 2.3 s of video (got \(writer.appendedVideoDurationSeconds) s)")

        let totalSegments = await writer.finish()
        XCTAssertNil(writer.captureError, "Segment writer must complete without captureError")
        XCTAssertGreaterThanOrEqual(totalSegments, 2)

        let summary = try session.stop()
        XCTAssertTrue(summary.complete)
        let recovery = try storage.finalizeSession(paths: paths)
        XCTAssertTrue(recovery.isComplete)

        let geom = await EsperTileOrientationMapper.loadVideoTrackGeometry(at: paths.finalizedURL)
        XCTAssertGreaterThan(geom.naturalSize.width, 0)
        XCTAssertGreaterThan(geom.naturalSize.height, 0)

        // Verify portrait rotation tile mapping bijection on all 64 tiles
        let portraitTransform = CGAffineTransform(rotationAngle: .pi / 2)
        let landscapeBufferSize = CGSize(width: 1920, height: 1080)
        for uiIdx in 0..<64 {
            let bufTile = EsperTileOrientationMapper.uiToBufferTile(
                uiIndex: uiIdx,
                transform: portraitTransform,
                bufferSize: landscapeBufferSize
            )
            let roundTrip = EsperTileOrientationMapper.bufferToUiIndex(
                bufIndex: Int(bufTile.row) * 8 + Int(bufTile.col),
                transform: portraitTransform,
                bufferSize: landscapeBufferSize
            )
            XCTAssertEqual(roundTrip, uiIdx, "Portrait tile mapping must be bijective for UI index \(uiIdx)")
        }

        let editing = EsperEditingManager()
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("EsperAsyncRedactE2E-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // Exercise async non-blocking tile blur + audio beep path matching MediaEditorView.applyAndSave
        let outURL = tempDir.appendingPathComponent("async_redacted.mp4")
        try await editing.redactVideoSegmentsAsync(
            sourceURL: paths.finalizedURL,
            segments: [
                VideoSegmentRedactionSpec(
                    segmentIndex: 1,
                    tiles: [TileId(row: 2, col: 3)],
                    audioActions: [AudioRedactionSlice(sliceIndex: 0, action: .beep)]
                ),
            ],
            style: .blur,
            outputURL: outURL
        )

        let report = await EsperCore.verify(
            at: outURL,
            allowTestRoots: true,
            verifyRedacted: true,
            decoder: EsperVideoFrameDecoder()
        )
        XCTAssertEqual(
            report.authenticityStatus,
            "VERIFIED_REDACTED_EXACT",
            "Async tile+audio redaction on standardAnalysis capture must verify VERIFIED_REDACTED_EXACT, report=\(report.reportJson)"
        )
    }
}
#endif
