import XCTest
import Compression
import CoreVideo
import CoreMedia
import CryptoKit
#if canImport(simd)
import simd
#endif
#if canImport(CoreImage)
import CoreImage
#endif
#if canImport(ImageIO)
import ImageIO
#endif
@testable import EsperCore
@testable import EsperCapture
@testable import EsperSensors
@testable import EsperSecurity
@testable import EsperStorage
@testable import EsperEditing

final class CaptureAndTelemetryTests: XCTestCase {

    // MARK: - RearTelemetryScheduler (ADR-012)

    func testRearSchedulerLensPairSelectionAndZoomD10() {
        let uwPair = RearTelemetryScheduler.selectLensPair(
            zoomFactor: 0.5,
            hasUltraWide: true,
            hasWide: true,
            hasTelephoto: true
        )
        XCTAssertEqual(uwPair?.pairId, .uwW)
        XCTAssertEqual(uwPair?.primary, .ultraWide)
        XCTAssertEqual(uwPair?.shadow, .wide)

        let widePair = RearTelemetryScheduler.selectLensPair(
            zoomFactor: 1.0,
            hasUltraWide: true,
            hasWide: true,
            hasTelephoto: true
        )
        XCTAssertEqual(widePair?.pairId, .wUw)
        XCTAssertEqual(widePair?.primary, .wide)
        XCTAssertEqual(widePair?.shadow, .ultraWide)

        let crop2xPair = RearTelemetryScheduler.selectLensPair(
            zoomFactor: 2.0,
            hasUltraWide: true,
            hasWide: true,
            hasTelephoto: true
        )
        XCTAssertEqual(crop2xPair?.pairId, .wUw)

        let telePair = RearTelemetryScheduler.selectLensPair(
            zoomFactor: 3.0,
            hasUltraWide: true,
            hasWide: true,
            hasTelephoto: true
        )
        XCTAssertEqual(telePair?.pairId, .teleW)
        XCTAssertEqual(telePair?.primary, .telephoto)
        XCTAssertEqual(telePair?.shadow, .wide)

        let singleLens = RearTelemetryScheduler.selectLensPair(
            zoomFactor: 1.0,
            hasUltraWide: false,
            hasWide: true,
            hasTelephoto: false
        )
        XCTAssertNil(singleLens, "Single-lens devices must report unavailable hardware pair")

        XCTAssertEqual(RearTelemetryScheduler.zoomD10(for: 0.5), 5)
        XCTAssertEqual(RearTelemetryScheduler.zoomD10(for: 1.0), 10)
        XCTAssertEqual(RearTelemetryScheduler.zoomD10(for: 2.0), 20)
    }

    func testRearSchedulerPhasesBurstGateAndThermalPolicy() {
        XCTAssertEqual(RearTelemetryScheduler.phase(elapsedMs: 0), .autoExposureWarmup)
        XCTAssertEqual(RearTelemetryScheduler.phase(elapsedMs: 249), .autoExposureWarmup)
        XCTAssertEqual(RearTelemetryScheduler.phase(elapsedMs: 250), .syncedPairCapture)
        XCTAssertEqual(RearTelemetryScheduler.phase(elapsedMs: 580), .syncedPairCapture)
        XCTAssertEqual(RearTelemetryScheduler.phase(elapsedMs: 959), .syncedPairCapture)
        XCTAssertEqual(RearTelemetryScheduler.phase(elapsedMs: 960), .windowFinalize)

        XCTAssertFalse(RearThermalPolicy.from(thermalState: .nominal).isPaused)
        XCTAssertFalse(RearThermalPolicy.from(thermalState: .fair).isPaused)
        XCTAssertFalse(RearThermalPolicy.from(thermalState: .serious).isPaused)
        XCTAssertTrue(RearThermalPolicy.from(thermalState: .critical).isPaused)

        let scheduler = RearTelemetryScheduler()
        scheduler.resetWindow(startUs: 1_000_000, thermalState: .nominal)
        let sWarmup = scheduler.step(hostUs: 1_200_000, thermalState: .nominal)
        XCTAssertEqual(sWarmup.phase, .autoExposureWarmup)
        XCTAssertEqual(sWarmup.action, .none)

        let sPair = scheduler.step(hostUs: 1_255_000, thermalState: .nominal)
        XCTAssertEqual(sPair.phase, .syncedPairCapture)
        XCTAssertEqual(sPair.action, .captureSyncedPair)

        let sMid = scheduler.step(hostUs: 1_590_000, thermalState: .nominal)
        XCTAssertEqual(sMid.phase, .syncedPairCapture)
        XCTAssertEqual(sMid.action, .none)

        let sEnd = scheduler.step(hostUs: 1_965_000, thermalState: .nominal)
        XCTAssertEqual(sEnd.phase, .windowFinalize)
        XCTAssertEqual(sEnd.action, .finalizeWindow(droppedThermal: false))
    }

    #if canImport(simd)
    func testEsperL1ExtrinsicsDecodesColumnMajorMatrix4x3AndConvertsMmToMeters() throws {
        // Apple AVCaptureDevice.extrinsicMatrix(from:to:) is column-major matrix_float4x3 with mm translation.
        var m = matrix_float4x3()
        m.columns.0 = SIMD3<Float>(0, -1, 0)
        m.columns.1 = SIMD3<Float>(1, 0, 0)
        m.columns.2 = SIMD3<Float>(0, 0, 1)
        m.columns.3 = SIMD3<Float>(15.0, -4.0, 2.5) // millimeters
        let data = withUnsafeBytes(of: &m) { Data($0) }

        let ext = try XCTUnwrap(EsperL1Extrinsics(extrinsicData: data))
        XCTAssertEqual(ext.rRowMajor, [0, 1, 0, -1, 0, 0, 0, 0, 1])
        XCTAssertEqual(ext.tMeters[0], 0.015, accuracy: 1e-6)
        XCTAssertEqual(ext.tMeters[1], -0.004, accuracy: 1e-6)
        XCTAssertEqual(ext.tMeters[2], 0.0025, accuracy: 1e-6)
    }
    #endif

    // MARK: - 100 Hz IMU Window Metrics & Pre-Sign Aspect Crop

    func testImuWindowStatsComputesRotRateAndExcessSkew() {
        let baseUs: UInt64 = 10_000_000
        let samples = [
            GyroSample(timestampNs: baseUs * 1_000, x: 0.3, y: 0.4, z: 0.0), // mag = 0.5 rad/s = 500,000 urad/s
            GyroSample(timestampNs: (baseUs + 10_000) * 1_000, x: 0.3, y: 0.4, z: 0.0),
            GyroSample(timestampNs: (baseUs + 35_000) * 1_000, x: 0.3, y: 0.4, z: 0.0), // +25,000 us gap -> 15,000 excess
        ]
        let stats = EsperSensorManager.computeWindowStats(
            samples: samples,
            hardwareAvailable: true,
            startUs: baseUs,
            endUs: baseUs + 40_000
        )
        XCTAssertTrue(stats.hardwareAvailable)
        XCTAssertTrue(stats.samplesPresent)
        XCTAssertEqual(stats.sampleCount, 3)
        XCTAssertEqual(stats.meanRotUrps, 500_000)
        XCTAssertEqual(stats.maxExcessSkewUs, 15_000)
    }

    func testPhotoCaptureWithAspectCropReturnsSignedJpegBytes() async throws {
        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)
        let engine = EsperCaptureEngine()

        let flatHalf: [UInt16] = Array(repeating: Float16(0.60).bitPattern, count: 64 * 48)
        let leaf0 = try XCTUnwrap(
            EsperL1Bridge.processFrontPhoto(
                captureUs: 1_000_000,
                trueDepthAvailable: true,
                trueDepthSupportedMode: true,
                trueDepthDropped: false,
                imuMetrics: EsperImuWindowMetrics(
                    hardwareAvailable: true,
                    samplesPresent: true,
                    sampleCount: 100,
                    meanRotUrps: 20_000,
                    maxExcessSkewUs: 0
                ),
                tdIsFiltered: false,
                tdAccuracyAbs: true,
                tdQualityHigh: true,
                depthSkewUs: 100,
                depthF16: flatHalf,
                depthWidth: 64,
                depthHeight: 48,
                depthStrideElems: 64,
                kDepth: EsperL1Intrinsics(fx: 60, fy: 60, cx: 32, cy: 24)
            )
        )
        engine.activeCameraPosition = .front
        engine.pushFinalizedLeaf0(leaf0, hostEndUs: 2_000_000)

        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)
        let signedBytes = try engine.capturePhoto(
            signer: signer,
            tMin: tMin,
            rawJpegBytes: rawJpeg,
            aspectRatio: .oneOne
        )

        XCTAssertGreaterThan(signedBytes.count, rawJpeg.count)
        XCTAssertEqual(signedBytes.prefix(2), Data([0xFF, 0xD8]))

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("test_photo_\(UUID().uuidString).jpg")
        defer { try? FileManager.default.removeItem(at: tempURL) }
        try signedBytes.write(to: tempURL)

        let report = await EsperCore.verify(at: tempURL, allowTestRoots: true)
        XCTAssertTrue(report.isVerifiedExact, "Expected VERIFIED_EXACT, got \(report.authenticityStatus)")
        XCTAssertEqual(report.overallVerdict, "PLANAR_CONSISTENT")
    }

    // MARK: - T_min Pre-Fetch Cache & T_max Timeout

    func testTMinPrefetchUsesCachedTokenBeforeNetwork() async {
        let security = EsperSecurityManager()
        security.clearCachedTMinToken()
        XCTAssertNil(security.cachedTMinToken())

        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let seeded = try! EsperCore.buildTestTsaToken(
            digest: Data(repeating: 0xaa, count: 32),
            genTimeUnixMs: nowMs
        )
        security.cacheTMinToken(seeded, genTimeUnixMs: nowMs)

        let cached = security.cachedTMinToken()
        XCTAssertEqual(cached?.tokenType, 0x01)
        XCTAssertEqual(cached?.bytes, seeded)

        let prefetched = await security.prefetchTMinIfNeeded(
            tsaURL: URL(string: "http://127.0.0.1:1")!,
            timeout: 0.2
        )
        XCTAssertEqual(prefetched?.tokenType, 0x01)
        XCTAssertEqual(prefetched?.bytes, seeded)

        security.clearCachedTMinToken()
        XCTAssertNil(security.cachedTMinToken())
    }

    func testFetchTMaxReceiptReturnsNilWhenOfflineOrTimedOut() async {
        let security = EsperSecurityManager()
        let digest = Data(repeating: 0x42, count: 32)
        let receipt = await security.fetchTMaxReceipt(
            forDigest: digest,
            tsaURL: URL(string: "http://127.0.0.1:1")!,
            timeout: 0.25
        )
        XCTAssertNil(receipt)
    }

    // MARK: - EsperStorage Offline T_max Queue Persistence

    func testEsperStorageOfflineTMaxQueuePersistenceAndDelayedAttachment() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper_storage_\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let tMinBytes = try EsperCore.buildTestTsaToken(
            digest: Data(repeating: 0xaa, count: 32),
            genTimeUnixMs: nowMs
        )
        let tMin = TimeToken(tokenType: 0x01, bytes: tMinBytes)
        let engine = EsperCaptureEngine()

        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)
        let leaf0 = EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: 1_000_000)
        let signedBytes = try engine.capturePhoto(
            signer: signer,
            tMin: tMin,
            leaf0Cbor: leaf0,
            rawJpegBytes: rawJpeg
        )
        let digest = try EsperCore.extractFinalChainHash(from: signedBytes)

        let storage1 = EsperStorageManager(baseURL: tempRoot)
        let masterURL = try storage1.storePhotoMaster(data: signedBytes)
        let enqueued = storage1.enqueuePendingTMax(
            assetLocalId: "PHAsset-LOCAL-ID-123",
            masterURL: masterURL,
            manifestDigest: digest
        )
        XCTAssertEqual(enqueued.assetLocalId, "PHAsset-LOCAL-ID-123")

        let storage2 = EsperStorageManager(baseURL: tempRoot)
        let persisted = storage2.pendingTMaxItems()
        XCTAssertEqual(persisted.count, 1)
        XCTAssertEqual(persisted.first?.id, enqueued.id)
        XCTAssertEqual(persisted.first?.masterURL, masterURL)
        XCTAssertEqual(persisted.first?.manifestDigest, digest)

        let realTestToken = try EsperCore.buildTestTsaToken(
            digest: digest,
            genTimeUnixMs: nowMs + 1_000
        )
        let upgraded = await storage2.processPendingTMaxQueue(
            securityManager: security,
            receiptProvider: { _ in realTestToken },
            allowTestRoots: true
        )
        XCTAssertEqual(upgraded, 1)
        XCTAssertTrue(storage2.pendingTMaxItems().isEmpty, "Queue should be empty after T_max attachment")

        let report = await EsperCore.verify(at: masterURL, allowTestRoots: true)
        XCTAssertTrue(report.isVerifiedExact, "Expected VERIFIED_EXACT after T_max attach, got \(report.authenticityStatus)")
        XCTAssertNotNil(report.timeBounds.tMax)
        XCTAssertTrue(report.timeBounds.tsaPqProtected)
    }

    // MARK: - Sensors 100 Hz Default

    func testSensorManagerDefaultsTo100HzWithoutCrashOnNonDevice() {
        let sensors = EsperSensorManager()
        _ = sensors.startGyroscopeStreaming()
        sensors.stopGyroscopeStreaming()
    }

    // MARK: - Orientation Bijection & Master Index

    func testTileOrientationMapperIsBijectiveAcrossExifAndVideoTransforms() {
        for orientation in UInt32(1)...UInt32(8) {
            var seenBuffer = Set<Int>()
            for uiIdx in 0..<64 {
                let bufTile = EsperTileOrientationMapper.uiToBufferTile(uiIndex: uiIdx, exifOrientation: orientation)
                let bufIdx = Int(bufTile.row) * 8 + Int(bufTile.col)
                seenBuffer.insert(bufIdx)
                let roundTrip = EsperTileOrientationMapper.bufferToUiIndex(bufIndex: bufIdx, exifOrientation: orientation)
                XCTAssertEqual(roundTrip, uiIdx, "Round-trip failed for EXIF orientation \(orientation) at UI index \(uiIdx)")
            }
            XCTAssertEqual(seenBuffer.count, 64, "Mapping must be a full 64-tile permutation for EXIF orientation \(orientation)")
        }
    }

    func testMasterIndexResolvesIntactFmp4OverStrippedExport() throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper_master_idx_\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let storage = EsperStorageManager(baseURL: tempRoot)
        let fmp4URL = tempRoot.appendingPathComponent("finalized.mp4")
        let nonFragURL = tempRoot.appendingPathComponent("passthrough.mp4")

        var fmp4Data = SyntheticCaptureDriver.makeInitSegment()
        fmp4Data.append(SyntheticCaptureDriver.makeMediaSegment(index: 1))
        fmp4Data.append(SyntheticCaptureDriver.makeMediaSegment(index: 2))
        try fmp4Data.write(to: fmp4URL)
        try SyntheticCaptureDriver.makeInitSegment().write(to: nonFragURL)

        XCTAssertTrue(EsperStorageManager.fmp4ContainsMoof(at: fmp4URL))
        XCTAssertFalse(EsperStorageManager.fmp4ContainsMoof(at: nonFragURL))

        storage.registerMaster(masterURL: fmp4URL, sessionId: "sess-1", assetLocalId: "ASSET-LOCAL-1")
        let resolved = storage.resolveMasterURL(for: nonFragURL, assetLocalId: "ASSET-LOCAL-1")
        XCTAssertEqual(resolved?.path, fmp4URL.path)
    }

    // MARK: - Rear MultiCam Pre-Ramp, Async Pair Matching & Non-Destructive IMU Peek

    func testRearSchedulerWindowLifecycle() {
        XCTAssertEqual(RearTelemetryScheduler.pairMatchStartMs, 250)
        XCTAssertEqual(RearTelemetryScheduler.windowFinalizeMs, 960)
        XCTAssertEqual(RearTelemetryScheduler.primaryTargetFps, 30)
        XCTAssertEqual(RearTelemetryScheduler.shadowVernierFps, 27)
        XCTAssertEqual(RearFramePairMatcher.maxAllowedPairSkewUs, 5_000)
        XCTAssertEqual(RearFramePairMatcher.tightLockSkewUs, 2_500)

        let scheduler = RearTelemetryScheduler()
        scheduler.resetWindow(startUs: 1_000_000, thermalState: .nominal)

        let early = scheduler.step(hostUs: 1_200_000, thermalState: .nominal)
        XCTAssertEqual(early.phase, .autoExposureWarmup)
        XCTAssertEqual(early.action, .none)

        let pair = scheduler.step(hostUs: 1_260_000, thermalState: .nominal)
        XCTAssertEqual(pair.phase, .syncedPairCapture)
        XCTAssertEqual(pair.action, .captureSyncedPair)

        // Remains in continuous-AE syncedPairCapture through 959 ms.
        let at550 = scheduler.step(hostUs: 1_550_000, thermalState: .nominal)
        XCTAssertEqual(at550.phase, .syncedPairCapture)
        XCTAssertEqual(at550.action, .none)

        let at900 = scheduler.step(hostUs: 1_900_000, thermalState: .nominal)
        XCTAssertEqual(at900.phase, .syncedPairCapture)
        XCTAssertEqual(at900.action, .none)

        let fin = scheduler.step(hostUs: 1_965_000, thermalState: .nominal)
        XCTAssertEqual(fin.phase, .windowFinalize)
        XCTAssertEqual(fin.action, .finalizeWindow(droppedThermal: false))
    }

    func testRearFramePairMatcherSelectsMinimumSkewPairAndZeroizes() {
        var matcher = RearFramePairMatcher()
        XCTAssertFalse(matcher.hasLatestShadow)
        XCTAssertFalse(matcher.hasBestPair)
        XCTAssertNil(matcher.consumeBestPairAndZeroizeTransient())

        let kP = EsperL1Intrinsics(fx: 1400, fy: 1400, cx: 960, cy: 540)
        let kS = EsperL1Intrinsics(fx: 720, fy: 720, cx: 640, cy: 360)

        let p0 = EsperCapturedYPlane(data: Data(repeating: 0x11, count: 64), width: 8, height: 8, stride: 8, hostUs: 1_620_000, intrinsics: kP)
        let s0 = EsperCapturedYPlane(data: Data(repeating: 0x22, count: 64), width: 8, height: 8, stride: 8, hostUs: 1_616_000, intrinsics: kS)
        let p1 = EsperCapturedYPlane(data: Data(repeating: 0x33, count: 64), width: 8, height: 8, stride: 8, hostUs: 1_653_000, intrinsics: kP)
        let s1 = EsperCapturedYPlane(data: Data(repeating: 0x44, count: 64), width: 8, height: 8, stride: 8, hostUs: 1_651_000, intrinsics: kS)
        let p2 = EsperCapturedYPlane(data: Data(repeating: 0x55, count: 64), width: 8, height: 8, stride: 8, hostUs: 1_686_000, intrinsics: kP)
        let s2 = EsperCapturedYPlane(data: Data(repeating: 0x66, count: 64), width: 8, height: 8, stride: 8, hostUs: 1_690_000, intrinsics: kS)
        let p3 = EsperCapturedYPlane(data: Data(repeating: 0x77, count: 64), width: 8, height: 8, stride: 8, hostUs: 1_699_000, intrinsics: kP)
        let s3 = EsperCapturedYPlane(data: Data(repeating: 0x88, count: 64), width: 8, height: 8, stride: 8, hostUs: 1_715_000, intrinsics: kS)

        matcher.recordPrimary(p0, capturePairActive: true)
        matcher.recordShadow(s0, capturePairActive: true) // skew = 4,000 us
        XCTAssertEqual(matcher.currentBestSkewUs, 4_000)

        matcher.recordShadow(s1, capturePairActive: true) // |1_620_000 - 1_651_000| = 31,000 us -> keep 4,000 us
        XCTAssertEqual(matcher.currentBestSkewUs, 4_000)

        matcher.recordPrimary(p1, capturePairActive: true) // |1_653_000 - 1_651_000| = 2,000 us -> tightest
        XCTAssertEqual(matcher.currentBestSkewUs, 2_000)

        matcher.recordPrimary(p2, capturePairActive: true) // 35,000 us
        matcher.recordShadow(s2, capturePairActive: true) // 4,000 us
        matcher.recordPrimary(p3, capturePairActive: true) // CoW-safe wipe of p2 without touching bestPrimary (p1)
        matcher.recordShadow(s3, capturePairActive: true) // CoW-safe wipe of s2 without touching bestShadow (s1)
        XCTAssertEqual(matcher.currentBestSkewUs, 2_000)

        var consumed = matcher.consumeBestPairAndZeroizeTransient()
        XCTAssertNotNil(consumed)
        XCTAssertEqual(consumed?.pairSkewUs, 2_000)
        XCTAssertEqual(consumed?.primary.hostUs, 1_653_000)
        XCTAssertEqual(consumed?.shadow.hostUs, 1_651_000)
        XCTAssertEqual(consumed?.primary.data, Data(repeating: 0x33, count: 64))
        XCTAssertEqual(consumed?.shadow.data, Data(repeating: 0x44, count: 64))
        XCTAssertFalse(matcher.hasLatestShadow)
        XCTAssertFalse(matcher.hasBestPair)

        consumed?.primary.zeroize()
        consumed?.shadow.zeroize()
        XCTAssertTrue(consumed?.primary.data.isEmpty ?? false)
        XCTAssertTrue(consumed?.shadow.data.isEmpty ?? false)
    }

    func testSensorManagerPeekWindowStatsIsNonDestructiveBeforeWindowStats() {
        let sensors = EsperSensorManager()
        sensors.resetClockAlignment(initialHostTimeNs: 1_000_000_000, initialMotionUptimeNs: 1_000_000_000)

        _ = sensors.ingestGyroReading(timestampSeconds: 1.01, x: 0.1, y: 0.0, z: 0.0, referenceHostTimeNs: 1_010_000_000, referenceSystemUptimeNs: 1_010_000_000)
        _ = sensors.ingestGyroReading(timestampSeconds: 1.02, x: 0.2, y: 0.0, z: 0.0, referenceHostTimeNs: 1_020_000_000, referenceSystemUptimeNs: 1_020_000_000)
        _ = sensors.ingestGyroReading(timestampSeconds: 1.03, x: 0.3, y: 0.0, z: 0.0, referenceHostTimeNs: 1_030_000_000, referenceSystemUptimeNs: 1_030_000_000)

        let peek1 = sensors.peekWindowStats(startUs: 1_000_000, endUs: 1_050_000)
        let peek2 = sensors.peekWindowStats(startUs: 1_000_000, endUs: 1_050_000)
        XCTAssertTrue(peek1.samplesPresent)
        XCTAssertEqual(peek1.sampleCount, 3)
        XCTAssertEqual(peek1.sampleCount, peek2.sampleCount)
        XCTAssertEqual(peek1.meanRotUrps, peek2.meanRotUrps)
        XCTAssertGreaterThan(peek1.meanRotUrps, 0)

        let finalized = sensors.windowStats(startUs: 1_000_000, endUs: 1_050_000)
        XCTAssertTrue(finalized.samplesPresent)
        XCTAssertEqual(finalized.sampleCount, 3)

        let afterWindow = sensors.windowStats(startUs: 1_060_000, endUs: 1_100_000)
        XCTAssertFalse(afterWindow.samplesPresent)
        XCTAssertEqual(afterWindow.sampleCount, 0)
    }

    func testExtractIntrinsicsSupports48ByteSimdAnd36BytePackedBuffers() {
        #if canImport(simd)
        var mat = matrix_float3x3()
        mat.columns.0 = SIMD3<Float>(1420, 0, 0)
        mat.columns.1 = SIMD3<Float>(0, 1425, 0)
        mat.columns.2 = SIMD3<Float>(960, 540, 1)
        let data48 = withUnsafeBytes(of: &mat) { Data($0) }
        let k48 = EsperCaptureController.extractIntrinsics(from: data48)
        XCTAssertEqual(k48.fx, 1420, accuracy: 1e-4)
        XCTAssertEqual(k48.fy, 1425, accuracy: 1e-4)
        XCTAssertEqual(k48.cx, 960, accuracy: 1e-4)
        XCTAssertEqual(k48.cy, 540, accuracy: 1e-4)
        #endif

        let packedFloats: [Float] = [1100, 0, 0, 0, 1105, 0, 640, 360, 1]
        let data36 = packedFloats.withUnsafeBytes { Data($0) }
        let k36 = EsperCaptureController.extractIntrinsics(from: data36)
        XCTAssertEqual(k36.fx, 1100, accuracy: 1e-4)
        XCTAssertEqual(k36.fy, 1105, accuracy: 1e-4)
        XCTAssertEqual(k36.cx, 640, accuracy: 1e-4)
        XCTAssertEqual(k36.cy, 360, accuracy: 1e-4)

        XCTAssertEqual(EsperCaptureController.extractIntrinsics(from: Data([1, 2, 3])), .zero)
    }

    // MARK: - Front TrueDepth Scaling, Window Buffering & Radial Undistortion

    func testIntrinsicsScalingAndInverseLensDistortionExtraction() {
        let rawK = EsperL1Intrinsics(fx: 2740.0, fy: 2740.0, cx: 1544.0, cy: 1158.0)
        let scaled = rawK.scaled(
            fromReferenceWidth: 3088.0,
            referenceHeight: 2316.0,
            toWidth: 640.0,
            height: 480.0
        )
        XCTAssertEqual(scaled.fx, 2740.0 * (640.0 / 3088.0), accuracy: 1e-6)
        XCTAssertEqual(scaled.fy, 2740.0 * (480.0 / 2316.0), accuracy: 1e-6)
        XCTAssertEqual(scaled.cx, 320.0, accuracy: 1e-6)
        XCTAssertEqual(scaled.cy, 240.0, accuracy: 1e-6)

        // Zero or invalid reference dimensions preserve original intrinsics safely.
        let unscaledFallback = rawK.scaled(fromReferenceWidth: 0, referenceHeight: 2316, toWidth: 640, height: 480)
        XCTAssertEqual(unscaledFallback, rawK)

        // Inverse lens distortion LUT scales distortion center from reference dims to depth dims.
        let lutFloats: [Float] = [0.0, -0.02, -0.05, -0.10]
        let lutData = lutFloats.withUnsafeBytes { Data($0) }
        let extracted = EsperL1Bridge.extractInverseLensDistortion(
            lutData: lutData,
            distortionCenterX: 1544.0,
            distortionCenterY: 1158.0,
            refWidth: 3088.0,
            refHeight: 2316.0,
            depthWidth: 640,
            depthHeight: 480
        )
        XCTAssertNotNil(extracted)
        XCTAssertEqual(extracted?.lut.count, 4)
        XCTAssertEqual(extracted?.centerX ?? 0, 320.0, accuracy: 1e-6)
        XCTAssertEqual(extracted?.centerY ?? 0, 240.0, accuracy: 1e-6)

        // Malformed byte lengths or NaNs return nil cleanly.
        let nonFiniteData = [Float.nan, 0.1].withUnsafeBytes { Data($0) }
        XCTAssertNil(EsperL1Bridge.extractInverseLensDistortion(
            lutData: nonFiniteData,
            distortionCenterX: 320, distortionCenterY: 240,
            refWidth: 640, refHeight: 480, depthWidth: 640, depthHeight: 480
        ))
    }

    func testFrontDepthWindowCollectorHandles15FpsDepthAndLatchesFilteringViolation() {
        var collector = FrontDepthWindowCollector()
        let k = EsperL1Intrinsics(fx: 550, fy: 550, cx: 320, cy: 240)

        // Pre-650 ms depth frames are skipped without copying (counting toward total depth callbacks).
        collector.recordVideoFrame(hostUs: 1_033_000)
        XCTAssertFalse(collector.shouldCopyDepthFrame(
            elapsedMs: 33, isFiltered: false, isAbsoluteAccuracy: true, isHighQuality: true,
            hasPairedVideoFrame: true, skewUs: 200
        ))
        collector.recordSkippedDepthFrame(isFiltered: false)

        collector.recordVideoFrame(hostUs: 1_400_000)
        XCTAssertFalse(collector.shouldCopyDepthFrame(
            elapsedMs: 400, isFiltered: false, isAbsoluteAccuracy: true, isHighQuality: true,
            hasPairedVideoFrame: true, skewUs: 200
        ))
        collector.recordSkippedDepthFrame(isFiltered: false)

        // At >= 650 ms, first clean ABS+HI synced frame copies once and locks the slot (1 copy/sec).
        collector.recordVideoFrame(hostUs: 1_667_000)
        XCTAssertTrue(collector.shouldCopyDepthFrame(
            elapsedMs: 667, isFiltered: false, isAbsoluteAccuracy: true, isHighQuality: true,
            hasPairedVideoFrame: true, skewUs: 400
        ))
        let winner = EsperCapturedDepthFrame(
            data: Data(repeating: 0x3D, count: 64),
            width: 16, height: 16, hostUs: 1_667_400, skewUs: 400, intrinsics: k,
            isFiltered: false, isAbsoluteAccuracy: true, isHighQuality: true, hasPairedVideoFrame: true
        )
        collector.recordDepthFrame(winner, elapsedMs: 667)

        // Remaining frames inside [667, 960 ms] do NOT trigger extra copies once tight ABS+HI is locked.
        collector.recordVideoFrame(hostUs: 1_800_000)
        XCTAssertFalse(collector.shouldCopyDepthFrame(
            elapsedMs: 800, isFiltered: false, isAbsoluteAccuracy: true, isHighQuality: true,
            hasPairedVideoFrame: true, skewUs: 300
        ))
        collector.recordSkippedDepthFrame(isFiltered: false)
        collector.recordVideoFrame(hostUs: 1_966_000) // Video-only tick at 966 ms

        let consumed = collector.consumeAndReset()
        XCTAssertNotNil(consumed.frame)
        XCTAssertEqual(consumed.frame?.hostUs, 1_667_400)
        XCTAssertFalse(consumed.observedFilteringViolation)
        XCTAssertEqual(consumed.videoFrameCount, 5)
        XCTAssertEqual(consumed.depthFrameCount, 4)

        var mutableFrame = consumed.frame
        mutableFrame?.zeroize()
        XCTAssertTrue(mutableFrame?.data.isEmpty ?? false)

        // Inferior in-gate fallback (REL) upgrades once a clean paired ABS+HI frame arrives, then locks.
        collector.recordVideoFrame(hostUs: 2_660_000)
        XCTAssertTrue(collector.shouldCopyDepthFrame(
            elapsedMs: 660, isFiltered: false, isAbsoluteAccuracy: false, isHighQuality: true,
            hasPairedVideoFrame: true, skewUs: 500
        ))
        collector.recordDepthFrame(EsperCapturedDepthFrame(
            data: Data(repeating: 0x3C, count: 64),
            width: 16, height: 16, hostUs: 2_660_500, skewUs: 500, intrinsics: k,
            isFiltered: false, isAbsoluteAccuracy: false, isHighQuality: true, hasPairedVideoFrame: true
        ), elapsedMs: 660)
        XCTAssertTrue(collector.shouldCopyDepthFrame(
            elapsedMs: 733, isFiltered: false, isAbsoluteAccuracy: true, isHighQuality: true,
            hasPairedVideoFrame: true, skewUs: 450
        ))
        collector.recordDepthFrame(EsperCapturedDepthFrame(
            data: Data(repeating: 0x3E, count: 64),
            width: 16, height: 16, hostUs: 2_733_450, skewUs: 450, intrinsics: k,
            isFiltered: false, isAbsoluteAccuracy: true, isHighQuality: true, hasPairedVideoFrame: true
        ), elapsedMs: 733)
        XCTAssertFalse(collector.shouldCopyDepthFrame(
            elapsedMs: 800, isFiltered: false, isAbsoluteAccuracy: true, isHighQuality: true,
            hasPairedVideoFrame: true, skewUs: 100
        ))
        let upgraded = collector.consumeAndReset()
        XCTAssertEqual(upgraded.frame?.hostUs, 2_733_450)
        var upgradedFrame = upgraded.frame
        upgradedFrame?.zeroize()

        // Filtering violation latches without copying both before and after a clean captured frame.
        XCTAssertFalse(collector.shouldCopyDepthFrame(
            elapsedMs: 200, isFiltered: true, isAbsoluteAccuracy: true, isHighQuality: true,
            hasPairedVideoFrame: true, skewUs: 0
        ))
        collector.recordSkippedDepthFrame(isFiltered: true)
        XCTAssertFalse(collector.shouldCopyDepthFrame(
            elapsedMs: 700, isFiltered: false, isAbsoluteAccuracy: true, isHighQuality: true,
            hasPairedVideoFrame: true, skewUs: 0
        ))
        collector.recordSkippedDepthFrame(isFiltered: false)
        let filtBefore = collector.consumeAndReset()
        XCTAssertNil(filtBefore.frame)
        XCTAssertTrue(filtBefore.observedFilteringViolation)

        // Filtered frame arriving after an in-gate ABS+HI capture zeroizes winner and latches violation.
        collector.recordDepthFrame(EsperCapturedDepthFrame(
            data: Data(repeating: 0x3D, count: 64),
            width: 16, height: 16, hostUs: 3_700_000, skewUs: 0, intrinsics: k,
            isFiltered: false, isAbsoluteAccuracy: true, isHighQuality: true, hasPairedVideoFrame: true
        ), elapsedMs: 700)
        XCTAssertFalse(collector.shouldCopyDepthFrame(
            elapsedMs: 766, isFiltered: true, isAbsoluteAccuracy: true, isHighQuality: true,
            hasPairedVideoFrame: true, skewUs: 0
        ))
        collector.recordSkippedDepthFrame(isFiltered: true)
        let filtAfter = collector.consumeAndReset()
        XCTAssertNil(filtAfter.frame)
        XCTAssertTrue(filtAfter.observedFilteringViolation)
    }

    func testFrontTrueDepthFormatSelectorPrefers640x480DepthAndPractical30FpsVideo() {
        let candidates: [FrontTrueDepthFormatCandidate] = [
            // Low-res 160x120 depth
            FrontTrueDepthFormatCandidate(
                index: 0, videoWidth: 1280, videoHeight: 720, isFullRangeYuv: true,
                videoSupports30Fps: true, videoMaxFps: 30, depthWidth: 160, depthHeight: 120, depthMaxFps: 30
            ),
            // Mid-res 320x240 depth
            FrontTrueDepthFormatCandidate(
                index: 1, videoWidth: 1920, videoHeight: 1440, isFullRangeYuv: true,
                videoSupports30Fps: true, videoMaxFps: 30, depthWidth: 320, depthHeight: 240, depthMaxFps: 30
            ),
            // Full 4032x3024 at 15fps with 640x480 depth (heavy video, lacks 30fps)
            FrontTrueDepthFormatCandidate(
                index: 2, videoWidth: 4032, videoHeight: 3024, isFullRangeYuv: true,
                videoSupports30Fps: false, videoMaxFps: 15, depthWidth: 640, depthHeight: 480, depthMaxFps: 15
            ),
            // Practical 1920x1440 4:3 @30fps 420f + 640x480 depth -> winner!
            FrontTrueDepthFormatCandidate(
                index: 3, videoWidth: 1920, videoHeight: 1440, isFullRangeYuv: true,
                videoSupports30Fps: true, videoMaxFps: 30, depthWidth: 640, depthHeight: 480, depthMaxFps: 30
            ),
            // 1920x1080 16:9 @30fps + 640x480 depth (aspect mismatch vs 4:3 depth)
            FrontTrueDepthFormatCandidate(
                index: 4, videoWidth: 1920, videoHeight: 1080, isFullRangeYuv: true,
                videoSupports30Fps: true, videoMaxFps: 30, depthWidth: 640, depthHeight: 480, depthMaxFps: 30
            ),
        ]
        XCTAssertEqual(selectBestTrueDepthFormatIndex(from: candidates), 3)
        XCTAssertNil(selectBestTrueDepthFormatIndex(from: []))
    }

    func testProcessFrontDepthDataRectifiesTiltedDistortedFlatScreenViaFFI() throws {
        func encodeF16(_ meters: Float) -> UInt16 {
            let bits = meters.bitPattern
            let exp = Int((bits >> 23) & 0xFF) - 127
            let frac = bits & 0x7F_FFFF
            let hExp = exp + 15
            return UInt16((hExp << 10) | Int(frac >> 13))
        }

        let w = 240
        let h = 180
        let fx = 165.0
        let fy = 165.0
        let cx = 120.0
        let cy = 90.0
        let rMax = sqrt(cx * cx + cy * cy)

        let lutCount = 32
        let lut: [Float] = (0..<lutCount).map { idx in
            let u = Double(idx) / Double(lutCount - 1)
            return Float(-0.12 * u * u)
        }

        var words = [UInt16](repeating: 0, count: w * h)
        for y in 0..<h {
            for x in 0..<w {
                let vx = Double(x) - cx
                let vy = Double(y) - cy
                let r = sqrt(vx * vx + vy * vy)
                let u = min(1.0, r / rMax)
                let mag = -0.12 * u * u
                let ux = cx + vx * (1.0 + mag)
                let uy = cy + vy * (1.0 + mag)
                let denom = 0.50 * ((ux - cx) / fx) + 0.25 * ((uy - cy) / fy) + 0.82
                let zM = Float(max(0.20, min(2.0, 0.41 / denom)))
                words[y * w + x] = encodeF16(zM)
            }
        }

        let depthData = words.withUnsafeBytes { Data($0) }
        let imu = EsperImuWindowMetrics(
            hardwareAvailable: true,
            samplesPresent: true,
            sampleCount: 100,
            meanRotUrps: 20_000,
            maxExcessSkewUs: 300
        )
        let kTd = EsperL1Intrinsics(fx: fx, fy: fy, cx: cx, cy: cy)

        let cbor = EsperL1Bridge.processFrontPhotoData(
            captureUs: 8_000_000,
            trueDepthAvailable: true,
            trueDepthSupportedMode: true,
            trueDepthDropped: false,
            imuMetrics: imu,
            tdIsFiltered: false,
            tdAccuracyAbs: true,
            tdQualityHigh: true,
            depthSkewUs: 250,
            depthF16Data: depthData,
            depthWidth: w,
            depthHeight: h,
            depthStrideElems: w,
            kDepth: kTd,
            inverseLensDistortionLut: lut,
            distortionCenter: (x: cx, y: cy)
        )

        let unwrapped = try XCTUnwrap(cbor)
        XCTAssertLessThanOrEqual(unwrapped.count, EsperL1Bridge.maxLeaf0Bytes)
        let decoded = try EsperCore.decodeLeaf0(unwrapped)
        XCTAssertEqual(decoded.facing, "FRONT")
        XCTAssertEqual(decoded.captureStatusCode, 0)
        XCTAssertLessThan(decoded.pNonplanarBp, 1000)
        XCTAssertEqual(decoded.tileMap6x4.count, 24)
        XCTAssertEqual(decoded.eval.verdict, "PLANAR_CONSISTENT")
    }

    func testImuComputeWindowStatsEnforcesStrict10msCadenceEverywhere() {
        let baseUs: UInt64 = 20_000_000
        let samples = [
            GyroSample(timestampNs: (baseUs + 5_000) * 1_000, x: 0.1, y: 0.0, z: 0.0),
            GyroSample(timestampNs: (baseUs + 15_000) * 1_000, x: 0.1, y: 0.0, z: 0.0),
            GyroSample(timestampNs: (baseUs + 25_000) * 1_000, x: 0.1, y: 0.0, z: 0.0),
        ]

        // Next sample arrives strictly 10 ms after 25 ms (`nextSampleTimestampUs = 35 ms`), crossing `endUs = 30 ms`.
        let nominalBoundary = EsperSensorManager.computeWindowStats(
            samples: samples,
            hardwareAvailable: true,
            startUs: baseUs,
            endUs: baseUs + 30_000,
            nextSampleTimestampUs: baseUs + 35_000
        )
        XCTAssertEqual(nominalBoundary.maxExcessSkewUs, 0)

        // Boundary-straddling drop: last=25 ms, endUs=30 ms, next=52 ms -> 27 ms gap (17,000 us excess).
        let boundaryDrop = EsperSensorManager.computeWindowStats(
            samples: samples,
            hardwareAvailable: true,
            startUs: baseUs,
            endUs: baseUs + 30_000,
            nextSampleTimestampUs: baseUs + 52_000
        )
        XCTAssertEqual(boundaryDrop.maxExcessSkewUs, 17_000)

        // Lead gap > 10 ms at window start (`firstUs - startUs = 22 ms`) -> 12,000 us excess.
        let leadDrop = EsperSensorManager.computeWindowStats(
            samples: [GyroSample(timestampNs: (baseUs + 22_000) * 1_000, x: 0.1, y: 0.0, z: 0.0)],
            hardwareAvailable: true,
            startUs: baseUs,
            endUs: baseUs + 30_000,
            nextSampleTimestampUs: baseUs + 32_000
        )
        XCTAssertEqual(leadDrop.maxExcessSkewUs, 12_000)

        // Without a next sample, trailing stall at `endUs = 60 ms` (`60 - 25 = 35 ms`) enforces strict 10 ms gate.
        let tailStall = EsperSensorManager.computeWindowStats(
            samples: samples,
            hardwareAvailable: true,
            startUs: baseUs,
            endUs: baseUs + 60_000
        )
        XCTAssertEqual(tailStall.maxExcessSkewUs, 25_000)

        // Consecutive inter-packet 25 ms gap reports 15,000 us excess strictly.
        let gappedSamples = [
            GyroSample(timestampNs: (baseUs + 5_000) * 1_000, x: 0.1, y: 0.0, z: 0.0),
            GyroSample(timestampNs: (baseUs + 30_000) * 1_000, x: 0.1, y: 0.0, z: 0.0),
        ]
        let gapStats = EsperSensorManager.computeWindowStats(
            samples: gappedSamples,
            hardwareAvailable: true,
            startUs: baseUs,
            endUs: baseUs + 40_000
        )
        XCTAssertEqual(gapStats.maxExcessSkewUs, 15_000)
    }

    func testImuSettledWindowStatsWaitsForAsyncBatchDeliveryAndCatchesStall() {
        final class MetricsBox: @unchecked Sendable {
            private let lock = NSLock()
            private var value: EsperImuWindowMetrics?
            func set(_ v: EsperImuWindowMetrics) { lock.withLock { value = v } }
            func get() -> EsperImuWindowMetrics? { lock.withLock { value } }
        }

        let deliverQueue = DispatchQueue(label: "test.esper.imu.settled")
        let baseUs: UInt64 = 30_000_000
        let endUs: UInt64 = 30_050_000

        // 1. Async XPC batch crosses `endUs` cleanly -> 0 excess skew and immediate `< endUs` eviction.
        let sensors = EsperSensorManager()
        sensors.resetClockAlignment(initialHostTimeNs: 1_000_000_000, initialMotionUptimeNs: 1_000_000_000)
        for ms in [5, 15, 25, 35, 45] {
            let tSec = 30.0 + Double(ms) / 1000.0
            let hostNs = (baseUs + UInt64(ms) * 1_000) * 1_000
            _ = sensors.ingestGyroReading(
                timestampSeconds: tSec,
                x: 0.1,
                y: 0.0,
                z: 0.0,
                referenceHostTimeNs: hostNs,
                referenceSystemUptimeNs: hostNs
            )
        }

        let batchExp = expectation(description: "settled batch delivery")
        let deliveredMetrics = MetricsBox()
        sensors.settledWindowStats(
            startUs: baseUs,
            endUs: endUs,
            maxWaitSeconds: 0.40,
            deliverOn: deliverQueue
        ) { metrics in
            deliveredMetrics.set(metrics)
            batchExp.fulfill()
        }

        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.03) {
            let postNs: UInt64 = (baseUs + 55_000) * 1_000
            _ = sensors.ingestGyroReading(
                timestampSeconds: 30.055,
                x: 0.1,
                y: 0.0,
                z: 0.0,
                referenceHostTimeNs: postNs,
                referenceSystemUptimeNs: postNs
            )
        }

        wait(for: [batchExp], timeout: 1.0)
        XCTAssertEqual(deliveredMetrics.get()?.samplesPresent, true)
        XCTAssertEqual(deliveredMetrics.get()?.sampleCount, 5)
        XCTAssertEqual(deliveredMetrics.get()?.maxExcessSkewUs, 0)
        let remaining = sensors.getRecentGyroSamples(limit: 20)
        XCTAssertEqual(remaining.map(\.timestampNs), [(baseUs + 55_000) * 1_000])

        // 2. Boundary-straddling drop (`30.055` -> `30.125`, window `[30.050, 30.100]`) flags CLOCK_SKEW_EXCEEDED.
        let win2Start = endUs
        let win2End = endUs + 50_000
        for ms in [65, 75, 85, 95] {
            let tSec = 30.0 + Double(ms) / 1000.0
            let hostNs = (baseUs + UInt64(ms) * 1_000) * 1_000
            _ = sensors.ingestGyroReading(
                timestampSeconds: tSec,
                x: 0.1,
                y: 0.0,
                z: 0.0,
                referenceHostTimeNs: hostNs,
                referenceSystemUptimeNs: hostNs
            )
        }
        let dropExp = expectation(description: "boundary drop detection")
        let dropMetrics = MetricsBox()
        sensors.settledWindowStats(
            startUs: win2Start,
            endUs: win2End,
            maxWaitSeconds: 0.40,
            deliverOn: deliverQueue
        ) { metrics in
            dropMetrics.set(metrics)
            dropExp.fulfill()
        }
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.02) {
            let postDropNs: UInt64 = (baseUs + 125_000) * 1_000
            _ = sensors.ingestGyroReading(
                timestampSeconds: 30.125,
                x: 0.1,
                y: 0.0,
                z: 0.0,
                referenceHostTimeNs: postDropNs,
                referenceSystemUptimeNs: postDropNs
            )
        }
        wait(for: [dropExp], timeout: 1.0)
        XCTAssertEqual(dropMetrics.get()?.samplesPresent, true)
        XCTAssertEqual(dropMetrics.get()?.maxExcessSkewUs, 20_000)

        // 3. Genuine hardware stall (timeout expires with no post-end sample) flags tail stall.
        let stalledSensors = EsperSensorManager()
        stalledSensors.resetClockAlignment(initialHostTimeNs: 1_000_000_000, initialMotionUptimeNs: 1_000_000_000)
        for ms in [5, 15] {
            let tSec = 40.0 + Double(ms) / 1000.0
            let hostNs = (40_000_000 + UInt64(ms) * 1_000) * 1_000
            _ = stalledSensors.ingestGyroReading(
                timestampSeconds: tSec,
                x: 0.1,
                y: 0.0,
                z: 0.0,
                referenceHostTimeNs: hostNs,
                referenceSystemUptimeNs: hostNs
            )
        }
        let stallExp = expectation(description: "genuine IMU stall timeout")
        let stallMetrics = MetricsBox()
        stalledSensors.settledWindowStats(
            startUs: 40_000_000,
            endUs: 40_050_000,
            maxWaitSeconds: 0.04,
            deliverOn: deliverQueue
        ) { metrics in
            stallMetrics.set(metrics)
            stallExp.fulfill()
        }
        wait(for: [stallExp], timeout: 1.0)
        XCTAssertEqual(stallMetrics.get()?.samplesPresent, true)
        XCTAssertEqual(stallMetrics.get()?.maxExcessSkewUs, 25_000)
    }

    func testFrontTrueDepthFormatSelectorPrefers30FpsDepthOver15FpsAtSameResolution() {
        let candidates: [FrontTrueDepthFormatCandidate] = [
            // 1920x1440 4:3 video + 640x480 depth capped at 15 fps
            FrontTrueDepthFormatCandidate(
                index: 0, videoWidth: 1920, videoHeight: 1440, isFullRangeYuv: true,
                videoSupports30Fps: true, videoMaxFps: 30, depthWidth: 640, depthHeight: 480, depthMaxFps: 15
            ),
            // 1440x1080 4:3 video + 640x480 depth at native 30 fps -> must win
            FrontTrueDepthFormatCandidate(
                index: 1, videoWidth: 1440, videoHeight: 1080, isFullRangeYuv: true,
                videoSupports30Fps: true, videoMaxFps: 30, depthWidth: 640, depthHeight: 480, depthMaxFps: 30
            ),
        ]
        XCTAssertEqual(selectBestTrueDepthFormatIndex(from: candidates), 1)
    }

    func testFrontTrueDepthFrameRateBoundsCapsLowLightFloorAt24Fps() {
        // Typical TrueDepth 1...30 fps range must clamp to [24, 30] fps so dark rooms do not collapse to 1-5 fps.
        let wideRange = [FrontFrameRateRangeSpec(minFrameRate: 1.0, maxFrameRate: 30.0)]
        let wideResolved = resolveFrontTrueDepthFrameRateBounds(from: wideRange)
        XCTAssertEqual(wideResolved, FrontFrameRateBounds(rangeIndex: 0, minFps: 24.0, maxFps: 30.0))

        // Prefer native 30 fps range covering 24..30 over 2..60 fps range.
        let multiRanges = [
            FrontFrameRateRangeSpec(minFrameRate: 2.0, maxFrameRate: 60.0),
            FrontFrameRateRangeSpec(minFrameRate: 3.0, maxFrameRate: 30.0),
        ]
        let multiResolved = resolveFrontTrueDepthFrameRateBounds(from: multiRanges)
        XCTAssertEqual(multiResolved, FrontFrameRateBounds(rangeIndex: 1, minFps: 24.0, maxFps: 30.0))

        // Locked 30...30 fps range clamps minFps cleanly up to 30 without throwing out-of-range.
        let locked30 = [FrontFrameRateRangeSpec(minFrameRate: 30.0, maxFrameRate: 30.0)]
        XCTAssertEqual(
            resolveFrontTrueDepthFrameRateBounds(from: locked30),
            FrontFrameRateBounds(rangeIndex: 0, minFps: 30.0, maxFps: 30.0)
        )

        // 1...15 fps fallback clamps both bounds safely to 15.0 fps.
        let fallback15 = [FrontFrameRateRangeSpec(minFrameRate: 1.0, maxFrameRate: 15.0)]
        XCTAssertEqual(
            resolveFrontTrueDepthFrameRateBounds(from: fallback15),
            FrontFrameRateBounds(rangeIndex: 0, minFps: 15.0, maxFps: 15.0)
        )

        // Empty or invalid ranges fail safely to nil.
        XCTAssertNil(resolveFrontTrueDepthFrameRateBounds(from: []))
        XCTAssertNil(resolveFrontTrueDepthFrameRateBounds(from: [FrontFrameRateRangeSpec(minFrameRate: 0.0, maxFrameRate: 30.0)]))
    }

    func testFrontTrueDepthFormatSelectorPrefers30FpsVideoAndBinnedFormat() {
        // 30 fps video with 320x240 depth must beat a 15 fps-only 640x480 depth format so live preview never locks to 15 fps.
        let fpsVsDepthRes = [
            FrontTrueDepthFormatCandidate(
                index: 0, videoWidth: 4032, videoHeight: 3024, isFullRangeYuv: true, isVideoBinned: false,
                videoSupports30Fps: false, videoMaxFps: 15, depthWidth: 640, depthHeight: 480, depthMaxFps: 15
            ),
            FrontTrueDepthFormatCandidate(
                index: 1, videoWidth: 1440, videoHeight: 1080, isFullRangeYuv: true, isVideoBinned: true,
                videoSupports30Fps: true, videoMaxFps: 30, depthWidth: 320, depthHeight: 240, depthMaxFps: 30
            ),
        ]
        XCTAssertEqual(selectBestTrueDepthFormatIndex(from: fpsVsDepthRes), 1)

        // Among equal-res formats, hardware-binned 30 fps must beat unbinned and 60 fps formats.
        let binnedAndFpsTiebreak = [
            FrontTrueDepthFormatCandidate(
                index: 0, videoWidth: 1920, videoHeight: 1440, isFullRangeYuv: true, isVideoBinned: false,
                videoSupports30Fps: true, videoMaxFps: 30, depthWidth: 640, depthHeight: 480, depthMaxFps: 30
            ),
            FrontTrueDepthFormatCandidate(
                index: 1, videoWidth: 1920, videoHeight: 1440, isFullRangeYuv: true, isVideoBinned: true,
                videoSupports30Fps: true, videoMaxFps: 60, depthWidth: 640, depthHeight: 480, depthMaxFps: 30
            ),
            FrontTrueDepthFormatCandidate(
                index: 2, videoWidth: 1920, videoHeight: 1440, isFullRangeYuv: true, isVideoBinned: true,
                videoSupports30Fps: true, videoMaxFps: 30, depthWidth: 640, depthHeight: 480, depthMaxFps: 30
            ),
        ]
        XCTAssertEqual(selectBestTrueDepthFormatIndex(from: binnedAndFpsTiebreak), 2)
    }

    func testRearFramePairMatcherVernierAllPhasesAndLatencyAsymmetry() {
        let kP = EsperL1Intrinsics(fx: 1400, fy: 1400, cx: 960, cy: 540)
        let kS = EsperL1Intrinsics(fx: 720, fy: 720, cx: 640, cy: 360)
        let windowStartUs: UInt64 = 1_000_000
        let matchStartUs = windowStartUs + RearTelemetryScheduler.pairMatchStartMs * 1_000
        let matchEndUs = windowStartUs + RearTelemetryScheduler.windowFinalizeMs * 1_000
        let primaryPeriodUs: UInt64 = 33_333
        let shadowPeriodUs: UInt64 = 37_037

        let primaryPhases: [UInt64] = [0, 6_000, 12_000, 18_000, 24_000, 30_000]
        let shadowPhases: [UInt64] = [0, 7_000, 14_000, 21_000, 28_000, 34_000]
        let latencyModes: [(name: String, primaryLagUs: UInt64, shadowLagUs: UInt64)] = [
            ("synchronous", 0, 0),
            ("primaryLag55ms", 55_000, 5_000),
            ("shadowLag80ms", 5_000, 80_000),
        ]

        struct FrameEvent {
            let isPrimary: Bool
            let midUs: UInt64
            let callbackUs: UInt64
        }

        for mode in latencyModes {
            for p0 in primaryPhases {
                for s0 in shadowPhases {
                    var events: [FrameEvent] = []
                    var tP = windowStartUs + p0
                    while tP < matchEndUs {
                        if tP >= matchStartUs {
                            events.append(FrameEvent(isPrimary: true, midUs: tP, callbackUs: tP + mode.primaryLagUs))
                        }
                        tP += primaryPeriodUs
                    }
                    var tS = windowStartUs + s0
                    while tS < matchEndUs {
                        if tS >= matchStartUs {
                            events.append(FrameEvent(isPrimary: false, midUs: tS, callbackUs: tS + mode.shadowLagUs))
                        }
                        tS += shadowPeriodUs
                    }
                    events.sort { a, b in
                        if a.callbackUs != b.callbackUs { return a.callbackUs < b.callbackUs }
                        return a.isPrimary && !b.isPrimary
                    }

                    var matcher = RearFramePairMatcher()
                    for ev in events {
                        if ev.isPrimary {
                            if matcher.shouldCopyPrimary(hostUs: ev.midUs) {
                                let plane = EsperCapturedYPlane(
                                    data: Data(repeating: 0x2A, count: 64),
                                    width: 8, height: 8, stride: 8,
                                    hostUs: ev.midUs, intrinsics: kP
                                )
                                matcher.recordPrimary(plane, capturePairActive: true)
                            }
                        } else {
                            if matcher.shouldCopyShadow(hostUs: ev.midUs) {
                                let plane = EsperCapturedYPlane(
                                    data: Data(repeating: 0x4B, count: 64),
                                    width: 8, height: 8, stride: 8,
                                    hostUs: ev.midUs, intrinsics: kS
                                )
                                matcher.recordShadow(plane, capturePairActive: true)
                            }
                        }
                    }

                    var consumed = matcher.consumeBestPairAndZeroizeTransient()
                    XCTAssertNotNil(consumed, "Missing pair for \(mode.name) p0=\(p0) s0=\(s0)")
                    XCTAssertLessThanOrEqual(
                        consumed?.pairSkewUs ?? UInt32.max,
                        RearFramePairMatcher.tightLockSkewUs,
                        "Expected <= 2,500 us pair for \(mode.name) p0=\(p0) s0=\(s0)"
                    )
                    consumed?.primary.zeroize()
                    consumed?.shadow.zeroize()
                }
            }
        }

        // Verify > 12.5 ms fallback pair retention and CoW-safe ring zeroization.
        var fallbackMatcher = RearFramePairMatcher()
        let fp = EsperCapturedYPlane(data: Data(repeating: 0x51, count: 64), width: 8, height: 8, stride: 8, hostUs: 1_400_000, intrinsics: kP)
        let fsBad = EsperCapturedYPlane(data: Data(repeating: 0x52, count: 64), width: 8, height: 8, stride: 8, hostUs: 1_415_000, intrinsics: kS)
        let fsBetter = EsperCapturedYPlane(data: Data(repeating: 0x53, count: 64), width: 8, height: 8, stride: 8, hostUs: 1_413_000, intrinsics: kS)
        fallbackMatcher.recordPrimary(fp, capturePairActive: true)
        XCTAssertTrue(fallbackMatcher.shouldCopyShadow(hostUs: fsBad.hostUs))
        fallbackMatcher.recordShadow(fsBad, capturePairActive: true)
        XCTAssertEqual(fallbackMatcher.currentBestSkewUs, 15_000)
        XCTAssertTrue(fallbackMatcher.shouldCopyShadow(hostUs: fsBetter.hostUs))
        fallbackMatcher.recordShadow(fsBetter, capturePairActive: true)
        XCTAssertEqual(fallbackMatcher.currentBestSkewUs, 13_000)

        var outPair = fallbackMatcher.consumeBestPairAndZeroizeTransient()
        XCTAssertEqual(outPair?.pairSkewUs, 13_000)
        XCTAssertEqual(outPair?.primary.data, Data(repeating: 0x51, count: 64))
        XCTAssertEqual(outPair?.shadow.data, Data(repeating: 0x53, count: 64))
        outPair?.primary.zeroize()
        outPair?.shadow.zeroize()
        XCTAssertTrue(outPair?.primary.data.isEmpty ?? false)
        XCTAssertTrue(outPair?.shadow.data.isEmpty ?? false)
    }

    func testExposureMidpointAlignmentOutdoorAndIndoorAsymmetry() throws {
        var pbOut: CVPixelBuffer?
        let status = CVPixelBufferCreate(
            kCFAllocatorDefault, 8, 8,
            kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, nil, &pbOut
        )
        XCTAssertEqual(status, kCVReturnSuccess)
        let pb = try XCTUnwrap(pbOut)

        var fmtOut: CMVideoFormatDescription?
        CMVideoFormatDescriptionCreateForImageBuffer(
            allocator: kCFAllocatorDefault, imageBuffer: pb, formatDescriptionOut: &fmtOut
        )
        let fmt = try XCTUnwrap(fmtOut)

        var timing = CMSampleTimingInfo(
            duration: CMTime(value: 1, timescale: 30),
            presentationTimeStamp: CMTime(value: 1_500_000, timescale: 1_000_000),
            decodeTimeStamp: .invalid
        )
        var sbNoExifOut: CMSampleBuffer?
        CMSampleBufferCreateReadyWithImageBuffer(
            allocator: kCFAllocatorDefault, imageBuffer: pb,
            formatDescription: fmt, sampleTiming: &timing, sampleBufferOut: &sbNoExifOut
        )
        let sbNoExif = try XCTUnwrap(sbNoExifOut)

        // Bright outdoor 300 us exposure fallback must NOT be filtered out (< 1,000 us).
        let outdoorExpUs = EsperCaptureController.extractExposureDurationUs(
            from: sbNoExif,
            fallbackExposureSeconds: 0.0003
        )
        XCTAssertEqual(outdoorExpUs, 300)
        XCTAssertEqual(
            EsperCaptureController.exposureMidpointHostUs(ptsUs: 1_500_000, exposureDurationUs: outdoorExpUs),
            1_500_150
        )

        #if canImport(ImageIO)
        // EXIF ExposureTime overrides fallback even when live device already switched to 500 us custom burst.
        var sbWithExifOut: CMSampleBuffer?
        CMSampleBufferCreateReadyWithImageBuffer(
            allocator: kCFAllocatorDefault, imageBuffer: pb,
            formatDescription: fmt, sampleTiming: &timing, sampleBufferOut: &sbWithExifOut
        )
        let sbWithExif = try XCTUnwrap(sbWithExifOut)
        let exif: NSDictionary = [kCGImagePropertyExifExposureTime as String: 0.028]
        CMSetAttachment(
            sbWithExif,
            key: kCGImagePropertyExifDictionary,
            value: exif,
            attachmentMode: kCMAttachmentMode_ShouldPropagate
        )
        let indoorUwExpUs = EsperCaptureController.extractExposureDurationUs(
            from: sbWithExif,
            fallbackExposureSeconds: 0.0005
        )
        XCTAssertEqual(indoorUwExpUs, 28_000)

        // Indoor 6 ms Wide vs 28 ms UW sharing identical midpoint 1,600,000 us:
        // raw PTS delta = 11,000 us (> 10 ms fail) vs midpoint delta = 0 us (<= 10 ms pass).
        let pPtsUs: UInt64 = 1_597_000
        let sPtsUs: UInt64 = 1_586_000
        let pExpUs = EsperCaptureController.extractExposureDurationUs(from: sbNoExif, fallbackExposureSeconds: 0.006)
        let pMidUs = EsperCaptureController.exposureMidpointHostUs(ptsUs: pPtsUs, exposureDurationUs: pExpUs)
        let sMidUs = EsperCaptureController.exposureMidpointHostUs(ptsUs: sPtsUs, exposureDurationUs: indoorUwExpUs)
        XCTAssertEqual(pPtsUs - sPtsUs, 11_000)
        XCTAssertEqual(pMidUs, 1_600_000)
        XCTAssertEqual(sMidUs, 1_600_000)
        #endif
    }

    func testRearPhotoLeaf0SkewPassAndNegativeFailClosed() async throws {
        let imuOk = EsperImuWindowMetrics(
            hardwareAvailable: true,
            samplesPresent: true,
            sampleCount: 100,
            meanRotUrps: 8_000,
            maxExcessSkewUs: 0
        )
        let bw = 64
        let bh = 48
        let kRear = EsperL1Intrinsics(fx: 100.0, fy: 100.0, cx: 32.0, cy: 24.0)
        let extRear = EsperL1Extrinsics.identity
        var lumaPlane = Data(count: bw * bh)
        for y in 0..<bh {
            for x in 0..<bw {
                lumaPlane[y * bw + x] = UInt8(((x &* 7) ^ (y &* 13)) & 0xFF)
            }
        }

        // Positive case: pairSkewUs <= 5,000 and IMU aligned -> Photo Leaf 0 passes clock skew check.
        let rearCborOk = try XCTUnwrap(
            EsperL1Bridge.processRearPhoto(
                captureUs: 1_960_000,
                lensPairId: .wUw,
                zoomD10: 10,
                hardwareMultiCamAvailable: true,
                multiCamSupportedMode: true,
                shadowSensorDropped: false,
                primaryGdcEnabled: true,
                shadowGdcEnabled: true,
                imuMetrics: imuOk,
                pairSkewUs: 1_200,
                primaryY: lumaPlane,
                primaryWidth: bw,
                primaryHeight: bh,
                primaryStride: bw,
                shadowY: lumaPlane,
                shadowWidth: bw,
                shadowHeight: bh,
                shadowStride: bw,
                kPrimary: kRear,
                kShadow: kRear,
                extrinsics: extRear
            )
        )
        XCTAssertLessThanOrEqual(rearCborOk.count, EsperL1Bridge.maxLeaf0Bytes)
        let decodedOk = try EsperCore.decodeLeaf0(rearCborOk)
        XCTAssertNotEqual(decodedOk.captureStatusCode, EsperCaptureStatus.clockSkewExceeded.rawValue)
        XCTAssertLessThanOrEqual(decodedOk.maxSkewUs, 10_000)

        let tempBase = FileManager.default.temporaryDirectory
            .appendingPathComponent("RearLeaf0Tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempBase, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempBase) }
        let storage = EsperStorageManager(baseURL: tempBase)
        let paths = try storage.createSessionPaths()
        let photoURL = paths.sessionDirectory.appendingPathComponent("rear_photo_skew_ok.jpg")

        let engine = EsperCaptureEngine()
        engine.activeCameraPosition = .back
        engine.pushFinalizedLeaf0(rearCborOk, hostEndUs: 1_960_000)
        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)
        let photoData = try engine.capturePhoto(
            signer: signer,
            tMin: tMin,
            outputURL: photoURL,
            rawJpegBytes: rawJpeg
        )
        XCTAssertFalse(photoData.isEmpty)
        let photoReport = await EsperCore.verify(at: photoURL, allowTestRoots: true)
        XCTAssertNotEqual(photoReport.latestLeaf0?.captureStatusCode, EsperCaptureStatus.clockSkewExceeded.rawValue)
        XCTAssertLessThanOrEqual(photoReport.latestLeaf0?.maxSkewUs ?? UInt16.max, 10_000)

        // Video Mode is telemetry-blind: ext_id == 0 -> TELEMETRY_ABSENT.
        let blindCbor = EsperL1Bridge.telemetryBlindLeaf0(captureUs: 2_000_000)
        XCTAssertLessThanOrEqual(blindCbor.count, EsperL1Bridge.maxLeaf0Bytes)
        let blindDecoded = try EsperCore.decodeLeaf0(blindCbor)
        XCTAssertEqual(blindDecoded.extId, 0)
        XCTAssertEqual(blindDecoded.eval.verdict, "TELEMETRY_ABSENT")

        // Staleness bound: entries older than 2.5 s before shutter must not bind to `latestLeaf0Entry`.
        XCTAssertNil(engine.latestLeaf0Entry(beforeHostUs: 6_000_000, expectedFacing: .back))
        XCTAssertNil(engine.latestLeaf0Entry(beforeHostUs: 2_200_000, expectedFacing: .front))

        // Negative case 1: pairSkewUs > 10,000 must fail closed with CLOCK_SKEW_EXCEEDED (4).
        let badPairCbor = try XCTUnwrap(
            EsperL1Bridge.processRearPhoto(
                captureUs: 2_000_000,
                lensPairId: .wUw,
                zoomD10: 10,
                hardwareMultiCamAvailable: true,
                multiCamSupportedMode: true,
                shadowSensorDropped: false,
                primaryGdcEnabled: true,
                shadowGdcEnabled: true,
                imuMetrics: imuOk,
                pairSkewUs: 12_500,
                primaryY: lumaPlane,
                primaryWidth: bw,
                primaryHeight: bh,
                primaryStride: bw,
                shadowY: lumaPlane,
                shadowWidth: bw,
                shadowHeight: bh,
                shadowStride: bw,
                kPrimary: kRear,
                kShadow: kRear,
                extrinsics: extRear
            )
        )
        let badPairDecoded = try EsperCore.decodeLeaf0(badPairCbor)
        XCTAssertGreaterThan(badPairDecoded.maxSkewUs, 10_000)
        XCTAssertEqual(badPairDecoded.captureStatus, "CLOCK_SKEW_EXCEEDED")
        XCTAssertEqual(badPairDecoded.captureStatusCode, 4)

        // Negative case 2: IMU maxExcessSkewUs > 10,000 must fail closed.
        let badImu = EsperImuWindowMetrics(
            hardwareAvailable: true,
            samplesPresent: true,
            sampleCount: 100,
            meanRotUrps: 8_000,
            maxExcessSkewUs: 18_000
        )
        let badImuCbor = try XCTUnwrap(
            EsperL1Bridge.processRearPhoto(
                captureUs: 2_000_000,
                lensPairId: .wUw,
                zoomD10: 10,
                hardwareMultiCamAvailable: true,
                multiCamSupportedMode: true,
                shadowSensorDropped: false,
                primaryGdcEnabled: true,
                shadowGdcEnabled: true,
                imuMetrics: badImu,
                pairSkewUs: 800,
                primaryY: lumaPlane,
                primaryWidth: bw,
                primaryHeight: bh,
                primaryStride: bw,
                shadowY: lumaPlane,
                shadowWidth: bw,
                shadowHeight: bh,
                shadowStride: bw,
                kPrimary: kRear,
                kShadow: kRear,
                extrinsics: extRear
            )
        )
        let badImuDecoded = try EsperCore.decodeLeaf0(badImuCbor)
        XCTAssertGreaterThan(badImuDecoded.maxSkewUs, 10_000)
        XCTAssertEqual(badImuDecoded.captureStatus, "CLOCK_SKEW_EXCEEDED")
        XCTAssertEqual(badImuDecoded.captureStatusCode, 4)
    }

    func testEsperSensorManagerPreemptedBracketsWindowScopedJumpsAndForegroundResume() {
        let manager = EsperSensorManager()

        // Clean initial anchor (bracket span 50 us).
        let s0 = manager.ingestGyroReading(
            timestampSeconds: 100.000,
            x: 0.1, y: 0.0, z: 0.0,
            referenceHostTimeNs: 100_000_000_000,
            referenceSystemUptimeNs: 100_000_000_000,
            referenceBracketSpanNs: 50_000
        )
        XCTAssertEqual(s0?.timestampNs, 100_000_000_000)
        XCTAssertEqual(manager.clockReanchorCount, 0)

        // Preempted callback bracket (20 ms span, +18 ms host shift) must NOT reanchor or trigger skew.
        let sPreempted = manager.ingestGyroReading(
            timestampSeconds: 100.010,
            x: 0.1, y: 0.0, z: 0.0,
            referenceHostTimeNs: 100_028_000_000,
            referenceSystemUptimeNs: 100_010_000_000,
            referenceBracketSpanNs: 20_000_000
        )
        XCTAssertEqual(sPreempted?.timestampNs, 100_010_000_000)
        XCTAssertEqual(manager.clockReanchorCount, 0)
        XCTAssertEqual(manager.currentClockSkewNs, 0)
        let cleanStats = manager.windowStats(startUs: 100_000_000, endUs: 100_010_000)
        XCTAssertEqual(cleanStats.maxExcessSkewUs, 0)

        // Seed dense 100 Hz telemetry across Window 2 [101_000_000, 102_000_000] and Window 3 [102_000_000, 103_000_000].
        // Inject +25 ms jump at t=101.200 s and larger +32 ms jump at t=101.220 s inside Window 2.
        for stepIdx in 100...119 {
            let tSec = Double(stepIdx) * 0.010 + 100.0
            let ns = UInt64(stepIdx) * 10_000_000 + 100_000_000_000
            _ = manager.ingestGyroReading(
                timestampSeconds: tSec, x: 0.1, y: 0.0, z: 0.0,
                referenceHostTimeNs: ns,
                referenceSystemUptimeNs: ns,
                referenceBracketSpanNs: 40_000
            )
        }
        // First jump: +25 ms at uptime 101.200 s -> host 101.225 s (jumpHostUs = 101_225_000)
        let t120 = 101_200_000_000 as UInt64
        _ = manager.ingestGyroReading(
            timestampSeconds: 101.200, x: 0.1, y: 0.0, z: 0.0,
            referenceHostTimeNs: t120 + 25_000_000,
            referenceSystemUptimeNs: t120,
            referenceBracketSpanNs: 40_000
        )
        XCTAssertEqual(manager.clockReanchorCount, 1)

        // Normal post-reanchor reading at t=101.210 s must NOT overwrite the recorded 25 ms jump.
        let t121 = 101_210_000_000 as UInt64
        _ = manager.ingestGyroReading(
            timestampSeconds: 101.210, x: 0.1, y: 0.0, z: 0.0,
            referenceHostTimeNs: t121 + 25_000_000,
            referenceSystemUptimeNs: t121,
            referenceBracketSpanNs: 35_000
        )
        // Larger +32 ms jump at t=101.220 s (cumulative offset +57 ms -> host 101.277 s).
        let t122 = 101_220_000_000 as UInt64
        _ = manager.ingestGyroReading(
            timestampSeconds: 101.220, x: 0.1, y: 0.0, z: 0.0,
            referenceHostTimeNs: t122 + 57_000_000,
            referenceSystemUptimeNs: t122,
            referenceBracketSpanNs: 35_000
        )
        // Continue 100 Hz cleanly through Window 2 and Window 3 with +57 ms anchored offset.
        for stepIdx in 123...305 {
            let tSec = Double(stepIdx) * 0.010 + 100.0
            let uptimeNs = UInt64(stepIdx) * 10_000_000 + 100_000_000_000
            _ = manager.ingestGyroReading(
                timestampSeconds: tSec, x: 0.1, y: 0.0, z: 0.0,
                referenceHostTimeNs: uptimeNs + 57_000_000,
                referenceSystemUptimeNs: uptimeNs,
                referenceBracketSpanNs: 30_000
            )
        }

        let win2Peek = manager.peekWindowStats(startUs: 101_000_000, endUs: 102_000_000)
        XCTAssertTrue(win2Peek.samplesPresent)
        XCTAssertEqual(win2Peek.maxExcessSkewUs, 32_000)

        // Finalize Window 2 cleanly, then verify subsequent Window 3 has 0 skew (no global bleed).
        _ = manager.windowStats(startUs: 101_000_000, endUs: 102_000_000)
        let win3Stats = manager.windowStats(startUs: 102_000_000, endUs: 103_000_000)
        XCTAssertTrue(win3Stats.samplesPresent)
        XCTAssertEqual(win3Stats.maxExcessSkewUs, 0)

        // Foreground resume clears accumulated jump state cleanly.
        manager.handleForegroundResume()
        XCTAssertEqual(manager.currentClockSkewNs, 0)
    }

    func testPinholeIntrinsicsFallbackAndRearW1080pUW4KVerify() throws {
        // 1. Scheduler pairMatchStartMs starts after 250 ms AE warmup and allows 330 ms fallback sweep.
        XCTAssertEqual(RearTelemetryScheduler.pairMatchStartMs, 250)

        // 2. FOV pinhole intrinsics math and bounds guards.
        let fov90 = EsperCaptureController.pinholeIntrinsicsFromFieldOfView(
            horizontalFovDeg: 90.0,
            width: 1920,
            height: 1080,
            zoomFactor: 1.0
        )
        XCTAssertEqual(fov90.fx, 960.0, accuracy: 1e-6)
        XCTAssertEqual(fov90.fy, 960.0, accuracy: 1e-6)
        XCTAssertEqual(fov90.cx, 960.0, accuracy: 1e-6)
        XCTAssertEqual(fov90.cy, 540.0, accuracy: 1e-6)

        let fov90Zoom2x = EsperCaptureController.pinholeIntrinsicsFromFieldOfView(
            horizontalFovDeg: 90.0,
            width: 1920,
            height: 1080,
            zoomFactor: 2.0
        )
        XCTAssertEqual(fov90Zoom2x.fx, 1920.0, accuracy: 1e-6)

        XCTAssertEqual(
            EsperCaptureController.pinholeIntrinsicsFromFieldOfView(horizontalFovDeg: 0.0, width: 1920, height: 1080),
            .zero
        )
        XCTAssertEqual(
            EsperCaptureController.pinholeIntrinsicsFromFieldOfView(horizontalFovDeg: 180.0, width: 1920, height: 1080),
            .zero
        )
        XCTAssertEqual(
            EsperCaptureController.pinholeIntrinsicsFromFieldOfView(horizontalFovDeg: .nan, width: 1920, height: 1080),
            .zero
        )

        // 3. Zero Shadow intrinsics must explicitly report UNSUPPORTED_CAPTURE_MODE instead of UNOBSERVABLE_LOW_SIGNAL.
        let bw = 640
        let bh = 480
        let kP640 = EsperL1Intrinsics(fx: 600.0, fy: 600.0, cx: 320.0, cy: 240.0)
        var plane640 = Data(count: bw * bh)
        for y in 0..<bh {
            for x in 0..<bw {
                plane640[y * bw + x] = UInt8(((x &* 13) ^ (y &* 7)) & 0xFF)
            }
        }
        let imuOk = EsperImuWindowMetrics(
            hardwareAvailable: true,
            samplesPresent: true,
            sampleCount: 100,
            meanRotUrps: 12_000,
            maxExcessSkewUs: 400
        )
        let badKsCbor = try XCTUnwrap(
            EsperL1Bridge.processRearPhoto(
                captureUs: 1_000_000,
                lensPairId: .wUw,
                zoomD10: 10,
                hardwareMultiCamAvailable: true,
                multiCamSupportedMode: true,
                shadowSensorDropped: false,
                primaryGdcEnabled: true,
                shadowGdcEnabled: true,
                imuMetrics: imuOk,
                pairSkewUs: 500,
                primaryY: plane640,
                primaryWidth: bw,
                primaryHeight: bh,
                primaryStride: bw,
                shadowY: plane640,
                shadowWidth: bw,
                shadowHeight: bh,
                shadowStride: bw,
                kPrimary: kP640,
                kShadow: .zero,
                extrinsics: EsperL1Extrinsics(
                    rRowMajor: [1, 0, 0, 0, 1, 0, 0, 0, 1],
                    tMeters: [0.0135, 0, 0]
                )
            )
        )
        let badKsDecoded = try EsperCore.decodeLeaf0(badKsCbor)
        XCTAssertEqual(badKsDecoded.captureStatus, "CALIBRATION_VIOLATION")
        XCTAssertEqual(badKsDecoded.captureStatusCode, 6)

        // 4. Cross-resolution 960x540 Primary -> 1920x1080 Shadow with SO(3) OIS rotation + AE mismatch via C ABI.
        let pw = 960
        let ph = 540
        let sw = 1920
        let sh = 1080
        let kP = EsperL1Intrinsics(fx: 750.0, fy: 750.0, cx: 480.0, cy: 270.0)
        let kS = EsperL1Intrinsics(fx: 800.0, fy: 800.0, cx: 960.0, cy: 540.0)

        let ax = 0.5 * Double.pi / 180.0
        let ay = 0.8 * Double.pi / 180.0
        let (cx, sx) = (cos(ax), sin(ax))
        let (cy, sy) = (cos(ay), sin(ay))
        let rCal = [
            cy, 0.0, sy,
            sy * sx, cx, -cy * sx,
            -sy * cx, sx, cy * cx,
        ]
        let tVec = (0.018, 0.0, 0.0)
        let extCal = EsperL1Extrinsics(rRowMajor: rCal, tMeters: [tVec.0, tVec.1, tVec.2])

        let ox = -0.15 * Double.pi / 180.0
        let oy = -0.20 * Double.pi / 180.0
        let (cox, sox) = (cos(ox), sin(ox))
        let (coy, soy) = (cos(oy), sin(oy))
        // rOis = R_y(oy) * R_x(ox) * R_cal (small realistic residual OIS tilt within epipolar band)
        let drY = [coy, 0.0, soy, 0.0, 1.0, 0.0, -soy, 0.0, coy]
        let drX = [1.0, 0.0, 0.0, 0.0, cox, -sox, 0.0, sox, cox]
        func mm(_ a: [Double], _ b: [Double]) -> [Double] {
            var o = [Double](repeating: 0.0, count: 9)
            for i in 0..<3 {
                for j in 0..<3 {
                    o[i * 3 + j] = a[i * 3] * b[j] + a[i * 3 + 1] * b[3 + j] + a[i * 3 + 2] * b[6 + j]
                }
            }
            return o
        }
        let rOis = mm(drY, mm(drX, rCal))

        func sceneLuma(_ wx: Double, _ wy: Double, isFg: Bool) -> Double {
            let base = isFg ? 148.0 : 118.0
            let freq = isFg ? 150.0 : 120.0
            let v = base
                + 45.0 * sin(wx * freq) * cos(wy * (freq * 1.13))
                + 35.0 * cos(wx * (freq * 1.87) - wy * (freq * 1.43))
                + 25.0 * sin(wx * (freq * 0.67) + wy * (freq * 2.11))
            return min(245.0, max(15.0, v))
        }
        let fgBoxes: [(Double, Double, Double, Double)] = [
            (-0.40, -0.06, -0.26, -0.05),
            (0.06, 0.40, -0.26, -0.05),
            (-0.40, -0.06, 0.05, 0.26),
            (0.06, 0.40, 0.05, 0.26),
        ]
        var pBuf = Data(count: pw * ph)
        pBuf.withUnsafeMutableBytes { raw in
            guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            for y in 0..<ph {
                let ny = (Double(y) - 270.0) / 750.0
                for x in 0..<pw {
                    let nx = (Double(x) - 480.0) / 750.0
                    var isFg = false
                    for b in fgBoxes where nx >= b.0 && nx <= b.1 && ny >= b.2 && ny <= b.3 {
                        isFg = true
                        break
                    }
                    ptr[y * pw + x] = UInt8(min(255.0, max(0.0, sceneLuma(nx, ny, isFg: isFg).rounded())))
                }
            }
        }
        var sBuf = Data(count: sw * sh)
        sBuf.withUnsafeMutableBytes { raw in
            guard let ptr = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            for y in 0..<sh {
                let syn = (Double(y) - 540.0) / 800.0
                for x in 0..<sw {
                    let sxn = (Double(x) - 960.0) / 800.0
                    let rfx = sxn * 0.65 - tVec.0
                    let rfy = syn * 0.65
                    let rfz = 0.65
                    let pfz = rOis[2] * rfx + rOis[5] * rfy + rOis[8] * rfz
                    let pfx = (rOis[0] * rfx + rOis[3] * rfy + rOis[6] * rfz) / pfz
                    let pfy = (rOis[1] * rfx + rOis[4] * rfy + rOis[7] * rfz) / pfz
                    var hitFg = false
                    for b in fgBoxes where pfx >= b.0 && pfx <= b.1 && pfy >= b.2 && pfy <= b.3 {
                        hitFg = true
                        break
                    }
                    let baseL: Double
                    if hitFg {
                        baseL = sceneLuma(pfx, pfy, isFg: true)
                    } else {
                        let rbx = sxn * 3.0 - tVec.0
                        let rby = syn * 3.0
                        let rbz = 3.0
                        let pbz = rOis[2] * rbx + rOis[5] * rby + rOis[8] * rbz
                        let pbx = (rOis[0] * rbx + rOis[3] * rby + rOis[6] * rbz) / pbz
                        let pby = (rOis[1] * rbx + rOis[4] * rby + rOis[7] * rbz) / pbz
                        baseL = sceneLuma(pbx, pby, isFg: false)
                    }
                    let ae = min(255.0, max(0.0, (baseL * 0.65 - 6.0).rounded()))
                    ptr[y * sw + x] = UInt8(ae)
                }
            }
        }

        let rearCbor = try XCTUnwrap(
            EsperL1Bridge.processRearPhoto(
                captureUs: 2_000_000,
                lensPairId: .wUw,
                zoomD10: 10,
                hardwareMultiCamAvailable: true,
                multiCamSupportedMode: true,
                shadowSensorDropped: false,
                primaryGdcEnabled: true,
                shadowGdcEnabled: true,
                imuMetrics: imuOk,
                pairSkewUs: 500,
                primaryY: pBuf,
                primaryWidth: pw,
                primaryHeight: ph,
                primaryStride: pw,
                shadowY: sBuf,
                shadowWidth: sw,
                shadowHeight: sh,
                shadowStride: sw,
                kPrimary: kP,
                kShadow: kS,
                extrinsics: extCal
            )
        )
        XCTAssertLessThanOrEqual(rearCbor.count, EsperL1Bridge.maxLeaf0Bytes)
        let decoded = try EsperCore.decodeLeaf0(rearCbor)
        XCTAssertEqual(decoded.captureStatus, "VALID")
        XCTAssertEqual(decoded.captureStatusCode, 0)
        XCTAssertGreaterThanOrEqual(decoded.nMatches ?? 0, 12)
        XCTAssertEqual(decoded.tileMap6x4.count, 24)
        XCTAssertEqual(decoded.eval.verdict, "3D_VERIFIED")
    }

    func testCaptureControllerDeliversSettledImuAnalysisOffTelemetryQueue() {
        final class LabelBox: @unchecked Sendable {
            private let lock = NSLock()
            private var storage: String = ""
            func set(_ val: String) {
                lock.lock()
                storage = val
                lock.unlock()
            }
            func get() -> String {
                lock.lock()
                defer { lock.unlock() }
                return storage
            }
        }

        let controller = EsperCaptureController()

        // 1. Default non-settled path delivers on org.esper.capture.analysisQueue.
        controller.imuWindowStatsProvider = { _, _ in
            EsperImuWindowMetrics(
                hardwareAvailable: true,
                samplesPresent: true,
                sampleCount: 100,
                meanRotUrps: 10_000,
                maxExcessSkewUs: 200
            )
        }
        let expDefault = expectation(description: "analysisQueue default delivery")
        let defaultQueueLabel = LabelBox()
        controller.resolveSettledImuMetrics(startUs: 1_000_000, endUs: 2_000_000) { metrics in
            defaultQueueLabel.set(String(cString: __dispatch_queue_get_label(nil)))
            XCTAssertEqual(metrics.sampleCount, 100)
            expDefault.fulfill()
        }
        wait(for: [expDefault], timeout: 2.0)
        XCTAssertEqual(defaultQueueLabel.get(), "org.esper.capture.analysisQueue")

        // 2. Settled IMU provider receives org.esper.capture.analysisQueue as its delivery queue.
        let expSettled = expectation(description: "analysisQueue settled delivery")
        let settledQueueLabel = LabelBox()
        controller.imuSettledWindowStatsProvider = { _, _, queue, completion in
            settledQueueLabel.set(queue.label)
            queue.async {
                completion(
                    EsperImuWindowMetrics(
                        hardwareAvailable: true,
                        samplesPresent: true,
                        sampleCount: 99,
                        meanRotUrps: 12_000,
                        maxExcessSkewUs: 150
                    )
                )
            }
        }
        controller.resolveSettledImuMetrics(startUs: 2_000_000, endUs: 3_000_000) { metrics in
            let runtimeLabel = String(cString: __dispatch_queue_get_label(nil))
            XCTAssertEqual(runtimeLabel, "org.esper.capture.analysisQueue")
            XCTAssertEqual(metrics.sampleCount, 99)
            expSettled.fulfill()
        }
        wait(for: [expSettled], timeout: 2.0)
        XCTAssertEqual(settledQueueLabel.get(), "org.esper.capture.analysisQueue")
    }

    func testCameraTransitionStateCoalescesRapidFrontRearFlips() {
        var state = EsperCameraTransitionState(initialPosition: .back)
        XCTAssertEqual(state.activePosition, .back)
        XCTAssertEqual(state.desiredPosition, .back)
        XCTAssertFalse(state.isTransitioning)

        // Single flip starts Back -> Front immediately.
        let flip1 = state.toggleCamera(startRunning: true)
        XCTAssertTrue(flip1.shouldBeginNow)
        XCTAssertEqual(flip1.targetPosition, .front)
        XCTAssertTrue(state.isTransitioning)
        XCTAssertEqual(state.desiredPosition, .front)

        // Rapid second tap while in-flight flips desiredPosition back to .back without starting duplicate transition.
        let flip2 = state.toggleCamera(startRunning: true)
        XCTAssertFalse(flip2.shouldBeginNow)
        XCTAssertEqual(flip2.targetPosition, .back)
        XCTAssertEqual(state.pendingStartRunning, true)

        // Rapid third tap flips back to .front, coalescing over flip2 cleanly.
        let flip3 = state.toggleCamera(startRunning: true)
        XCTAssertFalse(flip3.shouldBeginNow)
        XCTAssertEqual(flip3.targetPosition, .front)

        // Completing transition 1 (.front) drains pending request for .front (or next target if changed):
        var state2 = EsperCameraTransitionState(initialPosition: .back)
        let first = state2.toggleCamera(startRunning: true)
        XCTAssertTrue(first.shouldBeginNow)
        let second = state2.toggleCamera(startRunning: true)
        XCTAssertFalse(second.shouldBeginNow)
        XCTAssertEqual(second.targetPosition, .back)

        // Mode change mid-flip preserves desiredPosition (.back).
        XCTAssertFalse(state2.requestConfigure(position: state2.desiredPosition, startRunning: true))
        let next = state2.completeTransition(committedPosition: .front)
        XCTAssertEqual(next?.position, .back)
        XCTAssertEqual(next?.startRunning, true)
        XCTAssertTrue(state2.isTransitioning)

        // Finalizing pending .back transition clears isTransitioning cleanly.
        XCTAssertNil(state2.completeTransition(committedPosition: .back))
        XCTAssertFalse(state2.isTransitioning)
        XCTAssertEqual(state2.activePosition, .back)
        XCTAssertEqual(state2.desiredPosition, .back)
    }

    func testZoomFactorClampingRespectsActiveFormatMaxZoom() {
        // MultiCam format cap (8.0) lower than device cap (15.0) must clamp to 8.0 to avoid NSRangeException.
        XCTAssertEqual(
            EsperCameraTransitionState.clampedDeviceZoom(
                displayZoom: 10.0,
                baseZoom: 1.0,
                deviceMinZoom: 1.0,
                deviceMaxZoom: 15.0,
                formatMaxZoom: 8.0
            ),
            8.0,
            accuracy: 1e-6
        )

        // UltraWide primary (baseZoom = 0.5) at displayZoom 1.0 -> 2.0 device zoom.
        XCTAssertEqual(
            EsperCameraTransitionState.clampedDeviceZoom(
                displayZoom: 1.0,
                baseZoom: 0.5,
                deviceMinZoom: 1.0,
                deviceMaxZoom: 10.0,
                formatMaxZoom: 6.0
            ),
            2.0,
            accuracy: 1e-6
        )

        // Telephoto primary (baseZoom = 3.0) at displayZoom 3.0 -> 1.0 device zoom.
        XCTAssertEqual(
            EsperCameraTransitionState.clampedDeviceZoom(
                displayZoom: 3.0,
                baseZoom: 3.0,
                deviceMinZoom: 1.0,
                deviceMaxZoom: 15.0,
                formatMaxZoom: 15.0
            ),
            1.0,
            accuracy: 1e-6
        )

        // Non-finite inputs clamp safely to deviceMinZoom.
        XCTAssertEqual(
            EsperCameraTransitionState.clampedDeviceZoom(
                displayZoom: .nan,
                baseZoom: 1.0,
                deviceMinZoom: 1.0,
                deviceMaxZoom: 5.0,
                formatMaxZoom: 4.0
            ),
            1.0,
            accuracy: 1e-6
        )
    }

    func testTeardownPhaseOrderInvariant() throws {
        let order = EsperSessionTeardownStep.requiredOrder
        let idxDetach = try XCTUnwrap(order.firstIndex(of: .detachPreviewLayer))
        let idxClear = try XCTUnwrap(order.firstIndex(of: .clearDelegates))
        let idxStop = try XCTUnwrap(order.firstIndex(of: .stopRunning))
        let idxDrain = try XCTUnwrap(order.firstIndex(of: .drainCallbackQueues))
        let idxReleaseSync = try XCTUnwrap(order.firstIndex(of: .releaseSynchronizer))
        let idxRemove = try XCTUnwrap(order.firstIndex(of: .removeOutputsAndInputs))

        XCTAssertLessThan(idxDetach, idxStop)
        XCTAssertLessThan(idxClear, idxStop)
        XCTAssertLessThan(idxStop, idxDrain)
        XCTAssertLessThan(idxDrain, idxReleaseSync)
        XCTAssertLessThan(idxReleaseSync, idxRemove)
    }

    func testWideLutProbeStorageConcurrentWriteAndConsumeIsThreadSafe() throws {
        let storage = WideLutProbeStorage()
        let firstLut = EsperWideInverseLut(
            deviceModel: "iPhone16,2",
            lut: [0.0, 0.01, 0.02],
            centerX: 2016.0,
            centerY: 1512.0,
            refW: 4032.0,
            refH: 3024.0
        )

        let group = DispatchGroup()
        let queue = DispatchQueue(label: "org.esper.test.wideLutConcurrent", attributes: .concurrent)
        let lock = NSLock()
        var wins = 0

        for idx in 0..<32 {
            group.enter()
            queue.async {
                let candidate = idx == 0 ? firstLut : EsperWideInverseLut(
                    deviceModel: "iPhone16,2",
                    lut: [Float(idx), 0.1],
                    centerX: 2016.0,
                    centerY: 1512.0,
                    refW: 4032.0,
                    refH: 3024.0
                )
                if storage.tryStore(candidate) {
                    lock.lock()
                    wins += 1
                    lock.unlock()
                }
                _ = storage.consume()
                group.leave()
            }
        }
        group.wait()

        XCTAssertEqual(wins, 1, "Only the first concurrent probe write must win")
        let consumed = try XCTUnwrap(storage.consume())
        XCTAssertEqual(consumed.deviceModel, "iPhone16,2")
        XCTAssertGreaterThanOrEqual(consumed.lut.count, 2)
    }

    // MARK: - Structural Crash & Race Hardening Tests

    func testPhotoCaptureDelegateResumesExactlyOnceUnderConcurrentCallbacks() {
        let lock = NSLock()
        var completionCount = 0
        var lastResult: Result<(Data, CMTime), Error>?

        let delegate = EsperPhotoCaptureDelegate(withTimestampCompletion: { result in
            lock.lock()
            completionCount += 1
            lastResult = result
            lock.unlock()
        })

        let payload = Data([0xFF, 0xD8, 0xFF, 0xD9])
        let ts = CMTime(value: 1000, timescale: 1000)
        DispatchQueue.concurrentPerform(iterations: 32) { idx in
            if idx % 2 == 0 {
                delegate.deliverProcessedPhotoForTesting(data: payload, timestamp: ts)
            } else {
                delegate.deliverCaptureFinishedForTesting(
                    error: NSError(domain: "org.esper.test", code: idx)
                )
            }
        }

        lock.lock()
        let finalCount = completionCount
        let finalResult = lastResult
        lock.unlock()

        XCTAssertEqual(finalCount, 1, "EsperPhotoCaptureDelegate must fire completion strictly once")
        XCTAssertNotNil(finalResult)
    }

    func testPhotoCaptureDelegateAbortedCaptureResumesWithError() {
        let expectation = expectation(description: "aborted photo capture resumes once")
        let lock = NSLock()
        var completionCount = 0
        var capturedError: NSError?

        let delegate = EsperPhotoCaptureDelegate(withTimestampCompletion: { result in
            lock.lock()
            completionCount += 1
            if case .failure(let err) = result {
                capturedError = err as NSError
            }
            lock.unlock()
            expectation.fulfill()
        })

        let expectedErr = NSError(domain: "org.esper.test", code: -99)
        delegate.deliverCaptureFinishedForTesting(error: expectedErr)
        delegate.deliverCaptureFinishedForTesting(error: nil)
        wait(for: [expectation], timeout: 1.0)

        lock.lock()
        XCTAssertEqual(completionCount, 1)
        XCTAssertEqual(capturedError?.code, -99)
        lock.unlock()
    }

    func testFmp4ScannersHandleOverflowing64BitBoxSizesWithoutTrapping() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper-bmff-overflow-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        var malicious = Data()
        // 64-bit extended box with size64 = UInt64.max (triggers overflow if unchecked).
        malicious.append(contentsOf: [0x00, 0x00, 0x00, 0x01])
        malicious.append(contentsOf: Array("free".utf8))
        var maxBe = UInt64.max.bigEndian
        malicious.append(Data(bytes: &maxBe, count: 8))
        // Trailing moof box that must NOT be reached across an overflowed box size.
        malicious.append(contentsOf: [0x00, 0x00, 0x00, 0x08])
        malicious.append(contentsOf: Array("moof".utf8))

        let badUrl = tempDir.appendingPathComponent("malformed.mp4")
        try malicious.write(to: badUrl)

        XCTAssertFalse(EsperStorageManager.fmp4ContainsMoof(at: badUrl))

        let extracted = EsperFmp4SegmentWriter.extractMoofMdatFragments(from: malicious)
        XCTAssertEqual(extracted.count, 1, "Fallback preserves input without trapping on overflowing size64")
    }

    func testFmp4SegmentWriterRepeatedFinishWithCompletedWriterDoesNotCrash() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper-writer-guard-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let storage = EsperStorageManager(baseURL: tempRoot)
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

        let writer = EsperFmp4SegmentWriter(
            captureURL: paths.captureURL,
            session: session,
            analysisWidth: 64,
            analysisHeight: 64,
            fps: 30
        )

        let firstCount = await writer.finish()
        let secondCount = await writer.finish()
        XCTAssertEqual(secondCount, firstCount)
        _ = try? session.stop()
    }

    // MARK: - Post-Quantum Hybrid ML-DSA-65 Interoperability Tests (ADR-013)

    func testHybridMlDsa65AppleCryptoKitToRustVerificationAndTamperRejection() async throws {
        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        XCTAssertEqual(signer.cryptoSuiteId, 0x0001)
        XCTAssertEqual(signer.publicKeys().p256Compressed.count, 33)
        XCTAssertEqual(signer.publicKeys().mldsa65?.count, 1952)

        let directSig = try signer.signMldsa65(message: Data("esper-v1-probe".utf8))
        XCTAssertEqual(directSig.count, 3309)

        let rawJpeg = buildSyntheticPhoto(width: 64, height: 64)
        let leaf0 = EsperL1Bridge.unavailableFrontPhotoLeaf0(captureUs: 1_700_000_000_000)
        let tMin = TimeToken(tokenType: 0x00, bytes: Data("ESPER-TEST-TSA-TOKEN".utf8))

        let signedJpeg = try EsperCore.capturePhoto(
            input: PhotoInput(
                jpegBytes: rawJpeg,
                leaf0Cbor: leaf0,
                deviceModel: "iPhone16,2",
                cryptoSuiteId: signer.cryptoSuiteId
            ),
            signer: signer,
            tMin: tMin
        )

        let report = await EsperCore.verifyBytes(
            signedJpeg,
            allowTestRoots: true,
            verifyRedacted: false
        )
        XCTAssertEqual(report.authenticityStatus, "VERIFIED_EXACT")
        XCTAssertEqual(report.cryptoSuite, "0x0001")
        XCTAssertEqual(report.pqProtection, "SOFTWARE")

        // Mutate 1 bit inside the 3,309-byte ML-DSA-65 signature (CBOR bstr header 0x59 0x0C 0xED)
        var tampered = signedJpeg
        let sigHeader = Data([0x59, 0x0C, 0xED])
        let headerRange = try XCTUnwrap(
            tampered.range(of: sigHeader),
            "Expected 3,309-byte ML-DSA-65 CBOR bstr header in signed JPEG manifest"
        )
        tampered[headerRange.upperBound] ^= 0x01

        let tamperedReport = await EsperCore.verifyBytes(
            tampered,
            allowTestRoots: true,
            verifyRedacted: false
        )
        XCTAssertEqual(tamperedReport.authenticityStatus, "TAMPERED_INVALID")
    }

    func testRustSeedMlDsa65FallbackMatchesCryptoKitFips204() throws {
        let seed = Data(repeating: 0x5A, count: 32)
        let pub = try EsperCore.mldsa65Pubkey(fromSeed: seed)
        XCTAssertEqual(pub.count, 1952)

        let message = Data("esper-v1-fips204-cross-check".utf8)
        let signature = try EsperCore.mldsa65Sign(seed: seed, message: message)
        XCTAssertEqual(signature.count, 3309)

        if #available(macOS 26.0, iOS 26.0, *) {
            let ckPub = try CryptoKit.MLDSA65.PublicKey(rawRepresentation: pub)
            XCTAssertTrue(ckPub.isValidSignature(signature, for: message))
            XCTAssertFalse(ckPub.isValidSignature(signature, for: Data("tampered".utf8)))
        }
    }

    func testDefaultTsaUrlUsesHttps() {
        XCTAssertEqual(EsperSecurityManager.defaultTSAURL.scheme, "https")
        XCTAssertEqual(EsperSecurityManager.defaultTSAURL.host, "timestamp.acs.microsoft.com")
        XCTAssertEqual(EsperSecurityManager.fallbackTSAURL.scheme, "https")
        XCTAssertEqual(EsperSecurityManager.fallbackTSAURL.host, "zeitstempel.dfn.de")
    }

    // MARK: - Self-Healing Pipeline Recovery & Error Escalation Tests

    private final class TestClock: @unchecked Sendable {
        private let lock = NSLock()
        private var currentTime: TimeInterval

        init(startTime: TimeInterval = 100.0) {
            self.currentTime = startTime
        }

        func now() -> TimeInterval {
            lock.lock()
            defer { lock.unlock() }
            return currentTime
        }

        func advance(by delta: TimeInterval) {
            lock.lock()
            currentTime += delta
            lock.unlock()
        }
    }

    func testClockSkewStreakRoutingImuVsCameraAndValidReset() {
        let clock = TestClock()
        let monitor = EsperPipelineHealthMonitor(nowProvider: { clock.now() })

        // Single transient IMU skew does NOT reboot
        let imuSkewSample = EsperWindowHealthSample(
            captureStatus: .clockSkewExceeded,
            facing: .back,
            pairSkewUs: 800,
            imuExcessSkewUs: 12_500,
            imuSampleCount: 95,
            imuHardwareAvailable: true,
            isThermalCritical: false
        )
        XCTAssertEqual(monitor.evaluateWindowHealth(imuSkewSample), .none)

        // Healthy window resets streak immediately
        let validSample = EsperWindowHealthSample(
            captureStatus: .valid,
            facing: .back,
            pairSkewUs: 700,
            imuExcessSkewUs: 100,
            imuSampleCount: 100,
            imuHardwareAvailable: true,
            isThermalCritical: false
        )
        XCTAssertEqual(monitor.evaluateWindowHealth(validSample), .none)

        // Now require 2 consecutive windows again -> lightweight IMU-only reboot (no camera blink)
        XCTAssertEqual(monitor.evaluateWindowHealth(imuSkewSample), .none)
        let imuAction = monitor.evaluateWindowHealth(imuSkewSample)
        guard case .rebootSensorsOnly(let attempt, let maxAttempts, let delay, let fault) = imuAction else {
            XCTFail("Expected .rebootSensorsOnly for IMU-only skew, got \(imuAction)")
            return
        }
        XCTAssertEqual(attempt, 1)
        XCTAssertEqual(maxAttempts, 2)
        XCTAssertEqual(delay, 0.5, accuracy: 0.001)
        XCTAssertEqual(fault, .clockSkewExceeded(source: .imuHostClock, skewUs: 12_500))
        monitor.markRebootCompleted()

        // Rear MultiCam pair skew (> 5,000 us) routes to full camera pipeline rebuild + sensor re-anchor
        let rearSkewSample = EsperWindowHealthSample(
            captureStatus: .clockSkewExceeded,
            facing: .back,
            pairSkewUs: 7_200,
            imuExcessSkewUs: 0,
            imuSampleCount: 100,
            imuHardwareAvailable: true,
            isThermalCritical: false
        )
        XCTAssertEqual(monitor.evaluateWindowHealth(rearSkewSample), .none)
        let rearAction = monitor.evaluateWindowHealth(rearSkewSample)
        guard case .rebootCameraPipeline(let camAttempt, _, _, let alsoSensors, let rearFault) = rearAction else {
            XCTFail("Expected .rebootCameraPipeline for rear pair skew, got \(rearAction)")
            return
        }
        XCTAssertEqual(camAttempt, 1)
        XCTAssertTrue(alsoSensors)
        XCTAssertEqual(rearFault, .clockSkewExceeded(source: .rearMultiCamPair, skewUs: 7_200))
        monitor.markRebootCompleted()

        // Front TrueDepth pair skew (> 10,000 us) also triggers camera pipeline rebuild
        let frontSkewSample = EsperWindowHealthSample(
            captureStatus: .clockSkewExceeded,
            facing: .front,
            pairSkewUs: 14_000,
            imuExcessSkewUs: 0,
            imuSampleCount: 100,
            imuHardwareAvailable: true,
            isThermalCritical: false
        )
        XCTAssertEqual(monitor.evaluateWindowHealth(frontSkewSample), .none)
        let frontAction = monitor.evaluateWindowHealth(frontSkewSample)
        guard case .rebootCameraPipeline(let frontAttempt, _, let delay2, _, let frontFault) = frontAction else {
            XCTFail("Expected .rebootCameraPipeline for front depth skew, got \(frontAction)")
            return
        }
        XCTAssertEqual(frontAttempt, 2)
        XCTAssertEqual(delay2, 1.5, accuracy: 0.001)
        XCTAssertEqual(frontFault, .clockSkewExceeded(source: .frontTrueDepthPair, skewUs: 14_000))
    }

    func testRecoveryBudgetExhaustionWindowExpiryAndManualReset() {
        let clock = TestClock(startTime: 10.0)
        let monitor = EsperPipelineHealthMonitor(nowProvider: { clock.now() })

        let skewSample = EsperWindowHealthSample(
            captureStatus: .clockSkewExceeded,
            facing: .back,
            pairSkewUs: 9_000,
            imuExcessSkewUs: 0,
            imuSampleCount: 100,
            imuHardwareAvailable: true,
            isThermalCritical: false
        )

        // Attempt 1
        XCTAssertEqual(monitor.evaluateWindowHealth(skewSample), .none)
        guard case .rebootCameraPipeline(1, 2, 0.5, true, _) = monitor.evaluateWindowHealth(skewSample) else {
            XCTFail("Expected 1st camera reboot")
            return
        }
        monitor.markRebootCompleted()

        // Attempt 2 within 60 s
        clock.advance(by: 5.0)
        XCTAssertEqual(monitor.evaluateWindowHealth(skewSample), .none)
        guard case .rebootCameraPipeline(2, 2, 1.5, true, _) = monitor.evaluateWindowHealth(skewSample) else {
            XCTFail("Expected 2nd camera reboot")
            return
        }
        monitor.markRebootCompleted()

        // 3rd persistent failure inside 60 s must escalate to user popup with Restart Camera
        clock.advance(by: 5.0)
        XCTAssertEqual(monitor.evaluateWindowHealth(skewSample), .none)
        let escalated = monitor.evaluateWindowHealth(skewSample)
        guard case .escalateToUser(let alert) = escalated else {
            XCTFail("Expected popup escalation after exhausting budget, got \(escalated)")
            return
        }
        XCTAssertEqual(alert.primaryAction, .retryPipelineReboot)
        XCTAssertEqual(alert.rebootAttemptsExhausted, 2)

        // Manual retry resets budget immediately
        monitor.resetBudgetForManualRetry()
        XCTAssertEqual(monitor.evaluateWindowHealth(skewSample), .none)
        guard case .rebootCameraPipeline(1, 2, _, _, _) = monitor.evaluateWindowHealth(skewSample) else {
            XCTFail("Expected manual retry to restore reboot budget")
            return
        }
        monitor.markRebootCompleted()

        // Rolling 60 s expiry restores budget without manual reset too
        guard case .rebootCameraPipeline(2, 2, _, _, _) = monitor.handleFault(.frameStreamStalled(secondsWithoutFrames: 4.5)) else {
            XCTFail("Expected 2nd reboot in window")
            return
        }
        monitor.markRebootCompleted()
        clock.advance(by: 61.0)
        guard case .rebootCameraPipeline(1, 2, _, _, _) = monitor.handleFault(.frameStreamStalled(secondsWithoutFrames: 4.5)) else {
            XCTFail("Expected budget to replenish after >60 s")
            return
        }
    }

    func testRecoverySuppressesThermalCriticalInterruptionLowSignalAndMidRecording() {
        let clock = TestClock()
        let monitor = EsperPipelineHealthMonitor(nowProvider: { clock.now() })

        // Thermal critical must NEVER reboot camera
        let thermalSkew = EsperWindowHealthSample(
            captureStatus: .clockSkewExceeded,
            facing: .back,
            pairSkewUs: 12_000,
            imuExcessSkewUs: 0,
            imuSampleCount: 100,
            imuHardwareAvailable: true,
            isThermalCritical: true
        )
        for _ in 0..<5 {
            XCTAssertEqual(monitor.evaluateWindowHealth(thermalSkew), .none)
        }

        // Low scene signal and unavailable hardware must NEVER reboot
        let lowSignal = EsperWindowHealthSample(
            captureStatus: .unobservableLowSignal,
            facing: .back,
            pairSkewUs: 0,
            imuExcessSkewUs: 0,
            imuSampleCount: 100,
            imuHardwareAvailable: true,
            isThermalCritical: false
        )
        let unavail = EsperWindowHealthSample(
            captureStatus: .unavailableHardware,
            facing: .front,
            pairSkewUs: 0,
            imuExcessSkewUs: 0,
            imuSampleCount: 100,
            imuHardwareAvailable: true,
            isThermalCritical: false
        )
        for _ in 0..<5 {
            XCTAssertEqual(monitor.evaluateWindowHealth(lowSignal), .none)
            XCTAssertEqual(monitor.evaluateWindowHealth(unavail), .none)
        }

        // Interrupted or transitioning suppresses reboots
        monitor.setSessionInterrupted(true)
        XCTAssertEqual(monitor.handleFault(.frameStreamStalled(secondsWithoutFrames: 5.0)), .none)
        monitor.setSessionInterrupted(false)

        monitor.setTransitioning(true)
        XCTAssertEqual(monitor.handleFault(.frameStreamStalled(secondsWithoutFrames: 5.0)), .none)
        monitor.setTransitioning(false)

        // Mid-recording fatal runtime error escalates cleanly WITHOUT rebooting active session
        monitor.setRecording(true)
        let recAction = monitor.handleFault(
            .sessionRuntimeError(code: -11819, description: "Media services were reset", isMediaServicesReset: true)
        )
        guard case .escalateToUser(let recAlert) = recAction else {
            XCTFail("Expected fail-closed escalation during recording, got \(recAction)")
            return
        }
        XCTAssertEqual(recAlert.title, "Recording Stopped Safely")
    }

    func testClassCNonRecoverableErrorClassificationAndImmediateEscalation() {
        let monitor = EsperPipelineHealthMonitor()

        // Camera flip in progress is benign (returns nil)
        let flipErr = EsperError.CaptureError(reason: "Camera transition in progress")
        XCTAssertNil(EsperPipelineHealthMonitor.classifyError(flipErr, context: .photoCapture))

        // SignerError -> hardware security alert immediately
        let signerErr = SignerError.HardwareUnavailable(reason: "SEP unavailable")
        let signerFault = EsperPipelineHealthMonitor.classifyError(signerErr, context: .photoCapture)
        XCTAssertNotNil(signerFault)
        if let signerFault, case .escalateToUser(let alert) = monitor.handleFault(signerFault) {
            XCTAssertEqual(alert.primaryAction, .dismissOnly)
            XCTAssertEqual(alert.title, "Hardware Security Error")
        } else {
            XCTFail("Expected immediate hardware security escalation")
        }

        // Offline TSA -> timestamp retry alert immediately
        let tsaErr = EsperError.CryptoError(reason: "RFC 3161 TSA server unreachable")
        let tsaFault = EsperPipelineHealthMonitor.classifyError(tsaErr, context: .videoRecordingStart)
        XCTAssertEqual(tsaFault, .timestampServerUnreachable(reason: "RFC 3161 TSA server unreachable"))
        if let tsaFault, case .escalateToUser(let alert) = monitor.handleFault(tsaFault) {
            XCTAssertEqual(alert.primaryAction, .retryOperation)
            XCTAssertEqual(alert.title, "Timestamp Server Unreachable")
        } else {
            XCTFail("Expected TSA alert")
        }

        // Disk full -> storage error alert immediately
        let diskErr = NSError(domain: NSCocoaErrorDomain, code: NSFileWriteOutOfSpaceError, userInfo: nil)
        let diskFault = EsperPipelineHealthMonitor.classifyError(diskErr, context: .videoFinalization)
        if let diskFault, case .escalateToUser(let alert) = monitor.handleFault(diskFault) {
            XCTAssertEqual(alert.primaryAction, .dismissOnly)
            XCTAssertEqual(alert.title, "Storage Error")
        } else {
            XCTFail("Expected storage error alert")
        }

        // Photos permission denied -> openSettings alert
        if case .escalateToUser(let permAlert) = monitor.handleFault(.permissionDenied(resource: "Photos")) {
            XCTAssertEqual(permAlert.primaryAction, .openSettings)
        } else {
            XCTFail("Expected Photos permission alert")
        }

        // Still capture session stopped -> triggers camera reboot while idle
        let stalledStill = EsperError.CaptureError(reason: "Capture session is not running")
        let stillFault = EsperPipelineHealthMonitor.classifyError(stalledStill, context: .photoCapture)
        if let stillFault, case .rebootCameraPipeline(1, 2, _, false, _) = monitor.handleFault(stillFault) {
            // Verified
        } else {
            XCTFail("Expected still capture session-stopped error to trigger camera reboot")
        }
    }

    func testSensorManagerRestartResetsClockAlignmentState() {
        let mgr = EsperSensorManager()
        _ = mgr.ingestGyroReading(
            timestampSeconds: 100.0,
            x: 0.1, y: 0.0, z: 0.0,
            referenceHostTimeNs: 200_000_000_000,
            referenceSystemUptimeNs: 100_000_000_000,
            referenceBracketSpanNs: 1_000
        )
        _ = mgr.ingestGyroReading(
            timestampSeconds: 100.01,
            x: 0.1, y: 0.0, z: 0.0,
            referenceHostTimeNs: 200_020_000_000,
            referenceSystemUptimeNs: 100_010_000_000,
            referenceBracketSpanNs: 1_000
        )
        XCTAssertGreaterThan(mgr.clockReanchorCount, 0)
        _ = mgr.restartGyroscopeStreaming()
        XCTAssertEqual(mgr.clockReanchorCount, 0)
        XCTAssertEqual(mgr.currentClockSkewNs, 0)
        mgr.stopGyroscopeStreaming()
    }

    // MARK: - Consumer Viewfinder Scene Guidance & Luma Estimator

    private func makeTelemetrySnapshot(
        position: CameraPosition = .back,
        verdict: String = "3D_VERIFIED",
        reason: String = "3D_VERIFIED",
        captureStatus: EsperCaptureStatus = .valid,
        thermalStateLabel: String = "NOMINAL",
        imuRotMeanUrps: UInt32 = 20_000,
        primaryMeanLuma: UInt8? = 128,
        tdMedianMm: UInt16? = nil,
        is4k60UnsupportedMode: Bool = false
    ) -> EsperLiveTelemetrySnapshot {
        let eval = Leaf0EvalReport(
            verdict: verdict,
            verdictCode: verdict == "3D_VERIFIED" ? 0 : (verdict == "PLANAR_CONSISTENT" ? 1 : 2),
            ruleSetId: "esper-l1-v1",
            facing: position == .front ? "FRONT" : "REAR",
            captureStatus: captureStatus.label,
            captureStatusCode: captureStatus.rawValue,
            pNonplanarBp: verdict == "3D_VERIFIED" ? 3_500 : 200,
            centerPNonplanarBp: verdict == "3D_VERIFIED" ? 3_000 : 150,
            epiOkPct: 95,
            tilesPlanar: verdict == "PLANAR_CONSISTENT" ? 18 : 6,
            tilesDepthStep: verdict == "3D_VERIFIED" ? 12 : 0,
            tilesUnobservable: 6,
            tileMap6x4: Data(repeating: 0, count: 24),
            reason: reason
        )
        let leaf0 = DecodedLeaf0Report(
            cborLen: 92,
            cborHex: "",
            schemaVer: 1,
            captureUs: 1_000_000,
            maxSkewUs: 800,
            facing: position == .front ? "FRONT" : "REAR",
            captureStatus: captureStatus.label,
            captureStatusCode: captureStatus.rawValue,
            flags: 0,
            extId: position == .front ? 2 : 1,
            lensPair: position == .front ? nil : "W_UW",
            zoomD10: position == .front ? nil : 10,
            wideLutApplied: position == .front ? nil : true,
            ultrawideGdcOn: position == .front ? nil : true,
            nMatches: position == .front ? nil : 120,
            epiOkPct: position == .front ? nil : 95,
            sigmaPerpUrad: position == .front ? nil : 220,
            tauEpiUrad: position == .front ? nil : 675,
            tdAccuracyAbs: position == .front ? true : nil,
            tdQualityHigh: position == .front ? true : nil,
            tdValidPct: position == .front ? 80 : nil,
            tdMedianMm: tdMedianMm,
            tauMmX10: position == .front ? 120 : nil,
            pNonplanarBp: eval.pNonplanarBp,
            centerPNonplanarBp: eval.centerPNonplanarBp,
            tilesPlanar: eval.tilesPlanar,
            tilesDepthStep: eval.tilesDepthStep,
            tilesUnobservable: eval.tilesUnobservable,
            tileMap6x4: eval.tileMap6x4,
            eval: eval
        )
        return EsperLiveTelemetrySnapshot(
            decodedLeaf0: leaf0,
            deviceModel: "iPhone17,1",
            position: position,
            captureMode: .photo,
            lensPair: position == .front ? .none : .wUw,
            zoomFactor: 1.0,
            hardwareCost: 0.25,
            thermalStateLabel: thermalStateLabel,
            schedulerPhase: position == .front ? "TRUEDEPTH_1HZ" : "SYNCED_PAIR",
            imuSampleCount: 95,
            imuRotMeanUrps: imuRotMeanUrps,
            imuExcessSkewUs: 400,
            isMultiCamActive: position == .back,
            is4k60UnsupportedMode: is4k60UnsupportedMode,
            primaryGdcEnabled: true,
            shadowGdcEnabled: true,
            wideLutCached: true,
            pairSkewUs: 800,
            primaryFrameCount: 30,
            shadowFrameCount: 27,
            primaryMeanLuma: primaryMeanLuma,
            diagnosticMessage: nil
        )
    }

    func testEsperCapturedYPlaneEstimateMeanLuma() {
        let darkPlane = EsperCapturedYPlane(
            data: Data(repeating: 14, count: 64 * 64),
            width: 64,
            height: 64,
            stride: 64,
            hostUs: 1_000,
            intrinsics: .zero
        )
        XCTAssertEqual(darkPlane.estimateMeanLuma(), 14)

        var paddedBytes = Data(repeating: 255, count: 32 * 40)
        for row in 0..<32 {
            let start = row * 40
            for col in 0..<32 {
                paddedBytes[start + col] = 180
            }
        }
        let paddedPlane = EsperCapturedYPlane(
            data: paddedBytes,
            width: 32,
            height: 32,
            stride: 40,
            hostUs: 2_000,
            intrinsics: .zero
        )
        XCTAssertEqual(paddedPlane.estimateMeanLuma(), 180)

        let emptyPlane = EsperCapturedYPlane(
            data: Data(),
            width: 32,
            height: 32,
            stride: 32,
            hostUs: 3_000,
            intrinsics: .zero
        )
        XCTAssertNil(emptyPlane.estimateMeanLuma())
    }

    func testSceneGuidanceVerified3DPlanar2DAndWarmupStates() {
        let nilGuidance = EsperSceneGuidance.evaluate(
            snapshot: nil,
            isFlippingCamera: false,
            isSessionInterrupted: false
        )
        XCTAssertEqual(nilGuidance.kind, .checkingScene)
        XCTAssertEqual(nilGuidance.tone, .neutral)
        XCTAssertTrue(nilGuidance.showsSpinner)

        let rear3D = makeTelemetrySnapshot(position: .back, verdict: "3D_VERIFIED", reason: "3D_VERIFIED")
        let flippingGuidance = EsperSceneGuidance.evaluate(
            snapshot: rear3D,
            isFlippingCamera: true,
            isSessionInterrupted: false
        )
        XCTAssertEqual(flippingGuidance.kind, .checkingScene)

        let interruptedGuidance = EsperSceneGuidance.evaluate(
            snapshot: rear3D,
            isFlippingCamera: false,
            isSessionInterrupted: true
        )
        XCTAssertEqual(interruptedGuidance.kind, .checkingScene)

        let verifiedGuidance = EsperSceneGuidance.evaluate(
            snapshot: rear3D,
            isFlippingCamera: false,
            isSessionInterrupted: false
        )
        XCTAssertEqual(verifiedGuidance.kind, .verified3D)
        XCTAssertEqual(verifiedGuidance.tone, .verified3D)
        XCTAssertEqual(verifiedGuidance.pillTitle, "3D Scene")
        XCTAssertNil(verifiedGuidance.actionHint)

        let planarRear = makeTelemetrySnapshot(position: .back, verdict: "PLANAR_CONSISTENT", reason: "PLANAR_CONSISTENT")
        let planarGuidance = EsperSceneGuidance.evaluate(
            snapshot: planarRear,
            isFlippingCamera: false,
            isSessionInterrupted: false
        )
        XCTAssertEqual(planarGuidance.kind, .planar2D)
        XCTAssertEqual(planarGuidance.tone, .planar2D)
        XCTAssertEqual(planarGuidance.pillTitle, "2D Surface Detected")
        XCTAssertNil(planarGuidance.actionHint)
        XCTAssertTrue(planarGuidance.detailExplanation.contains(">3 m"))
    }

    func testSceneGuidanceRearUnobservableDiagnostics() {
        let darkSnap = makeTelemetrySnapshot(
            position: .back,
            verdict: "INCONCLUSIVE",
            reason: "INSUFFICIENT_OBSERVABILITY",
            captureStatus: .unobservableLowSignal,
            imuRotMeanUrps: 15_000,
            primaryMeanLuma: 18
        )
        let darkGuidance = EsperSceneGuidance.evaluate(snapshot: darkSnap, isFlippingCamera: false, isSessionInterrupted: false)
        XCTAssertEqual(darkGuidance.kind, .tooDark)
        XCTAssertEqual(darkGuidance.tone, .unobservable)
        XCTAssertEqual(darkGuidance.pillTitle, "Too Dark")
        XCTAssertEqual(darkGuidance.actionHint, "Move to a brighter area")

        let motionSnap = makeTelemetrySnapshot(
            position: .back,
            verdict: "INCONCLUSIVE",
            reason: "INSUFFICIENT_OBSERVABILITY",
            captureStatus: .unobservableLowSignal,
            imuRotMeanUrps: 600_000,
            primaryMeanLuma: 140
        )
        let motionGuidance = EsperSceneGuidance.evaluate(snapshot: motionSnap, isFlippingCamera: false, isSessionInterrupted: false)
        XCTAssertEqual(motionGuidance.kind, .holdSteady)
        XCTAssertEqual(motionGuidance.pillTitle, "Hold Steady")

        let wallSnap = makeTelemetrySnapshot(
            position: .back,
            verdict: "INCONCLUSIVE",
            reason: "INSUFFICIENT_OBSERVABILITY",
            captureStatus: .unobservableLowSignal,
            imuRotMeanUrps: 15_000,
            primaryMeanLuma: 140
        )
        let wallGuidance = EsperSceneGuidance.evaluate(snapshot: wallSnap, isFlippingCamera: false, isSessionInterrupted: false)
        XCTAssertEqual(wallGuidance.kind, .lowVisibility)
        XCTAssertEqual(wallGuidance.pillTitle, "Low Visibility")
        XCTAssertEqual(wallGuidance.actionHint, "Gently move phone or aim at detail")

        let farSnap = makeTelemetrySnapshot(
            position: .back,
            verdict: "INCONCLUSIVE",
            reason: "FAR_OR_BORDERLINE_PARALLAX",
            captureStatus: .valid
        )
        let farGuidance = EsperSceneGuidance.evaluate(snapshot: farSnap, isFlippingCamera: false, isSessionInterrupted: false)
        XCTAssertEqual(farGuidance.kind, .subjectTooFar)
        XCTAssertEqual(farGuidance.pillTitle, "Subject Too Far")
    }

    func testSceneGuidanceFrontAndHardwareEdgeStates() {
        let frontDarkRoom = makeTelemetrySnapshot(
            position: .front,
            verdict: "INCONCLUSIVE",
            reason: "LOW_VALID_DEPTH",
            captureStatus: .unobservableLowSignal,
            imuRotMeanUrps: 10_000,
            primaryMeanLuma: 0
        )
        let frontLowDepth = EsperSceneGuidance.evaluate(snapshot: frontDarkRoom, isFlippingCamera: false, isSessionInterrupted: false)
        XCTAssertEqual(frontLowDepth.kind, .outOfDepthRange)
        XCTAssertEqual(frontLowDepth.pillTitle, "Out of Depth Range")

        let frontFar = makeTelemetrySnapshot(
            position: .front,
            verdict: "INCONCLUSIVE",
            reason: "BORDERLINE_DEPTH",
            captureStatus: .valid,
            tdMedianMm: 2_600
        )
        XCTAssertEqual(
            EsperSceneGuidance.evaluate(snapshot: frontFar, isFlippingCamera: false, isSessionInterrupted: false).pillTitle,
            "Too Far Away"
        )

        let frontUnclear = makeTelemetrySnapshot(
            position: .front,
            verdict: "INCONCLUSIVE",
            reason: "BORDERLINE_DEPTH",
            captureStatus: .valid,
            tdMedianMm: 900
        )
        XCTAssertEqual(
            EsperSceneGuidance.evaluate(snapshot: frontUnclear, isFlippingCamera: false, isSessionInterrupted: false).kind,
            .depthUnclear
        )

        let thermalSnap = makeTelemetrySnapshot(
            position: .back,
            verdict: "INCONCLUSIVE",
            reason: "STATUS_SENSOR_BLOCKED_OR_DROPPED",
            captureStatus: .sensorBlockedOrDropped,
            thermalStateLabel: "CRITICAL_PAUSED"
        )
        XCTAssertEqual(
            EsperSceneGuidance.evaluate(snapshot: thermalSnap, isFlippingCamera: false, isSessionInterrupted: false).kind,
            .thermalPaused
        )

        let blockedSnap = makeTelemetrySnapshot(
            position: .back,
            verdict: "INCONCLUSIVE",
            reason: "STATUS_SENSOR_BLOCKED_OR_DROPPED",
            captureStatus: .sensorBlockedOrDropped,
            thermalStateLabel: "NOMINAL"
        )
        XCTAssertEqual(
            EsperSceneGuidance.evaluate(snapshot: blockedSnap, isFlippingCamera: false, isSessionInterrupted: false).kind,
            .lensBlocked
        )

        let skewSnap = makeTelemetrySnapshot(
            position: .back,
            verdict: "INCONCLUSIVE",
            reason: "STATUS_CLOCK_SKEW_EXCEEDED",
            captureStatus: .clockSkewExceeded
        )
        XCTAssertEqual(
            EsperSceneGuidance.evaluate(snapshot: skewSnap, isFlippingCamera: false, isSessionInterrupted: false).kind,
            .holdSteady
        )

        let gdcSnap = makeTelemetrySnapshot(
            position: .back,
            verdict: "INCONCLUSIVE",
            reason: "ULTRAWIDE_GDC_DISABLED",
            captureStatus: .valid
        )
        XCTAssertEqual(
            EsperSceneGuidance.evaluate(snapshot: gdcSnap, isFlippingCamera: false, isSessionInterrupted: false).kind,
            .calibrating
        )

        let fourK60Snap = makeTelemetrySnapshot(
            position: .back,
            verdict: "INCONCLUSIVE",
            reason: "STATUS_UNSUPPORTED_CAPTURE_MODE",
            captureStatus: .unsupportedCaptureMode,
            is4k60UnsupportedMode: true
        )
        XCTAssertEqual(
            EsperSceneGuidance.evaluate(snapshot: fourK60Snap, isFlippingCamera: false, isSessionInterrupted: false).kind,
            .unsupportedMode
        )

        let noHwSnap = makeTelemetrySnapshot(
            position: .back,
            verdict: "INCONCLUSIVE",
            reason: "STATUS_UNAVAILABLE_HARDWARE",
            captureStatus: .unavailableHardware
        )
        XCTAssertEqual(
            EsperSceneGuidance.evaluate(snapshot: noHwSnap, isFlippingCamera: false, isSessionInterrupted: false).kind,
            .unavailableHardware
        )
    }

    func testAnalysisCoalescerDropsOldestZeroizesOverwrittenPayloadAndRunsNewest() {
        final class State: @unchecked Sendable {
            let lock = NSLock()
            var executed: [Int] = []
            var evicted: [Int] = []
            var job1Done: (@Sendable () -> Void)?
        }

        let coalescer = EsperAnalysisCoalescer()
        let state = State()
        let job1Started = expectation(description: "job 1 started")
        let job2Evicted = expectation(description: "job 2 evicted immediately")
        let job3Finished = expectation(description: "job 3 finished")

        coalescer.submit(
            position: .back,
            endUs: 1_000_000,
            onEvict: {
                state.lock.lock()
                state.evicted.append(1)
                state.lock.unlock()
            },
            execute: { done in
                state.lock.lock()
                state.executed.append(1)
                state.job1Done = done
                state.lock.unlock()
                job1Started.fulfill()
            }
        )
        wait(for: [job1Started], timeout: 1.0)

        var overwrittenPlane = EsperCapturedYPlane(
            data: Data(repeating: 0xAB, count: 64),
            width: 8,
            height: 8,
            stride: 8,
            hostUs: 2_000_000,
            intrinsics: .zero
        )
        final class PlaneBox: @unchecked Sendable {
            var plane: EsperCapturedYPlane
            init(_ plane: EsperCapturedYPlane) { self.plane = plane }
        }
        let job2Box = PlaneBox(overwrittenPlane)
        overwrittenPlane = EsperCapturedYPlane(
            data: Data(),
            width: 0,
            height: 0,
            stride: 0,
            hostUs: 0,
            intrinsics: .zero
        )

        coalescer.submit(
            position: .back,
            endUs: 2_000_000,
            onEvict: {
                job2Box.plane.zeroize()
                state.lock.lock()
                state.evicted.append(2)
                state.lock.unlock()
                job2Evicted.fulfill()
            },
            execute: { done in
                state.lock.lock()
                state.executed.append(2)
                state.lock.unlock()
                done()
            }
        )

        coalescer.submit(
            position: .back,
            endUs: 3_000_000,
            onEvict: {
                state.lock.lock()
                state.evicted.append(3)
                state.lock.unlock()
            },
            execute: { done in
                state.lock.lock()
                state.executed.append(3)
                state.lock.unlock()
                done()
                job3Finished.fulfill()
            }
        )

        // Job 2 must be evicted and zeroized immediately when job 3 arrives.
        wait(for: [job2Evicted], timeout: 1.0)
        XCTAssertTrue(job2Box.plane.data.isEmpty)

        state.lock.lock()
        let finishJob1 = state.job1Done
        state.job1Done = nil
        state.lock.unlock()
        finishJob1?()

        wait(for: [job3Finished], timeout: 1.0)
        state.lock.lock()
        let executed = state.executed
        let evicted = state.evicted
        state.lock.unlock()
        XCTAssertEqual(executed, [1, 3])
        XCTAssertEqual(evicted, [2])
    }

    func testAwaitPreShutterAnalysisBarrierFastPathWaitsPreShutterAndIgnoresPostShutter() async {
        let controller = EsperCaptureController()
        let engine = controller.engine
        engine.activeCameraPosition = .back

        let shutterUs: UInt64 = 5_000_000
        let preShutterLeaf0 = EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: 4_500_000)

        // 1. Fast path: fresh pre-shutter entry already exists -> returns immediately.
        engine.pushFinalizedLeaf0(preShutterLeaf0, hostEndUs: 4_500_000)
        let fastStartNs = EsperCaptureController.currentHostTimeNs()
        await controller.awaitPreShutterAnalysisIfNeeded(shutterUs: shutterUs, expectedFacing: .back, maxWaitSeconds: 0.40)
        let fastElapsedMs = Double(EsperCaptureController.currentHostTimeNs() &- fastStartNs) / 1_000_000.0
        XCTAssertLessThan(fastElapsedMs, 80.0)

        // 2. Empty ring buffer + in-flight pre-shutter job (endUs <= shutterUs) -> waits and binds.
        engine.clearLeaf0RingBuffer()
        controller.analysisCoalescer.submit(
            position: .back,
            endUs: 4_800_000,
            onEvict: {},
            execute: { done in
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.06) {
                    engine.pushFinalizedLeaf0(preShutterLeaf0, hostEndUs: 4_800_000)
                    done()
                }
            }
        )
        await controller.awaitPreShutterAnalysisIfNeeded(shutterUs: shutterUs, expectedFacing: .back, maxWaitSeconds: 0.40)
        let bound = engine.latestLeaf0Entry(beforeHostUs: shutterUs, expectedFacing: .back)
        XCTAssertEqual(bound?.hostEndUs, 4_800_000)

        // 3. Empty ring buffer + only post-shutter job (endUs > shutterUs) -> returns immediately without waiting/binding.
        engine.clearLeaf0RingBuffer()
        let postFinished = expectation(description: "post-shutter job finishes")
        controller.analysisCoalescer.submit(
            position: .back,
            endUs: 5_200_000,
            onEvict: {},
            execute: { done in
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.20) {
                    engine.pushFinalizedLeaf0(preShutterLeaf0, hostEndUs: 5_200_000)
                    done()
                    postFinished.fulfill()
                }
            }
        )
        let postStartNs = EsperCaptureController.currentHostTimeNs()
        await controller.awaitPreShutterAnalysisIfNeeded(shutterUs: shutterUs, expectedFacing: .back, maxWaitSeconds: 0.40)
        let postElapsedMs = Double(EsperCaptureController.currentHostTimeNs() &- postStartNs) / 1_000_000.0
        XCTAssertLessThan(postElapsedMs, 100.0)
        XCTAssertNil(engine.latestLeaf0Entry(beforeHostUs: shutterUs, expectedFacing: .back))
        await fulfillment(of: [postFinished], timeout: 1.0)
    }

    func testLiveTelemetrySnapshotFreshnessAndControllerExpiry() {
        let controller = EsperCaptureController()
        let nowUs = EsperCaptureController.currentHostTimeUs()

        let exactBoundarySnap = makeTelemetrySnapshot(
            position: .back,
            verdict: "3D_VERIFIED",
            reason: "NONPLANAR_GEOMETRY",
            captureStatus: .valid
        )
        let freshAtExact = EsperLiveTelemetrySnapshot(
            decodedLeaf0: exactBoundarySnap.decodedLeaf0,
            deviceModel: exactBoundarySnap.deviceModel,
            position: .back,
            lensPair: .wUw,
            zoomFactor: 1.0,
            hardwareCost: 0.5,
            thermalStateLabel: "NOMINAL",
            schedulerPhase: "WINDOW_FINALIZE",
            imuSampleCount: 100,
            imuRotMeanUrps: 1_000,
            imuExcessSkewUs: 100,
            isMultiCamActive: true,
            is4k60UnsupportedMode: false,
            pairSkewUs: 1_000,
            hostEndUs: 10_000_000
        )
        XCTAssertTrue(EsperCaptureController.isSnapshotFresh(freshAtExact, atHostUs: 12_500_000))
        XCTAssertFalse(EsperCaptureController.isSnapshotFresh(freshAtExact, atHostUs: 12_500_001))
        XCTAssertFalse(EsperCaptureController.isSnapshotFresh(freshAtExact, atHostUs: 9_999_999))

        let liveFresh = EsperLiveTelemetrySnapshot(
            decodedLeaf0: exactBoundarySnap.decodedLeaf0,
            deviceModel: exactBoundarySnap.deviceModel,
            position: .back,
            lensPair: .wUw,
            zoomFactor: 1.0,
            hardwareCost: 0.5,
            thermalStateLabel: "NOMINAL",
            schedulerPhase: "WINDOW_FINALIZE",
            imuSampleCount: 100,
            imuRotMeanUrps: 1_000,
            imuExcessSkewUs: 100,
            isMultiCamActive: true,
            is4k60UnsupportedMode: false,
            pairSkewUs: 1_000,
            hostEndUs: nowUs
        )
        controller.setLatestLiveSnapshotForTesting(liveFresh)
        XCTAssertEqual(controller.evaluateCurrentLiveTelemetry().decodedLeaf0.eval.verdict, "3D_VERIFIED")

        let liveStale = EsperLiveTelemetrySnapshot(
            decodedLeaf0: exactBoundarySnap.decodedLeaf0,
            deviceModel: exactBoundarySnap.deviceModel,
            position: .back,
            lensPair: .wUw,
            zoomFactor: 1.0,
            hardwareCost: 0.5,
            thermalStateLabel: "NOMINAL",
            schedulerPhase: "WINDOW_FINALIZE",
            imuSampleCount: 100,
            imuRotMeanUrps: 1_000,
            imuExcessSkewUs: 100,
            isMultiCamActive: true,
            is4k60UnsupportedMode: false,
            pairSkewUs: 1_000,
            hostEndUs: nowUs > 3_000_000 ? (nowUs - 3_000_000) : 0
        )
        controller.setLatestLiveSnapshotForTesting(liveStale)
        let expiredSnap = controller.evaluateCurrentLiveTelemetry()
        XCTAssertNotEqual(expiredSnap.decodedLeaf0.eval.verdict, "3D_VERIFIED")
        XCTAssertTrue(expiredSnap.diagnosticMessage?.contains("stale") == true)
    }

    func testPhotoFallbackTelemetryContextHonestStatuses() async throws {
        let engine = EsperCaptureEngine()
        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)

        let tempBase = FileManager.default.temporaryDirectory
            .appendingPathComponent("FallbackContextTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempBase, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempBase) }

        func captureAndVerify(name: String) async throws -> DecodedLeaf0Report {
            let url = tempBase.appendingPathComponent(name)
            _ = try engine.capturePhoto(
                signer: signer,
                tMin: tMin,
                outputURL: url,
                rawJpegBytes: rawJpeg
            )
            let report = await EsperCore.verify(at: url, allowTestRoots: true)
            return try XCTUnwrap(report.latestLeaf0)
        }

        // 1. Default absent hardware -> UNAVAILABLE_HARDWARE (1).
        engine.activeCameraPosition = .back
        engine.updatePhotoFallbackContext(.unavailable)
        let noHwRear = try await captureAndVerify(name: "no_hw_rear.jpg")
        XCTAssertEqual(noHwRear.captureStatusCode, EsperCaptureStatus.unavailableHardware.rawValue)

        // 2. Active Rear MultiCam with empty/stale ring buffer -> SENSOR_BLOCKED_OR_DROPPED (3).
        engine.updatePhotoFallbackContext(
            EsperCaptureEngine.PhotoFallbackTelemetryContext(
                hardwareMultiCamAvailable: true,
                multiCamSupportedMode: true,
                lensPair: .wUw,
                zoomD10: 10,
                trueDepthAvailable: false
            )
        )
        let activeRearMiss = try await captureAndVerify(name: "active_rear_miss.jpg")
        XCTAssertEqual(activeRearMiss.captureStatusCode, EsperCaptureStatus.sensorBlockedOrDropped.rawValue)
        XCTAssertEqual(activeRearMiss.eval.verdict, "INCONCLUSIVE")

        // 3. Rear 4K60 unsupported mode -> UNSUPPORTED_CAPTURE_MODE (2).
        engine.updatePhotoFallbackContext(
            EsperCaptureEngine.PhotoFallbackTelemetryContext(
                hardwareMultiCamAvailable: true,
                multiCamSupportedMode: false,
                lensPair: .wUw,
                zoomD10: 10,
                trueDepthAvailable: false
            )
        )
        let rear4k60 = try await captureAndVerify(name: "rear_4k60.jpg")
        XCTAssertEqual(rear4k60.captureStatusCode, EsperCaptureStatus.unsupportedCaptureMode.rawValue)
        XCTAssertEqual(rear4k60.eval.verdict, "INCONCLUSIVE")

        // 4. Active Front TrueDepth with empty/stale ring buffer -> SENSOR_BLOCKED_OR_DROPPED (3).
        engine.activeCameraPosition = .front
        engine.updatePhotoFallbackContext(
            EsperCaptureEngine.PhotoFallbackTelemetryContext(
                hardwareMultiCamAvailable: false,
                multiCamSupportedMode: true,
                lensPair: .none,
                zoomD10: 10,
                trueDepthAvailable: true
            )
        )
        let activeFrontMiss = try await captureAndVerify(name: "active_front_miss.jpg")
        XCTAssertEqual(activeFrontMiss.captureStatusCode, EsperCaptureStatus.sensorBlockedOrDropped.rawValue)
        XCTAssertEqual(activeFrontMiss.eval.verdict, "INCONCLUSIVE")
    }

    // MARK: - Unified Still Photo Pipeline & Pre-Flash Leaf 0 Retention Tests

    func testStillPhotoShutterTimestampPrefersPreCaptureWhenFlashFired() {
        let preCaptureNs: UInt64 = 10_000_000_000
        let postStrobePhotoNs: UInt64 = 11_723_000_000
        let fallbackNs: UInt64 = 11_750_000_000

        // Flash fired: must bind to pre-capture timestamp even when photo timestamp is 1.723 s later.
        let flashTs = EsperStillPhotoPipeline.resolveStillShutterTimestampNs(
            preCaptureHostNs: preCaptureNs,
            photoTimestampNs: postStrobePhotoNs,
            resolvedFlashEnabled: true,
            fallbackHostNs: fallbackNs
        )
        XCTAssertEqual(flashTs, preCaptureNs)

        // Flash did not fire: prefer photo timestamp when valid, else fallback host time.
        let noFlashTs = EsperStillPhotoPipeline.resolveStillShutterTimestampNs(
            preCaptureHostNs: preCaptureNs,
            photoTimestampNs: postStrobePhotoNs,
            resolvedFlashEnabled: false,
            fallbackHostNs: fallbackNs
        )
        XCTAssertEqual(noFlashTs, postStrobePhotoNs)

        let noFlashFallbackTs = EsperStillPhotoPipeline.resolveStillShutterTimestampNs(
            preCaptureHostNs: preCaptureNs,
            photoTimestampNs: nil,
            resolvedFlashEnabled: false,
            fallbackHostNs: fallbackNs
        )
        XCTAssertEqual(noFlashFallbackTs, fallbackNs)
    }

    func testPhotoCaptureDelegateMetadataCompletionReportsFlashEnabledOnce() {
        let payload = Data([0xFF, 0xD8, 0xFF, 0xD9])
        let ts = CMTime(value: 2000, timescale: 1000)

        var flashOnCount = 0
        var flashOnValue: Bool?
        let delegateOn = EsperPhotoCaptureDelegate(withMetadataCompletion: { result in
            flashOnCount += 1
            if case .success(let meta) = result {
                flashOnValue = meta.flashEnabled
            }
        })
        delegateOn.deliverProcessedPhotoForTesting(data: payload, timestamp: ts, flashEnabled: true)
        delegateOn.deliverCaptureFinishedForTesting(error: NSError(domain: "org.esper.test", code: -1))
        XCTAssertEqual(flashOnCount, 1)
        XCTAssertEqual(flashOnValue, true)

        var flashOffCount = 0
        var flashOffValue: Bool?
        let delegateOff = EsperPhotoCaptureDelegate(withMetadataCompletion: { result in
            flashOffCount += 1
            if case .success(let meta) = result {
                flashOffValue = meta.flashEnabled
            }
        })
        delegateOff.deliverProcessedPhotoForTesting(data: payload, timestamp: ts, flashEnabled: false)
        delegateOff.deliverCaptureFinishedForTesting(error: NSError(domain: "org.esper.test", code: -2))
        XCTAssertEqual(flashOffCount, 1)
        XCTAssertEqual(flashOffValue, false)
    }

    func testPhotoCaptureDelegateFiresWillCaptureOnceBeforePhotoDelivery() {
        final class EventLog: @unchecked Sendable {
            private let lock = NSLock()
            var willCaptureCount = 0
            var completionCount = 0
            var events: [String] = []
            var flashEnabled: Bool?

            func recordWillCapture() {
                lock.lock()
                willCaptureCount += 1
                events.append("willCapture")
                lock.unlock()
            }

            func recordCompletion(flashEnabled: Bool?) {
                lock.lock()
                completionCount += 1
                events.append("completion")
                self.flashEnabled = flashEnabled
                lock.unlock()
            }
        }

        let log = EventLog()
        let delegate = EsperPhotoCaptureDelegate(
            withMetadataCompletion: { result in
                if case .success(let meta) = result {
                    log.recordCompletion(flashEnabled: meta.flashEnabled)
                } else {
                    log.recordCompletion(flashEnabled: nil)
                }
            },
            onWillCapture: {
                log.recordWillCapture()
            }
        )

        delegate.deliverWillCaptureForTesting()
        delegate.deliverWillCaptureForTesting()
        XCTAssertEqual(log.willCaptureCount, 1)
        XCTAssertEqual(log.completionCount, 0)

        delegate.deliverProcessedPhotoForTesting(
            data: Data([0xFF, 0xD8]),
            timestamp: CMTime(value: 1, timescale: 1),
            flashEnabled: true
        )
        delegate.deliverWillCaptureForTesting()
        delegate.deliverCaptureFinishedForTesting(error: NSError(domain: "org.esper.test", code: -3))

        XCTAssertEqual(log.willCaptureCount, 1)
        XCTAssertEqual(log.completionCount, 1)
        XCTAssertEqual(log.flashEnabled, true)
        XCTAssertEqual(log.events, ["willCapture", "completion"])
    }

    func testLeaf0RingBufferRetainsPreFlashEntryAcrossSlowStrobeCapture() {
        let engine = EsperCaptureEngine()
        engine.activeCameraPosition = .back

        let preFlashUs: UInt64 = 10_000_000
        let preFlashLeaf0 = EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: preFlashUs)
        engine.pushFinalizedLeaf0(preFlashLeaf0, hostEndUs: preFlashUs)

        // Simulate 3 post-shutter 1.0 s windows finalizing during a slow strobe capture.
        for offsetUs: UInt64 in [1_000_000, 2_000_000, 3_000_000] {
            let t = preFlashUs + offsetUs
            engine.pushFinalizedLeaf0(
                EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: t),
                hostEndUs: t
            )
        }

        // Pre-flash entry must still be retained and matched for a shutter pressed 0.9 s after preFlashUs.
        let matched = engine.latestLeaf0Entry(beforeHostUs: 10_900_000, expectedFacing: .back)
        XCTAssertEqual(matched?.hostEndUs, preFlashUs)

        // Freshness bound (`leaf0MaxStaleUs = 2.5 s`) must still reject entries older than 2.5 s.
        let isolated = EsperCaptureEngine()
        isolated.activeCameraPosition = .back
        isolated.pushFinalizedLeaf0(preFlashLeaf0, hostEndUs: preFlashUs)
        XCTAssertNil(isolated.latestLeaf0Entry(beforeHostUs: 12_600_000, expectedFacing: .back))
    }

    // MARK: - Virtual Video Zoom, Hysteresis, Per-Position Flash & One-Handed Zoom Tests

    func testClampedDeviceZoomMapsVirtualSwitchoverBaseZoom() {
        // DualWide / Triple virtual camera (`baseZoom = 0.5`, device zoom starts at 1.0 = 0.5×)
        XCTAssertEqual(
            EsperCameraTransitionState.clampedDeviceZoom(displayZoom: 0.5, baseZoom: 0.5, deviceMinZoom: 1.0, deviceMaxZoom: 10.0, formatMaxZoom: 10.0),
            1.0,
            accuracy: 0.001
        )
        XCTAssertEqual(
            EsperCameraTransitionState.clampedDeviceZoom(displayZoom: 1.0, baseZoom: 0.5, deviceMinZoom: 1.0, deviceMaxZoom: 10.0, formatMaxZoom: 10.0),
            2.0,
            accuracy: 0.001
        )
        XCTAssertEqual(
            EsperCameraTransitionState.clampedDeviceZoom(displayZoom: 2.0, baseZoom: 0.5, deviceMinZoom: 1.0, deviceMaxZoom: 10.0, formatMaxZoom: 10.0),
            4.0,
            accuracy: 0.001
        )
        XCTAssertEqual(
            EsperCameraTransitionState.clampedDeviceZoom(displayZoom: 3.0, baseZoom: 0.5, deviceMinZoom: 1.0, deviceMaxZoom: 10.0, formatMaxZoom: 10.0),
            6.0,
            accuracy: 0.001
        )

        // Non-integer switchover base (`1 / 2.5 = 0.4`)
        XCTAssertEqual(
            EsperCameraTransitionState.clampedDeviceZoom(displayZoom: 0.4, baseZoom: 0.4, deviceMinZoom: 1.0, deviceMaxZoom: 10.0, formatMaxZoom: 10.0),
            1.0,
            accuracy: 0.001
        )
        XCTAssertEqual(
            EsperCameraTransitionState.clampedDeviceZoom(displayZoom: 1.0, baseZoom: 0.4, deviceMinZoom: 1.0, deviceMaxZoom: 10.0, formatMaxZoom: 10.0),
            2.5,
            accuracy: 0.001
        )

        // Upper clamp respects formatMaxZoom
        XCTAssertEqual(
            EsperCameraTransitionState.clampedDeviceZoom(displayZoom: 8.0, baseZoom: 0.5, deviceMinZoom: 1.0, deviceMaxZoom: 15.0, formatMaxZoom: 6.0),
            6.0,
            accuracy: 0.001
        )
    }

    func testRearLensPairHysteresisPreventsBoundaryChatter() {
        // W_UW holds through 0.88x, flips to UW_W below 0.85x.
        XCTAssertEqual(
            RearTelemetryScheduler.selectLensPairWithHysteresis(
                zoomFactor: 0.88,
                currentPair: .wUw,
                hasUltraWide: true,
                hasWide: true,
                hasTelephoto: true
            )?.pairId,
            .wUw
        )
        XCTAssertEqual(
            RearTelemetryScheduler.selectLensPairWithHysteresis(
                zoomFactor: 0.84,
                currentPair: .wUw,
                hasUltraWide: true,
                hasWide: true,
                hasTelephoto: true
            )?.pairId,
            .uwW
        )

        // UW_W holds through 0.95x, flips back to W_UW at >= 1.0x.
        XCTAssertEqual(
            RearTelemetryScheduler.selectLensPairWithHysteresis(
                zoomFactor: 0.95,
                currentPair: .uwW,
                hasUltraWide: true,
                hasWide: true,
                hasTelephoto: true
            )?.pairId,
            .uwW
        )
        XCTAssertEqual(
            RearTelemetryScheduler.selectLensPairWithHysteresis(
                zoomFactor: 1.0,
                currentPair: .uwW,
                hasUltraWide: true,
                hasWide: true,
                hasTelephoto: true
            )?.pairId,
            .wUw
        )

        // Telephoto hysteresis around 3.0x.
        XCTAssertEqual(
            RearTelemetryScheduler.selectLensPairWithHysteresis(
                zoomFactor: 2.91,
                currentPair: .wUw,
                teleSwitchDisplayZoom: 3.0,
                hasUltraWide: true,
                hasWide: true,
                hasTelephoto: true
            )?.pairId,
            .teleW
        )
        XCTAssertEqual(
            RearTelemetryScheduler.selectLensPairWithHysteresis(
                zoomFactor: 2.80,
                currentPair: .teleW,
                teleSwitchDisplayZoom: 3.0,
                hasUltraWide: true,
                hasWide: true,
                hasTelephoto: true
            )?.pairId,
            .teleW
        )
        XCTAssertEqual(
            RearTelemetryScheduler.selectLensPairWithHysteresis(
                zoomFactor: 2.70,
                currentPair: .teleW,
                teleSwitchDisplayZoom: 3.0,
                hasUltraWide: true,
                hasWide: true,
                hasTelephoto: true
            )?.pairId,
            .wUw
        )
    }

    func testFlashPreferencesDefaultFrontOffRearAutoAndPersistPerCamera() {
        var prefs = EsperFlashPreferenceState()
        XCTAssertEqual(prefs.mode(for: .back), .auto)
        XCTAssertEqual(prefs.mode(for: .front), .off)

        prefs.set(.on, for: .front)
        XCTAssertEqual(prefs.mode(for: .back), .auto)
        XCTAssertEqual(prefs.mode(for: .front), .on)

        prefs.set(.off, for: .back)
        XCTAssertEqual(prefs.mode(for: .back), .off)
        XCTAssertEqual(prefs.mode(for: .front), .on)

        let controller = EsperCaptureController()
        XCTAssertEqual(controller.currentFlashMode(), .auto)
        controller.switchCamera()
        XCTAssertEqual(controller.currentFlashMode(), .off)
        controller.flashMode = .on
        controller.switchCamera()
        XCTAssertEqual(controller.currentFlashMode(), .auto)
        controller.switchCamera()
        XCTAssertEqual(controller.currentFlashMode(), .on)
    }

    func testExponentialZoomMathEqualOctaveTravelAndClamping() {
        let z0 = EsperZoomMath.exponentialZoom(baseZoom: 0.5, deltaPoints: 140.0, pointsPerDoubling: 140.0, minZoom: 0.5, maxZoom: 5.0)
        let z1 = EsperZoomMath.exponentialZoom(baseZoom: 1.0, deltaPoints: 140.0, pointsPerDoubling: 140.0, minZoom: 0.5, maxZoom: 5.0)
        let z2 = EsperZoomMath.exponentialZoom(baseZoom: 2.0, deltaPoints: 140.0, pointsPerDoubling: 140.0, minZoom: 0.5, maxZoom: 5.0)
        XCTAssertEqual(z0, 1.0, accuracy: 0.001)
        XCTAssertEqual(z1, 2.0, accuracy: 0.001)
        XCTAssertEqual(z2, 4.0, accuracy: 0.001)

        // Symmetric downward drag halves zoom.
        XCTAssertEqual(
            EsperZoomMath.exponentialZoom(baseZoom: 2.0, deltaPoints: -140.0, pointsPerDoubling: 140.0, minZoom: 0.5, maxZoom: 5.0),
            1.0,
            accuracy: 0.001
        )

        // Bounds and non-finite guards.
        XCTAssertEqual(
            EsperZoomMath.exponentialZoom(baseZoom: 1.0, deltaPoints: 1000.0, pointsPerDoubling: 140.0, minZoom: 0.5, maxZoom: 5.0),
            5.0,
            accuracy: 0.001
        )
        XCTAssertEqual(
            EsperZoomMath.exponentialZoom(baseZoom: 1.0, deltaPoints: -1000.0, pointsPerDoubling: 140.0, minZoom: 0.5, maxZoom: 5.0),
            0.5,
            accuracy: 0.001
        )
        XCTAssertEqual(
            EsperZoomMath.exponentialZoom(baseZoom: 1.5, deltaPoints: .nan, pointsPerDoubling: 140.0, minZoom: 0.5, maxZoom: 5.0),
            1.5,
            accuracy: 0.001
        )

        // Optical stop detent detection.
        let stops: [CGFloat] = [0.5, 1.0, 2.0, 3.0]
        XCTAssertEqual(EsperZoomMath.crossedOpticalStop(previousZoom: 0.98, newZoom: 1.02, stops: stops), 1.0)
        XCTAssertEqual(EsperZoomMath.crossedOpticalStop(previousZoom: 2.05, newZoom: 1.98, stops: stops), 2.0)
        XCTAssertNil(EsperZoomMath.crossedOpticalStop(previousZoom: 1.1, newZoom: 1.5, stops: stops))
    }

    func testViewfinderFrameGeometryMatchesCropJpegAspectRatios() {
        let iphone15 = CGSize(width: 393, height: 852)

        // Rear 9:16 sensor on iPhone 15
        let rear16x9 = EsperViewfinderFrameGeometry.compute(
            containerSize: iphone15,
            topChromeHeight: 113,
            bottomDeckHeight: 182,
            sensorAspectRatio: 9.0 / 16.0,
            targetAspectRatio: .sixteenNine,
            captureMode: .photo
        )
        XCTAssertFalse(rear16x9.isCropped)
        XCTAssertEqual(rear16x9.cropRect, rear16x9.sensorRect)
        XCTAssertEqual(rear16x9.sensorRect.width, 393, accuracy: 0.01)

        let rear4x3 = EsperViewfinderFrameGeometry.compute(
            containerSize: iphone15,
            topChromeHeight: 113,
            bottomDeckHeight: 182,
            sensorAspectRatio: 9.0 / 16.0,
            targetAspectRatio: .fourThree,
            captureMode: .photo
        )
        XCTAssertTrue(rear4x3.isCropped)
        XCTAssertEqual(rear4x3.cropRect.width, 393, accuracy: 0.01)
        XCTAssertEqual(rear4x3.cropRect.height, 524, accuracy: 0.01)
        XCTAssertEqual(rear4x3.cropRect.width / rear4x3.cropRect.height, 3.0 / 4.0, accuracy: 0.001)
        XCTAssertEqual(rear4x3.cropRect.midY, rear4x3.sensorRect.midY, accuracy: 0.01)

        let rear1x1 = EsperViewfinderFrameGeometry.compute(
            containerSize: iphone15,
            topChromeHeight: 113,
            bottomDeckHeight: 182,
            sensorAspectRatio: 9.0 / 16.0,
            targetAspectRatio: .oneOne,
            captureMode: .photo
        )
        XCTAssertTrue(rear1x1.isCropped)
        XCTAssertEqual(rear1x1.cropRect.width, 393, accuracy: 0.01)
        XCTAssertEqual(rear1x1.cropRect.height, 393, accuracy: 0.01)
        XCTAssertEqual(rear1x1.cropRect.midY, rear1x1.sensorRect.midY, accuracy: 0.01)

        // Video mode ignores photo aspect ratio mask.
        let rearVideo = EsperViewfinderFrameGeometry.compute(
            containerSize: iphone15,
            topChromeHeight: 113,
            bottomDeckHeight: 182,
            sensorAspectRatio: 9.0 / 16.0,
            targetAspectRatio: .oneOne,
            captureMode: .video
        )
        XCTAssertFalse(rearVideo.isCropped)
        XCTAssertEqual(rearVideo.cropRect, rearVideo.sensorRect)

        // Front 3:4 sensor on iPhone 15: 4:3 fills, 16:9 crops left/right symmetrically!
        let front4x3 = EsperViewfinderFrameGeometry.compute(
            containerSize: iphone15,
            topChromeHeight: 113,
            bottomDeckHeight: 182,
            sensorAspectRatio: 3.0 / 4.0,
            targetAspectRatio: .fourThree,
            captureMode: .photo
        )
        XCTAssertFalse(front4x3.isCropped)
        XCTAssertEqual(front4x3.cropRect, front4x3.sensorRect)

        let front1x1 = EsperViewfinderFrameGeometry.compute(
            containerSize: iphone15,
            topChromeHeight: 113,
            bottomDeckHeight: 182,
            sensorAspectRatio: 3.0 / 4.0,
            targetAspectRatio: .oneOne,
            captureMode: .photo
        )
        XCTAssertTrue(front1x1.isCropped)
        XCTAssertEqual(front1x1.cropRect.width, 393, accuracy: 0.01)
        XCTAssertEqual(front1x1.cropRect.height, 393, accuracy: 0.01)

        let front16x9 = EsperViewfinderFrameGeometry.compute(
            containerSize: iphone15,
            topChromeHeight: 113,
            bottomDeckHeight: 182,
            sensorAspectRatio: 3.0 / 4.0,
            targetAspectRatio: .sixteenNine,
            captureMode: .photo
        )
        XCTAssertTrue(front16x9.isCropped)
        XCTAssertEqual(front16x9.cropRect.height, 524, accuracy: 0.01)
        XCTAssertEqual(front16x9.cropRect.width, 524 * (9.0 / 16.0), accuracy: 0.01)
        XCTAssertEqual(front16x9.cropRect.minX, (393 - 524 * (9.0 / 16.0)) * 0.5, accuracy: 0.01)
        XCTAssertEqual(front16x9.cropRect.midX, front16x9.sensorRect.midX, accuracy: 0.01)

        // Small screen iPhone SE stays strictly inside container bounds.
        let iphoneSE = CGSize(width: 375, height: 667)
        let seGeom = EsperViewfinderFrameGeometry.compute(
            containerSize: iphoneSE,
            topChromeHeight: 74,
            bottomDeckHeight: 148,
            sensorAspectRatio: 9.0 / 16.0,
            targetAspectRatio: .fourThree,
            captureMode: .photo
        )
        let seBounds = CGRect(origin: .zero, size: iphoneSE)
        XCTAssertTrue(seBounds.insetBy(dx: -0.01, dy: -0.01).contains(seGeom.sensorRect))
        XCTAssertTrue(seGeom.sensorRect.insetBy(dx: -0.01, dy: -0.01).contains(seGeom.cropRect))
    }

    func testOnboardingPreferencePresentsOnceThenPersists() {
        let suiteName = "org.esper.test.onboarding.\(UUID().uuidString)"
        guard let defaults = UserDefaults(suiteName: suiteName) else {
            XCTFail("Failed to create isolated UserDefaults suite")
            return
        }
        defer {
            defaults.removePersistentDomain(forName: suiteName)
        }

        let pref = EsperOnboardingPreference()
        XCTAssertFalse(pref.hasCompleted(in: defaults))
        XCTAssertTrue(pref.shouldPresentAutomatically(in: defaults))

        pref.markCompleted(in: defaults)
        XCTAssertTrue(pref.hasCompleted(in: defaults))
        XCTAssertFalse(pref.shouldPresentAutomatically(in: defaults))
    }

    // MARK: - Share Archive & Import Validator Tests

    private struct SyntheticZipEntrySpec {
        let name: String
        let payload: Data
        let method: UInt16
        let flags: UInt16
        let crcOverride: UInt32?
        let externalAttributes: UInt32
        let uncompSizeOverride: UInt32?

        init(
            name: String,
            payload: Data,
            method: UInt16 = 0,
            flags: UInt16 = 0x0800,
            crcOverride: UInt32? = nil,
            externalAttributes: UInt32 = 0o100644 << 16,
            uncompSizeOverride: UInt32? = nil
        ) {
            self.name = name
            self.payload = payload
            self.method = method
            self.flags = flags
            self.crcOverride = crcOverride
            self.externalAttributes = externalAttributes
            self.uncompSizeOverride = uncompSizeOverride
        }
    }

    private func buildSyntheticZip(entries: [SyntheticZipEntrySpec]) throws -> Data {
        func append16(_ d: inout Data, _ v: UInt16) {
            withUnsafeBytes(of: v.littleEndian) { d.append(contentsOf: $0) }
        }
        func append32(_ d: inout Data, _ v: UInt32) {
            withUnsafeBytes(of: v.littleEndian) { d.append(contentsOf: $0) }
        }

        var archive = Data()
        var centralDir = Data()
        for entry in entries {
            let nameData = Data(entry.name.utf8)
            let localOffset = UInt32(archive.count)
            let storedBytes: Data
            if entry.method == 8 {
                var compressed = Data()
                let filter = try OutputFilter(.compress, using: .zlib) { chunk in
                    if let chunk { compressed.append(chunk) }
                }
                try filter.write(entry.payload)
                try filter.finalize()
                storedBytes = compressed
            } else {
                storedBytes = entry.payload
            }
            let crc = entry.crcOverride ?? EsperCRC32.compute(entry.payload)
            let uncompSize = entry.uncompSizeOverride ?? UInt32(entry.payload.count)
            let compSize = UInt32(storedBytes.count)

            append32(&archive, 0x0403_4B50)
            append16(&archive, 20)
            append16(&archive, entry.flags)
            append16(&archive, entry.method)
            append16(&archive, 0)
            append16(&archive, 0)
            append32(&archive, crc)
            append32(&archive, compSize)
            append32(&archive, uncompSize)
            append16(&archive, UInt16(nameData.count))
            append16(&archive, 0)
            archive.append(nameData)
            archive.append(storedBytes)

            append32(&centralDir, 0x0201_4B50)
            append16(&centralDir, 0x0314)
            append16(&centralDir, 20)
            append16(&centralDir, entry.flags)
            append16(&centralDir, entry.method)
            append16(&centralDir, 0)
            append16(&centralDir, 0)
            append32(&centralDir, crc)
            append32(&centralDir, compSize)
            append32(&centralDir, uncompSize)
            append16(&centralDir, UInt16(nameData.count))
            append16(&centralDir, 0)
            append16(&centralDir, 0)
            append16(&centralDir, 0)
            append16(&centralDir, 0)
            append32(&centralDir, entry.externalAttributes)
            append32(&centralDir, localOffset)
            centralDir.append(nameData)
        }

        let cdOffset = UInt32(archive.count)
        archive.append(centralDir)
        append32(&archive, 0x0605_4B50)
        append16(&archive, 0)
        append16(&archive, 0)
        append16(&archive, UInt16(entries.count))
        append16(&archive, UInt16(entries.count))
        append32(&archive, UInt32(centralDir.count))
        append32(&archive, cdOffset)
        append16(&archive, 0)
        return archive
    }

    func testShareArchiveRoundTripPreservesSealedJpegBitIdentically() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper_zip_rt_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 640, height: 480)
        let leaf0 = EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: 1_000_000)
        let signed = try EsperCore.capturePhoto(
            input: PhotoInput(
                jpegBytes: rawJpeg,
                leaf0Cbor: leaf0,
                deviceModel: "iPhone15,4",
                cryptoSuiteId: signer.cryptoSuiteId
            ),
            signer: signer,
            tMin: tMin
        )

        let srcURL = tempDir.appendingPathComponent("Esper_Test.jpg")
        let zipURL = tempDir.appendingPathComponent("Esper_Test.zip")
        try signed.write(to: srcURL)
        try EsperShareArchive.createArchive(for: srcURL, archiveEntryName: "Esper_Test.jpg", to: zipURL)

        let extractDir = tempDir.appendingPathComponent("out", isDirectory: true)
        let preparedURL = try EsperImportValidator.prepareForVerification(sourceURL: zipURL, into: extractDir)
        XCTAssertEqual(preparedURL.pathExtension.lowercased(), "jpg")

        let extractedBytes = try Data(contentsOf: preparedURL)
        XCTAssertEqual(SHA256.hash(data: extractedBytes), SHA256.hash(data: signed))

        let report = await EsperCore.verify(at: preparedURL, allowTestRoots: true, verifyRedacted: true)
        XCTAssertEqual(report.authenticityStatus, "VERIFIED_EXACT")
        XCTAssertEqual(report.mediaClassification, .authentic)
    }

    func testShareArchiveExtractsDeflateCompressedZipAndIgnoresMacOSJunk() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper_zip_deflate_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let jpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 320, height: 240)
        let zipData = try buildSyntheticZip(entries: [
            SyntheticZipEntrySpec(name: "Esper_Photo.jpg", payload: jpeg, method: 8),
            SyntheticZipEntrySpec(name: "__MACOSX/._Esper_Photo.jpg", payload: Data("junk".utf8), method: 0),
            SyntheticZipEntrySpec(name: ".DS_Store", payload: Data("ds".utf8), method: 0)
        ])
        let zipURL = tempDir.appendingPathComponent("deflate.zip")
        try zipData.write(to: zipURL)

        let prepared = try EsperImportValidator.prepareForVerification(sourceURL: zipURL, into: tempDir.appendingPathComponent("out"))
        XCTAssertEqual(prepared.pathExtension.lowercased(), "jpg")
        XCTAssertEqual(try Data(contentsOf: prepared), jpeg)
    }

    func testImportValidatorRejectsUnsupportedAndSpoofedFilesFailClosed() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper_validate_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let outDir = tempDir.appendingPathComponent("out", isDirectory: true)

        // PNG renamed as .jpg
        let fakeJpg = tempDir.appendingPathComponent("spoof.jpg")
        try Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D]).write(to: fakeJpg)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: fakeJpg, into: outDir)) { err in
            XCTAssertEqual(err as? EsperImportError, .unsupportedFileType)
        }

        // HEIC renamed as .mp4
        let fakeMp4 = tempDir.appendingPathComponent("spoof.mp4")
        try Data([0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x68, 0x65, 0x69, 0x63]).write(to: fakeMp4)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: fakeMp4, into: outDir)) { err in
            XCTAssertEqual(err as? EsperImportError, .unsupportedHeic)
        }

        // PDF
        let pdf = tempDir.appendingPathComponent("doc.pdf")
        try Data("%PDF-1.7\nhello".utf8).write(to: pdf)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: pdf, into: outDir)) { err in
            XCTAssertEqual(err as? EsperImportError, .unsupportedFileType)
        }

        // Empty file
        let empty = tempDir.appendingPathComponent("empty.jpg")
        try Data().write(to: empty)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: empty, into: outDir)) { err in
            XCTAssertEqual(err as? EsperImportError, .emptyFile)
        }
    }

    func testShareArchiveRejectsMaliciousOrMalformedZipsFailClosed() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper_zip_neg_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let outDir = tempDir.appendingPathComponent("out", isDirectory: true)
        let jpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 160, height: 120)

        // Path traversal
        let traversalURL = tempDir.appendingPathComponent("traversal.zip")
        try buildSyntheticZip(entries: [
            SyntheticZipEntrySpec(name: "../evil.jpg", payload: jpeg)
        ]).write(to: traversalURL)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: traversalURL, into: outDir))

        // Corrupt CRC-32
        let badCrcURL = tempDir.appendingPathComponent("badcrc.zip")
        try buildSyntheticZip(entries: [
            SyntheticZipEntrySpec(name: "ok.jpg", payload: jpeg, crcOverride: 0xDEAD_BEEF)
        ]).write(to: badCrcURL)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: badCrcURL, into: outDir))

        // Encrypted entry
        let encURL = tempDir.appendingPathComponent("encrypted.zip")
        try buildSyntheticZip(entries: [
            SyntheticZipEntrySpec(name: "ok.jpg", payload: jpeg, flags: 0x0801)
        ]).write(to: encURL)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: encURL, into: outDir))

        // Multiple files
        let multiURL = tempDir.appendingPathComponent("multi.zip")
        try buildSyntheticZip(entries: [
            SyntheticZipEntrySpec(name: "a.jpg", payload: jpeg),
            SyntheticZipEntrySpec(name: "b.jpg", payload: jpeg)
        ]).write(to: multiURL)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: multiURL, into: outDir)) { err in
            XCTAssertEqual(err as? EsperImportError, .multipleFilesInArchive)
        }

        // Empty ZIP
        let emptyZipURL = tempDir.appendingPathComponent("empty.zip")
        try buildSyntheticZip(entries: []).write(to: emptyZipURL)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: emptyZipURL, into: outDir)) { err in
            XCTAssertEqual(err as? EsperImportError, .emptyArchive)
        }

        // ZIP containing spoofed PNG renamed .jpg
        let spoofZipURL = tempDir.appendingPathComponent("spoof.zip")
        try buildSyntheticZip(entries: [
            SyntheticZipEntrySpec(
                name: "spoof.jpg",
                payload: Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D])
            )
        ]).write(to: spoofZipURL)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: spoofZipURL, into: outDir)) { err in
            XCTAssertEqual(err as? EsperImportError, .unsupportedFileType)
        }
    }

    func testStoreVideoMasterPersistsSealedFileAndResolvesByAssetLocalId() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper_video_master_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let storage = EsperStorageManager(baseURL: tempDir.appendingPathComponent("Sessions", isDirectory: true))
        let srcURL = tempDir.appendingPathComponent("incoming.mp4")

        // Minimal ISO BMFF bytes containing an ftyp box followed by a moof box.
        var mp4Bytes = Data()
        mp4Bytes.append(contentsOf: [0x00, 0x00, 0x00, 0x10]) // size 16
        mp4Bytes.append(Data("ftypisom".utf8))
        mp4Bytes.append(contentsOf: [0x00, 0x00, 0x02, 0x00])
        mp4Bytes.append(contentsOf: [0x00, 0x00, 0x00, 0x0C]) // size 12
        mp4Bytes.append(Data("moof".utf8))
        mp4Bytes.append(contentsOf: [0x01, 0x02, 0x03, 0x04])
        try mp4Bytes.write(to: srcURL)

        let masterURL = try storage.storeVideoMaster(from: srcURL)
        storage.registerMaster(masterURL: masterURL, sessionId: nil, assetLocalId: "test-video-asset")

        let resolved = storage.resolveMasterURL(for: nil, assetLocalId: "test-video-asset")
        XCTAssertEqual(resolved, masterURL)
        XCTAssertEqual(try Data(contentsOf: masterURL), mp4Bytes)
    }

    func testImportValidatorRejectsSymlinksAndDeflateSizeMismatchEarly() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper_zip_hardening_\(UUID().uuidString)", isDirectory: true)
        let outDir = tempDir.appendingPathComponent("out", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let targetURL = tempDir.appendingPathComponent("real.jpg")
        try Data([0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01]).write(to: targetURL)
        let symlinkURL = tempDir.appendingPathComponent("link.jpg")
        try FileManager.default.createSymbolicLink(at: symlinkURL, withDestinationURL: targetURL)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: symlinkURL, into: outDir)) { err in
            XCTAssertEqual(err as? EsperImportError, .unsupportedFileType)
        }

        // DEFLATE bomb guard: header declares 16 bytes, compressed stream inflates to 8 KiB.
        let largePayload = Data(repeating: 0x41, count: 8192)
        let mismatchZipURL = tempDir.appendingPathComponent("mismatch.zip")
        try buildSyntheticZip(entries: [
            SyntheticZipEntrySpec(
                name: "bomb.jpg",
                payload: largePayload,
                method: 8,
                uncompSizeOverride: 16
            )
        ]).write(to: mismatchZipURL)
        XCTAssertThrowsError(try EsperImportValidator.prepareForVerification(sourceURL: mismatchZipURL, into: outDir)) { err in
            if case .invalidArchive(let reason) = err as? EsperImportError {
                XCTAssertTrue(reason.contains("exceeds header"), "Unexpected reason: \(reason)")
            } else {
                XCTFail("Expected invalidArchive exceeds header error, got \(err)")
            }
        }
    }

    func testDynamicTelephotoLensSelectionPillsMaxZoomAndLegacyModels() {
        // Telephoto switch threshold scales across 2x (11/12 Pro, XS), 2.5x (12 Pro Max), 3x, 4x, and 5x Pro models.
        let teleFactors: [CGFloat] = [2.0, 2.5, 3.0, 4.0, 5.0]
        for tele in teleFactors {
            XCTAssertEqual(
                RearTelemetryScheduler.selectLensPair(
                    zoomFactor: tele - 0.15,
                    teleSwitchDisplayZoom: tele,
                    hasUltraWide: true,
                    hasWide: true,
                    hasTelephoto: true
                )?.pairId,
                .wUw
            )
            XCTAssertEqual(
                RearTelemetryScheduler.selectLensPair(
                    zoomFactor: tele,
                    teleSwitchDisplayZoom: tele,
                    hasUltraWide: true,
                    hasWide: true,
                    hasTelephoto: true
                )?.pairId,
                .teleW
            )
            XCTAssertEqual(
                RearTelemetryScheduler.selectLensPairWithHysteresis(
                    zoomFactor: tele - 0.20,
                    currentPair: .teleW,
                    teleSwitchDisplayZoom: tele,
                    hasUltraWide: true,
                    hasWide: true,
                    hasTelephoto: true
                )?.pairId,
                .teleW
            )
        }

        // Wide + Telephoto-only (iPhone XS / XS Max): nil at 1x, .teleW at 2x
        XCTAssertNil(
            RearTelemetryScheduler.selectLensPair(
                zoomFactor: 1.0,
                teleSwitchDisplayZoom: 2.0,
                hasUltraWide: false,
                hasWide: true,
                hasTelephoto: true
            )
        )
        XCTAssertEqual(
            RearTelemetryScheduler.selectLensPair(
                zoomFactor: 2.0,
                teleSwitchDisplayZoom: 2.0,
                hasUltraWide: false,
                hasWide: true,
                hasTelephoto: true
            )?.pairId,
            .teleW
        )
        XCTAssertEqual(
            RearTelemetryScheduler.selectLensPairWithHysteresis(
                zoomFactor: 1.80,
                currentPair: .teleW,
                teleSwitchDisplayZoom: 2.0,
                hasUltraWide: false,
                hasWide: true,
                hasTelephoto: true
            )?.pairId,
            .teleW
        )
        XCTAssertNil(
            RearTelemetryScheduler.selectLensPairWithHysteresis(
                zoomFactor: 1.70,
                currentPair: .teleW,
                teleSwitchDisplayZoom: 2.0,
                hasUltraWide: false,
                hasWide: true,
                hasTelephoto: true
            )
        )
        XCTAssertNil(
            RearTelemetryScheduler.selectLensPairWithHysteresis(
                zoomFactor: 1.0,
                currentPair: .teleW,
                teleSwitchDisplayZoom: 2.0,
                hasUltraWide: false,
                hasWide: true,
                hasTelephoto: true
            )
        )

        // Zoom pill deduplication and formatting
        let pills2xPro = EsperCaptureController.buildRearZoomPills(hasUltraWide: true, hasTelephoto: true, teleDisplayFactor: 2.0)
        XCTAssertEqual(pills2xPro.map(\.label), [".5", "1×", "2×"])
        let pills25Pro = EsperCaptureController.buildRearZoomPills(hasUltraWide: true, hasTelephoto: true, teleDisplayFactor: 2.5)
        XCTAssertEqual(pills25Pro.map(\.label), [".5", "1×", "2×", "2.5×"])
        let pills5xPro = EsperCaptureController.buildRearZoomPills(hasUltraWide: true, hasTelephoto: true, teleDisplayFactor: 5.0)
        XCTAssertEqual(pills5xPro.map(\.label), [".5", "1×", "2×", "5×"])
        let pillsNan = EsperCaptureController.buildRearZoomPills(hasUltraWide: true, hasTelephoto: true, teleDisplayFactor: .nan)
        XCTAssertEqual(pillsNan.map(\.label), [".5", "1×", "2×", "3×"])
        XCTAssertEqual(pillsNan.last?.factor, 3.0)
        let pillsSingleLens = EsperCaptureController.buildRearZoomPills(hasUltraWide: false, hasTelephoto: false, teleDisplayFactor: 3.0)
        XCTAssertEqual(pillsSingleLens.map(\.label), ["1×", "2×"])
        let pillsXS = EsperCaptureController.buildRearZoomPills(hasUltraWide: false, hasTelephoto: true, teleDisplayFactor: 2.0)
        XCTAssertEqual(pillsXS.map(\.label), ["1×", "2×"])

        // Dynamic max display zoom
        XCTAssertEqual(EsperCaptureController.maxDisplayZoom(for: .front, teleDisplayFactor: 5.0), 1.0)
        XCTAssertEqual(EsperCaptureController.maxDisplayZoom(for: .back, teleDisplayFactor: 2.0), 5.0)
        XCTAssertEqual(EsperCaptureController.maxDisplayZoom(for: .back, teleDisplayFactor: 3.0), 6.0)
        XCTAssertEqual(EsperCaptureController.maxDisplayZoom(for: .back, teleDisplayFactor: 4.0), 8.0)
        XCTAssertEqual(EsperCaptureController.maxDisplayZoom(for: .back, teleDisplayFactor: 5.0), 10.0)
        XCTAssertEqual(EsperCaptureController.maxDisplayZoom(for: .back, teleDisplayFactor: 10.0), 15.0)

        // Legacy A12 device marketing names
        XCTAssertEqual(EsperDeviceModel.marketingName(for: "iPhone11,2"), "iPhone XS")
        XCTAssertEqual(EsperDeviceModel.marketingName(for: "iPhone11,4"), "iPhone XS Max")
        XCTAssertEqual(EsperDeviceModel.marketingName(for: "iPhone11,6"), "iPhone XS Max")
        XCTAssertEqual(EsperDeviceModel.marketingName(for: "iPhone11,8"), "iPhone XR")
    }

    func testShareCaptionRoutingAndInstructions() {
        let excluded: [String] = [
            "com.apple.UIKit.activity.AirDrop",
            "com.apple.DocumentManagerUICore.SaveToFiles",
            "com.apple.CloudDocsUI.AddToiCloudDrive",
            "com.apple.UIKit.activity.SaveToCameraRoll",
            "com.apple.UIKit.activity.CopyToPasteboard",
            "com.apple.UIKit.activity.Print",
            "com.apple.UIKit.activity.AssignToContact",
        ]
        for rawType in excluded {
            XCTAssertFalse(
                EsperShareMessage.shouldAttachCaption(forActivityTypeRawValue: rawType),
                "Expected caption excluded for \(rawType)"
            )
        }

        let included: [String?] = [
            "com.apple.UIKit.activity.Message",
            "com.apple.UIKit.activity.Mail",
            "net.whatsapp.WhatsApp.ShareExtension",
            "ph.telegra.Telegraph.Share",
            nil,
            "",
        ]
        for rawType in included {
            XCTAssertTrue(
                EsperShareMessage.shouldAttachCaption(forActivityTypeRawValue: rawType),
                "Expected caption included for \(String(describing: rawType))"
            )
        }

        XCTAssertTrue(EsperShareMessage.verificationInstructions.contains("Share → Esper"))
        XCTAssertTrue(
            EsperShareMessage.verificationInstructions.contains("https://esper-project.github.io/EsperCam/#verify-file")
        )
    }

    func testSensorManagerBackgroundSuspendResumeClearsBufferAndRejectsStaleGeneration() {
        let sensors = EsperSensorManager()
        sensors.resetClockAlignment(initialHostTimeNs: 10_000_000_000, initialMotionUptimeNs: 10_000_000_000)

        let accepted = sensors.ingestGyroReading(
            timestampSeconds: 10.01,
            x: 0.1,
            y: 0.0,
            z: 0.0,
            referenceHostTimeNs: 10_010_000_000,
            referenceSystemUptimeNs: 10_010_000_000,
            referenceBracketSpanNs: 20_000
        )
        XCTAssertNotNil(accepted)
        XCTAssertEqual(sensors.getRecentGyroSamples(limit: 10).count, 1)
        XCTAssertEqual(sensors.warmupSnapshot().firstSampleHostUs, 10_010_000)

        // A stale stream generation token must be rejected fail-closed.
        let rejected = sensors.ingestGyroReading(
            timestampSeconds: 10.02,
            x: 0.2,
            y: 0.0,
            z: 0.0,
            expectedGeneration: 999
        )
        XCTAssertNil(rejected)
        XCTAssertEqual(sensors.getRecentGyroSamples(limit: 10).count, 1)

        // Background suspend wipes buffered samples and warmup timestamps.
        sensors.suspendForBackground()
        XCTAssertTrue(sensors.getRecentGyroSamples(limit: 10).isEmpty)
        XCTAssertEqual(sensors.currentClockSkewNs, 0)
        XCTAssertEqual(sensors.warmupSnapshot().streamStartedHostUs, 0)
        XCTAssertNil(sensors.warmupSnapshot().firstSampleHostUs)

        // Foreground resume keeps buffers clean and resets skew state cleanly.
        sensors.resumeFromBackground()
        XCTAssertTrue(sensors.getRecentGyroSamples(limit: 10).isEmpty)
        XCTAssertEqual(sensors.currentClockSkewNs, 0)
        XCTAssertNil(sensors.warmupSnapshot().firstSampleHostUs)
    }

    func testImuWarmupDeferralDefersDuringStartupAndFailsClosedAfterCap() {
        let startUs: UInt64 = 1_000_000
        let warming = EsperImuWarmupSnapshot(
            hardwareAvailable: true,
            streamStartedHostUs: startUs,
            firstSampleHostUs: nil
        )
        XCTAssertTrue(
            EsperCaptureController.shouldDeferWindowAnchorForImuWarmup(
                frameHostUs: startUs + 50_000,
                warmup: warming
            )
        )
        XCTAssertTrue(
            EsperCaptureController.shouldDeferWindowAnchorForImuWarmup(
                frameHostUs: startUs + 299_999,
                warmup: warming
            )
        )
        // Once the 300 ms cap elapses without a sample, stop deferring so missing IMU fails closed.
        XCTAssertFalse(
            EsperCaptureController.shouldDeferWindowAnchorForImuWarmup(
                frameHostUs: startUs + 300_000,
                warmup: warming
            )
        )

        // Once the first post-start sample arrives, anchor immediately.
        let ready = EsperImuWarmupSnapshot(
            hardwareAvailable: true,
            streamStartedHostUs: startUs,
            firstSampleHostUs: startUs + 40_000
        )
        XCTAssertFalse(
            EsperCaptureController.shouldDeferWindowAnchorForImuWarmup(
                frameHostUs: startUs + 40_000,
                warmup: ready
            )
        )

        // Unavailable hardware or nil provider never defers.
        let noHw = EsperImuWarmupSnapshot(
            hardwareAvailable: false,
            streamStartedHostUs: startUs,
            firstSampleHostUs: nil
        )
        XCTAssertFalse(
            EsperCaptureController.shouldDeferWindowAnchorForImuWarmup(
                frameHostUs: startUs + 10_000,
                warmup: noHw
            )
        )
        XCTAssertFalse(
            EsperCaptureController.shouldDeferWindowAnchorForImuWarmup(
                frameHostUs: startUs + 10_000,
                warmup: nil
            )
        )
    }

    func testPipelineHealthMonitorResetForForegroundResume() {
        let monitor = EsperPipelineHealthMonitor(
            policy: EsperPipelineRecoveryPolicy(clockSkewStreakThreshold: 2, maxCameraRebootsPerWindow: 2)
        )
        monitor.setSessionInterrupted(true)
        // Interruption suppresses evaluation.
        let skewSample = EsperWindowHealthSample(
            captureStatus: .clockSkewExceeded,
            facing: .front,
            pairSkewUs: 12_000,
            imuExcessSkewUs: 0,
            imuSampleCount: 100,
            imuHardwareAvailable: true,
            isThermalCritical: false
        )
        XCTAssertEqual(monitor.evaluateWindowHealth(skewSample), .none)

        // Resetting for foreground resume clears interruption, streaks, and in-flight reboot flags.
        monitor.resetForForegroundResume()
        XCTAssertEqual(monitor.evaluateWindowHealth(skewSample), .none) // streak 1/2
        if case .rebootCameraPipeline(let attempt, _, _, let restartSensors, _) = monitor.evaluateWindowHealth(skewSample) {
            XCTAssertEqual(attempt, 1)
            XCTAssertTrue(restartSensors)
        } else {
            XCTFail("Expected rebootCameraPipeline on second skew sample after resetForForegroundResume")
        }

        // Another foreground resume clears isRebootInFlight so future real faults are not suppressed.
        monitor.resetForForegroundResume()
        XCTAssertEqual(monitor.evaluateWindowHealth(skewSample), .none) // streak 1/2
        if case .rebootCameraPipeline(let attempt, _, _, _, _) = monitor.evaluateWindowHealth(skewSample) {
            XCTAssertEqual(attempt, 2)
        } else {
            XCTFail("Expected rebootCameraPipeline attempt 2 after resetForForegroundResume cleared in-flight flag")
        }
    }

    func testTimeWindowFormatterSmartCrossDayAndCrossYearRanges() {
        let locale = Locale(identifier: "en_GB")
        let utc = TimeZone(secondsFromGMT: 0)!
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = utc

        func ms(_ year: Int, _ month: Int, _ day: Int, _ hour: Int, _ minute: Int) -> UInt64 {
            let comps = DateComponents(year: year, month: month, day: day, hour: hour, minute: minute)
            return UInt64((calendar.date(from: comps)!.timeIntervalSince1970 * 1000.0).rounded())
        }

        // Missing both timestamps
        XCTAssertEqual(
            EsperTimeWindowFormatter.formatCapturedWindow(
                tMinMillis: nil,
                tMaxMillis: nil,
                locale: locale,
                timeZone: utc
            ),
            "Time unavailable"
        )

        // Only T_max present
        let onlyMax = EsperTimeWindowFormatter.formatCapturedWindow(
            tMinMillis: nil,
            tMaxMillis: ms(2026, 12, 29, 11, 28),
            locale: locale,
            timeZone: utc
        )
        XCTAssertTrue(onlyMax.contains("29 Dec 2026"), "Unexpected onlyMax: \(onlyMax)")
        XCTAssertTrue(onlyMax.contains("11:28"), "Unexpected onlyMax: \(onlyMax)")
        XCTAssertFalse(onlyMax.contains("–"), "Unexpected range separator: \(onlyMax)")

        // Within 60 s: single date/time
        let shortWin = EsperTimeWindowFormatter.formatCapturedWindow(
            tMinMillis: ms(2026, 12, 29, 11, 28),
            tMaxMillis: ms(2026, 12, 29, 11, 28) + 45_000,
            locale: locale,
            timeZone: utc
        )
        XCTAssertTrue(shortWin.contains("29 Dec 2026"), "Unexpected shortWin: \(shortWin)")
        XCTAssertTrue(shortWin.contains("11:28"), "Unexpected shortWin: \(shortWin)")
        XCTAssertFalse(shortWin.contains("–"), "Unexpected range separator: \(shortWin)")

        // Same day: end shows time only
        let sameDay = EsperTimeWindowFormatter.formatCapturedWindow(
            tMinMillis: ms(2026, 12, 28, 19, 0),
            tMaxMillis: ms(2026, 12, 28, 21, 15),
            locale: locale,
            timeZone: utc
        )
        XCTAssertTrue(sameDay.contains("28 Dec 2026"), "Unexpected sameDay: \(sameDay)")
        XCTAssertTrue(sameDay.contains("19:00"), "Unexpected sameDay: \(sameDay)")
        XCTAssertTrue(sameDay.contains("– 21:15"), "Unexpected sameDay: \(sameDay)")
        XCTAssertEqual(sameDay.components(separatedBy: "28 Dec").count - 1, 1, "Repeated day in \(sameDay)")

        // Next day, same year: start omits year, end includes full date + year
        let nextDay = EsperTimeWindowFormatter.formatCapturedWindow(
            tMinMillis: ms(2026, 12, 28, 19, 0),
            tMaxMillis: ms(2026, 12, 29, 11, 28),
            locale: locale,
            timeZone: utc
        )
        XCTAssertTrue(nextDay.contains("28 Dec"), "Unexpected nextDay: \(nextDay)")
        XCTAssertTrue(nextDay.contains("19:00"), "Unexpected nextDay: \(nextDay)")
        XCTAssertTrue(nextDay.contains("29 Dec 2026"), "Unexpected nextDay: \(nextDay)")
        XCTAssertTrue(nextDay.contains("11:28"), "Unexpected nextDay: \(nextDay)")
        XCTAssertEqual(nextDay.components(separatedBy: "2026").count - 1, 1, "Expected year once in \(nextDay)")

        // Cross-year: both dates include year
        let crossYear = EsperTimeWindowFormatter.formatCapturedWindow(
            tMinMillis: ms(2026, 12, 31, 23, 40),
            tMaxMillis: ms(2027, 1, 1, 0, 15),
            locale: locale,
            timeZone: utc
        )
        XCTAssertTrue(crossYear.contains("31 Dec 2026"), "Unexpected crossYear: \(crossYear)")
        XCTAssertTrue(crossYear.contains("23:40"), "Unexpected crossYear: \(crossYear)")
        XCTAssertTrue(crossYear.contains("1 Jan 2027"), "Unexpected crossYear: \(crossYear)")
        XCTAssertTrue(crossYear.contains("00:15"), "Unexpected crossYear: \(crossYear)")
    }

    func testImportValidatorPreservesOriginalFilenameFromZipAndRawFiles() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("esper_import_name_\(UUID().uuidString)", isDirectory: true)
        let outDir = tempDir.appendingPathComponent("out", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let jpegBytes = Data([0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0xFF, 0xD9])

        // 1. Raw JPEG keeps its original filename.
        let rawURL = tempDir.appendingPathComponent("Holiday_Photo.jpg")
        try jpegBytes.write(to: rawURL)
        let preparedRaw = try EsperImportValidator.prepareForVerificationWithMetadata(sourceURL: rawURL, into: outDir)
        XCTAssertEqual(preparedRaw.originalDisplayName, "Holiday_Photo.jpg")
        XCTAssertTrue(preparedRaw.url.lastPathComponent.hasPrefix("verified_"))

        // 2. ZIP preserves the inner media entry name rather than generating Date().
        let zipURL = tempDir.appendingPathComponent("shared_archive.zip")
        try EsperShareArchive.createArchive(
            for: rawURL,
            archiveEntryName: "Esper_20261229_112800.jpg",
            to: zipURL
        )
        let preparedZip = try EsperImportValidator.prepareForVerificationWithMetadata(sourceURL: zipURL, into: outDir)
        XCTAssertEqual(preparedZip.originalDisplayName, "Esper_20261229_112800.jpg")

        // 3. Staging names, empty values, control chars, and path prefixes sanitize cleanly.
        XCTAssertEqual(
            EsperImportValidator.sanitizedDisplayFilename("verified_ABC123.jpg", fallbackIsPhoto: true),
            "Shared Photo"
        )
        XCTAssertEqual(
            EsperImportValidator.sanitizedDisplayFilename("import_XYZ.mp4", fallbackIsPhoto: false),
            "Shared Video"
        )
        XCTAssertEqual(
            EsperImportValidator.sanitizedDisplayFilename("nested/dir/My\nPhoto.jpg", fallbackIsPhoto: true),
            "MyPhoto.jpg"
        )
        XCTAssertEqual(
            EsperImportValidator.sanitizedDisplayFilename("   ", fallbackIsPhoto: false),
            "Shared Video"
        )
    }
}
