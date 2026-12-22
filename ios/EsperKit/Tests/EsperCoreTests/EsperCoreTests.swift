import XCTest
import Foundation
@testable import EsperCore

final class MockHardwareSigner: HardwareSigner {
    private let mldsaSeed = Data(repeating: 0x44, count: 32)

    func publicKeys() -> HardwarePublicKeys {
        let mldsaPub = (try? EsperCore.mldsa65Pubkey(fromSeed: mldsaSeed))
            ?? Data(repeating: 0x03, count: 1952)
        return HardwarePublicKeys(
            p256Compressed: Data(repeating: 0x02, count: 33),
            mldsa65: mldsaPub
        )
    }

    func signerCertificate() -> SignerCertificate {
        SignerCertificate(certType: 0x01, bytes: Data("ESPER-MOCK-CERT:test".utf8))
    }

    func signP256(message: Data) throws -> Data {
        Data(repeating: 0xbb, count: 64)
    }

    func signMldsa65(message: Data) throws -> Data {
        try EsperCore.mldsa65Sign(seed: mldsaSeed, message: message)
    }

    func destroy() throws {
        // Mock destroy
    }
}

final class EsperCoreTests: XCTestCase {
    private func findTestVectorsDir() -> URL {
        var current = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 {
            current = current.deletingLastPathComponent()
            let candidate = current.appendingPathComponent("test-vectors/v1")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return candidate
            }
        }
        let cwdCandidate = URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("test-vectors/v1")
        if FileManager.default.fileExists(atPath: cwdCandidate.path) {
            return cwdCandidate
        }
        fatalError("Could not locate test-vectors/v1 directory")
    }

    func testVersion() {
        XCTAssertEqual(EsperCore.version, "1.0")
        XCTAssertEqual(esperVersion(), "1.0")
    }

    func testCaptureSessionLifecycle() throws {
        let config = SessionConfig(
            profileId: 0x01,
            cryptoSuiteId: 0x0001,
            frameWidth: 1920,
            frameHeight: 1080,
            fps: 30
        )
        let req = try EsperCore.buildTsaRequest(digest: Data(repeating: 0x33, count: 32))
        XCTAssertEqual(req.count, 59)
        XCTAssertThrowsError(try EsperCore.buildTsaRequest(digest: Data(repeating: 0x33, count: 31)))

        let signer = MockHardwareSigner()
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1000)
        let tMinBytes = try EsperCore.buildTestTsaToken(
            digest: Data(repeating: 0xaa, count: 32),
            genTimeUnixMs: nowMs
        )
        let tMin = TimeToken(tokenType: 0x01, bytes: tMinBytes)
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper_core_tests_\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let journalURL = tempDir.appendingPathComponent("session.journal")
        let unsupportedJournalURL = tempDir.appendingPathComponent("session_unsupported_reject.journal")

        let session = try CaptureSession.start(
            config: config,
            signer: signer,
            tMin: tMin,
            journalPath: journalURL.path
        )

        let report = SegmentReport(segmentIndex: 1, durationMs: 1000, isIdr: true)
        XCTAssertThrowsError(
            try session.onMediaSegment(bytes: Data([0xde, 0xad, 0xbe, 0xef]), report: report),
            "onMediaSegment before onInitSegment must fail closed"
        )

        var initSegment = Data()
        var ftypLen = UInt32(16).bigEndian
        initSegment.append(Data(bytes: &ftypLen, count: 4))
        initSegment.append(Data("ftypisom".utf8))
        initSegment.append(Data(repeating: 0, count: 4))
        var moovLen = UInt32(8).bigEndian
        initSegment.append(Data(bytes: &moovLen, count: 4))
        initSegment.append(Data("moov".utf8))
        try session.onInitSegment(bytes: initSegment)

        let status = try session.onMediaSegment(bytes: Data([0xde, 0xad, 0xbe, 0xef]), report: report)
        XCTAssertEqual(status.segmentIndex, 1)

        let summary = try session.stop()
        XCTAssertTrue(summary.complete)

        // Unsupported Suite 0x0003 must fail closed
        let unsupportedConfig = SessionConfig(
            profileId: 0x01,
            cryptoSuiteId: 0x0003,
            frameWidth: 1920,
            frameHeight: 1080,
            fps: 30
        )
        XCTAssertThrowsError(
            try CaptureSession.start(
                config: unsupportedConfig,
                signer: signer,
                tMin: tMin,
                journalPath: unsupportedJournalURL.path
            )
        )
    }

    func testConformanceGoldenSession() {
        let vectorsDir = findTestVectorsDir()
        let goldenURL = vectorsDir.appendingPathComponent("golden_session.mp4")
        XCTAssertTrue(FileManager.default.fileExists(atPath: goldenURL.path), "golden_session.mp4 not found")

        let options = VerifyOptions(allowTestRoots: true, verifyRedacted: true)
        let report = verifyFile(path: goldenURL.path, options: options, decoder: nil)

        XCTAssertEqual(report.authenticityStatus, "VERIFIED_EXACT")
        XCTAssertTrue(report.isVerifiedExact)
        XCTAssertFalse(report.isTampered)
    }

    func testConformanceTamperVariants() throws {
        let vectorsDir = findTestVectorsDir()
        let contents = try FileManager.default.contentsOfDirectory(at: vectorsDir, includingPropertiesForKeys: nil)

        let tamperFiles = contents.filter {
            $0.lastPathComponent.hasPrefix("tamper_") && $0.pathExtension == "mp4"
        }

        XCTAssertGreaterThanOrEqual(tamperFiles.count, 20, "Expected at least 20 tamper variants")

        let options = VerifyOptions(allowTestRoots: true, verifyRedacted: true)
        var testedCount = 0

        for fileURL in tamperFiles {
            let report = verifyFile(path: fileURL.path, options: options, decoder: nil)
            let status = report.authenticityStatus

            XCTAssertTrue(
                status == "TAMPERED_INVALID" || status == "UNVERIFIABLE_NO_MANIFEST",
                "Tamper variant \(fileURL.lastPathComponent) expected TAMPERED_INVALID or UNVERIFIABLE_NO_MANIFEST but got \(status)"
            )
            testedCount += 1
        }

        XCTAssertGreaterThanOrEqual(testedCount, 20)
    }

    func testVerifyStubAsync() async {
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("esper_nonexistent_\(UUID().uuidString).mp4")
        let report = await EsperCore.verify(at: tempURL, allowTestRoots: true)
        XCTAssertEqual(report.authenticityStatus, "TAMPERED_INVALID")
    }

    func testGoldenSessionExposesSegmentLeaf0AndLiveEvaluator() throws {
        let vectorsDir = findTestVectorsDir()
        let goldenURL = vectorsDir.appendingPathComponent("golden_session.mp4")
        let report = verifyFile(
            path: goldenURL.path,
            options: VerifyOptions(allowTestRoots: true, verifyRedacted: true),
            decoder: nil
        )
        let data = try XCTUnwrap(report.reportJson.data(using: .utf8))
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let segmentScorecards = try XCTUnwrap(root["segment_scorecards"] as? [[String: Any]])
        XCTAssertFalse(segmentScorecards.isEmpty, "VerificationReport must include per-segment Leaf 0 reports")
        XCTAssertEqual(report.overallVerdict, "TELEMETRY_ABSENT")
        XCTAssertEqual(report.ruleSetId, "esper-l1-v1")
        XCTAssertTrue(report.isTelemetryAbsent)

        let latest = try XCTUnwrap(report.latestLeaf0)
        XCTAssertLessThanOrEqual(latest.cborLen, UInt32(EsperL1Bridge.maxLeaf0Bytes))
        XCTAssertEqual(latest.extId, 0)
        XCTAssertEqual(latest.eval.verdict, "TELEMETRY_ABSENT")

        // Verify C-ABI Front TrueDepth Leaf 0 creation + stateless evaluation
        let imu = EsperImuWindowMetrics(
            hardwareAvailable: true,
            samplesPresent: true,
            sampleCount: 100,
            meanRotUrps: 50000,
            maxExcessSkewUs: 0
        )
        let flatHalf: [UInt16] = Array(repeating: Float16(0.55).bitPattern, count: 64 * 48)
        let cbor = try XCTUnwrap(
            EsperL1Bridge.processFrontPhoto(
                captureUs: 1_000_000,
                trueDepthAvailable: true,
                trueDepthSupportedMode: true,
                trueDepthDropped: false,
                imuMetrics: imu,
                tdIsFiltered: false,
                tdAccuracyAbs: true,
                tdQualityHigh: true,
                depthSkewUs: 200,
                depthF16: flatHalf,
                depthWidth: 64,
                depthHeight: 48,
                depthStrideElems: 64,
                kDepth: EsperL1Intrinsics(fx: 60.0, fy: 60.0, cx: 32.0, cy: 24.0)
            )
        )
        XCTAssertLessThanOrEqual(cbor.count, EsperL1Bridge.maxLeaf0Bytes)
        let evalC = try XCTUnwrap(EsperL1Bridge.evaluateLeaf0(cbor))
        XCTAssertEqual(evalC.verdictLabel, "PLANAR_CONSISTENT")
        XCTAssertEqual(evalC.tileMap6x4.count, 24)
        let decodedFfi = try EsperCore.decodeLeaf0(cbor)
        XCTAssertEqual(decodedFfi.eval.verdict, "PLANAR_CONSISTENT")
        XCTAssertEqual(decodedFfi.tileMap6x4.count, 24)
    }
}
