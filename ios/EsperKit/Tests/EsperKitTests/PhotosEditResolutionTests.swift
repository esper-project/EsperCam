import XCTest
@testable import EsperCore
@testable import EsperCapture
@testable import EsperSecurity
@testable import EsperStorage

/// Unit and end-to-end verification tests for Apple Photos non-destructive edit
/// detection, valid-manifest gating, and Edited / Esper Original cycling logic.
final class PhotosEditResolutionTests: XCTestCase {

    // MARK: - EsperPhotosEditResolver Tests

    func testResolveUneditedPhoto() {
        let selection = EsperPhotosEditResolver.resolve(
            resources: [.originalPhoto],
            isPhoto: true
        )
        XCTAssertFalse(selection.hasPhotosEdits)
        XCTAssertNil(selection.editedResourceIndex)
        XCTAssertEqual(selection.originalResourceIndex, 0)
        XCTAssertFalse(selection.needsOnDemandRenderedFallback)
    }

    func testResolveEditedPhotoWithFullSizeAndAdjustments() {
        let selection = EsperPhotosEditResolver.resolve(
            resources: [.originalPhoto, .adjustmentData, .fullSizePhoto],
            isPhoto: true
        )
        XCTAssertTrue(selection.hasPhotosEdits)
        XCTAssertEqual(selection.editedResourceIndex, 2)
        XCTAssertEqual(selection.originalResourceIndex, 0)
        XCTAssertFalse(selection.needsOnDemandRenderedFallback)
    }

    func testResolveEditedPhotoWithAdjustmentsOnlyNeedsFallback() {
        let selection = EsperPhotosEditResolver.resolve(
            resources: [.originalPhoto, .adjustmentData],
            isPhoto: true
        )
        XCTAssertTrue(selection.hasPhotosEdits)
        XCTAssertNil(selection.editedResourceIndex)
        XCTAssertEqual(selection.originalResourceIndex, 0)
        XCTAssertTrue(selection.needsOnDemandRenderedFallback)
    }

    func testResolveUneditedVideo() {
        let selection = EsperPhotosEditResolver.resolve(
            resources: [.originalVideo],
            isPhoto: false
        )
        XCTAssertFalse(selection.hasPhotosEdits)
        XCTAssertNil(selection.editedResourceIndex)
        XCTAssertEqual(selection.originalResourceIndex, 0)
        XCTAssertFalse(selection.needsOnDemandRenderedFallback)
    }

    func testResolveEditedVideo() {
        let selection = EsperPhotosEditResolver.resolve(
            resources: [.originalVideo, .adjustmentData, .fullSizeVideo],
            isPhoto: false
        )
        XCTAssertTrue(selection.hasPhotosEdits)
        XCTAssertEqual(selection.editedResourceIndex, 2)
        XCTAssertEqual(selection.originalResourceIndex, 0)
        XCTAssertFalse(selection.needsOnDemandRenderedFallback)
    }

    // MARK: - EsperVersionedMediaState Gating Tests

    func testVersionedStateEditedEsperPhotoEnablesToggleAndWarning() {
        let state = EsperVersionedMediaState(
            hasPhotosEdits: true,
            editedClassification: .incompatible,
            originalClassification: .authentic
        )
        XCTAssertTrue(state.hasVerifiedEsperOriginal)
        XCTAssertTrue(state.shouldShowTamperedEditWarning(for: .edited))
        XCTAssertFalse(state.shouldShowTamperedEditWarning(for: .original))
    }

    func testVersionedStateEditedNonEsperPhotoHidesToggle() {
        let state = EsperVersionedMediaState(
            hasPhotosEdits: true,
            editedClassification: .incompatible,
            originalClassification: .incompatible
        )
        XCTAssertFalse(state.hasVerifiedEsperOriginal)
        XCTAssertFalse(state.shouldShowTamperedEditWarning(for: .edited))
        XCTAssertFalse(state.shouldShowTamperedEditWarning(for: .original))
    }

    func testVersionedStateEditedPhotoWithTamperedOriginalHidesToggle() {
        let state = EsperVersionedMediaState(
            hasPhotosEdits: true,
            editedClassification: .incompatible,
            originalClassification: .altered
        )
        XCTAssertFalse(state.hasVerifiedEsperOriginal)
        XCTAssertFalse(state.shouldShowTamperedEditWarning(for: .edited))
    }

    func testVersionedStateUneditedAuthenticPhotoHidesToggle() {
        let state = EsperVersionedMediaState(
            hasPhotosEdits: false,
            editedClassification: .authentic,
            originalClassification: .authentic
        )
        XCTAssertFalse(state.hasVerifiedEsperOriginal)
        XCTAssertFalse(state.shouldShowTamperedEditWarning(for: .edited))
    }

    func testVersionedStateEditedRenderStillAuthenticHidesToggle() {
        let state = EsperVersionedMediaState(
            hasPhotosEdits: true,
            editedClassification: .authentic,
            originalClassification: .authentic
        )
        XCTAssertFalse(state.hasVerifiedEsperOriginal)
        XCTAssertFalse(state.shouldShowTamperedEditWarning(for: .edited))
    }

    // MARK: - EsperMediaTypeHelper Tests

    func testMediaTypeHelperPhotoExtensions() {
        let tempDir = FileManager.default.temporaryDirectory
        for ext in ["jpg", "jpeg", "JPG", "heic", "HEIC", "heif", "png", "tif", "tiff", "webp", "dng"] {
            XCTAssertTrue(EsperMediaTypeHelper.isPhotoExtension(ext), "Expected \(ext) to be treated as photo")
            XCTAssertTrue(EsperMediaTypeHelper.isPhotoURL(tempDir.appendingPathComponent("file.\(ext)")))
        }
        for ext in ["mp4", "MP4", "mov", "m4v", "zip", "bin"] {
            XCTAssertFalse(EsperMediaTypeHelper.isPhotoExtension(ext), "Expected \(ext) not to be treated as photo")
            XCTAssertFalse(EsperMediaTypeHelper.isPhotoURL(tempDir.appendingPathComponent("file.\(ext)")))
        }
    }

    // MARK: - End-to-End Signed Original vs Stripped Edited Render Test

    func testEndToEndSignedOriginalVsStrippedEditedRender() async throws {
        let storage = EsperStorageManager()
        let paths = try storage.createSessionPaths()
        let originalURL = paths.sessionDirectory.appendingPathComponent("original.jpg")
        let editedURL = paths.sessionDirectory.appendingPathComponent("edited_markup.jpg")
        defer { try? FileManager.default.removeItem(at: paths.sessionDirectory) }

        let security = EsperSecurityManager()
        let signer = security.createSigner(testMode: true)
        let tMin = try await security.fetchTMinToken(isTestMode: true)

        let engine = EsperCaptureEngine()
        let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 128, height: 128)
        let leaf0 = EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: 1_234_567)
        let signedData = try engine.capturePhoto(
            signer: signer,
            tMin: tMin,
            outputURL: originalURL,
            leaf0Cbor: leaf0,
            rawJpegBytes: rawJpeg
        )
        XCTAssertFalse(signedData.isEmpty)

        // Simulate Apple Photos Markup re-encoding the image and stripping APP11 JUMBF.
        try rawJpeg.write(to: editedURL)

        let originalReport = await EsperCore.verify(at: originalURL, allowTestRoots: true, verifyRedacted: true)
        let editedReport = await EsperCore.verify(at: editedURL, allowTestRoots: true, verifyRedacted: true)

        XCTAssertEqual(originalReport.mediaClassification, .authentic)
        XCTAssertEqual(editedReport.mediaClassification, .incompatible)

        let state = EsperVersionedMediaState(
            hasPhotosEdits: true,
            editedClassification: editedReport.mediaClassification,
            originalClassification: originalReport.mediaClassification
        )
        XCTAssertTrue(state.hasVerifiedEsperOriginal)
        XCTAssertTrue(state.shouldShowTamperedEditWarning(for: .edited))
        XCTAssertFalse(state.shouldShowTamperedEditWarning(for: .original))
    }

    // MARK: - EsperViewerVerticalGestureMath Tests

    func testClassifyVerticalPanDirections() {
        XCTAssertEqual(
            EsperViewerVerticalGestureMath.classifyVerticalPan(
                velocityX: 40,
                velocityY: 300,
                canOpenInfo: true
            ),
            .dismissDown
        )
        XCTAssertEqual(
            EsperViewerVerticalGestureMath.classifyVerticalPan(
                velocityX: 40,
                velocityY: -300,
                canOpenInfo: true
            ),
            .openInfoUp
        )
        XCTAssertEqual(
            EsperViewerVerticalGestureMath.classifyVerticalPan(
                velocityX: 40,
                velocityY: -300,
                canOpenInfo: false
            ),
            .none
        )
        XCTAssertEqual(
            EsperViewerVerticalGestureMath.classifyVerticalPan(
                velocityX: 400,
                velocityY: -120,
                canOpenInfo: true
            ),
            .none
        )
        XCTAssertEqual(
            EsperViewerVerticalGestureMath.classifyVerticalPan(
                velocityX: .nan,
                velocityY: -300,
                canOpenInfo: true
            ),
            .none
        )
        XCTAssertEqual(
            EsperViewerVerticalGestureMath.classifyVerticalPan(
                velocityX: 0,
                velocityY: -.infinity,
                canOpenInfo: true
            ),
            .none
        )
    }

    func testRubberBandUpwardOffsetBoundsAndMonotonicity() {
        XCTAssertEqual(EsperViewerVerticalGestureMath.rubberBandUpwardOffset(translationY: 0), 0)
        XCTAssertEqual(EsperViewerVerticalGestureMath.rubberBandUpwardOffset(translationY: 40), 0)
        XCTAssertEqual(EsperViewerVerticalGestureMath.rubberBandUpwardOffset(translationY: .nan), 0)

        let small = EsperViewerVerticalGestureMath.rubberBandUpwardOffset(translationY: -20, maxLift: 44)
        let medium = EsperViewerVerticalGestureMath.rubberBandUpwardOffset(translationY: -120, maxLift: 44)
        let huge = EsperViewerVerticalGestureMath.rubberBandUpwardOffset(translationY: -10_000, maxLift: 44)

        XCTAssertLessThan(small, 0)
        XCTAssertLessThan(medium, small)
        XCTAssertLessThan(huge, medium)
        XCTAssertGreaterThan(huge, -44.0)
    }

    func testShouldCommitOpenInfoThresholds() {
        XCTAssertTrue(EsperViewerVerticalGestureMath.shouldCommitOpenInfo(translationY: -70, velocityY: -100))
        XCTAssertTrue(EsperViewerVerticalGestureMath.shouldCommitOpenInfo(translationY: -30, velocityY: -600))
        XCTAssertFalse(EsperViewerVerticalGestureMath.shouldCommitOpenInfo(translationY: -18, velocityY: -200))
        XCTAssertFalse(EsperViewerVerticalGestureMath.shouldCommitOpenInfo(translationY: -20, velocityY: -800))
        XCTAssertFalse(EsperViewerVerticalGestureMath.shouldCommitOpenInfo(translationY: 80, velocityY: 500))
        XCTAssertFalse(EsperViewerVerticalGestureMath.shouldCommitOpenInfo(translationY: .nan, velocityY: -800))
    }
}
