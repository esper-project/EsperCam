import Foundation
import EsperCore

/// Selected version displayed when an asset has non-destructive Apple Photos edits
/// alongside an intact, verified Esper original.
public enum EsperPhotoVersionMode: String, Equatable, Sendable {
    case edited
    case original
}

/// Platform-independent mirror of relevant `PHAssetResourceType` values so
/// edit detection and resource selection can be unit tested on macOS.
public enum EsperPhotosResourceKind: Equatable, Sendable {
    case originalPhoto
    case originalVideo
    case pairedVideo
    case fullSizePhoto
    case fullSizeVideo
    case adjustmentData
    case other
}

/// Result of inspecting a `PHAsset`'s resources for non-destructive Apple Photos edits.
public struct EsperPhotosResourceSelection: Equatable, Sendable {
    public let hasPhotosEdits: Bool
    public let editedResourceIndex: Int?
    public let originalResourceIndex: Int?
    public let needsOnDemandRenderedFallback: Bool

    public init(
        hasPhotosEdits: Bool,
        editedResourceIndex: Int?,
        originalResourceIndex: Int?,
        needsOnDemandRenderedFallback: Bool
    ) {
        self.hasPhotosEdits = hasPhotosEdits
        self.editedResourceIndex = editedResourceIndex
        self.originalResourceIndex = originalResourceIndex
        self.needsOnDemandRenderedFallback = needsOnDemandRenderedFallback
    }
}

/// Pure resolver mapping an ordered list of asset resource kinds into edit-detection
/// metadata and edited/original resource indices.
public enum EsperPhotosEditResolver {
    public static func resolve(
        resources: [EsperPhotosResourceKind],
        isPhoto: Bool
    ) -> EsperPhotosResourceSelection {
        let editedResourceIndex: Int?
        if isPhoto {
            editedResourceIndex = resources.firstIndex(of: .fullSizePhoto)
        } else {
            editedResourceIndex = resources.firstIndex(of: .fullSizeVideo)
        }

        let hasAdjustmentData = resources.contains(.adjustmentData)
        let hasPhotosEdits = (editedResourceIndex != nil) || hasAdjustmentData
        let needsOnDemandRenderedFallback = hasAdjustmentData && (editedResourceIndex == nil)

        let originalResourceIndex: Int?
        if isPhoto {
            originalResourceIndex = resources.firstIndex(of: .originalPhoto)
                ?? resources.firstIndex(where: {
                    $0 != .adjustmentData && $0 != .fullSizePhoto && $0 != .fullSizeVideo
                })
        } else {
            originalResourceIndex = resources.firstIndex(of: .originalVideo)
                ?? resources.firstIndex(of: .pairedVideo)
        }

        return EsperPhotosResourceSelection(
            hasPhotosEdits: hasPhotosEdits,
            editedResourceIndex: editedResourceIndex,
            originalResourceIndex: originalResourceIndex,
            needsOnDemandRenderedFallback: needsOnDemandRenderedFallback
        )
    }
}

/// Encapsulates edit-vs-original verification gating so the Edited/Esper Original
/// cycle toggle and red `"Edited in Photos"` warning appear only when an edited
/// render is not authentic AND its untouched original verifies as authentic.
public struct EsperVersionedMediaState: Equatable, Sendable {
    public let hasPhotosEdits: Bool
    public let editedClassification: EsperMediaClassification
    public let originalClassification: EsperMediaClassification?

    public init(
        hasPhotosEdits: Bool,
        editedClassification: EsperMediaClassification,
        originalClassification: EsperMediaClassification?
    ) {
        self.hasPhotosEdits = hasPhotosEdits
        self.editedClassification = editedClassification
        self.originalClassification = originalClassification
    }

    public var hasVerifiedEsperOriginal: Bool {
        hasPhotosEdits
            && editedClassification != .authentic
            && originalClassification == .authentic
    }

    public func shouldShowTamperedEditWarning(for mode: EsperPhotoVersionMode) -> Bool {
        hasVerifiedEsperOriginal && mode == .edited
    }
}

/// Helper for distinguishing still photo containers (including Apple Photos HEIC/PNG renders)
/// from video containers without relying solely on `jpg`/`jpeg`.
public enum EsperMediaTypeHelper {
    private static let photoExtensions: Set<String> = [
        "jpg", "jpeg", "heic", "heif", "png", "tif", "tiff", "webp", "dng"
    ]

    public static func isPhotoExtension(_ ext: String) -> Bool {
        photoExtensions.contains(ext.lowercased())
    }

    public static func isPhotoURL(_ url: URL) -> Bool {
        isPhotoExtension(url.pathExtension)
    }
}

/// Direction-locked classification for single-finger vertical pan gestures in the media viewer.
public enum EsperVerticalPanDirection: Equatable, Sendable {
    case none
    case dismissDown
    case openInfoUp
}

/// Pure gesture math helpers for vertical viewer gestures (dismiss down vs open Esper Info up).
public enum EsperViewerVerticalGestureMath {
    public static func classifyVerticalPan(
        velocityX: Double,
        velocityY: Double,
        canOpenInfo: Bool,
        verticalBiasRatio: Double = 1.15
    ) -> EsperVerticalPanDirection {
        guard velocityX.isFinite, velocityY.isFinite else { return .none }
        guard abs(velocityY) > abs(velocityX) * verticalBiasRatio else { return .none }
        if velocityY > 0 {
            return .dismissDown
        }
        if velocityY < 0 && canOpenInfo {
            return .openInfoUp
        }
        return .none
    }

    public static func rubberBandUpwardOffset(
        translationY: Double,
        maxLift: Double = 44.0
    ) -> Double {
        guard translationY.isFinite, maxLift > 0, translationY < 0 else { return 0.0 }
        let upwardDistance = -translationY
        return -(upwardDistance * maxLift) / (upwardDistance + maxLift * 2.0)
    }

    public static func shouldCommitOpenInfo(
        translationY: Double,
        velocityY: Double
    ) -> Bool {
        guard translationY.isFinite, velocityY.isFinite else { return false }
        return translationY < -65.0 || (translationY < -24.0 && velocityY < -500.0)
    }
}
