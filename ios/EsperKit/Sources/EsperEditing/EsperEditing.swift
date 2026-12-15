import Foundation
import CoreGraphics
#if canImport(CoreImage)
import CoreImage
#endif
#if canImport(ImageIO)
import ImageIO
#endif
#if canImport(AVFoundation)
@preconcurrency import AVFoundation
#endif
@preconcurrency import EsperCore

/// Errors thrown by `EsperEditingManager` during photo redaction or standard photo editing.
public enum EsperEditingError: Error, LocalizedError, Equatable {
    case invalidInput(String)
    case exportFailed(String)
    case videoRedactionNotImplemented
    case unsupportedPlatform

    public var errorDescription: String? {
        switch self {
        case .invalidInput(let msg):
            return "Invalid editing input: \(msg)"
        case .exportFailed(let msg):
            return "Editing export failed: \(msg)"
        case .videoRedactionNotImplemented:
            return "Video redaction is not implemented in this MVP release; only lossless JPEG photo redaction is supported."
        case .unsupportedPlatform:
            return "Image editing is not supported on this platform."
        }
    }
}

/// Bijective 8×8 grid tile mapper translating between UI display coordinates (top-left origin)
/// and JPEG raw MCU coordinates, plus lightweight video track display geometry helpers.
public enum EsperTileOrientationMapper {
    /// Converts a UI display tile index (`0..<64`) into a raw JPEG MCU `TileId` using EXIF orientation (`1...8`).
    public static func uiToBufferTile(uiIndex: Int, exifOrientation: UInt32) -> TileId {
        let clamped = max(0, min(63, uiIndex))
        let r = clamped / 8
        let c = clamped % 8
        let (br, bc): (Int, Int)
        switch exifOrientation {
        case 2: (br, bc) = (r, 7 - c)         // upMirrored
        case 3: (br, bc) = (7 - r, 7 - c)     // down (180°)
        case 4: (br, bc) = (7 - r, c)         // downMirrored
        case 5: (br, bc) = (c, r)             // leftMirrored
        case 6: (br, bc) = (7 - c, r)         // right (90° CW raw->UI)
        case 7: (br, bc) = (7 - c, 7 - r)     // rightMirrored
        case 8: (br, bc) = (c, 7 - r)         // left (90° CCW raw->UI)
        default: (br, bc) = (r, c)            // up (1)
        }
        return TileId(row: UInt8(br), col: UInt8(bc))
    }

    /// Converts a raw JPEG MCU tile index (`0..<64`) into a UI display tile index (`0..<64`) using EXIF orientation (`1...8`).
    public static func bufferToUiIndex(bufIndex: Int, exifOrientation: UInt32) -> Int {
        let clamped = max(0, min(63, bufIndex))
        let br = clamped / 8
        let bc = clamped % 8
        let (r, c): (Int, Int)
        switch exifOrientation {
        case 2: (r, c) = (br, 7 - bc)
        case 3: (r, c) = (7 - br, 7 - bc)
        case 4: (r, c) = (7 - br, bc)
        case 5: (r, c) = (bc, br)
        case 6: (r, c) = (bc, 7 - br)
        case 7: (r, c) = (7 - bc, 7 - br)
        case 8: (r, c) = (7 - bc, br)
        default: (r, c) = (br, bc)
        }
        return r * 8 + c
    }

    /// Reads the raw EXIF orientation (`1...8`, defaulting to `1`) directly from an image file without mutating pixel orientation.
    public static func exifOrientation(of url: URL) -> UInt32 {
        #if canImport(ImageIO)
        guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
              let props = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any],
              let val = props[kCGImagePropertyOrientation] as? UInt32 else {
            return 1
        }
        return val
        #else
        return 1
        #endif
    }

    #if canImport(AVFoundation)
    /// Async non-blocking video track display geometry helper for `GalleryViewerView` playback aspect ratio.
    public static func loadVideoTrackGeometry(at url: URL) async -> (transform: CGAffineTransform, naturalSize: CGSize) {
        let asset = AVURLAsset(url: url)
        guard let tracks = try? await asset.loadTracks(withMediaType: .video),
              let track = tracks.first,
              let (size, transform) = try? await track.load(.naturalSize, .preferredTransform) else {
            return (.identity, CGSize(width: 1920, height: 1080))
        }
        return (transform, size)
    }
    #endif
}

/// Coordinator for seal-retaining JPEG photo Redact Mode and seal-dropping Standard Photo Edit Mode.
public final class EsperEditingManager: Sendable {
    public init() {}

    /// Losslessly redacts selected 8×8 JPEG tiles in-place in the DCT domain via `esper-jpeg`,
    /// preserving the Esper `APP11` manifest and seal.
    /// - Parameter wipedTiles: 0-based tile indices (`0..<64`, where `index = row * 8 + col`).
    @discardableResult
    public func redactPhoto(
        sourceURL: URL,
        wipedTiles: [UInt8],
        outputURL: URL
    ) throws -> URL {
        let jpegBytes = try Data(contentsOf: sourceURL)
        let oneBasedTiles = try wipedTiles.map { idx -> UInt8 in
            guard idx < 64 else {
                throw EsperEditingError.invalidInput("JPEG tile index \(idx) out of 0..<64 range")
            }
            return idx + 1
        }
        let redactedBytes = try redactJpegTiles(
            jpegBytes: jpegBytes,
            wipedTiles: Data(oneBasedTiles)
        )
        if FileManager.default.fileExists(atPath: outputURL.path) {
            try FileManager.default.removeItem(at: outputURL)
        }
        try redactedBytes.write(to: outputURL, options: .atomic)
        return outputURL
    }

    /// Async non-blocking variant of `redactPhoto(sourceURL:wipedTiles:outputURL:)` for SwiftUI / `@MainActor` callers.
    @discardableResult
    public func redactPhotoAsync(
        sourceURL: URL,
        wipedTiles: [UInt8],
        outputURL: URL
    ) async throws -> URL {
        try await Task.detached(priority: .userInitiated) {
            try self.redactPhoto(sourceURL: sourceURL, wipedTiles: wipedTiles, outputURL: outputURL)
        }.value
    }

    /// Standard Edit Mode: crops a JPEG photo using `CoreImage` (drops Esper seal).
    @discardableResult
    public func standardCropPhoto(
        sourceURL: URL,
        normalizedRect: CGRect,
        outputURL: URL
    ) throws -> URL {
        #if canImport(CoreImage)
        let data = try Data(contentsOf: sourceURL)
        guard let ciImage = CIImage(data: data, options: [.applyOrientationProperty: true]) else {
            throw EsperEditingError.invalidInput("Unable to decode image for crop")
        }
        let extent = ciImage.extent
        let clampedX = max(0, min(1, normalizedRect.origin.x))
        let clampedY = max(0, min(1, normalizedRect.origin.y))
        let clampedW = max(0.05, min(1 - clampedX, normalizedRect.width))
        let clampedH = max(0.05, min(1 - clampedY, normalizedRect.height))

        // CoreImage origin is bottom-left; normalizedRect is top-left UI coordinates
        let cropRect = CGRect(
            x: extent.origin.x + clampedX * extent.width,
            y: extent.origin.y + (1.0 - clampedY - clampedH) * extent.height,
            width: clampedW * extent.width,
            height: clampedH * extent.height
        )
        let cropped = ciImage.cropped(to: cropRect)
        let context = CIContext(options: nil)
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        guard let outData = context.jpegRepresentation(
            of: cropped,
            colorSpace: colorSpace,
            options: [kCGImageDestinationLossyCompressionQuality as CIImageRepresentationOption: 0.94]
        ) else {
            throw EsperEditingError.exportFailed("Failed to encode cropped JPEG")
        }
        if FileManager.default.fileExists(atPath: outputURL.path) {
            try FileManager.default.removeItem(at: outputURL)
        }
        try outData.write(to: outputURL, options: .atomic)
        return outputURL
        #else
        throw EsperEditingError.unsupportedPlatform
        #endif
    }

    /// Async non-blocking variant of `standardCropPhoto(sourceURL:normalizedRect:outputURL:)` for SwiftUI / `@MainActor` callers.
    @discardableResult
    public func standardCropPhotoAsync(
        sourceURL: URL,
        normalizedRect: CGRect,
        outputURL: URL
    ) async throws -> URL {
        try await Task.detached(priority: .userInitiated) {
            try self.standardCropPhoto(
                sourceURL: sourceURL,
                normalizedRect: normalizedRect,
                outputURL: outputURL
            )
        }.value
    }

    // MARK: - Video Redaction (Future Placeholder)

    /// Future placeholder for seal-retaining fMP4 video redaction.
    @discardableResult
    public func redactVideo(sourceURL: URL, outputURL: URL) throws -> URL {
        _ = (sourceURL, outputURL)
        throw EsperEditingError.videoRedactionNotImplemented
    }

    /// Async placeholder for future seal-retaining fMP4 video redaction.
    @discardableResult
    public func redactVideoAsync(sourceURL: URL, outputURL: URL) async throws -> URL {
        _ = (sourceURL, outputURL)
        throw EsperEditingError.videoRedactionNotImplemented
    }
}
