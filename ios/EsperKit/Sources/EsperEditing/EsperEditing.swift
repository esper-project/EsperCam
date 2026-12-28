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

/// Deterministic 8×8 tile selection state supporting tap-to-toggle, drag-to-paint,
/// drag-to-erase, single-stroke Undo, and undoable Reset for inline Esper photo redaction.
public struct EsperRedactionBrushState: Equatable, Sendable {
    public enum StrokeMode: Equatable, Sendable {
        case paint
        case erase
    }

    public static let maxUndoDepth = 64

    public private(set) var selectedTiles: Set<Int>
    public private(set) var activeStrokeMode: StrokeMode? = nil
    private var undoStack: [Set<Int>] = []

    public init(selectedTiles: Set<Int> = []) {
        self.selectedTiles = selectedTiles.filter { (0..<64).contains($0) }
    }

    public var canUndo: Bool {
        !undoStack.isEmpty
    }

    public var canReset: Bool {
        !selectedTiles.isEmpty
    }

    /// Starts a tap or drag stroke on `tileIndex` (`0..<64`).
    /// Pushes one undo snapshot, chooses `.erase` if already selected else `.paint`,
    /// toggles the tile, and returns `true` if state changed.
    @discardableResult
    public mutating func beginStroke(at tileIndex: Int) -> Bool {
        guard (0..<64).contains(tileIndex) else { return false }
        pushUndoSnapshot()
        if selectedTiles.contains(tileIndex) {
            activeStrokeMode = .erase
            selectedTiles.remove(tileIndex)
        } else {
            activeStrokeMode = .paint
            selectedTiles.insert(tileIndex)
        }
        return true
    }

    /// Continues an active drag stroke over `tileIndex` (`0..<64`).
    /// Applies the active `.paint` or `.erase` mode without creating extra undo entries.
    /// Returns `true` only when `selectedTiles` actually changes.
    @discardableResult
    public mutating func continueStroke(at tileIndex: Int) -> Bool {
        guard (0..<64).contains(tileIndex), let mode = activeStrokeMode else {
            return false
        }
        switch mode {
        case .paint:
            return selectedTiles.insert(tileIndex).inserted
        case .erase:
            return selectedTiles.remove(tileIndex) != nil
        }
    }

    /// Ends the current tap or drag stroke.
    public mutating func endStroke() {
        activeStrokeMode = nil
    }

    /// Clears all selected tiles, pushing the previous selection onto the undo stack
    /// so an accidental Reset can be undone immediately.
    public mutating func reset() {
        guard !selectedTiles.isEmpty else { return }
        pushUndoSnapshot()
        selectedTiles.removeAll()
        activeStrokeMode = nil
    }

    /// Restores the previous selection snapshot from the undo stack.
    public mutating func undo() {
        guard let previous = undoStack.popLast() else { return }
        selectedTiles = previous
        activeStrokeMode = nil
    }

    private mutating func pushUndoSnapshot() {
        undoStack.append(selectedTiles)
        if undoStack.count > Self.maxUndoDepth {
            undoStack.removeFirst(undoStack.count - Self.maxUndoDepth)
        }
    }
}

/// Integer corner coordinate on the 8×8 redaction tile grid (`0...8`).
public struct EsperRedactionGridPoint: Equatable, Hashable, Sendable {
    public let x: Int
    public let y: Int

    public init(x: Int, y: Int) {
        self.x = x
        self.y = y
    }
}

/// One outer-perimeter edge segment on the 8×8 redaction tile grid.
public struct EsperRedactionEdge: Equatable, Hashable, Sendable {
    public let start: EsperRedactionGridPoint
    public let end: EsperRedactionGridPoint

    public init(start: EsperRedactionGridPoint, end: EsperRedactionGridPoint) {
        self.start = start
        self.end = end
    }
}

/// Exact JPEG MCU-aligned 8×8 tile grid boundaries in UI display space (`[0, 1]`).
/// Mirrors `crates/esper-jpeg/src/mcu.rs` (`floor(i * mcu_count / 8) * mcu_size`, clamped to image size)
/// and applies EXIF orientation (`1...8`) so rendered overlays match DCT-wiped blocks to the exact pixel.
public struct EsperRedactionTileGrid: Equatable, Sendable {
    /// 9 monotonically increasing normalized X boundary stops (`0.0 ... 1.0`).
    public let colBreaks: [CGFloat]
    /// 9 monotonically increasing normalized Y boundary stops (`0.0 ... 1.0`).
    public let rowBreaks: [CGFloat]

    public init(colBreaks: [CGFloat], rowBreaks: [CGFloat]) {
        if colBreaks.count == 9 && rowBreaks.count == 9 {
            self.colBreaks = colBreaks
            self.rowBreaks = rowBreaks
        } else {
            let uniformStops = (0...8).map { CGFloat($0) / 8.0 }
            self.colBreaks = uniformStops
            self.rowBreaks = uniformStops
        }
    }

    public static let uniform = EsperRedactionTileGrid(
        colBreaks: (0...8).map { CGFloat($0) / 8.0 },
        rowBreaks: (0...8).map { CGFloat($0) / 8.0 }
    )

    /// Returns the display-space rectangle for 0-based tile index (`0..<64`) inside `size`.
    public func tileRect(for tileIndex: Int, in size: CGSize) -> CGRect {
        let clamped = max(0, min(63, tileIndex))
        let r = clamped / 8
        let c = clamped % 8
        let x0 = colBreaks[c] * size.width
        let x1 = colBreaks[c + 1] * size.width
        let y0 = rowBreaks[r] * size.height
        let y1 = rowBreaks[r + 1] * size.height
        return CGRect(x: x0, y: y0, width: x1 - x0, height: y1 - y0)
    }

    /// Maps an integer grid corner (`0...8`, `0...8`) into display-space points inside `size`.
    public func point(for gridPoint: EsperRedactionGridPoint, in size: CGSize) -> CGPoint {
        let gx = max(0, min(8, gridPoint.x))
        let gy = max(0, min(8, gridPoint.y))
        return CGPoint(x: colBreaks[gx] * size.width, y: rowBreaks[gy] * size.height)
    }

    /// Hit-tests a normalized `[0, 1]` point against the MCU-aligned boundaries to return a 0-based tile index (`0..<64`).
    public func tileIndex(atNormalizedX nx: CGFloat, y ny: CGFloat) -> Int {
        let col = (0..<8).first(where: { nx < colBreaks[$0 + 1] }) ?? 7
        let row = (0..<8).first(where: { ny < rowBreaks[$0 + 1] }) ?? 7
        return row * 8 + col
    }

    /// Computes exact display-space MCU tile boundaries from SOF dimensions, max sampling factors, and EXIF orientation.
    public static func fromRawJpegHeader(
        width: Int,
        height: Int,
        maxHSamp: Int,
        maxVSamp: Int,
        exifOrientation: UInt32 = 1
    ) -> EsperRedactionTileGrid {
        guard width > 0, height > 0,
              (1...4).contains(maxHSamp), (1...4).contains(maxVSamp) else {
            return .uniform
        }

        let mcuW = maxHSamp * 8
        let mcuH = maxVSamp * 8
        let mcuCols = (width + mcuW - 1) / mcuW
        let mcuRows = (height + mcuH - 1) / mcuH

        let rawCols: [CGFloat] = (0...8).map { c in
            let px = min(((c * mcuCols) / 8) * mcuW, width)
            return CGFloat(px) / CGFloat(width)
        }
        let rawRows: [CGFloat] = (0...8).map { r in
            let px = min(((r * mcuRows) / 8) * mcuH, height)
            return CGFloat(px) / CGFloat(height)
        }

        func rev(_ breaks: [CGFloat]) -> [CGFloat] {
            breaks.reversed().map { 1.0 - $0 }
        }

        switch exifOrientation {
        case 2: return EsperRedactionTileGrid(colBreaks: rev(rawCols), rowBreaks: rawRows)
        case 3: return EsperRedactionTileGrid(colBreaks: rev(rawCols), rowBreaks: rev(rawRows))
        case 4: return EsperRedactionTileGrid(colBreaks: rawCols, rowBreaks: rev(rawRows))
        case 5: return EsperRedactionTileGrid(colBreaks: rawRows, rowBreaks: rawCols)
        case 6: return EsperRedactionTileGrid(colBreaks: rev(rawRows), rowBreaks: rawCols)
        case 7: return EsperRedactionTileGrid(colBreaks: rev(rawRows), rowBreaks: rev(rawCols))
        case 8: return EsperRedactionTileGrid(colBreaks: rawRows, rowBreaks: rev(rawCols))
        default: return EsperRedactionTileGrid(colBreaks: rawCols, rowBreaks: rawRows)
        }
    }

    /// Safely parses baseline/progressive SOF headers from JPEG bytes without mutating or throwing on malformed data.
    public static func fromJpeg(data: Data, exifOrientation: UInt32 = 1) -> EsperRedactionTileGrid {
        let count = data.count
        guard count >= 4 else { return .uniform }
        let base = data.startIndex
        func byte(_ offset: Int) -> UInt8 {
            data[base + offset]
        }

        guard byte(0) == 0xFF, byte(1) == 0xD8 else { return .uniform }

        var cursor = 2
        while cursor < count {
            if byte(cursor) != 0xFF {
                cursor += 1
                continue
            }
            while cursor < count && byte(cursor) == 0xFF {
                cursor += 1
            }
            guard cursor < count else { break }

            let marker = byte(cursor)
            cursor += 1

            // Standalone markers with no length field
            if marker == 0xD8 || marker == 0xD9 || marker == 0x01 || (0xD0...0xD7).contains(marker) {
                if marker == 0xD9 { break }
                continue
            }
            // Start of Scan ends pre-scan header segments
            if marker == 0xDA {
                break
            }
            guard cursor + 2 <= count else { break }
            let lp = (Int(byte(cursor)) << 8) | Int(byte(cursor + 1))
            guard lp >= 2, cursor + lp <= count else { break }

            if marker == 0xC0 || marker == 0xC2 {
                let payloadStart = cursor + 2
                let payloadLen = lp - 2
                guard payloadLen >= 6 else { return .uniform }
                let height = (Int(byte(payloadStart + 1)) << 8) | Int(byte(payloadStart + 2))
                let width = (Int(byte(payloadStart + 3)) << 8) | Int(byte(payloadStart + 4))
                let numComponents = Int(byte(payloadStart + 5))
                guard (1...4).contains(numComponents), payloadLen == 6 + numComponents * 3 else {
                    return .uniform
                }

                var maxH = 1
                var maxV = 1
                for i in 0..<numComponents {
                    let samp = byte(payloadStart + 6 + i * 3 + 1)
                    let h = Int(samp >> 4)
                    let v = Int(samp & 0x0F)
                    guard (1...4).contains(h), (1...4).contains(v) else { return .uniform }
                    maxH = max(maxH, h)
                    maxV = max(maxV, v)
                }

                return fromRawJpegHeader(
                    width: width,
                    height: height,
                    maxHSamp: maxH,
                    maxVSamp: maxV,
                    exifOrientation: exifOrientation
                )
            }

            cursor += lp
        }

        return .uniform
    }

    /// Loads exact display-space MCU tile boundaries from a JPEG file URL (falling back to `.uniform` if unreadable).
    public static func fromJpeg(at url: URL) -> EsperRedactionTileGrid {
        let orientation = EsperTileOrientationMapper.exifOrientation(of: url)
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else {
            return .uniform
        }
        return fromJpeg(data: data, exifOrientation: orientation)
    }
}

/// Connected 4-neighbor redaction region with merged outer edges and a guaranteed in-region badge anchor.
public struct EsperRedactionRegion: Equatable, Sendable {
    /// 0-based tile indices (`0..<64`) belonging to this connected component.
    public let tiles: Set<Int>
    /// Outer-perimeter edges only (zero internal seams between adjacent redacted tiles).
    public let outerEdges: [EsperRedactionEdge]
    /// Normalized `[0, 1]` center point guaranteed to lie inside an actual tile of `tiles`.
    public let badgeCenterNormalized: CGPoint
    /// Horizontal tile count of the contiguous run containing `badgeCenterNormalized`.
    public let badgeSpanCols: Int
    /// Normalized `[0, 1]` width of the contiguous horizontal run containing `badgeCenterNormalized`.
    public let badgeRunNormalizedWidth: CGFloat

    public init(
        tiles: Set<Int>,
        outerEdges: [EsperRedactionEdge],
        badgeCenterNormalized: CGPoint,
        badgeSpanCols: Int,
        badgeRunNormalizedWidth: CGFloat = 0
    ) {
        self.tiles = tiles
        self.outerEdges = outerEdges
        self.badgeCenterNormalized = badgeCenterNormalized
        self.badgeSpanCols = badgeSpanCols
        self.badgeRunNormalizedWidth = badgeRunNormalizedWidth
    }
}

/// Deterministic connected-component geometry helper shared by iOS redaction overlays and live editor.
public enum EsperRedactionRegionGeometry {
    /// Groups valid 0-based tiles (`0..<64`) into deterministic 4-neighbor connected regions using `grid`.
    public static func regions(
        for tiles: Set<Int>,
        grid: EsperRedactionTileGrid = .uniform
    ) -> [EsperRedactionRegion] {
        var remaining = Set(tiles.filter { (0..<64).contains($0) })
        guard !remaining.isEmpty else { return [] }

        var components: [Set<Int>] = []
        while let seed = remaining.min() {
            remaining.remove(seed)
            var queue: [Int] = [seed]
            var comp: Set<Int> = [seed]

            while let cur = queue.popLast() {
                let r = cur / 8
                let c = cur % 8
                let neighbors = [
                    r > 0 ? (r - 1) * 8 + c : -1,
                    r < 7 ? (r + 1) * 8 + c : -1,
                    c > 0 ? r * 8 + (c - 1) : -1,
                    c < 7 ? r * 8 + (c + 1) : -1
                ]
                for n in neighbors where n >= 0 && remaining.contains(n) {
                    remaining.remove(n)
                    comp.insert(n)
                    queue.append(n)
                }
            }
            components.append(comp)
        }

        components.sort { ($0.min() ?? 0) < ($1.min() ?? 0) }
        return components.map { buildRegion(for: $0, grid: grid) }
    }

    private static func buildRegion(
        for comp: Set<Int>,
        grid: EsperRedactionTileGrid
    ) -> EsperRedactionRegion {
        var edges: [EsperRedactionEdge] = []
        var rowsByIndex: [Int: [Int]] = [:]
        var minRow = 7
        var maxRow = 0
        var minCol = 7
        var maxCol = 0

        for idx in comp.sorted() {
            let r = idx / 8
            let c = idx % 8
            minRow = min(minRow, r)
            maxRow = max(maxRow, r)
            minCol = min(minCol, c)
            maxCol = max(maxCol, c)
            rowsByIndex[r, default: []].append(c)

            if r == 0 || !comp.contains((r - 1) * 8 + c) {
                edges.append(EsperRedactionEdge(
                    start: EsperRedactionGridPoint(x: c, y: r),
                    end: EsperRedactionGridPoint(x: c + 1, y: r)
                ))
            }
            if r == 7 || !comp.contains((r + 1) * 8 + c) {
                edges.append(EsperRedactionEdge(
                    start: EsperRedactionGridPoint(x: c, y: r + 1),
                    end: EsperRedactionGridPoint(x: c + 1, y: r + 1)
                ))
            }
            if c == 0 || !comp.contains(r * 8 + (c - 1)) {
                edges.append(EsperRedactionEdge(
                    start: EsperRedactionGridPoint(x: c, y: r),
                    end: EsperRedactionGridPoint(x: c, y: r + 1)
                ))
            }
            if c == 7 || !comp.contains(r * 8 + (c + 1)) {
                edges.append(EsperRedactionEdge(
                    start: EsperRedactionGridPoint(x: c + 1, y: r),
                    end: EsperRedactionGridPoint(x: c + 1, y: r + 1)
                ))
            }
        }

        let isRectangle = comp.count == (maxRow - minRow + 1) * (maxCol - minCol + 1)
        let badgeCenter: CGPoint
        let badgeSpanCols: Int
        let badgeRunNormalizedWidth: CGFloat

        if isRectangle {
            let x0 = grid.colBreaks[minCol]
            let x1 = grid.colBreaks[maxCol + 1]
            let y0 = grid.rowBreaks[minRow]
            let y1 = grid.rowBreaks[maxRow + 1]
            badgeCenter = CGPoint(x: (x0 + x1) * 0.5, y: (y0 + y1) * 0.5)
            badgeSpanCols = maxCol - minCol + 1
            badgeRunNormalizedWidth = x1 - x0
        } else {
            var bestRow = minRow
            var bestStart = minCol
            var bestEnd = minCol
            var bestLength = -1

            for r in rowsByIndex.keys.sorted() {
                let cols = (rowsByIndex[r] ?? []).sorted()
                guard var runStart = cols.first else { continue }
                var runEnd = runStart

                for col in cols.dropFirst() {
                    if col == runEnd + 1 {
                        runEnd = col
                    } else {
                        let len = runEnd - runStart + 1
                        if len > bestLength {
                            bestLength = len
                            bestRow = r
                            bestStart = runStart
                            bestEnd = runEnd
                        }
                        runStart = col
                        runEnd = col
                    }
                }
                let finalLen = runEnd - runStart + 1
                if finalLen > bestLength {
                    bestLength = finalLen
                    bestRow = r
                    bestStart = runStart
                    bestEnd = runEnd
                }
            }

            let x0 = grid.colBreaks[bestStart]
            let x1 = grid.colBreaks[bestEnd + 1]
            let y0 = grid.rowBreaks[bestRow]
            let y1 = grid.rowBreaks[bestRow + 1]
            badgeCenter = CGPoint(x: (x0 + x1) * 0.5, y: (y0 + y1) * 0.5)
            badgeSpanCols = bestEnd - bestStart + 1
            badgeRunNormalizedWidth = x1 - x0
        }

        return EsperRedactionRegion(
            tiles: comp,
            outerEdges: edges,
            badgeCenterNormalized: badgeCenter,
            badgeSpanCols: badgeSpanCols,
            badgeRunNormalizedWidth: badgeRunNormalizedWidth
        )
    }
}
