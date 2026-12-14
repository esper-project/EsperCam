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

/// Visual redaction style applied to selected 8×8 grid tiles in video Redact Mode.
public enum RedactionStyle: String, CaseIterable, Equatable, Sendable {
    case blur = "Blur"
    case erase = "Erase"
}

/// Per-segment redaction specification used for multi-segment video redaction.
public struct VideoSegmentRedactionSpec: Equatable, Sendable {
    public let segmentIndex: UInt32
    public let tiles: [TileId]
    public let audioActions: [AudioRedactionSlice]

    public init(
        segmentIndex: UInt32,
        tiles: [TileId] = [],
        audioActions: [AudioRedactionSlice] = []
    ) {
        self.segmentIndex = segmentIndex
        self.tiles = tiles
        self.audioActions = audioActions
    }
}

/// Errors thrown by `EsperEditingManager` during redaction or standard editing.
public enum EsperEditingError: Error, LocalizedError {
    case invalidInput(String)
    case exportFailed(String)
    case unsupportedPlatform

    public var errorDescription: String? {
        switch self {
        case .invalidInput(let msg): return "Invalid editing input: \(msg)"
        case .exportFailed(let msg): return "Editing export failed: \(msg)"
        case .unsupportedPlatform: return "AVFoundation editing is not supported on this platform."
        }
    }
}

/// Bijective 8×8 grid tile mapper translating between UI display coordinates (top-left origin)
/// and encoded buffer / JPEG raw MCU coordinates, plus lightweight fMP4 & transform inspectors.
public enum EsperTileOrientationMapper {
    /// Converts a UI display tile index (`0..<64`, top-left row-major) into an unrotated buffer `TileId`
    /// given the track's `preferredTransform` and encoded dimensions.
    public static func uiToBufferTile(
        uiIndex: Int,
        transform: CGAffineTransform,
        bufferSize: CGSize = CGSize(width: 1920, height: 1080)
    ) -> TileId {
        let clamped = max(0, min(63, uiIndex))
        let uiRow = clamped / 8
        let uiCol = clamped % 8
        let ux = (CGFloat(uiCol) + 0.5) / 8.0
        let uy = (CGFloat(uiRow) + 0.5) / 8.0

        let w = max(1.0, bufferSize.width)
        let h = max(1.0, bufferSize.height)
        let transformedBounds = CGRect(x: 0, y: 0, width: w, height: h).applying(transform)
        guard transformedBounds.width > 0.001, transformedBounds.height > 0.001 else {
            return TileId(row: UInt8(uiRow), col: UInt8(uiCol))
        }

        let displayPt = CGPoint(
            x: transformedBounds.minX + ux * transformedBounds.width,
            y: transformedBounds.minY + uy * transformedBounds.height
        )
        let bufferPt = displayPt.applying(transform.inverted())
        let bx = bufferPt.x / w
        let by = bufferPt.y / h
        let bufCol = max(0, min(7, Int(floor(bx * 8.0))))
        let bufRow = max(0, min(7, Int(floor(by * 8.0))))
        return TileId(row: UInt8(bufRow), col: UInt8(bufCol))
    }

    /// Converts an unrotated buffer tile index (`0..<64`, row-major) into a UI display tile index (`0..<64`).
    public static func bufferToUiIndex(
        bufIndex: Int,
        transform: CGAffineTransform,
        bufferSize: CGSize = CGSize(width: 1920, height: 1080)
    ) -> Int {
        let clamped = max(0, min(63, bufIndex))
        let bufRow = clamped / 8
        let bufCol = clamped % 8
        let w = max(1.0, bufferSize.width)
        let h = max(1.0, bufferSize.height)
        let transformedBounds = CGRect(x: 0, y: 0, width: w, height: h).applying(transform)
        guard transformedBounds.width > 0.001, transformedBounds.height > 0.001 else {
            return clamped
        }

        let bufferPt = CGPoint(
            x: ((CGFloat(bufCol) + 0.5) / 8.0) * w,
            y: ((CGFloat(bufRow) + 0.5) / 8.0) * h
        )
        let displayPt = bufferPt.applying(transform)
        let ux = (displayPt.x - transformedBounds.minX) / transformedBounds.width
        let uy = (displayPt.y - transformedBounds.minY) / transformedBounds.height
        let uiCol = max(0, min(7, Int(floor(ux * 8.0))))
        let uiRow = max(0, min(7, Int(floor(uy * 8.0))))
        return uiRow * 8 + uiCol
    }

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

    /// Counts the number of top-level `moof` fragments in a fragmented MP4 file.
    public static func fmp4SegmentCount(at url: URL) -> Int {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return 0 }
        defer { try? handle.close() }
        let fileSize = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)?.uint64Value ?? 0
        var offset: UInt64 = 0
        var count = 0
        while fileSize >= 8 && offset <= fileSize - 8 {
            guard (try? handle.seek(toOffset: offset)) != nil else { break }
            let header = handle.readData(ofLength: 8)
            guard header.count == 8 else { break }
            let size32 = header.subdata(in: 0..<4).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).bigEndian }
            let boxType = String(data: header.subdata(in: 4..<8), encoding: .ascii)
            if boxType == "moof" {
                count += 1
            }
            let boxSize: UInt64
            if size32 == 1 {
                let ext = handle.readData(ofLength: 8)
                guard ext.count == 8 else { break }
                boxSize = ext.withUnsafeBytes { $0.loadUnaligned(as: UInt64.self).bigEndian }
            } else if size32 == 0 {
                break
            } else {
                boxSize = UInt64(size32)
            }
            let minBoxSize: UInt64 = (size32 == 1) ? 16 : 8
            guard boxSize >= minBoxSize else { break }
            let (nextOffset, overflow) = offset.addingReportingOverflow(boxSize)
            guard !overflow else { break }
            offset = nextOffset
        }
        return count
    }

    #if canImport(AVFoundation)
    /// Returns the video track's `preferredTransform` and natural size for orientation-aware tile mapping.
    public static func videoTrackGeometry(at url: URL) -> (transform: CGAffineTransform, naturalSize: CGSize) {
        let asset = AVURLAsset(url: url)
        guard let loaded = try? loadFirstVideoTrackSync(from: asset) else {
            return (.identity, CGSize(width: 1920, height: 1080))
        }
        return (loaded.preferredTransform, loaded.naturalSize)
    }

    /// Async non-blocking variant of `videoTrackGeometry(at:)` for SwiftUI / `@MainActor` callers.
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

#if canImport(AVFoundation)
private final class SyncLoadBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var _value: Result<T, Error>?

    func set(_ result: Result<T, Error>) {
        lock.lock()
        _value = result
        lock.unlock()
    }

    func get() -> Result<T, Error>? {
        lock.lock()
        defer { lock.unlock() }
        return _value
    }
}

/// Synchronously bridges iOS 16+ async `AVAsset` / `AVAssetTrack` metadata loading for synchronous UniFFI callbacks.
private func loadFirstVideoTrackSync(
    from asset: AVAsset
) throws -> (track: AVAssetTrack, naturalSize: CGSize, preferredTransform: CGAffineTransform, naturalTimeScale: CMTimeScale)? {
    let box = SyncLoadBox<(AVAssetTrack, CGSize, CGAffineTransform, CMTimeScale)?>()
    let sem = DispatchSemaphore(value: 0)
    Task.detached(priority: .userInitiated) {
        do {
            let tracks = try await asset.loadTracks(withMediaType: .video)
            guard let track = tracks.first else {
                box.set(.success(nil))
                sem.signal()
                return
            }
            let (size, transform, timeScale) = try await track.load(.naturalSize, .preferredTransform, .naturalTimeScale)
            box.set(.success((track, size, transform, timeScale)))
        } catch {
            box.set(.failure(error))
        }
        sem.signal()
    }
    if sem.wait(timeout: .now() + .seconds(15)) == .timedOut {
        throw EsperEditingError.exportFailed("Timed out loading AVAsset video track metadata")
    }
    guard let result = box.get() else {
        throw EsperEditingError.exportFailed("Video track metadata loader returned no result")
    }
    return try result.get()
}
private final class FragmentCollectorDelegate: NSObject, AVAssetWriterDelegate {
    private let lock = NSLock()
    private var collected = Data()

    func assetWriter(
        _ writer: AVAssetWriter,
        didOutputSegmentData segmentData: Data,
        segmentType: AVAssetSegmentType,
        segmentReport: AVAssetSegmentReport?
    ) {
        guard segmentType == .separable else { return }
        let extracted = Self.extractFragmentBoxes(from: segmentData) ?? segmentData
        lock.lock()
        collected.append(extracted)
        lock.unlock()
    }

    func finishAndCollect() -> Data {
        lock.lock()
        let out = collected
        lock.unlock()
        return out
    }

    private static func extractFragmentBoxes(from data: Data) -> Data? {
        var offset = 0
        var moofStart: Int? = nil
        while offset + 8 <= data.count {
            let size32 = data.subdata(in: offset..<(offset + 4)).withUnsafeBytes {
                $0.loadUnaligned(as: UInt32.self).bigEndian
            }
            var boxSize: Int
            if size32 == 1 {
                guard offset + 16 <= data.count else { break }
                let ext64 = data.subdata(in: (offset + 8)..<(offset + 16)).withUnsafeBytes {
                    $0.loadUnaligned(as: UInt64.self).bigEndian
                }
                guard let parsed = Int(exactly: ext64) else { break }
                boxSize = parsed
            } else if size32 == 0 {
                boxSize = data.count - offset
            } else {
                boxSize = Int(size32)
            }
            let minBoxSize = (size32 == 1) ? 16 : 8
            let (nextOffset, overflow) = offset.addingReportingOverflow(boxSize)
            guard boxSize >= minBoxSize, !overflow, nextOffset <= data.count else { break }
            let boxType = String(data: data.subdata(in: (offset + 4)..<(offset + 8)), encoding: .ascii)
            if boxType == "moof" {
                moofStart = offset
            } else if boxType == "mdat", let start = moofStart {
                return data.subdata(in: start..<nextOffset)
            }
            offset = nextOffset
        }
        return nil
    }
}
#endif

#if canImport(AVFoundation)
final class TileBlurScratch {
    var buf: [UInt8] = []
    var tmp: [UInt8] = []
    var prefix: [Int] = []

    func ensureCapacity(pixels: Int, maxDim: Int) {
        if buf.count < pixels {
            buf = [UInt8](repeating: 0, count: pixels)
        }
        if tmp.count < pixels {
            tmp = [UInt8](repeating: 0, count: pixels)
        }
        if prefix.count < maxDim + 1 {
            prefix = [Int](repeating: 0, count: maxDim + 1)
        }
    }
}

/// `SegmentReencoder` implementation that applies 8×8 grid tile blur or solid erase to fMP4 video fragments,
/// operating natively in `420v` YCbCr (zero YUV→RGB→YUV color shift on unredacted tiles) and emitting clean
/// video-only `moof` + `mdat` bytes via `mpeg4AppleHLS` for bit-exact Rust audio splicing.
public final class EsperVideoSegmentReencoder: SegmentReencoder {
    public let style: RedactionStyle

    public init(style: RedactionStyle = .blur) {
        self.style = style
    }

    public func reencode(`init` initData: Data, fragment: Data, blurTiles: [TileId]) throws -> Data {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("EsperReencode-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let inputURL = tempDir.appendingPathComponent("input.mp4")
        var combined = Data(capacity: initData.count + fragment.count)
        combined.append(initData)
        combined.append(fragment)
        try combined.write(to: inputURL)

        let asset = AVURLAsset(url: inputURL)
        guard let loaded = try loadFirstVideoTrackSync(from: asset) else {
            throw EsperEditingError.invalidInput("No video track found in fMP4 fragment")
        }
        let videoTrack = loaded.track

        let reader = try AVAssetReader(asset: asset)
        let readerSettings: [String: Any] = [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        ]
        let videoOutput = AVAssetReaderTrackOutput(track: videoTrack, outputSettings: readerSettings)
        videoOutput.alwaysCopiesSampleData = false
        guard reader.canAdd(videoOutput) else {
            throw EsperEditingError.exportFailed("Cannot attach video AVAssetReaderTrackOutput")
        }
        reader.add(videoOutput)

        guard reader.startReading() else {
            throw EsperEditingError.exportFailed(reader.error?.localizedDescription ?? "Reader failed")
        }
        defer {
            if reader.status == .reading {
                reader.cancelReading()
            }
        }

        // Peek first video sample to preserve fragment initialSegmentStartTime (`tfdt`)
        // and verify exact decoded pixel buffer dimensions.
        guard let firstVideoSample = videoOutput.copyNextSampleBuffer() else {
            throw EsperEditingError.exportFailed(
                reader.error?.localizedDescription ?? "Fragment yielded zero video frames"
            )
        }

        var minPTS = CMSampleBufferGetPresentationTimeStamp(firstVideoSample)
        if !minPTS.isValid || !minPTS.seconds.isFinite {
            minPTS = .zero
        }

        let writer = AVAssetWriter(contentType: .mpeg4Movie)
        writer.outputFileTypeProfile = .mpeg4AppleHLS
        writer.preferredOutputSegmentInterval = CMTime(seconds: 60.0, preferredTimescale: 600)
        writer.initialSegmentStartTime = minPTS
        let resolvedTimeScale: CMTimeScale = loaded.naturalTimeScale > 0 ? loaded.naturalTimeScale : 600
        writer.movieTimeScale = resolvedTimeScale
        let collector = FragmentCollectorDelegate()
        writer.delegate = collector

        let firstPB = CMSampleBufferGetImageBuffer(firstVideoSample)
        let rawWidth = firstPB.map { CVPixelBufferGetWidth($0) } ?? Int(loaded.naturalSize.width)
        let rawHeight = firstPB.map { CVPixelBufferGetHeight($0) } ?? Int(loaded.naturalSize.height)
        let width = max(64, rawWidth & ~1)
        let height = max(64, rawHeight & ~1)
        let bitrate = (width * height >= 1920 * 1080) ? 6_000_000 : 2_000_000
        let writerSettings: [String: Any] = [
            AVVideoCodecKey: AVVideoCodecType.h264,
            AVVideoWidthKey: width,
            AVVideoHeightKey: height,
            AVVideoCompressionPropertiesKey: [
                AVVideoAverageBitRateKey: bitrate,
                AVVideoMaxKeyFrameIntervalDurationKey: 1.0,
                AVVideoMaxKeyFrameIntervalKey: 30,
                AVVideoAllowFrameReorderingKey: false
            ]
        ]
        let videoInput = AVAssetWriterInput(mediaType: .video, outputSettings: writerSettings)
        videoInput.expectsMediaDataInRealTime = false
        videoInput.transform = loaded.preferredTransform
        videoInput.mediaTimeScale = resolvedTimeScale
        let adaptor = AVAssetWriterInputPixelBufferAdaptor(
            assetWriterInput: videoInput,
            sourcePixelBufferAttributes: [
                kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                kCVPixelBufferWidthKey as String: width,
                kCVPixelBufferHeightKey as String: height
            ]
        )
        guard writer.canAdd(videoInput) else {
            throw EsperEditingError.exportFailed("Cannot attach video AVAssetWriterInput")
        }
        writer.add(videoInput)

        guard writer.startWriting() else {
            throw EsperEditingError.exportFailed(writer.error?.localizedDescription ?? "Writer startWriting failed")
        }
        writer.startSession(atSourceTime: minPTS)

        var tileMask = [Bool](repeating: false, count: 64)
        for tile in blurTiles {
            let r = Int(tile.row)
            let c = Int(tile.col)
            if (0..<8).contains(r) && (0..<8).contains(c) {
                tileMask[r * 8 + c] = true
            }
        }
        let scratch = TileBlurScratch()
        let minFrameDelta = CMTime(value: 1, timescale: max(600, resolvedTimeScale))
        var lastAppendedPTS: CMTime? = nil

        // Feed video frames (first peeked frame, then remaining frames) with bounded non-deadlocking waits.
        var pendingVideo: CMSampleBuffer? = firstVideoSample
        while let sampleBuffer = pendingVideo ?? videoOutput.copyNextSampleBuffer() {
            pendingVideo = nil
            try autoreleasepool {
                guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
                var pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
                if !pts.isValid || !pts.seconds.isFinite {
                    pts = lastAppendedPTS.map { CMTimeAdd($0, minFrameDelta) } ?? minPTS
                }
                if CMTimeCompare(pts, minPTS) < 0 {
                    pts = minPTS
                }
                if let prev = lastAppendedPTS, CMTimeCompare(pts, prev) <= 0 {
                    pts = CMTimeAdd(prev, minFrameDelta)
                }

                var waitIterations = 0
                while !videoInput.isReadyForMoreMediaData {
                    if writer.status != .writing {
                        throw EsperEditingError.exportFailed(
                            writer.error?.localizedDescription
                                ?? "AVAssetWriter stopped writing (status=\(writer.status.rawValue))"
                        )
                    }
                    waitIterations += 1
                    if waitIterations > 5000 { // 10s max stall safeguard
                        writer.cancelWriting()
                        throw EsperEditingError.exportFailed(
                            "Timed out waiting for AVAssetWriterInput readiness"
                        )
                    }
                    Thread.sleep(forTimeInterval: 0.002)
                }

                let redactedBuffer = try applyTileRedaction(
                    to: pixelBuffer,
                    tileMask: tileMask,
                    width: width,
                    height: height,
                    pixelBufferPool: adaptor.pixelBufferPool,
                    scratch: scratch
                )

                if !adaptor.append(redactedBuffer, withPresentationTime: pts) {
                    let errMsg = writer.error?.localizedDescription
                        ?? "AVAssetWriterInputPixelBufferAdaptor.append failed (status=\(writer.status.rawValue))"
                    if writer.status == .writing {
                        writer.cancelWriting()
                    }
                    throw EsperEditingError.exportFailed(errMsg)
                }
                lastAppendedPTS = pts
            }
        }

        if reader.status == .failed {
            writer.cancelWriting()
            throw EsperEditingError.exportFailed(
                reader.error?.localizedDescription ?? "AVAssetReader failed while decoding segment"
            )
        }

        videoInput.markAsFinished()

        let semaphore = DispatchSemaphore(value: 0)
        writer.finishWriting {
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + .seconds(30)) == .timedOut {
            writer.cancelWriting()
            throw EsperEditingError.exportFailed("Timed out finalizing re-encoded video segment")
        }

        if writer.status != .completed {
            throw EsperEditingError.exportFailed(writer.error?.localizedDescription ?? "Writer failed")
        }

        let fragmentBytes = collector.finishAndCollect()
        guard !fragmentBytes.isEmpty else {
            throw EsperEditingError.exportFailed("Fragment writer produced zero moof+mdat bytes")
        }
        return fragmentBytes
    }

    func applyTileRedaction(
        to pixelBuffer: CVPixelBuffer,
        tileMask: [Bool],
        width: Int,
        height: Int,
        pixelBufferPool: CVPixelBufferPool?,
        scratch: TileBlurScratch
    ) throws -> CVPixelBuffer {
        guard tileMask.contains(true) else { return pixelBuffer }

        guard CVPixelBufferGetPlaneCount(pixelBuffer) >= 2 else {
            throw EsperEditingError.exportFailed("Expected bi-planar pixel buffer for tile redaction")
        }
        let srcWidth = CVPixelBufferGetWidthOfPlane(pixelBuffer, 0)
        let srcHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 0)
        guard srcWidth == width, srcHeight == height else {
            throw EsperEditingError.exportFailed(
                "Variable-dimension video frame rejected during tile redaction (\(srcWidth)x\(srcHeight) vs expected \(width)x\(height))"
            )
        }

        var outBuffer: CVPixelBuffer?
        var status: CVReturn = kCVReturnError
        if let pool = pixelBufferPool {
            status = CVPixelBufferPoolCreatePixelBuffer(kCFAllocatorDefault, pool, &outBuffer)
        }
        if status != kCVReturnSuccess || outBuffer == nil {
            status = CVPixelBufferCreate(
                kCFAllocatorDefault,
                width,
                height,
                kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                nil,
                &outBuffer
            )
        }
        guard status == kCVReturnSuccess, let dst = outBuffer else {
            throw EsperEditingError.exportFailed("Failed to allocate destination CVPixelBuffer for tile redaction")
        }
        CVBufferPropagateAttachments(pixelBuffer, dst)

        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        CVPixelBufferLockBaseAddress(dst, [])
        defer {
            CVPixelBufferUnlockBaseAddress(dst, [])
            CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly)
        }

        guard let srcY = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0),
              let srcUV = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 1),
              let dstY = CVPixelBufferGetBaseAddressOfPlane(dst, 0),
              let dstUV = CVPixelBufferGetBaseAddressOfPlane(dst, 1) else {
            throw EsperEditingError.exportFailed("Failed to lock CVPixelBuffer planes for tile redaction")
        }

        let srcYStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0)
        let dstYStride = CVPixelBufferGetBytesPerRowOfPlane(dst, 0)
        let srcUVStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 1)
        let dstUVStride = CVPixelBufferGetBytesPerRowOfPlane(dst, 1)
        let srcUvW = CVPixelBufferGetWidthOfPlane(pixelBuffer, 1)
        let srcUvH = CVPixelBufferGetHeightOfPlane(pixelBuffer, 1)
        let uvW = CVPixelBufferGetWidthOfPlane(dst, 1)
        let uvH = CVPixelBufferGetHeightOfPlane(dst, 1)

        guard srcYStride >= width,
              dstYStride >= width,
              srcUvW == uvW,
              srcUvH == uvH,
              srcUVStride >= uvW * 2,
              dstUVStride >= uvW * 2 else {
            throw EsperEditingError.exportFailed(
                "Mismatched CVPixelBuffer plane bounds/strides during tile redaction"
            )
        }

        // Clone source Y and CbCr planes bit-exactly so unredacted tiles suffer zero color shift.
        for row in 0..<height {
            memcpy(dstY.advanced(by: row * dstYStride), srcY.advanced(by: row * srcYStride), width)
        }
        for row in 0..<uvH {
            memcpy(dstUV.advanced(by: row * dstUVStride), srcUV.advanced(by: row * srcUVStride), uvW * 2)
        }

        let srcYPtr = srcY.assumingMemoryBound(to: UInt8.self)
        let dstYPtr = dstY.assumingMemoryBound(to: UInt8.self)
        let srcUVPtr = srcUV.assumingMemoryBound(to: UInt8.self)
        let dstUVPtr = dstUV.assumingMemoryBound(to: UInt8.self)

        for row in 0..<8 {
            for col in 0..<8 {
                guard tileMask[row * 8 + col] else { continue }
                let x0 = ((col * width) / 8) & ~1
                let x1 = min(width, ((((col + 1) * width) + 7) / 8 + 1) & ~1)
                let y0 = ((row * height) / 8) & ~1
                let y1 = min(height, ((((row + 1) * height) + 7) / 8 + 1) & ~1)

                let cx0 = x0 / 2
                let cx1 = min(uvW, (x1 + 1) / 2)
                let cy0 = y0 / 2
                let cy1 = min(uvH, (y1 + 1) / 2)

                switch style {
                case .erase:
                    for py in y0..<y1 {
                        memset(dstYPtr.advanced(by: py * dstYStride + x0), 16, max(0, x1 - x0))
                    }
                    for cy in cy0..<cy1 {
                        let rowPtr = dstUVPtr.advanced(by: cy * dstUVStride)
                        for cx in cx0..<cx1 {
                            rowPtr[cx * 2] = 128
                            rowPtr[cx * 2 + 1] = 128
                        }
                    }
                case .blur:
                    Self.boxBlurChannel(
                        src: srcYPtr, dst: dstYPtr,
                        srcStride: srcYStride, dstStride: dstYStride,
                        planeW: width, planeH: height,
                        step: 1, offset: 0,
                        tx0: x0, ty0: y0, tx1: x1, ty1: y1,
                        radius: 20,
                        scratch: scratch
                    )
                    Self.boxBlurChannel(
                        src: srcUVPtr, dst: dstUVPtr,
                        srcStride: srcUVStride, dstStride: dstUVStride,
                        planeW: uvW, planeH: uvH,
                        step: 2, offset: 0,
                        tx0: cx0, ty0: cy0, tx1: cx1, ty1: cy1,
                        radius: 10,
                        scratch: scratch
                    )
                    Self.boxBlurChannel(
                        src: srcUVPtr, dst: dstUVPtr,
                        srcStride: srcUVStride, dstStride: dstUVStride,
                        planeW: uvW, planeH: uvH,
                        step: 2, offset: 1,
                        tx0: cx0, ty0: cy0, tx1: cx1, ty1: cy1,
                        radius: 10,
                        scratch: scratch
                    )
                }
            }
        }
        return dst
    }

    /// 3-pass separable prefix-sum box blur over a padded channel region, writing only `[tx0..<tx1, ty0..<ty1]`,
    /// using reusable raw pointer scratch buffers to eliminate per-tile heap allocations and bounds checks.
    private static func boxBlurChannel(
        src: UnsafePointer<UInt8>,
        dst: UnsafeMutablePointer<UInt8>,
        srcStride: Int,
        dstStride: Int,
        planeW: Int,
        planeH: Int,
        step: Int,
        offset: Int,
        tx0: Int,
        ty0: Int,
        tx1: Int,
        ty1: Int,
        radius: Int,
        scratch: TileBlurScratch
    ) {
        guard tx1 > tx0, ty1 > ty0 else { return }
        let pad = radius * 2
        let rx0 = max(0, tx0 - pad)
        let rx1 = min(planeW, tx1 + pad)
        let ry0 = max(0, ty0 - pad)
        let ry1 = min(planeH, ty1 + pad)
        let rw = rx1 - rx0
        let rh = ry1 - ry0
        let count = rw * rh
        scratch.ensureCapacity(pixels: count, maxDim: max(rw, rh))

        scratch.buf.withUnsafeMutableBufferPointer { bufMB in
            scratch.tmp.withUnsafeMutableBufferPointer { tmpMB in
                scratch.prefix.withUnsafeMutableBufferPointer { preMB in
                    guard let buf = bufMB.baseAddress,
                          let tmp = tmpMB.baseAddress,
                          let prefix = preMB.baseAddress else { return }

                    if step == 1 && offset == 0 {
                        for y in 0..<rh {
                            memcpy(buf.advanced(by: y * rw), src.advanced(by: (ry0 + y) * srcStride + rx0), rw)
                        }
                    } else {
                        for y in 0..<rh {
                            let sRow = src.advanced(by: (ry0 + y) * srcStride)
                            let dRow = buf.advanced(by: y * rw)
                            for x in 0..<rw {
                                dRow[x] = sRow[(rx0 + x) * step + offset]
                            }
                        }
                    }

                    for _ in 0..<3 {
                        // Horizontal pass: buf -> tmp
                        for y in 0..<rh {
                            let rowOff = y * rw
                            let bRow = buf.advanced(by: rowOff)
                            let tRow = tmp.advanced(by: rowOff)
                            prefix[0] = 0
                            var running = 0
                            for x in 0..<rw {
                                running += Int(bRow[x])
                                prefix[x + 1] = running
                            }
                            for x in 0..<rw {
                                let lo = x > radius ? x - radius : 0
                                let hi = (x + radius) < (rw - 1) ? (x + radius) : (rw - 1)
                                tRow[x] = UInt8((prefix[hi + 1] - prefix[lo]) / (hi - lo + 1))
                            }
                        }
                        // Vertical pass: tmp -> buf
                        for x in 0..<rw {
                            prefix[0] = 0
                            var running = 0
                            for y in 0..<rh {
                                running += Int(tmp[y * rw + x])
                                prefix[y + 1] = running
                            }
                            for y in 0..<rh {
                                let lo = y > radius ? y - radius : 0
                                let hi = (y + radius) < (rh - 1) ? (y + radius) : (rh - 1)
                                buf[y * rw + x] = UInt8((prefix[hi + 1] - prefix[lo]) / (hi - lo + 1))
                            }
                        }
                    }

                    if step == 1 && offset == 0 {
                        let copyW = tx1 - tx0
                        for y in ty0..<ty1 {
                            memcpy(
                                dst.advanced(by: y * dstStride + tx0),
                                buf.advanced(by: (y - ry0) * rw + (tx0 - rx0)),
                                copyW
                            )
                        }
                    } else {
                        for y in ty0..<ty1 {
                            let dRow = dst.advanced(by: y * dstStride)
                            let bRow = buf.advanced(by: (y - ry0) * rw)
                            for x in tx0..<tx1 {
                                dRow[x * step + offset] = bRow[x - rx0]
                            }
                        }
                    }
                }
            }
        }
    }
}

/// `FrameDecoder` implementation used by `EsperCore.verify` to inspect unredacted tiles
/// in redacted video segments (`VERIFIED_REDACTED_EXACT`).
public final class EsperVideoFrameDecoder: FrameDecoder {
    public init() {}

    public func decodeSegment(`init` initData: Data, fragment: Data) throws -> [PlanarFrame] {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("EsperDecode-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let inputURL = tempDir.appendingPathComponent("segment.mp4")
        var combined = Data(capacity: initData.count + fragment.count)
        combined.append(initData)
        combined.append(fragment)
        try combined.write(to: inputURL)

        let asset = AVURLAsset(url: inputURL)
        guard let loaded = try loadFirstVideoTrackSync(from: asset) else {
            throw EsperEditingError.invalidInput("No video track found in fMP4 segment for decodeSegment")
        }
        let videoTrack = loaded.track

        let reader = try AVAssetReader(asset: asset)
        let outputSettings: [String: Any] = [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        ]
        let trackOutput = AVAssetReaderTrackOutput(track: videoTrack, outputSettings: outputSettings)
        trackOutput.alwaysCopiesSampleData = false
        guard reader.canAdd(trackOutput) else {
            throw EsperEditingError.exportFailed("Cannot attach video decoder track output")
        }
        reader.add(trackOutput)
        guard reader.startReading() else {
            throw EsperEditingError.exportFailed(reader.error?.localizedDescription ?? "Decoder reader failed")
        }
        defer {
            if reader.status == .reading {
                reader.cancelReading()
            }
        }

        var frames: [PlanarFrame] = []
        while let sampleBuffer = trackOutput.copyNextSampleBuffer() {
            autoreleasepool {
                guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
                let ptsSec = CMSampleBufferGetPresentationTimeStamp(sampleBuffer).seconds
                let ptsNs: UInt64 = (ptsSec.isFinite && ptsSec >= 0) ? UInt64(ptsSec * 1_000_000_000) : 0
                if let planar = Self.downscaleToPlanar64(pixelBuffer: pixelBuffer, ptsNs: ptsNs) {
                    frames.append(planar)
                }
            }
        }
        if reader.status == .failed {
            throw EsperEditingError.exportFailed(
                reader.error?.localizedDescription ?? "Decoder reader failed while decoding segment"
            )
        }
        return frames
    }

    /// Extracts a 64×64 YUV420p `PlanarFrame` using the same subsample/average formula as `EsperCaptureEngine.downscaledPlanarFrame`.
    private static func downscaleToPlanar64(pixelBuffer: CVPixelBuffer, ptsNs: UInt64) -> PlanarFrame? {
        let outW = 64
        let outH = 64
        let outChromaW = outW / 2
        let outChromaH = outH / 2

        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }

        let srcW = CVPixelBufferGetWidth(pixelBuffer)
        let srcH = CVPixelBufferGetHeight(pixelBuffer)
        guard srcW > 0, srcH > 0 else { return nil }

        let isPlanar = CVPixelBufferIsPlanar(pixelBuffer)
        let planeCount = CVPixelBufferGetPlaneCount(pixelBuffer)

        var yData = Data(count: outW * outH)
        var cbData = Data(count: outChromaW * outChromaH)
        var crData = Data(count: outChromaW * outChromaH)

        if isPlanar && planeCount == 2,
           let yBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0),
           let uvBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 1) {
            let yStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0)
            let uvStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 1)
            let uvW = max(1, CVPixelBufferGetWidthOfPlane(pixelBuffer, 1))
            let uvH = max(1, CVPixelBufferGetHeightOfPlane(pixelBuffer, 1))
            let ySrc = yBase.assumingMemoryBound(to: UInt8.self)
            let uvSrc = uvBase.assumingMemoryBound(to: UInt8.self)

            yData.withUnsafeMutableBytes { yRaw in
                guard let yDst = yRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                for r in 0..<outH {
                    let y0 = (r * srcH) / outH
                    let y1 = min(srcH, max(y0 + 1, ((r + 1) * srcH) / outH))
                    let syA = min(srcH - 1, y0 + (y1 - y0) / 4)
                    let syB = min(srcH - 1, y0 + ((y1 - y0) * 3) / 4)
                    let srcRowA = ySrc.advanced(by: syA * yStride)
                    let srcRowB = ySrc.advanced(by: syB * yStride)
                    let dstRow = yDst.advanced(by: r * outW)
                    for c in 0..<outW {
                        let x0 = (c * srcW) / outW
                        let x1 = min(srcW, max(x0 + 1, ((c + 1) * srcW) / outW))
                        let sxA = min(srcW - 1, x0 + (x1 - x0) / 4)
                        let sxB = min(srcW - 1, x0 + ((x1 - x0) * 3) / 4)
                        let sum = UInt16(srcRowA[sxA]) + UInt16(srcRowA[sxB]) + UInt16(srcRowB[sxA]) + UInt16(srcRowB[sxB])
                        dstRow[c] = UInt8((sum + 2) >> 2)
                    }
                }
            }

            cbData.withUnsafeMutableBytes { cbRaw in
                crData.withUnsafeMutableBytes { crRaw in
                    guard let cbDst = cbRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                          let crDst = crRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                    for r in 0..<outChromaH {
                        let suy = (r * uvH) / outChromaH
                        let srcRow = uvSrc.advanced(by: suy * uvStride)
                        let dstCbRow = cbDst.advanced(by: r * outChromaW)
                        let dstCrRow = crDst.advanced(by: r * outChromaW)
                        for c in 0..<outChromaW {
                            let sux = (c * uvW) / outChromaW
                            dstCbRow[c] = srcRow[sux * 2]
                            dstCrRow[c] = srcRow[sux * 2 + 1]
                        }
                    }
                }
            }
        } else {
            return nil
        }

        return PlanarFrame(
            width: UInt32(outW),
            height: UInt32(outH),
            yPlane: yData,
            cbPlane: cbData,
            crPlane: crData,
            yStride: UInt32(outW),
            cStride: UInt32(outChromaW),
            ptsNs: ptsNs
        )
    }
}
#endif

private final class EditingSendableBox<T>: @unchecked Sendable {
    let value: T
    init(_ value: T) { self.value = value }
}

/// Coordinator for both seal-retaining Redact Mode and seal-dropping Standard Edit Mode.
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

    /// Applies seal-retaining video redaction (`Blur` or `Erase` on 8×8 tiles + `Mute` or `Beep` on 50 ms audio slices).
    @discardableResult
    public func redactVideo(
        sourceURL: URL,
        segmentIndex: UInt32,
        tiles: [TileId],
        style: RedactionStyle,
        audioActions: [AudioRedactionSlice],
        outputURL: URL
    ) throws -> URL {
        #if canImport(AVFoundation) && canImport(CoreImage)
        let mutedIndices = audioActions
            .filter { $0.action == .mute }
            .map { $0.sliceIndex }
        let plan = RedactionPlan(
            targetSegmentIndex: segmentIndex,
            blurredTiles: tiles,
            mutedAudioSlices: Data(mutedIndices),
            audioSliceActions: audioActions,
            apply8pxGuardBand: true
        )
        let job = try planRedaction(path: sourceURL.path, plan: plan)
        let reencoder = EsperVideoSegmentReencoder(style: style)
        if FileManager.default.fileExists(atPath: outputURL.path) {
            try FileManager.default.removeItem(at: outputURL)
        }
        try applyRedaction(job: job, reencoder: reencoder, outPath: outputURL.path)
        return outputURL
        #else
        throw EsperEditingError.unsupportedPlatform
        #endif
    }

    /// Async non-blocking variant of `redactVideo(...)` for SwiftUI / `@MainActor` callers.
    @discardableResult
    public func redactVideoAsync(
        sourceURL: URL,
        segmentIndex: UInt32,
        tiles: [TileId],
        style: RedactionStyle,
        audioActions: [AudioRedactionSlice],
        outputURL: URL
    ) async throws -> URL {
        let boxedArgs = EditingSendableBox((tiles, audioActions))
        return try await Task.detached(priority: .userInitiated) {
            try self.redactVideo(
                sourceURL: sourceURL,
                segmentIndex: segmentIndex,
                tiles: boxedArgs.value.0,
                style: style,
                audioActions: boxedArgs.value.1,
                outputURL: outputURL
            )
        }.value
    }

    /// Applies seal-retaining video redactions across multiple 1-second segments sequentially,
    /// preserving the Esper cryptographic manifest as `VERIFIED_REDACTED_EXACT`.
    @discardableResult
    public func redactVideoSegments(
        sourceURL: URL,
        segments: [VideoSegmentRedactionSpec],
        style: RedactionStyle,
        outputURL: URL
    ) throws -> URL {
        let nonEmpty = segments
            .filter { !$0.tiles.isEmpty || !$0.audioActions.isEmpty }
            .sorted { $0.segmentIndex < $1.segmentIndex }
        guard !nonEmpty.isEmpty else {
            throw EsperEditingError.invalidInput("No redactions specified for any video segment")
        }
        if nonEmpty.count == 1, let single = nonEmpty.first {
            return try redactVideo(
                sourceURL: sourceURL,
                segmentIndex: single.segmentIndex,
                tiles: single.tiles,
                style: style,
                audioActions: single.audioActions,
                outputURL: outputURL
            )
        }

        let workDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("EsperMultiRedact-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: workDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: workDir) }

        var currentURL = sourceURL
        for (idx, spec) in nonEmpty.enumerated() {
            let isLast = (idx == nonEmpty.count - 1)
            let stepOutURL = isLast ? outputURL : workDir.appendingPathComponent("step_\(idx).mp4")
            try redactVideo(
                sourceURL: currentURL,
                segmentIndex: spec.segmentIndex,
                tiles: spec.tiles,
                style: style,
                audioActions: spec.audioActions,
                outputURL: stepOutURL
            )
            currentURL = stepOutURL
        }
        return outputURL
    }

    /// Async non-blocking variant of `redactVideoSegments(sourceURL:segments:style:outputURL:)` for SwiftUI / `@MainActor` callers.
    @discardableResult
    public func redactVideoSegmentsAsync(
        sourceURL: URL,
        segments: [VideoSegmentRedactionSpec],
        style: RedactionStyle,
        outputURL: URL
    ) async throws -> URL {
        let boxedSegments = EditingSendableBox(segments)
        return try await Task.detached(priority: .userInitiated) {
            try self.redactVideoSegments(
                sourceURL: sourceURL,
                segments: boxedSegments.value,
                style: style,
                outputURL: outputURL
            )
        }.value
    }

    /// Standard Edit Mode: trims a video using `AVAssetExportSession` (drops Esper seal).
    @discardableResult
    public func standardTrimVideo(
        sourceURL: URL,
        startSeconds: Double,
        endSeconds: Double,
        outputURL: URL
    ) async throws -> URL {
        #if canImport(AVFoundation)
        let asset = AVURLAsset(url: sourceURL)
        guard let exportSession = AVAssetExportSession(
            asset: asset,
            presetName: AVAssetExportPresetHighestQuality
        ) else {
            throw EsperEditingError.exportFailed("Unable to create AVAssetExportSession")
        }
        if FileManager.default.fileExists(atPath: outputURL.path) {
            try FileManager.default.removeItem(at: outputURL)
        }
        let start = CMTime(seconds: max(0, startSeconds), preferredTimescale: 600)
        let end = CMTime(seconds: max(startSeconds + 0.1, endSeconds), preferredTimescale: 600)
        exportSession.timeRange = CMTimeRange(start: start, end: end)
        exportSession.outputURL = outputURL
        exportSession.outputFileType = .mp4
        await exportSession.export()
        guard exportSession.status == .completed else {
            throw EsperEditingError.exportFailed(exportSession.error?.localizedDescription ?? "Trim failed")
        }
        return outputURL
        #else
        throw EsperEditingError.unsupportedPlatform
        #endif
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
}
