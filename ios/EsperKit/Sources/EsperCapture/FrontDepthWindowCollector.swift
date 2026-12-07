import Foundation
import EsperCore

/// Self-contained copied unfiltered `DepthFloat16` frame aligned to the unified host clock.
/// Copying only raw 16-bit depth rows immediately on synchronizer arrival prevents AVFoundation
/// depth buffer-pool starvation, and `zeroize()` wipes bytes right after `Leaf 0` serialization.
public struct EsperCapturedDepthFrame: Equatable, Sendable {
    public var data: Data
    public let width: Int
    public let height: Int
    public let hostUs: UInt64
    public let skewUs: UInt32
    public let intrinsics: EsperL1Intrinsics
    public let inverseLensDistortionLut: [Float]?
    public let distortionCenterX: Double
    public let distortionCenterY: Double
    public let isFiltered: Bool
    public let isAbsoluteAccuracy: Bool
    public let isHighQuality: Bool
    public let hasPairedVideoFrame: Bool

    public init(
        data: Data,
        width: Int,
        height: Int,
        hostUs: UInt64,
        skewUs: UInt32,
        intrinsics: EsperL1Intrinsics,
        inverseLensDistortionLut: [Float]? = nil,
        distortionCenterX: Double = 0.0,
        distortionCenterY: Double = 0.0,
        isFiltered: Bool,
        isAbsoluteAccuracy: Bool,
        isHighQuality: Bool,
        hasPairedVideoFrame: Bool
    ) {
        self.data = data
        self.width = width
        self.height = height
        self.hostUs = hostUs
        self.skewUs = skewUs
        self.intrinsics = intrinsics
        self.inverseLensDistortionLut = inverseLensDistortionLut
        self.distortionCenterX = distortionCenterX
        self.distortionCenterY = distortionCenterY
        self.isFiltered = isFiltered
        self.isAbsoluteAccuracy = isAbsoluteAccuracy
        self.isHighQuality = isHighQuality
        self.hasPairedVideoFrame = hasPairedVideoFrame
    }

    public mutating func zeroize() {
        if !data.isEmpty {
            data.resetBytes(in: 0..<data.count)
        }
        data.removeAll(keepingCapacity: false)
    }
}

/// Window-buffered TrueDepth frame selector across one `1.0 s` Front capture segment.
///
/// Front TrueDepth streams deliver paired video + `DepthFloat16` via `AVCaptureDataOutputSynchronizer`.
/// To avoid redundant `CVPixelBuffer` copies while retaining drop resilience, this selector skips
/// pre-gate frames (`< 650 ms`), copies **one** clean `ABS+HI` synchronized frame inside `[650, 960 ms]`
/// (up to 1 copy/sec, upgrading only if an initial fallback frame was unpaired or low-quality), and
/// latches any `isDepthDataFiltered == true` violation across the entire window without copying.
public struct FrontDepthWindowCollector: Sendable {
    public static let captureGateStartMs: UInt64 = 650
    public static let windowFinalizeUs: UInt64 = 960_000
    public static let maxPairSkewUs: UInt32 = 10_000
    public static let tightSkewTieUs: UInt32 = 2_000

    public private(set) var videoFrameCount: Int = 0
    public private(set) var depthFrameCount: Int = 0
    public private(set) var droppedDepthCount: Int = 0
    public private(set) var lastVideoHostUs: UInt64?
    public private(set) var observedFilteringViolation: Bool = false

    private var bestFrame: EsperCapturedDepthFrame?
    private var bestInGate: Bool = false

    public init() {}

    public mutating func recordVideoFrame(hostUs: UInt64) {
        videoFrameCount += 1
        lastVideoHostUs = hostUs
    }

    public mutating func recordDroppedDepth() {
        droppedDepthCount += 1
    }

    /// Determines whether an arriving depth callback should lock and copy its `CVPixelBuffer` map.
    ///
    /// Returns `false` for filtered frames (caller still calls `recordSkippedDepthFrame(isFiltered: true)`
    /// to latch `FILTERING_VIOLATION` without a wasted memcpy), pre-gate frames (`< 650 ms`), and
    /// subsequent frames once a tight `ABS+HI` synchronized frame has been captured in-gate.
    public func shouldCopyDepthFrame(
        elapsedMs: UInt64,
        isFiltered: Bool,
        isAbsoluteAccuracy: Bool,
        isHighQuality: Bool,
        hasPairedVideoFrame: Bool = true,
        skewUs: UInt32 = 0
    ) -> Bool {
        if isFiltered || observedFilteringViolation {
            return false
        }
        guard elapsedMs >= Self.captureGateStartMs else {
            return false
        }
        guard let cur = bestFrame else {
            return true
        }
        if !bestInGate {
            return true
        }

        let curSynced = cur.hasPairedVideoFrame && cur.skewUs <= Self.maxPairSkewUs
        let curValid = cur.isAbsoluteAccuracy && cur.isHighQuality
        if curSynced && curValid && cur.skewUs <= Self.tightSkewTieUs {
            return false
        }

        let candSynced = hasPairedVideoFrame && skewUs <= Self.maxPairSkewUs
        if candSynced != curSynced {
            return candSynced
        }
        let candValid = isAbsoluteAccuracy && isHighQuality
        if candValid != curValid {
            return candValid
        }
        return skewUs < cur.skewUs
    }

    public mutating func recordSkippedDepthFrame(isFiltered: Bool) {
        depthFrameCount += 1
        if isFiltered {
            observedFilteringViolation = true
            bestFrame?.zeroize()
            bestFrame = nil
            bestInGate = false
        }
    }

    public mutating func recordDepthFrame(_ frame: EsperCapturedDepthFrame, elapsedMs: UInt64) {
        depthFrameCount += 1
        if frame.isFiltered || observedFilteringViolation {
            observedFilteringViolation = true
            var discard = frame
            discard.zeroize()
            bestFrame?.zeroize()
            bestFrame = nil
            bestInGate = false
            return
        }

        let candInGate = elapsedMs >= Self.captureGateStartMs
        guard let existing = bestFrame else {
            bestFrame = frame
            bestInGate = candInGate
            return
        }

        if Self.isCandidateBetter(frame, candInGate: candInGate, than: existing, existingInGate: bestInGate) {
            bestFrame?.zeroize()
            bestFrame = frame
            bestInGate = candInGate
        } else {
            var discard = frame
            discard.zeroize()
        }
    }

    /// Returns the winning frame + counters and resets all transient window state.
    /// Caller owns `frame` and must call `.zeroize()` right after `Leaf 0` serialization.
    public mutating func consumeAndReset() -> (
        frame: EsperCapturedDepthFrame?,
        observedFilteringViolation: Bool,
        videoFrameCount: Int,
        depthFrameCount: Int,
        droppedDepthCount: Int
    ) {
        let outFrame = bestFrame
        let outFilt = observedFilteringViolation
        let outV = videoFrameCount
        let outD = depthFrameCount
        let outDrop = droppedDepthCount

        bestFrame = nil
        bestInGate = false
        observedFilteringViolation = false
        videoFrameCount = 0
        depthFrameCount = 0
        droppedDepthCount = 0
        lastVideoHostUs = nil
        return (outFrame, outFilt, outV, outD, outDrop)
    }

    public mutating func resetAndZeroize() {
        bestFrame?.zeroize()
        bestFrame = nil
        bestInGate = false
        observedFilteringViolation = false
        videoFrameCount = 0
        depthFrameCount = 0
        droppedDepthCount = 0
        lastVideoHostUs = nil
    }

    private static func isCandidateBetter(
        _ cand: EsperCapturedDepthFrame,
        candInGate: Bool,
        than cur: EsperCapturedDepthFrame,
        existingInGate: Bool
    ) -> Bool {
        let candSynced = cand.hasPairedVideoFrame && cand.skewUs <= maxPairSkewUs
        let curSynced = cur.hasPairedVideoFrame && cur.skewUs <= maxPairSkewUs
        if candSynced != curSynced {
            return candSynced
        }

        let candValidMeta = cand.isAbsoluteAccuracy && cand.isHighQuality
        let curValidMeta = cur.isAbsoluteAccuracy && cur.isHighQuality
        if candValidMeta != curValidMeta {
            return candValidMeta
        }

        let candClockOk = cand.skewUs <= maxPairSkewUs
        let curClockOk = cur.skewUs <= maxPairSkewUs
        if candClockOk != curClockOk {
            return candClockOk
        }

        if candInGate != existingInGate {
            return candInGate
        }

        if cand.skewUs <= tightSkewTieUs && cur.skewUs <= tightSkewTieUs {
            return cand.hostUs >= cur.hostUs
        }
        if cand.skewUs != cur.skewUs {
            return cand.skewUs < cur.skewUs
        }
        return cand.hostUs >= cur.hostUs
    }
}

/// Pure metadata descriptor for ranking `AVCaptureDevice.Format` + `DepthFloat16` pairs.
public struct FrontTrueDepthFormatCandidate: Equatable, Sendable {
    public let index: Int
    public let videoWidth: Int32
    public let videoHeight: Int32
    public let isFullRangeYuv: Bool
    public let isVideoBinned: Bool
    public let videoSupports30Fps: Bool
    public let videoMaxFps: Double
    public let depthWidth: Int32
    public let depthHeight: Int32
    public let depthMaxFps: Double

    public init(
        index: Int,
        videoWidth: Int32,
        videoHeight: Int32,
        isFullRangeYuv: Bool,
        isVideoBinned: Bool = false,
        videoSupports30Fps: Bool,
        videoMaxFps: Double,
        depthWidth: Int32,
        depthHeight: Int32,
        depthMaxFps: Double
    ) {
        self.index = index
        self.videoWidth = videoWidth
        self.videoHeight = videoHeight
        self.isFullRangeYuv = isFullRangeYuv
        self.isVideoBinned = isVideoBinned
        self.videoSupports30Fps = videoSupports30Fps
        self.videoMaxFps = videoMaxFps
        self.depthWidth = depthWidth
        self.depthHeight = depthHeight
        self.depthMaxFps = depthMaxFps
    }

    public var depthArea: Int64 {
        Int64(max(0, depthWidth)) * Int64(max(0, depthHeight))
    }

    public var videoArea: Int64 {
        Int64(max(0, videoWidth)) * Int64(max(0, videoHeight))
    }

    public var isPracticalVideoWidth: Bool {
        (1280...2320).contains(videoWidth)
    }

    public var matchesAspectRatio: Bool {
        guard videoWidth > 0, videoHeight > 0, depthWidth > 0, depthHeight > 0 else {
            return false
        }
        let vRatio = Double(videoWidth) / Double(videoHeight)
        let dRatio = Double(depthWidth) / Double(depthHeight)
        return abs(vRatio - dRatio) <= 0.12
    }
}

/// Selects the highest-resolution `DepthFloat16` format paired with `30 fps` binned video and depth.
public func selectBestTrueDepthFormatIndex(
    from candidates: [FrontTrueDepthFormatCandidate]
) -> Int? {
    let best = candidates.max { a, b in
        if a.videoSupports30Fps != b.videoSupports30Fps {
            return !a.videoSupports30Fps && b.videoSupports30Fps
        }
        if a.depthArea != b.depthArea {
            return a.depthArea < b.depthArea
        }
        if a.isPracticalVideoWidth != b.isPracticalVideoWidth {
            return !a.isPracticalVideoWidth && b.isPracticalVideoWidth
        }
        let aDepth30 = a.depthMaxFps >= 29.0
        let bDepth30 = b.depthMaxFps >= 29.0
        if aDepth30 != bDepth30 {
            return !aDepth30 && bDepth30
        }
        if a.isFullRangeYuv != b.isFullRangeYuv {
            return !a.isFullRangeYuv && b.isFullRangeYuv
        }
        if a.isVideoBinned != b.isVideoBinned {
            return !a.isVideoBinned && b.isVideoBinned
        }
        if a.matchesAspectRatio != b.matchesAspectRatio {
            return !a.matchesAspectRatio && b.matchesAspectRatio
        }
        if abs(a.depthMaxFps - b.depthMaxFps) > 0.5 {
            return a.depthMaxFps < b.depthMaxFps
        }
        if abs(a.videoMaxFps - b.videoMaxFps) > 0.5 {
            return a.videoMaxFps > b.videoMaxFps
        }
        return a.videoArea < b.videoArea
    }
    return best?.index
}

/// AVFoundation-free frame-rate range descriptor (`AVFrameRateRange` mirror for unit testing).
public struct FrontFrameRateRangeSpec: Equatable, Sendable {
    public let minFrameRate: Double
    public let maxFrameRate: Double

    public init(minFrameRate: Double, maxFrameRate: Double) {
        self.minFrameRate = minFrameRate
        self.maxFrameRate = maxFrameRate
    }
}

/// Resolved bounded frame-rate window `[minFps, maxFps]` for front TrueDepth capture.
public struct FrontFrameRateBounds: Equatable, Sendable {
    public static let defaultTargetMaxFps: Double = 30.0
    public static let defaultLowLightMinFps: Double = 24.0

    public let rangeIndex: Int
    public let minFps: Double
    public let maxFps: Double

    public init(rangeIndex: Int, minFps: Double, maxFps: Double) {
        self.rangeIndex = rangeIndex
        self.minFps = minFps
        self.maxFps = maxFps
    }
}

/// Resolves bounded `[minFps, maxFps]` bounds (`[24, 30] fps` by default) from a format's
/// supported frame-rate ranges so low-light Auto Exposure raises ISO instead of collapsing
/// preview and TrueDepth callbacks to `1-5 fps`.
public func resolveFrontTrueDepthFrameRateBounds(
    from ranges: [FrontFrameRateRangeSpec],
    targetMinFps: Double = FrontFrameRateBounds.defaultLowLightMinFps,
    targetMaxFps: Double = FrontFrameRateBounds.defaultTargetMaxFps
) -> FrontFrameRateBounds? {
    let valid: [(idx: Int, range: FrontFrameRateRangeSpec)] = ranges.enumerated().compactMap { idx, r in
        guard r.minFrameRate.isFinite, r.maxFrameRate.isFinite,
              r.minFrameRate > 0.0, r.maxFrameRate >= r.minFrameRate else {
            return nil
        }
        return (idx, r)
    }
    guard !valid.isEmpty else {
        return nil
    }

    let reqMax = max(1.0, targetMaxFps)
    let reqMin = max(1.0, min(targetMinFps, reqMax))

    let coveringMax = valid.filter { item in
        item.range.minFrameRate <= reqMax + 0.01 && item.range.maxFrameRate >= reqMax - 0.01
    }

    let chosen: (idx: Int, range: FrontFrameRateRangeSpec)
    if !coveringMax.isEmpty {
        chosen = coveringMax.min { a, b in
            let aCoversMin = a.range.minFrameRate <= reqMin + 0.01
            let bCoversMin = b.range.minFrameRate <= reqMin + 0.01
            if aCoversMin != bCoversMin {
                return aCoversMin && !bCoversMin
            }
            if abs(a.range.maxFrameRate - b.range.maxFrameRate) > 0.01 {
                return a.range.maxFrameRate < b.range.maxFrameRate
            }
            return a.idx < b.idx
        }!
    } else {
        chosen = valid.max { a, b in
            if abs(a.range.maxFrameRate - b.range.maxFrameRate) > 0.01 {
                return a.range.maxFrameRate < b.range.maxFrameRate
            }
            return a.idx > b.idx
        }!
    }

    let effectiveMaxFps = min(chosen.range.maxFrameRate, max(chosen.range.minFrameRate, reqMax))
    let effectiveMinFps = min(effectiveMaxFps, max(chosen.range.minFrameRate, reqMin))
    return FrontFrameRateBounds(
        rangeIndex: chosen.idx,
        minFps: effectiveMinFps,
        maxFps: effectiveMaxFps
    )
}
