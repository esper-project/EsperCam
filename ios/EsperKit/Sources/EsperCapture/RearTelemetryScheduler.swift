import Foundation
#if canImport(CoreMedia)
import CoreMedia
#endif
import EsperCore

/// Phase inside Esper's 1.0-second Rear Photo continuous-AE capture window.
public enum RearSchedulerPhase: String, Equatable, Hashable, Sendable {
    /// `0.00–0.25 s`: Continuous AE warmup with `27 fps` Vernier cadence on Shadow vs `30 fps` Primary.
    case autoExposureWarmup = "AE_WARMUP"
    /// `0.25–0.96 s`: Match tightest asynchronous Primary + Shadow `Y`-plane pair (`<= 5,000 us` skew).
    case syncedPairCapture = "SYNCED_PAIR"
    /// `>= 0.96 s`: Finalize 1.0 s window and run deterministic Stage 3 stereo geometry.
    case windowFinalize = "WINDOW_FINALIZE"
}

/// Thermal throttling policy for the Rear MultiCam Photo pipeline.
public enum RearThermalPolicy: Equatable, Sendable {
    case nominal
    case reduced
    case pausedDropped

    public var isPaused: Bool {
        if case .pausedDropped = self { return true }
        return false
    }

    public var label: String {
        switch self {
        case .nominal: return "NOMINAL"
        case .reduced: return "SERIOUS_THROTTLED"
        case .pausedDropped: return "CRITICAL_PAUSED"
        }
    }

    public static func from(thermalState: ProcessInfo.ThermalState) -> RearThermalPolicy {
        switch thermalState {
        case .nominal, .fair:
            return .nominal
        case .serious:
            return .reduced
        case .critical:
            return .pausedDropped
        @unknown default:
            return .reduced
        }
    }
}

/// Deterministic action emitted by `RearTelemetryScheduler` on Primary frame arrivals.
public enum RearWindowAction: Equatable, Sendable {
    case none
    case captureSyncedPair
    case finalizeWindow(droppedThermal: Bool)
}

/// Self-contained copied luma plane (`Y`) captured asynchronously from a MultiCam stream.
/// Copying only the Y plane immediately on sample arrival prevents AVFoundation pixel-buffer pool starvation,
/// and `zeroize()` wipes plane bytes as soon as `Leaf 0` serialization completes.
public struct EsperCapturedYPlane: Equatable, Sendable {
    public var data: Data
    public let width: Int
    public let height: Int
    public let stride: Int
    public let hostUs: UInt64
    public let intrinsics: EsperL1Intrinsics
    public let intrinsicsFromAttachment: Bool

    public init(
        data: Data,
        width: Int,
        height: Int,
        stride: Int,
        hostUs: UInt64,
        intrinsics: EsperL1Intrinsics,
        intrinsicsFromAttachment: Bool = false
    ) {
        self.data = data
        self.width = width
        self.height = height
        self.stride = stride
        self.hostUs = hostUs
        self.intrinsics = intrinsics
        self.intrinsicsFromAttachment = intrinsicsFromAttachment
    }

    public mutating func zeroize() {
        if !data.isEmpty {
            data.resetBytes(in: 0..<data.count)
        }
        data.removeAll(keepingCapacity: false)
    }

    /// Computes an approximate 8-bit mean luma (`0...255`) over a 16×16 subsampled grid.
    /// Used solely for non-developer UI lighting guidance ("Too Dark"); never alters Layer 1 math or Leaf 0 CBOR.
    public func estimateMeanLuma() -> UInt8? {
        guard width > 0, height > 0, stride >= width else { return nil }
        let needed = (height - 1) * stride + width
        guard data.count >= needed else { return nil }
        let stepX = max(1, width / 16)
        let stepY = max(1, height / 16)
        var sum: UInt64 = 0
        var count: UInt64 = 0
        data.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            var rowIndex = stepY / 2
            while rowIndex < height {
                let row = rowIndex * stride
                var colIndex = stepX / 2
                while colIndex < width {
                    sum += UInt64(base[row + colIndex])
                    count += 1
                    colIndex += stepX
                }
                rowIndex += stepY
            }
        }
        guard count > 0 else { return nil }
        return UInt8(min(255, sum / count))
    }
}

/// Asynchronous timestamp-nearest Primary/Shadow frame pair matcher for `AVCaptureMultiCamSession`.
/// Independent rear physical sensors deliver callbacks asynchronously without `AVCaptureDataOutputSynchronizer`;
/// this matcher keeps bounded 4-slot sliding rings of recent Primary and Shadow `Y` planes so
/// asynchronous latency asymmetry (`<= 110 ms`) still pairs minimum `|t_P - t_S|` inside `[250, 960 ms)`,
/// and immediately zeroizes transient ring buffers on tight lock (`<= 2,500 us`) or window finalization.
public struct RearFramePairMatcher: Sendable {
    public static let maxRingCapacity: Int = 4
    public static let maxAllowedPairSkewUs: UInt32 = 5_000
    public static let tightLockSkewUs: UInt32 = 2_500

    private var recentPrimaries: [EsperCapturedYPlane] = []
    private var recentShadows: [EsperCapturedYPlane] = []
    private var bestPrimary: EsperCapturedYPlane?
    private var bestShadow: EsperCapturedYPlane?
    private var bestSkewUs: UInt32?

    public init() {}

    public var hasLatestShadow: Bool {
        !recentShadows.isEmpty || bestShadow != nil
    }

    public var hasBestPair: Bool {
        bestPrimary != nil && bestShadow != nil && bestSkewUs != nil
    }

    public var currentBestSkewUs: UInt32? {
        bestSkewUs
    }

    /// Returns `true` once an active pair satisfies `<= 2,500 us` skew, avoiding further copies.
    public var hasLockedTightPair: Bool {
        (bestSkewUs ?? UInt32.max) <= Self.tightLockSkewUs
    }

    /// Selective pre-copy gate for Primary frames before `memcpy` of the `Y` plane.
    public func shouldCopyPrimary(hostUs: UInt64) -> Bool {
        !hasLockedTightPair
    }

    /// Selective pre-copy gate for Shadow frames before `memcpy` of the `Y` plane.
    public func shouldCopyShadow(hostUs: UInt64) -> Bool {
        if hasLockedTightPair {
            return false
        }
        guard let currentBest = bestSkewUs, !recentPrimaries.isEmpty else {
            return true
        }
        for p in recentPrimaries {
            let delta = hostUs >= p.hostUs ? (hostUs - p.hostUs) : (p.hostUs - hostUs)
            if delta < UInt64(currentBest) {
                return true
            }
        }
        if let lastP = recentPrimaries.last, hostUs > lastP.hostUs {
            return true
        }
        return false
    }

    public mutating func recordPrimary(_ plane: EsperCapturedYPlane, capturePairActive: Bool) {
        guard !hasLockedTightPair else {
            return
        }
        while recentPrimaries.count >= Self.maxRingCapacity {
            var evicted = recentPrimaries.removeFirst()
            if bestPrimary?.hostUs != evicted.hostUs {
                evicted.zeroize()
            }
        }
        recentPrimaries.append(plane)
        evaluateAllPairsIfActive(capturePairActive: capturePairActive)
    }

    public mutating func recordShadow(_ plane: EsperCapturedYPlane, capturePairActive: Bool) {
        guard !hasLockedTightPair else {
            return
        }
        while recentShadows.count >= Self.maxRingCapacity {
            var evicted = recentShadows.removeFirst()
            if bestShadow?.hostUs != evicted.hostUs {
                evicted.zeroize()
            }
        }
        recentShadows.append(plane)
        evaluateAllPairsIfActive(capturePairActive: capturePairActive)
    }

    private mutating func evaluateAllPairsIfActive(capturePairActive: Bool) {
        guard capturePairActive, !recentPrimaries.isEmpty, !recentShadows.isEmpty else {
            return
        }
        var bestCandidateP: EsperCapturedYPlane?
        var bestCandidateS: EsperCapturedYPlane?
        var bestCandidateSkew: UInt32 = bestSkewUs ?? UInt32.max

        for p in recentPrimaries {
            for s in recentShadows {
                let skew64 = p.hostUs >= s.hostUs ? (p.hostUs - s.hostUs) : (s.hostUs - p.hostUs)
                let skew = UInt32(min(UInt64(UInt32.max), skew64))
                if bestSkewUs == nil && bestCandidateP == nil {
                    bestCandidateP = p
                    bestCandidateS = s
                    bestCandidateSkew = skew
                } else if skew < bestCandidateSkew {
                    bestCandidateP = p
                    bestCandidateS = s
                    bestCandidateSkew = skew
                }
            }
        }

        if let newP = bestCandidateP, let newS = bestCandidateS {
            var prevP = bestPrimary
            var prevS = bestShadow
            bestPrimary = newP
            bestShadow = newS
            bestSkewUs = bestCandidateSkew
            if prevP?.hostUs != newP.hostUs,
               let oldP = prevP,
               !recentPrimaries.contains(where: { $0.hostUs == oldP.hostUs }) {
                prevP?.zeroize()
            }
            if prevS?.hostUs != newS.hostUs,
               let oldS = prevS,
               !recentShadows.contains(where: { $0.hostUs == oldS.hostUs }) {
                prevS?.zeroize()
            }
        }

        if hasLockedTightPair {
            zeroizeRingsKeepingBest()
        }
    }

    private mutating func zeroizeRingsKeepingBest() {
        while !recentPrimaries.isEmpty {
            var evicted = recentPrimaries.removeFirst()
            if bestPrimary?.hostUs != evicted.hostUs {
                evicted.zeroize()
            }
        }
        while !recentShadows.isEmpty {
            var evicted = recentShadows.removeFirst()
            if bestShadow?.hostUs != evicted.hostUs {
                evicted.zeroize()
            }
        }
    }

    /// Returns the best Primary+Shadow pair and immediately clears/zeroizes transient slots.
    /// The caller owns the returned `EsperCapturedYPlane` values and must call `.zeroize()` when done.
    public mutating func consumeBestPairAndZeroizeTransient() -> (primary: EsperCapturedYPlane, shadow: EsperCapturedYPlane, pairSkewUs: UInt32)? {
        zeroizeRingsKeepingBest()

        guard let bp = bestPrimary, let bs = bestShadow, let skew = bestSkewUs else {
            var mutP = bestPrimary
            bestPrimary = nil
            mutP?.zeroize()
            var mutS = bestShadow
            bestShadow = nil
            mutS?.zeroize()
            bestSkewUs = nil
            return nil
        }

        bestPrimary = nil
        bestShadow = nil
        bestSkewUs = nil
        return (bp, bs, skew)
    }

    /// Zeroizes and releases all transient and retained plane buffers.
    public mutating func resetAndZeroize() {
        var mutP = bestPrimary
        bestPrimary = nil
        var mutS = bestShadow
        bestShadow = nil
        bestSkewUs = nil

        while !recentPrimaries.isEmpty {
            var evicted = recentPrimaries.removeFirst()
            evicted.zeroize()
        }
        while !recentShadows.isEmpty {
            var evicted = recentShadows.removeFirst()
            evicted.zeroize()
        }
        mutP?.zeroize()
        mutS?.zeroize()
    }
}

/// Deterministic 1.0-second Rear MultiCam Photo cadence controller (continuous AE).
public final class RearTelemetryScheduler: @unchecked Sendable {
    public static let windowDurationUs: UInt64 = 1_000_000
    public static let warmupEndMs: UInt64 = 250
    public static let pairMatchStartMs: UInt64 = 250
    public static let windowFinalizeMs: UInt64 = 960

    /// Steady Vernier frame rates (`30 fps` Primary vs `27 fps` Shadow) yield `3,704 us`/frame phase sweep
    /// across independent rear sensors without triggering AVFoundation AE pipeline stalls.
    public static let primaryTargetFps: Int32 = 30
    public static let shadowVernierFps: Int32 = 27

    /// Shadow format resolution step-down ladder when `hardwareCost > 1.0`.
    public static let shadowResolutionLadder: [(width: Int32, height: Int32)] = [
        (3840, 2160),
        (1920, 1440),
        (1920, 1080),
        (1280, 720),
        (640, 480),
    ]

    private let lock = NSLock()
    private var windowStartUs: UInt64?
    private var hasCapturedSyncedPair: Bool = false
    private var currentPhase: RearSchedulerPhase = .autoExposureWarmup
    private var thermalPolicy: RearThermalPolicy = .nominal

    public init() {}

    /// Maps zoom factor and available rear lenses to Primary + Shadow pair ID.
    /// Returns `nil` on single-rear-lens devices (`UNAVAILABLE_HARDWARE`).
    public static func selectLensPair(
        zoomFactor: CGFloat,
        hasUltraWide: Bool,
        hasWide: Bool,
        hasTelephoto: Bool
    ) -> (pairId: EsperLensPairId, primary: LensType, shadow: LensType)? {
        if zoomFactor < 0.9 && hasUltraWide && hasWide {
            return (.uwW, .ultraWide, .wide)
        }
        if zoomFactor >= 2.9 && hasTelephoto && hasWide {
            return (.teleW, .telephoto, .wide)
        }
        if hasWide && hasUltraWide {
            return (.wUw, .wide, .ultraWide)
        }
        return nil
    }

    /// Hysteresis-aware lens pair selector for continuous drag/pinch zoom in Rear Photo Mode.
    /// Prevents rapid MultiCam session rebuild chatter across the Ultra Wide / Wide (`0.85x–1.0x`)
    /// and Wide / Telephoto (`tele-0.25x–tele-0.10x`) thresholds.
    public static func selectLensPairWithHysteresis(
        zoomFactor: CGFloat,
        currentPair: EsperLensPairId,
        teleSwitchDisplayZoom: CGFloat = 3.0,
        hasUltraWide: Bool,
        hasWide: Bool,
        hasTelephoto: Bool
    ) -> (pairId: EsperLensPairId, primary: LensType, shadow: LensType)? {
        if hasTelephoto && hasWide {
            if currentPair == .teleW && zoomFactor >= teleSwitchDisplayZoom - 0.25 {
                return (.teleW, .telephoto, .wide)
            }
            if currentPair != .teleW && zoomFactor >= teleSwitchDisplayZoom - 0.10 {
                return (.teleW, .telephoto, .wide)
            }
        }
        if hasUltraWide && hasWide {
            if currentPair == .uwW {
                if zoomFactor < 1.0 {
                    return (.uwW, .ultraWide, .wide)
                }
                return (.wUw, .wide, .ultraWide)
            }
            if currentPair == .wUw {
                if zoomFactor >= 0.85 {
                    return (.wUw, .wide, .ultraWide)
                }
                return (.uwW, .ultraWide, .wide)
            }
        }
        let mappedZoom: CGFloat
        if zoomFactor >= teleSwitchDisplayZoom - 0.10 {
            mappedZoom = 3.0
        } else if zoomFactor < 0.9 {
            mappedZoom = 0.5
        } else {
            mappedZoom = 1.0
        }
        return selectLensPair(
            zoomFactor: mappedZoom,
            hasUltraWide: hasUltraWide,
            hasWide: hasWide,
            hasTelephoto: hasTelephoto
        )
    }

    /// Maps user display zoom factor to `zoom_d10` (`5 = 0.5x`, `10 = 1.0x`, `20 = 2.0x`).
    public static func zoomD10(for zoomFactor: CGFloat) -> UInt8 {
        guard zoomFactor.isFinite && zoomFactor > 0 else { return 10 }
        let scaled = (Double(zoomFactor) * 10.0).rounded()
        return UInt8(clamping: Int(max(1.0, min(scaled, 250.0))))
    }

    /// Pure phase lookup for unit testing (`elapsedMs` within `[0, 1000]`).
    public static func phase(elapsedMs: UInt64) -> RearSchedulerPhase {
        if elapsedMs < warmupEndMs {
            return .autoExposureWarmup
        } else if elapsedMs < windowFinalizeMs {
            return .syncedPairCapture
        } else {
            return .windowFinalize
        }
    }

    /// Resets scheduler state to start a fresh 1.0-second window.
    public func resetWindow(
        startUs: UInt64? = nil,
        thermalState: ProcessInfo.ThermalState = ProcessInfo.processInfo.thermalState
    ) {
        lock.lock()
        defer { lock.unlock() }
        windowStartUs = startUs
        hasCapturedSyncedPair = false
        currentPhase = .autoExposureWarmup
        thermalPolicy = RearThermalPolicy.from(thermalState: thermalState)
    }

    public var phaseSnapshot: RearSchedulerPhase {
        lock.lock()
        defer { lock.unlock() }
        return currentPhase
    }

    public var windowStartUsSnapshot: UInt64? {
        lock.lock()
        defer { lock.unlock() }
        return windowStartUs
    }

    public func currentElapsedMs(at hostUs: UInt64) -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        guard let startUs = windowStartUs, hostUs >= startUs else { return 0 }
        return (hostUs - startUs) / 1_000
    }

    public var currentThermalPolicy: RearThermalPolicy {
        lock.lock()
        defer { lock.unlock() }
        return thermalPolicy
    }

    /// Advances the continuous-AE scheduler at a Primary camera frame arrival timestamp.
    public func step(
        hostUs: UInt64,
        thermalState: ProcessInfo.ThermalState
    ) -> (phase: RearSchedulerPhase, action: RearWindowAction, windowStartUs: UInt64) {
        lock.lock()
        defer { lock.unlock() }

        thermalPolicy = RearThermalPolicy.from(thermalState: thermalState)
        if windowStartUs == nil {
            windowStartUs = hostUs
        }
        let startUs = windowStartUs ?? hostUs
        let elapsedUs = hostUs >= startUs ? (hostUs - startUs) : 0
        let elapsedMs = elapsedUs / 1_000
        let phaseNow = Self.phase(elapsedMs: elapsedMs)
        currentPhase = phaseNow

        if elapsedMs >= Self.windowFinalizeMs {
            let droppedThermal = thermalPolicy.isPaused
            let prevStart = startUs
            windowStartUs = hostUs
            hasCapturedSyncedPair = false
            currentPhase = .autoExposureWarmup
            return (.windowFinalize, .finalizeWindow(droppedThermal: droppedThermal), prevStart)
        }

        if phaseNow == .syncedPairCapture && !hasCapturedSyncedPair {
            hasCapturedSyncedPair = true
            return (phaseNow, .captureSyncedPair, startUs)
        }

        return (phaseNow, .none, startUs)
    }
}
