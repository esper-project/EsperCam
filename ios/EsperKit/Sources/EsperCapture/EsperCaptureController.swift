import Foundation
import CoreMedia
import CoreVideo
#if canImport(CoreImage)
import CoreImage
#endif
#if canImport(ImageIO)
import ImageIO
#endif
#if canImport(AVFoundation)
@preconcurrency import AVFoundation
#endif
#if canImport(simd)
import simd
#endif
#if canImport(os)
import os
#endif
#if os(iOS)
import UIKit
#endif
import EsperCore

/// Supported capture interface orientations aligned with built-in stereo microphone axes.
public enum EsperAudioAxisOrientation: Equatable, Sendable {
    case portrait
    case portraitUpsideDown
    case landscapeLeft
    case landscapeRight
    case unknown

    public var isLandscape: Bool {
        self == .landscapeLeft || self == .landscapeRight
    }
}

public enum EsperCaptureMode: String, CaseIterable, Equatable, Sendable {
    case photo = "PHOTO"
    case video = "VIDEO"
}

public enum EsperFlashMode: String, CaseIterable, Equatable, Sendable {
    case auto = "Auto"
    case on = "On"
    case off = "Off"
}

public enum EsperAspectRatio: String, CaseIterable, Equatable, Sendable {
    case fourThree = "4:3"
    case oneOne = "1:1"
    case sixteenNine = "16:9"

    public var landscapeRatio: CGFloat {
        switch self {
        case .fourThree: return 4.0 / 3.0
        case .oneOne: return 1.0
        case .sixteenNine: return 16.0 / 9.0
        }
    }
}

public struct EsperZoomPill: Identifiable, Equatable, Sendable {
    public let id: String
    public let label: String
    public let factor: CGFloat

    public init(id: String, label: String, factor: CGFloat) {
        self.id = id
        self.label = label
        self.factor = factor
    }
}

/// Live Layer 1 Photo snapshot displayed in the Developer HUD and telemetry inspector.
public struct EsperLiveTelemetrySnapshot: Sendable {
    public let decodedLeaf0: DecodedLeaf0Report
    public let deviceModel: String
    public let position: CameraPosition
    public let captureMode: EsperCaptureMode
    public let lensPair: EsperLensPairId
    public let zoomFactor: CGFloat
    public let hardwareCost: Float
    public let thermalStateLabel: String
    public let schedulerPhase: String
    public let imuSampleCount: Int
    public let imuRotMeanUrps: UInt32
    public let imuExcessSkewUs: UInt32
    public let isMultiCamActive: Bool
    public let is4k60UnsupportedMode: Bool
    public let primaryGdcEnabled: Bool
    public let shadowGdcEnabled: Bool
    public let wideLutCached: Bool
    public let pairSkewUs: UInt32
    public let primaryFrameCount: Int
    public let shadowFrameCount: Int
    public let primaryMeanLuma: UInt8?
    public let diagnosticMessage: String?
    /// Unified host monotonic end timestamp (`CMClockGetHostTimeClock()` microseconds) of the backing Layer 1 window.
    public let hostEndUs: UInt64

    public init(
        decodedLeaf0: DecodedLeaf0Report,
        deviceModel: String,
        position: CameraPosition,
        captureMode: EsperCaptureMode = .photo,
        lensPair: EsperLensPairId,
        zoomFactor: CGFloat,
        hardwareCost: Float,
        thermalStateLabel: String,
        schedulerPhase: String,
        imuSampleCount: Int,
        imuRotMeanUrps: UInt32,
        imuExcessSkewUs: UInt32,
        isMultiCamActive: Bool,
        is4k60UnsupportedMode: Bool,
        primaryGdcEnabled: Bool = false,
        shadowGdcEnabled: Bool = false,
        wideLutCached: Bool = false,
        pairSkewUs: UInt32,
        primaryFrameCount: Int = 0,
        shadowFrameCount: Int = 0,
        primaryMeanLuma: UInt8? = nil,
        diagnosticMessage: String? = nil,
        hostEndUs: UInt64? = nil
    ) {
        self.decodedLeaf0 = decodedLeaf0
        self.deviceModel = deviceModel
        self.position = position
        self.captureMode = captureMode
        self.lensPair = lensPair
        self.zoomFactor = zoomFactor
        self.hardwareCost = hardwareCost
        self.thermalStateLabel = thermalStateLabel
        self.schedulerPhase = schedulerPhase
        self.imuSampleCount = imuSampleCount
        self.imuRotMeanUrps = imuRotMeanUrps
        self.imuExcessSkewUs = imuExcessSkewUs
        self.isMultiCamActive = isMultiCamActive
        self.is4k60UnsupportedMode = is4k60UnsupportedMode
        self.primaryGdcEnabled = primaryGdcEnabled
        self.shadowGdcEnabled = shadowGdcEnabled
        self.wideLutCached = wideLutCached
        self.pairSkewUs = pairSkewUs
        self.primaryFrameCount = primaryFrameCount
        self.shadowFrameCount = shadowFrameCount
        self.primaryMeanLuma = primaryMeanLuma
        self.diagnosticMessage = diagnosticMessage
        self.hostEndUs = hostEndUs ?? decodedLeaf0.captureUs
    }
}

/// Latest-slot coalescing coordinator for Layer 1 window analysis (1 running + 1 latest pending slot).
/// When analysis runs slower than the 1 Hz capture cadence, older unstarted windows are evicted and
/// immediately zeroized so the newest window is always processed next without stalling or growing memory.
internal final class EsperAnalysisCoalescer: @unchecked Sendable {
    private struct PendingSlot {
        let position: CameraPosition
        let endUs: UInt64
        let onEvict: @Sendable () -> Void
        let execute: @Sendable (@escaping @Sendable () -> Void) -> Void
    }

    private struct Waiter {
        let continuation: CheckedContinuation<Void, Never>
        let timeoutWorkItem: DispatchWorkItem
    }

    private let lock = NSLock()
    private let timeoutQueue = DispatchQueue(label: "org.esper.capture.analysisWaiterTimeout", qos: .userInitiated)
    private var isRunning: Bool = false
    private var activeJob: (position: CameraPosition, endUs: UInt64)?
    private var pendingJob: PendingSlot?
    private var waiters: [UUID: Waiter] = [:]

    deinit {
        cancelPendingAndWakeWaiters()
    }

    func submit(
        position: CameraPosition,
        endUs: UInt64,
        onEvict: @escaping @Sendable () -> Void,
        execute: @escaping @Sendable (@escaping @Sendable () -> Void) -> Void
    ) {
        let slot = PendingSlot(position: position, endUs: endUs, onEvict: onEvict, execute: execute)
        var evicted: PendingSlot?
        var shouldStartNow = false

        lock.lock()
        if !isRunning {
            isRunning = true
            activeJob = (position, endUs)
            shouldStartNow = true
        } else {
            evicted = pendingJob
            pendingJob = slot
        }
        lock.unlock()

        evicted?.onEvict()
        if shouldStartNow {
            slot.execute { [weak self] in
                self?.finishCurrentAndDrain()
            }
        }
    }

    private func finishCurrentAndDrain() {
        let toWake: [Waiter]
        let nextSlot: PendingSlot?

        lock.lock()
        toWake = Array(waiters.values)
        waiters.removeAll()
        if let next = pendingJob {
            pendingJob = nil
            activeJob = (next.position, next.endUs)
            nextSlot = next
        } else {
            isRunning = false
            activeJob = nil
            nextSlot = nil
        }
        lock.unlock()

        for waiter in toWake {
            waiter.timeoutWorkItem.cancel()
            waiter.continuation.resume()
        }
        if let nextSlot {
            nextSlot.execute { [weak self] in
                self?.finishCurrentAndDrain()
            }
        }
    }

    func cancelPendingAndWakeWaiters() {
        let evicted: PendingSlot?
        let toWake: [Waiter]

        lock.lock()
        evicted = pendingJob
        pendingJob = nil
        toWake = Array(waiters.values)
        waiters.removeAll()
        lock.unlock()

        evicted?.onEvict()
        for waiter in toWake {
            waiter.timeoutWorkItem.cancel()
            waiter.continuation.resume()
        }
    }

    private static func matchesPreShutter(
        job: (position: CameraPosition, endUs: UInt64)?,
        position: CameraPosition,
        shutterUs: UInt64,
        maxAgeUs: UInt64
    ) -> Bool {
        guard let job, job.position == position, job.endUs <= shutterUs else {
            return false
        }
        return (shutterUs - job.endUs) <= maxAgeUs
    }

    private func hasMatchingPreShutterJobLocked(
        position: CameraPosition,
        shutterUs: UInt64,
        maxAgeUs: UInt64
    ) -> Bool {
        Self.matchesPreShutter(job: activeJob, position: position, shutterUs: shutterUs, maxAgeUs: maxAgeUs)
            || Self.matchesPreShutter(
                job: pendingJob.map { ($0.position, $0.endUs) },
                position: position,
                shutterUs: shutterUs,
                maxAgeUs: maxAgeUs
            )
    }

    func hasMatchingPreShutterJob(
        position: CameraPosition,
        shutterUs: UInt64,
        maxAgeUs: UInt64
    ) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return hasMatchingPreShutterJobLocked(position: position, shutterUs: shutterUs, maxAgeUs: maxAgeUs)
    }

    /// Waits until the next analysis job finishes or `timeoutSeconds` elapses, returning immediately
    /// if no matching pre-shutter job is active or queued under the lock.
    func waitForNextPreShutterCompletion(
        position: CameraPosition,
        shutterUs: UInt64,
        maxAgeUs: UInt64,
        timeoutSeconds: TimeInterval
    ) async {
        guard timeoutSeconds > 0 else { return }
        let token = UUID()
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let workItem = DispatchWorkItem { [weak self] in
                self?.resumeWaiter(id: token)
            }
            lock.lock()
            guard hasMatchingPreShutterJobLocked(position: position, shutterUs: shutterUs, maxAgeUs: maxAgeUs) else {
                lock.unlock()
                continuation.resume()
                return
            }
            waiters[token] = Waiter(continuation: continuation, timeoutWorkItem: workItem)
            lock.unlock()
            timeoutQueue.asyncAfter(deadline: .now() + timeoutSeconds, execute: workItem)
        }
    }

    private func resumeWaiter(id: UUID) {
        lock.lock()
        let removed = waiters.removeValue(forKey: id)
        lock.unlock()
        if let removed {
            removed.timeoutWorkItem.cancel()
            removed.continuation.resume()
        }
    }
}

/// Ordered AVFoundation session teardown invariant to avoid tearing down synchronized outputs
/// or a still-attached `AVCaptureVideoPreviewLayer` during Front <-> Rear transitions.
public enum EsperSessionTeardownStep: String, Equatable, Sendable {
    case detachPreviewLayer
    case clearDelegates
    case stopRunning
    case drainCallbackQueues
    case releaseSynchronizer
    case removeOutputsAndInputs

    public static let requiredOrder: [EsperSessionTeardownStep] = [
        .detachPreviewLayer,
        .clearDelegates,
        .stopRunning,
        .drainCallbackQueues,
        .releaseSynchronizer,
        .removeOutputsAndInputs,
    ]
}

/// Atomic camera-flip and configuration transition state machine (synchronized under `stateLock`).
/// Prevents stale-position reads, duplicate in-flight transitions, and out-of-bounds zoom writes.
public struct EsperCameraTransitionState: Equatable, Sendable {
    public private(set) var activePosition: CameraPosition
    public private(set) var desiredPosition: CameraPosition
    public private(set) var isTransitioning: Bool
    public private(set) var pendingStartRunning: Bool?

    public init(initialPosition: CameraPosition = .back) {
        self.activePosition = initialPosition
        self.desiredPosition = initialPosition
        self.isTransitioning = false
        self.pendingStartRunning = nil
    }

    public mutating func toggleCamera(startRunning: Bool = true) -> (shouldBeginNow: Bool, targetPosition: CameraPosition) {
        let next: CameraPosition = (desiredPosition == .back) ? .front : .back
        desiredPosition = next
        if isTransitioning {
            pendingStartRunning = startRunning
            return (false, next)
        }
        isTransitioning = true
        pendingStartRunning = nil
        return (true, next)
    }

    public mutating func requestConfigure(position: CameraPosition, startRunning: Bool) -> Bool {
        desiredPosition = position
        if isTransitioning {
            pendingStartRunning = startRunning
            return false
        }
        isTransitioning = true
        pendingStartRunning = nil
        return true
    }

    public mutating func consumePendingRequest() -> (position: CameraPosition, startRunning: Bool)? {
        guard let nextStart = pendingStartRunning else {
            return nil
        }
        pendingStartRunning = nil
        return (desiredPosition, nextStart)
    }

    public mutating func completeTransition(committedPosition: CameraPosition) -> (position: CameraPosition, startRunning: Bool)? {
        activePosition = committedPosition
        if let nextStart = pendingStartRunning {
            pendingStartRunning = nil
            isTransitioning = true
            return (desiredPosition, nextStart)
        }
        isTransitioning = false
        return nil
    }

    public mutating func resetImmediate(position: CameraPosition) {
        activePosition = position
        desiredPosition = position
        isTransitioning = false
        pendingStartRunning = nil
    }

    /// Clamps display zoom to valid `[deviceMinZoom, min(deviceMaxZoom, formatMaxZoom)]` bounds.
    public static func clampedDeviceZoom(
        displayZoom: CGFloat,
        baseZoom: CGFloat,
        deviceMinZoom: CGFloat,
        deviceMaxZoom: CGFloat,
        formatMaxZoom: CGFloat
    ) -> CGFloat {
        let safeMin = (deviceMinZoom.isFinite && deviceMinZoom >= 1.0) ? deviceMinZoom : 1.0
        let safeDeviceMax = (deviceMaxZoom.isFinite && deviceMaxZoom >= safeMin) ? deviceMaxZoom : safeMin
        let safeFormatMax = (formatMaxZoom.isFinite && formatMaxZoom >= safeMin) ? formatMaxZoom : safeDeviceMax
        let upper = max(safeMin, min(safeDeviceMax, safeFormatMax))
        let safeBase = (baseZoom.isFinite && baseZoom >= 0.1) ? baseZoom : 1.0
        let safeDisplay = (displayZoom.isFinite && displayZoom > 0.0) ? displayZoom : safeMin
        let rawTarget = safeDisplay / safeBase
        return max(safeMin, min(upper, rawTarget))
    }
}

/// Independent per-camera flash mode preferences. Front defaults to `.off`; Rear defaults to `.auto`.
public struct EsperFlashPreferenceState: Equatable, Sendable {
    public var rear: EsperFlashMode
    public var front: EsperFlashMode

    public init(rear: EsperFlashMode = .auto, front: EsperFlashMode = .off) {
        self.rear = rear
        self.front = front
    }

    public func mode(for position: CameraPosition) -> EsperFlashMode {
        position == .front ? front : rear
    }

    public mutating func set(_ mode: EsperFlashMode, for position: CameraPosition) {
        if position == .front {
            front = mode
        } else {
            rear = mode
        }
    }
}

/// Tracks whether the user has completed the one-time first-launch onboarding cards.
public struct EsperOnboardingPreference: Sendable {
    public static let defaultsKey = "esperHasSeenOnboardingV1"
    private let key: String

    public init(key: String = Self.defaultsKey) {
        self.key = key
    }

    public func hasCompleted(in defaults: UserDefaults = .standard) -> Bool {
        defaults.bool(forKey: key)
    }

    public func shouldPresentAutomatically(in defaults: UserDefaults = .standard) -> Bool {
        !hasCompleted(in: defaults)
    }

    public func markCompleted(in defaults: UserDefaults = .standard) {
        defaults.set(true, forKey: key)
    }
}

/// Pure exponential zoom scaling and optical-stop detent helpers for one-handed camera zoom.
public enum EsperZoomMath {
    /// Maps a vertical or horizontal drag delta (`deltaPoints`) to an exponential zoom factor so
    /// every octave (`0.5× -> 1×`, `1× -> 2×`, `2× -> 4×`) requires equal physical finger travel.
    public static func exponentialZoom(
        baseZoom: CGFloat,
        deltaPoints: CGFloat,
        pointsPerDoubling: CGFloat = 140.0,
        minZoom: CGFloat,
        maxZoom: CGFloat
    ) -> CGFloat {
        let safeMin = (minZoom.isFinite && minZoom > 0.0) ? minZoom : 1.0
        let safeMax = (maxZoom.isFinite && maxZoom >= safeMin) ? maxZoom : safeMin
        let safeBase = (baseZoom.isFinite && baseZoom > 0.0) ? max(safeMin, min(safeMax, baseZoom)) : safeMin
        let safeScale = (pointsPerDoubling.isFinite && pointsPerDoubling >= 1.0) ? pointsPerDoubling : 140.0
        guard deltaPoints.isFinite else {
            return safeBase
        }
        let exponent = Double(deltaPoints / safeScale)
        let clampedExp = max(-8.0, min(8.0, exponent))
        let raw = safeBase * CGFloat(pow(2.0, clampedExp))
        guard raw.isFinite else {
            return deltaPoints >= 0 ? safeMax : safeMin
        }
        return max(safeMin, min(safeMax, raw))
    }

    /// Returns the optical stop crossed between `previousZoom` and `newZoom`, if any.
    public static func crossedOpticalStop(
        previousZoom: CGFloat,
        newZoom: CGFloat,
        stops: [CGFloat]
    ) -> CGFloat? {
        guard previousZoom.isFinite, newZoom.isFinite, previousZoom != newZoom else {
            return nil
        }
        for stop in stops where stop.isFinite {
            if (previousZoom < stop && newZoom >= stop) || (previousZoom > stop && newZoom <= stop) {
                return stop
            }
        }
        return nil
    }
}

/// Pure full-screen viewfinder sensor and center-crop geometry matching `cropJpegToAspectRatio`.
public struct EsperViewfinderFrameGeometry: Equatable, Sendable {
    public let sensorRect: CGRect
    public let cropRect: CGRect

    public init(sensorRect: CGRect, cropRect: CGRect) {
        self.sensorRect = sensorRect
        self.cropRect = cropRect
    }

    public var isCropped: Bool {
        abs(cropRect.width - sensorRect.width) > 1.0 || abs(cropRect.height - sensorRect.height) > 1.0
    }

    /// Computes pixel-aligned `sensorRect` (edge-to-edge width, optically centered between chrome)
    /// and `cropRect` (exact center-crop matching `EsperCaptureController.cropJpegToAspectRatio`).
    /// `sensorAspectRatio` is portrait `width / height` (e.g., `9/16` for 1080p Rear, `3/4` for 4:3 Front).
    public static func compute(
        containerSize: CGSize,
        topChromeHeight: CGFloat,
        bottomDeckHeight: CGFloat,
        sensorAspectRatio: CGFloat,
        targetAspectRatio: EsperAspectRatio,
        captureMode: EsperCaptureMode
    ) -> EsperViewfinderFrameGeometry {
        guard containerSize.width > 0, containerSize.height > 0 else {
            return EsperViewfinderFrameGeometry(sensorRect: .zero, cropRect: .zero)
        }
        let safeSensorRatio: CGFloat = (sensorAspectRatio.isFinite && sensorAspectRatio > 0.1 && sensorAspectRatio < 10.0)
            ? sensorAspectRatio
            : (9.0 / 16.0)

        var sensorW = containerSize.width
        var sensorH = sensorW / safeSensorRatio
        if sensorH > containerSize.height {
            sensorH = containerSize.height
            sensorW = sensorH * safeSensorRatio
        }

        let safeTop = max(0, min(containerSize.height, topChromeHeight))
        let safeBottom = max(0, min(containerSize.height - safeTop, bottomDeckHeight))
        let openTop = safeTop
        let openBottom = max(openTop, containerSize.height - safeBottom)
        let idealCenterY = (openTop + openBottom) * 0.5
        let minY = max(0.0, min(containerSize.height - sensorH, idealCenterY - sensorH * 0.5))
        let minX = (containerSize.width - sensorW) * 0.5
        let sensorRect = CGRect(x: minX, y: minY, width: sensorW, height: sensorH)

        let cropRect: CGRect
        if captureMode == .video {
            cropRect = sensorRect
        } else {
            let targetRatio = 1.0 / targetAspectRatio.landscapeRatio
            let currentRatio = sensorRect.width / sensorRect.height
            if abs(currentRatio - targetRatio) < 0.01 {
                cropRect = sensorRect
            } else if currentRatio > targetRatio {
                let newWidth = sensorRect.height * targetRatio
                cropRect = CGRect(
                    x: sensorRect.minX + (sensorRect.width - newWidth) * 0.5,
                    y: sensorRect.minY,
                    width: newWidth,
                    height: sensorRect.height
                )
            } else {
                let newHeight = sensorRect.width / targetRatio
                cropRect = CGRect(
                    x: sensorRect.minX,
                    y: sensorRect.minY + (sensorRect.height - newHeight) * 0.5,
                    width: sensorRect.width,
                    height: newHeight
                )
            }
        }
        return EsperViewfinderFrameGeometry(sensorRect: sensorRect, cropRect: cropRect)
    }
}

/// Lock-protected first-write-wins storage for Wide `1x` factory `inverseLUT` probing.
internal final class WideLutProbeStorage: @unchecked Sendable {
    private let lock = NSLock()
    private var finished = false
    private var lut: EsperWideInverseLut?

    @discardableResult
    func tryStore(_ value: EsperWideInverseLut) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !finished else {
            return false
        }
        lut = value
        finished = true
        return true
    }

    func consume() -> EsperWideInverseLut? {
        lock.lock()
        defer { lock.unlock() }
        return lut
    }
}

/// Hardware capture controller managing `AVCaptureMultiCamSession` (Rear Stage 3) and
/// `AVCaptureSession` + unfiltered `DepthFloat16` TrueDepth (Front), unified host-clock conversion,
/// continuous-AE sensor windowing, and zero raw pixel/depth buffer retention.
public final class EsperCaptureController: NSObject, ObservableObject, @unchecked Sendable {
    #if canImport(AVFoundation)
    private let sessionLock = NSLock()
    private var activeSession = AVCaptureSession()
    public var previewSession: AVCaptureSession {
        sessionLock.lock()
        defer { sessionLock.unlock() }
        return activeSession
    }

    private let sessionQueue = DispatchQueue(label: "org.esper.capture.sessionQueue", qos: .userInitiated)
    private let telemetryQueue = DispatchQueue(label: "org.esper.capture.telemetryQueue", qos: .userInteractive)
    private let analysisQueue = DispatchQueue(label: "org.esper.capture.analysisQueue", qos: .userInitiated)
    private let audioOutputQueue = DispatchQueue(label: "org.esper.capture.audioOutputQueue", qos: .userInitiated)
    #if canImport(CoreImage)
    private static let sharedCiContext = CIContext(options: [.cacheIntermediates: false])
    #endif

    private var primaryDevice: AVCaptureDevice?
    private var shadowDevice: AVCaptureDevice?
    private var primaryInput: AVCaptureDeviceInput?
    private var shadowInput: AVCaptureDeviceInput?
    private var audioInput: AVCaptureDeviceInput?

    private var primaryVideoOutput: AVCaptureVideoDataOutput?
    private var shadowVideoOutput: AVCaptureVideoDataOutput?
    private var primaryInputPort: AVCaptureInput.Port?
    private var shadowInputPort: AVCaptureInput.Port?
    private var primaryVideoConnection: AVCaptureConnection?
    private var shadowVideoConnection: AVCaptureConnection?
    private var audioOutput: AVCaptureAudioDataOutput?
    private var photoOutput: AVCapturePhotoOutput?
    private let stillPhotoPipeline = EsperStillPhotoPipeline()

    #if os(iOS)
    private struct SessionTransitionRequest: Sendable {
        let position: CameraPosition
        let startRunning: Bool
    }

    private struct BuiltSessionPlan {
        let position: CameraPosition
        let startRunning: Bool
        let session: AVCaptureSession
        let isMultiCam: Bool
        let hardwareMultiCamAvailable: Bool
        let trueDepthAvailable: Bool
        let activePair: EsperLensPairId
        let activeLens: LensType
        var hardwareCost: Float
        let baseZoom: CGFloat
        let teleDisplayFactor: CGFloat
        var previewAspectRatio: CGFloat = 9.0 / 16.0
        let zoomPills: [EsperZoomPill]
        let extrinsics: EsperL1Extrinsics
        var primaryGdcEnabled: Bool = false
        var shadowGdcEnabled: Bool = false
        let frontFormatSummary: String?
        let primaryDevice: AVCaptureDevice?
        let shadowDevice: AVCaptureDevice?
        let primaryInput: AVCaptureDeviceInput?
        let shadowInput: AVCaptureDeviceInput?
        let primaryInputPort: AVCaptureInput.Port?
        let shadowInputPort: AVCaptureInput.Port?
        let primaryVideoConnection: AVCaptureConnection?
        let shadowVideoConnection: AVCaptureConnection?
        let primaryVideoOutput: AVCaptureVideoDataOutput?
        let shadowVideoOutput: AVCaptureVideoDataOutput?
        let audioInput: AVCaptureDeviceInput?
        let audioOutput: AVCaptureAudioDataOutput?
        let photoOutput: AVCapturePhotoOutput?
        let depthOutput: AVCaptureDepthDataOutput?
        var dataOutputSynchronizer: AVCaptureDataOutputSynchronizer?
        let diagnosticMessage: String?
    }

    private var depthOutput: AVCaptureDepthDataOutput?
    private var dataOutputSynchronizer: AVCaptureDataOutputSynchronizer?
    private weak var registeredPreviewLayer: AVCaptureVideoPreviewLayer?
    private var activeMultiCamPreviewPort: AVCaptureInput.Port?
    private var sessionRuntimeErrorObserver: NSObjectProtocol?
    private var sessionInterruptedObserver: NSObjectProtocol?
    private var sessionInterruptionEndedObserver: NSObjectProtocol?
    #endif
    #endif

    #if canImport(os)
    private static let logger = Logger(subsystem: "org.esper.capture", category: "EsperCaptureController")
    #endif

    public let engine: EsperCaptureEngine
    private let rearScheduler = RearTelemetryScheduler()

    /// Provider queried at the end of each 1.0-second window for 100 Hz IMU rotation rate and skew metrics (evicts older samples).
    public var imuWindowStatsProvider: (@Sendable (UInt64, UInt64) -> EsperImuWindowMetrics)?

    /// Event-driven settled IMU window provider delaying evaluation briefly if the final XPC batch is in flight.
    public var imuSettledWindowStatsProvider: (
        @Sendable (UInt64, UInt64, DispatchQueue, @escaping @Sendable (EsperImuWindowMetrics) -> Void) -> Void
    )?

    /// Non-destructive IMU stats provider queried by the Developer HUD before window finalization.
    public var imuPeekStatsProvider: (@Sendable (UInt64, UInt64) -> EsperImuWindowMetrics)?

    /// Startup readiness snapshot queried before anchoring a fresh 1.0 s window after resume/restart.
    public var imuWarmupSnapshotProvider: (@Sendable () -> EsperImuWarmupSnapshot)?

    /// Emitted whenever a 1.0 s Layer 1 evaluation window completes (for bounded self-healing supervision).
    public var onWindowHealthSample: (@Sendable (EsperWindowHealthSample) -> Void)?

    /// Emitted whenever a 1.0 s Layer 1 Photo window finalizes, or with `nil` when cleared on transitions.
    public var onLiveTelemetryUpdated: (@Sendable (EsperLiveTelemetrySnapshot?) -> Void)?

    /// Emitted when an asynchronous AVFoundation session error or silent stream stall is detected.
    public var onPipelineFault: (@Sendable (EsperPipelineFault) -> Void)?

    /// Emitted whenever AVFoundation reports `wasInterrupted` (`true`) or `interruptionEnded` (`false`).
    public var onInterruptionStateChanged: (@Sendable (Bool) -> Void)?

    /// Emitted after a session transition (`configureSession` / `switchCamera` / `rebootPipeline`) commits.
    public var onSessionTransitionCompleted: (@Sendable () -> Void)?

    private let stateLock = NSLock()
    private let deviceModelId: String = EsperDeviceModel.currentIdentifier()
    private var sessionGeneration: UInt64 = 0
    private var transitionState = EsperCameraTransitionState(initialPosition: .back)
    private var internalPosition: CameraPosition = .back
    private var internalLensType: LensType = .wide
    private var internalLensPair: EsperLensPairId = .wUw
    private var flashPreferences = EsperFlashPreferenceState()
    private var internalFlashMode: EsperFlashMode = .auto
    private var isSyncingFlashModeForPosition: Bool = false
    private var internalAspectRatio: EsperAspectRatio = .fourThree
    private var internalCaptureMode: EsperCaptureMode = .photo
    private var internalIs4k60Mode: Bool = false
    private var internalIsRecording: Bool = false
    private var internalIsTransitioning: Bool = false
    private var internalIsFlipping: Bool = false
    private var internalIsInterrupted: Bool = false
    private var internalIsBackgrounded: Bool = false
    private var lastPrimaryFrameHostUs: UInt64 = 0
    private var sessionStartedHostUs: UInt64 = 0
    private var internalIsMultiCamActive: Bool = false
    private var internalHardwareMultiCamAvailable: Bool = false
    private var internalTrueDepthAvailable: Bool = false
    private var internalHardwareCost: Float = 0.0
    private var currentDisplayZoom: CGFloat = 1.0
    private var internalMinZoomFactor: CGFloat = 1.0
    private var internalMaxZoomFactor: CGFloat = 5.0
    private var activePairExtrinsics: EsperL1Extrinsics = .identity
    private var activePrimaryGdcEnabled: Bool = false
    private var activeShadowGdcEnabled: Bool = false
    private var activeWideInverseLut: EsperWideInverseLut?
    private var activePrimaryBaseZoom: CGFloat = 1.0
    private var activeTeleSwitchDisplayZoom: CGFloat = 3.0
    private var hasUltraWideBack: Bool = false
    private var hasWideBack: Bool = false
    private var hasTeleBack: Bool = false

    private var activeSegmentWriter: EsperFmp4SegmentWriter?

    // Transient single-window Rear copied luma planes (zero CVPixelBuffer retention).
    // Matched asynchronously across Primary and Shadow delegates and zeroized right after Leaf 0 serialization.
    private var rearPairMatcher = RearFramePairMatcher()
    private var windowPrimaryFrameCount: Int = 0
    private var windowShadowFrameCount: Int = 0
    private var lastSessionDiagnostic: String?

    // Front TrueDepth 1.0 s window collector (copies at most 1 unfiltered DepthFloat16 frame per window).
    private var frontDepthCollector = FrontDepthWindowCollector()
    private var frontWindowStartUs: UInt64 = 0
    private var activeFrontFormatSummary: String = "TRUEDEPTH_1HZ"

    // Latest live telemetry metadata for Developer HUD.
    private var latestLiveSnapshot: EsperLiveTelemetrySnapshot?
    private var latestImuMetrics: EsperImuWindowMetrics = .unavailable
    internal let analysisCoalescer = EsperAnalysisCoalescer()

    private var activeAudioChannelCount: Int = 1
    private var activeAudioSampleRate: Double = 48000
    private var audioBlankUntilNs: UInt64 = 0
    private var preferredInterfaceOrientation: EsperAudioAxisOrientation = .portrait

    // MARK: - Published Viewfinder State

    @Published public private(set) var activePosition: CameraPosition = .back
    @Published public private(set) var activeLensType: LensType = .wide
    @Published public private(set) var activeLensPair: EsperLensPairId = .wUw
    @Published public private(set) var isMultiCamActive: Bool = false
    @Published public private(set) var activeZoomFactor: CGFloat = 1.0
    @Published public private(set) var activePreviewAspectRatio: CGFloat = 9.0 / 16.0
    @Published public private(set) var minZoomFactor: CGFloat = 1.0
    @Published public private(set) var maxZoomFactor: CGFloat = 5.0
    @Published public private(set) var availableZoomPills: [EsperZoomPill] = [
        EsperZoomPill(id: "1x", label: "1×", factor: 1.0),
    ]
    @Published public var flashMode: EsperFlashMode = .auto {
        didSet {
            guard !isSyncingFlashModeForPosition else { return }
            stateLock.lock()
            let pos = transitionState.desiredPosition
            flashPreferences.set(flashMode, for: pos)
            internalFlashMode = flashMode
            let rec = internalIsRecording
            stateLock.unlock()
            #if os(iOS) && !targetEnvironment(simulator)
            if rec && pos == .back {
                syncTorchForRecording(active: true)
            }
            #endif
        }
    }
    @Published public var aspectRatio: EsperAspectRatio = .fourThree {
        didSet {
            stateLock.lock()
            internalAspectRatio = aspectRatio
            stateLock.unlock()
        }
    }
    @Published public var captureMode: EsperCaptureMode = .photo {
        didSet {
            stateLock.lock()
            let changed = internalCaptureMode != captureMode
            internalCaptureMode = captureMode
            let pos = transitionState.desiredPosition
            let isRec = internalIsRecording
            var liveCb: (@Sendable (EsperLiveTelemetrySnapshot?) -> Void)?
            if changed {
                latestLiveSnapshot = nil
                liveCb = onLiveTelemetryUpdated
            }
            stateLock.unlock()
            if changed {
                liveCb?(nil)
            }
            if changed && !isRec {
                configureSession(position: pos, startRunning: true)
            }
        }
    }
    @Published public var is4k60ModeEnabled: Bool = false {
        didSet {
            stateLock.lock()
            let changed = internalIs4k60Mode != is4k60ModeEnabled
            internalIs4k60Mode = is4k60ModeEnabled
            let pos = internalPosition
            stateLock.unlock()
            if changed && pos == .back {
                configureSession(position: .back, startRunning: true)
            }
        }
    }
    @Published public private(set) var isRecording: Bool = false
    @Published public private(set) var isFlippingCamera: Bool = false
    @Published public private(set) var isSessionInterrupted: Bool = false
    @Published public private(set) var screenFlashActive: Bool = false
    @Published public private(set) var shutterBlinkToken: UInt64 = 0
    @Published public private(set) var lastHardwareCost: Float = 0.0
    @Published public private(set) var isSessionRunning: Bool = false
    @Published public private(set) var lastFocusPointOfInterest: CGPoint? = nil

    public init(engine: EsperCaptureEngine = EsperCaptureEngine()) {
        self.engine = engine
        super.init()
        #if os(iOS) && !targetEnvironment(simulator)
        if Thread.isMainThread {
            UIDevice.current.beginGeneratingDeviceOrientationNotifications()
            if let initial = Self.mapDeviceOrientation(UIDevice.current.orientation) {
                preferredInterfaceOrientation = initial
            }
        } else {
            DispatchQueue.main.async { [weak self] in
                UIDevice.current.beginGeneratingDeviceOrientationNotifications()
                if let mapped = Self.mapDeviceOrientation(UIDevice.current.orientation) {
                    self?.updateInterfaceOrientation(mapped)
                }
            }
        }
        #endif
    }

    deinit {
        analysisCoalescer.cancelPendingAndWakeWaiters()
        #if os(iOS)
        if let obs = sessionRuntimeErrorObserver { NotificationCenter.default.removeObserver(obs) }
        if let obs = sessionInterruptedObserver { NotificationCenter.default.removeObserver(obs) }
        if let obs = sessionInterruptionEndedObserver { NotificationCenter.default.removeObserver(obs) }
        #endif
    }

    // MARK: - Clock, Audio, Focus & Pure Helpers

    /// Returns current `mach_absolute_time` host monotonic timestamp in nanoseconds.
    public static func currentHostTimeNs() -> UInt64 {
        let now = CMClockGetTime(CMClockGetHostTimeClock())
        let sec = CMTimeGetSeconds(now)
        guard sec.isFinite && sec > 0 else { return 0 }
        return UInt64((sec * 1_000_000_000.0).rounded())
    }

    /// Returns current `mach_absolute_time` host monotonic timestamp in microseconds.
    public static func currentHostTimeUs() -> UInt64 {
        currentHostTimeNs() / 1_000
    }

    /// Returns Darwin machine identifier (`utsname().machine`).
    public static func hardwareMachineIdentifier() -> String? {
        EsperDeviceModel.currentIdentifier()
    }

    /// Converts a hardware `CMTime` PTS into unified `CMClockGetHostTimeClock()` nanoseconds.
    public static func extractHardwareTimestampNs(from cmTime: CMTime, sourceClock: CMClock? = nil) -> UInt64? {
        guard cmTime.isValid && !cmTime.isIndefinite && !cmTime.isNegativeInfinity && !cmTime.isPositiveInfinity else {
            return nil
        }
        let syncedTime: CMTime
        if let src = sourceClock {
            syncedTime = CMSyncConvertTime(cmTime, from: src, to: CMClockGetHostTimeClock())
        } else {
            syncedTime = cmTime
        }
        let seconds = CMTimeGetSeconds(syncedTime)
        guard seconds.isFinite && seconds > 0.0 else {
            return nil
        }
        let ns = seconds * 1_000_000_000.0
        guard ns.isFinite && ns >= 1.0 && ns < Double(UInt64.max) else {
            return nil
        }
        return UInt64(ns.rounded())
    }

    /// Converts a hardware `CMTime` PTS into unified `CMClockGetHostTimeClock()` microseconds.
    public static func extractHardwareTimestampUs(from cmTime: CMTime, sourceClock: CMClock? = nil) -> UInt64? {
        guard let ns = extractHardwareTimestampNs(from: cmTime, sourceClock: sourceClock) else {
            return nil
        }
        return ns / 1_000
    }

    public static func extractHardwareTimestampNs(from sampleBuffer: CMSampleBuffer, sourceClock: CMClock? = nil) -> UInt64? {
        extractHardwareTimestampNs(from: CMSampleBufferGetPresentationTimeStamp(sampleBuffer), sourceClock: sourceClock)
    }

    /// Extracts physical exposure integration duration in microseconds from EXIF metadata or fallback seconds.
    public static func extractExposureDurationUs(
        from sampleBuffer: CMSampleBuffer,
        fallbackExposureSeconds: Double? = nil
    ) -> UInt64 {
        var seconds: Double = 0.0
        #if canImport(ImageIO)
        if let exifRaw = CMGetAttachment(sampleBuffer, key: kCGImagePropertyExifDictionary, attachmentModeOut: nil) as? NSDictionary,
           let expNum = exifRaw[kCGImagePropertyExifExposureTime as String] as? NSNumber {
            let val = expNum.doubleValue
            if val.isFinite && val > 0.0 {
                seconds = val
            }
        }
        #endif
        if seconds <= 0.0, let fallback = fallbackExposureSeconds, fallback.isFinite && fallback > 0.0 {
            seconds = fallback
        }
        guard seconds.isFinite && seconds > 0.0 else {
            return 0
        }
        let us = (seconds * 1_000_000.0).rounded()
        guard us.isFinite && us >= 0.0 else {
            return 0
        }
        return min(250_000, UInt64(min(us, Double(UInt64.max))))
    }

    /// Converts start-of-exposure PTS (`ptsUs`) and integration duration (`exposureDurationUs`) into exposure midpoint host microseconds.
    public static func exposureMidpointHostUs(ptsUs: UInt64, exposureDurationUs: UInt64) -> UInt64 {
        ptsUs &+ (exposureDurationUs / 2)
    }

    /// Validates an autofocus lens position reading in `[0.0, 1.0]`.
    public static func validatedLensPosition(_ rawLensPosition: Float?, isFocusSupported: Bool = true) -> Float? {
        guard isFocusSupported,
              let pos = rawLensPosition,
              pos.isFinite,
              pos >= 0.0,
              pos <= 1.0 else {
            return nil
        }
        return pos
    }

    /// Zeros transient switching click/pop frames before `blankUntilNs` while keeping audio timing intact.
    public static func applyAudioTransientBlanking(block: PcmBlock, blankUntilNs: UInt64) -> PcmBlock {
        guard blankUntilNs > 0,
              block.timestampNs < blankUntilNs,
              block.sampleRate >= 8000,
              block.channels > 0,
              !block.samples.isEmpty else {
            return block
        }
        let ch = Int(block.channels)
        let totalFrames = block.samples.count / ch
        guard totalFrames > 0 else { return block }
        let remNs = blankUntilNs - block.timestampNs
        let rawFrames = ceil(Double(remNs) * Double(block.sampleRate) / 1_000_000_000.0)
        guard rawFrames.isFinite else { return block }
        let blankFrames = min(totalFrames, max(0, Int(rawFrames)))
        if blankFrames == 0 {
            return block
        }
        var blanked = block.samples
        let blankSampleCount = min(blanked.count, blankFrames * ch)
        for i in 0..<blankSampleCount {
            blanked[i] = 0.0
        }
        return PcmBlock(
            timestampNs: block.timestampNs,
            sampleRate: block.sampleRate,
            channels: block.channels,
            samples: blanked
        )
    }

    public static func lensType(fromDeviceTypeRaw rawValue: String?) -> LensType {
        guard let raw = rawValue else { return .unknown }
        if raw.contains("UltraWide") {
            return .ultraWide
        } else if raw.contains("Telephoto") {
            return .telephoto
        } else if raw.contains("WideAngle") || raw.contains("TrueDepth") {
            return .wide
        }
        return .unknown
    }

    /// Center-crops raw JPEG bytes to target `EsperAspectRatio` prior to JPEG tile digesting.
    public static func cropJpegToAspectRatio(_ jpegData: Data, aspectRatio: EsperAspectRatio) -> Data {
        #if canImport(CoreImage)
        guard let ciImage = CIImage(data: jpegData, options: [.applyOrientationProperty: true]) else {
            return jpegData
        }
        let extent = ciImage.extent
        guard extent.width > 1, extent.height > 1 else {
            return jpegData
        }
        let isPortrait = extent.height > extent.width
        let targetRatio: CGFloat = isPortrait
            ? (1.0 / aspectRatio.landscapeRatio)
            : aspectRatio.landscapeRatio
        let currentRatio = extent.width / extent.height
        if abs(currentRatio - targetRatio) < 0.01 {
            return jpegData
        }
        let cropRect: CGRect
        if currentRatio > targetRatio {
            let newWidth = floor(extent.height * targetRatio)
            let xOffset = extent.origin.x + floor((extent.width - newWidth) / 2.0)
            cropRect = CGRect(x: xOffset, y: extent.origin.y, width: newWidth, height: extent.height)
        } else {
            let newHeight = floor(extent.width / targetRatio)
            let yOffset = extent.origin.y + floor((extent.height - newHeight) / 2.0)
            cropRect = CGRect(x: extent.origin.x, y: yOffset, width: extent.width, height: newHeight)
        }
        let cropped = ciImage.cropped(to: cropRect)
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        if let outData = Self.sharedCiContext.jpegRepresentation(
            of: cropped,
            colorSpace: colorSpace,
            options: [kCGImageDestinationLossyCompressionQuality as CIImageRepresentationOption: 0.94]
        ) {
            return outData
        }
        #endif
        return jpegData
    }

    /// Parses camera intrinsics (`matrix_float3x3` 48 B or packed 9-float 36 B column-major attachment data).
    public static func extractIntrinsics(from attachmentData: Data) -> EsperL1Intrinsics {
        #if canImport(simd)
        if attachmentData.count >= MemoryLayout<matrix_float3x3>.size {
            let mat: matrix_float3x3 = attachmentData.withUnsafeBytes {
                $0.loadUnaligned(as: matrix_float3x3.self)
            }
            return EsperL1Intrinsics(simdMatrix: mat)
        }
        #endif
        guard attachmentData.count >= 36 else {
            return .zero
        }
        let f: [Float] = attachmentData.withUnsafeBytes { raw in
            (0..<9).map { idx in
                raw.loadUnaligned(fromByteOffset: idx * 4, as: Float.self)
            }
        }
        guard f.allSatisfy(\.isFinite) else {
            return .zero
        }
        return EsperL1Intrinsics(
            fx: Double(f[0]),
            fy: Double(f[4]),
            cx: Double(f[6]),
            cy: Double(f[7])
        )
    }

    /// Derives a calibrated pinhole intrinsic matrix from an active format's horizontal FOV (`deg`) and zoom factor.
    public static func pinholeIntrinsicsFromFieldOfView(
        horizontalFovDeg: Double,
        width: Int,
        height: Int,
        zoomFactor: Double = 1.0
    ) -> EsperL1Intrinsics {
        guard horizontalFovDeg.isFinite,
              horizontalFovDeg > 1.0,
              horizontalFovDeg < 175.0,
              width > 0,
              height > 0 else {
            return .zero
        }
        let z = (zoomFactor.isFinite && zoomFactor >= 1.0) ? zoomFactor : 1.0
        let halfFovRad = (horizontalFovDeg * 0.5) * (.pi / 180.0)
        let tanHalf = tan(halfFovRad)
        guard tanHalf.isFinite, tanHalf > 1e-6 else {
            return .zero
        }
        let focalPx = ((Double(width) * 0.5) / tanHalf) * z
        guard focalPx.isFinite, focalPx > 0.0 else {
            return .zero
        }
        return EsperL1Intrinsics(
            fx: focalPx,
            fy: focalPx,
            cx: Double(width) * 0.5,
            cy: Double(height) * 0.5
        )
    }

    // MARK: - Preview Layer Binding

    #if canImport(AVFoundation) && os(iOS)
    private func isTransitionActiveLocked() -> Bool {
        transitionState.isTransitioning
    }

    private func isTransitionActiveSnapshot() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return transitionState.isTransitioning
    }

    private func isInterruptedSnapshot() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return internalIsInterrupted
    }

    private func bindPreviewLayerOnMain(
        _ previewLayer: AVCaptureVideoPreviewLayer,
        to session: AVCaptureSession,
        isMultiCam: Bool,
        position: CameraPosition
    ) {
        if isMultiCam {
            if previewLayer.session !== session || previewLayer.connection != nil {
                previewLayer.session = nil
                previewLayer.setSessionWithNoConnection(session)
            }
        } else {
            if previewLayer.session !== session {
                previewLayer.session = session
            }
            if let conn = previewLayer.connection {
                configurePreviewConnectionOrientation(conn, position: position)
            }
        }
    }

    private func detachPreviewLayerOnMain(
        _ previewLayer: AVCaptureVideoPreviewLayer?,
        from expectedSession: AVCaptureSession,
        completion: @escaping @Sendable () -> Void
    ) {
        guard let previewLayer else {
            sessionQueue.async(execute: completion)
            return
        }
        DispatchQueue.main.async { [weak self, weak previewLayer] in
            if let previewLayer, previewLayer.session === expectedSession {
                previewLayer.session = nil
            }
            self?.sessionQueue.async(execute: completion)
        }
    }

    public func registerPreviewLayer(_ previewLayer: AVCaptureVideoPreviewLayer) {
        sessionQueue.async { [weak self, weak previewLayer] in
            guard let self, let previewLayer else { return }
            self.sessionLock.lock()
            self.registeredPreviewLayer = previewLayer
            let session = self.activeSession
            self.sessionLock.unlock()

            if self.isTransitionActiveSnapshot() || session.inputs.isEmpty {
                return
            }

            self.stateLock.lock()
            let pos = self.internalPosition
            #if !targetEnvironment(simulator)
            let pDev = self.primaryDevice
            let pIn = self.primaryInput
            let pConn = self.primaryVideoConnection
            let sDev = self.shadowDevice
            let sIn = self.shadowInput
            let sConn = self.shadowVideoConnection
            #endif
            self.stateLock.unlock()

            if let multi = session as? AVCaptureMultiCamSession, let pPort = self.activeMultiCamPreviewPort {
                DispatchQueue.main.async { [weak self, weak previewLayer] in
                    guard let self, let previewLayer else { return }
                    self.sessionLock.lock()
                    let isStillRegistered = (self.registeredPreviewLayer === previewLayer)
                    let isCurrentSession = (self.activeSession === multi)
                    self.sessionLock.unlock()
                    guard isStillRegistered && isCurrentSession && !self.isTransitionActiveSnapshot() else { return }

                    let needsBind = (previewLayer.session !== multi) || (previewLayer.connection == nil)
                    self.bindPreviewLayerOnMain(previewLayer, to: multi, isMultiCam: true, position: .back)
                    self.sessionQueue.async { [weak self] in
                        guard let self else { return }
                        self.sessionLock.lock()
                        let stillSame = (self.registeredPreviewLayer === previewLayer && self.activeSession === multi)
                        self.sessionLock.unlock()
                        guard stillSame, !self.isTransitionActiveSnapshot() else { return }

                        if needsBind {
                            self.attachPreviewConnectionOnSessionQueue(
                                layer: previewLayer,
                                toMultiCam: multi,
                                primaryPort: pPort
                            )
                        }
                        #if !targetEnvironment(simulator)
                        if let pDev, let pIn, let pConn, let sDev, let sIn, let sConn, multi.hardwareCost > 1.0 {
                            self.stepDownMultiCamIfNeeded(
                                session: multi,
                                primaryDevice: pDev,
                                primaryInput: pIn,
                                primaryConnection: pConn,
                                shadowDevice: sDev,
                                shadowInput: sIn,
                                shadowConnection: sConn
                            )
                            let updatedCost = multi.hardwareCost
                            let updatedRatio = Self.portraitAspectRatio(for: pDev)
                            self.stateLock.lock()
                            self.internalHardwareCost = updatedCost
                            self.stateLock.unlock()
                            DispatchQueue.main.async {
                                guard self.previewSession === multi else { return }
                                self.lastHardwareCost = updatedCost
                                self.activePreviewAspectRatio = updatedRatio
                            }
                        }
                        #endif
                        if !multi.isRunning && multi.hardwareCost <= 1.0 {
                            multi.startRunning()
                            let running = multi.isRunning
                            DispatchQueue.main.async {
                                guard self.previewSession === multi else { return }
                                self.isSessionRunning = running
                            }
                        }
                    }
                }
            } else if !(session is AVCaptureMultiCamSession) {
                DispatchQueue.main.async { [weak self, weak previewLayer] in
                    guard let self, let previewLayer else { return }
                    self.sessionLock.lock()
                    let isStillRegistered = (self.registeredPreviewLayer === previewLayer)
                    let isCurrentSession = (self.activeSession === session)
                    self.sessionLock.unlock()
                    guard isStillRegistered && isCurrentSession && !self.isTransitionActiveSnapshot() else { return }
                    self.bindPreviewLayerOnMain(previewLayer, to: session, isMultiCam: false, position: pos)
                }
            }
        }
    }

    public func unregisterPreviewLayer(_ previewLayer: AVCaptureVideoPreviewLayer) {
        sessionQueue.async { [weak self] in
            guard let self else { return }
            self.sessionLock.lock()
            let shouldDetach = (self.registeredPreviewLayer === previewLayer)
            if shouldDetach {
                self.registeredPreviewLayer = nil
            }
            let session = self.activeSession
            self.sessionLock.unlock()

            guard shouldDetach else { return }
            DispatchQueue.main.async {
                if previewLayer.session === session {
                    previewLayer.session = nil
                }
            }
        }
    }

    private func attachPreviewConnectionOnSessionQueue(
        layer: AVCaptureVideoPreviewLayer,
        toMultiCam session: AVCaptureMultiCamSession,
        primaryPort: AVCaptureInput.Port
    ) {
        // MultiCam preview connection requires the layer to still hold a no-connection reference to `session`.
        guard layer.session === session else { return }
        session.beginConfiguration()
        for existing in session.connections where existing.videoPreviewLayer === layer {
            session.removeConnection(existing)
        }
        let previewConn = AVCaptureConnection(inputPort: primaryPort, videoPreviewLayer: layer)
        if session.canAddConnection(previewConn) {
            session.addConnection(previewConn)
            configurePreviewConnectionOrientation(previewConn, position: .back)
        }
        session.commitConfiguration()
    }

    private func configurePreviewConnectionOrientation(_ conn: AVCaptureConnection, position: CameraPosition) {
        if #available(iOS 17.0, *) {
            if conn.isVideoRotationAngleSupported(90) {
                conn.videoRotationAngle = 90
            }
        } else if conn.isVideoOrientationSupported {
            conn.videoOrientation = .portrait
        }
        if conn.isVideoMirroringSupported {
            conn.automaticallyAdjustsVideoMirroring = false
            conn.isVideoMirrored = (position == .front)
        }
    }
    #endif

    // MARK: - Public Controls

    public func configureSession(position: CameraPosition = .back, startRunning: Bool = true) {
        #if os(iOS) && !targetEnvironment(simulator)
        if Thread.isMainThread {
            UIDevice.current.beginGeneratingDeviceOrientationNotifications()
            if let initial = Self.mapDeviceOrientation(UIDevice.current.orientation) {
                stateLock.lock()
                preferredInterfaceOrientation = initial
                stateLock.unlock()
            }
        }
        stateLock.lock()
        if internalIsBackgrounded {
            transitionState.resetImmediate(position: position)
            internalIsTransitioning = false
            stateLock.unlock()
            return
        }
        let shouldBegin = transitionState.requestConfigure(position: position, startRunning: startRunning)
        internalIsTransitioning = isTransitionActiveLocked()
        stateLock.unlock()

        if shouldBegin {
            let request = SessionTransitionRequest(position: position, startRunning: startRunning)
            sessionQueue.async { [weak self] in
                self?.beginSessionTransitionOnSessionQueue(request)
            }
        }
        #else
        let pills: [EsperZoomPill] = (position == .front)
            ? [EsperZoomPill(id: "1x", label: "1×", factor: 1.0)]
            : [
                EsperZoomPill(id: "0.5x", label: ".5", factor: 0.5),
                EsperZoomPill(id: "1x", label: "1×", factor: 1.0),
                EsperZoomPill(id: "2x", label: "2×", factor: 2.0),
            ]
        let minZoom = pills.first?.factor ?? 1.0
        let maxZoom: CGFloat = (position == .front) ? 1.0 : 5.0

        stateLock.lock()
        transitionState.resetImmediate(position: position)
        internalPosition = position
        internalIsTransitioning = false
        internalIsFlipping = false
        internalMinZoomFactor = minZoom
        internalMaxZoomFactor = maxZoom
        if position == .front {
            currentDisplayZoom = 1.0
        } else {
            currentDisplayZoom = max(minZoom, min(maxZoom, currentDisplayZoom))
        }
        let committedZoom = currentDisplayZoom
        let committedFlash = flashPreferences.mode(for: position)
        internalFlashMode = committedFlash
        stateLock.unlock()
        engine.activeCameraPosition = position
        DispatchQueue.main.async {
            self.activePosition = position
            self.isFlippingCamera = false
            self.availableZoomPills = pills
            self.minZoomFactor = minZoom
            self.maxZoomFactor = maxZoom
            self.activeZoomFactor = committedZoom
            self.activePreviewAspectRatio = (position == .front) ? (3.0 / 4.0) : (9.0 / 16.0)
            self.syncPublishedFlashModeOnMain(committedFlash)
        }
        #endif
    }

    public func switchCamera() {
        #if os(iOS) && !targetEnvironment(simulator)
        stateLock.lock()
        let (rawShouldBegin, next) = transitionState.toggleCamera(startRunning: true)
        let isBackgrounded = internalIsBackgrounded
        if isBackgrounded {
            transitionState.resetImmediate(position: next)
        }
        let shouldBegin = rawShouldBegin && !isBackgrounded
        internalIsTransitioning = isTransitionActiveLocked()
        internalIsFlipping = !isBackgrounded
        latestLiveSnapshot = nil
        let liveCb = onLiveTelemetryUpdated
        currentDisplayZoom = 1.0
        let nextFlash = flashPreferences.mode(for: next)
        internalFlashMode = nextFlash
        if next == .front {
            internalMinZoomFactor = 1.0
            internalMaxZoomFactor = 1.0
        } else {
            internalMaxZoomFactor = 5.0
        }
        stateLock.unlock()
        liveCb?(nil)

        DispatchQueue.main.async {
            self.isFlippingCamera = !isBackgrounded
            self.activePosition = next
            self.activeZoomFactor = 1.0
            self.syncPublishedFlashModeOnMain(nextFlash)
            if next == .front {
                self.availableZoomPills = [EsperZoomPill(id: "1x", label: "1×", factor: 1.0)]
                self.minZoomFactor = 1.0
                self.maxZoomFactor = 1.0
            }
        }

        if shouldBegin {
            let request = SessionTransitionRequest(position: next, startRunning: true)
            sessionQueue.async { [weak self] in
                self?.beginSessionTransitionOnSessionQueue(request)
            }
        }
        #else
        stateLock.lock()
        let (_, next) = transitionState.toggleCamera(startRunning: true)
        transitionState.resetImmediate(position: next)
        internalPosition = next
        internalIsTransitioning = false
        internalIsFlipping = false
        latestLiveSnapshot = nil
        let liveCb = onLiveTelemetryUpdated
        currentDisplayZoom = 1.0
        let pills: [EsperZoomPill] = (next == .front)
            ? [EsperZoomPill(id: "1x", label: "1×", factor: 1.0)]
            : [
                EsperZoomPill(id: "0.5x", label: ".5", factor: 0.5),
                EsperZoomPill(id: "1x", label: "1×", factor: 1.0),
                EsperZoomPill(id: "2x", label: "2×", factor: 2.0),
            ]
        let minZoom = pills.first?.factor ?? 1.0
        let maxZoom: CGFloat = (next == .front) ? 1.0 : 5.0
        internalMinZoomFactor = minZoom
        internalMaxZoomFactor = maxZoom
        let nextFlash = flashPreferences.mode(for: next)
        internalFlashMode = nextFlash
        stateLock.unlock()
        liveCb?(nil)

        engine.activeCameraPosition = next
        DispatchQueue.main.async {
            self.activePosition = next
            self.isFlippingCamera = false
            self.availableZoomPills = pills
            self.minZoomFactor = minZoom
            self.maxZoomFactor = maxZoom
            self.activeZoomFactor = 1.0
            self.activePreviewAspectRatio = (next == .front) ? (3.0 / 4.0) : (9.0 / 16.0)
            self.syncPublishedFlashModeOnMain(nextFlash)
        }
        #endif
    }

    private func syncPublishedFlashModeOnMain(_ mode: EsperFlashMode) {
        let apply = { [weak self] in
            guard let self else { return }
            self.isSyncingFlashModeForPosition = true
            if self.flashMode != mode {
                self.flashMode = mode
            }
            self.isSyncingFlashModeForPosition = false
        }
        if Thread.isMainThread {
            apply()
        } else {
            DispatchQueue.main.async(execute: apply)
        }
    }

    private func clearFlipOverlayIfNeeded() {
        stateLock.lock()
        let wasFlipping = internalIsFlipping
        if wasFlipping {
            internalIsFlipping = false
        }
        stateLock.unlock()
        if wasFlipping {
            DispatchQueue.main.async {
                self.isFlippingCamera = false
            }
        }
    }

    public func currentZoomFactor() -> CGFloat {
        stateLock.lock()
        defer { stateLock.unlock() }
        return currentDisplayZoom
    }

    public func currentAspectRatio() -> EsperAspectRatio {
        stateLock.lock()
        defer { stateLock.unlock() }
        return internalAspectRatio
    }

    public func currentCaptureMode() -> EsperCaptureMode {
        stateLock.lock()
        defer { stateLock.unlock() }
        return internalCaptureMode
    }

    public func currentFlashMode() -> EsperFlashMode {
        stateLock.lock()
        defer { stateLock.unlock() }
        return internalFlashMode
    }

    public func currentAudioWriterConfig() -> (channels: Int, sampleRate: Double) {
        stateLock.lock()
        defer { stateLock.unlock() }
        return (activeAudioChannelCount, activeAudioSampleRate)
    }

    /// Builds deduplicated Rear optical/digital zoom pills (avoids duplicate `2×` pills on 2× Telephoto iPhones).
    public static func buildRearZoomPills(
        hasUltraWide: Bool,
        hasTelephoto: Bool,
        teleDisplayFactor: CGFloat
    ) -> [EsperZoomPill] {
        let safeTele = (teleDisplayFactor.isFinite && teleDisplayFactor > 1.0) ? teleDisplayFactor : 3.0
        var pills: [EsperZoomPill] = []
        if hasUltraWide {
            pills.append(EsperZoomPill(id: "0.5x", label: ".5", factor: 0.5))
        }
        pills.append(EsperZoomPill(id: "1x", label: "1×", factor: 1.0))
        if !hasTelephoto || safeTele > 2.25 {
            pills.append(EsperZoomPill(id: "2x", label: "2×", factor: 2.0))
        }
        if hasTelephoto {
            let teleLabel: String = abs(safeTele.rounded() - safeTele) < 0.05
                ? "\(Int(safeTele.rounded()))×"
                : String(format: "%.1f×", safeTele)
            pills.append(EsperZoomPill(id: "tele", label: teleLabel, factor: safeTele))
        }
        return pills
    }

    /// Computes dynamic maximum display zoom factor (`1×` Front, `5×` Wide+UW/single, `2× tele` up to `15×` on Pro).
    public static func maxDisplayZoom(for position: CameraPosition, teleDisplayFactor: CGFloat) -> CGFloat {
        guard position == .back else { return 1.0 }
        let safeTele = (teleDisplayFactor.isFinite && teleDisplayFactor > 1.0) ? teleDisplayFactor : 1.0
        return min(15.0, max(5.0, safeTele * 2.0))
    }

    public func setZoomFactor(_ displayFactor: CGFloat, animated: Bool = false) {
        stateLock.lock()
        let pos = internalPosition
        let desiredPos = transitionState.desiredPosition
        let effectiveMin: CGFloat = (desiredPos == .front) ? 1.0 : internalMinZoomFactor
        let effectiveMax: CGFloat = (desiredPos == .front) ? 1.0 : internalMaxZoomFactor
        let clampedDisplay = max(effectiveMin, min(effectiveMax, displayFactor))
        let oldPair = internalLensPair
        let isRec = internalIsRecording
        let is4k60 = internalIs4k60Mode
        let mode = internalCaptureMode
        let hasUW = hasUltraWideBack
        let hasW = hasWideBack
        let hasTele = hasTeleBack
        let teleZoom = activeTeleSwitchDisplayZoom
        currentDisplayZoom = clampedDisplay
        let nextPair = RearTelemetryScheduler.selectLensPairWithHysteresis(
            zoomFactor: clampedDisplay,
            currentPair: oldPair,
            teleSwitchDisplayZoom: teleZoom,
            hasUltraWide: hasUW,
            hasWide: hasW,
            hasTelephoto: hasTele
        )?.pairId ?? .none
        stateLock.unlock()

        DispatchQueue.main.async {
            self.activeZoomFactor = clampedDisplay
        }

        #if os(iOS) && !targetEnvironment(simulator)
        if pos == .back && mode == .photo && !isRec && !is4k60 && hasW && nextPair != oldPair {
            configureSession(position: .back, startRunning: true)
            return
        }
        if pos == .back && mode == .photo && !isRec {
            let fallbackPair: EsperLensPairId = nextPair != .none
                ? nextPair
                : (is4k60 ? ((hasUW && hasW) ? .wUw : ((hasTele && hasW) ? .teleW : .none)) : .none)
            engine.updatePhotoFallbackContext(
                EsperCaptureEngine.PhotoFallbackTelemetryContext(
                    hardwareMultiCamAvailable: AVCaptureMultiCamSession.isMultiCamSupported && ((hasUW && hasW) || (hasTele && hasW)),
                    multiCamSupportedMode: !is4k60,
                    lensPair: fallbackPair,
                    zoomD10: RearTelemetryScheduler.zoomD10(for: clampedDisplay),
                    trueDepthAvailable: false
                )
            )
        }
        sessionQueue.async { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            let transitioning = self.isTransitionActiveLocked()
            let device = self.primaryDevice
            let baseZoom = self.activePrimaryBaseZoom
            self.stateLock.unlock()
            guard !transitioning, let device else { return }
            let targetDeviceZoom = EsperCameraTransitionState.clampedDeviceZoom(
                displayZoom: clampedDisplay,
                baseZoom: baseZoom,
                deviceMinZoom: device.minAvailableVideoZoomFactor,
                deviceMaxZoom: device.maxAvailableVideoZoomFactor,
                formatMaxZoom: device.activeFormat.videoMaxZoomFactor
            )
            do {
                try device.lockForConfiguration()
                if animated {
                    device.ramp(toVideoZoomFactor: targetDeviceZoom, withRate: 16.0)
                } else {
                    device.videoZoomFactor = targetDeviceZoom
                }
                device.unlockForConfiguration()
            } catch {
                // Ignore transient configuration lock error.
            }
        }
        #endif
    }

    public func focusAndExpose(at devicePoint: CGPoint) {
        let clamped = CGPoint(
            x: max(0.0, min(1.0, devicePoint.x)),
            y: max(0.0, min(1.0, devicePoint.y))
        )
        DispatchQueue.main.async {
            self.lastFocusPointOfInterest = clamped
        }
        #if os(iOS) && !targetEnvironment(simulator)
        sessionQueue.async { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            let device = self.primaryDevice
            self.stateLock.unlock()
            guard let device else { return }
            do {
                try device.lockForConfiguration()
                if device.isFocusPointOfInterestSupported {
                    device.focusPointOfInterest = clamped
                    if device.isFocusModeSupported(.continuousAutoFocus) {
                        device.focusMode = .continuousAutoFocus
                    }
                }
                if device.isExposurePointOfInterestSupported {
                    device.exposurePointOfInterest = clamped
                    if device.isExposureModeSupported(.continuousAutoExposure) {
                        device.exposureMode = .continuousAutoExposure
                    }
                }
                device.unlockForConfiguration()
            } catch {
                // Ignore focus lock errors.
            }
        }
        #endif
    }

    public func attachRecording(session: CaptureSession, writer: EsperFmp4SegmentWriter) {
        stateLock.lock()
        activeSegmentWriter = writer
        internalIsRecording = true
        let position = internalPosition
        stateLock.unlock()

        writer.attachEngine(engine, sourceClock: previewSession.synchronizationClock)
        DispatchQueue.main.async {
            self.isRecording = true
        }
        if position == .back {
            syncTorchForRecording(active: true)
        }
    }

    public func detachRecording() {
        syncTorchForRecording(active: false)
        stateLock.lock()
        activeSegmentWriter = nil
        internalIsRecording = false
        stateLock.unlock()

        DispatchQueue.main.async {
            self.isRecording = false
        }
    }

    public func syncTorchForRecording(active: Bool) {
        #if os(iOS) && !targetEnvironment(simulator)
        sessionQueue.async { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            let device = self.primaryDevice
            let fm = self.internalFlashMode
            self.stateLock.unlock()
            guard let device, device.hasTorch else { return }
            let targetMode: AVCaptureDevice.TorchMode = active ? (fm == .on ? .on : (fm == .auto ? .auto : .off)) : .off
            guard device.isTorchModeSupported(targetMode) else { return }
            do {
                try device.lockForConfiguration()
                device.torchMode = targetMode
                device.unlockForConfiguration()
            } catch {
                // Ignore torch errors.
            }
        }
        #endif
    }

    public func shouldUseSoftwareScreenFlash(for position: CameraPosition) -> Bool {
        stateLock.lock()
        let fm = flashPreferences.mode(for: position)
        #if os(iOS) && !targetEnvironment(simulator)
        let pOut = photoOutput
        let pDev = primaryDevice
        #endif
        stateLock.unlock()
        #if os(iOS) && !targetEnvironment(simulator)
        guard position == .front, fm != .off else { return false }
        if let pOut {
            let avFlash: AVCaptureDevice.FlashMode = (fm == .on) ? .on : .auto
            if pOut.supportedFlashModes.contains(avFlash), pDev?.isFlashAvailable == true {
                return false
            }
        }
        return fm == .on
        #else
        return position == .front && fm == .on
        #endif
    }

    public func setScreenFlashActive(_ active: Bool) {
        DispatchQueue.main.async {
            self.screenFlashActive = active
        }
    }

    public func triggerShutterBlink() {
        DispatchQueue.main.async {
            self.shutterBlinkToken &+= 1
        }
    }

    public func stopRunning() {
        #if canImport(AVFoundation)
        sessionQueue.async { [weak self] in
            guard let self else { return }
            let session = self.previewSession
            if session.isRunning {
                session.stopRunning()
                self.stillPhotoPipeline.cancelAll(
                    withError: EsperError.CaptureError(reason: "Capture session stopped during still capture")
                )
                DispatchQueue.main.async {
                    self.isSessionRunning = false
                }
            }
        }
        #endif
    }

    public func updateInterfaceOrientation(_ orientation: EsperAudioAxisOrientation) {
        stateLock.lock()
        let changed = (preferredInterfaceOrientation != orientation)
        preferredInterfaceOrientation = orientation
        stateLock.unlock()
        #if os(iOS) && !targetEnvironment(simulator)
        if changed {
            sessionQueue.async { [weak self] in
                guard let self else { return }
                self.stateLock.lock()
                let pos = self.internalPosition
                self.stateLock.unlock()
                self.configureStereoAudioSessionSync(position: pos, armBlanking: true)
            }
        }
        #endif
    }

    /// Returns `true` when `snapshot` shares the same freshness window (`leaf0MaxStaleUs = 2.5 s`)
    /// enforced by `EsperCaptureEngine.latestLeaf0Entry` during shutter capture.
    public static func isSnapshotFresh(
        _ snapshot: EsperLiveTelemetrySnapshot,
        atHostUs nowUs: UInt64,
        maxAgeUs: UInt64 = EsperCaptureEngine.leaf0MaxStaleUs
    ) -> Bool {
        snapshot.hostEndUs <= nowUs && (nowUs - snapshot.hostEndUs) <= maxAgeUs
    }

    internal func setLatestLiveSnapshotForTesting(_ snapshot: EsperLiveTelemetrySnapshot?) {
        stateLock.lock()
        latestLiveSnapshot = snapshot
        stateLock.unlock()
    }

    /// Waits up to `maxWaitSeconds` for an already-captured pre-shutter analysis window (`endUs <= shutterUs`)
    /// if `leaf0RingBuffer` has no fresh entry yet. Returns in `0 ms` in steady state or when only post-shutter work runs.
    internal func awaitPreShutterAnalysisIfNeeded(
        shutterUs: UInt64,
        expectedFacing: CameraPosition? = nil,
        maxWaitSeconds: TimeInterval = 0.40
    ) async {
        guard maxWaitSeconds > 0 else { return }
        let pos = expectedFacing ?? engine.activeCameraPosition
        let deadlineNs = Self.currentHostTimeNs() &+ UInt64(maxWaitSeconds * 1_000_000_000.0)
        while true {
            if engine.latestLeaf0Entry(beforeHostUs: shutterUs, expectedFacing: pos) != nil {
                return
            }
            guard analysisCoalescer.hasMatchingPreShutterJob(
                position: pos,
                shutterUs: shutterUs,
                maxAgeUs: EsperCaptureEngine.leaf0MaxStaleUs
            ) else {
                return
            }
            let nowNs = Self.currentHostTimeNs()
            guard nowNs < deadlineNs else { return }
            let remainingSec = Double(deadlineNs - nowNs) / 1_000_000_000.0
            await analysisCoalescer.waitForNextPreShutterCompletion(
                position: pos,
                shutterUs: shutterUs,
                maxAgeUs: EsperCaptureEngine.leaf0MaxStaleUs,
                timeoutSeconds: remainingSec
            )
        }
    }

    /// Returns the latest live Layer 1 HUD snapshot (or constructs an explicit status snapshot when unavailable or stale).
    public func evaluateCurrentLiveTelemetry() -> EsperLiveTelemetrySnapshot {
        let nowUs = Self.currentHostTimeUs()
        stateLock.lock()
        let mode = internalCaptureMode
        let isRec = internalIsRecording
        var hadStaleSnapshot = false
        if mode == .photo && !isRec, let cached = latestLiveSnapshot {
            if Self.isSnapshotFresh(cached, atHostUs: nowUs) {
                stateLock.unlock()
                return cached
            }
            hadStaleSnapshot = true
            latestLiveSnapshot = nil
        }
        let pos = internalPosition
        let pair = internalLensPair
        let zoom = currentDisplayZoom
        let cost = internalHardwareCost
        let isMulti = internalIsMultiCamActive
        let is4k60 = internalIs4k60Mode
        let hwMulti = internalHardwareMultiCamAvailable
        let tdAvail = internalTrueDepthAvailable
        let fallbackImu = latestImuMetrics
        let pGdc = activePrimaryGdcEnabled
        let sGdc = activeShadowGdcEnabled
        let wideLut = activeWideInverseLut
        let skew = rearPairMatcher.currentBestSkewUs ?? 0
        let pFrames: Int
        let sFrames: Int
        let schedulerPhaseStr: String
        let defaultWarmupMsg: String?
        if mode == .video || isRec {
            pFrames = windowPrimaryFrameCount
            sFrames = 0
            schedulerPhaseStr = "VIDEO_BLIND"
            defaultWarmupMsg = "Video Mode — Layer 1 telemetry disabled"
        } else if pos == .front {
            pFrames = frontDepthCollector.videoFrameCount
            sFrames = frontDepthCollector.depthFrameCount
            schedulerPhaseStr = activeFrontFormatSummary
            defaultWarmupMsg = hadStaleSnapshot
                ? "Telemetry window stale (>2.5s) — awaiting fresh window…"
                : "Warming 1st 1.0s TrueDepth window…"
        } else {
            pFrames = windowPrimaryFrameCount
            sFrames = windowShadowFrameCount
            schedulerPhaseStr = rearScheduler.phaseSnapshot.rawValue
            defaultWarmupMsg = hadStaleSnapshot
                ? "Telemetry window stale (>2.5s) — awaiting fresh window…"
                : (isMulti ? "Warming 1st 1.0s MultiCam window…" : nil)
        }
        let diag = lastSessionDiagnostic
        let model = deviceModelId
        stateLock.unlock()
        if mode == .video || isRec {
            let blindCbor = EsperL1Bridge.telemetryBlindLeaf0(captureUs: nowUs)
            let decoded = (try? EsperCore.decodeLeaf0(blindCbor))
                ?? DecodedLeaf0Report(
                    cborLen: UInt32(blindCbor.count),
                    cborHex: blindCbor.map { String(format: "%02x", $0) }.joined(),
                    schemaVer: 1,
                    captureUs: nowUs,
                    maxSkewUs: 0,
                    facing: pos == .front ? "FRONT" : "REAR",
                    captureStatus: EsperCaptureStatus.valid.label,
                    captureStatusCode: 0,
                    flags: 0,
                    extId: 0,
                    lensPair: nil,
                    zoomD10: nil,
                    wideLutApplied: nil,
                    ultrawideGdcOn: nil,
                    nMatches: nil,
                    epiOkPct: nil,
                    sigmaPerpUrad: nil,
                    tauEpiUrad: nil,
                    tdAccuracyAbs: nil,
                    tdQualityHigh: nil,
                    tdValidPct: nil,
                    tdMedianMm: nil,
                    tauMmX10: nil,
                    pNonplanarBp: 0,
                    centerPNonplanarBp: 0,
                    tilesPlanar: 0,
                    tilesDepthStep: 0,
                    tilesUnobservable: 24,
                    tileMap6x4: Data(repeating: 0, count: 24),
                    eval: Leaf0EvalReport(
                        verdict: "TELEMETRY_ABSENT",
                        verdictCode: 3,
                        ruleSetId: "esper-l1-v1",
                        facing: pos == .front ? "FRONT" : "REAR",
                        captureStatus: EsperCaptureStatus.valid.label,
                        captureStatusCode: 0,
                        pNonplanarBp: 0,
                        centerPNonplanarBp: 0,
                        epiOkPct: 0,
                        tilesPlanar: 0,
                        tilesDepthStep: 0,
                        tilesUnobservable: 24,
                        tileMap6x4: Data(repeating: 0, count: 24),
                        reason: "Video Mode — Layer 1 telemetry disabled"
                    )
                )
            return EsperLiveTelemetrySnapshot(
                decodedLeaf0: decoded,
                deviceModel: model,
                position: pos,
                captureMode: .video,
                lensPair: .none,
                zoomFactor: zoom,
                hardwareCost: cost,
                thermalStateLabel: RearThermalPolicy.from(thermalState: ProcessInfo.processInfo.thermalState).label,
                schedulerPhase: schedulerPhaseStr,
                imuSampleCount: fallbackImu.sampleCount,
                imuRotMeanUrps: fallbackImu.meanRotUrps,
                imuExcessSkewUs: fallbackImu.maxExcessSkewUs,
                isMultiCamActive: false,
                is4k60UnsupportedMode: is4k60,
                primaryGdcEnabled: pGdc,
                shadowGdcEnabled: false,
                wideLutCached: wideLut != nil,
                pairSkewUs: 0,
                primaryFrameCount: pFrames,
                shadowFrameCount: 0,
                diagnosticMessage: defaultWarmupMsg
            )
        }

        let peekEndUs = nowUs > 50_000 ? (nowUs - 50_000) : nowUs
        let defaultPeekStartUs = peekEndUs > RearTelemetryScheduler.windowDurationUs
            ? (peekEndUs - RearTelemetryScheduler.windowDurationUs)
            : 0
        let peekStartUs: UInt64
        if pos == .back,
           let activeRearStart = rearScheduler.windowStartUsSnapshot,
           peekEndUs > activeRearStart + 50_000 {
            peekStartUs = max(activeRearStart, defaultPeekStartUs)
        } else {
            peekStartUs = defaultPeekStartUs
        }
        let imu = imuPeekStatsProvider?(peekStartUs, peekEndUs) ?? fallbackImu

        let fallbackCbor: Data
        if pos == .front {
            fallbackCbor = EsperL1Bridge.processFrontPhoto(
                captureUs: nowUs,
                trueDepthAvailable: tdAvail,
                trueDepthSupportedMode: true,
                trueDepthDropped: false,
                imuMetrics: imu,
                tdIsFiltered: false,
                tdAccuracyAbs: false,
                tdQualityHigh: false,
                depthSkewUs: 0,
                depthF16: nil,
                depthWidth: 0,
                depthHeight: 0,
                depthStrideElems: 0,
                kDepth: .zero
            ) ?? EsperL1Bridge.unavailableFrontPhotoLeaf0(captureUs: nowUs)
        } else {
            fallbackCbor = EsperL1Bridge.processRearPhoto(
                captureUs: nowUs,
                lensPairId: pair,
                zoomD10: RearTelemetryScheduler.zoomD10(for: zoom),
                hardwareMultiCamAvailable: hwMulti,
                multiCamSupportedMode: !is4k60,
                shadowSensorDropped: false,
                primaryGdcEnabled: pGdc,
                shadowGdcEnabled: sGdc,
                imuMetrics: imu,
                pairSkewUs: skew,
                primaryY: nil,
                primaryWidth: 0,
                primaryHeight: 0,
                primaryStride: 0,
                shadowY: nil,
                shadowWidth: 0,
                shadowHeight: 0,
                shadowStride: 0,
                kPrimary: .zero,
                kShadow: .zero,
                extrinsics: .identity,
                wideInverseLut: wideLut
            ) ?? EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: nowUs)
        }

        let decoded = (try? EsperCore.decodeLeaf0(fallbackCbor))
            ?? DecodedLeaf0Report(
                cborLen: UInt32(fallbackCbor.count),
                cborHex: fallbackCbor.map { String(format: "%02x", $0) }.joined(),
                schemaVer: 1,
                captureUs: nowUs,
                maxSkewUs: 0,
                facing: pos == .front ? "FRONT" : "REAR",
                captureStatus: EsperCaptureStatus.unavailableHardware.label,
                captureStatusCode: 1,
                flags: 0,
                extId: pos == .front ? 2 : 1,
                lensPair: pos == .front ? nil : pair.label,
                zoomD10: pos == .front ? nil : RearTelemetryScheduler.zoomD10(for: zoom),
                wideLutApplied: pos == .front ? nil : false,
                ultrawideGdcOn: pos == .front ? nil : (pair == .uwW ? pGdc : sGdc),
                nMatches: pos == .front ? nil : 0,
                epiOkPct: pos == .front ? nil : 0,
                sigmaPerpUrad: pos == .front ? nil : 0,
                tauEpiUrad: pos == .front ? nil : 675,
                tdAccuracyAbs: nil,
                tdQualityHigh: nil,
                tdValidPct: nil,
                tdMedianMm: nil,
                tauMmX10: nil,
                pNonplanarBp: 0,
                centerPNonplanarBp: 0,
                tilesPlanar: 0,
                tilesDepthStep: 0,
                tilesUnobservable: 24,
                tileMap6x4: Data(repeating: 0, count: 24),
                eval: Leaf0EvalReport(
                    verdict: "INCONCLUSIVE",
                    verdictCode: 2,
                    ruleSetId: "esper-l1-v1",
                    facing: pos == .front ? "FRONT" : "REAR",
                    captureStatus: EsperCaptureStatus.unavailableHardware.label,
                    captureStatusCode: 1,
                    pNonplanarBp: 0,
                    centerPNonplanarBp: 0,
                    epiOkPct: 0,
                    tilesPlanar: 0,
                    tilesDepthStep: 0,
                    tilesUnobservable: 24,
                    tileMap6x4: Data(repeating: 0, count: 24),
                    reason: "Awaiting first 1.0s sensor window"
                )
            )

        return EsperLiveTelemetrySnapshot(
            decodedLeaf0: decoded,
            deviceModel: model,
            position: pos,
            captureMode: .photo,
            lensPair: pair,
            zoomFactor: zoom,
            hardwareCost: cost,
            thermalStateLabel: pos == .front
                ? RearThermalPolicy.from(thermalState: ProcessInfo.processInfo.thermalState).label
                : rearScheduler.currentThermalPolicy.label,
            schedulerPhase: schedulerPhaseStr,
            imuSampleCount: imu.sampleCount,
            imuRotMeanUrps: imu.meanRotUrps,
            imuExcessSkewUs: imu.maxExcessSkewUs,
            isMultiCamActive: isMulti,
            is4k60UnsupportedMode: is4k60,
            primaryGdcEnabled: pGdc,
            shadowGdcEnabled: sGdc,
            wideLutCached: wideLut != nil,
            pairSkewUs: skew,
            primaryFrameCount: pFrames,
            shadowFrameCount: sFrames,
            diagnosticMessage: diag ?? defaultWarmupMsg
        )
    }

    /// Maximum duration (300 ms) to defer opening the initial 1.0 s window while a newly
    /// started/restarted CoreMotion stream delivers its first sample. After 300 ms the window
    /// anchors normally and fails closed if IMU hardware is genuinely stalled.
    public static let maxImuWarmupDeferralUs: UInt64 = 300_000

    public static func shouldDeferWindowAnchorForImuWarmup(
        frameHostUs: UInt64,
        warmup: EsperImuWarmupSnapshot?,
        maxWarmupUs: UInt64 = maxImuWarmupDeferralUs
    ) -> Bool {
        guard let warmup, warmup.hardwareAvailable else { return false }
        if let firstUs = warmup.firstSampleHostUs, frameHostUs >= firstUs {
            return false
        }
        guard warmup.streamStartedHostUs > 0, frameHostUs >= warmup.streamStartedHostUs else {
            return false
        }
        return (frameHostUs - warmup.streamStartedHostUs) < maxWarmupUs
    }

    /// Clears transient Layer 1 frame buffers, window anchors, and HUD snapshot (e.g., after a sensor-only restart).
    public func resetTelemetryWindows() {
        #if os(iOS) && !targetEnvironment(simulator)
        clearTransientWindowBuffers()
        rearScheduler.resetWindow(startUs: nil)
        #endif
        stateLock.lock()
        latestLiveSnapshot = nil
        let liveCb = onLiveTelemetryUpdated
        stateLock.unlock()
        liveCb?(nil)
    }

    /// Explicitly tears down the active capture session, synchronizer, and audio session before
    /// iOS suspends the process so returning from background always starts from a clean slate.
    public func suspendForBackground(completion: (@Sendable () -> Void)? = nil) {
        #if os(iOS) && !targetEnvironment(simulator)
        stateLock.lock()
        internalIsBackgrounded = true
        internalIsInterrupted = false
        sessionGeneration &+= 1
        internalIsTransitioning = false
        internalIsFlipping = false
        transitionState.resetImmediate(position: transitionState.desiredPosition)
        latestLiveSnapshot = nil
        lastSessionDiagnostic = nil
        lastPrimaryFrameHostUs = 0
        let liveCb = onLiveTelemetryUpdated
        let interruptionCb = onInterruptionStateChanged
        stateLock.unlock()
        liveCb?(nil)
        interruptionCb?(false)

        DispatchQueue.main.async {
            self.isSessionInterrupted = false
            self.isFlippingCamera = false
            self.isSessionRunning = false
        }

        sessionQueue.async { [weak self] in
            guard let self else {
                completion?()
                return
            }
            self.clearSessionNotifications()

            self.stateLock.lock()
            let oldSyncBox = SynchronizerBox(self.dataOutputSynchronizer)
            let oldPOut = self.primaryVideoOutput
            let oldSOut = self.shadowVideoOutput
            let oldDOut = self.depthOutput
            let oldAOut = self.audioOutput
            let isRecNow = self.internalIsRecording

            self.primaryDevice = nil
            self.shadowDevice = nil
            self.primaryInput = nil
            self.shadowInput = nil
            self.primaryInputPort = nil
            self.shadowInputPort = nil
            self.primaryVideoConnection = nil
            self.shadowVideoConnection = nil
            self.audioInput = nil
            self.primaryVideoOutput = nil
            self.shadowVideoOutput = nil
            self.audioOutput = nil
            self.photoOutput = nil
            self.depthOutput = nil
            self.dataOutputSynchronizer = nil
            self.stateLock.unlock()

            self.activeMultiCamPreviewPort = nil
            self.engine.updatePhotoFallbackContext(.unavailable)

            self.sessionLock.lock()
            let oldSession = self.activeSession
            let layer = self.registeredPreviewLayer
            self.activeSession = AVCaptureSession()
            self.sessionLock.unlock()

            self.detachPreviewLayerOnMain(layer, from: oldSession) { [weak self] in
                guard let self else {
                    completion?()
                    return
                }
                self.tearDownSessionOnSessionQueue(
                    oldSession,
                    synchronizerBox: oldSyncBox,
                    primaryVideoOutput: oldPOut,
                    shadowVideoOutput: oldSOut,
                    depthOutput: oldDOut,
                    audioOutput: oldAOut
                )
                self.stillPhotoPipeline.cancelAll(
                    withError: EsperError.CaptureError(reason: "App entered background")
                )
                self.clearTransientWindowBuffers()
                self.rearScheduler.resetWindow(startUs: nil)
                if !isRecNow {
                    self.engine.clearLeaf0RingBuffer()
                }
                try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
                completion?()
            }
        }
        #else
        stateLock.lock()
        internalIsBackgrounded = true
        latestLiveSnapshot = nil
        let liveCb = onLiveTelemetryUpdated
        stateLock.unlock()
        liveCb?(nil)
        completion?()
        #endif
    }

    /// Rebuilds a fresh capture session and synchronizer after returning from background.
    public func resumeFromBackground() {
        #if os(iOS) && !targetEnvironment(simulator)
        stateLock.lock()
        internalIsBackgrounded = false
        internalIsInterrupted = false
        lastSessionDiagnostic = nil
        latestLiveSnapshot = nil
        lastPrimaryFrameHostUs = 0
        sessionStartedHostUs = Self.currentHostTimeUs()
        let targetPos = transitionState.desiredPosition
        let liveCb = onLiveTelemetryUpdated
        let interruptionCb = onInterruptionStateChanged
        stateLock.unlock()

        liveCb?(nil)
        interruptionCb?(false)
        DispatchQueue.main.async {
            self.isSessionInterrupted = false
        }

        clearTransientWindowBuffers()
        rearScheduler.resetWindow(startUs: nil)
        configureSession(position: targetPos, startRunning: true)
        #else
        stateLock.lock()
        internalIsBackgrounded = false
        stateLock.unlock()
        onSessionTransitionCompleted?()
        #endif
    }

    /// Resets transient capture windows after returning from background and restarts a stopped session.
    public func handleForegroundResume() {
        resumeFromBackground()
    }

    /// Rebuilds the active camera pipeline through the safe 6-phase teardown/configure sequence.
    /// Does nothing while recording is active to keep segment continuity fail-closed.
    public func rebootPipeline() {
        #if os(iOS) && !targetEnvironment(simulator)
        stateLock.lock()
        guard !internalIsRecording else {
            stateLock.unlock()
            return
        }
        let targetPos = transitionState.desiredPosition
        lastSessionDiagnostic = nil
        latestLiveSnapshot = nil
        let liveCb = onLiveTelemetryUpdated
        lastPrimaryFrameHostUs = 0
        sessionStartedHostUs = Self.currentHostTimeUs()
        stateLock.unlock()
        liveCb?(nil)

        clearTransientWindowBuffers()
        rearScheduler.resetWindow(startUs: nil)
        configureSession(position: targetPos, startRunning: true)
        #else
        onSessionTransitionCompleted?()
        #endif
    }

    /// Returns elapsed stall duration (in seconds) if the camera should be running in foreground but has
    /// either stopped running or produced zero primary frames for at least `stallThresholdSeconds`.
    public func checkFrameStarvation(stallThresholdSeconds: TimeInterval = 4.0) -> TimeInterval? {
        #if os(iOS) && !targetEnvironment(simulator)
        sessionLock.lock()
        let session = activeSession
        let isRunning = session.isRunning
        let hasInputs = !session.inputs.isEmpty
        sessionLock.unlock()

        stateLock.lock()
        let transitioning = isTransitionActiveLocked()
        let interrupted = internalIsInterrupted
        let lastFrameUs = lastPrimaryFrameHostUs
        let startUs = sessionStartedHostUs
        stateLock.unlock()

        guard hasInputs, !transitioning, !interrupted else {
            return nil
        }
        if !isRunning {
            return stallThresholdSeconds
        }
        let refUs = (lastFrameUs > 0) ? lastFrameUs : startUs
        guard refUs > 0 else {
            return nil
        }
        let nowUs = Self.currentHostTimeUs()
        guard nowUs >= refUs else {
            return nil
        }
        let elapsed = Double(nowUs - refUs) / 1_000_000.0
        return elapsed >= stallThresholdSeconds ? elapsed : nil
        #else
        return nil
        #endif
    }

    // MARK: - Unified Hardware Still JPEG Capture (`AVCapturePhotoOutput`)

    #if os(iOS)
    /// Captures one hardware still JPEG through the unified `EsperStillPhotoPipeline` serialized on
    /// `sessionQueue`. When hardware flash fires, binds `shutterPtsNs` to the pre-capture host time so
    /// Layer 1 Leaf 0 remains anchored to the clean pre-flash 1.0 s window.
    public func captureHardwareStillJpeg(
        flashMode: EsperFlashMode = .auto
    ) async throws -> (data: Data, shutterPtsNs: UInt64) {
        #if targetEnvironment(simulator)
        throw EsperError.CaptureError(reason: "Hardware still photo capture is unavailable in the iOS Simulator")
        #else
        let currentPhotoOutput = stateLock.withLock { photoOutput }
        let session = sessionLock.withLock { activeSession }

        guard let output = currentPhotoOutput else {
            throw EsperError.CaptureError(reason: "Hardware photo output is unavailable for active session")
        }

        let captured = try await stillPhotoPipeline.captureStill(
            output: output,
            session: session,
            flashMode: flashMode,
            sessionQueue: sessionQueue,
            isTransitioning: { [weak self] in
                self?.isTransitionActiveSnapshot() ?? true
            },
            onWillCapture: { [weak self] in
                self?.triggerShutterBlink()
            }
        )
        let effectiveShutterNs = engine.currentPreFlashShutterTimestampNs() ?? captured.shutterPtsNs
        await awaitPreShutterAnalysisIfNeeded(shutterUs: effectiveShutterNs / 1_000)
        return (data: captured.data, shutterPtsNs: captured.shutterPtsNs)
        #endif
    }
    #endif

    #if canImport(AVFoundation)
    func resolveSettledImuMetrics(
        startUs: UInt64,
        endUs: UInt64,
        completion: @escaping @Sendable (EsperImuWindowMetrics) -> Void
    ) {
        if let settledProvider = imuSettledWindowStatsProvider {
            settledProvider(startUs, endUs, analysisQueue, completion)
            return
        }
        let metrics = imuWindowStatsProvider?(startUs, endUs) ?? .unavailable
        analysisQueue.async {
            completion(metrics)
        }
    }
    #endif

    // MARK: - iOS Session Configuration & Synchronizers

    #if os(iOS) && !targetEnvironment(simulator)
    private static func mapDeviceOrientation(_ orientation: UIDeviceOrientation) -> EsperAudioAxisOrientation? {
        switch orientation {
        case .portrait: return .portrait
        case .portraitUpsideDown: return .portraitUpsideDown
        case .landscapeLeft: return .landscapeRight
        case .landscapeRight: return .landscapeLeft
        default: return nil
        }
    }

    private func clearSessionNotifications() {
        if let obs = sessionRuntimeErrorObserver {
            NotificationCenter.default.removeObserver(obs)
            sessionRuntimeErrorObserver = nil
        }
        if let obs = sessionInterruptedObserver {
            NotificationCenter.default.removeObserver(obs)
            sessionInterruptedObserver = nil
        }
        if let obs = sessionInterruptionEndedObserver {
            NotificationCenter.default.removeObserver(obs)
            sessionInterruptionEndedObserver = nil
        }
    }

    private func observeSessionNotifications(_ session: AVCaptureSession) {
        clearSessionNotifications()
        sessionRuntimeErrorObserver = NotificationCenter.default.addObserver(
            forName: AVCaptureSession.runtimeErrorNotification,
            object: session,
            queue: nil
        ) { [weak self] note in
            guard let self else { return }
            let nsErr = note.userInfo?[AVCaptureSessionErrorKey] as? NSError
            let code = nsErr?.code ?? -1
            let desc = nsErr?.localizedDescription ?? "Unknown camera runtime error"
            let isMediaReset = (nsErr?.domain == AVFoundationErrorDomain && code == AVError.mediaServicesWereReset.rawValue)
            let msg = "RuntimeError(\(code)): \(desc)"
            #if canImport(os)
            Self.logger.error("\(msg, privacy: .public)")
            #endif
            self.stateLock.lock()
            self.lastSessionDiagnostic = msg
            let faultCb = self.onPipelineFault
            self.stateLock.unlock()
            self.clearFlipOverlayIfNeeded()
            DispatchQueue.main.async {
                self.isSessionRunning = session.isRunning
            }
            faultCb?(.sessionRuntimeError(code: code, description: desc, isMediaServicesReset: isMediaReset))
        }

        sessionInterruptedObserver = NotificationCenter.default.addObserver(
            forName: AVCaptureSession.wasInterruptedNotification,
            object: session,
            queue: nil
        ) { [weak self] note in
            guard let self else { return }
            let rawReason = note.userInfo?[AVCaptureSessionInterruptionReasonKey] as? Int
            let msg = "Interrupted(reason=\(rawReason ?? -1))"
            #if canImport(os)
            Self.logger.warning("\(msg, privacy: .public)")
            #endif
            self.stateLock.lock()
            self.internalIsInterrupted = true
            self.lastSessionDiagnostic = msg
            let interruptionCb = self.onInterruptionStateChanged
            self.stateLock.unlock()
            self.clearFlipOverlayIfNeeded()
            DispatchQueue.main.async {
                self.isSessionRunning = session.isRunning
                self.isSessionInterrupted = true
            }
            interruptionCb?(true)
        }

        sessionInterruptionEndedObserver = NotificationCenter.default.addObserver(
            forName: AVCaptureSession.interruptionEndedNotification,
            object: session,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            self.clearTransientWindowBuffers()
            self.rearScheduler.resetWindow(startUs: nil)
            self.stateLock.lock()
            self.internalIsInterrupted = false
            self.lastSessionDiagnostic = nil
            self.latestLiveSnapshot = nil
            self.lastPrimaryFrameHostUs = Self.currentHostTimeUs()
            let liveCb = self.onLiveTelemetryUpdated
            let interruptionCb = self.onInterruptionStateChanged
            let faultCb = self.onPipelineFault
            self.stateLock.unlock()
            liveCb?(nil)
            DispatchQueue.main.async {
                self.isSessionInterrupted = false
                self.isSessionRunning = session.isRunning
            }
            interruptionCb?(false)

            self.sessionQueue.async { [weak self] in
                guard let self else { return }
                guard self.previewSession === session,
                      !self.isTransitionActiveSnapshot(),
                      !self.isInterruptedSnapshot() else {
                    return
                }
                if !session.isRunning {
                    Self.ensureIntrinsicDeliveryEnabled(on: session)
                    session.startRunning()
                    let running = session.isRunning
                    DispatchQueue.main.async {
                        guard self.previewSession === session else { return }
                        self.isSessionRunning = running
                    }
                    if !running {
                        faultCb?(.frameStreamStalled(secondsWithoutFrames: 0))
                    }
                }
            }
        }
    }

    private func stepDownMultiCamIfNeeded(
        session: AVCaptureMultiCamSession,
        primaryDevice pDev: AVCaptureDevice,
        primaryInput pIn: AVCaptureDeviceInput,
        primaryConnection pConn: AVCaptureConnection,
        shadowDevice sDev: AVCaptureDevice,
        shadowInput sIn: AVCaptureDeviceInput,
        shadowConnection sConn: AVCaptureConnection
    ) {
        var currentDim = CMVideoFormatDescriptionGetDimensions(sDev.activeFormat.formatDescription)
        var currentPixels = Int64(currentDim.width) * Int64(currentDim.height)

        if session.hardwareCost > 1.0 {
            for (tw, th) in RearTelemetryScheduler.shadowResolutionLadder {
                let candidatePixels = Int64(tw) * Int64(th)
                guard candidatePixels < currentPixels,
                      let sFmt = Self.selectMultiCamFormat(
                          for: sDev,
                          targetWidth: tw,
                          targetHeight: th,
                          targetFps: Double(RearTelemetryScheduler.shadowVernierFps)
                      ) else {
                    continue
                }
                session.beginConfiguration()
                var clampedShadowDur: CMTime?
                if (try? sDev.lockForConfiguration()) != nil {
                    sDev.activeFormat = sFmt
                    if sDev.isGeometricDistortionCorrectionSupported {
                        sDev.isGeometricDistortionCorrectionEnabled = true
                    }
                    clampedShadowDur = Self.applyClampedFrameRate(RearTelemetryScheduler.shadowVernierFps, to: sDev)
                    sDev.unlockForConfiguration()
                }
                sIn.videoMinFrameDurationOverride = clampedShadowDur ?? CMTime(value: 1, timescale: RearTelemetryScheduler.shadowVernierFps)
                if sConn.isVideoStabilizationSupported {
                    sConn.preferredVideoStabilizationMode = .off
                }
                if sConn.isCameraIntrinsicMatrixDeliverySupported {
                    sConn.isCameraIntrinsicMatrixDeliveryEnabled = true
                }
                session.commitConfiguration()

                currentDim = CMVideoFormatDescriptionGetDimensions(sDev.activeFormat.formatDescription)
                currentPixels = Int64(currentDim.width) * Int64(currentDim.height)
                if session.hardwareCost <= 1.0 {
                    break
                }
            }
        }

        if session.hardwareCost > 1.0,
           let p720 = Self.selectMultiCamFormat(
               for: pDev,
               targetWidth: 1280,
               targetHeight: 720,
               targetFps: Double(RearTelemetryScheduler.primaryTargetFps)
           ) {
            session.beginConfiguration()
            var clampedPrimaryDur: CMTime?
            if (try? pDev.lockForConfiguration()) != nil {
                pDev.activeFormat = p720
                clampedPrimaryDur = Self.applyClampedFrameRate(RearTelemetryScheduler.primaryTargetFps, to: pDev)
                if pDev.isGeometricDistortionCorrectionSupported {
                    pDev.isGeometricDistortionCorrectionEnabled = true
                }
                pDev.unlockForConfiguration()
            }
            pIn.videoMinFrameDurationOverride = clampedPrimaryDur ?? CMTime(value: 1, timescale: RearTelemetryScheduler.primaryTargetFps)
            if pConn.isVideoStabilizationSupported {
                pConn.preferredVideoStabilizationMode = .off
            }
            if pConn.isCameraIntrinsicMatrixDeliverySupported {
                pConn.isCameraIntrinsicMatrixDeliveryEnabled = true
            }
            session.commitConfiguration()
        }

        Self.ensureIntrinsicDeliveryEnabled(on: session)
    }

    private static func ensureIntrinsicDeliveryEnabled(on session: AVCaptureSession) {
        let connectionsToEnable = session.outputs.compactMap { $0 as? AVCaptureVideoDataOutput }
            .flatMap { $0.connections }
            .filter { $0.isCameraIntrinsicMatrixDeliverySupported && !$0.isCameraIntrinsicMatrixDeliveryEnabled }
        guard !connectionsToEnable.isEmpty else { return }
        session.beginConfiguration()
        for conn in connectionsToEnable {
            conn.isCameraIntrinsicMatrixDeliveryEnabled = true
        }
        session.commitConfiguration()
    }

    private static func calibratedFallbackIntrinsics(
        for device: AVCaptureDevice?,
        width: Int,
        height: Int
    ) -> EsperL1Intrinsics {
        guard let device else { return .zero }
        let gdcFov = Double(device.activeFormat.geometricDistortionCorrectedVideoFieldOfView)
        let rawFov = Double(device.activeFormat.videoFieldOfView)
        let useGdc = device.isGeometricDistortionCorrectionSupported
            && device.isGeometricDistortionCorrectionEnabled
            && gdcFov > 1.0 && gdcFov < 175.0
        let fovDeg = useGdc ? gdcFov : ((rawFov > 1.0 && rawFov < 175.0) ? rawFov : gdcFov)
        return pinholeIntrinsicsFromFieldOfView(
            horizontalFovDeg: fovDeg,
            width: width,
            height: height,
            zoomFactor: Double(device.videoZoomFactor)
        )
    }

    // MARK: - 4-Phase Async Session Transition State Machine (Detach Preview -> Teardown -> Build/Bind -> Attach/Start)

    private func takePendingTransitionRequestLocked() -> SessionTransitionRequest? {
        guard let next = transitionState.consumePendingRequest() else {
            return nil
        }
        return SessionTransitionRequest(position: next.position, startRunning: next.startRunning)
    }

    private final class SynchronizerBox: @unchecked Sendable {
        var value: AVCaptureDataOutputSynchronizer?
        init(_ value: AVCaptureDataOutputSynchronizer?) {
            self.value = value
        }
    }

    private func beginSessionTransitionOnSessionQueue(_ request: SessionTransitionRequest) {
        clearSessionNotifications()

        stateLock.lock()
        if internalIsBackgrounded {
            transitionState.resetImmediate(position: transitionState.desiredPosition)
            internalIsTransitioning = false
            internalIsFlipping = false
            stateLock.unlock()
            return
        }
        sessionGeneration &+= 1
        let generation = sessionGeneration
        internalIsTransitioning = true
        let oldSyncBox = SynchronizerBox(dataOutputSynchronizer)
        let oldPOut = primaryVideoOutput
        let oldSOut = shadowVideoOutput
        let oldDOut = depthOutput
        let oldAOut = audioOutput
        let isRecNow = internalIsRecording

        primaryDevice = nil
        shadowDevice = nil
        primaryInput = nil
        shadowInput = nil
        primaryInputPort = nil
        shadowInputPort = nil
        primaryVideoConnection = nil
        shadowVideoConnection = nil
        audioInput = nil
        primaryVideoOutput = nil
        shadowVideoOutput = nil
        audioOutput = nil
        photoOutput = nil
        depthOutput = nil
        dataOutputSynchronizer = nil
        latestLiveSnapshot = nil
        lastSessionDiagnostic = nil
        let liveCb = onLiveTelemetryUpdated
        stateLock.unlock()
        liveCb?(nil)

        activeMultiCamPreviewPort = nil
        engine.updatePhotoFallbackContext(.unavailable)

        sessionLock.lock()
        let oldSession = activeSession
        let layer = registeredPreviewLayer
        activeSession = AVCaptureSession()
        sessionLock.unlock()

        // Phase 0 (Main): detach `AVCaptureVideoPreviewLayer` BEFORE Phase 1 tears down outputs/synchronizers.
        detachPreviewLayerOnMain(layer, from: oldSession) { [weak self] in
            guard let self else { return }
            self.tearDownSessionOnSessionQueue(
                oldSession,
                synchronizerBox: oldSyncBox,
                primaryVideoOutput: oldPOut,
                shadowVideoOutput: oldSOut,
                depthOutput: oldDOut,
                audioOutput: oldAOut
            )
            self.stillPhotoPipeline.cancelAll(
                withError: EsperError.CaptureError(reason: "Camera transition interrupted in-flight still capture")
            )
            self.clearTransientWindowBuffers()
            if !isRecNow {
                self.engine.clearLeaf0RingBuffer()
            }
            self.buildAndBindPreviewOnSessionQueue(request: request, generation: generation)
        }
    }

    private func buildAndBindPreviewOnSessionQueue(
        request: SessionTransitionRequest,
        generation: UInt64
    ) {
        stateLock.lock()
        if internalIsBackgrounded || sessionGeneration != generation {
            transitionState.resetImmediate(position: transitionState.desiredPosition)
            internalIsTransitioning = false
            internalIsFlipping = false
            stateLock.unlock()
            return
        }
        let queued = takePendingTransitionRequestLocked()
        stateLock.unlock()
        if let queued {
            beginSessionTransitionOnSessionQueue(queued)
            return
        }

        let plan = buildSessionPlanOnSessionQueue(position: request.position, startRunning: request.startRunning)
        configureStereoAudioSessionSync(position: request.position, armBlanking: false)

        sessionLock.lock()
        let layer = registeredPreviewLayer
        sessionLock.unlock()

        guard let layer else {
            finalizeSessionTransitionOnSessionQueue(plan: plan, boundLayer: nil, generation: generation)
            return
        }

        let builtSession = plan.session
        let isMultiCam = plan.isMultiCam
        let targetPos = plan.position
        DispatchQueue.main.async { [weak self, weak layer] in
            if let self, let layer {
                self.bindPreviewLayerOnMain(layer, to: builtSession, isMultiCam: isMultiCam, position: targetPos)
            }
            self?.sessionQueue.async { [weak self] in
                self?.finalizeSessionTransitionOnSessionQueue(
                    plan: plan,
                    boundLayer: layer,
                    generation: generation
                )
            }
        }
    }

    private func finalizeSessionTransitionOnSessionQueue(
        plan: BuiltSessionPlan,
        boundLayer: AVCaptureVideoPreviewLayer?,
        generation: UInt64
    ) {
        stateLock.lock()
        if internalIsBackgrounded || sessionGeneration != generation {
            transitionState.resetImmediate(position: transitionState.desiredPosition)
            internalIsTransitioning = false
            internalIsFlipping = false
            stateLock.unlock()
            let builtSession = plan.session
            detachPreviewLayerOnMain(boundLayer, from: builtSession) { [weak self] in
                guard let self else { return }
                var planToTearDown = plan
                self.tearDownBuiltSessionPlan(&planToTearDown)
            }
            return
        }
        let queued = takePendingTransitionRequestLocked()
        stateLock.unlock()
        if let queued {
            let builtSession = plan.session
            detachPreviewLayerOnMain(boundLayer, from: builtSession) { [weak self] in
                guard let self else { return }
                var planToTearDown = plan
                self.tearDownBuiltSessionPlan(&planToTearDown)
                self.beginSessionTransitionOnSessionQueue(queued)
            }
            return
        }

        let workingPlan = plan
        sessionLock.lock()
        let currentLayer = registeredPreviewLayer
        sessionLock.unlock()

        // Close any race where UIView mounted and registered between Phase 2 and Phase 3.
        if let currentLayer, currentLayer !== boundLayer {
            let builtSession = workingPlan.session
            let isMulti = workingPlan.isMultiCam
            let targetPos = workingPlan.position
            DispatchQueue.main.async { [weak self, weak currentLayer] in
                if let self, let currentLayer {
                    self.bindPreviewLayerOnMain(currentLayer, to: builtSession, isMultiCam: isMulti, position: targetPos)
                }
                self?.sessionQueue.async { [weak self] in
                    self?.finalizeSessionTransitionOnSessionQueue(
                        plan: workingPlan,
                        boundLayer: currentLayer,
                        generation: generation
                    )
                }
            }
            return
        }

        if workingPlan.isMultiCam,
           let multi = workingPlan.session as? AVCaptureMultiCamSession,
           let pPort = workingPlan.primaryInputPort,
           let currentLayer {
            attachPreviewConnectionOnSessionQueue(layer: currentLayer, toMultiCam: multi, primaryPort: pPort)
            if multi.hardwareCost > 1.0,
               let pDev = workingPlan.primaryDevice,
               let pIn = workingPlan.primaryInput,
               let pConn = workingPlan.primaryVideoConnection,
               let sDev = workingPlan.shadowDevice,
               let sIn = workingPlan.shadowInput,
               let sConn = workingPlan.shadowVideoConnection {
                stepDownMultiCamIfNeeded(
                    session: multi,
                    primaryDevice: pDev,
                    primaryInput: pIn,
                    primaryConnection: pConn,
                    shadowDevice: sDev,
                    shadowInput: sIn,
                    shadowConnection: sConn
                )
                let mutatingCost = multi.hardwareCost
                _ = mutatingCost
            }

            if multi.hardwareCost > 1.0 {
                var fallbackWorkingPlan = workingPlan
                fallbackWorkingPlan.hardwareCost = multi.hardwareCost
                let msg = String(format: "MultiCam hardwareCost %.2f > 1.0 after preview step-down", fallbackWorkingPlan.hardwareCost)
                #if canImport(os)
                Self.logger.error("\(msg, privacy: .public)")
                #endif
                stateLock.lock()
                let is4k60 = internalIs4k60Mode
                let targetZoom = currentDisplayZoom
                stateLock.unlock()
                let fallbackTriple = AVCaptureDevice.default(.builtInTripleCamera, for: .video, position: .back)
                let fallbackDualWide = AVCaptureDevice.default(.builtInDualWideCamera, for: .video, position: .back)
                let fallbackDual = AVCaptureDevice.default(.builtInDualCamera, for: .video, position: .back)
                let preferredDev = fallbackTriple ?? fallbackDualWide ?? fallbackDual
                    ?? fallbackWorkingPlan.primaryDevice
                    ?? AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
                let fallbackBaseZoom = preferredDev.map(Self.videoBaseZoom(for:)) ?? 1.0
                let hwMulti = fallbackWorkingPlan.hardwareMultiCamAvailable
                let pills = fallbackWorkingPlan.zoomPills
                let teleFactor = fallbackWorkingPlan.teleDisplayFactor
                let shouldRun = fallbackWorkingPlan.startRunning
                let teardownTarget = fallbackWorkingPlan

                // Detach preview layer on Main BEFORE tearing down `multi` to keep Phase 0 -> Phase 1 order.
                detachPreviewLayerOnMain(currentLayer, from: multi) { [weak self, weak weakLayer = currentLayer] in
                    guard let self else { return }
                    var planToTearDown = teardownTarget
                    self.tearDownBuiltSessionPlan(&planToTearDown)
                    let fallbackPlan = self.buildSingleCameraFallbackPlanOnSessionQueue(
                        preferredDevice: preferredDev,
                        is4k60: is4k60,
                        hwMultiAvailable: hwMulti,
                        zoomPills: pills,
                        teleDisplayFactor: teleFactor,
                        initialDisplayZoom: targetZoom,
                        baseZoom: fallbackBaseZoom,
                        diagnosticMessage: msg,
                        startRunning: shouldRun
                    )
                    let fbSession = fallbackPlan.session
                    DispatchQueue.main.async { [weak self, weak weakLayer] in
                        if let self, let weakLayer {
                            self.bindPreviewLayerOnMain(weakLayer, to: fbSession, isMultiCam: false, position: .back)
                        }
                        self?.sessionQueue.async { [weak self] in
                            self?.commitAndStartSessionOnSessionQueue(plan: fallbackPlan, generation: generation)
                        }
                    }
                }
                return
            }
        }

        var committedPlan = workingPlan
        if let multi = workingPlan.session as? AVCaptureMultiCamSession {
            committedPlan.hardwareCost = multi.hardwareCost
        }
        commitAndStartSessionOnSessionQueue(plan: committedPlan, generation: generation)
    }

    private func commitAndStartSessionOnSessionQueue(plan: BuiltSessionPlan, generation: UInt64) {
        stateLock.lock()
        let queued = takePendingTransitionRequestLocked()
        stateLock.unlock()
        if let queued {
            sessionLock.lock()
            let layer = registeredPreviewLayer
            sessionLock.unlock()
            let builtSession = plan.session
            detachPreviewLayerOnMain(layer, from: builtSession) { [weak self] in
                guard let self else { return }
                var planToTearDown = plan
                self.tearDownBuiltSessionPlan(&planToTearDown)
                self.beginSessionTransitionOnSessionQueue(queued)
            }
            return
        }

        var mutablePlan = plan

        stateLock.lock()
        if internalIsBackgrounded || sessionGeneration != generation {
            let isBg = internalIsBackgrounded
            if isBg {
                transitionState.resetImmediate(position: transitionState.desiredPosition)
                internalIsTransitioning = false
                internalIsFlipping = false
                stateLock.unlock()
                tearDownBuiltSessionPlan(&mutablePlan)
                return
            }
            let followUp = transitionState.completeTransition(committedPosition: internalPosition)
            internalIsTransitioning = isTransitionActiveLocked()
            stateLock.unlock()
            tearDownBuiltSessionPlan(&mutablePlan)
            if let followUp {
                beginSessionTransitionOnSessionQueue(
                    SessionTransitionRequest(position: followUp.position, startRunning: followUp.startRunning)
                )
            }
            return
        }

        let wasInterrupted = internalIsInterrupted
        internalIsInterrupted = false
        let interruptionCb = onInterruptionStateChanged
        internalPosition = plan.position
        internalLensType = plan.activeLens
        internalLensPair = plan.activePair
        internalIsMultiCamActive = plan.isMultiCam
        internalHardwareMultiCamAvailable = plan.hardwareMultiCamAvailable
        internalTrueDepthAvailable = plan.trueDepthAvailable
        internalHardwareCost = plan.hardwareCost
        activeTeleSwitchDisplayZoom = plan.teleDisplayFactor
        activePrimaryBaseZoom = plan.baseZoom
        activePairExtrinsics = plan.extrinsics
        activePrimaryGdcEnabled = plan.primaryGdcEnabled
        activeShadowGdcEnabled = plan.shadowGdcEnabled
        primaryDevice = plan.primaryDevice
        shadowDevice = plan.shadowDevice
        primaryInput = plan.primaryInput
        shadowInput = plan.shadowInput
        primaryInputPort = plan.primaryInputPort
        shadowInputPort = plan.shadowInputPort
        primaryVideoConnection = plan.primaryVideoConnection
        shadowVideoConnection = plan.shadowVideoConnection
        audioInput = plan.audioInput
        primaryVideoOutput = plan.primaryVideoOutput
        shadowVideoOutput = plan.shadowVideoOutput
        audioOutput = plan.audioOutput
        photoOutput = plan.photoOutput
        depthOutput = plan.depthOutput
        dataOutputSynchronizer = plan.dataOutputSynchronizer
        if let frontSummary = plan.frontFormatSummary {
            activeFrontFormatSummary = frontSummary
        }
        frontWindowStartUs = 0
        frontDepthCollector.resetAndZeroize()
        lastSessionDiagnostic = plan.diagnosticMessage
        lastPrimaryFrameHostUs = 0
        sessionStartedHostUs = Self.currentHostTimeUs()
        let transitionCompletedCb = onSessionTransitionCompleted
        let planMinZoom = plan.zoomPills.first?.factor ?? 1.0
        let planMaxZoom = Self.maxDisplayZoom(for: plan.position, teleDisplayFactor: plan.teleDisplayFactor)
        internalMinZoomFactor = planMinZoom
        internalMaxZoomFactor = planMaxZoom
        if plan.position == .front {
            currentDisplayZoom = 1.0
        } else {
            currentDisplayZoom = max(planMinZoom, min(planMaxZoom, currentDisplayZoom))
        }
        let committedZoom = currentDisplayZoom
        let committedFlash = flashPreferences.mode(for: plan.position)
        internalFlashMode = committedFlash
        let planIs4k60 = internalIs4k60Mode
        let followUpAfterCommit = transitionState.completeTransition(committedPosition: plan.position)
        internalIsTransitioning = isTransitionActiveLocked()
        stateLock.unlock()

        activeMultiCamPreviewPort = plan.isMultiCam ? plan.primaryInputPort : nil
        engine.activeCameraPosition = plan.position
        let fallbackPair: EsperLensPairId = plan.activePair != .none
            ? plan.activePair
            : (planIs4k60 && plan.hardwareMultiCamAvailable
                ? (hasUltraWideBack && hasWideBack ? .wUw : (hasTeleBack && hasWideBack ? .teleW : .none))
                : .none)
        engine.updatePhotoFallbackContext(
            EsperCaptureEngine.PhotoFallbackTelemetryContext(
                hardwareMultiCamAvailable: plan.hardwareMultiCamAvailable,
                multiCamSupportedMode: !planIs4k60,
                lensPair: fallbackPair,
                zoomD10: RearTelemetryScheduler.zoomD10(for: committedZoom),
                trueDepthAvailable: plan.trueDepthAvailable
            )
        )

        rearScheduler.resetWindow(startUs: nil)

        sessionLock.lock()
        activeSession = plan.session
        sessionLock.unlock()

        observeSessionNotifications(plan.session)
        if wasInterrupted {
            interruptionCb?(false)
        }

        let builtSession = plan.session
        DispatchQueue.main.async {
            guard self.previewSession === builtSession else { return }
            self.activePosition = plan.position
            self.activeLensType = plan.activeLens
            self.activeLensPair = plan.activePair
            self.isMultiCamActive = plan.isMultiCam
            self.lastHardwareCost = plan.hardwareCost
            self.availableZoomPills = plan.zoomPills
            self.minZoomFactor = planMinZoom
            self.maxZoomFactor = planMaxZoom
            self.activeZoomFactor = committedZoom
            self.activePreviewAspectRatio = plan.previewAspectRatio
            if wasInterrupted {
                self.isSessionInterrupted = false
            }
            self.syncPublishedFlashModeOnMain(committedFlash)
        }

        if plan.startRunning && !builtSession.isRunning {
            if plan.position == .back {
                Self.ensureIntrinsicDeliveryEnabled(on: builtSession)
            }
            builtSession.startRunning()
            let running = builtSession.isRunning
            if !running {
                stateLock.lock()
                if lastSessionDiagnostic == nil {
                    lastSessionDiagnostic = "Session failed to start running"
                }
                stateLock.unlock()
                clearFlipOverlayIfNeeded()
            }
            DispatchQueue.main.async {
                guard self.previewSession === builtSession else { return }
                self.isSessionRunning = running
            }
        } else {
            let running = builtSession.isRunning
            clearFlipOverlayIfNeeded()
            DispatchQueue.main.async {
                guard self.previewSession === builtSession else { return }
                self.isSessionRunning = running
            }
        }

        if let followUpAfterCommit {
            beginSessionTransitionOnSessionQueue(
                SessionTransitionRequest(
                    position: followUpAfterCommit.position,
                    startRunning: followUpAfterCommit.startRunning
                )
            )
        } else {
            transitionCompletedCb?()
        }
    }

    /// Strict AVFoundation teardown sequence: clear delegates -> stopRunning -> drain queues -> release synchronizer -> remove outputs/inputs.
    /// Callers must detach any attached `AVCaptureVideoPreviewLayer` on Main first.
    private func tearDownSessionOnSessionQueue(
        _ session: AVCaptureSession,
        synchronizerBox: SynchronizerBox?,
        primaryVideoOutput: AVCaptureVideoDataOutput?,
        shadowVideoOutput: AVCaptureVideoDataOutput?,
        depthOutput: AVCaptureDepthDataOutput?,
        audioOutput: AVCaptureAudioDataOutput?
    ) {
        synchronizerBox?.value?.setDelegate(nil, queue: nil)
        primaryVideoOutput?.setSampleBufferDelegate(nil, queue: nil)
        shadowVideoOutput?.setSampleBufferDelegate(nil, queue: nil)
        depthOutput?.setDelegate(nil, callbackQueue: nil)
        audioOutput?.setSampleBufferDelegate(nil, queue: nil)

        if session.isRunning {
            session.stopRunning()
        }

        telemetryQueue.sync {}
        audioOutputQueue.sync {}

        // Drop the sole `AVCaptureDataOutputSynchronizer` strong reference BEFORE removing outputs/inputs from `session`.
        synchronizerBox?.value = nil

        session.beginConfiguration()
        for output in session.outputs {
            session.removeOutput(output)
        }
        for input in session.inputs {
            session.removeInput(input)
        }
        session.commitConfiguration()
    }

    private func tearDownBuiltSessionPlan(_ plan: inout BuiltSessionPlan) {
        let syncBox = SynchronizerBox(plan.dataOutputSynchronizer)
        plan.dataOutputSynchronizer = nil
        tearDownSessionOnSessionQueue(
            plan.session,
            synchronizerBox: syncBox,
            primaryVideoOutput: plan.primaryVideoOutput,
            shadowVideoOutput: plan.shadowVideoOutput,
            depthOutput: plan.depthOutput,
            audioOutput: plan.audioOutput
        )
    }

    /// Queries `AVCaptureDevice.builtInDualWideCamera` once per device model to obtain and cache
    /// the factory Wide (`1x`) `inverseLensDistortionLookupTable` (`AVCameraCalibrationData`).
    private func ensureWideInverseLutCachedOnSessionQueue() {
        let model = deviceModelId
        if let cached = EsperWideInverseLut.loadCached(deviceModel: model) {
            stateLock.lock()
            activeWideInverseLut = cached
            stateLock.unlock()
            return
        }
        guard !EsperWideInverseLut.wasProbed(deviceModel: model) else {
            return
        }
        EsperWideInverseLut.markProbed(deviceModel: model)

        guard let dualWide = AVCaptureDevice.default(.builtInDualWideCamera, for: .video, position: .back),
              let input = try? AVCaptureDeviceInput(device: dualWide) else {
            return
        }

        let probeSession = AVCaptureSession()
        probeSession.beginConfiguration()
        probeSession.sessionPreset = .photo
        guard probeSession.canAddInput(input) else {
            probeSession.commitConfiguration()
            return
        }
        probeSession.addInput(input)

        let depthOut = AVCaptureDepthDataOutput()
        depthOut.isFilteringEnabled = false
        depthOut.alwaysDiscardsLateDepthData = true
        guard probeSession.canAddOutput(depthOut) else {
            probeSession.commitConfiguration()
            return
        }
        probeSession.addOutput(depthOut)
        if let conn = depthOut.connection(with: .depthData) {
            conn.isEnabled = true
        }
        probeSession.commitConfiguration()

        let semaphore = DispatchSemaphore(value: 0)
        let delegate = WideLutProbeDelegate(deviceModel: model, semaphore: semaphore)
        let probeQueue = DispatchQueue(label: "org.esper.capture.wideLutProbe")
        depthOut.setDelegate(delegate, callbackQueue: probeQueue)
        probeSession.startRunning()
        _ = semaphore.wait(timeout: .now() + 1.5)
        depthOut.setDelegate(nil, callbackQueue: nil)
        probeSession.stopRunning()
        probeQueue.sync {}
        probeSession.beginConfiguration()
        for out in probeSession.outputs { probeSession.removeOutput(out) }
        for inp in probeSession.inputs { probeSession.removeInput(inp) }
        probeSession.commitConfiguration()

        if let extracted = delegate.consumeExtractedLut() {
            EsperWideInverseLut.save(extracted)
            stateLock.lock()
            activeWideInverseLut = extracted
            stateLock.unlock()
        }
    }

    private func buildSessionPlanOnSessionQueue(
        position: CameraPosition,
        startRunning: Bool
    ) -> BuiltSessionPlan {
        let discovery = AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInUltraWideCamera, .builtInWideAngleCamera, .builtInTelephotoCamera],
            mediaType: .video,
            position: .back
        )
        let uwDev = discovery.devices.first { $0.deviceType == .builtInUltraWideCamera }
        let wDev = discovery.devices.first { $0.deviceType == .builtInWideAngleCamera }
        let teleDev = discovery.devices.first { $0.deviceType == .builtInTelephotoCamera }
        let tripleDev = AVCaptureDevice.default(.builtInTripleCamera, for: .video, position: .back)
        let dualWideDev = AVCaptureDevice.default(.builtInDualWideCamera, for: .video, position: .back)
        let dualDev = AVCaptureDevice.default(.builtInDualCamera, for: .video, position: .back)

        stateLock.lock()
        hasUltraWideBack = uwDev != nil
        hasWideBack = wDev != nil
        hasTeleBack = teleDev != nil
        let targetZoom = currentDisplayZoom
        let is4k60 = internalIs4k60Mode
        let mode = internalCaptureMode
        stateLock.unlock()

        let teleDisplayFactor: CGFloat
        if let triple = tripleDev, triple.virtualDeviceSwitchOverVideoZoomFactors.count >= 2 {
            let s0 = max(1.0, triple.virtualDeviceSwitchOverVideoZoomFactors[0].doubleValue)
            let s1 = triple.virtualDeviceSwitchOverVideoZoomFactors[1].doubleValue
            let ratio = CGFloat(s1 / s0)
            teleDisplayFactor = (ratio.isFinite && ratio > 1.5) ? ratio : 3.0
        } else if let dual = dualDev, let s0 = dual.virtualDeviceSwitchOverVideoZoomFactors.first?.doubleValue {
            let ratio = CGFloat(s0)
            teleDisplayFactor = (ratio.isFinite && ratio > 1.5) ? ratio : 3.0
        } else {
            teleDisplayFactor = 3.0
        }
        let pills: [EsperZoomPill]
        if position == .front {
            pills = [EsperZoomPill(id: "1x", label: "1×", factor: 1.0)]
        } else {
            pills = Self.buildRearZoomPills(
                hasUltraWide: uwDev != nil,
                hasTelephoto: teleDev != nil,
                teleDisplayFactor: teleDisplayFactor
            )
        }

        let hasAnyRearMultiPair = (uwDev != nil && wDev != nil) || (teleDev != nil && wDev != nil)
        let hwMultiAvailable = AVCaptureMultiCamSession.isMultiCamSupported && hasAnyRearMultiPair
        let photoFallbackDevice = tripleDev ?? dualWideDev ?? dualDev ?? wDev ?? uwDev ?? teleDev
        let photoFallbackBaseZoom = photoFallbackDevice.map(Self.videoBaseZoom(for:)) ?? 1.0
        if position == .back {
            if mode == .video {
                let virtualCandidate = tripleDev ?? dualWideDev ?? dualDev
                let chosenVideoDevice: AVCaptureDevice?
                if let virtualCandidate, !is4k60 || Self.deviceSupports4k60(virtualCandidate) {
                    chosenVideoDevice = virtualCandidate
                } else {
                    chosenVideoDevice = wDev ?? uwDev ?? teleDev
                }
                let videoBaseZoom = chosenVideoDevice.map(Self.videoBaseZoom(for:)) ?? 1.0
                return buildSingleCameraFallbackPlanOnSessionQueue(
                    preferredDevice: chosenVideoDevice,
                    is4k60: is4k60,
                    hwMultiAvailable: hwMultiAvailable,
                    zoomPills: pills,
                    teleDisplayFactor: teleDisplayFactor,
                    initialDisplayZoom: targetZoom,
                    baseZoom: videoBaseZoom,
                    diagnosticMessage: nil,
                    startRunning: startRunning
                )
            }
            ensureWideInverseLutCachedOnSessionQueue()
            let selected = RearTelemetryScheduler.selectLensPair(
                zoomFactor: targetZoom,
                teleSwitchDisplayZoom: teleDisplayFactor,
                hasUltraWide: uwDev != nil,
                hasWide: wDev != nil,
                hasTelephoto: teleDev != nil
            )
            let supportedMultiCamSets = discovery.supportedMultiCamDeviceSets

            if hwMultiAvailable && !is4k60, let sel = selected,
               let pDev = deviceFor(lens: sel.primary, uw: uwDev, w: wDev, tele: teleDev),
               let sDev = deviceFor(lens: sel.shadow, uw: uwDev, w: wDev, tele: teleDev) {
                let pairAllowed = supportedMultiCamSets.contains { $0.contains(pDev) && $0.contains(sDev) }
                if !pairAllowed {
                    return buildSingleCameraFallbackPlanOnSessionQueue(
                        preferredDevice: photoFallbackDevice,
                        is4k60: is4k60,
                        hwMultiAvailable: hwMultiAvailable,
                        zoomPills: pills,
                        teleDisplayFactor: teleDisplayFactor,
                        initialDisplayZoom: targetZoom,
                        baseZoom: photoFallbackBaseZoom,
                        diagnosticMessage: "Pair \(sel.pairId.label) unsupported in supportedMultiCamDeviceSets (\(supportedMultiCamSets.count))",
                        startRunning: startRunning
                    )
                }

                let multi = AVCaptureMultiCamSession()
                multi.automaticallyConfiguresApplicationAudioSession = false
                multi.beginConfiguration()
                var inConfigBlock = true

                do {
                    let pIn = try AVCaptureDeviceInput(device: pDev)
                    let sIn = try AVCaptureDeviceInput(device: sDev)

                    guard multi.canAddInput(pIn), multi.canAddInput(sIn) else {
                        throw NSError(domain: "EsperCapture", code: -10, userInfo: [
                            NSLocalizedDescriptionKey: "Cannot add MultiCam inputs for \(sel.pairId.label)",
                        ])
                    }
                    multi.addInputWithNoConnections(pIn)
                    multi.addInputWithNoConnections(sIn)

                    // Select strict MultiCam formats and apply videoMinFrameDurationOverride AFTER addInputWithNoConnections.
                    let pFmt = Self.selectMultiCamFormat(
                        for: pDev,
                        targetWidth: 1920,
                        targetHeight: 1080,
                        targetFps: Double(RearTelemetryScheduler.primaryTargetFps)
                    )
                        ?? Self.selectMultiCamFormat(
                            for: pDev,
                            targetWidth: 1280,
                            targetHeight: 720,
                            targetFps: Double(RearTelemetryScheduler.primaryTargetFps)
                        )
                        ?? Self.selectBestFallbackMultiCamFormat(
                            for: pDev,
                            maxWidth: 1920,
                            targetFps: Double(RearTelemetryScheduler.primaryTargetFps)
                        )
                    var clampedPDur: CMTime?
                    if let pFmt {
                        try pDev.lockForConfiguration()
                        pDev.activeFormat = pFmt
                        clampedPDur = Self.applyClampedFrameRate(RearTelemetryScheduler.primaryTargetFps, to: pDev)
                        if pDev.isGeometricDistortionCorrectionSupported {
                            pDev.isGeometricDistortionCorrectionEnabled = true
                        }
                        pDev.unlockForConfiguration()
                    }
                    pIn.videoMinFrameDurationOverride = clampedPDur ?? CMTime(value: 1, timescale: RearTelemetryScheduler.primaryTargetFps)

                    var initialSFmt: AVCaptureDevice.Format?
                    for (tw, th) in RearTelemetryScheduler.shadowResolutionLadder {
                        if let cand = Self.selectMultiCamFormat(
                            for: sDev,
                            targetWidth: tw,
                            targetHeight: th,
                            targetFps: Double(RearTelemetryScheduler.shadowVernierFps)
                        ) {
                            initialSFmt = cand
                            break
                        }
                    }
                    if initialSFmt == nil {
                        initialSFmt = Self.selectBestFallbackMultiCamFormat(
                            for: sDev,
                            maxWidth: 3840,
                            targetFps: Double(RearTelemetryScheduler.shadowVernierFps)
                        )
                    }
                    var clampedSDur: CMTime?
                    if let sFmt = initialSFmt {
                        try sDev.lockForConfiguration()
                        sDev.activeFormat = sFmt
                        if sDev.isGeometricDistortionCorrectionSupported {
                            sDev.isGeometricDistortionCorrectionEnabled = true
                        }
                        clampedSDur = Self.applyClampedFrameRate(RearTelemetryScheduler.shadowVernierFps, to: sDev)
                        sDev.unlockForConfiguration()
                    }
                    sIn.videoMinFrameDurationOverride = clampedSDur ?? CMTime(value: 1, timescale: RearTelemetryScheduler.shadowVernierFps)

                    let pOut = AVCaptureVideoDataOutput()
                    pOut.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange]
                    pOut.alwaysDiscardsLateVideoFrames = true
                    pOut.setSampleBufferDelegate(self, queue: telemetryQueue)

                    let sOut = AVCaptureVideoDataOutput()
                    sOut.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange]
                    sOut.alwaysDiscardsLateVideoFrames = true
                    sOut.setSampleBufferDelegate(self, queue: telemetryQueue)

                    guard multi.canAddOutput(pOut), multi.canAddOutput(sOut) else {
                        throw NSError(domain: "EsperCapture", code: -11, userInfo: [
                            NSLocalizedDescriptionKey: "Cannot add MultiCam video outputs",
                        ])
                    }
                    multi.addOutputWithNoConnections(pOut)
                    multi.addOutputWithNoConnections(sOut)

                    guard let pPort = pIn.ports(for: .video, sourceDeviceType: pDev.deviceType, sourceDevicePosition: .back).first,
                          let sPort = sIn.ports(for: .video, sourceDeviceType: sDev.deviceType, sourceDevicePosition: .back).first else {
                        throw NSError(domain: "EsperCapture", code: -12, userInfo: [
                            NSLocalizedDescriptionKey: "Missing MultiCam video input ports",
                        ])
                    }

                    let pConn = AVCaptureConnection(inputPorts: [pPort], output: pOut)
                    let sConn = AVCaptureConnection(inputPorts: [sPort], output: sOut)
                    guard multi.canAddConnection(pConn), multi.canAddConnection(sConn) else {
                        throw NSError(domain: "EsperCapture", code: -13, userInfo: [
                            NSLocalizedDescriptionKey: "Cannot add MultiCam connections",
                        ])
                    }
                    multi.addConnection(pConn)
                    if pConn.isVideoStabilizationSupported { pConn.preferredVideoStabilizationMode = .off }
                    if pConn.isCameraIntrinsicMatrixDeliverySupported { pConn.isCameraIntrinsicMatrixDeliveryEnabled = true }

                    multi.addConnection(sConn)
                    if sConn.isVideoStabilizationSupported { sConn.preferredVideoStabilizationMode = .off }
                    if sConn.isCameraIntrinsicMatrixDeliverySupported { sConn.isCameraIntrinsicMatrixDeliveryEnabled = true }

                    let baseZoom: CGFloat
                    switch sel.pairId {
                    case .uwW:
                        baseZoom = 0.5
                    case .teleW:
                        baseZoom = teleDisplayFactor
                    case .wUw, .none:
                        baseZoom = 1.0
                    }
                    let initDevZoom = EsperCameraTransitionState.clampedDeviceZoom(
                        displayZoom: targetZoom,
                        baseZoom: baseZoom,
                        deviceMinZoom: pDev.minAvailableVideoZoomFactor,
                        deviceMaxZoom: pDev.maxAvailableVideoZoomFactor,
                        formatMaxZoom: pDev.activeFormat.videoMaxZoomFactor
                    )
                    if (try? pDev.lockForConfiguration()) != nil {
                        pDev.videoZoomFactor = initDevZoom
                        pDev.unlockForConfiguration()
                    }

                    let extrinsics: EsperL1Extrinsics
                    if let extData = AVCaptureDevice.extrinsicMatrix(from: pDev, to: sDev),
                       let ext = EsperL1Extrinsics(extrinsicData: extData) {
                        extrinsics = ext
                    } else {
                        extrinsics = .identity
                    }

                    let photoOut = AVCapturePhotoOutput()
                    var addedPhotoOut: AVCapturePhotoOutput?
                    if multi.canAddOutput(photoOut) {
                        multi.addOutputWithNoConnections(photoOut)
                        let photoConn = AVCaptureConnection(inputPorts: [pPort], output: photoOut)
                        if multi.canAddConnection(photoConn) {
                            multi.addConnection(photoConn)
                            EsperStillPhotoPipeline.configurePhotoConnectionOrientation(photoConn)
                            addedPhotoOut = photoOut
                        } else {
                            multi.removeOutput(photoOut)
                        }
                    }

                    let audioPair = attachAudioTrack(to: multi, useExplicitConnection: true)
                    inConfigBlock = false
                    multi.commitConfiguration()

                    stepDownMultiCamIfNeeded(
                        session: multi,
                        primaryDevice: pDev,
                        primaryInput: pIn,
                        primaryConnection: pConn,
                        shadowDevice: sDev,
                        shadowInput: sIn,
                        shadowConnection: sConn
                    )

                    // Re-verify GDC and intrinsic delivery after any format transitions.
                    if sConn.isCameraIntrinsicMatrixDeliverySupported && !sConn.isCameraIntrinsicMatrixDeliveryEnabled {
                        multi.beginConfiguration()
                        sConn.isCameraIntrinsicMatrixDeliveryEnabled = true
                        multi.commitConfiguration()
                    }
                    if pConn.isCameraIntrinsicMatrixDeliverySupported && !pConn.isCameraIntrinsicMatrixDeliveryEnabled {
                        multi.beginConfiguration()
                        pConn.isCameraIntrinsicMatrixDeliveryEnabled = true
                        multi.commitConfiguration()
                    }

                    let finalCost = multi.hardwareCost
                    if finalCost > 1.0 {
                        let msg = String(format: "MultiCam hardwareCost %.2f > 1.0 after step-down", finalCost)
                        #if canImport(os)
                        Self.logger.error("\(msg, privacy: .public)")
                        #endif
                        pOut.setSampleBufferDelegate(nil, queue: nil)
                        sOut.setSampleBufferDelegate(nil, queue: nil)
                        audioPair?.output.setSampleBufferDelegate(nil, queue: nil)
                        multi.beginConfiguration()
                        for output in multi.outputs { multi.removeOutput(output) }
                        for input in multi.inputs { multi.removeInput(input) }
                        multi.commitConfiguration()
                        return buildSingleCameraFallbackPlanOnSessionQueue(
                            preferredDevice: photoFallbackDevice,
                            is4k60: is4k60,
                            hwMultiAvailable: hwMultiAvailable,
                            zoomPills: pills,
                            teleDisplayFactor: teleDisplayFactor,
                            initialDisplayZoom: targetZoom,
                            baseZoom: photoFallbackBaseZoom,
                            diagnosticMessage: msg,
                            startRunning: startRunning
                        )
                    }

                    EsperStillPhotoPipeline.configureSceneMonitoring(addedPhotoOut)

                    let pGdc = pDev.isGeometricDistortionCorrectionSupported
                        ? pDev.isGeometricDistortionCorrectionEnabled
                        : false
                    let sGdc = sDev.isGeometricDistortionCorrectionSupported
                        ? sDev.isGeometricDistortionCorrectionEnabled
                        : false
                    return BuiltSessionPlan(
                        position: .back,
                        startRunning: startRunning,
                        session: multi,
                        isMultiCam: true,
                        hardwareMultiCamAvailable: hwMultiAvailable,
                        trueDepthAvailable: false,
                        activePair: sel.pairId,
                        activeLens: sel.primary,
                        hardwareCost: finalCost,
                        baseZoom: baseZoom,
                        teleDisplayFactor: teleDisplayFactor,
                        previewAspectRatio: Self.portraitAspectRatio(for: pDev),
                        zoomPills: pills,
                        extrinsics: extrinsics,
                        primaryGdcEnabled: pGdc,
                        shadowGdcEnabled: sGdc,
                        frontFormatSummary: nil,
                        primaryDevice: pDev,
                        shadowDevice: sDev,
                        primaryInput: pIn,
                        shadowInput: sIn,
                        primaryInputPort: pPort,
                        shadowInputPort: sPort,
                        primaryVideoConnection: pConn,
                        shadowVideoConnection: sConn,
                        primaryVideoOutput: pOut,
                        shadowVideoOutput: sOut,
                        audioInput: audioPair?.input,
                        audioOutput: audioPair?.output,
                        photoOutput: addedPhotoOut,
                        depthOutput: nil,
                        dataOutputSynchronizer: nil,
                        diagnosticMessage: nil
                    )
                } catch {
                    if inConfigBlock {
                        multi.commitConfiguration()
                    }
                    let msg = "MultiCam setup error: \(error.localizedDescription)"
                    #if canImport(os)
                    Self.logger.error("\(msg, privacy: .public)")
                    #endif
                    return buildSingleCameraFallbackPlanOnSessionQueue(
                        preferredDevice: photoFallbackDevice,
                        is4k60: is4k60,
                        hwMultiAvailable: hwMultiAvailable,
                        zoomPills: pills,
                        teleDisplayFactor: teleDisplayFactor,
                        initialDisplayZoom: targetZoom,
                        baseZoom: photoFallbackBaseZoom,
                        diagnosticMessage: msg,
                        startRunning: startRunning
                    )
                }
            }

            return buildSingleCameraFallbackPlanOnSessionQueue(
                preferredDevice: photoFallbackDevice,
                is4k60: is4k60,
                hwMultiAvailable: hwMultiAvailable,
                zoomPills: pills,
                teleDisplayFactor: teleDisplayFactor,
                initialDisplayZoom: targetZoom,
                baseZoom: photoFallbackBaseZoom,
                diagnosticMessage: nil,
                startRunning: startRunning
            )
        } else {
            return buildFrontTrueDepthPlanOnSessionQueue(
                enableTrueDepth: mode == .photo,
                hwMultiAvailable: hwMultiAvailable,
                zoomPills: pills,
                teleDisplayFactor: teleDisplayFactor,
                startRunning: startRunning
            )
        }
    }

    private static func portraitAspectRatio(for device: AVCaptureDevice?) -> CGFloat {
        guard let device else { return 9.0 / 16.0 }
        let d = CMVideoFormatDescriptionGetDimensions(device.activeFormat.formatDescription)
        let w = CGFloat(min(d.width, d.height))
        let h = CGFloat(max(d.width, d.height))
        guard w > 0, h > 0 else { return 9.0 / 16.0 }
        return w / h
    }

    private static func deviceSupports4k60(_ device: AVCaptureDevice) -> Bool {
        device.formats.contains { fmt in
            let d = CMVideoFormatDescriptionGetDimensions(fmt.formatDescription)
            return d.width >= 3840 && fmt.videoSupportedFrameRateRanges.contains { $0.maxFrameRate >= 60.0 }
        }
    }

    private static func videoBaseZoom(for device: AVCaptureDevice) -> CGFloat {
        if device.deviceType == .builtInTripleCamera || device.deviceType == .builtInDualWideCamera {
            let wideSwitch = CGFloat(device.virtualDeviceSwitchOverVideoZoomFactors.first?.doubleValue ?? 2.0)
            return (wideSwitch.isFinite && wideSwitch > 0.1) ? (1.0 / wideSwitch) : 0.5
        }
        if device.deviceType == .builtInUltraWideCamera {
            return 0.5
        }
        return 1.0
    }

    private func buildSingleCameraFallbackPlanOnSessionQueue(
        preferredDevice: AVCaptureDevice?,
        is4k60: Bool,
        hwMultiAvailable: Bool,
        zoomPills: [EsperZoomPill],
        teleDisplayFactor: CGFloat,
        initialDisplayZoom: CGFloat = 1.0,
        baseZoom: CGFloat = 1.0,
        diagnosticMessage: String?,
        startRunning: Bool
    ) -> BuiltSessionPlan {
        let session = AVCaptureSession()
        session.beginConfiguration()
        if is4k60 && session.canSetSessionPreset(.hd4K3840x2160) {
            session.sessionPreset = .hd4K3840x2160
        } else if session.canSetSessionPreset(.high) {
            session.sessionPreset = .high
        }
        guard let device = preferredDevice ?? AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back),
              let input = try? AVCaptureDeviceInput(device: device) else {
            session.commitConfiguration()
            return BuiltSessionPlan(
                position: .back,
                startRunning: startRunning,
                session: session,
                isMultiCam: false,
                hardwareMultiCamAvailable: hwMultiAvailable,
                trueDepthAvailable: false,
                activePair: .none,
                activeLens: .wide,
                hardwareCost: 0,
                baseZoom: 1.0,
                teleDisplayFactor: teleDisplayFactor,
                zoomPills: zoomPills,
                extrinsics: .identity,
                frontFormatSummary: nil,
                primaryDevice: nil,
                shadowDevice: nil,
                primaryInput: nil,
                shadowInput: nil,
                primaryInputPort: nil,
                shadowInputPort: nil,
                primaryVideoConnection: nil,
                shadowVideoConnection: nil,
                primaryVideoOutput: nil,
                shadowVideoOutput: nil,
                audioInput: nil,
                audioOutput: nil,
                photoOutput: nil,
                depthOutput: nil,
                dataOutputSynchronizer: nil,
                diagnosticMessage: diagnosticMessage
            )
        }
        if session.canAddInput(input) { session.addInput(input) }

        if is4k60 {
            if let fmt = device.formats.first(where: { fmt in
                let d = CMVideoFormatDescriptionGetDimensions(fmt.formatDescription)
                return d.width >= 3840 && fmt.videoSupportedFrameRateRanges.contains { $0.maxFrameRate >= 60.0 }
            }) {
                if (try? device.lockForConfiguration()) != nil {
                    device.activeFormat = fmt
                    _ = Self.applyClampedFrameRate(60, to: device)
                    device.unlockForConfiguration()
                }
            }
        } else if (try? device.lockForConfiguration()) != nil {
            if device.isGeometricDistortionCorrectionSupported {
                device.isGeometricDistortionCorrectionEnabled = true
            }
            device.unlockForConfiguration()
        }

        let initDevZoom = EsperCameraTransitionState.clampedDeviceZoom(
            displayZoom: initialDisplayZoom,
            baseZoom: baseZoom,
            deviceMinZoom: device.minAvailableVideoZoomFactor,
            deviceMaxZoom: device.maxAvailableVideoZoomFactor,
            formatMaxZoom: device.activeFormat.videoMaxZoomFactor
        )
        if (try? device.lockForConfiguration()) != nil {
            device.videoZoomFactor = initDevZoom
            device.unlockForConfiguration()
        }

        let vOut = AVCaptureVideoDataOutput()
        vOut.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange]
        vOut.alwaysDiscardsLateVideoFrames = true
        vOut.setSampleBufferDelegate(self, queue: telemetryQueue)
        if session.canAddOutput(vOut) {
            session.addOutput(vOut)
            if let conn = vOut.connection(with: .video), conn.isVideoStabilizationSupported {
                conn.preferredVideoStabilizationMode = .off
            }
        }

        let pOut = AVCapturePhotoOutput()
        pOut.maxPhotoQualityPrioritization = .quality
        var addedPhotoOut: AVCapturePhotoOutput?
        if session.canAddOutput(pOut) {
            session.addOutput(pOut)
            if let conn = pOut.connection(with: .video) {
                EsperStillPhotoPipeline.configurePhotoConnectionOrientation(conn)
            }
            addedPhotoOut = pOut
        }

        let audioPair = attachAudioTrack(to: session, useExplicitConnection: false)
        session.commitConfiguration()
        EsperStillPhotoPipeline.configureSceneMonitoring(addedPhotoOut)
        return BuiltSessionPlan(
            position: .back,
            startRunning: startRunning,
            session: session,
            isMultiCam: false,
            hardwareMultiCamAvailable: hwMultiAvailable,
            trueDepthAvailable: false,
            activePair: .none,
            activeLens: .wide,
            hardwareCost: 0,
            baseZoom: baseZoom,
            teleDisplayFactor: teleDisplayFactor,
            previewAspectRatio: Self.portraitAspectRatio(for: device),
            zoomPills: zoomPills,
            extrinsics: .identity,
            frontFormatSummary: nil,
            primaryDevice: device,
            shadowDevice: nil,
            primaryInput: input,
            shadowInput: nil,
            primaryInputPort: nil,
            shadowInputPort: nil,
            primaryVideoConnection: nil,
            shadowVideoConnection: nil,
            primaryVideoOutput: vOut,
            shadowVideoOutput: nil,
            audioInput: audioPair?.input,
            audioOutput: audioPair?.output,
            photoOutput: addedPhotoOut,
            depthOutput: nil,
            dataOutputSynchronizer: nil,
            diagnosticMessage: diagnosticMessage
        )
    }

    private func buildFrontTrueDepthPlanOnSessionQueue(
        enableTrueDepth: Bool,
        hwMultiAvailable: Bool,
        zoomPills: [EsperZoomPill],
        teleDisplayFactor: CGFloat,
        startRunning: Bool
    ) -> BuiltSessionPlan {
        let session = AVCaptureSession()
        session.beginConfiguration()

        let tdDevice = enableTrueDepth
            ? AVCaptureDevice.default(.builtInTrueDepthCamera, for: .video, position: .front)
            : nil
        let dev = tdDevice ?? AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .front)
        let tdAvailable = enableTrueDepth && (tdDevice != nil)

        if #available(iOS 14.5, *) {
            AVCaptureDevice.centerStageControlMode = .app
            AVCaptureDevice.isCenterStageEnabled = false
        }

        guard let device = dev, let input = try? AVCaptureDeviceInput(device: device) else {
            session.sessionPreset = .high
            session.commitConfiguration()
            return BuiltSessionPlan(
                position: .front,
                startRunning: startRunning,
                session: session,
                isMultiCam: false,
                hardwareMultiCamAvailable: hwMultiAvailable,
                trueDepthAvailable: false,
                activePair: .none,
                activeLens: .wide,
                hardwareCost: 0,
                baseZoom: 1.0,
                teleDisplayFactor: teleDisplayFactor,
                zoomPills: zoomPills,
                extrinsics: .identity,
                frontFormatSummary: "NO_FRONT_CAM",
                primaryDevice: nil,
                shadowDevice: nil,
                primaryInput: nil,
                shadowInput: nil,
                primaryInputPort: nil,
                shadowInputPort: nil,
                primaryVideoConnection: nil,
                shadowVideoConnection: nil,
                primaryVideoOutput: nil,
                shadowVideoOutput: nil,
                audioInput: nil,
                audioOutput: nil,
                photoOutput: nil,
                depthOutput: nil,
                dataOutputSynchronizer: nil,
                diagnosticMessage: "Front camera unavailable"
            )
        }

        // Build ranked (videoFormat, depthFormat) candidates preferring max DepthFloat16 resolution + 30 fps 420f video.
        var pairList: [(video: AVCaptureDevice.Format, depth: AVCaptureDevice.Format, candidate: FrontTrueDepthFormatCandidate)] = []
        if tdAvailable {
            for vFmt in device.formats {
                let vDim = CMVideoFormatDescriptionGetDimensions(vFmt.formatDescription)
                let vSub = CMFormatDescriptionGetMediaSubType(vFmt.formatDescription)
                let isFullRange = (vSub == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange)
                let supports30 = vFmt.videoSupportedFrameRateRanges.contains {
                    $0.minFrameRate <= 30.0 && $0.maxFrameRate >= 30.0
                }
                let vMaxFps = vFmt.videoSupportedFrameRateRanges.map(\.maxFrameRate).max() ?? 30.0

                for dFmt in vFmt.supportedDepthDataFormats {
                    guard CMFormatDescriptionGetMediaSubType(dFmt.formatDescription) == kCVPixelFormatType_DepthFloat16 else {
                        continue
                    }
                    let dDim = CMVideoFormatDescriptionGetDimensions(dFmt.formatDescription)
                    let dMaxFps = dFmt.videoSupportedFrameRateRanges.map(\.maxFrameRate).max() ?? 15.0
                    let idx = pairList.count
                    let cand = FrontTrueDepthFormatCandidate(
                        index: idx,
                        videoWidth: vDim.width,
                        videoHeight: vDim.height,
                        isFullRangeYuv: isFullRange,
                        isVideoBinned: vFmt.isVideoBinned,
                        videoSupports30Fps: supports30,
                        videoMaxFps: vMaxFps,
                        depthWidth: dDim.width,
                        depthHeight: dDim.height,
                        depthMaxFps: dMaxFps
                    )
                    pairList.append((vFmt, dFmt, cand))
                }
            }
        }

        let bestIdx = selectBestTrueDepthFormatIndex(from: pairList.map(\.candidate))
        let chosenPair = bestIdx.map { pairList[$0] }

        session.sessionPreset = chosenPair != nil ? .inputPriority : .high
        if session.canAddInput(input) {
            session.addInput(input)
        }

        var summaryStr = tdAvailable ? "TRUEDEPTH_1HZ" : "NO_TD"
        if let chosen = chosenPair {
            if (try? device.lockForConfiguration()) != nil {
                device.activeFormat = chosen.video
                device.activeDepthDataFormat = chosen.depth
                device.unlockForConfiguration()
                summaryStr = "\(chosen.candidate.depthWidth)x\(chosen.candidate.depthHeight)"
            }
        }

        let vOut = AVCaptureVideoDataOutput()
        vOut.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange]
        vOut.alwaysDiscardsLateVideoFrames = true
        if session.canAddOutput(vOut) {
            session.addOutput(vOut)
            if let conn = vOut.connection(with: .video), conn.isVideoStabilizationSupported {
                conn.preferredVideoStabilizationMode = .off
            }
        }

        let pOut = AVCapturePhotoOutput()
        pOut.maxPhotoQualityPrioritization = tdAvailable ? .balanced : .quality
        var addedPhotoOut: AVCapturePhotoOutput?
        if session.canAddOutput(pOut) {
            session.addOutput(pOut)
            if pOut.isDepthDataDeliverySupported {
                pOut.isDepthDataDeliveryEnabled = false
            }
            if let conn = pOut.connection(with: .video) {
                EsperStillPhotoPipeline.configurePhotoConnectionOrientation(conn)
            }
            addedPhotoOut = pOut
        }

        var configuredSync = false
        var addedDepthOut: AVCaptureDepthDataOutput?
        var createdSync: AVCaptureDataOutputSynchronizer?
        if tdAvailable {
            let dOut = AVCaptureDepthDataOutput()
            dOut.isFilteringEnabled = false
            dOut.alwaysDiscardsLateDepthData = true
            if session.canAddOutput(dOut) {
                session.addOutput(dOut)
                if let dConn = dOut.connection(with: .depthData) {
                    dConn.isEnabled = true
                }
                addedDepthOut = dOut
                let sync = AVCaptureDataOutputSynchronizer(dataOutputs: [vOut, dOut])
                sync.setDelegate(self, queue: telemetryQueue)
                createdSync = sync
                configuredSync = true
            } else {
                vOut.setSampleBufferDelegate(self, queue: telemetryQueue)
            }
        } else {
            vOut.setSampleBufferDelegate(self, queue: telemetryQueue)
        }

        let audioPair = attachAudioTrack(to: session, useExplicitConnection: false)
        // Re-apply frame-duration bounds after adding outputs so output negotiation never resets
        // low-light minFrameRate back to 1-5 fps.
        if chosenPair != nil, (try? device.lockForConfiguration()) != nil {
            Self.applyFrontTrueDepthFrameRate(
                minFps: Int32(FrontFrameRateBounds.defaultLowLightMinFps),
                maxFps: Int32(FrontFrameRateBounds.defaultTargetMaxFps),
                to: device
            )
            if #available(iOS 12.0, *) {
                // Keep native hardware phase-locked depth cadence across [24, 30] fps.
                device.activeDepthDataMinFrameDuration = .invalid
            }
            device.unlockForConfiguration()
        }
        session.commitConfiguration()
        EsperStillPhotoPipeline.configureSceneMonitoring(addedPhotoOut)

        let finalSummary = configuredSync ? summaryStr : (tdAvailable ? "NO_DEPTH_OUT" : "NO_TD")
        return BuiltSessionPlan(
            position: .front,
            startRunning: startRunning,
            session: session,
            isMultiCam: false,
            hardwareMultiCamAvailable: hwMultiAvailable,
            trueDepthAvailable: tdAvailable && configuredSync,
            activePair: .none,
            activeLens: .wide,
            hardwareCost: 0,
            baseZoom: 1.0,
            teleDisplayFactor: teleDisplayFactor,
            previewAspectRatio: Self.portraitAspectRatio(for: device),
            zoomPills: zoomPills,
            extrinsics: .identity,
            frontFormatSummary: finalSummary,
            primaryDevice: device,
            shadowDevice: nil,
            primaryInput: input,
            shadowInput: nil,
            primaryInputPort: nil,
            shadowInputPort: nil,
            primaryVideoConnection: nil,
            shadowVideoConnection: nil,
            primaryVideoOutput: vOut,
            shadowVideoOutput: nil,
            audioInput: audioPair?.input,
            audioOutput: audioPair?.output,
            photoOutput: addedPhotoOut,
            depthOutput: addedDepthOut,
            dataOutputSynchronizer: createdSync,
            diagnosticMessage: nil
        )
    }

    private func attachAudioTrack(
        to session: AVCaptureSession,
        useExplicitConnection: Bool
    ) -> (input: AVCaptureDeviceInput, output: AVCaptureAudioDataOutput)? {
        guard let audioDev = AVCaptureDevice.default(for: .audio),
              let aIn = try? AVCaptureDeviceInput(device: audioDev) else {
            return nil
        }
        let aOut = AVCaptureAudioDataOutput()
        aOut.setSampleBufferDelegate(self, queue: audioOutputQueue)
        if useExplicitConnection {
            if session.canAddInput(aIn) { session.addInputWithNoConnections(aIn) }
            if session.canAddOutput(aOut) { session.addOutputWithNoConnections(aOut) }
            if let aPort = aIn.ports.first(where: { $0.mediaType == .audio }) {
                let conn = AVCaptureConnection(inputPorts: [aPort], output: aOut)
                if session.canAddConnection(conn) { session.addConnection(conn) }
            }
        } else {
            if session.canAddInput(aIn) { session.addInput(aIn) }
            if session.canAddOutput(aOut) { session.addOutput(aOut) }
        }
        return (aIn, aOut)
    }

    private func deviceFor(
        lens: LensType,
        uw: AVCaptureDevice?,
        w: AVCaptureDevice?,
        tele: AVCaptureDevice?
    ) -> AVCaptureDevice? {
        switch lens {
        case .ultraWide: return uw
        case .wide: return w
        case .telephoto: return tele
        case .unknown: return w
        }
    }

    /// Strict MultiCam format selector: returns an exact `targetWidth x targetHeight` format
    /// supporting `30 fps` and MultiCam, preferring 8-bit full-range, binned formats, and minimal excess max fps.
    private static func selectMultiCamFormat(
        for device: AVCaptureDevice,
        targetWidth: Int32,
        targetHeight: Int32,
        targetFps: Double = 30.0
    ) -> AVCaptureDevice.Format? {
        let minReq = targetFps
        let maxReq = max(targetFps, 30.0)
        let candidates = device.formats.filter { fmt in
            guard fmt.isMultiCamSupported else { return false }
            let d = CMVideoFormatDescriptionGetDimensions(fmt.formatDescription)
            let fpsOk = fmt.videoSupportedFrameRateRanges.contains {
                $0.minFrameRate <= minReq && $0.maxFrameRate >= maxReq
            }
            return d.width == targetWidth && d.height == targetHeight && fpsOk
        }
        return sortedMultiCamFormats(candidates).first
    }

    /// Fallback MultiCam format selector used only if none of the target dimensions exist on the device.
    private static func selectBestFallbackMultiCamFormat(
        for device: AVCaptureDevice,
        maxWidth: Int32,
        targetFps: Double = 30.0
    ) -> AVCaptureDevice.Format? {
        let minReq = targetFps
        let maxReq = max(targetFps, 30.0)
        let candidates = device.formats.filter { fmt in
            guard fmt.isMultiCamSupported else { return false }
            let d = CMVideoFormatDescriptionGetDimensions(fmt.formatDescription)
            let fpsOk = fmt.videoSupportedFrameRateRanges.contains {
                $0.minFrameRate <= minReq && $0.maxFrameRate >= maxReq
            }
            return d.width <= maxWidth && fpsOk
        }
        if let best = sortedMultiCamFormats(candidates).first {
            return best
        }
        let fallback30 = device.formats.filter { fmt in
            guard fmt.isMultiCamSupported else { return false }
            let d = CMVideoFormatDescriptionGetDimensions(fmt.formatDescription)
            let fpsOk = fmt.videoSupportedFrameRateRanges.contains {
                $0.minFrameRate <= 30.0 && $0.maxFrameRate >= 30.0
            }
            return d.width <= maxWidth && fpsOk
        }
        if let best30 = sortedMultiCamFormats(fallback30).first {
            return best30
        }
        return device.formats.first { $0.isMultiCamSupported }
    }

    private static func sortedMultiCamFormats(_ formats: [AVCaptureDevice.Format]) -> [AVCaptureDevice.Format] {
        formats.sorted { a, b in
            let subA = CMFormatDescriptionGetMediaSubType(a.formatDescription)
            let subB = CMFormatDescriptionGetMediaSubType(b.formatDescription)
            let rankA = pixelFormatRank(subA)
            let rankB = pixelFormatRank(subB)
            if rankA != rankB { return rankA < rankB }
            if a.isVideoBinned != b.isVideoBinned { return a.isVideoBinned && !b.isVideoBinned }
            let maxFpsA = a.videoSupportedFrameRateRanges.map(\.maxFrameRate).min() ?? 999.0
            let maxFpsB = b.videoSupportedFrameRateRanges.map(\.maxFrameRate).min() ?? 999.0
            if maxFpsA != maxFpsB { return maxFpsA < maxFpsB }
            let dimA = CMVideoFormatDescriptionGetDimensions(a.formatDescription)
            let dimB = CMVideoFormatDescriptionGetDimensions(b.formatDescription)
            return Int64(dimA.width) * Int64(dimA.height) > Int64(dimB.width) * Int64(dimB.height)
        }
    }

    private static func pixelFormatRank(_ subtype: FourCharCode) -> Int {
        switch subtype {
        case kCVPixelFormatType_420YpCbCr8BiPlanarFullRange: return 0
        case kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange: return 1
        default: return 2
        }
    }

    /// Caps front TrueDepth within `[minFps, maxFps]` (`[24, 30] fps`) and disables Auto-FPS,
    /// Low-Light Boost, and Video HDR so Auto Exposure raises ISO instead of collapsing preview
    /// and TrueDepth delivery to `1-5 fps` in dark rooms.
    private static func applyFrontTrueDepthFrameRate(
        minFps: Int32,
        maxFps: Int32,
        to device: AVCaptureDevice
    ) {
        if #available(iOS 18.0, macOS 15.0, *) {
            if device.activeFormat.isAutoVideoFrameRateSupported && device.isAutoVideoFrameRateEnabled {
                device.isAutoVideoFrameRateEnabled = false
            }
        }
        if device.isLowLightBoostSupported && device.automaticallyEnablesLowLightBoostWhenAvailable {
            device.automaticallyEnablesLowLightBoostWhenAvailable = false
        }
        if device.activeFormat.isVideoHDRSupported {
            device.automaticallyAdjustsVideoHDREnabled = false
            device.isVideoHDREnabled = false
        }

        let ranges = device.activeFormat.videoSupportedFrameRateRanges
        let specs = ranges.map {
            FrontFrameRateRangeSpec(minFrameRate: $0.minFrameRate, maxFrameRate: $0.maxFrameRate)
        }
        guard let bounds = resolveFrontTrueDepthFrameRateBounds(
            from: specs,
            targetMinFps: Double(minFps),
            targetMaxFps: Double(maxFps)
        ) else {
            return
        }

        let chosenRange = ranges[bounds.rangeIndex]
        let supportedSpan = CMTimeRange(
            start: chosenRange.minFrameDuration,
            end: chosenRange.maxFrameDuration
        )
        let rawMinDur = frameDuration(forFps: bounds.maxFps)
        let rawMaxDur = frameDuration(forFps: bounds.minFps)
        let clampedMin = CMTimeClampToRange(rawMinDur, range: supportedSpan)
        let clampedMax = CMTimeClampToRange(rawMaxDur, range: supportedSpan)
        guard clampedMin.isValid, clampedMax.isValid, clampedMin.seconds > 0, clampedMax.seconds > 0 else {
            return
        }
        setFrameDurationBounds(minDuration: clampedMin, maxDuration: clampedMax, on: device)
    }

    private static func frameDuration(forFps fps: Double) -> CMTime {
        let clampedFps = max(1.0, fps)
        let rounded = clampedFps.rounded()
        if abs(clampedFps - rounded) < 1e-4 {
            return CMTime(value: 1, timescale: Int32(rounded))
        }
        return CMTime(value: 1_000, timescale: Int32((clampedFps * 1_000.0).rounded()))
    }

    @discardableResult
    private static func applyClampedFrameRate(_ fps: Int32, to device: AVCaptureDevice) -> CMTime? {
        if #available(iOS 18.0, macOS 15.0, *) {
            if device.activeFormat.isAutoVideoFrameRateSupported && device.isAutoVideoFrameRateEnabled {
                device.isAutoVideoFrameRateEnabled = false
            }
        }
        let desired = CMTime(value: 1, timescale: max(1, fps))
        for range in device.activeFormat.videoSupportedFrameRateRanges {
            if CMTimeCompare(range.minFrameDuration, desired) <= 0
                && CMTimeCompare(desired, range.maxFrameDuration) <= 0 {
                setClampedDuration(desired, on: device)
                return desired
            }
        }
        for range in device.activeFormat.videoSupportedFrameRateRanges {
            let clamped = CMTimeClampToRange(desired, range: CMTimeRange(start: range.minFrameDuration, end: range.maxFrameDuration))
            if clamped.isValid && clamped.seconds > 0 {
                setClampedDuration(clamped, on: device)
                return clamped
            }
        }
        return nil
    }

    private static func setClampedDuration(_ duration: CMTime, on device: AVCaptureDevice) {
        setFrameDurationBounds(minDuration: duration, maxDuration: duration, on: device)
    }

    private static func setFrameDurationBounds(
        minDuration: CMTime,
        maxDuration: CMTime,
        on device: AVCaptureDevice
    ) {
        let clampedMax = CMTimeCompare(maxDuration, minDuration) >= 0 ? maxDuration : minDuration
        if device.activeVideoMaxFrameDuration.isValid && CMTimeCompare(minDuration, device.activeVideoMaxFrameDuration) > 0 {
            device.activeVideoMaxFrameDuration = clampedMax
            device.activeVideoMinFrameDuration = minDuration
        } else {
            device.activeVideoMinFrameDuration = minDuration
            device.activeVideoMaxFrameDuration = clampedMax
        }
    }

    private func configureStereoAudioSessionSync(position: CameraPosition, armBlanking: Bool) {
        let audioSession = AVAudioSession.sharedInstance()
        do {
            try audioSession.setCategory(.playAndRecord, mode: .videoRecording, options: [.defaultToSpeaker])
            try audioSession.setPreferredSampleRate(48000)
            try audioSession.setPreferredInputNumberOfChannels(2)
            if let builtInMic = audioSession.availableInputs?.first(where: { $0.portType == .builtInMic }),
               let dataSources = builtInMic.dataSources {
                let targetOrientation: AVAudioSession.Orientation = (position == .front) ? .front : .back
                let stereoSources = dataSources.filter { $0.supportedPolarPatterns?.contains(.stereo) == true }
                if let ds = stereoSources.first(where: { $0.orientation == targetOrientation }) ?? stereoSources.first {
                    try ds.setPreferredPolarPattern(.stereo)
                    try builtInMic.setPreferredDataSource(ds)
                    try audioSession.setPreferredInput(builtInMic)
                }
            }
            try audioSession.setActive(true)
        } catch {
            // Keep running cleanly with system default audio route.
        }
        let actualChannels = max(1, audioSession.inputNumberOfChannels)
        let actualRate = audioSession.sampleRate >= 8000 ? audioSession.sampleRate : 48000
        let nowNs = Self.currentHostTimeNs()
        stateLock.lock()
        activeAudioChannelCount = actualChannels
        activeAudioSampleRate = actualRate
        if armBlanking && nowNs > 0 {
            audioBlankUntilNs = nowNs &+ 120_000_000
        }
        let writer = activeSegmentWriter
        stateLock.unlock()
        writer?.configurePreferredAudioFormat(channels: actualChannels, sampleRate: actualRate)
    }

    private static func extractIntrinsics(from sampleBuffer: CMSampleBuffer) -> EsperL1Intrinsics {
        guard let rawData = CMGetAttachment(
            sampleBuffer,
            key: kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix,
            attachmentModeOut: nil
        ) as? Data else {
            return .zero
        }
        return extractIntrinsics(from: rawData)
    }

    /// Immediately locks the pixel buffer read-only, copies tightly packed Plane 0 luminance (`Y`),
    /// and unlocks before returning so AVFoundation buffer pools are never starved.
    private static func copyLumaPlane(
        from sampleBuffer: CMSampleBuffer,
        hostUs: UInt64,
        fallbackDevice: AVCaptureDevice? = nil
    ) -> EsperCapturedYPlane? {
        guard let pb = CMSampleBufferGetImageBuffer(sampleBuffer) else {
            return nil
        }
        let sampleIntrinsics = extractIntrinsics(from: sampleBuffer)
        guard CVPixelBufferLockBaseAddress(pb, .readOnly) == kCVReturnSuccess else {
            return nil
        }
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }

        let srcRaw: UnsafeMutableRawPointer?
        let width: Int
        let height: Int
        let bytesPerRow: Int
        if CVPixelBufferIsPlanar(pb) {
            srcRaw = CVPixelBufferGetBaseAddressOfPlane(pb, 0)
            width = CVPixelBufferGetWidthOfPlane(pb, 0)
            height = CVPixelBufferGetHeightOfPlane(pb, 0)
            bytesPerRow = CVPixelBufferGetBytesPerRowOfPlane(pb, 0)
        } else {
            srcRaw = CVPixelBufferGetBaseAddress(pb)
            width = CVPixelBufferGetWidth(pb)
            height = CVPixelBufferGetHeight(pb)
            bytesPerRow = CVPixelBufferGetBytesPerRow(pb)
        }
        guard let srcRaw, width > 0, height > 0, bytesPerRow >= width else {
            return nil
        }

        let intrinsics: EsperL1Intrinsics
        let fromAttachment = sampleIntrinsics.fx > 0.0 && sampleIntrinsics.fy > 0.0
        if fromAttachment {
            intrinsics = sampleIntrinsics
        } else {
            intrinsics = calibratedFallbackIntrinsics(for: fallbackDevice, width: width, height: height)
        }

        let byteCount = width * height
        var packed = Data(count: byteCount)
        packed.withUnsafeMutableBytes { dstRaw in
            guard let dst = dstRaw.baseAddress else { return }
            let srcBase = UnsafeRawPointer(srcRaw)
            if bytesPerRow == width {
                memcpy(dst, srcBase, byteCount)
            } else {
                for row in 0..<height {
                    memcpy(dst.advanced(by: row * width), srcBase.advanced(by: row * bytesPerRow), width)
                }
            }
        }
        return EsperCapturedYPlane(
            data: packed,
            width: width,
            height: height,
            stride: width,
            hostUs: hostUs,
            intrinsics: intrinsics,
            intrinsicsFromAttachment: fromAttachment
        )
    }

    private final class ZeroizableRearPayload: @unchecked Sendable {
        var primaryPlane: EsperCapturedYPlane?
        var shadowPlane: EsperCapturedYPlane?
        private var hasZeroized: Bool = false

        init(
            primaryPlane: EsperCapturedYPlane?,
            shadowPlane: EsperCapturedYPlane?
        ) {
            self.primaryPlane = primaryPlane
            self.shadowPlane = shadowPlane
        }

        func zeroize() {
            guard !hasZeroized else { return }
            hasZeroized = true
            primaryPlane?.zeroize()
            primaryPlane = nil
            shadowPlane?.zeroize()
            shadowPlane = nil
        }

        deinit {
            zeroize()
        }
    }

    private final class ZeroizableFrontPayload: @unchecked Sendable {
        var frame: EsperCapturedDepthFrame?
        private var hasZeroized: Bool = false

        init(frame: EsperCapturedDepthFrame?) {
            self.frame = frame
        }

        func zeroize() {
            guard !hasZeroized else { return }
            hasZeroized = true
            frame?.zeroize()
            frame = nil
        }

        deinit {
            zeroize()
        }
    }

    private func clearTransientWindowBuffers() {
        analysisCoalescer.cancelPendingAndWakeWaiters()
        stateLock.lock()
        rearPairMatcher.resetAndZeroize()
        windowPrimaryFrameCount = 0
        windowShadowFrameCount = 0
        frontDepthCollector.resetAndZeroize()
        frontWindowStartUs = 0
        stateLock.unlock()
    }

    private func recordLatestSnapshotAndEmitHealth(
        _ snap: EsperLiveTelemetrySnapshot,
        captureGeneration: UInt64,
        decoded: DecodedLeaf0Report,
        imuMetrics: EsperImuWindowMetrics,
        isThermalCritical: Bool
    ) {
        stateLock.lock()
        let isCurrent = (sessionGeneration == captureGeneration)
        if isCurrent {
            latestLiveSnapshot = snap
        }
        let healthCb = onWindowHealthSample
        let liveCb = onLiveTelemetryUpdated
        stateLock.unlock()

        guard isCurrent else { return }
        let status = EsperCaptureStatus(code: decoded.captureStatusCode)
        if status == .clockSkewExceeded {
            #if canImport(os)
            let diagStr = snap.diagnosticMessage ?? "none"
            Self.logger.warning(
                "[CLOCK-SKEW] facing=\(String(describing: snap.position), privacy: .public) pairSkewUs=\(snap.pairSkewUs) imuExcessSkewUs=\(imuMetrics.maxExcessSkewUs) imuSamples=\(imuMetrics.sampleCount) pFrames=\(snap.primaryFrameCount) sFrames=\(snap.shadowFrameCount) diag=\(diagStr, privacy: .public)"
            )
            #endif
        }
        liveCb?(snap)
        guard let healthCb else { return }
        let sample = EsperWindowHealthSample(
            captureStatus: status,
            facing: snap.position,
            pairSkewUs: snap.pairSkewUs,
            imuExcessSkewUs: imuMetrics.maxExcessSkewUs,
            imuSampleCount: imuMetrics.sampleCount,
            imuHardwareAvailable: imuMetrics.hardwareAvailable,
            isThermalCritical: isThermalCritical,
            diagnosticMessage: snap.diagnosticMessage
        )
        healthCb(sample)
    }

    private func finalizeRearWindow(startUs: UInt64, endUs: UInt64, droppedThermal: Bool) {
        stateLock.lock()
        let captureGeneration = sessionGeneration
        let isVideoOrRec = (internalCaptureMode == .video) || internalIsRecording
        let matchedPair = rearPairMatcher.consumeBestPairAndZeroizeTransient()
        let pFrames = windowPrimaryFrameCount
        let sFrames = windowShadowFrameCount
        windowPrimaryFrameCount = 0
        windowShadowFrameCount = 0

        let pairSkew = matchedPair?.pairSkewUs ?? 0
        let dropped = droppedThermal || (sFrames == 0)
        let ext = activePairExtrinsics
        let pGdcEnabled = activePrimaryGdcEnabled
        let sGdcEnabled = activeShadowGdcEnabled
        let wideLut = activeWideInverseLut
        let pairId = internalLensPair
        let zoomD10 = RearTelemetryScheduler.zoomD10(for: currentDisplayZoom)
        let zoomFactor = currentDisplayZoom
        let hwMulti = internalHardwareMultiCamAvailable
        let is4k60 = internalIs4k60Mode
        let isMulti = internalIsMultiCamActive
        let cost = internalHardwareCost
        let diag = lastSessionDiagnostic
        let model = deviceModelId
        stateLock.unlock()

        let schedulerPhaseLabel = rearScheduler.phaseSnapshot.rawValue
        let thermalLabel = rearScheduler.currentThermalPolicy.label
        let payload = ZeroizableRearPayload(
            primaryPlane: matchedPair?.primary,
            shadowPlane: matchedPair?.shadow
        )
        guard !isVideoOrRec else {
            payload.zeroize()
            return
        }

        analysisCoalescer.submit(
            position: .back,
            endUs: endUs,
            onEvict: {
                payload.zeroize()
            }
        ) { [weak self] done in
            guard let self else {
                payload.zeroize()
                done()
                return
            }
            self.resolveSettledImuMetrics(startUs: startUs, endUs: endUs) { [weak self] imuMetrics in
                defer {
                    payload.zeroize()
                    done()
                }
                guard let self else { return }

                self.stateLock.lock()
                guard self.sessionGeneration == captureGeneration else {
                    self.stateLock.unlock()
                    return
                }
                self.latestImuMetrics = imuMetrics
                self.stateLock.unlock()

                let dropDiag: String?
                if droppedThermal {
                    dropDiag = "Shadow paused: thermal CRITICAL"
                } else if sFrames == 0 {
                    dropDiag = "Shadow delivered 0 frames (P:\(pFrames) S:0)"
                } else if payload.primaryPlane == nil || payload.shadowPlane == nil {
                    dropDiag = "No pair in 250–960ms (P:\(pFrames) S:\(sFrames))"
                } else {
                    dropDiag = nil
                }
                let effectiveDiag = diag ?? dropDiag
                let meanLuma = payload.primaryPlane?.estimateMeanLuma()

                // Synchronous C-ABI invocation over tightly packed copied luma Data slices (zeroized in defer).
                if let cbor = EsperL1Bridge.processRearPhoto(
                    captureUs: endUs,
                    lensPairId: pairId,
                    zoomD10: zoomD10,
                    hardwareMultiCamAvailable: hwMulti,
                    multiCamSupportedMode: !is4k60,
                    shadowSensorDropped: dropped,
                    primaryGdcEnabled: pGdcEnabled,
                    shadowGdcEnabled: sGdcEnabled,
                    imuMetrics: imuMetrics,
                    pairSkewUs: pairSkew,
                    primaryY: payload.primaryPlane?.data,
                    primaryWidth: payload.primaryPlane?.width ?? 0,
                    primaryHeight: payload.primaryPlane?.height ?? 0,
                    primaryStride: payload.primaryPlane?.stride ?? 0,
                    shadowY: payload.shadowPlane?.data,
                    shadowWidth: payload.shadowPlane?.width ?? 0,
                    shadowHeight: payload.shadowPlane?.height ?? 0,
                    shadowStride: payload.shadowPlane?.stride ?? 0,
                    kPrimary: payload.primaryPlane?.intrinsics ?? .zero,
                    kShadow: payload.shadowPlane?.intrinsics ?? .zero,
                    extrinsics: ext,
                    wideInverseLut: wideLut
                ),
                let decoded = self.engine.pushFinalizedLeaf0(cbor, hostEndUs: endUs) {
                    let snap = EsperLiveTelemetrySnapshot(
                        decodedLeaf0: decoded,
                        deviceModel: model,
                        position: .back,
                        captureMode: .photo,
                        lensPair: pairId,
                        zoomFactor: zoomFactor,
                        hardwareCost: cost,
                        thermalStateLabel: thermalLabel,
                        schedulerPhase: schedulerPhaseLabel,
                        imuSampleCount: imuMetrics.sampleCount,
                        imuRotMeanUrps: imuMetrics.meanRotUrps,
                        imuExcessSkewUs: imuMetrics.maxExcessSkewUs,
                        isMultiCamActive: isMulti,
                        is4k60UnsupportedMode: is4k60,
                        primaryGdcEnabled: pGdcEnabled,
                        shadowGdcEnabled: sGdcEnabled,
                        wideLutCached: wideLut != nil,
                        pairSkewUs: pairSkew,
                        primaryFrameCount: pFrames,
                        shadowFrameCount: sFrames,
                        primaryMeanLuma: meanLuma,
                        diagnosticMessage: effectiveDiag,
                        hostEndUs: endUs
                    )

                    self.recordLatestSnapshotAndEmitHealth(
                        snap,
                        captureGeneration: captureGeneration,
                        decoded: decoded,
                        imuMetrics: imuMetrics,
                        isThermalCritical: droppedThermal || (ProcessInfo.processInfo.thermalState == .critical)
                    )
                }
            }
        }
    }
    #endif
}

// MARK: - AVFoundation Capture Output Delegates

#if canImport(AVFoundation) && os(iOS)
extension EsperCaptureController: AVCaptureVideoDataOutputSampleBufferDelegate,
                                  AVCaptureAudioDataOutputSampleBufferDelegate,
                                  AVCaptureDataOutputSynchronizerDelegate {
    public func captureOutput(
        _ output: AVCaptureOutput,
        didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        #if !targetEnvironment(simulator)
        stateLock.lock()
        let isTransitioning = internalIsTransitioning
        let aOut = audioOutput
        let pOut = primaryVideoOutput
        let sOut = shadowVideoOutput
        let multi = internalIsMultiCamActive
        stateLock.unlock()

        guard !isTransitioning else { return }
        if output === aOut {
            handleAudioSampleBuffer(sampleBuffer)
            return
        }
        if output === pOut {
            if multi {
                handleMultiCamPrimarySample(sampleBuffer)
            } else {
                handlePrimaryVideoSample(sampleBuffer)
            }
            return
        }
        if output === sOut {
            handleMultiCamShadowSample(sampleBuffer)
        }
        #endif
    }

    public func dataOutputSynchronizer(
        _ synchronizer: AVCaptureDataOutputSynchronizer,
        didOutput synchronizedDataCollection: AVCaptureSynchronizedDataCollection
    ) {
        #if !targetEnvironment(simulator)
        stateLock.lock()
        let isTransitioning = internalIsTransitioning
        let isVideoOrRec = (internalCaptureMode == .video) || internalIsRecording
        let pos = internalPosition
        let pOut = primaryVideoOutput
        let dOut = depthOutput
        let model = deviceModelId
        stateLock.unlock()

        if !isTransitioning, !isVideoOrRec, pos == .front, let pOut {
            handleSynchronizedFrontCollection(synchronizedDataCollection, videoOut: pOut, depthOut: dOut, model: model)
        }
        #endif
    }

    #if !targetEnvironment(simulator)
    private func handleAudioSampleBuffer(_ sampleBuffer: CMSampleBuffer) {
        let clock = previewSession.synchronizationClock
        guard let ptsNs = Self.extractHardwareTimestampNs(from: sampleBuffer, sourceClock: clock) else {
            return
        }
        guard let rawBlock = EsperCaptureEngine.pcmBlock(from: sampleBuffer, ptsNs: ptsNs) else {
            return
        }
        stateLock.lock()
        let blankUntil = audioBlankUntilNs
        let writer = activeSegmentWriter
        stateLock.unlock()

        let sanitizedBlock = Self.applyAudioTransientBlanking(block: rawBlock, blankUntilNs: blankUntil)
        writer?.appendAudioSampleBuffer(sampleBuffer, telemetryBlock: sanitizedBlock)
    }

    private func handlePrimaryVideoSample(_ sampleBuffer: CMSampleBuffer) {
        clearFlipOverlayIfNeeded()
        let frameArrivalHostUs = Self.currentHostTimeUs()
        stateLock.lock()
        lastPrimaryFrameHostUs = frameArrivalHostUs
        let writer = activeSegmentWriter
        let isVideoOrRec = (internalCaptureMode == .video) || internalIsRecording
        if !isVideoOrRec {
            windowPrimaryFrameCount += 1
        }
        stateLock.unlock()

        if let writer {
            writer.appendVideoSampleBuffer(sampleBuffer)
        }
        let framePtsNs = Self.extractHardwareTimestampNs(
            from: sampleBuffer,
            sourceClock: previewSession.synchronizationClock
        ) ?? Self.currentHostTimeNs()

        // Video Mode is telemetry-blind: skip Layer 1 window evaluation.
        guard !isVideoOrRec else {
            return
        }

        // Single-lens fallback in Photo Mode: emit periodic Leaf 0 once per 1.0 s window.
        let hostUs = framePtsNs / 1_000
        if rearScheduler.windowStartUsSnapshot == nil,
           Self.shouldDeferWindowAnchorForImuWarmup(
               frameHostUs: hostUs,
               warmup: imuWarmupSnapshotProvider?()
           ) {
            return
        }

        let step = rearScheduler.step(
            hostUs: hostUs,
            thermalState: ProcessInfo.processInfo.thermalState
        )
        if case .finalizeWindow = step.action {
            stateLock.lock()
            let captureGeneration = sessionGeneration
            let pFrames = windowPrimaryFrameCount
            windowPrimaryFrameCount = 0
            let pos = internalPosition
            let tdAvail = internalTrueDepthAvailable
            let hwMulti = internalHardwareMultiCamAvailable
            let is4k60 = internalIs4k60Mode
            let pair = internalLensPair
            let zoomD10 = RearTelemetryScheduler.zoomD10(for: currentDisplayZoom)
            let zoomFactor = currentDisplayZoom
            let cost = internalHardwareCost
            let frontSummary = activeFrontFormatSummary
            let pGdc = activePrimaryGdcEnabled
            let sGdc = activeShadowGdcEnabled
            let wideLut = activeWideInverseLut
            let diag = lastSessionDiagnostic
            let model = deviceModelId
            stateLock.unlock()

            let schedulerPhaseLabel = step.phase.rawValue
            let rearThermalLabel = rearScheduler.currentThermalPolicy.label
            let frontThermalLabel = RearThermalPolicy.from(thermalState: ProcessInfo.processInfo.thermalState).label

            resolveSettledImuMetrics(startUs: step.windowStartUs, endUs: hostUs) { [weak self] imuMetrics in
                guard let self else { return }
                self.stateLock.lock()
                guard self.sessionGeneration == captureGeneration else {
                    self.stateLock.unlock()
                    return
                }
                self.latestImuMetrics = imuMetrics
                self.stateLock.unlock()

                if pos == .front {
                    if let cbor = EsperL1Bridge.processFrontPhoto(
                        captureUs: hostUs,
                        trueDepthAvailable: tdAvail,
                        trueDepthSupportedMode: true,
                        trueDepthDropped: false,
                        imuMetrics: imuMetrics,
                        tdIsFiltered: false,
                        tdAccuracyAbs: false,
                        tdQualityHigh: false,
                        depthSkewUs: 0,
                        depthF16: nil,
                        depthWidth: 0,
                        depthHeight: 0,
                        depthStrideElems: 0,
                        kDepth: .zero
                    ),
                    let decoded = self.engine.pushFinalizedLeaf0(cbor, hostEndUs: hostUs) {
                        let snap = EsperLiveTelemetrySnapshot(
                            decodedLeaf0: decoded,
                            deviceModel: model,
                            position: .front,
                            captureMode: .photo,
                            lensPair: .none,
                            zoomFactor: 1.0,
                            hardwareCost: cost,
                            thermalStateLabel: frontThermalLabel,
                            schedulerPhase: frontSummary,
                            imuSampleCount: imuMetrics.sampleCount,
                            imuRotMeanUrps: imuMetrics.meanRotUrps,
                            imuExcessSkewUs: imuMetrics.maxExcessSkewUs,
                            isMultiCamActive: false,
                            is4k60UnsupportedMode: false,
                            wideLutCached: wideLut != nil,
                            pairSkewUs: 0,
                            primaryFrameCount: pFrames,
                            shadowFrameCount: 0,
                            diagnosticMessage: diag ?? (tdAvail ? nil : "TrueDepth camera unavailable on device"),
                            hostEndUs: hostUs
                        )
                        self.recordLatestSnapshotAndEmitHealth(
                            snap,
                            captureGeneration: captureGeneration,
                            decoded: decoded,
                            imuMetrics: imuMetrics,
                            isThermalCritical: ProcessInfo.processInfo.thermalState == .critical
                        )
                    }
                    return
                }

                if let cbor = EsperL1Bridge.processRearPhoto(
                    captureUs: hostUs,
                    lensPairId: pair,
                    zoomD10: zoomD10,
                    hardwareMultiCamAvailable: hwMulti,
                    multiCamSupportedMode: !is4k60,
                    shadowSensorDropped: false,
                    primaryGdcEnabled: pGdc,
                    shadowGdcEnabled: sGdc,
                    imuMetrics: imuMetrics,
                    pairSkewUs: 0,
                    primaryY: nil,
                    primaryWidth: 0,
                    primaryHeight: 0,
                    primaryStride: 0,
                    shadowY: nil,
                    shadowWidth: 0,
                    shadowHeight: 0,
                    shadowStride: 0,
                    kPrimary: .zero,
                    kShadow: .zero,
                    extrinsics: .identity,
                    wideInverseLut: wideLut
                ),
                let decoded = self.engine.pushFinalizedLeaf0(cbor, hostEndUs: hostUs) {
                    let snap = EsperLiveTelemetrySnapshot(
                        decodedLeaf0: decoded,
                        deviceModel: model,
                        position: .back,
                        captureMode: .photo,
                        lensPair: pair,
                        zoomFactor: zoomFactor,
                        hardwareCost: cost,
                        thermalStateLabel: rearThermalLabel,
                        schedulerPhase: schedulerPhaseLabel,
                        imuSampleCount: imuMetrics.sampleCount,
                        imuRotMeanUrps: imuMetrics.meanRotUrps,
                        imuExcessSkewUs: imuMetrics.maxExcessSkewUs,
                        isMultiCamActive: false,
                        is4k60UnsupportedMode: is4k60,
                        primaryGdcEnabled: pGdc,
                        shadowGdcEnabled: sGdc,
                        wideLutCached: wideLut != nil,
                        pairSkewUs: 0,
                        primaryFrameCount: pFrames,
                        shadowFrameCount: 0,
                        diagnosticMessage: diag,
                        hostEndUs: hostUs
                    )
                    self.recordLatestSnapshotAndEmitHealth(
                        snap,
                        captureGeneration: captureGeneration,
                        decoded: decoded,
                        imuMetrics: imuMetrics,
                        isThermalCritical: ProcessInfo.processInfo.thermalState == .critical
                    )
                }
            }
        }
    }

    private func handleMultiCamPrimarySample(_ sampleBuffer: CMSampleBuffer) {
        clearFlipOverlayIfNeeded()
        let frameArrivalHostUs = Self.currentHostTimeUs()
        let clock = previewSession.synchronizationClock
        let pPtsNs = Self.extractHardwareTimestampNs(
            from: CMSampleBufferGetPresentationTimeStamp(sampleBuffer),
            sourceClock: clock
        ) ?? Self.currentHostTimeNs()
        let pPtsUs = pPtsNs / 1_000

        stateLock.lock()
        lastPrimaryFrameHostUs = frameArrivalHostUs
        let writer = activeSegmentWriter
        let isVideoOrRec = (internalCaptureMode == .video) || internalIsRecording
        let pDev = primaryDevice
        if !isVideoOrRec {
            windowPrimaryFrameCount += 1
        }
        stateLock.unlock()

        writer?.appendVideoSampleBuffer(sampleBuffer)

        guard !isVideoOrRec else {
            return
        }
        if rearScheduler.windowStartUsSnapshot == nil,
           Self.shouldDeferWindowAnchorForImuWarmup(
               frameHostUs: pPtsUs,
               warmup: imuWarmupSnapshotProvider?()
           ) {
            return
        }

        let step = rearScheduler.step(
            hostUs: pPtsUs,
            thermalState: ProcessInfo.processInfo.thermalState
        )

        if case .finalizeWindow(let droppedThermal) = step.action {
            finalizeRearWindow(startUs: step.windowStartUs, endUs: pPtsUs, droppedThermal: droppedThermal)
            return
        }

        let elapsedMs = pPtsUs >= step.windowStartUs ? (pPtsUs - step.windowStartUs) / 1_000 : 0
        if elapsedMs >= RearTelemetryScheduler.pairMatchStartMs {
            let pLiveExpSec = pDev.flatMap { dev in
                let sec = CMTimeGetSeconds(dev.exposureDuration)
                return (sec.isFinite && sec > 0.0) ? sec : nil
            }
            let pExpUs = Self.extractExposureDurationUs(
                from: sampleBuffer,
                fallbackExposureSeconds: pLiveExpSec
            )
            let pMidUs = Self.exposureMidpointHostUs(ptsUs: pPtsUs, exposureDurationUs: pExpUs)

            stateLock.lock()
            let shouldCopy = rearPairMatcher.shouldCopyPrimary(hostUs: pMidUs)
            stateLock.unlock()

            if shouldCopy, let plane = Self.copyLumaPlane(from: sampleBuffer, hostUs: pMidUs, fallbackDevice: pDev) {
                stateLock.lock()
                rearPairMatcher.recordPrimary(plane, capturePairActive: true)
                stateLock.unlock()
            }
        }
    }

    private func handleMultiCamShadowSample(_ sampleBuffer: CMSampleBuffer) {
        let sPtsUs = Self.extractHardwareTimestampUs(
            from: CMSampleBufferGetPresentationTimeStamp(sampleBuffer),
            sourceClock: previewSession.synchronizationClock
        ) ?? Self.currentHostTimeUs()

        let elapsedMs = rearScheduler.currentElapsedMs(at: sPtsUs)

        stateLock.lock()
        let isVideoOrRec = (internalCaptureMode == .video) || internalIsRecording
        if isVideoOrRec {
            stateLock.unlock()
            return
        }
        windowShadowFrameCount += 1
        let sDev = shadowDevice
        stateLock.unlock()

        guard elapsedMs >= RearTelemetryScheduler.pairMatchStartMs else {
            return
        }

        let validSLiveExp: Double? = sDev.flatMap { dev in
            guard dev.exposureMode == .continuousAutoExposure else { return nil }
            let sec = CMTimeGetSeconds(dev.exposureDuration)
            return (sec.isFinite && sec > 0.0) ? sec : nil
        }
        let sExpUs = Self.extractExposureDurationUs(
            from: sampleBuffer,
            fallbackExposureSeconds: validSLiveExp
        )
        let sMidUs = Self.exposureMidpointHostUs(ptsUs: sPtsUs, exposureDurationUs: sExpUs)

        stateLock.lock()
        let shouldCopy = rearPairMatcher.shouldCopyShadow(hostUs: sMidUs)
        stateLock.unlock()

        guard shouldCopy else {
            return
        }
        if let plane = Self.copyLumaPlane(from: sampleBuffer, hostUs: sMidUs, fallbackDevice: sDev) {
            stateLock.lock()
            rearPairMatcher.recordShadow(plane, capturePairActive: true)
            stateLock.unlock()
        }
    }

    /// Copies tightly packed `DepthFloat16` rows from `pb` and unlocks immediately so buffer pools never stall.
    private static func copyDepthFloat16Data(
        from pb: CVPixelBuffer
    ) -> (data: Data, width: Int, height: Int)? {
        guard CVPixelBufferGetPixelFormatType(pb) == kCVPixelFormatType_DepthFloat16 else {
            return nil
        }
        guard CVPixelBufferLockBaseAddress(pb, .readOnly) == kCVReturnSuccess else {
            return nil
        }
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }

        guard let srcBase = CVPixelBufferGetBaseAddress(pb) else {
            return nil
        }
        let w = CVPixelBufferGetWidth(pb)
        let h = CVPixelBufferGetHeight(pb)
        let bytesPerRow = CVPixelBufferGetBytesPerRow(pb)
        let rowBytes = w * MemoryLayout<UInt16>.size
        guard w >= 16, h >= 16, bytesPerRow >= rowBytes else {
            return nil
        }

        let totalBytes = h * rowBytes
        var out = Data(count: totalBytes)
        out.withUnsafeMutableBytes { dstRaw in
            guard let dst = dstRaw.baseAddress else { return }
            let src = UnsafeRawPointer(srcBase)
            if bytesPerRow == rowBytes {
                memcpy(dst, src, totalBytes)
            } else {
                for row in 0..<h {
                    memcpy(dst.advanced(by: row * rowBytes), src.advanced(by: row * bytesPerRow), rowBytes)
                }
            }
        }
        return (out, w, h)
    }

    private static func frontPairSkew(
        vSync: AVCaptureSynchronizedSampleBufferData?,
        dSync: AVCaptureSynchronizedDepthData?,
        vUs: UInt64?,
        dUs: UInt64?,
        lastRecordedVideoUs: UInt64?
    ) -> (skewUs: UInt32, pairedVideo: Bool) {
        if let vSync, !vSync.sampleBufferWasDropped, let dSync, !dSync.depthDataWasDropped {
            let deltaSec = abs(CMTimeGetSeconds(CMTimeSubtract(vSync.timestamp, dSync.timestamp)))
            let skewUs: UInt32
            if deltaSec.isFinite && deltaSec >= 0 {
                let scaled = (deltaSec * 1_000_000.0).rounded()
                skewUs = UInt32(min(Double(UInt32.max), max(0.0, scaled)))
            } else if let vTs = vUs, let dTs = dUs {
                skewUs = UInt32(min(UInt64(UInt32.max), vTs >= dTs ? (vTs - dTs) : (dTs - vTs)))
            } else {
                skewUs = 0
            }
            return (skewUs, true)
        }
        if let lastVTs = lastRecordedVideoUs, let dTs = dUs {
            let skewUs = UInt32(min(UInt64(UInt32.max), lastVTs >= dTs ? (lastVTs - dTs) : (dTs - lastVTs)))
            return (skewUs, false)
        }
        return (FrontDepthWindowCollector.maxPairSkewUs + 1, false)
    }

    private func handleSynchronizedFrontCollection(
        _ collection: AVCaptureSynchronizedDataCollection,
        videoOut: AVCaptureVideoDataOutput,
        depthOut: AVCaptureDepthDataOutput?,
        model: String
    ) {
        let clock = previewSession.synchronizationClock
        let vSync = collection.synchronizedData(for: videoOut) as? AVCaptureSynchronizedSampleBufferData
        let dSync = depthOut.flatMap { collection.synchronizedData(for: $0) as? AVCaptureSynchronizedDepthData }

        var vUs: UInt64?
        if let vSync, !vSync.sampleBufferWasDropped {
            let vNs = Self.extractHardwareTimestampNs(from: vSync.timestamp, sourceClock: clock)
                ?? Self.extractHardwareTimestampNs(
                    from: CMSampleBufferGetPresentationTimeStamp(vSync.sampleBuffer),
                    sourceClock: clock
                )
            vUs = vNs.map { $0 / 1_000 }
            clearFlipOverlayIfNeeded()
            let frameArrivalHostUs = Self.currentHostTimeUs()
            stateLock.lock()
            lastPrimaryFrameHostUs = frameArrivalHostUs
            let writer = activeSegmentWriter
            stateLock.unlock()
            writer?.appendVideoSampleBuffer(vSync.sampleBuffer)
        }

        let dUs: UInt64?
        if let dSync, !dSync.depthDataWasDropped {
            dUs = Self.extractHardwareTimestampUs(from: dSync.timestamp, sourceClock: clock)
        } else {
            dUs = nil
        }

        let eventUs = vUs ?? dUs ?? Self.currentHostTimeUs()

        // Step 1: update counters and evaluate whether the incoming depth frame needs conversion/copying.
        var shouldCopyDepth = false
        var candidateDepth: AVDepthData?
        var effectiveFiltered = false

        if let dSync, !dSync.depthDataWasDropped {
            let rawDepth = dSync.depthData
            if rawDepth.depthDataType == kCVPixelFormatType_DepthFloat16
                || rawDepth.availableDepthDataTypes.contains(kCVPixelFormatType_DepthFloat16) {
                candidateDepth = rawDepth
                effectiveFiltered = rawDepth.isDepthDataFiltered
            }
        }

        let warmup = imuWarmupSnapshotProvider?()
        stateLock.lock()
        if frontWindowStartUs == 0 {
            if Self.shouldDeferWindowAnchorForImuWarmup(frameHostUs: eventUs, warmup: warmup) {
                stateLock.unlock()
                return
            }
            frontWindowStartUs = eventUs
        }
        let startUs = frontWindowStartUs
        let elapsedUs = eventUs >= startUs ? (eventUs - startUs) : 0
        let elapsedMs = elapsedUs / 1_000

        if let vUs {
            frontDepthCollector.recordVideoFrame(hostUs: vUs)
        } else if let vSync, !vSync.sampleBufferWasDropped {
            frontDepthCollector.recordVideoFrame(hostUs: eventUs)
        }
        if dSync?.depthDataWasDropped == true {
            frontDepthCollector.recordDroppedDepth()
        }

        let (skewUs, pairedVideo) = Self.frontPairSkew(
            vSync: vSync,
            dSync: dSync,
            vUs: vUs,
            dUs: dUs,
            lastRecordedVideoUs: frontDepthCollector.lastVideoHostUs
        )
        if let rawDepth = candidateDepth {
            shouldCopyDepth = frontDepthCollector.shouldCopyDepthFrame(
                elapsedMs: elapsedMs,
                isFiltered: effectiveFiltered,
                isAbsoluteAccuracy: rawDepth.depthDataAccuracy == .absolute,
                isHighQuality: rawDepth.depthDataQuality == .high,
                hasPairedVideoFrame: pairedVideo,
                skewUs: skewUs
            )
            if !shouldCopyDepth {
                frontDepthCollector.recordSkippedDepthFrame(isFiltered: effectiveFiltered)
            }
        }
        stateLock.unlock()

        // Step 2: convert (if needed) & copy DepthFloat16 outside stateLock only for the 1-copy/s slot.
        if let rawDepth = candidateDepth, shouldCopyDepth {
            let convertedDepth: AVDepthData
            let convertedFiltered: Bool
            if rawDepth.depthDataType == kCVPixelFormatType_DepthFloat16 {
                convertedDepth = rawDepth
                convertedFiltered = rawDepth.isDepthDataFiltered
            } else {
                let conv = rawDepth.converting(toDepthDataType: kCVPixelFormatType_DepthFloat16)
                convertedDepth = conv
                convertedFiltered = rawDepth.isDepthDataFiltered || conv.isDepthDataFiltered
            }

            if convertedFiltered {
                stateLock.lock()
                frontDepthCollector.recordSkippedDepthFrame(isFiltered: true)
                stateLock.unlock()
            } else if let copied = Self.copyDepthFloat16Data(from: convertedDepth.depthDataMap) {
                let kDepth: EsperL1Intrinsics
                let distInfo: (lut: [Float], centerX: Double, centerY: Double)?
                if let cal = convertedDepth.cameraCalibrationData {
                    kDepth = EsperL1Intrinsics.from(
                        calibrationData: cal,
                        depthWidth: copied.width,
                        depthHeight: copied.height
                    )
                    let ref = cal.intrinsicMatrixReferenceDimensions
                    distInfo = EsperL1Bridge.extractInverseLensDistortion(
                        lutData: cal.inverseLensDistortionLookupTable,
                        distortionCenterX: Double(cal.lensDistortionCenter.x),
                        distortionCenterY: Double(cal.lensDistortionCenter.y),
                        refWidth: Double(ref.width),
                        refHeight: Double(ref.height),
                        depthWidth: copied.width,
                        depthHeight: copied.height
                    )
                } else {
                    kDepth = .zero
                    distInfo = nil
                }

                let frame = EsperCapturedDepthFrame(
                    data: copied.data,
                    width: copied.width,
                    height: copied.height,
                    hostUs: dUs ?? eventUs,
                    skewUs: skewUs,
                    intrinsics: kDepth,
                    inverseLensDistortionLut: distInfo?.lut,
                    distortionCenterX: distInfo?.centerX ?? 0.0,
                    distortionCenterY: distInfo?.centerY ?? 0.0,
                    isFiltered: convertedFiltered,
                    isAbsoluteAccuracy: convertedDepth.depthDataAccuracy == .absolute,
                    isHighQuality: convertedDepth.depthDataQuality == .high,
                    hasPairedVideoFrame: pairedVideo
                )
                stateLock.lock()
                frontDepthCollector.recordDepthFrame(frame, elapsedMs: elapsedMs)
                stateLock.unlock()
            } else {
                stateLock.lock()
                frontDepthCollector.recordSkippedDepthFrame(isFiltered: convertedFiltered)
                stateLock.unlock()
            }
        }

        // Step 3: finalize 1.0 s window, wait for settled IMU batch, run pure-integer FFI, and zeroize depth bytes.
        guard elapsedUs >= FrontDepthWindowCollector.windowFinalizeUs else {
            return
        }

        stateLock.lock()
        let captureGeneration = sessionGeneration
        frontWindowStartUs = eventUs
        let consumed = frontDepthCollector.consumeAndReset()
        let observedFiltering = consumed.observedFilteringViolation
        let vFrames = consumed.videoFrameCount
        let dFrames = consumed.depthFrameCount
        let droppedDepth = consumed.droppedDepthCount
        let tdAvail = internalTrueDepthAvailable
        let cost = internalHardwareCost
        let fmtSummary = activeFrontFormatSummary
        let diag = lastSessionDiagnostic
        stateLock.unlock()

        let thermalLbl = RearThermalPolicy.from(thermalState: ProcessInfo.processInfo.thermalState).label
        let payload = ZeroizableFrontPayload(frame: consumed.frame)

        analysisCoalescer.submit(
            position: .front,
            endUs: eventUs,
            onEvict: {
                payload.zeroize()
            }
        ) { [weak self] done in
            guard let self else {
                payload.zeroize()
                done()
                return
            }
            self.resolveSettledImuMetrics(startUs: startUs, endUs: eventUs) { [weak self] imuMetrics in
                defer {
                    payload.zeroize()
                    done()
                }
                guard let self else { return }

                self.stateLock.lock()
                guard self.sessionGeneration == captureGeneration else {
                    self.stateLock.unlock()
                    return
                }
                self.latestImuMetrics = imuMetrics
                self.stateLock.unlock()

                let bestFrame = payload.frame
                let finalFiltered = observedFiltering || (bestFrame?.isFiltered ?? false)
                let tdDropped = (bestFrame == nil) && !finalFiltered
                let distCenter: (x: Double, y: Double)? = bestFrame.flatMap {
                    $0.inverseLensDistortionLut != nil ? (x: $0.distortionCenterX, y: $0.distortionCenterY) : nil
                }
                let depthSkew: UInt32
                if let bf = bestFrame {
                    depthSkew = bf.hasPairedVideoFrame
                        ? bf.skewUs
                        : max(bf.skewUs, FrontDepthWindowCollector.maxPairSkewUs + 1)
                } else {
                    depthSkew = 0
                }
                let phaseStr = (bestFrame?.inverseLensDistortionLut != nil) ? "\(fmtSummary)+LDC" : fmtSummary

                let diagMsg: String?
                if let diag {
                    diagMsg = diag
                } else if finalFiltered {
                    diagMsg = "TrueDepth filtering violation (isDepthDataFiltered=true)"
                } else if bestFrame == nil {
                    diagMsg = "TrueDepth 0 valid depth frames (\(dFrames)d/\(droppedDepth)drop in \(vFrames)v)"
                } else if (bestFrame?.intrinsics.fx ?? 0) <= 0 {
                    diagMsg = "TrueDepth missing cameraCalibrationData intrinsics"
                } else {
                    diagMsg = nil
                }

                if let cbor = EsperL1Bridge.processFrontPhotoData(
                    captureUs: eventUs,
                    trueDepthAvailable: tdAvail,
                    trueDepthSupportedMode: true,
                    trueDepthDropped: tdDropped,
                    imuMetrics: imuMetrics,
                    tdIsFiltered: finalFiltered,
                    tdAccuracyAbs: bestFrame?.isAbsoluteAccuracy ?? false,
                    tdQualityHigh: bestFrame?.isHighQuality ?? false,
                    depthSkewUs: depthSkew,
                    depthF16Data: bestFrame?.data,
                    depthWidth: bestFrame?.width ?? 0,
                    depthHeight: bestFrame?.height ?? 0,
                    depthStrideElems: bestFrame?.width ?? 0,
                    kDepth: bestFrame?.intrinsics ?? .zero,
                    inverseLensDistortionLut: bestFrame?.inverseLensDistortionLut,
                    distortionCenter: distCenter
                ),
                let decoded = self.engine.pushFinalizedLeaf0(cbor, hostEndUs: eventUs) {
                    let snap = EsperLiveTelemetrySnapshot(
                        decodedLeaf0: decoded,
                        deviceModel: model,
                        position: .front,
                        captureMode: .photo,
                        lensPair: .none,
                        zoomFactor: 1.0,
                        hardwareCost: cost,
                        thermalStateLabel: thermalLbl,
                        schedulerPhase: phaseStr,
                        imuSampleCount: imuMetrics.sampleCount,
                        imuRotMeanUrps: imuMetrics.meanRotUrps,
                        imuExcessSkewUs: imuMetrics.maxExcessSkewUs,
                        isMultiCamActive: false,
                        is4k60UnsupportedMode: false,
                        wideLutCached: self.activeWideInverseLut != nil,
                        pairSkewUs: depthSkew,
                        primaryFrameCount: vFrames,
                        shadowFrameCount: dFrames,
                        diagnosticMessage: diagMsg,
                        hostEndUs: eventUs
                    )
                    self.recordLatestSnapshotAndEmitHealth(
                        snap,
                        captureGeneration: captureGeneration,
                        decoded: decoded,
                        imuMetrics: imuMetrics,
                        isThermalCritical: ProcessInfo.processInfo.thermalState == .critical
                    )
                }
            }
        }
    }
    #endif
}

private final class WideLutProbeDelegate: NSObject, AVCaptureDepthDataOutputDelegate, @unchecked Sendable {
    private let deviceModel: String
    private let semaphore: DispatchSemaphore
    private let storage = WideLutProbeStorage()

    init(deviceModel: String, semaphore: DispatchSemaphore) {
        self.deviceModel = deviceModel
        self.semaphore = semaphore
        super.init()
    }

    func consumeExtractedLut() -> EsperWideInverseLut? {
        storage.consume()
    }

    func depthDataOutput(
        _ output: AVCaptureDepthDataOutput,
        didOutput depthData: AVDepthData,
        timestamp: CMTime,
        connection: AVCaptureConnection
    ) {
        guard let cal = depthData.cameraCalibrationData,
              let floats = EsperL1Bridge.decodeInverseDistortionFloats(lutData: cal.inverseLensDistortionLookupTable) else {
            return
        }
        let ref = cal.intrinsicMatrixReferenceDimensions
        let center = cal.lensDistortionCenter
        guard ref.width > 0, ref.height > 0, center.x.isFinite, center.y.isFinite else {
            return
        }
        let candidate = EsperWideInverseLut(
            deviceModel: deviceModel,
            lut: floats,
            centerX: Double(center.x),
            centerY: Double(center.y),
            refW: Double(ref.width),
            refH: Double(ref.height)
        )
        if storage.tryStore(candidate) {
            semaphore.signal()
        }
    }
}
#endif
