import Foundation
#if canImport(AVFoundation)
import AVFoundation
#endif
import EsperCore

/// Subsystem responsible for an observed `CLOCK_SKEW_EXCEEDED` failure.
public enum EsperClockSkewSource: String, Equatable, Sendable {
    case rearMultiCamPair = "REAR_MULTICAM_PAIR"
    case frontTrueDepthPair = "FRONT_TRUEDEPTH_PAIR"
    case imuHostClock = "IMU_HOST_CLOCK"
}

/// Capture flow context used when classifying runtime/FFI errors.
public enum EsperOperationContext: String, Equatable, Sendable {
    case preview
    case photoCapture
    case videoRecordingStart
    case videoRecordingActive
    case videoFinalization
    case photosSave
}

/// Normalized fault classification across Esper's capture, sensor, security, and storage layers.
public enum EsperPipelineFault: Equatable, Sendable {
    // Class A: Auto-rebootable hardware / synchronization / driver faults
    case clockSkewExceeded(source: EsperClockSkewSource, skewUs: UInt32)
    case sensorDropped(facing: CameraPosition)
    case calibrationViolation(detail: String)
    case sessionRuntimeError(code: Int, description: String, isMediaServicesReset: Bool)
    case frameStreamStalled(secondsWithoutFrames: TimeInterval)
    case imuStreamUnavailable
    case stillCapturePipelineError(reason: String)

    // Class C: Non-recoverable or user-actionable failures
    case recordingInterruptedByError(reason: String)
    case permissionDenied(resource: String)
    case timestampServerUnreachable(reason: String)
    case hardwareSecurityError(reason: String)
    case storageError(reason: String)
    case unrecoverableCaptureError(reason: String)
}

/// Snapshot emitted after each finalized 1.0 s Layer 1 photo evaluation window.
public struct EsperWindowHealthSample: Equatable, Sendable {
    public let captureStatus: EsperCaptureStatus
    public let facing: CameraPosition
    public let pairSkewUs: UInt32
    public let imuExcessSkewUs: UInt32
    public let imuSampleCount: Int
    public let imuHardwareAvailable: Bool
    public let isThermalCritical: Bool
    public let diagnosticMessage: String?

    public init(
        captureStatus: EsperCaptureStatus,
        facing: CameraPosition,
        pairSkewUs: UInt32,
        imuExcessSkewUs: UInt32,
        imuSampleCount: Int,
        imuHardwareAvailable: Bool,
        isThermalCritical: Bool,
        diagnosticMessage: String? = nil
    ) {
        self.captureStatus = captureStatus
        self.facing = facing
        self.pairSkewUs = pairSkewUs
        self.imuExcessSkewUs = imuExcessSkewUs
        self.imuSampleCount = imuSampleCount
        self.imuHardwareAvailable = imuHardwareAvailable
        self.isThermalCritical = isThermalCritical
        self.diagnosticMessage = diagnosticMessage
    }
}

/// User-facing popup model presented when automatic recovery is exhausted or inapplicable.
public struct EsperPipelineAlert: Identifiable, Equatable, Sendable {
    public enum Severity: Equatable, Sendable {
        case warning
        case error
    }

    public enum ActionKind: Equatable, Sendable {
        case retryPipelineReboot
        case retryOperation
        case openSettings
        case dismissOnly
    }

    public let id: UUID
    public let title: String
    public let message: String
    public let technicalDetail: String?
    public let severity: Severity
    public let primaryAction: ActionKind
    public let fault: EsperPipelineFault
    public let rebootAttemptsExhausted: Int

    public init(
        id: UUID = UUID(),
        title: String,
        message: String,
        technicalDetail: String? = nil,
        severity: Severity = .error,
        primaryAction: ActionKind,
        fault: EsperPipelineFault,
        rebootAttemptsExhausted: Int = 0
    ) {
        self.id = id
        self.title = title
        self.message = message
        self.technicalDetail = technicalDetail
        self.severity = severity
        self.primaryAction = primaryAction
        self.fault = fault
        self.rebootAttemptsExhausted = rebootAttemptsExhausted
    }
}

/// Deterministic decision emitted by `EsperPipelineHealthMonitor`.
public enum EsperRecoveryAction: Equatable, Sendable {
    case none
    case rebootSensorsOnly(
        attempt: Int,
        maxAttempts: Int,
        delaySeconds: TimeInterval,
        fault: EsperPipelineFault
    )
    case rebootCameraPipeline(
        attempt: Int,
        maxAttempts: Int,
        delaySeconds: TimeInterval,
        alsoRestartSensors: Bool,
        fault: EsperPipelineFault
    )
    case escalateToUser(EsperPipelineAlert)
}

/// Policy thresholds and retry budgets governing automatic recovery.
public struct EsperPipelineRecoveryPolicy: Equatable, Sendable {
    public var clockSkewStreakThreshold: Int
    public var sensorDropStreakThreshold: Int
    public var calibrationViolationStreakThreshold: Int
    public var missingImuStreakThreshold: Int
    public var maxCameraRebootsPerWindow: Int
    public var maxMediaResetRebootsPerWindow: Int
    public var maxSensorRebootsPerWindow: Int
    public var maxCalibrationRebootsPerWindow: Int
    public var budgetWindowSeconds: TimeInterval
    public var backoffScheduleSeconds: [TimeInterval]
    public var maxRearPairSkewUs: UInt32
    public var maxFrontDepthSkewUs: UInt32
    public var maxImuExcessSkewUs: UInt32

    public static let `default` = EsperPipelineRecoveryPolicy()

    public init(
        clockSkewStreakThreshold: Int = 2,
        sensorDropStreakThreshold: Int = 3,
        calibrationViolationStreakThreshold: Int = 2,
        missingImuStreakThreshold: Int = 3,
        maxCameraRebootsPerWindow: Int = 2,
        maxMediaResetRebootsPerWindow: Int = 3,
        maxSensorRebootsPerWindow: Int = 2,
        maxCalibrationRebootsPerWindow: Int = 1,
        budgetWindowSeconds: TimeInterval = 60.0,
        backoffScheduleSeconds: [TimeInterval] = [0.5, 1.5, 3.0],
        maxRearPairSkewUs: UInt32 = 5_000,
        maxFrontDepthSkewUs: UInt32 = 10_000,
        maxImuExcessSkewUs: UInt32 = 10_000
    ) {
        self.clockSkewStreakThreshold = max(1, clockSkewStreakThreshold)
        self.sensorDropStreakThreshold = max(1, sensorDropStreakThreshold)
        self.calibrationViolationStreakThreshold = max(1, calibrationViolationStreakThreshold)
        self.missingImuStreakThreshold = max(1, missingImuStreakThreshold)
        self.maxCameraRebootsPerWindow = max(0, maxCameraRebootsPerWindow)
        self.maxMediaResetRebootsPerWindow = max(0, maxMediaResetRebootsPerWindow)
        self.maxSensorRebootsPerWindow = max(0, maxSensorRebootsPerWindow)
        self.maxCalibrationRebootsPerWindow = max(0, maxCalibrationRebootsPerWindow)
        self.budgetWindowSeconds = max(1.0, budgetWindowSeconds)
        self.backoffScheduleSeconds = backoffScheduleSeconds.isEmpty ? [0.5] : backoffScheduleSeconds
        self.maxRearPairSkewUs = maxRearPairSkewUs
        self.maxFrontDepthSkewUs = maxFrontDepthSkewUs
        self.maxImuExcessSkewUs = maxImuExcessSkewUs
    }
}

/// Bounded, fail-closed pipeline recovery state machine.
///
/// Tracks consecutive window failure streaks, isolates sensor-only resets from full camera pipeline
/// rebuilds, enforces a rolling retry budget with backoff, suppresses reboots during OS interruptions
/// or critical thermal throttling, and escalates persistent or non-recoverable errors to a popup.
public final class EsperPipelineHealthMonitor: @unchecked Sendable {
    private let lock = NSLock()
    private let policy: EsperPipelineRecoveryPolicy
    private let nowProvider: @Sendable () -> TimeInterval

    private var skewStreak: Int = 0
    private var dropStreak: Int = 0
    private var calibrationStreak: Int = 0
    private var missingImuStreak: Int = 0

    private var cameraRebootTimestamps: [TimeInterval] = []
    private var sensorRebootTimestamps: [TimeInterval] = []
    private var calibrationRebootTimestamps: [TimeInterval] = []

    private var isRebootInFlight: Bool = false
    private var isSessionInterrupted: Bool = false
    private var isThermalCritical: Bool = false
    private var isTransitioning: Bool = false
    private var isRecording: Bool = false

    public init(
        policy: EsperPipelineRecoveryPolicy = .default,
        nowProvider: @escaping @Sendable () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }
    ) {
        self.policy = policy
        self.nowProvider = nowProvider
    }

    public func setSessionInterrupted(_ interrupted: Bool) {
        lock.lock()
        isSessionInterrupted = interrupted
        if interrupted {
            resetStreaksLocked()
        }
        lock.unlock()
    }

    public func setThermalCritical(_ critical: Bool) {
        lock.lock()
        isThermalCritical = critical
        if critical {
            skewStreak = 0
            dropStreak = 0
        }
        lock.unlock()
    }

    public func setTransitioning(_ transitioning: Bool) {
        lock.lock()
        isTransitioning = transitioning
        if transitioning {
            resetStreaksLocked()
        }
        lock.unlock()
    }

    public func setRecording(_ recording: Bool) {
        lock.lock()
        isRecording = recording
        if recording {
            resetStreaksLocked()
        }
        lock.unlock()
    }

    public func markRebootCompleted() {
        lock.lock()
        isRebootInFlight = false
        resetStreaksLocked()
        lock.unlock()
    }

    /// Resets transient interruption, in-flight reboot, and streak state after returning from background.
    public func resetForForegroundResume() {
        lock.lock()
        isSessionInterrupted = false
        isRebootInFlight = false
        resetStreaksLocked()
        lock.unlock()
    }

    public func resetBudgetForManualRetry() {
        lock.lock()
        cameraRebootTimestamps.removeAll(keepingCapacity: false)
        sensorRebootTimestamps.removeAll(keepingCapacity: false)
        calibrationRebootTimestamps.removeAll(keepingCapacity: false)
        isRebootInFlight = false
        resetStreaksLocked()
        lock.unlock()
    }

    private func resetStreaksLocked() {
        skewStreak = 0
        dropStreak = 0
        calibrationStreak = 0
        missingImuStreak = 0
    }

    /// Evaluates one finalized 1.0 s Layer 1 telemetry window and emits at most one recovery action.
    public func evaluateWindowHealth(_ sample: EsperWindowHealthSample) -> EsperRecoveryAction {
        lock.lock()
        isThermalCritical = sample.isThermalCritical

        if isSessionInterrupted || isTransitioning || isRecording {
            lock.unlock()
            return .none
        }

        // Track hardware IMU starvation independently when hardware is reported present.
        let triggeredMissingImu: Bool
        if sample.imuHardwareAvailable && sample.imuSampleCount == 0 {
            missingImuStreak += 1
            triggeredMissingImu = (missingImuStreak >= policy.missingImuStreakThreshold)
        } else {
            missingImuStreak = 0
            triggeredMissingImu = false
        }

        switch sample.captureStatus {
        case .valid:
            skewStreak = 0
            dropStreak = 0
            calibrationStreak = 0
            if triggeredMissingImu {
                let action = handleFaultLocked(.imuStreamUnavailable)
                lock.unlock()
                return action
            }
            lock.unlock()
            return .none

        case .unobservableLowSignal, .unavailableHardware, .unsupportedCaptureMode:
            // Class B3 / C2: Environmental or device capability limits must never trigger camera reboots.
            skewStreak = 0
            dropStreak = 0
            calibrationStreak = 0
            if triggeredMissingImu {
                let action = handleFaultLocked(.imuStreamUnavailable)
                lock.unlock()
                return action
            }
            lock.unlock()
            return .none

        case .clockSkewExceeded:
            dropStreak = 0
            calibrationStreak = 0
            guard !isThermalCritical else {
                skewStreak = 0
                lock.unlock()
                return .none
            }
            skewStreak += 1
            guard skewStreak >= policy.clockSkewStreakThreshold else {
                if triggeredMissingImu {
                    let action = handleFaultLocked(.imuStreamUnavailable)
                    lock.unlock()
                    return action
                }
                lock.unlock()
                return .none
            }
            let source = classifyClockSkewSource(sample)
            let worstSkew = max(sample.pairSkewUs, sample.imuExcessSkewUs)
            let action = handleFaultLocked(.clockSkewExceeded(source: source, skewUs: worstSkew))
            lock.unlock()
            return action

        case .sensorBlockedOrDropped:
            skewStreak = 0
            calibrationStreak = 0
            guard !isThermalCritical else {
                dropStreak = 0
                lock.unlock()
                return .none
            }
            dropStreak += 1
            guard dropStreak >= policy.sensorDropStreakThreshold else {
                if triggeredMissingImu {
                    let action = handleFaultLocked(.imuStreamUnavailable)
                    lock.unlock()
                    return action
                }
                lock.unlock()
                return .none
            }
            let action = handleFaultLocked(.sensorDropped(facing: sample.facing))
            lock.unlock()
            return action

        case .calibrationViolation:
            skewStreak = 0
            dropStreak = 0
            calibrationStreak += 1
            guard calibrationStreak >= policy.calibrationViolationStreakThreshold else {
                lock.unlock()
                return .none
            }
            let detail = sample.diagnosticMessage ?? "Calibration or filter invariant violated"
            let action = handleFaultLocked(.calibrationViolation(detail: detail))
            lock.unlock()
            return action
        }
    }

    /// Processes an asynchronous or explicit pipeline fault outside of 1.0 s telemetry windows.
    public func handleFault(_ fault: EsperPipelineFault) -> EsperRecoveryAction {
        lock.lock()
        let action = handleFaultLocked(fault)
        lock.unlock()
        return action
    }

    private func classifyClockSkewSource(_ sample: EsperWindowHealthSample) -> EsperClockSkewSource {
        let pairLimit = (sample.facing == .back) ? policy.maxRearPairSkewUs : policy.maxFrontDepthSkewUs
        if sample.pairSkewUs > pairLimit {
            return (sample.facing == .back) ? .rearMultiCamPair : .frontTrueDepthPair
        }
        if sample.imuExcessSkewUs > policy.maxImuExcessSkewUs {
            return .imuHostClock
        }
        return (sample.facing == .back) ? .rearMultiCamPair : .frontTrueDepthPair
    }

    private func pruneOldTimestamps(now: TimeInterval) {
        let cutoff = now - policy.budgetWindowSeconds
        cameraRebootTimestamps.removeAll { $0 < cutoff }
        sensorRebootTimestamps.removeAll { $0 < cutoff }
        calibrationRebootTimestamps.removeAll { $0 < cutoff }
    }

    private func backoffDelay(forAttempt attempt: Int) -> TimeInterval {
        let idx = max(0, min(attempt - 1, policy.backoffScheduleSeconds.count - 1))
        return policy.backoffScheduleSeconds[idx]
    }

    private func handleFaultLocked(_ fault: EsperPipelineFault) -> EsperRecoveryAction {
        let now = nowProvider()
        pruneOldTimestamps(now: now)

        // Class C faults escalate immediately with zero reboot attempts.
        switch fault {
        case .recordingInterruptedByError,
             .permissionDenied,
             .timestampServerUnreachable,
             .hardwareSecurityError,
             .storageError,
             .unrecoverableCaptureError:
            resetStreaksLocked()
            return .escalateToUser(Self.makeAlert(for: fault, attemptsExhausted: 0))

        default:
            break
        }

        // Mid-recording fatal runtime error: fail closed (caller stops & finalizes) and alert without rebooting mid-session.
        if isRecording {
            if case .sessionRuntimeError(let code, let description, _) = fault {
                resetStreaksLocked()
                let recFault = EsperPipelineFault.recordingInterruptedByError(
                    reason: "Camera hardware error (\(code)): \(description)"
                )
                return .escalateToUser(Self.makeAlert(for: recFault, attemptsExhausted: 0))
            }
            return .none
        }

        // Suppress automatic recovery during OS interruptions or active transitions.
        if isSessionInterrupted {
            return .none
        }
        if isTransitioning {
            if case .stillCapturePipelineError = fault {
                // Fall through if a still capture error escaped after transition check.
            } else {
                return .none
            }
        }

        if isRebootInFlight {
            return .none
        }

        switch fault {
        case .clockSkewExceeded(let source, _):
            if source == .imuHostClock {
                return consumeSensorRebootLocked(now: now, fault: fault)
            } else {
                return consumeCameraRebootLocked(
                    now: now,
                    maxAttempts: policy.maxCameraRebootsPerWindow,
                    alsoRestartSensors: true,
                    fault: fault
                )
            }

        case .imuStreamUnavailable:
            return consumeSensorRebootLocked(now: now, fault: fault)

        case .calibrationViolation:
            let used = calibrationRebootTimestamps.count
            guard used < policy.maxCalibrationRebootsPerWindow else {
                resetStreaksLocked()
                return .escalateToUser(Self.makeAlert(for: fault, attemptsExhausted: used))
            }
            let attempt = used + 1
            calibrationRebootTimestamps.append(now)
            isRebootInFlight = true
            resetStreaksLocked()
            return .rebootCameraPipeline(
                attempt: attempt,
                maxAttempts: policy.maxCalibrationRebootsPerWindow,
                delaySeconds: backoffDelay(forAttempt: attempt),
                alsoRestartSensors: false,
                fault: fault
            )

        case .sessionRuntimeError(_, _, let isMediaReset):
            let maxAttempts = isMediaReset ? policy.maxMediaResetRebootsPerWindow : policy.maxCameraRebootsPerWindow
            return consumeCameraRebootLocked(
                now: now,
                maxAttempts: maxAttempts,
                alsoRestartSensors: isMediaReset,
                fault: fault
            )

        case .sensorDropped, .frameStreamStalled, .stillCapturePipelineError:
            return consumeCameraRebootLocked(
                now: now,
                maxAttempts: policy.maxCameraRebootsPerWindow,
                alsoRestartSensors: false,
                fault: fault
            )

        case .recordingInterruptedByError,
             .permissionDenied,
             .timestampServerUnreachable,
             .hardwareSecurityError,
             .storageError,
             .unrecoverableCaptureError:
            return .escalateToUser(Self.makeAlert(for: fault, attemptsExhausted: 0))
        }
    }

    private func consumeSensorRebootLocked(now: TimeInterval, fault: EsperPipelineFault) -> EsperRecoveryAction {
        let used = sensorRebootTimestamps.count
        guard used < policy.maxSensorRebootsPerWindow else {
            resetStreaksLocked()
            return .escalateToUser(Self.makeAlert(for: fault, attemptsExhausted: used))
        }
        let attempt = used + 1
        sensorRebootTimestamps.append(now)
        isRebootInFlight = true
        resetStreaksLocked()
        return .rebootSensorsOnly(
            attempt: attempt,
            maxAttempts: policy.maxSensorRebootsPerWindow,
            delaySeconds: backoffDelay(forAttempt: attempt),
            fault: fault
        )
    }

    private func consumeCameraRebootLocked(
        now: TimeInterval,
        maxAttempts: Int,
        alsoRestartSensors: Bool,
        fault: EsperPipelineFault
    ) -> EsperRecoveryAction {
        let used = cameraRebootTimestamps.count
        guard used < maxAttempts else {
            resetStreaksLocked()
            return .escalateToUser(Self.makeAlert(for: fault, attemptsExhausted: used))
        }
        let attempt = used + 1
        cameraRebootTimestamps.append(now)
        isRebootInFlight = true
        resetStreaksLocked()
        return .rebootCameraPipeline(
            attempt: attempt,
            maxAttempts: maxAttempts,
            delaySeconds: backoffDelay(forAttempt: attempt),
            alsoRestartSensors: alsoRestartSensors,
            fault: fault
        )
    }

    /// Maps runtime, AVFoundation, CryptoKit/FFI, and filesystem errors into `EsperPipelineFault`.
    /// Returns `nil` for benign transient states (such as a camera flip transition in progress).
    public static func classifyError(
        _ error: Error,
        context: EsperOperationContext
    ) -> EsperPipelineFault? {
        if let esperError = error as? EsperError {
            switch esperError {
            case .CaptureError(let reason):
                if reason.localizedCaseInsensitiveContains("transition in progress") {
                    return nil
                }
                if reason.localizedCaseInsensitiveContains("space")
                    || reason.localizedCaseInsensitiveContains("disk") {
                    return .storageError(reason: reason)
                }
                if context == .photoCapture && (
                    reason.localizedCaseInsensitiveContains("Capture session is not running")
                    || reason.localizedCaseInsensitiveContains("Timed out awaiting MultiCam primary frame")
                    || reason.localizedCaseInsensitiveContains("AVCapturePhotoOutput")
                    || reason.localizedCaseInsensitiveContains("No hardware JPEG data")
                ) {
                    return .stillCapturePipelineError(reason: reason)
                }
                if context == .videoRecordingActive || context == .videoFinalization {
                    return .recordingInterruptedByError(reason: reason)
                }
                return .unrecoverableCaptureError(reason: reason)

            case .CryptoError(let reason):
                if reason.localizedCaseInsensitiveContains("TSA")
                    || reason.localizedCaseInsensitiveContains("timestamp")
                    || reason.localizedCaseInsensitiveContains("unreachable") {
                    return .timestampServerUnreachable(reason: reason)
                }
                return .hardwareSecurityError(reason: reason)

            case .NetworkError(let reason):
                return .timestampServerUnreachable(reason: reason)

            case .InvalidConfig(let reason), .VerificationError(let reason), .RedactionError(let reason):
                if context == .videoRecordingActive || context == .videoFinalization {
                    return .recordingInterruptedByError(reason: reason)
                }
                return .unrecoverableCaptureError(reason: reason)

            case .IoError(let reason):
                return .storageError(reason: reason)
            }
        }

        if let signerError = error as? SignerError {
            return .hardwareSecurityError(reason: signerError.localizedDescription)
        }

        let nsErr = error as NSError
        if nsErr.domain == NSCocoaErrorDomain {
            switch nsErr.code {
            case NSFileWriteOutOfSpaceError,
                 NSFileWriteNoPermissionError,
                 NSFileWriteVolumeReadOnlyError:
                return .storageError(reason: nsErr.localizedDescription)
            default:
                break
            }
        }

        #if canImport(AVFoundation)
        if nsErr.domain == AVFoundationErrorDomain {
            #if os(iOS)
            if nsErr.code == AVError.mediaServicesWereReset.rawValue {
                return .sessionRuntimeError(
                    code: nsErr.code,
                    description: nsErr.localizedDescription,
                    isMediaServicesReset: true
                )
            }
            if nsErr.code == AVError.applicationIsNotAuthorizedToUseDevice.rawValue {
                return .permissionDenied(resource: "Camera & Microphone")
            }
            #endif
            if nsErr.code == AVError.diskFull.rawValue {
                return .storageError(reason: nsErr.localizedDescription)
            }
            if context == .videoRecordingActive || context == .videoFinalization {
                return .recordingInterruptedByError(reason: nsErr.localizedDescription)
            }
            if context == .photoCapture || context == .preview {
                return .sessionRuntimeError(
                    code: nsErr.code,
                    description: nsErr.localizedDescription,
                    isMediaServicesReset: false
                )
            }
        }
        #endif

        if context == .videoRecordingActive || context == .videoFinalization {
            return .recordingInterruptedByError(reason: error.localizedDescription)
        }
        return .unrecoverableCaptureError(reason: error.localizedDescription)
    }

    /// Builds a user-facing modal alert explaining why recovery failed or stopped and what action to take.
    public static func makeAlert(
        for fault: EsperPipelineFault,
        attemptsExhausted: Int
    ) -> EsperPipelineAlert {
        let retryNote = attemptsExhausted > 0
            ? " Esper tried resetting automatically \(attemptsExhausted) time\(attemptsExhausted == 1 ? "" : "s"), but the issue persists."
            : ""

        switch fault {
        case .clockSkewExceeded(let source, let skewUs):
            let skewMs = String(format: "%.1f", Double(skewUs) / 1_000.0)
            switch source {
            case .imuHostClock:
                return EsperPipelineAlert(
                    title: "Motion Sensor Clock Sync Failed",
                    message: "Motion telemetry timestamps drifted out of sync with the system clock (\(skewMs) ms).\(retryNote) Restart the camera pipeline or keep the device steady for a moment.",
                    technicalDetail: "CLOCK_SKEW_EXCEEDED (\(source.rawValue), \(skewUs) µs)",
                    severity: .error,
                    primaryAction: .retryPipelineReboot,
                    fault: fault,
                    rebootAttemptsExhausted: attemptsExhausted
                )
            case .rearMultiCamPair, .frontTrueDepthPair:
                return EsperPipelineAlert(
                    title: "Camera Clock Sync Failed",
                    message: "Camera sensor frames are arriving out of synchronization (\(skewMs) ms skew, above the sync skew bound).\(retryNote) Tap Restart Camera to reinitialize the sensors.",
                    technicalDetail: "CLOCK_SKEW_EXCEEDED (\(source.rawValue), \(skewUs) µs)",
                    severity: .error,
                    primaryAction: .retryPipelineReboot,
                    fault: fault,
                    rebootAttemptsExhausted: attemptsExhausted
                )
            }

        case .sensorDropped(let facing):
            let sensorName = (facing == .front) ? "TrueDepth sensor" : "secondary rear camera"
            return EsperPipelineAlert(
                title: "Verification Sensor Unavailable",
                message: "The \(sensorName) stopped delivering frames.\(retryNote) Make sure no finger or case is covering the lenses, then tap Restart Camera.",
                technicalDetail: "SENSOR_BLOCKED_OR_DROPPED (\(facing))",
                severity: .warning,
                primaryAction: .retryPipelineReboot,
                fault: fault,
                rebootAttemptsExhausted: attemptsExhausted
            )

        case .calibrationViolation(let detail):
            return EsperPipelineAlert(
                title: "Camera Calibration Error",
                message: "Camera lens calibration or depth invariants failed safety checks.\(retryNote) Tap Restart Camera to reload the sensor pipeline.",
                technicalDetail: detail,
                severity: .error,
                primaryAction: .retryPipelineReboot,
                fault: fault,
                rebootAttemptsExhausted: attemptsExhausted
            )

        case .sessionRuntimeError(let code, let description, let isReset):
            return EsperPipelineAlert(
                title: isReset ? "iOS Media Services Reset" : "Camera Hardware Error",
                message: "iOS reported a camera session failure: \(description)\(retryNote) Tap Restart Camera to reinitialize the viewfinder.",
                technicalDetail: "AVCaptureSession runtime error (code \(code))",
                severity: .error,
                primaryAction: .retryPipelineReboot,
                fault: fault,
                rebootAttemptsExhausted: attemptsExhausted
            )

        case .frameStreamStalled(let seconds):
            let secsText = seconds > 0 ? String(format: "%.0f s", seconds) : "several seconds"
            return EsperPipelineAlert(
                title: "Camera Feed Stopped Responding",
                message: "No camera frames arrived for \(secsText).\(retryNote) Tap Restart Camera to reinitialize the feed.",
                technicalDetail: "FRAME_STREAM_STALLED",
                severity: .error,
                primaryAction: .retryPipelineReboot,
                fault: fault,
                rebootAttemptsExhausted: attemptsExhausted
            )

        case .imuStreamUnavailable:
            return EsperPipelineAlert(
                title: "Motion Sensor Stopped",
                message: "The device gyroscope stream became unavailable.\(retryNote) Tap Restart Camera or reopen Esper if motion data remains unavailable.",
                technicalDetail: "IMU_STREAM_UNAVAILABLE",
                severity: .warning,
                primaryAction: .retryPipelineReboot,
                fault: fault,
                rebootAttemptsExhausted: attemptsExhausted
            )

        case .stillCapturePipelineError(let reason):
            return EsperPipelineAlert(
                title: "Photo Capture Failed",
                message: "The camera could not deliver a hardware frame (\(reason)).\(retryNote) Tap Restart Camera and try again.",
                technicalDetail: reason,
                severity: .error,
                primaryAction: .retryPipelineReboot,
                fault: fault,
                rebootAttemptsExhausted: attemptsExhausted
            )

        case .recordingInterruptedByError(let reason):
            return EsperPipelineAlert(
                title: "Recording Stopped Safely",
                message: "The recording stopped because of a capture error: \(reason). Any completed segments remain sealed in Esper storage.",
                technicalDetail: reason,
                severity: .error,
                primaryAction: .retryPipelineReboot,
                fault: fault,
                rebootAttemptsExhausted: attemptsExhausted
            )

        case .permissionDenied(let resource):
            return EsperPipelineAlert(
                title: "\(resource) Permission Needed",
                message: "Esper needs \(resource) access to complete this action. Your sealed capture remains saved in Esper private storage.",
                technicalDetail: nil,
                severity: .warning,
                primaryAction: .openSettings,
                fault: fault,
                rebootAttemptsExhausted: 0
            )

        case .timestampServerUnreachable(let reason):
            return EsperPipelineAlert(
                title: "Timestamp Server Unreachable",
                message: "Esper requires an active internet connection at least once every 24 hours to fetch a trusted timestamp anchor (T_min) before signing new captures.",
                technicalDetail: reason,
                severity: .error,
                primaryAction: .retryOperation,
                fault: fault,
                rebootAttemptsExhausted: 0
            )

        case .hardwareSecurityError(let reason):
            return EsperPipelineAlert(
                title: "Hardware Security Error",
                message: "Signing keys or Secure Enclave attestation failed: \(reason)",
                technicalDetail: reason,
                severity: .error,
                primaryAction: .dismissOnly,
                fault: fault,
                rebootAttemptsExhausted: 0
            )

        case .storageError(let reason):
            return EsperPipelineAlert(
                title: "Storage Error",
                message: "Esper could not write the capture file. Check available iPhone storage space and try again.",
                technicalDetail: reason,
                severity: .error,
                primaryAction: .dismissOnly,
                fault: fault,
                rebootAttemptsExhausted: 0
            )

        case .unrecoverableCaptureError(let reason):
            return EsperPipelineAlert(
                title: "Capture Failed",
                message: reason,
                technicalDetail: reason,
                severity: .error,
                primaryAction: .dismissOnly,
                fault: fault,
                rebootAttemptsExhausted: 0
            )
        }
    }
}
