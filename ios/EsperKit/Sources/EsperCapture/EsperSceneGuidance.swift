import Foundation
import EsperCore

/// Visual tone for the consumer-facing Photo viewfinder scene readiness pill.
public enum EsperSceneGuidanceTone: String, Equatable, Hashable, Sendable {
    case verified3D
    case planar2D
    case unobservable
    case neutral
}

/// Distinct plain-English scene readiness states shown when Developer Mode is off.
public enum EsperSceneGuidanceKind: String, Equatable, Hashable, Sendable {
    case checkingScene
    case verified3D
    case planar2D
    case unavailableHardware
    case unsupportedMode
    case thermalPaused
    case lensBlocked
    case calibrating
    case holdSteady
    case subjectTooFar
    case depthUnclear
    case tooDark
    case lowVisibility
    case outOfDepthRange
    case checkingDepth
}

/// Consumer-friendly translation of live Layer 1 (`esper-l1-v1`) Photo telemetry.
/// Reflects the exact latest finalized 1.0 s pre-shutter window without altering wire formats or verdicts.
public struct EsperSceneGuidance: Equatable, Sendable {
    /// Approximate 8-bit luma floor (`0...255`) below which Rear stereo low-signal is classified as `"Too Dark"`.
    public static let darkLumaThreshold: UInt8 = 32
    /// Mean IMU rotation threshold (`µrad/s`, ~25.8 deg/s) indicating rapid camera motion during a low-signal window.
    public static let rapidMotionThresholdUrps: UInt32 = 450_000
    /// Median TrueDepth distance (`mm`, 2.2 m) above which a borderline Front read advises moving closer.
    public static let frontFarDistanceMm: UInt16 = 2_200

    public let kind: EsperSceneGuidanceKind
    public let tone: EsperSceneGuidanceTone
    public let pillTitle: String
    public let actionHint: String?
    public let detailExplanation: String
    public let systemIconName: String
    public let showsSpinner: Bool

    public init(
        kind: EsperSceneGuidanceKind,
        tone: EsperSceneGuidanceTone,
        pillTitle: String,
        actionHint: String?,
        detailExplanation: String,
        systemIconName: String,
        showsSpinner: Bool = false
    ) {
        self.kind = kind
        self.tone = tone
        self.pillTitle = pillTitle
        self.actionHint = actionHint
        self.detailExplanation = detailExplanation
        self.systemIconName = systemIconName
        self.showsSpinner = showsSpinner
    }
}

public extension EsperSceneGuidance {
    static func evaluate(
        snapshot: EsperLiveTelemetrySnapshot?,
        isFlippingCamera: Bool,
        isSessionInterrupted: Bool
    ) -> EsperSceneGuidance {
        guard !isFlippingCamera, !isSessionInterrupted, let snapshot else {
            return EsperSceneGuidance(
                kind: .checkingScene,
                tone: .neutral,
                pillTitle: "Checking Scene…",
                actionHint: nil,
                detailExplanation: "Reading 3D depth for your next photo.",
                systemIconName: "viewfinder",
                showsSpinner: true
            )
        }
        let leaf0 = snapshot.decodedLeaf0
        if leaf0.eval.verdict == "3D_VERIFIED" {
            return verified3DGuidance()
        }
        if leaf0.eval.verdict == "PLANAR_CONSISTENT" {
            return planar2DGuidance(position: snapshot.position)
        }
        let status = EsperCaptureStatus(code: leaf0.captureStatusCode)
        let reason = leaf0.eval.reason
        if let statusGuidance = evaluateHardwareOrSyncStatus(
            status: status,
            reason: reason,
            snapshot: snapshot
        ) {
            return statusGuidance
        }
        return evaluateUnobservableScene(
            status: status,
            reason: reason,
            leaf0: leaf0,
            snapshot: snapshot
        )
    }

    private static func verified3DGuidance() -> EsperSceneGuidance {
        EsperSceneGuidance(
            kind: .verified3D,
            tone: .verified3D,
            pillTitle: "3D Scene",
            actionHint: nil,
            detailExplanation: "Real 3D depth confirmed. Your photo will be sealed with verified 3D scene proof.",
            systemIconName: "cube.fill"
        )
    }

    private static func planar2DGuidance(position: CameraPosition) -> EsperSceneGuidance {
        let detail = position == .front
            ? "The scene looks flat, like a screen or photo. Aim at a 3D subject within 3 m — your photo is still signed."
            : "The scene looks flat, like a screen, printout, or distant background (>3 m). Move closer to a nearby object for 3D — your photo is still signed."
        return EsperSceneGuidance(
            kind: .planar2D,
            tone: .planar2D,
            pillTitle: "2D Surface Detected",
            actionHint: nil,
            detailExplanation: detail,
            systemIconName: "square.on.square"
        )
    }

    private static func evaluateHardwareOrSyncStatus(
        status: EsperCaptureStatus,
        reason: String,
        snapshot: EsperLiveTelemetrySnapshot
    ) -> EsperSceneGuidance? {
        if status == .unavailableHardware {
            return EsperSceneGuidance(
                kind: .unavailableHardware,
                tone: .neutral,
                pillTitle: "3D Check Unavailable",
                actionHint: nil,
                detailExplanation: "This camera lens does not support depth sensing. Your photos are still cryptographically signed.",
                systemIconName: "camera.metering.unknown"
            )
        }
        if status == .unsupportedCaptureMode {
            return EsperSceneGuidance(
                kind: .unsupportedMode,
                tone: .neutral,
                pillTitle: "3D Check Off (4K 60)",
                actionHint: "Turn off 4K 60 for 3D",
                detailExplanation: "3D depth sensing is unavailable in 4K 60 mode. Photos are still cryptographically signed.",
                systemIconName: "video.slash"
            )
        }
        if status == .sensorBlockedOrDropped {
            return evaluateBlockedOrThermal(snapshot: snapshot)
        }
        if status == .calibrationViolation || reason == "ULTRAWIDE_GDC_DISABLED" {
            return EsperSceneGuidance(
                kind: .calibrating,
                tone: .neutral,
                pillTitle: "Adjusting Sensors…",
                actionHint: nil,
                detailExplanation: "Camera depth sensors are recalibrating automatically.",
                systemIconName: "gearshape.2",
                showsSpinner: true
            )
        }
        if status == .clockSkewExceeded {
            return holdSteadyGuidance(
                hint: "Wait a moment to sync",
                detail: "Camera and motion sensors fell briefly out of sync. Hold the phone steady for a second."
            )
        }
        return nil
    }

    private static func evaluateBlockedOrThermal(
        snapshot: EsperLiveTelemetrySnapshot
    ) -> EsperSceneGuidance {
        if snapshot.thermalStateLabel.contains("CRITICAL") {
            return EsperSceneGuidance(
                kind: .thermalPaused,
                tone: .unobservable,
                pillTitle: "Phone Too Warm",
                actionHint: "Let iPhone cool down",
                detailExplanation: "3D depth sensing paused temporarily while iPhone cools down. Photos are still signed.",
                systemIconName: "thermometer.sun.fill"
            )
        }
        let hint = snapshot.position == .front ? "Uncover top sensor" : "Uncover rear lenses"
        let detail = snapshot.position == .front
            ? "The front depth sensor appears covered. Keep the top of the screen clear."
            : "A rear lens appears covered or dropped a frame. Keep fingers and cases clear of the lenses."
        return EsperSceneGuidance(
            kind: .lensBlocked,
            tone: .unobservable,
            pillTitle: "Lens Blocked",
            actionHint: hint,
            detailExplanation: detail,
            systemIconName: "eye.slash.fill"
        )
    }

    private static func evaluateUnobservableScene(
        status: EsperCaptureStatus,
        reason: String,
        leaf0: DecodedLeaf0Report,
        snapshot: EsperLiveTelemetrySnapshot
    ) -> EsperSceneGuidance {
        if snapshot.position == .front {
            return evaluateFrontUnobservable(status: status, reason: reason, leaf0: leaf0, snapshot: snapshot)
        }
        return evaluateRearUnobservable(status: status, reason: reason, snapshot: snapshot)
    }

    private static func evaluateRearUnobservable(
        status: EsperCaptureStatus,
        reason: String,
        snapshot: EsperLiveTelemetrySnapshot
    ) -> EsperSceneGuidance {
        if reason == "FAR_OR_BORDERLINE_PARALLAX" {
            return EsperSceneGuidance(
                kind: .subjectTooFar,
                tone: .unobservable,
                pillTitle: "Subject Too Far",
                actionHint: "Move closer or gently move phone",
                detailExplanation: "Depth is borderline, often because objects are near the ~3 m stereo range limit. Move closer or gently shift your phone.",
                systemIconName: "arrow.down.forward.and.arrow.up.backward"
            )
        }
        if status == .unobservableLowSignal || reason == "INSUFFICIENT_OBSERVABILITY" {
            if let meanLuma = snapshot.primaryMeanLuma, meanLuma < darkLumaThreshold {
                return EsperSceneGuidance(
                    kind: .tooDark,
                    tone: .unobservable,
                    pillTitle: "Too Dark",
                    actionHint: "Move to a brighter area",
                    detailExplanation: "There isn't enough light for rear 3D stereo matching. Move to a brighter area — your photo is still signed.",
                    systemIconName: "moon.fill"
                )
            }
            if snapshot.imuRotMeanUrps >= rapidMotionThresholdUrps {
                return holdSteadyGuidance(
                    hint: "Keep phone still for a second",
                    detail: "The phone is moving quickly, which blurs depth matching. Keep steady for a second."
                )
            }
            return EsperSceneGuidance(
                kind: .lowVisibility,
                tone: .unobservable,
                pillTitle: "Low Visibility",
                actionHint: "Gently move phone or aim at detail",
                detailExplanation: "Low surface texture or visibility makes 3D depth hard to read. Gently move the phone or aim at a textured object.",
                systemIconName: "eye.trianglebadge.exclamationmark"
            )
        }
        return fallbackCheckingDepthGuidance()
    }

    private static func evaluateFrontUnobservable(
        status: EsperCaptureStatus,
        reason: String,
        leaf0: DecodedLeaf0Report,
        snapshot: EsperLiveTelemetrySnapshot
    ) -> EsperSceneGuidance {
        if reason == "BORDERLINE_DEPTH" {
            if (leaf0.tdMedianMm ?? 0) >= frontFarDistanceMm {
                return EsperSceneGuidance(
                    kind: .subjectTooFar,
                    tone: .unobservable,
                    pillTitle: "Too Far Away",
                    actionHint: "Move closer to camera",
                    detailExplanation: "Front depth reading is borderline at this distance. Move closer for a clear 3D read.",
                    systemIconName: "arrow.down.forward.and.arrow.up.backward"
                )
            }
            return EsperSceneGuidance(
                kind: .depthUnclear,
                tone: .unobservable,
                pillTitle: "Depth Unclear",
                actionHint: "Gently shift angle or move closer",
                detailExplanation: "Front depth reading is borderline. Stay within 1–8 ft and shift slightly for a clear 3D read.",
                systemIconName: "move.3d"
            )
        }
        if status == .unobservableLowSignal || reason == "LOW_VALID_DEPTH" {
            if snapshot.imuRotMeanUrps >= rapidMotionThresholdUrps {
                return holdSteadyGuidance(
                    hint: "Keep phone still for a second",
                    detail: "The phone is moving quickly. Keep steady for a second so TrueDepth can read the scene."
                )
            }
            return EsperSceneGuidance(
                kind: .outOfDepthRange,
                tone: .unobservable,
                pillTitle: "Out of Depth Range",
                actionHint: "Stay about 1–10 ft from camera",
                detailExplanation: "Front TrueDepth works best between 15 cm and 3.5 m, away from bright direct sunlight or mirrors.",
                systemIconName: "ruler"
            )
        }
        return fallbackCheckingDepthGuidance()
    }

    private static func holdSteadyGuidance(hint: String, detail: String) -> EsperSceneGuidance {
        EsperSceneGuidance(
            kind: .holdSteady,
            tone: .unobservable,
            pillTitle: "Hold Steady",
            actionHint: hint,
            detailExplanation: detail,
            systemIconName: "hand.raised.fill"
        )
    }

    private static func fallbackCheckingDepthGuidance() -> EsperSceneGuidance {
        EsperSceneGuidance(
            kind: .checkingDepth,
            tone: .unobservable,
            pillTitle: "Checking Depth",
            actionHint: "Gently move phone around",
            detailExplanation: "Depth signal is temporarily unclear. Gently move the phone or adjust your angle.",
            systemIconName: "move.3d"
        )
    }
}
