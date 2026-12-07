import Foundation

enum CaptureModeTab: String, CaseIterable, Identifiable, Codable {
    case rearDualCam = "REAR_DUAL_CAM"
    case dualWideDepth = "DUAL_WIDE_DEPTH"
    case frontTrueDepth = "FRONT_TRUEDEPTH"

    var id: String { rawValue }

    var shortTitle: String {
        switch self {
        case .rearDualCam: return "Rear Dual"
        case .dualWideDepth: return "Apple Depth"
        case .frontTrueDepth: return "Front TD"
        }
    }
}

enum ExperimentPreset: String, CaseIterable, Identifiable, Codable {
    case e1FlatCal = "E1_FLAT_CAL"
    case e2DepthLadder = "E2_3D_LADDER"
    case e3SpoofStress = "E3_SPOOF_STRESS"
    case e4FrontTd = "E4_FRONT_TD"
    case e5Stress = "E5_STRESS"
    case free = "FREE"

    var id: String { rawValue }

    var pickerLabel: String {
        switch self {
        case .e1FlatCal: return "E1"
        case .e2DepthLadder: return "E2"
        case .e3SpoofStress: return "E3"
        case .e4FrontTd: return "E4"
        case .e5Stress: return "E5"
        case .free: return "Free"
        }
    }

    var shortTitle: String {
        switch self {
        case .e1FlatCal: return "E1 Flat"
        case .e2DepthLadder: return "E2 3D"
        case .e3SpoofStress: return "E3 Spoof"
        case .e4FrontTd: return "E4 Front"
        case .e5Stress: return "E5 Stress"
        case .free: return "Free"
        }
    }

    var checklist: [ChecklistStep] {
        switch self {
        case .e1FlatCal:
            return [
                ChecklistStep(title: "Monitor 0.6m, 0 deg, 1x, GDC ON, Static", sceneClass: .flatMonitor, distance: .d0_6m, tilt: .deg0, holdMode: .staticHold, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Monitor 0.6m, 0 deg, 1x, GDC OFF, Static", sceneClass: .flatMonitor, distance: .d0_6m, tilt: .deg0, holdMode: .staticHold, zoom: .x1, gdc: false, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Monitor 0.6m, 30 deg tilt, 1x, GDC ON, Static", sceneClass: .flatMonitor, distance: .d0_6m, tilt: .deg30, holdMode: .staticHold, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Monitor 0.6m, 45 deg tilt, 1x, GDC ON, Static", sceneClass: .flatMonitor, distance: .d0_6m, tilt: .deg45, holdMode: .staticHold, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Monitor 0.3m close, 30 deg, 0.5x, GDC ON", sceneClass: .flatMonitor, distance: .d0_3m, tilt: .deg30, holdMode: .staticHold, zoom: .x0_5, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Monitor 0.6m, 0 deg, 2x, GDC ON, Static", sceneClass: .flatMonitor, distance: .d0_6m, tilt: .deg0, holdMode: .staticHold, zoom: .x2, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Monitor 1.0m, 0 deg, 1x, GDC ON, Handheld", sceneClass: .flatMonitor, distance: .d1_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Monitor 1.0m, 30 deg, 1x, GDC ON, Handheld", sceneClass: .flatMonitor, distance: .d1_0m, tilt: .deg30, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Poster / Paper 1.0m, 0 deg, 1x, GDC ON", sceneClass: .flatPoster, distance: .d1_0m, tilt: .deg0, holdMode: .staticHold, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Monitor 0.6m, 0 deg, Apple Depth Ref", sceneClass: .flatMonitor, distance: .d0_6m, tilt: .deg0, holdMode: .staticHold, zoom: .x1, gdc: true, burst: false, motion: false, mode: .dualWideDepth),
            ]
        case .e2DepthLadder:
            return [
                ChecklistStep(title: "3D Step: FG 0.5m over BG >2m (1x, GDC ON)", sceneClass: .indoor3d, distance: .d0_6m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "3D Step: FG 1.0m over BG >3m (1x, GDC ON)", sceneClass: .indoor3d, distance: .d1_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "3D Step: FG 2.0m over BG >4m (1x, GDC ON)", sceneClass: .indoor3d, distance: .d2_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "3D Step: FG 4.0m over BG >8m (1x + Motion)", sceneClass: .indoor3d, distance: .d4_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: true, mode: .rearDualCam),
                ChecklistStep(title: "Indoor Room 0.5x Wide (1m FG, GDC ON)", sceneClass: .indoor3d, distance: .d1_0m, tilt: .deg0, holdMode: .handheld, zoom: .x0_5, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Indoor Room 2.0x Detail (1m FG, GDC ON)", sceneClass: .indoor3d, distance: .d1_0m, tilt: .deg0, holdMode: .handheld, zoom: .x2, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Indoor Low Light Room (1x, GDC ON)", sceneClass: .indoor3d, distance: .d1_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Blank Low-Texture Wall 1.0m (1x, GDC ON)", sceneClass: .blankWall, distance: .d1_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Indoor 3D Apple Depth Reference (1m)", sceneClass: .indoor3d, distance: .d1_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .dualWideDepth),
                ChecklistStep(title: "Outdoor Near Object 2-4m (1x + Motion)", sceneClass: .outdoor3d, distance: .d4_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: true, mode: .rearDualCam),
                ChecklistStep(title: "Outdoor Far Street >10m (1x + Motion)", sceneClass: .outdoor3d, distance: .d10mPlus, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: true, mode: .rearDualCam),
            ]
        case .e3SpoofStress:
            return [
                ChecklistStep(title: "Monitor Full-Frame Bezel-Free + 8x Burst", sceneClass: .flatMonitor, distance: .d0_6m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: true, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Monitor With Visible Bezel + 8x Burst", sceneClass: .flatMonitor, distance: .d1_0m, tilt: .deg30, holdMode: .handheld, zoom: .x1, gdc: true, burst: true, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Monitor Dim ~30% Brightness + 8x Burst", sceneClass: .flatMonitor, distance: .d0_6m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: true, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Real Trap: Blinds / Grid + 8x Burst", sceneClass: .trapBlinds, distance: .d1_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: true, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Real Trap: Framed Picture on Wall", sceneClass: .indoor3d, distance: .d1_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: true, motion: false, mode: .rearDualCam),
            ]
        case .e4FrontTd:
            return [
                ChecklistStep(title: "Front Selfie 0.3m (Arm's Reach)", sceneClass: .selfie3d, distance: .d0_3m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .frontTrueDepth),
                ChecklistStep(title: "Front Selfie 0.6m", sceneClass: .selfie3d, distance: .d0_6m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .frontTrueDepth),
                ChecklistStep(title: "Front Selfie 1.0m", sceneClass: .selfie3d, distance: .d1_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .frontTrueDepth),
                ChecklistStep(title: "Front Pointed at Flat Monitor 0.6m", sceneClass: .flatMonitor, distance: .d0_6m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .frontTrueDepth),
                ChecklistStep(title: "Front Pointed at Flat Monitor 1.0m, 30 deg", sceneClass: .flatMonitor, distance: .d1_0m, tilt: .deg30, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .frontTrueDepth),
            ]
        case .e5Stress:
            return [
                ChecklistStep(title: "Spoof: Monitor-on-Monitor (0.4m, 1x, sway 5cm)", sceneClass: .flatMonitor, distance: .d0_3m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: true, mode: .rearDualCam),
                ChecklistStep(title: "Spoof: Monitor-on-Monitor (0.6m, 2x, sway 5cm)", sceneClass: .flatMonitor, distance: .d0_6m, tilt: .deg0, holdMode: .handheld, zoom: .x2, gdc: true, burst: false, motion: true, mode: .rearDualCam),
                ChecklistStep(title: "Spoof: Phone/Laptop Screen (0.3m, 1x, sway 5cm)", sceneClass: .flatMonitor, distance: .d0_3m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: true, mode: .rearDualCam),
                ChecklistStep(title: "Spoof: Printed Photo / Page (0.4m, 1x, sway 5cm)", sceneClass: .printedPhoto, distance: .d0_3m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: true, mode: .rearDualCam),
                ChecklistStep(title: "Real Trap: Object/Person in front of Flat Wall (1m)", sceneClass: .indoor3d, distance: .d1_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: false, mode: .rearDualCam),
                ChecklistStep(title: "Real Outdoor Daylight 2m (1x, gentle 5-10cm sway)", sceneClass: .outdoor3d, distance: .d2_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: true, mode: .rearDualCam),
                ChecklistStep(title: "Real Outdoor Daylight 5m (1x, gentle 5-10cm sway)", sceneClass: .outdoor3d, distance: .d4_0m, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: true, mode: .rearDualCam),
                ChecklistStep(title: "Real Outdoor Daylight 15m+ (1x, gentle 10cm sway)", sceneClass: .outdoor3d, distance: .d10mPlus, tilt: .deg0, holdMode: .handheld, zoom: .x1, gdc: true, burst: false, motion: true, mode: .rearDualCam),
            ]
        case .free:
            return []
        }
    }
}

struct ChecklistStep: Identifiable, Hashable {
    let id = UUID()
    let title: String
    let sceneClass: SceneClass
    let distance: DistanceTag
    let tilt: TiltTag
    let holdMode: HoldMode
    let zoom: ZoomOption
    let gdc: Bool
    let burst: Bool
    let motion: Bool
    let mode: CaptureModeTab
}

enum SceneClass: String, CaseIterable, Identifiable, Codable {
    case flatMonitor = "FLAT_MONITOR"
    case flatPoster = "FLAT_POSTER"
    case indoor3d = "INDOOR_3D"
    case outdoor3d = "OUTDOOR_3D"
    case blankWall = "BLANK_WALL"
    case selfie3d = "SELFIE_3D"
    case trapBlinds = "TRAP_BLINDS"
    case curvedScreen = "CURVED_SCREEN"
    case printedPhoto = "PRINTED_PHOTO"

    var id: String { rawValue }

    var legacySceneLabel: String {
        switch self {
        case .flatMonitor, .flatPoster, .printedPhoto: return "FLAT_DISPLAY"
        case .curvedScreen: return "CURVED_DISPLAY"
        case .indoor3d, .selfie3d, .trapBlinds: return "REAL_INDOOR_3D"
        case .outdoor3d: return "REAL_OUTDOOR_3D"
        case .blankWall: return "BLANK_WALL"
        }
    }
}

enum DistanceTag: String, CaseIterable, Identifiable, Codable {
    case d0_3m = "0.3m"
    case d0_6m = "0.6m"
    case d1_0m = "1.0m"
    case d2_0m = "2.0m"
    case d4_0m = "4.0m"
    case d10mPlus = "10m+"
    case unknown = "unknown"

    var id: String { rawValue }
}

enum TiltTag: Int, CaseIterable, Identifiable, Codable {
    case deg0 = 0
    case deg30 = 30
    case deg45 = 45

    var id: Int { rawValue }
    var label: String { "\(rawValue)°" }
}

enum HoldMode: String, CaseIterable, Identifiable, Codable {
    case handheld = "handheld"
    case staticHold = "static"

    var id: String { rawValue }
}

enum ZoomOption: Int, CaseIterable, Identifiable, Codable {
    case x0_5 = 5
    case x1 = 10
    case x2 = 20

    var id: Int { rawValue }

    var label: String {
        switch self {
        case .x0_5: return "0.5x"
        case .x1: return "1x"
        case .x2: return "2x"
        }
    }
}

struct LabCaptureMetadata: Codable {
    var schemaVersion: Int = 2
    var bundleId: String
    var timestamp: String
    var deviceModel: String
    var captureMode: String
    var experimentId: String
    var sceneLabel: String
    var sceneClass: String
    var distanceLabel: String
    var tiltDeg: Int
    var holdMode: String
    var gdcRequested: Bool
    var notes: String

    // Rear dual-cam geometry & intrinsics (optional when Front or Apple Depth only)
    var lensPairId: Int?
    var zoomD10: Int?
    var shadowResTier: Int?
    var primaryDeviceType: String?
    var shadowDeviceType: String?
    var primaryWidth: Int?
    var primaryHeight: Int?
    var primaryStride: Int?
    var shadowWidth: Int?
    var shadowHeight: Int?
    var shadowStride: Int?
    var primaryGdcSupported: Bool?
    var shadowGdcSupported: Bool?
    var primaryGdcEnabled: Bool?
    var shadowGdcEnabled: Bool?
    var primaryIntrinsicsFromAttachment: Bool?
    var shadowIntrinsicsFromAttachment: Bool?
    var kPrimary: [Double]?
    var kShadow: [Double]?
    var rRowMajor: [Double]?
    var tMeters: [Double]?
    var extrinsicRawHex: String?
    var pairSkewUs: Int?
    var primaryLensPosition: Float?
    var shadowLensPosition: Float?
    var primaryExposureUs: Int?
    var shadowExposureUs: Int?
    var primaryIso: Float?
    var shadowIso: Float?
    var ambientEvMilli: Int?

    // IMU summary around shutter
    var imuSampleCount: Int
    var imuRotMeanUrps: Int
    var imuExcessSkewUs: Int

    // 8-frame short-shutter burst metadata
    var burstCount: Int?
    var burstWidth: Int?
    var burstHeight: Int?
    var burstStride: Int?
    var burstExposureUs: [Int]?
    var burstHostUs: [Int64]?
    var burstPtsUs: [Int64]?

    // 0.5s micro-motion frames metadata
    var motionFrameCount: Int?
    var motionWidth: Int?
    var motionHeight: Int?
    var motionPtsUs: [Int64]?

    // Front TrueDepth metadata
    var depthWidth: Int?
    var depthHeight: Int?
    var depthStrideElems: Int?
    var kTd: [Double]?
    var distortionCenterX: Double?
    var distortionCenterY: Double?
    var inverseLensDistortionLut: [Double]?
    var tdAccuracyAbs: Bool?
    var tdIsFiltered: Bool?
    var tdQualityHigh: Bool?
    var depthSkewUs: Int?

    // Apple Dual-Wide AVDepthData & AVCameraCalibrationData reference
    var appleDepthWidth: Int?
    var appleDepthHeight: Int?
    var appleDepthPixelFormat: String?
    var appleDepthAccuracyAbs: Bool?
    var appleDepthIsFiltered: Bool?
    var appleDepthQualityHigh: Bool?
    var wideCalibrationIntrinsics: [Double]?
    var wideCalibrationDistortionCenter: [Double]?
    var wideCalibrationLut: [Double]?
    var wideCalibrationInverseLut: [Double]?
}

struct CapturedBundleSummary: Identifiable {
    let id: String
    let bundleDir: URL
    let previewURL: URL
    let timestamp: String
    let experimentId: String
    let sceneClass: String
    let distanceLabel: String
    let captureMode: String
    let zoomD10: Int
    let pairSkewUs: Int
    let burstCount: Int
    let primaryGdcEnabled: Bool
}
