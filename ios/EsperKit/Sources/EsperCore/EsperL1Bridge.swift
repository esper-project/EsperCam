import Foundation
#if os(iOS) || os(macOS) || os(tvOS) || os(watchOS)
import Darwin
#endif
#if canImport(CoreVideo)
import CoreVideo
#endif
#if canImport(AVFoundation)
import AVFoundation
#endif
#if canImport(simd)
import simd
#endif
#if canImport(esper_ffiFFI)
import esper_ffiFFI
#endif

/// Physical camera position on the device.
public enum CameraPosition: String, Codable, Equatable, Hashable, Sendable {
    case back = "BACK"
    case front = "FRONT"
}

/// Physical constituent optical lens identifier.
public enum LensType: String, Codable, Equatable, Hashable, Sendable {
    case wide = "WIDE"
    case ultraWide = "ULTRA_WIDE"
    case telephoto = "TELEPHOTO"
    case unknown = "UNKNOWN"
}

/// Normative Layer 1 capture status enum (`0..=6`).
public enum EsperCaptureStatus: UInt8, Codable, Equatable, Hashable, Sendable {
    case valid = 0
    case unavailableHardware = 1
    case unsupportedCaptureMode = 2
    case sensorBlockedOrDropped = 3
    case clockSkewExceeded = 4
    case unobservableLowSignal = 5
    case calibrationViolation = 6

    public var label: String {
        switch self {
        case .valid: return "VALID"
        case .unavailableHardware: return "UNAVAILABLE_HARDWARE"
        case .unsupportedCaptureMode: return "UNSUPPORTED_CAPTURE_MODE"
        case .sensorBlockedOrDropped: return "SENSOR_BLOCKED_OR_DROPPED"
        case .clockSkewExceeded: return "CLOCK_SKEW_EXCEEDED"
        case .unobservableLowSignal: return "UNOBSERVABLE_LOW_SIGNAL"
        case .calibrationViolation: return "CALIBRATION_VIOLATION"
        }
    }

    public init(code: UInt8?) {
        self = code.flatMap(EsperCaptureStatus.init(rawValue:)) ?? .unavailableHardware
    }
}

/// Signed `6x4` tile state enum (`0 = UNOBSERVABLE`, `1 = PLANAR`, `2 = DEPTH_STEP`).
public enum EsperTileState: UInt8, Codable, Equatable, Hashable, Sendable {
    case unobservable = 0
    case planar = 1
    case depthStep = 2

    public init(code: UInt8) {
        self = EsperTileState(rawValue: code) ?? .unobservable
    }
}

/// Rear MultiCam Primary/Shadow lens pair identifier stored in Leaf 0 `flags`.
public enum EsperLensPairId: UInt8, Codable, Equatable, Hashable, Sendable {
    case uwW = 0
    case wUw = 1
    case teleW = 2
    case none = 7

    public var label: String {
        switch self {
        case .uwW: return "UW_W"
        case .wUw: return "W_UW"
        case .teleW: return "TELE_W"
        case .none: return "NONE"
        }
    }
}

/// Calibrated pinhole camera intrinsics in native pixel coordinates.
public struct EsperL1Intrinsics: Equatable, Hashable, Sendable {
    public let fx: Double
    public let fy: Double
    public let cx: Double
    public let cy: Double

    public static let zero = EsperL1Intrinsics(fx: 0, fy: 0, cx: 0, cy: 0)

    public init(fx: Double, fy: Double, cx: Double, cy: Double) {
        self.fx = fx
        self.fy = fy
        self.cx = cx
        self.cy = cy
    }

    /// Scales pinhole intrinsics calibrated at `(refW, refH)` into `(dstW, dstH)` pixels.
    public func scaled(
        fromReferenceWidth refW: Double,
        referenceHeight refH: Double,
        toWidth dstW: Double,
        height dstH: Double
    ) -> EsperL1Intrinsics {
        guard fx.isFinite, fy.isFinite, cx.isFinite, cy.isFinite else {
            return .zero
        }
        guard refW.isFinite, refH.isFinite, dstW.isFinite, dstH.isFinite,
              refW > 0, refH > 0, dstW > 0, dstH > 0 else {
            return self
        }
        let sx = dstW / refW
        let sy = dstH / refH
        return EsperL1Intrinsics(
            fx: fx * sx,
            fy: fy * sy,
            cx: cx * sx,
            cy: cy * sy
        )
    }

    #if canImport(simd)
    /// Converts Apple column-major `matrix_float3x3` intrinsics (`AVCameraCalibrationData.intrinsicMatrix`
    /// or `kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix`).
    public init(simdMatrix m: simd_float3x3) {
        self.fx = Double(m.columns.0.x)
        self.fy = Double(m.columns.1.y)
        self.cx = Double(m.columns.2.x)
        self.cy = Double(m.columns.2.y)
    }
    #endif

    #if canImport(AVFoundation) && canImport(simd)
    /// Extracts pinhole intrinsics from `AVCameraCalibrationData` scaled from
    /// `intrinsicMatrixReferenceDimensions` to `(depthWidth, depthHeight)`.
    @available(macOS 10.13, iOS 11.0, *)
    public static func from(
        calibrationData: AVCameraCalibrationData,
        depthWidth: Int,
        depthHeight: Int
    ) -> EsperL1Intrinsics {
        let base = EsperL1Intrinsics(simdMatrix: calibrationData.intrinsicMatrix)
        let ref = calibrationData.intrinsicMatrixReferenceDimensions
        return base.scaled(
            fromReferenceWidth: Double(ref.width),
            referenceHeight: Double(ref.height),
            toWidth: Double(depthWidth),
            height: Double(depthHeight)
        )
    }
    #endif
}

/// Rigid extrinsics mapping Primary coordinates into Shadow coordinates (`X_s = R * X_p + t`).
public struct EsperL1Extrinsics: Equatable, Hashable, Sendable {
    public let rRowMajor: [Double]
    public let tMeters: [Double]

    public static let identity = EsperL1Extrinsics(
        rRowMajor: [1, 0, 0, 0, 1, 0, 0, 0, 1],
        tMeters: [0, 0, 0]
    )

    public init(rRowMajor: [Double], tMeters: [Double]) {
        self.rRowMajor = rRowMajor.count == 9 ? rRowMajor : [1, 0, 0, 0, 1, 0, 0, 0, 1]
        self.tMeters = tMeters.count == 3 ? tMeters : [0, 0, 0]
    }

    #if canImport(simd)
    /// Decodes `AVCaptureDevice.extrinsicMatrix(from:to:)` (`matrix_float4x3`, column-major).
    public init?(extrinsicData data: Data) {
        if data.count >= MemoryLayout<matrix_float4x3>.size {
            let m: matrix_float4x3 = data.withUnsafeBytes { raw in
                raw.loadUnaligned(as: matrix_float4x3.self)
            }
            let r = [
                Double(m.columns.0.x), Double(m.columns.1.x), Double(m.columns.2.x),
                Double(m.columns.0.y), Double(m.columns.1.y), Double(m.columns.2.y),
                Double(m.columns.0.z), Double(m.columns.1.z), Double(m.columns.2.z),
            ]
            // Apple's AVCaptureDevice.extrinsicMatrix(from:to:) stores translation in millimeters;
            // Esper C-ABI expects meters (`t_meters`).
            let t = [Double(m.columns.3.x) * 0.001, Double(m.columns.3.y) * 0.001, Double(m.columns.3.z) * 0.001]
            guard r.allSatisfy(\.isFinite), t.allSatisfy(\.isFinite) else {
                return nil
            }
            self.rRowMajor = r
            self.tMeters = t
            return
        }
        guard data.count >= 48 else { return nil }
        let floats: [Double] = data.withUnsafeBytes { raw in
            (0..<12).map { idx in
                Double(raw.loadUnaligned(fromByteOffset: idx * 4, as: Float.self))
            }
        }
        guard floats.allSatisfy(\.isFinite) else { return nil }
        self.rRowMajor = [
            floats[0], floats[3], floats[6],
            floats[1], floats[4], floats[7],
            floats[2], floats[5], floats[8],
        ]
        self.tMeters = [floats[9] * 0.001, floats[10] * 0.001, floats[11] * 0.001]
    }
    #endif
}

/// Per-device Wide (`1x`) camera inverse distortion LUT (`AVCameraCalibrationData`),
/// queried once at startup via `AVCaptureDevice.builtInDualWideCamera` and persisted locally.
public struct EsperWideInverseLut: Codable, Equatable, Hashable, Sendable {
    public let deviceModel: String
    public let lut: [Float]
    public let centerX: Double
    public let centerY: Double
    public let refW: Double
    public let refH: Double

    public init(
        deviceModel: String,
        lut: [Float],
        centerX: Double,
        centerY: Double,
        refW: Double,
        refH: Double
    ) {
        self.deviceModel = deviceModel
        self.lut = lut
        self.centerX = centerX
        self.centerY = centerY
        self.refW = refW
        self.refH = refH
    }

    private static func cacheKey(deviceModel: String) -> String {
        "esper.l1.wide_inverse_lut.v1.\(deviceModel)"
    }

    private static func probedKey(deviceModel: String) -> String {
        "esper.l1.wide_inverse_lut.probed.v1.\(deviceModel)"
    }

    public static func loadCached(deviceModel: String = EsperDeviceModel.currentIdentifier()) -> EsperWideInverseLut? {
        guard let data = UserDefaults.standard.data(forKey: cacheKey(deviceModel: deviceModel)) else {
            return nil
        }
        guard let decoded = try? JSONDecoder().decode(EsperWideInverseLut.self, from: data),
              decoded.deviceModel == deviceModel,
              decoded.lut.count >= 2,
              decoded.lut.allSatisfy(\.isFinite),
              decoded.refW > 0, decoded.refH > 0,
              decoded.centerX.isFinite, decoded.centerY.isFinite else {
            return nil
        }
        return decoded
    }

    public static func save(_ lut: EsperWideInverseLut) {
        if let data = try? JSONEncoder().encode(lut) {
            UserDefaults.standard.set(data, forKey: cacheKey(deviceModel: lut.deviceModel))
            UserDefaults.standard.set(true, forKey: probedKey(deviceModel: lut.deviceModel))
        }
    }

    public static func wasProbed(deviceModel: String = EsperDeviceModel.currentIdentifier()) -> Bool {
        UserDefaults.standard.bool(forKey: probedKey(deviceModel: deviceModel))
    }

    public static func markProbed(deviceModel: String = EsperDeviceModel.currentIdentifier()) {
        UserDefaults.standard.set(true, forKey: probedKey(deviceModel: deviceModel))
    }
}

/// IMU summary computed over one Layer 1 capture window (`1.0 s`).
public struct EsperImuWindowMetrics: Equatable, Sendable {
    public let hardwareAvailable: Bool
    public let samplesPresent: Bool
    public let sampleCount: Int
    public let meanRotUrps: UInt32
    public let maxExcessSkewUs: UInt32

    public static let unavailable = EsperImuWindowMetrics(
        hardwareAvailable: false,
        samplesPresent: false,
        sampleCount: 0,
        meanRotUrps: 0,
        maxExcessSkewUs: 0
    )

    public init(
        hardwareAvailable: Bool,
        samplesPresent: Bool,
        sampleCount: Int,
        meanRotUrps: UInt32,
        maxExcessSkewUs: UInt32
    ) {
        self.hardwareAvailable = hardwareAvailable
        self.samplesPresent = samplesPresent
        self.sampleCount = sampleCount
        self.meanRotUrps = meanRotUrps
        self.maxExcessSkewUs = maxExcessSkewUs
    }
}

/// Thread-safe snapshot of CoreMotion stream startup readiness for window-anchor alignment.
public struct EsperImuWarmupSnapshot: Equatable, Sendable {
    public let hardwareAvailable: Bool
    public let streamStartedHostUs: UInt64
    public let firstSampleHostUs: UInt64?

    public init(
        hardwareAvailable: Bool,
        streamStartedHostUs: UInt64,
        firstSampleHostUs: UInt64?
    ) {
        self.hardwareAvailable = hardwareAvailable
        self.streamStartedHostUs = streamStartedHostUs
        self.firstSampleHostUs = firstSampleHostUs
    }
}

/// Formats a captured `[T_min, T_max]` proof window for compact, unambiguous local display.
public enum EsperTimeWindowFormatter {
    public static func formatCapturedWindow(
        tMinMillis: UInt64?,
        tMaxMillis: UInt64?,
        locale: Locale = .autoupdatingCurrent,
        timeZone: TimeZone = .autoupdatingCurrent
    ) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.locale = locale
        calendar.timeZone = timeZone

        let fullFormatter = DateFormatter()
        fullFormatter.locale = locale
        fullFormatter.timeZone = timeZone
        fullFormatter.dateStyle = .medium
        fullFormatter.timeStyle = .short

        guard let tMin = tMinMillis, tMin > 0 else {
            if let tMax = tMaxMillis, tMax > 0 {
                let end = Date(timeIntervalSince1970: TimeInterval(tMax) / 1000.0)
                return fullFormatter.string(from: end)
            }
            return "Time unavailable"
        }

        let start = Date(timeIntervalSince1970: TimeInterval(tMin) / 1000.0)
        guard let tMax = tMaxMillis, tMax > tMin, (tMax - tMin) > 60_000 else {
            return fullFormatter.string(from: start)
        }

        let end = Date(timeIntervalSince1970: TimeInterval(tMax) / 1000.0)
        if calendar.isDate(start, inSameDayAs: end) {
            let timeFormatter = DateFormatter()
            timeFormatter.locale = locale
            timeFormatter.timeZone = timeZone
            timeFormatter.dateStyle = .none
            timeFormatter.timeStyle = .short
            return "\(fullFormatter.string(from: start)) – \(timeFormatter.string(from: end))"
        }

        if calendar.component(.year, from: start) == calendar.component(.year, from: end) {
            let dayTimeFormatter = DateFormatter()
            dayTimeFormatter.locale = locale
            dayTimeFormatter.timeZone = timeZone
            dayTimeFormatter.setLocalizedDateFormatFromTemplate("dMMMjm")
            return "\(dayTimeFormatter.string(from: start)) – \(fullFormatter.string(from: end))"
        }

        return "\(fullFormatter.string(from: start)) – \(fullFormatter.string(from: end))"
    }
}

/// Result returned by C-ABI `esper_l1_evaluate_leaf0`.
public struct EsperL1EvalResult: Equatable, Hashable, Sendable {
    public let verdictCode: UInt8
    public let facingCode: UInt8
    public let captureStatusCode: UInt8
    public let pNonplanarBp: UInt16
    public let centerPNonplanarBp: UInt16
    public let epiOkPct: UInt8
    public let tilesPlanar: UInt8
    public let tilesDepthStep: UInt8
    public let tilesUnobservable: UInt8
    public let tileMap6x4: [UInt8]

    public var verdictLabel: String {
        switch verdictCode {
        case 0: return "3D_VERIFIED"
        case 1: return "PLANAR_CONSISTENT"
        case 2: return "INCONCLUSIVE"
        default: return "TELEMETRY_ABSENT"
        }
    }

    public var facingLabel: String {
        facingCode == 1 ? "FRONT" : "REAR"
    }

    public var captureStatus: EsperCaptureStatus {
        EsperCaptureStatus(code: captureStatusCode)
    }

    public init(
        verdictCode: UInt8,
        facingCode: UInt8,
        captureStatusCode: UInt8,
        pNonplanarBp: UInt16,
        centerPNonplanarBp: UInt16,
        epiOkPct: UInt8,
        tilesPlanar: UInt8,
        tilesDepthStep: UInt8,
        tilesUnobservable: UInt8,
        tileMap6x4: [UInt8]
    ) {
        self.verdictCode = verdictCode
        self.facingCode = facingCode
        self.captureStatusCode = captureStatusCode
        self.pNonplanarBp = pNonplanarBp
        self.centerPNonplanarBp = centerPNonplanarBp
        self.epiOkPct = epiOkPct
        self.tilesPlanar = tilesPlanar
        self.tilesDepthStep = tilesDepthStep
        self.tilesUnobservable = tilesUnobservable
        self.tileMap6x4 = tileMap6x4
    }
}

/// Hardware device model identifier utilities.
public enum EsperDeviceModel {
    /// Returns the Darwin machine identifier (`utsname().machine`, e.g., `"iPhone17,1"`).
    public static func currentIdentifier() -> String {
        #if os(iOS) || os(macOS) || os(tvOS) || os(watchOS)
        var sysinfo = utsname()
        uname(&sysinfo)
        let machine = sysinfo.machine
        let size = MemoryLayout.size(ofValue: machine)
        let identifier = withUnsafePointer(to: machine) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: size) {
                String(cString: $0)
            }
        }
        return identifier.isEmpty ? "UnknownDevice" : identifier
        #else
        return "UnknownDevice"
        #endif
    }

    /// Maps known Darwin hardware identifiers (e.g., `"iPhone15,4"`) to friendly Apple names.
    /// Unknown or future identifiers are returned verbatim rather than guessed.
    public static func marketingName(for identifier: String) -> String {
        let trimmed = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != "UnknownDevice" else {
            return "Unknown Device"
        }
        switch trimmed {
        case "iPhone11,2": return "iPhone XS"
        case "iPhone11,4", "iPhone11,6": return "iPhone XS Max"
        case "iPhone11,8": return "iPhone XR"
        case "iPhone12,1": return "iPhone 11"
        case "iPhone12,3": return "iPhone 11 Pro"
        case "iPhone12,5": return "iPhone 11 Pro Max"
        case "iPhone12,8": return "iPhone SE (2nd gen)"
        case "iPhone13,1": return "iPhone 12 mini"
        case "iPhone13,2": return "iPhone 12"
        case "iPhone13,3": return "iPhone 12 Pro"
        case "iPhone13,4": return "iPhone 12 Pro Max"
        case "iPhone14,2": return "iPhone 13 Pro"
        case "iPhone14,3": return "iPhone 13 Pro Max"
        case "iPhone14,4": return "iPhone 13 mini"
        case "iPhone14,5": return "iPhone 13"
        case "iPhone14,6": return "iPhone SE (3rd gen)"
        case "iPhone14,7": return "iPhone 14"
        case "iPhone14,8": return "iPhone 14 Plus"
        case "iPhone15,2": return "iPhone 14 Pro"
        case "iPhone15,3": return "iPhone 14 Pro Max"
        case "iPhone15,4": return "iPhone 15"
        case "iPhone15,5": return "iPhone 15 Plus"
        case "iPhone16,1": return "iPhone 15 Pro"
        case "iPhone16,2": return "iPhone 15 Pro Max"
        case "iPhone17,1": return "iPhone 16 Pro"
        case "iPhone17,2": return "iPhone 16 Pro Max"
        case "iPhone17,3": return "iPhone 16"
        case "iPhone17,4": return "iPhone 16 Plus"
        case "iPhone17,5": return "iPhone 16e"
        case "iPhone18,1": return "iPhone 17 Pro"
        case "iPhone18,2": return "iPhone 17 Pro Max"
        case "iPhone18,3": return "iPhone 17"
        case "iPhone18,4": return "iPhone Air"
        case "x86_64", "arm64": return "iOS Simulator"
        default: return trimmed
        }
    }
}

/// Direct C-ABI FFI bridge for synchronous Layer 1 Photo processing without intermediate pixel copies.
public enum EsperL1Bridge {
    /// Strict RFC 8949 Leaf 0 byte ceiling (`<= 128` bytes, carrying signed `6x4` tile map).
    public static let maxLeaf0Bytes: Int = 128

    /// Decodes `AVCameraCalibrationData.inverseLensDistortionLookupTable` floats (`2..=256`).
    public static func decodeInverseDistortionFloats(lutData: Data?) -> [Float]? {
        guard let lutData,
              !lutData.isEmpty,
              lutData.count % MemoryLayout<Float>.size == 0 else {
            return nil
        }
        let count = lutData.count / MemoryLayout<Float>.size
        guard (2...256).contains(count) else {
            return nil
        }
        let floats: [Float] = lutData.withUnsafeBytes { raw in
            (0..<count).map { idx in
                raw.loadUnaligned(fromByteOffset: idx * MemoryLayout<Float>.size, as: Float.self)
            }
        }
        guard floats.allSatisfy(\.isFinite) else {
            return nil
        }
        return floats
    }

    /// Parses `AVCameraCalibrationData.inverseLensDistortionLookupTable` and scales `lensDistortionCenter`
    /// from `(refWidth, refHeight)` into `(depthWidth, depthHeight)` TrueDepth pixel coordinates.
    public static func extractInverseLensDistortion(
        lutData: Data?,
        distortionCenterX: Double,
        distortionCenterY: Double,
        refWidth: Double,
        refHeight: Double,
        depthWidth: Int,
        depthHeight: Int
    ) -> (lut: [Float], centerX: Double, centerY: Double)? {
        guard depthWidth >= 16,
              depthHeight >= 16,
              refWidth.isFinite, refHeight.isFinite, refWidth > 0, refHeight > 0,
              distortionCenterX.isFinite, distortionCenterY.isFinite,
              let floats = decodeInverseDistortionFloats(lutData: lutData) else {
            return nil
        }
        let scaledX = distortionCenterX * (Double(depthWidth) / refWidth)
        let scaledY = distortionCenterY * (Double(depthHeight) / refHeight)
        guard scaledX >= 1.0, scaledX <= Double(depthWidth - 1),
              scaledY >= 1.0, scaledY <= Double(depthHeight - 1) else {
            return nil
        }
        return (floats, scaledX, scaledY)
    }

    /// Executes deterministic Stage 3 Rear MultiCam Photo analysis over raw luminance byte planes.
    public static func processRearPhoto(
        captureUs: UInt64,
        lensPairId: EsperLensPairId,
        zoomD10: UInt8,
        hardwareMultiCamAvailable: Bool,
        multiCamSupportedMode: Bool,
        shadowSensorDropped: Bool,
        primaryGdcEnabled: Bool,
        shadowGdcEnabled: Bool,
        imuMetrics: EsperImuWindowMetrics,
        pairSkewUs: UInt32,
        primaryY: Data?,
        primaryWidth: Int,
        primaryHeight: Int,
        primaryStride: Int,
        shadowY: Data?,
        shadowWidth: Int,
        shadowHeight: Int,
        shadowStride: Int,
        kPrimary: EsperL1Intrinsics,
        kShadow: EsperL1Intrinsics,
        extrinsics: EsperL1Extrinsics,
        wideInverseLut: EsperWideInverseLut? = nil
    ) -> Data? {
        #if canImport(esper_ffiFFI)
        let pData = primaryY ?? Data()
        let sData = shadowY ?? Data()
        let lutBacking = wideInverseLut?.lut ?? []
        var outBuf = [UInt8](repeating: 0, count: maxLeaf0Bytes)

        let rc: Int32 = pData.withUnsafeBytes { pRaw in
            sData.withUnsafeBytes { sRaw in
                lutBacking.withUnsafeBufferPointer { lutBuf in
                    let pPtr = pData.isEmpty ? nil : pRaw.bindMemory(to: UInt8.self).baseAddress
                    let sPtr = sData.isEmpty ? nil : sRaw.bindMemory(to: UInt8.self).baseAddress
                    let hasValidLut = (wideInverseLut != nil && lutBacking.count >= 2)
                    let lutPtr = hasValidLut ? lutBuf.baseAddress : nil
                    let lutLen = hasValidLut ? UInt32(lutBacking.count) : 0

                    var cInput = EsperRearPhotoInput(
                        capture_us: captureUs,
                        lens_pair_id: lensPairId.rawValue,
                        zoom_d10: zoomD10,
                        hardware_multi_cam_available: hardwareMultiCamAvailable,
                        multi_cam_supported_mode: multiCamSupportedMode,
                        shadow_sensor_dropped: shadowSensorDropped,
                        primary_gdc_enabled: primaryGdcEnabled,
                        shadow_gdc_enabled: shadowGdcEnabled,
                        imu_hardware_available: imuMetrics.hardwareAvailable,
                        imu_samples_present: imuMetrics.samplesPresent,
                        pair_skew_us: pairSkewUs,
                        imu_excess_skew_us: imuMetrics.maxExcessSkewUs,
                        primary_y: pPtr,
                        primary_w: pPtr != nil ? UInt32(max(0, primaryWidth)) : 0,
                        primary_h: pPtr != nil ? UInt32(max(0, primaryHeight)) : 0,
                        primary_stride: pPtr != nil ? UInt32(max(0, primaryStride)) : 0,
                        shadow_y: sPtr,
                        shadow_w: sPtr != nil ? UInt32(max(0, shadowWidth)) : 0,
                        shadow_h: sPtr != nil ? UInt32(max(0, shadowHeight)) : 0,
                        shadow_stride: sPtr != nil ? UInt32(max(0, shadowStride)) : 0,
                        k_p: cIntrinsics(kPrimary),
                        k_s: cIntrinsics(kShadow),
                        extrinsics: cExtrinsics(extrinsics),
                        wide_inverse_lut: lutPtr,
                        wide_inverse_lut_len: lutLen,
                        wide_distortion_center_x: wideInverseLut?.centerX ?? 0.0,
                        wide_distortion_center_y: wideInverseLut?.centerY ?? 0.0,
                        wide_lut_ref_w: wideInverseLut?.refW ?? 0.0,
                        wide_lut_ref_h: wideInverseLut?.refH ?? 0.0
                    )
                    return outBuf.withUnsafeMutableBufferPointer { outPtr in
                        esper_l1_process_rear_photo(&cInput, outPtr.baseAddress, UInt32(outPtr.count))
                    }
                }
            }
        }
        guard rc > 0, rc <= Int32(maxLeaf0Bytes) else {
            return nil
        }
        return Data(outBuf.prefix(Int(rc)))
        #else
        return nil
        #endif
    }

    /// Executes Front TrueDepth Photo analysis from an already-copied `Data` DepthFloat16 buffer.
    public static func processFrontPhotoData(
        captureUs: UInt64,
        trueDepthAvailable: Bool,
        trueDepthSupportedMode: Bool,
        trueDepthDropped: Bool,
        imuMetrics: EsperImuWindowMetrics,
        tdIsFiltered: Bool,
        tdAccuracyAbs: Bool,
        tdQualityHigh: Bool,
        depthSkewUs: UInt32,
        depthF16Data: Data?,
        depthWidth: Int,
        depthHeight: Int,
        depthStrideElems: Int,
        kDepth: EsperL1Intrinsics,
        inverseLensDistortionLut: [Float]? = nil,
        distortionCenter: (x: Double, y: Double)? = nil
    ) -> Data? {
        #if canImport(esper_ffiFFI)
        let bytes = depthF16Data ?? Data()
        let requiredBytes = depthHeight > 0 && depthStrideElems >= depthWidth
            ? ((depthHeight - 1) * depthStrideElems + depthWidth) * MemoryLayout<UInt16>.size
            : 0

        guard !bytes.isEmpty, requiredBytes > 0, bytes.count >= requiredBytes else {
            return invokeFrontPhotoCAbi(
                captureUs: captureUs,
                trueDepthAvailable: trueDepthAvailable,
                trueDepthSupportedMode: trueDepthSupportedMode,
                trueDepthDropped: trueDepthDropped,
                imuMetrics: imuMetrics,
                tdIsFiltered: tdIsFiltered,
                tdAccuracyAbs: tdAccuracyAbs,
                tdQualityHigh: tdQualityHigh,
                depthSkewUs: depthSkewUs,
                depthPtr: nil,
                depthWidth: 0,
                depthHeight: 0,
                depthStrideElems: 0,
                kDepth: kDepth,
                inverseLensDistortionLut: inverseLensDistortionLut,
                distortionCenter: distortionCenter
            )
        }

        // Guarantee 2-byte alignment even if caller sliced Data at an odd offset.
        let aligned: Data = bytes.withUnsafeBytes { raw in
            if let addr = raw.baseAddress, Int(bitPattern: addr) % MemoryLayout<UInt16>.alignment == 0 {
                return bytes
            }
            return Data(bytes)
        }

        return aligned.withUnsafeBytes { raw in
            guard let base = raw.baseAddress,
                  Int(bitPattern: base) % MemoryLayout<UInt16>.alignment == 0 else {
                return nil
            }
            let ptr = base.assumingMemoryBound(to: UInt16.self)
            return invokeFrontPhotoCAbi(
                captureUs: captureUs,
                trueDepthAvailable: trueDepthAvailable,
                trueDepthSupportedMode: trueDepthSupportedMode,
                trueDepthDropped: trueDepthDropped,
                imuMetrics: imuMetrics,
                tdIsFiltered: tdIsFiltered,
                tdAccuracyAbs: tdAccuracyAbs,
                tdQualityHigh: tdQualityHigh,
                depthSkewUs: depthSkewUs,
                depthPtr: ptr,
                depthWidth: UInt32(depthWidth),
                depthHeight: UInt32(depthHeight),
                depthStrideElems: UInt32(depthStrideElems),
                kDepth: kDepth,
                inverseLensDistortionLut: inverseLensDistortionLut,
                distortionCenter: distortionCenter
            )
        }
        #else
        return nil
        #endif
    }

    /// Executes Front TrueDepth Photo analysis from an already-bound `[UInt16]` depth buffer.
    public static func processFrontPhoto(
        captureUs: UInt64,
        trueDepthAvailable: Bool,
        trueDepthSupportedMode: Bool,
        trueDepthDropped: Bool,
        imuMetrics: EsperImuWindowMetrics,
        tdIsFiltered: Bool,
        tdAccuracyAbs: Bool,
        tdQualityHigh: Bool,
        depthSkewUs: UInt32,
        depthF16: [UInt16]?,
        depthWidth: Int,
        depthHeight: Int,
        depthStrideElems: Int,
        kDepth: EsperL1Intrinsics,
        inverseLensDistortionLut: [Float]? = nil,
        distortionCenter: (x: Double, y: Double)? = nil
    ) -> Data? {
        #if canImport(esper_ffiFFI)
        let depthArray = depthF16 ?? []
        return depthArray.withUnsafeBufferPointer { depthBuf in
            let hasDepth = !depthArray.isEmpty && depthWidth > 0 && depthHeight > 0 && depthStrideElems >= depthWidth
            let depthPtr = hasDepth ? depthBuf.baseAddress : nil
            return invokeFrontPhotoCAbi(
                captureUs: captureUs,
                trueDepthAvailable: trueDepthAvailable,
                trueDepthSupportedMode: trueDepthSupportedMode,
                trueDepthDropped: trueDepthDropped,
                imuMetrics: imuMetrics,
                tdIsFiltered: tdIsFiltered,
                tdAccuracyAbs: tdAccuracyAbs,
                tdQualityHigh: tdQualityHigh,
                depthSkewUs: depthSkewUs,
                depthPtr: depthPtr,
                depthWidth: hasDepth ? UInt32(depthWidth) : 0,
                depthHeight: hasDepth ? UInt32(depthHeight) : 0,
                depthStrideElems: hasDepth ? UInt32(depthStrideElems) : 0,
                kDepth: kDepth,
                inverseLensDistortionLut: inverseLensDistortionLut,
                distortionCenter: distortionCenter
            )
        }
        #else
        return nil
        #endif
    }

    #if canImport(CoreVideo)
    /// Zero-copy CVPixelBuffer `DepthFloat16` overload locking only for the duration of the FFI call.
    public static func processFrontPhotoBuffer(
        captureUs: UInt64,
        trueDepthAvailable: Bool,
        trueDepthSupportedMode: Bool,
        trueDepthDropped: Bool,
        imuMetrics: EsperImuWindowMetrics,
        tdIsFiltered: Bool,
        tdAccuracyAbs: Bool,
        tdQualityHigh: Bool,
        depthSkewUs: UInt32,
        depthPixelBuffer: CVPixelBuffer?,
        kDepth: EsperL1Intrinsics,
        inverseLensDistortionLut: [Float]? = nil,
        distortionCenter: (x: Double, y: Double)? = nil
    ) -> Data? {
        #if canImport(esper_ffiFFI)
        var locked = false
        if let pb = depthPixelBuffer {
            guard CVPixelBufferLockBaseAddress(pb, .readOnly) == kCVReturnSuccess else {
                return nil
            }
            locked = true
        }
        defer {
            if locked, let pb = depthPixelBuffer {
                CVPixelBufferUnlockBaseAddress(pb, .readOnly)
            }
        }

        var depthPtr: UnsafePointer<UInt16>?
        var depthW: UInt32 = 0
        var depthH: UInt32 = 0
        var depthStrideElems: UInt32 = 0
        if let pb = depthPixelBuffer,
           CVPixelBufferGetPixelFormatType(pb) == kCVPixelFormatType_DepthFloat16,
           let raw = CVPixelBufferGetBaseAddress(pb) {
            let w = CVPixelBufferGetWidth(pb)
            let h = CVPixelBufferGetHeight(pb)
            let bytesPerRow = CVPixelBufferGetBytesPerRow(pb)
            let strideElems = bytesPerRow / 2
            if Int(bitPattern: raw) % 2 == 0, w > 0, h > 0, strideElems >= w {
                depthPtr = UnsafePointer<UInt16>(raw.assumingMemoryBound(to: UInt16.self))
                depthW = UInt32(w)
                depthH = UInt32(h)
                depthStrideElems = UInt32(strideElems)
            }
        }

        return invokeFrontPhotoCAbi(
            captureUs: captureUs,
            trueDepthAvailable: trueDepthAvailable,
            trueDepthSupportedMode: trueDepthSupportedMode,
            trueDepthDropped: trueDepthDropped,
            imuMetrics: imuMetrics,
            tdIsFiltered: tdIsFiltered,
            tdAccuracyAbs: tdAccuracyAbs,
            tdQualityHigh: tdQualityHigh,
            depthSkewUs: depthSkewUs,
            depthPtr: depthPtr,
            depthWidth: depthW,
            depthHeight: depthH,
            depthStrideElems: depthStrideElems,
            kDepth: kDepth,
            inverseLensDistortionLut: inverseLensDistortionLut,
            distortionCenter: distortionCenter
        )
        #else
        return nil
        #endif
    }
    #endif

    /// Evaluates a canonical Leaf 0 CBOR blob via the C-ABI evaluator.
    public static func evaluateLeaf0(_ leaf0Cbor: Data) -> EsperL1EvalResult? {
        #if canImport(esper_ffiFFI)
        guard !leaf0Cbor.isEmpty, leaf0Cbor.count <= maxLeaf0Bytes else {
            return nil
        }
        var cEval = EsperEvalResult()
        let rc: Int32 = leaf0Cbor.withUnsafeBytes { cborRaw in
            let ptr = cborRaw.bindMemory(to: UInt8.self).baseAddress
            return esper_l1_evaluate_leaf0(ptr, leaf0Cbor.count, &cEval)
        }
        guard rc == 0 else {
            return nil
        }
        let tileMap: [UInt8] = withUnsafeBytes(of: cEval.tile_map_6x4) { raw in
            Array(raw.bindMemory(to: UInt8.self).prefix(24))
        }
        return EsperL1EvalResult(
            verdictCode: cEval.verdict_code,
            facingCode: cEval.facing_code,
            captureStatusCode: cEval.capture_status_code,
            pNonplanarBp: cEval.p_nonplanar_bp,
            centerPNonplanarBp: cEval.center_p_nonplanar_bp,
            epiOkPct: cEval.epi_ok_pct,
            tilesPlanar: cEval.tiles_planar,
            tilesDepthStep: cEval.tiles_depth_step,
            tilesUnobservable: cEval.tiles_unobservable,
            tileMap6x4: tileMap
        )
        #else
        return nil
        #endif
    }

    /// Returns a canonical telemetry-blind Leaf 0 CBOR blob (`ext_id = 0`) for Video Mode.
    public static func telemetryBlindLeaf0(captureUs: UInt64) -> Data {
        defaultUnavailableLeaf0Cbor(captureUs: captureUs)
    }

    /// Returns a canonical `UNAVAILABLE_HARDWARE` Rear Photo Leaf 0 CBOR blob (`ext_id = 1`).
    public static func unavailableRearPhotoLeaf0(captureUs: UInt64) -> Data {
        processRearPhoto(
            captureUs: captureUs,
            lensPairId: .none,
            zoomD10: 10,
            hardwareMultiCamAvailable: false,
            multiCamSupportedMode: true,
            shadowSensorDropped: false,
            primaryGdcEnabled: false,
            shadowGdcEnabled: false,
            imuMetrics: .unavailable,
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
            extrinsics: .identity
        ) ?? defaultUnavailableLeaf0Cbor(captureUs: captureUs)
    }

    /// Returns a canonical `UNAVAILABLE_HARDWARE` Front Photo Leaf 0 CBOR blob (`ext_id = 2`).
    public static func unavailableFrontPhotoLeaf0(captureUs: UInt64) -> Data {
        processFrontPhoto(
            captureUs: captureUs,
            trueDepthAvailable: false,
            trueDepthSupportedMode: true,
            trueDepthDropped: false,
            imuMetrics: .unavailable,
            tdIsFiltered: false,
            tdAccuracyAbs: false,
            tdQualityHigh: false,
            depthSkewUs: 0,
            depthF16: nil,
            depthWidth: 0,
            depthHeight: 0,
            depthStrideElems: 0,
            kDepth: .zero
        ) ?? defaultUnavailableLeaf0Cbor(captureUs: captureUs)
    }

    // MARK: - Private C Struct Helpers

    #if canImport(esper_ffiFFI)
    private static func invokeFrontPhotoCAbi(
        captureUs: UInt64,
        trueDepthAvailable: Bool,
        trueDepthSupportedMode: Bool,
        trueDepthDropped: Bool,
        imuMetrics: EsperImuWindowMetrics,
        tdIsFiltered: Bool,
        tdAccuracyAbs: Bool,
        tdQualityHigh: Bool,
        depthSkewUs: UInt32,
        depthPtr: UnsafePointer<UInt16>?,
        depthWidth: UInt32,
        depthHeight: UInt32,
        depthStrideElems: UInt32,
        kDepth: EsperL1Intrinsics,
        inverseLensDistortionLut: [Float]?,
        distortionCenter: (x: Double, y: Double)?
    ) -> Data? {
        let lutBacking = inverseLensDistortionLut ?? []
        var outBuf = [UInt8](repeating: 0, count: maxLeaf0Bytes)
        let rc: Int32 = lutBacking.withUnsafeBufferPointer { lutBuf in
            let hasValidLut = (inverseLensDistortionLut != nil && lutBacking.count >= 2)
            let lutPtr = hasValidLut ? lutBuf.baseAddress : nil
            let lutLen = hasValidLut ? UInt32(lutBacking.count) : 0
            let distCx = hasValidLut ? (distortionCenter?.x ?? 0.0) : 0.0
            let distCy = hasValidLut ? (distortionCenter?.y ?? 0.0) : 0.0
            var cInput = EsperFrontPhotoInput(
                capture_us: captureUs,
                truedepth_available: trueDepthAvailable,
                truedepth_supported_mode: trueDepthSupportedMode,
                truedepth_dropped: trueDepthDropped,
                imu_hardware_available: imuMetrics.hardwareAvailable,
                imu_samples_present: imuMetrics.samplesPresent,
                td_is_filtered: tdIsFiltered,
                td_accuracy_abs: tdAccuracyAbs,
                td_quality_high: tdQualityHigh,
                depth_skew_us: depthSkewUs,
                imu_excess_skew_us: imuMetrics.maxExcessSkewUs,
                depth_f16: depthPtr,
                depth_w: depthPtr != nil ? depthWidth : 0,
                depth_h: depthPtr != nil ? depthHeight : 0,
                depth_stride_elems: depthPtr != nil ? depthStrideElems : 0,
                k_td: cIntrinsics(kDepth),
                inverse_lens_distortion_lut: lutPtr,
                inverse_lens_distortion_lut_len: lutLen,
                distortion_center_x: distCx,
                distortion_center_y: distCy
            )
            return outBuf.withUnsafeMutableBufferPointer { outPtr in
                esper_l1_process_front_photo(&cInput, outPtr.baseAddress, UInt32(outPtr.count))
            }
        }
        guard rc > 0, rc <= Int32(maxLeaf0Bytes) else {
            return nil
        }
        return Data(outBuf.prefix(Int(rc)))
    }

    private static func cIntrinsics(_ k: EsperL1Intrinsics) -> EsperIntrinsics {
        EsperIntrinsics(fx: k.fx, fy: k.fy, cx: k.cx, cy: k.cy)
    }

    private static func cExtrinsics(_ ext: EsperL1Extrinsics) -> EsperExtrinsics {
        let r = ext.rRowMajor
        let t = ext.tMeters
        return EsperExtrinsics(
            r_row_major: (r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8]),
            t_meters: (t[0], t[1], t[2])
        )
    }
    #endif
}
