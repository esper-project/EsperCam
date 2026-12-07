@preconcurrency import AVFoundation
import CoreImage
import Foundation
import simd
import UIKit

private struct PixelPlaneCopy: Sendable {
    let width: Int
    let height: Int
    let data: Data
}

private struct FrameCalibrationCopy: Sendable {
    let ptsUs: Int64
    let hostUs: Int64
    let exposureUs: Int
    let iso: Float
    let lensPosition: Float
    let intrinsics: [Double]?
    let luma: PixelPlaneCopy
    let jpegPreview: Data?
}

private struct PendingRearWork: Sendable {
    let captureId: UUID
    let bundleId: String
    let bundleDir: URL
    let experimentId: String
    let sceneClass: SceneClass
    let distanceLabel: DistanceTag
    let tiltDeg: Int
    let holdMode: HoldMode
    let gdcRequested: Bool
    let zoomD10: Int
    let notes: String
    let wantsBurst: Bool
    let wantsMotion: Bool
    let lensPairId: Int
    let primaryDeviceType: String
    let shadowDeviceType: String
    let primaryGdcSupported: Bool
    let shadowGdcSupported: Bool
    let primaryGdcEnabled: Bool
    let shadowGdcEnabled: Bool
    let rRowMajor: [Double]
    let tMeters: [Double]
    let extrinsicRawHex: String
    let fallbackPrimaryK: [Double]
    let fallbackShadowK: [Double]
    let primaryAperture: Float

    var deadlineTime: DispatchTime
    var pairAttempts: Int = 0
    var bestSkewUs: Int = Int.max
    var latestPrimary: FrameCalibrationCopy?
    var latestShadow: FrameCalibrationCopy?
    var bestPrimary: FrameCalibrationCopy?
    var bestShadow: FrameCalibrationCopy?

    var phase: RearCapturePhase = .collectingPair
    var burstSettleLeft: Int = 0
    var burstFrames: [FrameCalibrationCopy] = []
    var motionSkipParity: Int = 0
    var motionFrames: [(ptsUs: Int64, width: Int, height: Int, data: Data)] = []
}

private enum RearCapturePhase: Sendable {
    case collectingPair
    case settlingBurst
    case collectingBurst
    case collectingMotion
}

private struct PendingFrontWork: Sendable {
    let captureId: UUID
    let bundleId: String
    let bundleDir: URL
    let experimentId: String
    let sceneClass: SceneClass
    let distanceLabel: DistanceTag
    let tiltDeg: Int
    let holdMode: HoldMode
    let gdcRequested: Bool
    let notes: String
    let deadlineTime: DispatchTime
}

private struct PendingAppleDepthWork: Sendable {
    let captureId: UUID
    let bundleId: String
    let bundleDir: URL
    let experimentId: String
    let sceneClass: SceneClass
    let distanceLabel: DistanceTag
    let tiltDeg: Int
    let holdMode: HoldMode
    let gdcRequested: Bool
    let notes: String
}

private final class WeakPreviewLayerBox: @unchecked Sendable {
    weak var layer: AVCaptureVideoPreviewLayer?

    init(_ layer: AVCaptureVideoPreviewLayer?) {
        self.layer = layer
    }
}

private final class CapturePipelineState: @unchecked Sendable {
    let lock = NSLock()
    let ciContext = CIContext(options: [.useSoftwareRenderer: false])
    var sessionDir: URL
    var sessionGeneration: UInt64 = 0
    var activeSession: AVCaptureSession = AVCaptureSession()
    var activeMode: CaptureModeTab = .rearDualCam
    var primaryDevice: AVCaptureDevice?
    var shadowDevice: AVCaptureDevice?
    var primaryInputPort: AVCaptureInput.Port?
    weak var previewLayer: AVCaptureVideoPreviewLayer?
    var primaryVideoOutput: AVCaptureVideoDataOutput?
    var shadowVideoOutput: AVCaptureVideoDataOutput?
    var depthOutput: AVCaptureDepthDataOutput?
    var photoOutput: AVCapturePhotoOutput?
    var synchronizer: AVCaptureDataOutputSynchronizer?

    var lensPairId: Int = 1
    var rRowMajor: [Double] = [1, 0, 0, 0, 1, 0, 0, 0, 1]
    var tMeters: [Double] = [0, 0, 0]
    var extrinsicRawHex: String = ""
    var currentZoom: ZoomOption = .x1
    var currentGdcRequested: Bool = true
    var lastHudUpdateSec: Double = 0
    var primaryFrameCount: Int = 0
    var shadowFrameCount: Int = 0
    var lastPrimaryPtsUs: Int64?
    var lastShadowPtsUs: Int64?
    var activeCaptureToken: UUID?

    var pendingRear: PendingRearWork?
    var pendingFront: PendingFrontWork?
    var pendingAppleDepth: PendingAppleDepthWork?

    init(sessionDir: URL) {
        self.sessionDir = sessionDir
    }
}

@MainActor
final class LabCaptureEngine: NSObject, ObservableObject {
    @Published var captureMode: CaptureModeTab = .rearDualCam {
        didSet {
            guard oldValue != captureMode, !isApplyingChecklist else { return }
            reconfigureSession()
        }
    }
    @Published var experimentPreset: ExperimentPreset = .e1FlatCal {
        didSet {
            checklistIndex = 0
            applyCurrentChecklistStep()
        }
    }
    @Published var sceneClass: SceneClass = .flatMonitor
    @Published var distanceTag: DistanceTag = .d0_6m
    @Published var tiltTag: TiltTag = .deg0
    @Published var holdMode: HoldMode = .staticHold
    @Published var zoomOption: ZoomOption = .x1 {
        didSet {
            guard oldValue != zoomOption, !isApplyingChecklist else { return }
            if captureMode == .rearDualCam {
                reconfigureSession()
            }
        }
    }
    @Published var gdcRequested: Bool = true {
        didSet {
            guard oldValue != gdcRequested, !isApplyingChecklist else { return }
            updateGdcInPlace(gdcRequested)
        }
    }
    @Published var enableShortShutterBurst: Bool = false
    @Published var enableMicroMotion: Bool = false
    @Published var checklistIndex: Int = 0
    @Published var notesText: String = ""

    @Published var liveStreamReady: Bool = false
    @Published var livePairSkewUs: Int = -1
    @Published var livePrimaryGdc: Bool = false
    @Published var liveShadowGdc: Bool = false
    @Published var liveExposureUs: Int = 0
    @Published var liveIso: Float = 0
    @Published var liveLensPos: Float = 0
    @Published var liveImuRotRps: Double = 0
    @Published var liveStatusMessage: String = "Initializing camera..."
    @Published var isCapturing: Bool = false
    @Published var savedBundles: [CapturedBundleSummary] = []

    let sessionName: String
    private let sessionQueue = DispatchQueue(label: "org.esper.lab.session")
    private let outputQueue = DispatchQueue(label: "org.esper.lab.output", qos: .userInitiated)
    private let ioQueue = DispatchQueue(label: "org.esper.lab.io", qos: .userInitiated)
    private let imuRecorder = ImuRecorder()
    private let state: CapturePipelineState
    private var isApplyingChecklist = false

    override init() {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        let stamp = formatter.string(from: Date())
            .replacingOccurrences(of: ":", with: "-")
        let sName = "EsperLab_\(stamp)"
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = docs.appendingPathComponent("EsperLabSessions/\(sName)", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        self.sessionName = sName
        self.state = CapturePipelineState(sessionDir: dir)
        super.init()

        imuRecorder.start()
        applyCurrentChecklistStep(triggerReconfigure: false)
        requestCameraAndStart()
    }

    func attachPreviewLayer(_ layer: AVCaptureVideoPreviewLayer) {
        let box = WeakPreviewLayerBox(layer)
        state.lock.lock()
        state.previewLayer = layer
        state.lock.unlock()
        sessionQueue.async { [weak self] in
            self?.bindPreviewLayerIfSessionActiveOnSessionQueue(layerBox: box)
        }
    }

    func applyCurrentChecklistStep(triggerReconfigure: Bool = true) {
        let list = experimentPreset.checklist
        guard !list.isEmpty else { return }
        let idx = min(max(0, checklistIndex), list.count - 1)
        let step = list[idx]

        let prevMode = captureMode
        let prevZoom = zoomOption
        let prevGdc = gdcRequested

        isApplyingChecklist = true
        sceneClass = step.sceneClass
        distanceTag = step.distance
        tiltTag = step.tilt
        holdMode = step.holdMode
        enableShortShutterBurst = step.burst
        enableMicroMotion = step.motion
        if captureMode != step.mode {
            captureMode = step.mode
        }
        if zoomOption != step.zoom {
            zoomOption = step.zoom
        }
        if gdcRequested != step.gdc {
            gdcRequested = step.gdc
        }
        isApplyingChecklist = false

        let modeChanged = (prevMode != captureMode)
        let zoomChangedInRear = (captureMode == .rearDualCam && prevZoom != zoomOption)
        let gdcChanged = (prevGdc != gdcRequested)
        if triggerReconfigure {
            if modeChanged || zoomChangedInRear {
                reconfigureSession()
            } else if gdcChanged {
                updateGdcInPlace(gdcRequested)
            }
        }
    }

    func advanceChecklist() {
        let list = experimentPreset.checklist
        guard !list.isEmpty else { return }
        checklistIndex = (checklistIndex + 1) % list.count
        print("[EsperLab] Advance checklist -> step \(checklistIndex + 1)/\(list.count)")
        applyCurrentChecklistStep()
    }

    func triggerCapture() {
        guard !isCapturing else { return }
        isCapturing = true
        liveStatusMessage = "Capturing..."
        print("[EsperLab] Capture requested: mode=\(captureMode.rawValue) scene=\(sceneClass.rawValue) zoom=\(zoomOption.label) gdc=\(gdcRequested)")

        let captureId = UUID()
        let bId = "\(Int64((Date().timeIntervalSince1970 * 1000.0).rounded()))_\(sceneClass.rawValue)_\(UUID().uuidString.prefix(6).lowercased())"
        let bDir = state.sessionDir.appendingPathComponent(bId, isDirectory: true)
        try? FileManager.default.createDirectory(at: bDir, withIntermediateDirectories: true)

        let mode = captureMode
        let expId = experimentPreset.rawValue
        let sc = sceneClass
        let dist = distanceTag
        let tilt = tiltTag.rawValue
        let hold = holdMode
        let gdc = gdcRequested
        let zoomD10 = zoomOption.rawValue
        let notes = notesText
        let wantsBurst = enableShortShutterBurst
        let wantsMotion = enableMicroMotion

        sessionQueue.async { [weak self] in
            guard let self else { return }
            switch mode {
            case .rearDualCam:
                self.startRearCaptureOnSessionQueue(
                    captureId: captureId,
                    bundleId: bId,
                    bundleDir: bDir,
                    experimentId: expId,
                    sceneClass: sc,
                    distance: dist,
                    tiltDeg: tilt,
                    holdMode: hold,
                    gdcRequested: gdc,
                    zoomD10: zoomD10,
                    notes: notes,
                    wantsBurst: wantsBurst,
                    wantsMotion: wantsMotion
                )
            case .dualWideDepth:
                self.startAppleDepthCaptureOnSessionQueue(
                    captureId: captureId,
                    bundleId: bId,
                    bundleDir: bDir,
                    experimentId: expId,
                    sceneClass: sc,
                    distance: dist,
                    tiltDeg: tilt,
                    holdMode: hold,
                    gdcRequested: gdc,
                    notes: notes
                )
            case .frontTrueDepth:
                self.startFrontCaptureOnSessionQueue(
                    captureId: captureId,
                    bundleId: bId,
                    bundleDir: bDir,
                    experimentId: expId,
                    sceneClass: sc,
                    distance: dist,
                    tiltDeg: tilt,
                    holdMode: hold,
                    gdcRequested: gdc,
                    notes: notes
                )
            }
        }
    }

    func deleteBundle(id: String) {
        if let idx = savedBundles.firstIndex(where: { $0.id == id }) {
            let dir = savedBundles[idx].bundleDir
            try? FileManager.default.removeItem(at: dir)
            savedBundles.remove(at: idx)
        }
    }

    func clearSession() {
        for item in savedBundles {
            try? FileManager.default.removeItem(at: item.bundleDir)
        }
        savedBundles.removeAll()
        liveStatusMessage = "Session cleared"
    }

    func exportSessionZip() -> URL? {
        let zipURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(sessionName).zip")
        do {
            try ZipWriter.writeZip(fromSessionDir: state.sessionDir, to: zipURL)
            return zipURL
        } catch {
            liveStatusMessage = "ZIP error: \(error.localizedDescription)"
            return nil
        }
    }

    func exportSessionZipAsync() async -> URL? {
        let sDir = state.sessionDir
        let zipURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(sessionName).zip")
        let queue = ioQueue
        do {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                queue.async {
                    do {
                        try ZipWriter.writeZip(fromSessionDir: sDir, to: zipURL)
                        cont.resume()
                    } catch {
                        cont.resume(throwing: error)
                    }
                }
            }
            return zipURL
        } catch {
            liveStatusMessage = "ZIP error: \(error.localizedDescription)"
            return nil
        }
    }

    private func requestCameraAndStart() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            reconfigureSession()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    if granted {
                        self.reconfigureSession()
                    } else {
                        self.liveStatusMessage = "Camera permission denied"
                    }
                }
            }
        default:
            liveStatusMessage = "Camera access disabled in Settings"
        }
    }

    private func updateGdcInPlace(_ gdc: Bool) {
        let fallbackMode = captureMode
        let fallbackZoom = zoomOption
        sessionQueue.async { [weak self] in
            self?.applyGdcInPlaceOnSessionQueue(gdc: gdc, fallbackMode: fallbackMode, fallbackZoom: fallbackZoom)
        }
    }

    private func reconfigureSession() {
        let mode = captureMode
        let zoom = zoomOption
        let gdc = gdcRequested
        liveStatusMessage = "Configuring \(mode.shortTitle)..."

        sessionQueue.async { [weak self] in
            guard let self else { return }
            self.buildAndStartSessionOnSessionQueue(mode: mode, zoom: zoom, gdc: gdc)
        }
    }

    private nonisolated func applyGdcInPlaceOnSessionQueue(
        gdc: Bool,
        fallbackMode: CaptureModeTab,
        fallbackZoom: ZoomOption
    ) {
        state.lock.lock()
        let mode = state.activeMode
        let pDev = state.primaryDevice
        let sDev = state.shadowDevice
        state.currentGdcRequested = gdc
        state.lock.unlock()

        guard let pDev, (mode != .rearDualCam || sDev != nil) else {
            buildAndStartSessionOnSessionQueue(mode: fallbackMode, zoom: fallbackZoom, gdc: gdc)
            return
        }

        if (try? pDev.lockForConfiguration()) != nil {
            if pDev.isGeometricDistortionCorrectionSupported {
                pDev.isGeometricDistortionCorrectionEnabled = gdc
            }
            pDev.unlockForConfiguration()
        }
        if let sDev, (try? sDev.lockForConfiguration()) != nil {
            if sDev.isGeometricDistortionCorrectionSupported {
                sDev.isGeometricDistortionCorrectionEnabled = gdc
            }
            sDev.unlockForConfiguration()
        }

        let pGdc = pDev.isGeometricDistortionCorrectionSupported ? pDev.isGeometricDistortionCorrectionEnabled : false
        let sGdc: Bool
        if mode == .dualWideDepth {
            sGdc = pGdc
        } else if let sDev, sDev.isGeometricDistortionCorrectionSupported {
            sGdc = sDev.isGeometricDistortionCorrectionEnabled
        } else {
            sGdc = false
        }

        let msg = "GDC \(gdc ? "ON" : "OFF") (P:\(pGdc ? "ON" : "OFF"), S:\(sGdc ? "ON" : "OFF"))"
        print("[EsperLab] GDC updated in-place: requested=\(gdc) P=\(pGdc) S=\(sGdc)")
        DispatchQueue.main.async { [weak self] in
            self?.livePrimaryGdc = pGdc
            self?.liveShadowGdc = sGdc
            self?.liveStatusMessage = msg
        }
    }

    private nonisolated func bindPreviewLayerIfSessionActiveOnSessionQueue(layerBox: WeakPreviewLayerBox) {
        state.lock.lock()
        let gen = state.sessionGeneration
        let session = state.activeSession
        let pPort = state.primaryInputPort
        state.lock.unlock()

        guard !session.inputs.isEmpty, layerBox.layer != nil else {
            return
        }

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            if let currentLayer = layerBox.layer {
                if let multi = session as? AVCaptureMultiCamSession {
                    if currentLayer.session !== multi {
                        currentLayer.session = nil
                        currentLayer.setSessionWithNoConnection(multi)
                    }
                    currentLayer.videoGravity = .resizeAspectFill
                } else {
                    if currentLayer.session !== session {
                        currentLayer.session = session
                    }
                    currentLayer.videoGravity = .resizeAspectFill
                    if let conn = currentLayer.connection, conn.isVideoRotationAngleSupported(90) {
                        conn.videoRotationAngle = 90
                    }
                }
            }
            self.sessionQueue.async { [weak self] in
                guard let self else { return }
                self.state.lock.lock()
                let isCurrent = (self.state.sessionGeneration == gen)
                self.state.lock.unlock()
                guard isCurrent,
                      let multi = session as? AVCaptureMultiCamSession,
                      let boundLayer = layerBox.layer,
                      let pPort else {
                    return
                }
                multi.beginConfiguration()
                let existing = multi.connections.filter { $0.videoPreviewLayer === boundLayer }
                for c in existing { multi.removeConnection(c) }
                let conn = AVCaptureConnection(inputPort: pPort, videoPreviewLayer: boundLayer)
                if multi.canAddConnection(conn) {
                    multi.addConnection(conn)
                    if conn.isVideoRotationAngleSupported(90) {
                        conn.videoRotationAngle = 90
                    }
                }
                multi.commitConfiguration()
            }
        }
    }

    private nonisolated func buildAndStartSessionOnSessionQueue(mode: CaptureModeTab, zoom: ZoomOption, gdc: Bool) {
        state.lock.lock()
        state.sessionGeneration &+= 1
        let gen = state.sessionGeneration
        let oldSession = state.activeSession
        let oldSync = state.synchronizer
        let oldPOut = state.primaryVideoOutput
        let oldSOut = state.shadowVideoOutput
        let layerBox = WeakPreviewLayerBox(state.previewLayer)

        state.synchronizer = nil
        state.primaryVideoOutput = nil
        state.shadowVideoOutput = nil
        state.depthOutput = nil
        state.photoOutput = nil
        state.primaryInputPort = nil
        state.primaryDevice = nil
        state.shadowDevice = nil
        state.pendingRear = nil
        state.pendingFront = nil
        state.pendingAppleDepth = nil
        state.activeCaptureToken = nil
        state.primaryFrameCount = 0
        state.shadowFrameCount = 0
        state.lastPrimaryPtsUs = nil
        state.lastShadowPtsUs = nil
        state.lastHudUpdateSec = 0
        state.activeSession = AVCaptureSession()
        state.lock.unlock()

        DispatchQueue.main.async { [weak self] in
            self?.isCapturing = false
            self?.liveStreamReady = false
            self?.livePairSkewUs = -1
        }

        // Clear delegates and drain in-flight outputQueue callbacks before dismantling old session.
        oldSync?.setDelegate(nil, queue: nil)
        oldPOut?.setSampleBufferDelegate(nil, queue: nil)
        oldSOut?.setSampleBufferDelegate(nil, queue: nil)
        outputQueue.sync {}

        if oldSession.isRunning {
            oldSession.stopRunning()
        }
        oldSession.beginConfiguration()
        for conn in oldSession.connections {
            oldSession.removeConnection(conn)
        }
        for output in oldSession.outputs {
            oldSession.removeOutput(output)
        }
        for input in oldSession.inputs {
            oldSession.removeInput(input)
        }
        oldSession.commitConfiguration()
        print("[EsperLab] Dismantled old session (gen=\(gen), next=\(mode.shortTitle))")

        DispatchQueue.main.async { [weak self] in
            layerBox.layer?.session = nil
            self?.sessionQueue.async { [weak self] in
                self?.buildSessionAfterDetachOnSessionQueue(mode: mode, zoom: zoom, gdc: gdc, generation: gen)
            }
        }
    }

    private nonisolated func buildSessionAfterDetachOnSessionQueue(
        mode: CaptureModeTab,
        zoom: ZoomOption,
        gdc: Bool,
        generation gen: UInt64
    ) {
        state.lock.lock()
        let isCurrent = (state.sessionGeneration == gen)
        state.lock.unlock()
        guard isCurrent else { return }

        switch mode {
        case .rearDualCam:
            setupRearMultiCam(zoom: zoom, gdc: gdc, generation: gen)
        case .dualWideDepth:
            setupAppleDualWideDepth(gdc: gdc, generation: gen)
        case .frontTrueDepth:
            setupFrontTrueDepth(generation: gen)
        }
    }

    private nonisolated func bindPreviewAndStartOnSessionQueue(
        generation gen: UInt64,
        statusMessage: String,
        pGdc: Bool,
        sGdc: Bool,
        markStreamReadyImmediately: Bool
    ) {
        state.lock.lock()
        guard state.sessionGeneration == gen else {
            state.lock.unlock()
            return
        }
        let session = state.activeSession
        let pPort = state.primaryInputPort
        let layerBox = WeakPreviewLayerBox(state.previewLayer)
        state.lock.unlock()

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            if let layer = layerBox.layer {
                if let multi = session as? AVCaptureMultiCamSession {
                    if layer.session !== multi {
                        layer.session = nil
                        layer.setSessionWithNoConnection(multi)
                    }
                    layer.videoGravity = .resizeAspectFill
                } else {
                    if layer.session !== session {
                        layer.session = session
                    }
                    layer.videoGravity = .resizeAspectFill
                    if let conn = layer.connection, conn.isVideoRotationAngleSupported(90) {
                        conn.videoRotationAngle = 90
                    }
                }
            }

            self.sessionQueue.async { [weak self] in
                self?.startSessionAfterPreviewBindOnSessionQueue(
                    generation: gen,
                    boundLayerBox: layerBox,
                    pPort: pPort,
                    statusMessage: statusMessage,
                    pGdc: pGdc,
                    sGdc: sGdc,
                    markStreamReadyImmediately: markStreamReadyImmediately
                )
            }
        }
    }

    private nonisolated func startSessionAfterPreviewBindOnSessionQueue(
        generation gen: UInt64,
        boundLayerBox: WeakPreviewLayerBox,
        pPort: AVCaptureInput.Port?,
        statusMessage: String,
        pGdc: Bool,
        sGdc: Bool,
        markStreamReadyImmediately: Bool
    ) {
        state.lock.lock()
        guard state.sessionGeneration == gen else {
            state.lock.unlock()
            return
        }
        let session = state.activeSession
        state.lock.unlock()

        if let multi = session as? AVCaptureMultiCamSession,
           let layer = boundLayerBox.layer,
           let pPort {
            multi.beginConfiguration()
            let existing = multi.connections.filter { $0.videoPreviewLayer === layer }
            for c in existing { multi.removeConnection(c) }
            let conn = AVCaptureConnection(inputPort: pPort, videoPreviewLayer: layer)
            if multi.canAddConnection(conn) {
                multi.addConnection(conn)
                if conn.isVideoRotationAngleSupported(90) {
                    conn.videoRotationAngle = 90
                }
            }
            multi.commitConfiguration()
        }

        if !session.isRunning {
            session.startRunning()
        }
        print("[EsperLab] \(statusMessage)")

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.livePrimaryGdc = pGdc
            self.liveShadowGdc = sGdc
            if markStreamReadyImmediately {
                self.liveStreamReady = true
            }
            self.liveStatusMessage = statusMessage
        }
    }

    private nonisolated func setupRearMultiCam(zoom: ZoomOption, gdc: Bool, generation gen: UInt64) {
        guard AVCaptureMultiCamSession.isMultiCamSupported else {
            publishStatus("MultiCam not supported on this device")
            return
        }
        guard let wDev = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back),
              let uwDev = AVCaptureDevice.default(.builtInUltraWideCamera, for: .video, position: .back) else {
            publishStatus("Wide or UltraWide camera unavailable")
            return
        }

        let is05x = (zoom == .x0_5)
        let pDev = is05x ? uwDev : wDev
        let sDev = is05x ? wDev : uwDev
        let pairId = is05x ? 0 : 1

        let multi = AVCaptureMultiCamSession()
        multi.beginConfiguration()

        guard let pIn = try? AVCaptureDeviceInput(device: pDev),
              let sIn = try? AVCaptureDeviceInput(device: sDev),
              multi.canAddInput(pIn),
              multi.canAddInput(sIn) else {
            multi.commitConfiguration()
            publishStatus("Failed to create camera inputs")
            return
        }
        multi.addInputWithNoConnections(pIn)
        multi.addInputWithNoConnections(sIn)

        let pOut = AVCaptureVideoDataOutput()
        let sOut = AVCaptureVideoDataOutput()
        pOut.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange]
        sOut.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange]
        pOut.alwaysDiscardsLateVideoFrames = true
        sOut.alwaysDiscardsLateVideoFrames = true
        pOut.setSampleBufferDelegate(self, queue: outputQueue)
        sOut.setSampleBufferDelegate(self, queue: outputQueue)
        guard multi.canAddOutput(pOut), multi.canAddOutput(sOut) else {
            multi.commitConfiguration()
            publishStatus("Failed to attach dual outputs")
            return
        }
        multi.addOutputWithNoConnections(pOut)
        multi.addOutputWithNoConnections(sOut)

        guard let pPort = pIn.ports(for: .video, sourceDeviceType: pDev.deviceType, sourceDevicePosition: .back).first,
              let sPort = sIn.ports(for: .video, sourceDeviceType: sDev.deviceType, sourceDevicePosition: .back).first else {
            multi.commitConfiguration()
            publishStatus("Missing video ports")
            return
        }

        let pConn = AVCaptureConnection(inputPorts: [pPort], output: pOut)
        let sConn = AVCaptureConnection(inputPorts: [sPort], output: sOut)
        guard multi.canAddConnection(pConn), multi.canAddConnection(sConn) else {
            multi.commitConfiguration()
            publishStatus("Failed to connect dual streams")
            return
        }
        multi.addConnection(pConn)
        multi.addConnection(sConn)

        if let pFmt = Self.selectMultiCamFormat(for: pDev, targetWidth: 1920, targetHeight: 1080, targetFps: 30),
           (try? pDev.lockForConfiguration()) != nil {
            pDev.activeFormat = pFmt
            if pDev.isGeometricDistortionCorrectionSupported {
                pDev.isGeometricDistortionCorrectionEnabled = gdc
            }
            Self.applyFrameRate(30, to: pDev)
            let minZoom = pDev.minAvailableVideoZoomFactor
            let maxZoom = max(minZoom, min(pDev.maxAvailableVideoZoomFactor, pFmt.videoMaxZoomFactor))
            let desiredZoom: CGFloat = (zoom == .x2) ? 2.0 : 1.0
            pDev.videoZoomFactor = min(maxZoom, max(minZoom, desiredZoom))
            pDev.unlockForConfiguration()
        }
        pIn.videoMinFrameDurationOverride = CMTime(value: 1, timescale: 30)

        var shadowFpsApplied: Int32 = 30
        if let sFmt = Self.selectMultiCamFormat(for: sDev, targetWidth: 3840, targetHeight: 2160, targetFps: 30)
            ?? Self.selectMultiCamFormat(for: sDev, targetWidth: 1920, targetHeight: 1080, targetFps: 30),
           (try? sDev.lockForConfiguration()) != nil {
            sDev.activeFormat = sFmt
            if sDev.isGeometricDistortionCorrectionSupported {
                sDev.isGeometricDistortionCorrectionEnabled = gdc
            }
            Self.applyFrameRate(30, to: sDev)
            sDev.unlockForConfiguration()
        }
        sIn.videoMinFrameDurationOverride = CMTime(value: 1, timescale: shadowFpsApplied)

        for conn in [pConn, sConn] {
            if conn.isVideoStabilizationSupported { conn.preferredVideoStabilizationMode = .off }
            if conn.isCameraIntrinsicMatrixDeliverySupported { conn.isCameraIntrinsicMatrixDeliveryEnabled = true }
        }

        multi.commitConfiguration()

        // Step down Shadow FPS / resolution cleanly until hardwareCost <= 1.0
        let shadowLadder: [(Int, Int, Int32)] = [
            (3840, 2160, 15),
            (1920, 1080, 30),
            (1920, 1080, 15),
        ]
        for (tw, th, fps) in shadowLadder {
            if multi.hardwareCost <= 1.0 {
                break
            }
            guard let fmt = Self.selectMultiCamFormat(for: sDev, targetWidth: tw, targetHeight: th, targetFps: Double(fps)) else {
                continue
            }
            multi.beginConfiguration()
            if (try? sDev.lockForConfiguration()) != nil {
                sDev.activeFormat = fmt
                if sDev.isGeometricDistortionCorrectionSupported {
                    sDev.isGeometricDistortionCorrectionEnabled = gdc
                }
                Self.applyFrameRate(fps, to: sDev)
                sDev.unlockForConfiguration()
            }
            sIn.videoMinFrameDurationOverride = CMTime(value: 1, timescale: fps)
            if sConn.isVideoStabilizationSupported { sConn.preferredVideoStabilizationMode = .off }
            if sConn.isCameraIntrinsicMatrixDeliverySupported { sConn.isCameraIntrinsicMatrixDeliveryEnabled = true }
            multi.commitConfiguration()
            shadowFpsApplied = fps
        }

        let (rRow, tVec, rawHex) = Self.decodeExtrinsics(from: pDev, to: sDev)

        state.lock.lock()
        guard state.sessionGeneration == gen else {
            state.lock.unlock()
            pOut.setSampleBufferDelegate(nil, queue: nil)
            sOut.setSampleBufferDelegate(nil, queue: nil)
            return
        }
        state.activeSession = multi
        state.activeMode = .rearDualCam
        state.primaryDevice = pDev
        state.shadowDevice = sDev
        state.primaryInputPort = pPort
        state.primaryVideoOutput = pOut
        state.shadowVideoOutput = sOut
        state.synchronizer = nil
        state.lensPairId = pairId
        state.rRowMajor = rRow
        state.tMeters = tVec
        state.extrinsicRawHex = rawHex
        state.currentZoom = zoom
        state.currentGdcRequested = gdc
        state.lock.unlock()

        let pGdc = pDev.isGeometricDistortionCorrectionSupported ? pDev.isGeometricDistortionCorrectionEnabled : false
        let sGdc = sDev.isGeometricDistortionCorrectionSupported ? sDev.isGeometricDistortionCorrectionEnabled : false
        let sDim = CMVideoFormatDescriptionGetDimensions(sDev.activeFormat.formatDescription)
        let costStr = String(format: "%.2f", multi.hardwareCost)
        let statusMsg = "Rear \(zoom.label) ready (\(sDim.width)x\(sDim.height)@\(shadowFpsApplied), cost \(costStr), GDC P:\(pGdc ? "ON" : "OFF") S:\(sGdc ? "ON" : "OFF"))"
        bindPreviewAndStartOnSessionQueue(
            generation: gen,
            statusMessage: statusMsg,
            pGdc: pGdc,
            sGdc: sGdc,
            markStreamReadyImmediately: false
        )
    }

    private nonisolated func setupAppleDualWideDepth(gdc: Bool, generation gen: UInt64) {
        let device = AVCaptureDevice.default(.builtInDualWideCamera, for: .video, position: .back)
            ?? AVCaptureDevice.default(.builtInDualCamera, for: .video, position: .back)
        guard let dev = device else {
            publishStatus("DualWide depth camera unavailable")
            return
        }

        let session = AVCaptureSession()
        session.beginConfiguration()
        session.sessionPreset = .photo
        guard let input = try? AVCaptureDeviceInput(device: dev), session.canAddInput(input) else {
            session.commitConfiguration()
            publishStatus("Cannot attach DualWide input")
            return
        }
        session.addInput(input)

        let pOut = AVCapturePhotoOutput()
        guard session.canAddOutput(pOut) else {
            session.commitConfiguration()
            publishStatus("Cannot attach PhotoOutput")
            return
        }
        session.addOutput(pOut)
        if pOut.isDepthDataDeliverySupported {
            pOut.isDepthDataDeliveryEnabled = true
        }
        if let maxDim = dev.activeFormat.supportedMaxPhotoDimensions.max(by: { $0.width * $0.height < $1.width * $1.height }) {
            pOut.maxPhotoDimensions = maxDim
        }
        if (try? dev.lockForConfiguration()) != nil {
            if dev.isGeometricDistortionCorrectionSupported {
                dev.isGeometricDistortionCorrectionEnabled = gdc
            }
            dev.unlockForConfiguration()
        }
        session.commitConfiguration()

        state.lock.lock()
        guard state.sessionGeneration == gen else {
            state.lock.unlock()
            return
        }
        state.activeSession = session
        state.activeMode = .dualWideDepth
        state.primaryDevice = dev
        state.shadowDevice = nil
        state.photoOutput = pOut
        state.currentGdcRequested = gdc
        state.lock.unlock()

        let actualGdc = dev.isGeometricDistortionCorrectionSupported ? dev.isGeometricDistortionCorrectionEnabled : false
        let depthEnabled = pOut.isDepthDataDeliveryEnabled
        bindPreviewAndStartOnSessionQueue(
            generation: gen,
            statusMessage: "Apple DualWide Depth ready (depth=\(depthEnabled))",
            pGdc: actualGdc,
            sGdc: actualGdc,
            markStreamReadyImmediately: true
        )
    }

    private nonisolated func setupFrontTrueDepth(generation gen: UInt64) {
        guard let tdDev = AVCaptureDevice.default(.builtInTrueDepthCamera, for: .video, position: .front) else {
            publishStatus("Front TrueDepth camera unavailable")
            return
        }
        let session = AVCaptureSession()
        session.beginConfiguration()
        session.sessionPreset = .vga640x480
        guard let input = try? AVCaptureDeviceInput(device: tdDev), session.canAddInput(input) else {
            session.commitConfiguration()
            publishStatus("Cannot attach Front input")
            return
        }
        session.addInput(input)

        let vOut = AVCaptureVideoDataOutput()
        vOut.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange]
        vOut.alwaysDiscardsLateVideoFrames = true
        let dOut = AVCaptureDepthDataOutput()
        dOut.isFilteringEnabled = false
        dOut.alwaysDiscardsLateDepthData = true

        guard session.canAddOutput(vOut), session.canAddOutput(dOut) else {
            session.commitConfiguration()
            publishStatus("Cannot attach Front video+depth outputs")
            return
        }
        session.addOutput(vOut)
        session.addOutput(dOut)

        if let dFmt = tdDev.activeFormat.supportedDepthDataFormats
            .filter({ CMFormatDescriptionGetMediaSubType($0.formatDescription) == kCVPixelFormatType_DepthFloat16 })
            .max(by: {
                let da = CMVideoFormatDescriptionGetDimensions($0.formatDescription)
                let db = CMVideoFormatDescriptionGetDimensions($1.formatDescription)
                return da.width * da.height < db.width * db.height
            }),
           (try? tdDev.lockForConfiguration()) != nil {
            tdDev.activeDepthDataFormat = dFmt
            Self.applyFrameRate(30, to: tdDev)
            tdDev.unlockForConfiguration()
        }
        if let vConn = vOut.connection(with: .video), vConn.isCameraIntrinsicMatrixDeliverySupported {
            vConn.isCameraIntrinsicMatrixDeliveryEnabled = true
        }
        session.commitConfiguration()

        let sync = AVCaptureDataOutputSynchronizer(dataOutputs: [vOut, dOut])
        sync.setDelegate(self, queue: outputQueue)

        state.lock.lock()
        guard state.sessionGeneration == gen else {
            state.lock.unlock()
            sync.setDelegate(nil, queue: nil)
            return
        }
        state.activeSession = session
        state.activeMode = .frontTrueDepth
        state.primaryDevice = tdDev
        state.shadowDevice = nil
        state.primaryVideoOutput = vOut
        state.shadowVideoOutput = nil
        state.depthOutput = dOut
        state.synchronizer = sync
        state.lock.unlock()

        bindPreviewAndStartOnSessionQueue(
            generation: gen,
            statusMessage: "Front TrueDepth unfiltered ready",
            pGdc: false,
            sGdc: false,
            markStreamReadyImmediately: false
        )
    }

    private nonisolated func startRearCaptureOnSessionQueue(
        captureId: UUID,
        bundleId: String,
        bundleDir: URL,
        experimentId: String,
        sceneClass: SceneClass,
        distance: DistanceTag,
        tiltDeg: Int,
        holdMode: HoldMode,
        gdcRequested: Bool,
        zoomD10: Int,
        notes: String,
        wantsBurst: Bool,
        wantsMotion: Bool
    ) {
        let timeoutSec: TimeInterval = (wantsBurst || wantsMotion) ? 5.5 : 2.5
        state.lock.lock()
        guard let pDev = state.primaryDevice, let sDev = state.shadowDevice else {
            state.lock.unlock()
            finishWithError("Rear devices not initialized", bundleDir: bundleDir)
            return
        }
        let pDim = CMVideoFormatDescriptionGetDimensions(pDev.activeFormat.formatDescription)
        let sDim = CMVideoFormatDescriptionGetDimensions(sDev.activeFormat.formatDescription)
        let work = PendingRearWork(
            captureId: captureId,
            bundleId: bundleId,
            bundleDir: bundleDir,
            experimentId: experimentId,
            sceneClass: sceneClass,
            distanceLabel: distance,
            tiltDeg: tiltDeg,
            holdMode: holdMode,
            gdcRequested: gdcRequested,
            zoomD10: zoomD10,
            notes: notes,
            wantsBurst: wantsBurst,
            wantsMotion: wantsMotion,
            lensPairId: state.lensPairId,
            primaryDeviceType: pDev.deviceType.rawValue,
            shadowDeviceType: sDev.deviceType.rawValue,
            primaryGdcSupported: pDev.isGeometricDistortionCorrectionSupported,
            shadowGdcSupported: sDev.isGeometricDistortionCorrectionSupported,
            primaryGdcEnabled: pDev.isGeometricDistortionCorrectionSupported ? pDev.isGeometricDistortionCorrectionEnabled : false,
            shadowGdcEnabled: sDev.isGeometricDistortionCorrectionSupported ? sDev.isGeometricDistortionCorrectionEnabled : false,
            rRowMajor: state.rRowMajor,
            tMeters: state.tMeters,
            extrinsicRawHex: state.extrinsicRawHex,
            fallbackPrimaryK: Self.fallbackIntrinsics(for: pDev, width: Int(pDim.width), height: Int(pDim.height)),
            fallbackShadowK: Self.fallbackIntrinsics(for: sDev, width: Int(sDim.width), height: Int(sDim.height)),
            primaryAperture: pDev.lensAperture,
            deadlineTime: .now() + timeoutSec
        )
        state.pendingRear = work
        state.activeCaptureToken = captureId
        state.lock.unlock()

        scheduleCaptureWatchdog(captureId: captureId, mode: .rearDualCam, timeoutSec: timeoutSec)
    }

    private nonisolated func startAppleDepthCaptureOnSessionQueue(
        captureId: UUID,
        bundleId: String,
        bundleDir: URL,
        experimentId: String,
        sceneClass: SceneClass,
        distance: DistanceTag,
        tiltDeg: Int,
        holdMode: HoldMode,
        gdcRequested: Bool,
        notes: String
    ) {
        let timeoutSec: TimeInterval = 2.5
        state.lock.lock()
        guard let pOut = state.photoOutput else {
            state.lock.unlock()
            finishWithError("PhotoOutput unavailable", bundleDir: bundleDir)
            return
        }
        state.pendingAppleDepth = PendingAppleDepthWork(
            captureId: captureId,
            bundleId: bundleId,
            bundleDir: bundleDir,
            experimentId: experimentId,
            sceneClass: sceneClass,
            distanceLabel: distance,
            tiltDeg: tiltDeg,
            holdMode: holdMode,
            gdcRequested: gdcRequested,
            notes: notes
        )
        state.activeCaptureToken = captureId
        state.lock.unlock()

        scheduleCaptureWatchdog(captureId: captureId, mode: .dualWideDepth, timeoutSec: timeoutSec)

        let settings = AVCapturePhotoSettings(format: [AVVideoCodecKey: AVVideoCodecType.jpeg])
        settings.isDepthDataDeliveryEnabled = pOut.isDepthDataDeliveryEnabled
        settings.embedsDepthDataInPhoto = false
        if pOut.isDepthDataDeliveryEnabled && pOut.isCameraCalibrationDataDeliverySupported {
            settings.isCameraCalibrationDataDeliveryEnabled = true
        }
        pOut.capturePhoto(with: settings, delegate: self)
    }

    private nonisolated func startFrontCaptureOnSessionQueue(
        captureId: UUID,
        bundleId: String,
        bundleDir: URL,
        experimentId: String,
        sceneClass: SceneClass,
        distance: DistanceTag,
        tiltDeg: Int,
        holdMode: HoldMode,
        gdcRequested: Bool,
        notes: String
    ) {
        let timeoutSec: TimeInterval = 2.5
        state.lock.lock()
        guard state.primaryDevice != nil, state.depthOutput != nil else {
            state.lock.unlock()
            finishWithError("Front TrueDepth not initialized", bundleDir: bundleDir)
            return
        }
        state.pendingFront = PendingFrontWork(
            captureId: captureId,
            bundleId: bundleId,
            bundleDir: bundleDir,
            experimentId: experimentId,
            sceneClass: sceneClass,
            distanceLabel: distance,
            tiltDeg: tiltDeg,
            holdMode: holdMode,
            gdcRequested: gdcRequested,
            notes: notes,
            deadlineTime: .now() + timeoutSec
        )
        state.activeCaptureToken = captureId
        state.lock.unlock()

        scheduleCaptureWatchdog(captureId: captureId, mode: .frontTrueDepth, timeoutSec: timeoutSec)
    }

    private nonisolated func scheduleCaptureWatchdog(captureId: UUID, mode: CaptureModeTab, timeoutSec: TimeInterval) {
        sessionQueue.asyncAfter(deadline: .now() + timeoutSec) { [weak self] in
            guard let self else { return }
            self.state.lock.lock()
            guard self.state.activeCaptureToken == captureId else {
                self.state.lock.unlock()
                return
            }
            let pCnt = self.state.primaryFrameCount
            let sCnt = self.state.shadowFrameCount

            switch mode {
            case .rearDualCam:
                guard let active = self.state.pendingRear, active.captureId == captureId else {
                    self.state.lock.unlock()
                    return
                }
                self.state.pendingRear = nil
                self.state.activeCaptureToken = nil
                self.state.lock.unlock()

                if active.bestPrimary != nil && active.bestShadow != nil {
                    self.ioQueue.async { [weak self] in
                        self?.finalizeRearWork(active)
                    }
                } else {
                    self.finishWithError(
                        "Rear capture timed out (P=\(pCnt), S=\(sCnt))",
                        bundleDir: active.bundleDir
                    )
                }

            case .frontTrueDepth:
                guard let active = self.state.pendingFront, active.captureId == captureId else {
                    self.state.lock.unlock()
                    return
                }
                self.state.pendingFront = nil
                self.state.activeCaptureToken = nil
                self.state.lock.unlock()

                self.finishWithError(
                    "Front TrueDepth timed out (frames=\(pCnt))",
                    bundleDir: active.bundleDir
                )

            case .dualWideDepth:
                guard let active = self.state.pendingAppleDepth, active.captureId == captureId else {
                    self.state.lock.unlock()
                    return
                }
                self.state.pendingAppleDepth = nil
                self.state.activeCaptureToken = nil
                self.state.lock.unlock()

                self.finishWithError("Apple DualWide Depth timed out", bundleDir: active.bundleDir)
            }
        }
    }

    private nonisolated func publishStatus(_ msg: String) {
        DispatchQueue.main.async { [weak self] in
            self?.liveStatusMessage = msg
        }
    }

    private nonisolated func finishWithError(_ msg: String, bundleDir: URL?) {
        print("[EsperLab] ERROR: \(msg)")
        if let bundleDir {
            try? FileManager.default.removeItem(at: bundleDir)
        }
        state.lock.lock()
        let sDev = state.shadowDevice
        state.lock.unlock()
        if let sDev {
            Self.restoreAutoExposure(on: sDev)
        }
        DispatchQueue.main.async { [weak self] in
            self?.isCapturing = false
            self?.liveStatusMessage = msg
        }
    }

    private nonisolated func commitCompletedBundle(_ summary: CapturedBundleSummary, status: String) {
        print("[EsperLab] \(status)")
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.savedBundles.insert(summary, at: 0)
            self.isCapturing = false
            self.liveStatusMessage = status
        }
    }
}

extension LabCaptureEngine: AVCaptureVideoDataOutputSampleBufferDelegate {
    nonisolated func captureOutput(
        _ output: AVCaptureOutput,
        didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        state.lock.lock()
        let mode = state.activeMode
        let pOut = state.primaryVideoOutput
        let sOut = state.shadowVideoOutput
        state.lock.unlock()

        guard mode == .rearDualCam else { return }
        if output === pOut {
            handleRearVideoSample(sampleBuffer, isPrimary: true)
        } else if output === sOut {
            handleRearVideoSample(sampleBuffer, isPrimary: false)
        }
    }

    private nonisolated func handleRearVideoSample(_ sampleBuffer: CMSampleBuffer, isPrimary: Bool) {
        state.lock.lock()
        guard state.activeMode == .rearDualCam else {
            state.lock.unlock()
            return
        }
        let syncClock = state.activeSession.synchronizationClock
        let pDev = state.primaryDevice
        let sDev = state.shadowDevice
        state.lock.unlock()

        let ptsUs = Self.extractAlignedTimestampUs(from: sampleBuffer, syncClock: syncClock)

        state.lock.lock()
        guard state.activeMode == .rearDualCam else {
            state.lock.unlock()
            return
        }
        if isPrimary {
            state.primaryFrameCount += 1
            state.lastPrimaryPtsUs = ptsUs
        } else {
            state.shadowFrameCount += 1
            state.lastShadowPtsUs = ptsUs
        }
        let pCount = state.primaryFrameCount
        let sCount = state.shadowFrameCount
        let streamsReady = (pCount > 0 && sCount > 0)
        let liveSkew: Int = {
            if let lp = state.lastPrimaryPtsUs, let ls = state.lastShadowPtsUs {
                return Int(abs(lp - ls))
            }
            return -1
        }()
        let nowSec = Date().timeIntervalSince1970
        let isWarmupPair = streamsReady && (pCount + sCount) <= 4
        let shouldUpdateHud = isWarmupPair || (nowSec - state.lastHudUpdateSec) >= 0.25
        if shouldUpdateHud {
            state.lastHudUpdateSec = nowSec
        }
        let work = state.pendingRear
        state.lock.unlock()

        if shouldUpdateHud, let pDev {
            let expUs = Self.safeMicroseconds(from: pDev.exposureDuration)
            let iso = Self.safeFiniteFloat(pDev.iso)
            let lens = Self.safeFiniteFloat(pDev.lensPosition)
            let rotRps = imuRecorder.latestRotRateRps()
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.liveStreamReady = streamsReady
                self.livePairSkewUs = liveSkew
                self.liveExposureUs = expUs
                self.liveIso = iso
                self.liveLensPos = lens
                self.liveImuRotRps = rotRps
            }
        }

        guard var active = work else { return }

        if DispatchTime.now() > active.deadlineTime {
            state.lock.lock()
            guard state.pendingRear?.captureId == active.captureId else {
                state.lock.unlock()
                return
            }
            state.pendingRear = nil
            state.activeCaptureToken = nil
            state.lock.unlock()

            if active.bestPrimary != nil && active.bestShadow != nil {
                ioQueue.async { [weak self] in
                    self?.finalizeRearWork(active)
                }
            } else {
                finishWithError("Rear capture timed out (P=\(pCount), S=\(sCount))", bundleDir: active.bundleDir)
            }
            return
        }

        switch active.phase {
        case .collectingPair:
            guard let pDev, let sDev else {
                state.lock.lock()
                if state.pendingRear?.captureId == active.captureId {
                    state.pendingRear = nil
                    state.activeCaptureToken = nil
                }
                state.lock.unlock()
                finishWithError("Rear devices unavailable", bundleDir: active.bundleDir)
                return
            }
            let dev = isPrimary ? pDev : sDev
            guard let copy = Self.copySampleFrame(sampleBuffer, device: dev, ptsUs: ptsUs, renderJpeg: false, ciContext: state.ciContext) else {
                break
            }
            if isPrimary {
                active.latestPrimary = copy
            } else {
                active.latestShadow = copy
            }
            if let pLatest = active.latestPrimary, let sLatest = active.latestShadow {
                let pairSkewUs = Int(abs(pLatest.ptsUs - sLatest.ptsUs))
                if pairSkewUs < active.bestSkewUs {
                    active.bestSkewUs = pairSkewUs
                    active.bestPrimary = pLatest
                    active.bestShadow = sLatest
                }
                if !isPrimary || active.pairAttempts == 0 {
                    active.pairAttempts += 1
                }
            }
            let pairReady = active.bestPrimary != nil
                && active.bestShadow != nil
                && (active.bestSkewUs <= 1_000 || active.pairAttempts >= 4)
            if pairReady {
                if active.wantsBurst {
                    Self.lockShortShutter(on: sDev, targetUs: 500)
                    active.phase = .settlingBurst
                    active.burstSettleLeft = 5
                    active.deadlineTime = .now() + 2.5
                } else if active.wantsMotion {
                    active.phase = .collectingMotion
                    active.deadlineTime = .now() + 2.0
                } else {
                    claimAndFinalizeRear(active)
                    return
                }
            }

        case .settlingBurst:
            guard !isPrimary else { break }
            guard let sDev else {
                claimAndFinalizeRear(active)
                return
            }
            let expUs = Self.safeMicroseconds(from: sDev.exposureDuration)
            active.burstSettleLeft -= 1
            if (expUs > 0 && expUs <= 1200) || active.burstSettleLeft <= 0 {
                active.phase = .collectingBurst
            }

        case .collectingBurst:
            guard !isPrimary else { break }
            guard let sDev else {
                claimAndFinalizeRear(active)
                return
            }
            if let frame = Self.copySampleFrame(sampleBuffer, device: sDev, ptsUs: ptsUs, renderJpeg: false, ciContext: state.ciContext) {
                active.burstFrames.append(frame)
            }
            if active.burstFrames.count >= 8 {
                Self.restoreAutoExposure(on: sDev)
                if active.wantsMotion {
                    active.phase = .collectingMotion
                    active.deadlineTime = .now() + 2.0
                } else {
                    claimAndFinalizeRear(active)
                    return
                }
            }

        case .collectingMotion:
            guard isPrimary else { break }
            active.motionSkipParity += 1
            if active.motionSkipParity % 2 == 0,
               let pCopy = Self.copyDownsampled2xLuma(from: sampleBuffer) {
                active.motionFrames.append((ptsUs, pCopy.width, pCopy.height, pCopy.data))
            }
            if active.motionFrames.count >= 10 {
                claimAndFinalizeRear(active)
                return
            }
        }

        state.lock.lock()
        if state.pendingRear?.captureId == active.captureId {
            state.pendingRear = active
        }
        state.lock.unlock()
    }

    private nonisolated func claimAndFinalizeRear(_ active: PendingRearWork) {
        state.lock.lock()
        guard state.pendingRear?.captureId == active.captureId else {
            state.lock.unlock()
            return
        }
        state.pendingRear = nil
        state.activeCaptureToken = nil
        state.lock.unlock()

        ioQueue.async { [weak self] in
            self?.finalizeRearWork(active)
        }
    }

    private nonisolated func finalizeRearWork(_ active: PendingRearWork) {
        state.lock.lock()
        let sDev = state.shadowDevice
        state.lock.unlock()

        if let sDev {
            Self.restoreAutoExposure(on: sDev)
        }

        guard let pBest = active.bestPrimary, let sBest = active.bestShadow else {
            finishWithError("Failed to capture valid stereo pair", bundleDir: active.bundleDir)
            return
        }

        let imuSnap = imuRecorder.snapshot(centerUs: pBest.ptsUs, halfWindowUs: active.wantsMotion ? 600_000 : 250_000)
        let expSec = max(1e-6, Double(max(1, pBest.exposureUs)) * 1e-6)
        let aperture = (active.primaryAperture.isFinite && active.primaryAperture > 0) ? Double(active.primaryAperture) : 1.6
        let isoVal = (pBest.iso.isFinite && pBest.iso > 0) ? Double(pBest.iso) : 100.0
        let ev100 = log2((aperture * aperture) / expSec)
            - log2(max(isoVal, 12.5) / 100.0)
        let evMilli = Self.safeRoundedInt(ev100 * 1000.0)

        do {
            try pBest.luma.data.write(to: active.bundleDir.appendingPathComponent("primary_y.bin"))
            try sBest.luma.data.write(to: active.bundleDir.appendingPathComponent("shadow_y.bin"))
            if let jpeg = pBest.jpegPreview ?? Self.encodeGrayscalePreviewJpeg(from: pBest.luma) {
                try jpeg.write(to: active.bundleDir.appendingPathComponent("preview.jpg"))
            }
            for (idx, bf) in active.burstFrames.enumerated() {
                try bf.luma.data.write(to: active.bundleDir.appendingPathComponent("burst_\(idx).bin"))
            }
            for (idx, mf) in active.motionFrames.enumerated() {
                try mf.data.write(to: active.bundleDir.appendingPathComponent("motion_\(idx).bin"))
            }
            let imuData = try JSONEncoder().encode(imuSnap.window)
            try imuData.write(to: active.bundleDir.appendingPathComponent("imu.json"))

            let ts = Self.isoTimestamp()
            let meta = LabCaptureMetadata(
                schemaVersion: 2,
                bundleId: active.bundleId,
                timestamp: ts,
                deviceModel: Self.hardwareModelIdentifier(),
                captureMode: CaptureModeTab.rearDualCam.rawValue,
                experimentId: active.experimentId,
                sceneLabel: active.sceneClass.legacySceneLabel,
                sceneClass: active.sceneClass.rawValue,
                distanceLabel: active.distanceLabel.rawValue,
                tiltDeg: active.tiltDeg,
                holdMode: active.holdMode.rawValue,
                gdcRequested: active.gdcRequested,
                notes: active.notes,
                lensPairId: active.lensPairId,
                zoomD10: active.zoomD10,
                shadowResTier: Self.shadowResTier(width: sBest.luma.width),
                primaryDeviceType: active.primaryDeviceType,
                shadowDeviceType: active.shadowDeviceType,
                primaryWidth: pBest.luma.width,
                primaryHeight: pBest.luma.height,
                primaryStride: pBest.luma.width,
                shadowWidth: sBest.luma.width,
                shadowHeight: sBest.luma.height,
                shadowStride: sBest.luma.width,
                primaryGdcSupported: active.primaryGdcSupported,
                shadowGdcSupported: active.shadowGdcSupported,
                primaryGdcEnabled: active.primaryGdcEnabled,
                shadowGdcEnabled: active.shadowGdcEnabled,
                primaryIntrinsicsFromAttachment: pBest.intrinsics != nil,
                shadowIntrinsicsFromAttachment: sBest.intrinsics != nil,
                kPrimary: pBest.intrinsics ?? active.fallbackPrimaryK,
                kShadow: sBest.intrinsics ?? active.fallbackShadowK,
                rRowMajor: active.rRowMajor,
                tMeters: active.tMeters,
                extrinsicRawHex: active.extrinsicRawHex,
                pairSkewUs: active.bestSkewUs,
                primaryLensPosition: pBest.lensPosition,
                shadowLensPosition: sBest.lensPosition,
                primaryExposureUs: pBest.exposureUs,
                shadowExposureUs: sBest.exposureUs,
                primaryIso: pBest.iso,
                shadowIso: sBest.iso,
                ambientEvMilli: evMilli,
                imuSampleCount: imuSnap.window.count,
                imuRotMeanUrps: imuSnap.meanRotUrps,
                imuExcessSkewUs: imuSnap.excessSkewUs,
                burstCount: active.burstFrames.count,
                burstWidth: active.burstFrames.first?.luma.width,
                burstHeight: active.burstFrames.first?.luma.height,
                burstStride: active.burstFrames.first?.luma.width,
                burstExposureUs: active.burstFrames.map(\.exposureUs),
                burstHostUs: active.burstFrames.map(\.hostUs),
                burstPtsUs: active.burstFrames.map(\.ptsUs),
                motionFrameCount: active.motionFrames.count,
                motionWidth: active.motionFrames.first?.width,
                motionHeight: active.motionFrames.first?.height,
                motionPtsUs: active.motionFrames.map(\.ptsUs)
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            try encoder.encode(meta).write(to: active.bundleDir.appendingPathComponent("meta.json"))

            let summary = CapturedBundleSummary(
                id: active.bundleId,
                bundleDir: active.bundleDir,
                previewURL: active.bundleDir.appendingPathComponent("preview.jpg"),
                timestamp: ts,
                experimentId: active.experimentId,
                sceneClass: active.sceneClass.rawValue,
                distanceLabel: active.distanceLabel.rawValue,
                captureMode: CaptureModeTab.rearDualCam.rawValue,
                zoomD10: active.zoomD10,
                pairSkewUs: active.bestSkewUs,
                burstCount: active.burstFrames.count,
                primaryGdcEnabled: active.primaryGdcEnabled
            )
            commitCompletedBundle(
                summary,
                status: "Saved \(active.sceneClass.rawValue) (skew=\(active.bestSkewUs)us, burst=\(active.burstFrames.count))"
            )
        } catch {
            finishWithError("Save error: \(error.localizedDescription)", bundleDir: active.bundleDir)
        }
    }
}

extension LabCaptureEngine: AVCaptureDataOutputSynchronizerDelegate {
    nonisolated func dataOutputSynchronizer(
        _ synchronizer: AVCaptureDataOutputSynchronizer,
        didOutput synchronizedDataCollection: AVCaptureSynchronizedDataCollection
    ) {
        state.lock.lock()
        let mode = state.activeMode
        let pOut = state.primaryVideoOutput
        let dOut = state.depthOutput
        state.lock.unlock()

        guard mode == .frontTrueDepth,
              let pOut, let dOut,
              let pSync = synchronizedDataCollection.synchronizedData(for: pOut) as? AVCaptureSynchronizedSampleBufferData,
              !pSync.sampleBufferWasDropped else {
            return
        }
        let dSync = synchronizedDataCollection.synchronizedData(for: dOut) as? AVCaptureSynchronizedDepthData
        handleFrontSyncedPair(vBuf: pSync.sampleBuffer, dSync: dSync)
    }

    private nonisolated func handleFrontSyncedPair(vBuf: CMSampleBuffer, dSync: AVCaptureSynchronizedDepthData?) {
        state.lock.lock()
        let syncClock = state.activeSession.synchronizationClock
        let pDev = state.primaryDevice
        state.lock.unlock()

        let vPtsUs = Self.extractAlignedTimestampUs(from: vBuf, syncClock: syncClock)

        state.lock.lock()
        state.primaryFrameCount += 1
        let pCount = state.primaryFrameCount
        let nowSec = Date().timeIntervalSince1970
        let isWarmup = pCount <= 2
        let shouldUpdateHud = isWarmup || (nowSec - state.lastHudUpdateSec) >= 0.25
        if shouldUpdateHud {
            state.lastHudUpdateSec = nowSec
        }
        let work = state.pendingFront
        state.lock.unlock()

        if shouldUpdateHud, let pDev {
            let expUs = Self.safeMicroseconds(from: pDev.exposureDuration)
            let iso = Self.safeFiniteFloat(pDev.iso)
            let rotRps = imuRecorder.latestRotRateRps()
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                self.liveStreamReady = true
                self.livePairSkewUs = 0
                self.liveExposureUs = expUs
                self.liveIso = iso
                self.liveImuRotRps = rotRps
            }
        }

        guard let active = work else { return }
        if DispatchTime.now() > active.deadlineTime {
            state.lock.lock()
            if state.pendingFront?.captureId == active.captureId {
                state.pendingFront = nil
                state.activeCaptureToken = nil
            }
            state.lock.unlock()
            finishWithError("Timed out waiting for TrueDepth frame", bundleDir: active.bundleDir)
            return
        }

        guard let dSync, !dSync.depthDataWasDropped, let pDev else {
            return
        }

        state.lock.lock()
        guard state.pendingFront?.captureId == active.captureId else {
            state.lock.unlock()
            return
        }
        state.pendingFront = nil
        state.activeCaptureToken = nil
        state.lock.unlock()

        let depthF16 = dSync.depthData.converting(toDepthDataType: kCVPixelFormatType_DepthFloat16)
        let dPtsUs = Self.extractAlignedTimestampUs(fromTime: dSync.timestamp, syncClock: syncClock)
        let depthSkewUs = Int(abs(vPtsUs - dPtsUs))

        guard let vCopy = Self.copySampleFrame(vBuf, device: pDev, ptsUs: vPtsUs, renderJpeg: false, ciContext: state.ciContext),
              let dCopy = Self.copyPixelBufferBytes(depthF16.depthDataMap, bytesPerPixel: 2) else {
            finishWithError("Failed to read TrueDepth buffer", bundleDir: active.bundleDir)
            return
        }

        let cal = depthF16.cameraCalibrationData
        let kTd: [Double]
        let dcx: Double
        let dcy: Double
        let invLut: [Double]
        if let cal {
            let ref = cal.intrinsicMatrixReferenceDimensions
            let sx = ref.width > 0 ? Double(dCopy.width) / Double(ref.width) : 1.0
            let sy = ref.height > 0 ? Double(dCopy.height) / Double(ref.height) : 1.0
            let m = cal.intrinsicMatrix
            kTd = [
                Double(m[0, 0]) * sx,
                Double(m[1, 1]) * sy,
                Double(m[2, 0]) * sx,
                Double(m[2, 1]) * sy,
            ]
            dcx = Double(cal.lensDistortionCenter.x) * sx
            dcy = Double(cal.lensDistortionCenter.y) * sy
            invLut = Self.decodeLut(cal.inverseLensDistortionLookupTable)
        } else {
            kTd = Self.fallbackIntrinsics(for: pDev, width: dCopy.width, height: dCopy.height)
            dcx = Double(dCopy.width) * 0.5
            dcy = Double(dCopy.height) * 0.5
            invLut = []
        }

        let tdAccuracyAbs = depthF16.depthDataAccuracy == .absolute
        let tdIsFiltered = depthF16.isDepthDataFiltered
        let tdQualityHigh = depthF16.depthDataQuality == .high

        ioQueue.async { [weak self] in
            guard let self else { return }
            let imuSnap = self.imuRecorder.snapshot(centerUs: vPtsUs)
            do {
                try dCopy.data.write(to: active.bundleDir.appendingPathComponent("depth_f16.bin"))
                try vCopy.luma.data.write(to: active.bundleDir.appendingPathComponent("primary_y.bin"))
                if let jpeg = Self.encodeGrayscalePreviewJpeg(from: vCopy.luma) {
                    try jpeg.write(to: active.bundleDir.appendingPathComponent("preview.jpg"))
                }
                try JSONEncoder().encode(imuSnap.window)
                    .write(to: active.bundleDir.appendingPathComponent("imu.json"))

                let ts = Self.isoTimestamp()
                let meta = LabCaptureMetadata(
                    schemaVersion: 2,
                    bundleId: active.bundleId,
                    timestamp: ts,
                    deviceModel: Self.hardwareModelIdentifier(),
                    captureMode: CaptureModeTab.frontTrueDepth.rawValue,
                    experimentId: active.experimentId,
                    sceneLabel: active.sceneClass.legacySceneLabel,
                    sceneClass: active.sceneClass.rawValue,
                    distanceLabel: active.distanceLabel.rawValue,
                    tiltDeg: active.tiltDeg,
                    holdMode: active.holdMode.rawValue,
                    gdcRequested: active.gdcRequested,
                    notes: active.notes,
                    primaryWidth: vCopy.luma.width,
                    primaryHeight: vCopy.luma.height,
                    primaryStride: vCopy.luma.width,
                    kPrimary: vCopy.intrinsics,
                    primaryExposureUs: vCopy.exposureUs,
                    primaryIso: vCopy.iso,
                    imuSampleCount: imuSnap.window.count,
                    imuRotMeanUrps: imuSnap.meanRotUrps,
                    imuExcessSkewUs: imuSnap.excessSkewUs,
                    depthWidth: dCopy.width,
                    depthHeight: dCopy.height,
                    depthStrideElems: dCopy.width,
                    kTd: kTd,
                    distortionCenterX: dcx,
                    distortionCenterY: dcy,
                    inverseLensDistortionLut: invLut,
                    tdAccuracyAbs: tdAccuracyAbs,
                    tdIsFiltered: tdIsFiltered,
                    tdQualityHigh: tdQualityHigh,
                    depthSkewUs: depthSkewUs
                )
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                try encoder.encode(meta).write(to: active.bundleDir.appendingPathComponent("meta.json"))

                let summary = CapturedBundleSummary(
                    id: active.bundleId,
                    bundleDir: active.bundleDir,
                    previewURL: active.bundleDir.appendingPathComponent("preview.jpg"),
                    timestamp: ts,
                    experimentId: active.experimentId,
                    sceneClass: active.sceneClass.rawValue,
                    distanceLabel: active.distanceLabel.rawValue,
                    captureMode: CaptureModeTab.frontTrueDepth.rawValue,
                    zoomD10: 10,
                    pairSkewUs: depthSkewUs,
                    burstCount: 0,
                    primaryGdcEnabled: false
                )
                self.commitCompletedBundle(summary, status: "Saved Front TrueDepth (\(dCopy.width)x\(dCopy.height))")
            } catch {
                self.finishWithError("Front save error: \(error.localizedDescription)", bundleDir: active.bundleDir)
            }
        }
    }
}

extension LabCaptureEngine: AVCapturePhotoCaptureDelegate {
    nonisolated func photoOutput(
        _ output: AVCapturePhotoOutput,
        didFinishProcessingPhoto photo: AVCapturePhoto,
        error: Error?
    ) {
        state.lock.lock()
        let active = state.pendingAppleDepth
        if let active, state.activeCaptureToken == active.captureId {
            state.activeCaptureToken = nil
        }
        state.pendingAppleDepth = nil
        let dev = state.primaryDevice
        let syncClock = state.activeSession.synchronizationClock
        state.lock.unlock()

        guard let active else { return }
        if let error {
            finishWithError("Apple Depth error: \(error.localizedDescription)", bundleDir: active.bundleDir)
            return
        }

        let centerUs = Self.extractAlignedTimestampUs(fromTime: photo.timestamp, syncClock: syncClock)
        let actualGdc = (dev?.isGeometricDistortionCorrectionSupported ?? false)
            ? (dev?.isGeometricDistortionCorrectionEnabled ?? false)
            : false
        let jpegData = photo.fileDataRepresentation()

        var depthCopy: PixelPlaneCopy?
        var dFormat = ""
        var dAbs = false
        var dFilt = false
        var dHigh = false
        var wideK: [Double]?
        var wideCenter: [Double]?
        var wideLut: [Double]?
        var wideInvLut: [Double]?

        if let depthData = photo.depthData {
            let disp = depthData.converting(toDepthDataType: kCVPixelFormatType_DisparityFloat32)
            depthCopy = Self.copyPixelBufferBytes(disp.depthDataMap, bytesPerPixel: 4)
            if depthCopy != nil {
                dFormat = "DisparityFloat32"
            }
            dAbs = disp.depthDataAccuracy == .absolute
            dFilt = disp.isDepthDataFiltered
            dHigh = disp.depthDataQuality == .high
            if let cal = disp.cameraCalibrationData {
                let m = cal.intrinsicMatrix
                wideK = [Double(m[0, 0]), Double(m[1, 1]), Double(m[2, 0]), Double(m[2, 1])]
                wideCenter = [Double(cal.lensDistortionCenter.x), Double(cal.lensDistortionCenter.y)]
                wideLut = Self.decodeLut(cal.lensDistortionLookupTable)
                wideInvLut = Self.decodeLut(cal.inverseLensDistortionLookupTable)
            }
        }

        let capturedDepthCopy = depthCopy
        let capturedDFormat = dFormat
        let capturedDAbs = dAbs
        let capturedDFilt = dFilt
        let capturedDHigh = dHigh
        let capturedWideK = wideK
        let capturedWideCenter = wideCenter
        let capturedWideLut = wideLut
        let capturedWideInvLut = wideInvLut

        ioQueue.async { [weak self] in
            guard let self else { return }
            let imuSnap = self.imuRecorder.snapshot(centerUs: centerUs)
            do {
                if let jpegData {
                    try jpegData.write(to: active.bundleDir.appendingPathComponent("preview.jpg"))
                }
                if let capturedDepthCopy {
                    try capturedDepthCopy.data.write(to: active.bundleDir.appendingPathComponent("apple_disparity_f32.bin"))
                }
                let dWidth = capturedDepthCopy?.width ?? 0
                let dHeight = capturedDepthCopy?.height ?? 0

                try JSONEncoder().encode(imuSnap.window)
                    .write(to: active.bundleDir.appendingPathComponent("imu.json"))

                let ts = Self.isoTimestamp()
                let meta = LabCaptureMetadata(
                    schemaVersion: 2,
                    bundleId: active.bundleId,
                    timestamp: ts,
                    deviceModel: Self.hardwareModelIdentifier(),
                    captureMode: CaptureModeTab.dualWideDepth.rawValue,
                    experimentId: active.experimentId,
                    sceneLabel: active.sceneClass.legacySceneLabel,
                    sceneClass: active.sceneClass.rawValue,
                    distanceLabel: active.distanceLabel.rawValue,
                    tiltDeg: active.tiltDeg,
                    holdMode: active.holdMode.rawValue,
                    gdcRequested: active.gdcRequested,
                    notes: active.notes,
                    primaryGdcEnabled: actualGdc,
                    imuSampleCount: imuSnap.window.count,
                    imuRotMeanUrps: imuSnap.meanRotUrps,
                    imuExcessSkewUs: imuSnap.excessSkewUs,
                    appleDepthWidth: dWidth,
                    appleDepthHeight: dHeight,
                    appleDepthPixelFormat: capturedDFormat,
                    appleDepthAccuracyAbs: capturedDAbs,
                    appleDepthIsFiltered: capturedDFilt,
                    appleDepthQualityHigh: capturedDHigh,
                    wideCalibrationIntrinsics: capturedWideK,
                    wideCalibrationDistortionCenter: capturedWideCenter,
                    wideCalibrationLut: capturedWideLut,
                    wideCalibrationInverseLut: capturedWideInvLut
                )
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                try encoder.encode(meta).write(to: active.bundleDir.appendingPathComponent("meta.json"))

                let summary = CapturedBundleSummary(
                    id: active.bundleId,
                    bundleDir: active.bundleDir,
                    previewURL: active.bundleDir.appendingPathComponent("preview.jpg"),
                    timestamp: ts,
                    experimentId: active.experimentId,
                    sceneClass: active.sceneClass.rawValue,
                    distanceLabel: active.distanceLabel.rawValue,
                    captureMode: CaptureModeTab.dualWideDepth.rawValue,
                    zoomD10: 10,
                    pairSkewUs: 0,
                    burstCount: 0,
                    primaryGdcEnabled: actualGdc
                )
                self.commitCompletedBundle(summary, status: "Saved Apple Depth (\(dWidth)x\(dHeight))")
            } catch {
                self.finishWithError("Apple Depth save error: \(error.localizedDescription)", bundleDir: active.bundleDir)
            }
        }
    }
}

private extension LabCaptureEngine {
    nonisolated static func safeRoundedInt(_ value: Double, fallback: Int = 0) -> Int {
        guard value.isFinite else { return fallback }
        let limit = Double(Int.max / 2)
        let clamped = min(limit, max(-limit, value.rounded()))
        return Int(clamped)
    }

    nonisolated static func safeRoundedInt64(_ value: Double, fallback: Int64 = 0) -> Int64 {
        guard value.isFinite else { return fallback }
        let limit = Double(Int64.max / 2)
        let clamped = min(limit, max(-limit, value.rounded()))
        return Int64(clamped)
    }

    nonisolated static func safeMicroseconds(from time: CMTime, fallback: Int = 0) -> Int {
        guard time.isValid, time.isNumeric else { return fallback }
        return safeRoundedInt(time.seconds * 1_000_000.0, fallback: fallback)
    }

    nonisolated static func safeMicroseconds64(from time: CMTime, fallback: Int64 = 0) -> Int64 {
        guard time.isValid, time.isNumeric else { return fallback }
        return safeRoundedInt64(time.seconds * 1_000_000.0, fallback: fallback)
    }

    nonisolated static func safeFiniteFloat(_ value: Float, fallback: Float = 0) -> Float {
        value.isFinite ? value : fallback
    }

    nonisolated static func extractAlignedTimestampUs(
        from sampleBuffer: CMSampleBuffer,
        syncClock: CMClock?
    ) -> Int64 {
        let pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        return extractAlignedTimestampUs(fromTime: pts, syncClock: syncClock)
    }

    nonisolated static func extractAlignedTimestampUs(
        fromTime pts: CMTime,
        syncClock: CMClock?
    ) -> Int64 {
        let hostFallback = safeMicroseconds64(from: CMClockGetTime(CMClockGetHostTimeClock()))
        if let syncClock, pts.isValid, pts.isNumeric {
            let hostTime = CMSyncConvertTime(pts, from: syncClock, to: CMClockGetHostTimeClock())
            if hostTime.isValid && hostTime.isNumeric && hostTime.seconds.isFinite {
                return safeMicroseconds64(from: hostTime, fallback: hostFallback)
            }
        }
        return safeMicroseconds64(from: pts, fallback: hostFallback)
    }

    nonisolated static func encodeGrayscalePreviewJpeg(from luma: PixelPlaneCopy) -> Data? {
        let width = luma.width
        let height = luma.height
        guard width > 0, height > 0, luma.data.count >= width * height else {
            return nil
        }
        guard let provider = CGDataProvider(data: luma.data as CFData),
              let cgImage = CGImage(
                  width: width,
                  height: height,
                  bitsPerComponent: 8,
                  bitsPerPixel: 8,
                  bytesPerRow: width,
                  space: CGColorSpaceCreateDeviceGray(),
                  bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.none.rawValue),
                  provider: provider,
                  decode: nil,
                  shouldInterpolate: false,
                  intent: .defaultIntent
              ) else {
            return nil
        }
        return UIImage(cgImage: cgImage, scale: 1.0, orientation: .right)
            .jpegData(compressionQuality: 0.78)
    }

    nonisolated static func copySampleFrame(
        _ sampleBuffer: CMSampleBuffer,
        device: AVCaptureDevice,
        ptsUs: Int64,
        renderJpeg: Bool,
        ciContext: CIContext
    ) -> FrameCalibrationCopy? {
        guard let pb = CMSampleBufferGetImageBuffer(sampleBuffer),
              let luma = Self.copyYPlaneTight(from: pb) else {
            return nil
        }
        let hostUs = safeMicroseconds64(from: CMClockGetTime(CMClockGetHostTimeClock()))
        let intr = Self.extractIntrinsics(from: sampleBuffer)
        let expUs = safeMicroseconds(from: device.exposureDuration)

        var jpegData: Data?
        if renderJpeg {
            let ci = CIImage(cvPixelBuffer: pb).oriented(.right)
            if let cs = CGColorSpace(name: CGColorSpace.sRGB) {
                jpegData = ciContext.jpegRepresentation(of: ci, colorSpace: cs, options: [kCGImageDestinationLossyCompressionQuality as CIImageRepresentationOption: 0.78])
            }
        }

        return FrameCalibrationCopy(
            ptsUs: ptsUs,
            hostUs: hostUs,
            exposureUs: expUs,
            iso: safeFiniteFloat(device.iso),
            lensPosition: safeFiniteFloat(device.lensPosition),
            intrinsics: intr,
            luma: luma,
            jpegPreview: jpegData
        )
    }

    nonisolated static func copyYPlaneTight(from pb: CVPixelBuffer) -> PixelPlaneCopy? {
        CVPixelBufferLockBaseAddress(pb, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }

        let w = CVPixelBufferGetWidthOfPlane(pb, 0)
        let h = CVPixelBufferGetHeightOfPlane(pb, 0)
        let stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0)
        guard w > 0, h > 0, let base = CVPixelBufferGetBaseAddressOfPlane(pb, 0) else {
            return nil
        }
        var data = Data(count: w * h)
        data.withUnsafeMutableBytes { dstRaw in
            guard let dst = dstRaw.baseAddress else { return }
            for y in 0..<h {
                memcpy(dst.advanced(by: y * w), base.advanced(by: y * stride), w)
            }
        }
        return PixelPlaneCopy(width: w, height: h, data: data)
    }

    nonisolated static func copyDownsampled2xLuma(from sampleBuffer: CMSampleBuffer) -> PixelPlaneCopy? {
        guard let pb = CMSampleBufferGetImageBuffer(sampleBuffer) else { return nil }
        CVPixelBufferLockBaseAddress(pb, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }

        let w = CVPixelBufferGetWidthOfPlane(pb, 0)
        let h = CVPixelBufferGetHeightOfPlane(pb, 0)
        let stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0)
        let nw = w / 2
        let nh = h / 2
        guard nw > 0, nh > 0, let base = CVPixelBufferGetBaseAddressOfPlane(pb, 0) else {
            return nil
        }
        let src = base.assumingMemoryBound(to: UInt8.self)
        var data = Data(count: nw * nh)
        data.withUnsafeMutableBytes { dstRaw in
            guard let dst = dstRaw.bindMemory(to: UInt8.self).baseAddress else { return }
            for y in 0..<nh {
                let r0 = src.advanced(by: (y * 2) * stride)
                let r1 = src.advanced(by: (y * 2 + 1) * stride)
                let outRow = dst.advanced(by: y * nw)
                for x in 0..<nw {
                    let sx = x * 2
                    let sum = Int(r0[sx]) + Int(r0[sx + 1]) + Int(r1[sx]) + Int(r1[sx + 1])
                    outRow[x] = UInt8((sum + 2) >> 2)
                }
            }
        }
        return PixelPlaneCopy(width: nw, height: nh, data: data)
    }

    nonisolated static func copyPixelBufferBytes(_ pb: CVPixelBuffer, bytesPerPixel: Int) -> PixelPlaneCopy? {
        CVPixelBufferLockBaseAddress(pb, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }

        let w = CVPixelBufferGetWidth(pb)
        let h = CVPixelBufferGetHeight(pb)
        let bpr = CVPixelBufferGetBytesPerRow(pb)
        let rowBytes = w * bytesPerPixel
        guard w > 0, h > 0, bpr >= rowBytes, let base = CVPixelBufferGetBaseAddress(pb) else {
            return nil
        }
        var data = Data(count: rowBytes * h)
        data.withUnsafeMutableBytes { dstRaw in
            guard let dst = dstRaw.baseAddress else { return }
            for y in 0..<h {
                memcpy(dst.advanced(by: y * rowBytes), base.advanced(by: y * bpr), rowBytes)
            }
        }
        return PixelPlaneCopy(width: w, height: h, data: data)
    }

    nonisolated static func extractIntrinsics(from sampleBuffer: CMSampleBuffer) -> [Double]? {
        guard let att = CMGetAttachment(
            sampleBuffer,
            key: kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix,
            attachmentModeOut: nil
        ) as? Data, att.count >= MemoryLayout<matrix_float3x3>.size else {
            return nil
        }
        let m = att.withUnsafeBytes { $0.loadUnaligned(as: matrix_float3x3.self) }
        let fx = Double(m[0, 0])
        let fy = Double(m[1, 1])
        let cx = Double(m[2, 0])
        let cy = Double(m[2, 1])
        guard fx > 0, fy > 0, cx.isFinite, cy.isFinite else { return nil }
        return [fx, fy, cx, cy]
    }

    nonisolated static func fallbackIntrinsics(for device: AVCaptureDevice, width: Int, height: Int) -> [Double] {
        let gdcFov = Double(device.activeFormat.geometricDistortionCorrectedVideoFieldOfView)
        let rawFov = Double(device.activeFormat.videoFieldOfView)
        let useGdc = device.isGeometricDistortionCorrectionSupported
            && device.isGeometricDistortionCorrectionEnabled
            && gdcFov > 1.0 && gdcFov < 175.0
        let fov = useGdc ? gdcFov : ((rawFov > 1.0 && rawFov < 175.0) ? rawFov : 65.0)
        let fx = (Double(width) * 0.5) / tan((fov * .pi / 180.0) * 0.5)
        return [fx, fx, Double(width) * 0.5, Double(height) * 0.5]
    }

    nonisolated static func decodeExtrinsics(from pDev: AVCaptureDevice, to sDev: AVCaptureDevice) -> ([Double], [Double], String) {
        guard let data = AVCaptureDevice.extrinsicMatrix(from: pDev, to: sDev),
              data.count >= MemoryLayout<matrix_float4x3>.size else {
            return ([1, 0, 0, 0, 1, 0, 0, 0, 1], [0, 0, 0], "")
        }
        let m = data.withUnsafeBytes { $0.loadUnaligned(as: matrix_float4x3.self) }
        let r = [
            Double(m.columns.0.x), Double(m.columns.1.x), Double(m.columns.2.x),
            Double(m.columns.0.y), Double(m.columns.1.y), Double(m.columns.2.y),
            Double(m.columns.0.z), Double(m.columns.1.z), Double(m.columns.2.z),
        ]
        let t = [Double(m.columns.3.x) * 0.001, Double(m.columns.3.y) * 0.001, Double(m.columns.3.z) * 0.001]
        let hex = data.map { String(format: "%02x", $0) }.joined()
        return (r, t, hex)
    }

    nonisolated static func decodeLut(_ data: Data?) -> [Double] {
        guard let data, data.count >= 8, data.count % MemoryLayout<Float>.size == 0 else {
            return []
        }
        let count = data.count / MemoryLayout<Float>.size
        return data.withUnsafeBytes { raw in
            (0..<count).map { Double(raw.loadUnaligned(fromByteOffset: $0 * 4, as: Float.self)) }
        }
    }

    nonisolated static func selectMultiCamFormat(
        for device: AVCaptureDevice,
        targetWidth: Int,
        targetHeight: Int,
        targetFps: Double
    ) -> AVCaptureDevice.Format? {
        let candidates = device.formats.filter { fmt in
            guard fmt.isMultiCamSupported else { return false }
            let sub = CMFormatDescriptionGetMediaSubType(fmt.formatDescription)
            guard sub == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
                    || sub == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange else {
                return false
            }
            let dim = CMVideoFormatDescriptionGetDimensions(fmt.formatDescription)
            guard dim.width == targetWidth && dim.height == targetHeight else { return false }
            return fmt.videoSupportedFrameRateRanges.contains { $0.maxFrameRate >= targetFps - 0.5 }
        }
        return candidates.first {
            CMFormatDescriptionGetMediaSubType($0.formatDescription) == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
        } ?? candidates.first
    }

    nonisolated static func applyFrameRate(_ fps: Int32, to device: AVCaptureDevice) {
        let targetDur = CMTime(value: 1, timescale: fps)
        guard let range = device.activeFormat.videoSupportedFrameRateRanges.first(where: {
            $0.minFrameRate <= Double(fps) + 0.5 && $0.maxFrameRate >= Double(fps) - 0.5
        }) else { return }
        let minDur = max(targetDur, range.minFrameDuration)
        let maxDur = min(targetDur, range.maxFrameDuration)
        if CMTimeCompare(minDur, maxDur) <= 0 {
            device.activeVideoMinFrameDuration = minDur
            device.activeVideoMaxFrameDuration = minDur
        }
    }

    nonisolated static func lockShortShutter(on device: AVCaptureDevice, targetUs: Int) {
        guard (try? device.lockForConfiguration()) != nil else { return }
        defer { device.unlockForConfiguration() }
        let fmt = device.activeFormat
        let reqDur = CMTime(value: Int64(targetUs), timescale: 1_000_000)
        let clampedDur = max(fmt.minExposureDuration, min(fmt.maxExposureDuration, reqDur))
        let safeIso = safeFiniteFloat(device.iso, fallback: 200.0)
        let targetIso = min(fmt.maxISO, max(fmt.minISO, max(safeIso * 4.0, 800.0)))
        device.setExposureModeCustom(duration: clampedDur, iso: targetIso)
    }

    nonisolated static func restoreAutoExposure(on device: AVCaptureDevice) {
        guard (try? device.lockForConfiguration()) != nil else { return }
        defer { device.unlockForConfiguration() }
        if device.isExposureModeSupported(.continuousAutoExposure) {
            device.exposureMode = .continuousAutoExposure
        }
    }

    nonisolated static func shadowResTier(width: Int) -> Int {
        if width >= 4096 { return 3 }
        if width >= 2560 { return 2 }
        if width >= 1280 { return 1 }
        return 0
    }

    nonisolated static func isoTimestamp() -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f.string(from: Date())
    }

    nonisolated static func hardwareModelIdentifier() -> String {
        var sysinfo = utsname()
        uname(&sysinfo)
        return withUnsafePointer(to: &sysinfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: Int(_SYS_NAMELEN)) {
                String(cString: $0)
            }
        }
    }
}
