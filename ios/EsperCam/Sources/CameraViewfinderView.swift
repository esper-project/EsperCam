import SwiftUI
#if canImport(UIKit)
import UIKit
import UIKit.UIGestureRecognizerSubclass
#endif
import AVFoundation
import AVKit
import EsperCore
import EsperCapture

/// Apple-Camera-style viewfinder wired to `EsperCaptureController` (Photo: MultiCam Rear
/// epigeometry / Front Unfiltered TrueDepth; Video: telemetry-blind) and 100 Hz `EsperSensorManager`,
/// with Top Bar, Developer Layer 1 HUD, dynamic Zoom Pills + pinch, Shutter + `PHOTO`/`VIDEO` bar,
/// Gallery Thumbnail, and Flip Camera button.
public struct CameraViewfinderView: View {
    @ObservedObject public var viewModel: CaptureViewModel
    @ObservedObject public var captureController: EsperCaptureController
    @ObservedObject public var albumService: EsperAlbumService

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var isPressingShutter: Bool = false
    @State private var isQuickVideoHold: Bool = false
    @State private var shutterHoldTask: Task<Void, Never>?
    @State private var shutterCurtainOpacity: Double = 0.0
    @State private var shutterBlinkTask: Task<Void, Never>? = nil
    @State private var thumbnailPopScale: CGFloat = 1.0
    @State private var thumbnailPopTask: Task<Void, Never>? = nil
    @State private var focusReticlePoint: CGPoint? = nil
    @State private var focusReticleScale: CGFloat = 1.35
    @State private var focusReticleTask: Task<Void, Never>? = nil
    @State private var showSceneGuidanceDetail: Bool = false
    @Namespace private var modePillNamespace
    @State private var isDraggingZoomPills: Bool = false
    @State private var zoomPillDragBase: CGFloat = 1.0
    @State private var lastZoomTickFactor: CGFloat = 1.0

    public init(
        viewModel: CaptureViewModel,
        captureController: EsperCaptureController,
        albumService: EsperAlbumService
    ) {
        self.viewModel = viewModel
        self.captureController = captureController
        self.albumService = albumService
    }

    public var body: some View {
        GeometryReader { safeProxy in
            let topChromeHeight = safeProxy.safeAreaInsets.top + 54
            let bottomDeckHeight = safeProxy.safeAreaInsets.bottom + 148

            ZStack {
                // Full-screen stage: preview layer, aspect-ratio veil, and focus reticle share
                // the exact physical screen coordinate space (0..fullW x 0..fullH).
                GeometryReader { fullProxy in
                    let frameGeom = EsperViewfinderFrameGeometry.compute(
                        containerSize: fullProxy.size,
                        topChromeHeight: topChromeHeight,
                        bottomDeckHeight: bottomDeckHeight,
                        sensorAspectRatio: captureController.activePreviewAspectRatio,
                        targetAspectRatio: captureController.aspectRatio,
                        captureMode: captureController.captureMode
                    )

                    ZStack {
                        Color.black

                        if viewModel.shouldUseSimulatorFeed {
                            SimulatorViewfinder(
                                isRecording: viewModel.captureState == .recording,
                                recordingSeconds: viewModel.recordingSeconds,
                                aspectRatio: captureController.aspectRatio
                            )
                            .frame(width: max(0, frameGeom.sensorRect.width), height: max(0, frameGeom.sensorRect.height))
                            .position(x: frameGeom.sensorRect.midX, y: frameGeom.sensorRect.midY)
                        } else {
                            CameraPreviewRepresentable(
                                captureController: captureController,
                                sensorRect: frameGeom.sensorRect,
                                cropRect: frameGeom.cropRect,
                                onHardwareTrigger: {
                                    handleHardwareTrigger()
                                },
                                onFocusTap: { viewPoint in
                                    showSceneGuidanceDetail = false
                                    showFocusReticle(at: viewPoint)
                                },
                                onOneHandedZoomBegan: {
                                    showSceneGuidanceDetail = false
                                    dismissFocusReticleImmediately()
                                }
                            )
                        }

                        AspectRatioMaskOverlay(
                            cropRect: frameGeom.cropRect,
                            isCropped: frameGeom.isCropped
                        )

                        Rectangle()
                            .fill(Color.black)
                            .opacity(shutterCurtainOpacity)
                            .frame(width: max(0, frameGeom.cropRect.width), height: max(0, frameGeom.cropRect.height))
                            .position(x: frameGeom.cropRect.midX, y: frameGeom.cropRect.midY)
                            .allowsHitTesting(false)

                        if let pt = focusReticlePoint {
                            RoundedRectangle(cornerRadius: 4)
                                .strokeBorder(Color.yellow, lineWidth: 1.5)
                                .frame(width: 68, height: 68)
                                .scaleEffect(focusReticleScale)
                                .position(pt)
                                .allowsHitTesting(false)
                        }
                    }
                    .frame(width: fullProxy.size.width, height: fullProxy.size.height)
                }
                .ignoresSafeArea()

                if captureController.isFlippingCamera {
                    Rectangle()
                        .fill(.ultraThinMaterial)
                        .overlay(Color.black.opacity(0.35))
                        .ignoresSafeArea()
                        .allowsHitTesting(false)
                        .transition(.opacity)
                }

                // Viewfinder HUD & Controls Overlay (safe-area aware)
                VStack(spacing: 0) {
                topBar
                    .padding(.horizontal, 16)
                    .padding(.top, 10)
                    .padding(.bottom, 8)
                    .background {
                        Color.clear
                            .contentShape(Rectangle())
                            .onTapGesture {}
                    }

                if viewModel.isDeveloperMode {
                    DeveloperLiveTelemetryHUD(
                        snapshot: viewModel.liveTelemetry,
                        isRecording: viewModel.captureState == .recording
                    )
                    .padding(.horizontal, 12)
                    .padding(.top, 8)
                    .allowsHitTesting(false)
                } else if captureController.captureMode == .photo && viewModel.captureState == .idle {
                    SceneReadinessPill(
                        guidance: EsperSceneGuidance.evaluate(
                            snapshot: viewModel.finalizedLiveTelemetry,
                            isFlippingCamera: captureController.isFlippingCamera,
                            isSessionInterrupted: captureController.isSessionInterrupted
                        ),
                        showDetail: $showSceneGuidanceDetail
                    )
                    .padding(.horizontal, 16)
                    .padding(.top, 8)
                }

                Spacer()

                if viewModel.isDeveloperMode,
                   viewModel.captureState == .idle,
                   let photoReport = viewModel.lastPhotoReport {
                    LastPhotoTelemetryCard(
                        report: photoReport,
                        fallbackLeaf0: viewModel.lastPhotoLeaf0,
                        onOpenViewer: {
                            if let url = viewModel.lastPhotoURL {
                                viewModel.openImportedViewer(
                                    url: url,
                                    assetLocalId: nil,
                                    report: photoReport
                                )
                            }
                        },
                        onDismiss: {
                            viewModel.dismissLastPhotoTelemetry()
                        }
                    )
                    .padding(.horizontal, 12)
                    .padding(.bottom, 10)
                }

                if let banner = viewModel.recoveryStatusBanner {
                    HStack(spacing: 6) {
                        if viewModel.isRecoveringPipeline {
                            ProgressView()
                                .scaleEffect(0.75)
                                .tint(.white)
                        } else {
                            Image(systemName: viewModel.isThermalBannerActive ? "thermometer.sun.fill" : "exclamationmark.triangle.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundColor(viewModel.isThermalBannerActive ? .orange : .yellow)
                        }
                        Text(banner)
                            .font(.caption.weight(.medium))
                            .foregroundColor(.white)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(.black.opacity(0.72), in: Capsule())
                    .overlay(
                        Capsule()
                            .strokeBorder(Color.white.opacity(0.18), lineWidth: 1)
                    )
                    .padding(.bottom, 8)
                }

                if let errorMessage = viewModel.errorMessage, viewModel.activePipelineAlert == nil {
                    Text(errorMessage)
                        .font(.caption.weight(.medium))
                        .foregroundColor(.white)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(Color.red.opacity(0.85), in: Capsule())
                        .padding(.bottom, 8)
                }

                VStack(spacing: 0) {
                    if !captureController.availableZoomPills.isEmpty {
                        zoomPillsBar
                            .padding(.top, 10)
                            .padding(.bottom, 16)
                    }

                    bottomControlsBar
                        .padding(.horizontal, 24)
                        .padding(.bottom, 22)

                    modeSelectorBar
                        .padding(.bottom, 14)
                }
                .frame(maxWidth: .infinity)
                .background {
                    LinearGradient(
                        colors: [
                            Color.black.opacity(0.0),
                            Color.black.opacity(0.45),
                            Color.black.opacity(0.72),
                        ],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                    .ignoresSafeArea(edges: .bottom)
                    .contentShape(Rectangle())
                    .onTapGesture {}
                }
            }

            if captureController.screenFlashActive {
                Color.white
                    .ignoresSafeArea()
                    .allowsHitTesting(false)
                    .transition(.opacity)
            }
        }
        .animation(.easeInOut(duration: 0.16), value: captureController.isFlippingCamera)
        .animation(.easeInOut(duration: 0.1), value: captureController.screenFlashActive)
        .onChange(of: captureController.shutterBlinkToken) { _, _ in
            playShutterBlink()
        }
        .onChange(of: captureController.isFlippingCamera) { _, flipping in
            if flipping {
                cancelShutterBlink()
            }
        }
        .onChange(of: albumService.savedPhotoPulseToken) { _, _ in
            playThumbnailPop()
        }
        .onDisappear {
            cancelShutterBlink()
            thumbnailPopTask?.cancel()
            thumbnailPopTask = nil
        }
        .statusBarHidden(true)
        }
    }

    // MARK: - Top Bar

    private var topBar: some View {
        ZStack {
            HStack {
                Button {
                    cycleFlashMode()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: flashIconName)
                            .font(.system(size: 16, weight: .semibold))
                        Text(flashLabel)
                            .font(.caption2.weight(.semibold))
                    }
                    .foregroundColor(captureController.flashMode == .on ? .yellow : .white)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 7)
                    .background(.ultraThinMaterial, in: Capsule())
                }

                Spacer(minLength: 8)

                HStack(spacing: 8) {
                    #if DEBUG
                    Button {
                        showSceneGuidanceDetail = false
                        viewModel.isDeveloperMode.toggle()
                    } label: {
                        Text("DEV")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(viewModel.isDeveloperMode ? .black : .white.opacity(0.75))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .background(
                                viewModel.isDeveloperMode ? Color.green : Color.black.opacity(0.45),
                                in: Capsule()
                            )
                            .overlay(
                                Capsule()
                                    .strokeBorder(Color.white.opacity(viewModel.isDeveloperMode ? 0.0 : 0.25), lineWidth: 1)
                            )
                    }
                    #endif

                    Button {
                        showSceneGuidanceDetail = false
                        viewModel.presentInfoCards()
                    } label: {
                        Image(systemName: "info.circle")
                            .font(.system(size: 18, weight: .semibold))
                            .foregroundColor(.white)
                            .padding(8)
                            .background(.ultraThinMaterial, in: Circle())
                    }
                    .accessibilityLabel("About Esper")
                }
            }

            Group {
                if viewModel.captureState == .recording {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(Color.red)
                            .frame(width: 8, height: 8)
                        Text(formatElapsed(viewModel.recordingSeconds))
                            .font(.subheadline.monospacedDigit().weight(.semibold))
                            .foregroundColor(.white)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(Color.red.opacity(0.35), in: Capsule())
                } else if captureController.captureMode == .photo {
                    Button {
                        cycleAspectRatio()
                    } label: {
                        Text(captureController.aspectRatio.rawValue)
                            .font(.caption.weight(.bold))
                            .foregroundColor(.white)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(.ultraThinMaterial, in: Capsule())
                    }
                } else if viewModel.isDeveloperMode && captureController.activePosition == .back {
                    Button {
                        captureController.is4k60ModeEnabled.toggle()
                    } label: {
                        Text(captureController.is4k60ModeEnabled ? "4K 60 (NO MULTICAM)" : "MultiCam 30")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(captureController.is4k60ModeEnabled ? .orange : .white)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(.ultraThinMaterial, in: Capsule())
                    }
                }
            }
        }
    }

    // MARK: - Zoom Pills

    private func selectedPillId(for zoom: CGFloat, pills: [EsperZoomPill]) -> String? {
        let sorted = pills.sorted { $0.factor < $1.factor }
        var matched = sorted.first?.id
        for pill in sorted where zoom + 0.05 >= pill.factor {
            matched = pill.id
        }
        return matched
    }

    private func displayLabel(for pill: EsperZoomPill, isSelected: Bool, activeZoom: CGFloat) -> String {
        guard isSelected else { return pill.label }
        if abs(activeZoom - pill.factor) < 0.08 {
            return pill.label
        }
        return String(format: "%.1f×", activeZoom)
    }

    private var zoomPillsBar: some View {
        let pills = captureController.availableZoomPills
        let selectedId = selectedPillId(for: captureController.activeZoomFactor, pills: pills)
        let stopFactors = pills.map(\.factor)
        let canZoom = captureController.maxZoomFactor > captureController.minZoomFactor + 0.01

        return HStack(spacing: 8) {
            ForEach(pills) { pill in
                let isSelected = (pill.id == selectedId)
                Button {
                    captureController.setZoomFactor(pill.factor, animated: true)
                    triggerSelectionHaptic()
                } label: {
                    Text(displayLabel(for: pill, isSelected: isSelected, activeZoom: captureController.activeZoomFactor))
                        .font(.system(size: isSelected ? 13 : 11, weight: .bold, design: .rounded))
                        .monospacedDigit()
                        .foregroundColor(isSelected ? .yellow : .white)
                        .frame(width: isSelected ? 40 : 30, height: isSelected ? 40 : 30)
                        .background(Color.black.opacity(isSelected && isDraggingZoomPills ? 0.72 : 0.5), in: Circle())
                }
                .buttonStyle(.plain)
                .animation(.easeInOut(duration: 0.15), value: selectedId)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(.ultraThinMaterial, in: Capsule())
        .contentShape(Capsule())
        .gesture(
            DragGesture(minimumDistance: 8)
                .onChanged { value in
                    guard canZoom else { return }
                    if !isDraggingZoomPills {
                        isDraggingZoomPills = true
                        let startZoom = captureController.currentZoomFactor()
                        zoomPillDragBase = startZoom
                        lastZoomTickFactor = startZoom
                    }
                    let target = EsperZoomMath.exponentialZoom(
                        baseZoom: zoomPillDragBase,
                        deltaPoints: value.translation.width,
                        pointsPerDoubling: 90.0,
                        minZoom: captureController.minZoomFactor,
                        maxZoom: captureController.maxZoomFactor
                    )
                    if EsperZoomMath.crossedOpticalStop(
                        previousZoom: lastZoomTickFactor,
                        newZoom: target,
                        stops: stopFactors
                    ) != nil {
                        triggerSelectionHaptic()
                    }
                    lastZoomTickFactor = target
                    captureController.setZoomFactor(target, animated: false)
                }
                .onEnded { _ in
                    isDraggingZoomPills = false
                }
        )
    }

    // MARK: - Bottom Controls Bar

    private var bottomControlsBar: some View {
        HStack(alignment: .center) {
            HStack(spacing: 12) {
                Button {
                    viewModel.showGallery = true
                } label: {
                    Group {
                        if let thumb = albumService.latestThumbnail {
                            Image(uiImage: thumb)
                                .resizable()
                                .scaledToFill()
                        } else {
                            RoundedRectangle(cornerRadius: 8)
                                .fill(Color.white.opacity(0.15))
                                .overlay {
                                    Image(systemName: "photo.on.rectangle")
                                        .foregroundColor(.white.opacity(0.8))
                                }
                        }
                    }
                    .frame(width: 48, height: 48)
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                    .overlay(
                        RoundedRectangle(cornerRadius: 10)
                            .strokeBorder(Color.white.opacity(0.45), lineWidth: 1.5)
                    )
                    .scaleEffect(thumbnailPopScale)
                }
                .accessibilityLabel("Esper Gallery")

                Menu {
                    Button {
                        viewModel.presentMediaPicker()
                    } label: {
                        Label("Photo Library", systemImage: "photo.on.rectangle")
                    }

                    Button {
                        viewModel.presentFileImporter()
                    } label: {
                        Label("Files", systemImage: "folder")
                    }
                } label: {
                    Image(systemName: "arrow.up.doc")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundColor(.white)
                        .frame(width: 40, height: 40)
                        .background(.ultraThinMaterial, in: Circle())
                        .overlay {
                            if viewModel.isImporting {
                                ProgressView()
                                    .tint(.white)
                            }
                        }
                }
                .disabled(viewModel.isImporting || viewModel.captureState != .idle)
                .accessibilityLabel("Upload media to verify")
                .accessibilityHint("Choose a photo, video, or ZIP from Photo Library or Files.")
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            shutterButton

            Group {
                if viewModel.captureState == .idle {
                    Button {
                        showSceneGuidanceDetail = false
                        captureController.switchCamera()
                    } label: {
                        Image(systemName: "arrow.triangle.2.circlepath.camera.fill")
                            .font(.system(size: 20, weight: .semibold))
                            .foregroundColor(.white)
                            .frame(width: 48, height: 48)
                            .background(.ultraThinMaterial, in: Circle())
                    }
                    .accessibilityLabel("Switch camera")
                } else {
                    Color.clear.frame(width: 48, height: 48)
                }
            }
            .frame(maxWidth: .infinity, alignment: .trailing)
        }
    }

    private var shutterButton: some View {
        let isVideo = captureController.captureMode == .video
        let isRec = viewModel.captureState == .recording
        let isBusy = viewModel.captureState == .finalizing

        return ZStack {
            Circle()
                .strokeBorder(Color.white, lineWidth: 4)
                .frame(width: 76, height: 76)

            if isVideo || isQuickVideoHold {
                if isRec {
                    RoundedRectangle(cornerRadius: 8)
                        .fill(Color.red)
                        .frame(width: 30, height: 30)
                } else {
                    Circle()
                        .fill(Color.red)
                        .frame(width: 62, height: 62)
                }
            } else {
                Circle()
                    .fill(Color.white)
                    .frame(width: 64, height: 64)
                    .scaleEffect(isPressingShutter ? 0.88 : 1.0)
                    .animation(.spring(response: 0.2, dampingFraction: 0.72), value: isPressingShutter)
            }

            if isBusy {
                ProgressView()
                    .tint(.white)
            }
        }
        .contentShape(Circle())
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel(isRec ? "Stop recording" : (isVideo ? "Record video" : "Take photo"))
        .accessibilityAction {
            guard !isBusy else { return }
            if captureController.captureMode == .photo {
                Task { await viewModel.capturePhoto() }
            } else if viewModel.captureState == .recording {
                Task { await viewModel.stopRecording() }
            } else if viewModel.captureState == .idle {
                Task { await viewModel.startRecording() }
            }
        }
        .gesture(
            DragGesture(minimumDistance: 0)
                .onChanged { _ in
                    guard !isPressingShutter, !isBusy else { return }
                    isPressingShutter = true
                    showSceneGuidanceDetail = false

                    if captureController.captureMode == .photo && viewModel.captureState == .idle {
                        shutterHoldTask = Task {
                            try? await Task.sleep(nanoseconds: 400_000_000)
                            guard !Task.isCancelled else { return }
                            isQuickVideoHold = true
                            await viewModel.startRecording()
                        }
                    }
                }
                .onEnded { _ in
                    isPressingShutter = false
                    shutterHoldTask?.cancel()
                    shutterHoldTask = nil

                    if isQuickVideoHold {
                        isQuickVideoHold = false
                        Task { await viewModel.stopRecording() }
                    } else if captureController.captureMode == .photo {
                        Task { await viewModel.capturePhoto() }
                    } else {
                        Task {
                            if viewModel.captureState == .recording {
                                await viewModel.stopRecording()
                            } else if viewModel.captureState == .idle {
                                await viewModel.startRecording()
                            }
                        }
                    }
                }
        )
    }

    // MARK: - Mode Selector Bar

    private var modeSelectorBar: some View {
        let isIdle = (viewModel.captureState == .idle)
        return HStack(spacing: 4) {
            ForEach(EsperCaptureMode.allCases, id: \.self) { mode in
                let isSelected = (captureController.captureMode == mode)
                Button {
                    selectCaptureMode(mode)
                } label: {
                    Text(mode.rawValue)
                        .font(.system(size: 12, weight: .bold, design: .rounded))
                        .tracking(1.1)
                        .foregroundColor(isSelected ? .yellow : .white.opacity(0.72))
                        .padding(.horizontal, 22)
                        .padding(.vertical, 9)
                        .frame(minHeight: 36)
                        .background {
                            if isSelected {
                                Capsule()
                                    .fill(Color.white.opacity(0.20))
                                    .matchedGeometryEffect(id: "modePill", in: modePillNamespace)
                            }
                        }
                        .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .disabled(!isIdle)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .padding(4)
        .background(.ultraThinMaterial, in: Capsule())
        .background(Color.black.opacity(0.32), in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(Color.white.opacity(0.16), lineWidth: 0.75)
        )
        .contentShape(Capsule())
        .gesture(
            DragGesture(minimumDistance: 12)
                .onEnded { value in
                    guard viewModel.captureState == .idle else { return }
                    if value.translation.width < -18 {
                        selectCaptureMode(.video)
                    } else if value.translation.width > 18 {
                        selectCaptureMode(.photo)
                    }
                }
        )
        .opacity(isIdle ? 1.0 : 0.45)
        .animation(.spring(response: 0.28, dampingFraction: 0.82), value: captureController.captureMode)
        .animation(.easeInOut(duration: 0.18), value: isIdle)
    }

    private func selectCaptureMode(_ mode: EsperCaptureMode) {
        guard viewModel.captureState == .idle, captureController.captureMode != mode else { return }
        showSceneGuidanceDetail = false
        withAnimation(.spring(response: 0.28, dampingFraction: 0.82)) {
            captureController.captureMode = mode
        }
        triggerSelectionHaptic()
    }

    private func triggerSelectionHaptic() {
        #if os(iOS)
        let generator = UISelectionFeedbackGenerator()
        generator.selectionChanged()
        #endif
    }

    // MARK: - Helpers

    private func handleHardwareTrigger() {
        guard viewModel.captureState != .finalizing else { return }
        showSceneGuidanceDetail = false
        if captureController.captureMode == .photo {
            Task { await viewModel.capturePhoto() }
        } else {
            Task {
                if viewModel.captureState == .recording {
                    await viewModel.stopRecording()
                } else {
                    await viewModel.startRecording()
                }
            }
        }
    }

    private func cycleFlashMode() {
        switch captureController.flashMode {
        case .auto: captureController.flashMode = .on
        case .on: captureController.flashMode = .off
        case .off: captureController.flashMode = .auto
        }
    }

    private func cycleAspectRatio() {
        switch captureController.aspectRatio {
        case .fourThree: captureController.aspectRatio = .oneOne
        case .oneOne: captureController.aspectRatio = .sixteenNine
        case .sixteenNine: captureController.aspectRatio = .fourThree
        }
    }

    private var flashIconName: String {
        switch captureController.flashMode {
        case .auto: return "bolt.badge.a.fill"
        case .on: return "bolt.fill"
        case .off: return "bolt.slash.fill"
        }
    }

    private var flashLabel: String {
        switch captureController.flashMode {
        case .auto: return "Auto"
        case .on: return "On"
        case .off: return "Off"
        }
    }

    private func formatElapsed(_ seconds: Int) -> String {
        String(format: "%02d:%02d", seconds / 60, seconds % 60)
    }

    private func showFocusReticle(at point: CGPoint) {
        focusReticleTask?.cancel()
        focusReticlePoint = point
        focusReticleScale = 1.35
        withAnimation(.easeOut(duration: 0.18)) {
            focusReticleScale = 1.0
        }
        focusReticleTask = Task { @MainActor in
            try? await Task.sleep(nanoseconds: 1_200_000_000)
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.25)) {
                focusReticlePoint = nil
            }
        }
    }

    private func dismissFocusReticleImmediately() {
        focusReticleTask?.cancel()
        focusReticleTask = nil
        focusReticlePoint = nil
    }

    private func playShutterBlink() {
        guard !captureController.screenFlashActive else { return }
        shutterBlinkTask?.cancel()
        #if os(iOS)
        let generator = UIImpactFeedbackGenerator(style: .light)
        generator.impactOccurred()
        #endif
        let peakOpacity = reduceMotion ? 0.55 : 0.94
        shutterBlinkTask = Task { @MainActor in
            withAnimation(.easeIn(duration: 0.045)) {
                shutterCurtainOpacity = peakOpacity
            }
            try? await Task.sleep(nanoseconds: 80_000_000)
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.19)) {
                shutterCurtainOpacity = 0.0
            }
        }
    }

    private func cancelShutterBlink() {
        shutterBlinkTask?.cancel()
        shutterBlinkTask = nil
        shutterCurtainOpacity = 0.0
    }

    private func playThumbnailPop() {
        guard !reduceMotion else { return }
        thumbnailPopTask?.cancel()
        withAnimation(.spring(response: 0.22, dampingFraction: 0.58)) {
            thumbnailPopScale = 1.12
        }
        thumbnailPopTask = Task { @MainActor in
            try? await Task.sleep(nanoseconds: 140_000_000)
            guard !Task.isCancelled else { return }
            withAnimation(.spring(response: 0.26, dampingFraction: 0.78)) {
                thumbnailPopScale = 1.0
            }
        }
    }
}

// MARK: - Camera Preview & Gesture Coordinator

#if os(iOS)
/// Recognizes native iPhone-style double-tap-and-hold-drag one-handed zoom without delaying
/// single-tap focus: Tap 1 completes normally while caching its release time/point; Tap 2 touch-down
/// within `0.30 s` and `44 pt` arms drag zoom, transitioning to `.began` once vertical travel exceeds `6 pt`.
private final class OneHandedZoomGestureRecognizer: UIGestureRecognizer {
    private static let doubleTapMaxInterval: TimeInterval = 0.30
    private static let doubleTapMaxDistance: CGFloat = 44.0
    private static let dragActivationPoints: CGFloat = 6.0
    private static let singleTapMaxDistance: CGFloat = 14.0

    private var lastTapUpTime: TimeInterval = 0
    private var lastTapUpPoint: CGPoint = .zero
    private var firstTapDownTime: TimeInterval = 0
    private var firstTapDownPoint: CGPoint = .zero
    private var dragAnchorY: CGFloat = 0
    private var activeTouch: UITouch?

    public private(set) var isArmedForDrag: Bool = false
    /// Positive when dragging up (zoom in), negative when dragging down (zoom out).
    public private(set) var verticalDeltaPoints: CGFloat = 0

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
        super.touchesBegan(touches, with: event)
        guard touches.count == 1, activeTouch == nil, let touch = touches.first else {
            if state == .began || state == .changed {
                state = .cancelled
            } else {
                state = .failed
            }
            return
        }
        activeTouch = touch
        let point = touch.location(in: view)
        let now = touch.timestamp

        let dt = now - lastTapUpTime
        let dist = hypot(point.x - lastTapUpPoint.x, point.y - lastTapUpPoint.y)
        if lastTapUpTime > 0 && dt >= 0 && dt <= Self.doubleTapMaxInterval && dist <= Self.doubleTapMaxDistance {
            isArmedForDrag = true
            dragAnchorY = point.y
            verticalDeltaPoints = 0
        } else {
            isArmedForDrag = false
            firstTapDownTime = now
            firstTapDownPoint = point
            verticalDeltaPoints = 0
        }
    }

    override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent) {
        super.touchesMoved(touches, with: event)
        guard let activeTouch, touches.contains(activeTouch), isArmedForDrag else { return }
        let point = activeTouch.location(in: view)
        let dy = dragAnchorY - point.y
        if state == .possible {
            if abs(dy) > Self.dragActivationPoints {
                dragAnchorY = point.y
                verticalDeltaPoints = 0
                state = .began
            }
        } else if state == .began || state == .changed {
            verticalDeltaPoints = dy
            state = .changed
        }
    }

    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent) {
        super.touchesEnded(touches, with: event)
        guard let activeTouch, touches.contains(activeTouch) else { return }
        let point = activeTouch.location(in: view)
        let now = activeTouch.timestamp

        if state == .began || state == .changed {
            lastTapUpTime = 0
            state = .ended
        } else if !isArmedForDrag {
            let duration = now - firstTapDownTime
            let travel = hypot(point.x - firstTapDownPoint.x, point.y - firstTapDownPoint.y)
            if duration >= 0 && duration <= Self.doubleTapMaxInterval && travel <= Self.singleTapMaxDistance {
                lastTapUpTime = now
                lastTapUpPoint = point
            } else {
                lastTapUpTime = 0
            }
            state = .failed
        } else {
            lastTapUpTime = 0
            state = .failed
        }
    }

    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent) {
        super.touchesCancelled(touches, with: event)
        if state == .began || state == .changed {
            state = .cancelled
        } else {
            state = .failed
        }
    }

    override func reset() {
        super.reset()
        // Intentionally preserve `lastTapUpTime` and `lastTapUpPoint` across Tap 1's `.failed` reset.
        isArmedForDrag = false
        activeTouch = nil
        verticalDeltaPoints = 0
    }
}
#endif

// MARK: - Aspect Ratio Semi-Opaque Mask Overlay

private struct AspectRatioCutoutShape: Shape {
    var cropRect: CGRect

    var animatableData: AnimatablePair<AnimatablePair<CGFloat, CGFloat>, AnimatablePair<CGFloat, CGFloat>> {
        get {
            AnimatablePair(
                AnimatablePair(cropRect.minX, cropRect.minY),
                AnimatablePair(cropRect.width, cropRect.height)
            )
        }
        set {
            cropRect = CGRect(
                x: newValue.first.first,
                y: newValue.first.second,
                width: max(0, newValue.second.first),
                height: max(0, newValue.second.second)
            )
        }
    }

    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.addRect(rect)
        if cropRect.width > 0 && cropRect.height > 0 {
            path.addRect(cropRect)
        }
        return path
    }
}

private struct AspectRatioMaskOverlay: View {
    let cropRect: CGRect
    let isCropped: Bool

    var body: some View {
        AspectRatioCutoutShape(cropRect: cropRect)
            .fill(Color.black.opacity(isCropped ? 0.80 : 0.0), style: FillStyle(eoFill: true))
            .allowsHitTesting(false)
            .animation(.spring(response: 0.28, dampingFraction: 0.86), value: cropRect)
            .animation(.easeInOut(duration: 0.2), value: isCropped)
    }
}

private final class CameraPreviewUIView: UIView {
    let previewLayer = AVCaptureVideoPreviewLayer()
    var sensorFrame: CGRect = .zero {
        didSet {
            updatePreviewLayerFrame()
        }
    }

    override init(frame: CGRect) {
        super.init(frame: frame)
        backgroundColor = .black
        previewLayer.videoGravity = .resizeAspectFill
        layer.addSublayer(previewLayer)
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        backgroundColor = .black
        previewLayer.videoGravity = .resizeAspectFill
        layer.addSublayer(previewLayer)
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        updatePreviewLayerFrame()
    }

    private func updatePreviewLayerFrame() {
        let target = (sensorFrame.width > 1 && sensorFrame.height > 1) ? sensorFrame : bounds
        guard previewLayer.frame != target else { return }
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        previewLayer.frame = target
        CATransaction.commit()
    }
}

private struct CameraPreviewRepresentable: UIViewRepresentable {
    let captureController: EsperCaptureController
    let sensorRect: CGRect
    let cropRect: CGRect
    let onHardwareTrigger: () -> Void
    let onFocusTap: (CGPoint) -> Void
    let onOneHandedZoomBegan: () -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(
            captureController: captureController,
            cropRect: cropRect,
            onHardwareTrigger: onHardwareTrigger,
            onFocusTap: onFocusTap,
            onOneHandedZoomBegan: onOneHandedZoomBegan
        )
    }

    func makeUIView(context: Context) -> CameraPreviewUIView {
        let view = CameraPreviewUIView()
        view.sensorFrame = sensorRect
        captureController.registerPreviewLayer(view.previewLayer)

        let pinch = UIPinchGestureRecognizer(
            target: context.coordinator,
            action: #selector(Coordinator.handlePinch(_:))
        )
        view.addGestureRecognizer(pinch)

        let tap = UITapGestureRecognizer(
            target: context.coordinator,
            action: #selector(Coordinator.handleTap(_:))
        )
        tap.require(toFail: pinch)
        tap.delegate = context.coordinator
        view.addGestureRecognizer(tap)

        #if os(iOS)
        let oneHandedZoom = OneHandedZoomGestureRecognizer(
            target: context.coordinator,
            action: #selector(Coordinator.handleOneHandedZoom(_:))
        )
        oneHandedZoom.delegate = context.coordinator
        oneHandedZoom.isEnabled = captureController.maxZoomFactor > captureController.minZoomFactor + 0.01
        view.addGestureRecognizer(oneHandedZoom)
        context.coordinator.oneHandedZoomRecognizer = oneHandedZoom

        if #available(iOS 18.0, *) {
            let interaction = AVCaptureEventInteraction { event in
                if event.phase == .began {
                    context.coordinator.onHardwareTrigger()
                }
            }
            view.addInteraction(interaction)
        }
        #endif
        return view
    }

    func updateUIView(_ uiView: CameraPreviewUIView, context: Context) {
        uiView.sensorFrame = sensorRect
        context.coordinator.captureController = captureController
        context.coordinator.cropRect = cropRect
        context.coordinator.onHardwareTrigger = onHardwareTrigger
        context.coordinator.onFocusTap = onFocusTap
        context.coordinator.onOneHandedZoomBegan = onOneHandedZoomBegan
        #if os(iOS)
        context.coordinator.oneHandedZoomRecognizer?.isEnabled =
            captureController.maxZoomFactor > captureController.minZoomFactor + 0.01
        #endif
    }

    static func dismantleUIView(_ uiView: CameraPreviewUIView, coordinator: Coordinator) {
        coordinator.captureController.unregisterPreviewLayer(uiView.previewLayer)
    }

    final class Coordinator: NSObject, UIGestureRecognizerDelegate {
        var captureController: EsperCaptureController
        var cropRect: CGRect
        var onHardwareTrigger: () -> Void
        var onFocusTap: (CGPoint) -> Void
        var onOneHandedZoomBegan: () -> Void
        private var pinchBaseZoom: CGFloat = 1.0
        #if os(iOS)
        weak var oneHandedZoomRecognizer: OneHandedZoomGestureRecognizer?
        private var oneHandedBaseZoom: CGFloat = 1.0
        private var lastOneHandedZoom: CGFloat = 1.0
        private let selectionFeedback = UISelectionFeedbackGenerator()
        #endif

        init(
            captureController: EsperCaptureController,
            cropRect: CGRect,
            onHardwareTrigger: @escaping () -> Void,
            onFocusTap: @escaping (CGPoint) -> Void,
            onOneHandedZoomBegan: @escaping () -> Void
        ) {
            self.captureController = captureController
            self.cropRect = cropRect
            self.onHardwareTrigger = onHardwareTrigger
            self.onFocusTap = onFocusTap
            self.onOneHandedZoomBegan = onOneHandedZoomBegan
        }

        func gestureRecognizer(
            _ gestureRecognizer: UIGestureRecognizer,
            shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
        ) -> Bool {
            #if os(iOS)
            if (gestureRecognizer === oneHandedZoomRecognizer && otherGestureRecognizer is UITapGestureRecognizer)
                || (otherGestureRecognizer === oneHandedZoomRecognizer && gestureRecognizer is UITapGestureRecognizer) {
                return true
            }
            #endif
            return false
        }

        @objc func handlePinch(_ gesture: UIPinchGestureRecognizer) {
            switch gesture.state {
            case .began:
                pinchBaseZoom = captureController.currentZoomFactor()
            case .changed:
                let target = pinchBaseZoom * gesture.scale
                captureController.setZoomFactor(target, animated: false)
            case .ended, .cancelled:
                let target = pinchBaseZoom * gesture.scale
                captureController.setZoomFactor(target, animated: false)
            default:
                break
            }
        }

        @objc func handleTap(_ gesture: UITapGestureRecognizer) {
            #if os(iOS)
            if let zoom = oneHandedZoomRecognizer,
               zoom.isArmedForDrag || zoom.state == .began || zoom.state == .changed || zoom.state == .ended {
                return
            }
            #endif
            guard gesture.state == .ended,
                  let previewView = gesture.view as? CameraPreviewUIView else { return }
            let viewPoint = gesture.location(in: previewView)
            if cropRect.width > 1, cropRect.height > 1, !cropRect.contains(viewPoint) {
                return
            }
            let layerPoint = previewView.previewLayer.convert(viewPoint, from: previewView.layer)
            let devicePoint = previewView.previewLayer.captureDevicePointConverted(fromLayerPoint: layerPoint)
            captureController.focusAndExpose(at: devicePoint)
            onFocusTap(viewPoint)
        }

        #if os(iOS)
        @objc func handleOneHandedZoom(_ gesture: OneHandedZoomGestureRecognizer) {
            let minZ = captureController.minZoomFactor
            let maxZ = captureController.maxZoomFactor
            guard maxZ > minZ + 0.01 else { return }

            switch gesture.state {
            case .began:
                let startZoom = captureController.currentZoomFactor()
                oneHandedBaseZoom = startZoom
                lastOneHandedZoom = startZoom
                selectionFeedback.prepare()
                onOneHandedZoomBegan()
            case .changed:
                let target = EsperZoomMath.exponentialZoom(
                    baseZoom: oneHandedBaseZoom,
                    deltaPoints: gesture.verticalDeltaPoints,
                    pointsPerDoubling: 140.0,
                    minZoom: minZ,
                    maxZoom: maxZ
                )
                let stops = captureController.availableZoomPills.map(\.factor)
                if EsperZoomMath.crossedOpticalStop(
                    previousZoom: lastOneHandedZoom,
                    newZoom: target,
                    stops: stops
                ) != nil {
                    selectionFeedback.selectionChanged()
                }
                lastOneHandedZoom = target
                captureController.setZoomFactor(target, animated: false)
            default:
                break
            }
        }
        #endif
    }
}

// MARK: - Simulator Viewfinder

private struct SimulatorViewfinder: View {
    let isRecording: Bool
    let recordingSeconds: Int
    let aspectRatio: EsperAspectRatio

    var body: some View {
        ZStack {
            LinearGradient(
                colors: [Color(.darkGray), .black],
                startPoint: .topLeading,
                endPoint: .bottom
            )

            VStack(spacing: 10) {
                Image(systemName: isRecording ? "record.circle.fill" : "camera.viewfinder")
                    .font(.system(size: 46))
                    .foregroundColor(isRecording ? .red : .white.opacity(0.6))
                Text("Esper Simulator Viewfinder (\(aspectRatio.rawValue))")
                    .font(.caption.weight(.medium))
                    .foregroundColor(.white.opacity(0.65))
                if isRecording {
                    Text("Recording \(recordingSeconds)s")
                        .font(.caption2.monospacedDigit())
                        .foregroundColor(.red)
                }
            }
        }
    }
}

// MARK: - Consumer Scene Readiness Pill (Non-Developer Mode)

private struct SceneReadinessPill: View {
    let guidance: EsperSceneGuidance
    @Binding var showDetail: Bool

    private var accentColor: Color {
        switch guidance.tone {
        case .verified3D:
            return .green
        case .planar2D:
            return .orange
        case .unobservable:
            switch guidance.kind {
            case .thermalPaused, .lensBlocked:
                return .orange
            default:
                return .yellow
            }
        case .neutral:
            return .white.opacity(0.85)
        }
    }

    private var backgroundWash: Color {
        switch guidance.tone {
        case .verified3D:
            return Color.green.opacity(0.24)
        case .planar2D:
            return Color.orange.opacity(0.24)
        case .unobservable:
            return accentColor.opacity(0.20)
        case .neutral:
            return Color.black.opacity(0.42)
        }
    }

    private var borderColor: Color {
        switch guidance.tone {
        case .neutral:
            return Color.white.opacity(0.22)
        default:
            return accentColor.opacity(0.65)
        }
    }

    var body: some View {
        VStack(spacing: 6) {
            Button {
                withAnimation(.easeInOut(duration: 0.18)) {
                    showDetail.toggle()
                }
            } label: {
                HStack(spacing: 6) {
                    if guidance.showsSpinner {
                        ProgressView()
                            .controlSize(.mini)
                            .tint(accentColor)
                    } else {
                        Image(systemName: guidance.systemIconName)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(accentColor)
                    }
                    Text(guidance.pillTitle)
                        .font(.system(size: 12, weight: .semibold, design: .rounded))
                        .foregroundColor(.white)
                        .lineLimit(1)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(.ultraThinMaterial, in: Capsule())
                .background(backgroundWash, in: Capsule())
                .overlay(
                    Capsule()
                        .strokeBorder(borderColor, lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .accessibilityLabel(guidance.pillTitle)
            .accessibilityValue(guidance.actionHint ?? "")
            .accessibilityHint("Double-tap to show or hide scene details.")

            if showDetail {
                HStack(alignment: .top, spacing: 8) {
                    Text(guidance.detailExplanation)
                        .font(.system(size: 11.5, weight: .regular, design: .rounded))
                        .foregroundColor(.white.opacity(0.95))
                        .fixedSize(horizontal: false, vertical: true)
                    Button {
                        withAnimation(.easeInOut(duration: 0.18)) {
                            showDetail = false
                        }
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 14))
                            .foregroundColor(.white.opacity(0.65))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Dismiss scene details")
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .frame(maxWidth: 320, alignment: .leading)
                .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12))
                .background(Color.black.opacity(0.50), in: RoundedRectangle(cornerRadius: 12))
                .overlay(
                    RoundedRectangle(cornerRadius: 12)
                        .strokeBorder(Color.white.opacity(0.18), lineWidth: 1)
                )
                .transition(.opacity.combined(with: .move(edge: .top)))
            } else if let hint = guidance.actionHint {
                Text(hint)
                    .font(.system(size: 11, weight: .medium, design: .rounded))
                    .foregroundColor(.white.opacity(0.92))
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(Color.black.opacity(0.55), in: Capsule())
                    .allowsHitTesting(false)
                    .transition(.opacity)
            }
        }
        .animation(.easeInOut(duration: 0.22), value: guidance)
    }
}

// MARK: - Layer 1 Developer Live Telemetry HUD & Post-Photo Card

private struct DeveloperLiveTelemetryHUD: View {
    let snapshot: EsperLiveTelemetrySnapshot?
    let isRecording: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let s = snapshot {
                let l0 = s.decodedLeaf0
                let ev = l0.eval
                let badgeColor = EsperTelemetryFormatters.verdictBadgeColor(verdict: ev.verdict)

                // Row 0: Layer 1 Verdict + Leaf 0 Size + Status Chip
                HStack(spacing: 5) {
                    Text(EsperTelemetryFormatters.verdictBadgeTitle(verdict: ev.verdict))
                        .font(.system(size: 9, weight: .bold, design: .monospaced))
                        .foregroundColor(badgeColor)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(badgeColor.opacity(0.18), in: Capsule())

                    Text("L0:\(l0.cborLen)/128B")
                        .font(.system(size: 8, weight: .bold, design: .monospaced))
                        .foregroundColor(.cyan)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2)
                        .background(Color.cyan.opacity(0.16), in: Capsule())

                    Spacer(minLength: 0)

                    HudStageStatusChip(label: "ST", code: l0.captureStatusCode)
                }
                .lineLimit(1)

                if s.captureMode == .video || isRecording || l0.extId == 0 {
                    HStack(spacing: 6) {
                        Text("VIDEO • TELEMETRY-BLIND (ext_id=0)")
                            .foregroundColor(.cyan)
                        Spacer(minLength: 0)
                        Text(s.thermalStateLabel)
                            .foregroundColor(.white.opacity(0.75))
                    }
                    .font(.system(size: 9, weight: .semibold, design: .monospaced))
                } else {
                    // Row 1: Camera Mode, Scheduler Phase, Optical Calibration & Thermal
                    HStack(spacing: 6) {
                        if s.position == .front {
                            let absOk = l0.tdAccuracyAbs ?? false
                            let qualOk = l0.tdQualityHigh ?? false
                            Text("FRONT TRUEDEPTH")
                                .foregroundColor(.white)
                            Text(s.schedulerPhase)
                                .foregroundColor(.cyan)
                            Text("acc:\(absOk ? "ABS" : "REL")")
                                .foregroundColor(absOk ? .white : .orange)
                            Text("qual:\(qualOk ? "HI" : "LO")")
                                .foregroundColor(qualOk ? .white : .orange)
                        } else {
                            Text("REAR \(s.lensPair.label) \(EsperTelemetryFormatters.formatZoomD10(l0.zoomD10))")
                                .foregroundColor(.white)
                            Text(s.is4k60UnsupportedMode ? "4K60" : (s.isMultiCamActive ? "MCAM" : "1CAM"))
                                .foregroundColor(s.isMultiCamActive ? .green : .orange)
                            Text(s.wideLutCached ? "LUT" : "noLUT")
                                .foregroundColor(s.wideLutCached ? .green : .orange)
                            Text((l0.ultrawideGdcOn ?? false) ? "GDC" : "noGDC")
                                .foregroundColor((l0.ultrawideGdcOn ?? false) ? .green : .red)
                        }
                        Spacer(minLength: 0)
                        Text(s.thermalStateLabel)
                            .foregroundColor(s.thermalStateLabel.contains("CRITICAL") || s.thermalStateLabel.contains("SERIOUS") ? .orange : .white.opacity(0.7))
                    }
                    .font(.system(size: 9, weight: .semibold, design: .monospaced))
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)

                    // Row 2: Holistic Metric Badges + Compact 6x4 Tile Grid
                    HStack(alignment: .center, spacing: 8) {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 5) {
                                HudMetricBadge(
                                    label: "p3D",
                                    value: EsperTelemetryFormatters.formatBasisPoints(l0.pNonplanarBp),
                                    color: badgeColor
                                )
                                HudMetricBadge(
                                    label: "ctr",
                                    value: EsperTelemetryFormatters.formatBasisPoints(l0.centerPNonplanarBp),
                                    color: badgeColor
                                )
                                if l0.facing == "REAR" {
                                    HudMetricBadge(
                                        label: "m",
                                        value: "\(l0.nMatches ?? 0)(\(l0.epiOkPct ?? 0)%)",
                                        color: .white.opacity(0.9)
                                    )
                                } else {
                                    HudMetricBadge(
                                        label: "cov",
                                        value: "\(l0.tdValidPct ?? 0)%",
                                        color: .white.opacity(0.9)
                                    )
                                }
                            }
                            HStack(spacing: 6) {
                                if l0.facing == "REAR" {
                                    Text("σ:\(l0.sigmaPerpUrad ?? 0)µ τ:\(l0.tauEpiUrad ?? 0)µ")
                                } else {
                                    Text("med:\(l0.tdMedianMm ?? 0)mm τ:\(String(format: "%.1f", Double(l0.tauMmX10 ?? 0) * 0.1))mm")
                                }
                                Text("skew:\(s.pairSkewUs)µs")
                            }
                            .font(.system(size: 8.5, weight: .medium, design: .monospaced))
                            .foregroundColor(.white.opacity(0.85))
                            .lineLimit(1)
                        }

                        Spacer(minLength: 0)

                        if l0.tileMap6x4.count == 24 {
                            TileMap6x4GridView(tiles: l0.tileMap6x4, compact: true)
                        }
                    }

                    HStack(spacing: 6) {
                        if s.position == .front {
                            Text("V:\(s.primaryFrameCount) D:\(s.shadowFrameCount) IMU:\(s.imuSampleCount)")
                                .foregroundColor(s.shadowFrameCount > 0 ? .white.opacity(0.85) : .orange)
                        } else {
                            Text("P:\(s.primaryFrameCount) S:\(s.shadowFrameCount) IMU:\(s.imuSampleCount)")
                                .foregroundColor(s.shadowFrameCount > 0 ? .white.opacity(0.85) : .orange)
                        }
                        Text(s.diagnosticMessage ?? ev.reason)
                            .foregroundColor(s.diagnosticMessage != nil ? .orange : .white.opacity(0.7))
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                    .font(.system(size: 8.5, weight: .medium, design: .monospaced))
                }
            } else {
                Text("Initializing Layer 1 Developer HUD…")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.white.opacity(0.75))
            }
        }
        .padding(9)
        .background(.black.opacity(0.62), in: RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(Color.white.opacity(0.18), lineWidth: 1)
        )
    }
}

private struct HudStageStatusChip: View {
    let label: String
    let code: UInt8?

    var body: some View {
        let color = EsperTelemetryFormatters.captureStatusColor(code: code)
        Text("\(label):\(code.map(String.init) ?? "-")")
            .font(.system(size: 8, weight: .bold, design: .monospaced))
            .foregroundColor(color)
            .padding(.horizontal, 4)
            .padding(.vertical, 2)
            .background(color.opacity(0.18), in: Capsule())
    }
}

private struct HudMetricBadge: View {
    let label: String
    let value: String
    let color: Color

    var body: some View {
        HStack(spacing: 3) {
            Text(label)
                .font(.system(size: 8, weight: .bold, design: .monospaced))
                .foregroundColor(.white.opacity(0.6))
            Text(value)
                .font(.system(size: 9, weight: .bold, design: .monospaced))
                .foregroundColor(color)
        }
        .padding(.horizontal, 5)
        .padding(.vertical, 2)
        .background(Color.white.opacity(0.09), in: RoundedRectangle(cornerRadius: 5))
    }
}

private struct LastPhotoTelemetryCard: View {
    let report: VerificationReport
    let fallbackLeaf0: DecodedLeaf0Report?
    let onOpenViewer: () -> Void
    let onDismiss: () -> Void

    private var summary: EsperVerificationSummary {
        EsperVerificationSummary(report: report, fallbackLeaf0: fallbackLeaf0)
    }

    var body: some View {
        let badgeColor = EsperTelemetryFormatters.verdictBadgeColor(verdict: summary.overallVerdict)

        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 6) {
                Image(systemName: summary.sealState == .verified ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundColor(summary.sealState == .verified ? .green : badgeColor)
                Text("Last Photo: \(summary.primaryLabel)")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundColor(.white)
                    .lineLimit(1)
                Spacer()
                Button("Viewer", action: onOpenViewer)
                    .font(.system(size: 10, weight: .bold))
                    .foregroundColor(.cyan)
                Button(action: onDismiss) {
                    Image(systemName: "xmark.circle.fill")
                        .font(.caption)
                        .foregroundColor(.white.opacity(0.65))
                }
            }

            if let l0 = summary.latestLeaf0 {
                HStack(spacing: 6) {
                    Text(EsperTelemetryFormatters.verdictBadgeTitle(verdict: l0.eval.verdict))
                        .font(.system(size: 9, weight: .bold, design: .monospaced))
                        .foregroundColor(badgeColor)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(badgeColor.opacity(0.18), in: Capsule())

                    Text("L0:\(l0.cborLen)/128B")
                        .font(.system(size: 8, weight: .bold, design: .monospaced))
                        .foregroundColor(.cyan)

                    Spacer(minLength: 0)

                    HudStageStatusChip(label: "ST", code: l0.captureStatusCode)
                }

                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            HudMetricBadge(label: "p3D", value: EsperTelemetryFormatters.formatBasisPoints(l0.pNonplanarBp), color: badgeColor)
                            HudMetricBadge(label: "ctr", value: EsperTelemetryFormatters.formatBasisPoints(l0.centerPNonplanarBp), color: badgeColor)
                        }
                        if l0.extId == 1 {
                            HStack(spacing: 6) {
                                HudMetricBadge(label: "m", value: "\(l0.nMatches ?? 0)(\(l0.epiOkPct ?? 0)%)", color: .white)
                                HudMetricBadge(label: "σ", value: "\(l0.sigmaPerpUrad ?? 0)µ", color: .white)
                            }
                        } else if l0.extId == 2 {
                            HStack(spacing: 6) {
                                HudMetricBadge(label: "cov", value: "\(l0.tdValidPct ?? 0)%", color: .white)
                                HudMetricBadge(label: "med", value: "\(l0.tdMedianMm ?? 0)mm", color: .white)
                            }
                        }
                    }
                    Spacer(minLength: 0)
                    if l0.tileMap6x4.count == 24 {
                        TileMap6x4GridView(tiles: l0.tileMap6x4, compact: true)
                    }
                }
            }

            if !report.physicalContextSummary.isEmpty {
                Text(report.physicalContextSummary)
                    .font(.system(size: 9, design: .monospaced))
                    .foregroundColor(.white.opacity(0.7))
                    .lineLimit(2)
            }
        }
        .padding(10)
        .background(.black.opacity(0.78), in: RoundedRectangle(cornerRadius: 12))
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .strokeBorder(Color.white.opacity(0.22), lineWidth: 1)
        )
    }
}
