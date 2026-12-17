import SwiftUI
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

    @State private var isPressingShutter: Bool = false
    @State private var isQuickVideoHold: Bool = false
    @State private var shutterHoldTask: Task<Void, Never>?
    @State private var focusReticlePoint: CGPoint? = nil
    @State private var focusReticleScale: CGFloat = 1.35
    @State private var focusReticleTask: Task<Void, Never>? = nil
    @State private var showSceneGuidanceDetail: Bool = false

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
        ZStack {
            Color.black.ignoresSafeArea()

            // Live Camera Preview (or Simulator Viewfinder)
            Group {
                if viewModel.shouldUseSimulatorFeed {
                    SimulatorViewfinder(
                        isRecording: viewModel.captureState == .recording,
                        recordingSeconds: viewModel.recordingSeconds,
                        aspectRatio: captureController.aspectRatio
                    )
                } else {
                    CameraPreviewRepresentable(
                        captureController: captureController,
                        onHardwareTrigger: {
                            handleHardwareTrigger()
                        },
                        onFocusTap: { viewPoint in
                            showSceneGuidanceDetail = false
                            showFocusReticle(at: viewPoint)
                        }
                    )
                }
            }
            .ignoresSafeArea()

            if let pt = focusReticlePoint {
                RoundedRectangle(cornerRadius: 4)
                    .strokeBorder(Color.yellow, lineWidth: 1.5)
                    .frame(width: 68, height: 68)
                    .scaleEffect(focusReticleScale)
                    .position(pt)
                    .ignoresSafeArea()
                    .allowsHitTesting(false)
            }

            if captureController.isFlippingCamera {
                Rectangle()
                    .fill(.ultraThinMaterial)
                    .overlay(Color.black.opacity(0.35))
                    .ignoresSafeArea()
                    .allowsHitTesting(false)
                    .transition(.opacity)
            }

            // Viewfinder HUD & Controls Overlay
            VStack(spacing: 0) {
                topBar
                    .padding(.horizontal, 16)
                    .padding(.top, 10)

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
                                viewModel.viewerMediaURL = url
                                viewModel.viewerAssetLocalId = nil
                                viewModel.viewerReport = photoReport
                                viewModel.showViewer = true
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

                if !captureController.availableZoomPills.isEmpty {
                    zoomPillsBar
                        .padding(.bottom, 14)
                }

                bottomControlsBar
                    .padding(.horizontal, 24)
                    .padding(.bottom, 12)

                modeSelectorBar
                    .padding(.bottom, 18)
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
        .statusBarHidden(true)
    }

    // MARK: - Top Bar

    private var topBar: some View {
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

            Spacer()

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

            Spacer()

            HStack(spacing: 8) {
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

                Button {
                    viewModel.showInfoSheet = true
                } label: {
                    Image(systemName: "info.circle")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundColor(.white)
                        .padding(8)
                        .background(.ultraThinMaterial, in: Circle())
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
        return HStack(spacing: 8) {
            ForEach(pills) { pill in
                let isSelected = (pill.id == selectedId)
                Button {
                    captureController.setZoomFactor(pill.factor, animated: true)
                } label: {
                    Text(displayLabel(for: pill, isSelected: isSelected, activeZoom: captureController.activeZoomFactor))
                        .font(.system(size: isSelected ? 13 : 11, weight: .bold, design: .rounded))
                        .foregroundColor(isSelected ? .yellow : .white)
                        .frame(width: isSelected ? 38 : 30, height: isSelected ? 38 : 30)
                        .background(Color.black.opacity(0.5), in: Circle())
                }
                .animation(.easeInOut(duration: 0.15), value: selectedId)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(.ultraThinMaterial, in: Capsule())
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
                }

                Button {
                    viewModel.presentMediaPicker()
                } label: {
                    Image(systemName: "checkmark.shield.fill")
                        .font(.system(size: 18, weight: .semibold))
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
            }

            if isBusy {
                ProgressView()
                    .tint(.white)
            }
        }
        .contentShape(Circle())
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
        HStack(spacing: 28) {
            ForEach(EsperCaptureMode.allCases, id: \.self) { mode in
                let isSelected = (captureController.captureMode == mode)
                Button {
                    guard viewModel.captureState == .idle else { return }
                    showSceneGuidanceDetail = false
                    captureController.captureMode = mode
                } label: {
                    Text(mode.rawValue)
                        .font(.caption.weight(.bold))
                        .tracking(1.0)
                        .foregroundColor(isSelected ? .yellow : .white.opacity(0.6))
                }
                .disabled(viewModel.captureState != .idle)
            }
        }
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
}

// MARK: - Camera Preview & Gesture Coordinator

private final class CameraPreviewUIView: UIView {
    override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
    var previewLayer: AVCaptureVideoPreviewLayer {
        // swiftlint:disable:next force_cast
        layer as! AVCaptureVideoPreviewLayer
    }
}

private struct CameraPreviewRepresentable: UIViewRepresentable {
    let captureController: EsperCaptureController
    let onHardwareTrigger: () -> Void
    let onFocusTap: (CGPoint) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(
            captureController: captureController,
            onHardwareTrigger: onHardwareTrigger,
            onFocusTap: onFocusTap
        )
    }

    func makeUIView(context: Context) -> CameraPreviewUIView {
        let view = CameraPreviewUIView()
        view.backgroundColor = .black
        view.previewLayer.videoGravity = .resizeAspectFill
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
        view.addGestureRecognizer(tap)

        #if os(iOS)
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
        context.coordinator.captureController = captureController
        context.coordinator.onHardwareTrigger = onHardwareTrigger
        context.coordinator.onFocusTap = onFocusTap
    }

    static func dismantleUIView(_ uiView: CameraPreviewUIView, coordinator: Coordinator) {
        coordinator.captureController.unregisterPreviewLayer(uiView.previewLayer)
    }

    final class Coordinator: NSObject {
        var captureController: EsperCaptureController
        var onHardwareTrigger: () -> Void
        var onFocusTap: (CGPoint) -> Void
        private var pinchBaseZoom: CGFloat = 1.0

        init(
            captureController: EsperCaptureController,
            onHardwareTrigger: @escaping () -> Void,
            onFocusTap: @escaping (CGPoint) -> Void
        ) {
            self.captureController = captureController
            self.onHardwareTrigger = onHardwareTrigger
            self.onFocusTap = onFocusTap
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
            guard gesture.state == .ended,
                  let previewView = gesture.view as? CameraPreviewUIView else { return }
            let viewPoint = gesture.location(in: previewView)
            let devicePoint = previewView.previewLayer.captureDevicePointConverted(fromLayerPoint: viewPoint)
            captureController.focusAndExpose(at: devicePoint)
            onFocusTap(viewPoint)
        }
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
