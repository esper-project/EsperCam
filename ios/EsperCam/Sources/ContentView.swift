import SwiftUI
import UIKit
import AVFoundation
import Photos
import CryptoKit
import LinkPresentation
import UniformTypeIdentifiers
import EsperCore
import EsperCapture
import EsperSensors
import EsperSecurity
import EsperStorage

// MARK: - State Enums

/// Camera and microphone runtime authorization states.
public enum PermissionState: Equatable {
    case checking
    case notDetermined
    case granted
    case denied(camera: Bool, audio: Bool)
}

/// Recording lifecycle states.
public enum CaptureState: Equatable {
    case idle
    case recording
    case finalizing
}

/// Standalone media item opened directly from Files, Share Sheet ("Share → Esper"),
/// Photo Library Upload, or the Dev Mode toast.
public struct ImportedViewerItem: Identifiable, Equatable {
    public let id: UUID
    public let url: URL
    public let assetLocalId: String?
    public let report: VerificationReport?
    public let displayName: String?
    public let isPhoto: Bool
    public let hasPhotosEdits: Bool
    public let verifiedOriginalURL: URL?
    public let verifiedOriginalReport: VerificationReport?

    public init(
        id: UUID = UUID(),
        url: URL,
        assetLocalId: String? = nil,
        report: VerificationReport? = nil,
        displayName: String? = nil,
        isPhoto: Bool? = nil,
        hasPhotosEdits: Bool = false,
        verifiedOriginalURL: URL? = nil,
        verifiedOriginalReport: VerificationReport? = nil
    ) {
        self.id = id
        self.url = url
        self.assetLocalId = assetLocalId
        self.report = report
        self.displayName = displayName
        self.isPhoto = isPhoto ?? EsperMediaTypeHelper.isPhotoURL(url)
        self.hasPhotosEdits = hasPhotosEdits
        self.verifiedOriginalURL = verifiedOriginalURL
        self.verifiedOriginalReport = verifiedOriginalReport
    }

    public static func == (lhs: ImportedViewerItem, rhs: ImportedViewerItem) -> Bool {
        lhs.id == rhs.id
            && lhs.url == rhs.url
            && lhs.assetLocalId == rhs.assetLocalId
            && lhs.displayName == rhs.displayName
            && lhs.isPhoto == rhs.isPhoto
            && lhs.hasPhotosEdits == rhs.hasPhotosEdits
            && lhs.verifiedOriginalURL == rhs.verifiedOriginalURL
    }
}

// MARK: - CaptureViewModel

/// Root coordinator wiring `EsperCaptureController`, `EsperSensorManager` (100 Hz),
/// `EsperSecurityManager`, `EsperStorageManager`, and `EsperAlbumService`.
@MainActor
public final class CaptureViewModel: ObservableObject {
    @Published public var permissionState: PermissionState = .checking {
        didSet {
            if permissionState == .granted {
                scheduleFirstLaunchOnboardingIfNeeded()
            }
        }
    }
    @Published public var captureState: CaptureState = .idle
    @Published public var recordingSeconds: Int = 0
    @Published public var attestationStatus: EsperAttestationStatus = .notEnrolled

    @Published public var showGallery: Bool = false
    @Published public var showMediaPicker: Bool = false
    @Published public var showFileImporter: Bool = false
    @Published public var importErrorAlertMessage: String? = nil
    @Published public var showInfoSheet: Bool = false
    @Published public private(set) var isOnboardingPresentation: Bool = false
    @Published public var activeImportedItem: ImportedViewerItem? = nil
    @Published public private(set) var externalImportNonce: UInt64 = 0
    @Published public var isImporting: Bool = false
    @Published public var errorMessage: String?
    @Published public var activePipelineAlert: EsperPipelineAlert?
    @Published public var isRecoveringPipeline: Bool = false
    @Published public var recoveryStatusBanner: String?
    @Published public var isThermalBannerActive: Bool = false

    public var showViewer: Bool {
        activeImportedItem != nil
    }

    public var isModalHostPresented: Bool {
        showGallery || activeImportedItem != nil
    }

    private var latestImportRequestId: UInt64 = 0
    public var pendingImportedSelection: PickedEsperMedia?
    public var isMediaPickerDismissed: Bool = true
    private var activeScreenFlashCount: Int = 0
    private var savedPreFlashBrightness: CGFloat?

    #if DEBUG
    @Published public var allowDevTestRoots: Bool = true
    #else
    @Published public var allowDevTestRoots: Bool = false
    #endif
    @Published public var isAnonymousMode: Bool = false
    @Published public var isDeveloperMode: Bool {
        didSet {
            #if DEBUG
            UserDefaults.standard.set(isDeveloperMode, forKey: Self.developerModeDefaultsKey)
            if isDeveloperMode {
                startLiveTelemetryPollingIfNeeded()
            } else {
                stopLiveTelemetryPolling()
            }
            #else
            if isDeveloperMode {
                isDeveloperMode = false
            }
            #endif
        }
    }

    @Published public var liveTelemetry: EsperLiveTelemetrySnapshot?
    @Published public private(set) var finalizedLiveTelemetry: EsperLiveTelemetrySnapshot?
    @Published public var lastPhotoReport: VerificationReport?
    @Published public var lastPhotoLeaf0: DecodedLeaf0Report?
    @Published public var lastPhotoURL: URL?
    @Published public private(set) var isCapturingPhoto: Bool = false

    #if DEBUG
    private static let developerModeDefaultsKey = "esperDeveloperModeEnabled"
    #endif
    private let onboardingPreference = EsperOnboardingPreference()
    private var onboardingTask: Task<Void, Never>?
    private var liveTelemetryTask: Task<Void, Never>?
    private var isEvaluatingLiveTelemetry: Bool = false

    public let captureController = EsperCaptureController()
    public let albumService = EsperAlbumService()
    public let storageManager = EsperStorageManager()
    public let securityManager = EsperSecurityManager()
    public let sensorManager = EsperSensorManager()

    private var activeSession: CaptureSession?
    private var activeWriter: EsperFmp4SegmentWriter?
    private var currentPaths: SessionPaths?
    private var activeSigner: EsperHardwareSigner?
    #if DEBUG
    private var useSimulatedFeedOverride: Bool = false
    #endif
    private var recordingStartUptime: TimeInterval = 0
    private var hudTimer: Timer?
    private var isStartingRecording: Bool = false
    private var pendingStopRecording: Bool = false
    private var foregroundObserver: NSObjectProtocol?
    private var backgroundObserver: NSObjectProtocol?
    private var isBackgroundSuspended: Bool = false
    private var backgroundSuspendTask: Task<Void, Never>?
    private let healthMonitor = EsperPipelineHealthMonitor()
    private var recoveryTask: Task<Void, Never>?
    private var healthWatchdogTask: Task<Void, Never>?
    private var lastAutoRebootTriggeredAt: TimeInterval = 0

    public var isSimulator: Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }

    public var shouldUseSimulatorFeed: Bool {
        #if targetEnvironment(simulator)
        return true
        #elseif DEBUG
        return useSimulatedFeedOverride
        #else
        return false
        #endif
    }

    public init() {
        #if DEBUG
        if UserDefaults.standard.object(forKey: Self.developerModeDefaultsKey) != nil {
            self.isDeveloperMode = UserDefaults.standard.bool(forKey: Self.developerModeDefaultsKey)
        } else {
            self.isDeveloperMode = true
        }
        #else
        self.isDeveloperMode = false
        #endif

        checkHardwareSecurity()

        // Wire 100 Hz unified host-clock IMU window providers into Layer 1 CaptureController.
        let mgr = sensorManager
        captureController.imuWindowStatsProvider = { startUs, endUs in
            mgr.windowStats(startUs: startUs, endUs: endUs)
        }
        captureController.imuSettledWindowStatsProvider = { startUs, endUs, queue, completion in
            mgr.settledWindowStats(startUs: startUs, endUs: endUs, deliverOn: queue, completion: completion)
        }
        captureController.imuPeekStatsProvider = { startUs, endUs in
            mgr.peekWindowStats(startUs: startUs, endUs: endUs)
        }
        captureController.imuWarmupSnapshotProvider = {
            mgr.warmupSnapshot()
        }
        sensorManager.onClockSkewUpdate = { [weak captureController] skewNs in
            captureController?.engine.latestClockSkewNs = skewNs
        }
        sensorManager.onUnavailable = { [weak self] in
            Task { @MainActor [weak self] in
                guard let self, self.sensorManager.isAvailable else { return }
                self.handlePipelineFault(.imuStreamUnavailable)
            }
        }
        captureController.onWindowHealthSample = { [weak self] sample in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.syncThermalStateBanner(isCritical: sample.isThermalCritical)
                let action = self.healthMonitor.evaluateWindowHealth(sample)
                self.executeRecoveryAction(action)
            }
        }
        captureController.onPipelineFault = { [weak self] fault in
            Task { @MainActor [weak self] in
                self?.handlePipelineFault(fault)
            }
        }
        captureController.onInterruptionStateChanged = { [weak self] interrupted in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.healthMonitor.setSessionInterrupted(interrupted)
                if interrupted {
                    self.recoveryTask?.cancel()
                    self.isRecoveringPipeline = false
                    if !self.isThermalBannerActive {
                        self.recoveryStatusBanner = "Camera paused by iOS interruption"
                    }
                } else if !self.isRecoveringPipeline && !self.isThermalBannerActive {
                    self.recoveryStatusBanner = nil
                }
            }
        }
        captureController.onLiveTelemetryUpdated = { [weak self] snapshot in
            Task { @MainActor [weak self] in
                guard let self, !self.isModalHostPresented else { return }
                self.finalizedLiveTelemetry = snapshot
            }
        }
        captureController.onSessionTransitionCompleted = { [weak self] in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.healthMonitor.markRebootCompleted()
                self.isRecoveringPipeline = false
                if !self.isThermalBannerActive {
                    self.recoveryStatusBanner = nil
                }
            }
        }
        sensorManager.startGyroscopeStreaming(frequencyHz: 100.0)

        #if canImport(UIKit)
        foregroundObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.handleDidBecomeActive()
            }
        }
        backgroundObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.handleDidEnterBackground()
            }
        }
        #endif

        EsperAlbumService.cleanupTemporaryImports()
        let sentinel = EsperRecoverySentinel(storageManager: storageManager)
        _ = sentinel.processInterruptedSessions()
    }

    deinit {
        if let observer = foregroundObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        if let observer = backgroundObserver {
            NotificationCenter.default.removeObserver(observer)
        }
        healthWatchdogTask?.cancel()
        recoveryTask?.cancel()
        backgroundSuspendTask?.cancel()
        onboardingTask?.cancel()
    }

    #if canImport(UIKit)
    private func handleDidEnterBackground() {
        stopHealthWatchdog()
        recoveryTask?.cancel()
        recoveryTask = nil
        isRecoveringPipeline = false
        if !isThermalBannerActive {
            recoveryStatusBanner = nil
        }

        guard !shouldUseSimulatorFeed else { return }
        guard !isBackgroundSuspended else { return }
        isBackgroundSuspended = true

        final class BackgroundTaskBox: @unchecked Sendable {
            private let lock = NSLock()
            private var identifier: UIBackgroundTaskIdentifier = .invalid

            func set(_ id: UIBackgroundTaskIdentifier) {
                lock.lock()
                identifier = id
                lock.unlock()
            }

            func end() {
                lock.lock()
                let id = identifier
                identifier = .invalid
                lock.unlock()
                guard id != .invalid else { return }
                DispatchQueue.main.async {
                    UIApplication.shared.endBackgroundTask(id)
                }
            }
        }

        let bgTask = BackgroundTaskBox()
        let taskId = UIApplication.shared.beginBackgroundTask(withName: "EsperSuspendCapture") {
            bgTask.end()
        }
        bgTask.set(taskId)

        backgroundSuspendTask?.cancel()
        backgroundSuspendTask = Task { @MainActor [weak self] in
            guard let self else {
                bgTask.end()
                return
            }
            if self.captureState == .recording {
                await self.stopRecording()
            }
            if self.isCapturingPhoto {
                for _ in 0..<40 {
                    if !self.isCapturingPhoto { break }
                    try? await Task.sleep(nanoseconds: 50_000_000)
                }
            }
            guard self.isBackgroundSuspended, !Task.isCancelled else {
                bgTask.end()
                return
            }
            self.sensorManager.suspendForBackground()
            self.captureController.suspendForBackground {
                bgTask.end()
            }
            self.backgroundSuspendTask = nil
        }
    }

    private func handleDidBecomeActive() {
        guard isBackgroundSuspended else { return }
        isBackgroundSuspended = false
        backgroundSuspendTask?.cancel()
        backgroundSuspendTask = nil
        syncThermalStateBanner(isCritical: ProcessInfo.processInfo.thermalState == .critical)

        guard permissionState == .granted, !shouldUseSimulatorFeed else { return }
        sensorManager.resumeFromBackground()
        healthMonitor.resetForForegroundResume()
        captureController.resumeFromBackground()
        startHealthWatchdogIfNeeded()
    }
    #endif

    public func presentInfoCards() {
        onboardingTask?.cancel()
        onboardingTask = nil
        onboardingPreference.markCompleted()
        isOnboardingPresentation = false
        showInfoSheet = true
    }

    public func dismissInfoCards() {
        onboardingTask?.cancel()
        onboardingTask = nil
        if isOnboardingPresentation {
            onboardingPreference.markCompleted()
        }
        isOnboardingPresentation = false
        showInfoSheet = false
    }

    private func scheduleFirstLaunchOnboardingIfNeeded() {
        guard onboardingPreference.shouldPresentAutomatically(),
              !showInfoSheet,
              onboardingTask == nil else {
            return
        }
        onboardingTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 250_000_000)
            guard !Task.isCancelled, let self else { return }
            self.onboardingTask = nil
            guard self.permissionState == .granted,
                  self.onboardingPreference.shouldPresentAutomatically(),
                  !self.showInfoSheet else {
                return
            }
            self.isOnboardingPresentation = true
            self.showInfoSheet = true
        }
    }

    private func checkHardwareSecurity() {
        #if !targetEnvironment(simulator) && !os(macOS)
        #if DEBUG
        let allowDevAttest = true
        #else
        let allowDevAttest = false
        #endif
        let signer = securityManager.createSigner(testMode: false, ephemeral: false, allowDevAttestation: allowDevAttest)
        self.attestationStatus = signer.attestationStatus(allowDevEnv: allowDevAttest)
        #else
        self.attestationStatus = .mockTestMode
        #endif
    }

    public func reenrollAppAttest() async {
        #if !targetEnvironment(simulator) && !os(macOS)
        #if DEBUG
        let allowDevAttest = true
        #else
        let allowDevAttest = false
        #endif
        let signer = securityManager.createSigner(testMode: false, ephemeral: false, allowDevAttestation: allowDevAttest)
        signer.clearAppAttestEnrollment()
        do {
            _ = try await signer.enrollWithAppAttest(allowDevEnv: allowDevAttest)
            self.attestationStatus = signer.attestationStatus(allowDevEnv: allowDevAttest)
        } catch {
            self.errorMessage = "Hardware attestation failed: \(error.localizedDescription)"
            self.attestationStatus = signer.attestationStatus(allowDevEnv: allowDevAttest)
        }
        #else
        self.attestationStatus = .mockTestMode
        #endif
    }

    // MARK: - Permissions

    public func checkPermissions() async {
        #if targetEnvironment(simulator)
        self.permissionState = .granted
        await albumService.refreshAlbum()
        #else
        let videoStatus = AVCaptureDevice.authorizationStatus(for: .video)
        let audioStatus = AVCaptureDevice.authorizationStatus(for: .audio)

        if videoStatus == .authorized && audioStatus == .authorized {
            self.permissionState = .granted
            captureController.configureSession(position: captureController.activePosition, startRunning: true)
            startLiveTelemetryPollingIfNeeded()
            startHealthWatchdogIfNeeded()
            await albumService.refreshAlbum()
        } else if videoStatus == .denied || videoStatus == .restricted
                    || audioStatus == .denied || audioStatus == .restricted {
            self.permissionState = .denied(
                camera: videoStatus == .denied || videoStatus == .restricted,
                audio: audioStatus == .denied || audioStatus == .restricted
            )
        } else {
            self.permissionState = .notDetermined
        }
        #endif
    }

    public func requestPermissions() async {
        #if targetEnvironment(simulator)
        self.permissionState = .granted
        await albumService.refreshAlbum()
        #else
        let videoGranted = await AVCaptureDevice.requestAccess(for: .video)
        let audioGranted = await AVCaptureDevice.requestAccess(for: .audio)

        if videoGranted && audioGranted {
            self.permissionState = .granted
            captureController.configureSession(position: captureController.activePosition, startRunning: true)
            startLiveTelemetryPollingIfNeeded()
            startHealthWatchdogIfNeeded()
            await albumService.refreshAlbum()
        } else {
            let videoStatus = AVCaptureDevice.authorizationStatus(for: .video)
            let audioStatus = AVCaptureDevice.authorizationStatus(for: .audio)
            self.permissionState = .denied(
                camera: videoStatus != .authorized,
                audio: audioStatus != .authorized
            )
        }
        #endif
    }

    public func openSettings() {
        guard let url = URL(string: UIApplication.openSettingsURLString),
              UIApplication.shared.canOpenURL(url) else { return }
        UIApplication.shared.open(url)
    }

    public func continueWithSimulatorMode() {
        #if DEBUG
        self.useSimulatedFeedOverride = true
        self.permissionState = .granted
        startLiveTelemetryPollingIfNeeded()
        #endif
    }

    public func startLiveTelemetryPollingIfNeeded() {
        guard isDeveloperMode, permissionState == .granted, liveTelemetryTask == nil else { return }
        liveTelemetryTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self = self, self.isDeveloperMode else { break }
                if !self.showViewer && !self.showGallery && !self.isEvaluatingLiveTelemetry {
                    self.isEvaluatingLiveTelemetry = true
                    let controller = self.captureController
                    let snapshot = await Task.detached(priority: .utility) {
                        controller.evaluateCurrentLiveTelemetry()
                    }.value
                    self.liveTelemetry = snapshot
                    self.isEvaluatingLiveTelemetry = false
                }
                try? await Task.sleep(nanoseconds: 250_000_000)
            }
            self?.liveTelemetryTask = nil
        }
    }

    public func stopLiveTelemetryPolling() {
        liveTelemetryTask?.cancel()
        liveTelemetryTask = nil
        isEvaluatingLiveTelemetry = false
    }

    public func dismissLastPhotoTelemetry() {
        lastPhotoReport = nil
        lastPhotoLeaf0 = nil
        lastPhotoURL = nil
    }

    // MARK: - Video Recording (1.0 s Segments, Telemetry-Blind ext_id = 0, 1.5s T_max Wait)

    public func startRecording() async {
        guard captureState == .idle, !isStartingRecording else { return }
        isStartingRecording = true
        pendingStopRecording = false
        errorMessage = nil
        healthMonitor.setRecording(true)

        do {
            let paths = try storageManager.createSessionPaths(isProfile2: isAnonymousMode)
            self.currentPaths = paths
            self.recordingSeconds = 0
            self.lastPhotoReport = nil
            self.lastPhotoLeaf0 = nil
            self.lastPhotoURL = nil

            captureController.engine.latestClockSkewNs = sensorManager.currentClockSkewNs

            let useTestSigner = isSimulator
            #if DEBUG
            let isDev = true
            let allowDevAttest = true
            #else
            let isDev = isSimulator || allowDevTestRoots
            let allowDevAttest = false
            #endif

            let signer = securityManager.createSigner(
                testMode: useTestSigner,
                ephemeral: isAnonymousMode,
                allowDevAttestation: allowDevAttest
            )
            if !useTestSigner && !isAnonymousMode {
                do {
                    _ = try await signer.ensureEnrolledWithAppAttest(allowDevEnv: allowDevAttest)
                    self.attestationStatus = signer.attestationStatus(allowDevEnv: allowDevAttest)
                } catch {
                    throw EsperError.SecurityError(
                        reason: "Hardware attestation required. Connect to the internet once to register this iPhone with Apple App Attest."
                    )
                }
            }
            self.activeSigner = signer

            let tMin: TimeToken
            if let cached = securityManager.cachedTMinToken() {
                tMin = cached
            } else {
                tMin = try await securityManager.fetchTMinToken(isTestMode: isDev)
            }

            let analysisWidth: UInt32 = 64
            let analysisHeight: UInt32 = 64
            let deviceModel = EsperDeviceModel.currentIdentifier()
            let config = isAnonymousMode
                ? SessionConfig.anonymousAnalysis(fps: 30, analysisWidth: analysisWidth, analysisHeight: analysisHeight, deviceModel: deviceModel, cryptoSuiteId: signer.cryptoSuiteId)
                : SessionConfig.standardAnalysis(fps: 30, analysisWidth: analysisWidth, analysisHeight: analysisHeight, deviceModel: deviceModel, cryptoSuiteId: signer.cryptoSuiteId)
            let session = try CaptureSession.create(
                config: config,
                signer: signer,
                tMin: tMin,
                journalURL: paths.journalURL
            )
            self.activeSession = session

            let sessionKey = isAnonymousMode ? EsperEphemeralKeyStore.generateAndStoreKey(sessionId: paths.sessionId) : nil
            let audioCfg = captureController.currentAudioWriterConfig()
            let writer = EsperFmp4SegmentWriter(
                captureURL: paths.captureURL,
                session: session,
                encryptedCaptureURL: isAnonymousMode ? paths.encryptedCaptureURL : nil,
                sessionKey: sessionKey,
                analysisWidth: analysisWidth,
                analysisHeight: analysisHeight,
                fps: 30,
                audioChannelCount: audioCfg.channels,
                audioSampleRate: audioCfg.sampleRate,
                sessionId: paths.sessionId
            )
            self.activeWriter = writer
            captureController.attachRecording(session: session, writer: writer)

            #if targetEnvironment(simulator) || os(macOS)
            if shouldUseSimulatorFeed {
                writer.startSyntheticFeed(width: 640, height: 360)
            }
            #endif

            self.captureState = .recording
            self.isStartingRecording = false
            startWallClockTimer()

            if pendingStopRecording {
                pendingStopRecording = false
                await stopRecording()
            }
        } catch {
            self.isStartingRecording = false
            self.pendingStopRecording = false
            self.healthMonitor.setRecording(false)
            self.errorMessage = "Failed to start recording: \(error.localizedDescription)"
            self.captureState = .idle
            if let fault = EsperPipelineHealthMonitor.classifyError(error, context: .videoRecordingStart) {
                self.handlePipelineFault(fault)
            }
        }
    }

    public func stopRecording() async {
        if isStartingRecording {
            pendingStopRecording = true
            return
        }
        guard captureState == .recording,
              let session = activeSession,
              let paths = currentPaths else { return }

        captureState = .finalizing
        hudTimer?.invalidate()
        hudTimer = nil
        recordingSeconds = max(1, Int((ProcessInfo.processInfo.systemUptime - recordingStartUptime).rounded()))

        captureController.detachRecording()
        let writer = activeWriter
        activeWriter = nil

        do {
            if let writer = writer {
                _ = await writer.finish()
                if let captureErr = writer.captureError {
                    _ = try? session.stop()
                    self.activeSession = nil
                    if paths.isProfile2 {
                        EsperEphemeralKeyStore.destroyKey(sessionId: paths.sessionId)
                        try? FileManager.default.removeItem(at: paths.encryptedCaptureURL)
                        try? FileManager.default.removeItem(at: paths.captureURL)
                        try? FileManager.default.removeItem(at: paths.journalURL)
                        try? activeSigner?.destroy()
                    }
                    throw captureErr
                }
            }

            let summary = try session.stop()
            self.activeSession = nil

            _ = try storageManager.finalizeSession(paths: paths)
            if paths.isProfile2 {
                try? activeSigner?.destroy()
            }

            let receipt = await securityManager.fetchTMaxReceipt(
                forDigest: summary.finalChainHash,
                timeout: 1.5
            )
            var tmaxAttached = false
            if let receipt = receipt {
                do {
                    try EsperCore.attachTmaxReceipt(at: paths.finalizedURL, receipt: receipt)
                    tmaxAttached = true
                } catch {
                    self.errorMessage = "T_max timestamp attachment deferred: \(error.localizedDescription)"
                }
            }

            var savedAssetId: String? = nil
            do {
                savedAssetId = try await albumService.saveVideo(fileURL: paths.finalizedURL)
            } catch EsperAlbumError.permissionDenied {
                self.handlePipelineFault(.permissionDenied(resource: "Photos"))
            } catch {
                self.errorMessage = "Photos could not import the sealed video directly; the sealed master remains saved in Esper storage."
            }
            storageManager.registerMaster(
                masterURL: paths.finalizedURL,
                sessionId: paths.sessionId.uuidString,
                assetLocalId: savedAssetId
            )

            if !tmaxAttached {
                storageManager.enqueuePendingTMax(
                    assetLocalId: savedAssetId,
                    masterURL: paths.finalizedURL,
                    manifestDigest: summary.finalChainHash
                )
            }

            self.captureState = .idle
            self.healthMonitor.setRecording(false)
        } catch {
            if paths.isProfile2 {
                EsperEphemeralKeyStore.destroyKey(sessionId: paths.sessionId)
                try? FileManager.default.removeItem(at: paths.captureURL)
                try? FileManager.default.removeItem(at: paths.encryptedCaptureURL)
                try? FileManager.default.removeItem(at: paths.journalURL)
                try? activeSigner?.destroy()
            }
            self.errorMessage = "Recording finalization failed: \(error.localizedDescription)"
            self.captureState = .idle
            self.healthMonitor.setRecording(false)
            if let fault = EsperPipelineHealthMonitor.classifyError(error, context: .videoFinalization) {
                self.handlePipelineFault(fault)
            }
        }
    }

    // MARK: - Still Photo Capture

    public func capturePhoto() async {
        guard captureState == .idle, !isCapturingPhoto else { return }
        isCapturingPhoto = true
        defer { isCapturingPhoto = false }
        errorMessage = nil

        do {
            let paths = try storageManager.createSessionPaths(isProfile2: isAnonymousMode)
            self.currentPaths = paths
            let photoURL = paths.sessionDirectory.appendingPathComponent("capture.jpg")

            let useTestSigner = isSimulator
            #if DEBUG
            let isDev = true
            let allowDevAttest = true
            #else
            let isDev = isSimulator || allowDevTestRoots
            let allowDevAttest = false
            #endif

            let signer = securityManager.createSigner(
                testMode: useTestSigner,
                ephemeral: isAnonymousMode,
                allowDevAttestation: allowDevAttest
            )
            if !useTestSigner && !isAnonymousMode {
                do {
                    _ = try await signer.ensureEnrolledWithAppAttest(allowDevEnv: allowDevAttest)
                    self.attestationStatus = signer.attestationStatus(allowDevEnv: allowDevAttest)
                } catch {
                    throw EsperError.SecurityError(
                        reason: "Hardware attestation required. Connect to the internet once to register this iPhone with Apple App Attest."
                    )
                }
            }
            defer {
                if isAnonymousMode {
                    try? signer.destroy()
                }
            }
            let tMin: TimeToken
            if let cached = securityManager.cachedTMinToken() {
                tMin = cached
            } else {
                tMin = try await securityManager.fetchTMinToken(isTestMode: isDev)
            }

            let useSoftwareScreenFlash = captureController.shouldUseSoftwareScreenFlash(for: captureController.activePosition)
            if useSoftwareScreenFlash {
                captureController.engine.recordPreFlashShutterTimestampNs(EsperCaptureController.currentHostTimeNs())
                if activeScreenFlashCount == 0 {
                    savedPreFlashBrightness = UIScreen.main.brightness
                    captureController.setScreenFlashActive(true)
                    UIScreen.main.brightness = 1.0
                }
                activeScreenFlashCount += 1
                try? await Task.sleep(nanoseconds: 140_000_000)
            }
            defer {
                captureController.engine.recordPreFlashShutterTimestampNs(nil)
                if useSoftwareScreenFlash {
                    activeScreenFlashCount = max(0, activeScreenFlashCount - 1)
                    if activeScreenFlashCount == 0 {
                        captureController.setScreenFlashActive(false)
                        if let prev = savedPreFlashBrightness {
                            UIScreen.main.brightness = prev
                            savedPreFlashBrightness = nil
                        }
                    }
                }
            }

            let engine = captureController.engine
            engine.latestClockSkewNs = sensorManager.currentClockSkewNs
            let deviceModel = EsperDeviceModel.currentIdentifier()

            let signedJpeg: Data
            #if !targetEnvironment(simulator) && os(iOS)
            if !shouldUseSimulatorFeed {
                let still = try await captureController.captureHardwareStillJpeg(
                    flashMode: captureController.flashMode
                )
                signedJpeg = try engine.capturePhoto(
                    signer: signer,
                    tMin: tMin,
                    outputURL: photoURL,
                    rawJpegBytes: still.data,
                    deviceModel: deviceModel,
                    aspectRatio: captureController.aspectRatio,
                    shutterPtsNs: useSoftwareScreenFlash ? nil : still.shutterPtsNs,
                    cryptoSuiteId: signer.cryptoSuiteId
                )
            } else {
                captureController.triggerShutterBlink()
                let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 640, height: 480)
                signedJpeg = try engine.capturePhoto(
                    signer: signer,
                    tMin: tMin,
                    outputURL: photoURL,
                    rawJpegBytes: rawJpeg,
                    deviceModel: deviceModel,
                    aspectRatio: captureController.aspectRatio,
                    cryptoSuiteId: signer.cryptoSuiteId
                )
            }
            #else
            captureController.triggerShutterBlink()
            let rawJpeg = SyntheticCaptureDriver.makeSyntheticJpeg(width: 640, height: 480)
            signedJpeg = try engine.capturePhoto(
                signer: signer,
                tMin: tMin,
                outputURL: photoURL,
                rawJpegBytes: rawJpeg,
                deviceModel: deviceModel,
                aspectRatio: captureController.aspectRatio,
                cryptoSuiteId: signer.cryptoSuiteId
            )
            #endif

            let allowTestRootsForVerify = isSimulator || allowDevTestRoots
            if isDeveloperMode {
                let immediateReport = await EsperCore.verify(
                    at: photoURL,
                    allowTestRoots: allowTestRootsForVerify,
                    verifyRedacted: false,
                    decoder: nil
                )
                self.lastPhotoReport = immediateReport
                self.lastPhotoLeaf0 = immediateReport.latestLeaf0
                self.lastPhotoURL = photoURL
            }

            let capturedSessionId = paths.sessionId
            let capturedAlbumService = self.albumService
            let capturedStorageManager = self.storageManager
            let capturedSecurityManager = self.securityManager
            Task { @MainActor in
                defer {
                    try? FileManager.default.removeItem(at: paths.sessionDirectory)
                }
                var finalJpeg = signedJpeg
                let masterURL: URL?
                do {
                    masterURL = try capturedStorageManager.storePhotoMaster(data: signedJpeg, id: capturedSessionId)
                    if let persistedMaster = masterURL, self.lastPhotoURL == photoURL {
                        self.lastPhotoURL = persistedMaster
                    }
                } catch {
                    self.errorMessage = "Photo master preservation failed: \(error.localizedDescription)"
                    masterURL = nil
                }

                let finalChainHash: Data?
                do {
                    finalChainHash = try EsperCore.extractFinalChainHash(from: finalJpeg)
                } catch {
                    self.errorMessage = "Failed to extract photo chain hash: \(error.localizedDescription)"
                    finalChainHash = nil
                }

                var tmaxAttached = false
                if let digest = finalChainHash,
                   let fetched = await capturedSecurityManager.fetchTMaxReceipt(forDigest: digest, timeout: 1.5),
                   let persistedMaster = masterURL {
                    do {
                        try EsperCore.attachTmaxReceipt(at: persistedMaster, receipt: fetched)
                        finalJpeg = try Data(contentsOf: persistedMaster)
                        tmaxAttached = true
                        if self.lastPhotoURL == photoURL {
                            self.lastPhotoURL = persistedMaster
                        }
                        if self.isDeveloperMode && self.lastPhotoURL == persistedMaster {
                            let refreshedReport = await EsperCore.verify(
                                at: persistedMaster,
                                allowTestRoots: allowTestRootsForVerify
                            )
                            await MainActor.run {
                                self.lastPhotoReport = refreshedReport
                            }
                        }
                    } catch {
                        self.errorMessage = "T_max timestamp attachment deferred: \(error.localizedDescription)"
                    }
                }

                var savedAssetId: String? = nil
                do {
                    savedAssetId = try await capturedAlbumService.savePhoto(signedData: finalJpeg)
                } catch EsperAlbumError.permissionDenied {
                    self.handlePipelineFault(.permissionDenied(resource: "Photos"))
                } catch {
                    self.errorMessage = "Photos photo import failed; the sealed photo remains saved in Esper storage."
                }

                if let persistedMaster = masterURL {
                    capturedStorageManager.registerMaster(
                        masterURL: persistedMaster,
                        sessionId: capturedSessionId.uuidString,
                        assetLocalId: savedAssetId
                    )
                    if !tmaxAttached, let digest = finalChainHash {
                        capturedStorageManager.enqueuePendingTMax(
                            assetLocalId: savedAssetId,
                            masterURL: persistedMaster,
                            manifestDigest: digest
                        )
                    }
                }
            }
        } catch {
            self.errorMessage = "Photo capture failed: \(error.localizedDescription)"
            if let fault = EsperPipelineHealthMonitor.classifyError(error, context: .photoCapture) {
                self.handlePipelineFault(fault)
            }
        }
    }

    // MARK: - Import / Verify

    public func presentMediaPicker() {
        pendingImportedSelection = nil
        isMediaPickerDismissed = false
        showMediaPicker = true
    }

    public func presentFileImporter() {
        errorMessage = nil
        importErrorAlertMessage = nil
        showFileImporter = true
    }

    public func openImportedViewer(
        url: URL,
        assetLocalId: String? = nil,
        report: VerificationReport? = nil,
        displayName: String? = nil,
        isPhoto: Bool? = nil,
        hasPhotosEdits: Bool = false,
        verifiedOriginalURL: URL? = nil,
        verifiedOriginalReport: VerificationReport? = nil
    ) {
        if let previous = activeImportedItem {
            if previous.url != url && previous.url != verifiedOriginalURL {
                EsperAlbumService.cleanupTemporaryImportIfOwned(previous.url)
            }
            if let prevOrig = previous.verifiedOriginalURL,
               prevOrig != url && prevOrig != verifiedOriginalURL {
                EsperAlbumService.cleanupTemporaryImportIfOwned(prevOrig)
            }
        }
        activeImportedItem = ImportedViewerItem(
            url: url,
            assetLocalId: assetLocalId,
            report: report,
            displayName: displayName,
            isPhoto: isPhoto,
            hasPhotosEdits: hasPhotosEdits,
            verifiedOriginalURL: verifiedOriginalURL,
            verifiedOriginalReport: verifiedOriginalReport
        )
    }

    public func dismissImportedViewer() {
        guard let old = activeImportedItem else { return }
        activeImportedItem = nil
        EsperAlbumService.cleanupTemporaryImportIfOwned(old.url)
        if let orig = old.verifiedOriginalURL {
            EsperAlbumService.cleanupTemporaryImportIfOwned(orig)
        }
    }

    public func dismissGallery() {
        showGallery = false
    }

    public func handleImportedFileURL(_ url: URL) {
        latestImportRequestId &+= 1
        let reqId = latestImportRequestId

        showInfoSheet = false
        showMediaPicker = false
        showFileImporter = false
        externalImportNonce &+= 1
        isImporting = true
        errorMessage = nil
        importErrorAlertMessage = nil

        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let tempDir = try EsperAlbumService.prepareProtectedImportDirectory()
                let prepared = try await Task.detached(priority: .userInitiated) { () -> EsperImportValidator.PreparedImport in
                    let accessed = url.startAccessingSecurityScopedResource()
                    defer {
                        if accessed {
                            url.stopAccessingSecurityScopedResource()
                        }
                        if let inboxURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first?
                            .appendingPathComponent("Inbox", isDirectory: true)
                            .resolvingSymlinksInPath()
                            .standardizedFileURL {
                            let parentPath = url.deletingLastPathComponent()
                                .resolvingSymlinksInPath()
                                .standardizedFileURL
                                .path
                            let inboxPath = inboxURL.path.hasSuffix("/") ? String(inboxURL.path.dropLast()) : inboxURL.path
                            if parentPath == inboxPath || parentPath.hasPrefix(inboxPath + "/") {
                                try? FileManager.default.removeItem(at: url)
                            }
                        }
                    }
                    return try EsperImportValidator.prepareForVerificationWithMetadata(sourceURL: url, into: tempDir)
                }.value
                guard self.latestImportRequestId == reqId else {
                    EsperAlbumService.cleanupTemporaryImportIfOwned(prepared.url)
                    return
                }
                await self.evaluateImportedMedia(
                    at: prepared.url,
                    assetLocalId: nil,
                    requestId: reqId,
                    displayName: prepared.originalDisplayName
                )
            } catch {
                guard self.latestImportRequestId == reqId else { return }
                self.isImporting = false
                if let importErr = error as? EsperImportError {
                    self.importErrorAlertMessage = importErr.localizedDescription
                } else {
                    self.importErrorAlertMessage = "This file couldn’t be opened: \(error.localizedDescription)"
                }
            }
        }
    }

    public func handleMediaPickerDismissed() {
        isMediaPickerDismissed = true
        processPendingImportIfNeeded()
    }

    public func handlePickedMedia(_ picked: PickedEsperMedia) {
        pendingImportedSelection = picked
        if isMediaPickerDismissed {
            processPendingImportIfNeeded()
        }
    }

    public func processPendingImportIfNeeded() {
        guard isMediaPickerDismissed, let pending = pendingImportedSelection else { return }
        pendingImportedSelection = nil
        Task {
            await evaluateImportedMedia(
                at: pending.primaryURL,
                assetLocalId: pending.assetLocalId,
                hasPhotosEdits: pending.hasPhotosEdits,
                isPhotoHint: pending.isPhoto
            )
        }
    }

    public func evaluateImportedMedia(
        at url: URL,
        assetLocalId: String? = nil,
        requestId: UInt64? = nil,
        displayName: String? = nil,
        hasPhotosEdits: Bool = false,
        isPhotoHint: Bool? = nil
    ) async {
        let reqId: UInt64
        if let provided = requestId {
            reqId = provided
        } else {
            latestImportRequestId &+= 1
            reqId = latestImportRequestId
        }
        isImporting = true
        errorMessage = nil

        let allowTestRoots = isSimulator || allowDevTestRoots
        let resolvedIsPhoto = isPhotoHint ?? EsperMediaTypeHelper.isPhotoURL(url)

        if hasPhotosEdits {
            // Verify the rendered edited asset directly; never substitute the unedited local master.
            let editedReport = await EsperCore.verify(
                at: url,
                allowTestRoots: allowTestRoots,
                verifyRedacted: true
            )

            var verifiedOrigURL: URL? = nil
            var verifiedOrigReport: VerificationReport? = nil

            if editedReport.mediaClassification != .authentic, let aid = assetLocalId {
                var candidateOrigURL: URL? = nil
                if let localMaster = storageManager.resolveMasterURL(for: nil, assetLocalId: aid),
                   FileManager.default.fileExists(atPath: localMaster.path) {
                    candidateOrigURL = localMaster
                } else if let asset = PHAsset.fetchAssets(withLocalIdentifiers: [aid], options: nil).firstObject {
                    candidateOrigURL = try? await albumService.exportRawBytes(for: asset)
                }

                if let origURL = candidateOrigURL {
                    let origReport = await EsperCore.verify(
                        at: origURL,
                        allowTestRoots: allowTestRoots,
                        verifyRedacted: true
                    )
                    let versionState = EsperVersionedMediaState(
                        hasPhotosEdits: true,
                        editedClassification: editedReport.mediaClassification,
                        originalClassification: origReport.mediaClassification
                    )
                    if versionState.hasVerifiedEsperOriginal {
                        verifiedOrigURL = origURL
                        verifiedOrigReport = origReport
                    } else {
                        EsperAlbumService.cleanupTemporaryImportIfOwned(origURL)
                    }
                }
            }

            guard latestImportRequestId == reqId else {
                EsperAlbumService.cleanupTemporaryImportIfOwned(url)
                if let orig = verifiedOrigURL {
                    EsperAlbumService.cleanupTemporaryImportIfOwned(orig)
                }
                return
            }

            let resolvedName = displayName ?? EsperImportValidator.sanitizedDisplayFilename(
                url.lastPathComponent,
                fallbackIsPhoto: resolvedIsPhoto
            )
            openImportedViewer(
                url: url,
                assetLocalId: assetLocalId,
                report: editedReport,
                displayName: resolvedName,
                isPhoto: resolvedIsPhoto,
                hasPhotosEdits: true,
                verifiedOriginalURL: verifiedOrigURL,
                verifiedOriginalReport: verifiedOrigReport
            )
            isImporting = false
            return
        }

        let targetURL = storageManager.resolveMasterURL(for: url, assetLocalId: assetLocalId) ?? url
        let report = await EsperCore.verify(
            at: targetURL,
            allowTestRoots: allowTestRoots,
            verifyRedacted: true
        )
        guard latestImportRequestId == reqId else {
            EsperAlbumService.cleanupTemporaryImportIfOwned(url)
            return
        }
        if url != targetURL {
            EsperAlbumService.cleanupTemporaryImportIfOwned(url)
        }
        let targetIsPhoto = isPhotoHint ?? EsperMediaTypeHelper.isPhotoURL(targetURL)
        let resolvedName = displayName ?? EsperImportValidator.sanitizedDisplayFilename(
            url.lastPathComponent,
            fallbackIsPhoto: targetIsPhoto
        )
        openImportedViewer(
            url: targetURL,
            assetLocalId: assetLocalId,
            report: report,
            displayName: resolvedName,
            isPhoto: targetIsPhoto
        )
        isImporting = false
    }

    // MARK: - Self-Healing Pipeline Recovery & Alert Escalation

    public func startHealthWatchdogIfNeeded() {
        guard !shouldUseSimulatorFeed, permissionState == .granted, healthWatchdogTask == nil else { return }
        healthWatchdogTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self, self.permissionState == .granted else { break }
                let isAppActive: Bool = {
                    #if canImport(UIKit)
                    return UIApplication.shared.applicationState == .active
                    #else
                    return true
                    #endif
                }()
                let isCritical = (ProcessInfo.processInfo.thermalState == .critical)
                self.syncThermalStateBanner(isCritical: isCritical)
                self.healthMonitor.setTransitioning(self.captureController.isFlippingCamera)

                if !self.isModalHostPresented,
                   let snap = self.finalizedLiveTelemetry,
                   !EsperCaptureController.isSnapshotFresh(snap, atHostUs: EsperCaptureController.currentHostTimeUs()) {
                    self.finalizedLiveTelemetry = nil
                }

                if isAppActive,
                   !self.showViewer,
                   !self.showGallery,
                   !self.showMediaPicker,
                   self.captureState == .idle,
                   !self.isRecoveringPipeline,
                   let stalledSec = self.captureController.checkFrameStarvation(stallThresholdSeconds: 4.0) {
                    self.handlePipelineFault(.frameStreamStalled(secondsWithoutFrames: stalledSec))
                }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
            self?.healthWatchdogTask = nil
        }
    }

    public func stopHealthWatchdog() {
        healthWatchdogTask?.cancel()
        healthWatchdogTask = nil
    }

    private func syncThermalStateBanner(isCritical: Bool) {
        healthMonitor.setThermalCritical(isCritical)
        if isCritical {
            if !isThermalBannerActive {
                isThermalBannerActive = true
            }
            if !isRecoveringPipeline {
                recoveryStatusBanner = "iPhone Too Hot — 3D Verification Paused"
            }
        } else if isThermalBannerActive {
            isThermalBannerActive = false
            if !isRecoveringPipeline && !captureController.isSessionInterrupted {
                recoveryStatusBanner = nil
            }
        }
    }

    public func handlePipelineFault(_ fault: EsperPipelineFault) {
        if case .sessionRuntimeError = fault, captureState == .recording {
            // Fail closed: stop and finalize completed segments before alerting and recovering preview.
            Task { @MainActor [weak self] in
                await self?.stopRecording()
            }
        }
        let action = healthMonitor.handleFault(fault)
        executeRecoveryAction(action)
    }

    private func executeRecoveryAction(_ action: EsperRecoveryAction) {
        switch action {
        case .none:
            return

        case .rebootSensorsOnly(let attempt, let maxAttempts, let delaySeconds, _):
            recoveryTask?.cancel()
            isRecoveringPipeline = true
            recoveryStatusBanner = "Re-syncing motion sensor (\(attempt)/\(maxAttempts))…"
            recoveryTask = Task { @MainActor [weak self] in
                guard let self else { return }
                if delaySeconds > 0 {
                    try? await Task.sleep(nanoseconds: UInt64(delaySeconds * 1_000_000_000.0))
                }
                guard !Task.isCancelled else {
                    self.healthMonitor.markRebootCompleted()
                    self.isRecoveringPipeline = false
                    return
                }
                _ = self.sensorManager.restartGyroscopeStreaming()
                self.captureController.resetTelemetryWindows()
                self.healthMonitor.markRebootCompleted()
                self.isRecoveringPipeline = false
                if !self.isThermalBannerActive {
                    self.recoveryStatusBanner = nil
                }
            }

        case .rebootCameraPipeline(let attempt, let maxAttempts, let delaySeconds, let alsoRestartSensors, _):
            recoveryTask?.cancel()
            isRecoveringPipeline = true
            lastAutoRebootTriggeredAt = ProcessInfo.processInfo.systemUptime
            recoveryStatusBanner = "Re-syncing camera (\(attempt)/\(maxAttempts))…"
            recoveryTask = Task { @MainActor [weak self] in
                guard let self else { return }
                if delaySeconds > 0 {
                    try? await Task.sleep(nanoseconds: UInt64(delaySeconds * 1_000_000_000.0))
                }
                guard !Task.isCancelled, self.captureState == .idle else {
                    self.healthMonitor.markRebootCompleted()
                    self.isRecoveringPipeline = false
                    return
                }
                if alsoRestartSensors {
                    _ = self.sensorManager.restartGyroscopeStreaming()
                }
                self.captureController.rebootPipeline()

                // Safety timeout in case session transition completion does not fire (e.g., simulator/no-op).
                let startToken = self.lastAutoRebootTriggeredAt
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                if !Task.isCancelled, self.lastAutoRebootTriggeredAt == startToken, self.isRecoveringPipeline {
                    self.healthMonitor.markRebootCompleted()
                    self.isRecoveringPipeline = false
                    if !self.isThermalBannerActive {
                        self.recoveryStatusBanner = nil
                    }
                }
            }

        case .escalateToUser(let alert):
            recoveryTask?.cancel()
            isRecoveringPipeline = false
            if !isThermalBannerActive && !captureController.isSessionInterrupted {
                recoveryStatusBanner = nil
            }
            if activePipelineAlert?.fault != alert.fault {
                activePipelineAlert = alert
            }
        }
    }

    public func handleAlertPrimaryAction(_ alert: EsperPipelineAlert) {
        activePipelineAlert = nil
        errorMessage = nil

        switch alert.primaryAction {
        case .retryPipelineReboot:
            healthMonitor.resetBudgetForManualRetry()
            isRecoveringPipeline = true
            recoveryStatusBanner = "Restarting camera…"
            _ = sensorManager.restartGyroscopeStreaming()
            captureController.rebootPipeline()
            recoveryTask?.cancel()
            recoveryTask = Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                guard let self, !Task.isCancelled else { return }
                self.healthMonitor.markRebootCompleted()
                self.isRecoveringPipeline = false
                if !self.isThermalBannerActive {
                    self.recoveryStatusBanner = nil
                }
            }

        case .retryOperation:
            if case .timestampServerUnreachable = alert.fault {
                #if DEBUG
                let isDev = true
                #else
                let isDev = isSimulator || allowDevTestRoots
                #endif
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    let token = await self.securityManager.prefetchTMinIfNeeded(isTestMode: isDev)
                    if token == nil {
                        self.handlePipelineFault(.timestampServerUnreachable(reason: "Still offline or TSA server unreachable"))
                    }
                }
            }

        case .openSettings:
            openSettings()

        case .dismissOnly:
            break
        }
    }

    private func startWallClockTimer() {
        hudTimer?.invalidate()
        recordingStartUptime = ProcessInfo.processInfo.systemUptime
        hudTimer = Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self = self, self.captureState == .recording else { return }
                let elapsed = max(0, Int(ProcessInfo.processInfo.systemUptime - self.recordingStartUptime))
                if elapsed != self.recordingSeconds {
                    self.recordingSeconds = elapsed
                }
            }
        }
    }
}

// MARK: - Share Sheet Helpers

final class EsperMediaActivityItemSource: NSObject, UIActivityItemSource {
    private let rawURL: URL
    private let zipURL: URL
    private let isPhoto: Bool
    private let thumbnail: UIImage?
    private let displayTitle: String

    init(rawURL: URL, zipURL: URL, isPhoto: Bool, thumbnail: UIImage? = nil) {
        self.rawURL = rawURL
        self.zipURL = zipURL
        self.isPhoto = isPhoto
        self.thumbnail = thumbnail
        self.displayTitle = isPhoto ? "Esper Sealed Photo" : "Esper Sealed Video"
        super.init()
    }

    private func usesRawFile(for activityType: UIActivity.ActivityType?) -> Bool {
        guard let activityType else { return false }
        if activityType == .airDrop {
            return true
        }
        return activityType.rawValue.contains("SaveToFiles")
    }

    func activityViewControllerPlaceholderItem(_ activityViewController: UIActivityViewController) -> Any {
        zipURL
    }

    func activityViewController(
        _ activityViewController: UIActivityViewController,
        itemForActivityType activityType: UIActivity.ActivityType?
    ) -> Any? {
        usesRawFile(for: activityType) ? rawURL : zipURL
    }

    func activityViewController(
        _ activityViewController: UIActivityViewController,
        dataTypeIdentifierForActivityType activityType: UIActivity.ActivityType?
    ) -> String {
        if usesRawFile(for: activityType) {
            if let utType = UTType(filenameExtension: rawURL.pathExtension) {
                return utType.identifier
            }
            return isPhoto ? UTType.jpeg.identifier : UTType.mpeg4Movie.identifier
        }
        return UTType.zip.identifier
    }

    func activityViewController(
        _ activityViewController: UIActivityViewController,
        subjectForActivityType activityType: UIActivity.ActivityType?
    ) -> String {
        displayTitle
    }

    static func makeActivityItems(
        rawURL: URL,
        zipURL: URL,
        isPhoto: Bool,
        thumbnail: UIImage? = nil
    ) -> [Any] {
        [
            EsperMediaActivityItemSource(
                rawURL: rawURL,
                zipURL: zipURL,
                isPhoto: isPhoto,
                thumbnail: thumbnail
            ),
            EsperShareCaptionActivityItemSource()
        ]
    }

    func activityViewControllerLinkMetadata(_ activityViewController: UIActivityViewController) -> LPLinkMetadata? {
        let metadata = LPLinkMetadata()
        metadata.title = displayTitle
        metadata.originalURL = zipURL
        if let thumbnail {
            let provider = NSItemProvider(object: thumbnail)
            metadata.imageProvider = provider
            metadata.iconProvider = provider
        }
        return metadata
    }
}

final class EsperShareCaptionActivityItemSource: NSObject, UIActivityItemSource {
    func activityViewControllerPlaceholderItem(_ activityViewController: UIActivityViewController) -> Any {
        EsperShareMessage.verificationInstructions
    }

    func activityViewController(
        _ activityViewController: UIActivityViewController,
        itemForActivityType activityType: UIActivity.ActivityType?
    ) -> Any? {
        guard EsperShareMessage.shouldAttachCaption(forActivityTypeRawValue: activityType?.rawValue) else {
            return nil
        }
        return EsperShareMessage.verificationInstructions
    }
}

struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]
    var onComplete: (() -> Void)? = nil

    func makeUIViewController(context: Context) -> UIActivityViewController {
        let controller = UIActivityViewController(activityItems: items, applicationActivities: nil)
        let completion = onComplete
        controller.completionWithItemsHandler = { _, _, _, _ in
            DispatchQueue.main.async {
                completion?()
            }
        }
        return controller
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

// MARK: - Permission Views

private struct PermissionsPromptView: View {
    let onRequest: () -> Void
    let onSimulatorBypass: () -> Void

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            VStack(spacing: 20) {
                Image(systemName: "camera.aperture")
                    .font(.system(size: 56))
                    .foregroundColor(.white)
                Text("Esper Camera Access")
                    .font(.title2.bold())
                    .foregroundColor(.white)
                Text("Esper needs Camera and Microphone access to cryptographically sign your photos and videos at capture.")
                    .font(.subheadline)
                    .foregroundColor(.white.opacity(0.75))
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 32)
                Button("Enable Camera & Microphone", action: onRequest)
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                #if DEBUG
                Button("Use Simulator Mode", action: onSimulatorBypass)
                    .font(.caption)
                    .foregroundColor(.white.opacity(0.6))
                #endif
            }
        }
    }
}

private struct PermissionDeniedView: View {
    let cameraDenied: Bool
    let audioDenied: Bool
    let onOpenSettings: () -> Void
    let onSimulatorBypass: () -> Void

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()
            VStack(spacing: 18) {
                Image(systemName: "lock.slash.fill")
                    .font(.system(size: 52))
                    .foregroundColor(.orange)
                Text("Permissions Required")
                    .font(.title2.bold())
                    .foregroundColor(.white)
                Text("Please enable \(cameraDenied ? "Camera" : "")\(cameraDenied && audioDenied ? " and " : "")\(audioDenied ? "Microphone" : "") access for Esper in iPhone Settings.")
                    .font(.subheadline)
                    .foregroundColor(.white.opacity(0.75))
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 32)
                Button("Open Settings", action: onOpenSettings)
                    .buttonStyle(.borderedProminent)
                #if DEBUG
                Button("Use Simulator Mode", action: onSimulatorBypass)
                    .font(.caption)
                    .foregroundColor(.white.opacity(0.6))
                #endif
            }
        }
    }
}

// MARK: - Root ContentView

struct ContentView: View {
    @StateObject private var viewModel = CaptureViewModel()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        ZStack {
            Group {
                switch viewModel.permissionState {
                case .checking:
                    ZStack {
                        Color.black.ignoresSafeArea()
                        ProgressView("Initializing Esper...")
                            .tint(.white)
                            .foregroundColor(.white)
                    }
                case .notDetermined:
                    PermissionsPromptView(
                        onRequest: { Task { await viewModel.requestPermissions() } },
                        onSimulatorBypass: { viewModel.continueWithSimulatorMode() }
                    )
                case .denied(let camera, let audio):
                    PermissionDeniedView(
                        cameraDenied: camera,
                        audioDenied: audio,
                        onOpenSettings: { viewModel.openSettings() },
                        onSimulatorBypass: { viewModel.continueWithSimulatorMode() }
                    )
                case .granted:
                    CameraViewfinderView(
                        viewModel: viewModel,
                        captureController: viewModel.captureController,
                        albumService: viewModel.albumService
                    )
                }
            }

            if viewModel.showInfoSheet {
                EsperGuideCardOverlay(
                    isOnboarding: viewModel.isOnboardingPresentation,
                    showDeveloperFooter: viewModel.isDeveloperMode && !viewModel.isOnboardingPresentation,
                    attestationStatusLabel: viewModel.attestationStatus.displayLabel,
                    onReenrollAppAttest: viewModel.isSimulator ? nil : {
                        Task { await viewModel.reenrollAppAttest() }
                    },
                    onDismiss: {
                        viewModel.dismissInfoCards()
                    }
                )
                .transition(
                    reduceMotion
                        ? .opacity
                        : .opacity.combined(with: .scale(scale: 0.94))
                )
                .zIndex(10)
            }
            if viewModel.isImporting && !viewModel.isModalHostPresented {
                OpeningMediaHUD()
                    .transition(.opacity)
                    .zIndex(20)
            }
        }
        .animation(
            reduceMotion ? .easeInOut(duration: 0.18) : .spring(response: 0.30, dampingFraction: 0.84),
            value: viewModel.showInfoSheet
        )
        .task {
            await viewModel.checkPermissions()
        }
        .sheet(
            isPresented: $viewModel.showMediaPicker,
            onDismiss: {
                viewModel.handleMediaPickerDismissed()
            }
        ) {
            MediaPickerView(
                isPresented: $viewModel.showMediaPicker,
                onMediaSelected: { picked in
                    viewModel.handlePickedMedia(picked)
                },
                onError: { err in
                    viewModel.errorMessage = "Import failed: \(err.localizedDescription)"
                }
            )
        }
        .fileImporter(
            isPresented: $viewModel.showFileImporter,
            allowedContentTypes: [.zip, .jpeg, .mpeg4Movie, .quickTimeMovie],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                guard let url = urls.first else { return }
                viewModel.handleImportedFileURL(url)
            case .failure(let error):
                viewModel.importErrorAlertMessage = "This file couldn’t be opened: \(error.localizedDescription)"
            }
        }
        .onOpenURL { url in
            viewModel.handleImportedFileURL(url)
        }
        .alert(
            "Can’t Open File",
            isPresented: Binding(
                get: { viewModel.importErrorAlertMessage != nil && !viewModel.isModalHostPresented },
                set: { isPresented in
                    if !isPresented {
                        viewModel.importErrorAlertMessage = nil
                    }
                }
            )
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(viewModel.importErrorAlertMessage ?? "")
        }
        .fullScreenCover(
            isPresented: Binding(
                get: { viewModel.isModalHostPresented },
                set: { isPresented in
                    if !isPresented {
                        viewModel.dismissImportedViewer()
                        viewModel.dismissGallery()
                    }
                }
            )
        ) {
            EsperModalHost(viewModel: viewModel)
        }
        .alert(
            viewModel.activePipelineAlert?.title ?? "",
            isPresented: Binding(
                get: { viewModel.activePipelineAlert != nil },
                set: { isPresented in
                    if !isPresented {
                        viewModel.activePipelineAlert = nil
                    }
                }
            ),
            presenting: viewModel.activePipelineAlert
        ) { alert in
            switch alert.primaryAction {
            case .retryPipelineReboot:
                Button("Restart Camera") {
                    viewModel.handleAlertPrimaryAction(alert)
                }
                Button("OK", role: .cancel) {}
            case .retryOperation:
                Button("Retry") {
                    viewModel.handleAlertPrimaryAction(alert)
                }
                Button("OK", role: .cancel) {}
            case .openSettings:
                Button("Open Settings") {
                    viewModel.handleAlertPrimaryAction(alert)
                }
                Button("OK", role: .cancel) {}
            case .dismissOnly:
                Button("OK", role: .cancel) {}
            }
        } message: { alert in
            if let detail = alert.technicalDetail, !detail.isEmpty, viewModel.isDeveloperMode {
                Text("\(alert.message)\n\n[\(detail)]")
            } else {
                Text(alert.message)
            }
        }
    }
}

// MARK: - Unified Modal Host & Import HUD

private struct OpeningMediaHUD: View {
    var body: some View {
        ZStack {
            Color.black.opacity(0.35)
                .ignoresSafeArea()
            VStack(spacing: 12) {
                ProgressView()
                    .tint(.white)
                    .scaleEffect(1.1)
                Text("Opening & verifying…")
                    .font(.subheadline.weight(.medium))
                    .foregroundColor(.white)
            }
            .padding(.horizontal, 26)
            .padding(.vertical, 20)
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.14), lineWidth: 1)
            )
        }
        .preferredColorScheme(.dark)
    }
}

private struct EsperModalHost: View {
    @ObservedObject var viewModel: CaptureViewModel

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            if viewModel.showGallery {
                GalleryViewerView(
                    albumService: viewModel.albumService,
                    storageManager: viewModel.storageManager,
                    allowDevTestRoots: viewModel.isSimulator || viewModel.allowDevTestRoots,
                    isDeveloperMode: viewModel.isDeveloperMode,
                    externalImportNonce: viewModel.externalImportNonce,
                    isOccludedByExternalViewer: viewModel.activeImportedItem != nil,
                    onDismiss: { viewModel.dismissGallery() }
                )
                .zIndex(1)
            }

            if let item = viewModel.activeImportedItem {
                AssetFullScreenViewer(
                    initialURL: item.url,
                    initialAssetLocalId: item.assetLocalId,
                    initialReport: item.report,
                    initialDisplayName: item.displayName,
                    isPhotoHint: item.isPhoto,
                    hasPhotosEdits: item.hasPhotosEdits,
                    verifiedOriginalURL: item.verifiedOriginalURL,
                    verifiedOriginalReport: item.verifiedOriginalReport,
                    albumService: viewModel.albumService,
                    storageManager: viewModel.storageManager,
                    allowDevTestRoots: viewModel.isSimulator || viewModel.allowDevTestRoots,
                    isDeveloperMode: viewModel.isDeveloperMode,
                    externalImportNonce: viewModel.externalImportNonce,
                    onDismiss: { viewModel.dismissImportedViewer() }
                )
                .id(item.id)
                .transition(.opacity)
                .zIndex(20)
            }

            if viewModel.isImporting {
                OpeningMediaHUD()
                    .transition(.opacity)
                    .zIndex(30)
            }
        }
        .preferredColorScheme(.dark)
        .animation(.easeInOut(duration: 0.18), value: viewModel.activeImportedItem?.id)
        .animation(.easeInOut(duration: 0.16), value: viewModel.isImporting)
        .alert(
            "Can’t Open File",
            isPresented: Binding(
                get: { viewModel.importErrorAlertMessage != nil },
                set: { isPresented in
                    if !isPresented {
                        viewModel.importErrorAlertMessage = nil
                    }
                }
            )
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(viewModel.importErrorAlertMessage ?? "")
        }
    }
}
