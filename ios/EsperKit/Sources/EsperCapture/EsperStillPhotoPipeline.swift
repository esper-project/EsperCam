import Foundation
import CoreMedia
#if canImport(AVFoundation)
@preconcurrency import AVFoundation
#endif
#if canImport(os)
import os
#endif
import EsperCore

/// Unified hardware still-photo capture pipeline backed exclusively by `AVCapturePhotoOutput`.
/// Handles Rear MultiCam, Rear single-camera, and Front TrueDepth captures through a single path,
/// manages in-flight delegate cancellation across session transitions, and binds strobe-lit captures
/// to the pre-capture host monotonic timestamp so Layer 1 Leaf 0 remains rooted in the clean pre-flash window.
public final class EsperStillPhotoPipeline: @unchecked Sendable {
    #if canImport(os)
    private static let logger = Logger(subsystem: "org.esper.capture", category: "EsperStillPhotoPipeline")
    #endif

    #if canImport(AVFoundation)
    private let delegateLock = NSLock()
    private var activeDelegates: [UUID: EsperPhotoCaptureDelegate] = [:]
    #endif

    public init() {}

    /// Selects the host monotonic timestamp (`ns`) used to bind a captured still photo to its
    /// pre-shutter Layer 1 Leaf 0 window.
    ///
    /// When the hardware flash fires (`resolvedFlashEnabled == true`), returns `preCaptureHostNs`
    /// recorded before `capturePhoto` started so AF+strobe latency never shifts binding onto
    /// flash-contaminated post-shutter frames.
    public static func resolveStillShutterTimestampNs(
        preCaptureHostNs: UInt64,
        photoTimestampNs: UInt64?,
        resolvedFlashEnabled: Bool,
        fallbackHostNs: UInt64
    ) -> UInt64 {
        if resolvedFlashEnabled {
            return preCaptureHostNs
        }
        return photoTimestampNs ?? fallbackHostNs
    }

    #if canImport(AVFoundation)
    /// Cancels all in-flight `AVCapturePhotoCaptureDelegate` callbacks with `error`.
    internal func cancelAll(withError error: Error) {
        delegateLock.lock()
        let pending = Array(activeDelegates.values)
        activeDelegates.removeAll()
        delegateLock.unlock()
        for delegate in pending {
            delegate.cancelWithError(error)
        }
    }

    #if os(iOS) && !targetEnvironment(simulator)
    private final class CaptureRefsBox: @unchecked Sendable {
        let output: AVCapturePhotoOutput
        let session: AVCaptureSession

        init(output: AVCapturePhotoOutput, session: AVCaptureSession) {
            self.output = output
            self.session = session
        }
    }

    /// Sets portrait EXIF rotation (`90°`) on explicit `AVCapturePhotoOutput` connections
    /// (required for `AVCaptureMultiCamSession`, which does not inherit implicit orientation).
    internal static func configurePhotoConnectionOrientation(_ conn: AVCaptureConnection) {
        if #available(iOS 17.0, *) {
            if conn.isVideoRotationAngleSupported(90) {
                conn.videoRotationAngle = 90
            }
        } else if conn.isVideoOrientationSupported {
            conn.videoOrientation = .portrait
        }
    }

    /// Enables `.auto` scene monitoring at the photo output's `maxPhotoQualityPrioritization`
    /// so iOS evaluates multi-frame stabilization before marking a scene as `isFlashScene`.
    internal static func configureSceneMonitoring(_ photoOutput: AVCapturePhotoOutput?) {
        guard let photoOutput else { return }
        let monitor = photoOutput.availablePhotoCodecTypes.contains(.jpeg)
            ? AVCapturePhotoSettings(format: [AVVideoCodecKey: AVVideoCodecType.jpeg])
            : AVCapturePhotoSettings()
        if photoOutput.supportedFlashModes.contains(.auto) {
            monitor.flashMode = .auto
        }
        monitor.photoQualityPrioritization = photoOutput.maxPhotoQualityPrioritization
        photoOutput.photoSettingsForSceneMonitoring = monitor
    }

    /// Builds a fresh single-use `AVCapturePhotoSettings` configured for JPEG capture and a validated `flashMode`.
    internal static func makePhotoSettings(
        for output: AVCapturePhotoOutput,
        flashMode: EsperFlashMode
    ) -> AVCapturePhotoSettings {
        let settings = output.availablePhotoCodecTypes.contains(.jpeg)
            ? AVCapturePhotoSettings(format: [AVVideoCodecKey: AVVideoCodecType.jpeg])
            : AVCapturePhotoSettings()
        settings.photoQualityPrioritization = output.maxPhotoQualityPrioritization
        let avFlash: AVCaptureDevice.FlashMode
        switch flashMode {
        case .auto: avFlash = .auto
        case .on: avFlash = .on
        case .off: avFlash = .off
        }
        if output.supportedFlashModes.contains(avFlash) {
            settings.flashMode = avFlash
        } else if output.supportedFlashModes.contains(.off) {
            settings.flashMode = .off
        }
        return settings
    }

    /// Captures one hardware still JPEG serialized on `sessionQueue`.
    internal func captureStill(
        output: AVCapturePhotoOutput,
        session: AVCaptureSession,
        flashMode: EsperFlashMode,
        sessionQueue: DispatchQueue,
        isTransitioning: @escaping @Sendable () -> Bool,
        onWillCapture: (@Sendable () -> Void)? = nil
    ) async throws -> (data: Data, shutterPtsNs: UInt64, resolvedFlashEnabled: Bool) {
        let preCaptureHostNs = EsperCaptureController.currentHostTimeNs()
        let refs = CaptureRefsBox(output: output, session: session)

        return try await withCheckedThrowingContinuation { continuation in
            sessionQueue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: EsperError.CaptureError(reason: "Still photo pipeline deallocated"))
                    return
                }
                guard !isTransitioning() else {
                    continuation.resume(throwing: EsperError.CaptureError(reason: "Camera transition in progress"))
                    return
                }
                guard refs.session.isRunning else {
                    continuation.resume(throwing: EsperError.CaptureError(reason: "Capture session is not running"))
                    return
                }
                guard let conn = refs.output.connection(with: .video),
                      conn.isActive,
                      conn.isEnabled else {
                    continuation.resume(throwing: EsperError.CaptureError(reason: "Hardware photo output connection is inactive"))
                    return
                }

                let settings = Self.makePhotoSettings(for: refs.output, flashMode: flashMode)
                let effectiveClock = refs.session.synchronizationClock ?? conn.inputPorts.first?.clock
                let delegateId = UUID()
                let delegate = EsperPhotoCaptureDelegate(withMetadataCompletion: { [weak self] result in
                    if let self {
                        self.delegateLock.lock()
                        self.activeDelegates.removeValue(forKey: delegateId)
                        self.delegateLock.unlock()
                    }
                    switch result {
                    case .success(let (photoBytes, photoTimestamp, flashEnabled)):
                        let photoPtsNs = EsperCaptureController.extractHardwareTimestampNs(
                            from: photoTimestamp,
                            sourceClock: effectiveClock
                        )
                        let shutterPtsNs = Self.resolveStillShutterTimestampNs(
                            preCaptureHostNs: preCaptureHostNs,
                            photoTimestampNs: photoPtsNs,
                            resolvedFlashEnabled: flashEnabled,
                            fallbackHostNs: EsperCaptureController.currentHostTimeNs()
                        )
                        #if canImport(os)
                        Self.logger.debug(
                            "Captured still photo (requestedFlash=\(flashMode.rawValue, privacy: .public), resolvedFlashEnabled=\(flashEnabled), bytes=\(photoBytes.count))"
                        )
                        #endif
                        continuation.resume(returning: (data: photoBytes, shutterPtsNs: shutterPtsNs, resolvedFlashEnabled: flashEnabled))
                    case .failure(let error):
                        continuation.resume(throwing: error)
                    }
                }, onWillCapture: onWillCapture)

                self.delegateLock.lock()
                self.activeDelegates[delegateId] = delegate
                self.delegateLock.unlock()
                refs.output.capturePhoto(with: settings, delegate: delegate)
            }
        }
    }
    #endif
    #endif
}

#if canImport(AVFoundation)
/// Delegate handling `AVCapturePhotoOutput` capture callbacks on iOS hardware.
public final class EsperPhotoCaptureDelegate: NSObject, AVCapturePhotoCaptureDelegate, @unchecked Sendable {
    private let completion: (Result<Data, Error>) -> Void
    private let timestampCompletion: ((Result<(Data, CMTime), Error>) -> Void)?
    private let metadataCompletion: ((Result<(data: Data, timestamp: CMTime, flashEnabled: Bool), Error>) -> Void)?
    private let willCaptureHandler: (@Sendable () -> Void)?
    private let resumeLock = NSLock()
    public private(set) var capturedPhotoTimestamp: CMTime = .invalid
    private var didNotifyWillCapture = false
    private var hasResumed = false

    public init(
        completion: @escaping (Result<Data, Error>) -> Void,
        onWillCapture: (@Sendable () -> Void)? = nil
    ) {
        self.completion = completion
        self.timestampCompletion = nil
        self.metadataCompletion = nil
        self.willCaptureHandler = onWillCapture
        super.init()
    }

    public init(
        withTimestampCompletion: @escaping (Result<(Data, CMTime), Error>) -> Void,
        onWillCapture: (@Sendable () -> Void)? = nil
    ) {
        self.completion = { _ in }
        self.timestampCompletion = withTimestampCompletion
        self.metadataCompletion = nil
        self.willCaptureHandler = onWillCapture
        super.init()
    }

    internal init(
        withMetadataCompletion: @escaping (Result<(data: Data, timestamp: CMTime, flashEnabled: Bool), Error>) -> Void,
        onWillCapture: (@Sendable () -> Void)? = nil
    ) {
        self.completion = { _ in }
        self.timestampCompletion = nil
        self.metadataCompletion = withMetadataCompletion
        self.willCaptureHandler = onWillCapture
        super.init()
    }

    private func notifyWillCaptureOnce() {
        resumeLock.lock()
        if didNotifyWillCapture || hasResumed {
            resumeLock.unlock()
            return
        }
        didNotifyWillCapture = true
        let handler = willCaptureHandler
        resumeLock.unlock()
        handler?()
    }

    private func resumeOnce(_ result: Result<(Data, CMTime, Bool), Error>) {
        resumeLock.lock()
        if hasResumed {
            resumeLock.unlock()
            return
        }
        hasResumed = true
        if case .success((_, let ts, _)) = result {
            capturedPhotoTimestamp = ts
        }
        resumeLock.unlock()

        if let metaCompletion = metadataCompletion {
            switch result {
            case .success(let (data, ts, flashEnabled)):
                metaCompletion(.success((data: data, timestamp: ts, flashEnabled: flashEnabled)))
            case .failure(let error):
                metaCompletion(.failure(error))
            }
        } else if let tsCompletion = timestampCompletion {
            switch result {
            case .success(let (data, ts, _)):
                tsCompletion(.success((data, ts)))
            case .failure(let error):
                tsCompletion(.failure(error))
            }
        } else {
            switch result {
            case .success(let (data, _, _)):
                completion(.success(data))
            case .failure(let error):
                completion(.failure(error))
            }
        }
    }

    public func photoOutput(
        _ output: AVCapturePhotoOutput,
        willCapturePhotoFor resolvedSettings: AVCaptureResolvedPhotoSettings
    ) {
        notifyWillCaptureOnce()
    }

    public func photoOutput(
        _ output: AVCapturePhotoOutput,
        didFinishProcessingPhoto photo: AVCapturePhoto,
        error: Error?
    ) {
        if let error = error {
            resumeOnce(.failure(error))
            return
        }

        guard let photoData = photo.fileDataRepresentation() else {
            let err = NSError(
                domain: "org.esper.capture",
                code: -1,
                userInfo: [NSLocalizedDescriptionKey: "Failed to extract JPEG data from AVCapturePhoto"]
            )
            resumeOnce(.failure(err))
            return
        }

        #if !os(macOS)
        let flashEnabled = photo.resolvedSettings.isFlashEnabled
        #else
        let flashEnabled = false
        #endif
        resumeOnce(.success((photoData, photo.timestamp, flashEnabled)))
    }

    public func photoOutput(
        _ output: AVCapturePhotoOutput,
        didFinishCaptureFor resolvedSettings: AVCaptureResolvedPhotoSettings,
        error: Error?
    ) {
        let resolvedError = error ?? NSError(
            domain: "org.esper.capture",
            code: -2,
            userInfo: [NSLocalizedDescriptionKey: "AVCapturePhotoOutput finished without delivering photo data"]
        )
        resumeOnce(.failure(resolvedError))
    }

    internal func cancelWithError(_ error: Error) {
        resumeOnce(.failure(error))
    }

    internal func deliverWillCaptureForTesting() {
        notifyWillCaptureOnce()
    }

    internal func deliverProcessedPhotoForTesting(
        data: Data,
        timestamp: CMTime,
        flashEnabled: Bool = false
    ) {
        resumeOnce(.success((data, timestamp, flashEnabled)))
    }

    internal func deliverCaptureFinishedForTesting(error: Error?) {
        let resolvedError = error ?? NSError(
            domain: "org.esper.capture",
            code: -2,
            userInfo: [NSLocalizedDescriptionKey: "AVCapturePhotoOutput finished without delivering photo data"]
        )
        resumeOnce(.failure(resolvedError))
    }
}
#endif
