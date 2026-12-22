import Foundation
import CryptoKit
import CoreMedia
import CoreVideo
#if canImport(CoreImage)
import CoreImage
#endif
#if canImport(AVFoundation)
import AVFoundation
#endif
#if canImport(AudioToolbox)
import AudioToolbox
#endif
#if canImport(Security)
import Security
#endif
import EsperCore
import EsperStorage

/// Synthetic capture driver for iOS Simulator, unit testing, and deterministically reproducible attestation.
public final class SyntheticCaptureDriver {
    public init() {}

    /// Builds a deterministic synthetic fMP4 initialization segment (ftyp + moov boxes, 40 bytes).
    public static func makeInitSegment() -> Data {
        var data = Data()

        // 1. ftyp box (24 bytes)
        var ftypSize = UInt32(24).bigEndian
        data.append(Data(bytes: &ftypSize, count: 4))
        data.append(Data("ftyp".utf8))
        data.append(Data("isom".utf8))
        var minorVersion = UInt32(0x200).bigEndian
        data.append(Data(bytes: &minorVersion, count: 4))
        data.append(Data("isommp42".utf8))

        // 2. moov box (16 bytes)
        var moovSize = UInt32(16).bigEndian
        data.append(Data(bytes: &moovSize, count: 4))
        data.append(Data("moov".utf8))
        var mvhdSize = UInt32(8).bigEndian
        data.append(Data(bytes: &mvhdSize, count: 4))
        data.append(Data("mvhd".utf8))

        return data
    }

    /// Builds a deterministic synthetic fMP4 media segment (moof + mdat boxes, 64 bytes).
    public static func makeMediaSegment(index: UInt32, payloadByteCount: Int = 32) -> Data {
        var data = Data()

        // 1. moof box (24 bytes)
        var moofSize = UInt32(24).bigEndian
        data.append(Data(bytes: &moofSize, count: 4))
        data.append(Data("moof".utf8))

        // mfhd box inside moof (16 bytes)
        var mfhdSize = UInt32(16).bigEndian
        data.append(Data(bytes: &mfhdSize, count: 4))
        data.append(Data("mfhd".utf8))
        var versionFlags = UInt32(0).bigEndian
        data.append(Data(bytes: &versionFlags, count: 4))
        var seqNum = index.bigEndian
        data.append(Data(bytes: &seqNum, count: 4))

        // 2. mdat box (8 bytes header + payload)
        let totalMdatSize = UInt32(8 + payloadByteCount)
        var mdatSize: UInt32 = totalMdatSize.bigEndian
        data.append(Data(bytes: &mdatSize, count: 4))
        data.append(Data("mdat".utf8))

        // Deterministic media payload
        for b in 0..<payloadByteCount {
            let val = UInt8((Int(index) * 37 + b * 13) % 256)
            data.append(val)
        }

        return data
    }

    /// Generates a synthetic 4:2:0 planar video frame matching Esper L1 specifications.
    public static func makePlanarFrame(
        width: UInt32 = 64,
        height: UInt32 = 64,
        frameIndex: UInt32 = 0,
        fps: UInt32 = 30
    ) -> PlanarFrame {
        let w = Int(width)
        let h = Int(height)
        let halfW = width / 2
        let halfH = height / 2
        let ptsNs = UInt64(frameIndex) * 1_000_000_000 / UInt64(max(1, fps))

        // Integrate phase shift matching standard handheld gyro test sequence:
        // gx(k) = 0.12 * cos(0.35 * k), gy(k) = -0.15 * sin(0.35 * k)
        var shiftX = 0.0
        var shiftY = 0.0
        if frameIndex > 0 {
            for k in 1...Int(frameIndex) {
                let fk = Double(k)
                shiftX += 0.35 * cos(fk * 0.35)
                shiftY -= 0.44 * sin(fk * 0.35)
            }
        }

        var yBytes = [UInt8](repeating: 128, count: w * h)
        for y in 0..<h {
            let fy = Double(y) + shiftY
            let isTopCeiling = y < h / 4
            let isBottomFloor = y >= (h * 3) / 4
            for x in 0..<w {
                let fx = Double(x) + shiftX
                let v: Double
                if isTopCeiling {
                    // Smooth background ceiling with gentle shading ramp
                    v = 195.0 + 18.0 * sin(fx * 0.12) + 12.0 * cos(fy * 0.10)
                } else if isBottomFloor {
                    // Foreground floor/desk with sharp high-contrast multi-directional texture
                    v = 95.0 + 48.0 * sin(fx * 0.45 + fy * 0.35) + 32.0 * cos(fx * 0.35 - fy * 0.50)
                } else {
                    // Mid-ground 3D room wall with foreground subject in center
                    let inSubject = (x >= w / 4 && x < (w * 3) / 4)
                    if inSubject {
                        v = 135.0 + 55.0 * sin(fx * 0.38) + 42.0 * cos(fy * 0.36)
                    } else {
                        v = 155.0 + 24.0 * sin(fx * 0.18 - fy * 0.15)
                    }
                }
                yBytes[y * w + x] = UInt8(clamping: Int(v.rounded()))
            }
        }

        let yData = Data(yBytes)
        let cbData = Data(repeating: 128, count: Int(halfW * halfH))
        let crData = Data(repeating: 128, count: Int(halfW * halfH))

        return PlanarFrame(
            width: width,
            height: height,
            yPlane: yData,
            cbPlane: cbData,
            crPlane: crData,
            yStride: width,
            cStride: halfW,
            ptsNs: ptsNs
        )
    }

    /// Generates a valid synthetic baseline 4:2:0 JPEG (128x128) with SOF0, DQT, DHT, SOS, and encoded scan data.
    public static func makeSyntheticJpeg(width: UInt32 = 128, height: UInt32 = 128) -> Data {
        return buildSyntheticPhoto(width: width, height: height)
    }

    /// Feeds synthetic capture frames and segments into an active Esper capture session.
    public func driveSession(
        session: CaptureSession,
        segmentCount: Int,
        mediaOutputURL: URL? = nil,
        width: UInt32 = 64,
        height: UInt32 = 64,
        fps: UInt32 = 30
    ) throws {
        let initSegment = Self.makeInitSegment()
        if let mediaURL = mediaOutputURL {
            try initSegment.write(to: mediaURL)
        }

        try session.onInitSegment(bytes: initSegment)

        var fileHandle: FileHandle?
        if let mediaURL = mediaOutputURL {
            fileHandle = try FileHandle(forWritingTo: mediaURL)
            _ = try fileHandle?.seekToEnd()
        }
        defer {
            try? fileHandle?.close()
        }

        for i in 1...segmentCount {
            let segIndex = UInt32(i)

            // Push a synthetic video frame for Layer 1 tile accumulator
            let frame = Self.makePlanarFrame(
                width: width,
                height: height,
                frameIndex: segIndex,
                fps: fps
            )
            session.pushVideoFrame(frame: frame)

            // Generate and push 1-second media segment
            let mediaSegment = Self.makeMediaSegment(index: segIndex)
            try fileHandle?.write(contentsOf: mediaSegment)

            let report = SegmentReport(
                segmentIndex: segIndex,
                durationMs: 1000,
                isIdr: true
            )
            _ = try session.onMediaSegment(bytes: mediaSegment, report: report)
        }
    }
}

#if canImport(AVFoundation)
/// Hardware-accelerated fMP4 segment writer backed by `AVAssetWriter` (`.mpeg4AppleHLS`, 1.0s segments).
/// Produces playable H.264 + AAC fragmented MP4 containers while feeding exact segment bytes and
/// downscaled 4:2:0 planar frames into Esper `CaptureSession` off the main thread.
public final class EsperFmp4SegmentWriter: NSObject, AVAssetWriterDelegate {
    private let captureURL: URL
    private let session: CaptureSession
    private let encryptedCaptureURL: URL?
    private let sessionKey: SymmetricKey?
    private let analysisWidth: UInt32
    private let analysisHeight: UInt32
    private let fps: Int
    private let onSegmentSealed: ((Int) -> Void)?

    private let writerQueue = DispatchQueue(label: "org.esper.capture.writerQueue", qos: .userInitiated)
    private let stateLock = NSRecursiveLock()

    private var assetWriter: AVAssetWriter?
    private var videoInput: AVAssetWriterInput?
    private var audioInput: AVAssetWriterInput?
    private var pixelBufferAdaptor: AVAssetWriterInputPixelBufferAdaptor?

    private var fileHandle: FileHandle?
    private var sessionStarted: Bool = false
    private var isFinishing: Bool = false
    private var firstVideoPTS: CMTime = .invalid
    private var lastVideoPTS: CMTime = .invalid
    private var videoReportTimeOffset: CMTime? = nil
    private var appendedVideoFrameCount: Int = 0
    private var pendingPlanarFrames: [(pts: CMTime, frame: PlanarFrame)] = []
    private var segmentIndex: UInt32 = 0
    private var lastPlanarFrame: PlanarFrame?
    private var initSegmentWritten: Bool = false
    /// Diagnostic counters for frame concealment during thermal throttling or frame drops
    public private(set) var concealedFrameCount: Int = 0
    public private(set) var hasConcealedFrames: Bool = false
    public private(set) var recordingAbortedTooShort: Bool = false
    private var _captureError: Error?
    public var captureError: Error? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _captureError
    }

    /// Presentation-time span (seconds) of video frames actually appended to `AVAssetWriter`.
    /// Guarded by `stateLock`.
    private var _appendedVideoDurationSeconds: Double = 0
    public var appendedVideoDurationSeconds: Double {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _appendedVideoDurationSeconds
    }

    /// Waits until the appended video spans at least `seconds` of presentation time, or until `timeout` expires.
    ///
    /// The synthetic feed uses a wall-clock `DispatchSourceTimer`. On slow hosts (CI VMs) the timer
    /// coalesces missed ticks while the writer queue is busy, so a fixed wall-clock sleep does not
    /// guarantee a fixed media duration. Callers that need a minimum media duration must wait on this
    /// condition instead of a fixed sleep. Returns `true` if the condition is met.
    public func waitForAppendedVideoDuration(seconds: Double, timeout: TimeInterval = 60) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if appendedVideoDurationSeconds >= seconds || captureError != nil {
                return appendedVideoDurationSeconds >= seconds
            }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        return appendedVideoDurationSeconds >= seconds
    }

    // Synthetic feeder state (used on Simulator or when camera hardware is unavailable)
    private var syntheticTimer: DispatchSourceTimer?
    private var syntheticFrameIndex: Int = 0
    private var syntheticAudioDesc: CMAudioFormatDescription?
    private var configuredAudioChannelCount: Int
    private var configuredAudioSampleRate: Double
    private weak var engine: EsperCaptureEngine?
    private var sourceClock: CMClock?
    private let encryptedSessionId: UUID
    private var encryptedChunkIndex: UInt64 = 0

    public init(
        captureURL: URL,
        session: CaptureSession,
        encryptedCaptureURL: URL? = nil,
        sessionKey: SymmetricKey? = nil,
        analysisWidth: UInt32 = 64,
        analysisHeight: UInt32 = 64,
        fps: Int = 30,
        onSegmentSealed: ((Int) -> Void)? = nil,
        audioChannelCount: Int = 1,
        audioSampleRate: Double = 48000,
        engine: EsperCaptureEngine? = nil,
        sourceClock: CMClock? = nil,
        sessionId: UUID? = nil
    ) {
        self.captureURL = captureURL
        self.session = session
        self.encryptedCaptureURL = encryptedCaptureURL
        self.sessionKey = sessionKey
        self.analysisWidth = analysisWidth
        self.analysisHeight = analysisHeight
        self.fps = max(1, fps)
        self.onSegmentSealed = onSegmentSealed
        self.configuredAudioChannelCount = max(1, min(2, audioChannelCount))
        self.configuredAudioSampleRate = audioSampleRate >= 8000 ? audioSampleRate : 48000
        self.engine = engine
        self.sourceClock = sourceClock
        self.encryptedSessionId = sessionId
            ?? encryptedCaptureURL.flatMap { UUID(uuidString: $0.deletingLastPathComponent().lastPathComponent) }
            ?? UUID()
        super.init()
    }

    /// Attaches the active `EsperCaptureEngine` and `AVCaptureSession.synchronizationClock`
    /// so separable segment callbacks consume finalized `<= 55`-byte Layer 1 Leaf 0 payloads.
    public func attachEngine(_ engine: EsperCaptureEngine?, sourceClock: CMClock? = nil) {
        stateLock.lock()
        self.engine = engine
        self.sourceClock = sourceClock
        stateLock.unlock()
    }

    /// Updates preferred audio track channel count/rate synchronously before the writer starts writing its first segment.
    public func configurePreferredAudioFormat(channels: Int, sampleRate: Double) {
        let clampedChannels = max(1, min(2, channels))
        let clampedRate = sampleRate >= 8000 ? sampleRate : 48000
        stateLock.lock()
        if !sessionStarted {
            self.configuredAudioChannelCount = clampedChannels
            self.configuredAudioSampleRate = clampedRate
        }
        stateLock.unlock()
    }

    private func appendEncryptedChunk(_ data: Data, isFinal: Bool = false) {
        guard let encURL = encryptedCaptureURL, let key = sessionKey else { return }
        do {
            try EsperStorageManager.encryptAndAppendChunk(
                data: data,
                key: key,
                sessionId: encryptedSessionId,
                chunkIndex: encryptedChunkIndex,
                isFinal: isFinal,
                to: encURL
            )
            encryptedChunkIndex += 1
        } catch {
            // Caller holds stateLock inside assetWriter(_:didOutputSegmentData:) or closeAndCountSegments()
            if _captureError == nil {
                _captureError = error
            }
        }
    }

    /// Appends a live camera video `CMSampleBuffer` on a background queue.
    public func appendVideoSampleBuffer(_ sampleBuffer: CMSampleBuffer) {
        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        let pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        guard pts.isValid else { return }

        writerQueue.async { [weak self] in
            self?.processVideoFrame(pixelBuffer: pixelBuffer, pts: pts)
        }
    }

    /// Appends a live microphone audio `CMSampleBuffer` (and optional pre-blanked telemetry block) on a background queue.
    public func appendAudioSampleBuffer(_ sampleBuffer: CMSampleBuffer, telemetryBlock: PcmBlock? = nil) {
        let pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        guard pts.isValid else { return }

        // Extract PCM telemetry before crossing queues if caller did not pass a pre-blanked block
        let activeClock: CMClock? = {
            stateLock.lock()
            defer { stateLock.unlock() }
            return self.sourceClock
        }()
        let pcm: PcmBlock?
        if let telemetryBlock = telemetryBlock {
            pcm = telemetryBlock
        } else if let ptsNs = EsperCaptureController.extractHardwareTimestampNs(from: pts, sourceClock: activeClock) {
            pcm = EsperCaptureEngine.pcmBlock(from: sampleBuffer, ptsNs: ptsNs)
        } else {
            pcm = nil
        }

        writerQueue.async { [weak self] in
            guard let self = self, !self.isFinishing else { return }
            self.stateLock.lock()
            let started = self.sessionStarted
            if !started, let pcm = pcm {
                self.configuredAudioChannelCount = max(1, min(2, Int(pcm.channels)))
                if pcm.sampleRate >= 8000 {
                    self.configuredAudioSampleRate = Double(pcm.sampleRate)
                }
            }
            self.stateLock.unlock()
            guard started else { return }
            guard let writer = self.assetWriter, writer.status == .writing else {
                if let writer = self.assetWriter, writer.status == .failed, let err = writer.error {
                    self.stateLock.lock()
                    if self._captureError == nil {
                        self._captureError = err
                    }
                    self.stateLock.unlock()
                }
                return
            }
            if CMTimeCompare(pts, self.firstVideoPTS) >= 0 {
                if let audioInput = self.audioInput, audioInput.isReadyForMoreMediaData {
                    audioInput.append(sampleBuffer)
                }
            }
            if let pcm = pcm {
                self.session.pushAudioPcm(block: pcm)
            }
        }
    }

    /// Starts a 30fps background synthetic video+audio generator feeding `AVAssetWriter` (used in Simulator mode).
    public func startSyntheticFeed(width: Int = 640, height: Int = 360) {
        writerQueue.async { [weak self] in
            guard let self = self, self.syntheticTimer == nil else { return }

            var asbd = AudioStreamBasicDescription(
                mSampleRate: 48000,
                mFormatID: kAudioFormatLinearPCM,
                mFormatFlags: kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked,
                mBytesPerPacket: 2,
                mFramesPerPacket: 1,
                mBytesPerFrame: 2,
                mChannelsPerFrame: 1,
                mBitsPerChannel: 16,
                mReserved: 0
            )
            CMAudioFormatDescriptionCreate(
                allocator: kCFAllocatorDefault,
                asbd: &asbd,
                layoutSize: 0,
                layout: nil,
                magicCookieSize: 0,
                magicCookie: nil,
                extensions: nil,
                formatDescriptionOut: &self.syntheticAudioDesc
            )

            let timer = DispatchSource.makeTimerSource(queue: self.writerQueue)
            let intervalNs = 1_000_000_000 / self.fps
            timer.schedule(deadline: .now(), repeating: .nanoseconds(intervalNs))
            timer.setEventHandler { [weak self] in
                guard let self = self, !self.isFinishing else { return }
                let idx = self.syntheticFrameIndex
                self.syntheticFrameIndex += 1
                let pts = CMTime(value: CMTimeValue(idx * (600 / self.fps)), timescale: 600)
                if let pb = Self.makeSyntheticPixelBuffer(width: width, height: height, frameIndex: idx) {
                    self.processVideoFrame(pixelBuffer: pb, pts: pts, applyPortraitRotation: false)
                }
                self.appendSyntheticAudioFrame(frameIndex: idx)
            }
            self.syntheticTimer = timer
            timer.resume()
        }
    }

    private func configureWriterIfNeeded(width: Int, height: Int, startPTS: CMTime, applyPortraitRotation: Bool) -> Bool {
        if sessionStarted {
            return true
        }
        let writer = AVAssetWriter(contentType: .mpeg4Movie)
        writer.outputFileTypeProfile = .mpeg4AppleHLS
        writer.preferredOutputSegmentInterval = CMTime(seconds: 1.0, preferredTimescale: 600)
        writer.initialSegmentStartTime = startPTS
        writer.delegate = self

        let bitrate = (width * height >= 1920 * 1080) ? 6_000_000 : 1_500_000
        let videoSettings: [String: Any] = [
            AVVideoCodecKey: AVVideoCodecType.h264,
            AVVideoWidthKey: width,
            AVVideoHeightKey: height,
            AVVideoCompressionPropertiesKey: [
                AVVideoAverageBitRateKey: bitrate,
                AVVideoMaxKeyFrameIntervalDurationKey: 1.0,
                AVVideoMaxKeyFrameIntervalKey: fps,
                AVVideoAllowFrameReorderingKey: false,
                AVVideoExpectedSourceFrameRateKey: fps
            ]
        ]
        let vInput = AVAssetWriterInput(mediaType: .video, outputSettings: videoSettings)
        vInput.expectsMediaDataInRealTime = true
        if applyPortraitRotation && width > height {
            vInput.transform = CGAffineTransform(rotationAngle: .pi / 2)
        }

        let adaptor = AVAssetWriterInputPixelBufferAdaptor(
            assetWriterInput: vInput,
            sourcePixelBufferAttributes: [
                kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                kCVPixelBufferWidthKey as String: width,
                kCVPixelBufferHeightKey as String: height
            ]
        )
        if writer.canAdd(vInput) {
            writer.add(vInput)
        }

        stateLock.lock()
        let audioCh = max(1, min(2, configuredAudioChannelCount))
        let audioSr = configuredAudioSampleRate >= 8000 ? configuredAudioSampleRate : 48000
        stateLock.unlock()
        let audioBitrate = (audioCh >= 2) ? 128_000 : 64_000
        var audioSettings: [String: Any] = [
            AVFormatIDKey: kAudioFormatMPEG4AAC,
            AVSampleRateKey: audioSr,
            AVNumberOfChannelsKey: audioCh,
            AVEncoderBitRateKey: audioBitrate
        ]
        #if canImport(AudioToolbox)
        var channelLayout = AudioChannelLayout()
        channelLayout.mChannelLayoutTag = (audioCh >= 2) ? kAudioChannelLayoutTag_Stereo : kAudioChannelLayoutTag_Mono
        audioSettings[AVChannelLayoutKey] = Data(bytes: &channelLayout, count: MemoryLayout<AudioChannelLayout>.size)
        #endif
        let aInput = AVAssetWriterInput(mediaType: .audio, outputSettings: audioSettings)
        aInput.expectsMediaDataInRealTime = true
        if writer.canAdd(aInput) {
            writer.add(aInput)
        }

        guard writer.startWriting() else {
            return false
        }
        writer.startSession(atSourceTime: startPTS)

        self.assetWriter = writer
        self.videoInput = vInput
        self.audioInput = aInput
        self.pixelBufferAdaptor = adaptor
        self.firstVideoPTS = startPTS
        self.lastVideoPTS = startPTS
        stateLock.lock()
        self.sessionStarted = true
        stateLock.unlock()
        return true
    }

    private func processVideoFrame(pixelBuffer: CVPixelBuffer, pts: CMTime, applyPortraitRotation: Bool = true) {
        guard !isFinishing else { return }

        let w = CVPixelBufferGetWidth(pixelBuffer)
        let h = CVPixelBufferGetHeight(pixelBuffer)
        guard configureWriterIfNeeded(width: w, height: h, startPTS: pts, applyPortraitRotation: applyPortraitRotation) else {
            return
        }

        // Enforce strictly monotonic presentation timestamps
        if appendedVideoFrameCount > 0 && CMTimeCompare(pts, lastVideoPTS) <= 0 {
            return
        }

        guard let writer = assetWriter, writer.status == .writing else {
            if let writer = assetWriter, writer.status == .failed, let err = writer.error {
                stateLock.lock()
                if _captureError == nil {
                    _captureError = err
                }
                stateLock.unlock()
            }
            return
        }

        if let vInput = videoInput, let adaptor = pixelBufferAdaptor, vInput.isReadyForMoreMediaData {
            guard adaptor.append(pixelBuffer, withPresentationTime: pts) else {
                if writer.status == .failed, let err = writer.error {
                    stateLock.lock()
                    if _captureError == nil {
                        _captureError = err
                    }
                    stateLock.unlock()
                }
                return
            }
            lastVideoPTS = pts
            appendedVideoFrameCount += 1
            let spanSeconds = CMTimeSubtract(pts, firstVideoPTS).seconds
            if spanSeconds.isFinite {
                stateLock.lock()
                _appendedVideoDurationSeconds = max(_appendedVideoDurationSeconds, spanSeconds)
                stateLock.unlock()
            }

            // Downscale every appended frame to a 64x64 planar frame (normalized to 420v)
            // and buffer it with its PTS so separable segment callbacks align with AVAssetWriter boundaries.
            let activeClock: CMClock? = {
                stateLock.lock()
                defer { stateLock.unlock() }
                return self.sourceClock
            }()
            let ptsNs = EsperCaptureController.extractHardwareTimestampNs(from: pts, sourceClock: activeClock)
                ?? (UInt64(appendedVideoFrameCount) * 1_000_000)
            if let planar = EsperCaptureEngine.downscaledPlanarFrame(
                from: pixelBuffer,
                targetWidth: analysisWidth,
                targetHeight: analysisHeight,
                ptsNs: ptsNs
            ) {
                stateLock.lock()
                lastPlanarFrame = planar
                pendingPlanarFrames.append((pts: pts, frame: planar))
                if pendingPlanarFrames.count > 300 {
                    pendingPlanarFrames.removeFirst(pendingPlanarFrames.count - 300)
                }
                stateLock.unlock()
            }
        }
    }

    private func appendSyntheticAudioFrame(frameIndex: Int) {
        guard sessionStarted,
              let writer = assetWriter, writer.status == .writing,
              let audioDesc = syntheticAudioDesc,
              let aInput = audioInput,
              aInput.isReadyForMoreMediaData else {
            return
        }
        let sampleCount = 48000 / fps
        let byteLen = sampleCount * 2
        var blockBuf: CMBlockBuffer?
        let status = CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault,
            memoryBlock: nil,
            blockLength: byteLen,
            blockAllocator: kCFAllocatorDefault,
            customBlockSource: nil,
            offsetToData: 0,
            dataLength: byteLen,
            flags: kCMBlockBufferAssureMemoryNowFlag,
            blockBufferOut: &blockBuf
        )
        guard status == kCMBlockBufferNoErr, let blockBuf = blockBuf else { return }
        CMBlockBufferFillDataBytes(with: 0, blockBuffer: blockBuf, offsetIntoDestination: 0, dataLength: byteLen)

        let audioPTS = CMTimeAdd(firstVideoPTS, CMTime(value: CMTimeValue(frameIndex * sampleCount), timescale: 48000))
        var sampleBuf: CMSampleBuffer?
        CMAudioSampleBufferCreateReadyWithPacketDescriptions(
            allocator: kCFAllocatorDefault,
            dataBuffer: blockBuf,
            formatDescription: audioDesc,
            sampleCount: sampleCount,
            presentationTimeStamp: audioPTS,
            packetDescriptions: nil,
            sampleBufferOut: &sampleBuf
        )
        if let sampleBuf = sampleBuf {
            aInput.append(sampleBuf)
        }

        let ptsNs = UInt64(max(0, audioPTS.seconds * 1_000_000_000))
        let pcm = PcmBlock(
            timestampNs: ptsNs,
            sampleRate: 48000,
            channels: 1,
            samples: Array(repeating: 0.0, count: sampleCount)
        )
        session.pushAudioPcm(block: pcm)
    }

    /// Cleanly finishes writing, flushes the final fMP4 fragment(s) into `captureURL` and `CaptureSession`,
    /// and closes the file handle.
    public func finish() async -> Int {
        // 1. Stop synthetic timer and ensure at least 1 second / multiple frames exist before finishing
        let writerToFinish: AVAssetWriter? = await withCheckedContinuation { (continuation: CheckedContinuation<AVAssetWriter?, Never>) in
            writerQueue.async {
                self.syntheticTimer?.cancel()
                self.syntheticTimer = nil

                // If stop was triggered before enough frames arrived:
                #if targetEnvironment(simulator) || os(macOS)
                // In simulator/macOS test environments, synthesize a minimal playable clip
                if !self.sessionStarted {
                    let basePTS = CMTime.zero
                    for i in 0..<15 {
                        let pts = CMTime(value: CMTimeValue(i * (600 / self.fps)), timescale: 600)
                        if let pb = Self.makeSyntheticPixelBuffer(width: 640, height: 360, frameIndex: i) {
                            self.processVideoFrame(pixelBuffer: pb, pts: pts.seconds == 0 ? basePTS : pts, applyPortraitRotation: false)
                        }
                    }
                } else if self.appendedVideoFrameCount < 5 {
                    for i in 1...5 {
                        let nextPTS = CMTimeAdd(self.lastVideoPTS, CMTime(value: CMTimeValue(i * (600 / self.fps)), timescale: 600))
                        if let pb = Self.makeSyntheticPixelBuffer(width: 640, height: 360, frameIndex: i) {
                            self.processVideoFrame(pixelBuffer: pb, pts: nextPTS, applyPortraitRotation: false)
                        }
                    }
                }
                #else
                // On physical hardware, never synthesize artificial frames (honest telemetry / evidentiary integrity)
                if !self.sessionStarted || self.appendedVideoFrameCount < 5 {
                    self.recordingAbortedTooShort = true
                }
                #endif

                self.isFinishing = true
                let writer = self.assetWriter
                if let writer, writer.status == .writing {
                    self.videoInput?.markAsFinished()
                    self.audioInput?.markAsFinished()
                    continuation.resume(returning: writer)
                } else {
                    if let writer, writer.status == .failed, let err = writer.error {
                        self.stateLock.lock()
                        if self._captureError == nil {
                            self._captureError = err
                        }
                        self.stateLock.unlock()
                    }
                    continuation.resume(returning: nil)
                }
            }
        }

        if let writer = writerToFinish {
            await writer.finishWriting()
        }

        return closeAndCountSegments()
    }

    private func closeAndCountSegments() -> Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        if encryptedCaptureURL != nil && sessionKey != nil && initSegmentWritten && _captureError == nil {
            appendEncryptedChunk(Data(), isFinal: true)
        }
        try? fileHandle?.synchronize()
        try? fileHandle?.close()
        fileHandle = nil
        return Int(segmentIndex)
    }

    // MARK: - AVAssetWriterDelegate

    public func assetWriter(
        _ writer: AVAssetWriter,
        didOutputSegmentData segmentData: Data,
        segmentType: AVAssetSegmentType,
        segmentReport: AVAssetSegmentReport?
    ) {
        stateLock.lock()
        defer { stateLock.unlock() }

        switch segmentType {
        case .initialization:
            do {
                if encryptedCaptureURL != nil && sessionKey != nil {
                    appendEncryptedChunk(segmentData)
                    self.initSegmentWritten = true
                } else {
                    try segmentData.write(to: captureURL)
                    let handle = try FileHandle(forWritingTo: captureURL)
                    _ = try handle.seekToEnd()
                    self.fileHandle = handle
                    self.initSegmentWritten = true
                }
                try session.onInitSegment(bytes: segmentData)
            } catch {
                if _captureError == nil {
                    _captureError = error
                }
            }

        case .separable:
            guard initSegmentWritten, (encryptedCaptureURL != nil && sessionKey != nil) || fileHandle != nil else { return }
            let fragments = Self.extractMoofMdatFragments(from: segmentData)
            let videoTrackReport = segmentReport?.trackReports.first(where: { $0.mediaType == .video })
                ?? segmentReport?.trackReports.first
            let audioTrackReport = segmentReport?.trackReports.first(where: { $0.mediaType == .audio })

            var baseDurationMs: UInt16 = 1000
            var videoDurSec: Double = 0
            var reportStartNs: UInt64 = 0
            var reportEndNs: UInt64 = 0
            var hasValidVideoRange = false
            var segStartTime: CMTime = .invalid
            var segDurTime: CMTime = .invalid
            if let trackReport = videoTrackReport {
                let durSec = trackReport.duration.seconds
                if durSec.isFinite && durSec > 0 {
                    videoDurSec = durSec
                    let ms = Int((durSec * 1000.0).rounded())
                    baseDurationMs = UInt16(clamping: max(1, ms))
                    let durNs = UInt64((durSec * 1_000_000_000.0).rounded())
                    if let startNs = EsperCaptureController.extractHardwareTimestampNs(
                        from: trackReport.earliestPresentationTimeStamp,
                        sourceClock: sourceClock
                    ) {
                        reportStartNs = startNs
                        reportEndNs = startNs &+ durNs
                    }
                    if trackReport.earliestPresentationTimeStamp.isValid && trackReport.duration.isValid {
                        if videoReportTimeOffset == nil && firstVideoPTS.isValid {
                            let delta = CMTimeSubtract(trackReport.earliestPresentationTimeStamp, firstVideoPTS)
                            videoReportTimeOffset = (delta.seconds.isFinite && abs(delta.seconds) <= 2.0) ? delta : .zero
                        }
                        let offset = videoReportTimeOffset ?? .zero
                        hasValidVideoRange = true
                        segStartTime = CMTimeSubtract(trackReport.earliestPresentationTimeStamp, offset)
                        segDurTime = trackReport.duration
                    }
                }
            }
            if let audioReport = audioTrackReport {
                let audioDurSec = audioReport.duration.seconds
                if audioDurSec.isFinite && audioDurSec > 0 && audioDurSec > videoDurSec && (audioDurSec - videoDurSec) <= 0.5 {
                    let effectiveDurSec = max(videoDurSec, audioDurSec)
                    let ms = Int((effectiveDurSec * 1000.0).rounded())
                    baseDurationMs = UInt16(clamping: max(1, ms))
                }
            }

            let fragCount = max(1, fragments.count)
            for (fragOffset, fragment) in fragments.enumerated() {
                segmentIndex += 1
                let currentIdx = segmentIndex

                let matchedFrames: [(pts: CMTime, frame: PlanarFrame)]
                if hasValidVideoRange {
                    let fragEnd: CMTime
                    if fragCount == 1 {
                        fragEnd = CMTimeAdd(segStartTime, segDurTime)
                    } else {
                        let fraction = Double(fragOffset + 1) / Double(fragCount)
                        fragEnd = CMTimeAdd(segStartTime, CMTimeMultiplyByFloat64(segDurTime, multiplier: fraction))
                    }
                    let rawCutoff = CMTimeSubtract(fragEnd, CMTime(value: 1, timescale: 2000))
                    let cutoff = (CMTimeCompare(rawCutoff, segStartTime) > 0) ? rawCutoff : fragEnd
                    let splitIdx = pendingPlanarFrames.firstIndex(where: { CMTimeCompare($0.pts, cutoff) >= 0 })
                        ?? pendingPlanarFrames.count
                    matchedFrames = Array(pendingPlanarFrames.prefix(splitIdx))
                    pendingPlanarFrames.removeFirst(splitIdx)
                } else {
                    let remainingFrags = fragCount - fragOffset
                    let takeCount = (remainingFrags <= 1)
                        ? pendingPlanarFrames.count
                        : (pendingPlanarFrames.count / remainingFrags)
                    matchedFrames = Array(pendingPlanarFrames.prefix(takeCount))
                    pendingPlanarFrames.removeFirst(takeCount)
                }

                if !matchedFrames.isEmpty {
                    for entry in matchedFrames {
                        do {
                            try session.pushSegmentFrame(frame: entry.frame)
                        } catch {
                            if _captureError == nil {
                                _captureError = error
                            }
                        }
                    }
                } else if let last = lastPlanarFrame {
                    // Honest frame drop policy: repeat previous planar frame with monotonic hardware timestamp
                    let concealed = PlanarFrame(
                        width: last.width,
                        height: last.height,
                        yPlane: last.yPlane,
                        cbPlane: last.cbPlane,
                        crPlane: last.crPlane,
                        yStride: last.yStride,
                        cStride: last.cStride,
                        ptsNs: last.ptsNs + 1
                    )
                    lastPlanarFrame = concealed
                    do {
                        try session.pushSegmentFrame(frame: concealed)
                    } catch {
                        if _captureError == nil {
                            _captureError = error
                        }
                    }
                    concealedFrameCount += 1
                    hasConcealedFrames = true
                }

                if encryptedCaptureURL != nil && sessionKey != nil {
                    appendEncryptedChunk(fragment)
                } else if let handle = fileHandle {
                    do {
                        try handle.write(contentsOf: fragment)
                    } catch {
                        if _captureError == nil {
                            _captureError = error
                        }
                    }
                }

                let startPtsNs: UInt64
                let endPtsNs: UInt64
                let durationMs: UInt16
                if reportEndNs > reportStartNs && fragCount > 1 {
                    let totalDurNs = reportEndNs - reportStartNs
                    let sliceDurNs = totalDurNs / UInt64(fragCount)
                    startPtsNs = reportStartNs &+ UInt64(fragOffset) * sliceDurNs
                    endPtsNs = (fragOffset + 1 == fragCount) ? reportEndNs : (startPtsNs &+ sliceDurNs)
                    durationMs = UInt16(clamping: max(1, Int(baseDurationMs) / fragCount))
                } else {
                    startPtsNs = reportStartNs
                    endPtsNs = reportEndNs
                    durationMs = baseDurationMs
                }

                let report = SegmentReport(
                    segmentIndex: currentIdx,
                    durationMs: durationMs,
                    isIdr: true,
                    startPtsNs: startPtsNs,
                    endPtsNs: endPtsNs
                )
                do {
                    _ = try session.onMediaSegment(bytes: fragment, report: report)
                } catch {
                    if _captureError == nil {
                        _captureError = error
                    }
                }

                let sealedCount = Int(currentIdx)
                onSegmentSealed?(sealedCount)
            }

        @unknown default:
            break
        }
    }

    /// Extracts sequential `moof + mdat` box pairs from a separable segment payload,
    /// stripping any non-fragment prefix boxes (such as `styp` or `sidx`) so the file on disk
    /// and the `Leaf 1` bytes passed to `onMediaSegment` match `Fmp4Index::parse` bit-for-bit.
    public static func extractMoofMdatFragments(from data: Data) -> [Data] {
        var fragments: [Data] = []
        var offset = 0
        var pendingMoofStart: Int? = nil

        while offset + 8 <= data.count {
            let size32 = data.subdata(in: offset..<(offset + 4)).withUnsafeBytes {
                $0.loadUnaligned(as: UInt32.self).bigEndian
            }
            let fourcc = String(data: data.subdata(in: (offset + 4)..<(offset + 8)), encoding: .ascii) ?? ""

            var boxSize: Int
            if size32 == 1 {
                guard offset + 16 <= data.count else { break }
                let size64 = data.subdata(in: (offset + 8)..<(offset + 16)).withUnsafeBytes {
                    $0.loadUnaligned(as: UInt64.self).bigEndian
                }
                guard let parsed = Int(exactly: size64) else { break }
                boxSize = parsed
            } else if size32 == 0 {
                boxSize = data.count - offset
            } else {
                boxSize = Int(size32)
            }

            let minBoxSize = (size32 == 1) ? 16 : 8
            let (nextOffset, overflow) = offset.addingReportingOverflow(boxSize)
            guard boxSize >= minBoxSize, !overflow, nextOffset <= data.count else { break }

            if fourcc == "moof" {
                pendingMoofStart = offset
            } else if fourcc == "mdat", let moofStart = pendingMoofStart {
                fragments.append(data.subdata(in: moofStart..<nextOffset))
                pendingMoofStart = nil
            }

            offset = nextOffset
        }

        if fragments.isEmpty && !data.isEmpty {
            return [data]
        }
        return fragments
    }

    /// Creates a synthetic 420v `CVPixelBuffer` with a dynamic gradient pattern for simulator/fallback recording.
    public static func makeSyntheticPixelBuffer(width: Int, height: Int, frameIndex: Int) -> CVPixelBuffer? {
        var pixelBuffer: CVPixelBuffer?
        let attrs: [String: Any] = [
            kCVPixelBufferCGImageCompatibilityKey as String: true,
            kCVPixelBufferCGBitmapContextCompatibilityKey as String: true
        ]
        let status = CVPixelBufferCreate(
            kCFAllocatorDefault,
            width,
            height,
            kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
            attrs as CFDictionary,
            &pixelBuffer
        )
        guard status == kCVReturnSuccess, let pb = pixelBuffer else { return nil }

        CVPixelBufferLockBaseAddress(pb, [])
        defer { CVPixelBufferUnlockBaseAddress(pb, []) }

        if let yBase = CVPixelBufferGetBaseAddressOfPlane(pb, 0) {
            let yStride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0)
            let yHeight = CVPixelBufferGetHeightOfPlane(pb, 0)
            let yPtr = yBase.assumingMemoryBound(to: UInt8.self)
            for r in 0..<yHeight {
                let phase = (frameIndex * 5 + (r * 120 / max(1, yHeight))) % 240
                let tri = phase <= 120 ? phase : (240 - phase)
                let lumaVal = UInt8(50 + tri)
                memset(yPtr.advanced(by: r * yStride), Int32(lumaVal), yStride)
            }
        }

        if let uvBase = CVPixelBufferGetBaseAddressOfPlane(pb, 1) {
            let uvStride = CVPixelBufferGetBytesPerRowOfPlane(pb, 1)
            let uvHeight = CVPixelBufferGetHeightOfPlane(pb, 1)
            let uvPhase = (frameIndex * 3) % 100
            let uvTri = uvPhase <= 50 ? uvPhase : (100 - uvPhase)
            let uvVal = UInt8(100 + uvTri)
            memset(uvBase, Int32(uvVal), uvStride * uvHeight)
        }

        return pb
    }
}
#endif

/// Capture engine managing AVCaptureSession hardware pipeline, Leaf 0 rolling ring buffer, and synthetic driver.
public final class EsperCaptureEngine: NSObject, @unchecked Sendable {
    public enum CaptureMode {
        case camera
        case synthetic
    }

    /// One finalized Layer 1 window (`<= 55`-byte Leaf 0 CBOR + decoded metadata). Zero raw sensor buffers retained.
    public struct RollingLeaf0Entry: Equatable, Sendable {
        public let hostEndUs: UInt64
        public let cbor: Data
        public let decoded: DecodedLeaf0Report

        public init(hostEndUs: UInt64, cbor: Data, decoded: DecodedLeaf0Report) {
            self.hostEndUs = hostEndUs
            self.cbor = cbor
            self.decoded = decoded
        }
    }

    /// Active camera hardware/mode context used strictly when no fresh Leaf 0 window is available at shutter time.
    /// Defaults to hardware-unavailable so standalone engines remain fail-closed with `UNAVAILABLE_HARDWARE`.
    public struct PhotoFallbackTelemetryContext: Equatable, Sendable {
        public let hardwareMultiCamAvailable: Bool
        public let multiCamSupportedMode: Bool
        public let lensPair: EsperLensPairId
        public let zoomD10: UInt8
        public let trueDepthAvailable: Bool

        public static let unavailable = PhotoFallbackTelemetryContext()

        public init(
            hardwareMultiCamAvailable: Bool = false,
            multiCamSupportedMode: Bool = true,
            lensPair: EsperLensPairId = .none,
            zoomD10: UInt8 = 10,
            trueDepthAvailable: Bool = false
        ) {
            self.hardwareMultiCamAvailable = hardwareMultiCamAvailable
            self.multiCamSupportedMode = multiCamSupportedMode
            self.lensPair = lensPair
            self.zoomD10 = zoomD10
            self.trueDepthAvailable = trueDepthAvailable
        }
    }

    #if canImport(CoreImage)
    private static let sharedCiContext = CIContext(options: [.cacheIntermediates: false])
    #endif

    public private(set) var activeSession: CaptureSession?
    public private(set) var activeMediaURL: URL?
    public private(set) var isRecording: Bool = false

    public let syntheticDriver = SyntheticCaptureDriver()

    // MARK: - Rolling 1.0 s Pre-Shutter Leaf 0 Ring Buffer (Zero Raw Pixels)
    public static let leaf0RetentionUs: UInt64 = 3_000_000
    public static let leaf0MaxStaleUs: UInt64 = 2_500_000
    public static let photoBurstWindowDurationNs: UInt64 = 1_000_000_000

    private let ringBufferLock = NSLock()
    private var activeCameraPositionStorage: CameraPosition = .back
    private var photoFallbackContextStorage: PhotoFallbackTelemetryContext = .unavailable
    private var leaf0RingBuffer: [RollingLeaf0Entry] = []
    private var audioBlockRingBuffer: [PcmBlock] = []

    /// Active physical camera position reported by the active session controller (`.back` or `.front`).
    public var activeCameraPosition: CameraPosition {
        get {
            ringBufferLock.lock()
            defer { ringBufferLock.unlock() }
            return activeCameraPositionStorage
        }
        set {
            ringBufferLock.lock()
            activeCameraPositionStorage = newValue
            ringBufferLock.unlock()
        }
    }
    private var lastFallbackPixelBuffer: CVPixelBuffer? = nil
    private var preFlashShutterPtsNs: UInt64? = nil
    private var internalLatestClockSkewNs: Int64 = 0
    private let audioRingBufferDurationNs: UInt64 = 1_600_000_000

    /// Optional on-demand still JPEG encoder invoked only at shutter press when `AVCapturePhotoOutput` is unavailable
    /// (e.g., Rear `AVCaptureMultiCamSession` single-output-per-port mode). Never retains idle pixel buffers.
    public var onDemandStillJpegProvider: (@Sendable () async -> Data?)?

    /// Latest measured host-to-motion clock skew in nanoseconds.
    public var latestClockSkewNs: Int64 {
        get {
            ringBufferLock.lock()
            defer { ringBufferLock.unlock() }
            return internalLatestClockSkewNs
        }
        set {
            ringBufferLock.lock()
            internalLatestClockSkewNs = newValue
            ringBufferLock.unlock()
        }
    }

    #if canImport(AVFoundation)
    private var avCaptureSession: AVCaptureSession?
    private var assetWriter: AVAssetWriter?
    private var photoOutput: AVCapturePhotoOutput?
    private var activePhotoDelegates: [UUID: EsperPhotoCaptureDelegate] = [:]
    private let photoDelegateLock = NSLock()
    #endif

    public override init() {
        super.init()
    }

    private static let fullToVideoY: [UInt8] = (0..<256).map { (y: Int) -> UInt8 in
        UInt8((y * 219 + 127) / 255 + 16)
    }

    private static let fullToVideoC: [UInt8] = (0..<256).map { (c: Int) -> UInt8 in
        let centered = c - 128
        let roundTerm = centered >= 0 ? 127 : -127
        let scaled = (centered * 224 + roundTerm) / 255 + 128
        return UInt8(max(16, min(240, scaled)))
    }

    /// Downscales a `CVPixelBuffer` directly to a compact 4:2:0 `PlanarFrame` (e.g., 64x64)
    /// in ~30 microseconds without copying full 1080p/4K planes across FFI (see docs/adr/ADR-001-shared-rust-core-uniffi.md).
    /// Full-range (`420f`) buffers are normalized to video range (`420v`) via lookup tables so `DkTable` digests match H.264 decoder output.
    public static func downscaledPlanarFrame(
        from pixelBuffer: CVPixelBuffer,
        targetWidth: UInt32 = 64,
        targetHeight: UInt32 = 64,
        ptsNs: UInt64
    ) -> PlanarFrame? {
        let outW = Int(targetWidth)
        let outH = Int(targetHeight)
        guard outW > 0, outH > 0, outW % 2 == 0, outH % 2 == 0 else { return nil }

        let pixelFormat = CVPixelBufferGetPixelFormatType(pixelBuffer)
        let isFullRange = (
            pixelFormat == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
            || pixelFormat == kCVPixelFormatType_420YpCbCr8PlanarFullRange
        )

        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }

        let srcW = CVPixelBufferGetWidth(pixelBuffer)
        let srcH = CVPixelBufferGetHeight(pixelBuffer)
        guard srcW > 0, srcH > 0 else { return nil }

        // If already at target dimensions, use direct extraction
        let isPlanar = CVPixelBufferIsPlanar(pixelBuffer)
        let planeCount = CVPixelBufferGetPlaneCount(pixelBuffer)
        let outChromaW = outW / 2
        let outChromaH = outH / 2

        var yData = Data(count: outW * outH)
        var cbData = Data(count: outChromaW * outChromaH)
        var crData = Data(count: outChromaW * outChromaH)

        if isPlanar && planeCount == 2,
           let yBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0),
           let uvBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 1) {
            let yStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0)
            let uvStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 1)
            let uvW = max(1, CVPixelBufferGetWidthOfPlane(pixelBuffer, 1))
            let uvH = max(1, CVPixelBufferGetHeightOfPlane(pixelBuffer, 1))

            let ySrc = yBase.assumingMemoryBound(to: UInt8.self)
            let uvSrc = uvBase.assumingMemoryBound(to: UInt8.self)

            Self.fullToVideoY.withUnsafeBufferPointer { yLut in
                yData.withUnsafeMutableBytes { yRaw in
                    guard let yDst = yRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                    for r in 0..<outH {
                        let y0 = (r * srcH) / outH
                        let y1 = min(srcH, max(y0 + 1, ((r + 1) * srcH) / outH))
                        let syA = min(srcH - 1, y0 + (y1 - y0) / 4)
                        let syB = min(srcH - 1, y0 + ((y1 - y0) * 3) / 4)
                        let srcRowA = ySrc.advanced(by: syA * yStride)
                        let srcRowB = ySrc.advanced(by: syB * yStride)
                        let dstRow = yDst.advanced(by: r * outW)
                        for c in 0..<outW {
                            let x0 = (c * srcW) / outW
                            let x1 = min(srcW, max(x0 + 1, ((c + 1) * srcW) / outW))
                            let sxA = min(srcW - 1, x0 + (x1 - x0) / 4)
                            let sxB = min(srcW - 1, x0 + ((x1 - x0) * 3) / 4)
                            let sum = UInt16(srcRowA[sxA]) + UInt16(srcRowA[sxB]) + UInt16(srcRowB[sxA]) + UInt16(srcRowB[sxB])
                            let rawY = UInt8((sum + 2) >> 2)
                            dstRow[c] = isFullRange ? yLut[Int(rawY)] : rawY
                        }
                    }
                }
            }

            Self.fullToVideoC.withUnsafeBufferPointer { cLut in
                cbData.withUnsafeMutableBytes { cbRaw in
                    crData.withUnsafeMutableBytes { crRaw in
                        guard let cbDst = cbRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                              let crDst = crRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                        for r in 0..<outChromaH {
                            let suy = (r * uvH) / outChromaH
                            let srcRow = uvSrc.advanced(by: suy * uvStride)
                            let dstCbRow = cbDst.advanced(by: r * outChromaW)
                            let dstCrRow = crDst.advanced(by: r * outChromaW)
                            for c in 0..<outChromaW {
                                let sux = (c * uvW) / outChromaW
                                let rawCb = srcRow[sux * 2]
                                let rawCr = srcRow[sux * 2 + 1]
                                dstCbRow[c] = isFullRange ? cLut[Int(rawCb)] : rawCb
                                dstCrRow[c] = isFullRange ? cLut[Int(rawCr)] : rawCr
                            }
                        }
                    }
                }
            }
        } else if isPlanar && planeCount >= 3,
                  let yBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0),
                  let cbBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 1),
                  let crBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 2) {
            let yStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0)
            let cbStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 1)
            let crStride = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 2)
            let cW = max(1, CVPixelBufferGetWidthOfPlane(pixelBuffer, 1))
            let cH = max(1, CVPixelBufferGetHeightOfPlane(pixelBuffer, 1))

            let ySrc = yBase.assumingMemoryBound(to: UInt8.self)
            let cbSrc = cbBase.assumingMemoryBound(to: UInt8.self)
            let crSrc = crBase.assumingMemoryBound(to: UInt8.self)

            Self.fullToVideoY.withUnsafeBufferPointer { yLut in
                yData.withUnsafeMutableBytes { yRaw in
                    guard let yDst = yRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                    for r in 0..<outH {
                        let y0 = (r * srcH) / outH
                        let y1 = min(srcH, max(y0 + 1, ((r + 1) * srcH) / outH))
                        let syA = min(srcH - 1, y0 + (y1 - y0) / 4)
                        let syB = min(srcH - 1, y0 + ((y1 - y0) * 3) / 4)
                        let srcRowA = ySrc.advanced(by: syA * yStride)
                        let srcRowB = ySrc.advanced(by: syB * yStride)
                        let dstRow = yDst.advanced(by: r * outW)
                        for c in 0..<outW {
                            let x0 = (c * srcW) / outW
                            let x1 = min(srcW, max(x0 + 1, ((c + 1) * srcW) / outW))
                            let sxA = min(srcW - 1, x0 + (x1 - x0) / 4)
                            let sxB = min(srcW - 1, x0 + ((x1 - x0) * 3) / 4)
                            let sum = UInt16(srcRowA[sxA]) + UInt16(srcRowA[sxB]) + UInt16(srcRowB[sxA]) + UInt16(srcRowB[sxB])
                            let rawY = UInt8((sum + 2) >> 2)
                            dstRow[c] = isFullRange ? yLut[Int(rawY)] : rawY
                        }
                    }
                }
            }

            Self.fullToVideoC.withUnsafeBufferPointer { cLut in
                cbData.withUnsafeMutableBytes { cbRaw in
                    crData.withUnsafeMutableBytes { crRaw in
                        guard let cbDst = cbRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                              let crDst = crRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                        for r in 0..<outChromaH {
                            let scy = (r * cH) / outChromaH
                            let srcCbRow = cbSrc.advanced(by: scy * cbStride)
                            let srcCrRow = crSrc.advanced(by: scy * crStride)
                            let dstCbRow = cbDst.advanced(by: r * outChromaW)
                            let dstCrRow = crDst.advanced(by: r * outChromaW)
                            for c in 0..<outChromaW {
                                let scx = (c * cW) / outChromaW
                                let rawCb = srcCbRow[scx]
                                let rawCr = srcCrRow[scx]
                                dstCbRow[c] = isFullRange ? cLut[Int(rawCb)] : rawCb
                                dstCrRow[c] = isFullRange ? cLut[Int(rawCr)] : rawCr
                            }
                        }
                    }
                }
            }
        } else {
            return nil
        }

        return PlanarFrame(
            width: targetWidth,
            height: targetHeight,
            yPlane: yData,
            cbPlane: cbData,
            crPlane: crData,
            yStride: targetWidth,
            cStride: UInt32(outChromaW),
            ptsNs: ptsNs
        )
    }

    /// Converts an Apple CVPixelBuffer (e.g. 420YpCbCr8BiPlanar or Planar) into an Esper PlanarFrame.
    /// Fails closed (`nil`) if the pixel buffer is not a valid 2-plane or 3-plane YCbCr format.
    public static func planarFrame(from pixelBuffer: CVPixelBuffer, ptsNs: UInt64) -> PlanarFrame? {
        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }

        let width = UInt32(CVPixelBufferGetWidth(pixelBuffer))
        let height = UInt32(CVPixelBufferGetHeight(pixelBuffer))
        guard width > 0, height > 0 else { return nil }
        let isPlanar = CVPixelBufferIsPlanar(pixelBuffer)
        let planeCount = CVPixelBufferGetPlaneCount(pixelBuffer)

        if isPlanar && planeCount >= 3 {
            // True planar YCbCr
            guard let yBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0),
                  let cbBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 1),
                  let crBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 2) else {
                return nil
            }
            let yStride = UInt32(CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0))
            let cbStride = UInt32(CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 1))
            let crStride = UInt32(CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 2))
            let yHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 0)
            let cbHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 1)
            let crHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 2)

            let yData = Data(bytes: yBase, count: Int(yStride) * yHeight)
            let cbData = Data(bytes: cbBase, count: Int(cbStride) * cbHeight)
            let crData = Data(bytes: crBase, count: Int(crStride) * crHeight)

            return PlanarFrame(
                width: width,
                height: height,
                yPlane: yData,
                cbPlane: cbData,
                crPlane: crData,
                yStride: yStride,
                cStride: cbStride,
                ptsNs: ptsNs
            )
        } else if isPlanar && planeCount == 2 {
            // Bi-planar Y (plane 0) + UV interleaved (plane 1)
            guard let yBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0),
                  let uvBase = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 1) else {
                return nil
            }
            let yStride = UInt32(CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0))
            let uvStride = UInt32(CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 1))
            let yHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 0)
            let uvHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 1)
            let uvWidth = CVPixelBufferGetWidthOfPlane(pixelBuffer, 1)

            let yData = Data(bytes: yBase, count: Int(yStride) * yHeight)

            // De-interleave UV plane into separate Cb and Cr planes
            var cbData = Data(count: uvWidth * uvHeight)
            var crData = Data(count: uvWidth * uvHeight)
            cbData.withUnsafeMutableBytes { cbPtr in
                crData.withUnsafeMutableBytes { crPtr in
                    let uvPtr = uvBase.assumingMemoryBound(to: UInt8.self)
                    for row in 0..<uvHeight {
                        let srcRow = uvPtr.advanced(by: row * Int(uvStride))
                        let dstCb = cbPtr.baseAddress!.advanced(by: row * uvWidth).assumingMemoryBound(to: UInt8.self)
                        let dstCr = crPtr.baseAddress!.advanced(by: row * uvWidth).assumingMemoryBound(to: UInt8.self)
                        for col in 0..<uvWidth {
                            dstCb[col] = srcRow[col * 2]
                            dstCr[col] = srcRow[col * 2 + 1]
                        }
                    }
                }
            }

            return PlanarFrame(
                width: width,
                height: height,
                yPlane: yData,
                cbPlane: cbData,
                crPlane: crData,
                yStride: yStride,
                cStride: UInt32(uvWidth),
                ptsNs: ptsNs
            )
        } else {
            return nil
        }
    }

    /// Extracts a normalized `PcmBlock` from a LinearPCM audio `CMSampleBuffer` without sub-frame decimation.
    /// Supports both interleaved and multi-buffer non-interleaved CoreAudio streams via `AudioBufferList`.
    /// Fails closed (`nil`) if the format description is missing, not `kAudioFormatLinearPCM`,
    /// big-endian, non-finite, or if the sample buffer has no valid audio data pointer.
    public static func pcmBlock(from sampleBuffer: CMSampleBuffer, ptsNs: UInt64) -> PcmBlock? {
        guard let desc = CMSampleBufferGetFormatDescription(sampleBuffer),
              let asbdPtr = CMAudioFormatDescriptionGetStreamBasicDescription(desc) else {
            return nil
        }
        let asbd = asbdPtr.pointee
        guard asbd.mFormatID == kAudioFormatLinearPCM,
              asbd.mSampleRate.isFinite,
              asbd.mSampleRate >= 8000,
              asbd.mChannelsPerFrame > 0 else {
            return nil
        }

        let sampleRate = UInt32(asbd.mSampleRate.rounded())
        let channels = UInt16(asbd.mChannelsPerFrame)
        let isFloat = (asbd.mFormatFlags & kAudioFormatFlagIsFloat) != 0
        let isSignedInt = (asbd.mFormatFlags & kLinearPCMFormatFlagIsSignedInteger) != 0
        let isNonInterleaved = (asbd.mFormatFlags & kAudioFormatFlagIsNonInterleaved) != 0
        let isBigEndian = (asbd.mFormatFlags & kAudioFormatFlagIsBigEndian) != 0
        guard !isBigEndian else { return nil }

        let bytesPerSample = Int(asbd.mBitsPerChannel) / 8
        guard (isFloat && bytesPerSample == 4) || (isSignedInt && (bytesPerSample == 2 || bytesPerSample == 4)) else {
            return nil
        }

        var bufferListSizeNeeded: Int = 0
        let sizeStatus = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
            sampleBuffer,
            bufferListSizeNeededOut: &bufferListSizeNeeded,
            bufferListOut: nil,
            bufferListSize: 0,
            blockBufferAllocator: nil,
            blockBufferMemoryAllocator: nil,
            flags: 0,
            blockBufferOut: nil
        )
        guard sizeStatus == noErr, bufferListSizeNeeded >= MemoryLayout<AudioBufferList>.size else {
            return nil
        }

        let ablMemory = UnsafeMutableRawPointer.allocate(
            byteCount: bufferListSizeNeeded,
            alignment: MemoryLayout<AudioBufferList>.alignment
        )
        defer { ablMemory.deallocate() }
        let ablPtr = ablMemory.assumingMemoryBound(to: AudioBufferList.self)

        var retainedBlock: CMBlockBuffer?
        let status = CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(
            sampleBuffer,
            bufferListSizeNeededOut: nil,
            bufferListOut: ablPtr,
            bufferListSize: bufferListSizeNeeded,
            blockBufferAllocator: kCFAllocatorDefault,
            blockBufferMemoryAllocator: kCFAllocatorDefault,
            flags: kCMSampleBufferFlag_AudioBufferList_Assure16ByteAlignment,
            blockBufferOut: &retainedBlock
        )
        guard status == noErr else {
            return nil
        }

        let audioBuffers = UnsafeMutableAudioBufferListPointer(ablPtr)
        let chCount = Int(channels)
        guard chCount > 0, !audioBuffers.isEmpty else { return nil }

        let reportedNumSamples = Int(CMSampleBufferGetNumSamples(sampleBuffer))
        let maxFramesCeiling = 16384

        @inline(__always)
        func readNormalizedSample(from rawPtr: UnsafeRawPointer, sampleIdx: Int) -> Float? {
            if isFloat && bytesPerSample == 4 {
                let val = rawPtr.loadUnaligned(fromByteOffset: sampleIdx * 4, as: Float32.self)
                guard val.isFinite else { return nil }
                return max(-1.0, min(1.0, val))
            } else if isSignedInt && bytesPerSample == 2 {
                let val = rawPtr.loadUnaligned(fromByteOffset: sampleIdx * 2, as: Int16.self)
                return Float(val) / 32768.0
            } else if isSignedInt && bytesPerSample == 4 {
                let val = rawPtr.loadUnaligned(fromByteOffset: sampleIdx * 4, as: Int32.self)
                return Float(Double(val) / 2147483648.0)
            } else {
                return nil
            }
        }

        var samples = [Float]()

        if isNonInterleaved && chCount > 1 && audioBuffers.count >= chCount {
            var minFramesInBuffers = Int.max
            var channelPtrs = [UnsafeRawPointer]()
            channelPtrs.reserveCapacity(chCount)
            for ch in 0..<chCount {
                let buf = audioBuffers[ch]
                guard let mData = buf.mData, buf.mDataByteSize > 0 else { return nil }
                let chFrames = Int(buf.mDataByteSize) / bytesPerSample
                minFramesInBuffers = min(minFramesInBuffers, chFrames)
                channelPtrs.append(UnsafeRawPointer(mData))
            }
            let available = reportedNumSamples > 0 ? min(reportedNumSamples, minFramesInBuffers) : minFramesInBuffers
            let framesToRead = min(available, maxFramesCeiling)
            guard framesToRead > 0 else { return nil }

            samples.reserveCapacity(framesToRead * chCount)
            for f in 0..<framesToRead {
                for ch in 0..<chCount {
                    guard let s = readNormalizedSample(from: channelPtrs[ch], sampleIdx: f) else { return nil }
                    samples.append(s)
                }
            }
        } else {
            let buf = audioBuffers[0]
            guard let mData = buf.mData, buf.mDataByteSize > 0 else { return nil }
            let rawPtr = UnsafeRawPointer(mData)
            let bufFrames = Int(buf.mDataByteSize) / (bytesPerSample * chCount)
            let available = reportedNumSamples > 0 ? min(reportedNumSamples, bufFrames) : bufFrames
            let framesToRead = min(available, maxFramesCeiling)
            guard framesToRead > 0 else { return nil }

            samples.reserveCapacity(framesToRead * chCount)
            if isNonInterleaved && chCount > 1 {
                for f in 0..<framesToRead {
                    for ch in 0..<chCount {
                        guard let s = readNormalizedSample(from: rawPtr, sampleIdx: ch * bufFrames + f) else { return nil }
                        samples.append(s)
                    }
                }
            } else {
                let totalOut = framesToRead * chCount
                for i in 0..<totalOut {
                    guard let s = readNormalizedSample(from: rawPtr, sampleIdx: i) else { return nil }
                    samples.append(s)
                }
            }
        }

        return PcmBlock(
            timestampNs: ptsNs,
            sampleRate: sampleRate,
            channels: channels,
            samples: samples
        )
    }

    /// Starts a synthetic recording session driven by `SyntheticCaptureDriver`.
    public func startSyntheticRecording(
        config: SessionConfig,
        signer: HardwareSigner,
        tMin: TimeToken,
        journalURL: URL,
        mediaOutputURL: URL,
        segments: Int
    ) throws -> SessionSummary {
        let session = try CaptureSession.start(
            config: config,
            signer: signer,
            tMin: tMin,
            journalPath: journalURL.path
        )
        self.activeSession = session
        self.activeMediaURL = mediaOutputURL
        self.isRecording = true

        try syntheticDriver.driveSession(
            session: session,
            segmentCount: segments,
            mediaOutputURL: mediaOutputURL,
            width: config.frameWidth,
            height: config.frameHeight,
            fps: config.fps
        )

        let summary = try session.stop()
        self.isRecording = false
        self.activeSession = nil
        return summary
    }

    // MARK: - Rolling Leaf 0 Window Buffer (Zero Raw Pixel/Depth Retention)

    /// Records (or clears) the pre-flash host timestamp when software front screen flash illuminates
    /// so post-flash photo capture binds to the pre-flash Leaf 0 window.
    public func recordPreFlashShutterTimestampNs(_ ptsNs: UInt64?) {
        ringBufferLock.lock()
        preFlashShutterPtsNs = ptsNs
        ringBufferLock.unlock()
    }

    public func currentPreFlashShutterTimestampNs() -> UInt64? {
        ringBufferLock.lock()
        defer { ringBufferLock.unlock() }
        return preFlashShutterPtsNs
    }

    public func consumePreFlashShutterTimestampNs() -> UInt64? {
        ringBufferLock.lock()
        defer { ringBufferLock.unlock() }
        let value = preFlashShutterPtsNs
        preFlashShutterPtsNs = nil
        return value
    }

    /// Validates, decodes, and pushes one finalized `<= 128`-byte Leaf 0 CBOR payload into the rolling
    /// 1.0-second pre-shutter Photo buffer.
    @discardableResult
    public func pushFinalizedLeaf0(
        _ cbor: Data,
        hostEndUs: UInt64
    ) -> DecodedLeaf0Report? {
        guard !cbor.isEmpty, cbor.count <= EsperL1Bridge.maxLeaf0Bytes,
              let decoded = try? EsperCore.decodeLeaf0(cbor) else {
            return nil
        }
        let entry = RollingLeaf0Entry(hostEndUs: hostEndUs, cbor: cbor, decoded: decoded)
        ringBufferLock.lock()
        leaf0RingBuffer.append(entry)
        let cutoff = hostEndUs > Self.leaf0RetentionUs ? (hostEndUs - Self.leaf0RetentionUs) : 0
        leaf0RingBuffer.removeAll { $0.hostEndUs < cutoff }
        if leaf0RingBuffer.count > 4 {
            leaf0RingBuffer.removeFirst(leaf0RingBuffer.count - 4)
        }
        ringBufferLock.unlock()
        return decoded
    }

    /// Returns the most recently finalized rolling Leaf 0 entry matching optional facing & temporal bounds.
    /// When `beforeHostUs` is supplied, stale entries older than `maxAgeUs` (default 2.5 s) or after
    /// `beforeHostUs` are never returned silently.
    public func latestLeaf0Entry(
        beforeHostUs: UInt64? = nil,
        expectedFacing: CameraPosition? = nil,
        maxAgeUs: UInt64? = leaf0MaxStaleUs
    ) -> RollingLeaf0Entry? {
        ringBufferLock.lock()
        defer { ringBufferLock.unlock() }
        let facingStr: String? = expectedFacing.map { $0 == .front ? "FRONT" : "REAR" }
        let facingFiltered = leaf0RingBuffer.filter { entry in
            facingStr == nil || entry.decoded.facing == facingStr
        }
        if let cap = beforeHostUs {
            return facingFiltered.last { entry in
                guard entry.hostEndUs <= cap else { return false }
                if let maxAge = maxAgeUs {
                    return (cap - entry.hostEndUs) <= maxAge
                }
                return true
            }
        }
        return facingFiltered.last
    }

    /// Updates the camera hardware/mode context used when a still photo captures without a fresh Leaf 0 window.
    public func updatePhotoFallbackContext(_ context: PhotoFallbackTelemetryContext) {
        ringBufferLock.lock()
        photoFallbackContextStorage = context
        ringBufferLock.unlock()
    }

    /// Returns the current fallback telemetry context snapshot.
    public func currentPhotoFallbackContext() -> PhotoFallbackTelemetryContext {
        ringBufferLock.lock()
        defer { ringBufferLock.unlock() }
        return photoFallbackContextStorage
    }

    /// Returns `true` when a finalized Leaf 0 entry matching `expectedFacing` is fresh at `hostUs`.
    public func hasFreshLeaf0Entry(
        atHostUs hostUs: UInt64,
        expectedFacing: CameraPosition? = nil
    ) -> Bool {
        latestLeaf0Entry(beforeHostUs: hostUs, expectedFacing: expectedFacing) != nil
    }

    /// Stores a test/simulator fallback `CVPixelBuffer` for JPEG encoding when no hardware camera is active.
    public func pushHighResPreviewPixelBuffer(_ pixelBuffer: CVPixelBuffer) {
        ringBufferLock.lock()
        lastFallbackPixelBuffer = pixelBuffer
        ringBufferLock.unlock()
    }

    /// Pushes an audio PCM block into the 1.6s sliding ring buffer for live acoustic diagnostics.
    public func pushAudioPcmBlock(_ block: PcmBlock) {
        ringBufferLock.lock()
        defer { ringBufferLock.unlock() }
        audioBlockRingBuffer.append(block)
        let cutoff = block.timestampNs > audioRingBufferDurationNs ? block.timestampNs - audioRingBufferDurationNs : 0
        audioBlockRingBuffer.removeAll { $0.timestampNs < cutoff }
        if audioBlockRingBuffer.count > 128 {
            audioBlockRingBuffer.removeFirst(audioBlockRingBuffer.count - 128)
        }
        var totalFrames = audioBlockRingBuffer.reduce(0) { acc, b in
            acc + (b.samples.count / max(1, Int(b.channels)))
        }
        while totalFrames > 76_800 && audioBlockRingBuffer.count > 1 {
            let dropped = audioBlockRingBuffer.removeFirst()
            totalFrames -= dropped.samples.count / max(1, Int(dropped.channels))
        }
    }

    /// Retrieves all audio PCM blocks currently held in the sliding ring buffer.
    public func getRingBufferAudioPcmBlocks() -> [PcmBlock] {
        ringBufferLock.lock()
        defer { ringBufferLock.unlock() }
        return audioBlockRingBuffer
    }

    /// Clears only the rolling Leaf 0 window buffer (e.g. when switching between Rear and Front sensors).
    public func clearLeaf0RingBuffer() {
        ringBufferLock.lock()
        leaf0RingBuffer.removeAll()
        preFlashShutterPtsNs = nil
        ringBufferLock.unlock()
    }

    /// Clears all rolling telemetry buffers.
    public func clearRingBuffers() {
        ringBufferLock.lock()
        defer { ringBufferLock.unlock() }
        leaf0RingBuffer.removeAll()
        audioBlockRingBuffer.removeAll()
        lastFallbackPixelBuffer = nil
        preFlashShutterPtsNs = nil
    }

    #if canImport(AVFoundation)
    /// Sets the active AVCapturePhotoOutput instance.
    public func setPhotoOutput(_ output: AVCapturePhotoOutput?) {
        ringBufferLock.lock()
        self.photoOutput = output
        ringBufferLock.unlock()
    }

    /// Returns the active AVCapturePhotoOutput instance if configured.
    public func getPhotoOutput() -> AVCapturePhotoOutput? {
        ringBufferLock.lock()
        defer { ringBufferLock.unlock() }
        return self.photoOutput
    }

    /// Configures physical hardware AVCaptureSession on supported iOS devices.
    public func setupCameraSession() throws {
        let captureSession = AVCaptureSession()
        captureSession.sessionPreset = .high

        #if !targetEnvironment(simulator) && os(iOS)
        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back),
              let input = try? AVCaptureDeviceInput(device: device) else {
            return
        }
        if captureSession.canAddInput(input) {
            captureSession.addInput(input)
        }

        let pOutput = AVCapturePhotoOutput()
        if captureSession.canAddOutput(pOutput) {
            captureSession.addOutput(pOutput)
            setPhotoOutput(pOutput)
        }
        #endif

        self.avCaptureSession = captureSession
    }
    #endif

    /// Captures a signed still photo using `EsperCore.capturePhoto` bound to one Layer 1 Leaf 0 payload (`<= 128` bytes).
    public func capturePhoto(
        signer: HardwareSigner,
        tMin: TimeToken,
        outputURL: URL? = nil,
        leaf0Cbor: Data? = nil,
        rawJpegBytes: Data? = nil,
        deviceModel: String = EsperDeviceModel.currentIdentifier(),
        aspectRatio: EsperAspectRatio? = nil,
        shutterPtsNs: UInt64? = nil,
        cryptoSuiteId: UInt16 = 0
    ) throws -> Data {
        let consumedPreFlash = consumePreFlashShutterTimestampNs()
        let effectiveShutterNs = shutterPtsNs ?? consumedPreFlash
        if let shutter = effectiveShutterNs, shutter == 0 {
            throw EsperError.CaptureError(
                reason: "Invalid zero shutter timestamp for still photo Leaf 0 binding"
            )
        }

        guard var rawJpeg = rawJpegBytes ?? encodeFallbackPixelBufferToJpeg(), !rawJpeg.isEmpty else {
            throw EsperError.CaptureError(
                reason: "No hardware JPEG data available for photo capture"
            )
        }

        if let aspect = aspectRatio {
            rawJpeg = EsperCaptureController.cropJpegToAspectRatio(rawJpeg, aspectRatio: aspect)
        }

        let shutterUs = effectiveShutterNs.map { $0 / 1_000 }
        let pos = activeCameraPosition
        let rolling = latestLeaf0Entry(beforeHostUs: shutterUs, expectedFacing: pos)
        let resolvedLeaf0: Data
        if let explicit = leaf0Cbor {
            guard !explicit.isEmpty, explicit.count <= EsperL1Bridge.maxLeaf0Bytes else {
                throw EsperError.CaptureError(
                    reason: "Explicit Leaf 0 CBOR exceeds 128-byte limit or is empty"
                )
            }
            resolvedLeaf0 = explicit
        } else if let rolling = rolling {
            resolvedLeaf0 = rolling.cbor
        } else {
            let nowUs = shutterUs ?? (EsperCaptureController.currentHostTimeNs() / 1_000)
            let ctx = currentPhotoFallbackContext()
            if pos == .front {
                if ctx.trueDepthAvailable {
                    resolvedLeaf0 = EsperL1Bridge.processFrontPhoto(
                        captureUs: nowUs,
                        trueDepthAvailable: true,
                        trueDepthSupportedMode: true,
                        trueDepthDropped: true,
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
                    ) ?? EsperL1Bridge.unavailableFrontPhotoLeaf0(captureUs: nowUs)
                } else {
                    resolvedLeaf0 = EsperL1Bridge.unavailableFrontPhotoLeaf0(captureUs: nowUs)
                }
            } else {
                if !ctx.hardwareMultiCamAvailable || ctx.lensPair == .none {
                    resolvedLeaf0 = EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: nowUs)
                } else if !ctx.multiCamSupportedMode {
                    resolvedLeaf0 = EsperL1Bridge.processRearPhoto(
                        captureUs: nowUs,
                        lensPairId: ctx.lensPair,
                        zoomD10: ctx.zoomD10,
                        hardwareMultiCamAvailable: true,
                        multiCamSupportedMode: false,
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
                    ) ?? EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: nowUs)
                } else {
                    resolvedLeaf0 = EsperL1Bridge.processRearPhoto(
                        captureUs: nowUs,
                        lensPairId: ctx.lensPair,
                        zoomD10: ctx.zoomD10,
                        hardwareMultiCamAvailable: true,
                        multiCamSupportedMode: true,
                        shadowSensorDropped: true,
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
                    ) ?? EsperL1Bridge.unavailableRearPhotoLeaf0(captureUs: nowUs)
                }
            }
        }

        let input = PhotoInput(
            jpegBytes: rawJpeg,
            leaf0Cbor: resolvedLeaf0,
            deviceModel: deviceModel,
            cryptoSuiteId: cryptoSuiteId
        )
        let signedJpeg = try EsperCore.capturePhoto(input: input, signer: signer, tMin: tMin)
        if let outputURL = outputURL {
            try signedJpeg.write(to: outputURL)
        }
        return signedJpeg
    }

    private func encodeFallbackPixelBufferToJpeg() -> Data? {
        #if canImport(CoreImage)
        ringBufferLock.lock()
        let pixelBuf = lastFallbackPixelBuffer
        lastFallbackPixelBuffer = nil
        ringBufferLock.unlock()
        guard let pb = pixelBuf else { return nil }
        let ciImage = CIImage(cvPixelBuffer: pb).oriented(.right)
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        return Self.sharedCiContext.jpegRepresentation(of: ciImage, colorSpace: colorSpace, options: [:])
        #else
        return nil
        #endif
    }

    #if canImport(AVFoundation)
    /// Performs asynchronous hardware photo capture via `AVCapturePhotoOutput` (Front/single-cam) or
    /// on-demand Primary YUV encoding (Rear MultiCam single-output-per-port) bound to the latest 1.0 s Leaf 0.
    public func captureHardwarePhoto(
        photoOutput: AVCapturePhotoOutput?,
        signer: HardwareSigner,
        tMin: TimeToken,
        outputURL: URL? = nil,
        leaf0Cbor: Data? = nil,
        deviceModel: String = EsperDeviceModel.currentIdentifier(),
        flashMode: EsperFlashMode = .auto,
        aspectRatio: EsperAspectRatio? = nil,
        shutterPtsNs: UInt64? = nil,
        sourceClock: CMClock? = nil,
        cryptoSuiteId: UInt16 = 0
    ) async throws -> Data {
        var hardwareJpeg: Data? = nil
        let consumedPreFlash = consumePreFlashShutterTimestampNs()
        var capturedShutterPtsNs: UInt64? = shutterPtsNs ?? consumedPreFlash
        if let shutter = capturedShutterPtsNs, shutter == 0 {
            throw EsperError.CaptureError(
                reason: "Invalid zero shutter timestamp for hardware photo Leaf 0 binding"
            )
        }

        #if !targetEnvironment(simulator) && os(iOS)
        if let output = photoOutput ?? getPhotoOutput(),
           output.connection(with: .video)?.isActive == true {
            let delegateId = UUID()
            let effectiveClock = sourceClock ?? output.connection(with: .video)?.inputPorts.first?.clock
            do {
                let settings: AVCapturePhotoSettings
                if output.availablePhotoCodecTypes.contains(.jpeg) {
                    settings = AVCapturePhotoSettings(format: [AVVideoCodecKey: AVVideoCodecType.jpeg])
                } else {
                    settings = AVCapturePhotoSettings()
                }
                settings.photoQualityPrioritization = output.maxPhotoQualityPrioritization
                let avFlash: AVCaptureDevice.FlashMode
                switch flashMode {
                case .auto: avFlash = .auto
                case .on: avFlash = .on
                case .off: avFlash = .off
                }
                if output.supportedFlashModes.contains(avFlash) {
                    settings.flashMode = avFlash
                }
                let (photoBytes, photoTimestamp) = try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<(Data, CMTime), Error>) in
                    let delegate = EsperPhotoCaptureDelegate(withTimestampCompletion: { [weak self] result in
                        self?.photoDelegateLock.lock()
                        self?.activePhotoDelegates.removeValue(forKey: delegateId)
                        self?.photoDelegateLock.unlock()
                        continuation.resume(with: result)
                    })
                    self.photoDelegateLock.lock()
                    self.activePhotoDelegates[delegateId] = delegate
                    self.photoDelegateLock.unlock()
                    output.capturePhoto(with: settings, delegate: delegate)
                }
                hardwareJpeg = photoBytes
                if capturedShutterPtsNs == nil {
                    capturedShutterPtsNs = EsperCaptureController.extractHardwareTimestampNs(
                        from: photoTimestamp,
                        sourceClock: effectiveClock
                    ) ?? EsperCaptureController.currentHostTimeNs()
                }
            } catch {
                removePhotoDelegate(forKey: delegateId)
                NSLog("[EsperCaptureEngine] AVCapturePhotoOutput hardware photo failed: %@", error.localizedDescription)
                throw error
            }
        } else if let provider = onDemandStillJpegProvider {
            hardwareJpeg = await provider()
            if capturedShutterPtsNs == nil {
                capturedShutterPtsNs = EsperCaptureController.currentHostTimeNs()
            }
        }
        #endif

        return try capturePhoto(
            signer: signer,
            tMin: tMin,
            outputURL: outputURL,
            leaf0Cbor: leaf0Cbor,
            rawJpegBytes: hardwareJpeg,
            deviceModel: deviceModel,
            aspectRatio: aspectRatio,
            shutterPtsNs: capturedShutterPtsNs,
            cryptoSuiteId: cryptoSuiteId
        )
    }

    #if !targetEnvironment(simulator) && os(iOS)
    private func removePhotoDelegate(forKey delegateId: UUID) {
        photoDelegateLock.withLock {
            _ = activePhotoDelegates.removeValue(forKey: delegateId)
        }
    }
    #endif
    #endif
}

#if canImport(AVFoundation)
/// Delegate handling AVCapturePhotoOutput capture callbacks on iOS hardware.
public final class EsperPhotoCaptureDelegate: NSObject, AVCapturePhotoCaptureDelegate, @unchecked Sendable {
    private let completion: (Result<Data, Error>) -> Void
    private let timestampCompletion: ((Result<(Data, CMTime), Error>) -> Void)?
    private let resumeLock = NSLock()
    public private(set) var capturedPhotoTimestamp: CMTime = .invalid
    private var hasResumed = false

    public init(completion: @escaping (Result<Data, Error>) -> Void) {
        self.completion = completion
        self.timestampCompletion = nil
        super.init()
    }

    public init(withTimestampCompletion: @escaping (Result<(Data, CMTime), Error>) -> Void) {
        self.completion = { _ in }
        self.timestampCompletion = withTimestampCompletion
        super.init()
    }

    private func resumeOnce(_ result: Result<(Data, CMTime), Error>) {
        resumeLock.lock()
        if hasResumed {
            resumeLock.unlock()
            return
        }
        hasResumed = true
        if case .success((_, let ts)) = result {
            capturedPhotoTimestamp = ts
        }
        resumeLock.unlock()

        if let tsCompletion = timestampCompletion {
            tsCompletion(result)
        } else {
            switch result {
            case .success(let (data, _)):
                completion(.success(data))
            case .failure(let error):
                completion(.failure(error))
            }
        }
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

        resumeOnce(.success((photoData, photo.timestamp)))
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

    internal func deliverProcessedPhotoForTesting(data: Data, timestamp: CMTime) {
        resumeOnce(.success((data, timestamp)))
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
