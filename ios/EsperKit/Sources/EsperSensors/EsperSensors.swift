import Foundation
#if os(iOS) || os(macOS) || os(tvOS) || os(watchOS)
import Darwin
#endif
#if os(iOS) && canImport(CoreMotion)
import CoreMotion
#endif
#if canImport(CoreMedia)
import CoreMedia
#endif
#if canImport(os)
import os
#endif
import EsperCore

/// Unified host-clock gyroscope reading (`CMClockGetHostTimeClock()` nanoseconds).
public struct GyroSample: Equatable, Hashable, Sendable {
    public let timestampNs: UInt64
    public let x: Double
    public let y: Double
    public let z: Double

    public init(timestampNs: UInt64, x: Double, y: Double, z: Double) {
        self.timestampNs = timestampNs
        self.x = x
        self.y = y
        self.z = z
    }
}

/// Manages 100 Hz MEMS gyroscope / motion streaming aligned onto the unified `mach_absolute_time`
/// monotonic host clock (`CMClockGetHostTimeClock()`), reporting per-window rotation rate and
/// excess inter-packet clock skew for Layer 1 Leaf 0 computation.
public final class EsperSensorManager: @unchecked Sendable {
    #if os(iOS) && canImport(CoreMotion)
    private let motionManager = CMMotionManager()
    #endif
    private let motionQueue = OperationQueue()
    #if canImport(os)
    private static let logger = Logger(subsystem: "org.esper.sensors", category: "EsperSensorManager")
    #endif

    private final class WindowWaiter: @unchecked Sendable {
        let id = UUID()
        let startUs: UInt64
        let endUs: UInt64
        let hardwareAvailable: Bool
        let queue: DispatchQueue
        let completion: @Sendable (EsperImuWindowMetrics) -> Void
        var timeoutWorkItem: DispatchWorkItem?
        var completed: Bool = false

        init(
            startUs: UInt64,
            endUs: UInt64,
            hardwareAvailable: Bool,
            queue: DispatchQueue,
            completion: @escaping @Sendable (EsperImuWindowMetrics) -> Void
        ) {
            self.startUs = startUs
            self.endUs = endUs
            self.hardwareAvailable = hardwareAvailable
            self.queue = queue
            self.completion = completion
        }
    }

    private let lock = NSLock()
    private let waiterTimeoutQueue = DispatchQueue(label: "org.esper.sensors.waiterTimeoutQueue", qos: .userInteractive)
    private var isStreaming: Bool = false
    private var streamGeneration: UInt64 = 0
    private var shouldResumeAfterBackground: Bool = false
    private var streamStartedHostUs: UInt64 = 0
    private var firstSampleHostUs: UInt64? = nil
    private var gyroBuffer: [GyroSample] = []
    private var pendingWindowWaiters: [WindowWaiter] = []
    private var lastTimestampNs: UInt64 = 0
    private var hostClockOffsetNs: Int64 = 0
    private var hasClockOffsetAnchor: Bool = false
    private var latestClockSkewNs: Int64 = 0
    private var reanchorCount: Int = 0
    private var recentClockJumps: [(hostUs: UInt64, magnitudeUs: UInt32)] = []
    private var requestedFrequencyHz: Double = 100.0
    private let maxBufferCapacity: Int = 300 // Holds ~3 seconds of 100 Hz samples
    public var onSample: (@Sendable (GyroSample) -> Void)?
    public var onClockSkewUpdate: (@Sendable (Int64) -> Void)?
    public var onUnavailable: (@Sendable () -> Void)?

    /// Maximum physical full-scale angular velocity of smartphone MEMS gyroscopes (~2000 deg/s = 34.9 rad/s).
    public static let maxPhysicalAngularRateRadPerSec: Double = 35.0

    /// Nominal Layer 1 IMU packet interval in microseconds (`100 Hz = 10,000 us`).
    public static let nominalPacketIntervalUs: UInt64 = 10_000

    /// Sleep/wake host-to-motion clock drift threshold (`5,000,000 ns = 5 ms`) triggering re-anchoring.
    public static let maxAllowedClockSkewNs: Int64 = 5_000_000

    /// Maximum host-clock bracket span (`1,000,000 ns = 1 ms`) trusted for offset calibration or re-anchoring.
    public static let maxReferenceBracketSpanNs: UInt64 = 1_000_000

    #if os(iOS) || os(macOS) || os(tvOS) || os(watchOS)
    private static let cachedTimebase: mach_timebase_info_data_t = {
        var info = mach_timebase_info_data_t()
        mach_timebase_info(&info)
        if info.denom == 0 {
            info.numer = 1
            info.denom = 1
        }
        return info
    }()
    #endif

    /// Latest measured clock skew (in nanoseconds) between `mach_absolute_time` host clock and offset-aligned motion time.
    public var currentClockSkewNs: Int64 {
        lock.lock()
        defer { lock.unlock() }
        return latestClockSkewNs
    }

    /// Cumulative count of `> 5 ms` host-to-motion clock offset re-anchor events during the active stream.
    public var clockReanchorCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return reanchorCount
    }

    /// Current calibrated offset (in nanoseconds) added to `CMDeviceMotion.timestamp * 1e9`.
    public var currentHostClockOffsetNs: Int64 {
        lock.lock()
        defer { lock.unlock() }
        return hostClockOffsetNs
    }

    /// Returns the current monotonic host clock timestamp in integer nanoseconds using `mach_timebase_info`.
    public static func currentHostTimeNs() -> UInt64 {
        #if os(iOS) || os(macOS) || os(tvOS) || os(watchOS)
        let ticks = mach_absolute_time()
        let numer = UInt64(cachedTimebase.numer)
        let denom = UInt64(max(1, cachedTimebase.denom))
        return (ticks / denom) &* numer &+ ((ticks % denom) &* numer) / denom
        #elseif canImport(CoreMedia)
        let hostTime = CMClockGetTime(CMClockGetHostTimeClock())
        let seconds = CMTimeGetSeconds(hostTime)
        guard seconds.isFinite, seconds > 0.0 else {
            return currentSystemUptimeNs()
        }
        let scaledNs = seconds * 1_000_000_000.0
        guard scaledNs.isFinite, scaledNs >= 1.0, scaledNs < Double(Int64.max) else {
            return 0
        }
        return UInt64(scaledNs.rounded())
        #else
        return currentSystemUptimeNs()
        #endif
    }

    /// Returns the current monotonic host clock timestamp in integer microseconds.
    public static func currentHostTimeUs() -> UInt64 {
        currentHostTimeNs() / 1_000
    }

    /// Converts a `CMTime` already residing in `CMClockGetHostTimeClock()` into integer microseconds.
    #if canImport(CoreMedia)
    public static func hostTimeUs(from hostTime: CMTime) -> UInt64 {
        let sec = CMTimeGetSeconds(hostTime)
        guard sec.isFinite, sec >= 0.0 else { return 0 }
        let scaled = (sec * 1_000_000.0).rounded()
        guard scaled.isFinite, scaled >= 0.0, scaled < Double(UInt64.max) else { return 0 }
        return UInt64(scaled)
    }
    #endif

    /// Returns the current boot-relative `ProcessInfo.processInfo.systemUptime` in nanoseconds.
    public static func currentSystemUptimeNs() -> UInt64 {
        let uptimeSeconds = ProcessInfo.processInfo.systemUptime
        guard uptimeSeconds.isFinite, uptimeSeconds > 0.0 else {
            return 0
        }
        let scaledNs = uptimeSeconds * 1_000_000_000.0
        guard scaledNs.isFinite, scaledNs >= 1.0, scaledNs < Double(Int64.max) else {
            return 0
        }
        return UInt64(scaledNs.rounded())
    }

    /// Validates a hardware gyroscope reading and converts its boot-relative timestamp into host-clock nanoseconds.
    public static func validatedGyroSample(
        timestampSeconds: Double,
        x: Double,
        y: Double,
        z: Double,
        lastTimestampNs: UInt64 = 0,
        clockOffsetNs: Int64 = 0
    ) -> GyroSample? {
        guard timestampSeconds.isFinite, timestampSeconds > 0,
              x.isFinite, y.isFinite, z.isFinite,
              abs(x) <= maxPhysicalAngularRateRadPerSec,
              abs(y) <= maxPhysicalAngularRateRadPerSec,
              abs(z) <= maxPhysicalAngularRateRadPerSec else {
            return nil
        }
        let scaledNs = timestampSeconds * 1_000_000_000.0
        guard scaledNs.isFinite, scaledNs >= 1.0, scaledNs < Double(Int64.max) else {
            return nil
        }
        let rawMotionNs = Int64(scaledNs.rounded())
        let (alignedSignedNs, overflow) = rawMotionNs.addingReportingOverflow(clockOffsetNs)
        guard !overflow, alignedSignedNs >= 1 else {
            return nil
        }
        let timestampNs = UInt64(alignedSignedNs)
        guard timestampNs > lastTimestampNs else {
            return nil
        }
        return GyroSample(timestampNs: timestampNs, x: x, y: y, z: z)
    }

    /// Indicates whether hardware gyroscope / device motion sensors are available on this platform.
    public var isAvailable: Bool {
        #if os(iOS) && canImport(CoreMotion)
        return motionManager.isDeviceMotionAvailable || motionManager.isGyroAvailable
        #else
        return false
        #endif
    }

    public init() {
        self.motionQueue.name = "org.esper.sensors.motionQueue"
        self.motionQueue.qualityOfService = .userInteractive
        self.motionQueue.maxConcurrentOperationCount = 1
    }

    /// Resets the clock alignment offset to current host vs system uptime clocks.
    public func resetClockAlignment(initialHostTimeNs: UInt64? = nil, initialMotionUptimeNs: UInt64? = nil) {
        let hostNs = initialHostTimeNs ?? Self.currentHostTimeNs()
        let uptimeNs = initialMotionUptimeNs ?? Self.currentSystemUptimeNs()
        lock.lock()
        defer { lock.unlock() }
        lastTimestampNs = 0
        latestClockSkewNs = 0
        reanchorCount = 0
        recentClockJumps.removeAll(keepingCapacity: false)
        if hostNs > 0, uptimeNs > 0, hostNs < UInt64(Int64.max), uptimeNs < UInt64(Int64.max) {
            hostClockOffsetNs = Int64(hostNs) - Int64(uptimeNs)
            hasClockOffsetAnchor = true
        } else {
            hostClockOffsetNs = 0
            hasClockOffsetAnchor = false
        }
    }

    /// Returns a minimum-span bracketed `(hostNs, uptimeNs, spanNs)` tuple so scheduler preemption
    /// does not fabricate clock-offset skew spikes between `mach_absolute_time()` and `systemUptime`.
    private static func sampleAlignedHostAndUptimeNs() -> (hostNs: UInt64, uptimeNs: UInt64, spanNs: UInt64) {
        var bestHost: UInt64 = 0
        var bestUptime: UInt64 = 0
        var bestSpan: UInt64 = UInt64.max
        for _ in 0..<5 {
            let h0 = currentHostTimeNs()
            let u = currentSystemUptimeNs()
            let h1 = currentHostTimeNs()
            guard h1 >= h0 else { continue }
            let span = h1 - h0
            let mid = h0 + (span / 2)
            if span < bestSpan {
                bestHost = mid
                bestUptime = u
                bestSpan = span
            }
            if span <= 100_000 {
                return (bestHost, bestUptime, bestSpan)
            }
        }
        if bestSpan == UInt64.max {
            return (currentHostTimeNs(), currentSystemUptimeNs(), UInt64.max)
        }
        return (bestHost, bestUptime, bestSpan)
    }

    /// Snapshot of CoreMotion stream startup readiness used to avoid anchoring a fresh 1.0 s window
    /// before post-start IMU packets cross CoreMotion delivery.
    public func warmupSnapshot() -> EsperImuWarmupSnapshot {
        let hwAvail = isAvailable
        lock.lock()
        defer { lock.unlock() }
        return EsperImuWarmupSnapshot(
            hardwareAvailable: hwAvail,
            streamStartedHostUs: streamStartedHostUs,
            firstSampleHostUs: firstSampleHostUs
        )
    }

    private func isCurrentStreamGeneration(_ generation: UInt64) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return isStreaming && streamGeneration == generation
    }

    /// Starts streaming gyroscope samples at the specified rate (defaults to `100 Hz` per Layer 1 spec).
    @discardableResult
    public func startGyroscopeStreaming(frequencyHz: Double = 100.0) -> Bool {
        guard frequencyHz.isFinite && frequencyHz > 0.0 else {
            onUnavailable?()
            return false
        }
        let (startupHostNs, startupUptimeNs, startupSpanNs) = Self.sampleAlignedHostAndUptimeNs()
        let startHostUs = Self.currentHostTimeUs()

        lock.lock()
        guard !isStreaming else {
            lock.unlock()
            return true
        }
        isStreaming = true
        streamGeneration &+= 1
        let activeGeneration = streamGeneration
        shouldResumeAfterBackground = false
        streamStartedHostUs = startHostUs
        firstSampleHostUs = nil
        requestedFrequencyHz = frequencyHz
        lastTimestampNs = 0
        latestClockSkewNs = 0
        reanchorCount = 0
        recentClockJumps.removeAll(keepingCapacity: false)
        if startupSpanNs <= Self.maxReferenceBracketSpanNs,
           startupHostNs > 0, startupUptimeNs > 0,
           startupHostNs < UInt64(Int64.max), startupUptimeNs < UInt64(Int64.max) {
            hostClockOffsetNs = Int64(startupHostNs) - Int64(startupUptimeNs)
            hasClockOffsetAnchor = true
        } else {
            hostClockOffsetNs = 0
            hasClockOffsetAnchor = false
        }
        gyroBuffer.removeAll(keepingCapacity: true)
        lock.unlock()

        #if os(iOS) && canImport(CoreMotion)
        let clampedHz = min(max(10.0, frequencyHz), 400.0)
        if motionManager.isDeviceMotionAvailable {
            motionManager.deviceMotionUpdateInterval = 1.0 / clampedHz
            motionManager.startDeviceMotionUpdates(using: .xArbitraryZVertical, to: motionQueue) { [weak self] data, error in
                guard let self = self, self.isCurrentStreamGeneration(activeGeneration) else { return }
                if error != nil || data == nil {
                    self.stopGyroscopeStreaming()
                    self.onUnavailable?()
                    return
                }
                guard let data = data else { return }
                let (hostNowNs, uptimeNowNs, spanNowNs) = Self.sampleAlignedHostAndUptimeNs()
                self.processHardwareReading(
                    timestampSeconds: data.timestamp,
                    x: data.rotationRate.x,
                    y: data.rotationRate.y,
                    z: data.rotationRate.z,
                    referenceHostTimeNs: hostNowNs,
                    referenceSystemUptimeNs: uptimeNowNs,
                    referenceBracketSpanNs: spanNowNs,
                    expectedGeneration: activeGeneration
                )
            }
            return true
        } else if motionManager.isGyroAvailable {
            motionManager.gyroUpdateInterval = 1.0 / clampedHz
            motionManager.startGyroUpdates(to: motionQueue) { [weak self] data, error in
                guard let self = self, self.isCurrentStreamGeneration(activeGeneration) else { return }
                if error != nil || data == nil {
                    self.stopGyroscopeStreaming()
                    self.onUnavailable?()
                    return
                }
                guard let data = data else { return }
                let (hostNowNs, uptimeNowNs, spanNowNs) = Self.sampleAlignedHostAndUptimeNs()
                self.processHardwareReading(
                    timestampSeconds: data.timestamp,
                    x: data.rotationRate.x,
                    y: data.rotationRate.y,
                    z: data.rotationRate.z,
                    referenceHostTimeNs: hostNowNs,
                    referenceSystemUptimeNs: uptimeNowNs,
                    referenceBracketSpanNs: spanNowNs,
                    expectedGeneration: activeGeneration
                )
            }
            return true
        }
        #endif

        lock.lock()
        if streamGeneration == activeGeneration {
            isStreaming = false
            streamStartedHostUs = 0
            firstSampleHostUs = nil
        }
        lock.unlock()
        onUnavailable?()
        return false
    }

    /// Ingests one motion reading, detects `> 5 ms` host clock skew jumps, and updates the short ring buffer.
    @discardableResult
    public func ingestGyroReading(
        timestampSeconds: Double,
        x: Double,
        y: Double,
        z: Double,
        referenceHostTimeNs: UInt64? = nil,
        referenceSystemUptimeNs: UInt64? = nil,
        referenceBracketSpanNs: UInt64? = nil,
        expectedGeneration: UInt64? = nil
    ) -> GyroSample? {
        guard timestampSeconds.isFinite, timestampSeconds > 0 else {
            return nil
        }
        let scaledMotionNs = timestampSeconds * 1_000_000_000.0
        guard scaledMotionNs.isFinite, scaledMotionNs >= 1.0, scaledMotionNs < Double(Int64.max) else {
            return nil
        }
        let rawMotionNs = Int64(scaledMotionNs.rounded())

        lock.lock()
        if let expected = expectedGeneration, (expected != streamGeneration || !isStreaming) {
            lock.unlock()
            return nil
        }
        var reanchorWarning: (skewNs: Int64, oldOffsetNs: Int64, newOffsetNs: Int64, count: Int)? = nil
        var updatedSkewNs: Int64? = nil

        if let hostNowNs = referenceHostTimeNs, hostNowNs > 0, hostNowNs < UInt64(Int64.max) {
            let bracketUnreliable = hasClockOffsetAnchor
                && ((referenceBracketSpanNs ?? 0) > Self.maxReferenceBracketSpanNs)
            if !bracketUnreliable {
                let hostSignedNs = Int64(hostNowNs)
                let measuredOffsetNs: Int64
                if let uptimeNowNs = referenceSystemUptimeNs,
                   uptimeNowNs > 0,
                   uptimeNowNs < UInt64(Int64.max) {
                    measuredOffsetNs = hostSignedNs - Int64(uptimeNowNs)
                } else {
                    measuredOffsetNs = hostSignedNs - rawMotionNs
                }
                if !hasClockOffsetAnchor {
                    hostClockOffsetNs = measuredOffsetNs
                    hasClockOffsetAnchor = true
                    latestClockSkewNs = 0
                    updatedSkewNs = 0
                } else {
                    let (skewNs, skewOverflow) = measuredOffsetNs.subtractingReportingOverflow(hostClockOffsetNs)
                    if !skewOverflow {
                        latestClockSkewNs = skewNs
                        updatedSkewNs = skewNs
                        if abs(skewNs) > Self.maxAllowedClockSkewNs {
                            let oldOffset = hostClockOffsetNs
                            hostClockOffsetNs = measuredOffsetNs
                            reanchorCount += 1
                            if recentClockJumps.count >= 8 {
                                recentClockJumps.removeFirst(recentClockJumps.count - 7)
                            }
                            recentClockJumps.append((
                                hostUs: UInt64(max(0, hostSignedNs)) / 1_000,
                                magnitudeUs: UInt32(clamping: abs(skewNs) / 1_000)
                            ))
                            reanchorWarning = (skewNs, oldOffset, measuredOffsetNs, reanchorCount)
                        }
                    }
                }
            }
        }

        let activeOffsetNs = hostClockOffsetNs
        let skewCallback = self.onClockSkewUpdate
        guard let sample = Self.validatedGyroSample(
            timestampSeconds: timestampSeconds,
            x: x,
            y: y,
            z: z,
            lastTimestampNs: lastTimestampNs,
            clockOffsetNs: activeOffsetNs
        ) else {
            lock.unlock()
            if let skewNs = updatedSkewNs {
                skewCallback?(skewNs)
            }
            if let warn = reanchorWarning {
                Self.logClockSkewReanchor(
                    skewNs: warn.skewNs,
                    oldOffsetNs: warn.oldOffsetNs,
                    newOffsetNs: warn.newOffsetNs,
                    reanchorCount: warn.count,
                    droppedForMonotonicity: true
                )
            }
            return nil
        }

        lastTimestampNs = sample.timestampNs
        if firstSampleHostUs == nil {
            firstSampleHostUs = sample.timestampNs / 1_000
        }
        if gyroBuffer.count >= maxBufferCapacity {
            gyroBuffer.removeFirst(gyroBuffer.count - maxBufferCapacity + 1)
        }
        gyroBuffer.append(sample)

        var deliveries: [(queue: DispatchQueue, metrics: EsperImuWindowMetrics, completion: @Sendable (EsperImuWindowMetrics) -> Void)] = []
        var maxSettledEndNs: UInt64 = 0
        if !pendingWindowWaiters.isEmpty {
            var remainingWaiters: [WindowWaiter] = []
            var wokenWaiters: [WindowWaiter] = []
            for waiter in pendingWindowWaiters {
                if !waiter.completed && sample.timestampNs >= Self.usToNs(waiter.endUs) {
                    waiter.completed = true
                    waiter.timeoutWorkItem?.cancel()
                    waiter.timeoutWorkItem = nil
                    wokenWaiters.append(waiter)
                } else if !waiter.completed {
                    remainingWaiters.append(waiter)
                }
            }
            pendingWindowWaiters = remainingWaiters

            for waiter in wokenWaiters {
                let metrics = collectWindowStatsLocked(
                    startUs: waiter.startUs,
                    endUs: waiter.endUs,
                    evictOlderSamples: false,
                    hardwareAvailable: waiter.hardwareAvailable
                )
                let endNs = Self.usToNs(waiter.endUs)
                let startNs = Self.usToNs(waiter.startUs)
                maxSettledEndNs = max(maxSettledEndNs, max(startNs, endNs))
                deliveries.append((waiter.queue, metrics, waiter.completion))
            }
            if maxSettledEndNs > 0 {
                evictConsumedSamplesLocked(upToNs: maxSettledEndNs)
            }
        }

        let callback = self.onSample
        lock.unlock()

        for delivery in deliveries {
            delivery.queue.async {
                delivery.completion(delivery.metrics)
            }
        }

        if let skewNs = updatedSkewNs {
            skewCallback?(skewNs)
        }

        if let warn = reanchorWarning {
            Self.logClockSkewReanchor(
                skewNs: warn.skewNs,
                oldOffsetNs: warn.oldOffsetNs,
                newOffsetNs: warn.newOffsetNs,
                reanchorCount: warn.count,
                droppedForMonotonicity: false
            )
        }

        callback?(sample)
        return sample
    }

    private func processHardwareReading(
        timestampSeconds: Double,
        x: Double,
        y: Double,
        z: Double,
        referenceHostTimeNs: UInt64? = nil,
        referenceSystemUptimeNs: UInt64? = nil,
        referenceBracketSpanNs: UInt64? = nil,
        expectedGeneration: UInt64? = nil
    ) {
        _ = ingestGyroReading(
            timestampSeconds: timestampSeconds,
            x: x,
            y: y,
            z: z,
            referenceHostTimeNs: referenceHostTimeNs,
            referenceSystemUptimeNs: referenceSystemUptimeNs,
            referenceBracketSpanNs: referenceBracketSpanNs,
            expectedGeneration: expectedGeneration
        )
    }

    private static func logClockSkewReanchor(
        skewNs: Int64,
        oldOffsetNs: Int64,
        newOffsetNs: Int64,
        reanchorCount: Int,
        droppedForMonotonicity: Bool
    ) {
        let skewMs = Double(skewNs) / 1_000_000.0
        #if canImport(os)
        logger.warning(
            "[SYNC-CLOCK-SKEW] CMDeviceMotion vs host clock drift \(skewMs, format: .fixed(precision: 3)) ms (\(skewNs) ns) exceeded 5 ms; re-anchored offset \(oldOffsetNs) -> \(newOffsetNs) ns (reanchor #\(reanchorCount), dropped=\(droppedForMonotonicity))"
        )
        #endif
    }

    /// Stops gyroscope telemetry streaming and clears raw sample history.
    public func stopGyroscopeStreaming() {
        var deliveries: [(queue: DispatchQueue, metrics: EsperImuWindowMetrics, completion: @Sendable (EsperImuWindowMetrics) -> Void)] = []
        lock.lock()
        let wasStreaming = isStreaming
        isStreaming = false
        streamGeneration &+= 1

        if !pendingWindowWaiters.isEmpty {
            let activeWaiters = pendingWindowWaiters.filter { !$0.completed }
            pendingWindowWaiters.removeAll(keepingCapacity: false)
            for waiter in activeWaiters {
                waiter.completed = true
                waiter.timeoutWorkItem?.cancel()
                waiter.timeoutWorkItem = nil
                let metrics = collectWindowStatsLocked(
                    startUs: waiter.startUs,
                    endUs: waiter.endUs,
                    evictOlderSamples: false,
                    hardwareAvailable: waiter.hardwareAvailable
                )
                deliveries.append((waiter.queue, metrics, waiter.completion))
            }
        }

        lastTimestampNs = 0
        latestClockSkewNs = 0
        streamStartedHostUs = 0
        firstSampleHostUs = nil
        recentClockJumps.removeAll(keepingCapacity: false)
        gyroBuffer.removeAll(keepingCapacity: false)
        lock.unlock()

        #if os(iOS) && canImport(CoreMotion)
        if wasStreaming || motionManager.isDeviceMotionActive || motionManager.isGyroActive {
            if motionManager.isDeviceMotionActive {
                motionManager.stopDeviceMotionUpdates()
            }
            if motionManager.isGyroActive {
                motionManager.stopGyroUpdates()
            }
        }
        #endif
        motionQueue.cancelAllOperations()

        for delivery in deliveries {
            delivery.queue.async {
                delivery.completion(delivery.metrics)
            }
        }
    }

    /// Restarts 100 Hz gyroscope streaming cleanly and re-anchors the host/motion clock offset
    /// without disturbing the active `AVCaptureSession`.
    @discardableResult
    public func restartGyroscopeStreaming() -> Bool {
        lock.lock()
        let freqHz = requestedFrequencyHz > 0.0 ? requestedFrequencyHz : 100.0
        lock.unlock()

        stopGyroscopeStreaming()
        resetClockAlignment()
        return startGyroscopeStreaming(frequencyHz: freqHz)
    }

    /// Cleanly stops CoreMotion before app suspension and records whether to restart on foreground resume.
    public func suspendForBackground() {
        lock.lock()
        shouldResumeAfterBackground = isStreaming || shouldResumeAfterBackground
        lock.unlock()
        stopGyroscopeStreaming()
    }

    /// Always starts a fresh CoreMotion stream generation on foreground resume instead of trusting
    /// `CMMotionManager.isDeviceMotionActive`, which remains `true` across iOS background suspension.
    public func resumeFromBackground() {
        lock.lock()
        let shouldResume = shouldResumeAfterBackground || isStreaming
        let freqHz = requestedFrequencyHz > 0.0 ? requestedFrequencyHz : 100.0
        shouldResumeAfterBackground = false
        lock.unlock()

        if shouldResume {
            stopGyroscopeStreaming()
            resetClockAlignment()
            _ = startGyroscopeStreaming(frequencyHz: freqHz)
            return
        }

        let (hostNs, uptimeNs, spanNs) = Self.sampleAlignedHostAndUptimeNs()
        lock.lock()
        let validAnchor = spanNs <= Self.maxReferenceBracketSpanNs
            && hostNs > 0
            && uptimeNs > 0
            && hostNs < UInt64(Int64.max)
            && uptimeNs < UInt64(Int64.max)
        if validAnchor {
            hostClockOffsetNs = Int64(hostNs) - Int64(uptimeNs)
            hasClockOffsetAnchor = true
        } else {
            hostClockOffsetNs = 0
            hasClockOffsetAnchor = false
        }
        lastTimestampNs = 0
        latestClockSkewNs = 0
        streamStartedHostUs = 0
        firstSampleHostUs = nil
        recentClockJumps.removeAll(keepingCapacity: false)
        gyroBuffer.removeAll(keepingCapacity: false)
        lock.unlock()
    }

    /// Re-anchors host-to-motion clock offset on foreground resume and restarts sensor delivery cleanly.
    public func handleForegroundResume() {
        resumeFromBackground()
    }

    private static func usToNs(_ us: UInt64) -> UInt64 {
        us <= UInt64.max / 1_000 ? us * 1_000 : UInt64.max
    }

    /// Computes Layer 1 window statistics (`meanRotUrps`, `maxExcessSkewUs`) across `[startUs, endUs]`
    /// and discards consumed samples before `endUs` unless needed by an earlier pending waiter.
    public func windowStats(startUs: UInt64, endUs: UInt64) -> EsperImuWindowMetrics {
        collectWindowStats(startUs: startUs, endUs: endUs, evictOlderSamples: true)
    }

    /// Computes Layer 1 window statistics across `[startUs, endUs]` without evicting buffered IMU samples.
    /// Used by the live HUD so polling never steals samples from segment finalization.
    public func peekWindowStats(startUs: UInt64, endUs: UInt64) -> EsperImuWindowMetrics {
        collectWindowStats(startUs: startUs, endUs: endUs, evictOlderSamples: false)
    }

    /// Asynchronously delivers settled Layer 1 IMU window metrics on `queue` once an IMU sample at
    /// or after `endUs` has crossed CoreMotion XPC delivery, or once `maxWaitSeconds` elapses.
    public func settledWindowStats(
        startUs: UInt64,
        endUs: UInt64,
        maxWaitSeconds: TimeInterval = 0.12,
        deliverOn queue: DispatchQueue,
        completion: @escaping @Sendable (EsperImuWindowMetrics) -> Void
    ) {
        let hwAvail = isAvailable
        let endNs = Self.usToNs(endUs)

        lock.lock()
        if lastTimestampNs >= endNs || (!isStreaming && lastTimestampNs == 0) || maxWaitSeconds <= 0 {
            let metrics = collectWindowStatsLocked(
                startUs: startUs,
                endUs: endUs,
                evictOlderSamples: true,
                hardwareAvailable: hwAvail
            )
            lock.unlock()
            queue.async {
                completion(metrics)
            }
            return
        }

        let waiter = WindowWaiter(
            startUs: startUs,
            endUs: endUs,
            hardwareAvailable: hwAvail,
            queue: queue,
            completion: completion
        )
        let waiterId = waiter.id
        let timeoutItem = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.completeTimedOutWaiter(id: waiterId)
        }
        waiter.timeoutWorkItem = timeoutItem
        pendingWindowWaiters.append(waiter)
        lock.unlock()

        waiterTimeoutQueue.asyncAfter(deadline: .now() + maxWaitSeconds, execute: timeoutItem)
    }

    private func completeTimedOutWaiter(id: UUID) {
        lock.lock()
        guard let idx = pendingWindowWaiters.firstIndex(where: { $0.id == id && !$0.completed }) else {
            lock.unlock()
            return
        }
        let waiter = pendingWindowWaiters.remove(at: idx)
        waiter.completed = true
        waiter.timeoutWorkItem = nil
        let metrics = collectWindowStatsLocked(
            startUs: waiter.startUs,
            endUs: waiter.endUs,
            evictOlderSamples: true,
            hardwareAvailable: waiter.hardwareAvailable
        )
        lock.unlock()

        waiter.queue.async {
            waiter.completion(metrics)
        }
    }

    private func collectWindowStats(
        startUs: UInt64,
        endUs: UInt64,
        evictOlderSamples: Bool
    ) -> EsperImuWindowMetrics {
        let hwAvail = isAvailable
        lock.lock()
        let metrics = collectWindowStatsLocked(
            startUs: startUs,
            endUs: endUs,
            evictOlderSamples: evictOlderSamples,
            hardwareAvailable: hwAvail
        )
        lock.unlock()
        return metrics
    }

    private func collectWindowStatsLocked(
        startUs: UInt64,
        endUs: UInt64,
        evictOlderSamples: Bool,
        hardwareAvailable: Bool
    ) -> EsperImuWindowMetrics {
        let skewJumpUs: UInt32 = recentClockJumps
            .filter { $0.hostUs >= startUs && $0.hostUs <= endUs }
            .map(\.magnitudeUs)
            .max() ?? 0
        let startNs = Self.usToNs(startUs)
        let endNs = Self.usToNs(endUs)
        let windowSamples = gyroBuffer.filter { $0.timestampNs >= startNs && $0.timestampNs <= endNs }
        let nextSampleTimestampUs = gyroBuffer.first(where: { $0.timestampNs > endNs }).map { $0.timestampNs / 1_000 }
        if evictOlderSamples {
            evictConsumedSamplesLocked(upToNs: max(startNs, endNs))
        }
        return Self.computeWindowStats(
            samples: windowSamples,
            hardwareAvailable: hardwareAvailable,
            startUs: startUs,
            endUs: endUs,
            clockSkewJumpUs: skewJumpUs,
            nextSampleTimestampUs: nextSampleTimestampUs
        )
    }

    private func evictConsumedSamplesLocked(upToNs: UInt64) {
        let earliestWaiterStartNs = pendingWindowWaiters
            .filter { !$0.completed }
            .map { Self.usToNs($0.startUs) }
            .min()
        let evictBeforeNs = min(upToNs, earliestWaiterStartNs ?? UInt64.max)
        if evictBeforeNs > 0 {
            gyroBuffer.removeAll { $0.timestampNs < evictBeforeNs }
            let evictBeforeUs = evictBeforeNs / 1_000
            if evictBeforeUs > 0 {
                recentClockJumps.removeAll { $0.hostUs < evictBeforeUs }
            }
        }
    }

    /// Pure deterministic calculation of window IMU metrics enforcing strict `10,000 us` (100 Hz)
    /// cadence across leading, interior, and trailing/boundary-straddling packet intervals.
    public static func computeWindowStats(
        samples: [GyroSample],
        hardwareAvailable: Bool,
        startUs: UInt64,
        endUs: UInt64,
        clockSkewJumpUs: UInt32 = 0,
        nextSampleTimestampUs: UInt64? = nil
    ) -> EsperImuWindowMetrics {
        guard !samples.isEmpty else {
            return EsperImuWindowMetrics(
                hardwareAvailable: hardwareAvailable,
                samplesPresent: false,
                sampleCount: 0,
                meanRotUrps: 0,
                maxExcessSkewUs: clockSkewJumpUs
            )
        }

        var sumMagUrps: Double = 0.0
        var maxExcess: UInt64 = UInt64(clockSkewJumpUs)
        var prevUs: UInt64?

        for sample in samples {
            let magRad = sqrt(sample.x * sample.x + sample.y * sample.y + sample.z * sample.z)
            sumMagUrps += magRad * 1_000_000.0
            let curUs = sample.timestampNs / 1_000
            if let p = prevUs, curUs > p {
                let dt = curUs - p
                if dt > nominalPacketIntervalUs {
                    maxExcess = max(maxExcess, dt - nominalPacketIntervalUs)
                }
            }
            prevUs = curUs
        }

        if let firstUs = samples.first.map({ $0.timestampNs / 1_000 }), firstUs > startUs {
            let leadGap = firstUs - startUs
            if leadGap > nominalPacketIntervalUs {
                maxExcess = max(maxExcess, leadGap - nominalPacketIntervalUs)
            }
        }
        if let lastUs = samples.last.map({ $0.timestampNs / 1_000 }) {
            if let nextUs = nextSampleTimestampUs, nextUs > lastUs {
                let crossGap = nextUs - lastUs
                if crossGap > nominalPacketIntervalUs {
                    maxExcess = max(maxExcess, crossGap - nominalPacketIntervalUs)
                }
            } else if endUs > lastUs {
                let tailGap = endUs - lastUs
                if tailGap > nominalPacketIntervalUs {
                    maxExcess = max(maxExcess, tailGap - nominalPacketIntervalUs)
                }
            }
        }

        let meanUrps = (sumMagUrps / Double(samples.count)).rounded()
        let clampedMean = UInt32(clamping: Int64(max(0.0, min(meanUrps, Double(UInt32.max)))))
        let clampedSkew = UInt32(min(maxExcess, UInt64(UInt32.max)))
        return EsperImuWindowMetrics(
            hardwareAvailable: hardwareAvailable,
            samplesPresent: true,
            sampleCount: samples.count,
            meanRotUrps: clampedMean,
            maxExcessSkewUs: clampedSkew
        )
    }

    /// Returns a copy of recently recorded gyro samples by count.
    public func getRecentGyroSamples(limit: Int = 100) -> [GyroSample] {
        lock.lock()
        defer { lock.unlock() }
        let count = min(max(0, limit), gyroBuffer.count)
        return Array(gyroBuffer.suffix(count))
    }

    /// Returns all gyro samples recorded within the last `durationMs` milliseconds.
    public func getRecentGyroSamples(durationMs: Int) -> [GyroSample] {
        lock.lock()
        defer { lock.unlock() }
        guard durationMs > 0, let latest = gyroBuffer.last else { return [] }
        let durationNs = UInt64(durationMs) * 1_000_000
        let cutoff = latest.timestampNs > durationNs ? latest.timestampNs - durationNs : 0
        return gyroBuffer.filter { $0.timestampNs >= cutoff }
    }
}
