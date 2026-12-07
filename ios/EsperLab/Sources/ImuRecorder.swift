import CoreMotion
import Foundation

struct ImuSample: Codable {
    let tUs: Int64
    let rx: Double
    let ry: Double
    let rz: Double
    let ax: Double
    let ay: Double
    let az: Double
}

final class ImuRecorder: @unchecked Sendable {
    private let manager = CMMotionManager()
    private let queue: OperationQueue = {
        let q = OperationQueue()
        q.name = "org.esper.lab.imu"
        q.maxConcurrentOperationCount = 1
        return q
    }()
    private let lock = NSLock()
    private var samples: [ImuSample] = []
    private let maxSamples = 300

    func start() {
        guard manager.isDeviceMotionAvailable else { return }
        if manager.isDeviceMotionActive { return }
        manager.deviceMotionUpdateInterval = 0.01 // 100 Hz
        manager.startDeviceMotionUpdates(to: queue) { [weak self] motion, _ in
            guard let self, let motion, motion.timestamp.isFinite else { return }
            let rawUs = (motion.timestamp * 1_000_000.0).rounded()
            guard rawUs.isFinite else { return }
            let limit = Double(Int64.max / 2)
            let tUs = Int64(min(limit, max(-limit, rawUs)))
            let r = motion.rotationRate
            let a = motion.userAcceleration
            let sample = ImuSample(
                tUs: tUs,
                rx: r.x,
                ry: r.y,
                rz: r.z,
                ax: a.x,
                ay: a.y,
                az: a.z
            )
            self.lock.lock()
            self.samples.append(sample)
            if self.samples.count > self.maxSamples {
                self.samples.removeFirst(self.samples.count - self.maxSamples)
            }
            self.lock.unlock()
        }
    }

    func stop() {
        if manager.isDeviceMotionActive {
            manager.stopDeviceMotionUpdates()
        }
    }

    func latestRotRateRps() -> Double {
        lock.lock()
        let last = samples.last
        lock.unlock()
        guard let last else { return 0.0 }
        return sqrt(last.rx * last.rx + last.ry * last.ry + last.rz * last.rz)
    }

    /// Returns IMU samples around `centerUs +/- halfWindowUs`, mean rotation rate in urad/s,
    /// and nearest timestamp skew relative to `centerUs` in us.
    func snapshot(
        centerUs: Int64,
        halfWindowUs: Int64 = 250_000
    ) -> (window: [ImuSample], meanRotUrps: Int, excessSkewUs: Int) {
        lock.lock()
        let copy = samples
        lock.unlock()

        guard !copy.isEmpty else {
            return ([], 0, 999_999)
        }

        let inWindow = copy.filter { abs($0.tUs - centerUs) <= halfWindowUs }
        let chosen = inWindow.isEmpty ? Array(copy.suffix(40)) : inWindow
        var sumMag = 0.0
        var minSkew: Int64 = Int64.max
        for s in chosen {
            sumMag += sqrt(s.rx * s.rx + s.ry * s.ry + s.rz * s.rz)
            let sk = abs(s.tUs - centerUs)
            if sk < minSkew {
                minSkew = sk
            }
        }
        let rawMeanUrps = ((sumMag / Double(chosen.count)) * 1_000_000.0).rounded()
        let meanUrps = rawMeanUrps.isFinite
            ? Int(min(Double(Int.max / 2), max(-Double(Int.max / 2), rawMeanUrps)))
            : 0
        let clampedSkew = Int(min(Int64(999_999), minSkew))
        return (chosen, meanUrps, clampedSkew)
    }
}
