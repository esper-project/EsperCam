import Foundation
import CryptoKit
import EsperCore
import EsperSecurity

/// Outcome of checking and cleaning up interrupted sessions after a reboot or power loss.
public struct RecoverySentinelReport: Sendable {
    public let recoveredSessionIds: [UUID]
    public let shreddedSessionIds: [UUID]
    public let keysBurnedCount: Int

    public init(
        recoveredSessionIds: [UUID] = [],
        shreddedSessionIds: [UUID] = [],
        keysBurnedCount: Int = 0
    ) {
        self.recoveredSessionIds = recoveredSessionIds
        self.shreddedSessionIds = shreddedSessionIds
        self.keysBurnedCount = keysBurnedCount
    }
}

/// Startup sentinel that inspects local session directories for crashed or power-interrupted recordings,
/// finalizes incomplete media so work is not lost, and immediately burns Profile 2 keys to prevent de-anonymization.
public final class EsperRecoverySentinel {
    private let storageManager: EsperStorageManager

    public init(storageManager: EsperStorageManager = EsperStorageManager()) {
        self.storageManager = storageManager
    }

    /// Inspects the Sessions directory for interrupted sessions after a reboot/power loss.
    ///
    /// For each incomplete Profile 2 session:
    /// 1. If encrypted capture and key exist: decrypts, reconstructs manifest as `INCOMPLETE`, and copies to `finalized.mp4`.
    /// 2. Immediately burns the ephemeral disk key via `EsperEphemeralKeyStore.destroyKey(sessionId:)`.
    /// 3. Deletes temporary ciphertext (`capture.enc`, `journal.enc`).
    /// 4. Destroys the single-use hardware signer key if provided.
    @discardableResult
    public func processInterruptedSessions(
        hardwareSigner: HardwareSigner? = nil,
        autoFinalize: Bool = true
    ) -> RecoverySentinelReport {
        let base = storageManager.baseURL
        guard let contents = try? FileManager.default.contentsOfDirectory(
            at: base,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else {
            return RecoverySentinelReport()
        }

        var recovered: [UUID] = []
        var shredded: [UUID] = []
        var burnedKeys = 0

        for sessionDir in contents {
            guard let sessionId = UUID(uuidString: sessionDir.lastPathComponent) else {
                continue
            }

            let finalizedFile = sessionDir.appendingPathComponent("finalized.mp4")
            let encCapture = sessionDir.appendingPathComponent("capture.enc")
            let rawCapture = sessionDir.appendingPathComponent("capture.mp4")
            let journalFile = sessionDir.appendingPathComponent("journal.esper")

            // If finalized.mp4 already exists cleanly, no crash recovery needed
            if FileManager.default.fileExists(atPath: finalizedFile.path) {
                // Ensure temporary capture files and keys are cleaned up
                if FileManager.default.fileExists(atPath: encCapture.path) {
                    try? FileManager.default.removeItem(at: encCapture)
                }
                if FileManager.default.fileExists(atPath: rawCapture.path) {
                    try? FileManager.default.removeItem(at: rawCapture)
                }
                EsperEphemeralKeyStore.destroyKey(sessionId: sessionId)
                continue
            }

            // Case 1: Profile 2 Interrupted Session (capture.enc exists)
            if FileManager.default.fileExists(atPath: encCapture.path) {
                defer {
                    try? FileManager.default.removeItem(at: rawCapture)
                    try? FileManager.default.removeItem(at: encCapture)
                    try? FileManager.default.removeItem(at: journalFile)
                    EsperEphemeralKeyStore.destroyKey(sessionId: sessionId)
                }
                burnedKeys += 1

                if autoFinalize,
                   let key = EsperEphemeralKeyStore.loadKey(sessionId: sessionId),
                   FileManager.default.fileExists(atPath: journalFile.path) {
                    do {
                        try EsperStorageManager.decryptStream(
                            from: encCapture,
                            key: key,
                            sessionId: sessionId,
                            to: rawCapture,
                            requireFinalSentinel: false
                        )
                        let res = try storageManager.recoverSession(journalURL: journalFile, mediaURL: rawCapture)
                        guard res.recoveredSegments > 0 else {
                            throw NSError(domain: "EsperRecoverySentinel", code: 1, userInfo: [
                                NSLocalizedDescriptionKey: "No complete segments recovered from journal"
                            ])
                        }
                        if FileManager.default.fileExists(atPath: finalizedFile.path) {
                            try FileManager.default.removeItem(at: finalizedFile)
                        }
                        try FileManager.default.copyItem(at: rawCapture, to: finalizedFile)
                        EsperStorageManager.applySensitiveStorageAttributes(to: finalizedFile)
                        recovered.append(sessionId)
                    } catch {
                        try? FileManager.default.removeItem(at: finalizedFile)
                        shredded.append(sessionId)
                    }
                } else {
                    shredded.append(sessionId)
                }

                if !autoFinalize {
                    try? FileManager.default.removeItem(at: sessionDir)
                }
            }
            // Case 2: Profile 1 Interrupted Session (raw capture.mp4 exists without finalized.mp4)
            else if FileManager.default.fileExists(atPath: rawCapture.path) && FileManager.default.fileExists(atPath: journalFile.path) {
                if autoFinalize {
                    do {
                        let res = try storageManager.recoverSession(journalURL: journalFile, mediaURL: rawCapture)
                        guard res.recoveredSegments > 0 else {
                            throw NSError(domain: "EsperRecoverySentinel", code: 2, userInfo: [
                                NSLocalizedDescriptionKey: "No complete segments recovered from journal"
                            ])
                        }
                        if FileManager.default.fileExists(atPath: finalizedFile.path) {
                            try FileManager.default.removeItem(at: finalizedFile)
                        }
                        try FileManager.default.copyItem(at: rawCapture, to: finalizedFile)
                        EsperStorageManager.applySensitiveStorageAttributes(to: finalizedFile)
                        try? FileManager.default.removeItem(at: journalFile)
                        recovered.append(sessionId)
                    } catch {
                        try? FileManager.default.removeItem(at: finalizedFile)
                        shredded.append(sessionId)
                    }
                }
            }
        }

        // Wipe single-use hardware signer if one was left lingering
        if let signer = hardwareSigner {
            try? signer.destroy()
            burnedKeys += 1
        }

        return RecoverySentinelReport(
            recoveredSessionIds: recovered,
            shreddedSessionIds: shredded,
            keysBurnedCount: burnedKeys
        )
    }
}
