import Foundation
import CryptoKit
#if canImport(AVFoundation)
import AVFoundation
#endif
import EsperCore
import EsperSecurity

/// Structured file paths for an Esper capture session.
public struct SessionPaths {
    public let sessionId: UUID
    public let sessionDirectory: URL
    public let journalURL: URL
    public let captureURL: URL
    public let encryptedCaptureURL: URL
    public let encryptedJournalURL: URL
    public let finalizedURL: URL
    public let photosExportURL: URL
    public let isProfile2: Bool

    public init(sessionDirectory: URL, sessionId: UUID = UUID(), isProfile2: Bool = false) {
        self.sessionId = sessionId
        self.sessionDirectory = sessionDirectory
        self.journalURL = sessionDirectory.appendingPathComponent("journal.esper")
        self.captureURL = sessionDirectory.appendingPathComponent("capture.mp4")
        self.encryptedCaptureURL = sessionDirectory.appendingPathComponent("capture.enc")
        self.encryptedJournalURL = sessionDirectory.appendingPathComponent("journal.enc")
        self.finalizedURL = sessionDirectory.appendingPathComponent("finalized.mp4")
        self.photosExportURL = sessionDirectory.appendingPathComponent("photos_export.mp4")
        self.isProfile2 = isProfile2
    }

    public init(sessionDirectory: URL) {
        let extractedId = UUID(uuidString: sessionDirectory.lastPathComponent) ?? UUID()
        self.init(sessionDirectory: sessionDirectory, sessionId: extractedId, isProfile2: false)
    }
}

/// Persistent queue entry for an EsperStorage mutable master awaiting delayed `T_max` receipt attachment.
public struct PendingTMaxItem: Codable, Equatable, Sendable, Identifiable {
    public let id: UUID
    public let assetLocalId: String?
    public let masterURL: URL
    public let manifestDigest: Data
    public let createdAt: Date
    public var retryCount: Int

    public init(
        id: UUID = UUID(),
        assetLocalId: String? = nil,
        masterURL: URL,
        manifestDigest: Data,
        createdAt: Date = Date(),
        retryCount: Int = 0
    ) {
        self.id = id
        self.assetLocalId = assetLocalId
        self.masterURL = masterURL
        self.manifestDigest = manifestDigest
        self.createdAt = createdAt
        self.retryCount = retryCount
    }
}

/// Storage manager responsible for session filesystem layout, streaming crypto, journal/media recovery,
/// and the persistent offline `T_max` receipt queue.
public final class EsperStorageManager: @unchecked Sendable {
    public let baseURL: URL
    private let queueLock = NSLock()
    private var activeTMaxDrainTask: Task<Int, Never>?
    public static let maxPendingTMaxRetries: Int = 10

    public var pendingTMaxQueueURL: URL {
        baseURL.appendingPathComponent("pending_tmax_queue.json")
    }

    public init(baseURL: URL? = nil) {
        if let base = baseURL {
            self.baseURL = base
        } else {
            let docDir = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: NSTemporaryDirectory())
            self.baseURL = docDir.appendingPathComponent("Sessions", isDirectory: true)
        }
        try? FileManager.default.createDirectory(at: self.baseURL, withIntermediateDirectories: true)
        Self.applySensitiveStorageAttributes(to: self.baseURL)
    }

    /// Excludes sensitive capture artifacts from iCloud/iTunes backups and applies iOS Data Protection.
    public static func applySensitiveStorageAttributes(to url: URL, activeWrite: Bool = false) {
        var mutableURL = url
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(resourceValues)
        #if os(iOS)
        let protection: FileProtectionType = activeWrite ? .completeUnlessOpen : .complete
        try? FileManager.default.setAttributes([.protectionKey: protection], ofItemAtPath: url.path)
        #endif
    }

    /// Creates a dedicated directory and returns canonical paths for a new recording session.
    public func createSessionPaths(sessionId: UUID = UUID(), isProfile2: Bool = false) throws -> SessionPaths {
        let dir = baseURL.appendingPathComponent(sessionId.uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        Self.applySensitiveStorageAttributes(to: dir)
        return SessionPaths(sessionDirectory: dir, sessionId: sessionId, isProfile2: isProfile2)
    }

    /// Recovers an interrupted or finalized capture session by reconstructing the manifest and embedding it.
    public func recoverSession(journalURL: URL, mediaURL: URL) throws -> RecoveryResult {
        try EsperCore.recover(journalURL: journalURL, mediaURL: mediaURL)
    }

    // MARK: - Streaming Envelope Encryption (Profile 2)

    private static let encryptedStreamMagic = Data([0x45, 0x53, 0x50, 0x31]) // "ESP1"
    private static let encryptedChunkAadPrefix = Data("ESPR-P2-CHUNK-V1".utf8)

    private static func chunkAAD(sessionId: UUID, chunkIndex: UInt64, isFinal: Bool) -> Data {
        var aad = Data(capacity: 16 + 16 + 8 + 1)
        aad.append(encryptedChunkAadPrefix)
        withUnsafeBytes(of: sessionId.uuid) { aad.append(contentsOf: $0) }
        var idxBe = chunkIndex.bigEndian
        aad.append(Data(bytes: &idxBe, count: MemoryLayout<UInt64>.size))
        aad.append(isFinal ? 1 : 0)
        return aad
    }

    /// Encrypts a media fragment with hardware-accelerated AES-256-GCM bound to AAD
    /// (`"ESPR-P2-CHUNK-V1" || session_id || chunk_index_be64 || is_final_u8`) and appends it
    /// to a stream container prefixed with the `"ESP1"` header.
    ///
    /// Chunk record framing: `[8-byte chunkIndex BE || 1-byte isFinal || 4-byte combinedLen BE || SealedBox.combined]`
    public static func encryptAndAppendChunk(
        data: Data,
        key: SymmetricKey,
        sessionId: UUID,
        chunkIndex: UInt64,
        isFinal: Bool = false,
        to fileURL: URL
    ) throws {
        let aad = chunkAAD(sessionId: sessionId, chunkIndex: chunkIndex, isFinal: isFinal)
        let sealedBox = try AES.GCM.seal(data, using: key, authenticating: aad)
        guard let combined = sealedBox.combined else {
            throw EphemeralKeyError.encryptionFailed("Unable to serialize AES.GCM.SealedBox")
        }

        var record = Data(capacity: 13 + combined.count)
        var idxBe = chunkIndex.bigEndian
        record.append(Data(bytes: &idxBe, count: MemoryLayout<UInt64>.size))
        record.append(isFinal ? 1 : 0)
        var lenBe = UInt32(combined.count).bigEndian
        record.append(Data(bytes: &lenBe, count: MemoryLayout<UInt32>.size))
        record.append(combined)

        if !FileManager.default.fileExists(atPath: fileURL.path) {
            var initial = Data(capacity: encryptedStreamMagic.count + record.count)
            initial.append(encryptedStreamMagic)
            initial.append(record)
            try initial.write(to: fileURL)
            applySensitiveStorageAttributes(to: fileURL, activeWrite: true)
        } else {
            let handle = try FileHandle(forWritingTo: fileURL)
            defer { try? handle.close() }
            _ = try handle.seekToEnd()
            try handle.write(contentsOf: record)
        }
    }

    /// Decrypts an authenticated `"ESP1"` AES-256-GCM container file sequentially, verifying strict
    /// chunk ordering, session/chunk AAD binding, absence of stray trailing bytes, and (when required)
    /// the explicit final-chunk sentinel.
    public static func decryptStream(
        from sourceURL: URL,
        key: SymmetricKey,
        sessionId: UUID,
        to destinationURL: URL,
        requireFinalSentinel: Bool = true
    ) throws {
        guard let handle = try? FileHandle(forReadingFrom: sourceURL) else {
            throw EphemeralKeyError.decryptionFailed("Cannot open source file: \(sourceURL.path)")
        }
        defer { try? handle.close() }

        let magic = try handle.read(upToCount: encryptedStreamMagic.count) ?? Data()
        guard magic == encryptedStreamMagic else {
            throw EphemeralKeyError.decryptionFailed("Missing or invalid encrypted stream header")
        }

        if FileManager.default.fileExists(atPath: destinationURL.path) {
            try? FileManager.default.removeItem(at: destinationURL)
        }
        FileManager.default.createFile(atPath: destinationURL.path, contents: nil)
        applySensitiveStorageAttributes(to: destinationURL, activeWrite: true)
        guard let destHandle = try? FileHandle(forWritingTo: destinationURL) else {
            throw EphemeralKeyError.decryptionFailed("Cannot open destination file: \(destinationURL.path)")
        }
        defer { try? destHandle.close() }

        var expectedChunkIndex: UInt64 = 0
        var sawFinalSentinel = false

        while true {
            let headerData = try handle.read(upToCount: 13) ?? Data()
            if headerData.isEmpty {
                break
            }
            guard headerData.count == 13 else {
                throw EphemeralKeyError.decryptionFailed("Truncated encrypted chunk header")
            }

            let chunkIndex = headerData.subdata(in: 0..<8).withUnsafeBytes {
                $0.loadUnaligned(as: UInt64.self).bigEndian
            }
            let finalByte = headerData[8]
            guard finalByte == 0 || finalByte == 1 else {
                throw EphemeralKeyError.decryptionFailed("Invalid chunk finality flag")
            }
            let isFinal = (finalByte == 1)

            guard chunkIndex == expectedChunkIndex else {
                throw EphemeralKeyError.decryptionFailed(
                    "Out-of-order or duplicate chunk index \(chunkIndex) (expected \(expectedChunkIndex))"
                )
            }

            let length = headerData.subdata(in: 9..<13).withUnsafeBytes {
                $0.loadUnaligned(as: UInt32.self).bigEndian
            }
            guard let chunkLen = Int(exactly: length) else {
                throw EphemeralKeyError.decryptionFailed("Invalid ciphertext chunk length")
            }
            let combined = try handle.read(upToCount: chunkLen) ?? Data()
            guard combined.count == chunkLen else {
                throw EphemeralKeyError.decryptionFailed("Unexpected EOF reading ciphertext chunk")
            }

            let aad = chunkAAD(sessionId: sessionId, chunkIndex: chunkIndex, isFinal: isFinal)
            let sealedBox = try AES.GCM.SealedBox(combined: combined)
            let plaintext = try AES.GCM.open(sealedBox, using: key, authenticating: aad)
            if !plaintext.isEmpty {
                try destHandle.write(contentsOf: plaintext)
            }

            expectedChunkIndex += 1
            if isFinal {
                sawFinalSentinel = true
                let trailing = try handle.read(upToCount: 1) ?? Data()
                if !trailing.isEmpty {
                    throw EphemeralKeyError.decryptionFailed("Unexpected trailing bytes after final chunk sentinel")
                }
                break
            }
        }

        if requireFinalSentinel && !sawFinalSentinel {
            throw EphemeralKeyError.decryptionFailed("Missing final chunk sentinel in encrypted stream")
        }
        if !requireFinalSentinel && expectedChunkIndex == 0 {
            throw EphemeralKeyError.decryptionFailed("Encrypted stream contains zero chunks")
        }
    }

    // MARK: - Finalization & Crypto-Shredding

    /// Finalizes a cleanly stopped session: embeds manifest into media, copies to `finalizedURL`,
    /// and destroys intermediate raw files, journals, and ephemeral keys.
    @discardableResult
    public func finalizeSession(paths: SessionPaths) throws -> RecoveryResult {
        // Case 1: Profile 2 (Anonymous Whistleblower with encrypted capture.enc)
        if paths.isProfile2 && FileManager.default.fileExists(atPath: paths.encryptedCaptureURL.path) {
            guard let key = EsperEphemeralKeyStore.loadKey(sessionId: paths.sessionId) else {
                throw EphemeralKeyError.keyNotFound
            }

            defer {
                try? FileManager.default.removeItem(at: paths.captureURL)
            }

            // 1. Decrypt authenticated ciphertext stream into temporary local capture.mp4
            try Self.decryptStream(
                from: paths.encryptedCaptureURL,
                key: key,
                sessionId: paths.sessionId,
                to: paths.captureURL,
                requireFinalSentinel: true
            )

            // 2. Recover manifest and embed into capture.mp4
            let res = try recoverSession(journalURL: paths.journalURL, mediaURL: paths.captureURL)

            // 3. Move/copy to finalizedURL
            if FileManager.default.fileExists(atPath: paths.finalizedURL.path) {
                try FileManager.default.removeItem(at: paths.finalizedURL)
            }
            try FileManager.default.copyItem(at: paths.captureURL, to: paths.finalizedURL)
            Self.applySensitiveStorageAttributes(to: paths.finalizedURL)

            // 4. Crypto-Shred: Delete ephemeral key from Keychain, purge ciphertext & plaintext journal
            EsperEphemeralKeyStore.destroyKey(sessionId: paths.sessionId)
            try? FileManager.default.removeItem(at: paths.encryptedCaptureURL)
            try? FileManager.default.removeItem(at: paths.journalURL)

            return res
        }

        // Case 2: Profile 1 (Standard Capture — keep journal.esper so re-finalization remains idempotent)
        let res = try recoverSession(journalURL: paths.journalURL, mediaURL: paths.captureURL)
        if FileManager.default.fileExists(atPath: paths.finalizedURL.path) {
            try FileManager.default.removeItem(at: paths.finalizedURL)
        }
        try FileManager.default.copyItem(at: paths.captureURL, to: paths.finalizedURL)
        Self.applySensitiveStorageAttributes(to: paths.finalizedURL)
        return res
    }

    #if canImport(AVFoundation)
    /// Returns the sealed fMP4 container URL for export and verification without altering container boxes.
    ///
    /// Esper preserves fragmented `moof`/`mdat` layout verbatim because flattening via
    /// `AVAssetExportPresetPassthrough` discards fragment boundaries and breaks `Leaf 1` integrity.
    public func preparePhotosExport(paths: SessionPaths) async -> URL {
        FileManager.default.fileExists(atPath: paths.finalizedURL.path)
            ? paths.finalizedURL
            : paths.captureURL
    }
    #endif

    // MARK: - Offline T_max Queue & Master Asset Index

    public struct AssetMasterRecord: Codable, Equatable, Sendable {
        public let masterURL: URL
        public let sessionId: String?
        public let assetLocalId: String?
        public let updatedAt: Date

        public init(
            masterURL: URL,
            sessionId: String? = nil,
            assetLocalId: String? = nil,
            updatedAt: Date = Date()
        ) {
            self.masterURL = masterURL
            self.sessionId = sessionId
            self.assetLocalId = assetLocalId
            self.updatedAt = updatedAt
        }
    }

    public var assetMasterIndexURL: URL {
        baseURL.appendingPathComponent("asset_master_index.json")
    }

    /// Rebases a persisted file URL onto `self.baseURL` when iOS rotates the app's sandbox
    /// container UUID across Xcode rebuilds or app updates.
    public func rebasedURLIfMoved(_ url: URL) -> URL {
        if FileManager.default.fileExists(atPath: url.path) {
            return url
        }
        let marker = "/\(baseURL.lastPathComponent)/"
        if let range = url.path.range(of: marker, options: .backwards) {
            let relativeSuffix = String(url.path[range.upperBound...])
            let candidate = baseURL.appendingPathComponent(relativeSuffix)
            if FileManager.default.fileExists(atPath: candidate.path) {
                return candidate
            }
        }
        return url
    }

    private func loadMasterIndexUnlocked() -> [AssetMasterRecord] {
        guard let data = try? Data(contentsOf: assetMasterIndexURL) else {
            return []
        }
        let decoded = (try? JSONDecoder().decode([AssetMasterRecord].self, from: data)) ?? []
        return decoded.map { rec in
            let rebased = rebasedURLIfMoved(rec.masterURL)
            if rebased.path == rec.masterURL.path {
                return rec
            }
            return AssetMasterRecord(
                masterURL: rebased,
                sessionId: rec.sessionId,
                assetLocalId: rec.assetLocalId,
                updatedAt: rec.updatedAt
            )
        }
    }

    private func saveMasterIndexUnlocked(_ records: [AssetMasterRecord]) {
        try? FileManager.default.createDirectory(at: baseURL, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(records) {
            try? data.write(to: assetMasterIndexURL, options: .atomic)
        }
    }

    /// Associates a `PHAsset.localIdentifier` and/or `sessionId` with its mutable `EsperStorage`
    /// master file so Gallery playback, Verification, and Editing always resolve the intact fMP4/JPEG.
    public func registerMaster(
        masterURL: URL,
        sessionId: String? = nil,
        assetLocalId: String? = nil
    ) {
        queueLock.lock()
        defer { queueLock.unlock() }
        var records = loadMasterIndexUnlocked()
        records.removeAll { rec in
            if let aid = assetLocalId, !aid.isEmpty, rec.assetLocalId == aid {
                return true
            }
            return rec.masterURL.path == masterURL.path
        }
        records.append(
            AssetMasterRecord(
                masterURL: masterURL,
                sessionId: sessionId,
                assetLocalId: assetLocalId
            )
        )
        // Prune records whose master file no longer exists on disk
        records.removeAll { !FileManager.default.fileExists(atPath: $0.masterURL.path) }
        saveMasterIndexUnlocked(records)
    }

    /// Resolves the best intact Esper master file for a `PHAsset.localIdentifier` or exported file URL.
    /// For videos, prefers an indexed intact fragmented MP4 when a Photos-exported file lost `moof` fragments.
    public func resolveMasterURL(for candidateURL: URL?, assetLocalId: String? = nil) -> URL? {
        queueLock.lock()
        let records = loadMasterIndexUnlocked()
        queueLock.unlock()

        if let aid = assetLocalId, !aid.isEmpty,
           let match = records.last(where: {
               $0.assetLocalId == aid && FileManager.default.fileExists(atPath: $0.masterURL.path)
           }) {
            if let candidate = candidateURL {
                let ext = candidate.pathExtension.lowercased()
                if ext == "mp4" || ext == "mov" || ext == "m4v" {
                    // Photos Passthrough strips fMP4 fragments; use indexed EsperStorage master unless
                    // the candidate itself is a valid fragmented MP4 and newer than the indexed record.
                    if !Self.fmp4ContainsMoof(at: candidate) || Self.fmp4ContainsMoof(at: match.masterURL) {
                        return match.masterURL
                    }
                } else {
                    // For photos, EsperStorage master may have received a delayed T_max receipt
                    return match.masterURL
                }
            }
            return match.masterURL
        }

        if let candidate = candidateURL {
            if let pathMatch = records.last(where: {
                $0.masterURL.path == candidate.path && FileManager.default.fileExists(atPath: $0.masterURL.path)
            }) {
                return pathMatch.masterURL
            }
            return candidate
        }
        return nil
    }

    /// Lightweight top-level BMFF scan checking whether `url` contains at least one `moof` box.
    public static func fmp4ContainsMoof(at url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let fileSize = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)?.uint64Value ?? 0
        var offset: UInt64 = 0
        while fileSize >= 8 && offset <= fileSize - 8 {
            guard (try? handle.seek(toOffset: offset)) != nil else { break }
            guard let header = try? handle.read(upToCount: 8), header.count == 8 else { break }
            let size32 = header.subdata(in: 0..<4).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).bigEndian }
            let boxType = String(data: header.subdata(in: 4..<8), encoding: .ascii)
            if boxType == "moof" {
                return true
            }
            let boxSize: UInt64
            if size32 == 1 {
                guard let extHeader = try? handle.read(upToCount: 8), extHeader.count == 8 else { break }
                boxSize = extHeader.withUnsafeBytes { $0.loadUnaligned(as: UInt64.self).bigEndian }
            } else if size32 == 0 {
                break
            } else {
                boxSize = UInt64(size32)
            }
            let minBoxSize: UInt64 = (size32 == 1) ? 16 : 8
            guard boxSize >= minBoxSize else { break }
            let (nextOffset, overflow) = offset.addingReportingOverflow(boxSize)
            guard !overflow else { break }
            offset = nextOffset
        }
        return false
    }

    /// Removes indexed master entries and pending `T_max` queue items associated with `assetLocalId`,
    /// and deletes matching master files inside `baseURL` (fail-closed path containment).
    public func deleteMaster(forAssetLocalId assetLocalId: String) {
        guard !assetLocalId.isEmpty else { return }

        let matchingRecords: [AssetMasterRecord]
        let remainingPaths: Set<String>
        let remainingParentPrefixes: [String]

        queueLock.lock()
        let records = loadMasterIndexUnlocked()
        matchingRecords = records.filter { $0.assetLocalId == assetLocalId }
        let remainingRecords = records.filter { $0.assetLocalId != assetLocalId }
        if !matchingRecords.isEmpty {
            saveMasterIndexUnlocked(remainingRecords)
        }

        let queueItems = loadQueueUnlocked()
        let filteredQueue = queueItems.filter { $0.assetLocalId != assetLocalId }
        if filteredQueue.count != queueItems.count {
            saveQueueUnlocked(filteredQueue)
        }

        remainingPaths = Set(remainingRecords.map {
            rebasedURLIfMoved($0.masterURL).resolvingSymlinksInPath().standardizedFileURL.path
        })
        remainingParentPrefixes = remainingRecords.map {
            rebasedURLIfMoved($0.masterURL)
                .deletingLastPathComponent()
                .resolvingSymlinksInPath()
                .standardizedFileURL
                .path + "/"
        }
        queueLock.unlock()

        let baseStd = baseURL.resolvingSymlinksInPath().standardizedFileURL.path
        let fm = FileManager.default
        for record in matchingRecords {
            let resolvedURL = rebasedURLIfMoved(record.masterURL)
            let fileStd = resolvedURL.resolvingSymlinksInPath().standardizedFileURL.path
            guard fileStd.hasPrefix(baseStd + "/") else { continue }
            guard !remainingPaths.contains(fileStd) else { continue }

            try? fm.removeItem(at: resolvedURL)

            let parentURL = resolvedURL.deletingLastPathComponent()
            let parentName = parentURL.lastPathComponent
            guard UUID(uuidString: parentName) != nil else { continue }
            let parentStd = parentURL.resolvingSymlinksInPath().standardizedFileURL.path
            guard parentStd == baseStd + "/" + parentName else { continue }

            let hasRemainingInParent = remainingParentPrefixes.contains { $0 == parentStd + "/" }
            if !hasRemainingInParent {
                try? fm.removeItem(at: parentURL)
            }
        }
    }

    /// Stores a signed still-photo master in `EsperStorage` when `T_max` is not yet available
    /// so delayed `T_max` receipts can be attached to the `EsperStorage` copy without mutating Photos assets.
    public func storePhotoMaster(data: Data, id: UUID = UUID()) throws -> URL {
        let photosDir = baseURL.appendingPathComponent("Photos", isDirectory: true)
        try FileManager.default.createDirectory(at: photosDir, withIntermediateDirectories: true)
        Self.applySensitiveStorageAttributes(to: photosDir)
        let url = photosDir.appendingPathComponent("\(id.uuidString).jpg")
        try data.write(to: url, options: .atomic)
        Self.applySensitiveStorageAttributes(to: url)
        return url
    }

    /// Stores a sealed video master copy in `EsperStorage` (`Sessions/Videos/<id>.mp4`)
    /// so an imported `.mp4` retains its intact fMP4 `moof` + `uuid` boxes even if Apple Photos remuxes its copy.
    public func storeVideoMaster(from sourceURL: URL, id: UUID = UUID()) throws -> URL {
        let videosDir = baseURL.appendingPathComponent("Videos", isDirectory: true)
        try FileManager.default.createDirectory(at: videosDir, withIntermediateDirectories: true)
        Self.applySensitiveStorageAttributes(to: videosDir)
        let destination = videosDir.appendingPathComponent("\(id.uuidString).mp4")
        if FileManager.default.fileExists(atPath: destination.path) {
            try FileManager.default.removeItem(at: destination)
        }
        try FileManager.default.copyItem(at: sourceURL, to: destination)
        Self.applySensitiveStorageAttributes(to: destination)
        return destination
    }

    /// Waits up to `timeout` seconds (default `1.5s`) for a `T_max` receipt for `manifestDigest`.
    /// If obtained, attaches it immediately to `masterURL` via `EsperCore.attachTmaxReceipt` and returns `true`.
    /// If offline or timed out, enqueues `(assetLocalId, masterURL, manifestDigest)` in the persistent
    /// `T_max` queue and returns `false` (never mutating saved `PHAsset`s in the background).
    @discardableResult
    public func attachTMaxWithWait(
        masterURL: URL,
        manifestDigest: Data,
        assetLocalId: String? = nil,
        securityManager: EsperSecurityManager = EsperSecurityManager(),
        tsaURL: URL? = nil,
        timeout: TimeInterval = 1.5
    ) async -> Bool {
        if let receipt = await securityManager.fetchTMaxReceipt(
            forDigest: manifestDigest,
            tsaURL: tsaURL,
            timeout: timeout
        ) {
            do {
                try EsperCore.attachTmaxReceipt(at: masterURL, receipt: receipt)
                return true
            } catch {
                // Fall through to enqueue on unexpected attach failure
            }
        }
        enqueuePendingTMax(
            assetLocalId: assetLocalId,
            masterURL: masterURL,
            manifestDigest: manifestDigest
        )
        return false
    }

    private func loadQueueUnlocked() -> [PendingTMaxItem] {
        guard let data = try? Data(contentsOf: pendingTMaxQueueURL) else {
            return []
        }
        let decoded = (try? JSONDecoder().decode([PendingTMaxItem].self, from: data)) ?? []
        return decoded.map { item in
            let rebased = rebasedURLIfMoved(item.masterURL)
            if rebased.path == item.masterURL.path {
                return item
            }
            return PendingTMaxItem(
                id: item.id,
                assetLocalId: item.assetLocalId,
                masterURL: rebased,
                manifestDigest: item.manifestDigest,
                createdAt: item.createdAt,
                retryCount: item.retryCount
            )
        }
    }

    private func saveQueueUnlocked(_ items: [PendingTMaxItem]) {
        try? FileManager.default.createDirectory(at: baseURL, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(items) {
            try? data.write(to: pendingTMaxQueueURL, options: .atomic)
        }
    }

    /// Enqueues a mutable `EsperStorage` master (fMP4 or JPEG) for delayed `T_max` receipt attachment.
    /// Never mutates saved `PHAsset`s in `PHPhotoLibrary`.
    @discardableResult
    public func enqueuePendingTMax(
        assetLocalId: String? = nil,
        masterURL: URL,
        manifestDigest: Data
    ) -> PendingTMaxItem {
        queueLock.lock()
        defer { queueLock.unlock() }
        var items = loadQueueUnlocked()
        let item = PendingTMaxItem(
            assetLocalId: assetLocalId,
            masterURL: masterURL,
            manifestDigest: manifestDigest
        )
        items.append(item)
        saveQueueUnlocked(items)
        return item
    }

    /// Returns all pending `T_max` queue items persisted on disk.
    public func pendingTMaxItems() -> [PendingTMaxItem] {
        queueLock.lock()
        defer { queueLock.unlock() }
        return loadQueueUnlocked()
    }

    /// Removes a pending `T_max` item by ID.
    public func removePendingTMax(id: UUID) {
        queueLock.lock()
        defer { queueLock.unlock() }
        var items = loadQueueUnlocked()
        items.removeAll { $0.id == id }
        saveQueueUnlocked(items)
    }

    /// Processes all pending `T_max` items, fetching `T_max` receipts and attaching them ONLY to the
    /// `EsperStorage` master copies via `EsperCore.attachTmaxReceiptWithOptions`.
    /// Concurrent default drains coalesce onto the active task to prevent overlapping file writes.
    /// Returns the number of items successfully upgraded with a `T_max` receipt.
    @discardableResult
    public func processPendingTMaxQueue(
        securityManager: EsperSecurityManager = EsperSecurityManager(),
        tsaURL: URL? = nil,
        timeout: TimeInterval = 1.5,
        receiptProvider: ((Data) async -> Data?)? = nil,
        allowTestRoots: Bool = false
    ) async -> Int {
        let isDefaultDrain = (tsaURL == nil && receiptProvider == nil && !allowTestRoots)

        while true {
            let priorTask = queueLock.withLock { () -> Task<Int, Never>? in
                if let running = activeTMaxDrainTask {
                    return running
                }
                return nil
            }
            if let prior = priorTask {
                let result = await prior.value
                if isDefaultDrain {
                    return result
                }
                continue
            }

            let task = Task<Int, Never> {
                defer {
                    self.queueLock.withLock {
                        self.activeTMaxDrainTask = nil
                    }
                }
                return await self.runPendingTMaxDrain(
                    securityManager: securityManager,
                    tsaURL: tsaURL,
                    timeout: timeout,
                    receiptProvider: receiptProvider,
                    allowTestRoots: allowTestRoots
                )
            }

            let wonRace = queueLock.withLock { () -> Task<Int, Never>? in
                if let existing = activeTMaxDrainTask {
                    return existing
                }
                activeTMaxDrainTask = task
                return nil
            }
            if let existing = wonRace {
                task.cancel()
                let result = await existing.value
                if isDefaultDrain {
                    return result
                }
                continue
            }
            return await task.value
        }
    }

    private func runPendingTMaxDrain(
        securityManager: EsperSecurityManager,
        tsaURL: URL?,
        timeout: TimeInterval,
        receiptProvider: ((Data) async -> Data?)?,
        allowTestRoots: Bool
    ) async -> Int {
        let snapshot = pendingTMaxItems()
        guard !snapshot.isEmpty else { return 0 }

        var upgradedCount = 0
        var remaining: [PendingTMaxItem] = []

        for var item in snapshot {
            guard FileManager.default.fileExists(atPath: item.masterURL.path) else {
                continue // Drop stale item whose master file was deleted
            }

            let receipt: Data?
            if let provider = receiptProvider {
                receipt = await provider(item.manifestDigest)
            } else {
                receipt = await securityManager.fetchTMaxReceipt(
                    forDigest: item.manifestDigest,
                    tsaURL: tsaURL,
                    timeout: timeout
                )
            }

            if let receipt = receipt, !receipt.isEmpty {
                do {
                    try EsperCore.attachTmaxReceiptWithOptions(
                        at: item.masterURL,
                        receipt: receipt,
                        allowTestRoots: allowTestRoots
                    )
                    upgradedCount += 1
                    continue
                } catch {
                    item.retryCount += 1
                    if item.retryCount < Self.maxPendingTMaxRetries {
                        remaining.append(item)
                    }
                }
            } else {
                item.retryCount += 1
                if item.retryCount < Self.maxPendingTMaxRetries {
                    remaining.append(item)
                }
            }
        }

        mergeUpgradedQueue(snapshot: snapshot, remaining: remaining)

        return upgradedCount
    }

    private func mergeUpgradedQueue(snapshot: [PendingTMaxItem], remaining: [PendingTMaxItem]) {
        queueLock.withLock {
            // Merge with any items enqueued concurrently while we were awaiting network I/O
            let current = loadQueueUnlocked()
            let snapshotIds = Set(snapshot.map { $0.id })
            let newlyAdded = current.filter { !snapshotIds.contains($0.id) }
            saveQueueUnlocked(remaining + newlyAdded)
        }
    }
}
