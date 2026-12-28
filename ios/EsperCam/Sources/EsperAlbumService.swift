import Foundation
import Photos
import UIKit
import UniformTypeIdentifiers
import EsperStorage

/// Errors thrown by `EsperAlbumService` during Photos library auto-save or raw export.
public enum EsperAlbumError: Error, LocalizedError {
    case permissionDenied
    case albumCreationFailed
    case assetNotFound
    case exportFailed(String)

    public var errorDescription: String? {
        switch self {
        case .permissionDenied:
            return "Photos library permission is required to save and read Esper captures."
        case .albumCreationFailed:
            return "Unable to access or create the Esper album in Photos."
        case .assetNotFound:
            return "The requested asset could not be found in the Esper album."
        case .exportFailed(let reason):
            return "Failed to read raw asset bytes: \(reason)"
        }
    }
}

/// Manages auto-saving captures to the dedicated `Esper` album in `PHPhotoLibrary`,
/// fetching album assets/thumbnails, and reading unmodified original bytes strictly via `PHAssetResourceManager`.
@MainActor
public final class EsperAlbumService: ObservableObject {
    public static let albumTitle = "Esper"

    @Published public private(set) var albumAssets: [PHAsset] = []
    @Published public private(set) var latestThumbnail: UIImage?
    @Published public private(set) var savedPhotoPulseToken: UInt64 = 0
    @Published public private(set) var authorizationStatus: PHAuthorizationStatus = PHPhotoLibrary.authorizationStatus(for: .readWrite)

    private let imageManager = PHCachingImageManager()

    public init() {}

    /// Requests `.readWrite` Photos access if not yet determined, returning `true` if authorized/limited.
    public func ensureAuthorization() async -> Bool {
        let current = PHPhotoLibrary.authorizationStatus(for: .readWrite)
        authorizationStatus = current
        if current == .authorized || current == .limited {
            return true
        }
        if current == .notDetermined {
            let updated = await PHPhotoLibrary.requestAuthorization(for: .readWrite)
            authorizationStatus = updated
            return updated == .authorized || updated == .limited
        }
        return false
    }

    /// Saves a signed JPEG file URL directly to the `Esper` album in `PHPhotoLibrary`
    /// using `fileURL:` + `UTType.jpeg` so `APP11` JUMBF segments are preserved byte-for-byte.
    @discardableResult
    public func savePhoto(fileURL: URL) async throws -> String {
        guard await ensureAuthorization() else {
            throw EsperAlbumError.permissionDenied
        }
        let album = try await ensureEsperAlbum()

        var createdLocalId: String?
        try await PHPhotoLibrary.shared().performChanges {
            let creationRequest = PHAssetCreationRequest.forAsset()
            let options = PHAssetResourceCreationOptions()
            options.originalFilename = "Esper_\(Int(Date().timeIntervalSince1970)).jpg"
            options.uniformTypeIdentifier = UTType.jpeg.identifier
            options.shouldMoveFile = false
            creationRequest.addResource(with: .photo, fileURL: fileURL, options: options)

            if let placeholder = creationRequest.placeholderForCreatedAsset {
                createdLocalId = placeholder.localIdentifier
                if let albumChangeRequest = PHAssetCollectionChangeRequest(for: album) {
                    albumChangeRequest.addAssets([placeholder] as NSArray)
                }
            }
        }

        await refreshAlbum()
        savedPhotoPulseToken &+= 1
        guard let localId = createdLocalId else {
            throw EsperAlbumError.assetNotFound
        }
        return localId
    }

    /// Saves signed JPEG `Data` directly to the `Esper` album in `PHPhotoLibrary`.
    ///
    /// **CRITICAL Detail #4 (Raw Photo Save):** Writes the final signed bytes to a temporary `.jpg` file
    /// and imports via `savePhoto(fileURL:)`. On iOS, `addResource(with: .photo, data:options:)`
    /// re-encodes JPEGs (even when `UTType.jpeg` is set) and strips `APP11` JUMBF segments.
    @discardableResult
    public func savePhoto(signedData: Data) async throws -> String {
        let tempDir = try Self.prepareProtectedImportDirectory()
        let tempURL = tempDir.appendingPathComponent("save_\(UUID().uuidString).jpg")
        try signedData.write(to: tempURL, options: .atomic)
        EsperStorageManager.applySensitiveStorageAttributes(to: tempURL)
        defer {
            try? FileManager.default.removeItem(at: tempURL)
        }
        return try await savePhoto(fileURL: tempURL)
    }

    /// Saves a sealed MP4 video file URL to the `Esper` album in `PHPhotoLibrary`.
    /// Preserves the sealed fMP4 container verbatim and never falls back to an unsealed or flattened copy.
    @discardableResult
    public func saveVideo(fileURL: URL) async throws -> String {
        guard await ensureAuthorization() else {
            throw EsperAlbumError.permissionDenied
        }
        let album = try await ensureEsperAlbum()

        let localId = try await performSaveVideoChange(fileURL: fileURL, album: album)
        await refreshAlbum()
        savedPhotoPulseToken &+= 1
        return localId
    }

    private func performSaveVideoChange(fileURL: URL, album: PHAssetCollection) async throws -> String {
        var createdLocalId: String?
        try await PHPhotoLibrary.shared().performChanges {
            let creationRequest = PHAssetCreationRequest.forAsset()
            let options = PHAssetResourceCreationOptions()
            options.shouldMoveFile = false
            options.uniformTypeIdentifier = UTType.mpeg4Movie.identifier
            options.originalFilename = "Esper_\(Int(Date().timeIntervalSince1970)).mp4"
            creationRequest.addResource(with: .video, fileURL: fileURL, options: options)

            if let placeholder = creationRequest.placeholderForCreatedAsset {
                createdLocalId = placeholder.localIdentifier
                if let albumChangeRequest = PHAssetCollectionChangeRequest(for: album) {
                    albumChangeRequest.addAssets([placeholder] as NSArray)
                }
            }
        }
        guard let localId = createdLocalId else {
            throw EsperAlbumError.assetNotFound
        }
        return localId
    }

    /// Refreshes `albumAssets` (newest first) and `latestThumbnail` from the `Esper` album.
    public func refreshAlbum() async {
        let status = PHPhotoLibrary.authorizationStatus(for: .readWrite)
        authorizationStatus = status
        guard status == .authorized || status == .limited else {
            albumAssets = []
            latestThumbnail = nil
            return
        }

        guard let album = fetchEsperAlbum() else {
            albumAssets = []
            latestThumbnail = nil
            return
        }

        let fetchOptions = PHFetchOptions()
        fetchOptions.sortDescriptors = [NSSortDescriptor(key: "creationDate", ascending: false)]
        let result = PHAsset.fetchAssets(in: album, options: fetchOptions)
        var assets: [PHAsset] = []
        assets.reserveCapacity(result.count)
        result.enumerateObjects { asset, _, _ in
            assets.append(asset)
        }
        self.albumAssets = assets

        if let first = assets.first {
            self.latestThumbnail = await loadThumbnail(for: first, targetSize: CGSize(width: 160, height: 160))
        } else {
            self.latestThumbnail = nil
        }
    }

    /// Reads the unmodified original bytes of a `PHAsset` strictly via `PHAssetResourceManager`.
    /// Never uses `PHImageManager` or `AVAssetExportSession` so `APP11` and `uuid` boxes remain intact.
    public func exportRawBytes(for asset: PHAsset) async throws -> URL {
        let resources = PHAssetResource.assetResources(for: asset)
        guard let resource = resources.first(where: { $0.type == .photo })
            ?? resources.first(where: { $0.type == .video })
            ?? resources.first(where: { $0.type == .pairedVideo })
            ?? resources.first else {
            throw EsperAlbumError.assetNotFound
        }

        let tempDir = try Self.prepareProtectedImportDirectory()

        let origExt = (resource.originalFilename as NSString).pathExtension.lowercased()
        let ext = origExt.isEmpty ? (asset.mediaType == .image ? "jpg" : "mp4") : origExt
        let safeId = asset.localIdentifier.replacingOccurrences(of: "/", with: "_")
        let destination = tempDir.appendingPathComponent("asset_\(safeId).\(ext)")

        if FileManager.default.fileExists(atPath: destination.path) {
            try FileManager.default.removeItem(at: destination)
        }

        let options = PHAssetResourceRequestOptions()
        options.isNetworkAccessAllowed = true

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            PHAssetResourceManager.default().writeData(for: resource, toFile: destination, options: options) { error in
                if let error = error {
                    continuation.resume(throwing: EsperAlbumError.exportFailed(error.localizedDescription))
                } else {
                    EsperStorageManager.applySensitiveStorageAttributes(to: destination)
                    continuation.resume(returning: ())
                }
            }
        }

        return destination
    }

    public static var temporaryImportsDirectory: URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("EsperImports", isDirectory: true)
    }

    @discardableResult
    public static func prepareProtectedImportDirectory() throws -> URL {
        let dir = temporaryImportsDirectory
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        EsperStorageManager.applySensitiveStorageAttributes(to: dir)
        return dir
    }

    public static func cleanupTemporaryImports() {
        try? FileManager.default.removeItem(at: temporaryImportsDirectory)
    }

    public static func cleanupTemporaryImportIfOwned(_ url: URL) {
        let dirPath = temporaryImportsDirectory.standardizedFileURL.path
        let filePath = url.standardizedFileURL.path
        if filePath.hasPrefix(dirPath + "/") {
            try? FileManager.default.removeItem(at: url)
        }
    }

    /// Loads a display thumbnail for gallery grid / viewfinder preview only (never used for verification or saving).
    public func loadThumbnail(for asset: PHAsset, targetSize: CGSize) async -> UIImage? {
        await withCheckedContinuation { continuation in
            let options = PHImageRequestOptions()
            options.deliveryMode = .highQualityFormat
            options.resizeMode = .fast
            options.isNetworkAccessAllowed = true
            options.isSynchronous = false

            let continuationBox = OneShotContinuationBox(continuation)
            imageManager.requestImage(
                for: asset,
                targetSize: targetSize,
                contentMode: .aspectFill,
                options: options
            ) { image, info in
                let isDegraded = (info?[PHImageResultIsDegradedKey] as? Bool) ?? false
                let isCancelled = (info?[PHImageCancelledKey] as? Bool) == true
                let hasError = info?[PHImageErrorKey] != nil
                if !isDegraded || isCancelled || hasError {
                    continuationBox.resumeOnce(returning: image)
                }
            }
        }
    }

    private final class OneShotContinuationBox<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<T, Never>?

        init(_ continuation: CheckedContinuation<T, Never>) {
            self.continuation = continuation
        }

        func resumeOnce(returning value: T) {
            lock.lock()
            let cont = continuation
            continuation = nil
            lock.unlock()
            cont?.resume(returning: value)
        }
    }

    // MARK: - Private Album Helpers

    private func fetchEsperAlbum() -> PHAssetCollection? {
        let options = PHFetchOptions()
        options.predicate = NSPredicate(format: "title = %@", Self.albumTitle)
        let collections = PHAssetCollection.fetchAssetCollections(with: .album, subtype: .any, options: options)
        return collections.firstObject
    }

    private func ensureEsperAlbum() async throws -> PHAssetCollection {
        if let existing = fetchEsperAlbum() {
            return existing
        }

        var placeholderId: String?
        try await PHPhotoLibrary.shared().performChanges {
            let request = PHAssetCollectionChangeRequest.creationRequestForAssetCollection(withTitle: Self.albumTitle)
            placeholderId = request.placeholderForCreatedAssetCollection.localIdentifier
        }

        if let id = placeholderId,
           let created = PHAssetCollection.fetchAssetCollections(withLocalIdentifiers: [id], options: nil).firstObject {
            return created
        }
        if let fetched = fetchEsperAlbum() {
            return fetched
        }
        throw EsperAlbumError.albumCreationFailed
    }
}

