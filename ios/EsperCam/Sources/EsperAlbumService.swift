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
public final class EsperAlbumService: NSObject, ObservableObject, PHPhotoLibraryChangeObserver {
    public static let albumTitle = "Esper"

    @Published public private(set) var albumAssets: [PHAsset] = []
    @Published public private(set) var assetChangeTokens: [String: UInt64] = [:]
    @Published public private(set) var latestThumbnail: UIImage?
    @Published public private(set) var savedPhotoPulseToken: UInt64 = 0
    @Published public private(set) var authorizationStatus: PHAuthorizationStatus = PHPhotoLibrary.authorizationStatus(for: .readWrite)

    private let imageManager = PHCachingImageManager()
    private let thumbnailCache = NSCache<NSString, UIImage>()
    private var cachedKeysByAssetId: [String: Set<NSString>] = [:]
    private var currentFetchResult: PHFetchResult<PHAsset>?
    private let observerFlag = ObserverRegistrationFlag()

    public override init() {
        super.init()
        thumbnailCache.countLimit = 180
        thumbnailCache.totalCostLimit = 36 * 1024 * 1024
    }

    deinit {
        if observerFlag.markUnregisteredIfNeeded() {
            PHPhotoLibrary.shared().unregisterChangeObserver(self)
        }
    }

    private func registerChangeObserverIfAuthorized() {
        let status = PHPhotoLibrary.authorizationStatus(for: .readWrite)
        guard status == .authorized || status == .limited else { return }
        if observerFlag.markRegisteredIfNeeded() {
            PHPhotoLibrary.shared().register(self)
        }
    }

    nonisolated public func photoLibraryDidChange(_ changeInstance: PHChange) {
        Task { @MainActor [weak self] in
            await self?.handlePhotoLibraryChange(changeInstance)
        }
    }

    private func handlePhotoLibraryChange(_ changeInstance: PHChange) async {
        if let fetch = currentFetchResult {
            guard let details = changeInstance.changeDetails(for: fetch) else {
                if fetchEsperAlbum() != nil {
                    return
                }
                await refreshAlbum()
                return
            }
            for removed in details.removedObjects {
                evictCachedImages(for: removed.localIdentifier)
                assetChangeTokens.removeValue(forKey: removed.localIdentifier)
            }
            for changed in details.changedObjects {
                evictCachedImages(for: changed.localIdentifier)
                assetChangeTokens[changed.localIdentifier, default: 0] &+= 1
            }
        }
        await refreshAlbum()
    }

    /// Requests `.readWrite` Photos access if not yet determined, returning `true` if authorized/limited.
    public func ensureAuthorization() async -> Bool {
        let current = PHPhotoLibrary.authorizationStatus(for: .readWrite)
        authorizationStatus = current
        if current == .authorized || current == .limited {
            registerChangeObserverIfAuthorized()
            return true
        }
        if current == .notDetermined {
            let updated = await PHPhotoLibrary.requestAuthorization(for: .readWrite)
            authorizationStatus = updated
            if updated == .authorized || updated == .limited {
                registerChangeObserverIfAuthorized()
                return true
            }
            return false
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
            currentFetchResult = nil
            albumAssets = []
            latestThumbnail = nil
            return
        }
        registerChangeObserverIfAuthorized()

        guard let album = fetchEsperAlbum() else {
            currentFetchResult = nil
            albumAssets = []
            latestThumbnail = nil
            return
        }

        let fetchOptions = PHFetchOptions()
        fetchOptions.sortDescriptors = [NSSortDescriptor(key: "creationDate", ascending: false)]
        let result = PHAsset.fetchAssets(in: album, options: fetchOptions)
        self.currentFetchResult = result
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

    /// Deletes the given `PHAsset` items via Apple's system confirmation prompt.
    /// Returns `false` if the user cancels the system dialog; `true` when deletion succeeds.
    @discardableResult
    public func deleteAssets(_ assets: [PHAsset]) async throws -> Bool {
        guard !assets.isEmpty else { return false }
        guard await ensureAuthorization() else {
            throw EsperAlbumError.permissionDenied
        }

        do {
            try await PHPhotoLibrary.shared().performChanges {
                PHAssetChangeRequest.deleteAssets(assets as NSArray)
            }
        } catch let nsError as NSError {
            if nsError.domain == PHPhotosErrorDomain && nsError.code == PHPhotosError.userCancelled.rawValue {
                return false
            }
            throw nsError
        }

        for asset in assets {
            evictCachedImages(for: asset.localIdentifier)
        }
        await refreshAlbum()
        return true
    }

    private static func resourceKind(for resource: PHAssetResource) -> EsperPhotosResourceKind {
        switch resource.type {
        case .photo:
            return .originalPhoto
        case .video:
            return .originalVideo
        case .pairedVideo:
            return .pairedVideo
        case .fullSizePhoto:
            return .fullSizePhoto
        case .fullSizeVideo:
            return .fullSizeVideo
        case .adjustmentData:
            return .adjustmentData
        default:
            return .other
        }
    }

    /// Returns `true` if `asset` has non-destructive Apple Photos edits
    /// (`.fullSizePhoto` / `.fullSizeVideo` or `.adjustmentData`).
    public func hasPhotosEdits(for asset: PHAsset) -> Bool {
        let resources = PHAssetResource.assetResources(for: asset)
        let kinds = resources.map(Self.resourceKind(for:))
        return EsperPhotosEditResolver.resolve(
            resources: kinds,
            isPhoto: asset.mediaType == .image
        ).hasPhotosEdits
    }

    /// Reads the unmodified original bytes of a `PHAsset` strictly via `PHAssetResourceManager`.
    /// Never uses `PHImageManager` or `AVAssetExportSession` so `APP11` and `uuid` boxes remain intact.
    public func exportRawBytes(for asset: PHAsset) async throws -> URL {
        let resources = PHAssetResource.assetResources(for: asset)
        let selection = EsperPhotosEditResolver.resolve(
            resources: resources.map(Self.resourceKind(for:)),
            isPhoto: asset.mediaType == .image
        )
        let resolvedResource: PHAssetResource?
        if let idx = selection.originalResourceIndex, resources.indices.contains(idx) {
            resolvedResource = resources[idx]
        } else {
            resolvedResource = resources.first(where: { $0.type == .photo })
                ?? resources.first(where: { $0.type == .video })
                ?? resources.first(where: { $0.type == .pairedVideo })
                ?? resources.first
        }
        guard let resource = resolvedResource else {
            throw EsperAlbumError.assetNotFound
        }

        let tempDir = try Self.prepareProtectedImportDirectory()

        let origExt = (resource.originalFilename as NSString).pathExtension.lowercased()
        let ext = origExt.isEmpty ? (asset.mediaType == .image ? "jpg" : "mp4") : origExt
        let safeId = asset.localIdentifier.replacingOccurrences(of: "/", with: "_")
        let destination = tempDir.appendingPathComponent("orig_\(safeId)_\(UUID().uuidString).\(ext)")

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

    /// Exports the rendered edited asset (`.fullSizePhoto` or `.fullSizeVideo`) created by Apple Photos.
    /// Falls back to `PHImageManager.requestImageDataAndOrientation(version: .current)` when
    /// `.adjustmentData` exists without a materialized `.fullSizePhoto` (e.g. iCloud sync edge case).
    public func exportEditedRenderBytes(for asset: PHAsset) async throws -> URL {
        let resources = PHAssetResource.assetResources(for: asset)
        let isPhoto = (asset.mediaType == .image)
        let selection = EsperPhotosEditResolver.resolve(
            resources: resources.map(Self.resourceKind(for:)),
            isPhoto: isPhoto
        )
        let tempDir = try Self.prepareProtectedImportDirectory()
        let safeId = asset.localIdentifier.replacingOccurrences(of: "/", with: "_")

        if let idx = selection.editedResourceIndex, resources.indices.contains(idx) {
            let resource = resources[idx]
            let origExt = (resource.originalFilename as NSString).pathExtension.lowercased()
            let ext = origExt.isEmpty ? (isPhoto ? "jpg" : "mp4") : origExt
            let destination = tempDir.appendingPathComponent("edited_\(safeId)_\(UUID().uuidString).\(ext)")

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

        if selection.needsOnDemandRenderedFallback && isPhoto {
            let renderedResult: Result<(Data, String?), Error> = await withCheckedContinuation { continuation in
                let options = PHImageRequestOptions()
                options.version = .current
                options.deliveryMode = .highQualityFormat
                options.isNetworkAccessAllowed = true
                options.isSynchronous = false

                let continuationBox = OneShotContinuationBox<Result<(Data, String?), Error>>(continuation)
                PHImageManager.default().requestImageDataAndOrientation(for: asset, options: options) { data, dataUTI, _, info in
                    if let error = info?[PHImageErrorKey] as? Error {
                        continuationBox.resumeOnce(returning: .failure(EsperAlbumError.exportFailed(error.localizedDescription)))
                    } else if let data {
                        continuationBox.resumeOnce(returning: .success((data, dataUTI)))
                    } else {
                        continuationBox.resumeOnce(returning: .failure(EsperAlbumError.assetNotFound))
                    }
                }
            }
            let rendered = try renderedResult.get()
            let ext = rendered.1.flatMap { UTType($0)?.preferredFilenameExtension }?.lowercased() ?? "jpg"
            let destination = tempDir.appendingPathComponent("edited_\(safeId)_\(UUID().uuidString).\(ext)")
            try rendered.0.write(to: destination, options: .atomic)
            EsperStorageManager.applySensitiveStorageAttributes(to: destination)
            return destination
        }

        throw EsperAlbumError.assetNotFound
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

    private func cacheKey(for asset: PHAsset, targetSize: CGSize) -> NSString {
        let w = max(1, Int(targetSize.width.rounded()))
        let h = max(1, Int(targetSize.height.rounded()))
        return "\(asset.localIdentifier)_\(w)x\(h)" as NSString
    }

    private func evictCachedImages(for localIdentifier: String) {
        if let keys = cachedKeysByAssetId.removeValue(forKey: localIdentifier) {
            for key in keys {
                thumbnailCache.removeObject(forKey: key)
            }
        }
    }

    private func storeCachedImage(_ image: UIImage, for key: NSString, assetId: String) {
        let pxW = image.cgImage?.width ?? Int(image.size.width * image.scale)
        let pxH = image.cgImage?.height ?? Int(image.size.height * image.scale)
        let cost = max(1, pxW * pxH * 4)
        thumbnailCache.setObject(image, forKey: key, cost: cost)
        var keys = cachedKeysByAssetId[assetId] ?? []
        keys.insert(key)
        cachedKeysByAssetId[assetId] = keys
    }

    /// Returns an already cached display thumbnail synchronously if present (zero flicker on scroll/open).
    public func cachedThumbnail(for asset: PHAsset, targetSize: CGSize) -> UIImage? {
        thumbnailCache.object(forKey: cacheKey(for: asset, targetSize: targetSize))
    }

    /// Loads a display thumbnail for gallery grid / viewfinder preview only (never used for verification or saving).
    public func loadThumbnail(for asset: PHAsset, targetSize: CGSize) async -> UIImage? {
        let key = cacheKey(for: asset, targetSize: targetSize)
        if let cached = thumbnailCache.object(forKey: key) {
            return cached
        }
        let image: UIImage? = await withCheckedContinuation { continuation in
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
        if let image {
            storeCachedImage(image, for: key, assetId: asset.localIdentifier)
        }
        return image
    }

    /// Loads an aspect-fitted display preview image for immediate rendering while raw master verification runs.
    public func loadDisplayPreview(for asset: PHAsset, targetSize: CGSize) async -> UIImage? {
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
                contentMode: .aspectFit,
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

    private final class ObserverRegistrationFlag: @unchecked Sendable {
        private let lock = NSLock()
        private var registered = false

        func markRegisteredIfNeeded() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if registered { return false }
            registered = true
            return true
        }

        func markUnregisteredIfNeeded() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            if !registered { return false }
            registered = false
            return true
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

