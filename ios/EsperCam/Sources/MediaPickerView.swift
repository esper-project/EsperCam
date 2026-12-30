import SwiftUI
import PhotosUI
import Photos
import UniformTypeIdentifiers
import EsperStorage

/// Result emitted by `MediaPickerView` preserving whether Apple Photos has
/// non-destructive edits on the selected asset.
public struct PickedEsperMedia: Equatable, Sendable {
    public let primaryURL: URL
    public let assetLocalId: String?
    public let hasPhotosEdits: Bool
    public let isPhoto: Bool

    public init(
        primaryURL: URL,
        assetLocalId: String?,
        hasPhotosEdits: Bool,
        isPhoto: Bool
    ) {
        self.primaryURL = primaryURL
        self.assetLocalId = assetLocalId
        self.hasPhotosEdits = hasPhotosEdits
        self.isPhoto = isPhoto
    }
}

/// UIKit PHPickerViewController wrapper configured for lossless raw Esper media import.
///
/// Preserves custom ISO BMFF `uuid` boxes (MP4/MOV) and JPEG `APP11` JUMBF markers
/// by retrieving the unmodified original master asset via `PHAssetResourceManager`
/// (when unedited and `assetIdentifier` is available), or the rendered edited asset
/// (`.fullSizePhoto` / `.fullSizeVideo`) when Apple Photos edits are detected.
public struct MediaPickerView: UIViewControllerRepresentable {
    @Binding public var isPresented: Bool
    public let onMediaSelected: (PickedEsperMedia) -> Void
    public let onError: (Error) -> Void

    public init(
        isPresented: Binding<Bool>,
        onMediaSelected: @escaping (PickedEsperMedia) -> Void,
        onError: @escaping (Error) -> Void
    ) {
        self._isPresented = isPresented
        self.onMediaSelected = onMediaSelected
        self.onError = onError
    }

    public func makeUIViewController(context: Context) -> PHPickerViewController {
        var config = PHPickerConfiguration(photoLibrary: .shared())
        config.filter = .any(of: [.images, .videos])
        config.selectionLimit = 1
        // ESSENTIAL: .current prevents iOS transcode engines from stripping
        // custom ISO BMFF uuid boxes in MP4 or APP11 markers in JPEG.
        config.preferredAssetRepresentationMode = .current

        let picker = PHPickerViewController(configuration: config)
        picker.delegate = context.coordinator
        return picker
    }

    public func updateUIViewController(_ uiViewController: PHPickerViewController, context: Context) {}

    public func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    public final class Coordinator: NSObject, PHPickerViewControllerDelegate {
        private let parent: MediaPickerView

        public init(_ parent: MediaPickerView) {
            self.parent = parent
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

        public func picker(_ picker: PHPickerViewController, didFinishPicking results: [PHPickerResult]) {
            DispatchQueue.main.async {
                self.parent.isPresented = false
            }

            guard let result = results.first else { return }
            let assetId = result.assetIdentifier

            // 1. If assetIdentifier is available, inspect PHAssetResource entries for Apple Photos edits.
            if let assetIdentifier = assetId {
                let fetchResult = PHAsset.fetchAssets(withLocalIdentifiers: [assetIdentifier], options: nil)
                if let asset = fetchResult.firstObject {
                    let isPhoto = (asset.mediaType == .image)
                    let resources = PHAssetResource.assetResources(for: asset)
                    let selection = EsperPhotosEditResolver.resolve(
                        resources: resources.map(Self.resourceKind(for:)),
                        isPhoto: isPhoto
                    )

                    if selection.hasPhotosEdits {
                        if let editedIdx = selection.editedResourceIndex, resources.indices.contains(editedIdx) {
                            let resource = resources[editedIdx]
                            guard let tempDir = try? EsperAlbumService.prepareProtectedImportDirectory() else {
                                self.streamViaItemProvider(
                                    result.itemProvider,
                                    assetIdentifier: assetIdentifier,
                                    hasPhotosEdits: true,
                                    isPhotoHint: isPhoto
                                )
                                return
                            }
                            let origExt = (resource.originalFilename as NSString).pathExtension.lowercased()
                            let ext = origExt.isEmpty ? (isPhoto ? "jpg" : "mp4") : origExt
                            let localDestination = tempDir.appendingPathComponent("edited_\(UUID().uuidString).\(ext)")
                            let options = PHAssetResourceRequestOptions()
                            options.isNetworkAccessAllowed = true

                            PHAssetResourceManager.default().writeData(
                                for: resource,
                                toFile: localDestination,
                                options: options
                            ) { [weak self] error in
                                guard let self else { return }
                                if error == nil && FileManager.default.fileExists(atPath: localDestination.path) {
                                    EsperStorageManager.applySensitiveStorageAttributes(to: localDestination)
                                    let picked = PickedEsperMedia(
                                        primaryURL: localDestination,
                                        assetLocalId: assetIdentifier,
                                        hasPhotosEdits: true,
                                        isPhoto: isPhoto
                                    )
                                    DispatchQueue.main.async {
                                        self.parent.onMediaSelected(picked)
                                    }
                                } else {
                                    self.streamViaItemProvider(
                                        result.itemProvider,
                                        assetIdentifier: assetIdentifier,
                                        hasPhotosEdits: true,
                                        isPhotoHint: isPhoto
                                    )
                                }
                            }
                            return
                        }

                        // `.adjustmentData` present without `.fullSizePhoto`/`.fullSizeVideo`:
                        // stream `.current` rendered representation from NSItemProvider.
                        streamViaItemProvider(
                            result.itemProvider,
                            assetIdentifier: assetIdentifier,
                            hasPhotosEdits: true,
                            isPhotoHint: isPhoto
                        )
                        return
                    }

                    // Unedited: fetch raw untouched master via PHAssetResourceManager to preserve APP11/uuid boxes.
                    let targetResource: PHAssetResource?
                    if let origIdx = selection.originalResourceIndex, resources.indices.contains(origIdx) {
                        targetResource = resources[origIdx]
                    } else {
                        targetResource = resources.first(where: { $0.type == .photo })
                            ?? resources.first(where: { $0.type == .video })
                            ?? resources.first(where: { $0.type == .pairedVideo })
                            ?? resources.first
                    }

                    if let resource = targetResource {
                        guard let tempDir = try? EsperAlbumService.prepareProtectedImportDirectory() else {
                            self.streamViaItemProvider(
                                result.itemProvider,
                                assetIdentifier: assetIdentifier,
                                hasPhotosEdits: false,
                                isPhotoHint: isPhoto
                            )
                            return
                        }

                        let origExt = (resource.originalFilename as NSString).pathExtension.lowercased()
                        let ext = origExt.isEmpty ? (isPhoto ? "jpg" : "mp4") : origExt
                        let localDestination = tempDir.appendingPathComponent("\(UUID().uuidString).\(ext)")

                        if FileManager.default.fileExists(atPath: localDestination.path) {
                            try? FileManager.default.removeItem(at: localDestination)
                        }

                        let options = PHAssetResourceRequestOptions()
                        options.isNetworkAccessAllowed = true

                        PHAssetResourceManager.default().writeData(
                            for: resource,
                            toFile: localDestination,
                            options: options
                        ) { [weak self] error in
                            guard let self = self else { return }
                            if error == nil && FileManager.default.fileExists(atPath: localDestination.path) {
                                EsperStorageManager.applySensitiveStorageAttributes(to: localDestination)
                                let picked = PickedEsperMedia(
                                    primaryURL: localDestination,
                                    assetLocalId: assetIdentifier,
                                    hasPhotosEdits: false,
                                    isPhoto: isPhoto
                                )
                                DispatchQueue.main.async {
                                    self.parent.onMediaSelected(picked)
                                }
                            } else {
                                // Fall back to NSItemProvider streaming if PHAssetResourceManager failed
                                self.streamViaItemProvider(
                                    result.itemProvider,
                                    assetIdentifier: assetIdentifier,
                                    hasPhotosEdits: false,
                                    isPhotoHint: isPhoto
                                )
                            }
                        }
                        return
                    }
                }
            }

            // 2. Fallback: stream file representation via NSItemProvider with specific concrete UTTypes
            streamViaItemProvider(
                result.itemProvider,
                assetIdentifier: assetId,
                hasPhotosEdits: false,
                isPhotoHint: nil
            )
        }

        private func streamViaItemProvider(
            _ itemProvider: NSItemProvider,
            assetIdentifier: String?,
            hasPhotosEdits: Bool,
            isPhotoHint: Bool?
        ) {
            // ESSENTIAL: Select specific concrete UTTypes instead of abstract 'public.image'
            // or 'public.movie' to prevent iOS from transcoding and stripping custom APP11/UUID boxes.
            let typeIdentifier: String
            if itemProvider.hasItemConformingToTypeIdentifier(UTType.jpeg.identifier) {
                typeIdentifier = UTType.jpeg.identifier
            } else if itemProvider.hasItemConformingToTypeIdentifier(UTType.heic.identifier) {
                typeIdentifier = UTType.heic.identifier
            } else if itemProvider.hasItemConformingToTypeIdentifier(UTType.png.identifier) {
                typeIdentifier = UTType.png.identifier
            } else if itemProvider.hasItemConformingToTypeIdentifier(UTType.mpeg4Movie.identifier) {
                typeIdentifier = UTType.mpeg4Movie.identifier
            } else if itemProvider.hasItemConformingToTypeIdentifier(UTType.quickTimeMovie.identifier) {
                typeIdentifier = UTType.quickTimeMovie.identifier
            } else if let firstConcrete = itemProvider.registeredTypeIdentifiers.first(where: {
                $0 != UTType.image.identifier && $0 != UTType.movie.identifier && $0 != UTType.video.identifier
            }) {
                typeIdentifier = firstConcrete
            } else if itemProvider.hasItemConformingToTypeIdentifier(UTType.movie.identifier) {
                typeIdentifier = UTType.movie.identifier
            } else if itemProvider.hasItemConformingToTypeIdentifier(UTType.video.identifier) {
                typeIdentifier = UTType.video.identifier
            } else if itemProvider.hasItemConformingToTypeIdentifier(UTType.image.identifier) {
                typeIdentifier = UTType.image.identifier
            } else {
                typeIdentifier = UTType.item.identifier
            }

            itemProvider.loadFileRepresentation(forTypeIdentifier: typeIdentifier) { [weak self] temporaryURL, error in
                guard let self = self else { return }
                if let error = error {
                    DispatchQueue.main.async {
                        self.parent.onError(error)
                    }
                    return
                }

                guard let temporaryURL = temporaryURL else {
                    DispatchQueue.main.async {
                        let noFileError = NSError(
                            domain: "org.esper.import",
                            code: -1,
                            userInfo: [NSLocalizedDescriptionKey: "No media file provided by picker"]
                        )
                        self.parent.onError(noFileError)
                    }
                    return
                }

                do {
                    let tempDir = try EsperAlbumService.prepareProtectedImportDirectory()

                    let ext: String
                    if !temporaryURL.pathExtension.isEmpty {
                        ext = temporaryURL.pathExtension.lowercased()
                    } else if let preferred = UTType(typeIdentifier)?.preferredFilenameExtension {
                        ext = preferred.lowercased()
                    } else if typeIdentifier == UTType.mpeg4Movie.identifier
                        || typeIdentifier == UTType.movie.identifier
                        || typeIdentifier == UTType.video.identifier {
                        ext = "mp4"
                    } else {
                        ext = "jpg"
                    }

                    let prefix = hasPhotosEdits ? "edited_" : ""
                    let localDestination = tempDir.appendingPathComponent("\(prefix)\(UUID().uuidString).\(ext)")

                    if FileManager.default.fileExists(atPath: localDestination.path) {
                        try? FileManager.default.removeItem(at: localDestination)
                    }

                    // APFS copy-on-write clone: near zero-RAM overhead, fast clone
                    try FileManager.default.copyItem(at: temporaryURL, to: localDestination)
                    EsperStorageManager.applySensitiveStorageAttributes(to: localDestination)

                    let resolvedIsPhoto = isPhotoHint ?? EsperMediaTypeHelper.isPhotoURL(localDestination)
                    let picked = PickedEsperMedia(
                        primaryURL: localDestination,
                        assetLocalId: assetIdentifier,
                        hasPhotosEdits: hasPhotosEdits,
                        isPhoto: resolvedIsPhoto
                    )
                    DispatchQueue.main.async {
                        self.parent.onMediaSelected(picked)
                    }
                } catch {
                    DispatchQueue.main.async {
                        self.parent.onError(error)
                    }
                }
            }
        }
    }
}
