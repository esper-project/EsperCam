import SwiftUI
import PhotosUI
import Photos
import UniformTypeIdentifiers
import EsperStorage

/// UIKit PHPickerViewController wrapper configured for lossless raw Esper media import.
///
/// Preserves custom ISO BMFF `uuid` boxes (MP4/MOV) and JPEG `APP11` JUMBF markers
/// by retrieving the unmodified original master asset via `PHAssetResourceManager`
/// (when `assetIdentifier` is available) or requesting concrete type representations
/// (e.g. `public.jpeg`, `public.mpeg-4`) rather than abstract generic types like `public.image`.
public struct MediaPickerView: UIViewControllerRepresentable {
    @Binding public var isPresented: Bool
    public let onMediaSelected: (URL, String?) -> Void
    public let onError: (Error) -> Void

    public init(
        isPresented: Binding<Bool>,
        onMediaSelected: @escaping (URL, String?) -> Void,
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

        public func picker(_ picker: PHPickerViewController, didFinishPicking results: [PHPickerResult]) {
            DispatchQueue.main.async {
                self.parent.isPresented = false
            }

            guard let result = results.first else { return }
            let assetId = result.assetIdentifier

            // 1. If assetIdentifier is available, fetch the raw untouched master asset from Photos
            // via PHAssetResourceManager (avoids NSItemProvider transcoding that strips APP11 / UUID boxes)
            if let assetIdentifier = assetId {
                let fetchResult = PHAsset.fetchAssets(withLocalIdentifiers: [assetIdentifier], options: nil)
                if let asset = fetchResult.firstObject {
                    let resources = PHAssetResource.assetResources(for: asset)
                    let targetResource = resources.first(where: { $0.type == .photo })
                        ?? resources.first(where: { $0.type == .video })
                        ?? resources.first(where: { $0.type == .pairedVideo })
                        ?? resources.first

                    if let resource = targetResource {
                        guard let tempDir = try? EsperAlbumService.prepareProtectedImportDirectory() else {
                            self.streamViaItemProvider(result.itemProvider, assetIdentifier: assetIdentifier)
                            return
                        }

                        let origExt = (resource.originalFilename as NSString).pathExtension.lowercased()
                        let ext = origExt.isEmpty ? (resource.type == .photo ? "jpg" : "mp4") : origExt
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
                                DispatchQueue.main.async {
                                    self.parent.onMediaSelected(localDestination, assetIdentifier)
                                }
                            } else {
                                // Fall back to NSItemProvider streaming if PHAssetResourceManager failed
                                self.streamViaItemProvider(result.itemProvider, assetIdentifier: assetIdentifier)
                            }
                        }
                        return
                    }
                }
            }

            // 2. Fallback: stream file representation via NSItemProvider with specific concrete UTTypes
            streamViaItemProvider(result.itemProvider, assetIdentifier: assetId)
        }

        private func streamViaItemProvider(_ itemProvider: NSItemProvider, assetIdentifier: String?) {
            // ESSENTIAL: Select specific concrete UTTypes instead of abstract 'public.image'
            // or 'public.movie' to prevent iOS from transcoding and stripping custom APP11/UUID boxes.
            let typeIdentifier: String
            if itemProvider.hasItemConformingToTypeIdentifier(UTType.jpeg.identifier) {
                typeIdentifier = UTType.jpeg.identifier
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
                        ext = temporaryURL.pathExtension
                    } else if typeIdentifier == UTType.jpeg.identifier {
                        ext = "jpg"
                    } else if typeIdentifier == UTType.mpeg4Movie.identifier
                        || typeIdentifier == UTType.movie.identifier
                        || typeIdentifier == UTType.video.identifier {
                        ext = "mp4"
                    } else {
                        ext = "jpg"
                    }

                    let localDestination = tempDir.appendingPathComponent("\(UUID().uuidString).\(ext)")

                    if FileManager.default.fileExists(atPath: localDestination.path) {
                        try FileManager.default.removeItem(at: localDestination)
                    }

                    // APFS copy-on-write clone: near zero-RAM overhead, fast clone
                    try FileManager.default.copyItem(at: temporaryURL, to: localDestination)
                    EsperStorageManager.applySensitiveStorageAttributes(to: localDestination)

                    DispatchQueue.main.async {
                        self.parent.onMediaSelected(localDestination, assetIdentifier)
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
