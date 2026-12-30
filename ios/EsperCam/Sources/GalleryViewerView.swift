import SwiftUI
import Photos
import AVFoundation
import AVKit
import UIKit
import EsperCore
import EsperStorage
import EsperEditing

// MARK: - Shared Helpers

private struct PreparedSharePackage {
    let rawURL: URL
    let zipURL: URL
    let stagingDir: URL
    let isPhoto: Bool
    let thumbnail: UIImage?
}

private enum GalleryMediaHelpers {
    static let gridThumbnailTargetSize = CGSize(width: 360, height: 360)
    static let displayPreviewTargetSize = CGSize(width: 1440, height: 1920)

    static func decodeImageOffMainThread(at url: URL) async -> UIImage? {
        await Task.detached(priority: .userInitiated) {
            guard let img = UIImage(contentsOfFile: url.path) else { return nil }
            if let prepared = img.preparingForDisplay() {
                return prepared
            }
            return img
        }.value
    }

    static func prepareSharePackage(sourceURL: URL, isPhoto: Bool, baseDir: URL) async throws -> PreparedSharePackage {
        try await Task.detached(priority: .userInitiated) { () -> PreparedSharePackage in
            let stagingDir = baseDir.appendingPathComponent("share_\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
            EsperStorageManager.applySensitiveStorageAttributes(to: stagingDir)

            let displayName = EsperShareArchive.makeDisplayName(for: sourceURL)
            let rawURL = stagingDir.appendingPathComponent(displayName)
            try FileManager.default.copyItem(at: sourceURL, to: rawURL)
            EsperStorageManager.applySensitiveStorageAttributes(to: rawURL)

            let baseName = (displayName as NSString).deletingPathExtension
            let zipURL = stagingDir.appendingPathComponent("\(baseName).zip")
            try EsperShareArchive.createArchive(
                for: rawURL,
                archiveEntryName: displayName,
                to: zipURL
            )

            let thumbnail: UIImage?
            if isPhoto {
                thumbnail = UIImage(contentsOfFile: rawURL.path)
            } else {
                let asset = AVURLAsset(url: rawURL)
                let generator = AVAssetImageGenerator(asset: asset)
                generator.appliesPreferredTrackTransform = true
                generator.maximumSize = CGSize(width: 512, height: 512)
                if let cgImage = try? generator.copyCGImage(at: .zero, actualTime: nil) {
                    thumbnail = UIImage(cgImage: cgImage)
                } else {
                    thumbnail = nil
                }
            }

            return PreparedSharePackage(
                rawURL: rawURL,
                zipURL: zipURL,
                stagingDir: stagingDir,
                isPhoto: isPhoto,
                thumbnail: thumbnail
            )
        }.value
    }

    static func formattedHeaderDateTime(for asset: PHAsset?) -> (title: String, subtitle: String?) {
        guard let date = asset?.creationDate else {
            return ("Esper Capture", nil)
        }
        let calendar = Calendar.current
        let title: String
        if calendar.isDateInToday(date) {
            title = "Today"
        } else if calendar.isDateInYesterday(date) {
            title = "Yesterday"
        } else {
            let df = DateFormatter()
            df.dateStyle = .medium
            df.timeStyle = .none
            title = df.string(from: date)
        }
        let tf = DateFormatter()
        tf.dateStyle = .none
        tf.timeStyle = .short
        return (title, tf.string(from: date))
    }

    static func formattedStandaloneTitle(for url: URL?, displayName: String? = nil) -> (title: String, subtitle: String?) {
        let isPhoto: Bool = url.map { EsperMediaTypeHelper.isPhotoURL($0) } ?? true
        if let displayName {
            let clean = EsperImportValidator.sanitizedDisplayFilename(displayName, fallbackIsPhoto: isPhoto)
            return (clean, "Imported")
        }
        guard let url else { return ("Shared Media", nil) }
        let name = EsperImportValidator.sanitizedDisplayFilename(url.lastPathComponent, fallbackIsPhoto: isPhoto)
        return (name, "Imported")
    }

    static func formatDuration(_ seconds: TimeInterval) -> String {
        let total = max(0, Int(seconds.rounded()))
        return String(format: "%d:%02d", total / 60, total % 60)
    }

    static func computeNextAssetId(afterDeleting deletedId: String, in assets: [PHAsset]) -> String? {
        guard let idx = assets.firstIndex(where: { $0.localIdentifier == deletedId }) else {
            return assets.first?.localIdentifier
        }
        if idx + 1 < assets.count {
            return assets[idx + 1].localIdentifier
        }
        if idx - 1 >= 0 {
            return assets[idx - 1].localIdentifier
        }
        return nil
    }

    @MainActor
    static func resolveExistingAssetURL(
        for asset: PHAsset,
        storageManager: EsperStorageManager,
        albumService: EsperAlbumService
    ) async throws -> URL {
        // Fast path: prefer indexed local master on disk without copying megabytes from PhotoKit.
        if let localMaster = storageManager.resolveMasterURL(for: nil, assetLocalId: asset.localIdentifier),
           FileManager.default.fileExists(atPath: localMaster.path) {
            return localMaster
        }
        let exported = try await albumService.exportRawBytes(for: asset)
        if let master = storageManager.resolveMasterURL(for: exported, assetLocalId: asset.localIdentifier),
           FileManager.default.fileExists(atPath: master.path) {
            return master
        }
        return exported
    }

    static func dismissDragProgress(for offset: CGSize) -> CGFloat {
        min(1.0, max(0.0, max(0, offset.height) / 280.0))
    }

    static func shouldCommitDismiss(offset: CGSize, velocityY: CGFloat) -> Bool {
        offset.height > 110 || (offset.height > 40 && velocityY > 700)
    }
}

// MARK: - GalleryViewerView (Apple Photos Dark Grid + Inline ZStack Pager)

/// In-app Apple Photos-style dark gallery backed by the `Esper` Photos album + `EsperStorage` masters,
/// hosting an inline horizontally paged full-screen viewer so dragging down reveals the live grid.
public struct GalleryViewerView: View {
    @ObservedObject public var albumService: EsperAlbumService
    public let storageManager: EsperStorageManager
    public let allowDevTestRoots: Bool
    public let isDeveloperMode: Bool
    public let externalImportNonce: UInt64
    public let isOccludedByExternalViewer: Bool
    public let onDismiss: () -> Void

    @State private var selectedAssetId: String?
    @State private var isSelecting: Bool = false
    @State private var selectedIds: Set<String> = []
    @State private var isDeleting: Bool = false
    @State private var gridSharePackage: PreparedSharePackage?
    @State private var showGridShareSheet: Bool = false
    @State private var isPreparingGridShare: Bool = false
    @State private var edgeSwipeOffset: CGFloat = 0
    @State private var alertMessage: String?
    @State private var recentlyDeletedNotice: RecentlyDeletedNotice?
    @State private var noticeDismissTask: Task<Void, Never>?

    private let columns = [
        GridItem(.flexible(), spacing: 2),
        GridItem(.flexible(), spacing: 2),
        GridItem(.flexible(), spacing: 2)
    ]

    public init(
        albumService: EsperAlbumService,
        storageManager: EsperStorageManager,
        allowDevTestRoots: Bool,
        isDeveloperMode: Bool = false,
        externalImportNonce: UInt64 = 0,
        isOccludedByExternalViewer: Bool = false,
        onDismiss: @escaping () -> Void
    ) {
        self.albumService = albumService
        self.storageManager = storageManager
        self.allowDevTestRoots = allowDevTestRoots
        self.isDeveloperMode = isDeveloperMode
        self.externalImportNonce = externalImportNonce
        self.isOccludedByExternalViewer = isOccludedByExternalViewer
        self.onDismiss = onDismiss
    }

    private var itemCountLabel: String {
        let count = albumService.albumAssets.count
        return count == 1 ? "1 Item" : "\(count) Items"
    }

    public var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            // Layer 0: Grid
            VStack(spacing: 0) {
                gridHeader

                Group {
                    if albumService.albumAssets.isEmpty {
                        VStack(spacing: 14) {
                            Image(systemName: "photo.on.rectangle.angled")
                                .font(.system(size: 46))
                                .foregroundStyle(.white.opacity(0.45))
                            Text("No Esper Captures Yet")
                                .font(.headline)
                                .foregroundColor(.white)
                            Text("Photos and videos you capture in Esper are saved to the Esper album in Photos.")
                                .font(.subheadline)
                                .foregroundStyle(.white.opacity(0.6))
                                .multilineTextAlignment(.center)
                                .padding(.horizontal, 36)
                        }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else {
                        ScrollView {
                            LazyVGrid(columns: columns, spacing: 2) {
                                ForEach(albumService.albumAssets, id: \.localIdentifier) { asset in
                                    let isSelected = selectedIds.contains(asset.localIdentifier)
                                    gridCellButton(for: asset, isSelected: isSelected)
                                }
                            }
                            .padding(.top, 2)
                            .padding(.bottom, isSelecting ? 84 : 16)
                        }
                    }
                }
            }
            .overlay(alignment: .bottom) {
                if isSelecting {
                    selectionToolbar
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            .overlay {
                if isPreparingGridShare {
                    ZStack {
                        Color.black.opacity(0.35).ignoresSafeArea()
                        ProgressView("Preparing share…")
                            .tint(.white)
                            .foregroundColor(.white)
                            .padding(20)
                            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                    }
                }
            }
            .offset(x: edgeSwipeOffset)
            .opacity(Double(max(0.25, 1.0 - edgeSwipeOffset / 480.0)))
            .background(
                LeftEdgeDismissPanInstaller(
                    isEnabled: selectedAssetId == nil && !isSelecting && !isPreparingGridShare && !isOccludedByExternalViewer,
                    onDragChanged: { tx in
                        edgeSwipeOffset = tx
                    },
                    onDragEnded: { tx, vx in
                        if tx > 110 || (tx > 40 && vx > 600) {
                            withAnimation(.easeOut(duration: 0.16)) {
                                edgeSwipeOffset = 420
                            }
                            onDismiss()
                        } else {
                            withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                                edgeSwipeOffset = 0
                            }
                        }
                    }
                )
            )
            .allowsHitTesting(selectedAssetId == nil)

            // Layer 1: Inline Paged Full-Screen Viewer (drag-down reveals Layer 0 live)
            if selectedAssetId != nil {
                GalleryPagedViewer(
                    selectedAssetId: $selectedAssetId,
                    albumService: albumService,
                    storageManager: storageManager,
                    allowDevTestRoots: allowDevTestRoots,
                    isDeveloperMode: isDeveloperMode,
                    externalImportNonce: externalImportNonce,
                    isOccludedByExternalViewer: isOccludedByExternalViewer,
                    onClose: {
                        withAnimation(.easeOut(duration: 0.22)) {
                            selectedAssetId = nil
                        }
                    },
                    onRecentlyDeletedNotice: { title, message in
                        presentRecentlyDeletedNotice(title: title, message: message)
                    }
                )
                .transition(.opacity)
                .zIndex(10)
            }

            // Floating Recently Deleted Notice Popup (grid, viewer, and post-redaction)
            if let notice = recentlyDeletedNotice {
                VStack {
                    RecentlyDeletedNoticeBanner(notice: notice) {
                        dismissRecentlyDeletedNotice()
                    }
                    .padding(.horizontal, 14)
                    .padding(.top, 56)
                    Spacer()
                }
                .transition(.move(edge: .top).combined(with: .opacity))
                .zIndex(50)
            }
        }
        .preferredColorScheme(.dark)
        .task {
            _ = await albumService.ensureAuthorization()
            await albumService.refreshAlbum()
        }
        .onChange(of: externalImportNonce) { _, _ in
            edgeSwipeOffset = 0
            dismissRecentlyDeletedNotice()
            if showGridShareSheet {
                showGridShareSheet = false
                cleanupGridSharePackage()
            }
        }
        .onDisappear {
            noticeDismissTask?.cancel()
            noticeDismissTask = nil
        }
        .onChange(of: selectedAssetId) { _, newValue in
            if newValue != nil {
                edgeSwipeOffset = 0
            }
        }
        .onChange(of: albumService.albumAssets.map(\.localIdentifier)) { _, newIds in
            let validSet = Set(newIds)
            selectedIds = selectedIds.intersection(validSet)
            if newIds.isEmpty {
                isSelecting = false
            }
        }
        .sheet(isPresented: $showGridShareSheet, onDismiss: {
            cleanupGridSharePackage()
        }) {
            if let pkg = gridSharePackage {
                ShareSheet(
                    items: EsperMediaActivityItemSource.makeActivityItems(
                        rawURL: pkg.rawURL,
                        zipURL: pkg.zipURL,
                        isPhoto: pkg.isPhoto,
                        thumbnail: pkg.thumbnail
                    ),
                    onComplete: {
                        cleanupGridSharePackage()
                    }
                )
            }
        }
        .alert(
            "Gallery Action Failed",
            isPresented: Binding(
                get: { alertMessage != nil },
                set: { if !$0 { alertMessage = nil } }
            )
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(alertMessage ?? "")
        }
    }

    // MARK: - Grid Chrome

    private var gridHeader: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 1) {
                Text("Esper")
                    .font(.headline.weight(.bold))
                    .foregroundColor(.white)
                Text(itemCountLabel)
                    .font(.caption)
                    .foregroundColor(.white.opacity(0.6))
                    .monospacedDigit()
            }

            Spacer()

            if !albumService.albumAssets.isEmpty {
                Button {
                    withAnimation(.easeInOut(duration: 0.18)) {
                        if isSelecting {
                            isSelecting = false
                            selectedIds.removeAll()
                        } else {
                            isSelecting = true
                        }
                    }
                } label: {
                    Text(isSelecting ? "Cancel" : "Select")
                        .font(.subheadline.weight(.medium))
                        .foregroundColor(.white)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .background(Color.white.opacity(0.14), in: Capsule())
                }
            }

            if !isSelecting {
                Button(action: onDismiss) {
                    Text("Done")
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(.black)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 6)
                        .background(Color.white, in: Capsule())
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(Color.black.opacity(0.92))
    }

    private var selectionToolbar: some View {
        HStack {
            Text(selectedIds.isEmpty ? "Select Items" : "\(selectedIds.count) Selected")
                .font(.subheadline.weight(.semibold))
                .foregroundColor(.white)
                .monospacedDigit()

            Spacer()

            Button(role: .destructive) {
                deleteSelectedAssets()
            } label: {
                if isDeleting {
                    ProgressView()
                        .tint(.white)
                } else {
                    Image(systemName: "trash")
                        .font(.body.weight(.semibold))
                        .foregroundColor(selectedIds.isEmpty ? .white.opacity(0.35) : .red)
                        .padding(10)
                }
            }
            .disabled(selectedIds.isEmpty || isDeleting)
            .accessibilityLabel("Delete Selected")
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 10)
        .background(.ultraThinMaterial, in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(Color.white.opacity(0.14), lineWidth: 1)
        )
        .padding(.horizontal, 18)
        .padding(.bottom, 16)
    }

    @ViewBuilder
    private func gridCellButton(for asset: PHAsset, isSelected: Bool) -> some View {
        let cell = Button {
            if isSelecting {
                if isSelected {
                    selectedIds.remove(asset.localIdentifier)
                } else {
                    selectedIds.insert(asset.localIdentifier)
                }
            } else {
                withAnimation(.easeOut(duration: 0.20)) {
                    selectedAssetId = asset.localIdentifier
                }
            }
        } label: {
            GalleryGridCell(
                asset: asset,
                albumService: albumService,
                isSelecting: isSelecting,
                isSelected: isSelected
            )
        }
        .buttonStyle(.plain)

        if isSelecting {
            cell
        } else {
            cell.contextMenu {
                Button {
                    prepareGridShare(for: asset)
                } label: {
                    Label("Share", systemImage: "square.and.arrow.up")
                }

                Button(role: .destructive) {
                    deleteSingleAssetFromGrid(asset)
                } label: {
                    Label("Delete", systemImage: "trash")
                }
            }
        }
    }

    // MARK: - Grid Actions

    private func deleteSelectedAssets() {
        let targets = albumService.albumAssets.filter { selectedIds.contains($0.localIdentifier) }
        guard !targets.isEmpty, !isDeleting else { return }
        isDeleting = true
        let deletedIds = targets.map(\.localIdentifier)
        let storage = storageManager

        Task { @MainActor in
            do {
                let confirmed = try await albumService.deleteAssets(targets)
                if confirmed {
                    for aid in deletedIds {
                        storage.deleteMaster(forAssetLocalId: aid)
                    }
                    selectedIds.removeAll()
                    isSelecting = false
                    UINotificationFeedbackGenerator().notificationOccurred(.success)
                    let count = deletedIds.count
                    presentRecentlyDeletedNotice(
                        title: count == 1 ? "Moved to Recently Deleted" : "\(count) items moved to Recently Deleted",
                        message: "Empty Recently Deleted in Apple Photos to permanently remove \(count == 1 ? "it" : "them") now."
                    )
                }
            } catch {
                alertMessage = error.localizedDescription
            }
            isDeleting = false
        }
    }

    private func deleteSingleAssetFromGrid(_ asset: PHAsset) {
        let assetId = asset.localIdentifier
        let storage = storageManager
        Task { @MainActor in
            do {
                let confirmed = try await albumService.deleteAssets([asset])
                if confirmed {
                    storage.deleteMaster(forAssetLocalId: assetId)
                    UINotificationFeedbackGenerator().notificationOccurred(.success)
                    presentRecentlyDeletedNotice(
                        title: "Moved to Recently Deleted",
                        message: "Empty Recently Deleted in Apple Photos to permanently remove it now."
                    )
                }
            } catch {
                alertMessage = error.localizedDescription
            }
        }
    }

    private func presentRecentlyDeletedNotice(title: String, message: String) {
        noticeDismissTask?.cancel()
        let notice = RecentlyDeletedNotice(title: title, message: message)
        withAnimation(.spring(response: 0.32, dampingFraction: 0.84)) {
            recentlyDeletedNotice = notice
        }
        noticeDismissTask = Task { @MainActor in
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            guard !Task.isCancelled, recentlyDeletedNotice?.id == notice.id else { return }
            withAnimation(.easeInOut(duration: 0.22)) {
                recentlyDeletedNotice = nil
            }
            noticeDismissTask = nil
        }
    }

    private func dismissRecentlyDeletedNotice() {
        noticeDismissTask?.cancel()
        noticeDismissTask = nil
        withAnimation(.easeInOut(duration: 0.20)) {
            recentlyDeletedNotice = nil
        }
    }

    private func prepareGridShare(for asset: PHAsset) {
        guard !isPreparingGridShare else { return }
        isPreparingGridShare = true
        cleanupGridSharePackage()
        let storage = storageManager
        let album = albumService

        Task { @MainActor in
            do {
                let baseDir = try EsperAlbumService.prepareProtectedImportDirectory()
                let hasEdits = album.hasPhotosEdits(for: asset)
                let sourceURL: URL
                var tempExportURL: URL? = nil
                if hasEdits {
                    let editedURL = try await album.exportEditedRenderBytes(for: asset)
                    sourceURL = editedURL
                    tempExportURL = editedURL
                } else {
                    sourceURL = try await GalleryMediaHelpers.resolveExistingAssetURL(
                        for: asset,
                        storageManager: storage,
                        albumService: album
                    )
                }
                defer {
                    if let tempExportURL {
                        EsperAlbumService.cleanupTemporaryImportIfOwned(tempExportURL)
                    }
                }
                let pkg = try await GalleryMediaHelpers.prepareSharePackage(
                    sourceURL: sourceURL,
                    isPhoto: asset.mediaType == .image,
                    baseDir: baseDir
                )
                self.gridSharePackage = pkg
                self.isPreparingGridShare = false
                self.showGridShareSheet = true
            } catch {
                self.isPreparingGridShare = false
                self.alertMessage = "Failed to prepare share package: \(error.localizedDescription)"
            }
        }
    }

    private func cleanupGridSharePackage() {
        if let dir = gridSharePackage?.stagingDir {
            try? FileManager.default.removeItem(at: dir)
        }
        gridSharePackage = nil
    }
}

extension PHAsset: @retroactive Identifiable {
    public var id: String { localIdentifier }
}

private struct GalleryGridCell: View {
    let asset: PHAsset
    let albumService: EsperAlbumService
    let isSelecting: Bool
    let isSelected: Bool
    @State private var thumbnail: UIImage?

    var body: some View {
        Color.clear
            .aspectRatio(1, contentMode: .fit)
            .overlay {
                if let image = thumbnail ?? albumService.cachedThumbnail(for: asset, targetSize: GalleryMediaHelpers.gridThumbnailTargetSize) {
                    Image(uiImage: image)
                        .resizable()
                        .scaledToFill()
                } else {
                    Color.white.opacity(0.08)
                }
            }
            .overlay(alignment: .bottomTrailing) {
                if asset.mediaType == .video {
                    ZStack(alignment: .bottomTrailing) {
                        LinearGradient(
                            colors: [.clear, .black.opacity(0.55)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                        .frame(height: 28)

                        Text(GalleryMediaHelpers.formatDuration(asset.duration))
                            .font(.caption2.weight(.semibold))
                            .monospacedDigit()
                            .foregroundColor(.white)
                            .shadow(color: .black.opacity(0.55), radius: 2, y: 1)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 4)
                    }
                }
            }
            .overlay {
                if isSelecting {
                    Color.black.opacity(isSelected ? 0.28 : 0.0)
                }
            }
            .overlay(alignment: .bottomTrailing) {
                if isSelecting {
                    ZStack {
                        Circle()
                            .fill(isSelected ? Color.accentColor : Color.black.opacity(0.32))
                            .frame(width: 24, height: 24)
                        Circle()
                            .strokeBorder(Color.white, lineWidth: 1.5)
                            .frame(width: 24, height: 24)
                        if isSelected {
                            Image(systemName: "checkmark")
                                .font(.system(size: 11, weight: .bold))
                                .foregroundColor(.white)
                        }
                    }
                    .padding(6)
                }
            }
            .clipped()
            .contentShape(Rectangle())
            .task(id: "\(asset.localIdentifier)_\(albumService.assetChangeTokens[asset.localIdentifier] ?? 0)") {
                if let cached = albumService.cachedThumbnail(for: asset, targetSize: GalleryMediaHelpers.gridThumbnailTargetSize) {
                    thumbnail = cached
                    return
                }
                thumbnail = await albumService.loadThumbnail(
                    for: asset,
                    targetSize: GalleryMediaHelpers.gridThumbnailTargetSize
                )
            }
    }
}

// MARK: - Recently Deleted Floating Notice Banner

private struct RecentlyDeletedNotice: Equatable {
    let id: UUID = UUID()
    let title: String
    let message: String
}

private struct RecentlyDeletedNoticeBanner: View {
    let notice: RecentlyDeletedNotice
    let onDismiss: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            ZStack {
                Circle()
                    .fill(Color.orange.opacity(0.18))
                    .frame(width: 32, height: 32)
                Image(systemName: "trash.circle.fill")
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundColor(.orange)
            }

            VStack(alignment: .leading, spacing: 2) {
                Text(notice.title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundColor(.white)
                    .lineLimit(2)
                Text(notice.message)
                    .font(.caption)
                    .foregroundColor(.white.opacity(0.76))
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 4)

            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundColor(.white.opacity(0.75))
                    .frame(width: 26, height: 26)
                    .background(Color.white.opacity(0.12), in: Circle())
            }
            .accessibilityLabel("Dismiss notice")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(Color.white.opacity(0.16), lineWidth: 1)
        )
        .shadow(color: .black.opacity(0.35), radius: 14, y: 6)
        .gesture(
            DragGesture(minimumDistance: 8)
                .onEnded { value in
                    if value.translation.height < -24 {
                        onDismiss()
                    }
                }
        )
    }
}

// MARK: - GalleryPagedViewer (Horizontal Swipe Pager + Shared Drag-Down Dismiss)

private struct GalleryPagedViewer: View {
    @Binding var selectedAssetId: String?
    @ObservedObject var albumService: EsperAlbumService
    let storageManager: EsperStorageManager
    let allowDevTestRoots: Bool
    let isDeveloperMode: Bool
    let externalImportNonce: UInt64
    let isOccludedByExternalViewer: Bool
    let onClose: () -> Void
    let onRecentlyDeletedNotice: (String, String) -> Void

    struct LoadedPageMetadata {
        var editedURL: URL? = nil
        var editedImage: UIImage? = nil
        var editedReport: VerificationReport? = nil
        var originalURL: URL? = nil
        var originalImage: UIImage? = nil
        var originalReport: VerificationReport? = nil
        var hasVerifiedOriginal: Bool = false
        var mediaURL: URL?
        var displayImage: UIImage?
        var report: VerificationReport?
        var isPhoto: Bool
        var hasRedactions: Bool
        var errorMessage: String?
    }

    @State private var currentAssetId: String
    @State private var versionModeByAssetId: [String: EsperPhotoVersionMode] = [:]
    @State private var isChromeVisible: Bool = true
    @State private var activePageZoomScale: CGFloat = 1.0
    @State private var dragOffset: CGSize = .zero
    @State private var infoSwipeOffsetY: CGFloat = 0
    @State private var isDraggingDown: Bool = false

    private struct RedactionTarget {
        let sourceURL: URL
        let initialImage: UIImage?
        let sourceAsset: PHAsset?
    }

    @State private var metadataByAssetId: [String: LoadedPageMetadata] = [:]
    @State private var activeShowRedactionOverlay: Bool = true
    @State private var showDetailsSheet: Bool = false
    @State private var redactionTarget: RedactionTarget? = nil
    @State private var showShareSheet: Bool = false
    @State private var sharePackage: PreparedSharePackage?
    @State private var isPreparingShare: Bool = false
    @State private var isDeleting: Bool = false
    @State private var alertMessage: String?

    @State private var pageRefreshTokens: [String: UInt64] = [:]

    init(
        selectedAssetId: Binding<String?>,
        albumService: EsperAlbumService,
        storageManager: EsperStorageManager,
        allowDevTestRoots: Bool,
        isDeveloperMode: Bool,
        externalImportNonce: UInt64,
        isOccludedByExternalViewer: Bool,
        onClose: @escaping () -> Void,
        onRecentlyDeletedNotice: @escaping (String, String) -> Void
    ) {
        self._selectedAssetId = selectedAssetId
        self.albumService = albumService
        self.storageManager = storageManager
        self.allowDevTestRoots = allowDevTestRoots
        self.isDeveloperMode = isDeveloperMode
        self.externalImportNonce = externalImportNonce
        self.isOccludedByExternalViewer = isOccludedByExternalViewer
        self.onClose = onClose
        self.onRecentlyDeletedNotice = onRecentlyDeletedNotice
        let initialId = selectedAssetId.wrappedValue ?? albumService.albumAssets.first?.localIdentifier ?? ""
        self._currentAssetId = State(initialValue: initialId)
    }

    private var currentAsset: PHAsset? {
        albumService.albumAssets.first { $0.localIdentifier == currentAssetId }
    }

    private var activeMetadata: LoadedPageMetadata? {
        metadataByAssetId[currentAssetId]
    }

    private func versionMode(for assetId: String) -> EsperPhotoVersionMode {
        guard metadataByAssetId[assetId]?.hasVerifiedOriginal == true else {
            return .original
        }
        return versionModeByAssetId[assetId] ?? .edited
    }

    private var activeVersionMode: EsperPhotoVersionMode {
        versionMode(for: currentAssetId)
    }

    private var activeHasVerifiedOriginal: Bool {
        activeMetadata?.hasVerifiedOriginal ?? false
    }

    private var isViewingEditedFromVerifiedOriginal: Bool {
        activeHasVerifiedOriginal && activeVersionMode == .edited
    }

    private var activeReport: VerificationReport? {
        if activeHasVerifiedOriginal {
            return activeVersionMode == .edited
                ? (activeMetadata?.editedReport ?? activeMetadata?.report)
                : (activeMetadata?.originalReport ?? activeMetadata?.report)
        }
        return activeMetadata?.report
    }

    private var activeMediaURL: URL? {
        if activeHasVerifiedOriginal {
            return activeVersionMode == .edited
                ? (activeMetadata?.editedURL ?? activeMetadata?.mediaURL)
                : (activeMetadata?.originalURL ?? activeMetadata?.mediaURL)
        }
        return activeMetadata?.mediaURL
    }

    private var activeDisplayImage: UIImage? {
        if activeHasVerifiedOriginal {
            return activeVersionMode == .edited
                ? (activeMetadata?.editedImage ?? activeMetadata?.displayImage)
                : (activeMetadata?.originalImage ?? activeMetadata?.displayImage)
        }
        return activeMetadata?.displayImage
    }

    private var activeIsPhoto: Bool {
        activeMetadata?.isPhoto ?? (currentAsset?.mediaType == .image)
    }

    private var activeHasRedactions: Bool {
        guard !isViewingEditedFromVerifiedOriginal else { return false }
        return activeMetadata?.hasRedactions ?? false
    }

    private var activeCanRedact: Bool {
        !isViewingEditedFromVerifiedOriginal
            && activeIsPhoto
            && activeReport?.mediaClassification == .authentic
            && !(activeReport?.isVerifiedRedactedExact ?? false)
    }

    private var activeErrorMessage: String? {
        activeMetadata?.errorMessage
    }

    private var dragProgress: CGFloat {
        GalleryMediaHelpers.dismissDragProgress(for: dragOffset)
    }

    private var backdropOpacity: Double {
        Double(max(0.0, 1.0 - dragProgress * 1.15))
    }

    private var contentScale: CGFloat {
        max(0.72, 1.0 - dragProgress * 0.28)
    }

    private var isRedactingPhoto: Bool {
        redactionTarget != nil
    }

    private var canSwipeUpForInfo: Bool {
        activeReport != nil && activeMediaURL != nil && !showDetailsSheet && !isRedactingPhoto
    }

    private var shouldShowChrome: Bool {
        isChromeVisible && !isDraggingDown && activePageZoomScale <= 1.02 && !isRedactingPhoto
    }

    var body: some View {
        ZStack {
            Color.black
                .opacity(backdropOpacity)
                .ignoresSafeArea()

            TabView(selection: $currentAssetId) {
                ForEach(albumService.albumAssets, id: \.localIdentifier) { asset in
                    GalleryMediaPage(
                        asset: asset,
                        isActive: asset.localIdentifier == currentAssetId,
                        versionMode: versionMode(for: asset.localIdentifier),
                        refreshToken: pageRefreshTokens[asset.localIdentifier] ?? 0,
                        albumService: albumService,
                        storageManager: storageManager,
                        allowDevTestRoots: allowDevTestRoots,
                        isDeveloperMode: isDeveloperMode,
                        showRedactionOverlay: activeShowRedactionOverlay,
                        shouldShowDeveloperPanel: isDeveloperMode && shouldShowChrome,
                        externalImportNonce: externalImportNonce,
                        isOccludedByExternalViewer: isOccludedByExternalViewer,
                        canSwipeUpForInfo: asset.localIdentifier == currentAssetId && canSwipeUpForInfo,
                        onSingleTap: {
                            withAnimation(.easeInOut(duration: 0.18)) {
                                isChromeVisible.toggle()
                            }
                        },
                        onZoomChanged: { scale in
                            if asset.localIdentifier == currentAssetId {
                                activePageZoomScale = scale
                            }
                        },
                        onDismissDragChanged: { translation in
                            guard asset.localIdentifier == currentAssetId else { return }
                            isDraggingDown = true
                            dragOffset = CGSize(
                                width: translation.width * 0.55,
                                height: max(0, translation.height)
                            )
                        },
                        onDismissDragEnded: { translation, velocityY in
                            guard asset.localIdentifier == currentAssetId else { return }
                            if GalleryMediaHelpers.shouldCommitDismiss(offset: translation, velocityY: velocityY) {
                                withAnimation(.easeOut(duration: 0.18)) {
                                    dragOffset = CGSize(width: translation.width * 0.55, height: 680)
                                }
                                onClose()
                            } else {
                                withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                                    dragOffset = .zero
                                    isDraggingDown = false
                                }
                            }
                        },
                        onInfoSwipeChanged: { translationY in
                            guard asset.localIdentifier == currentAssetId && canSwipeUpForInfo else { return }
                            infoSwipeOffsetY = CGFloat(
                                EsperViewerVerticalGestureMath.rubberBandUpwardOffset(translationY: Double(translationY))
                            )
                        },
                        onInfoSwipeEnded: { translationY, velocityY in
                            guard asset.localIdentifier == currentAssetId else { return }
                            let shouldOpen = canSwipeUpForInfo && EsperViewerVerticalGestureMath.shouldCommitOpenInfo(
                                translationY: Double(translationY),
                                velocityY: Double(velocityY)
                            )
                            withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                                infoSwipeOffsetY = 0
                            }
                            if shouldOpen {
                                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                showDetailsSheet = true
                            }
                        },
                        onMetadataUpdated: { assetId, updatedMeta in
                            metadataByAssetId[assetId] = updatedMeta
                            if !updatedMeta.hasVerifiedOriginal {
                                versionModeByAssetId.removeValue(forKey: assetId)
                            }
                        }
                    )
                    .tag(asset.localIdentifier)
                }
            }
            .tabViewStyle(.page(indexDisplayMode: .never))
            .scaleEffect(contentScale)
            .offset(CGSize(width: dragOffset.width, height: dragOffset.height + infoSwipeOffsetY))
            .ignoresSafeArea()
            .allowsHitTesting(!isRedactingPhoto)

            // Top & Bottom Apple Photos Chrome
            if shouldShowChrome {
                VStack(spacing: 0) {
                    topChromeBar
                    Spacer()
                    if activeHasVerifiedOriginal {
                        EsperVersionTogglePill(
                            mode: Binding(
                                get: { activeVersionMode },
                                set: { newMode in
                                    versionModeByAssetId[currentAssetId] = newMode
                                    activePageZoomScale = 1.0
                                }
                            )
                        )
                        .padding(.bottom, 10)
                        .transition(.opacity.combined(with: .scale(scale: 0.96)))
                    }
                    bottomChromeBar
                }
                .transition(.opacity)
            }

            // Inline Full-Screen Esper Photo Redaction Overlay (no modal popup sheet)
            if let target = redactionTarget {
                PhotoRedactionOverlay(
                    sourceURL: target.sourceURL,
                    initialImage: target.initialImage,
                    sourceAsset: target.sourceAsset,
                    albumService: albumService,
                    storageManager: storageManager,
                    allowDevTestRoots: allowDevTestRoots,
                    onComplete: { newURL, newAssetId, newReport, replacedOriginalId in
                        if let replacedOriginalId {
                            metadataByAssetId.removeValue(forKey: replacedOriginalId)
                            onRecentlyDeletedNotice(
                                "Original moved to Recently Deleted",
                                "Empty Recently Deleted in Apple Photos to permanently remove the original now."
                            )
                        }
                        let targetId = newAssetId ?? currentAssetId
                        if let newReport {
                            metadataByAssetId[targetId] = LoadedPageMetadata(
                                mediaURL: newURL,
                                displayImage: nil,
                                report: newReport,
                                isPhoto: true,
                                hasRedactions: true,
                                errorMessage: nil
                            )
                        } else {
                            metadataByAssetId[targetId] = nil
                        }
                        pageRefreshTokens[targetId] = (pageRefreshTokens[targetId] ?? 0) &+ 1
                        if let newAssetId {
                            currentAssetId = newAssetId
                        }
                        withAnimation(.easeOut(duration: 0.20)) {
                            redactionTarget = nil
                        }
                    },
                    onCancel: {
                        withAnimation(.easeOut(duration: 0.20)) {
                            redactionTarget = nil
                        }
                    }
                )
                .transition(.opacity)
                .zIndex(30)
            }
        }
        .onAppear {
            if currentAssetId.isEmpty {
                if let initial = selectedAssetId {
                    currentAssetId = initial
                } else if let first = albumService.albumAssets.first?.localIdentifier {
                    currentAssetId = first
                }
            }
        }
        .onChange(of: currentAssetId) { oldId, newId in
            if oldId != newId {
                versionModeByAssetId.removeValue(forKey: oldId)
            }
            selectedAssetId = newId
            activePageZoomScale = 1.0
            infoSwipeOffsetY = 0
            activeShowRedactionOverlay = true
        }
        .onChange(of: albumService.albumAssets.map(\.localIdentifier)) { _, ids in
            guard !ids.isEmpty else {
                onClose()
                return
            }
            if !ids.contains(currentAssetId), let fallback = ids.first {
                currentAssetId = fallback
            }
        }
        .onChange(of: externalImportNonce) { _, _ in
            infoSwipeOffsetY = 0
            showDetailsSheet = false
            redactionTarget = nil
            if showShareSheet {
                showShareSheet = false
                cleanupSharePackage()
            }
        }
        .onDisappear {
            cleanupSharePackage()
        }
        .sheet(isPresented: $showDetailsSheet) {
            if let report = activeReport, let url = activeMediaURL {
                VerificationDetailsSheet(
                    report: report,
                    mediaURL: url,
                    isDeveloperMode: isDeveloperMode,
                    captureLeaf0s: [],
                    isEditedFromVerifiedOriginal: isViewingEditedFromVerifiedOriginal,
                    onViewEsperOriginal: isViewingEditedFromVerifiedOriginal ? {
                        showDetailsSheet = false
                        withAnimation(.easeInOut(duration: 0.16)) {
                            versionModeByAssetId[currentAssetId] = .original
                            activePageZoomScale = 1.0
                        }
                    } : nil,
                    onShare: {
                        showDetailsSheet = false
                        prepareAndPresentShare()
                    },
                    onDismiss: { showDetailsSheet = false }
                )
                .presentationDragIndicator(.visible)
            }
        }
        .sheet(isPresented: $showShareSheet, onDismiss: {
            cleanupSharePackage()
        }) {
            if let pkg = sharePackage {
                ShareSheet(
                    items: EsperMediaActivityItemSource.makeActivityItems(
                        rawURL: pkg.rawURL,
                        zipURL: pkg.zipURL,
                        isPhoto: pkg.isPhoto,
                        thumbnail: pkg.thumbnail
                    ),
                    onComplete: {
                        cleanupSharePackage()
                    }
                )
            }
        }
        .alert(
            "Action Failed",
            isPresented: Binding(
                get: { alertMessage != nil },
                set: { if !$0 { alertMessage = nil } }
            )
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(alertMessage ?? "")
        }
    }

    private var topChromeBar: some View {
        let header = GalleryMediaHelpers.formattedHeaderDateTime(for: currentAsset)
        return ZStack(alignment: .top) {
            LinearGradient(
                colors: [.black.opacity(0.65), .clear],
                startPoint: .top,
                endPoint: .bottom
            )
            .frame(height: 110)
            .ignoresSafeArea(edges: .top)
            .allowsHitTesting(false)

            HStack(spacing: 10) {
                Button(action: onClose) {
                    Image(systemName: "chevron.left")
                        .font(.subheadline.weight(.bold))
                        .foregroundColor(.white)
                        .frame(width: 36, height: 36)
                        .background(.ultraThinMaterial, in: Circle())
                }
                .accessibilityLabel("Back to Gallery")

                VStack(alignment: .leading, spacing: 1) {
                    Text(header.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(.white)
                        .lineLimit(1)
                    if let subtitle = header.subtitle {
                        Text(subtitle)
                            .font(.caption2)
                            .foregroundColor(.white.opacity(0.75))
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 8)

                if let report = activeReport {
                    SealBadgeView(
                        report: report,
                        compact: true,
                        isEditedFromVerifiedOriginal: isViewingEditedFromVerifiedOriginal
                    ) {
                        showDetailsSheet = true
                    }
                } else if activeErrorMessage != nil {
                    HStack(spacing: 5) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.caption2)
                            .foregroundColor(.yellow)
                        Text("Unavailable")
                            .font(.caption2.weight(.semibold))
                            .foregroundColor(.white.opacity(0.9))
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(.ultraThinMaterial, in: Capsule())
                } else {
                    HStack(spacing: 6) {
                        ProgressView()
                            .scaleEffect(0.7)
                            .tint(.white)
                        Text("Verifying")
                            .font(.caption2.weight(.semibold))
                            .foregroundColor(.white.opacity(0.85))
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(.ultraThinMaterial, in: Capsule())
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 8)
        }
    }

    private var bottomChromeBar: some View {
        ZStack(alignment: .bottom) {
            LinearGradient(
                colors: [.clear, .black.opacity(0.65)],
                startPoint: .top,
                endPoint: .bottom
            )
            .frame(height: 100)
            .ignoresSafeArea(edges: .bottom)
            .allowsHitTesting(false)

            HStack(spacing: 0) {
                // Share
                Button {
                    prepareAndPresentShare()
                } label: {
                    Group {
                        if isPreparingShare {
                            ProgressView().tint(.white)
                        } else {
                            Image(systemName: "square.and.arrow.up")
                                .font(.system(size: 19, weight: .medium))
                        }
                    }
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .contentShape(Rectangle())
                }
                .disabled(currentAsset == nil || isPreparingShare)
                .accessibilityLabel("Share")

                // Redact (authentic, unredacted Esper photos only)
                if activeCanRedact {
                    Button {
                        let requestedId = currentAssetId
                        ensureFileAvailableThen {
                            guard currentAssetId == requestedId, let url = activeMediaURL else { return }
                            withAnimation(.easeInOut(duration: 0.20)) {
                                redactionTarget = RedactionTarget(
                                    sourceURL: url,
                                    initialImage: activeDisplayImage,
                                    sourceAsset: currentAsset
                                )
                            }
                        }
                    } label: {
                        Image(systemName: "eye.slash")
                            .font(.system(size: 19, weight: .medium))
                            .frame(maxWidth: .infinity, minHeight: 44)
                            .contentShape(Rectangle())
                    }
                    .disabled(currentAsset == nil)
                    .accessibilityLabel("Redact")
                }

                // Markers (already-redacted photos)
                if activeIsPhoto && activeHasRedactions {
                    Button {
                        activeShowRedactionOverlay.toggle()
                    } label: {
                        Image(systemName: activeShowRedactionOverlay ? "square.grid.3x3.fill" : "square.grid.3x3")
                            .font(.system(size: 19, weight: .medium))
                            .frame(maxWidth: .infinity, minHeight: 44)
                            .contentShape(Rectangle())
                    }
                    .accessibilityLabel("Toggle Redaction Markers")
                }

                // Info
                Button {
                    showDetailsSheet = true
                } label: {
                    Image(systemName: "info.circle")
                        .font(.system(size: 19, weight: .medium))
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .contentShape(Rectangle())
                }
                .disabled(activeReport == nil)
                .accessibilityLabel("Verification Details")

                // Delete
                Button(role: .destructive) {
                    deleteCurrentAsset()
                } label: {
                    Group {
                        if isDeleting {
                            ProgressView().tint(.white)
                        } else {
                            Image(systemName: "trash")
                                .font(.system(size: 19, weight: .medium))
                                .foregroundColor(.white)
                        }
                    }
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .contentShape(Rectangle())
                }
                .disabled(currentAsset == nil || isDeleting)
                .accessibilityLabel("Delete")
            }
            .foregroundColor(.white)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(.ultraThinMaterial, in: Capsule())
            .overlay(
                Capsule()
                    .strokeBorder(Color.white.opacity(0.14), lineWidth: 1)
            )
            .padding(.horizontal, 20)
            .padding(.bottom, 12)
        }
    }

    private func ensureFileAvailableThen(_ action: @escaping () -> Void) {
        if let url = activeMediaURL, FileManager.default.fileExists(atPath: url.path) {
            action()
            return
        }
        guard let asset = currentAsset else { return }
        let storage = storageManager
        let album = albumService
        Task { @MainActor in
            do {
                let resolved = try await GalleryMediaHelpers.resolveExistingAssetURL(
                    for: asset,
                    storageManager: storage,
                    albumService: album
                )
                updateCachedMediaURL(resolved, for: asset)
                action()
            } catch {
                alertMessage = error.localizedDescription
            }
        }
    }

    private func prepareAndPresentShare() {
        guard !isPreparingShare, let asset = currentAsset else { return }
        isPreparingShare = true
        cleanupSharePackage()
        let storage = storageManager
        let album = albumService
        let photoFlag = asset.mediaType == .image

        Task { @MainActor in
            do {
                let baseDir = try EsperAlbumService.prepareProtectedImportDirectory()
                let sourceURL: URL
                var tempExportURL: URL? = nil
                if let existing = activeMediaURL, FileManager.default.fileExists(atPath: existing.path) {
                    sourceURL = existing
                } else if isViewingEditedFromVerifiedOriginal {
                    let editedURL = try await album.exportEditedRenderBytes(for: asset)
                    sourceURL = editedURL
                    tempExportURL = editedURL
                } else {
                    sourceURL = try await GalleryMediaHelpers.resolveExistingAssetURL(
                        for: asset,
                        storageManager: storage,
                        albumService: album
                    )
                    updateCachedMediaURL(sourceURL, for: asset)
                }
                defer {
                    if let tempExportURL {
                        EsperAlbumService.cleanupTemporaryImportIfOwned(tempExportURL)
                    }
                }
                let pkg = try await GalleryMediaHelpers.prepareSharePackage(
                    sourceURL: sourceURL,
                    isPhoto: photoFlag,
                    baseDir: baseDir
                )
                self.sharePackage = pkg
                self.isPreparingShare = false
                self.showShareSheet = true
            } catch {
                self.isPreparingShare = false
                self.alertMessage = "Failed to prepare share package: \(error.localizedDescription)"
            }
        }
    }

    private func deleteCurrentAsset() {
        guard !isDeleting, let asset = currentAsset else { return }
        let deletedId = asset.localIdentifier
        let nextId = GalleryMediaHelpers.computeNextAssetId(afterDeleting: deletedId, in: albumService.albumAssets)
        let storage = storageManager
        isDeleting = true

        Task { @MainActor in
            do {
                let confirmed = try await albumService.deleteAssets([asset])
                if confirmed {
                    storage.deleteMaster(forAssetLocalId: deletedId)
                    metadataByAssetId.removeValue(forKey: deletedId)
                    UINotificationFeedbackGenerator().notificationOccurred(.success)
                    onRecentlyDeletedNotice(
                        "Moved to Recently Deleted",
                        "Empty Recently Deleted in Apple Photos to permanently remove it now."
                    )
                    if let nextId = nextId {
                        withAnimation(.easeInOut(duration: 0.22)) {
                            currentAssetId = nextId
                        }
                    } else {
                        onClose()
                    }
                }
            } catch {
                alertMessage = error.localizedDescription
            }
            isDeleting = false
        }
    }

    private func updateCachedMediaURL(_ url: URL, for asset: PHAsset) {
        var entry = metadataByAssetId[asset.localIdentifier] ?? LoadedPageMetadata(
            mediaURL: nil,
            displayImage: nil,
            report: nil,
            isPhoto: asset.mediaType == .image,
            hasRedactions: false,
            errorMessage: nil
        )
        entry.mediaURL = url
        metadataByAssetId[asset.localIdentifier] = entry
    }

    private func cleanupSharePackage() {
        if let dir = sharePackage?.stagingDir {
            try? FileManager.default.removeItem(at: dir)
        }
        sharePackage = nil
    }
}

// MARK: - GalleryMediaPage (Individual Paged Item)

private struct GalleryMediaPage: View {
    let asset: PHAsset
    let isActive: Bool
    let versionMode: EsperPhotoVersionMode
    let refreshToken: UInt64
    let albumService: EsperAlbumService
    let storageManager: EsperStorageManager
    let allowDevTestRoots: Bool
    let isDeveloperMode: Bool
    let showRedactionOverlay: Bool
    let shouldShowDeveloperPanel: Bool
    let externalImportNonce: UInt64
    let isOccludedByExternalViewer: Bool
    let canSwipeUpForInfo: Bool
    let onSingleTap: () -> Void
    let onZoomChanged: (CGFloat) -> Void
    let onDismissDragChanged: (CGSize) -> Void
    let onDismissDragEnded: (CGSize, CGFloat) -> Void
    let onInfoSwipeChanged: (CGFloat) -> Void
    let onInfoSwipeEnded: (CGFloat, CGFloat) -> Void
    let onMetadataUpdated: (String, GalleryPagedViewer.LoadedPageMetadata) -> Void

    @State private var mediaURL: URL?
    @State private var displayImage: UIImage?
    @State private var report: VerificationReport?
    @State private var editedURL: URL?
    @State private var editedImage: UIImage?
    @State private var editedReport: VerificationReport?
    @State private var originalURL: URL?
    @State private var originalImage: UIImage?
    @State private var originalReport: VerificationReport?
    @State private var hasVerifiedOriginal: Bool = false
    @State private var editedBufferTransform: CGAffineTransform = .identity
    @State private var editedBufferNaturalSize: CGSize = CGSize(width: 1920, height: 1080)
    @State private var originalBufferTransform: CGAffineTransform = .identity
    @State private var originalBufferNaturalSize: CGSize = CGSize(width: 1920, height: 1080)
    @State private var ownedTempURLs: [URL] = []
    @State private var isLoading: Bool = false
    @State private var player: AVPlayer?
    @State private var timeObserverToken: Any?
    @State private var observedPlayer: AVPlayer?
    @State private var currentSegment: Int = 1
    @State private var bufferTransform: CGAffineTransform = .identity
    @State private var bufferNaturalSize: CGSize = CGSize(width: 1920, height: 1080)
    @State private var photoExifOrientation: UInt32 = 1
    @State private var photoTileGrid: EsperRedactionTileGrid = .uniform
    @State private var originalPhotoExifOrientation: UInt32 = 1
    @State private var originalPhotoTileGrid: EsperRedactionTileGrid = .uniform
    @State private var previewTask: Task<Void, Never>?
    @State private var errorMessage: String?

    private var isPhoto: Bool {
        asset.mediaType == .image
    }

    private var effectiveMode: EsperPhotoVersionMode {
        hasVerifiedOriginal ? versionMode : .original
    }

    private var isViewingEditedFromVerifiedOriginal: Bool {
        hasVerifiedOriginal && effectiveMode == .edited
    }

    private var summary: EsperVerificationSummary? {
        report.map { EsperVerificationSummary(report: $0) }
    }

    private var activeRedactedUiTiles: Set<Int> {
        guard isPhoto, !isViewingEditedFromVerifiedOriginal, let summary = summary else { return [] }
        let bufTiles = summary.redactionMap.flatMap { $0.redactedTiles.map { Int($0) - 1 } }
        return Set(bufTiles.map {
            EsperTileOrientationMapper.bufferToUiIndex(bufIndex: $0, exifOrientation: photoExifOrientation)
        })
    }

    private var videoDisplayAspectRatio: CGFloat {
        let transformed = CGRect(origin: .zero, size: bufferNaturalSize).applying(bufferTransform)
        let w = abs(transformed.width)
        let h = abs(transformed.height)
        guard w > 1, h > 1 else { return 9.0 / 16.0 }
        return w / h
    }

    var body: some View {
        ZStack {
            if isPhoto {
                if let image = displayImage {
                    ZoomablePhotoScrollView(
                        image: image,
                        redactedTiles: activeRedactedUiTiles,
                        tileGrid: photoTileGrid,
                        showRedactionOverlay: showRedactionOverlay && !activeRedactedUiTiles.isEmpty,
                        isActive: isActive,
                        canSwipeUpForInfo: canSwipeUpForInfo,
                        onSingleTap: onSingleTap,
                        onZoomChanged: onZoomChanged,
                        onDismissDragChanged: onDismissDragChanged,
                        onDismissDragEnded: onDismissDragEnded,
                        onInfoSwipeChanged: onInfoSwipeChanged,
                        onInfoSwipeEnded: onInfoSwipeEnded
                    )
                    .ignoresSafeArea()
                } else if let errorMessage = errorMessage {
                    errorPlaceholder(errorMessage)
                } else {
                    ProgressView()
                        .tint(.white)
                }
            } else {
                if let player = player {
                    ZStack {
                        VideoPlayer(player: player)
                            .aspectRatio(videoDisplayAspectRatio, contentMode: .fit)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                        VideoDismissPanInstaller(
                            canSwipeUpForInfo: canSwipeUpForInfo,
                            onDismissDragChanged: onDismissDragChanged,
                            onDismissDragEnded: onDismissDragEnded,
                            onInfoSwipeChanged: onInfoSwipeChanged,
                            onInfoSwipeEnded: onInfoSwipeEnded
                        )
                    }
                    .contentShape(Rectangle())
                } else if let errorMessage = errorMessage {
                    errorPlaceholder(errorMessage)
                } else {
                    ZStack {
                        if let preview = displayImage {
                            Image(uiImage: preview)
                                .resizable()
                                .scaledToFit()
                                .opacity(0.65)
                        }
                        ProgressView()
                            .tint(.white)
                    }
                }
            }
        }
        .overlay(alignment: .bottom) {
            if shouldShowDeveloperPanel, isActive, let report = report, let summary = summary {
                DeveloperViewerTelemetryPanel(
                    report: report,
                    summary: summary,
                    captureLeaf0s: [],
                    currentSegment: currentSegment,
                    isPhoto: isPhoto,
                    onSelectSegment: { seg in
                        guard !isPhoto else { return }
                        currentSegment = seg
                        player?.seek(
                            to: CMTime(seconds: Double(max(0, seg - 1)), preferredTimescale: 600),
                            toleranceBefore: .zero,
                            toleranceAfter: .zero
                        )
                    }
                )
                .padding(.horizontal, 12)
                .padding(.bottom, hasVerifiedOriginal ? 128 : 76)
            }
        }
        .task(id: "\(asset.localIdentifier)_\(refreshToken)_\(albumService.assetChangeTokens[asset.localIdentifier] ?? 0)") {
            await loadPage()
        }
        .onChange(of: versionMode) { _, newMode in
            guard hasVerifiedOriginal else { return }
            applyVersionMode(newMode)
            onZoomChanged(1.0)
            publishMetadata()
        }
        .onReceive(NotificationCenter.default.publisher(for: .esperTMaxQueueUpgraded)) { _ in
            let targetURL = originalURL ?? mediaURL
            guard isActive, let url = targetURL, FileManager.default.fileExists(atPath: url.path) else { return }
            Task {
                let updated = await EsperCore.verify(at: url, allowTestRoots: allowDevTestRoots, verifyRedacted: true)
                guard !Task.isCancelled else { return }
                if originalURL == url {
                    self.originalReport = updated
                }
                if self.mediaURL == url {
                    self.report = updated
                }
                publishMetadata()
            }
        }
        .onChange(of: isActive) { _, active in
            if active {
                publishMetadata()
                if let existingPlayer = player, timeObserverToken == nil {
                    attachPlayerObserver(to: existingPlayer)
                }
                if report == nil && errorMessage == nil && !isLoading {
                    Task {
                        await loadPage()
                    }
                }
            } else {
                player?.pause()
            }
        }
        .onChange(of: isOccludedByExternalViewer) { _, occluded in
            if occluded {
                player?.pause()
            }
        }
        .onChange(of: externalImportNonce) { _, _ in
            player?.pause()
        }
        .onDisappear {
            previewTask?.cancel()
            previewTask = nil
            detachPlayerObserver()
            player?.pause()
        }
    }

    private func errorPlaceholder(_ message: String) -> some View {
        VStack(spacing: 12) {
            Image(systemName: "exclamationmark.triangle")
                .font(.largeTitle)
                .foregroundColor(.yellow)
            Text(message)
                .foregroundColor(.white)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
        }
    }

    private func publishMetadata() {
        let hasRedactions = !isViewingEditedFromVerifiedOriginal && !(summary?.redactionMap.isEmpty ?? true)
        let meta = GalleryPagedViewer.LoadedPageMetadata(
            editedURL: editedURL,
            editedImage: editedImage,
            editedReport: editedReport,
            originalURL: originalURL,
            originalImage: originalImage,
            originalReport: originalReport,
            hasVerifiedOriginal: hasVerifiedOriginal,
            mediaURL: mediaURL,
            displayImage: displayImage,
            report: report,
            isPhoto: isPhoto,
            hasRedactions: hasRedactions,
            errorMessage: errorMessage
        )
        onMetadataUpdated(asset.localIdentifier, meta)
    }

    private func applyVersionMode(_ target: EsperPhotoVersionMode) {
        if hasVerifiedOriginal && target == .edited {
            self.mediaURL = editedURL
            self.report = editedReport
            if isPhoto {
                self.displayImage = editedImage
                self.photoExifOrientation = 1
                self.photoTileGrid = .uniform
            } else if let url = editedURL {
                self.bufferTransform = editedBufferTransform
                self.bufferNaturalSize = editedBufferNaturalSize
                self.currentSegment = 1
                self.configurePlayer(for: url)
            }
        } else {
            self.mediaURL = originalURL
            self.report = originalReport
            if isPhoto {
                self.displayImage = originalImage
                self.photoExifOrientation = originalPhotoExifOrientation
                self.photoTileGrid = originalPhotoTileGrid
            } else if let url = originalURL {
                self.bufferTransform = originalBufferTransform
                self.bufferNaturalSize = originalBufferNaturalSize
                self.currentSegment = 1
                self.configurePlayer(for: url)
            }
        }
    }

    private func loadPage() async {
        guard !isLoading else { return }
        isLoading = true
        defer { isLoading = false }

        // Clean temp exports from prior reload generation before re-exporting.
        let previousTemps = ownedTempURLs
        ownedTempURLs.removeAll()
        defer {
            for oldURL in previousTemps where !ownedTempURLs.contains(oldURL) {
                EsperAlbumService.cleanupTemporaryImportIfOwned(oldURL)
            }
        }

        // 1. Seed display image immediately from thumbnail cache (0 ms perceived latency).
        if displayImage == nil,
           let cached = albumService.cachedThumbnail(for: asset, targetSize: GalleryMediaHelpers.gridThumbnailTargetSize) {
            displayImage = cached
        }

        // 2. Fetch fast display preview in parallel with master resolution & full decode.
        previewTask?.cancel()
        if isPhoto {
            previewTask = Task { @MainActor in
                if let preview = await albumService.loadDisplayPreview(
                    for: asset,
                    targetSize: GalleryMediaHelpers.displayPreviewTargetSize
                ), !Task.isCancelled {
                    // Only apply preview if full decode hasn't already populated a sharper image.
                    if mediaURL == nil || displayImage == nil {
                        displayImage = preview
                    }
                }
            }
        } else if displayImage == nil {
            previewTask = Task { @MainActor in
                if let preview = await albumService.loadDisplayPreview(
                    for: asset,
                    targetSize: GalleryMediaHelpers.displayPreviewTargetSize
                ), !Task.isCancelled {
                    displayImage = preview
                }
            }
        }

        do {
            let hasEdits = albumService.hasPhotosEdits(for: asset)
            if hasEdits {
                let exportedEditedURL = try await albumService.exportEditedRenderBytes(for: asset)
                guard !Task.isCancelled else {
                    EsperAlbumService.cleanupTemporaryImportIfOwned(exportedEditedURL)
                    return
                }
                ownedTempURLs.append(exportedEditedURL)
                self.editedURL = exportedEditedURL
                self.hasVerifiedOriginal = false
                self.originalURL = nil
                self.originalImage = nil
                self.originalReport = nil
                self.mediaURL = exportedEditedURL

                if isPhoto {
                    self.photoExifOrientation = EsperTileOrientationMapper.exifOrientation(of: exportedEditedURL)
                    self.photoTileGrid = EsperRedactionTileGrid.fromJpeg(at: exportedEditedURL)
                    if let decoded = await GalleryMediaHelpers.decodeImageOffMainThread(at: exportedEditedURL), !Task.isCancelled {
                        self.editedImage = decoded
                        self.displayImage = decoded
                    }
                } else {
                    let geom = await EsperTileOrientationMapper.loadVideoTrackGeometry(at: exportedEditedURL)
                    guard !Task.isCancelled else { return }
                    self.editedBufferTransform = geom.transform
                    self.editedBufferNaturalSize = geom.naturalSize
                    self.bufferTransform = geom.transform
                    self.bufferNaturalSize = geom.naturalSize
                    self.configurePlayer(for: exportedEditedURL)
                }

                publishMetadata()

                let verifiedEditedReport = await EsperCore.verify(
                    at: exportedEditedURL,
                    allowTestRoots: allowDevTestRoots,
                    verifyRedacted: true
                )
                guard !Task.isCancelled else { return }
                self.editedReport = verifiedEditedReport
                self.report = verifiedEditedReport
                self.errorMessage = nil
                publishMetadata()

                // Check untouched original only when edited render is not authentic.
                if verifiedEditedReport.mediaClassification != .authentic {
                    if let resolvedOrigURL = try? await GalleryMediaHelpers.resolveExistingAssetURL(
                        for: asset,
                        storageManager: storageManager,
                        albumService: albumService
                    ) {
                        guard !Task.isCancelled else {
                            EsperAlbumService.cleanupTemporaryImportIfOwned(resolvedOrigURL)
                            return
                        }
                        let origReport = await EsperCore.verify(
                            at: resolvedOrigURL,
                            allowTestRoots: allowDevTestRoots,
                            verifyRedacted: true
                        )
                        guard !Task.isCancelled else {
                            EsperAlbumService.cleanupTemporaryImportIfOwned(resolvedOrigURL)
                            return
                        }
                        let versionState = EsperVersionedMediaState(
                            hasPhotosEdits: true,
                            editedClassification: verifiedEditedReport.mediaClassification,
                            originalClassification: origReport.mediaClassification
                        )
                        if versionState.hasVerifiedEsperOriginal {
                            ownedTempURLs.append(resolvedOrigURL)
                            self.originalURL = resolvedOrigURL
                            self.originalReport = origReport
                            if isPhoto {
                                self.originalPhotoExifOrientation = EsperTileOrientationMapper.exifOrientation(of: resolvedOrigURL)
                                self.originalPhotoTileGrid = EsperRedactionTileGrid.fromJpeg(at: resolvedOrigURL)
                                if let decodedOrig = await GalleryMediaHelpers.decodeImageOffMainThread(at: resolvedOrigURL), !Task.isCancelled {
                                    self.originalImage = decodedOrig
                                }
                            } else {
                                let origGeom = await EsperTileOrientationMapper.loadVideoTrackGeometry(at: resolvedOrigURL)
                                guard !Task.isCancelled else { return }
                                self.originalBufferTransform = origGeom.transform
                                self.originalBufferNaturalSize = origGeom.naturalSize
                            }
                            self.hasVerifiedOriginal = true
                            self.applyVersionMode(versionMode)
                            publishMetadata()
                        } else {
                            EsperAlbumService.cleanupTemporaryImportIfOwned(resolvedOrigURL)
                        }
                    }
                }
                return
            }

            // 3. Unedited asset: resolve local EsperStorage master FIRST to avoid redundant PhotoKit byte copies.
            let resolvedURL = try await GalleryMediaHelpers.resolveExistingAssetURL(
                for: asset,
                storageManager: storageManager,
                albumService: albumService
            )
            guard !Task.isCancelled else { return }
            ownedTempURLs.append(resolvedURL)
            self.editedURL = nil
            self.editedImage = nil
            self.editedReport = nil
            self.hasVerifiedOriginal = false
            self.originalURL = resolvedURL
            self.mediaURL = resolvedURL

            if isPhoto {
                let exif = EsperTileOrientationMapper.exifOrientation(of: resolvedURL)
                let grid = EsperRedactionTileGrid.fromJpeg(at: resolvedURL)
                self.originalPhotoExifOrientation = exif
                self.originalPhotoTileGrid = grid
                self.photoExifOrientation = exif
                self.photoTileGrid = grid
                if let decoded = await GalleryMediaHelpers.decodeImageOffMainThread(at: resolvedURL), !Task.isCancelled {
                    self.originalImage = decoded
                    self.displayImage = decoded
                }
            } else {
                let geom = await EsperTileOrientationMapper.loadVideoTrackGeometry(at: resolvedURL)
                guard !Task.isCancelled else { return }
                self.originalBufferTransform = geom.transform
                self.originalBufferNaturalSize = geom.naturalSize
                self.bufferTransform = geom.transform
                self.bufferNaturalSize = geom.naturalSize
                self.configurePlayer(for: resolvedURL)
            }

            publishMetadata()

            let verifiedReport = await EsperCore.verify(
                at: resolvedURL,
                allowTestRoots: allowDevTestRoots,
                verifyRedacted: true
            )
            guard !Task.isCancelled else { return }
            self.originalReport = verifiedReport
            self.report = verifiedReport
            self.errorMessage = nil
            publishMetadata()
        } catch {
            guard !Task.isCancelled else { return }
            self.errorMessage = error.localizedDescription
            publishMetadata()
        }
    }

    private func configurePlayer(for url: URL) {
        detachPlayerObserver()
        let newPlayer = AVPlayer(url: url)
        self.player = newPlayer
        attachPlayerObserver(to: newPlayer)
    }

    private func attachPlayerObserver(to targetPlayer: AVPlayer) {
        detachPlayerObserver()
        let token = targetPlayer.addPeriodicTimeObserver(
            forInterval: CMTime(seconds: 0.25, preferredTimescale: 600),
            queue: .main
        ) { time in
            let secs = time.seconds
            guard secs.isFinite, secs >= 0 else { return }
            let seg = max(1, Int(floor(secs)) + 1)
            if seg != currentSegment {
                currentSegment = seg
            }
        }
        self.timeObserverToken = token
        self.observedPlayer = targetPlayer
    }

    private func detachPlayerObserver() {
        if let token = timeObserverToken, let p = observedPlayer {
            p.removeTimeObserver(token)
        }
        timeObserverToken = nil
        observedPlayer = nil
    }
}

// MARK: - AssetFullScreenViewer (Standalone Imported Media & Direct Viewer)

/// Full-screen Apple Photos-style viewer for standalone media opened from Files,
/// Share Sheet ("Share → Esper"), Photo Library Upload, or the Dev Mode toast.
public struct AssetFullScreenViewer: View {
    public let asset: PHAsset?
    public let initialURL: URL?
    public let initialAssetLocalId: String?
    public let initialReport: VerificationReport?
    public let initialDisplayName: String?
    public let isPhotoHint: Bool?
    public let hasPhotosEdits: Bool
    public let verifiedOriginalURL: URL?
    public let verifiedOriginalReport: VerificationReport?
    public let albumService: EsperAlbumService
    public let storageManager: EsperStorageManager
    public let allowDevTestRoots: Bool
    public let isDeveloperMode: Bool
    public let captureLeaf0s: [DecodedLeaf0Report]
    public let externalImportNonce: UInt64
    public let onDismiss: () -> Void

    @State private var mediaURL: URL?
    @State private var resolvedAssetLocalId: String?
    @State private var loadedImage: UIImage?
    @State private var report: VerificationReport?
    @State private var versionMode: EsperPhotoVersionMode = .edited
    @State private var editedURL: URL?
    @State private var editedReport: VerificationReport?
    @State private var editedImage: UIImage?
    @State private var originalImage: UIImage?
    @State private var editedPhotoExifOrientation: UInt32 = 1
    @State private var editedPhotoTileGrid: EsperRedactionTileGrid = .uniform
    @State private var originalPhotoExifOrientation: UInt32 = 1
    @State private var originalPhotoTileGrid: EsperRedactionTileGrid = .uniform
    @State private var editedBufferTransform: CGAffineTransform = .identity
    @State private var editedBufferNaturalSize: CGSize = CGSize(width: 1920, height: 1080)
    @State private var originalBufferTransform: CGAffineTransform = .identity
    @State private var originalBufferNaturalSize: CGSize = CGSize(width: 1920, height: 1080)
    @State private var hasActiveRedactionReplacement: Bool = false
    @State private var player: AVPlayer?
    @State private var timeObserverToken: Any?
    @State private var observedPlayer: AVPlayer?
    @State private var currentSegment: Int = 1
    @State private var bufferTransform: CGAffineTransform = .identity
    @State private var bufferNaturalSize: CGSize = CGSize(width: 1920, height: 1080)
    @State private var photoExifOrientation: UInt32 = 1
    @State private var photoTileGrid: EsperRedactionTileGrid = .uniform
    private struct StandaloneRedactionTarget {
        let sourceURL: URL
        let initialImage: UIImage?
    }

    @State private var showRedactionOverlay: Bool = true
    @State private var showDetailsSheet: Bool = false
    @State private var redactionTarget: StandaloneRedactionTarget? = nil
    @State private var showShareSheet: Bool = false
    @State private var sharePackage: PreparedSharePackage?
    @State private var isPreparingShare: Bool = false
    @State private var isSavingToPhotos: Bool = false
    @State private var hasSavedToPhotos: Bool = false
    @State private var saveErrorAlertMessage: String?
    @State private var showPhotosPermissionAlert: Bool = false
    @State private var errorMessage: String?

    @State private var isChromeVisible: Bool = true
    @State private var zoomScale: CGFloat = 1.0
    @State private var dragOffset: CGSize = .zero
    @State private var infoSwipeOffsetY: CGFloat = 0
    @State private var isDraggingDown: Bool = false

    public init(
        asset: PHAsset? = nil,
        initialURL: URL? = nil,
        initialAssetLocalId: String? = nil,
        initialReport: VerificationReport? = nil,
        initialDisplayName: String? = nil,
        isPhotoHint: Bool? = nil,
        hasPhotosEdits: Bool = false,
        verifiedOriginalURL: URL? = nil,
        verifiedOriginalReport: VerificationReport? = nil,
        albumService: EsperAlbumService,
        storageManager: EsperStorageManager,
        allowDevTestRoots: Bool,
        isDeveloperMode: Bool = false,
        captureLeaf0s: [DecodedLeaf0Report] = [],
        externalImportNonce: UInt64 = 0,
        onDismiss: @escaping () -> Void
    ) {
        self.asset = asset
        self.initialURL = initialURL
        self.initialAssetLocalId = initialAssetLocalId
        self.initialReport = initialReport
        self.initialDisplayName = initialDisplayName
        self.isPhotoHint = isPhotoHint
        self.hasPhotosEdits = hasPhotosEdits
        self.verifiedOriginalURL = verifiedOriginalURL
        self.verifiedOriginalReport = verifiedOriginalReport
        self.albumService = albumService
        self.storageManager = storageManager
        self.allowDevTestRoots = allowDevTestRoots
        self.isDeveloperMode = isDeveloperMode
        self.captureLeaf0s = captureLeaf0s
        self.externalImportNonce = externalImportNonce
        self.onDismiss = onDismiss
    }

    private var hasVerifiedOriginal: Bool {
        guard !hasActiveRedactionReplacement,
              hasPhotosEdits,
              verifiedOriginalURL != nil,
              let origClass = verifiedOriginalReport?.mediaClassification else {
            return false
        }
        let editedClass = (editedReport ?? initialReport)?.mediaClassification ?? .incompatible
        return EsperVersionedMediaState(
            hasPhotosEdits: true,
            editedClassification: editedClass,
            originalClassification: origClass
        ).hasVerifiedEsperOriginal
    }

    private var isViewingEditedFromVerifiedOriginal: Bool {
        hasVerifiedOriginal && versionMode == .edited
    }

    private var isPhoto: Bool {
        if let isPhotoHint {
            return isPhotoHint
        }
        if let url = mediaURL ?? initialURL {
            return EsperMediaTypeHelper.isPhotoURL(url)
        }
        return asset?.mediaType == .image
    }

    private var showSaveButton: Bool {
        asset == nil && initialAssetLocalId == nil
    }

    private var summary: EsperVerificationSummary? {
        report.map { EsperVerificationSummary(report: $0, fallbackLeaf0: captureLeaf0s.first) }
    }

    private var activeRedactedUiTiles: Set<Int> {
        guard isPhoto, !isViewingEditedFromVerifiedOriginal, let summary = summary else { return [] }
        let bufTiles = summary.redactionMap.flatMap { $0.redactedTiles.map { Int($0) - 1 } }
        return Set(bufTiles.map {
            EsperTileOrientationMapper.bufferToUiIndex(bufIndex: $0, exifOrientation: photoExifOrientation)
        })
    }

    private var videoDisplayAspectRatio: CGFloat {
        let transformed = CGRect(origin: .zero, size: bufferNaturalSize).applying(bufferTransform)
        let w = abs(transformed.width)
        let h = abs(transformed.height)
        guard w > 1, h > 1 else { return 9.0 / 16.0 }
        return w / h
    }

    private var dragProgress: CGFloat {
        GalleryMediaHelpers.dismissDragProgress(for: dragOffset)
    }

    private var backdropOpacity: Double {
        Double(max(0.0, 1.0 - dragProgress * 1.15))
    }

    private var contentScale: CGFloat {
        max(0.72, 1.0 - dragProgress * 0.28)
    }

    private var canRedact: Bool {
        !isViewingEditedFromVerifiedOriginal
            && isPhoto
            && report?.mediaClassification == .authentic
            && !(report?.isVerifiedRedactedExact ?? false)
    }

    private var isRedactingPhoto: Bool {
        redactionTarget != nil
    }

    private var canSwipeUpForInfo: Bool {
        report != nil && mediaURL != nil && !showDetailsSheet && !isRedactingPhoto
    }

    private var shouldShowChrome: Bool {
        isChromeVisible && !isDraggingDown && zoomScale <= 1.02 && !isRedactingPhoto
    }

    public var body: some View {
        ZStack {
            Color.black
                .opacity(backdropOpacity)
                .ignoresSafeArea()

            // Media Layer
            Group {
                if isPhoto, let uiImage = loadedImage {
                    ZoomablePhotoScrollView(
                        image: uiImage,
                        redactedTiles: activeRedactedUiTiles,
                        tileGrid: photoTileGrid,
                        showRedactionOverlay: showRedactionOverlay && !activeRedactedUiTiles.isEmpty,
                        isActive: true,
                        canSwipeUpForInfo: canSwipeUpForInfo,
                        onSingleTap: {
                            withAnimation(.easeInOut(duration: 0.18)) {
                                isChromeVisible.toggle()
                            }
                        },
                        onZoomChanged: { scale in
                            zoomScale = scale
                        },
                        onDismissDragChanged: { translation in
                            isDraggingDown = true
                            dragOffset = CGSize(
                                width: translation.width * 0.55,
                                height: max(0, translation.height)
                            )
                        },
                        onDismissDragEnded: { translation, velocityY in
                            if GalleryMediaHelpers.shouldCommitDismiss(offset: translation, velocityY: velocityY) {
                                withAnimation(.easeOut(duration: 0.18)) {
                                    dragOffset = CGSize(width: translation.width * 0.55, height: 680)
                                }
                                onDismiss()
                            } else {
                                withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                                    dragOffset = .zero
                                    isDraggingDown = false
                                }
                            }
                        },
                        onInfoSwipeChanged: { translationY in
                            guard canSwipeUpForInfo else { return }
                            infoSwipeOffsetY = CGFloat(
                                EsperViewerVerticalGestureMath.rubberBandUpwardOffset(translationY: Double(translationY))
                            )
                        },
                        onInfoSwipeEnded: { translationY, velocityY in
                            let shouldOpen = canSwipeUpForInfo && EsperViewerVerticalGestureMath.shouldCommitOpenInfo(
                                translationY: Double(translationY),
                                velocityY: Double(velocityY)
                            )
                            withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                                infoSwipeOffsetY = 0
                            }
                            if shouldOpen {
                                UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                showDetailsSheet = true
                            }
                        }
                    )
                    .ignoresSafeArea()
                } else if let player = player {
                    ZStack {
                        VideoPlayer(player: player)
                            .aspectRatio(videoDisplayAspectRatio, contentMode: .fit)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                        VideoDismissPanInstaller(
                            canSwipeUpForInfo: canSwipeUpForInfo,
                            onDismissDragChanged: { translation in
                                isDraggingDown = true
                                dragOffset = CGSize(
                                    width: translation.width * 0.55,
                                    height: max(0, translation.height)
                                )
                            },
                            onDismissDragEnded: { translation, velocityY in
                                if GalleryMediaHelpers.shouldCommitDismiss(offset: translation, velocityY: velocityY) {
                                    withAnimation(.easeOut(duration: 0.18)) {
                                        dragOffset = CGSize(width: translation.width * 0.55, height: 680)
                                    }
                                    onDismiss()
                                } else {
                                    withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                                        dragOffset = .zero
                                        isDraggingDown = false
                                    }
                                }
                            },
                            onInfoSwipeChanged: { translationY in
                                guard canSwipeUpForInfo else { return }
                                infoSwipeOffsetY = CGFloat(
                                    EsperViewerVerticalGestureMath.rubberBandUpwardOffset(translationY: Double(translationY))
                                )
                            },
                            onInfoSwipeEnded: { translationY, velocityY in
                                let shouldOpen = canSwipeUpForInfo && EsperViewerVerticalGestureMath.shouldCommitOpenInfo(
                                    translationY: Double(translationY),
                                    velocityY: Double(velocityY)
                                )
                                withAnimation(.spring(response: 0.28, dampingFraction: 0.85)) {
                                    infoSwipeOffsetY = 0
                                }
                                if shouldOpen {
                                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                    showDetailsSheet = true
                                }
                            }
                        )
                    }
                    .contentShape(Rectangle())
                } else if let errorMessage = errorMessage {
                    VStack(spacing: 12) {
                        Image(systemName: "exclamationmark.triangle")
                            .font(.largeTitle)
                            .foregroundColor(.yellow)
                        Text(errorMessage)
                            .foregroundColor(.white)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ProgressView("Verifying raw Esper media...")
                        .tint(.white)
                        .foregroundColor(.white)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .scaleEffect(contentScale)
            .offset(CGSize(width: dragOffset.width, height: dragOffset.height + infoSwipeOffsetY))
            .allowsHitTesting(!isRedactingPhoto)

            // Chrome Overlay
            if shouldShowChrome {
                VStack(spacing: 0) {
                    topBar
                    Spacer()

                    if isDeveloperMode, let report = report, let summary = summary {
                        DeveloperViewerTelemetryPanel(
                            report: report,
                            summary: summary,
                            captureLeaf0s: captureLeaf0s,
                            currentSegment: currentSegment,
                            isPhoto: isPhoto,
                            onSelectSegment: { seg in
                                guard !isPhoto else { return }
                                currentSegment = seg
                                player?.seek(
                                    to: CMTime(seconds: Double(max(0, seg - 1)), preferredTimescale: 600),
                                    toleranceBefore: .zero,
                                    toleranceAfter: .zero
                                )
                            }
                        )
                        .padding(.horizontal, 12)
                        .padding(.bottom, 10)
                    }

                    if hasVerifiedOriginal {
                        EsperVersionTogglePill(
                            mode: $versionMode
                        )
                        .padding(.bottom, 10)
                        .transition(.opacity.combined(with: .scale(scale: 0.96)))
                    }

                    bottomBar
                }
                .transition(.opacity)
            }

            // Inline Full-Screen Esper Photo Redaction Overlay (no modal popup sheet)
            if let target = redactionTarget {
                PhotoRedactionOverlay(
                    sourceURL: target.sourceURL,
                    initialImage: target.initialImage,
                    sourceAsset: nil,
                    albumService: albumService,
                    storageManager: storageManager,
                    allowDevTestRoots: allowDevTestRoots,
                    onComplete: { newURL, newAssetId, newReport, _ in
                        self.hasActiveRedactionReplacement = true
                        self.mediaURL = newURL
                        if let newAssetId = newAssetId {
                            self.resolvedAssetLocalId = newAssetId
                            self.hasSavedToPhotos = true
                        }
                        self.report = newReport
                        self.currentSegment = 1
                        Task {
                            await self.refreshOrientationMetadata(for: newURL)
                            if let decoded = await GalleryMediaHelpers.decodeImageOffMainThread(at: newURL) {
                                self.loadedImage = decoded
                            }
                        }
                        withAnimation(.easeOut(duration: 0.20)) {
                            self.redactionTarget = nil
                        }
                    },
                    onCancel: {
                        withAnimation(.easeOut(duration: 0.20)) {
                            self.redactionTarget = nil
                        }
                    }
                )
                .transition(.opacity)
                .zIndex(30)
            }
        }
        .preferredColorScheme(.dark)
        .task {
            await loadAndVerify()
        }
        .onChange(of: versionMode) { _, newMode in
            guard hasVerifiedOriginal else { return }
            zoomScale = 1.0
            infoSwipeOffsetY = 0
            applyStandaloneVersionMode(newMode)
        }
        .onReceive(NotificationCenter.default.publisher(for: .esperTMaxQueueUpgraded)) { _ in
            guard let url = mediaURL, FileManager.default.fileExists(atPath: url.path) else { return }
            Task {
                self.report = await EsperCore.verify(
                    at: url,
                    allowTestRoots: allowDevTestRoots,
                    verifyRedacted: true
                )
            }
        }
        .onChange(of: externalImportNonce) { _, _ in
            player?.pause()
            infoSwipeOffsetY = 0
            showDetailsSheet = false
            redactionTarget = nil
            if showShareSheet {
                showShareSheet = false
                cleanupSharePackage()
            }
        }
        .onDisappear {
            detachPlayerObserver()
            player?.pause()
            cleanupSharePackage()
        }
        .sheet(isPresented: $showDetailsSheet) {
            if let report = report, let url = mediaURL {
                VerificationDetailsSheet(
                    report: report,
                    mediaURL: url,
                    isDeveloperMode: isDeveloperMode,
                    captureLeaf0s: captureLeaf0s,
                    isEditedFromVerifiedOriginal: isViewingEditedFromVerifiedOriginal,
                    onViewEsperOriginal: isViewingEditedFromVerifiedOriginal ? {
                        showDetailsSheet = false
                        withAnimation(.easeInOut(duration: 0.16)) {
                            zoomScale = 1.0
                            versionMode = .original
                        }
                    } : nil,
                    onShare: {
                        showDetailsSheet = false
                        prepareAndPresentShare()
                    },
                    onDismiss: { showDetailsSheet = false }
                )
                .presentationDragIndicator(.visible)
            }
        }
        .sheet(isPresented: $showShareSheet, onDismiss: {
            cleanupSharePackage()
        }) {
            if let pkg = sharePackage {
                ShareSheet(
                    items: EsperMediaActivityItemSource.makeActivityItems(
                        rawURL: pkg.rawURL,
                        zipURL: pkg.zipURL,
                        isPhoto: pkg.isPhoto,
                        thumbnail: pkg.thumbnail
                    ),
                    onComplete: {
                        cleanupSharePackage()
                    }
                )
            }
        }
        .alert("Photos Access Needed", isPresented: $showPhotosPermissionAlert) {
            Button("Open Settings") {
                if let url = URL(string: UIApplication.openSettingsURLString) {
                    UIApplication.shared.open(url)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Allow Photos access in iPhone Settings to save this file to your Esper album.")
        }
        .alert(
            "Save Failed",
            isPresented: Binding(
                get: { saveErrorAlertMessage != nil },
                set: { isPresented in
                    if !isPresented {
                        saveErrorAlertMessage = nil
                    }
                }
            )
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(saveErrorAlertMessage ?? "")
        }
    }

    private var topBar: some View {
        let header = asset != nil
            ? GalleryMediaHelpers.formattedHeaderDateTime(for: asset)
            : GalleryMediaHelpers.formattedStandaloneTitle(for: mediaURL ?? initialURL, displayName: initialDisplayName)

        return ZStack(alignment: .top) {
            LinearGradient(
                colors: [.black.opacity(0.65), .clear],
                startPoint: .top,
                endPoint: .bottom
            )
            .frame(height: 110)
            .ignoresSafeArea(edges: .top)
            .allowsHitTesting(false)

            HStack(spacing: 10) {
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.subheadline.weight(.bold))
                        .foregroundColor(.white)
                        .frame(width: 36, height: 36)
                        .background(.ultraThinMaterial, in: Circle())
                }
                .accessibilityLabel("Close")

                VStack(alignment: .leading, spacing: 1) {
                    Text(header.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(.white)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if let subtitle = header.subtitle {
                        Text(subtitle)
                            .font(.caption2)
                            .foregroundColor(.white.opacity(0.75))
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 8)

                if let report = report {
                    SealBadgeView(
                        report: report,
                        compact: true,
                        isEditedFromVerifiedOriginal: isViewingEditedFromVerifiedOriginal
                    ) {
                        showDetailsSheet = true
                    }
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 8)
        }
    }

    private var bottomBar: some View {
        ZStack(alignment: .bottom) {
            LinearGradient(
                colors: [.clear, .black.opacity(0.65)],
                startPoint: .top,
                endPoint: .bottom
            )
            .frame(height: 100)
            .ignoresSafeArea(edges: .bottom)
            .allowsHitTesting(false)

            HStack(spacing: 0) {
                Button {
                    prepareAndPresentShare()
                } label: {
                    VStack(spacing: 4) {
                        if isPreparingShare {
                            ProgressView()
                                .tint(.white)
                                .frame(height: 22)
                        } else {
                            Image(systemName: "square.and.arrow.up")
                                .font(.title3)
                        }
                        Text("Share")
                            .font(.caption2)
                    }
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .contentShape(Rectangle())
                }
                .disabled(mediaURL == nil || isPreparingShare)

                if showSaveButton {
                    Button {
                        saveImportedMediaToPhotos()
                    } label: {
                        VStack(spacing: 4) {
                            if isSavingToPhotos {
                                ProgressView()
                                    .tint(.white)
                                    .frame(height: 22)
                            } else {
                                Image(systemName: hasSavedToPhotos ? "checkmark.circle.fill" : "square.and.arrow.down")
                                    .font(.title3)
                                    .foregroundColor(hasSavedToPhotos ? .green : .white)
                            }
                            Text(hasSavedToPhotos ? "Saved" : (isSavingToPhotos ? "Saving" : "Save"))
                                .font(.caption2)
                                .foregroundColor(hasSavedToPhotos ? .green : .white)
                        }
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .contentShape(Rectangle())
                    }
                    .disabled(mediaURL == nil || isSavingToPhotos || hasSavedToPhotos)
                    .accessibilityLabel(hasSavedToPhotos ? "Saved to Photos" : "Save to Photos")
                }

                if canRedact {
                    Button {
                        guard let url = mediaURL else { return }
                        withAnimation(.easeInOut(duration: 0.20)) {
                            redactionTarget = StandaloneRedactionTarget(
                                sourceURL: url,
                                initialImage: loadedImage
                            )
                        }
                    } label: {
                        VStack(spacing: 4) {
                            Image(systemName: "eye.slash")
                                .font(.title3)
                            Text("Redact")
                                .font(.caption2)
                        }
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .contentShape(Rectangle())
                    }
                    .disabled(mediaURL == nil)
                    .accessibilityLabel("Redact Photo")
                }

                if isPhoto, !isViewingEditedFromVerifiedOriginal, let summary = summary, !summary.redactionMap.isEmpty {
                    Button {
                        showRedactionOverlay.toggle()
                    } label: {
                        VStack(spacing: 4) {
                            Image(systemName: showRedactionOverlay ? "square.grid.3x3.fill" : "square.grid.3x3")
                                .font(.title3)
                            Text("Markers")
                                .font(.caption2)
                        }
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .contentShape(Rectangle())
                    }
                }

                Button {
                    showDetailsSheet = true
                } label: {
                    VStack(spacing: 4) {
                        Image(systemName: "info.circle")
                            .font(.title3)
                        Text("Details")
                            .font(.caption2)
                    }
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .contentShape(Rectangle())
                }
                .disabled(report == nil)
            }
            .foregroundColor(.white)
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(.ultraThinMaterial, in: Capsule())
            .overlay(
                Capsule()
                    .strokeBorder(Color.white.opacity(0.14), lineWidth: 1)
            )
            .padding(.horizontal, 20)
            .padding(.bottom, 12)
        }
    }

    private func saveImportedMediaToPhotos() {
        guard !isSavingToPhotos, !hasSavedToPhotos, let sourceURL = mediaURL else { return }
        isSavingToPhotos = true
        let photoFlag = isPhoto
        let storage = storageManager
        let album = albumService

        Task { @MainActor in
            do {
                let savedId: String
                if photoFlag {
                    savedId = try await album.savePhoto(fileURL: sourceURL)
                } else {
                    let masterURL = try await Task.detached(priority: .userInitiated) {
                        try storage.storeVideoMaster(from: sourceURL)
                    }.value
                    savedId = try await album.saveVideo(fileURL: masterURL)
                    storage.registerMaster(masterURL: masterURL, sessionId: nil, assetLocalId: savedId)
                }
                resolvedAssetLocalId = savedId
                hasSavedToPhotos = true
                isSavingToPhotos = false
                UINotificationFeedbackGenerator().notificationOccurred(.success)
            } catch EsperAlbumError.permissionDenied {
                isSavingToPhotos = false
                showPhotosPermissionAlert = true
            } catch {
                isSavingToPhotos = false
                saveErrorAlertMessage = error.localizedDescription
            }
        }
    }

    private func prepareAndPresentShare() {
        guard !isPreparingShare, let sourceURL = mediaURL else { return }
        let photoFlag = isPhoto
        isPreparingShare = true
        cleanupSharePackage()

        Task { @MainActor in
            do {
                let baseDir = try EsperAlbumService.prepareProtectedImportDirectory()
                let effectiveURL: URL
                if FileManager.default.fileExists(atPath: sourceURL.path) {
                    effectiveURL = sourceURL
                } else if let asset = asset {
                    effectiveURL = try await GalleryMediaHelpers.resolveExistingAssetURL(
                        for: asset,
                        storageManager: storageManager,
                        albumService: albumService
                    )
                    self.mediaURL = effectiveURL
                } else {
                    throw EsperAlbumError.assetNotFound
                }

                let pkg = try await GalleryMediaHelpers.prepareSharePackage(
                    sourceURL: effectiveURL,
                    isPhoto: photoFlag,
                    baseDir: baseDir
                )

                self.sharePackage = pkg
                self.isPreparingShare = false
                self.showShareSheet = true
            } catch {
                self.isPreparingShare = false
                self.errorMessage = "Failed to prepare share package: \(error.localizedDescription)"
            }
        }
    }

    private func cleanupSharePackage() {
        if let dir = sharePackage?.stagingDir {
            try? FileManager.default.removeItem(at: dir)
        }
        sharePackage = nil
    }

    private func refreshOrientationMetadata(for url: URL) async {
        if EsperMediaTypeHelper.isPhotoURL(url) {
            self.photoExifOrientation = EsperTileOrientationMapper.exifOrientation(of: url)
            self.photoTileGrid = EsperRedactionTileGrid.fromJpeg(at: url)
        } else {
            let geom = await EsperTileOrientationMapper.loadVideoTrackGeometry(at: url)
            self.bufferTransform = geom.transform
            self.bufferNaturalSize = geom.naturalSize
        }
    }

    private func applyStandaloneVersionMode(_ target: EsperPhotoVersionMode) {
        if hasVerifiedOriginal && target == .edited {
            self.mediaURL = editedURL ?? initialURL
            self.report = editedReport ?? initialReport
            if isPhoto {
                self.loadedImage = editedImage
                self.photoExifOrientation = editedPhotoExifOrientation
                self.photoTileGrid = editedPhotoTileGrid
            } else if let url = editedURL ?? initialURL {
                self.bufferTransform = editedBufferTransform
                self.bufferNaturalSize = editedBufferNaturalSize
                self.currentSegment = 1
                self.configurePlayer(for: url)
            }
        } else if let origURL = verifiedOriginalURL {
            self.mediaURL = origURL
            self.report = verifiedOriginalReport
            if isPhoto {
                self.loadedImage = originalImage
                self.photoExifOrientation = originalPhotoExifOrientation
                self.photoTileGrid = originalPhotoTileGrid
            } else {
                self.bufferTransform = originalBufferTransform
                self.bufferNaturalSize = originalBufferNaturalSize
                self.currentSegment = 1
                self.configurePlayer(for: origURL)
            }
        }
    }

    private func configurePlayer(for url: URL) {
        detachPlayerObserver()
        let newPlayer = AVPlayer(url: url)
        self.player = newPlayer
        attachPlayerObserver(to: newPlayer)
    }

    private func attachPlayerObserver(to targetPlayer: AVPlayer) {
        detachPlayerObserver()
        let token = targetPlayer.addPeriodicTimeObserver(
            forInterval: CMTime(seconds: 0.25, preferredTimescale: 600),
            queue: .main
        ) { time in
            let secs = time.seconds
            guard secs.isFinite, secs >= 0 else { return }
            let seg = max(1, Int(floor(secs)) + 1)
            if seg != currentSegment {
                currentSegment = seg
            }
        }
        self.timeObserverToken = token
        self.observedPlayer = targetPlayer
    }

    private func detachPlayerObserver() {
        if let token = timeObserverToken, let p = observedPlayer {
            p.removeTimeObserver(token)
        }
        timeObserverToken = nil
        observedPlayer = nil
    }

    private func loadAndVerify() async {
        do {
            if hasPhotosEdits, let initialURL = initialURL {
                // Keep the edited render intact; never overwrite it with the unedited local master.
                self.resolvedAssetLocalId = initialAssetLocalId
                self.editedURL = initialURL
                self.mediaURL = initialURL

                if isPhoto {
                    self.editedPhotoExifOrientation = EsperTileOrientationMapper.exifOrientation(of: initialURL)
                    self.editedPhotoTileGrid = EsperRedactionTileGrid.fromJpeg(at: initialURL)
                    self.photoExifOrientation = self.editedPhotoExifOrientation
                    self.photoTileGrid = self.editedPhotoTileGrid
                    if let decoded = await GalleryMediaHelpers.decodeImageOffMainThread(at: initialURL) {
                        self.editedImage = decoded
                        self.loadedImage = decoded
                    }
                } else {
                    let geom = await EsperTileOrientationMapper.loadVideoTrackGeometry(at: initialURL)
                    self.editedBufferTransform = geom.transform
                    self.editedBufferNaturalSize = geom.naturalSize
                    self.bufferTransform = geom.transform
                    self.bufferNaturalSize = geom.naturalSize
                    self.configurePlayer(for: initialURL)
                }

                let resolvedEditedReport: VerificationReport
                if let initialReport = initialReport {
                    resolvedEditedReport = initialReport
                } else {
                    resolvedEditedReport = await EsperCore.verify(
                        at: initialURL,
                        allowTestRoots: allowDevTestRoots,
                        verifyRedacted: true
                    )
                }
                self.editedReport = resolvedEditedReport
                self.report = resolvedEditedReport

                if let origURL = verifiedOriginalURL,
                   verifiedOriginalReport?.mediaClassification == .authentic {
                    if isPhoto {
                        self.originalPhotoExifOrientation = EsperTileOrientationMapper.exifOrientation(of: origURL)
                        self.originalPhotoTileGrid = EsperRedactionTileGrid.fromJpeg(at: origURL)
                        if let decodedOrig = await GalleryMediaHelpers.decodeImageOffMainThread(at: origURL) {
                            self.originalImage = decodedOrig
                        }
                    } else {
                        let origGeom = await EsperTileOrientationMapper.loadVideoTrackGeometry(at: origURL)
                        self.originalBufferTransform = origGeom.transform
                        self.originalBufferNaturalSize = origGeom.naturalSize
                    }
                }

                self.versionMode = .edited
                if self.hasVerifiedOriginal {
                    self.applyStandaloneVersionMode(.edited)
                }
                return
            }

            let resolvedURL: URL
            if let initialURL = initialURL {
                resolvedURL = storageManager.resolveMasterURL(for: initialURL, assetLocalId: initialAssetLocalId) ?? initialURL
                self.resolvedAssetLocalId = initialAssetLocalId
            } else if let asset = asset {
                self.resolvedAssetLocalId = asset.localIdentifier
                resolvedURL = try await GalleryMediaHelpers.resolveExistingAssetURL(
                    for: asset,
                    storageManager: storageManager,
                    albumService: albumService
                )
            } else {
                return
            }

            self.mediaURL = resolvedURL
            await self.refreshOrientationMetadata(for: resolvedURL)
            if isPhoto {
                if let decoded = await GalleryMediaHelpers.decodeImageOffMainThread(at: resolvedURL) {
                    self.loadedImage = decoded
                }
            } else {
                self.configurePlayer(for: resolvedURL)
            }

            if let initialReport = initialReport {
                self.report = initialReport
            } else {
                self.report = await EsperCore.verify(
                    at: resolvedURL,
                    allowTestRoots: allowDevTestRoots,
                    verifyRedacted: true
                )
            }
        } catch {
            self.errorMessage = error.localizedDescription
        }
    }
}

// MARK: - Developer Telemetry Panel (Unchanged)

private struct DeveloperViewerTelemetryPanel: View {
    let report: VerificationReport
    let summary: EsperVerificationSummary
    let captureLeaf0s: [DecodedLeaf0Report]
    let currentSegment: Int
    let isPhoto: Bool
    let onSelectSegment: (Int) -> Void

    var body: some View {
        let badgeColor = EsperTelemetryFormatters.verdictBadgeColor(verdict: summary.overallVerdict)
        let badgeTitle = EsperTelemetryFormatters.verdictBadgeTitle(verdict: summary.overallVerdict)
        let activeLeaf0 = summary.segmentLeaf0s.first(where: { Int($0.segmentIndex) == currentSegment })?.leaf0
            ?? summary.latestLeaf0
            ?? captureLeaf0s.last

        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text(badgeTitle)
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundColor(badgeColor)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(badgeColor.opacity(0.18), in: Capsule())

                if let l0 = activeLeaf0 {
                    Text("L0:\(l0.cborLen)/128B")
                        .font(.system(size: 8, weight: .bold, design: .monospaced))
                        .foregroundColor(.cyan)
                }

                Spacer(minLength: 0)

                if let l0 = activeLeaf0 {
                    ViewerStatChip(
                        label: "ST",
                        value: EsperTelemetryFormatters.captureStatusShort(l0.captureStatusCode),
                        color: EsperTelemetryFormatters.captureStatusColor(code: l0.captureStatusCode)
                    )
                }
            }

            if let l0 = activeLeaf0 {
                HStack(alignment: .center, spacing: 8) {
                    VStack(alignment: .leading, spacing: 3) {
                        if l0.extId == 0 {
                            Text("Video / Telemetry-Blind Container (ext_id=0)")
                                .font(.system(size: 9, weight: .semibold, design: .monospaced))
                                .foregroundColor(.white.opacity(0.85))
                        } else if l0.extId == 1 {
                            Text("pair:\(l0.lensPair ?? "NONE") \(EsperTelemetryFormatters.formatZoomD10(l0.zoomD10)) • m:\(l0.nMatches ?? 0)(\(l0.epiOkPct ?? 0)%)")
                            Text("p3D:\(EsperTelemetryFormatters.formatBasisPoints(l0.pNonplanarBp)) ctr:\(EsperTelemetryFormatters.formatBasisPoints(l0.centerPNonplanarBp)) σ:\(l0.sigmaPerpUrad ?? 0)µ")
                        } else {
                            Text("TD cov:\(l0.tdValidPct ?? 0)% med:\(l0.tdMedianMm ?? 0)mm")
                            Text("p3D:\(EsperTelemetryFormatters.formatBasisPoints(l0.pNonplanarBp)) ctr:\(EsperTelemetryFormatters.formatBasisPoints(l0.centerPNonplanarBp))")
                        }
                    }
                    .font(.system(size: 9, weight: .semibold, design: .monospaced))
                    .foregroundColor(.white.opacity(0.9))
                    .lineLimit(1)

                    Spacer(minLength: 0)

                    if l0.extId != 0 && l0.tileMap6x4.count == 24 {
                        TileMap6x4GridView(tiles: l0.tileMap6x4, compact: true)
                    }
                }
            }

            HStack(spacing: 6) {
                Text(summary.deviceModel)
                Text(summary.ruleSetId)
                    .foregroundColor(.white.opacity(0.65))
                if let l0 = activeLeaf0 {
                    Text("skew:\(l0.maxSkewUs)µs")
                }
                Spacer(minLength: 0)
            }
            .font(.system(size: 9, weight: .medium, design: .monospaced))
            .foregroundColor(.white.opacity(0.85))
            .lineLimit(1)

            let segments: [EsperSegmentLeaf0Info] = !summary.segmentLeaf0s.isEmpty
                ? summary.segmentLeaf0s
                : captureLeaf0s.enumerated().map { EsperSegmentLeaf0Info(segmentIndex: UInt64($0.offset + 1), leaf0: $0.element) }

            if !segments.isEmpty {
                ScrollView {
                    VStack(spacing: 4) {
                        ForEach(segments) { seg in
                            let isActive = !isPhoto && Int(seg.segmentIndex) == currentSegment
                            Button {
                                onSelectSegment(Int(seg.segmentIndex))
                            } label: {
                                DeveloperSegmentCardRow(segment: seg, isActive: isActive)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(
                                        isActive ? Color.white.opacity(0.14) : Color.white.opacity(0.05),
                                        in: RoundedRectangle(cornerRadius: 8)
                                    )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .frame(maxHeight: isPhoto ? 90 : 150)
            }
        }
        .padding(10)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 14))
        .overlay(
            RoundedRectangle(cornerRadius: 14)
                .strokeBorder(Color.white.opacity(0.18), lineWidth: 1)
        )
    }
}

private struct ViewerStatChip: View {
    let label: String
    let value: String
    let color: Color

    var body: some View {
        HStack(spacing: 2) {
            Text(label)
                .font(.system(size: 8, weight: .bold, design: .monospaced))
                .foregroundColor(.white.opacity(0.6))
            Text(value)
                .font(.system(size: 8, weight: .bold, design: .monospaced))
                .foregroundColor(color)
        }
        .padding(.horizontal, 5)
        .padding(.vertical, 2)
        .background(Color.black.opacity(0.35), in: RoundedRectangle(cornerRadius: 5))
    }
}
