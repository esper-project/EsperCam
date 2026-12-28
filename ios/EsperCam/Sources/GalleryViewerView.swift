import SwiftUI
import Photos
import AVFoundation
import AVKit
import EsperCore
import EsperStorage
import EsperEditing

/// In-app gallery grid backed by the `Esper` Photos album + `EsperStorage` masters,
/// with a full-screen viewer featuring the top-right Seal Badge, Redaction markers, and Two-Mode Editor.
public struct GalleryViewerView: View {
    @ObservedObject public var albumService: EsperAlbumService
    public let storageManager: EsperStorageManager
    public let allowDevTestRoots: Bool
    public let isDeveloperMode: Bool
    public let onDismiss: () -> Void

    @State private var selectedAsset: PHAsset?

    private let columns = [
        GridItem(.flexible(), spacing: 3),
        GridItem(.flexible(), spacing: 3),
        GridItem(.flexible(), spacing: 3)
    ]

    public init(
        albumService: EsperAlbumService,
        storageManager: EsperStorageManager,
        allowDevTestRoots: Bool,
        isDeveloperMode: Bool = false,
        onDismiss: @escaping () -> Void
    ) {
        self.albumService = albumService
        self.storageManager = storageManager
        self.allowDevTestRoots = allowDevTestRoots
        self.isDeveloperMode = isDeveloperMode
        self.onDismiss = onDismiss
    }

    public var body: some View {
        NavigationStack {
            Group {
                if albumService.albumAssets.isEmpty {
                    VStack(spacing: 14) {
                        Image(systemName: "photo.on.rectangle.angled")
                            .font(.system(size: 48))
                            .foregroundStyle(.secondary)
                        Text("No Esper Captures Yet")
                            .font(.headline)
                        Text("Photos and videos you capture in Esper are automatically saved to the Esper album in Photos.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 32)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVGrid(columns: columns, spacing: 3) {
                            ForEach(albumService.albumAssets, id: \.localIdentifier) { asset in
                                Button {
                                    selectedAsset = asset
                                } label: {
                                    GalleryGridCell(asset: asset, albumService: albumService)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(.top, 2)
                    }
                }
            }
            .navigationTitle("Esper Gallery")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done", action: onDismiss)
                        .fontWeight(.semibold)
                }
            }
            .task {
                _ = await albumService.ensureAuthorization()
                await albumService.refreshAlbum()
            }
            .fullScreenCover(item: $selectedAsset) { asset in
                AssetFullScreenViewer(
                    asset: asset,
                    albumService: albumService,
                    storageManager: storageManager,
                    allowDevTestRoots: allowDevTestRoots,
                    isDeveloperMode: isDeveloperMode,
                    onDismiss: { selectedAsset = nil }
                )
            }
        }
    }
}

extension PHAsset: @retroactive Identifiable {
    public var id: String { localIdentifier }
}

private struct GalleryGridCell: View {
    let asset: PHAsset
    let albumService: EsperAlbumService
    @State private var thumbnail: UIImage?

    var body: some View {
        Color.clear
            .aspectRatio(1, contentMode: .fit)
            .overlay {
                if let thumbnail = thumbnail {
                    Image(uiImage: thumbnail)
                        .resizable()
                        .scaledToFill()
                } else {
                    Color(.secondarySystemBackground)
                }
            }
            .overlay(alignment: .bottomTrailing) {
                if asset.mediaType == .video {
                    HStack(spacing: 3) {
                        Image(systemName: "video.fill")
                        Text(formatDuration(asset.duration))
                    }
                    .font(.caption2.weight(.semibold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3)
                    .background(.black.opacity(0.65), in: Capsule())
                    .padding(5)
                }
            }
            .clipped()
            .contentShape(Rectangle())
            .task(id: asset.localIdentifier) {
                thumbnail = await albumService.loadThumbnail(for: asset, targetSize: CGSize(width: 240, height: 240))
            }
    }

    private func formatDuration(_ seconds: TimeInterval) -> String {
        let total = max(0, Int(seconds.rounded()))
        return String(format: "%d:%02d", total / 60, total % 60)
    }
}

/// Full-screen viewer for an Esper asset, displaying the top-right Seal Badge,
/// aspect-fitted media with interactive controls, redaction markers, Details sheet, Share sheet, and Two-Mode Editor.
public struct AssetFullScreenViewer: View {
    public let asset: PHAsset?
    public let initialURL: URL?
    public let initialAssetLocalId: String?
    public let initialReport: VerificationReport?
    public let albumService: EsperAlbumService
    public let storageManager: EsperStorageManager
    public let allowDevTestRoots: Bool
    public let isDeveloperMode: Bool
    public let captureLeaf0s: [DecodedLeaf0Report]
    public let onDismiss: () -> Void

    @State private var mediaURL: URL?
    @State private var resolvedAssetLocalId: String?
    @State private var report: VerificationReport?
    @State private var player: AVPlayer?
    @State private var timeObserverToken: Any?
    @State private var observedPlayer: AVPlayer?
    @State private var currentSegment: Int = 1
    @State private var bufferTransform: CGAffineTransform = .identity
    @State private var bufferNaturalSize: CGSize = CGSize(width: 1920, height: 1080)
    @State private var photoExifOrientation: UInt32 = 1
    @State private var showRedactionOverlay: Bool = true
    @State private var showDetailsSheet: Bool = false
    @State private var showEditorSheet: Bool = false
    private struct PreparedSharePackage {
        let rawURL: URL
        let zipURL: URL
        let stagingDir: URL
        let isPhoto: Bool
        let thumbnail: UIImage?
    }

    @State private var showShareSheet: Bool = false
    @State private var sharePackage: PreparedSharePackage? = nil
    @State private var isPreparingShare: Bool = false
    @State private var isSavingToPhotos: Bool = false
    @State private var hasSavedToPhotos: Bool = false
    @State private var saveErrorAlertMessage: String? = nil
    @State private var showPhotosPermissionAlert: Bool = false
    @State private var errorMessage: String?

    public init(
        asset: PHAsset? = nil,
        initialURL: URL? = nil,
        initialAssetLocalId: String? = nil,
        initialReport: VerificationReport? = nil,
        albumService: EsperAlbumService,
        storageManager: EsperStorageManager,
        allowDevTestRoots: Bool,
        isDeveloperMode: Bool = false,
        captureLeaf0s: [DecodedLeaf0Report] = [],
        onDismiss: @escaping () -> Void
    ) {
        self.asset = asset
        self.initialURL = initialURL
        self.initialAssetLocalId = initialAssetLocalId
        self.initialReport = initialReport
        self.albumService = albumService
        self.storageManager = storageManager
        self.allowDevTestRoots = allowDevTestRoots
        self.isDeveloperMode = isDeveloperMode
        self.captureLeaf0s = captureLeaf0s
        self.onDismiss = onDismiss
    }

    private var isPhoto: Bool {
        if let url = mediaURL {
            let ext = url.pathExtension.lowercased()
            return ext == "jpg" || ext == "jpeg"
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
        guard isPhoto, let summary = summary else { return [] }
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

    public var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            VStack(spacing: 10) {
                // Top Bar (Close + Seal Badge)
                HStack(alignment: .center) {
                    Button(action: onDismiss) {
                        Image(systemName: "xmark")
                            .font(.headline.weight(.semibold))
                            .foregroundColor(.white)
                            .padding(10)
                            .background(.ultraThinMaterial, in: Circle())
                    }

                    Spacer()

                    if let report = report {
                        SealBadgeView(report: report) {
                            showDetailsSheet = true
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)

                // Structured Aspect-Fitted Media Viewport (never zoomed/covered by HUD)
                Group {
                    if let url = mediaURL {
                        if isPhoto, let uiImage = UIImage(contentsOfFile: url.path) {
                            Image(uiImage: uiImage)
                                .resizable()
                                .scaledToFit()
                                .overlay {
                                    if showRedactionOverlay && !activeRedactedUiTiles.isEmpty {
                                        RedactionTileOverlayView(redactedTileIndices: activeRedactedUiTiles, oneBased: false)
                                    }
                                }
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        } else if let player = player {
                            VideoPlayer(player: player)
                                .aspectRatio(videoDisplayAspectRatio, contentMode: .fit)
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        }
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

                // Inline Zero-Click Developer Telemetry Panel (Layer 1 Leaf 0 Metrics & Per-Segment)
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
                }

                // Bottom Action Bar
                HStack(spacing: 22) {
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
                        }
                        .disabled(mediaURL == nil || isSavingToPhotos || hasSavedToPhotos)
                        .accessibilityLabel(hasSavedToPhotos ? "Saved to Photos" : "Save to Photos")
                    }

                    if isPhoto {
                        Button {
                            showEditorSheet = true
                        } label: {
                            VStack(spacing: 4) {
                                Image(systemName: "slider.horizontal.3")
                                    .font(.title3)
                                Text("Edit")
                                    .font(.caption2)
                            }
                        }
                        .disabled(mediaURL == nil)
                    }

                    if isPhoto, let summary = summary, !summary.redactionMap.isEmpty {
                        Button {
                            showRedactionOverlay.toggle()
                        } label: {
                            VStack(spacing: 4) {
                                Image(systemName: showRedactionOverlay ? "eye.slash.fill" : "eye.slash")
                                    .font(.title3)
                                Text("Markers")
                                    .font(.caption2)
                            }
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
                    }
                    .disabled(report == nil)
                }
                .foregroundColor(.white)
                .padding(.horizontal, 22)
                .padding(.vertical, 12)
                .background(.ultraThinMaterial, in: Capsule())
                .padding(.bottom, 12)
            }
        }
        .task {
            await loadAndVerify()
        }
        .onReceive(NotificationCenter.default.publisher(for: .esperTMaxQueueUpgraded)) { _ in
            guard let url = mediaURL else { return }
            Task {
                self.report = await EsperCore.verify(
                    at: url,
                    allowTestRoots: allowDevTestRoots,
                    verifyRedacted: true
                )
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
                    onShare: {
                        showDetailsSheet = false
                        prepareAndPresentShare()
                    },
                    onDismiss: { showDetailsSheet = false }
                )
            }
        }
        .sheet(isPresented: $showEditorSheet) {
            if isPhoto, let url = mediaURL {
                MediaEditorView(
                    sourceURL: url,
                    albumService: albumService,
                    storageManager: storageManager,
                    sourceAssetLocalId: resolvedAssetLocalId ?? asset?.localIdentifier ?? initialAssetLocalId,
                    allowDevTestRoots: allowDevTestRoots,
                    onComplete: { newURL, newAssetId, newReport in
                        self.mediaURL = newURL
                        if let newAssetId = newAssetId {
                            self.resolvedAssetLocalId = newAssetId
                        }
                        self.report = newReport
                        self.currentSegment = 1
                        Task {
                            await self.refreshOrientationMetadata(for: newURL)
                        }
                        self.showEditorSheet = false
                    },
                    onCancel: { showEditorSheet = false }
                )
            }
        }
        .sheet(isPresented: $showShareSheet, onDismiss: {
            cleanupSharePackage()
        }) {
            if let pkg = sharePackage {
                ShareSheet(
                    items: [
                        EsperMediaActivityItemSource(
                            rawURL: pkg.rawURL,
                            zipURL: pkg.zipURL,
                            isPhoto: pkg.isPhoto,
                            thumbnail: pkg.thumbnail
                        )
                    ],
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
                let feedback = UINotificationFeedbackGenerator()
                feedback.notificationOccurred(.success)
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
                let pkg = try await Task.detached(priority: .userInitiated) { () -> PreparedSharePackage in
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
                    if photoFlag {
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
                        isPhoto: photoFlag,
                        thumbnail: thumbnail
                    )
                }.value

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
        let ext = url.pathExtension.lowercased()
        if ext == "jpg" || ext == "jpeg" {
            self.photoExifOrientation = EsperTileOrientationMapper.exifOrientation(of: url)
        } else {
            let geom = await EsperTileOrientationMapper.loadVideoTrackGeometry(at: url)
            self.bufferTransform = geom.transform
            self.bufferNaturalSize = geom.naturalSize
        }
    }

    private func configurePlayer(for url: URL) {
        detachPlayerObserver()
        let newPlayer = AVPlayer(url: url)
        let token = newPlayer.addPeriodicTimeObserver(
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
        self.observedPlayer = newPlayer
        self.player = newPlayer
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
            let resolvedURL: URL
            if let initialURL = initialURL {
                resolvedURL = storageManager.resolveMasterURL(for: initialURL, assetLocalId: initialAssetLocalId) ?? initialURL
                self.resolvedAssetLocalId = initialAssetLocalId
            } else if let asset = asset {
                self.resolvedAssetLocalId = asset.localIdentifier
                let rawExport = try? await albumService.exportRawBytes(for: asset)
                if let master = storageManager.resolveMasterURL(for: rawExport, assetLocalId: asset.localIdentifier) {
                    resolvedURL = master
                } else if let exported = rawExport {
                    resolvedURL = exported
                } else {
                    resolvedURL = try await albumService.exportRawBytes(for: asset)
                }
            } else {
                return
            }

            self.mediaURL = resolvedURL
            await self.refreshOrientationMetadata(for: resolvedURL)
            if !isPhoto {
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
            // Row 1: Layer 1 Verdict + Rule Set + Leaf 0 Size + Status Chip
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

            // Row 2: Layer 1 Raw Telemetry Summary + Compact 6x4 Tile Grid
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

            // Row 3: Model, Rule Set, Window Skew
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

            // Per-Segment Leaf 0 Breakdown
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
