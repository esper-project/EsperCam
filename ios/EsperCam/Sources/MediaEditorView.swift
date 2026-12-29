import SwiftUI
import Photos
import UIKit
import EsperCore
import EsperEditing
import EsperStorage

/// Seamless full-screen inline Esper photo redaction overlay (Apple Photos style).
/// Performs lossless in-place DCT-domain 8×8 tile blackout while preserving the Esper seal.
/// Supports tap-to-toggle, drag-to-paint/erase, single-stroke Undo, undoable Reset, and
/// non-revertible Save as New Copy / Replace Original for Gallery photos.
public struct PhotoRedactionOverlay: View {
    public let sourceURL: URL
    public let initialImage: UIImage?
    public let sourceAsset: PHAsset?
    public let albumService: EsperAlbumService
    public let storageManager: EsperStorageManager
    public let allowDevTestRoots: Bool
    public let onComplete: (_ newURL: URL, _ newAssetId: String?, _ newReport: VerificationReport?, _ replacedOriginalId: String?) -> Void
    public let onCancel: () -> Void

    @State private var brush = EsperRedactionBrushState()
    @State private var photoImage: UIImage?
    @State private var photoExifOrientation: UInt32 = 1
    @State private var photoTileGrid: EsperRedactionTileGrid = .uniform
    @State private var isProcessing: Bool = false
    @State private var showSaveDialog: Bool = false
    @State private var errorMessage: String?

    private let editingManager = EsperEditingManager()

    public init(
        sourceURL: URL,
        initialImage: UIImage? = nil,
        sourceAsset: PHAsset? = nil,
        albumService: EsperAlbumService,
        storageManager: EsperStorageManager,
        allowDevTestRoots: Bool,
        onComplete: @escaping (_ newURL: URL, _ newAssetId: String?, _ newReport: VerificationReport?, _ replacedOriginalId: String?) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.sourceURL = sourceURL
        self.initialImage = initialImage
        self.sourceAsset = sourceAsset
        self.albumService = albumService
        self.storageManager = storageManager
        self.allowDevTestRoots = allowDevTestRoots
        self.onComplete = onComplete
        self.onCancel = onCancel
        self._photoImage = State(initialValue: initialImage)
    }

    public var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            VStack(spacing: 0) {
                topBar

                // Full-size photo canvas pinned strictly to aspect-fit image bounds
                ZStack {
                    if let uiImage = photoImage {
                        Image(uiImage: uiImage)
                            .resizable()
                            .scaledToFit()
                            .overlay {
                                InteractiveRedactionGrid(
                                    brush: $brush,
                                    tileGrid: photoTileGrid,
                                    isEnabled: !isProcessing
                                )
                            }
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else {
                        ProgressView()
                            .tint(.white)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                }
                .padding(.horizontal, 0)
                .padding(.vertical, 8)

                bottomBar
            }

            if isProcessing {
                ZStack {
                    Color.black.opacity(0.45)
                        .ignoresSafeArea()
                    VStack(spacing: 12) {
                        ProgressView()
                            .tint(.white)
                            .scaleEffect(1.1)
                        Text("Redacting & sealing…")
                            .font(.subheadline.weight(.medium))
                            .foregroundColor(.white)
                    }
                    .padding(.horizontal, 26)
                    .padding(.vertical, 20)
                    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 18, style: .continuous)
                            .strokeBorder(Color.white.opacity(0.14), lineWidth: 1)
                    )
                }
                .transition(.opacity)
            }
        }
        .preferredColorScheme(.dark)
        .task {
            photoExifOrientation = EsperTileOrientationMapper.exifOrientation(of: sourceURL)
            photoTileGrid = EsperRedactionTileGrid.fromJpeg(at: sourceURL)
            if photoImage == nil {
                let url = sourceURL
                let decoded = await Task.detached(priority: .userInitiated) { () -> UIImage? in
                    guard let img = UIImage(contentsOfFile: url.path) else { return nil }
                    return img.preparingForDisplay() ?? img
                }.value
                photoImage = decoded
            }
        }
        .confirmationDialog(
            "Save Redacted Photo",
            isPresented: $showSaveDialog,
            titleVisibility: .visible
        ) {
            Button("Save as New Copy") {
                Task { await applyAndSave(replaceOriginal: false) }
            }
            Button("Replace Original", role: .destructive) {
                Task { await applyAndSave(replaceOriginal: true) }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Redacted areas are permanently wiped and cannot be restored from the new photo. Your Esper seal stays intact.")
        }
        .alert(
            "Redaction Failed",
            isPresented: Binding(
                get: { errorMessage != nil },
                set: { if !$0 { errorMessage = nil } }
            )
        ) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(errorMessage ?? "")
        }
    }

    // MARK: - Top & Bottom Bars

    private var topBar: some View {
        ZStack {
            VStack(spacing: 1) {
                Text("Redact")
                    .font(.subheadline.weight(.bold))
                    .foregroundColor(.white)
                Text(brush.selectedTiles.isEmpty ? "Tap or drag to hide" : "\(brush.selectedTiles.count) of 64 tiles")
                    .font(.caption2)
                    .monospacedDigit()
                    .foregroundColor(.white.opacity(0.68))
            }

            HStack {
                Button(action: onCancel) {
                    Text("Cancel")
                        .font(.subheadline.weight(.medium))
                        .foregroundColor(.white)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 7)
                        .background(.ultraThinMaterial, in: Capsule())
                        .overlay(
                            Capsule()
                                .strokeBorder(Color.white.opacity(0.14), lineWidth: 1)
                        )
                }
                .disabled(isProcessing)

                Spacer()

                Button {
                    withAnimation(.easeInOut(duration: 0.16)) {
                        brush.reset()
                    }
                    UISelectionFeedbackGenerator().selectionChanged()
                } label: {
                    Text("Reset")
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(.red)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 7)
                        .background(Color.red.opacity(0.18), in: Capsule())
                        .overlay(
                            Capsule()
                                .strokeBorder(Color.red.opacity(0.4), lineWidth: 1)
                        )
                }
                .opacity(brush.canReset ? 1.0 : 0.0)
                .disabled(!brush.canReset || isProcessing)
                .accessibilityHidden(!brush.canReset)
            }
        }
        .padding(.horizontal, 14)
        .padding(.top, 8)
        .padding(.bottom, 6)
    }

    private var bottomBar: some View {
        HStack(spacing: 12) {
            Button {
                withAnimation(.easeInOut(duration: 0.14)) {
                    brush.undo()
                }
                UISelectionFeedbackGenerator().selectionChanged()
            } label: {
                Image(systemName: "arrow.uturn.backward")
                    .font(.subheadline.weight(.semibold))
                    .foregroundColor(.white.opacity(brush.canUndo ? 1.0 : 0.35))
                    .frame(width: 40, height: 40)
                    .background(.ultraThinMaterial, in: Circle())
                    .overlay(
                        Circle()
                            .strokeBorder(Color.white.opacity(0.14), lineWidth: 1)
                    )
            }
            .disabled(!brush.canUndo || isProcessing)
            .accessibilityLabel("Undo")

            Spacer(minLength: 4)

            HStack(spacing: 5) {
                Image(systemName: "checkmark.seal.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundColor(.green)
                Text("Keeps Esper seal")
                    .font(.caption.weight(.semibold))
                    .foregroundColor(.white.opacity(0.92))
                    .lineLimit(1)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(.ultraThinMaterial, in: Capsule())
            .overlay(
                Capsule()
                    .strokeBorder(Color.white.opacity(0.14), lineWidth: 1)
            )

            Spacer(minLength: 4)

            Button {
                if sourceAsset != nil {
                    showSaveDialog = true
                } else {
                    Task { await applyAndSave(replaceOriginal: false) }
                }
            } label: {
                Text("Save")
                    .font(.subheadline.weight(.bold))
                    .foregroundColor(canSave ? .black : .white.opacity(0.4))
                    .padding(.horizontal, 18)
                    .padding(.vertical, 10)
                    .background(
                        canSave ? Color.yellow : Color.white.opacity(0.12),
                        in: Capsule()
                    )
            }
            .disabled(!canSave || isProcessing)
            .accessibilityLabel("Save Redacted Photo")
        }
        .padding(.horizontal, 16)
        .padding(.top, 8)
        .padding(.bottom, 14)
    }

    private var canSave: Bool {
        !brush.selectedTiles.isEmpty
    }

    // MARK: - Lossless Redaction & Save Flow

    private func applyAndSave(replaceOriginal: Bool) async {
        guard !isProcessing, !brush.selectedTiles.isEmpty else { return }
        isProcessing = true
        errorMessage = nil

        do {
            let uiIndices = brush.selectedTiles.sorted()
            let orientation = photoExifOrientation
            let bufIndices: [UInt8] = uiIndices.map { uiIdx in
                let tile = EsperTileOrientationMapper.uiToBufferTile(
                    uiIndex: uiIdx,
                    exifOrientation: orientation
                )
                return tile.row * 8 + tile.col
            }

            let tempDir = try EsperAlbumService.prepareProtectedImportDirectory()
            let tempOutURL = tempDir.appendingPathComponent("redact_\(UUID().uuidString).jpg")
            defer {
                try? FileManager.default.removeItem(at: tempOutURL)
            }

            _ = try await editingManager.redactPhotoAsync(
                sourceURL: sourceURL,
                wipedTiles: bufIndices,
                outputURL: tempOutURL
            )

            let redactedData = try Data(contentsOf: tempOutURL)
            let masterURL = try storageManager.storePhotoMaster(data: redactedData)
            let savedAssetId = try await albumService.savePhoto(fileURL: masterURL)
            storageManager.registerMaster(
                masterURL: masterURL,
                sessionId: nil,
                assetLocalId: savedAssetId
            )

            let report = await EsperCore.verify(
                at: masterURL,
                allowTestRoots: allowDevTestRoots,
                verifyRedacted: true
            )

            var replacedOriginalId: String? = nil
            if replaceOriginal, let originalAsset = sourceAsset {
                do {
                    let confirmed = try await albumService.deleteAssets([originalAsset])
                    if confirmed {
                        storageManager.deleteMaster(forAssetLocalId: originalAsset.localIdentifier)
                        replacedOriginalId = originalAsset.localIdentifier
                    }
                } catch {
                    // The redacted photo is already saved; complete without throwing so retries cannot create duplicates.
                    replacedOriginalId = nil
                }
            }

            UINotificationFeedbackGenerator().notificationOccurred(.success)
            isProcessing = false
            onComplete(masterURL, savedAssetId, report, replacedOriginalId)
        } catch EsperAlbumError.permissionDenied {
            isProcessing = false
            errorMessage = "Allow Photos access in iPhone Settings to save redacted photos to your Esper album."
        } catch {
            isProcessing = false
            errorMessage = error.localizedDescription
        }
    }
}

// MARK: - Interactive 8×8 Redaction Grid (Tap + Drag Paint / Erase)

private struct InteractiveRedactionGrid: View {
    @Binding var brush: EsperRedactionBrushState
    let tileGrid: EsperRedactionTileGrid
    let isEnabled: Bool
    @State private var isDragging: Bool = false

    var body: some View {
        GeometryReader { geo in
            let width = max(1, geo.size.width)
            let height = max(1, geo.size.height)

            let regions = EsperRedactionRegionGeometry.regions(for: brush.selectedTiles, grid: tileGrid)
            let lineInset: CGFloat = 0.75

            Canvas { context, size in
                guard size.width > 1, size.height > 1 else { return }

                // Subtle unselected 8×8 MCU-aligned grid guide underneath selected regions
                var guidePath = Path()
                for i in 1..<8 {
                    let x = tileGrid.colBreaks[i] * size.width
                    guidePath.move(to: CGPoint(x: x, y: 0))
                    guidePath.addLine(to: CGPoint(x: x, y: size.height))
                    let y = tileGrid.rowBreaks[i] * size.height
                    guidePath.move(to: CGPoint(x: 0, y: y))
                    guidePath.addLine(to: CGPoint(x: size.width, y: y))
                }
                guidePath.addRect(CGRect(origin: .zero, size: size).insetBy(dx: 0.25, dy: 0.25))
                context.stroke(guidePath, with: .color(Color.white.opacity(0.20)), lineWidth: 0.5)

                // Option 1 selected regions: dark fill + 45° white hatch + merged outer perimeter (no moving pill)
                for region in regions {
                    var clipPath = Path()
                    var minX = size.width
                    var maxX: CGFloat = 0
                    var minY = size.height
                    var maxY: CGFloat = 0

                    for idx in region.tiles {
                        let tileRect = tileGrid.tileRect(for: idx, in: size)
                        clipPath.addRect(tileRect)
                        minX = min(minX, tileRect.minX)
                        maxX = max(maxX, tileRect.maxX)
                        minY = min(minY, tileRect.minY)
                        maxY = max(maxY, tileRect.maxY)
                    }

                    context.fill(clipPath, with: .color(Color.black.opacity(0.90)))

                    let span = max(maxX - minX, maxY - minY) + 24.0
                    context.drawLayer { layer in
                        layer.clip(to: clipPath)
                        var hatchPath = Path()
                        var offset: CGFloat = -span
                        while offset <= (maxX - minX) + span {
                            hatchPath.move(to: CGPoint(x: minX + offset, y: maxY + 12.0))
                            hatchPath.addLine(to: CGPoint(x: minX + offset + span, y: maxY + 12.0 - span))
                            offset += 11.0
                        }
                        layer.stroke(hatchPath, with: .color(Color.white.opacity(0.11)), lineWidth: 1.0)
                    }

                    var perimeterPath = Path()
                    for edge in region.outerEdges {
                        let p1 = tileGrid.point(for: edge.start, in: size)
                        let p2 = tileGrid.point(for: edge.end, in: size)
                        let x1 = min(max(p1.x, lineInset), size.width - lineInset)
                        let y1 = min(max(p1.y, lineInset), size.height - lineInset)
                        let x2 = min(max(p2.x, lineInset), size.width - lineInset)
                        let y2 = min(max(p2.y, lineInset), size.height - lineInset)
                        perimeterPath.move(to: CGPoint(x: x1, y: y1))
                        perimeterPath.addLine(to: CGPoint(x: x2, y: y2))
                    }
                    context.stroke(
                        perimeterPath,
                        with: .color(Color.white.opacity(0.62)),
                        style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round)
                    )
                }
            }
            .contentShape(Rectangle())
            .gesture(
                DragGesture(minimumDistance: 0, coordinateSpace: .local)
                    .onChanged { value in
                        guard isEnabled else { return }
                        guard value.location.x >= 0, value.location.x < width,
                              value.location.y >= 0, value.location.y < height else {
                            return
                        }
                        let idx = tileGrid.tileIndex(
                            atNormalizedX: value.location.x / width,
                            y: value.location.y / height
                        )

                        if !isDragging {
                            isDragging = true
                            if brush.beginStroke(at: idx) {
                                UISelectionFeedbackGenerator().selectionChanged()
                            }
                        } else if brush.continueStroke(at: idx) {
                            UISelectionFeedbackGenerator().selectionChanged()
                        }
                    }
                    .onEnded { _ in
                        isDragging = false
                        brush.endStroke()
                    }
            )
        }
    }
}
