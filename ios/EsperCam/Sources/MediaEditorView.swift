import SwiftUI
import EsperCore
import EsperEditing
import EsperStorage

/// Two-Mode Photo Editor supporting:
/// 1. **Redact Mode (Retains Seal):**
///    - Photo: Interactive 8×8 grid performing lossless in-place DCT-domain wipe via `redactJpegTiles`.
/// 2. **Standard Edit Mode (Drops Seal):**
///    - Photo crop with clear banner: *"Standard edits save a new copy without the Esper seal."*
public struct MediaEditorView: View {
    public enum EditorMode: String, CaseIterable, Identifiable {
        case redact = "Redact (Keeps Seal)"
        case standard = "Standard Edit (Drops Seal)"
        public var id: String { rawValue }
    }

    public let sourceURL: URL
    public let albumService: EsperAlbumService
    public let storageManager: EsperStorageManager?
    public let sourceAssetLocalId: String?
    public let allowDevTestRoots: Bool
    public let onComplete: (URL, String?, VerificationReport?) -> Void
    public let onCancel: () -> Void

    @State private var editorMode: EditorMode = .redact
    @State private var isProcessing: Bool = false
    @State private var errorMessage: String?

    // Redact Mode — Visual 8x8 Grid (UI Display Coords)
    @State private var selectedTiles: Set<Int> = []
    @State private var photoExifOrientation: UInt32 = 1

    // Standard Edit Mode — Photo Crop
    @State private var cropInsetX: Double = 0.0
    @State private var cropInsetY: Double = 0.0

    @State private var photoImage: UIImage?

    private let editingManager = EsperEditingManager()

    public init(
        sourceURL: URL,
        albumService: EsperAlbumService,
        storageManager: EsperStorageManager? = nil,
        sourceAssetLocalId: String? = nil,
        allowDevTestRoots: Bool,
        onComplete: @escaping (URL, String?, VerificationReport?) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.sourceURL = sourceURL
        self.albumService = albumService
        self.storageManager = storageManager
        self.sourceAssetLocalId = sourceAssetLocalId
        self.allowDevTestRoots = allowDevTestRoots
        self.onComplete = onComplete
        self.onCancel = onCancel
    }

    public var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                Picker("Editor Mode", selection: $editorMode) {
                    ForEach(EditorMode.allCases) { mode in
                        Text(mode.rawValue).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .disabled(isProcessing)
                .padding(.horizontal)

                if editorMode == .standard {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundColor(.orange)
                        Text("Standard edits save a new copy without the Esper seal.")
                            .font(.caption.weight(.semibold))
                            .foregroundColor(.primary)
                        Spacer()
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.16), in: RoundedRectangle(cornerRadius: 10))
                    .padding(.horizontal)
                }

                // Photo Preview + Interactive 8x8 Grid (in Redact Mode) or Crop Overlay (in Standard Mode)
                ZStack {
                    Color.black

                    if let uiImage = photoImage {
                        Image(uiImage: uiImage)
                            .resizable()
                            .scaledToFit()
                            .overlay {
                                if editorMode == .redact {
                                    InteractiveRedactionGrid(selectedTiles: $selectedTiles)
                                        .allowsHitTesting(!isProcessing)
                                } else {
                                    StandardCropOverlay(insetX: cropInsetX, insetY: cropInsetY)
                                }
                            }
                    } else {
                        ProgressView()
                            .tint(.white)
                    }

                    if isProcessing {
                        ZStack {
                            Color.black.opacity(0.55)
                            VStack(spacing: 10) {
                                ProgressView()
                                    .tint(.white)
                                Text(editorMode == .redact ? "Redacting & verifying seal…" : "Exporting copy…")
                                    .font(.caption.weight(.semibold))
                                    .foregroundColor(.white)
                            }
                            .padding(16)
                            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12))
                        }
                    }
                }
                .frame(maxHeight: 340)
                .clipShape(RoundedRectangle(cornerRadius: 12))
                .padding(.horizontal)

                // Mode-Specific Controls
                ScrollView {
                    if editorMode == .redact {
                        redactControlsView
                    } else {
                        standardControlsView
                    }
                }
                .disabled(isProcessing)

                if let errorMessage = errorMessage {
                    Text(errorMessage)
                        .font(.caption)
                        .foregroundColor(.red)
                        .padding(.horizontal)
                }
            }
            .padding(.vertical, 8)
            .navigationTitle(editorMode == .redact ? "Redact Photo" : "Standard Edit")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Cancel") {
                        onCancel()
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        Task { await applyAndSave() }
                    } label: {
                        if isProcessing {
                            ProgressView()
                        } else {
                            Text("Save")
                                .fontWeight(.semibold)
                        }
                    }
                    .disabled(isProcessing || !canSave)
                }
            }
            .task {
                await loadMediaMetadata()
            }
        }
    }

    private var canSave: Bool {
        if editorMode == .redact {
            return !selectedTiles.isEmpty
        }
        return true
    }

    // MARK: - Redact Mode Controls

    private var redactControlsView: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Tap tiles on the 8×8 grid above to perform lossless in-place DCT-domain blackout while keeping the Esper seal.")
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack {
                Text("\(selectedTiles.count) of 64 tiles selected")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                if !selectedTiles.isEmpty {
                    Button("Clear Tiles") {
                        selectedTiles.removeAll()
                    }
                    .font(.caption.weight(.semibold))
                }
            }
        }
        .padding(.horizontal)
    }

    // MARK: - Standard Edit Mode Controls

    private var standardControlsView: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Horizontal Crop Margin: \(Int(cropInsetX * 100))%")
                    .font(.caption)
                Slider(value: $cropInsetX, in: 0...0.35)
            }
            VStack(alignment: .leading, spacing: 6) {
                Text("Vertical Crop Margin: \(Int(cropInsetY * 100))%")
                    .font(.caption)
                Slider(value: $cropInsetY, in: 0...0.35)
            }
        }
        .padding(.horizontal)
    }

    // MARK: - Load & Save

    private func loadMediaMetadata() async {
        self.photoImage = UIImage(contentsOfFile: sourceURL.path)
        self.photoExifOrientation = EsperTileOrientationMapper.exifOrientation(of: sourceURL)
    }

    private func applyAndSave() async {
        guard !isProcessing else { return }
        isProcessing = true
        errorMessage = nil

        let persistentDir: URL
        if let paths = try? storageManager?.createSessionPaths() {
            persistentDir = paths.sessionDirectory
        } else {
            persistentDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("EsperEdits-\(UUID().uuidString)", isDirectory: true)
            try? FileManager.default.createDirectory(at: persistentDir, withIntermediateDirectories: true)
        }
        let outURL = persistentDir.appendingPathComponent("edited.jpg")

        do {
            let finalURL: URL
            switch editorMode {
            case .redact:
                let uiIndices = selectedTiles.sorted()
                let bufIndices: [UInt8] = uiIndices.map { uiIdx in
                    let tile = EsperTileOrientationMapper.uiToBufferTile(
                        uiIndex: uiIdx,
                        exifOrientation: photoExifOrientation
                    )
                    return tile.row * 8 + tile.col
                }
                finalURL = try await editingManager.redactPhotoAsync(
                    sourceURL: sourceURL,
                    wipedTiles: bufIndices,
                    outputURL: outURL
                )

            case .standard:
                let rect = CGRect(
                    x: cropInsetX,
                    y: cropInsetY,
                    width: max(0.1, 1.0 - 2.0 * cropInsetX),
                    height: max(0.1, 1.0 - 2.0 * cropInsetY)
                )
                finalURL = try await editingManager.standardCropPhotoAsync(
                    sourceURL: sourceURL,
                    normalizedRect: rect,
                    outputURL: outURL
                )
            }

            // Save to Esper album using raw Data for photos (Detail #4) & register edited master
            let signedData = try Data(contentsOf: finalURL)
            let savedAssetId = try? await albumService.savePhoto(signedData: signedData)
            storageManager?.registerMaster(masterURL: finalURL, assetLocalId: savedAssetId)

            let report = await EsperCore.verify(
                at: finalURL,
                allowTestRoots: allowDevTestRoots,
                verifyRedacted: true
            )
            isProcessing = false
            onComplete(finalURL, savedAssetId, report)
        } catch {
            isProcessing = false
            errorMessage = error.localizedDescription
        }
    }
}

private struct InteractiveRedactionGrid: View {
    @Binding var selectedTiles: Set<Int>

    var body: some View {
        GeometryReader { geo in
            let tileW = geo.size.width / 8.0
            let tileH = geo.size.height / 8.0

            VStack(spacing: 0) {
                ForEach(0..<8, id: \.self) { row in
                    HStack(spacing: 0) {
                        ForEach(0..<8, id: \.self) { col in
                            let idx = row * 8 + col
                            let isSelected = selectedTiles.contains(idx)
                            Rectangle()
                                .fill(isSelected ? Color.black.opacity(0.75) : Color.clear)
                                .overlay(
                                    Rectangle()
                                        .strokeBorder(
                                            isSelected ? Color.purple : Color.white.opacity(0.28),
                                            lineWidth: isSelected ? 1.5 : 0.5
                                        )
                                )
                                .frame(width: tileW, height: tileH)
                                .contentShape(Rectangle())
                                .onTapGesture {
                                    if isSelected {
                                        selectedTiles.remove(idx)
                                    } else {
                                        selectedTiles.insert(idx)
                                    }
                                }
                        }
                    }
                }
            }
        }
    }
}

private struct StandardCropOverlay: View {
    let insetX: Double
    let insetY: Double

    var body: some View {
        GeometryReader { geo in
            let x = geo.size.width * insetX
            let y = geo.size.height * insetY
            let w = max(10, geo.size.width * (1.0 - 2.0 * insetX))
            let h = max(10, geo.size.height * (1.0 - 2.0 * insetY))

            Rectangle()
                .strokeBorder(Color.yellow, lineWidth: 2)
                .frame(width: w, height: h)
                .position(x: x + w / 2.0, y: y + h / 2.0)
        }
        .allowsHitTesting(false)
    }
}
