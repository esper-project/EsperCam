import SwiftUI
import AVFoundation
import AVKit
import EsperCore
import EsperEditing
import EsperStorage

/// Two-Mode Editor supporting:
/// 1. **Redact Mode (Retains Seal):**
///    - Video: Per-1-second-segment tile & 50 ms audio slice selection (`Blur` or `Erase`, `Mute` / `Beep 984.375 Hz`).
///    - Photo: Interactive 8×8 grid performing lossless in-place DCT-domain wipe via `redactJpegTiles`.
/// 2. **Standard Edit Mode (Drops Seal):**
///    - Video trim or Photo crop with clear banner: *"Standard edits save a new copy without the Esper seal."*
public struct MediaEditorView: View {
    public enum EditorMode: String, CaseIterable, Identifiable {
        case redact = "Redact (Keeps Seal)"
        case standard = "Standard Edit (Drops Seal)"
        public var id: String { rawValue }
    }

    public enum AudioSliceSelection: String, CaseIterable {
        case keep = "Keep"
        case mute = "Mute"
        case beep = "Beep"
    }

    public let sourceURL: URL
    public let isPhoto: Bool
    public let albumService: EsperAlbumService
    public let storageManager: EsperStorageManager?
    public let sourceAssetLocalId: String?
    public let allowDevTestRoots: Bool
    public let onComplete: (URL, String?, VerificationReport?) -> Void
    public let onCancel: () -> Void

    @State private var editorMode: EditorMode = .redact
    @State private var isProcessing: Bool = false
    @State private var errorMessage: String?

    // Redact Mode — Per-Segment Visual 8x8 Grid & 50ms Audio Bar (UI Display Coords)
    @State private var tilesBySegment: [Int: Set<Int>] = [:]
    @State private var audioSlicesBySegment: [Int: [AudioSliceSelection]] = [:]
    @State private var redactionStyle: RedactionStyle = .blur

    // Redact Mode — Video Segment Navigation
    @State private var totalSegments: Int = 1
    @State private var selectedSegment: Int = 1
    @State private var activeAudioTool: AudioSliceSelection = .mute

    // Orientation mapping metadata for UI <-> raw buffer/MCU coordinates
    @State private var bufferTransform: CGAffineTransform = .identity
    @State private var bufferNaturalSize: CGSize = CGSize(width: 1920, height: 1080)
    @State private var photoExifOrientation: UInt32 = 1

    // Standard Edit Mode — Trim & Crop
    @State private var videoDuration: Double = 1.0
    @State private var trimStart: Double = 0.0
    @State private var trimEnd: Double = 1.0
    @State private var cropInsetX: Double = 0.0
    @State private var cropInsetY: Double = 0.0

    @State private var player: AVPlayer?
    @State private var photoImage: UIImage?

    private let editingManager = EsperEditingManager()

    public init(
        sourceURL: URL,
        isPhoto: Bool,
        albumService: EsperAlbumService,
        storageManager: EsperStorageManager? = nil,
        sourceAssetLocalId: String? = nil,
        allowDevTestRoots: Bool,
        onComplete: @escaping (URL, String?, VerificationReport?) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.sourceURL = sourceURL
        self.isPhoto = isPhoto
        self.albumService = albumService
        self.storageManager = storageManager
        self.sourceAssetLocalId = sourceAssetLocalId
        self.allowDevTestRoots = allowDevTestRoots
        self.onComplete = onComplete
        self.onCancel = onCancel
    }

    private var activeSegmentKey: Int {
        isPhoto ? 1 : selectedSegment
    }

    private var activeTilesBinding: Binding<Set<Int>> {
        let key = activeSegmentKey
        return Binding(
            get: { tilesBySegment[key] ?? [] },
            set: { newVal in
                if newVal.isEmpty {
                    tilesBySegment.removeValue(forKey: key)
                } else {
                    tilesBySegment[key] = newVal
                }
            }
        )
    }

    private var currentSegmentTiles: Set<Int> {
        tilesBySegment[activeSegmentKey] ?? []
    }

    private var currentAudioSlices: [AudioSliceSelection] {
        audioSlicesBySegment[selectedSegment] ?? Array(repeating: .keep, count: 20)
    }

    private var editedSegmentCount: Int {
        var segments = Set(tilesBySegment.filter { !$0.value.isEmpty }.keys)
        for (seg, slices) in audioSlicesBySegment where slices.contains(where: { $0 != .keep }) {
            segments.insert(seg)
        }
        return segments.count
    }

    private var videoDisplayAspectRatio: CGFloat {
        let transformed = CGRect(origin: .zero, size: bufferNaturalSize).applying(bufferTransform)
        let w = abs(transformed.width)
        let h = abs(transformed.height)
        guard w > 1, h > 1 else { return 9.0 / 16.0 }
        return w / h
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

                // Media Preview + Interactive 8x8 Grid (in Redact Mode) or Crop Overlay (in Standard Photo)
                ZStack {
                    Color.black

                    if isPhoto, let uiImage = photoImage {
                        Image(uiImage: uiImage)
                            .resizable()
                            .scaledToFit()
                            .overlay {
                                if editorMode == .redact {
                                    InteractiveRedactionGrid(selectedTiles: activeTilesBinding, style: .erase)
                                        .allowsHitTesting(!isProcessing)
                                } else {
                                    StandardCropOverlay(insetX: cropInsetX, insetY: cropInsetY)
                                }
                            }
                    } else if let player = player {
                        VideoPlayer(player: player)
                            .aspectRatio(videoDisplayAspectRatio, contentMode: .fit)
                            .overlay {
                                if editorMode == .redact {
                                    InteractiveRedactionGrid(selectedTiles: activeTilesBinding, style: redactionStyle)
                                        .allowsHitTesting(!isProcessing)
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
            .navigationTitle(editorMode == .redact ? "Redact Media" : "Standard Edit")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Cancel") {
                        player?.pause()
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
            .onDisappear {
                player?.pause()
            }
        }
    }

    private var canSave: Bool {
        if editorMode == .redact {
            if isPhoto {
                return !currentSegmentTiles.isEmpty
            } else {
                return editedSegmentCount > 0
            }
        }
        return true
    }

    // MARK: - Redact Mode Controls

    private var redactControlsView: some View {
        VStack(alignment: .leading, spacing: 14) {
            if !isPhoto {
                // 1. Style Picker (Blur vs Erase)
                HStack {
                    Text("Tile Style")
                        .font(.subheadline.weight(.medium))
                    Spacer()
                    Picker("Style", selection: $redactionStyle) {
                        ForEach(RedactionStyle.allCases, id: \.self) { style in
                            Text(style.rawValue).tag(style)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 170)
                }

                // 2. 1-Second Segment Timeline (supports independent per-segment tile/audio edits)
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("1s Segments (\(editedSegmentCount) edited)")
                            .font(.subheadline.weight(.medium))
                        Spacer()
                        Text("Editing seg \(selectedSegment)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 6) {
                            ForEach(1...totalSegments, id: \.self) { seg in
                                let hasVisual = !(tilesBySegment[seg]?.isEmpty ?? true)
                                let hasAudio = audioSlicesBySegment[seg]?.contains(where: { $0 != .keep }) ?? false
                                Button {
                                    selectedSegment = seg
                                    let targetTime = CMTime(seconds: Double(seg - 1), preferredTimescale: 600)
                                    player?.seek(to: targetTime, toleranceBefore: .zero, toleranceAfter: .zero)
                                } label: {
                                    VStack(spacing: 3) {
                                        Text("\(seg - 1)s")
                                            .font(.caption.monospacedDigit().weight(.semibold))
                                        HStack(spacing: 3) {
                                            Circle()
                                                .fill(hasVisual ? Color.purple : Color.clear)
                                                .frame(width: 5, height: 5)
                                            Circle()
                                                .fill(hasAudio ? Color.orange : Color.clear)
                                                .frame(width: 5, height: 5)
                                        }
                                    }
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 6)
                                    .background(
                                        selectedSegment == seg ? Color.accentColor : Color(.secondarySystemBackground),
                                        in: RoundedRectangle(cornerRadius: 8)
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 8)
                                            .strokeBorder(
                                                (hasVisual || hasAudio) && selectedSegment != seg
                                                    ? Color.purple.opacity(0.65)
                                                    : Color.clear,
                                                lineWidth: 1
                                            )
                                    )
                                    .foregroundColor(selectedSegment == seg ? .white : .primary)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }

                // 3. Bottom Audio Bar (20 x 50 ms slices = 1 second for selected segment)
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Text("Audio Bar (Seg \(selectedSegment) • 50 ms)")
                            .font(.subheadline.weight(.medium))
                        Spacer()
                        Picker("Audio Action", selection: $activeAudioTool) {
                            Text("Mute").tag(AudioSliceSelection.mute)
                            Text("Beep 984Hz").tag(AudioSliceSelection.beep)
                            Text("Keep").tag(AudioSliceSelection.keep)
                        }
                        .pickerStyle(.segmented)
                        .frame(width: 210)
                    }

                    let slices = currentAudioSlices
                    HStack(spacing: 3) {
                        ForEach(0..<20, id: \.self) { idx in
                            let sliceState = slices[idx]
                            Button {
                                var updated = audioSlicesBySegment[selectedSegment] ?? Array(repeating: .keep, count: 20)
                                updated[idx] = (sliceState == activeAudioTool) ? .keep : activeAudioTool
                                if updated.contains(where: { $0 != .keep }) {
                                    audioSlicesBySegment[selectedSegment] = updated
                                } else {
                                    audioSlicesBySegment.removeValue(forKey: selectedSegment)
                                }
                            } label: {
                                RoundedRectangle(cornerRadius: 3)
                                    .fill(colorForAudioSlice(sliceState))
                                    .frame(height: 28)
                                    .overlay(
                                        Text("\(idx)")
                                            .font(.system(size: 8, weight: .bold, design: .monospaced))
                                            .foregroundColor(sliceState == .keep ? .secondary : .white)
                                    )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            } else {
                Text("Tap tiles on the 8×8 grid above to perform lossless in-place DCT-domain blackout while keeping the Esper seal.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            HStack {
                Text(isPhoto
                     ? "\(currentSegmentTiles.count) of 64 tiles selected"
                     : "\(currentSegmentTiles.count) tiles in Seg \(selectedSegment) • \(editedSegmentCount) segment(s) total")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                if !currentSegmentTiles.isEmpty {
                    Button(isPhoto ? "Clear Tiles" : "Clear Segment Tiles") {
                        tilesBySegment.removeValue(forKey: activeSegmentKey)
                    }
                    .font(.caption.weight(.semibold))
                }
            }
        }
        .padding(.horizontal)
    }

    private func colorForAudioSlice(_ selection: AudioSliceSelection) -> Color {
        switch selection {
        case .keep: return Color(.tertiarySystemFill)
        case .mute: return .red
        case .beep: return .orange
        }
    }

    // MARK: - Standard Edit Mode Controls

    private var standardControlsView: some View {
        VStack(alignment: .leading, spacing: 14) {
            if isPhoto {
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
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Trim Start: \(String(format: "%.1fs", trimStart))")
                        .font(.caption)
                    Slider(value: $trimStart, in: 0...max(0.1, trimEnd - 0.2))
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text("Trim End: \(String(format: "%.1fs", trimEnd))")
                        .font(.caption)
                    Slider(value: $trimEnd, in: min(videoDuration, trimStart + 0.2)...max(0.5, videoDuration))
                }
            }
        }
        .padding(.horizontal)
    }

    // MARK: - Load & Save

    private func loadMediaMetadata() async {
        if isPhoto {
            self.photoImage = UIImage(contentsOfFile: sourceURL.path)
            self.photoExifOrientation = EsperTileOrientationMapper.exifOrientation(of: sourceURL)
        } else {
            self.player = AVPlayer(url: sourceURL)
            let geom = await EsperTileOrientationMapper.loadVideoTrackGeometry(at: sourceURL)
            self.bufferTransform = geom.transform
            self.bufferNaturalSize = geom.naturalSize

            let asset = AVURLAsset(url: sourceURL)
            let moofCount = EsperTileOrientationMapper.fmp4SegmentCount(at: sourceURL)
            if let dur = try? await asset.load(.duration) {
                let secs = max(1.0, CMTimeGetSeconds(dur))
                self.videoDuration = secs
                self.trimEnd = secs
                self.totalSegments = max(1, moofCount > 0 ? moofCount : Int(ceil(secs)))
            } else {
                self.totalSegments = max(1, moofCount)
            }
        }
    }

    private func applyAndSave() async {
        guard !isProcessing else { return }
        player?.pause()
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
        let ext = isPhoto ? "jpg" : "mp4"
        let outURL = persistentDir.appendingPathComponent("edited.\(ext)")

        do {
            let finalURL: URL
            switch editorMode {
            case .redact:
                if isPhoto {
                    let uiIndices = currentSegmentTiles.sorted()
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
                } else {
                    let editedSegs = Set(tilesBySegment.keys).union(audioSlicesBySegment.keys).sorted()
                    let specs: [VideoSegmentRedactionSpec] = editedSegs.compactMap { seg in
                        let uiTiles = tilesBySegment[seg] ?? []
                        let mappedTiles = uiTiles.sorted().map { uiIdx in
                            EsperTileOrientationMapper.uiToBufferTile(
                                uiIndex: uiIdx,
                                transform: bufferTransform,
                                bufferSize: bufferNaturalSize
                            )
                        }
                        let slices = audioSlicesBySegment[seg] ?? []
                        let sliceActions: [AudioRedactionSlice] = slices.enumerated().compactMap { idx, sel in
                            switch sel {
                            case .keep: return nil
                            case .mute: return AudioRedactionSlice(sliceIndex: UInt8(idx), action: .mute)
                            case .beep: return AudioRedactionSlice(sliceIndex: UInt8(idx), action: .beep)
                            }
                        }
                        if mappedTiles.isEmpty && sliceActions.isEmpty { return nil }
                        return VideoSegmentRedactionSpec(
                            segmentIndex: UInt32(seg),
                            tiles: mappedTiles,
                            audioActions: sliceActions
                        )
                    }
                    finalURL = try await editingManager.redactVideoSegmentsAsync(
                        sourceURL: sourceURL,
                        segments: specs,
                        style: redactionStyle,
                        outputURL: outURL
                    )
                }

            case .standard:
                if isPhoto {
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
                } else {
                    finalURL = try await editingManager.standardTrimVideo(
                        sourceURL: sourceURL,
                        startSeconds: trimStart,
                        endSeconds: trimEnd,
                        outputURL: outURL
                    )
                }
            }

            // Save to Esper album using raw Data for photos (Detail #4) & register edited master
            var savedAssetId: String? = nil
            if isPhoto {
                let signedData = try Data(contentsOf: finalURL)
                savedAssetId = try? await albumService.savePhoto(signedData: signedData)
            } else {
                savedAssetId = try? await albumService.saveVideo(fileURL: finalURL)
            }
            storageManager?.registerMaster(masterURL: finalURL, assetLocalId: savedAssetId)

            let report = await EsperCore.verify(
                at: finalURL,
                allowTestRoots: allowDevTestRoots,
                verifyRedacted: true,
                decoder: EsperVideoFrameDecoder()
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
    let style: RedactionStyle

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
                                .fill(isSelected ? (style == .erase ? Color.black.opacity(0.75) : Color.purple.opacity(0.45)) : Color.clear)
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
