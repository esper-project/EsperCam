import AVFoundation
import SwiftUI
import UIKit

struct ContentView: View {
    @StateObject private var engine = LabCaptureEngine()
    @State private var showGallerySheet = false
    @State private var showChecklist = true
    @State private var shareItem: IdentifiableURL?
    @State private var isExporting = false

    var body: some View {
        VStack(spacing: 8) {
            topModeAndHudBar

            ZStack(alignment: .bottom) {
                CameraPreviewView(engine: engine)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12)
                            .stroke(Color.white.opacity(0.18), lineWidth: 1)
                    )

                if showChecklist && !engine.experimentPreset.checklist.isEmpty {
                    checklistOverlay
                        .padding(10)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            controlsPanel
            bottomActionBar
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color.black.ignoresSafeArea())
        .sheet(isPresented: $showGallerySheet) {
            SessionGalleryView(engine: engine)
        }
        .sheet(item: $shareItem) { item in
            ShareSheetView(url: item.url)
        }
    }

    private var topModeAndHudBar: some View {
        VStack(spacing: 6) {
            Picker("Mode", selection: $engine.captureMode) {
                ForEach(CaptureModeTab.allCases) { mode in
                    Text(mode.shortTitle).tag(mode)
                }
            }
            .pickerStyle(.segmented)

            HStack(spacing: 10) {
                let skewValid = engine.liveStreamReady && engine.livePairSkewUs >= 0
                hudBadge(
                    "Skew",
                    skewValid ? "\(engine.livePairSkewUs) us" : "--",
                    good: skewValid && engine.livePairSkewUs <= 1000
                )
                hudBadge("GDC", "P:\(engine.livePrimaryGdc ? "ON" : "OFF") S:\(engine.liveShadowGdc ? "ON" : "OFF")", good: engine.livePrimaryGdc == engine.liveShadowGdc)
                hudBadge("Exp", "\(engine.liveExposureUs) us", good: true)
                hudBadge("IMU", String(format: "%.2f r/s", engine.liveImuRotRps), good: engine.liveImuRotRps < 0.25)
                Spacer()
                Text("\(engine.savedBundles.count) shots")
                    .font(.caption.monospacedDigit().bold())
                    .foregroundColor(.yellow)
            }
        }
    }

    private func hudBadge(_ title: String, _ val: String, good: Bool) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(title)
                .font(.system(size: 9, weight: .semibold))
                .foregroundColor(.gray)
            Text(val)
                .font(.system(size: 11, design: .monospaced).bold())
                .foregroundColor(good ? .green : .orange)
        }
    }

    private var checklistOverlay: some View {
        let list = engine.experimentPreset.checklist
        let idx = min(max(0, engine.checklistIndex), max(0, list.count - 1))
        let step = list[idx]

        return HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("\(engine.experimentPreset.shortTitle) • Step \(idx + 1)/\(list.count)")
                    .font(.caption2.bold())
                    .foregroundColor(.yellow)
                Text(step.title)
                    .font(.caption.bold())
                    .foregroundColor(.white)
                    .lineLimit(2)
            }
            Spacer()
            Button("Next") {
                engine.advanceChecklist()
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(10)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 10))
    }

    private var controlsPanel: some View {
        VStack(spacing: 6) {
            HStack(spacing: 8) {
                Picker("Experiment", selection: $engine.experimentPreset) {
                    ForEach(ExperimentPreset.allCases) { exp in
                        Text(exp.pickerLabel).tag(exp)
                    }
                }
                .pickerStyle(.segmented)

                Button {
                    showChecklist.toggle()
                } label: {
                    Image(systemName: showChecklist ? "checklist" : "checklist.unchecked")
                        .padding(6)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            HStack(spacing: 8) {
                menuPicker("Scene", selection: $engine.sceneClass, label: engine.sceneClass.rawValue)
                menuPicker("Dist", selection: $engine.distanceTag, label: engine.distanceTag.rawValue)
                menuPicker("Tilt", selection: $engine.tiltTag, label: engine.tiltTag.label)
                menuPicker("Hold", selection: $engine.holdMode, label: engine.holdMode.rawValue)
            }

            if engine.captureMode == .rearDualCam {
                HStack(spacing: 8) {
                    Picker("Zoom", selection: $engine.zoomOption) {
                        ForEach(ZoomOption.allCases) { z in
                            Text(z.label).tag(z)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(maxWidth: 165)

                    Toggle("GDC", isOn: $engine.gdcRequested)
                        .toggleStyle(.button)
                        .controlSize(.small)
                    Toggle("8xBurst", isOn: $engine.enableShortShutterBurst)
                        .toggleStyle(.button)
                        .controlSize(.small)
                    Toggle("Motion", isOn: $engine.enableMicroMotion)
                        .toggleStyle(.button)
                        .controlSize(.small)
                }
            }
            Text(engine.liveStatusMessage)
                .font(.caption2)
                .foregroundColor(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .lineLimit(1)
        }
    }

    private func menuPicker<T: CaseIterable & Identifiable & Hashable & RawRepresentable>(
        _ title: String,
        selection: Binding<T>,
        label: String
    ) -> some View where T.AllCases: RandomAccessCollection {
        Menu {
            ForEach(T.allCases) { item in
                Button(String(describing: item.rawValue)) {
                    selection.wrappedValue = item
                }
            }
        } label: {
            VStack(alignment: .leading, spacing: 1) {
                Text(title).font(.system(size: 9)).foregroundColor(.gray)
                Text(label).font(.caption2.bold()).lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .background(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
        }
    }

    private var bottomActionBar: some View {
        HStack {
            Button {
                showGallerySheet = true
            } label: {
                VStack(spacing: 2) {
                    Image(systemName: "photo.stack")
                        .font(.title3)
                    Text("Shots (\(engine.savedBundles.count))")
                        .font(.caption2)
                }
                .frame(width: 72, height: 48)
            }
            .buttonStyle(.bordered)

            Spacer()

            Button {
                engine.triggerCapture()
            } label: {
                ZStack {
                    Circle()
                        .strokeBorder(Color.white.opacity(engine.liveStreamReady ? 1.0 : 0.4), lineWidth: 3)
                        .frame(width: 68, height: 68)
                    if engine.isCapturing {
                        ProgressView()
                    } else {
                        Circle()
                            .fill(Color.white.opacity(engine.liveStreamReady ? 1.0 : 0.4))
                            .frame(width: 56, height: 56)
                    }
                }
            }
            .disabled(engine.isCapturing || !engine.liveStreamReady)

            Spacer()

            Button {
                guard !isExporting else { return }
                isExporting = true
                Task {
                    let url = await engine.exportSessionZipAsync()
                    isExporting = false
                    if let url {
                        shareItem = IdentifiableURL(url: url)
                    }
                }
            } label: {
                VStack(spacing: 2) {
                    if isExporting {
                        ProgressView()
                            .tint(.white)
                    } else {
                        Image(systemName: "square.and.arrow.up")
                            .font(.title3)
                    }
                    Text(isExporting ? "Zipping..." : "Export ZIP")
                        .font(.caption2)
                }
                .frame(width: 78, height: 48)
            }
            .buttonStyle(.borderedProminent)
            .disabled(engine.savedBundles.isEmpty || engine.isCapturing || isExporting)
        }
        .padding(.bottom, 4)
    }
}

private final class PreviewHostingView: UIView {
    override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
    var previewLayer: AVCaptureVideoPreviewLayer {
        // swiftlint:disable:next force_cast
        layer as! AVCaptureVideoPreviewLayer
    }
}

private struct CameraPreviewView: UIViewRepresentable {
    let engine: LabCaptureEngine

    func makeUIView(context: Context) -> PreviewHostingView {
        let view = PreviewHostingView()
        engine.attachPreviewLayer(view.previewLayer)
        return view
    }

    func updateUIView(_ uiView: PreviewHostingView, context: Context) {}
}

private struct SessionGalleryView: View {
    @ObservedObject var engine: LabCaptureEngine
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                ForEach(engine.savedBundles) { item in
                    HStack(spacing: 12) {
                        if let uiImg = UIImage(contentsOfFile: item.previewURL.path) {
                            Image(uiImage: uiImg)
                                .resizable()
                                .aspectRatio(contentMode: .fill)
                                .frame(width: 64, height: 64)
                                .clipShape(RoundedRectangle(cornerRadius: 8))
                        }
                        VStack(alignment: .leading, spacing: 3) {
                            Text("\(item.sceneClass) • \(item.distanceLabel)")
                                .font(.subheadline.bold())
                            Text("\(item.experimentId) | \(item.captureMode) | \(Double(item.zoomD10)/10.0, specifier: "%.1f")x")
                                .font(.caption)
                                .foregroundColor(.secondary)
                            Text("skew=\(item.pairSkewUs)us, burst=\(item.burstCount), GDC=\(item.primaryGdcEnabled ? "ON" : "OFF")")
                                .font(.caption2.monospacedDigit())
                                .foregroundColor(.secondary)
                        }
                    }
                    .swipeActions {
                        Button("Delete", role: .destructive) {
                            engine.deleteBundle(id: item.id)
                        }
                    }
                }
            }
            .navigationTitle(engine.sessionName)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Clear All", role: .destructive) {
                        engine.clearSession()
                    }
                    .disabled(engine.savedBundles.isEmpty)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}

private struct IdentifiableURL: Identifiable {
    let id = UUID()
    let url: URL
}

private struct ShareSheetView: UIViewControllerRepresentable {
    let url: URL

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}
