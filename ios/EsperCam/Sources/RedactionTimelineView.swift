import SwiftUI

/// Visual 8×8 tile overlay highlighting redacted tiles on a photo or video frame while retaining the Esper seal.
public struct RedactionTileOverlayView: View {
    /// 1-based (`1...64`) or 0-based (`0..<64`) redacted tile indices.
    public let redactedTileIndices: Set<Int>
    public let oneBased: Bool

    public init(redactedTileIndices: Set<Int>, oneBased: Bool = true) {
        self.redactedTileIndices = redactedTileIndices
        self.oneBased = oneBased
    }

    public var body: some View {
        GeometryReader { geo in
            let tileW = geo.size.width / 8.0
            let tileH = geo.size.height / 8.0

            ForEach(0..<64, id: \.self) { idx in
                let checkIdx = oneBased ? (idx + 1) : idx
                if redactedTileIndices.contains(checkIdx) {
                    let row = idx / 8
                    let col = idx % 8
                    Rectangle()
                        .fill(Color.purple.opacity(0.28))
                        .overlay(
                            Rectangle()
                                .strokeBorder(Color.purple.opacity(0.85), lineWidth: 1)
                        )
                        .frame(width: tileW, height: tileH)
                        .position(
                            x: CGFloat(col) * tileW + tileW / 2.0,
                            y: CGFloat(row) * tileH + tileH / 2.0
                        )
                }
            }
        }
        .allowsHitTesting(false)
    }
}

/// Visual timeline markers for video playback showing 1-second segments and 50 ms audio slices
/// that were redacted while retaining the Esper seal.
public struct RedactionTimelineView: View {
    public let totalSegments: Int
    public let redactionMap: [EsperRedactedSegmentInfo]
    public let currentSegmentIndex: Int
    public let onSelectSegment: (Int) -> Void

    public init(
        totalSegments: Int,
        redactionMap: [EsperRedactedSegmentInfo],
        currentSegmentIndex: Int,
        onSelectSegment: @escaping (Int) -> Void
    ) {
        self.totalSegments = max(1, totalSegments)
        self.redactionMap = redactionMap
        self.currentSegmentIndex = max(1, currentSegmentIndex)
        self.onSelectSegment = onSelectSegment
    }

    private func info(for segment: Int) -> EsperRedactedSegmentInfo? {
        redactionMap.first { Int($0.segmentIndex) == segment }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label("Redaction Timeline (1s segments • 50ms audio)", systemImage: "timeline.selection")
                    .font(.caption.weight(.semibold))
                    .foregroundColor(.white.opacity(0.9))
                Spacer()
                HStack(spacing: 10) {
                    LegendDot(color: .purple, label: "Visual")
                    LegendDot(color: .orange, label: "Audio")
                }
            }

            // 1s Segment Bar
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 4) {
                    ForEach(1...totalSegments, id: \.self) { seg in
                        let segInfo = info(for: seg)
                        let hasVisual = !(segInfo?.redactedTiles.isEmpty ?? true)
                        let hasAudio = !(segInfo?.redactedAudioSlices.isEmpty ?? true)
                        let isSelected = seg == currentSegmentIndex

                        Button {
                            onSelectSegment(seg)
                        } label: {
                            VStack(spacing: 3) {
                                Text("\(seg - 1)s")
                                    .font(.caption2.monospacedDigit())
                                    .foregroundColor(isSelected ? .black : .white)

                                HStack(spacing: 2) {
                                    Circle()
                                        .fill(hasVisual ? Color.purple : Color.clear)
                                        .frame(width: 5, height: 5)
                                    Circle()
                                        .fill(hasAudio ? Color.orange : Color.clear)
                                        .frame(width: 5, height: 5)
                                }
                            }
                            .frame(width: 34, height: 34)
                            .background(
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(isSelected ? Color.white : Color.white.opacity(0.14))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 6)
                                    .strokeBorder(
                                        (hasVisual || hasAudio) ? Color.purple.opacity(0.75) : Color.clear,
                                        lineWidth: 1
                                    )
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            // 50ms Audio Slice Strip (20 slices = 1 second) for selected segment
            if let segInfo = info(for: currentSegmentIndex), !segInfo.redactedAudioSlices.isEmpty {
                let sliceSet = Set(segInfo.redactedAudioSlices.map { Int($0) })
                VStack(alignment: .leading, spacing: 3) {
                    Text("Segment \(currentSegmentIndex) • 50 ms Audio Slices")
                        .font(.caption2)
                        .foregroundColor(.white.opacity(0.75))

                    HStack(spacing: 2) {
                        ForEach(0..<20, id: \.self) { sliceIdx in
                            RoundedRectangle(cornerRadius: 2)
                                .fill(sliceSet.contains(sliceIdx) ? Color.orange : Color.white.opacity(0.18))
                                .frame(height: 8)
                        }
                    }
                }
            }
        }
        .padding(10)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12))
    }
}

private struct LegendDot: View {
    let color: Color
    let label: String

    var body: some View {
        HStack(spacing: 4) {
            Circle()
                .fill(color)
                .frame(width: 6, height: 6)
            Text(label)
                .font(.caption2)
                .foregroundColor(.white.opacity(0.8))
        }
    }
}
