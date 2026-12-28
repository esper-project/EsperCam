import SwiftUI
import EsperEditing

/// Option 1 visual 8×8 redaction overlay (merged outer perimeter + subtle 45° diagonal white hatch
/// + centered frosted `eye.slash Redacted` pill) highlighting redacted tiles on a JPEG photo.
/// (Video redaction timeline UI is deferred as a future placeholder in this photo-editing MVP.)
public struct RedactionTileOverlayView: View {
    /// 1-based (`1...64`) or 0-based (`0..<64`) redacted tile indices.
    public let redactedTileIndices: Set<Int>
    public let oneBased: Bool
    public let tileGrid: EsperRedactionTileGrid

    public init(
        redactedTileIndices: Set<Int>,
        oneBased: Bool = true,
        tileGrid: EsperRedactionTileGrid = .uniform
    ) {
        self.redactedTileIndices = redactedTileIndices
        self.oneBased = oneBased
        self.tileGrid = tileGrid
    }

    private var regions: [EsperRedactionRegion] {
        let zeroBased = Set(redactedTileIndices.compactMap { idx -> Int? in
            let normalized = oneBased ? (idx - 1) : idx
            return (0..<64).contains(normalized) ? normalized : nil
        })
        return EsperRedactionRegionGeometry.regions(for: zeroBased, grid: tileGrid)
    }

    public var body: some View {
        let computedRegions = regions
        GeometryReader { geo in
            let tileW = geo.size.width / 8.0
            let tileH = geo.size.height / 8.0
            let lineInset: CGFloat = 0.75

            ZStack(alignment: .topLeading) {
                Canvas { context, size in
                    guard size.width > 1, size.height > 1 else { return }

                    for region in computedRegions {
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

                        context.fill(clipPath, with: .color(Color.black.opacity(0.72)))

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
                            with: .color(Color.white.opacity(0.55)),
                            style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round)
                        )
                    }
                }

                ForEach(Array(computedRegions.enumerated()), id: \.offset) { _, region in
                    let center = CGPoint(
                        x: region.badgeCenterNormalized.x * geo.size.width,
                        y: region.badgeCenterNormalized.y * geo.size.height
                    )
                    let availableRunWidth = region.badgeRunNormalizedWidth * geo.size.width
                    if region.badgeSpanCols >= 2 && availableRunWidth >= 96 {
                        HStack(spacing: 4.5) {
                            Image(systemName: "eye.slash")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundColor(.white)
                            Text("Redacted")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundColor(.white.opacity(0.92))
                        }
                        .padding(.horizontal, 9)
                        .frame(height: 24)
                        .background(Color.white.opacity(0.14), in: Capsule())
                        .overlay(
                            Capsule()
                                .strokeBorder(Color.white.opacity(0.28), lineWidth: 1.0)
                        )
                        .position(center)
                    } else if tileW >= 18 && tileH >= 18 {
                        Image(systemName: "eye.slash")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundColor(.white.opacity(0.85))
                            .position(center)
                    }
                }
            }
        }
        .allowsHitTesting(false)
    }
}
