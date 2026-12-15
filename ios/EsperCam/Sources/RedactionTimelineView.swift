import SwiftUI

/// Visual 8×8 tile overlay highlighting redacted tiles on a JPEG photo while retaining the Esper seal.
/// (Video redaction timeline UI is deferred as a future placeholder in this photo-editing MVP.)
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
