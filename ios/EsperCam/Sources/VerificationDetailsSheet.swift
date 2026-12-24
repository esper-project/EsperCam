import SwiftUI
import UIKit
import EsperCore

/// Expandable verification details sheet explicitly separating:
/// - Layer 2 Cryptographic Authenticity (Merkle tree, SE/App Attest hardware identity, RFC 3161 time bounds)
/// - Layer 1 Physical Telemetry (`esper-l1-v1`, `<= 128 B` canonical Leaf 0 CBOR, signed `6x4` tile map)
public struct VerificationDetailsSheet: View {
    public let report: VerificationReport
    public let mediaURL: URL
    public let isDeveloperMode: Bool
    public let captureLeaf0s: [DecodedLeaf0Report]
    public let onShare: () -> Void
    public let onDismiss: () -> Void

    @State private var copiedJson: Bool = false

    private var summary: EsperVerificationSummary {
        EsperVerificationSummary(report: report, fallbackLeaf0: captureLeaf0s.first)
    }

    public init(
        report: VerificationReport,
        mediaURL: URL,
        isDeveloperMode: Bool = false,
        captureLeaf0s: [DecodedLeaf0Report] = [],
        onShare: @escaping () -> Void,
        onDismiss: @escaping () -> Void
    ) {
        self.report = report
        self.mediaURL = mediaURL
        self.isDeveloperMode = isDeveloperMode
        self.captureLeaf0s = captureLeaf0s
        self.onShare = onShare
        self.onDismiss = onDismiss
    }

    public var body: some View {
        NavigationStack {
            List {
                // Header Seal Summary
                Section {
                    HStack(spacing: 14) {
                        Image(systemName: sealIcon)
                            .font(.system(size: 36))
                            .foregroundColor(sealColor)

                        VStack(alignment: .leading, spacing: 4) {
                            Text(summary.primaryLabel)
                                .font(.headline)
                            Text(headerSubtitle)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }

                // Track 1: Cryptographic Authenticity
                Section("Layer 2 — Cryptographic Authenticity") {
                    DetailRow(label: "Authenticity Status", value: report.authenticityStatus, systemImage: "checkmark.shield")
                    DetailRow(label: "Session Completeness", value: report.completeness, systemImage: "film.stack")
                    DetailRow(label: "Crypto Suite", value: report.cryptoSuite, systemImage: "key.fill")
                    DetailRow(label: "PQ Protection", value: report.pqProtection, systemImage: "lock.shield")
                    DetailRow(label: "Container File", value: mediaURL.lastPathComponent, systemImage: "doc")
                    DetailRow(label: "Manifest Device Model", value: summary.deviceModel, systemImage: "iphone")
                    if let reason = summary.failureReason, !reason.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Label("Failure Reason", systemImage: "exclamationmark.octagon")
                                .font(.subheadline)
                                .foregroundStyle(.red)
                            Text(reason)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        .padding(.vertical, 2)
                    }
                }

                // Track 2: Hardware Identity & Time Bounds
                Section("Hardware-Attested Identity & Time") {
                    DetailRow(label: "Hardware Trust Root", value: report.hardwareTrustRoot, systemImage: "cpu")
                    DetailRow(label: "Identity Mode", value: report.identityMode, systemImage: "person.badge.shield.checkmark")
                    DetailRow(label: "T_min (\(summary.tMinSourceLabel))", value: formatTimestamp(report.tMin), systemImage: "clock.arrow.circlepath")
                    DetailRow(
                        label: "T_max (RFC 3161 Seal)",
                        value: tMaxValueText,
                        systemImage: "clock.badge.checkmark"
                    )
                    DetailRow(
                        label: "TSA Crypto",
                        value: tsaCryptoLabel,
                        systemImage: "key.radiowaves.forward"
                    )
                }

                // Track 3: Layer 1 Physical Telemetry (esper-l1-v1)
                Section("Layer 1 — Physical Telemetry (\(summary.ruleSetId))") {
                    HStack {
                        Label("Layer 1 Verdict", systemImage: "cube.transparent")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(EsperTelemetryFormatters.verdictBadgeTitle(verdict: summary.overallVerdict))
                            .font(.caption.monospaced().bold())
                            .foregroundColor(EsperTelemetryFormatters.verdictBadgeColor(verdict: summary.overallVerdict))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(EsperTelemetryFormatters.verdictBadgeColor(verdict: summary.overallVerdict).opacity(0.16), in: Capsule())
                    }

                    if let sess = summary.sessionEvaluation {
                        DetailRow(
                            label: "Segment Breakdown",
                            value: "\(sess.totalSegments) total • \(sess.verified3DSegments) 3D • \(sess.planarConsistentSegments) planar • \(sess.inconclusiveSegments) incl • \(sess.telemetryAbsentSegments) blind",
                            systemImage: "list.number"
                        )
                    }

                    if let leaf0 = summary.latestLeaf0 {
                        DetailRow(
                            label: "Leaf 0 Wire Size",
                            value: "\(leaf0.cborLen) / 128 B (schema v\(leaf0.schemaVer), ext \(leaf0.extId))",
                            systemImage: "memorychip"
                        )

                        if leaf0.extId == 0 {
                            DetailRow(
                                label: "Telemetry Mode",
                                value: "Telemetry-Blind (Video / Absent)",
                                systemImage: "video"
                            )
                        } else {
                            DetailRow(
                                label: "Camera Pipeline",
                                value: leaf0.facing.uppercased() == "FRONT" ? "FRONT (TrueDepth)" : "REAR (\(leaf0.lensPair ?? "NONE"))",
                                systemImage: "camera.aperture"
                            )
                            CaptureStatusRow(
                                label: "Capture Status",
                                status: leaf0.captureStatus,
                                code: leaf0.captureStatusCode,
                                systemImage: "checkmark.circle"
                            )
                            DetailRow(
                                label: "Sync Skew",
                                value: "\(leaf0.maxSkewUs) µs",
                                systemImage: "timer"
                            )
                            DetailRow(
                                label: "Non-Planar Fraction (p_3D)",
                                value: "glb=\(EsperTelemetryFormatters.formatBasisPoints(leaf0.pNonplanarBp)) • ctr=\(EsperTelemetryFormatters.formatBasisPoints(leaf0.centerPNonplanarBp))",
                                systemImage: "cube"
                            )
                            DetailRow(
                                label: "Signed 6x4 Tiles",
                                value: "3D=\(leaf0.tilesDepthStep) • Planar=\(leaf0.tilesPlanar) • ?=\(leaf0.tilesUnobservable)",
                                systemImage: "square.grid.3x3.fill"
                            )

                            if leaf0.tileMap6x4.count == 24 {
                                VStack(alignment: .leading, spacing: 6) {
                                    Text("Signed Spatial Tile Map (6x4)")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                    TileMap6x4GridView(tiles: leaf0.tileMap6x4, compact: false)
                                }
                                .padding(.vertical, 4)
                            }

                            if leaf0.extId == 1 {
                                DetailRow(
                                    label: "Optical Calibration",
                                    value: "zoom=\(EsperTelemetryFormatters.formatZoomD10(leaf0.zoomD10)) • LUT=\((leaf0.wideLutApplied ?? false) ? "ON" : "OFF") • UWGDC=\((leaf0.ultrawideGdcOn ?? false) ? "ON" : "OFF")",
                                    systemImage: "camera.filters"
                                )
                                DetailRow(
                                    label: "ZNCC & Epipolar Inliers",
                                    value: "\(leaf0.nMatches ?? 0) matches • \(leaf0.epiOkPct ?? 0)% epi_ok",
                                    systemImage: "point.topleft.down.to.point.bottomright.curvepath"
                                )
                                DetailRow(
                                    label: "Noise Floor & Threshold",
                                    value: "σ_⊥=\(leaf0.sigmaPerpUrad ?? 0) µrad • τ_epi=\(leaf0.tauEpiUrad ?? 0) µrad",
                                    systemImage: "ruler"
                                )
                            } else if leaf0.extId == 2 {
                                DetailRow(
                                    label: "Depth Calibration Flags",
                                    value: "acc=\((leaf0.tdAccuracyAbs ?? false) ? "ABSOLUTE" : "RELATIVE") • qual=\((leaf0.tdQualityHigh ?? false) ? "HIGH" : "LOW")",
                                    systemImage: "faceid"
                                )
                                DetailRow(
                                    label: "Valid Coverage & Median",
                                    value: "\(leaf0.tdValidPct ?? 0)% valid • \(leaf0.tdMedianMm ?? 0) mm • τ=\(String(format: "%.1f", Double(leaf0.tauMmX10 ?? 0) * 0.1)) mm",
                                    systemImage: "move.3d"
                                )
                            }
                        }

                        if !leaf0.eval.reason.isEmpty {
                            DetailRow(label: "Evaluator Reason", value: leaf0.eval.reason, systemImage: "text.bubble")
                        }
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        Text("Layer 1 Evidentiary Trust Boundary")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        Text(summary.trustNote)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)

                    if !report.physicalContextSummary.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Verifier Physical Context Summary")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Text(report.physicalContextSummary)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.primary)
                        }
                        .padding(.vertical, 2)
                    }
                }

                // Track 4: Developer Diagnostics (Leaf 0 Hex, Per-Segment Breakdown, Raw JSON)
                if isDeveloperMode {
                    Section("Developer Diagnostics (Layer 1 Wire Proof)") {
                        if let leaf0 = summary.latestLeaf0 {
                            DetailRow(
                                label: "flags (u16)",
                                value: String(format: "0x%04X", leaf0.flags),
                                systemImage: "number"
                            )
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Latest Leaf 0 CBOR (\(leaf0.cborLen) bytes)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(leaf0.cborHex)
                                    .font(.caption2.monospaced())
                                    .textSelection(.enabled)
                            }
                        }

                        if !summary.segmentLeaf0s.isEmpty {
                            ForEach(summary.segmentLeaf0s) { seg in
                                DeveloperSegmentCardRow(segment: seg, isActive: false)
                            }
                        } else if !captureLeaf0s.isEmpty {
                            ForEach(Array(captureLeaf0s.enumerated()), id: \.offset) { idx, l0 in
                                DeveloperSegmentCardRow(
                                    segment: EsperSegmentLeaf0Info(segmentIndex: UInt64(idx + 1), leaf0: l0),
                                    isActive: false
                                )
                            }
                        }

                        Button {
                            UIPasteboard.general.string = report.reportJson
                            copiedJson = true
                        } label: {
                            Label(
                                copiedJson ? "Copied Raw Report JSON" : "Copy Raw Report JSON",
                                systemImage: copiedJson ? "checkmark.circle.fill" : "doc.on.doc"
                            )
                        }
                    }
                }

                // Redactions Summary
                if !summary.redactionMap.isEmpty {
                    Section("Redactions (Seal Retained)") {
                        ForEach(summary.redactionMap) { seg in
                            HStack {
                                Text("Segment \(seg.segmentIndex)")
                                    .font(.subheadline.weight(.medium))
                                Spacer()
                                Text("\(seg.redactedTiles.count) tiles • \(seg.redactedAudioSlices.count) audio slices")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
            .navigationTitle("Verification Details")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(action: onShare) {
                        Image(systemName: "square.and.arrow.up")
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done", action: onDismiss)
                        .fontWeight(.semibold)
                }
            }
        }
    }

    private var sealIcon: String {
        switch summary.sealState {
        case .verified:
            return summary.isRedacted ? "checkmark.shield.fill" : "checkmark.seal.fill"
        case .caution:
            return "exclamationmark.triangle.fill"
        case .unverified:
            return "xmark.seal.fill"
        }
    }

    private var tMaxValueText: String {
        if let tMax = report.tMax {
            let formatted = formatTimestamp(tMax)
            return summary.tMinVerifiedOffline ? formatted : "\(formatted) (Test / Unverified)"
        }
        if let source = summary.tMaxSource, !source.isEmpty {
            return "Attached (\(source), Offline Verification Pending)"
        }
        return "Pending (Offline Queue)"
    }

    private var tsaCryptoLabel: String {
        if summary.tsaPqProtected {
            return summary.tMinVerifiedOffline
                ? "Post-Quantum (ML-DSA)"
                : "Post-Quantum (ML-DSA, Test Root)"
        }
        if summary.tMinVerifiedOffline {
            return "Classical (RSA / ECDSA)"
        }
        if report.tMax != nil || summary.tMinSourceLabel.contains("RFC 3161") {
            return "Classical (RSA / ECDSA, Test Root)"
        }
        return "Unverified"
    }

    private var headerSubtitle: String {
        if report.mediaClassification == .authentic && report.hardwareTrustRoot == "APPLE_SEP_DEV_ATTESTED" {
            return summary.isRedacted
                ? "Verified Apple App Attest chain (Sandbox Debug environment) with authorized privacy redactions."
                : "Verified Apple App Attest chain (Sandbox Debug environment); production verifiers require Release/TestFlight builds."
        }
        if report.mediaClassification == .authentic && summary.isTestRoot {
            return summary.isRedacted
                ? "Signed with an unverified or development key; integrity checked locally with authorized privacy redactions without production hardware attestation."
                : "Signed with an unverified or development key; integrity checked locally without production hardware attestation."
        }
        if report.mediaClassification == .authentic && summary.isRedacted {
            return "Real iPhone capture with authorized privacy redactions; unredacted content remains cryptographically verified."
        }
        return report.mediaClassification.statusDescription
    }

    private var sealColor: Color {
        switch summary.sealState {
        case .verified: return .green
        case .caution: return (summary.overallVerdict == "PLANAR_CONSISTENT" || summary.isTestRoot) ? .orange : .yellow
        case .unverified: return .red
        }
    }

    private func formatTimestamp(_ millis: UInt64?) -> String {
        guard let millis = millis, millis > 0 else { return "Not attached" }
        let date = Date(timeIntervalSince1970: TimeInterval(millis) / 1000.0)
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .medium
        return formatter.string(from: date)
    }
}

private struct DetailRow: View {
    let label: String
    let value: String
    let systemImage: String

    var body: some View {
        HStack {
            Label(label, systemImage: systemImage)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.subheadline.weight(.medium))
                .multilineTextAlignment(.trailing)
        }
    }
}

private struct CaptureStatusRow: View {
    let label: String
    let status: String
    let code: UInt8
    let systemImage: String

    var body: some View {
        HStack {
            Label(label, systemImage: systemImage)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer()
            Text("\(code): \(status)")
                .font(.caption.monospaced().bold())
                .foregroundColor(EsperTelemetryFormatters.captureStatusColor(code: code))
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(EsperTelemetryFormatters.captureStatusColor(code: code).opacity(0.16), in: Capsule())
        }
    }
}

/// Visual representation of the signed `6x4` tile planarity grid.
public struct TileMap6x4GridView: View {
    public let tiles: [UInt8]
    public let compact: Bool

    public init(tiles: [UInt8], compact: Bool = true) {
        self.tiles = tiles
        self.compact = compact
    }

    public init(tiles: Data, compact: Bool = true) {
        self.tiles = Array(tiles)
        self.compact = compact
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: compact ? 2 : 6) {
            VStack(spacing: compact ? 1.5 : 3) {
                ForEach(0..<4, id: \.self) { row in
                    HStack(spacing: compact ? 1.5 : 3) {
                        ForEach(0..<6, id: \.self) { col in
                            let idx = row * 6 + col
                            let code: UInt8 = idx < tiles.count ? tiles[idx] : 0
                            RoundedRectangle(cornerRadius: compact ? 1.5 : 3)
                                .fill(EsperTelemetryFormatters.tileStateColor(code))
                                .frame(
                                    width: compact ? 11 : 22,
                                    height: compact ? 7 : 14
                                )
                        }
                    }
                }
            }

            if !compact {
                HStack(spacing: 12) {
                    TileLegendDot(color: EsperTelemetryFormatters.tileStateColor(2), label: "3D Depth Step")
                    TileLegendDot(color: EsperTelemetryFormatters.tileStateColor(1), label: "Planar")
                    TileLegendDot(color: EsperTelemetryFormatters.tileStateColor(0), label: "Unobservable")
                }
                .font(.caption2)
                .foregroundStyle(.secondary)
            }
        }
    }
}

private struct TileLegendDot: View {
    let color: Color
    let label: String

    var body: some View {
        HStack(spacing: 4) {
            RoundedRectangle(cornerRadius: 2)
                .fill(color)
                .frame(width: 10, height: 8)
            Text(label)
        }
    }
}

// MARK: - Shared Layer 1 Telemetry Formatters & Reusable Developer Cards

public enum EsperTelemetryFormatters {
    public static func verdictCode(forVerdict verdict: String) -> UInt8 {
        switch verdict {
        case "3D_VERIFIED": return 0
        case "PLANAR_CONSISTENT": return 1
        case "INCONCLUSIVE": return 2
        default: return 3
        }
    }

    public static func captureStatusCode(forLabel label: String) -> UInt8 {
        switch label.replacingOccurrences(of: "_", with: "").uppercased() {
        case "VALID": return 0
        case "UNAVAILABLEHARDWARE": return 1
        case "UNSUPPORTEDCAPTUREMODE": return 2
        case "SENSORBLOCKEDORDROPPED": return 3
        case "CLOCKSKEWEXCEEDED": return 4
        case "UNOBSERVABLELOWSIGNAL": return 5
        case "CALIBRATIONVIOLATION": return 6
        default: return 1
        }
    }

    public static func verdictBadgeTitle(verdict: String) -> String {
        switch verdict {
        case "3D_VERIFIED": return "3D VERIFIED"
        case "PLANAR_CONSISTENT": return "PLANAR CONSISTENT"
        case "INCONCLUSIVE": return "INCONCLUSIVE"
        case "TELEMETRY_ABSENT": return "TELEMETRY ABSENT"
        default: return verdict
        }
    }

    public static func verdictBadgeColor(verdict: String) -> Color {
        switch verdict {
        case "3D_VERIFIED": return .green
        case "PLANAR_CONSISTENT": return .orange
        case "INCONCLUSIVE": return .yellow
        case "TELEMETRY_ABSENT": return .blue
        default: return .secondary
        }
    }

    public static func captureStatusColor(code: UInt8?) -> Color {
        guard let code else { return .secondary }
        switch code {
        case 0: return .green
        case 6, 4: return .red
        case 3, 2: return .orange
        case 5: return .yellow
        default: return .secondary
        }
    }

    public static func captureStatusShort(_ code: UInt8?) -> String {
        guard let code else { return "NA" }
        switch code {
        case 0: return "0:OK"
        case 1: return "1:NOHW"
        case 2: return "2:MODE"
        case 3: return "3:DROP"
        case 4: return "4:SKEW"
        case 5: return "5:LOW"
        case 6: return "6:CAL"
        default: return "\(code):?"
        }
    }

    public static func tileStateColor(_ code: UInt8) -> Color {
        switch code {
        case 2: return .green
        case 1: return .orange
        default: return .gray.opacity(0.45)
        }
    }

    public static func formatBasisPoints(_ bp: UInt16) -> String {
        String(format: "%.3f", Double(bp) / 10000.0)
    }

    public static func formatZoomD10(_ zoomD10: UInt8?) -> String {
        guard let zoomD10 else { return "—" }
        return String(format: "%u.%u×", zoomD10 / 10, zoomD10 % 10)
    }
}

public struct DeveloperSegmentCardRow: View {
    public let segment: EsperSegmentLeaf0Info
    public let isActive: Bool

    public init(segment: EsperSegmentLeaf0Info, isActive: Bool) {
        self.segment = segment
        self.isActive = isActive
    }

    public var body: some View {
        let l0 = segment.leaf0
        let verdictColor = EsperTelemetryFormatters.verdictBadgeColor(verdict: l0.eval.verdict)

        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text("SEG \(segment.segmentIndex)")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundColor(isActive ? .yellow : .primary)

                Text(EsperTelemetryFormatters.verdictBadgeTitle(verdict: l0.eval.verdict))
                    .font(.system(size: 9, weight: .bold, design: .monospaced))
                    .foregroundColor(verdictColor)

                Text("\(l0.cborLen)B")
                    .font(.system(size: 8, weight: .bold, design: .monospaced))
                    .foregroundColor(.cyan)

                Spacer()

                Text("ST:\(EsperTelemetryFormatters.captureStatusShort(l0.captureStatusCode))")
                    .font(.system(size: 8, weight: .bold, design: .monospaced))
                    .foregroundColor(EsperTelemetryFormatters.captureStatusColor(code: l0.captureStatusCode))
            }

            if l0.extId == 0 {
                Text("Telemetry-blind container segment (ext_id=0)")
                    .font(.system(size: 9, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            } else if l0.extId == 1 {
                HStack(spacing: 8) {
                    Text("pair:\(l0.lensPair ?? "NONE") \(EsperTelemetryFormatters.formatZoomD10(l0.zoomD10))")
                    Text("m:\(l0.nMatches ?? 0)(\(l0.epiOkPct ?? 0)%)")
                    Text("p3D:\(EsperTelemetryFormatters.formatBasisPoints(l0.pNonplanarBp))")
                    Text("σ:\(l0.sigmaPerpUrad ?? 0)µ")
                }
                .font(.system(size: 9, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
            } else {
                HStack(spacing: 8) {
                    Text("cov:\(l0.tdValidPct ?? 0)%")
                    Text("med:\(l0.tdMedianMm ?? 0)mm")
                    Text("p3D:\(EsperTelemetryFormatters.formatBasisPoints(l0.pNonplanarBp))")
                    Text("ctr:\(EsperTelemetryFormatters.formatBasisPoints(l0.centerPNonplanarBp))")
                }
                .font(.system(size: 9, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
            }
        }
        .padding(.vertical, 2)
    }
}
