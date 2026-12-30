import SwiftUI
import UIKit
import EsperCore

/// Plain-English Apple Photos-style Esper Seal sheet with:
/// - Tier 1: Honest Hero Verdict Card
/// - Tier 2: 4-row human-readable proof summary (or helpful guidance for No Seal / Altered)
/// - Tier 3: Collapsible Technical Details drawer (available in all builds) with one-tap
///   Copy Summary and Copy JSON actions for journalists, fact-checkers, and researchers.
public struct VerificationDetailsSheet: View {
    public let report: VerificationReport
    public let mediaURL: URL
    public let isDeveloperMode: Bool
    public let captureLeaf0s: [DecodedLeaf0Report]
    public let isEditedFromVerifiedOriginal: Bool
    public let onViewEsperOriginal: (() -> Void)?
    public let onShare: () -> Void
    public let onDismiss: () -> Void

    private static let initialDetent: PresentationDetent = .fraction(0.78)

    @State private var selectedDetent: PresentationDetent = VerificationDetailsSheet.initialDetent
    @State private var showTechnicalDetails: Bool = false
    @State private var showRawWireData: Bool = false
    @State private var copiedKind: CopiedKind? = nil

    private enum CopiedKind: Equatable {
        case summary
        case json
    }

    private var summary: EsperVerificationSummary {
        EsperVerificationSummary(report: report, fallbackLeaf0: captureLeaf0s.first)
    }

    private var showEditedFromVerifiedWarning: Bool {
        isEditedFromVerifiedOriginal && report.mediaClassification != .authentic
    }

    public init(
        report: VerificationReport,
        mediaURL: URL,
        isDeveloperMode: Bool = false,
        captureLeaf0s: [DecodedLeaf0Report] = [],
        isEditedFromVerifiedOriginal: Bool = false,
        onViewEsperOriginal: (() -> Void)? = nil,
        onShare: @escaping () -> Void,
        onDismiss: @escaping () -> Void
    ) {
        self.report = report
        self.mediaURL = mediaURL
        self.isDeveloperMode = isDeveloperMode
        self.captureLeaf0s = captureLeaf0s
        self.isEditedFromVerifiedOriginal = isEditedFromVerifiedOriginal
        self.onViewEsperOriginal = onViewEsperOriginal
        self.onShare = onShare
        self.onDismiss = onDismiss
        self._showRawWireData = State(initialValue: isDeveloperMode)
    }

    public var body: some View {
        NavigationStack {
            ZStack {
                Color(white: 0.06).ignoresSafeArea()

                ScrollView {
                    VStack(spacing: 14) {
                        heroVerdictCard
                        if showEditedFromVerifiedWarning, let onViewOriginal = onViewEsperOriginal {
                            Button(action: onViewOriginal) {
                                HStack(spacing: 8) {
                                    Image(systemName: "checkmark.seal.fill")
                                        .font(.subheadline.weight(.semibold))
                                    Text("See Esper Original")
                                        .font(.subheadline.weight(.semibold))
                                }
                                .foregroundColor(.black)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 13)
                                .background(Color.green, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("See Esper Original")
                        }
                        summaryCard
                        technicalDetailsCard
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 10)
                    .padding(.bottom, 28)
                }
            }
            .navigationTitle("Esper Seal")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(action: onShare) {
                        Image(systemName: "square.and.arrow.up")
                            .font(.subheadline.weight(.semibold))
                    }
                    .accessibilityLabel("Share")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done", action: onDismiss)
                        .fontWeight(.semibold)
                }
            }
        }
        .preferredColorScheme(.dark)
        .presentationDetents([Self.initialDetent, .large], selection: $selectedDetent)
        .presentationDragIndicator(.visible)
    }

    // MARK: - Tier 1: Hero Verdict Card

    private var heroVerdictCard: some View {
        let hero = heroCopy
        return VStack(spacing: 10) {
            ZStack {
                Circle()
                    .fill(hero.color.opacity(0.18))
                    .frame(width: 64, height: 64)
                Image(systemName: hero.icon)
                    .font(.system(size: 30, weight: .semibold))
                    .foregroundColor(hero.color)
            }

            Text(hero.title)
                .font(.title3.weight(.bold))
                .foregroundColor(.white)
                .multilineTextAlignment(.center)

            Text(hero.subtitle)
                .font(.subheadline)
                .foregroundColor(.white.opacity(0.76))
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 8)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 22)
        .padding(.horizontal, 16)
        .background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .strokeBorder(hero.color.opacity(0.32), lineWidth: 1)
        )
    }

    // MARK: - Tier 2: Plain-English Proof Summary Card

    @ViewBuilder
    private var summaryCard: some View {
        if report.mediaClassification == .authentic {
            VStack(spacing: 0) {
                summaryRow(
                    icon: integrityInfo.icon,
                    color: integrityInfo.color,
                    label: "Integrity",
                    title: integrityInfo.title,
                    subtitle: integrityInfo.subtitle
                )
                cardDivider
                summaryRow(
                    icon: "iphone",
                    color: summary.isTestRoot ? .orange : .green,
                    label: "Device",
                    title: EsperDeviceModel.marketingName(for: summary.deviceModel),
                    subtitle: deviceSubtitle
                )
                cardDivider
                summaryRow(
                    icon: "clock.fill",
                    color: capturedInfo.color,
                    label: "Captured",
                    title: capturedInfo.title,
                    subtitle: capturedInfo.subtitle
                )
                cardDivider
                summaryRow(
                    icon: scene3DInfo.icon,
                    color: scene3DInfo.color,
                    label: "3D Scene",
                    title: scene3DInfo.title,
                    subtitle: scene3DInfo.subtitle
                )
            }
            .background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.10), lineWidth: 1)
            )
        } else if showEditedFromVerifiedWarning {
            VStack(spacing: 0) {
                summaryRow(
                    icon: "exclamationmark.octagon.fill",
                    color: .red,
                    label: "What happened",
                    title: "Modified in Apple Photos",
                    subtitle: "Edits such as Markup, crops, or filters re-encode the file and strip the Esper cryptographic seal."
                )
                cardDivider
                summaryRow(
                    icon: "checkmark.seal.fill",
                    color: .green,
                    label: "Verified original",
                    title: "Untouched Esper capture found",
                    subtitle: "The original sealed capture is still intact. Switch to Esper Original to inspect or share verified proof."
                )
            }
            .background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.10), lineWidth: 1)
            )
        } else if report.mediaClassification == .incompatible {
            VStack(spacing: 0) {
                summaryRow(
                    icon: "questionmark.circle.fill",
                    color: .gray,
                    label: "What happened",
                    title: "No Esper proof attached",
                    subtitle: "This is a regular photo or video, or an app stripped the seal while saving or sending it."
                )
                cardDivider
                summaryRow(
                    icon: "doc.zipper",
                    color: .blue,
                    label: "How to keep proof",
                    title: "Share as a ZIP or AirDrop",
                    subtitle: "Messaging apps re-encode raw photos and remove the seal. Send Esper files as a ZIP to keep proof intact."
                )
            }
            .background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.10), lineWidth: 1)
            )
        } else {
            VStack(spacing: 0) {
                summaryRow(
                    icon: "exclamationmark.octagon.fill",
                    color: .red,
                    label: "What happened",
                    title: "Seal check failed",
                    subtitle: "This file contains an Esper seal, but the image, video, or signature no longer matches."
                )
                cardDivider
                summaryRow(
                    icon: "arrow.triangle.2.circlepath",
                    color: .orange,
                    label: "How to check",
                    title: "Verify the original file",
                    subtitle: "Re-verify the original unmodified capture or ask the sender for the original ZIP file."
                )
            }
            .background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.10), lineWidth: 1)
            )
        }
    }

    private func summaryRow(
        icon: String,
        color: Color,
        label: String,
        title: String,
        subtitle: String
    ) -> some View {
        HStack(alignment: .top, spacing: 12) {
            ZStack {
                Circle()
                    .fill(color.opacity(0.16))
                    .frame(width: 30, height: 30)
                Image(systemName: icon)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundColor(color)
            }
            .padding(.top, 2)

            VStack(alignment: .leading, spacing: 2) {
                Text(label.uppercased())
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundColor(.white.opacity(0.5))
                    .tracking(0.5)

                Text(title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundColor(.white)

                Text(subtitle)
                    .font(.caption)
                    .foregroundColor(.white.opacity(0.68))
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }

    private var cardDivider: some View {
        Rectangle()
            .fill(Color.white.opacity(0.08))
            .frame(height: 1)
            .padding(.leading, 56)
    }

    // MARK: - Tier 3: Collapsible Technical Details & Copy Actions

    private var technicalDetailsCard: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Button {
                    withAnimation(.spring(response: 0.30, dampingFraction: 0.85)) {
                        showTechnicalDetails.toggle()
                        if showTechnicalDetails {
                            selectedDetent = .large
                        }
                    }
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.bold))
                            .foregroundColor(.white.opacity(0.75))
                            .rotationEffect(.degrees(showTechnicalDetails ? 90 : 0))

                        VStack(alignment: .leading, spacing: 1) {
                            Text("Technical Details")
                                .font(.subheadline.weight(.semibold))
                                .foregroundColor(.white)
                            Text("Cryptography, 3D map & raw JSON")
                                .font(.caption2)
                                .foregroundColor(.white.opacity(0.6))
                        }

                        Spacer(minLength: 0)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Menu {
                    Button {
                        copyText(buildPlainTextSummary(), kind: .summary)
                    } label: {
                        Label("Copy Text Summary", systemImage: "doc.plaintext")
                    }
                    Button {
                        copyText(report.reportJson, kind: .json)
                    } label: {
                        Label("Copy Raw JSON", systemImage: "curlybraces")
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: copiedKind != nil ? "checkmark" : "doc.on.doc")
                            .font(.caption.weight(.semibold))
                        Text(copiedKind != nil ? "Copied" : "Copy")
                            .font(.caption.weight(.semibold))
                    }
                    .foregroundColor(copiedKind != nil ? .green : .white)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(
                        (copiedKind != nil ? Color.green.opacity(0.2) : Color.white.opacity(0.12)),
                        in: Capsule()
                    )
                }
                .accessibilityLabel("Copy Verification Report")
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)

            if showTechnicalDetails {
                Rectangle()
                    .fill(Color.white.opacity(0.08))
                    .frame(height: 1)

                VStack(alignment: .leading, spacing: 16) {
                    // Quick Copy Buttons for Researchers
                    HStack(spacing: 10) {
                        copyActionButton(
                            title: copiedKind == .summary ? "Copied Summary" : "Copy Summary",
                            icon: copiedKind == .summary ? "checkmark.circle.fill" : "doc.plaintext",
                            isCopied: copiedKind == .summary
                        ) {
                            copyText(buildPlainTextSummary(), kind: .summary)
                        }

                        copyActionButton(
                            title: copiedKind == .json ? "Copied JSON" : "Copy JSON",
                            icon: copiedKind == .json ? "checkmark.circle.fill" : "curlybraces",
                            isCopied: copiedKind == .json
                        ) {
                            copyText(report.reportJson, kind: .json)
                        }
                    }

                    // Layer 2 — Cryptographic Proof
                    technicalSection("Layer 2 — Cryptographic Proof") {
                        DetailRow(label: "Authenticity Status", value: report.authenticityStatus, systemImage: "checkmark.shield")
                        DetailRow(label: "Session Completeness", value: report.completeness, systemImage: "film.stack")
                        DetailRow(label: "Crypto Suite", value: report.cryptoSuite, systemImage: "key.fill")
                        DetailRow(label: "PQ Protection", value: report.pqProtection, systemImage: "lock.shield")
                        DetailRow(label: "Hardware Trust Root", value: report.hardwareTrustRoot, systemImage: "cpu")
                        DetailRow(label: "Identity Mode", value: report.identityMode, systemImage: "person.badge.shield.checkmark")
                        DetailRow(label: "Device Identifier", value: summary.deviceModel, systemImage: "iphone")
                        DetailRow(label: "Container File", value: mediaURL.lastPathComponent, systemImage: "doc")
                        DetailRow(label: "T_min (\(summary.tMinSourceLabel))", value: formatIsoUtc(report.tMin), systemImage: "clock.arrow.circlepath")
                        DetailRow(label: "T_max (RFC 3161 Seal)", value: tMaxTechnicalValueText, systemImage: "clock.badge.checkmark")
                        DetailRow(label: "TSA Crypto", value: tsaCryptoLabel, systemImage: "key.radiowaves.forward")

                        if let reason = summary.failureReason, !reason.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                Label("Failure Reason", systemImage: "exclamationmark.octagon")
                                    .font(.caption.weight(.semibold))
                                    .foregroundColor(.red)
                                Text(reason)
                                    .font(.caption2.monospaced())
                                    .foregroundColor(.white.opacity(0.8))
                                    .textSelection(.enabled)
                            }
                            .padding(.top, 4)
                        }
                    }

                    // Layer 1 — Physical Telemetry
                    technicalSection("Layer 1 — Physical Telemetry (\(summary.ruleSetId))") {
                        HStack {
                            Label("Layer 1 Verdict", systemImage: "cube.transparent")
                                .font(.caption)
                                .foregroundColor(.white.opacity(0.65))
                            Spacer()
                            Text(EsperTelemetryFormatters.verdictBadgeTitle(verdict: summary.overallVerdict))
                                .font(.caption2.monospaced().bold())
                                .foregroundColor(EsperTelemetryFormatters.verdictBadgeColor(verdict: summary.overallVerdict))
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(EsperTelemetryFormatters.verdictBadgeColor(verdict: summary.overallVerdict).opacity(0.16), in: Capsule())
                        }

                        if let sess = summary.sessionEvaluation {
                            DetailRow(
                                label: "Segments",
                                value: "\(sess.totalSegments) total • \(sess.verified3DSegments) 3D • \(sess.planarConsistentSegments) planar • \(sess.inconclusiveSegments) incl • \(sess.telemetryAbsentSegments) blind",
                                systemImage: "list.number"
                            )
                        }

                        if let leaf0 = summary.latestLeaf0 {
                            DetailRow(
                                label: "Leaf 0 Wire Size",
                                value: "\(leaf0.cborLen) / 128 B (v\(leaf0.schemaVer), ext \(leaf0.extId))",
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
                                    label: "Non-Planar (p_3D)",
                                    value: "glb=\(EsperTelemetryFormatters.formatBasisPoints(leaf0.pNonplanarBp)) • ctr=\(EsperTelemetryFormatters.formatBasisPoints(leaf0.centerPNonplanarBp))",
                                    systemImage: "cube"
                                )
                                DetailRow(
                                    label: "Signed 6×4 Tiles",
                                    value: "3D=\(leaf0.tilesDepthStep) • Planar=\(leaf0.tilesPlanar) • ?=\(leaf0.tilesUnobservable)",
                                    systemImage: "square.grid.3x3.fill"
                                )

                                if leaf0.tileMap6x4.count == 24 {
                                    VStack(alignment: .leading, spacing: 6) {
                                        Text("Signed Spatial Tile Map (6×4)")
                                            .font(.caption2.weight(.semibold))
                                            .foregroundColor(.white.opacity(0.65))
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
                                        label: "ZNCC & Inliers",
                                        value: "\(leaf0.nMatches ?? 0) matches • \(leaf0.epiOkPct ?? 0)% epi_ok",
                                        systemImage: "point.topleft.down.to.point.bottomright.curvepath"
                                    )
                                    DetailRow(
                                        label: "Noise & Threshold",
                                        value: "σ_⊥=\(leaf0.sigmaPerpUrad ?? 0) µrad • τ_epi=\(leaf0.tauEpiUrad ?? 0) µrad",
                                        systemImage: "ruler"
                                    )
                                } else if leaf0.extId == 2 {
                                    DetailRow(
                                        label: "Depth Calibration",
                                        value: "acc=\((leaf0.tdAccuracyAbs ?? false) ? "ABSOLUTE" : "RELATIVE") • qual=\((leaf0.tdQualityHigh ?? false) ? "HIGH" : "LOW")",
                                        systemImage: "faceid"
                                    )
                                    DetailRow(
                                        label: "Coverage & Median",
                                        value: "\(leaf0.tdValidPct ?? 0)% valid • \(leaf0.tdMedianMm ?? 0) mm • τ=\(String(format: "%.1f", Double(leaf0.tauMmX10 ?? 0) * 0.1)) mm",
                                        systemImage: "move.3d"
                                    )
                                }
                            }

                            if !leaf0.eval.reason.isEmpty {
                                DetailRow(label: "Evaluator Reason", value: leaf0.eval.reason, systemImage: "text.bubble")
                            }
                        }

                        if !summary.redactionMap.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Redactions (Seal Retained)")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundColor(.white.opacity(0.65))
                                ForEach(summary.redactionMap) { seg in
                                    HStack {
                                        Text("Segment \(seg.segmentIndex)")
                                            .font(.caption2.weight(.medium))
                                            .foregroundColor(.white.opacity(0.85))
                                        Spacer()
                                        Text("\(seg.redactedTiles.count) tiles • \(seg.redactedAudioSlices.count) audio slices")
                                            .font(.caption2.monospaced())
                                            .foregroundColor(.white.opacity(0.6))
                                    }
                                }
                            }
                            .padding(.top, 2)
                        }

                        VStack(alignment: .leading, spacing: 4) {
                            Text("Layer 1 Evidentiary Trust Boundary")
                                .font(.caption2.weight(.semibold))
                                .foregroundColor(.white.opacity(0.65))
                            Text(summary.trustNote)
                                .font(.caption2)
                                .foregroundColor(.white.opacity(0.6))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(.top, 2)

                        if !report.physicalContextSummary.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Verifier Physical Context Summary")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundColor(.white.opacity(0.65))
                                Text(report.physicalContextSummary)
                                    .font(.caption2.monospaced())
                                    .foregroundColor(.white.opacity(0.85))
                                    .textSelection(.enabled)
                            }
                            .padding(.top, 2)
                        }
                    }

                    // Nested Raw Wire Data Disclosure
                    VStack(alignment: .leading, spacing: 8) {
                        Button {
                            withAnimation(.easeInOut(duration: 0.2)) {
                                showRawWireData.toggle()
                            }
                        } label: {
                            HStack(spacing: 6) {
                                Image(systemName: "chevron.right")
                                    .font(.caption2.weight(.bold))
                                    .foregroundColor(.white.opacity(0.65))
                                    .rotationEffect(.degrees(showRawWireData ? 90 : 0))
                                Text("Raw Wire Data (Leaf 0 Hex & Segments)")
                                    .font(.caption.weight(.semibold))
                                    .foregroundColor(.white.opacity(0.85))
                                Spacer()
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        if showRawWireData {
                            VStack(alignment: .leading, spacing: 8) {
                                if let leaf0 = summary.latestLeaf0 {
                                    DetailRow(
                                        label: "flags (u16)",
                                        value: String(format: "0x%04X", leaf0.flags),
                                        systemImage: "number"
                                    )
                                    VStack(alignment: .leading, spacing: 4) {
                                        Text("Latest Leaf 0 CBOR (\(leaf0.cborLen) bytes)")
                                            .font(.caption2)
                                            .foregroundColor(.white.opacity(0.6))
                                        Text(leaf0.cborHex)
                                            .font(.caption2.monospaced())
                                            .foregroundColor(.white.opacity(0.88))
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
                            }
                            .padding(10)
                            .background(Color.black.opacity(0.28), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        }
                    }
                }
                .padding(14)
            }
        }
        .background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .strokeBorder(Color.white.opacity(0.10), lineWidth: 1)
        )
    }

    private func technicalSection<Content: View>(
        _ title: String,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title.uppercased())
                .font(.system(size: 10, weight: .bold))
                .foregroundColor(.white.opacity(0.5))
                .tracking(0.5)
            content()
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.black.opacity(0.28), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func copyActionButton(
        title: String,
        icon: String,
        isCopied: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.caption.weight(.semibold))
                Text(title)
                    .font(.caption.weight(.semibold))
            }
            .foregroundColor(isCopied ? .green : .white)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 9)
            .background(
                isCopied ? Color.green.opacity(0.18) : Color.white.opacity(0.11),
                in: RoundedRectangle(cornerRadius: 10, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(isCopied ? Color.green.opacity(0.45) : Color.white.opacity(0.14), lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    private func copyText(_ text: String, kind: CopiedKind) {
        UIPasteboard.general.string = text
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        withAnimation(.easeInOut(duration: 0.16)) {
            copiedKind = kind
        }
        Task { @MainActor in
            try? await Task.sleep(nanoseconds: 1_800_000_000)
            if copiedKind == kind {
                withAnimation(.easeInOut(duration: 0.16)) {
                    copiedKind = nil
                }
            }
        }
    }

    // MARK: - Plain-English Copy Computation (Strict Honesty)

    private struct HeroCopy {
        let icon: String
        let color: Color
        let title: String
        let subtitle: String
    }

    private struct RowInfo {
        let icon: String
        let color: Color
        let title: String
        let subtitle: String
    }

    private var heroCopy: HeroCopy {
        if showEditedFromVerifiedWarning {
            return HeroCopy(
                icon: "xmark.seal.fill",
                color: .red,
                title: "Edited After Capture",
                subtitle: "This media was edited in Apple Photos, which removed its Esper seal. The untouched verified original is still available."
            )
        }
        switch report.mediaClassification {
        case .incompatible:
            return HeroCopy(
                icon: "seal",
                color: .gray,
                title: "No Esper Seal",
                subtitle: "Regular photo or video, or a messaging app stripped the seal. Share Esper files as a ZIP to keep proof."
            )
        case .altered:
            return HeroCopy(
                icon: "xmark.seal.fill",
                color: .red,
                title: "Altered or Invalid",
                subtitle: "This file was modified after capture or its digital seal is invalid."
            )
        case .authentic:
            if summary.isTestRoot {
                return HeroCopy(
                    icon: "exclamationmark.triangle.fill",
                    color: .orange,
                    title: "Test Build Seal",
                    subtitle: "Signed with a development or test key. Release builds are required for final proof."
                )
            }
            if report.isVerifiedIncomplete {
                return HeroCopy(
                    icon: "exclamationmark.triangle.fill",
                    color: .orange,
                    title: "Verified · Incomplete Recording",
                    subtitle: "Recording stopped early, but the saved portion is intact."
                )
            }
            if summary.isRedacted {
                return HeroCopy(
                    icon: "checkmark.shield.fill",
                    color: .green,
                    title: "Verified with Privacy Edits",
                    subtitle: "Selected areas were hidden after capture. Everything else is untouched."
                )
            }
            switch summary.overallVerdict {
            case "3D_VERIFIED":
                return HeroCopy(
                    icon: "checkmark.seal.fill",
                    color: .green,
                    title: "Verified Capture",
                    subtitle: "Taken on a real iPhone and untouched since capture."
                )
            case "TELEMETRY_ABSENT":
                return HeroCopy(
                    icon: "checkmark.seal.fill",
                    color: .green,
                    title: "Verified Video",
                    subtitle: "Recorded on a real iPhone and untouched since capture."
                )
            case "PLANAR_CONSISTENT":
                return HeroCopy(
                    icon: "exclamationmark.triangle.fill",
                    color: .orange,
                    title: "Verified Device · Flat or Distant",
                    subtitle: "Taken on a real iPhone, but sensors did not detect 3D depth. Could be a screen or a distant scene."
                )
            default:
                return HeroCopy(
                    icon: "exclamationmark.triangle.fill",
                    color: .yellow,
                    title: "Verified Device · 3D Inconclusive",
                    subtitle: "Taken on a real iPhone, but the scene had too little light or detail to confirm 3D depth."
                )
            }
        }
    }

    private var integrityInfo: RowInfo {
        if report.isVerifiedIncomplete {
            return RowInfo(
                icon: "exclamationmark.circle.fill",
                color: .orange,
                title: "Incomplete recording",
                subtitle: "Recording stopped early; saved segments remain signed and intact."
            )
        }
        if summary.isRedacted {
            let totalTiles = summary.redactionMap.reduce(0) { $0 + $1.redactedTiles.count }
            let detail = totalTiles > 0
                ? "\(totalTiles) \(totalTiles == 1 ? "area" : "areas") hidden after capture; everything else is untouched."
                : "Selected regions were hidden after capture; everything else is untouched."
            return RowInfo(
                icon: "eye.slash.fill",
                color: .green,
                title: "Verified with privacy edits",
                subtitle: detail
            )
        }
        return RowInfo(
            icon: "checkmark.circle.fill",
            color: .green,
            title: "Untouched since capture",
            subtitle: "Original media and digital signature match exactly."
        )
    }

    private var deviceSubtitle: String {
        let base: String
        if report.hardwareTrustRoot == "APPLE_SEP_DEV_ATTESTED" {
            base = "Apple Sandbox Dev build (not for final proof)"
        } else if summary.isTestRoot {
            base = "Unverified / test key"
        } else {
            base = "Verified Apple hardware"
        }
        let isAnon = report.identityMode.uppercased().contains("PROFILE_2")
            || report.identityMode.uppercased().contains("ANONYMOUS")
        return isAnon ? "\(base) · Anonymous mode" : base
    }

    private var capturedInfo: RowInfo {
        let title = EsperTimeWindowFormatter.formatCapturedWindow(
            tMinMillis: report.tMin,
            tMaxMillis: report.tMax
        )

        if !summary.tMinVerifiedOffline {
            return RowInfo(
                icon: "clock.badge.exclamationmark",
                color: .orange,
                title: title,
                subtitle: "Test time anchor (not independently verified)"
            )
        }
        if report.tMax != nil || (summary.tMaxSource?.isEmpty == false) {
            return RowInfo(
                icon: "clock.badge.checkmark",
                color: .green,
                title: title,
                subtitle: "Confirmed by independent time server"
            )
        }
        return RowInfo(
            icon: "clock.arrow.circlepath",
            color: .blue,
            title: title,
            subtitle: "Start time verified · final receipt pending"
        )
    }

    private var scene3DInfo: RowInfo {
        switch summary.overallVerdict {
        case "3D_VERIFIED":
            return RowInfo(
                icon: "cube.fill",
                color: .green,
                title: "Real 3D scene",
                subtitle: "Depth sensors confirmed physical depth in this capture."
            )
        case "PLANAR_CONSISTENT":
            return RowInfo(
                icon: "square.on.square",
                color: .orange,
                title: "Flat or distant scene",
                subtitle: "No 3D depth step detected. Consistent with a screen, printout, or distant view."
            )
        case "TELEMETRY_ABSENT":
            return RowInfo(
                icon: "video.fill",
                color: .blue,
                title: "Not measured",
                subtitle: "3D depth telemetry is not recorded for this capture mode."
            )
        default:
            return RowInfo(
                icon: "questionmark.diamond.fill",
                color: .yellow,
                title: "Inconclusive",
                subtitle: "Too little light or detail for sensors to confirm 3D depth."
            )
        }
    }

    private var tMaxTechnicalValueText: String {
        if let tMax = report.tMax {
            let formatted = formatIsoUtc(tMax)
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

    private func buildPlainTextSummary() -> String {
        let lines: [String] = [
            "Esper Verification Summary",
            "--------------------------",
            "Verdict: \(heroCopy.title)",
            "Summary: \(heroCopy.subtitle)",
            "File: \(mediaURL.lastPathComponent)",
            "Authenticity Status: \(report.authenticityStatus)",
            "Completeness: \(report.completeness)",
            "Device: \(EsperDeviceModel.marketingName(for: summary.deviceModel)) (\(summary.deviceModel))",
            "Hardware Trust Root: \(report.hardwareTrustRoot)",
            "Identity Mode: \(report.identityMode)",
            "Crypto Suite: \(report.cryptoSuite) | PQ: \(report.pqProtection)",
            "T_min: \(formatIsoUtc(report.tMin)) (\(summary.tMinSourceLabel))",
            "T_max: \(tMaxTechnicalValueText)",
            "TSA Crypto: \(tsaCryptoLabel)",
            "Layer 1 Verdict (\(summary.ruleSetId)): \(summary.overallVerdict)"
        ]
        var result = lines
        if let leaf0 = summary.latestLeaf0 {
            result.append("Layer 1 Leaf 0: \(leaf0.cborLen)/128 B, schema v\(leaf0.schemaVer), ext \(leaf0.extId), status \(leaf0.captureStatus)")
        }
        if let reason = summary.failureReason, !reason.isEmpty {
            result.append("Failure Reason: \(reason)")
        }
        return result.joined(separator: "\n")
    }

    private func formatIsoUtc(_ millis: UInt64?) -> String {
        guard let millis = millis, millis > 0 else { return "Not attached" }
        let date = Date(timeIntervalSince1970: TimeInterval(millis) / 1000.0)
        let iso = ISO8601DateFormatter()
        iso.timeZone = TimeZone(secondsFromGMT: 0)
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return iso.string(from: date)
    }
}

private struct DetailRow: View {
    let label: String
    let value: String
    let systemImage: String

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Label(label, systemImage: systemImage)
                .font(.caption)
                .foregroundColor(.white.opacity(0.65))
            Spacer(minLength: 8)
            Text(value)
                .font(.caption.weight(.medium))
                .foregroundColor(.white.opacity(0.92))
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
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
                .font(.caption)
                .foregroundColor(.white.opacity(0.65))
            Spacer()
            Text("\(code): \(status)")
                .font(.caption2.monospaced().bold())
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
