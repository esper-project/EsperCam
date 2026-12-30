import SwiftUI
import UIKit
import EsperCore
import EsperStorage

/// Parsed segment redaction metadata extracted from `VerificationReport.reportJson`.
public struct EsperRedactedSegmentInfo: Identifiable, Equatable {
    public let id: UInt64
    public let segmentIndex: UInt64
    public let redactedTiles: [UInt8]
    public let redactedAudioSlices: [UInt8]
    public let rawBytesRedacted: Bool
}

/// Parsed Layer 1 session-level evaluation (`esper-l1-v1`) from `VerificationReport`.
public struct EsperSessionTelemetryEvaluationInfo: Equatable {
    public let ruleSetId: String
    public let trustNote: String
    public let overallVerdict: String
    public let totalSegments: Int
    public let verified3DSegments: Int
    public let planarConsistentSegments: Int
    public let inconclusiveSegments: Int
    public let telemetryAbsentSegments: Int

    public static func fromJSON(_ dict: [String: Any]) -> EsperSessionTelemetryEvaluationInfo {
        EsperSessionTelemetryEvaluationInfo(
            ruleSetId: (dict["rule_set_id"] as? String) ?? "esper-l1-v1",
            trustNote: (dict["trust_note"] as? String)
                ?? "Layer 1 physical telemetry evaluates single-shot Rear dual-camera epipolar planarity (0.2-3 m effective range) or Front unfiltered TrueDepth 3D geometry and outputs a signed 6x4 spatial tile map. PLANAR_CONSISTENT means no 3D depth step exceeded noise bounds (consistent with a flat surface, curved monitor ambiguity, or >4 m distant scene); it is physical scene context separate from Layer 2 hardware signing.",
            overallVerdict: (dict["overall_verdict"] as? String) ?? "INCONCLUSIVE",
            totalSegments: (dict["total_segments"] as? NSNumber)?.intValue ?? 0,
            verified3DSegments: (dict["verified_3d_segments"] as? NSNumber)?.intValue ?? 0,
            planarConsistentSegments: (dict["planar_consistent_segments"] as? NSNumber)?.intValue ?? 0,
            inconclusiveSegments: (dict["inconclusive_segments"] as? NSNumber)?.intValue ?? 0,
            telemetryAbsentSegments: (dict["telemetry_absent_segments"] as? NSNumber)?.intValue ?? 0
        )
    }
}

/// Parsed per-segment decoded Layer 1 Leaf 0 report (`<= 128` bytes CBOR) from `VerificationReport`.
public struct EsperSegmentLeaf0Info: Identifiable, Equatable {
    public let id: UInt64
    public let segmentIndex: UInt64
    public let leaf0: DecodedLeaf0Report

    public init(segmentIndex: UInt64, leaf0: DecodedLeaf0Report) {
        self.id = segmentIndex
        self.segmentIndex = segmentIndex
        self.leaf0 = leaf0
    }

    public static func fromJSON(_ entry: [String: Any]) -> EsperSegmentLeaf0Info? {
        guard let segIdx = (entry["segment_index"] as? NSNumber)?.uint64Value else {
            return nil
        }
        let evalDict = entry["evaluation"] as? [String: Any]
        let rearDict = entry["rear"] as? [String: Any]
        let frontDict = entry["front"] as? [String: Any]

        let verdict = (evalDict?["verdict"] as? String) ?? "INCONCLUSIVE"
        let captureStatusStr = (entry["capture_status"] as? String)
            ?? (evalDict?["capture_status"] as? String)
            ?? "UNAVAILABLE_HARDWARE"
        let statusCode = EsperTelemetryFormatters.captureStatusCode(forLabel: captureStatusStr)
        let rawTiles: [NSNumber]? = (evalDict?["tile_map_6x4"] as? [NSNumber])
            ?? (rearDict?["tile_map_6x4"] as? [NSNumber])
            ?? (frontDict?["tile_map_6x4"] as? [NSNumber])
        let evalTileBytes: [UInt8] = rawTiles?.map { $0.uint8Value } ?? Array(repeating: UInt8(0), count: 24)
        let evalTileMap = Data(evalTileBytes)

        let pNonplanar = (evalDict?["p_nonplanar_bp"] as? NSNumber)?.uint16Value ?? 0
        let ctrNonplanar = (evalDict?["center_p_nonplanar_bp"] as? NSNumber)?.uint16Value ?? 0
        let epiOkPct = (evalDict?["epi_ok_pct"] as? NSNumber)?.uint8Value
            ?? (rearDict?["epi_ok_pct"] as? NSNumber)?.uint8Value
            ?? 0
        let tilesPlanar = (evalDict?["tiles_planar"] as? NSNumber)?.uint8Value ?? 0
        let tilesDepthStep = (evalDict?["tiles_depth_step"] as? NSNumber)?.uint8Value ?? 0
        let tilesUnobs = (evalDict?["tiles_unobservable"] as? NSNumber)?.uint8Value ?? 24

        let evalReport = Leaf0EvalReport(
            verdict: verdict,
            verdictCode: EsperTelemetryFormatters.verdictCode(forVerdict: verdict),
            ruleSetId: (evalDict?["rule_set_id"] as? String) ?? "esper-l1-v1",
            facing: (evalDict?["facing"] as? String) ?? (entry["facing"] as? String) ?? "REAR",
            captureStatus: captureStatusStr,
            captureStatusCode: statusCode,
            pNonplanarBp: pNonplanar,
            centerPNonplanarBp: ctrNonplanar,
            epiOkPct: epiOkPct,
            tilesPlanar: tilesPlanar,
            tilesDepthStep: tilesDepthStep,
            tilesUnobservable: tilesUnobs,
            tileMap6x4: evalTileMap,
            reason: (evalDict?["reason"] as? String) ?? ""
        )

        let decoded = DecodedLeaf0Report(
            cborLen: (entry["cbor_len"] as? NSNumber)?.uint32Value ?? 0,
            cborHex: (entry["cbor_hex"] as? String) ?? "",
            schemaVer: (entry["schema_ver"] as? NSNumber)?.uint8Value ?? 1,
            captureUs: (entry["capture_us"] as? NSNumber)?.uint64Value ?? 0,
            maxSkewUs: (entry["max_skew_us"] as? NSNumber)?.uint16Value ?? 0,
            facing: (entry["facing"] as? String) ?? "REAR",
            captureStatus: captureStatusStr,
            captureStatusCode: statusCode,
            flags: (entry["flags"] as? NSNumber)?.uint16Value ?? 0,
            extId: (entry["ext_id"] as? NSNumber)?.uint8Value ?? 0,
            lensPair: rearDict?["lens_pair"] as? String,
            zoomD10: (rearDict?["zoom_d10"] as? NSNumber)?.uint8Value,
            wideLutApplied: rearDict?["wide_lut_applied"] as? Bool,
            ultrawideGdcOn: rearDict?["ultrawide_gdc_on"] as? Bool,
            nMatches: (rearDict?["n_matches"] as? NSNumber)?.uint16Value,
            epiOkPct: (rearDict?["epi_ok_pct"] as? NSNumber)?.uint8Value,
            sigmaPerpUrad: (rearDict?["sigma_perp_urad"] as? NSNumber)?.uint16Value,
            tauEpiUrad: (rearDict?["tau_epi_urad"] as? NSNumber)?.uint16Value,
            tdAccuracyAbs: frontDict?["td_accuracy_abs"] as? Bool,
            tdQualityHigh: frontDict?["td_quality_high"] as? Bool,
            tdValidPct: (frontDict?["td_valid_pct"] as? NSNumber)?.uint8Value,
            tdMedianMm: (frontDict?["td_median_mm"] as? NSNumber)?.uint16Value,
            tauMmX10: (frontDict?["tau_mm_x10"] as? NSNumber)?.uint16Value,
            pNonplanarBp: pNonplanar,
            centerPNonplanarBp: ctrNonplanar,
            tilesPlanar: tilesPlanar,
            tilesDepthStep: tilesDepthStep,
            tilesUnobservable: tilesUnobs,
            tileMap6x4: evalTileMap,
            eval: evalReport
        )
        return EsperSegmentLeaf0Info(segmentIndex: segIdx, leaf0: decoded)
    }
}

/// Parsed Layer 1 verification summary driving `SealBadgeView`, `VerificationDetailsSheet`, and `DeveloperViewerTelemetryPanel`.
public struct EsperVerificationSummary {
    public enum SealState: Equatable {
        case verified
        case caution(String)
        case unverified
    }

    public let sealState: SealState
    public let primaryLabel: String
    public let isRedacted: Bool
    public let isTestRoot: Bool
    public let trustRootBadgeLabel: String
    public let tMinSourceLabel: String
    public let tMinVerifiedOffline: Bool
    public let tMaxSource: String?
    public let tsaPqProtected: Bool

    public let overallVerdict: String
    public let verdictCode: UInt8
    public let ruleSetId: String
    public let deviceModel: String
    public let trustNote: String
    public let sessionEvaluation: EsperSessionTelemetryEvaluationInfo?
    public let latestLeaf0: DecodedLeaf0Report?
    public let segmentLeaf0s: [EsperSegmentLeaf0Info]
    public let redactionMap: [EsperRedactedSegmentInfo]
    public let durationSeconds: Double?
    public let segmentCount: UInt64?
    public let failureReason: String?

    public init(report: VerificationReport, fallbackLeaf0: DecodedLeaf0Report? = nil) {
        let isTest = report.hardwareTrustRoot.contains("MOCK")
            || report.hardwareTrustRoot.contains("DEV")
            || report.hardwareTrustRoot.contains("SOFTWARE")
            || report.hardwareTrustRoot.contains("UNTRUSTED")
            || report.hardwareTrustRoot.contains("UNKNOWN")
        self.isTestRoot = isTest
        if report.hardwareTrustRoot == "APPLE_SEP_DEV_ATTESTED" {
            self.trustRootBadgeLabel = "Apple Sandbox Dev Build"
        } else if report.hardwareTrustRoot == "SOFTWARE_MOCK_ROOT" {
            self.trustRootBadgeLabel = "Simulator / Test Mock Key"
        } else {
            self.trustRootBadgeLabel = "Dev / Unverified Key"
        }
        self.isRedacted = report.isVerifiedRedactedExact

        var parsedSessionEval: EsperSessionTelemetryEvaluationInfo?
        var parsedSegments: [EsperSegmentLeaf0Info] = []
        var parsedRedactions: [EsperRedactedSegmentInfo] = []
        var parsedDuration: Double?
        var parsedSegCount: UInt64?
        var parsedFailureReason: String? = nil

        if let evalJson = report.telemetryEvalJson,
           let data = evalJson.data(using: .utf8),
           let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            parsedSessionEval = EsperSessionTelemetryEvaluationInfo.fromJSON(dict)
        }

        if let segJson = report.segmentLeaf0Json,
           let data = segJson.data(using: .utf8),
           let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
            parsedSegments = arr.compactMap { EsperSegmentLeaf0Info.fromJSON($0) }
        }

        if let data = report.reportJson.data(using: .utf8),
           let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            if parsedSessionEval == nil, let evalObj = root["telemetry_evaluation"] as? [String: Any] {
                parsedSessionEval = EsperSessionTelemetryEvaluationInfo.fromJSON(evalObj)
            }
            if parsedSegments.isEmpty, let segArr = root["segment_scorecards"] as? [[String: Any]] {
                parsedSegments = segArr.compactMap { EsperSegmentLeaf0Info.fromJSON($0) }
            }
            if let mapArray = root["redaction_map"] as? [[String: Any]] {
                for entry in mapArray {
                    let segIdx = (entry["segment_index"] as? NSNumber)?.uint64Value ?? 0
                    let tiles = (entry["redacted_tiles"] as? [NSNumber])?.map { $0.uint8Value } ?? []
                    let slices = (entry["redacted_audio_slices"] as? [NSNumber])?.map { $0.uint8Value } ?? []
                    let rawRedacted = (entry["raw_bytes_redacted"] as? Bool) ?? false
                    if !tiles.isEmpty || !slices.isEmpty {
                        parsedRedactions.append(
                            EsperRedactedSegmentInfo(
                                id: segIdx,
                                segmentIndex: segIdx,
                                redactedTiles: tiles,
                                redactedAudioSlices: slices,
                                rawBytesRedacted: rawRedacted
                            )
                        )
                    }
                }
            }
            parsedDuration = root["duration_seconds"] as? Double
            parsedSegCount = (root["segment_count"] as? NSNumber)?.uint64Value
            if let rawFailure = root["failure_reason"] as? String {
                let trimmed = rawFailure.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    parsedFailureReason = trimmed
                }
            }
        }

        let maxSrcTrimmed = report.timeBounds.tMaxSource?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.tMaxSource = (maxSrcTrimmed?.isEmpty == false) ? maxSrcTrimmed : nil

        let verifiedOffline = report.timeBounds.verifiedOffline
        self.tMinVerifiedOffline = verifiedOffline
        self.tsaPqProtected = report.timeBounds.tsaPqProtected
        let tMinSrc = report.timeBounds.tMinSource
        if verifiedOffline {
            self.tMinSourceLabel = tMinSrc == "RFC3161_TSA"
                ? "RFC 3161 Start"
                : (tMinSrc.isEmpty ? "Verified Start" : tMinSrc)
        } else if tMinSrc == "RFC3161_TSA" {
            self.tMinSourceLabel = "RFC 3161 Start (Test / Unverified)"
        } else if tMinSrc == "TEST_OFFLINE" {
            self.tMinSourceLabel = "Anchor Clock (Test / Unverified)"
        } else if !tMinSrc.isEmpty {
            self.tMinSourceLabel = "Anchor Clock (\(tMinSrc), Unverified)"
        } else {
            self.tMinSourceLabel = "Anchor Clock (Unverified)"
        }

        let resolvedVerdict = report.overallVerdict.isEmpty
            ? (parsedSessionEval?.overallVerdict ?? fallbackLeaf0?.eval.verdict ?? "INCONCLUSIVE")
            : report.overallVerdict
        self.overallVerdict = resolvedVerdict
        self.verdictCode = EsperTelemetryFormatters.verdictCode(forVerdict: resolvedVerdict)
        self.ruleSetId = report.ruleSetId.isEmpty ? (parsedSessionEval?.ruleSetId ?? "esper-l1-v1") : report.ruleSetId
        self.deviceModel = report.deviceModel.isEmpty ? "UnknownDevice" : report.deviceModel
        self.trustNote = parsedSessionEval?.trustNote
            ?? "Layer 1 physical telemetry evaluates single-shot Rear dual-camera epipolar planarity (0.2-3 m effective range) or Front unfiltered TrueDepth 3D geometry and outputs a signed 6x4 spatial tile map. PLANAR_CONSISTENT means no 3D depth step exceeded noise bounds (consistent with a flat surface, curved monitor ambiguity, or >4 m distant scene); it is physical scene context separate from Layer 2 hardware signing."
        self.sessionEvaluation = parsedSessionEval
        self.latestLeaf0 = report.latestLeaf0 ?? parsedSegments.last?.leaf0 ?? fallbackLeaf0
        self.segmentLeaf0s = parsedSegments
        self.redactionMap = parsedRedactions
        self.durationSeconds = parsedDuration
        self.segmentCount = parsedSegCount
        self.failureReason = parsedFailureReason

        let isIncomplete = report.isVerifiedIncomplete
        switch report.mediaClassification {
        case .authentic:
            let computedLabel: String
            let baseCaution: Bool
            if isIncomplete {
                computedLabel = isRedacted
                    ? "Verified Edited (Truncated)"
                    : "Verified (Truncated Session)"
                baseCaution = true
            } else {
                switch resolvedVerdict {
                case "3D_VERIFIED":
                    computedLabel = isRedacted ? "Verified Edited (3D Scene)" : "Verified 3D Scene"
                    baseCaution = false
                case "TELEMETRY_ABSENT":
                    computedLabel = isRedacted
                        ? "Verified Edited (No L1 Telemetry)"
                        : "Verified Capture (No L1 Telemetry)"
                    baseCaution = false
                case "PLANAR_CONSISTENT":
                    computedLabel = isRedacted
                        ? "Verified Edited (Planar / Distant)"
                        : "Planar Surface / Distant Scene"
                    baseCaution = true
                default:
                    computedLabel = isRedacted
                        ? "Verified Edited (Inconclusive L1)"
                        : "Inconclusive Physical Context"
                    baseCaution = true
                }
            }
            self.primaryLabel = computedLabel
            self.sealState = (baseCaution || isTest) ? .caution(computedLabel) : .verified
        case .altered, .incompatible:
            self.sealState = .unverified
            self.primaryLabel = "No Esper proof / Altered"
        }
    }
}

/// Top-right Seal Badge displayed on the full-screen media viewer.
public struct SealBadgeView: View {
    public let report: VerificationReport
    public let compact: Bool
    public let isEditedFromVerifiedOriginal: Bool
    public let onTap: () -> Void

    private var summary: EsperVerificationSummary {
        EsperVerificationSummary(report: report)
    }

    private var showEditedFromVerifiedWarning: Bool {
        isEditedFromVerifiedOriginal && report.mediaClassification != .authentic
    }

    public init(
        report: VerificationReport,
        compact: Bool = false,
        isEditedFromVerifiedOriginal: Bool = false,
        onTap: @escaping () -> Void
    ) {
        self.report = report
        self.compact = compact
        self.isEditedFromVerifiedOriginal = isEditedFromVerifiedOriginal
        self.onTap = onTap
    }

    public var body: some View {
        Button(action: onTap) {
            if compact {
                HStack(spacing: 5) {
                    Image(systemName: iconName)
                        .font(.caption.weight(.semibold))
                        .foregroundColor(badgeColor)

                    VStack(alignment: .leading, spacing: 0) {
                        Text(compactLabel)
                            .font(.caption.weight(.semibold))
                            .foregroundColor(.white)
                            .lineLimit(1)

                        if let compactSubtitle = compactSubtitle {
                            Text(compactSubtitle)
                                .font(.system(size: 9, weight: .medium))
                                .foregroundColor(
                                    showEditedFromVerifiedWarning
                                        ? .red.opacity(0.95)
                                        : (summary.isTestRoot ? .orange.opacity(0.95) : .white.opacity(0.75))
                                )
                                .lineLimit(1)
                        }
                    }

                    Image(systemName: "chevron.right")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundColor(.white.opacity(0.65))
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(.ultraThinMaterial, in: Capsule())
                .overlay(
                    Capsule()
                        .strokeBorder(badgeColor.opacity(0.6), lineWidth: 1)
                )
            } else {
                HStack(spacing: 8) {
                    Image(systemName: iconName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(badgeColor)

                    VStack(alignment: .leading, spacing: 1) {
                        Text(showEditedFromVerifiedWarning ? "Edited After Capture" : summary.primaryLabel)
                            .font(.caption.weight(.semibold))
                            .foregroundColor(.white)
                            .lineLimit(1)

                        if showEditedFromVerifiedWarning {
                            Text("Edited in Photos • Tap for details")
                                .font(.caption2)
                                .foregroundColor(.red.opacity(0.95))
                        } else if summary.isRedacted && summary.isTestRoot && summary.sealState != .unverified {
                            Text("Redacted • \(summary.trustRootBadgeLabel)")
                                .font(.caption2)
                                .foregroundColor(.orange.opacity(0.95))
                        } else if summary.isTestRoot && summary.sealState != .unverified {
                            Text("\(summary.trustRootBadgeLabel) • Tap for Layer 1/2 proof")
                                .font(.caption2)
                                .foregroundColor(.orange.opacity(0.95))
                        } else if summary.isRedacted && summary.sealState != .unverified {
                            Text("Redacted • \(summary.ruleSetId)")
                                .font(.caption2)
                                .foregroundColor(.white.opacity(0.85))
                        } else {
                            Text("Tap for Layer 1 / Layer 2 proof details")
                                .font(.caption2)
                                .foregroundColor(.white.opacity(0.75))
                        }
                    }

                    Image(systemName: "chevron.right")
                        .font(.caption2.weight(.bold))
                        .foregroundColor(.white.opacity(0.7))
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(.ultraThinMaterial, in: Capsule())
                .overlay(
                    Capsule()
                        .strokeBorder(badgeColor.opacity(0.65), lineWidth: 1)
                )
            }
        }
        .buttonStyle(.plain)
    }

    private var compactLabel: String {
        if showEditedFromVerifiedWarning {
            return "Altered"
        }
        switch report.mediaClassification {
        case .authentic:
            if report.isVerifiedIncomplete {
                return "Truncated"
            }
            switch summary.overallVerdict {
            case "3D_VERIFIED":
                return "3D Verified"
            case "TELEMETRY_ABSENT":
                return "Verified"
            case "PLANAR_CONSISTENT":
                return "Planar"
            default:
                return "Inconclusive"
            }
        case .altered, .incompatible:
            return "No Proof"
        }
    }

    private var compactSubtitle: String? {
        if showEditedFromVerifiedWarning {
            return "Edited in Photos"
        }
        guard summary.sealState != .unverified else { return nil }
        if summary.isRedacted && summary.isTestRoot {
            return "Redacted • Dev"
        }
        if summary.isTestRoot {
            return "Dev Build"
        }
        if summary.isRedacted {
            return "Redacted"
        }
        return nil
    }

    private var iconName: String {
        if showEditedFromVerifiedWarning {
            return "xmark.seal.fill"
        }
        switch summary.sealState {
        case .verified:
            return summary.isRedacted ? "checkmark.shield.fill" : "checkmark.seal.fill"
        case .caution:
            return "exclamationmark.triangle.fill"
        case .unverified:
            return "xmark.seal.fill"
        }
    }

    private var badgeColor: Color {
        if showEditedFromVerifiedWarning {
            return .red
        }
        switch summary.sealState {
        case .verified:
            return .green
        case .caution:
            return (summary.overallVerdict == "PLANAR_CONSISTENT" || summary.isTestRoot) ? .orange : .yellow
        case .unverified:
            return .red
        }
    }
}

/// Frosted 2-segment toggle pill allowing instant A/B cycling between an Apple Photos
/// edited render and its untouched verified Esper original.
public struct EsperVersionTogglePill: View {
    @Binding public var mode: EsperPhotoVersionMode
    public var onToggle: ((EsperPhotoVersionMode) -> Void)?

    public init(
        mode: Binding<EsperPhotoVersionMode>,
        onToggle: ((EsperPhotoVersionMode) -> Void)? = nil
    ) {
        self._mode = mode
        self.onToggle = onToggle
    }

    public var body: some View {
        HStack(spacing: 3) {
            segmentButton(
                target: .edited,
                title: "Edited",
                icon: "xmark.seal.fill",
                activeTint: .red,
                accessibilityLabel: "View Edited Version"
            )
            segmentButton(
                target: .original,
                title: "Esper Original",
                icon: "checkmark.seal.fill",
                activeTint: .green,
                accessibilityLabel: "View Esper Original"
            )
        }
        .padding(3)
        .background(.ultraThinMaterial, in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(Color.white.opacity(0.16), lineWidth: 1)
        )
        .shadow(color: .black.opacity(0.35), radius: 10, y: 4)
    }

    private func segmentButton(
        target: EsperPhotoVersionMode,
        title: String,
        icon: String,
        activeTint: Color,
        accessibilityLabel: String
    ) -> some View {
        let isSelected = (mode == target)
        return Button {
            guard mode != target else { return }
            UISelectionFeedbackGenerator().selectionChanged()
            withAnimation(.easeInOut(duration: 0.16)) {
                mode = target
            }
            onToggle?(target)
        } label: {
            HStack(spacing: 5) {
                Image(systemName: icon)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(isSelected ? activeTint : .white.opacity(0.55))
                Text(title)
                    .font(.caption.weight(isSelected ? .semibold : .medium))
                    .foregroundColor(isSelected ? .white : .white.opacity(0.68))
                    .lineLimit(1)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background {
                if isSelected {
                    Capsule()
                        .fill(activeTint.opacity(0.24))
                        .overlay(
                            Capsule()
                                .strokeBorder(activeTint.opacity(0.55), lineWidth: 1)
                        )
                }
            }
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(accessibilityLabel)
        .accessibilityAddTraits(isSelected ? [.isSelected] : [])
    }
}
