//! Plain-language physical context summaries and Leaf 0 report structs for JSON and UI output.

use crate::evaluator::{evaluate_leaf0_payload, EvalResult, SessionTelemetryEvaluation, Verdict};
use esper_types::{
    CameraFacing, CaptureStatus, Leaf0Extension, Leaf0Payload, LENS_PAIR_TELE_W, LENS_PAIR_UW_W,
    LENS_PAIR_W_UW,
};
use serde::{Deserialize, Serialize};

/// Maps Rear `lens_pair_id` (`0, 1, 2, or 7`) to a human label.
pub const fn lens_pair_label(lens_pair_id: u8) -> &'static str {
    match lens_pair_id {
        LENS_PAIR_UW_W => "UW_W",
        LENS_PAIR_W_UW => "W_UW",
        LENS_PAIR_TELE_W => "TELE_W",
        _ => "NONE",
    }
}

/// Decoded Rear telemetry extension fields for reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RearSegmentFields {
    pub lens_pair: String,
    pub zoom_d10: u8,
    pub wide_lut_applied: bool,
    pub ultrawide_gdc_on: bool,
    pub n_matches: u16,
    pub epi_ok_pct: u8,
    pub sigma_perp_urad: u16,
    pub tau_epi_urad: u16,
    pub p_nonplanar_bp: u16,
    pub center_p_nonplanar_bp: u16,
    pub tile_map_6x4: Vec<u8>,
}

/// Decoded Front TrueDepth extension fields for reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontSegmentFields {
    pub td_accuracy_abs: bool,
    pub td_quality_high: bool,
    pub td_valid_pct: u8,
    pub td_median_mm: u16,
    pub tau_mm_x10: u16,
    pub p_nonplanar_bp: u16,
    pub center_p_nonplanar_bp: u16,
    pub tile_map_6x4: Vec<u8>,
}

/// Per-segment decoded Leaf 0 report attached to `VerificationReport.segment_scorecards`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentScorecardReport {
    pub segment_index: u32,
    pub cbor_len: usize,
    pub cbor_hex: String,
    pub schema_ver: u8,
    pub capture_us: u64,
    pub max_skew_us: u16,
    pub facing: CameraFacing,
    pub capture_status: CaptureStatus,
    pub flags: u16,
    pub ext_id: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rear: Option<RearSegmentFields>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub front: Option<FrontSegmentFields>,
    pub evaluation: EvalResult,
}

/// High-level summary of Leaf 0 fields across a verified session (Photo or Video).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScorecardSummary {
    pub schema_ver: u8,
    pub facing: String,
    pub device_model: String,
    pub max_skew_us: u16,
    pub capture_status: String,
    pub ext_id: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lens_pair: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zoom_d10: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wide_lut_applied: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ultrawide_gdc_on: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub n_matches: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epi_ok_pct: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sigma_perp_urad: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tau_epi_urad: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub td_accuracy_abs: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub td_quality_high: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub td_valid_pct: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub td_median_mm: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tau_mm_x10: Option<u16>,
    pub p_nonplanar_bp: u16,
    pub center_p_nonplanar_bp: u16,
    pub tiles_planar: u8,
    pub tiles_depth_step: u8,
    pub tiles_unobservable: u8,
    pub tile_map_6x4: Vec<u8>,
}

/// Decodes a canonical Leaf 0 CBOR blob into [`SegmentScorecardReport`].
pub fn build_segment_report(
    segment_index: u32,
    leaf0_cbor: &[u8],
) -> Option<SegmentScorecardReport> {
    let payload = Leaf0Payload::from_cbor_strict_leaf0(leaf0_cbor).ok()?;
    let flags = payload.decode_flags().ok()?;
    let ext = payload.decode_extension().ok()?;
    let evaluation = evaluate_leaf0_payload(&payload).ok()?;

    let mut rear = None;
    let mut front = None;
    match ext {
        Leaf0Extension::Rear(r) => {
            rear = Some(RearSegmentFields {
                lens_pair: lens_pair_label(flags.lens_pair_id).to_string(),
                zoom_d10: r.zoom_d10,
                wide_lut_applied: flags.wide_lut_applied(),
                ultrawide_gdc_on: flags.ultrawide_gdc_on(),
                n_matches: r.n_matches,
                epi_ok_pct: r.epi_ok_pct,
                sigma_perp_urad: r.sigma_perp_urad,
                tau_epi_urad: r.tau_epi_urad,
                p_nonplanar_bp: r.p_nonplanar_bp,
                center_p_nonplanar_bp: r.center_p_nonplanar_bp,
                tile_map_6x4: r.tile_map_6x4.to_codes().to_vec(),
            });
        }
        Leaf0Extension::Front(f) => {
            front = Some(FrontSegmentFields {
                td_accuracy_abs: flags.td_accuracy_abs(),
                td_quality_high: flags.td_quality_high(),
                td_valid_pct: f.td_valid_pct,
                td_median_mm: f.td_median_mm,
                tau_mm_x10: f.tau_mm_x10,
                p_nonplanar_bp: f.p_nonplanar_bp,
                center_p_nonplanar_bp: f.center_p_nonplanar_bp,
                tile_map_6x4: f.tile_map_6x4.to_codes().to_vec(),
            });
        }
        Leaf0Extension::None | Leaf0Extension::Unknown { .. } => {}
    }

    Some(SegmentScorecardReport {
        segment_index,
        cbor_len: leaf0_cbor.len(),
        cbor_hex: hex_encode(leaf0_cbor),
        schema_ver: payload.schema_ver,
        capture_us: payload.capture_us,
        max_skew_us: payload.max_skew_us,
        facing: flags.facing,
        capture_status: flags.capture_status,
        flags: payload.flags,
        ext_id: payload.ext_id,
        rear,
        front,
        evaluation,
    })
}

/// Aggregates segment reports into [`ScorecardSummary`].
pub fn summarize_reports(
    reports: &[SegmentScorecardReport],
    device_model: &str,
) -> ScorecardSummary {
    let Some(first) = reports.first() else {
        return ScorecardSummary {
            device_model: device_model.to_string(),
            ..Default::default()
        };
    };

    let worst_skew = reports.iter().map(|r| r.max_skew_us).max().unwrap_or(0);
    if first.ext_id == esper_types::EXT_ID_NONE {
        return ScorecardSummary {
            schema_ver: first.schema_ver,
            facing: "NONE".to_string(),
            device_model: device_model.to_string(),
            max_skew_us: worst_skew,
            capture_status: first.capture_status.as_str().to_string(),
            ext_id: first.ext_id,
            tiles_unobservable: 24,
            tile_map_6x4: vec![0; 24],
            ..Default::default()
        };
    }

    let ev = &first.evaluation;
    if let Some(r) = &first.rear {
        return ScorecardSummary {
            schema_ver: first.schema_ver,
            facing: first.facing.as_str().to_string(),
            device_model: device_model.to_string(),
            max_skew_us: worst_skew,
            capture_status: first.capture_status.as_str().to_string(),
            ext_id: first.ext_id,
            lens_pair: Some(r.lens_pair.clone()),
            zoom_d10: Some(r.zoom_d10),
            wide_lut_applied: Some(r.wide_lut_applied),
            ultrawide_gdc_on: Some(r.ultrawide_gdc_on),
            n_matches: Some(r.n_matches),
            epi_ok_pct: Some(r.epi_ok_pct),
            sigma_perp_urad: Some(r.sigma_perp_urad),
            tau_epi_urad: Some(r.tau_epi_urad),
            p_nonplanar_bp: ev.p_nonplanar_bp,
            center_p_nonplanar_bp: ev.center_p_nonplanar_bp,
            tiles_planar: ev.tiles_planar,
            tiles_depth_step: ev.tiles_depth_step,
            tiles_unobservable: ev.tiles_unobservable,
            tile_map_6x4: ev.tile_map_6x4.clone(),
            ..Default::default()
        };
    }
    if let Some(f) = &first.front {
        return ScorecardSummary {
            schema_ver: first.schema_ver,
            facing: first.facing.as_str().to_string(),
            device_model: device_model.to_string(),
            max_skew_us: worst_skew,
            capture_status: first.capture_status.as_str().to_string(),
            ext_id: first.ext_id,
            td_accuracy_abs: Some(f.td_accuracy_abs),
            td_quality_high: Some(f.td_quality_high),
            td_valid_pct: Some(f.td_valid_pct),
            td_median_mm: Some(f.td_median_mm),
            tau_mm_x10: Some(f.tau_mm_x10),
            p_nonplanar_bp: ev.p_nonplanar_bp,
            center_p_nonplanar_bp: ev.center_p_nonplanar_bp,
            tiles_planar: ev.tiles_planar,
            tiles_depth_step: ev.tiles_depth_step,
            tiles_unobservable: ev.tiles_unobservable,
            tile_map_6x4: ev.tile_map_6x4.clone(),
            ..Default::default()
        };
    }

    ScorecardSummary {
        schema_ver: first.schema_ver,
        facing: first.facing.as_str().to_string(),
        device_model: device_model.to_string(),
        max_skew_us: worst_skew,
        capture_status: first.capture_status.as_str().to_string(),
        ext_id: first.ext_id,
        tiles_unobservable: 24,
        tile_map_6x4: vec![0; 24],
        ..Default::default()
    }
}

/// Generates a concise court-admissible summary string for a single Leaf 0 payload.
pub fn generate_physical_context_summary(payload: &Leaf0Payload) -> String {
    let Ok(flags) = payload.decode_flags() else {
        return "Layer 1 Leaf 0 flags invalid.".to_string();
    };
    let Ok(ev) = evaluate_leaf0_payload(payload) else {
        return "Layer 1 Leaf 0 extension invalid.".to_string();
    };
    match payload.decode_extension() {
        Ok(Leaf0Extension::None) => {
            "Layer 1 physical telemetry not recorded (telemetry-blind capture).".to_string()
        }
        Ok(Leaf0Extension::Unknown { ext_id, .. }) => format!(
            "Layer 1 extension id {ext_id} unrecognized by this verifier ({})",
            Verdict::TelemetryAbsent
        ),
        Ok(Leaf0Extension::Rear(r)) => format!(
            "Rear {} z={:.1}x [{} | {}]: p_3D={:.3} (ctr={:.3}), matches={} (epi_ok={}%), sigma_perp={}urad, tau={}urad, tiles(P={},3D={},?={}), skew={}us",
            lens_pair_label(flags.lens_pair_id),
            f64::from(r.zoom_d10) * 0.1,
            ev.verdict,
            ev.reason,
            f64::from(r.p_nonplanar_bp) * 0.0001,
            f64::from(r.center_p_nonplanar_bp) * 0.0001,
            r.n_matches,
            r.epi_ok_pct,
            r.sigma_perp_urad,
            r.tau_epi_urad,
            ev.tiles_planar,
            ev.tiles_depth_step,
            ev.tiles_unobservable,
            payload.max_skew_us
        ),
        Ok(Leaf0Extension::Front(f)) => format!(
            "Front TrueDepth [{} | {}]: p_3D={:.3} (ctr={:.3}), valid={}%, z={}mm, tau={:.1}mm, tiles(P={},3D={},?={}), skew={}us",
            ev.verdict,
            ev.reason,
            f64::from(f.p_nonplanar_bp) * 0.0001,
            f64::from(f.center_p_nonplanar_bp) * 0.0001,
            f.td_valid_pct,
            f.td_median_mm,
            f64::from(f.tau_mm_x10) * 0.1,
            ev.tiles_planar,
            ev.tiles_depth_step,
            ev.tiles_unobservable,
            payload.max_skew_us
        ),
        Err(_) => "Layer 1 Leaf 0 extension invalid.".to_string(),
    }
}

/// Generates a concise session-level summary string.
pub fn generate_session_physical_context_summary(eval: &SessionTelemetryEvaluation) -> String {
    if eval.overall_verdict == Verdict::TelemetryAbsent {
        return format!(
            "Layer 1 physical telemetry not recorded across {} segment(s) (TELEMETRY_ABSENT).",
            eval.total_segments
        );
    }
    format!(
        "Layer 1 ({}) {}: {} segments (3D={}, Planar={}, Inconclusive={}, Absent={}).",
        eval.rule_set_id,
        eval.overall_verdict,
        eval.total_segments,
        eval.verified_3d_segments,
        eval.planar_consistent_segments,
        eval.inconclusive_segments,
        eval.telemetry_absent_segments
    )
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
