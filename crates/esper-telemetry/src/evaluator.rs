//! Stateless Layer 1 Leaf 0 evaluator implementing the 3-constant holistic decision rule.

use std::fmt;

use crate::rear_stereo::{MIN_EPI_OK_PCT, MIN_OBS_TILES_REAR, N_MIN_REAR};
use esper_types::{
    CameraFacing, CaptureStatus, Leaf0Extension, Leaf0Payload, TypesError, LEAF0_MAX_BYTES,
    LENS_PAIR_TELE_W, TILE_COUNT,
};
use serde::{Deserialize, Serialize};

/// Version identifier of the normative Layer 1 physical telemetry evaluator.
pub const RULE_SET_ID: &str = "esper-l1-v1";

/// Thresholds in basis points (`1000 = 0.100`, `1800 = 0.180`).
pub const P_LOW_BP: u16 = 1_000;
pub const P_HIGH_BP: u16 = 1_800;

/// Normative trust disclosure attached to every telemetry evaluation report.
pub const TELEMETRY_TRUST_NOTE: &str = "Layer 1 physical telemetry evaluates single-shot Rear dual-camera epipolar planarity (0.2-3 m effective range) or Front unfiltered TrueDepth 3D geometry and outputs a signed 6x4 spatial tile map. PLANAR_CONSISTENT means no 3D depth step exceeded noise bounds (consistent with a flat surface, curved monitor ambiguity, or >4 m distant scene); it is physical scene context separate from Layer 2 hardware signing.";

/// Deterministic Layer 1 telemetry verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Verdict {
    #[serde(rename = "3D_VERIFIED")]
    Verified3D,
    #[serde(rename = "PLANAR_CONSISTENT")]
    PlanarConsistent,
    #[serde(rename = "INCONCLUSIVE")]
    Inconclusive,
    #[serde(rename = "TELEMETRY_ABSENT")]
    TelemetryAbsent,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified3D => "3D_VERIFIED",
            Self::PlanarConsistent => "PLANAR_CONSISTENT",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::TelemetryAbsent => "TELEMETRY_ABSENT",
        }
    }

    pub const fn code(self) -> u8 {
        match self {
            Self::Verified3D => 0,
            Self::PlanarConsistent => 1,
            Self::Inconclusive => 2,
            Self::TelemetryAbsent => 3,
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors emitted when decoding or evaluating untrusted Leaf 0 bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TelemetryError {
    Leaf0Validation(String),
}

impl fmt::Display for TelemetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Leaf0Validation(msg) => write!(f, "Leaf 0 validation error: {msg}"),
        }
    }
}

impl std::error::Error for TelemetryError {}

impl From<TypesError> for TelemetryError {
    fn from(err: TypesError) -> Self {
        Self::Leaf0Validation(err.to_string())
    }
}

/// Deterministic stateless evaluation result for one Leaf 0 CBOR record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalResult {
    pub verdict: Verdict,
    pub rule_set_id: String,
    pub facing: CameraFacing,
    pub capture_status: CaptureStatus,
    pub p_nonplanar_bp: u16,
    pub center_p_nonplanar_bp: u16,
    pub epi_ok_pct: u8,
    pub tiles_planar: u8,
    pub tiles_depth_step: u8,
    pub tiles_unobservable: u8,
    pub tile_map_6x4: Vec<u8>,
    pub reason: String,
}

/// Session-level Layer 1 evaluation summary (Photo capture or telemetry-blind Video container).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTelemetryEvaluation {
    pub rule_set_id: String,
    pub trust_note: String,
    pub overall_verdict: Verdict,
    pub total_segments: usize,
    pub verified_3d_segments: usize,
    pub planar_consistent_segments: usize,
    pub inconclusive_segments: usize,
    pub telemetry_absent_segments: usize,
    pub segments: Vec<SegmentEvaluationEntry>,
}

/// Per-segment verdict record included in [`SessionTelemetryEvaluation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentEvaluationEntry {
    pub segment_index: u32,
    pub verdict: Verdict,
    pub facing: CameraFacing,
    pub capture_status: CaptureStatus,
    pub p_nonplanar_bp: u16,
    pub center_p_nonplanar_bp: u16,
    pub tiles_planar: u8,
    pub tiles_depth_step: u8,
    pub tiles_unobservable: u8,
    pub reason: String,
}

/// Decodes an untrusted Leaf 0 CBOR blob (`<= 128` bytes, canonical RFC 8949 CDE) and evaluates it.
pub fn evaluate_leaf0(leaf0_cbor: &[u8]) -> Result<EvalResult, TelemetryError> {
    if leaf0_cbor.len() > LEAF0_MAX_BYTES {
        return Err(TelemetryError::Leaf0Validation(format!(
            "Leaf 0 length {} exceeds max {} bytes",
            leaf0_cbor.len(),
            LEAF0_MAX_BYTES
        )));
    }
    let payload = Leaf0Payload::from_cbor_strict_leaf0(leaf0_cbor)?;
    evaluate_leaf0_payload(&payload)
}

/// Evaluates an already-validated [`Leaf0Payload`].
pub fn evaluate_leaf0_payload(payload: &Leaf0Payload) -> Result<EvalResult, TelemetryError> {
    let flags = payload.decode_flags()?;
    let ext = payload.decode_extension()?;

    match ext {
        Leaf0Extension::None => Ok(EvalResult {
            verdict: Verdict::TelemetryAbsent,
            rule_set_id: RULE_SET_ID.to_string(),
            facing: flags.facing,
            capture_status: flags.capture_status,
            p_nonplanar_bp: 0,
            center_p_nonplanar_bp: 0,
            epi_ok_pct: 0,
            tiles_planar: 0,
            tiles_depth_step: 0,
            tiles_unobservable: TILE_COUNT as u8,
            tile_map_6x4: vec![0; TILE_COUNT],
            reason: "TELEMETRY_BLIND_SEGMENT".to_string(),
        }),
        Leaf0Extension::Unknown { ext_id, .. } => Ok(EvalResult {
            verdict: Verdict::TelemetryAbsent,
            rule_set_id: RULE_SET_ID.to_string(),
            facing: flags.facing,
            capture_status: flags.capture_status,
            p_nonplanar_bp: 0,
            center_p_nonplanar_bp: 0,
            epi_ok_pct: 0,
            tiles_planar: 0,
            tiles_depth_step: 0,
            tiles_unobservable: TILE_COUNT as u8,
            tile_map_6x4: vec![0; TILE_COUNT],
            reason: format!("UNSUPPORTED_EXTENSION_ID_{ext_id}"),
        }),
        Leaf0Extension::Rear(rear) => {
            let (tp, ts, tu) = rear.tile_map_6x4.counts();
            let obs_tiles = tp + ts;
            let codes = rear.tile_map_6x4.to_codes().to_vec();

            if flags.capture_status != CaptureStatus::Valid {
                return Ok(EvalResult {
                    verdict: Verdict::Inconclusive,
                    rule_set_id: RULE_SET_ID.to_string(),
                    facing: CameraFacing::Rear,
                    capture_status: flags.capture_status,
                    p_nonplanar_bp: rear.p_nonplanar_bp,
                    center_p_nonplanar_bp: rear.center_p_nonplanar_bp,
                    epi_ok_pct: rear.epi_ok_pct,
                    tiles_planar: tp,
                    tiles_depth_step: ts,
                    tiles_unobservable: tu,
                    tile_map_6x4: codes,
                    reason: format!("STATUS_{}", flags.capture_status.as_str()),
                });
            }

            if flags.lens_pair_id != LENS_PAIR_TELE_W && !flags.ultrawide_gdc_on() {
                return Ok(EvalResult {
                    verdict: Verdict::Inconclusive,
                    rule_set_id: RULE_SET_ID.to_string(),
                    facing: CameraFacing::Rear,
                    capture_status: flags.capture_status,
                    p_nonplanar_bp: rear.p_nonplanar_bp,
                    center_p_nonplanar_bp: rear.center_p_nonplanar_bp,
                    epi_ok_pct: rear.epi_ok_pct,
                    tiles_planar: tp,
                    tiles_depth_step: ts,
                    tiles_unobservable: tu,
                    tile_map_6x4: codes,
                    reason: "ULTRAWIDE_GDC_DISABLED".to_string(),
                });
            }

            if (rear.n_matches as usize) < N_MIN_REAR
                || rear.epi_ok_pct < MIN_EPI_OK_PCT
                || obs_tiles < MIN_OBS_TILES_REAR
            {
                return Ok(EvalResult {
                    verdict: Verdict::Inconclusive,
                    rule_set_id: RULE_SET_ID.to_string(),
                    facing: CameraFacing::Rear,
                    capture_status: flags.capture_status,
                    p_nonplanar_bp: rear.p_nonplanar_bp,
                    center_p_nonplanar_bp: rear.center_p_nonplanar_bp,
                    epi_ok_pct: rear.epi_ok_pct,
                    tiles_planar: tp,
                    tiles_depth_step: ts,
                    tiles_unobservable: tu,
                    tile_map_6x4: codes,
                    reason: "INSUFFICIENT_OBSERVABILITY".to_string(),
                });
            }

            let (verdict, reason) =
                verdict_from_bp(rear.p_nonplanar_bp, "FAR_OR_BORDERLINE_PARALLAX");
            Ok(EvalResult {
                verdict,
                rule_set_id: RULE_SET_ID.to_string(),
                facing: CameraFacing::Rear,
                capture_status: flags.capture_status,
                p_nonplanar_bp: rear.p_nonplanar_bp,
                center_p_nonplanar_bp: rear.center_p_nonplanar_bp,
                epi_ok_pct: rear.epi_ok_pct,
                tiles_planar: tp,
                tiles_depth_step: ts,
                tiles_unobservable: tu,
                tile_map_6x4: codes,
                reason,
            })
        }
        Leaf0Extension::Front(front) => {
            let (tp, ts, tu) = front.tile_map_6x4.counts();
            let codes = front.tile_map_6x4.to_codes().to_vec();

            if flags.capture_status != CaptureStatus::Valid || front.td_valid_pct < 25 {
                let reason = if flags.capture_status != CaptureStatus::Valid {
                    format!("STATUS_{}", flags.capture_status.as_str())
                } else {
                    "LOW_VALID_DEPTH".to_string()
                };
                return Ok(EvalResult {
                    verdict: Verdict::Inconclusive,
                    rule_set_id: RULE_SET_ID.to_string(),
                    facing: CameraFacing::Front,
                    capture_status: flags.capture_status,
                    p_nonplanar_bp: front.p_nonplanar_bp,
                    center_p_nonplanar_bp: front.center_p_nonplanar_bp,
                    epi_ok_pct: 100,
                    tiles_planar: tp,
                    tiles_depth_step: ts,
                    tiles_unobservable: tu,
                    tile_map_6x4: codes,
                    reason,
                });
            }

            let (verdict, reason) = verdict_from_bp(front.p_nonplanar_bp, "BORDERLINE_DEPTH");
            Ok(EvalResult {
                verdict,
                rule_set_id: RULE_SET_ID.to_string(),
                facing: CameraFacing::Front,
                capture_status: flags.capture_status,
                p_nonplanar_bp: front.p_nonplanar_bp,
                center_p_nonplanar_bp: front.center_p_nonplanar_bp,
                epi_ok_pct: 100,
                tiles_planar: tp,
                tiles_depth_step: ts,
                tiles_unobservable: tu,
                tile_map_6x4: codes,
                reason,
            })
        }
    }
}

fn verdict_from_bp(p_bp: u16, inconclusive_reason: &str) -> (Verdict, String) {
    if p_bp <= P_LOW_BP {
        (Verdict::PlanarConsistent, "PLANAR_CONSISTENT".to_string())
    } else if p_bp >= P_HIGH_BP {
        (Verdict::Verified3D, "3D_VERIFIED".to_string())
    } else {
        (Verdict::Inconclusive, inconclusive_reason.to_string())
    }
}

fn to_entry(segment_index: u32, ev: &EvalResult) -> SegmentEvaluationEntry {
    SegmentEvaluationEntry {
        segment_index,
        verdict: ev.verdict,
        facing: ev.facing,
        capture_status: ev.capture_status,
        p_nonplanar_bp: ev.p_nonplanar_bp,
        center_p_nonplanar_bp: ev.center_p_nonplanar_bp,
        tiles_planar: ev.tiles_planar,
        tiles_depth_step: ev.tiles_depth_step,
        tiles_unobservable: ev.tiles_unobservable,
        reason: ev.reason.clone(),
    }
}

/// Wraps a single photo segment evaluation as a session evaluation.
pub fn evaluate_photo_session(ev: EvalResult) -> SessionTelemetryEvaluation {
    let entry = to_entry(1, &ev);
    SessionTelemetryEvaluation {
        rule_set_id: RULE_SET_ID.to_string(),
        trust_note: TELEMETRY_TRUST_NOTE.to_string(),
        overall_verdict: ev.verdict,
        total_segments: 1,
        verified_3d_segments: usize::from(ev.verdict == Verdict::Verified3D),
        planar_consistent_segments: usize::from(ev.verdict == Verdict::PlanarConsistent),
        inconclusive_segments: usize::from(ev.verdict == Verdict::Inconclusive),
        telemetry_absent_segments: usize::from(ev.verdict == Verdict::TelemetryAbsent),
        segments: vec![entry],
    }
}

/// Summarizes video segment Leaf 0 records (v1 video captures are telemetry-blind -> `TELEMETRY_ABSENT`).
pub fn evaluate_video_segments(segments: &[(u32, EvalResult)]) -> SessionTelemetryEvaluation {
    let mut entries = Vec::with_capacity(segments.len());
    let mut v3d = 0usize;
    let mut pl = 0usize;
    let mut inc = 0usize;
    let mut abs = 0usize;

    for (idx, ev) in segments {
        entries.push(to_entry(*idx, ev));
        match ev.verdict {
            Verdict::Verified3D => v3d += 1,
            Verdict::PlanarConsistent => pl += 1,
            Verdict::Inconclusive => inc += 1,
            Verdict::TelemetryAbsent => abs += 1,
        }
    }

    let overall_verdict = if segments.is_empty() || abs == segments.len() {
        Verdict::TelemetryAbsent
    } else if pl > 0 && v3d == 0 {
        Verdict::PlanarConsistent
    } else if v3d > 0 && pl == 0 {
        Verdict::Verified3D
    } else {
        Verdict::Inconclusive
    };

    SessionTelemetryEvaluation {
        rule_set_id: RULE_SET_ID.to_string(),
        trust_note: TELEMETRY_TRUST_NOTE.to_string(),
        overall_verdict,
        total_segments: segments.len(),
        verified_3d_segments: v3d,
        planar_consistent_segments: pl,
        inconclusive_segments: inc,
        telemetry_absent_segments: abs,
        segments: entries,
    }
}
