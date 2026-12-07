//! Esper Layer 1 Physical Telemetry Core (`schema_ver = 1`, deterministic Stage 3 Photo Mode).
//!
//! Provides bit-exact deterministic Rust implementations across architectures (`libm`) with
//! `#![forbid(unsafe_code)]`:
//! - [`math`]: Deterministic `SplitMix64`, `3x3` projective math, and `9x9`/`3x3` Jacobi eigensolvers.
//! - [`rear_stereo`]: Area downsample, binomial anti-aliasing, projective warp, tile-stratified
//!   Shi-Tomasi corners, 2-level symmetric epipolar ZNCC + reverse check, SplitMix64 Normalized DLT
//!   homography, 3-constant holistic scoring, and `6x4` spatial tile map.
//! - [`front_truedepth`]: Unfiltered `DepthFloat16` back-projection, radial `inverseLUT`
//!   undistortion, `SplitMix64` plane RANSAC + `3x3` Jacobi polish, and `6x4` spatial tile map.
//! - [`pipeline`], [`evaluator`], & [`summary`]: Photo capture pipelines, telemetry-blind video
//!   Leaf 0 constructor (`ext_id = 0`), and stateless RFC 8949 CDE evaluation.
#![forbid(unsafe_code)]

pub mod evaluator;
pub mod front_truedepth;
pub mod math;
pub mod pipeline;
pub mod rear_stereo;
pub mod summary;

pub use evaluator::{
    evaluate_leaf0, evaluate_leaf0_payload, evaluate_photo_session, evaluate_video_segments,
    EvalResult, SegmentEvaluationEntry, SessionTelemetryEvaluation, TelemetryError, Verdict,
    P_HIGH_BP, P_LOW_BP, RULE_SET_ID, TELEMETRY_TRUST_NOTE,
};
pub use front_truedepth::{
    analyze_front_truedepth, DepthMapF16View, FrontTrueDepthResult, LensDistortion,
    TrueDepthMetadata, FRONT_FLOOR_MM, VALID_PCT_MIN_FRONT,
};
pub use pipeline::{
    process_front_photo, process_rear_photo, telemetry_blind_leaf0, FrontPhotoInput,
    RearPhotoInput, MAX_FRONT_DEPTH_SKEW_US, MAX_IMU_EXCESS_SKEW_US, MAX_REAR_PAIR_SKEW_US,
};
pub use rear_stereo::{
    analyze_rear_stereo, Extrinsics, Intrinsics, RearStereoInput, RearStereoResult, YPlaneView,
    K_SIGMA, MIN_EPI_OK_PCT, MIN_OBS_TILES_REAR, N_MIN_REAR, REAR_FLOOR_URAD,
};
pub use summary::{
    build_segment_report, generate_physical_context_summary,
    generate_session_physical_context_summary, lens_pair_label, summarize_reports,
    FrontSegmentFields, RearSegmentFields, ScorecardSummary, SegmentScorecardReport,
};

use esper_types::{
    CameraFacing, CaptureStatus, FrontExtV1, Leaf0Flags, Leaf0Payload, RearExtV1, TileMap6x4,
    TileState, LENS_PAIR_W_UW, TILE_COUNT,
};

/// Returns a deterministic baseline Rear [`Leaf0Payload`] representing a real 3D physical scene
/// (suitable for conformance fixtures, manifest tests, and fallback-free synthetic generation).
pub fn default_rear_3d_leaf0(capture_us: u64) -> Leaf0Payload {
    let mut tiles = [TileState::Planar; TILE_COUNT];
    for idx in [1, 2, 7, 8, 13, 14, 15, 20] {
        tiles[idx] = TileState::DepthStep;
    }
    Leaf0Payload::from_rear(
        capture_us,
        1_200,
        Leaf0Flags {
            facing: CameraFacing::Rear,
            capture_status: CaptureStatus::Valid,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: LENS_PAIR_W_UW,
        },
        RearExtV1 {
            zoom_d10: 10,
            n_matches: 240,
            epi_ok_pct: 94,
            sigma_perp_urad: 460,
            tau_epi_urad: 1_035,
            p_nonplanar_bp: 3_400,
            center_p_nonplanar_bp: 3_800,
            tile_map_6x4: TileMap6x4::pack(&tiles),
        },
    )
    .unwrap_or_default()
}

/// Returns a deterministic baseline Front [`Leaf0Payload`] representing an unfiltered real 3D selfie.
pub fn default_front_3d_leaf0(capture_us: u64) -> Leaf0Payload {
    let mut tiles = [TileState::DepthStep; TILE_COUNT];
    tiles[0] = TileState::Planar;
    tiles[5] = TileState::Planar;
    Leaf0Payload::from_front(
        capture_us,
        800,
        Leaf0Flags {
            facing: CameraFacing::Front,
            capture_status: CaptureStatus::Valid,
            flag_bit4: true,
            flag_bit5: true,
            lens_pair_id: 0,
        },
        FrontExtV1 {
            td_valid_pct: 84,
            td_median_mm: 520,
            tau_mm_x10: 120,
            p_nonplanar_bp: 4_800,
            center_p_nonplanar_bp: 5_200,
            tile_map_6x4: TileMap6x4::pack(&tiles),
        },
    )
    .unwrap_or_default()
}
