//! UniFFI and C-ABI façade (the only crate the iOS app links).
#![deny(unsafe_op_in_unsafe_fn)]

pub mod c_abi;

use esper_telemetry::{
    evaluate_leaf0, generate_physical_context_summary, lens_pair_label, telemetry_blind_leaf0,
    EvalResult, SegmentScorecardReport, Verdict,
};
use esper_types::{CanonicalCbor, Leaf0Extension, Leaf0Payload, LEAF0_MAX_BYTES};
use std::collections::BTreeMap;
use std::fs::File;
use std::sync::{Arc, Mutex};

uniffi::setup_scaffolding!();

// ==============================================================================
// 1. Error Types
// ==============================================================================

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SignerError {
    #[error("Hardware unavailable: {reason}")]
    HardwareUnavailable { reason: String },
    #[error("Signature failed: {reason}")]
    SignatureFailed { reason: String },
    #[error("Key destroyed or invalid")]
    KeyDestroyed,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum DecodeError {
    #[error("Failed to decode segment: {reason}")]
    DecodeFailed { reason: String },
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum EncodeError {
    #[error("Failed to reencode segment: {reason}")]
    EncodeFailed { reason: String },
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum EsperError {
    #[error("Invalid configuration: {reason}")]
    InvalidConfig { reason: String },
    #[error("Capture error: {reason}")]
    CaptureError { reason: String },
    #[error("Crypto error: {reason}")]
    CryptoError { reason: String },
    #[error("Verification error: {reason}")]
    VerificationError { reason: String },
    #[error("Redaction error: {reason}")]
    RedactionError { reason: String },
    #[error("Network error: {reason}")]
    NetworkError { reason: String },
    #[error("IO error: {reason}")]
    IoError { reason: String },
}

// ==============================================================================
// 2. Data Records
// ==============================================================================

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HardwarePublicKeys {
    pub p256_compressed: Vec<u8>,
    pub mldsa65: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SignerCertificate {
    pub cert_type: u8,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TimeToken {
    pub token_type: u8,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PlanarFrame {
    pub width: u32,
    pub height: u32,
    pub y_plane: Vec<u8>,
    pub cb_plane: Vec<u8>,
    pub cr_plane: Vec<u8>,
    pub y_stride: u32,
    pub c_stride: u32,
    pub pts_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TileId {
    pub row: u8,
    pub col: u8,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PcmBlock {
    pub timestamp_ns: u64,
    pub sample_rate: u32,
    pub channels: u16,
    pub samples: Vec<f32>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Leaf0EvalReport {
    pub verdict: String,
    pub verdict_code: u8,
    pub rule_set_id: String,
    pub facing: String,
    pub capture_status: String,
    pub capture_status_code: u8,
    pub p_nonplanar_bp: u16,
    pub center_p_nonplanar_bp: u16,
    pub epi_ok_pct: u8,
    pub tiles_planar: u8,
    pub tiles_depth_step: u8,
    pub tiles_unobservable: u8,
    pub tile_map_6x4: Vec<u8>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DecodedLeaf0Report {
    pub cbor_len: u32,
    pub cbor_hex: String,
    pub schema_ver: u8,
    pub capture_us: u64,
    pub max_skew_us: u16,
    pub facing: String,
    pub capture_status: String,
    pub capture_status_code: u8,
    pub flags: u16,
    pub ext_id: u8,
    pub lens_pair: Option<String>,
    pub zoom_d10: Option<u8>,
    pub wide_lut_applied: Option<bool>,
    pub ultrawide_gdc_on: Option<bool>,
    pub n_matches: Option<u16>,
    pub epi_ok_pct: Option<u8>,
    pub sigma_perp_urad: Option<u16>,
    pub tau_epi_urad: Option<u16>,
    pub td_accuracy_abs: Option<bool>,
    pub td_quality_high: Option<bool>,
    pub td_valid_pct: Option<u8>,
    pub td_median_mm: Option<u16>,
    pub tau_mm_x10: Option<u16>,
    pub p_nonplanar_bp: u16,
    pub center_p_nonplanar_bp: u16,
    pub tiles_planar: u8,
    pub tiles_depth_step: u8,
    pub tiles_unobservable: u8,
    pub tile_map_6x4: Vec<u8>,
    pub eval: Leaf0EvalReport,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SessionConfig {
    pub profile_id: u8,
    pub crypto_suite_id: u16,
    pub frame_width: u32,
    pub frame_height: u32,
    pub fps: u32,
    #[uniffi(default = "")]
    pub device_model: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SegmentReport {
    pub segment_index: u32,
    pub duration_ms: u16,
    pub is_idr: bool,
    #[uniffi(default = 0)]
    pub start_pts_ns: u64,
    #[uniffi(default = 0)]
    pub end_pts_ns: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SegmentStatus {
    pub segment_index: u32,
    pub chain_hash: Vec<u8>,
    pub is_checkpoint: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SessionSummary {
    pub total_segments: u32,
    pub final_chain_hash: Vec<u8>,
    pub complete: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PhotoInput {
    pub jpeg_bytes: Vec<u8>,
    pub leaf0_cbor: Vec<u8>,
    #[uniffi(default = "")]
    pub device_model: String,
    #[uniffi(default = 0)]
    pub crypto_suite_id: u16,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RecoveryResult {
    pub recovered_segments: u32,
    pub last_checkpoint_index: u32,
    pub is_complete: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VerifyOptions {
    pub allow_test_roots: bool,
    pub verify_redacted: bool,
    #[uniffi(default = [])]
    pub allowed_app_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VerifiedAppAttestInfo {
    pub is_production_env: bool,
    pub used_test_root: bool,
    pub rp_id_hash_hex: String,
    pub credential_id_hex: String,
    pub cred_not_before_ms: u64,
    pub cred_not_after_ms: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TimeBoundsInfo {
    pub t_min: u64,
    pub t_min_iso: Option<String>,
    pub t_min_source: String,
    pub t_max: Option<u64>,
    pub t_max_iso: Option<String>,
    pub t_max_source: Option<String>,
    pub verified_offline: bool,
    pub tsa_pq_protected: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VerifiedTsaToken {
    pub token_der: Vec<u8>,
    pub gen_time_unix_ms: u64,
    pub gen_time_iso: String,
    pub tsa_pq_protected: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VerificationReport {
    pub authenticity_status: String,
    pub hardware_trust_root: String,
    pub identity_mode: String,
    pub crypto_suite: String,
    pub pq_protection: String,
    pub t_min: Option<u64>,
    pub t_max: Option<u64>,
    pub time_bounds: TimeBoundsInfo,
    pub completeness: String,
    pub overall_verdict: String,
    pub rule_set_id: String,
    pub device_model: String,
    pub physical_context_summary: String,
    pub latest_leaf0: Option<DecodedLeaf0Report>,
    pub leaf0_summary_json: Option<String>,
    pub segment_leaf0_json: Option<String>,
    pub telemetry_eval_json: Option<String>,
    pub report_json: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AudioSliceAction {
    Mute,
    Beep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct AudioRedactionSlice {
    pub slice_index: u8,
    pub action: AudioSliceAction,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RedactionPlan {
    pub target_segment_index: u32,
    pub blurred_tiles: Vec<TileId>,
    pub muted_audio_slices: Vec<u8>,
    pub audio_slice_actions: Vec<AudioRedactionSlice>,
    pub apply_8px_guard_band: bool,
}

#[derive(uniffi::Object)]
pub struct RedactionJob {
    plan: RedactionPlan,
    source_path: String,
}

#[uniffi::export]
impl RedactionJob {
    pub fn target_segment(&self) -> u32 {
        self.plan.target_segment_index
    }

    pub fn source_path(&self) -> String {
        self.source_path.clone()
    }
}

// ==============================================================================
// 3. Callback Traits & Adapters Implemented in Swift / Platform Shell
// ==============================================================================

#[uniffi::export(with_foreign)]
pub trait HardwareSigner: Send + Sync {
    fn public_keys(&self) -> HardwarePublicKeys;
    fn signer_certificate(&self) -> SignerCertificate;
    fn sign_p256(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError>;
    fn sign_mldsa65(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError>;
    fn destroy(&self) -> Result<(), SignerError>;
}

#[uniffi::export(with_foreign)]
pub trait FrameDecoder: Send + Sync {
    fn decode_segment(
        &self,
        init: Vec<u8>,
        fragment: Vec<u8>,
    ) -> Result<Vec<PlanarFrame>, DecodeError>;
}

#[uniffi::export(with_foreign)]
pub trait SegmentReencoder: Send + Sync {
    fn reencode(
        &self,
        init: Vec<u8>,
        fragment: Vec<u8>,
        blur_tiles: Vec<TileId>,
    ) -> Result<Vec<u8>, EncodeError>;
}

pub struct ForeignHardwareSignerAdapter {
    foreign: Arc<dyn HardwareSigner>,
}

impl ForeignHardwareSignerAdapter {
    pub fn new(foreign: Arc<dyn HardwareSigner>) -> Self {
        Self { foreign }
    }
}

impl esper_l2::signer::HardwareSigner for ForeignHardwareSignerAdapter {
    fn sign(&self, format: u32, payload: &[u8]) -> Result<Vec<u8>, esper_l2::error::SignerError> {
        match format {
            esper_types::SIG_FORMAT_ECDSA_P256 => {
                self.foreign
                    .sign_p256(payload.to_vec())
                    .map_err(|e| match e {
                        SignerError::KeyDestroyed => esper_l2::error::SignerError::KeyDestroyed,
                        SignerError::HardwareUnavailable { reason } => {
                            esper_l2::error::SignerError::Other(reason)
                        }
                        SignerError::SignatureFailed { reason } => {
                            esper_l2::error::SignerError::SigningFailed(reason)
                        }
                    })
            }
            esper_types::SIG_FORMAT_ML_DSA_65 => self
                .foreign
                .sign_mldsa65(payload.to_vec())
                .map_err(|e| match e {
                    SignerError::KeyDestroyed => esper_l2::error::SignerError::KeyDestroyed,
                    SignerError::HardwareUnavailable { reason } => {
                        esper_l2::error::SignerError::Other(reason)
                    }
                    SignerError::SignatureFailed { reason } => {
                        esper_l2::error::SignerError::SigningFailed(reason)
                    }
                }),
            other => Err(esper_l2::error::SignerError::UnsupportedFormat(other)),
        }
    }

    fn public_key(&self, format: u32) -> Result<Vec<u8>, esper_l2::error::SignerError> {
        let keys = self.foreign.public_keys();
        match format {
            esper_types::SIG_FORMAT_ECDSA_P256 => Ok(keys.p256_compressed),
            esper_types::SIG_FORMAT_ML_DSA_65 => keys
                .mldsa65
                .ok_or(esper_l2::error::SignerError::KeyNotAvailable(format)),
            other => Err(esper_l2::error::SignerError::UnsupportedFormat(other)),
        }
    }

    fn certificate(&self) -> Result<(u32, Vec<u8>), esper_l2::error::SignerError> {
        let cert = self.foreign.signer_certificate();
        Ok((cert.cert_type as u32, cert.bytes))
    }

    fn destroy(&mut self) -> Result<(), esper_l2::error::SignerError> {
        self.foreign.destroy().map_err(|e| match e {
            SignerError::KeyDestroyed => esper_l2::error::SignerError::KeyDestroyed,
            SignerError::HardwareUnavailable { reason } => {
                esper_l2::error::SignerError::Other(reason)
            }
            SignerError::SignatureFailed { reason } => {
                esper_l2::error::SignerError::SigningFailed(reason)
            }
        })
    }
}

// ==============================================================================
// 4. Layer 1 Leaf 0 Conversion Helpers
// ==============================================================================

fn eval_result_to_ffi(ev: &EvalResult) -> Leaf0EvalReport {
    Leaf0EvalReport {
        verdict: ev.verdict.as_str().to_string(),
        verdict_code: ev.verdict.code(),
        rule_set_id: ev.rule_set_id.clone(),
        facing: ev.facing.as_str().to_string(),
        capture_status: ev.capture_status.as_str().to_string(),
        capture_status_code: ev.capture_status.as_u8(),
        p_nonplanar_bp: ev.p_nonplanar_bp,
        center_p_nonplanar_bp: ev.center_p_nonplanar_bp,
        epi_ok_pct: ev.epi_ok_pct,
        tiles_planar: ev.tiles_planar,
        tiles_depth_step: ev.tiles_depth_step,
        tiles_unobservable: ev.tiles_unobservable,
        tile_map_6x4: ev.tile_map_6x4.clone(),
        reason: ev.reason.clone(),
    }
}

fn decode_leaf0_report_inner(leaf0_cbor: &[u8]) -> Result<DecodedLeaf0Report, EsperError> {
    if leaf0_cbor.len() > LEAF0_MAX_BYTES {
        return Err(EsperError::CaptureError {
            reason: format!(
                "Leaf 0 CBOR exceeds 128-byte limit ({} bytes)",
                leaf0_cbor.len()
            ),
        });
    }
    let payload =
        Leaf0Payload::from_cbor_strict_leaf0(leaf0_cbor).map_err(|e| EsperError::CaptureError {
            reason: format!("Invalid Leaf 0 CBOR: {e}"),
        })?;
    let flags = payload
        .decode_flags()
        .map_err(|e| EsperError::CaptureError {
            reason: format!("Invalid Leaf 0 flags: {e}"),
        })?;
    let ext = payload
        .decode_extension()
        .map_err(|e| EsperError::CaptureError {
            reason: format!("Invalid Leaf 0 extension: {e}"),
        })?;
    let ev = evaluate_leaf0(leaf0_cbor).map_err(|e| EsperError::CaptureError {
        reason: format!("Leaf 0 evaluation failed: {e}"),
    })?;

    let cbor_hex: String = leaf0_cbor.iter().map(|b| format!("{b:02x}")).collect();
    let eval = eval_result_to_ffi(&ev);

    let (rear_ext, front_ext) = match ext {
        Leaf0Extension::Rear(r) => (Some(r), None),
        Leaf0Extension::Front(f) => (None, Some(f)),
        Leaf0Extension::None | Leaf0Extension::Unknown { .. } => (None, None),
    };

    Ok(DecodedLeaf0Report {
        cbor_len: leaf0_cbor.len() as u32,
        cbor_hex,
        schema_ver: payload.schema_ver,
        capture_us: payload.capture_us,
        max_skew_us: payload.max_skew_us,
        facing: flags.facing.as_str().to_string(),
        capture_status: flags.capture_status.as_str().to_string(),
        capture_status_code: flags.capture_status.as_u8(),
        flags: payload.flags,
        ext_id: payload.ext_id,
        lens_pair: rear_ext.map(|_| lens_pair_label(flags.lens_pair_id).to_string()),
        zoom_d10: rear_ext.map(|r| r.zoom_d10),
        wide_lut_applied: rear_ext.map(|_| flags.wide_lut_applied()),
        ultrawide_gdc_on: rear_ext.map(|_| flags.ultrawide_gdc_on()),
        n_matches: rear_ext.map(|r| r.n_matches),
        epi_ok_pct: rear_ext.map(|r| r.epi_ok_pct),
        sigma_perp_urad: rear_ext.map(|r| r.sigma_perp_urad),
        tau_epi_urad: rear_ext.map(|r| r.tau_epi_urad),
        td_accuracy_abs: front_ext.map(|_| flags.td_accuracy_abs()),
        td_quality_high: front_ext.map(|_| flags.td_quality_high()),
        td_valid_pct: front_ext.map(|f| f.td_valid_pct),
        td_median_mm: front_ext.map(|f| f.td_median_mm),
        tau_mm_x10: front_ext.map(|f| f.tau_mm_x10),
        p_nonplanar_bp: ev.p_nonplanar_bp,
        center_p_nonplanar_bp: ev.center_p_nonplanar_bp,
        tiles_planar: ev.tiles_planar,
        tiles_depth_step: ev.tiles_depth_step,
        tiles_unobservable: ev.tiles_unobservable,
        tile_map_6x4: ev.tile_map_6x4,
        eval,
    })
}

fn segment_report_to_ffi(seg: &SegmentScorecardReport) -> DecodedLeaf0Report {
    let rear = seg.rear.as_ref();
    let front = seg.front.as_ref();
    DecodedLeaf0Report {
        cbor_len: seg.cbor_len as u32,
        cbor_hex: seg.cbor_hex.clone(),
        schema_ver: seg.schema_ver,
        capture_us: seg.capture_us,
        max_skew_us: seg.max_skew_us,
        facing: seg.facing.as_str().to_string(),
        capture_status: seg.capture_status.as_str().to_string(),
        capture_status_code: seg.capture_status.as_u8(),
        flags: seg.flags,
        ext_id: seg.ext_id,
        lens_pair: rear.map(|r| r.lens_pair.clone()),
        zoom_d10: rear.map(|r| r.zoom_d10),
        wide_lut_applied: rear.map(|r| r.wide_lut_applied),
        ultrawide_gdc_on: rear.map(|r| r.ultrawide_gdc_on),
        n_matches: rear.map(|r| r.n_matches),
        epi_ok_pct: rear.map(|r| r.epi_ok_pct),
        sigma_perp_urad: rear.map(|r| r.sigma_perp_urad),
        tau_epi_urad: rear.map(|r| r.tau_epi_urad),
        td_accuracy_abs: front.map(|f| f.td_accuracy_abs),
        td_quality_high: front.map(|f| f.td_quality_high),
        td_valid_pct: front.map(|f| f.td_valid_pct),
        td_median_mm: front.map(|f| f.td_median_mm),
        tau_mm_x10: front.map(|f| f.tau_mm_x10),
        p_nonplanar_bp: seg.evaluation.p_nonplanar_bp,
        center_p_nonplanar_bp: seg.evaluation.center_p_nonplanar_bp,
        tiles_planar: seg.evaluation.tiles_planar,
        tiles_depth_step: seg.evaluation.tiles_depth_step,
        tiles_unobservable: seg.evaluation.tiles_unobservable,
        tile_map_6x4: seg.evaluation.tile_map_6x4.clone(),
        eval: eval_result_to_ffi(&seg.evaluation),
    }
}

// ==============================================================================
// 5. CaptureSession Object
// ==============================================================================

#[derive(Debug, Clone)]
struct AudioFormatRun {
    sample_rate: u32,
    channels: u16,
    sample_count: usize,
    pcm_le_bytes: Vec<u8>,
}

#[derive(Debug, Default)]
struct AudioContinuityAccumulator {
    runs: Vec<AudioFormatRun>,
    expected_next_pts_ns: Option<u64>,
}

impl AudioContinuityAccumulator {
    fn push_block(&mut self, block: &PcmBlock, record_pcm_bytes: bool) {
        if block.sample_rate < 8000
            || block.channels == 0
            || block.samples.is_empty()
            || !block.samples.len().is_multiple_of(block.channels as usize)
        {
            self.expected_next_pts_ns = None;
            return;
        }
        let frames = block.samples.len() / block.channels as usize;
        let duration_ns = ((frames as u128 * 1_000_000_000u128) / block.sample_rate as u128) as u64;

        let format_changed = self
            .runs
            .last()
            .is_some_and(|r| r.sample_rate != block.sample_rate || r.channels != block.channels);
        let pts_gap = self
            .expected_next_pts_ns
            .is_some_and(|exp| block.timestamp_ns.abs_diff(exp) > 25_000_000);

        if self.runs.is_empty() || format_changed || pts_gap {
            self.runs.push(AudioFormatRun {
                sample_rate: block.sample_rate,
                channels: block.channels,
                sample_count: 0,
                pcm_le_bytes: Vec::new(),
            });
        }

        if let Some(run) = self.runs.last_mut() {
            run.sample_count = run.sample_count.saturating_add(block.samples.len());
            if record_pcm_bytes {
                run.pcm_le_bytes.reserve(block.samples.len() * 2);
                for &s in &block.samples {
                    let clamped = s.clamp(-1.0, 1.0);
                    let val = (clamped * 32767.0) as i16;
                    run.pcm_le_bytes.extend_from_slice(&val.to_le_bytes());
                }
            }
        }
        self.expected_next_pts_ns = Some(block.timestamp_ns.saturating_add(duration_ns));
    }

    fn take_best_run(&mut self) -> Option<AudioFormatRun> {
        let runs = std::mem::take(&mut self.runs);
        runs.into_iter().max_by_key(|r| {
            let ch = (r.channels as usize).max(1);
            r.sample_count / ch
        })
    }
}

struct PendingAnchorConfig {
    profile_id: u32,
    crypto_suite_id: u32,
    capture_start_unix_ms: u64,
    t_min_token_type: u32,
    t_min_time_token: Vec<u8>,
    ephemeral_signer: esper_crypto::EphemeralSigner,
    session_id: [u8; 16],
    device_model: Option<String>,
    metadata_hash: [u8; 32],
}

struct SessionInner {
    engine: Option<esper_l2::chain::L2SessionEngine>,
    pending_anchor: Option<PendingAnchorConfig>,
    journal: esper_manifest::SidecarJournal<File>,
    video_accumulator: Option<Box<esper_l1::VideoTileAccumulator>>,
    acc_dimensions: (u32, u32),
    segment_frame_attempted: bool,
    segment_frame_error: Option<String>,
    audio_accumulator: AudioContinuityAccumulator,
    init_bytes: Option<Vec<u8>>,
    stopped: bool,
    last_segment: Option<(
        u64,
        esper_types::L2SegmentChainRecord,
        esper_types::SegmentL1Disclosure,
    )>,
}

fn accumulate_planar_frame(
    inner: &mut SessionInner,
    frame: &PlanarFrame,
) -> Result<(), EsperError> {
    if inner.video_accumulator.is_none() {
        return Ok(());
    }
    inner.segment_frame_attempted = true;

    if frame.width == 0
        || frame.height == 0
        || !frame.width.is_multiple_of(2)
        || !frame.height.is_multiple_of(2)
    {
        let reason = format!(
            "Invalid PlanarFrame dimensions {}x{} (must be even non-zero)",
            frame.width, frame.height
        );
        inner.segment_frame_error = Some(reason.clone());
        return Err(EsperError::CaptureError { reason });
    }

    let current_count = inner
        .video_accumulator
        .as_ref()
        .map(|acc| acc.frame_count())
        .unwrap_or(0);

    if (frame.width, frame.height) != inner.acc_dimensions {
        if current_count == 0 {
            let new_acc =
                esper_l1::VideoTileAccumulator::new(frame.width, frame.height).map_err(|e| {
                    let reason = e.to_string();
                    inner.segment_frame_error = Some(reason.clone());
                    EsperError::CaptureError { reason }
                })?;
            inner.video_accumulator = Some(Box::new(new_acc));
            inner.acc_dimensions = (frame.width, frame.height);
        } else {
            let reason = format!(
                "Mid-segment PlanarFrame dimension mismatch: expected {}x{}, got {}x{}",
                inner.acc_dimensions.0, inner.acc_dimensions.1, frame.width, frame.height
            );
            inner.segment_frame_error = Some(reason.clone());
            return Err(EsperError::CaptureError { reason });
        }
    }

    let yuv = esper_l1::Yuv420PlanarFrame {
        y: &frame.y_plane,
        cb: &frame.cb_plane,
        cr: &frame.cr_plane,
        y_stride: frame.y_stride as usize,
        cb_stride: frame.c_stride as usize,
        cr_stride: frame.c_stride as usize,
    };
    if let Some(acc) = inner.video_accumulator.as_mut() {
        if let Err(e) = acc.add_frame(&yuv) {
            let reason = e.to_string();
            inner.segment_frame_error = Some(reason.clone());
            return Err(EsperError::CaptureError { reason });
        }
    }
    Ok(())
}

#[derive(uniffi::Object)]
pub struct CaptureSession {
    signer: Arc<dyn HardwareSigner>,
    inner: Mutex<SessionInner>,
}

#[uniffi::export]
impl CaptureSession {
    #[uniffi::constructor]
    pub fn start(
        config: SessionConfig,
        signer: Arc<dyn HardwareSigner>,
        t_min: TimeToken,
        journal_path: String,
    ) -> Result<Arc<Self>, EsperError> {
        let profile_id = config.profile_id as u32;
        if profile_id != esper_types::PROFILE_STANDARD
            && profile_id != esper_types::PROFILE_ANONYMOUS
        {
            return Err(EsperError::CaptureError {
                reason: format!("Invalid profile_id: {profile_id}"),
            });
        }
        let crypto_suite_id = config.crypto_suite_id as u32;
        if crypto_suite_id != esper_types::CRYPTO_SUITE_P256_SW_MLDSA
            && crypto_suite_id != esper_types::CRYPTO_SUITE_P256_SE_MLDSA
        {
            return Err(EsperError::CaptureError {
                reason: format!("Unsupported crypto_suite_id: {crypto_suite_id}"),
            });
        }

        let capture_start_unix_ms = resolve_capture_start_ms(&t_min)?;
        let ephemeral_signer = esper_crypto::EphemeralSigner::generate();

        let trimmed_model = config.device_model.trim();
        let (device_model, diagnostics) = if trimmed_model.is_empty() {
            (None, None)
        } else {
            let mut map = BTreeMap::new();
            map.insert("device_model".to_string(), trimmed_model.to_string());
            (Some(trimmed_model.to_string()), Some(map))
        };
        let mut session_id = [0u8; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut session_id);
        let metadata_hash =
            esper_crypto::compute_manifest_metadata_hash(&session_id, diagnostics.as_ref())
                .map_err(|e| EsperError::CryptoError {
                    reason: e.to_string(),
                })?;

        let file = File::create(&journal_path).map_err(|e| EsperError::IoError {
            reason: e.to_string(),
        })?;
        let journal = esper_manifest::SidecarJournal::new(file);

        let video_accumulator = if config.frame_width > 0 && config.frame_height > 0 {
            Some(Box::new(
                esper_l1::VideoTileAccumulator::new(config.frame_width, config.frame_height)
                    .map_err(|e| EsperError::CaptureError {
                        reason: e.to_string(),
                    })?,
            ))
        } else {
            None
        };

        let inner = SessionInner {
            engine: None,
            pending_anchor: Some(PendingAnchorConfig {
                profile_id,
                crypto_suite_id,
                capture_start_unix_ms,
                t_min_token_type: t_min.token_type as u32,
                t_min_time_token: t_min.bytes,
                ephemeral_signer,
                session_id,
                device_model,
                metadata_hash,
            }),
            journal,
            video_accumulator,
            acc_dimensions: (config.frame_width, config.frame_height),
            segment_frame_attempted: false,
            segment_frame_error: None,
            audio_accumulator: AudioContinuityAccumulator::default(),
            init_bytes: None,
            stopped: false,
            last_segment: None,
        };

        Ok(Arc::new(Self {
            signer,
            inner: Mutex::new(inner),
        }))
    }

    /// Accumulates a raw YUV420 frame from the recorded segment for D_k tile hashing.
    pub fn push_segment_frame(&self, frame: PlanarFrame) -> Result<(), EsperError> {
        let mut inner = self.inner.lock().map_err(|_| EsperError::CaptureError {
            reason: "Mutex poisoned".into(),
        })?;
        if inner.stopped {
            return Err(EsperError::CaptureError {
                reason: "Session already stopped".into(),
            });
        }
        accumulate_planar_frame(&mut inner, &frame)
    }

    pub fn push_video_frame(&self, frame: PlanarFrame) {
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        if inner.stopped {
            return;
        }
        let _ = accumulate_planar_frame(&mut inner, &frame);
    }

    pub fn push_audio_pcm(&self, block: PcmBlock) {
        let mut inner = match self.inner.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        if inner.stopped {
            return;
        }
        inner.audio_accumulator.push_block(&block, true);
    }

    pub fn on_init_segment(&self, bytes: Vec<u8>) -> Result<(), EsperError> {
        let mut inner = self.inner.lock().map_err(|_| EsperError::CaptureError {
            reason: "Mutex poisoned".into(),
        })?;
        if inner.stopped {
            return Err(EsperError::CaptureError {
                reason: "Session already stopped".into(),
            });
        }
        if inner.engine.is_some() {
            return Err(EsperError::CaptureError {
                reason: "Init segment already received for this session".into(),
            });
        }

        esper_bmff::validate_init_segment(&bytes).map_err(|e| EsperError::CaptureError {
            reason: format!("Invalid fMP4 init segment: {e}"),
        })?;
        let segment_0_root = esper_bmff::compute_fmp4_init_root(&bytes);

        let pending = inner
            .pending_anchor
            .take()
            .ok_or_else(|| EsperError::CaptureError {
                reason: "Session missing pending anchor configuration".into(),
            })?;

        let adapter = ForeignHardwareSignerAdapter::new(self.signer.clone());
        let anchor = esper_l2::anchor::build_anchor(
            pending.profile_id,
            pending.crypto_suite_id,
            pending.capture_start_unix_ms,
            pending.t_min_token_type,
            pending.t_min_time_token,
            pending.ephemeral_signer.pubkey(),
            segment_0_root,
            pending.metadata_hash,
            &adapter,
        )
        .map_err(|e| EsperError::CaptureError {
            reason: e.to_string(),
        })?;

        let engine =
            esper_l2::chain::L2SessionEngine::new(anchor.clone(), pending.ephemeral_signer)
                .map_err(|e| EsperError::CaptureError {
                    reason: e.to_string(),
                })?;

        inner
            .journal
            .append_anchor_with_metadata(
                &anchor,
                pending.device_model.as_deref(),
                Some(pending.session_id),
            )
            .map_err(|e| EsperError::CaptureError {
                reason: e.to_string(),
            })?;

        inner.engine = Some(engine);
        inner.init_bytes = Some(bytes);
        Ok(())
    }

    pub fn on_media_segment(
        &self,
        bytes: Vec<u8>,
        report: SegmentReport,
    ) -> Result<SegmentStatus, EsperError> {
        let mut inner = self.inner.lock().map_err(|_| EsperError::CaptureError {
            reason: "Mutex poisoned".into(),
        })?;

        if inner.stopped {
            return Err(EsperError::CaptureError {
                reason: "Session already stopped".into(),
            });
        }
        if inner.engine.is_none() {
            return Err(EsperError::CaptureError {
                reason: "Init segment must be delivered via on_init_segment before media segments"
                    .into(),
            });
        }

        let frame_attempted = std::mem::replace(&mut inner.segment_frame_attempted, false);
        let frame_error = inner.segment_frame_error.take();
        let has_video_track = inner
            .init_bytes
            .as_deref()
            .is_some_and(|ib| esper_bmff::parse_init_tracks(ib).video_track_id.is_some());

        let acc_dims = inner.acc_dimensions;
        let finished_digests = if let Some(acc) = inner.video_accumulator.take() {
            if let Ok(new_acc) = esper_l1::VideoTileAccumulator::new(acc_dims.0, acc_dims.1) {
                inner.video_accumulator = Some(Box::new(new_acc));
            }
            Some(acc.finish())
        } else {
            None
        };

        if let Some(err) = frame_error {
            return Err(EsperError::CaptureError {
                reason: format!(
                    "Segment {} video frame ingestion failed: {err}",
                    report.segment_index
                ),
            });
        }

        let tile_digests = match finished_digests {
            Some(Ok(digests)) => digests,
            Some(Err(e)) => {
                if frame_attempted || has_video_track {
                    return Err(EsperError::CaptureError {
                        reason: format!(
                            "Segment {} has no accumulated video frames for D_k tile digests: {e}",
                            report.segment_index
                        ),
                    });
                }
                [[0u8; 24]; 64]
            }
            None => [[0u8; 24]; 64],
        };

        let best_audio_run = inner.audio_accumulator.take_best_run();
        let (pcm_data, pcm_rate, pcm_ch) = match best_audio_run {
            Some(run) => (run.pcm_le_bytes, run.sample_rate, run.channels),
            None => (Vec::new(), 48000, 2),
        };
        let audio_slices = if let Some(init_bytes) = inner
            .init_bytes
            .as_deref()
            .filter(|ib| esper_bmff::parse_init_tracks(ib).audio_track_id.is_some())
        {
            let aac_units: Vec<esper_l1::AacAccessUnit> =
                esper_bmff::extract_fragment_audio_units(init_bytes, &bytes)
                    .map_err(|e| EsperError::CaptureError {
                        reason: format!(
                            "Segment {} audio extraction failed: {e}",
                            report.segment_index
                        ),
                    })?
                    .into_iter()
                    .map(|u| esper_l1::AacAccessUnit::new(u.pts_ms, u.data))
                    .collect();
            esper_l1::slice_aac(&aac_units)
        } else if !pcm_data.is_empty() {
            esper_l1::slice_pcm(&pcm_data, pcm_rate, pcm_ch, 2).map_err(|e| {
                EsperError::CaptureError {
                    reason: format!("Segment {} PCM slicing failed: {e}", report.segment_index),
                }
            })?
        } else {
            esper_l1::empty_audio_slices()
        };

        // Video Mode is telemetry-blind (`ext_id = EXT_ID_NONE`).
        let start_us = report.start_pts_ns / 1_000;
        let leaf0_bytes =
            telemetry_blind_leaf0(start_us)
                .to_cbor()
                .map_err(|e| EsperError::CaptureError {
                    reason: format!("Failed to encode telemetry-blind Leaf 0: {e}"),
                })?;

        let mut seed = [0u8; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);

        let commitment = esper_l1::SegmentBuilder::new(report.segment_index, seed)
            .with_scorecard(leaf0_bytes)
            .with_segment_bytes(&bytes)
            .with_tile_digests(tile_digests)
            .with_audio_slices(audio_slices)
            .build()
            .map_err(|e| EsperError::CaptureError {
                reason: e.to_string(),
            })?;

        let adapter = ForeignHardwareSignerAdapter::new(self.signer.clone());
        let (chain_record, chain_hash) = {
            let engine = inner
                .engine
                .as_mut()
                .ok_or_else(|| EsperError::CaptureError {
                    reason:
                        "Init segment must be delivered via on_init_segment before media segments"
                            .into(),
                })?;
            let rec = engine
                .step_segment(
                    &commitment.segment_root(),
                    report.duration_ms,
                    false,
                    Some(&adapter),
                )
                .map_err(|e| EsperError::CaptureError {
                    reason: e.to_string(),
                })?;
            (rec, engine.current_chain().to_vec())
        };

        use std::io::Seek;
        let offset =
            inner
                .journal
                .writer_mut()
                .stream_position()
                .map_err(|e| EsperError::IoError {
                    reason: e.to_string(),
                })?;

        inner
            .journal
            .append_segment(&chain_record, commitment.disclosure())
            .map_err(|e| EsperError::CaptureError {
                reason: e.to_string(),
            })?;

        inner.last_segment = Some((
            offset,
            chain_record.clone(),
            commitment.disclosure().clone(),
        ));

        let is_checkpoint = (chain_record.flags & esper_types::FLAG_CHECKPOINT) != 0;

        Ok(SegmentStatus {
            segment_index: chain_record.segment_index as u32,
            chain_hash,
            is_checkpoint,
        })
    }

    pub fn stop(&self) -> Result<SessionSummary, EsperError> {
        let mut inner = self.inner.lock().map_err(|_| EsperError::CaptureError {
            reason: "Mutex poisoned".into(),
        })?;

        if !inner.stopped {
            let mut adapter = ForeignHardwareSignerAdapter::new(self.signer.clone());

            if inner.engine.is_none() {
                let profile_id = inner.pending_anchor.take().map(|p| p.profile_id);
                inner.stopped = true;
                if profile_id == Some(esper_types::PROFILE_ANONYMOUS) {
                    use esper_l2::signer::HardwareSigner as _;
                    if let Err(e) = adapter.destroy() {
                        return Err(EsperError::CaptureError {
                            reason: format!("Session key destruction failed: {e}"),
                        });
                    }
                }
                return Ok(SessionSummary {
                    total_segments: 0,
                    final_chain_hash: Vec::new(),
                    complete: false,
                });
            }

            let mut final_error: Option<EsperError> = None;

            if let Some((offset, mut record, disclosure)) = inner.last_segment.take() {
                let flags = esper_types::FLAG_FINAL | esper_types::FLAG_CHECKPOINT;
                let current_chain = inner
                    .engine
                    .as_ref()
                    .ok_or_else(|| EsperError::CaptureError {
                        reason: "Session engine missing".into(),
                    })?
                    .current_chain();
                let ckpt_msg = esper_l2::compute_checkpoint_message(
                    current_chain,
                    record.segment_index as u32,
                    flags as u8,
                );
                use esper_l2::signer::HardwareSigner as _;
                match (
                    adapter.sign(esper_types::SIG_FORMAT_ECDSA_P256, &ckpt_msg),
                    adapter.sign(esper_types::SIG_FORMAT_ML_DSA_65, &ckpt_msg),
                ) {
                    (Ok(p256_sig), Ok(mldsa_sig)) => {
                        record.flags = flags;
                        record.checkpoint_sigs = vec![
                            esper_types::Signature::new(
                                esper_types::SIG_FORMAT_ECDSA_P256,
                                p256_sig,
                            ),
                            esper_types::Signature::new(
                                esper_types::SIG_FORMAT_ML_DSA_65,
                                mldsa_sig,
                            ),
                        ];

                        use std::io::Seek;
                        let file = inner.journal.writer_mut();
                        if let Err(e) =
                            file.seek(std::io::SeekFrom::Start(offset))
                                .map_err(|e| EsperError::IoError {
                                    reason: format!(
                                        "Failed to seek journal for FLAG_FINAL update: {e}"
                                    ),
                                })
                                .and_then(|_| {
                                    file.set_len(offset).map_err(|e| EsperError::IoError {
                                        reason: format!(
                                            "Failed to truncate journal for FLAG_FINAL update: {e}"
                                        ),
                                    })
                                })
                                .and_then(|_| {
                                    inner.journal.append_segment(&record, &disclosure).map_err(
                                        |e| EsperError::CaptureError {
                                            reason: format!(
                                                "Failed to write FLAG_FINAL segment entry: {e}"
                                            ),
                                        },
                                    )
                                })
                        {
                            final_error = Some(e);
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        final_error = Some(EsperError::CaptureError {
                            reason: format!("FLAG_FINAL checkpoint signing failed: {e}"),
                        });
                    }
                }
            }

            if final_error.is_none() {
                if let Err(e) = inner.journal.append_finalizer(None) {
                    final_error = Some(EsperError::CaptureError {
                        reason: format!("Failed to append session finalizer to journal: {e}"),
                    });
                }
            }

            if let Some(engine) = inner.engine.as_mut() {
                if let Err(e) = engine.stop_session(Some(&mut adapter)) {
                    if final_error.is_none() {
                        final_error = Some(EsperError::CaptureError {
                            reason: format!("Session key destruction failed: {e}"),
                        });
                    }
                }
            }
            inner.stopped = true;

            if let Some(err) = final_error {
                return Err(err);
            }
        }

        let (total_segments, final_chain_hash) = match inner.engine.as_ref() {
            Some(engine) => (
                engine.last_segment_index() as u32,
                engine.current_chain().to_vec(),
            ),
            None => (0, Vec::new()),
        };

        Ok(SessionSummary {
            total_segments,
            final_chain_hash,
            complete: inner.engine.is_some(),
        })
    }
}

// ==============================================================================
// 6. Standalone Exported Functions
// ==============================================================================

#[uniffi::export]
pub fn esper_version() -> String {
    esper_types::SPEC_VERSION.to_string()
}

#[uniffi::export]
pub fn build_synthetic_photo(width: u32, height: u32) -> Vec<u8> {
    let w = width.clamp(16, u16::MAX as u32) as u16;
    let h = height.clamp(16, u16::MAX as u32) as u16;
    esper_jpeg::build_synthetic_baseline_jpeg(w, h)
}

#[uniffi::export]
pub fn evaluate_leaf0_cbor(leaf0_cbor: Vec<u8>) -> Result<Leaf0EvalReport, EsperError> {
    if leaf0_cbor.len() > LEAF0_MAX_BYTES {
        return Err(EsperError::CaptureError {
            reason: format!(
                "Leaf 0 CBOR exceeds 128-byte limit ({} bytes)",
                leaf0_cbor.len()
            ),
        });
    }
    let ev = evaluate_leaf0(&leaf0_cbor).map_err(|e| EsperError::CaptureError {
        reason: format!("Invalid Leaf 0 CBOR: {e}"),
    })?;
    Ok(eval_result_to_ffi(&ev))
}

#[uniffi::export]
pub fn decode_leaf0_cbor(leaf0_cbor: Vec<u8>) -> Result<DecodedLeaf0Report, EsperError> {
    decode_leaf0_report_inner(&leaf0_cbor)
}

#[uniffi::export]
pub fn default_unavailable_leaf0_cbor(capture_us: u64) -> Vec<u8> {
    telemetry_blind_leaf0(capture_us)
        .to_cbor()
        .unwrap_or_default()
}

#[uniffi::export]
pub fn mldsa65_pubkey_from_seed(seed: Vec<u8>) -> Result<Vec<u8>, EsperError> {
    let seed = zeroize::Zeroizing::new(seed);
    let seed_arr: zeroize::Zeroizing<[u8; 32]> =
        zeroize::Zeroizing::new(seed.as_slice().try_into().map_err(|_| {
            EsperError::CryptoError {
                reason: format!("ML-DSA-65 seed must be 32 bytes, got {}", seed.len()),
            }
        })?);
    Ok(esper_crypto::mldsa65_pubkey_from_seed(&seed_arr))
}

#[uniffi::export]
pub fn mldsa65_sign_with_seed(seed: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, EsperError> {
    let seed = zeroize::Zeroizing::new(seed);
    let seed_arr: zeroize::Zeroizing<[u8; 32]> =
        zeroize::Zeroizing::new(seed.as_slice().try_into().map_err(|_| {
            EsperError::CryptoError {
                reason: format!("ML-DSA-65 seed must be 32 bytes, got {}", seed.len()),
            }
        })?);
    Ok(esper_crypto::mldsa65_sign_with_seed(&seed_arr, &message))
}

#[uniffi::export]
pub fn capture_photo(
    input: PhotoInput,
    signer: Arc<dyn HardwareSigner>,
    t_min: TimeToken,
) -> Result<Vec<u8>, EsperError> {
    if input.leaf0_cbor.is_empty() || input.leaf0_cbor.len() > LEAF0_MAX_BYTES {
        return Err(EsperError::CaptureError {
            reason: format!(
                "Photo capture requires a valid <= 128-byte Layer 1 Leaf 0 payload (got {} bytes)",
                input.leaf0_cbor.len()
            ),
        });
    }
    let leaf0 = Leaf0Payload::from_cbor_strict_leaf0(&input.leaf0_cbor).map_err(|e| {
        EsperError::CaptureError {
            reason: format!("Invalid photo Leaf 0 CBOR: {e}"),
        }
    })?;
    let _ = generate_physical_context_summary(&leaf0);

    let stripped_jpeg = esper_jpeg::strip_app11_markers(&input.jpeg_bytes).map_err(|e| {
        EsperError::CaptureError {
            reason: format!("Failed to strip APP11 markers: {e}"),
        }
    })?;

    let tile_digests = esper_jpeg::extract_tile_digests_from_jpeg(&stripped_jpeg).map_err(|e| {
        EsperError::CaptureError {
            reason: format!("Failed to extract DCT tile digests: {e}"),
        }
    })?;

    let mut seed = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);

    let commitment = esper_l1::PhotoSegmentBuilder::new(seed)
        .with_scorecard(input.leaf0_cbor)
        .with_stripped_jpeg(&stripped_jpeg)
        .with_tile_digests(tile_digests)
        .build()
        .map_err(|e| EsperError::CaptureError {
            reason: format!("Failed to build photo segment: {e}"),
        })?;

    let _pubkeys = signer.public_keys();
    let resolved_suite: u32 = if input.crypto_suite_id == 0 {
        esper_types::CRYPTO_SUITE_P256_SW_MLDSA
    } else {
        input.crypto_suite_id as u32
    };

    let adapter = ForeignHardwareSignerAdapter::new(signer);
    let ephemeral_signer = esper_crypto::EphemeralSigner::generate();
    let ephemeral_pubkey = ephemeral_signer.pubkey();

    let capture_start_unix_ms = resolve_capture_start_ms(&t_min)?;

    let mut session_id = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut session_id);
    let trimmed_model = input.device_model.trim();
    let diagnostics = if trimmed_model.is_empty() {
        None
    } else {
        let mut map = BTreeMap::new();
        map.insert("device_model".to_string(), trimmed_model.to_string());
        Some(map)
    };
    let header_root = esper_jpeg::compute_jpeg_header_root(&stripped_jpeg).map_err(|e| {
        EsperError::CaptureError {
            reason: format!("Failed to hash immutable JPEG container headers: {e}"),
        }
    })?;
    let metadata_hash =
        esper_crypto::compute_manifest_metadata_hash(&session_id, diagnostics.as_ref()).map_err(
            |e| EsperError::CryptoError {
                reason: e.to_string(),
            },
        )?;

    let anchor = esper_l2::anchor::build_anchor(
        esper_types::PROFILE_STANDARD,
        resolved_suite,
        capture_start_unix_ms,
        t_min.token_type as u32,
        t_min.bytes,
        ephemeral_pubkey,
        header_root,
        metadata_hash,
        &adapter,
    )
    .map_err(|e| EsperError::CaptureError {
        reason: format!("Failed to build anchor: {e}"),
    })?;

    let mut engine = esper_l2::chain::L2SessionEngine::new(anchor.clone(), ephemeral_signer)
        .map_err(|e| EsperError::CaptureError {
            reason: format!("Failed to initialize L2 engine: {e}"),
        })?;

    let chain_record = engine
        .step_segment(&commitment.segment_root(), 0, true, Some(&adapter))
        .map_err(|e| EsperError::CaptureError {
            reason: format!("Failed to step L2 photo segment: {e}"),
        })?;

    let manifest = esper_types::EsperManifest {
        spec_version: esper_types::SPEC_VERSION_U8,
        session_id,
        session_anchor: anchor,
        chain_records: vec![chain_record],
        segment_disclosures: vec![commitment.disclosure],
        redacted_leaves: None,
        t_max_receipt: None,
        diagnostics,
    };

    let manifest_cbor =
        esper_manifest::serialize_manifest(&manifest).map_err(|e| EsperError::CaptureError {
            reason: format!("Failed to serialize manifest: {e}"),
        })?;
    let jumbf_payload = esper_jumbf::wrap_jumbf_manifest(&manifest_cbor);

    esper_jpeg::inject_app11_jumbf(&stripped_jpeg, &jumbf_payload, 1).map_err(|e| {
        EsperError::CaptureError {
            reason: format!("Failed to inject APP11 JUMBF: {e}"),
        }
    })
}

#[uniffi::export]
pub fn recover_session(
    journal_path: String,
    media_path: String,
) -> Result<RecoveryResult, EsperError> {
    let file = File::open(&journal_path).map_err(|e| EsperError::IoError {
        reason: e.to_string(),
    })?;
    let entries = esper_manifest::read_journal(file).map_err(|e| EsperError::CaptureError {
        reason: e.to_string(),
    })?;

    if entries.is_empty() {
        return Ok(RecoveryResult {
            recovered_segments: 0,
            last_checkpoint_index: 0,
            is_complete: false,
        });
    }

    let session_id = [0u8; 16];
    let manifest = esper_manifest::reconstruct_manifest_from_journal(&entries, session_id)
        .map_err(|e| EsperError::CaptureError {
            reason: e.to_string(),
        })?;

    let mp4_bytes = std::fs::read(&media_path).map_err(|e| EsperError::IoError {
        reason: e.to_string(),
    })?;

    let embedded = esper_manifest::embed_manifest_in_fmp4(&mp4_bytes, &manifest).map_err(|e| {
        EsperError::CaptureError {
            reason: e.to_string(),
        }
    })?;

    std::fs::write(&media_path, embedded).map_err(|e| EsperError::IoError {
        reason: e.to_string(),
    })?;

    let recovered_segments = manifest.chain_records.len() as u32;
    let mut last_checkpoint_index = 0u32;

    for r in &manifest.chain_records {
        if (r.flags & esper_types::FLAG_CHECKPOINT) != 0 {
            last_checkpoint_index = r.segment_index as u32;
        }
    }

    let is_complete = manifest
        .chain_records
        .last()
        .is_some_and(|r| (r.flags & esper_types::FLAG_FINAL) != 0);

    Ok(RecoveryResult {
        recovered_segments,
        last_checkpoint_index,
        is_complete,
    })
}

struct FfiFrameDecoderAdapter(Arc<dyn FrameDecoder>);

impl esper_verify::FrameDecoder for FfiFrameDecoderAdapter {
    fn decode_segment(
        &self,
        init: Vec<u8>,
        fragment: Vec<u8>,
    ) -> Result<Vec<esper_verify::DecodedFrame>, String> {
        self.0
            .decode_segment(init, fragment)
            .map(|frames| {
                frames
                    .into_iter()
                    .map(|f| esper_verify::DecodedFrame {
                        width: f.width,
                        height: f.height,
                        y_plane: f.y_plane,
                        cb_plane: f.cb_plane,
                        cr_plane: f.cr_plane,
                        y_stride: f.y_stride as usize,
                        cb_stride: f.c_stride as usize,
                        cr_stride: f.c_stride as usize,
                    })
                    .collect()
            })
            .map_err(|e| e.to_string())
    }
}

struct FfiSegmentReencoderAdapter(Arc<dyn SegmentReencoder>);

impl esper_redact::SegmentReencoder for FfiSegmentReencoderAdapter {
    fn reencode(
        &self,
        init: Vec<u8>,
        fragment: Vec<u8>,
        blur_tiles: Vec<esper_redact::TileId>,
    ) -> Result<Vec<u8>, String> {
        let ffi_tiles: Vec<TileId> = blur_tiles
            .into_iter()
            .map(|t| TileId {
                row: t.row,
                col: t.col,
            })
            .collect();
        self.0
            .reencode(init, fragment, ffi_tiles)
            .map_err(|e| e.to_string())
    }
}

fn convert_verify_report(
    report: esper_verify::VerificationReport,
    source_tag: &str,
) -> VerificationReport {
    let authenticity_status = serde_json::to_value(report.authenticity_status)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| format!("{:?}", report.authenticity_status));

    let hardware_trust_root = serde_json::to_value(report.hardware_trust_root)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| format!("{:?}", report.hardware_trust_root));

    let identity_mode = serde_json::to_value(report.identity_mode)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| format!("{:?}", report.identity_mode));

    let pq_protection = serde_json::to_value(report.pq_protection)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| format!("{:?}", report.pq_protection));

    let completeness = serde_json::to_value(report.completeness)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| format!("{:?}", report.completeness));

    let overall_verdict = report
        .telemetry_evaluation
        .as_ref()
        .map(|t| t.overall_verdict.as_str().to_string())
        .unwrap_or_else(|| Verdict::Inconclusive.as_str().to_string());

    let rule_set_id = report
        .telemetry_evaluation
        .as_ref()
        .map(|t| t.rule_set_id.clone())
        .unwrap_or_else(|| esper_telemetry::RULE_SET_ID.to_string());

    let device_model = report
        .scorecard_summary
        .as_ref()
        .map(|s| s.device_model.clone())
        .unwrap_or_default();

    let latest_leaf0 = report
        .segment_scorecards
        .as_ref()
        .and_then(|segs| segs.last())
        .map(segment_report_to_ffi);

    let leaf0_summary_json = report
        .scorecard_summary
        .as_ref()
        .and_then(|s| serde_json::to_string(s).ok());
    let segment_leaf0_json = report
        .segment_scorecards
        .as_ref()
        .and_then(|s| serde_json::to_string(s).ok());
    let telemetry_eval_json = report
        .telemetry_evaluation
        .as_ref()
        .and_then(|s| serde_json::to_string(s).ok());

    let report_json = serde_json::to_string_pretty(&report)
        .unwrap_or_else(|_| serde_json::json!({ "source": source_tag }).to_string());

    let time_bounds = TimeBoundsInfo {
        t_min: report.time_bounds.t_min,
        t_min_iso: report.time_bounds.t_min_iso.clone(),
        t_min_source: report.time_bounds.t_min_source.clone(),
        t_max: report.time_bounds.t_max,
        t_max_iso: report.time_bounds.t_max_iso.clone(),
        t_max_source: report.time_bounds.t_max_source.clone(),
        verified_offline: report.time_bounds.verified_offline,
        tsa_pq_protected: report.time_bounds.tsa_pq_protected,
    };

    VerificationReport {
        authenticity_status,
        hardware_trust_root,
        identity_mode,
        crypto_suite: report.crypto_suite,
        pq_protection,
        t_min: Some(report.time_bounds.t_min),
        t_max: report.time_bounds.t_max,
        time_bounds,
        completeness,
        overall_verdict,
        rule_set_id,
        device_model,
        physical_context_summary: report.physical_context_summary,
        latest_leaf0,
        leaf0_summary_json,
        segment_leaf0_json,
        telemetry_eval_json,
        report_json,
    }
}

#[uniffi::export]
pub fn verify_file(
    path: String,
    options: VerifyOptions,
    decoder: Option<Arc<dyn FrameDecoder>>,
) -> VerificationReport {
    let media_bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            return VerificationReport {
                authenticity_status: "TAMPERED_INVALID".to_string(),
                hardware_trust_root: "UNKNOWN_UNTRUSTED".to_string(),
                identity_mode: "DEVICE_CERT_VERIFIED".to_string(),
                crypto_suite: "UNKNOWN".to_string(),
                pq_protection: "NONE".to_string(),
                t_min: None,
                t_max: None,
                time_bounds: TimeBoundsInfo {
                    t_min: 0,
                    t_min_iso: None,
                    t_min_source: "NONE".to_string(),
                    t_max: None,
                    t_max_iso: None,
                    t_max_source: None,
                    verified_offline: false,
                    tsa_pq_protected: false,
                },
                completeness: "MISSING_SEGMENTS".to_string(),
                overall_verdict: Verdict::Inconclusive.as_str().to_string(),
                rule_set_id: esper_telemetry::RULE_SET_ID.to_string(),
                device_model: String::new(),
                physical_context_summary: "File read error".to_string(),
                latest_leaf0: None,
                leaf0_summary_json: None,
                segment_leaf0_json: None,
                telemetry_eval_json: None,
                report_json: serde_json::json!({
                    "path": path,
                    "error": e.to_string(),
                })
                .to_string(),
            };
        }
    };

    verify_media_bytes(media_bytes, options, decoder)
}

#[uniffi::export]
pub fn verify_media_bytes(
    bytes: Vec<u8>,
    options: VerifyOptions,
    decoder: Option<Arc<dyn FrameDecoder>>,
) -> VerificationReport {
    let decoder_adapter = decoder.map(FfiFrameDecoderAdapter);
    let mut trust_store = esper_attest::TrustStore::new(options.allow_test_roots);
    for app_id in &options.allowed_app_ids {
        trust_store = trust_store.with_allowed_app_id(app_id);
    }
    let mut report = esper_verify::verify_session_with_trust_store(
        &bytes,
        &trust_store,
        decoder_adapter
            .as_ref()
            .map(|d| d as &dyn esper_verify::FrameDecoder),
    );
    if !options.verify_redacted
        && (matches!(
            report.authenticity_status,
            esper_verify::AuthenticityStatus::VerifiedRedactedExact
        ) || !report.redaction_map.is_empty())
    {
        report.authenticity_status = esper_verify::AuthenticityStatus::TamperedInvalid;
        report.failure_reason =
            Some("Redacted media rejected because verify_redacted is false".to_string());
    }
    convert_verify_report(report, "memory")
}

#[uniffi::export]
pub fn plan_redaction(path: String, plan: RedactionPlan) -> Result<Arc<RedactionJob>, EsperError> {
    Ok(Arc::new(RedactionJob {
        plan,
        source_path: path,
    }))
}

#[uniffi::export]
pub fn apply_redaction(
    job: Arc<RedactionJob>,
    reencoder: Arc<dyn SegmentReencoder>,
    out_path: String,
) -> Result<(), EsperError> {
    let source_bytes = std::fs::read(&job.source_path).map_err(|e| EsperError::IoError {
        reason: e.to_string(),
    })?;

    let plan = esper_redact::RedactionPlan {
        target_segment_index: job.plan.target_segment_index,
        blurred_tiles: job
            .plan
            .blurred_tiles
            .iter()
            .map(|t| esper_redact::TileId::new(t.row, t.col))
            .collect(),
        muted_audio_slices: job.plan.muted_audio_slices.clone(),
        audio_slice_actions: job
            .plan
            .audio_slice_actions
            .iter()
            .map(|s| esper_redact::AudioRedactionSlice {
                slice_index: s.slice_index,
                action: match s.action {
                    AudioSliceAction::Mute => esper_redact::AudioSliceAction::Mute,
                    AudioSliceAction::Beep => esper_redact::AudioSliceAction::Beep,
                },
            })
            .collect(),
        apply_8px_guard_band: job.plan.apply_8px_guard_band,
    };

    let adapter = FfiSegmentReencoderAdapter(reencoder);
    let (redacted_bytes, _manifest) =
        esper_redact::apply_redaction(&source_bytes, &plan, Some(&adapter)).map_err(|e| {
            EsperError::RedactionError {
                reason: e.to_string(),
            }
        })?;

    std::fs::write(&out_path, redacted_bytes).map_err(|e| EsperError::IoError {
        reason: e.to_string(),
    })?;

    Ok(())
}

#[uniffi::export]
pub fn redact_jpeg_tiles(jpeg_bytes: Vec<u8>, wiped_tiles: Vec<u8>) -> Result<Vec<u8>, EsperError> {
    let mut tile_ids = Vec::with_capacity(wiped_tiles.len());
    for tile_num in wiped_tiles {
        let tid = esper_redact::TileId::from_tile_number(tile_num).map_err(|e| {
            EsperError::RedactionError {
                reason: e.to_string(),
            }
        })?;
        tile_ids.push(tid);
    }

    let (redacted_jpeg, _manifest) = esper_redact::redact_jpeg_tiles(&jpeg_bytes, &tile_ids)
        .map_err(|e| EsperError::RedactionError {
            reason: e.to_string(),
        })?;
    Ok(redacted_jpeg)
}

fn resolve_capture_start_ms(t_min: &TimeToken) -> Result<u64, EsperError> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    if t_min.token_type == 1 {
        let gen_time_ms =
            esper_attest::parse_timestamp_token_gen_time_ms(&t_min.bytes).map_err(|e| {
                EsperError::CaptureError {
                    reason: format!("Invalid RFC 3161 T_min TimeStampToken: {e}"),
                }
            })?;
        if now_ms.saturating_add(esper_attest::MAX_DEVICE_CLOCK_SKEW_MS) < gen_time_ms {
            return Err(EsperError::CaptureError {
                reason: format!(
                    "Device clock ({now_ms}) lags T_min genTime ({gen_time_ms}) beyond permitted skew"
                ),
            });
        }
        let clamped = now_ms.max(gen_time_ms);
        if clamped > gen_time_ms.saturating_add(esper_attest::MAX_T_MIN_WINDOW_MS) {
            return Err(EsperError::CaptureError {
                reason: format!(
                    "Cached T_min token expired (> 24h old): genTime={gen_time_ms}, now={clamped}"
                ),
            });
        }
        return Ok(clamped);
    }

    Ok(now_ms)
}

#[uniffi::export]
pub fn build_tsa_request(digest: Vec<u8>) -> Result<Vec<u8>, EsperError> {
    let arr: [u8; 32] = digest
        .try_into()
        .map_err(|v: Vec<u8>| EsperError::CaptureError {
            reason: format!("RFC 3161 SHA-256 digest must be 32 bytes, got {}", v.len()),
        })?;
    Ok(esper_attest::build_tsa_request_sha256(&arr))
}

/// Builds a deterministic software-mock ML-DSA-65 `TimeStampToken` (DER) for testing only.
/// Production verifiers (`allow_test_roots = false`) always reject tokens signed by this key.
#[uniffi::export]
pub fn build_test_tsa_token_mldsa65(
    digest: Vec<u8>,
    gen_time_unix_ms: u64,
) -> Result<Vec<u8>, EsperError> {
    let arr: [u8; 32] = digest
        .try_into()
        .map_err(|v: Vec<u8>| EsperError::CaptureError {
            reason: format!("RFC 3161 SHA-256 digest must be 32 bytes, got {}", v.len()),
        })?;
    Ok(esper_attest::build_test_tsa_token_mldsa65(
        &arr,
        gen_time_unix_ms,
    ))
}

#[uniffi::export]
pub fn verify_tsa_response(
    resp_bytes: Vec<u8>,
    expected_digest: Option<Vec<u8>>,
    allow_test_roots: bool,
) -> Result<VerifiedTsaToken, EsperError> {
    let expected_arr: Option<[u8; 32]> = match expected_digest {
        Some(v) => Some(
            v.try_into()
                .map_err(|bad: Vec<u8>| EsperError::CaptureError {
                    reason: format!("Expected TSA digest must be 32 bytes, got {}", bad.len()),
                })?,
        ),
        None => None,
    };

    let token_der = esper_attest::extract_timestamp_token_from_resp(&resp_bytes).map_err(|e| {
        EsperError::CryptoError {
            reason: format!("Invalid RFC 3161 TimeStampResp: {e}"),
        }
    })?;

    let store = esper_attest::TsaTrustStore::for_policy(allow_test_roots);
    let verified = esper_attest::verify_rfc3161_token(&token_der, expected_arr.as_ref(), &store)
        .map_err(|e| EsperError::CryptoError {
            reason: format!("RFC 3161 verification failed: {e}"),
        })?;

    Ok(VerifiedTsaToken {
        token_der,
        gen_time_unix_ms: verified.gen_time_unix_ms,
        gen_time_iso: verified.gen_time_iso,
        tsa_pq_protected: verified.pq_protected,
    })
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Cryptographically verifies an Apple App Attest CBOR attestation envelope against the
/// pinned Apple App Attestation Root CA (or Esper's deterministic test root when
/// `allow_test_roots = true`) and the caller's hybrid DSK public keys.
#[uniffi::export]
pub fn verify_app_attest_enrollment(
    attestation_cbor: Vec<u8>,
    dsk_p256_compressed: Vec<u8>,
    dsk_mldsa65: Vec<u8>,
    expected_app_id: Option<String>,
    allow_dev_env: bool,
    allow_test_roots: bool,
) -> Result<VerifiedAppAttestInfo, EsperError> {
    let mut hw_pubkeys = Vec::with_capacity(dsk_p256_compressed.len() + dsk_mldsa65.len());
    hw_pubkeys.extend_from_slice(&dsk_p256_compressed);
    hw_pubkeys.extend_from_slice(&dsk_mldsa65);

    let mut store = esper_attest::AppAttestTrustStore::for_policy(allow_test_roots);
    if let Some(app_id) = expected_app_id.as_deref() {
        store = store.with_allowed_app_id(app_id);
    }

    let verified = esper_attest::verify_app_attest_object(
        &attestation_cbor,
        &hw_pubkeys,
        &store,
        allow_dev_env,
        None,
    )
    .map_err(|e| EsperError::CryptoError {
        reason: format!("App Attest verification failed: {e}"),
    })?;

    Ok(VerifiedAppAttestInfo {
        is_production_env: verified.environment == esper_attest::AppAttestEnvironment::Production,
        used_test_root: verified.used_test_root,
        rp_id_hash_hex: bytes_to_hex(&verified.rp_id_hash),
        credential_id_hex: bytes_to_hex(&verified.credential_id),
        cred_not_before_ms: verified.cred_not_before_ms,
        cred_not_after_ms: verified.cred_not_after_ms,
    })
}

/// Builds a deterministic X.509 App Attest CBOR attestation envelope signed by the
/// Esper Test App Attestation PKI (permitted only under `allow_test_roots = true`).
#[uniffi::export]
pub fn build_test_app_attest_envelope(
    dsk_p256_compressed: Vec<u8>,
    dsk_mldsa65: Vec<u8>,
    app_id: String,
    production_aaguid: bool,
    not_before_ms: u64,
    not_after_ms: u64,
) -> Result<Vec<u8>, EsperError> {
    let aaguid = if production_aaguid {
        esper_attest::AAGUID_APP_ATTEST_PROD
    } else {
        esper_attest::AAGUID_APP_ATTEST_DEV
    };
    esper_attest::build_test_app_attest_envelope(
        &dsk_p256_compressed,
        &dsk_mldsa65,
        &app_id,
        aaguid,
        not_before_ms,
        not_after_ms,
    )
    .map_err(|e| EsperError::CryptoError {
        reason: format!("Failed to build test App Attest envelope: {e}"),
    })
}

fn compute_manifest_final_chain_hash(
    manifest: &esper_types::EsperManifest,
) -> Result<[u8; 32], EsperError> {
    if manifest.chain_records.is_empty() {
        return Err(EsperError::VerificationError {
            reason: "Manifest has no segment chain records".to_string(),
        });
    }
    let tbs = manifest.session_anchor.to_tbs();
    let tbs_hash = esper_l2::compute_tbs_hash(&tbs).map_err(|e| EsperError::VerificationError {
        reason: format!("Failed to hash Anchor_TBS: {e}"),
    })?;
    let mut chain = esper_l2::compute_chain_0(&tbs_hash);
    for record in &manifest.chain_records {
        let delta_u16 =
            u16::try_from(record.delta_time_ms).map_err(|_| EsperError::VerificationError {
                reason: format!("delta_time_ms overflow: {}", record.delta_time_ms),
            })?;
        chain = esper_l2::compute_chain_step(&chain, &record.segment_root, delta_u16);
    }
    Ok(chain)
}

#[uniffi::export]
pub fn attach_tmax_receipt(path: String, receipt: Vec<u8>) -> Result<(), EsperError> {
    attach_tmax_receipt_with_options(path, receipt, false)
}

#[uniffi::export]
pub fn attach_tmax_receipt_with_options(
    path: String,
    receipt: Vec<u8>,
    allow_test_roots: bool,
) -> Result<(), EsperError> {
    if receipt.is_empty() {
        return Err(EsperError::CaptureError {
            reason: "RFC 3161 T_max receipt cannot be empty".to_string(),
        });
    }

    let media_bytes = std::fs::read(&path).map_err(|e| EsperError::IoError {
        reason: e.to_string(),
    })?;

    let is_jpeg = media_bytes.starts_with(&[0xFF, 0xD8]);
    let mut manifest = if is_jpeg {
        let jumbf_data = esper_jpeg::extract_app11_jumbf(&media_bytes).map_err(|e| {
            EsperError::CaptureError {
                reason: format!("Failed to extract APP11 JUMBF: {e}"),
            }
        })?;
        let manifest_cbor = esper_jumbf::extract_jumbf_manifest(&jumbf_data).map_err(|e| {
            EsperError::CaptureError {
                reason: format!("Failed to extract JUMBF manifest: {e}"),
            }
        })?;
        esper_manifest::deserialize_manifest(&manifest_cbor).map_err(|e| {
            EsperError::CaptureError {
                reason: format!("Failed to deserialize JPEG manifest: {e}"),
            }
        })?
    } else {
        esper_manifest::extract_manifest_from_fmp4(&media_bytes).map_err(|e| {
            EsperError::CaptureError {
                reason: e.to_string(),
            }
        })?
    };

    let final_chain_hash = compute_manifest_final_chain_hash(&manifest)?;
    let tsa_store = esper_attest::TsaTrustStore::for_policy(allow_test_roots);
    let verified_max =
        esper_attest::verify_rfc3161_token(&receipt, Some(&final_chain_hash), &tsa_store).map_err(
            |e| EsperError::CaptureError {
                reason: format!("T_max RFC 3161 TimeStampToken verification failed: {e}"),
            },
        )?;

    let (t_min_ms, t_min_acc) = if manifest.session_anchor.t_min_token_type == 1 {
        esper_attest::parse_timestamp_token_gen_time_and_accuracy_ms(
            &manifest.session_anchor.t_min_time_token,
        )
        .map_err(|e| EsperError::CaptureError {
            reason: format!("Invalid RFC 3161 T_min TimeStampToken in manifest: {e}"),
        })?
    } else {
        (manifest.session_anchor.capture_start_unix_ms, 0u64)
    };
    let allowed_skew = esper_attest::MAX_INTER_TSA_SKEW_MS
        .saturating_add(t_min_acc)
        .saturating_add(verified_max.accuracy_ms);
    if verified_max.gen_time_unix_ms.saturating_add(allowed_skew) < t_min_ms {
        return Err(EsperError::CaptureError {
            reason: format!(
                "T_max ({}) precedes T_min ({t_min_ms}) beyond {allowed_skew} ms skew",
                verified_max.gen_time_unix_ms
            ),
        });
    }

    manifest.t_max_receipt = Some(esper_types::TMaxReceipt::new(
        esper_types::T_MAX_RECEIPT_RFC3161,
        receipt,
    ));

    let cbor_bytes =
        esper_manifest::serialize_manifest(&manifest).map_err(|e| EsperError::CaptureError {
            reason: e.to_string(),
        })?;
    let jumbf_payload = esper_jumbf::wrap_jumbf_manifest(&cbor_bytes);

    let updated_media = if is_jpeg {
        esper_jpeg::inject_app11_jumbf(&media_bytes, &jumbf_payload, 1).map_err(|e| {
            EsperError::CaptureError {
                reason: format!("Failed to inject APP11 JUMBF: {e}"),
            }
        })?
    } else {
        esper_bmff::replace_esper_uuid(&media_bytes, &jumbf_payload).map_err(|e| {
            EsperError::CaptureError {
                reason: e.to_string(),
            }
        })?
    };

    atomic_write_file(&path, &updated_media)?;

    Ok(())
}

fn atomic_write_file(path: &str, data: &[u8]) -> Result<(), EsperError> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let target = std::path::Path::new(path);
    let parent = target.parent().unwrap_or_else(|| std::path::Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("media");
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{}", std::process::id(), seq));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(EsperError::IoError {
            reason: e.to_string(),
        });
    }

    if let Err(e) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(EsperError::IoError {
            reason: e.to_string(),
        });
    }

    Ok(())
}

/// Computes `Final_Chain_Hash` from the embedded `EsperManifest` in an `.mp4` or `.jpg` buffer.
#[uniffi::export]
pub fn extract_final_chain_hash(media_bytes: Vec<u8>) -> Result<Vec<u8>, EsperError> {
    let manifest = if media_bytes.starts_with(&[0xFF, 0xD8]) {
        let jumbf = esper_jpeg::extract_app11_jumbf(&media_bytes).map_err(|e| {
            EsperError::VerificationError {
                reason: format!("Failed to extract JPEG APP11 JUMBF: {e}"),
            }
        })?;
        let cbor = esper_jumbf::extract_jumbf_manifest(&jumbf).map_err(|e| {
            EsperError::VerificationError {
                reason: format!("Failed to extract JUMBF manifest: {e}"),
            }
        })?;
        esper_manifest::deserialize_manifest(&cbor).map_err(|e| EsperError::VerificationError {
            reason: format!("Failed to deserialize manifest: {e}"),
        })?
    } else {
        esper_manifest::extract_manifest_from_fmp4(&media_bytes).map_err(|e| {
            EsperError::VerificationError {
                reason: format!("Failed to extract fMP4 manifest: {e}"),
            }
        })?
    };

    compute_manifest_final_chain_hash(&manifest).map(|h| h.to_vec())
}

// ==============================================================================
// 7. Unit Tests
// ==============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use c_abi::{
        esper_l1_evaluate_leaf0, esper_l1_process_front_photo, esper_l1_process_rear_photo,
        EsperEvalResult, EsperExtrinsics, EsperFrontPhotoInput, EsperIntrinsics,
        EsperRearPhotoInput, ERR_BUF_TOO_SMALL, ERR_NULL_PTR,
    };
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::SigningKey;

    fn now_unix_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    fn test_t_min_token() -> TimeToken {
        TimeToken {
            token_type: 0x01,
            bytes: esper_attest::build_test_tsa_token_mldsa65(&[0xaa; 32], now_unix_ms()),
        }
    }

    struct TestSigner {
        sk: SigningKey,
        mldsa_seed: [u8; 32],
        cert_bytes: Vec<u8>,
    }

    impl TestSigner {
        fn new() -> Self {
            let sk = SigningKey::random(&mut rand_core::OsRng);
            let mldsa_seed = [0x31u8; 32];
            let cert_bytes = b"ESPER-MOCK-APP-ATTEST-CERTIFICATE".to_vec();
            Self {
                sk,
                mldsa_seed,
                cert_bytes,
            }
        }
    }

    impl HardwareSigner for TestSigner {
        fn public_keys(&self) -> HardwarePublicKeys {
            let vk = p256::ecdsa::VerifyingKey::from(&self.sk);
            HardwarePublicKeys {
                p256_compressed: vk.to_encoded_point(true).as_bytes().to_vec(),
                mldsa65: Some(esper_crypto::mldsa65_pubkey_from_seed(&self.mldsa_seed)),
            }
        }

        fn signer_certificate(&self) -> SignerCertificate {
            SignerCertificate {
                cert_type: 0x01,
                bytes: self.cert_bytes.clone(),
            }
        }

        fn sign_p256(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError> {
            let sig: p256::ecdsa::Signature = self.sk.sign(&message);
            Ok(sig.to_bytes().to_vec())
        }

        fn sign_mldsa65(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError> {
            Ok(esper_crypto::mldsa65_sign_with_seed(
                &self.mldsa_seed,
                &message,
            ))
        }

        fn destroy(&self) -> Result<(), SignerError> {
            Ok(())
        }
    }

    fn make_test_synthetic_jpeg() -> Vec<u8> {
        esper_jpeg::build_synthetic_baseline_jpeg(64, 64)
    }

    fn make_test_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let size = (8 + payload.len()) as u32;
        let mut b = Vec::with_capacity(size as usize);
        b.extend_from_slice(&size.to_be_bytes());
        b.extend_from_slice(fourcc);
        b.extend_from_slice(payload);
        b
    }

    #[test]
    fn test_version() {
        assert_eq!(esper_version(), esper_types::SPEC_VERSION);
    }

    #[test]
    // JUSTIFICATION: Exercises the C-ABI raw-pointer entrypoints with explicit // SAFETY: invariants per block.
    #[allow(unsafe_code)]
    fn test_c_abi_safety_and_roundtrip() {
        let mut buf = [0u8; 128];
        let mut eval = EsperEvalResult::default();

        // Null pointers & undersized buffer rejected safely.
        // SAFETY: Intentional null/undersized pointer checks verified by C-ABI guards.
        unsafe {
            assert_eq!(
                esper_l1_process_rear_photo(std::ptr::null(), buf.as_mut_ptr(), 128),
                ERR_NULL_PTR
            );
            assert_eq!(
                esper_l1_process_front_photo(std::ptr::null(), buf.as_mut_ptr(), 128),
                ERR_NULL_PTR
            );
            assert_eq!(
                esper_l1_evaluate_leaf0(std::ptr::null(), 10, &mut eval),
                ERR_NULL_PTR
            );
        }

        // Front filtered flag -> CalibrationViolation (status 6), zero geometry, INCONCLUSIVE.
        let front_in = EsperFrontPhotoInput {
            capture_us: 1000,
            truedepth_available: true,
            truedepth_supported_mode: true,
            truedepth_dropped: false,
            imu_hardware_available: true,
            imu_samples_present: true,
            td_is_filtered: true,
            td_accuracy_abs: true,
            td_quality_high: true,
            depth_skew_us: 200,
            imu_excess_skew_us: 200,
            depth_f16: std::ptr::null(),
            depth_w: 0,
            depth_h: 0,
            depth_stride_elems: 0,
            k_td: EsperIntrinsics {
                fx: 220.0,
                fy: 220.0,
                cx: 120.0,
                cy: 90.0,
            },
            inverse_lens_distortion_lut: std::ptr::null(),
            inverse_lens_distortion_lut_len: 0,
            distortion_center_x: 0.0,
            distortion_center_y: 0.0,
        };
        // SAFETY: `front_in` and `buf` are valid stack-allocated values; `depth_f16` is null.
        unsafe {
            assert_eq!(
                esper_l1_process_front_photo(&front_in, buf.as_mut_ptr(), 10),
                ERR_BUF_TOO_SMALL
            );
            let n = esper_l1_process_front_photo(&front_in, buf.as_mut_ptr(), 128);
            assert!(n > 0 && (n as usize) <= LEAF0_MAX_BYTES);
            let rc = esper_l1_evaluate_leaf0(buf.as_ptr(), n as usize, &mut eval);
            assert_eq!(rc, 0);
            assert_eq!(eval.facing_code, 1);
            assert_eq!(eval.verdict_code, Verdict::Inconclusive.code());
        }

        let rear_in = EsperRearPhotoInput {
            capture_us: 2000,
            lens_pair_id: esper_types::LENS_PAIR_NONE,
            zoom_d10: 10,
            hardware_multi_cam_available: false,
            multi_cam_supported_mode: false,
            shadow_sensor_dropped: false,
            primary_gdc_enabled: false,
            shadow_gdc_enabled: false,
            imu_hardware_available: false,
            imu_samples_present: false,
            pair_skew_us: 0,
            imu_excess_skew_us: 0,
            primary_y: std::ptr::null(),
            primary_w: 0,
            primary_h: 0,
            primary_stride: 0,
            shadow_y: std::ptr::null(),
            shadow_w: 0,
            shadow_h: 0,
            shadow_stride: 0,
            k_p: EsperIntrinsics {
                fx: 600.0,
                fy: 600.0,
                cx: 320.0,
                cy: 240.0,
            },
            k_s: EsperIntrinsics {
                fx: 600.0,
                fy: 600.0,
                cx: 320.0,
                cy: 240.0,
            },
            extrinsics: EsperExtrinsics {
                r_row_major: [1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0],
                t_meters: [0.02, 0.0, 0.0],
            },
            wide_inverse_lut: std::ptr::null(),
            wide_inverse_lut_len: 0,
            wide_distortion_center_x: 0.0,
            wide_distortion_center_y: 0.0,
            wide_lut_ref_w: 0.0,
            wide_lut_ref_h: 0.0,
        };
        // SAFETY: `rear_in` and `buf` are valid stack-allocated values; pointers are null.
        unsafe {
            let n = esper_l1_process_rear_photo(&rear_in, buf.as_mut_ptr(), 128);
            assert!(n > 0 && (n as usize) <= LEAF0_MAX_BYTES);
            let rc = esper_l1_evaluate_leaf0(buf.as_ptr(), n as usize, &mut eval);
            assert_eq!(rc, 0);
            assert_eq!(eval.facing_code, 0);
            assert_eq!(eval.verdict_code, Verdict::Inconclusive.code());
        }
    }

    #[test]
    fn test_capture_session_telemetry_blind_and_device_model_persistence() {
        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let journal_path = tmp_dir
            .join(format!("test_l1_session_{pid}.esper"))
            .to_string_lossy()
            .to_string();
        let media_path = tmp_dir
            .join(format!("test_l1_session_{pid}.mp4"))
            .to_string_lossy()
            .to_string();

        let config = SessionConfig {
            profile_id: 0x01,
            crypto_suite_id: 0x0001,
            frame_width: 64,
            frame_height: 64,
            fps: 30,
            device_model: "iPhone16,2".to_string(),
        };
        let signer = Arc::new(TestSigner::new());
        let t_min = test_t_min_token();
        let session = CaptureSession::start(config, signer, t_min, journal_path.clone()).unwrap();

        session
            .push_segment_frame(PlanarFrame {
                width: 64,
                height: 64,
                y_plane: vec![128; 64 * 64],
                cb_plane: vec![128; 32 * 32],
                cr_plane: vec![128; 32 * 32],
                y_stride: 64,
                c_stride: 32,
                pts_ns: 600_000_000,
            })
            .unwrap();

        let init_seg = [
            make_test_box(b"ftyp", b"isom\0\0\0\0"),
            make_test_box(b"moov", b"moov_content"),
        ]
        .concat();
        session.on_init_segment(init_seg.clone()).unwrap();

        let moof = make_test_box(b"moof", b"moof_sample_content_1");
        let mdat = make_test_box(b"mdat", b"mdat_sample_payload_1");
        let mut fragment = Vec::new();
        fragment.extend_from_slice(&moof);
        fragment.extend_from_slice(&mdat);

        let seg_status = session
            .on_media_segment(
                fragment.clone(),
                SegmentReport {
                    segment_index: 1,
                    duration_ms: 1000,
                    is_idr: true,
                    start_pts_ns: 0,
                    end_pts_ns: 0,
                },
            )
            .unwrap();
        assert_eq!(seg_status.segment_index, 1);

        let summary = session.stop().unwrap();
        assert!(summary.complete);

        let mut mp4 = init_seg;
        mp4.extend_from_slice(&fragment);
        std::fs::write(&media_path, &mp4).unwrap();

        let rec = recover_session(journal_path.clone(), media_path.clone()).unwrap();
        assert_eq!(rec.recovered_segments, 1);
        assert!(rec.is_complete);

        let rep = verify_file(
            media_path.clone(),
            VerifyOptions {
                allow_test_roots: true,
                verify_redacted: false,
                allowed_app_ids: vec![],
            },
            None,
        );
        assert_eq!(rep.authenticity_status, "VERIFIED_EXACT");
        assert_eq!(rep.overall_verdict, "TELEMETRY_ABSENT");
        assert_eq!(rep.device_model, "iPhone16,2");
        assert!(rep.latest_leaf0.is_some());

        let _ = std::fs::remove_file(journal_path);
        let _ = std::fs::remove_file(media_path);
    }

    #[test]
    fn test_crash_recovery_incomplete() {
        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let journal_path = tmp_dir
            .join(format!("crash_test_{}.esper", pid))
            .to_string_lossy()
            .to_string();
        let media_path = tmp_dir
            .join(format!("crash_test_{}.mp4", pid))
            .to_string_lossy()
            .to_string();

        let config = SessionConfig {
            profile_id: 0x01,
            crypto_suite_id: 0x0001,
            frame_width: 64,
            frame_height: 64,
            fps: 30,
            device_model: "iPhone16,2".to_string(),
        };
        let signer = Arc::new(TestSigner::new());
        let t_min = test_t_min_token();
        let session = CaptureSession::start(config, signer, t_min, journal_path.clone()).unwrap();

        let init_seg = [
            make_test_box(b"ftyp", b"isom\0\0\0\0"),
            make_test_box(b"moov", b"moov_content"),
        ]
        .concat();
        session.on_init_segment(init_seg.clone()).unwrap();

        let moof = make_test_box(b"moof", b"moof_sample_content_1");
        let mdat = make_test_box(b"mdat", b"mdat_sample_payload_1");
        let mut fragment = Vec::new();
        fragment.extend_from_slice(&moof);
        fragment.extend_from_slice(&mdat);

        let _ = session
            .on_media_segment(
                fragment.clone(),
                SegmentReport {
                    segment_index: 1,
                    duration_ms: 1000,
                    is_idr: true,
                    start_pts_ns: 0,
                    end_pts_ns: 0,
                },
            )
            .unwrap();

        drop(session);

        let mut mp4 = init_seg;
        mp4.extend_from_slice(&fragment);
        std::fs::write(&media_path, &mp4).unwrap();

        let res = recover_session(journal_path.clone(), media_path.clone()).unwrap();
        assert_eq!(res.recovered_segments, 1);
        assert!(!res.is_complete);

        let rep = verify_file(
            media_path.clone(),
            VerifyOptions {
                allow_test_roots: true,
                verify_redacted: false,
                allowed_app_ids: vec![],
            },
            None,
        );
        assert_eq!(rep.authenticity_status, "VERIFIED_INCOMPLETE");
        assert_eq!(rep.overall_verdict, "TELEMETRY_ABSENT");

        let _ = std::fs::remove_file(journal_path);
        let _ = std::fs::remove_file(media_path);
    }

    #[test]
    fn test_tsa_request_and_tmax_attachment() {
        let digest = vec![0x33u8; 32];
        let req = build_tsa_request(digest.clone()).expect("build_tsa_request");
        assert_eq!(req.len(), 59);
        assert!(build_tsa_request(vec![0x33u8; 31]).is_err());

        // Verify TimeStampResp verification & canonical token extraction
        let test_resp = esper_attest::build_test_tsa_response_mldsa65(&[0x33u8; 32], now_unix_ms());
        assert!(verify_tsa_response(test_resp.clone(), Some(digest.clone()), false).is_err());
        let verified_resp =
            verify_tsa_response(test_resp, Some(digest), true).expect("verify_tsa_response");
        assert!(verified_resp.tsa_pq_protected);
        assert!(!verified_resp.token_der.is_empty());

        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let journal_path = tmp_dir
            .join(format!("tmax_test_{}.esper", pid))
            .to_string_lossy()
            .to_string();
        let media_path = tmp_dir
            .join(format!("tmax_test_{}.mp4", pid))
            .to_string_lossy()
            .to_string();

        let config = SessionConfig {
            profile_id: 0x01,
            crypto_suite_id: 0x0001,
            frame_width: 64,
            frame_height: 64,
            fps: 30,
            device_model: "iPhone16,2".to_string(),
        };
        let signer = Arc::new(TestSigner::new());
        let t_min = test_t_min_token();
        let session = CaptureSession::start(config, signer, t_min, journal_path.clone()).unwrap();
        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"ftypisom");
        mp4.extend_from_slice(&[0u8; 4]);
        mp4.extend_from_slice(&8u32.to_be_bytes());
        mp4.extend_from_slice(b"moov");
        session.on_init_segment(mp4.clone()).unwrap();
        let _ = session.on_media_segment(
            vec![0xaa],
            SegmentReport {
                segment_index: 1,
                duration_ms: 1000,
                is_idr: true,
                start_pts_ns: 0,
                end_pts_ns: 0,
            },
        );
        let _ = session.stop().unwrap();

        std::fs::write(&media_path, &mp4).unwrap();

        let _ = recover_session(journal_path.clone(), media_path.clone()).unwrap();

        let signed_bytes = std::fs::read(&media_path).unwrap();
        let final_chain_hash: [u8; 32] = extract_final_chain_hash(signed_bytes)
            .unwrap()
            .try_into()
            .unwrap();
        let t_max_tok =
            esper_attest::build_test_tsa_token_mldsa65(&final_chain_hash, now_unix_ms() + 1_000);

        // Production mode rejects software mock test root
        assert!(attach_tmax_receipt(media_path.clone(), t_max_tok.clone()).is_err());

        // Test-root mode succeeds when digest & T_min ordering match
        attach_tmax_receipt_with_options(media_path.clone(), t_max_tok, true).unwrap();

        // Empty, wrong-digest, and malformed receipts must fail closed without altering file
        let snapshot = std::fs::read(&media_path).unwrap();
        assert!(attach_tmax_receipt_with_options(media_path.clone(), vec![], true).is_err());
        assert!(attach_tmax_receipt_with_options(
            media_path.clone(),
            vec![0x30, 0x06, 0x01, 0x02],
            true
        )
        .is_err());
        let wrong_digest_tok =
            esper_attest::build_test_tsa_token_mldsa65(&[0xffu8; 32], now_unix_ms() + 1_000);
        assert!(
            attach_tmax_receipt_with_options(media_path.clone(), wrong_digest_tok, true).is_err()
        );
        let earlier_tok = esper_attest::build_test_tsa_token_mldsa65(&final_chain_hash, 1_000_000);
        assert!(attach_tmax_receipt_with_options(media_path.clone(), earlier_tok, true).is_err());
        assert_eq!(std::fs::read(&media_path).unwrap(), snapshot);

        // Corrupted T_min token must fail closed on attach_tmax_receipt instead of falling back
        let mut bad_tmin_manifest = esper_manifest::extract_manifest_from_fmp4(&snapshot).unwrap();
        bad_tmin_manifest.session_anchor.t_min_time_token = vec![0x30, 0x03, 0x02, 0x01, 0x00];
        let bad_tmin_mp4 =
            esper_manifest::embed_manifest_in_fmp4(&mp4, &bad_tmin_manifest).unwrap();
        let bad_tmin_path = tmp_dir
            .join(format!("tmax_bad_tmin_{pid}.mp4"))
            .to_string_lossy()
            .to_string();
        std::fs::write(&bad_tmin_path, &bad_tmin_mp4).unwrap();
        let bad_tmin_hash: [u8; 32] = extract_final_chain_hash(bad_tmin_mp4)
            .unwrap()
            .try_into()
            .unwrap();
        let matching_tmax =
            esper_attest::build_test_tsa_token_mldsa65(&bad_tmin_hash, now_unix_ms() + 2_000);
        assert!(
            attach_tmax_receipt_with_options(bad_tmin_path.clone(), matching_tmax, true).is_err()
        );
        let _ = std::fs::remove_file(bad_tmin_path);

        let _ = std::fs::remove_file(journal_path);
        let _ = std::fs::remove_file(media_path);
    }

    #[test]
    fn test_capture_photo_l1_leaf0_and_verification() {
        let signer = Arc::new(TestSigner::new());
        let t_min = test_t_min_token();

        // 1. Missing/empty Leaf 0 fails closed
        let empty_input = PhotoInput {
            jpeg_bytes: make_test_synthetic_jpeg(),
            leaf0_cbor: Vec::new(),
            device_model: "iPhone16,2".to_string(),
            crypto_suite_id: 0,
        };
        assert!(capture_photo(empty_input, signer.clone(), t_min.clone()).is_err());

        // 2. Valid Front TrueDepth Leaf 0 (<= 128B) signs JPEG and persists device_model
        let leaf0_bytes = esper_telemetry::default_front_3d_leaf0(555_000)
            .to_cbor()
            .unwrap();
        let input = PhotoInput {
            jpeg_bytes: make_test_synthetic_jpeg(),
            leaf0_cbor: leaf0_bytes,
            device_model: "iPhone16,2".to_string(),
            crypto_suite_id: 0,
        };
        let signed_jpeg = capture_photo(input, signer, t_min).expect("capture_photo");

        let report = esper_verify::verify_session(&signed_jpeg, true);
        assert_eq!(
            report.authenticity_status,
            esper_verify::AuthenticityStatus::VerifiedExact
        );
        assert!(report.physical_context_summary.contains("3D_VERIFIED"));
        assert_eq!(
            report.scorecard_summary.as_ref().unwrap().device_model,
            "iPhone16,2"
        );
        assert_eq!(
            report
                .telemetry_evaluation
                .as_ref()
                .unwrap()
                .overall_verdict,
            Verdict::Verified3D
        );
    }

    #[test]
    fn test_ffi_redact_jpeg_tiles_and_attach_tmax_receipt_jpeg() {
        let signer = Arc::new(TestSigner::new());
        let t_min = test_t_min_token();
        let leaf0_bytes = esper_telemetry::default_rear_3d_leaf0(777_000)
            .to_cbor()
            .unwrap();
        let input = PhotoInput {
            jpeg_bytes: make_test_synthetic_jpeg(),
            leaf0_cbor: leaf0_bytes,
            device_model: "iPhone16,2".to_string(),
            crypto_suite_id: 0,
        };
        let signed = capture_photo(input, signer, t_min).expect("capture_photo");

        let redacted = redact_jpeg_tiles(signed.clone(), vec![1]).expect("redact_jpeg_tiles");
        let rep = esper_verify::verify_session(&redacted, true);
        assert_eq!(
            rep.authenticity_status,
            esper_verify::AuthenticityStatus::VerifiedRedactedExact
        );

        let tmp_jpg = std::env::temp_dir().join(format!("esper_tmax_{}.jpg", std::process::id()));
        std::fs::write(&tmp_jpg, &signed).unwrap();
        let final_chain_hash: [u8; 32] = extract_final_chain_hash(signed)
            .expect("extract_final_chain_hash")
            .try_into()
            .unwrap();
        let receipt =
            esper_attest::build_test_tsa_token_mldsa65(&final_chain_hash, now_unix_ms() + 1_000);
        attach_tmax_receipt_with_options(
            tmp_jpg.to_string_lossy().to_string(),
            receipt.clone(),
            true,
        )
        .expect("attach_tmax_receipt on JPEG");

        let updated_bytes = std::fs::read(&tmp_jpg).unwrap();
        let jumbf = esper_jpeg::extract_app11_jumbf(&updated_bytes).unwrap();
        let cbor = esper_jumbf::extract_jumbf_manifest(&jumbf).unwrap();
        let manifest = esper_manifest::deserialize_manifest(&cbor).unwrap();
        assert_eq!(
            manifest
                .t_max_receipt
                .as_ref()
                .map(|r| r.receipt_bytes.as_slice()),
            Some(receipt.as_slice())
        );

        let _ = std::fs::remove_file(tmp_jpg);
    }

    struct HybridTestSigner {
        p256: TestSigner,
        mldsa_seed: [u8; 32],
    }

    impl HybridTestSigner {
        fn new() -> Self {
            Self {
                p256: TestSigner::new(),
                mldsa_seed: [0x7Au8; 32],
            }
        }
    }

    impl HardwareSigner for HybridTestSigner {
        fn public_keys(&self) -> HardwarePublicKeys {
            let mut keys = self.p256.public_keys();
            keys.mldsa65 = Some(mldsa65_pubkey_from_seed(self.mldsa_seed.to_vec()).unwrap());
            keys
        }

        fn signer_certificate(&self) -> SignerCertificate {
            self.p256.signer_certificate()
        }

        fn sign_p256(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError> {
            self.p256.sign_p256(message)
        }

        fn sign_mldsa65(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError> {
            mldsa65_sign_with_seed(self.mldsa_seed.to_vec(), message).map_err(|e| {
                SignerError::SignatureFailed {
                    reason: e.to_string(),
                }
            })
        }

        fn destroy(&self) -> Result<(), SignerError> {
            Ok(())
        }
    }

    #[test]
    fn test_ffi_capture_photo_hybrid_mldsa65_suites_and_tamper_rejection() {
        let signer = Arc::new(HybridTestSigner::new());
        let t_min = test_t_min_token();
        let leaf0_bytes = esper_telemetry::default_front_3d_leaf0(888_000)
            .to_cbor()
            .unwrap();

        // Suite auto-resolved to 0x0001 (SOFTWARE PQ protection)
        let sw_jpeg = capture_photo(
            PhotoInput {
                jpeg_bytes: make_test_synthetic_jpeg(),
                leaf0_cbor: leaf0_bytes.clone(),
                device_model: "iPhone16,2".to_string(),
                crypto_suite_id: 0,
            },
            signer.clone(),
            t_min.clone(),
        )
        .expect("hybrid suite 0x0001 capture_photo");
        let rep_sw = esper_verify::verify_session(&sw_jpeg, true);
        assert_eq!(
            rep_sw.authenticity_status,
            esper_verify::AuthenticityStatus::VerifiedExact
        );
        assert_eq!(rep_sw.crypto_suite, "0x0001");
        assert_eq!(rep_sw.pq_protection, esper_attest::PqProtection::Software);

        // Explicit Suite 0x0002 (HARDWARE PQ protection)
        let hw_jpeg = capture_photo(
            PhotoInput {
                jpeg_bytes: make_test_synthetic_jpeg(),
                leaf0_cbor: leaf0_bytes,
                device_model: "iPhone17,2".to_string(),
                crypto_suite_id: 0x0002,
            },
            signer,
            t_min,
        )
        .expect("hybrid suite 0x0002 capture_photo");
        let rep_hw = esper_verify::verify_session(&hw_jpeg, true);
        assert_eq!(
            rep_hw.authenticity_status,
            esper_verify::AuthenticityStatus::VerifiedExact
        );
        assert_eq!(rep_hw.crypto_suite, "0x0002");
        assert_eq!(rep_hw.pq_protection, esper_attest::PqProtection::Hardware);

        // Tamper 1 bit in ML-DSA-65 anchor signature -> fail closed (TamperedInvalid)
        let jumbf = esper_jpeg::extract_app11_jumbf(&hw_jpeg).unwrap();
        let cbor = esper_jumbf::extract_jumbf_manifest(&jumbf).unwrap();
        let mut manifest = esper_manifest::deserialize_manifest(&cbor).unwrap();
        let mldsa_sig = manifest
            .session_anchor
            .anchor_hardware_sigs
            .iter_mut()
            .find(|s| s.sig_format == esper_types::SIG_FORMAT_ML_DSA_65)
            .expect("ML-DSA-65 signature present");
        mldsa_sig.signature_bytes[0] ^= 0x01;
        let rep_tampered = esper_verify::verify_manifest_and_media(&manifest, &hw_jpeg, true);
        assert_eq!(
            rep_tampered.authenticity_status,
            esper_verify::AuthenticityStatus::TamperedInvalid
        );
    }

    #[test]
    fn test_ffi_unsupported_suite_0x0003_rejected_fail_closed() {
        let signer = Arc::new(HybridTestSigner::new());
        let t_min = test_t_min_token();
        let leaf0_bytes = esper_telemetry::default_front_3d_leaf0(999_000)
            .to_cbor()
            .unwrap();

        let photo_res = capture_photo(
            PhotoInput {
                jpeg_bytes: make_test_synthetic_jpeg(),
                leaf0_cbor: leaf0_bytes,
                device_model: "iPhone16,2".to_string(),
                crypto_suite_id: 0x0003,
            },
            signer.clone(),
            t_min.clone(),
        );
        assert!(matches!(photo_res, Err(EsperError::CaptureError { .. })));

        let tmp_journal = std::env::temp_dir()
            .join(format!("suite3_reject_{}.esper", std::process::id()))
            .to_string_lossy()
            .to_string();
        let session_res = CaptureSession::start(
            SessionConfig {
                profile_id: 0x01,
                crypto_suite_id: 0x0003,
                frame_width: 64,
                frame_height: 64,
                fps: 30,
                device_model: "iPhone16,2".to_string(),
            },
            signer,
            t_min,
            tmp_journal,
        );
        assert!(matches!(session_res, Err(EsperError::CaptureError { .. })));
    }

    #[test]
    fn test_ffi_verify_redacted_false_rejects_redacted_photo() {
        let signer = Arc::new(HybridTestSigner::new());
        let t_min = test_t_min_token();
        let leaf0_bytes = esper_telemetry::default_front_3d_leaf0(999_000)
            .to_cbor()
            .unwrap();
        let raw_jpeg = make_test_synthetic_jpeg();
        let signed_jpeg = capture_photo(
            PhotoInput {
                jpeg_bytes: raw_jpeg,
                leaf0_cbor: leaf0_bytes,
                device_model: "iPhone17,2".to_string(),
                crypto_suite_id: 0x0001,
            },
            signer,
            t_min,
        )
        .expect("capture_photo");

        let mut plan = esper_redact::RedactionPlan::new(1);
        plan.blurred_tiles = vec![esper_redact::TileId::from_tile_number(1).unwrap()];
        let (redacted_jpeg, _) =
            esper_redact::apply_redaction(&signed_jpeg, &plan, None).expect("redact photo");

        let allowed = verify_media_bytes(
            redacted_jpeg.clone(),
            VerifyOptions {
                allow_test_roots: true,
                verify_redacted: true,
                allowed_app_ids: vec![],
            },
            None,
        );
        assert_eq!(allowed.authenticity_status, "VERIFIED_REDACTED_EXACT");

        let rejected = verify_media_bytes(
            redacted_jpeg,
            VerifyOptions {
                allow_test_roots: true,
                verify_redacted: false,
                allowed_app_ids: vec![],
            },
            None,
        );
        assert_eq!(rejected.authenticity_status, "TAMPERED_INVALID");
    }

    #[test]
    fn test_ffi_extract_final_chain_hash_and_recover_session_id() {
        let signer = Arc::new(HybridTestSigner::new());
        let t_min = test_t_min_token();
        let leaf0_bytes = esper_telemetry::default_front_3d_leaf0(999_000)
            .to_cbor()
            .unwrap();
        let signed_jpeg = capture_photo(
            PhotoInput {
                jpeg_bytes: make_test_synthetic_jpeg(),
                leaf0_cbor: leaf0_bytes,
                device_model: "iPhone17,2".to_string(),
                crypto_suite_id: 0x0001,
            },
            signer.clone(),
            t_min.clone(),
        )
        .expect("capture_photo");

        let hash = extract_final_chain_hash(signed_jpeg).expect("extract_final_chain_hash");
        assert_eq!(hash.len(), 32);
        assert!(extract_final_chain_hash(b"not-a-valid-media".to_vec()).is_err());

        // recover_session must preserve a non-zero session_id persisted by CaptureSession::start
        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let journal_path = tmp_dir
            .join(format!("sid_recover_{pid}.esper"))
            .to_string_lossy()
            .to_string();
        let media_path = tmp_dir
            .join(format!("sid_recover_{pid}.mp4"))
            .to_string_lossy()
            .to_string();
        let session = CaptureSession::start(
            SessionConfig {
                profile_id: 0x01,
                crypto_suite_id: 0x0001,
                frame_width: 64,
                frame_height: 64,
                fps: 30,
                device_model: "iPhone16,2".to_string(),
            },
            signer,
            t_min,
            journal_path.clone(),
        )
        .expect("start");
        let init_seg = [
            make_test_box(b"ftyp", b"isom\0\0\0\0"),
            make_test_box(b"moov", b"moov_content"),
        ]
        .concat();
        session.on_init_segment(init_seg.clone()).expect("init");
        let mut frag = make_test_box(b"moof", b"moof_sample_content_sid");
        frag.extend_from_slice(&make_test_box(b"mdat", b"mdat_sample_payload_sid"));
        let _ = session
            .on_media_segment(
                frag.clone(),
                SegmentReport {
                    segment_index: 1,
                    duration_ms: 1000,
                    is_idr: true,
                    start_pts_ns: 0,
                    end_pts_ns: 0,
                },
            )
            .expect("on_media_segment");
        let summary = session.stop().expect("stop");

        let mut mp4 = init_seg;
        mp4.extend_from_slice(&frag);
        std::fs::write(&media_path, &mp4).unwrap();
        let rec = recover_session(journal_path.clone(), media_path.clone()).unwrap();
        assert!(rec.is_complete);
        let recovered_bytes = std::fs::read(&media_path).unwrap();
        let manifest = esper_manifest::extract_manifest_from_fmp4(&recovered_bytes).unwrap();
        assert_ne!(manifest.session_id, [0u8; 16]);
        let mp4_hash = extract_final_chain_hash(recovered_bytes).expect("mp4 hash");
        assert_eq!(mp4_hash, summary.final_chain_hash);

        let _ = std::fs::remove_file(journal_path);
        let _ = std::fs::remove_file(media_path);
    }

    struct FailCheckpointSigner {
        inner: HybridTestSigner,
        fail_non_anchor: bool,
    }

    impl HardwareSigner for FailCheckpointSigner {
        fn public_keys(&self) -> HardwarePublicKeys {
            self.inner.public_keys()
        }
        fn signer_certificate(&self) -> SignerCertificate {
            self.inner.signer_certificate()
        }
        fn sign_p256(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError> {
            if self.fail_non_anchor && message.starts_with(b"ESPER-v1-CKPT") {
                return Err(SignerError::SignatureFailed {
                    reason: "injected checkpoint failure".to_string(),
                });
            }
            self.inner.sign_p256(message)
        }
        fn sign_mldsa65(&self, message: Vec<u8>) -> Result<Vec<u8>, SignerError> {
            if self.fail_non_anchor && message.starts_with(b"ESPER-v1-CKPT") {
                return Err(SignerError::SignatureFailed {
                    reason: "injected checkpoint failure".to_string(),
                });
            }
            self.inner.sign_mldsa65(message)
        }
        fn destroy(&self) -> Result<(), SignerError> {
            self.inner.destroy()
        }
    }

    #[test]
    fn test_capture_session_stop_propagates_flag_final_signing_failure() {
        let tmp_journal = std::env::temp_dir()
            .join(format!("stop_fail_{}.esper", std::process::id()))
            .to_string_lossy()
            .to_string();
        let signer = Arc::new(FailCheckpointSigner {
            inner: HybridTestSigner::new(),
            fail_non_anchor: true,
        });
        let session = CaptureSession::start(
            SessionConfig {
                profile_id: 0x01,
                crypto_suite_id: 0x0001,
                frame_width: 64,
                frame_height: 64,
                fps: 30,
                device_model: "iPhone16,2".to_string(),
            },
            signer,
            test_t_min_token(),
            tmp_journal.clone(),
        )
        .expect("start");

        let init_seg = [
            make_test_box(b"ftyp", b"isom\0\0\0\0"),
            make_test_box(b"moov", b"moov_content"),
        ]
        .concat();
        session.on_init_segment(init_seg).expect("init");
        let mut frag = make_test_box(b"moof", b"moof_sample_stop_fail");
        frag.extend_from_slice(&make_test_box(b"mdat", b"mdat_sample_stop_fail"));
        let _ = session
            .on_media_segment(
                frag,
                SegmentReport {
                    segment_index: 1,
                    duration_ms: 1000,
                    is_idr: true,
                    start_pts_ns: 0,
                    end_pts_ns: 0,
                },
            )
            .expect("segment 1");

        let stop_res = session.stop();
        assert!(matches!(stop_res, Err(EsperError::CaptureError { .. })));

        // Finalizer must NOT be written when FLAG_FINAL signing fails
        let entries = esper_manifest::read_journal(File::open(&tmp_journal).unwrap()).unwrap();
        assert!(
            !entries
                .iter()
                .any(|e| e.entry_type == esper_manifest::journal::JOURNAL_ENTRY_FINALIZER),
            "journal must not record FINALIZER after FLAG_FINAL signing failure"
        );
        let _ = std::fs::remove_file(tmp_journal);
    }

    #[test]
    fn test_recover_session_idempotent_refinalization() {
        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let journal_path = tmp_dir
            .join(format!("refinalize_test_{pid}.esper"))
            .to_string_lossy()
            .to_string();
        let media_path = tmp_dir
            .join(format!("refinalize_test_{pid}.mp4"))
            .to_string_lossy()
            .to_string();
        let _ = std::fs::remove_file(&journal_path);
        let _ = std::fs::remove_file(&media_path);

        let signer = Arc::new(TestSigner::new());
        let t_min = test_t_min_token();
        let session = CaptureSession::start(
            SessionConfig {
                profile_id: 0x01,
                crypto_suite_id: 0x0001,
                frame_width: 64,
                frame_height: 64,
                fps: 30,
                device_model: "iPhone16,2".to_string(),
            },
            signer,
            t_min,
            journal_path.clone(),
        )
        .expect("start");

        let init_seg = [
            make_test_box(b"ftyp", b"isom\0\0\0\0"),
            make_test_box(b"moov", b"moov_content"),
        ]
        .concat();
        session.on_init_segment(init_seg.clone()).expect("init");
        let mut fragment = make_test_box(b"moof", b"moof_sample_refinalize");
        fragment.extend_from_slice(&make_test_box(b"mdat", b"mdat_sample_refinalize"));
        let _ = session
            .on_media_segment(
                fragment.clone(),
                SegmentReport {
                    segment_index: 1,
                    duration_ms: 1000,
                    is_idr: true,
                    start_pts_ns: 0,
                    end_pts_ns: 0,
                },
            )
            .expect("on_media_segment");
        let summary = session.stop().expect("stop");
        assert!(summary.complete);

        let mut mp4 = init_seg;
        mp4.extend_from_slice(&fragment);
        std::fs::write(&media_path, &mp4).unwrap();

        let rec1 = recover_session(journal_path.clone(), media_path.clone()).unwrap();
        assert!(rec1.is_complete);
        let bytes1 = std::fs::read(&media_path).unwrap();

        // Second recovery/finalization on the same already-finalized container must be idempotent.
        let rec2 = recover_session(journal_path.clone(), media_path.clone()).unwrap();
        assert!(rec2.is_complete);
        assert_eq!(rec2.recovered_segments, rec1.recovered_segments);
        let bytes2 = std::fs::read(&media_path).unwrap();
        assert_eq!(bytes1, bytes2);

        let rep = verify_file(
            media_path.clone(),
            VerifyOptions {
                allow_test_roots: true,
                verify_redacted: true,
                allowed_app_ids: vec![],
            },
            None,
        );
        assert_eq!(rep.authenticity_status, "VERIFIED_EXACT");

        let _ = std::fs::remove_file(journal_path);
        let _ = std::fs::remove_file(media_path);
    }

    #[test]
    fn test_recover_session_empty_or_unfinalized_with_finalizer_is_incomplete() {
        let tmp_dir = std::env::temp_dir();
        let pid = std::process::id();
        let journal_path = tmp_dir
            .join(format!("finalizer_incomplete_{pid}.esper"))
            .to_string_lossy()
            .to_string();
        let media_path = tmp_dir
            .join(format!("finalizer_incomplete_{pid}.mp4"))
            .to_string_lossy()
            .to_string();
        let _ = std::fs::remove_file(&journal_path);
        let _ = std::fs::remove_file(&media_path);

        let anchor = esper_types::L2SessionAnchor {
            spec_version: esper_types::SPEC_VERSION_U8,
            profile_id: 1,
            crypto_suite_id: 1,
            capture_start_unix_ms: 1_700_000_000_000,
            t_min_token_type: 0,
            t_min_time_token: b"ESPER-TEST-TSA-TOKEN".to_vec(),
            ephemeral_pubkey: [0x11; 32],
            segment_0_root: [0x22; 32],
            hardware_pubkeys: vec![0x02; 33],
            signer_certificate_type: 0,
            signer_certificate: b"ESPER-MOCK-CERT:test".to_vec(),
            metadata_hash: [0x55; 32],
            anchor_hardware_sigs: vec![esper_types::Signature {
                sig_format: 1,
                signature_bytes: vec![0x33; 64],
            }],
        };

        // Write a journal containing ANCHOR + FINALIZER with 0 chain segments
        {
            let mut f = File::create(&journal_path).unwrap();
            let mut j = esper_manifest::SidecarJournal::new(&mut f);
            j.append_anchor_with_metadata(&anchor, Some("iPhone16,2"), Some([0x44; 16]))
                .unwrap();
            j.append_finalizer(Some(&esper_types::TMaxReceipt::new(
                1,
                vec![0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00],
            )))
            .unwrap();
        }
        let mut mp4 = make_test_box(b"ftyp", b"isom\0\0\0\0");
        mp4.extend_from_slice(&make_test_box(b"moov", b"moov_content"));
        std::fs::write(&media_path, &mp4).unwrap();

        let rec = recover_session(journal_path.clone(), media_path.clone()).unwrap();
        assert_eq!(rec.recovered_segments, 0);
        assert!(!rec.is_complete);

        let _ = std::fs::remove_file(journal_path);
        let _ = std::fs::remove_file(media_path);
    }

    #[test]
    fn test_on_media_segment_with_pcm_propagates_slice_pcm_errors() {
        let tmp_journal = std::env::temp_dir()
            .join(format!("pcm_err_{}.esper", std::process::id()))
            .to_string_lossy()
            .to_string();
        let _ = std::fs::remove_file(&tmp_journal);
        let signer = Arc::new(TestSigner::new());
        let t_min = TimeToken {
            token_type: 0x00,
            bytes: b"ESPER-TEST-TSA-TOKEN".to_vec(),
        };
        let session = CaptureSession::start(
            SessionConfig {
                profile_id: 0x01,
                crypto_suite_id: 0x0001,
                frame_width: 64,
                frame_height: 64,
                fps: 30,
                device_model: "iPhone16,2".to_string(),
            },
            signer,
            t_min,
            tmp_journal.clone(),
        )
        .expect("start");

        let init_seg = [
            make_test_box(b"ftyp", b"isom\0\0\0\0"),
            make_test_box(b"moov", b"moov_content"),
        ]
        .concat();
        session.on_init_segment(init_seg).expect("init");

        {
            let mut inner = session.inner.lock().unwrap();
            inner.audio_accumulator.runs.push(AudioFormatRun {
                sample_rate: 48000,
                channels: 2,
                sample_count: 1,
                pcm_le_bytes: vec![0x01, 0x02, 0x03],
            });
        }

        let mut fragment = make_test_box(b"moof", b"moof_pcm_err");
        fragment.extend_from_slice(&make_test_box(b"mdat", b"mdat_pcm_err"));
        let res = session.on_media_segment(
            fragment,
            SegmentReport {
                segment_index: 1,
                duration_ms: 1000,
                is_idr: true,
                start_pts_ns: 0,
                end_pts_ns: 0,
            },
        );
        assert!(matches!(res, Err(EsperError::CaptureError { .. })));

        let _ = std::fs::remove_file(tmp_journal);
    }

    #[test]
    fn test_deferred_anchor_init_segment_guards_and_stop_before_init() {
        let tmp_journal = std::env::temp_dir()
            .join(format!("deferred_init_{}.esper", std::process::id()))
            .to_string_lossy()
            .to_string();
        let _ = std::fs::remove_file(&tmp_journal);

        let config = SessionConfig {
            profile_id: 0x01,
            crypto_suite_id: 0x0001,
            frame_width: 0,
            frame_height: 0,
            fps: 30,
            device_model: "  iPhone16,2  ".to_string(),
        };
        let session = CaptureSession::start(
            config,
            Arc::new(TestSigner::new()),
            test_t_min_token(),
            tmp_journal.clone(),
        )
        .expect("start");

        // 1. on_media_segment before on_init_segment must fail closed
        let frag = [
            make_test_box(b"moof", b"moof_early"),
            make_test_box(b"mdat", b"mdat_early"),
        ]
        .concat();
        assert!(session
            .on_media_segment(
                frag,
                SegmentReport {
                    segment_index: 1,
                    duration_ms: 1000,
                    is_idr: true,
                    start_pts_ns: 0,
                    end_pts_ns: 0,
                },
            )
            .is_err());

        // 2. stop() before on_init_segment succeeds cleanly as incomplete with 0 segments
        let summary = session.stop().expect("stop before init");
        assert!(!summary.complete);
        assert_eq!(summary.total_segments, 0);
        assert!(summary.final_chain_hash.is_empty());

        // 3. Duplicate on_init_segment fails closed on active session
        let session2 = CaptureSession::start(
            SessionConfig {
                profile_id: 0x01,
                crypto_suite_id: 0x0001,
                frame_width: 0,
                frame_height: 0,
                fps: 30,
                device_model: "iPhone16,2".to_string(),
            },
            Arc::new(TestSigner::new()),
            test_t_min_token(),
            tmp_journal.clone(),
        )
        .expect("start 2");
        let init_seg = [
            make_test_box(b"ftyp", b"isom\0\0\0\0"),
            make_test_box(b"moov", b"moov_content"),
        ]
        .concat();
        session2
            .on_init_segment(init_seg.clone())
            .expect("first init");
        assert!(session2.on_init_segment(init_seg).is_err());
        let _ = std::fs::remove_file(&tmp_journal);
    }
}
