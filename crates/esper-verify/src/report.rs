use esper_attest::{HardwareTrustRoot, IdentityMode, PqProtection, TimeBoundsReport};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthenticityStatus {
    #[serde(rename = "VERIFIED_EXACT")]
    VerifiedExact,
    #[serde(rename = "VERIFIED_REDACTED_EXACT")]
    VerifiedRedactedExact,
    #[serde(rename = "VERIFIED_INCOMPLETE")]
    VerifiedIncomplete,
    #[serde(rename = "TAMPERED_INVALID")]
    TamperedInvalid,
    #[serde(rename = "UNVERIFIABLE_NO_MANIFEST")]
    UnverifiableNoManifest,
    #[serde(rename = "VERIFIED_SOCIAL_REENCODE")]
    VerifiedSocialReencode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompletenessStatus {
    #[serde(rename = "COMPLETE_SESSION")]
    CompleteSession,
    #[serde(rename = "TRUNCATED_SESSION")]
    TruncatedSession,
    #[serde(rename = "MISSING_SEGMENTS")]
    MissingSegments,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionSummary {
    pub segment_index: u64,
    pub redacted_tiles: Vec<u8>,
    pub redacted_audio_slices: Vec<u8>,
    pub raw_bytes_redacted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationReport {
    pub spec_version: String,
    pub authenticity_status: AuthenticityStatus,
    pub hardware_trust_root: HardwareTrustRoot,
    pub identity_mode: IdentityMode,
    pub crypto_suite: String,
    pub pq_protection: PqProtection,
    pub time_bounds: TimeBoundsReport,
    pub completeness: CompletenessStatus,
    pub redaction_map: Vec<RedactionSummary>,
    pub physical_context_summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry_evaluation: Option<esper_telemetry::SessionTelemetryEvaluation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scorecard_summary: Option<esper_telemetry::ScorecardSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment_scorecards: Option<Vec<esper_telemetry::SegmentScorecardReport>>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tampered_segments: Option<Vec<u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoints_verified: Option<u64>,
}
