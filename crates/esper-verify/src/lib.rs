//! Verification state machine + JSON report.
#![forbid(unsafe_code)]

pub mod report;
pub mod verifier;

pub use report::{AuthenticityStatus, CompletenessStatus, RedactionSummary, VerificationReport};
pub use verifier::{
    verify_jpeg_session_with_trust_store, verify_manifest_and_media,
    verify_manifest_and_media_with_decoder, verify_manifest_and_media_with_trust_store,
    verify_session, verify_session_with_app_ids, verify_session_with_decoder,
    verify_session_with_trust_store, DecodedFrame, FrameDecoder,
};
