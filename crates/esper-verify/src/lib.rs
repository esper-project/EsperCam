//! Verification state machine + JSON report.
#![forbid(unsafe_code)]

pub mod report;
pub mod verifier;

pub use report::{AuthenticityStatus, CompletenessStatus, RedactionSummary, VerificationReport};
pub use verifier::{
    verify_manifest_and_media, verify_manifest_and_media_with_decoder, verify_session,
    verify_session_with_decoder, DecodedFrame, FrameDecoder,
};
