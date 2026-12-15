//! Error types for the redaction engine.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum RedactionError {
    #[error("Invalid segment index: {0} (must be >= 1)")]
    InvalidSegmentIndex(u32),

    #[error("Segment index {index} not found in manifest or media (total {total})")]
    SegmentNotFound { index: u32, total: usize },

    #[error("Invalid tile index: {0} (must be 1..=64)")]
    InvalidTileIndex(u8),

    #[error("Invalid tile coordinates: row {row}, col {col} (must be 0..8)")]
    InvalidTileCoordinates { row: u8, col: u8 },

    #[error("Invalid audio slice: {0} (must be 0..20)")]
    InvalidAudioSlice(u8),

    #[error("Segment {0} is already punctured or missing seed")]
    MissingSeed(u32),

    #[error("Unsupported media for redaction: {0}")]
    UnsupportedMedia(String),

    #[error("JPEG wipe error: {0}")]
    Jpeg(#[from] esper_jpeg::WipeError),

    #[error("JPEG App11 error: {0}")]
    App11(#[from] esper_jpeg::App11Error),

    #[error("JUMBF error: {0}")]
    Jumbf(#[from] esper_jumbf::JumbfError),

    #[error("Crypto error: {0}")]
    Crypto(#[from] esper_crypto::CryptoError),

    #[error("Manifest error: {0}")]
    Manifest(#[from] esper_manifest::ManifestError),

    #[error("Re-encode error: {0}")]
    Reencode(String),

    #[error("Invalid bitstream or parameters: {0}")]
    InvalidParameters(String),

    #[error("IO error: {0}")]
    Io(String),
}
