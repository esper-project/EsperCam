//! Error types for Layer 1 operations.

use thiserror::Error;

/// Error type for video tile digest calculation and accumulation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TileDigestError {
    #[error("Video dimensions must be non-zero even numbers, got {width}x{height}")]
    InvalidDimensions { width: u32, height: u32 },

    #[error("Plane buffer '{plane}' is too small: expected {expected} bytes, got {actual}")]
    BufferTooSmall {
        plane: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error(
        "Plane '{plane}' stride {stride} overflows buffer size calculation for height {height}"
    )]
    StrideOverflow {
        plane: &'static str,
        stride: usize,
        height: u32,
    },

    #[error("No frames were provided for tile digest accumulation")]
    EmptyFrames,
}

/// Error type for tile distance tolerance checking.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TileDistanceError {
    #[error("Luma cell {cell_index} diff {diff} exceeds threshold tau_y ({max_allowed})")]
    LumaThresholdExceeded {
        cell_index: usize,
        diff: u8,
        max_allowed: u8,
    },

    #[error("Chroma cell {cell_index} diff {diff} exceeds threshold tau_c ({max_allowed})")]
    ChromaThresholdExceeded {
        cell_index: usize,
        diff: u8,
        max_allowed: u8,
    },

    #[error(
        "Total L1 distance {total_l1} across 24 cells exceeds threshold tau_l1_x24 ({max_allowed})"
    )]
    TotalL1Exceeded { total_l1: u32, max_allowed: u32 },
}

/// Error type for audio slicing.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AudioSliceError {
    #[error("Invalid audio parameters: {0}")]
    InvalidParameters(String),

    #[error("PCM buffer too small for frame alignment")]
    BufferMisaligned,
}

/// Error type for segment building.
#[derive(Debug, Error)]
pub enum SegmentBuilderError {
    #[error("Scorecard bytes must not be empty")]
    MissingScorecard,

    #[error("No segment bytes were provided for Leaf 1")]
    MissingSegmentBytes,

    #[error("Tile digests must not be empty")]
    MissingTileDigests,

    #[error("Crypto error during tree construction: {0}")]
    CryptoError(#[from] esper_crypto::error::CryptoError),
}
