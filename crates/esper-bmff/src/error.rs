//! Error types for ISO BMFF processing.

use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq, Clone)]
pub enum BmffError {
    #[error("Truncated box header: needed {needed} bytes, but only {available} bytes available")]
    TruncatedHeader { needed: usize, available: usize },

    #[error("Truncated box payload: needed {needed} bytes, but only {available} bytes available")]
    TruncatedBox { needed: u64, available: usize },

    #[error("Invalid box size {size} at offset {offset}: minimum valid size is {min_required}")]
    InvalidBoxSize {
        offset: usize,
        size: u64,
        min_required: usize,
    },

    #[error("Integer overflow encountered while computing box boundaries")]
    IntegerOverflow,

    #[error("Box nesting depth exceeds maximum allowed ({max_depth})")]
    MaxDepthExceeded { max_depth: usize },

    #[error("Missing required init segment (expected 'ftyp' and/or 'moov')")]
    MissingInitSegment,

    #[error("Missing 'moov' box in init segment")]
    MissingMoov,

    #[error("Malformed fragment: {0}")]
    MalformedFragment(String),

    #[error("Incompatible segment replacement: {0}")]
    IncompatibleReplacement(String),

    #[error("Segment index {index} out of bounds (total segments: {total})")]
    SegmentNotFound { index: usize, total: usize },
}
