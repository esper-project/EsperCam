//! Error types for JUMBF parsing and serialization.

use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq, Clone)]
pub enum JumbfError {
    #[error("Truncated box header: needed {needed} bytes, available {available}")]
    TruncatedHeader { needed: usize, available: usize },

    #[error("Truncated box payload: needed {needed} bytes, available {available}")]
    TruncatedBox { needed: u64, available: usize },

    #[error("Invalid box size {size} at offset {offset}: minimum valid size is {min_required}")]
    InvalidBoxSize {
        offset: usize,
        size: u64,
        min_required: usize,
    },

    #[error("Unexpected box type: expected '{expected}', found '{actual}'")]
    UnexpectedBoxType {
        expected: &'static str,
        actual: String,
    },

    #[error("Invalid content type UUID in JUMD box: expected {expected}, found {found}")]
    InvalidContentTypeUuid { expected: String, found: String },

    #[error("Missing required JUMBF description box ('jumd')")]
    MissingDescriptionBox,

    #[error("Missing JUMBF content box")]
    MissingContentBox,

    #[error("Invalid label in JUMD box: {0}")]
    InvalidLabel(String),

    #[error("Integer overflow")]
    IntegerOverflow,

    #[error("Trailing bytes ({trailing}) after JUMBF structure")]
    TrailingBytes { trailing: usize },

    #[error("Unexpected extra JUMBF superbox children: expected {expected}, found {found}")]
    ExtraChildBoxes { expected: usize, found: usize },
}
