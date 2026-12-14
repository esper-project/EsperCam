//! Error types for Esper types and CBOR encoding/decoding.
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CborError {
    #[error("Unexpected end of CBOR buffer at offset {0}")]
    UnexpectedEof(usize),

    #[error("Non-canonical integer encoding at offset {offset}: info={info}, value={value}")]
    NonCanonicalInteger { offset: usize, info: u8, value: u64 },

    #[error("Non-canonical float encoding at offset {offset}: info={info}")]
    NonCanonicalFloat { offset: usize, info: u8 },

    #[error("Reserved additional information {info} at offset {offset}")]
    ReservedAdditionalInfo { offset: usize, info: u8 },

    #[error("Indefinite-length encoding forbidden in deterministic CBOR at offset {0}")]
    IndefiniteLengthForbidden(usize),

    #[error("Break stop code outside indefinite length at offset {0}")]
    UnexpectedBreak(usize),

    #[error(
        "Unsorted map keys at offset {offset}: previous key comes after current key in byte order"
    )]
    UnsortedKeys { offset: usize },

    #[error("Duplicate map key at offset {offset}")]
    DuplicateKey { offset: usize },

    #[error("Trailing bytes after CBOR item: consumed {consumed} bytes of {total}")]
    TrailingBytes { consumed: usize, total: usize },

    #[error("CBOR nesting depth exceeds maximum allowed ({max_depth}) at offset {offset}")]
    MaxDepthExceeded { max_depth: usize, offset: usize },

    #[error("CBOR decode error: {0}")]
    DecodeError(String),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TypesError {
    #[error("CBOR validation error: {0}")]
    Cbor(#[from] CborError),

    #[error("Minicbor decode error: {0}")]
    MinicborDecode(String),

    #[error("Invalid field value in wire struct: {0}")]
    InvalidField(String),

    #[error("Missing required field in map: key {0}")]
    MissingField(u32),

    #[error("Array length mismatch: expected {expected}, got {actual}")]
    ArrayLengthMismatch { expected: usize, actual: usize },
}
