//! Error types for Esper crypto operations.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("Signature verification failed: {0}")]
    VerificationFailed(String),

    #[error("Invalid signature format: {0:#04x}")]
    UnsupportedSignatureFormat(u32),

    #[error("Invalid public key encoding: {0}")]
    InvalidPublicKey(String),

    #[error("Invalid signature encoding: {0}")]
    InvalidSignature(String),

    #[error("Merkle tree error: {0}")]
    MerkleError(String),

    #[error("Seed tree derivation error: {0}")]
    SeedTreeError(String),

    #[error("Invalid leaf count: expected {expected}, got {actual}")]
    InvalidLeafCount { expected: usize, actual: usize },
}
