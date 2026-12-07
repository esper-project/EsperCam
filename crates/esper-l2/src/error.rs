//! Error types for Layer 2 session engine and hardware signer.

use thiserror::Error;

/// Errors returned by [`crate::signer::HardwareSigner`].
#[derive(Debug, Error)]
pub enum SignerError {
    #[error("Hardware signer key has been destroyed")]
    KeyDestroyed,

    #[error("Unsupported signature format: {0}")]
    UnsupportedFormat(u32),

    #[error("Key not available for format: {0}")]
    KeyNotAvailable(u32),

    #[error("Signing operation failed: {0}")]
    SigningFailed(String),

    #[error("Certificate error: {0}")]
    CertificateError(String),

    #[error("Other signer error: {0}")]
    Other(String),
}

/// Errors returned by the Layer 2 session engine, anchor builder, and verifier.
#[derive(Debug, Error)]
pub enum L2Error {
    #[error("Hardware signer error: {0}")]
    Signer(#[from] SignerError),

    #[error("Cryptography error: {0}")]
    Crypto(#[from] esper_crypto::CryptoError),

    #[error("Types error: {0}")]
    Types(#[from] esper_types::TypesError),

    #[error("CBOR encoding/decoding error: {0}")]
    Cbor(#[from] esper_types::CborError),

    #[error("Hardware signer must be provided for anchor and checkpoint operations")]
    MissingHardwareSigner,

    #[error("Session has already been stopped")]
    SessionAlreadyStopped,

    #[error("Session has already been finalized")]
    SessionAlreadyFinalized,

    #[error("Invalid public key length for crypto suite {suite}: expected {expected}, got {got}")]
    InvalidPublicKeyLength {
        suite: u32,
        expected: usize,
        got: usize,
    },

    #[error("Invalid signature count for crypto suite {suite}: expected {expected}, got {got}")]
    InvalidSignatureCount {
        suite: u32,
        expected: usize,
        got: usize,
    },

    #[error("Invalid crypto suite ID: {0}")]
    InvalidCryptoSuite(u32),

    #[error("Invalid profile ID: {0}")]
    InvalidProfile(u32),

    #[error("Signature verification failed: {0}")]
    VerificationFailed(String),

    #[error("Invalid state: {0}")]
    InvalidState(String),
}
