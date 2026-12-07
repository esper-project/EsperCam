use thiserror::Error;

#[derive(Debug, Error)]
pub enum AttestError {
    #[error("Untrusted root: {0}")]
    UntrustedRoot(String),

    #[error("Invalid certificate format: {0}")]
    InvalidCertificate(String),

    #[error("Public key mismatch: certificate does not bind hardware public key")]
    PublicKeyMismatch,

    #[error("Certificate expired or not yet valid")]
    CertificateExpired,

    #[error("Invalid time token: {0}")]
    InvalidTimeToken(String),

    #[error("Time bounds violation: {0}")]
    TimeBoundsViolation(String),

    #[error("Crypto error: {0}")]
    Crypto(#[from] esper_crypto::CryptoError),

    #[error("Types error: {0}")]
    Types(#[from] esper_types::TypesError),
}
