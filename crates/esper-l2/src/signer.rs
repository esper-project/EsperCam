//! Hardware signer abstraction and mock implementations (see docs/adr/ADR-006-pure-rust-crypto-hardware-enclave-boundary.md and ADR-009-software-mock-signer-test-root.md).

use crate::error::SignerError;
use esper_types::{
    CRYPTO_SUITE_P256_SE_MLDSA, CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_ANONYMOUS,
    SIGNER_CERT_APP_ATTEST, SIGNER_CERT_RFC9474_BLIND, SIG_FORMAT_ECDSA_P256, SIG_FORMAT_ML_DSA_65,
};
use ml_dsa::signature::Signer as _;
use ml_dsa::{Generate, Keypair, MlDsa65, SigningKey as MlDsaSigningKey};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey};
use rand_core::OsRng;
use zeroize::{Zeroize, Zeroizing};

/// Abstract interface for a hardware security module (Apple Secure Enclave, Android StrongBox,
/// TPM 2.0 / ATECC608, or RFC 9474 Blind Certificate hardware key).
pub trait HardwareSigner: Send + Sync {
    /// Signs a payload using the requested signature format.
    ///
    /// - `SIG_FORMAT_ECDSA_P256` (`0x01`): raw 64-byte `r || s`.
    /// - `SIG_FORMAT_ML_DSA_65` (`0x03`): 3,309-byte ML-DSA-65 signature.
    fn sign(&self, format: u32, payload: &[u8]) -> Result<Vec<u8>, SignerError>;

    /// Returns the public key bytes for the requested signature format.
    ///
    /// - `SIG_FORMAT_ECDSA_P256` (`0x01`): SEC1 compressed point (33 bytes).
    /// - `SIG_FORMAT_ML_DSA_65` (`0x03`): ML-DSA-65 encoded public key (1,952 bytes).
    fn public_key(&self, format: u32) -> Result<Vec<u8>, SignerError>;

    /// Returns the signer certificate type and bytes `(signer_certificate_type, signer_certificate)`.
    fn certificate(&self) -> Result<(u32, Vec<u8>), SignerError>;

    /// Permanently deletes and zeroes out the signing keys (used on Profile 2 session termination).
    fn destroy(&mut self) -> Result<(), SignerError>;
}

/// Software mock hardware signer used for testing, CI, and local emulation.
pub struct MockHardwareSigner {
    suite: u32,
    p256_key: Option<P256SigningKey>,
    mldsa_key: Option<MlDsaSigningKey<MlDsa65>>,
    cert_type: u32,
    cert_bytes: Vec<u8>,
    destroyed: bool,
}

impl MockHardwareSigner {
    /// Creates a new mock hardware signer with specified suite, certificate type, and certificate data.
    pub fn new(suite: u32, cert_type: u32, cert_bytes: Vec<u8>) -> Self {
        let mut rng = OsRng;
        let p256_key = Some(P256SigningKey::random(&mut rng));
        let mldsa_key =
            if suite == CRYPTO_SUITE_P256_SW_MLDSA || suite == CRYPTO_SUITE_P256_SE_MLDSA {
                Some(MlDsaSigningKey::<MlDsa65>::generate())
            } else {
                None
            };

        Self {
            suite,
            p256_key,
            mldsa_key,
            cert_type,
            cert_bytes,
            destroyed: false,
        }
    }

    /// Creates a mock hybrid signer (`CRYPTO_SUITE_P256_SW_MLDSA`) with a mock App Attest certificate.
    pub fn new_hybrid() -> Self {
        Self::new(
            CRYPTO_SUITE_P256_SW_MLDSA,
            SIGNER_CERT_APP_ATTEST,
            b"ESPER-MOCK-HYBRID-APP-ATTEST-CERTIFICATE".to_vec(),
        )
    }

    /// Creates a deterministic mock hybrid signer (`CRYPTO_SUITE_P256_SW_MLDSA`) from fixed 32-byte seeds.
    pub fn new_hybrid_deterministic(
        p256_seed: [u8; 32],
        mldsa_seed: [u8; 32],
    ) -> Result<Self, SignerError> {
        let p256_seed = Zeroizing::new(p256_seed);
        let mldsa_seed = Zeroizing::new(mldsa_seed);
        let p256_key = P256SigningKey::from_bytes((&*p256_seed).into())
            .map_err(|e| SignerError::Other(format!("Invalid deterministic P-256 seed: {e}")))?;
        let mut seed_buf = Zeroizing::new(ml_dsa::B32::default());
        seed_buf.as_mut_slice().copy_from_slice(&*mldsa_seed);
        let mldsa_key = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_buf);
        drop(seed_buf);

        Ok(Self {
            suite: CRYPTO_SUITE_P256_SW_MLDSA,
            p256_key: Some(p256_key),
            mldsa_key: Some(mldsa_key),
            cert_type: SIGNER_CERT_APP_ATTEST,
            cert_bytes: b"ESPER-MOCK-HYBRID-APP-ATTEST-CERTIFICATE".to_vec(),
            destroyed: false,
        })
    }

    /// Creates a mock signer for the specified crypto suite.
    pub fn for_suite(suite: u32) -> Self {
        Self::new(
            suite,
            SIGNER_CERT_APP_ATTEST,
            format!("ESPER-MOCK-CERT-SUITE-{suite}").into_bytes(),
        )
    }

    /// Creates a mock signer configured for a profile and suite combination.
    pub fn for_profile_and_suite(profile_id: u32, suite: u32) -> Self {
        let (cert_type, cert_bytes) = if profile_id == PROFILE_ANONYMOUS {
            (
                SIGNER_CERT_RFC9474_BLIND,
                b"ESPER-MOCK-RFC9474-BLIND-CERTIFICATE".to_vec(),
            )
        } else {
            (
                SIGNER_CERT_APP_ATTEST,
                b"ESPER-MOCK-APP-ATTEST-CERTIFICATE".to_vec(),
            )
        };
        Self::new(suite, cert_type, cert_bytes)
    }

    /// Sets a custom certificate for this mock signer.
    pub fn with_certificate(mut self, cert_type: u32, cert_bytes: Vec<u8>) -> Self {
        self.cert_type = cert_type;
        self.cert_bytes = cert_bytes;
        self
    }

    /// Returns whether the signer's key material has been destroyed.
    pub fn is_destroyed(&self) -> bool {
        self.destroyed
    }

    /// Returns the configured crypto suite.
    pub fn crypto_suite(&self) -> u32 {
        self.suite
    }
}

impl HardwareSigner for MockHardwareSigner {
    fn sign(&self, format: u32, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        if self.destroyed {
            return Err(SignerError::KeyDestroyed);
        }

        match format {
            SIG_FORMAT_ECDSA_P256 => {
                let sk = self
                    .p256_key
                    .as_ref()
                    .ok_or(SignerError::KeyNotAvailable(format))?;
                let sig: p256::ecdsa::Signature = sk.sign(payload);
                Ok(sig.to_bytes().to_vec())
            }
            SIG_FORMAT_ML_DSA_65 => {
                let sk = self
                    .mldsa_key
                    .as_ref()
                    .ok_or(SignerError::KeyNotAvailable(format))?;
                let sig = sk.sign(payload);
                Ok(sig.encode().to_vec())
            }
            other => Err(SignerError::UnsupportedFormat(other)),
        }
    }

    fn public_key(&self, format: u32) -> Result<Vec<u8>, SignerError> {
        if self.destroyed {
            return Err(SignerError::KeyDestroyed);
        }

        match format {
            SIG_FORMAT_ECDSA_P256 => {
                let sk = self
                    .p256_key
                    .as_ref()
                    .ok_or(SignerError::KeyNotAvailable(format))?;
                let vk = P256VerifyingKey::from(sk);
                // SEC1 compressed point is 33 bytes (prefix 0x02 or 0x03)
                Ok(vk.to_encoded_point(true).as_bytes().to_vec())
            }
            SIG_FORMAT_ML_DSA_65 => {
                let sk = self
                    .mldsa_key
                    .as_ref()
                    .ok_or(SignerError::KeyNotAvailable(format))?;
                let vk = sk.verifying_key();
                // ML-DSA-65 encoded verifying key is 1,952 bytes
                Ok(vk.encode().to_vec())
            }
            other => Err(SignerError::UnsupportedFormat(other)),
        }
    }

    fn certificate(&self) -> Result<(u32, Vec<u8>), SignerError> {
        if self.destroyed {
            return Err(SignerError::KeyDestroyed);
        }
        Ok((self.cert_type, self.cert_bytes.clone()))
    }

    fn destroy(&mut self) -> Result<(), SignerError> {
        self.destroyed = true;
        self.p256_key = None;
        self.mldsa_key = None;
        self.cert_bytes.zeroize();
        Ok(())
    }
}
