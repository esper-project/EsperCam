//! Session Anchor construction per docs/format/cddl/esper-v1.cddl.

use crate::error::L2Error;
use crate::signer::HardwareSigner;
use esper_types::{
    AnchorTbs, CanonicalCbor, L2SessionAnchor, Signature, CRYPTO_SUITE_P256_SE_MLDSA,
    CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_ANONYMOUS, PROFILE_STANDARD, SIG_FORMAT_ECDSA_P256,
    SIG_FORMAT_ML_DSA_65, SPEC_VERSION_U8, TAG_ANCHOR,
};
use sha2::{Digest, Sha256};

/// Computes the SHA-256 hash of the canonical CBOR encoding of [`AnchorTbs`].
pub fn compute_tbs_hash(tbs: &AnchorTbs) -> Result<[u8; 32], L2Error> {
    let tbs_cbor = tbs.to_cbor()?;
    let hash: [u8; 32] = Sha256::digest(&tbs_cbor).into();
    Ok(hash)
}

/// Computes the hardware anchor signing message: `"ESPER-v1-ANCHOR" || SHA256(Anchor_TBS)`.
pub fn compute_anchor_message(tbs_hash: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(TAG_ANCHOR.len() + 32);
    msg.extend_from_slice(TAG_ANCHOR.as_bytes());
    msg.extend_from_slice(tbs_hash);
    msg
}

/// Builder for constructing and signing an [`L2SessionAnchor`].
#[derive(Clone, Debug)]
pub struct AnchorBuilder {
    pub profile_id: u32,
    pub crypto_suite_id: u32,
    pub capture_start_unix_ms: u64,
    pub t_min_token_type: u32,
    pub t_min_time_token: Vec<u8>,
    pub ephemeral_pubkey: [u8; 32],
    pub segment_0_root: [u8; 32],
    pub metadata_hash: [u8; 32],
}

impl AnchorBuilder {
    /// Creates a new `AnchorBuilder` with all required parameters.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        profile_id: u32,
        crypto_suite_id: u32,
        capture_start_unix_ms: u64,
        t_min_token_type: u32,
        t_min_time_token: Vec<u8>,
        ephemeral_pubkey: [u8; 32],
        segment_0_root: [u8; 32],
        metadata_hash: [u8; 32],
    ) -> Self {
        Self {
            profile_id,
            crypto_suite_id,
            capture_start_unix_ms,
            t_min_token_type,
            t_min_time_token,
            ephemeral_pubkey,
            segment_0_root,
            metadata_hash,
        }
    }

    /// Fetches keys from `signer`, constructs the TBS structure, requests hardware signatures,
    /// and returns the assembled [`L2SessionAnchor`].
    pub fn build(&self, signer: &dyn HardwareSigner) -> Result<L2SessionAnchor, L2Error> {
        // Validate profile ID
        if self.profile_id != PROFILE_STANDARD && self.profile_id != PROFILE_ANONYMOUS {
            return Err(L2Error::InvalidProfile(self.profile_id));
        }

        // Validate crypto suite ID (Esper v1 requires hybrid ML-DSA-65 suites 1 or 2)
        if self.crypto_suite_id != CRYPTO_SUITE_P256_SW_MLDSA
            && self.crypto_suite_id != CRYPTO_SUITE_P256_SE_MLDSA
        {
            return Err(L2Error::InvalidCryptoSuite(self.crypto_suite_id));
        }

        // Retrieve P-256 public key (SEC1 compressed, 33 bytes)
        let p256_pub = signer.signers_p256_pubkey()?;
        let mut hardware_pubkeys = p256_pub;

        // Append ML-DSA-65 public key (1,952 bytes) — mandatory in all Esper v1 suites
        let mldsa_pub = signer.signers_mldsa_pubkey()?;
        hardware_pubkeys.extend_from_slice(&mldsa_pub);

        // Retrieve certificate from signer
        let (signer_certificate_type, signer_certificate) = signer.certificate()?;

        // Build AnchorTbs
        let tbs = AnchorTbs {
            spec_version: SPEC_VERSION_U8,
            profile_id: self.profile_id,
            crypto_suite_id: self.crypto_suite_id,
            capture_start_unix_ms: self.capture_start_unix_ms,
            t_min_token_type: self.t_min_token_type,
            t_min_time_token: self.t_min_time_token.clone(),
            ephemeral_pubkey: self.ephemeral_pubkey,
            segment_0_root: self.segment_0_root,
            hardware_pubkeys,
            signer_certificate_type,
            signer_certificate,
            metadata_hash: self.metadata_hash,
        };

        // Compute tbs_hash and anchor_msg
        let tbs_hash = compute_tbs_hash(&tbs)?;
        let anchor_msg = compute_anchor_message(&tbs_hash);

        // Hardware signing: both P-256 and ML-DSA-65 are mandatory
        let p256_sig = signer.sign(SIG_FORMAT_ECDSA_P256, &anchor_msg)?;
        let mldsa_sig = signer.sign(SIG_FORMAT_ML_DSA_65, &anchor_msg)?;
        let anchor_hardware_sigs = vec![
            Signature::new(SIG_FORMAT_ECDSA_P256, p256_sig),
            Signature::new(SIG_FORMAT_ML_DSA_65, mldsa_sig),
        ];

        Ok(tbs.into_anchor(anchor_hardware_sigs))
    }
}

/// Helper extension for retrieving and validating public keys from a `HardwareSigner`.
trait HardwareSignerExt {
    fn signers_p256_pubkey(&self) -> Result<Vec<u8>, L2Error>;
    fn signers_mldsa_pubkey(&self) -> Result<Vec<u8>, L2Error>;
}

impl<T: HardwareSigner + ?Sized> HardwareSignerExt for T {
    fn signers_p256_pubkey(&self) -> Result<Vec<u8>, L2Error> {
        let pubkey = self.public_key(SIG_FORMAT_ECDSA_P256)?;
        if pubkey.len() != 33 {
            return Err(L2Error::InvalidPublicKeyLength {
                suite: CRYPTO_SUITE_P256_SW_MLDSA,
                expected: 33,
                got: pubkey.len(),
            });
        }
        Ok(pubkey)
    }

    fn signers_mldsa_pubkey(&self) -> Result<Vec<u8>, L2Error> {
        let pubkey = self.public_key(SIG_FORMAT_ML_DSA_65)?;
        if pubkey.len() != 1952 {
            return Err(L2Error::InvalidPublicKeyLength {
                suite: CRYPTO_SUITE_P256_SW_MLDSA,
                expected: 1952,
                got: pubkey.len(),
            });
        }
        Ok(pubkey)
    }
}

/// Helper function to build and sign an [`L2SessionAnchor`].
#[allow(clippy::too_many_arguments)]
pub fn build_anchor(
    profile_id: u32,
    crypto_suite_id: u32,
    capture_start_unix_ms: u64,
    t_min_token_type: u32,
    t_min_time_token: Vec<u8>,
    ephemeral_pubkey: [u8; 32],
    segment_0_root: [u8; 32],
    metadata_hash: [u8; 32],
    signer: &dyn HardwareSigner,
) -> Result<L2SessionAnchor, L2Error> {
    AnchorBuilder::new(
        profile_id,
        crypto_suite_id,
        capture_start_unix_ms,
        t_min_token_type,
        t_min_time_token,
        ephemeral_pubkey,
        segment_0_root,
        metadata_hash,
    )
    .build(signer)
}
