//! Signature verification dispatch (see docs/format/cddl/esper-v1.cddl and docs/adr/ADR-006-pure-rust-crypto-hardware-enclave-boundary.md).

use crate::error::CryptoError;
use esper_types::{SIG_FORMAT_ECDSA_P256, SIG_FORMAT_ED25519, SIG_FORMAT_ML_DSA_65};
use ml_dsa::signature::{Signer as _, Verifier as _};
use ml_dsa::{
    EncodedVerifyingKey, Keypair as _, MlDsa65, Seed as MlDsaSeed, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use zeroize::Zeroizing;

/// Verifies a signature against a given public key and message using the specified `sig_format`.
///
/// Supported formats:
/// - `0x01` (`SIG_FORMAT_ECDSA_P256`): ECDSA P-256 with SHA-256 (supports raw `r || s` 64-byte format and DER format)
/// - `0x02` (`SIG_FORMAT_ED25519`): Ed25519 (64-byte signature)
/// - `0x03` (`SIG_FORMAT_ML_DSA_65`): ML-DSA-65 / FIPS 204 (1,952-byte public key, 3,309-byte signature)
pub fn verify_signature(
    sig_format: u32,
    pubkey: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    match sig_format {
        SIG_FORMAT_ECDSA_P256 => verify_p256(pubkey, message, signature),
        SIG_FORMAT_ED25519 => verify_ed25519(pubkey, message, signature),
        SIG_FORMAT_ML_DSA_65 => verify_mldsa65(pubkey, message, signature),
        other => Err(CryptoError::UnsupportedSignatureFormat(other)),
    }
}

fn verify_p256(pubkey: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    let vk = P256VerifyingKey::from_sec1_bytes(pubkey)
        .map_err(|e| CryptoError::InvalidPublicKey(format!("P-256 SEC1 parse error: {e}")))?;

    // Attempt parsing as raw 64-byte r || s first, falling back to DER (valid DER can be 64 bytes)
    if signature.len() == 64 {
        if let Ok(raw_sig) = P256Signature::from_slice(signature) {
            if vk.verify(message, &raw_sig).is_ok() {
                return Ok(());
            }
        }
        let der_sig = P256Signature::from_der(signature).map_err(|e| {
            CryptoError::InvalidSignature(format!("P-256 raw/DER signature error: {e}"))
        })?;
        return vk.verify(message, &der_sig).map_err(|e| {
            CryptoError::VerificationFailed(format!("P-256 verification failed: {e}"))
        });
    }

    let sig = P256Signature::from_der(signature)
        .map_err(|e| CryptoError::InvalidSignature(format!("P-256 DER signature error: {e}")))?;

    vk.verify(message, &sig)
        .map_err(|e| CryptoError::VerificationFailed(format!("P-256 verification failed: {e}")))
}

fn verify_ed25519(pubkey: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    let pk_bytes: &[u8; 32] = pubkey
        .try_into()
        .map_err(|_| CryptoError::InvalidPublicKey("Ed25519 public key must be 32 bytes".into()))?;

    let vk = ed25519_dalek::VerifyingKey::from_bytes(pk_bytes)
        .map_err(|e| CryptoError::InvalidPublicKey(format!("Ed25519 key error: {e}")))?;

    let sig_bytes: &[u8; 64] = signature
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature("Ed25519 signature must be 64 bytes".into()))?;

    let sig = ed25519_dalek::Signature::from_bytes(sig_bytes);

    vk.verify_strict(message, &sig)
        .map_err(|e| CryptoError::VerificationFailed(format!("Ed25519 verification failed: {e}")))
}

fn verify_mldsa65(pubkey: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    let enc_vk = EncodedVerifyingKey::<MlDsa65>::try_from(pubkey).map_err(|_| {
        CryptoError::InvalidPublicKey(format!(
            "ML-DSA-65 public key must be 1,952 bytes, got {}",
            pubkey.len()
        ))
    })?;

    let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc_vk);

    let sig = ml_dsa::Signature::<MlDsa65>::try_from(signature).map_err(|_| {
        CryptoError::InvalidSignature(format!(
            "ML-DSA-65 signature decoding failed (expected 3,309 bytes, got {})",
            signature.len()
        ))
    })?;

    vk.verify(message, &sig)
        .map_err(|_| CryptoError::VerificationFailed("ML-DSA-65 verification failed".into()))
}

/// Derives a 1,952-byte FIPS 204 ML-DSA-65 verifying key from a 32-byte seed.
pub fn mldsa65_pubkey_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    let mut seed_buf = Zeroizing::new(MlDsaSeed::default());
    seed_buf.as_mut_slice().copy_from_slice(seed);
    let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_buf);
    drop(seed_buf);
    sk.verifying_key().encode().to_vec()
}

/// Signs `message` with a 32-byte FIPS 204 ML-DSA-65 seed (empty context `""`),
/// returning the 3,309-byte encoded signature and zeroizing the local seed buffer.
///
/// # Note on Expanded Key Lifetime
/// `ml-dsa` is built with `features = ["zeroize"]`, so `SigningKey<MlDsa65>`,
/// `ExpandedSigningKey<MlDsa65>`, and internal SHAKE sponges implement `ZeroizeOnDrop`.
pub fn mldsa65_sign_with_seed(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let mut seed_buf = Zeroizing::new(MlDsaSeed::default());
    seed_buf.as_mut_slice().copy_from_slice(seed);
    let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_buf);
    drop(seed_buf);
    sk.sign(message).encode().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::Generate;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use rand_core::OsRng;

    #[test]
    fn test_verify_p256_raw_and_der() {
        let mut rng = OsRng;
        let sk = P256SigningKey::random(&mut rng);
        let vk = P256VerifyingKey::from(&sk);
        let pubkey_sec1 = vk.to_sec1_bytes();
        let message = b"sample p256 message";

        let sig: P256Signature = sk.sign(message);
        let raw_sig = sig.to_bytes();
        let der_sig = sig.to_der();

        // Raw 64-byte verification
        assert!(verify_signature(SIG_FORMAT_ECDSA_P256, &pubkey_sec1, message, &raw_sig).is_ok());

        // DER verification
        assert!(verify_signature(
            SIG_FORMAT_ECDSA_P256,
            &pubkey_sec1,
            message,
            der_sig.as_bytes()
        )
        .is_ok());

        // Tampered message fails
        assert!(verify_signature(
            SIG_FORMAT_ECDSA_P256,
            &pubkey_sec1,
            b"wrong message",
            &raw_sig
        )
        .is_err());
    }

    #[test]
    fn test_verify_p256_64_byte_der_signature() {
        let sk = P256SigningKey::from_slice(&[0x07u8; 32]).unwrap();
        let vk = P256VerifyingKey::from(&sk);
        let pubkey_sec1 = vk.to_sec1_bytes();

        // A valid 64-byte ASN.1 DER envelope falls through to DER parsing when raw 64-byte parsing
        // does not verify (verify_p256 returns DER-path error rather than rejecting DER outright).
        let mut fake_der_64 = [0u8; 64];
        fake_der_64[0] = 0x30;
        fake_der_64[1] = 62;
        let err =
            verify_signature(SIG_FORMAT_ECDSA_P256, &pubkey_sec1, b"x", &fake_der_64).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidSignature(_)));
    }

    #[test]
    fn test_verify_ed25519() {
        let mut rng = OsRng;
        let sk = ed25519_dalek::SigningKey::generate(&mut rng);
        let pk = sk.verifying_key().to_bytes();
        let message = b"sample ed25519 message";
        let sig = sk.sign(message).to_bytes();

        assert!(verify_signature(SIG_FORMAT_ED25519, &pk, message, &sig).is_ok());
        assert!(verify_signature(SIG_FORMAT_ED25519, &pk, b"tampered", &sig).is_err());
    }

    #[test]
    fn test_verify_mldsa65() {
        let sk = MlDsaSigningKey::<MlDsa65>::generate();
        let vk_bytes = sk.verifying_key().encode();
        let message = b"sample ml-dsa-65 message";
        let sig = sk.sign(message);
        let sig_bytes = sig.encode();

        assert!(verify_signature(SIG_FORMAT_ML_DSA_65, &vk_bytes, message, &sig_bytes).is_ok());
        assert!(
            verify_signature(SIG_FORMAT_ML_DSA_65, &vk_bytes, b"tampered", &sig_bytes).is_err()
        );
    }

    #[test]
    fn test_mldsa65_seed_helpers_deterministic_and_verifiable() {
        let seed = [0x42u8; 32];
        let pk1 = mldsa65_pubkey_from_seed(&seed);
        let pk2 = mldsa65_pubkey_from_seed(&seed);
        assert_eq!(pk1.len(), 1952);
        assert_eq!(pk1, pk2);

        let message = b"esper-v1-seed-mldsa65-interop";
        let sig = mldsa65_sign_with_seed(&seed, message);
        assert_eq!(sig.len(), 3309);

        assert!(verify_signature(SIG_FORMAT_ML_DSA_65, &pk1, message, &sig).is_ok());
        assert!(verify_signature(SIG_FORMAT_ML_DSA_65, &pk1, b"tampered-msg", &sig).is_err());
    }

    #[test]
    fn test_mldsa65_signing_key_implements_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<MlDsaSigningKey<MlDsa65>>();
        assert_zeroize_on_drop::<ml_dsa::ExpandedSigningKey<MlDsa65>>();
    }
}
