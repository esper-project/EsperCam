//! Ephemeral Ed25519 keypair and per-segment signing.

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use esper_types::TAG_SEG;
use rand_core::{CryptoRngCore, OsRng};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Ephemeral Ed25519 signing keypair for Layer 2 rolling hash chain signatures.
///
/// Security properties:
/// - Key material is automatically zeroized from RAM on drop (`zeroize::Zeroize`).
/// - Does NOT implement `Clone`.
/// - `Debug` outputs `"[REDACTED]"` to prevent accidental secret logging.
pub struct EphemeralSigner {
    secret_bytes: Zeroizing<[u8; 32]>,
}

impl EphemeralSigner {
    /// Generates a fresh ephemeral Ed25519 keypair using `rand_core::OsRng`.
    pub fn generate() -> Self {
        let mut rng = OsRng;
        Self::generate_with_rng(&mut rng)
    }

    /// Generates an ephemeral Ed25519 keypair using the provided cryptographically secure RNG.
    pub fn generate_with_rng<R: CryptoRngCore>(rng: &mut R) -> Self {
        let mut secret_bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *secret_bytes);
        Self { secret_bytes }
    }

    /// Creates an ephemeral signer from raw 32-byte secret seed.
    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let secret_bytes = Zeroizing::new(bytes);
        bytes.zeroize();
        Self { secret_bytes }
    }

    /// Returns the Ed25519 verifying key.
    pub fn verifying_key(&self) -> VerifyingKey {
        SigningKey::from_bytes(&self.secret_bytes).verifying_key()
    }

    /// Returns the 32-byte public key representation.
    pub fn pubkey(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }

    /// Signs the per-segment hash chain message: `TAG_SEG || chain_i`.
    /// Returns 64-byte Ed25519 signature.
    pub fn sign_segment(&self, chain_i: &[u8; 32]) -> [u8; 64] {
        let mut message = Vec::with_capacity(TAG_SEG.len() + 32);
        message.extend_from_slice(TAG_SEG.as_bytes());
        message.extend_from_slice(chain_i);
        self.sign_raw(&message)
    }

    /// Signs an arbitrary message using the ephemeral Ed25519 key.
    pub fn sign_raw(&self, message: &[u8]) -> [u8; 64] {
        let sk = SigningKey::from_bytes(&self.secret_bytes);
        sk.sign(message).to_bytes()
    }
}

impl fmt::Debug for EphemeralSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("EphemeralSigner")
            .field(&"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ephemeral_signer() {
        let signer = EphemeralSigner::generate();
        let pk = signer.pubkey();
        let chain_i = [0x77u8; 32];
        let sig = signer.sign_segment(&chain_i);

        let vk = VerifyingKey::from_bytes(&pk).unwrap();
        let mut expected_msg = Vec::new();
        expected_msg.extend_from_slice(TAG_SEG.as_bytes());
        expected_msg.extend_from_slice(&chain_i);

        let dalek_sig = ed25519_dalek::Signature::from_bytes(&sig);
        assert!(vk.verify_strict(&expected_msg, &dalek_sig).is_ok());
    }

    #[test]
    fn test_ephemeral_debug_redacted() {
        let signer = EphemeralSigner::generate();
        let debug_str = format!("{signer:?}");
        assert_eq!(debug_str, "EphemeralSigner(\"[REDACTED]\")");
    }
}
