//! Rolling hash chain and per-segment attestation engine per docs/format/cddl/esper-v1.cddl.

use crate::anchor::compute_tbs_hash;
use crate::error::L2Error;
use crate::signer::HardwareSigner;
use esper_crypto::EphemeralSigner;
use esper_types::{
    L2SegmentChainRecord, L2SessionAnchor, Signature, FLAG_CHECKPOINT, FLAG_FINAL,
    PROFILE_ANONYMOUS, SIG_FORMAT_ECDSA_P256, SIG_FORMAT_ML_DSA_65, TAG_CHAIN, TAG_CKPT, TAG_SEG,
};
use sha2::{Digest, Sha256};

/// Computes Chain_0 from `tbs_hash`:
/// `Chain_0 = SHA256("ESPER-v1-CHAIN" || SHA256(Anchor_TBS))`
pub fn compute_chain_0(tbs_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(TAG_CHAIN.as_bytes());
    hasher.update(tbs_hash);
    hasher.finalize().into()
}

/// Computes Chain_i from previous chain state, segment root, and delta time:
/// `Chain_i = SHA256(Chain_{i-1} || Segment_Root_i || uint16_be(delta_time_ms))`
pub fn compute_chain_step(
    prev_chain: &[u8; 32],
    segment_root: &[u8; 32],
    delta_time_ms: u16,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prev_chain);
    hasher.update(segment_root);
    hasher.update(delta_time_ms.to_be_bytes());
    hasher.finalize().into()
}

/// Constructs the per-segment ephemeral signing message: `"ESPER-v1-SEG" || Chain_i`.
pub fn compute_segment_message(chain_i: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(TAG_SEG.len() + 32);
    msg.extend_from_slice(TAG_SEG.as_bytes());
    msg.extend_from_slice(chain_i);
    msg
}

/// Constructs the hardware checkpoint signing message:
/// `"ESPER-v1-CKPT" || Chain_i || uint32_be(segment_index) || (flags as u8)`.
pub fn compute_checkpoint_message(chain_i: &[u8; 32], segment_index: u32, flags: u8) -> Vec<u8> {
    let mut msg = Vec::with_capacity(TAG_CKPT.len() + 32 + 4 + 1);
    msg.extend_from_slice(TAG_CKPT.as_bytes());
    msg.extend_from_slice(chain_i);
    msg.extend_from_slice(&segment_index.to_be_bytes());
    msg.push(flags);
    msg
}

/// Layer 2 Session Engine maintaining the rolling hash chain and coordinating
/// per-segment ephemeral signatures and periodic hardware checkpoint signatures.
pub struct L2SessionEngine {
    anchor: L2SessionAnchor,
    ephemeral_signer: Option<EphemeralSigner>,
    current_chain: [u8; 32],
    last_segment_index: u64,
    stopped: bool,
    finalized: bool,
}

impl L2SessionEngine {
    /// Initializes a new `L2SessionEngine` with the signed session anchor and ephemeral signer.
    ///
    /// Computes `Chain_0 = SHA256("ESPER-v1-CHAIN" || SHA256(Anchor_TBS))` and checks that
    /// the ephemeral public key matches `anchor.ephemeral_pubkey`.
    pub fn new(
        anchor: L2SessionAnchor,
        ephemeral_signer: EphemeralSigner,
    ) -> Result<Self, L2Error> {
        if anchor.ephemeral_pubkey != ephemeral_signer.pubkey() {
            return Err(L2Error::InvalidState(
                "Ephemeral signer public key does not match anchor.ephemeral_pubkey".into(),
            ));
        }

        let tbs = anchor.to_tbs();
        let tbs_hash = compute_tbs_hash(&tbs)?;
        let chain_0 = compute_chain_0(&tbs_hash);

        Ok(Self {
            anchor,
            ephemeral_signer: Some(ephemeral_signer),
            current_chain: chain_0,
            last_segment_index: 0,
            stopped: false,
            finalized: false,
        })
    }

    /// Advances the rolling hash chain for a new segment:
    /// 1. Increments `segment_index`.
    /// 2. Computes `Chain_i = SHA256(Chain_{i-1} || Segment_Root_i || uint16_be(delta_time_ms))`.
    /// 3. Signs `"ESPER-v1-SEG" || Chain_i` with the ephemeral Ed25519 key.
    /// 4. Determines flags:
    ///    - If `segment_index % 5 == 0`: `flags |= FLAG_CHECKPOINT`.
    ///    - If `is_final`: `flags |= FLAG_FINAL | FLAG_CHECKPOINT`.
    /// 5. If `FLAG_CHECKPOINT` is set, signs checkpoint message with `HardwareSigner`.
    /// 6. Returns [`L2SegmentChainRecord`].
    pub fn step_segment(
        &mut self,
        segment_root: &[u8; 32],
        delta_time_ms: u16,
        is_final: bool,
        signer: Option<&dyn HardwareSigner>,
    ) -> Result<L2SegmentChainRecord, L2Error> {
        if self.stopped {
            return Err(L2Error::SessionAlreadyStopped);
        }
        if self.finalized {
            return Err(L2Error::SessionAlreadyFinalized);
        }

        let segment_index = self.last_segment_index + 1;
        let chain_i = compute_chain_step(&self.current_chain, segment_root, delta_time_ms);

        let ephem = self
            .ephemeral_signer
            .as_ref()
            .ok_or(L2Error::SessionAlreadyStopped)?;
        let ephemeral_sig = ephem.sign_segment(&chain_i);

        let mut flags: u32 = 0;
        if segment_index.is_multiple_of(5) {
            flags |= FLAG_CHECKPOINT;
        }
        if is_final {
            flags |= FLAG_FINAL | FLAG_CHECKPOINT;
        }

        let mut checkpoint_sigs = Vec::new();
        if (flags & (FLAG_CHECKPOINT | FLAG_FINAL)) != 0 {
            let hw_signer = signer.ok_or(L2Error::MissingHardwareSigner)?;
            let ckpt_msg = compute_checkpoint_message(&chain_i, segment_index as u32, flags as u8);

            let p256_sig = hw_signer.sign(SIG_FORMAT_ECDSA_P256, &ckpt_msg)?;
            let mldsa_sig = hw_signer.sign(SIG_FORMAT_ML_DSA_65, &ckpt_msg)?;
            checkpoint_sigs.push(Signature::new(SIG_FORMAT_ECDSA_P256, p256_sig));
            checkpoint_sigs.push(Signature::new(SIG_FORMAT_ML_DSA_65, mldsa_sig));
        }

        self.current_chain = chain_i;
        self.last_segment_index = segment_index;
        if is_final {
            self.finalized = true;
        }

        Ok(L2SegmentChainRecord {
            segment_index,
            delta_time_ms: delta_time_ms as u64,
            flags,
            segment_root: *segment_root,
            ephemeral_sig,
            checkpoint_sigs,
        })
    }

    /// Stops the session:
    /// - Drops and zeroizes the ephemeral private key (`sk_ephem`).
    /// - If Profile 2 (Anonymous High-Assurance), invokes `signer.destroy()` to wipe
    ///   the single-use hardware key.
    pub fn stop_session(&mut self, signer: Option<&mut dyn HardwareSigner>) -> Result<(), L2Error> {
        if self.stopped {
            return Ok(());
        }

        // Drop and zeroize ephemeral key from RAM
        self.ephemeral_signer.take();
        self.stopped = true;

        // In Profile 2, destroy hardware key
        if self.anchor.profile_id == PROFILE_ANONYMOUS {
            if let Some(s) = signer {
                s.destroy()?;
            }
        }

        Ok(())
    }

    /// Returns a reference to the session anchor.
    pub fn anchor(&self) -> &L2SessionAnchor {
        &self.anchor
    }

    /// Returns the current rolling chain value.
    pub fn current_chain(&self) -> &[u8; 32] {
        &self.current_chain
    }

    /// Returns the index of the most recently processed segment.
    pub fn last_segment_index(&self) -> u64 {
        self.last_segment_index
    }

    /// Returns true if the session has been stopped.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Returns true if the session has reached a `FINAL` segment.
    pub fn is_finalized(&self) -> bool {
        self.finalized
    }
}

impl Drop for L2SessionEngine {
    fn drop(&mut self) {
        // Ensure ephemeral private key is dropped and zeroized even if stop_session wasn't called.
        self.ephemeral_signer.take();
    }
}
