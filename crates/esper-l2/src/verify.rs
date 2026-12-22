//! Verification functions for Layer 2 Session Anchor, segment records, and checkpoints.

use crate::anchor::{compute_anchor_message, compute_tbs_hash};
use crate::chain::{compute_chain_step, compute_checkpoint_message, compute_segment_message};
use crate::error::L2Error;
use esper_crypto::verify_signature;
use esper_types::{
    L2SegmentChainRecord, L2SessionAnchor, CRYPTO_SUITE_P256_SE_MLDSA, CRYPTO_SUITE_P256_SW_MLDSA,
    FLAG_CHECKPOINT, FLAG_FINAL, SIG_FORMAT_ECDSA_P256, SIG_FORMAT_ED25519, SIG_FORMAT_ML_DSA_65,
};

/// Parses hardware public keys bundle according to the hybrid crypto suite:
/// - Suite 1 or 2 (`CRYPTO_SUITE_P256_SW_MLDSA` / `CRYPTO_SUITE_P256_SE_MLDSA`):
///   33 bytes P-256 SEC1 + 1,952 bytes ML-DSA-65 = 1,985 bytes total.
pub fn parse_hardware_pubkeys(
    crypto_suite_id: u32,
    hardware_pubkeys: &[u8],
) -> Result<(&[u8], &[u8]), L2Error> {
    match crypto_suite_id {
        CRYPTO_SUITE_P256_SW_MLDSA | CRYPTO_SUITE_P256_SE_MLDSA => {
            const EXPECTED: usize = 33 + 1952;
            if hardware_pubkeys.len() != EXPECTED {
                return Err(L2Error::InvalidPublicKeyLength {
                    suite: crypto_suite_id,
                    expected: EXPECTED,
                    got: hardware_pubkeys.len(),
                });
            }
            Ok((&hardware_pubkeys[..33], &hardware_pubkeys[33..]))
        }
        other => Err(L2Error::InvalidCryptoSuite(other)),
    }
}

/// Verifies all hardware signatures on an [`L2SessionAnchor`].
pub fn verify_anchor_signatures(anchor: &L2SessionAnchor) -> Result<(), L2Error> {
    let tbs = anchor.to_tbs();
    let tbs_hash = compute_tbs_hash(&tbs)?;
    let anchor_msg = compute_anchor_message(&tbs_hash);

    let (p256_pub, mldsa_vk) =
        parse_hardware_pubkeys(anchor.crypto_suite_id, &anchor.hardware_pubkeys)?;

    if anchor.anchor_hardware_sigs.len() != 2 {
        return Err(L2Error::VerificationFailed(format!(
            "Session anchor must carry exactly 2 hardware signatures (P-256 and ML-DSA-65), found {}",
            anchor.anchor_hardware_sigs.len()
        )));
    }

    // Verify P-256 signature
    let p256_sig = anchor
        .anchor_hardware_sigs
        .iter()
        .find(|s| s.sig_format == SIG_FORMAT_ECDSA_P256)
        .ok_or_else(|| {
            L2Error::VerificationFailed("Missing P-256 signature on session anchor".into())
        })?;

    verify_signature(
        SIG_FORMAT_ECDSA_P256,
        p256_pub,
        &anchor_msg,
        &p256_sig.signature_bytes,
    )
    .map_err(|e| L2Error::VerificationFailed(format!("Anchor P-256 signature invalid: {e}")))?;

    // Verify mandatory ML-DSA-65 post-quantum signature
    let mldsa_sig = anchor
        .anchor_hardware_sigs
        .iter()
        .find(|s| s.sig_format == SIG_FORMAT_ML_DSA_65)
        .ok_or_else(|| {
            L2Error::VerificationFailed("Missing ML-DSA-65 signature on session anchor".into())
        })?;

    verify_signature(
        SIG_FORMAT_ML_DSA_65,
        mldsa_vk,
        &anchor_msg,
        &mldsa_sig.signature_bytes,
    )
    .map_err(|e| L2Error::VerificationFailed(format!("Anchor ML-DSA-65 signature invalid: {e}")))?;

    Ok(())
}

/// Verifies a segment record against the session anchor and previous chain state.
///
/// Steps:
/// 1. Computes `Chain_i = SHA256(prev_chain || segment_root || delta_time_ms)`.
/// 2. Verifies `record.ephemeral_sig` using `anchor.ephemeral_pubkey`.
/// 3. If `CHECKPOINT` or `FINAL` flags are present, verifies hardware checkpoint signature(s).
/// 4. Returns the computed `Chain_i` on success.
pub fn verify_segment_record(
    anchor: &L2SessionAnchor,
    prev_chain: &[u8; 32],
    record: &L2SegmentChainRecord,
) -> Result<[u8; 32], L2Error> {
    let delta_time_u16 = u16::try_from(record.delta_time_ms).map_err(|_| {
        L2Error::InvalidState(format!("delta_time_ms overflow: {}", record.delta_time_ms))
    })?;

    let seg_idx_u32 = u32::try_from(record.segment_index).map_err(|_| {
        L2Error::InvalidState(format!("segment_index overflow: {}", record.segment_index))
    })?;

    if (record.flags & !(FLAG_CHECKPOINT | FLAG_FINAL)) != 0 {
        return Err(L2Error::VerificationFailed(format!(
            "Segment {} contains reserved or unknown flags: 0x{:08x}",
            record.segment_index, record.flags
        )));
    }

    let flags_u8 = u8::try_from(record.flags).map_err(|_| {
        L2Error::VerificationFailed(format!(
            "Segment {} flags overflow: 0x{:08x}",
            record.segment_index, record.flags
        ))
    })?;

    let chain_i = compute_chain_step(prev_chain, &record.segment_root, delta_time_u16);

    // Verify ephemeral signature over "ESPER-v1-SEG" || Chain_i
    let seg_msg = compute_segment_message(&chain_i);
    verify_signature(
        SIG_FORMAT_ED25519,
        &anchor.ephemeral_pubkey,
        &seg_msg,
        &record.ephemeral_sig,
    )
    .map_err(|e| {
        L2Error::VerificationFailed(format!(
            "Segment {} ephemeral signature invalid: {e}",
            record.segment_index
        ))
    })?;

    // If checkpoint or final flag is set, verify exact pair of hardware checkpoint signatures
    if (record.flags & (FLAG_CHECKPOINT | FLAG_FINAL)) != 0 {
        if record.checkpoint_sigs.len() != 2 {
            return Err(L2Error::VerificationFailed(format!(
                "Segment {} checkpoint must carry exactly 2 signatures (P-256 and ML-DSA-65), found {}",
                record.segment_index,
                record.checkpoint_sigs.len()
            )));
        }
        let ckpt_msg = compute_checkpoint_message(&chain_i, seg_idx_u32, flags_u8);

        let (p256_pub, mldsa_vk) =
            parse_hardware_pubkeys(anchor.crypto_suite_id, &anchor.hardware_pubkeys)?;

        let p256_sig = record
            .checkpoint_sigs
            .iter()
            .find(|s| s.sig_format == SIG_FORMAT_ECDSA_P256)
            .ok_or_else(|| {
                L2Error::VerificationFailed(format!(
                    "Missing P-256 checkpoint signature on segment {}",
                    record.segment_index
                ))
            })?;

        verify_signature(
            SIG_FORMAT_ECDSA_P256,
            p256_pub,
            &ckpt_msg,
            &p256_sig.signature_bytes,
        )
        .map_err(|e| {
            L2Error::VerificationFailed(format!(
                "Segment {} P-256 checkpoint signature invalid: {e}",
                record.segment_index
            ))
        })?;

        let mldsa_sig = record
            .checkpoint_sigs
            .iter()
            .find(|s| s.sig_format == SIG_FORMAT_ML_DSA_65)
            .ok_or_else(|| {
                L2Error::VerificationFailed(format!(
                    "Missing ML-DSA-65 checkpoint signature on segment {}",
                    record.segment_index
                ))
            })?;

        verify_signature(
            SIG_FORMAT_ML_DSA_65,
            mldsa_vk,
            &ckpt_msg,
            &mldsa_sig.signature_bytes,
        )
        .map_err(|e| {
            L2Error::VerificationFailed(format!(
                "Segment {} ML-DSA-65 checkpoint signature invalid: {e}",
                record.segment_index
            ))
        })?;
    } else if !record.checkpoint_sigs.is_empty() {
        return Err(L2Error::VerificationFailed(format!(
            "Segment {} carries unexpected checkpoint_sigs while FLAG_CHECKPOINT and FLAG_FINAL are unset",
            record.segment_index
        )));
    }

    Ok(chain_i)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchor::build_anchor;
    use crate::chain::L2SessionEngine;
    use crate::signer::MockHardwareSigner;
    use esper_crypto::EphemeralSigner;
    use esper_types::{CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_STANDARD, T_MIN_TOKEN_RFC3161};

    #[test]
    fn test_reserved_flag_bits_fail_closed() {
        let mut hw_signer = MockHardwareSigner::new_hybrid_deterministic([0x11; 32], [0x22; 32])
            .expect("deterministic signer");
        let eph = EphemeralSigner::from_bytes([0x33; 32]);
        let seg_root = [0x44; 32];
        let anchor = build_anchor(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1_700_000_000_000,
            T_MIN_TOKEN_RFC3161,
            vec![0x30, 0x03, 0x02, 0x01, 0x01],
            eph.pubkey(),
            seg_root,
            [0x55; 32],
            &hw_signer,
        )
        .expect("anchor");

        let mut engine = L2SessionEngine::new(anchor.clone(), eph).expect("engine");
        let mut record = engine
            .step_segment(&seg_root, 1000, true, Some(&hw_signer))
            .expect("step");
        engine.stop_session(Some(&mut hw_signer)).expect("stop");

        let tbs_hash = compute_tbs_hash(&anchor.to_tbs()).expect("tbs_hash");
        let chain_0 = crate::chain::compute_chain_0(&tbs_hash);
        assert!(verify_segment_record(&anchor, &chain_0, &record).is_ok());

        for bad_bit in [0x0000_0004u32, 0x0000_0100u32, 0x8000_0000u32] {
            let mut tampered = record.clone();
            tampered.flags |= bad_bit;
            let err = verify_segment_record(&anchor, &chain_0, &tampered).unwrap_err();
            assert!(
                matches!(err, L2Error::VerificationFailed(_)),
                "expected reserved bit 0x{bad_bit:08x} to fail verification, got {err:?}"
            );
        }

        record.segment_index = u64::from(u32::MAX) + 1;
        let overflow_err = verify_segment_record(&anchor, &chain_0, &record).unwrap_err();
        assert!(matches!(overflow_err, L2Error::InvalidState(_)));
    }

    #[test]
    fn test_extra_anchor_and_checkpoint_sigs_fail_closed() {
        let mut hw_signer = MockHardwareSigner::new_hybrid_deterministic([0x51; 32], [0x62; 32])
            .expect("deterministic signer");
        let eph = EphemeralSigner::from_bytes([0x73; 32]);
        let seg_root = [0x84; 32];
        let mut anchor = build_anchor(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1_700_000_000_000,
            T_MIN_TOKEN_RFC3161,
            vec![0x30, 0x03, 0x02, 0x01, 0x01],
            eph.pubkey(),
            seg_root,
            [0x55; 32],
            &hw_signer,
        )
        .expect("anchor");

        let mut engine = L2SessionEngine::new(anchor.clone(), eph).expect("engine");
        let mut ephem_only = engine
            .step_segment(&seg_root, 1000, false, Some(&hw_signer))
            .expect("step 1");
        let mut final_rec = engine
            .step_segment(&seg_root, 1000, true, Some(&hw_signer))
            .expect("step 2");
        engine.stop_session(Some(&mut hw_signer)).expect("stop");

        let tbs_hash = compute_tbs_hash(&anchor.to_tbs()).expect("tbs_hash");
        let chain_0 = crate::chain::compute_chain_0(&tbs_hash);
        let chain_1 = verify_segment_record(&anchor, &chain_0, &ephem_only).expect("ephem ok");
        assert!(verify_segment_record(&anchor, &chain_1, &final_rec).is_ok());

        // Unexpected checkpoint_sigs on flags == 0 must fail closed
        ephem_only
            .checkpoint_sigs
            .push(final_rec.checkpoint_sigs[0].clone());
        assert!(matches!(
            verify_segment_record(&anchor, &chain_0, &ephem_only),
            Err(L2Error::VerificationFailed(_))
        ));

        // Extra unsigned/duplicate signature on checkpoint must fail closed
        let extra = final_rec.checkpoint_sigs[0].clone();
        final_rec.checkpoint_sigs.push(extra.clone());
        assert!(matches!(
            verify_segment_record(&anchor, &chain_1, &final_rec),
            Err(L2Error::VerificationFailed(_))
        ));

        // Extra hardware signature on anchor must fail closed
        anchor.anchor_hardware_sigs.push(extra);
        assert!(matches!(
            verify_anchor_signatures(&anchor),
            Err(L2Error::VerificationFailed(_))
        ));
    }
}
