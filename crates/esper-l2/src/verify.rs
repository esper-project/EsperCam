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

    // If checkpoint or final flag is set, verify hardware checkpoint signatures
    if (record.flags & (FLAG_CHECKPOINT | FLAG_FINAL)) != 0 {
        let ckpt_msg =
            compute_checkpoint_message(&chain_i, record.segment_index as u32, record.flags as u8);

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
    }

    Ok(chain_i)
}
