//! Session engine: anchor, chain, checkpoints, HardwareSigner trait, zeroization.
#![forbid(unsafe_code)]

// Note: esper-l2 MUST NOT depend on any media crate (esper-bmff, esper-jpeg, esper-jumbf, esper-l1).

pub mod anchor;
pub mod chain;
pub mod error;
pub mod signer;
pub mod verify;

pub use anchor::{build_anchor, compute_anchor_message, compute_tbs_hash, AnchorBuilder};
pub use chain::{
    compute_chain_0, compute_chain_step, compute_checkpoint_message, compute_segment_message,
    L2SessionEngine,
};
pub use error::{L2Error, SignerError};
pub use signer::{HardwareSigner, MockHardwareSigner};
pub use verify::{parse_hardware_pubkeys, verify_anchor_signatures, verify_segment_record};

#[cfg(test)]
mod tests {
    use super::*;
    use esper_crypto::EphemeralSigner;
    use esper_types::{
        CRYPTO_SUITE_P256_SW_MLDSA, FLAG_CHECKPOINT, FLAG_FINAL, PROFILE_ANONYMOUS,
        PROFILE_STANDARD, SIGNER_CERT_RFC9474_BLIND, SIG_FORMAT_ECDSA_P256, SIG_FORMAT_ML_DSA_65,
        T_MIN_TOKEN_RFC3161,
    };

    #[test]
    fn test_full_session_profile_1_suite_1() {
        // Setup mock signer (Profile 1, Suite 1 (0x0001): P-256 + ML-DSA-65)
        let mock_signer = MockHardwareSigner::new_hybrid();
        let ephem = EphemeralSigner::generate();
        let ephem_pub = ephem.pubkey();

        let seg_0_root = [0x11u8; 32];
        let t_min_time_token = b"RFC3161-TEST-TIME-TOKEN".to_vec();

        // 1. Build Anchor
        let anchor = build_anchor(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1_700_000_000_000,
            T_MIN_TOKEN_RFC3161,
            t_min_time_token,
            ephem_pub,
            seg_0_root,
            [0x33; 32],
            &mock_signer,
        )
        .expect("Anchor build failed");

        assert_eq!(anchor.spec_version, esper_types::SPEC_VERSION_U8);
        assert_eq!(anchor.profile_id, PROFILE_STANDARD);
        assert_eq!(anchor.crypto_suite_id, CRYPTO_SUITE_P256_SW_MLDSA);
        assert_eq!(anchor.hardware_pubkeys.len(), 33 + 1952);
        assert_eq!(anchor.anchor_hardware_sigs.len(), 2);
        assert_eq!(
            anchor.anchor_hardware_sigs[0].sig_format,
            SIG_FORMAT_ECDSA_P256
        );
        assert_eq!(
            anchor.anchor_hardware_sigs[1].sig_format,
            SIG_FORMAT_ML_DSA_65
        );

        // Verify Anchor signature
        verify_anchor_signatures(&anchor).expect("Anchor verification failed");

        // 2. Initialize Session Engine
        let mut engine = L2SessionEngine::new(anchor.clone(), ephem).expect("Engine init failed");
        let mut prev_chain = *engine.current_chain();

        // 3. Process Segments 1..4 (no checkpoint, signer = None)
        for i in 1..=4 {
            let seg_root = [i as u8; 32];
            let delta_t = 1000u16;
            let record = engine
                .step_segment(&seg_root, delta_t, false, None)
                .expect("Step segment failed");

            assert_eq!(record.segment_index, i as u64);
            assert_eq!(record.delta_time_ms, 1000);
            assert_eq!(record.flags, 0);
            assert!(record.checkpoint_sigs.is_empty());
            assert_eq!(record.segment_root, seg_root);

            // Verify segment record
            let chain_i = verify_segment_record(&anchor, &prev_chain, &record)
                .expect("Segment verify failed");
            assert_eq!(&chain_i, engine.current_chain());
            prev_chain = chain_i;
        }

        // 4. Process Segment 5 (checkpoint required: segment_index % 5 == 0)
        let seg_5_root = [5u8; 32];
        let record_5 = engine
            .step_segment(&seg_5_root, 1000, false, Some(&mock_signer))
            .expect("Step segment 5 failed");

        assert_eq!(record_5.segment_index, 5);
        assert_eq!(record_5.flags, FLAG_CHECKPOINT);
        assert_eq!(record_5.checkpoint_sigs.len(), 2);
        assert_eq!(
            record_5.checkpoint_sigs[0].sig_format,
            SIG_FORMAT_ECDSA_P256
        );
        assert_eq!(record_5.checkpoint_sigs[1].sig_format, SIG_FORMAT_ML_DSA_65);

        let chain_5 = verify_segment_record(&anchor, &prev_chain, &record_5)
            .expect("Segment 5 verify failed");
        assert_eq!(&chain_5, engine.current_chain());
        prev_chain = chain_5;

        // 5. Process Segment 6 (FINAL: is_final = true, flags has FLAG_FINAL | FLAG_CHECKPOINT)
        let seg_6_root = [6u8; 32];
        let record_6 = engine
            .step_segment(&seg_6_root, 1000, true, Some(&mock_signer))
            .expect("Step segment 6 failed");

        assert_eq!(record_6.segment_index, 6);
        assert_eq!(record_6.flags, FLAG_FINAL | FLAG_CHECKPOINT);
        assert_eq!(record_6.checkpoint_sigs.len(), 2);
        assert_eq!(
            record_6.checkpoint_sigs[0].sig_format,
            SIG_FORMAT_ECDSA_P256
        );
        assert_eq!(record_6.checkpoint_sigs[1].sig_format, SIG_FORMAT_ML_DSA_65);

        let chain_6 = verify_segment_record(&anchor, &prev_chain, &record_6)
            .expect("Segment 6 verify failed");
        assert_eq!(&chain_6, engine.current_chain());

        // 6. Stop session
        assert!(engine.is_finalized());
        engine.stop_session(None).expect("Stop session failed");
        assert!(engine.is_stopped());

        // Stepping after finalization/stop must fail
        assert!(engine
            .step_segment(&[7u8; 32], 1000, false, Some(&mock_signer))
            .is_err());
    }

    #[test]
    fn test_full_session_profile_2_hybrid_suite_1_and_key_destruction() {
        // Setup mock signer for Profile 2 (Anonymous) and Suite 1 (0x0001: P-256 + ML-DSA-65)
        let mut mock_signer = MockHardwareSigner::for_profile_and_suite(
            PROFILE_ANONYMOUS,
            CRYPTO_SUITE_P256_SW_MLDSA,
        );
        let ephem = EphemeralSigner::generate();
        let ephem_pub = ephem.pubkey();

        let seg_0_root = [0x22u8; 32];
        let t_min_time_token = b"ROUGHTIME-TEST-TOKEN".to_vec();

        // 1. Build Anchor
        let anchor = build_anchor(
            PROFILE_ANONYMOUS,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1_700_000_050_000,
            2, // Roughtime
            t_min_time_token,
            ephem_pub,
            seg_0_root,
            [0x33; 32],
            &mock_signer,
        )
        .expect("Anchor build failed");

        assert_eq!(anchor.profile_id, PROFILE_ANONYMOUS);
        assert_eq!(anchor.crypto_suite_id, CRYPTO_SUITE_P256_SW_MLDSA);
        assert_eq!(anchor.signer_certificate_type, SIGNER_CERT_RFC9474_BLIND);
        // Hybrid hardware public keys: 33 (P-256) + 1952 (ML-DSA-65) = 1985 bytes
        assert_eq!(anchor.hardware_pubkeys.len(), 33 + 1952);
        // Both P-256 and ML-DSA-65 anchor signatures
        assert_eq!(anchor.anchor_hardware_sigs.len(), 2);
        assert_eq!(
            anchor.anchor_hardware_sigs[0].sig_format,
            SIG_FORMAT_ECDSA_P256
        );
        assert_eq!(
            anchor.anchor_hardware_sigs[1].sig_format,
            SIG_FORMAT_ML_DSA_65
        );

        // Verify Anchor signatures (both P-256 and ML-DSA-65 verified)
        verify_anchor_signatures(&anchor).expect("Anchor verification failed");

        // 2. Initialize Session Engine
        let mut engine = L2SessionEngine::new(anchor.clone(), ephem).expect("Engine init failed");
        let mut prev_chain = *engine.current_chain();

        // 3. Process Segments 1..4
        for i in 1..=4 {
            let seg_root = [(0x10 + i) as u8; 32];
            let record = engine
                .step_segment(&seg_root, 1000, false, None)
                .expect("Step segment failed");
            assert_eq!(record.flags, 0);
            assert!(record.checkpoint_sigs.is_empty());

            let chain_i = verify_segment_record(&anchor, &prev_chain, &record)
                .expect("Segment verify failed");
            prev_chain = chain_i;
        }

        // 4. Process Segment 5 (Checkpoint)
        let seg_5_root = [0x15u8; 32];
        let record_5 = engine
            .step_segment(&seg_5_root, 1000, false, Some(&mock_signer))
            .expect("Step segment 5 failed");
        assert_eq!(record_5.flags, FLAG_CHECKPOINT);
        // 2 signatures: P-256 + ML-DSA-65
        assert_eq!(record_5.checkpoint_sigs.len(), 2);
        assert_eq!(
            record_5.checkpoint_sigs[0].sig_format,
            SIG_FORMAT_ECDSA_P256
        );
        assert_eq!(record_5.checkpoint_sigs[1].sig_format, SIG_FORMAT_ML_DSA_65);

        let chain_5 = verify_segment_record(&anchor, &prev_chain, &record_5)
            .expect("Segment 5 verify failed");
        prev_chain = chain_5;

        // 5. Process Segment 6 (Final)
        let seg_6_root = [0x16u8; 32];
        let record_6 = engine
            .step_segment(&seg_6_root, 1000, true, Some(&mock_signer))
            .expect("Step segment 6 failed");
        assert_eq!(record_6.flags, FLAG_FINAL | FLAG_CHECKPOINT);
        assert_eq!(record_6.checkpoint_sigs.len(), 2);

        let _chain_6 = verify_segment_record(&anchor, &prev_chain, &record_6)
            .expect("Segment 6 verify failed");

        // 6. Stop session: In Profile 2, this must invoke mock_signer.destroy()
        assert!(!mock_signer.is_destroyed());
        engine
            .stop_session(Some(&mut mock_signer))
            .expect("Stop session failed");
        assert!(engine.is_stopped());

        // Verify hardware signer key is destroyed!
        assert!(mock_signer.is_destroyed());
        assert!(matches!(
            mock_signer.sign(SIG_FORMAT_ECDSA_P256, b"test"),
            Err(SignerError::KeyDestroyed)
        ));
        assert!(matches!(
            mock_signer.public_key(SIG_FORMAT_ECDSA_P256),
            Err(SignerError::KeyDestroyed)
        ));
    }

    #[test]
    fn test_checkpoint_without_signer_fails() {
        let mock_signer = MockHardwareSigner::new_hybrid();
        let ephem = EphemeralSigner::generate();
        let anchor = build_anchor(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1_700_000_000_000,
            T_MIN_TOKEN_RFC3161,
            vec![],
            ephem.pubkey(),
            [0u8; 32],
            [0x33; 32],
            &mock_signer,
        )
        .unwrap();

        let mut engine = L2SessionEngine::new(anchor, ephem).unwrap();

        // 1..4 succeed without signer
        for i in 1..=4 {
            assert!(engine.step_segment(&[i; 32], 1000, false, None).is_ok());
        }

        // 5 requires checkpoint signer
        let err = engine.step_segment(&[5; 32], 1000, false, None);
        assert!(matches!(err, Err(L2Error::MissingHardwareSigner)));

        // final segment also requires signer even if i not multiple of 5
        let err_final = engine.step_segment(&[5; 32], 1000, true, None);
        assert!(matches!(err_final, Err(L2Error::MissingHardwareSigner)));
    }

    #[test]
    fn test_tampering_detection() {
        let mock_signer = MockHardwareSigner::new_hybrid();
        let ephem = EphemeralSigner::generate();
        let anchor = build_anchor(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1_700_000_000_000,
            T_MIN_TOKEN_RFC3161,
            vec![],
            ephem.pubkey(),
            [0u8; 32],
            [0x33; 32],
            &mock_signer,
        )
        .unwrap();

        let mut engine = L2SessionEngine::new(anchor.clone(), ephem).unwrap();
        let prev_chain = *engine.current_chain();

        let mut record = engine.step_segment(&[1u8; 32], 1000, false, None).unwrap();

        // Valid record verifies
        assert!(verify_segment_record(&anchor, &prev_chain, &record).is_ok());

        // Tamper with segment root
        record.segment_root[0] ^= 0xff;
        assert!(verify_segment_record(&anchor, &prev_chain, &record).is_err());
        record.segment_root[0] ^= 0xff; // restore

        // Tamper with delta_time_ms
        record.delta_time_ms = 999;
        assert!(verify_segment_record(&anchor, &prev_chain, &record).is_err());
        record.delta_time_ms = 1000; // restore

        // Tamper with ephemeral signature
        record.ephemeral_sig[0] ^= 0x01;
        assert!(verify_segment_record(&anchor, &prev_chain, &record).is_err());
    }

    #[test]
    fn test_invalid_ephemeral_pubkey_in_engine_init() {
        let mock_signer = MockHardwareSigner::new_hybrid();
        let ephem1 = EphemeralSigner::generate();
        let ephem2 = EphemeralSigner::generate();

        let anchor = build_anchor(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1_700_000_000_000,
            T_MIN_TOKEN_RFC3161,
            vec![],
            ephem1.pubkey(),
            [0u8; 32],
            [0x33; 32],
            &mock_signer,
        )
        .unwrap();

        // Passing wrong ephemeral signer must fail
        let err = L2SessionEngine::new(anchor, ephem2);
        assert!(matches!(err, Err(L2Error::InvalidState(_))));
    }

    #[test]
    fn test_unsupported_suites_0_and_3_rejected_fail_closed() {
        let mock_signer = MockHardwareSigner::new_hybrid();
        let ephem = EphemeralSigner::generate();
        for invalid_suite in [0u32, 3u32] {
            let err = build_anchor(
                PROFILE_STANDARD,
                invalid_suite,
                1_700_000_000_000,
                T_MIN_TOKEN_RFC3161,
                vec![],
                ephem.pubkey(),
                [0u8; 32],
                [0x33; 32],
                &mock_signer,
            );
            assert!(matches!(err, Err(L2Error::InvalidCryptoSuite(s)) if s == invalid_suite));
            assert!(parse_hardware_pubkeys(invalid_suite, &[0x02; 33]).is_err());
        }
    }
}
