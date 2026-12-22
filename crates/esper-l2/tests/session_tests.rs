use esper_crypto::EphemeralSigner;
use esper_l2::anchor::build_anchor;
use esper_l2::chain::L2SessionEngine;
use esper_l2::error::{L2Error, SignerError};
use esper_l2::signer::{HardwareSigner, MockHardwareSigner};
use esper_l2::verify::{verify_anchor_signatures, verify_segment_record};
use esper_types::{
    CRYPTO_SUITE_P256_SE_MLDSA, CRYPTO_SUITE_P256_SW_MLDSA, FLAG_CHECKPOINT, FLAG_FINAL,
    PROFILE_STANDARD, SIGNER_CERT_APP_ATTEST, SIG_FORMAT_ECDSA_P256, SIG_FORMAT_ML_DSA_65,
    T_MIN_TOKEN_RFC3161, T_MIN_TOKEN_ROUGHTIME,
};

#[test]
fn test_mock_hardware_signer_lifecycle() {
    let mut signer = MockHardwareSigner::new_hybrid();

    // Key retrieval
    let p256_pub = signer.public_key(SIG_FORMAT_ECDSA_P256).unwrap();
    assert_eq!(p256_pub.len(), 33);
    let mldsa_pub = signer.public_key(SIG_FORMAT_ML_DSA_65).unwrap();
    assert_eq!(mldsa_pub.len(), 1952);
    assert!(signer.public_key(0x999).is_err());

    // Signing
    let payload = b"Hardware signer test message";
    let sig = signer.sign(SIG_FORMAT_ECDSA_P256, payload).unwrap();
    assert_eq!(sig.len(), 64);
    let pq_sig = signer.sign(SIG_FORMAT_ML_DSA_65, payload).unwrap();
    assert_eq!(pq_sig.len(), 3309);
    assert!(signer.sign(0x999, payload).is_err());

    // Certificate
    let (cert_type, cert_bytes) = signer.certificate().unwrap();
    assert_eq!(cert_type, SIGNER_CERT_APP_ATTEST);
    assert!(!cert_bytes.is_empty());

    // Destroy
    assert!(!signer.is_destroyed());
    signer.destroy().unwrap();
    assert!(signer.is_destroyed());

    // Operations after destroy must return KeyDestroyed
    assert!(matches!(
        signer.sign(SIG_FORMAT_ECDSA_P256, payload),
        Err(SignerError::KeyDestroyed)
    ));
    assert!(matches!(
        signer.public_key(SIG_FORMAT_ECDSA_P256),
        Err(SignerError::KeyDestroyed)
    ));
    assert!(matches!(
        signer.certificate(),
        Err(SignerError::KeyDestroyed)
    ));
    // Calling destroy again is idempotent
    assert!(signer.destroy().is_ok());
}

#[test]
fn test_mock_hardware_signer_mldsa_suite() {
    let signer = MockHardwareSigner::for_suite(CRYPTO_SUITE_P256_SE_MLDSA);

    let p256_pub = signer.public_key(SIG_FORMAT_ECDSA_P256).unwrap();
    assert_eq!(p256_pub.len(), 33);

    let mldsa_pub = signer.public_key(SIG_FORMAT_ML_DSA_65).unwrap();
    assert_eq!(mldsa_pub.len(), 1952);

    let payload = b"Hybrid signing payload";
    let p256_sig = signer.sign(SIG_FORMAT_ECDSA_P256, payload).unwrap();
    assert_eq!(p256_sig.len(), 64);

    let mldsa_sig = signer.sign(SIG_FORMAT_ML_DSA_65, payload).unwrap();
    assert_eq!(mldsa_sig.len(), 3309);
}

#[test]
fn test_suite_2_full_session_with_multiple_checkpoints() {
    // 12 segments test: checkpoints at 5, 10, and 12 (final)
    let mock_signer =
        MockHardwareSigner::for_profile_and_suite(PROFILE_STANDARD, CRYPTO_SUITE_P256_SE_MLDSA);
    let ephem = EphemeralSigner::generate();
    let ephem_pub = ephem.pubkey();

    let anchor = build_anchor(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SE_MLDSA,
        1_700_123_456_789,
        T_MIN_TOKEN_ROUGHTIME,
        b"mock-roughtime".to_vec(),
        ephem_pub,
        [0x33; 32],
        [0x77; 32],
        &mock_signer,
    )
    .unwrap();

    verify_anchor_signatures(&anchor).unwrap();

    let mut engine = L2SessionEngine::new(anchor.clone(), ephem).unwrap();
    let mut prev_chain = *engine.current_chain();

    for seg_idx in 1..=12 {
        let is_final = seg_idx == 12;
        let is_ckpt = seg_idx % 5 == 0 || is_final;
        let signer_arg = if is_ckpt {
            Some(&mock_signer as &dyn HardwareSigner)
        } else {
            None
        };

        let seg_root = [seg_idx as u8; 32];
        let record = engine
            .step_segment(&seg_root, 1000, is_final, signer_arg)
            .unwrap();

        assert_eq!(record.segment_index, seg_idx as u64);

        if is_final {
            assert_eq!(record.flags, FLAG_FINAL | FLAG_CHECKPOINT);
            assert_eq!(record.checkpoint_sigs.len(), 2);
        } else if is_ckpt {
            assert_eq!(record.flags, FLAG_CHECKPOINT);
            assert_eq!(record.checkpoint_sigs.len(), 2);
        } else {
            assert_eq!(record.flags, 0);
            assert!(record.checkpoint_sigs.is_empty());
        }

        let chain_i = verify_segment_record(&anchor, &prev_chain, &record).unwrap();
        assert_eq!(&chain_i, engine.current_chain());
        prev_chain = chain_i;
    }

    assert!(engine.is_finalized());
    engine.stop_session(None).unwrap();
    assert!(engine.is_stopped());
    // Calling stop_session again is idempotent
    assert!(engine.stop_session(None).is_ok());
}

#[test]
fn test_reordered_segment_fails_verification() {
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
        [0x77; 32],
        &mock_signer,
    )
    .unwrap();

    let mut engine = L2SessionEngine::new(anchor.clone(), ephem).unwrap();
    let chain_0 = *engine.current_chain();

    let rec1 = engine.step_segment(&[1u8; 32], 1000, false, None).unwrap();
    let rec2 = engine.step_segment(&[2u8; 32], 1000, false, None).unwrap();

    // Verifying rec2 directly against chain_0 (skipping rec1) must fail
    assert!(verify_segment_record(&anchor, &chain_0, &rec2).is_err());

    // In correct sequence: rec1 against chain_0 -> chain_1, then rec2 against chain_1 succeeds
    let chain_1 = verify_segment_record(&anchor, &chain_0, &rec1).unwrap();
    assert!(verify_segment_record(&anchor, &chain_1, &rec2).is_ok());
}

#[test]
fn test_anchor_validation_errors() {
    let mock_signer = MockHardwareSigner::new_hybrid();
    let ephem = EphemeralSigner::generate();

    // Invalid profile ID (3)
    let res = build_anchor(
        3,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1_700_000_000_000,
        T_MIN_TOKEN_RFC3161,
        vec![],
        ephem.pubkey(),
        [0u8; 32],
        [0x77; 32],
        &mock_signer,
    );
    assert!(matches!(res, Err(L2Error::InvalidProfile(3))));

    // Unsupported crypto suite IDs (0 and 3) are rejected fail-closed
    for invalid_suite in [0u32, 3u32, 4u32] {
        let res_invalid = build_anchor(
            PROFILE_STANDARD,
            invalid_suite,
            1_700_000_000_000,
            T_MIN_TOKEN_RFC3161,
            vec![],
            ephem.pubkey(),
            [0u8; 32],
            [0x77; 32],
            &mock_signer,
        );
        assert!(matches!(res_invalid, Err(L2Error::InvalidCryptoSuite(s)) if s == invalid_suite));
    }
}
