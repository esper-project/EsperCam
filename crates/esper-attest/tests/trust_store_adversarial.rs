use esper_attest::{
    app_attest::{build_mock_app_attest_envelope, AAGUID_APP_ATTEST_DEV, AAGUID_APP_ATTEST_PROD},
    AttestError, HardwareTrustRoot, TrustStore,
};
use esper_types::{
    CRYPTO_SUITE_P256_SE_MLDSA, CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_ANONYMOUS, PROFILE_STANDARD,
};

fn make_test_envelope_cbor(auth_data: Vec<u8>) -> Vec<u8> {
    let nonce = [0x42u8; 32];
    let env = build_mock_app_attest_envelope(auth_data, &nonce, None);
    env.encode()
        .expect("Failed to encode mock AppAttestEnvelope")
}

fn make_envelope_with_aaguid(aaguid: [u8; 16]) -> Vec<u8> {
    let mut auth_data = vec![0u8; 37 + 16 + 2 + 10];
    auth_data[37..53].copy_from_slice(&aaguid);
    auth_data[53..55].copy_from_slice(&10u16.to_be_bytes()); // cred_len = 10
    make_test_envelope_cbor(auth_data)
}

#[test]
fn challenge_empty_cert_bytes_never_accepted() {
    let strict_store = TrustStore::new(false);
    let dev_store = TrustStore::new(true);

    for profile in [PROFILE_STANDARD, PROFILE_ANONYMOUS] {
        for suite in [CRYPTO_SUITE_P256_SW_MLDSA, CRYPTO_SUITE_P256_SE_MLDSA] {
            for cert_type in [1u32, 2u32, 3u32, 16u32] {
                let res_strict =
                    strict_store.validate_signer_cert(profile, suite, cert_type, &[], b"pubkey");
                assert!(
                    matches!(res_strict, Err(AttestError::UntrustedRoot(_))),
                    "Strict store must reject empty cert bytes for cert_type {cert_type}, profile {profile}, suite {suite}, got: {res_strict:?}"
                );

                let res_dev =
                    dev_store.validate_signer_cert(profile, suite, cert_type, &[], b"pubkey");
                assert!(
                    matches!(res_dev, Err(AttestError::UntrustedRoot(_))),
                    "Dev store must reject empty cert bytes for cert_type {cert_type}, profile {profile}, suite {suite}, got: {res_dev:?}"
                );
            }
        }
    }
}

#[test]
fn challenge_invalid_cbor_cannot_bypass_validation() {
    let strict_store = TrustStore::new(false);
    let dev_store = TrustStore::new(true);

    let invalid_cbor_payloads: Vec<(&'static str, Vec<u8>)> = vec![
        ("raw ascii garbage", b"NOT_A_VALID_CBOR_ENVELOPE".to_vec()),
        ("single zero byte", vec![0x00]),
        ("cbor integer 42", vec![0x18, 0x2a]),
        ("cbor text string", vec![0x65, b'h', b'e', b'l', b'l', b'o']),
        ("empty cbor map (missing fmt and authData)", vec![0xa0]),
        ("cbor array instead of map", vec![0x82, 0x01, 0x02]),
        ("invalid cbor break marker", vec![0xff]),
        (
            "indefinite byte stream prefix without close",
            vec![0x5f, 0x41, 0x01],
        ),
    ];

    for (name, payload) in invalid_cbor_payloads {
        for store in [&strict_store, &dev_store] {
            let res = store.validate_signer_cert(
                PROFILE_STANDARD,
                CRYPTO_SUITE_P256_SW_MLDSA,
                1,
                &payload,
                b"pubkey",
            );
            assert!(
                res.is_err(),
                "Store (allow_test_roots={}) must reject invalid CBOR payload '{name}', but got: {res:?}",
                store.allow_test_roots
            );
            assert!(
                matches!(res, Err(AttestError::InvalidCertificate(_))),
                "Expected InvalidCertificate for '{name}', got: {res:?}"
            );
        }
    }
}

#[test]
fn challenge_truncated_auth_data_cannot_bypass_validation() {
    let strict_store = TrustStore::new(false);
    let dev_store = TrustStore::new(true);

    let test_lengths = [0, 1, 10, 20, 32, 35, 36];

    for len in test_lengths {
        let auth_data = vec![0x55u8; len];
        let cbor = make_test_envelope_cbor(auth_data);

        for store in [&strict_store, &dev_store] {
            let res = store.validate_signer_cert(
                PROFILE_STANDARD,
                CRYPTO_SUITE_P256_SW_MLDSA,
                1,
                &cbor,
                b"pubkey",
            );
            assert!(
                res.is_err(),
                "Store (allow_test_roots={}) must reject truncated authData of len {len}, got: {res:?}",
                store.allow_test_roots
            );
            assert!(
                matches!(res, Err(AttestError::InvalidCertificate(_))),
                "Expected InvalidCertificate for authData len {len}, got: {res:?}"
            );
        }
    }
}

#[test]
fn challenge_dev_environment_aaguid_strict_rejection() {
    let strict_store = TrustStore::new(false);
    let dev_store = TrustStore::new(true);

    let dev_cbor = make_envelope_with_aaguid(AAGUID_APP_ATTEST_DEV);

    let res_strict = strict_store.validate_signer_cert(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1,
        &dev_cbor,
        b"pubkey",
    );
    assert!(
        matches!(res_strict, Err(AttestError::UntrustedRoot(ref msg)) if msg.contains("development environment rejected")),
        "Strict store must reject development AAGUID, got: {res_strict:?}"
    );

    let res_dev = dev_store.validate_signer_cert(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1,
        &dev_cbor,
        b"pubkey",
    );
    assert!(
        res_dev.is_ok(),
        "Dev store should permit dev AAGUID, got: {res_dev:?}"
    );
    let ver = res_dev.unwrap();
    assert_eq!(ver.hardware_trust_root, HardwareTrustRoot::UnknownUntrusted);
}

#[test]
fn challenge_prod_environment_aaguid_fails_closed_without_x509_verification() {
    let strict_store = TrustStore::new(false);
    let dev_store = TrustStore::new(true);

    let prod_cbor = make_envelope_with_aaguid(AAGUID_APP_ATTEST_PROD);

    let res_strict = strict_store.validate_signer_cert(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1,
        &prod_cbor,
        b"pubkey",
    );
    assert!(
        matches!(res_strict, Err(AttestError::UntrustedRoot(ref msg)) if msg.contains("X.509")),
        "Strict store must fail closed without X.509 chain verification, got: {res_strict:?}"
    );

    let res_dev = dev_store.validate_signer_cert(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1,
        &prod_cbor,
        b"pubkey",
    );
    assert!(
        res_dev.is_ok(),
        "Dev store should return UnknownUntrusted when allow_test_roots is true, got: {res_dev:?}"
    );
    assert_eq!(
        res_dev.unwrap().hardware_trust_root,
        HardwareTrustRoot::UnknownUntrusted
    );
}

#[test]
fn challenge_envelope_truncation_fuzzing() {
    let strict_store = TrustStore::new(false);
    let dev_store = TrustStore::new(true);
    let prod_cbor = make_envelope_with_aaguid(AAGUID_APP_ATTEST_PROD);

    assert!(dev_store
        .validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1,
            &prod_cbor,
            b"pubkey"
        )
        .is_ok());

    for trunc_len in 1..prod_cbor.len() {
        let truncated = &prod_cbor[..trunc_len];
        for store in [&strict_store, &dev_store] {
            let res = store.validate_signer_cert(
                PROFILE_STANDARD,
                CRYPTO_SUITE_P256_SW_MLDSA,
                1,
                truncated,
                b"pubkey",
            );
            assert!(
                res.is_err(),
                "Truncation at length {trunc_len}/{} must fail, but succeeded!",
                prod_cbor.len()
            );
        }
    }
}

#[test]
fn challenge_unknown_aaguid_and_unimplemented_cert_types_fail_closed() {
    let strict_store = TrustStore::new(false);
    let dev_store = TrustStore::new(true);

    let unknown_cbor = make_envelope_with_aaguid([0xAAu8; 16]);
    let res_strict = strict_store.validate_signer_cert(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1,
        &unknown_cbor,
        b"pubkey",
    );
    assert!(matches!(res_strict, Err(AttestError::UntrustedRoot(_))));

    let res_dev = dev_store.validate_signer_cert(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1,
        &unknown_cbor,
        b"pubkey",
    );
    assert_eq!(
        res_dev.unwrap().hardware_trust_root,
        HardwareTrustRoot::UnknownUntrusted
    );

    for cert_type in [2u32, 3u32, 16u32] {
        for store in [&strict_store, &dev_store] {
            let res = store.validate_signer_cert(
                PROFILE_STANDARD,
                CRYPTO_SUITE_P256_SW_MLDSA,
                cert_type,
                b"UNVERIFIED-BYTES",
                b"pubkey",
            );
            assert!(
                matches!(res, Err(AttestError::UntrustedRoot(_))),
                "Unimplemented cert_type {cert_type} must fail closed, got: {res:?}"
            );
        }
    }
}
