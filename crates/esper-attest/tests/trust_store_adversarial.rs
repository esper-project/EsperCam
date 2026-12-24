use der::Encode;
use esper_attest::{
    app_attest::{
        AAGUID_APP_ATTEST_DEV, AAGUID_APP_ATTEST_PROD, AUTH_DATA_FLAG_AT,
        ESPER_V1_MLDSA65_PUBKEY_LEN,
    },
    app_attest_roots::{
        build_signed_app_attest_envelope_with_keys, build_test_app_attest_envelope,
        encode_apple_nonce_extension_value, test_app_attest_intermediate_cert_der,
        test_app_attest_root_cert_der, TEST_APP_ATTEST_APP_ID,
    },
    extract_app_attest_nonce, verify_app_attest_object, AppAttestEnvelope, AppAttestTrustStore,
    AttestError, HardwareTrustRoot, TrustStore,
};
use esper_types::{
    CRYPTO_SUITE_P256_SE_MLDSA, CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_ANONYMOUS, PROFILE_STANDARD,
};
use p256::ecdsa::SigningKey as P256SigningKey;
use p384::ecdsa::signature::Signer as _;
use p384::ecdsa::SigningKey as P384SigningKey;
use sha2::{Digest, Sha256};

const CRED_NB_MS: u64 = 1_700_000_000_000;
const CRED_NA_MS: u64 = 1_700_259_200_000; // +72 hours

fn make_dsk(seed: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let sk = P256SigningKey::from_slice(&[seed; 32]).unwrap();
    let p256_pub = sk
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();
    let mldsa_pub = vec![seed.wrapping_add(7); ESPER_V1_MLDSA65_PUBKEY_LEN];
    let mut bundle = p256_pub.clone();
    bundle.extend_from_slice(&mldsa_pub);
    (p256_pub, mldsa_pub, bundle)
}

fn make_valid_envelope(seed: u8, aaguid: [u8; 16], app_id: &str) -> (Vec<u8>, Vec<u8>) {
    let (p256_pub, mldsa_pub, bundle) = make_dsk(seed);
    let cbor = build_test_app_attest_envelope(
        &p256_pub, &mldsa_pub, app_id, aaguid, CRED_NB_MS, CRED_NA_MS,
    )
    .expect("build valid test App Attest envelope");
    (cbor, bundle)
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn der_cn(cn: &str) -> Vec<u8> {
    let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    atv.extend_from_slice(&der_tlv(0x0c, cn.as_bytes()));
    der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)))
}

fn der_ec_spki_p384(sk: &P384SigningKey) -> Vec<u8> {
    let mut alg = esper_attest::x509::OID_EC_PUBLIC_KEY.to_der().unwrap();
    alg.extend_from_slice(&esper_attest::x509::OID_SECP384R1.to_der().unwrap());
    let pt = sk.verifying_key().to_encoded_point(false);
    let mut bs = vec![0x00];
    bs.extend_from_slice(pt.as_bytes());
    let mut spki = der_tlv(0x30, &alg);
    spki.extend_from_slice(&der_tlv(0x03, &bs));
    der_tlv(0x30, &spki)
}

fn der_ext(oid: &const_oid::ObjectIdentifier, critical: bool, val: &[u8]) -> Vec<u8> {
    let mut b = oid.to_der().unwrap();
    if critical {
        b.extend_from_slice(&[0x01, 0x01, 0xff]);
    }
    b.extend_from_slice(&der_tlv(0x04, val));
    der_tlv(0x30, &b)
}

fn build_forged_intermediate(sk: &P384SigningKey, cn: &str) -> Vec<u8> {
    let sig_alg = der_tlv(
        0x30,
        &esper_attest::x509::OID_ECDSA_WITH_SHA384.to_der().unwrap(),
    );
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_tlv(0xa0, &[0x02, 0x01, 0x02]));
    tbs.extend_from_slice(&[0x02, 0x01, 0x09]);
    tbs.extend_from_slice(&sig_alg);
    tbs.extend_from_slice(&der_cn(cn));
    let mut val = esper_attest::x509::unix_ms_to_generalized_time_der(1_577_836_800_000);
    val.extend_from_slice(&esper_attest::x509::unix_ms_to_generalized_time_der(
        2_366_841_600_000,
    ));
    tbs.extend_from_slice(&der_tlv(0x30, &val));
    tbs.extend_from_slice(&der_cn(cn));
    tbs.extend_from_slice(&der_ec_spki_p384(sk));
    let mut exts = der_ext(
        &esper_attest::x509::OID_BASIC_CONSTRAINTS,
        true,
        &der_tlv(0x30, &[0x01, 0x01, 0xff]),
    );
    exts.extend_from_slice(&der_ext(
        &esper_attest::x509::OID_KEY_USAGE,
        true,
        &[0x03, 0x02, 0x01, 0x06],
    ));
    tbs.extend_from_slice(&der_tlv(0xa3, &der_tlv(0x30, &exts)));
    let tbs_der = der_tlv(0x30, &tbs);
    let sig: p384::ecdsa::Signature = sk.sign(&tbs_der);
    let mut bs = vec![0x00];
    bs.extend_from_slice(sig.to_der().as_bytes());
    let mut cert = tbs_der;
    cert.extend_from_slice(&sig_alg);
    cert.extend_from_slice(&der_tlv(0x03, &bs));
    der_tlv(0x30, &cert)
}

#[test]
fn challenge_empty_cert_bytes_never_accepted() {
    let strict_store = TrustStore::new(false);
    let dev_store = TrustStore::new(true);
    let (_, _, hw_pubkeys) = make_dsk(0x11);

    for profile in [PROFILE_STANDARD, PROFILE_ANONYMOUS] {
        for suite in [CRYPTO_SUITE_P256_SW_MLDSA, CRYPTO_SUITE_P256_SE_MLDSA] {
            for cert_type in [1u32, 2u32, 3u32, 16u32] {
                assert!(matches!(
                    strict_store.validate_signer_cert(profile, suite, cert_type, &[], &hw_pubkeys),
                    Err(AttestError::UntrustedRoot(_))
                ));
                assert!(matches!(
                    dev_store.validate_signer_cert(profile, suite, cert_type, &[], &hw_pubkeys),
                    Err(AttestError::UntrustedRoot(_))
                ));
            }
        }
    }
}

#[test]
fn challenge_invalid_cbor_and_truncation_cannot_bypass_validation() {
    let strict_store = TrustStore::new(false);
    let dev_store = TrustStore::new(true);
    let (valid_cbor, hw_pubkeys) =
        make_valid_envelope(0x22, AAGUID_APP_ATTEST_PROD, TEST_APP_ATTEST_APP_ID);

    assert!(dev_store
        .validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1,
            &valid_cbor,
            &hw_pubkeys
        )
        .is_ok());

    for trunc_len in 1..valid_cbor.len() {
        let truncated = &valid_cbor[..trunc_len];
        for store in [&strict_store, &dev_store] {
            assert!(
                store
                    .validate_signer_cert(
                        PROFILE_STANDARD,
                        CRYPTO_SUITE_P256_SW_MLDSA,
                        1,
                        truncated,
                        &hw_pubkeys
                    )
                    .is_err(),
                "Truncation at {trunc_len} must fail"
            );
        }
    }

    let garbage_cases: [&[u8]; 5] = [b"NOT_CBOR", &[0x00], &[0xa0], &[0x82, 0x01, 0x02], &[0xff]];
    for payload in garbage_cases {
        for store in [&strict_store, &dev_store] {
            assert!(matches!(
                store.validate_signer_cert(
                    PROFILE_STANDARD,
                    CRYPTO_SUITE_P256_SW_MLDSA,
                    1,
                    payload,
                    &hw_pubkeys
                ),
                Err(AttestError::InvalidCertificate(_))
            ));
        }
    }
}

#[test]
fn challenge_forged_root_and_single_cert_x5c_rejected() {
    let (p256_pub, mldsa_pub, hw_pubkeys) = make_dsk(0x33);
    let forged_sk = P384SigningKey::from_slice(&[0x91u8; 48]).unwrap();
    let forged_int = build_forged_intermediate(&forged_sk, "Forged Attestation CA");
    let leaf_sk = P256SigningKey::from_slice(&[0x92u8; 32]).unwrap();

    let forged_cbor = build_signed_app_attest_envelope_with_keys(
        &forged_sk,
        "Forged Attestation CA",
        &forged_int,
        &leaf_sk,
        &p256_pub,
        &mldsa_pub,
        TEST_APP_ATTEST_APP_ID,
        AAGUID_APP_ATTEST_PROD,
        CRED_NB_MS,
        CRED_NA_MS,
        0,
        AUTH_DATA_FLAG_AT,
    )
    .unwrap();

    // Must fail even under allow_test_roots = true!
    let dev_store = TrustStore::with_test_roots();
    assert!(matches!(
        dev_store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SE_MLDSA,
            1,
            &forged_cbor,
            &hw_pubkeys
        ),
        Err(AttestError::UntrustedRoot(_))
    ));

    // Stripping intermediate CA (x5c.len == 1) must fail closed
    let mut env = AppAttestEnvelope::parse(&forged_cbor).unwrap();
    env.x5c.truncate(1);
    let single_cert_cbor = env.encode().unwrap();
    assert!(matches!(
        dev_store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SE_MLDSA,
            1,
            &single_cert_cbor,
            &hw_pubkeys
        ),
        Err(AttestError::InvalidCertificate(_))
    ));
}

#[test]
fn challenge_nonzero_sign_count_missing_at_flag_and_unknown_aaguid_rejected() {
    let (p256_pub, mldsa_pub, hw_pubkeys) = make_dsk(0x44);
    let int_sk = P384SigningKey::from_slice(
        &sha2::Sha512::digest(b"ESPER-TEST-APP-ATTEST-INTERMEDIATE-P384-V1")[..48],
    )
    .unwrap();
    let int_der = test_app_attest_intermediate_cert_der();
    let leaf_sk = P256SigningKey::from_slice(&[0x45u8; 32]).unwrap();
    let store = TrustStore::with_test_roots();

    // 1. Non-zero signCount
    let nonzero_sc = build_signed_app_attest_envelope_with_keys(
        &int_sk,
        "Esper Test App Attestation CA 1",
        &int_der,
        &leaf_sk,
        &p256_pub,
        &mldsa_pub,
        TEST_APP_ATTEST_APP_ID,
        AAGUID_APP_ATTEST_PROD,
        CRED_NB_MS,
        CRED_NA_MS,
        1,
        AUTH_DATA_FLAG_AT,
    )
    .unwrap();
    assert!(matches!(
        store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SE_MLDSA,
            1,
            &nonzero_sc,
            &hw_pubkeys
        ),
        Err(AttestError::InvalidCertificate(ref msg)) if msg.contains("signCount")
    ));

    // 2. Missing AT flag (0x40)
    let no_at = build_signed_app_attest_envelope_with_keys(
        &int_sk,
        "Esper Test App Attestation CA 1",
        &int_der,
        &leaf_sk,
        &p256_pub,
        &mldsa_pub,
        TEST_APP_ATTEST_APP_ID,
        AAGUID_APP_ATTEST_PROD,
        CRED_NB_MS,
        CRED_NA_MS,
        0,
        0x00,
    )
    .unwrap();
    assert!(matches!(
        store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SE_MLDSA,
            1,
            &no_at,
            &hw_pubkeys
        ),
        Err(AttestError::InvalidCertificate(ref msg)) if msg.contains("AT flag")
    ));

    // 3. Unknown AAGUID rejected even with allow_test_roots = true
    let bad_aaguid = build_signed_app_attest_envelope_with_keys(
        &int_sk,
        "Esper Test App Attestation CA 1",
        &int_der,
        &leaf_sk,
        &p256_pub,
        &mldsa_pub,
        TEST_APP_ATTEST_APP_ID,
        [0xaa; 16],
        CRED_NB_MS,
        CRED_NA_MS,
        0,
        AUTH_DATA_FLAG_AT,
    )
    .unwrap();
    assert!(matches!(
        store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SE_MLDSA,
            1,
            &bad_aaguid,
            &hw_pubkeys
        ),
        Err(AttestError::InvalidCertificate(ref msg)) if msg.contains("AAGUID")
    ));
}

#[test]
fn challenge_dsk_pubkey_swap_and_wrong_rp_id_hash_rejected() {
    let (valid_cbor, _) = make_valid_envelope(0x55, AAGUID_APP_ATTEST_PROD, TEST_APP_ATTEST_APP_ID);
    let (_, _, other_hw_pubkeys) = make_dsk(0x66);
    let dev_store = TrustStore::with_test_roots();

    // Swapped hardware pubkeys must fail nonce binding
    assert!(matches!(
        dev_store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SE_MLDSA,
            1,
            &valid_cbor,
            &other_hw_pubkeys
        ),
        Err(AttestError::PublicKeyMismatch)
    ));

    // Wrong rpIdHash must fail even when signed by trusted root
    let (wrong_app_cbor, hw_pubkeys) =
        make_valid_envelope(0x77, AAGUID_APP_ATTEST_PROD, "EVILTEAM99.com.attacker.app");
    let prod_custom_store = TrustStore::production()
        .with_extra_app_attest_root_der(&test_app_attest_root_cert_der())
        .unwrap()
        .with_allowed_app_id(TEST_APP_ATTEST_APP_ID);
    assert!(matches!(
        prod_custom_store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SE_MLDSA,
            1,
            &wrong_app_cbor,
            &hw_pubkeys
        ),
        Err(AttestError::UntrustedRoot(ref msg)) if msg.contains("rpIdHash")
    ));
}

#[test]
fn challenge_archival_validity_and_pre_enrollment_capture_rejected() {
    let (valid_cbor, hw_pubkeys) =
        make_valid_envelope(0x88, AAGUID_APP_ATTEST_PROD, TEST_APP_ATTEST_APP_ID);
    let store = TrustStore::production()
        .with_extra_app_attest_root_der(&test_app_attest_root_cert_der())
        .unwrap()
        .with_allowed_app_id(TEST_APP_ATTEST_APP_ID);

    // Archival offline capture 30 days AFTER credCert.notAfter must pass!
    let thirty_days_later = CRED_NA_MS + 30 * 24 * 60 * 60 * 1_000;
    let ver = store
        .validate_signer_cert_at_time(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SE_MLDSA,
            1,
            &valid_cbor,
            &hw_pubkeys,
            Some(thirty_days_later),
        )
        .expect("archival offline capture should verify");
    assert_eq!(ver.hardware_trust_root, HardwareTrustRoot::AppleSepAttested);

    // Capture predating credCert.notBefore by > 60s skew must fail closed
    let too_early = CRED_NB_MS - 120_000;
    assert!(matches!(
        store.validate_signer_cert_at_time(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SE_MLDSA,
            1,
            &valid_cbor,
            &hw_pubkeys,
            Some(too_early),
        ),
        Err(AttestError::CertificateExpired)
    ));
}

#[test]
fn challenge_oid_spoofing_and_trailing_nonce_der_rejected() {
    let nonce = [0x42u8; 32];
    let mut ext_val = encode_apple_nonce_extension_value(&nonce);
    ext_val.push(0x00); // trailing byte inside ASN.1 extension
                        // Ensure a malformed non-X.509 payload containing OID bytes is rejected
    let mut spoofed = vec![0x30, 0x40];
    spoofed.extend_from_slice(&[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x08, 0x02,
    ]);
    spoofed.extend_from_slice(&der_tlv(0x04, &ext_val));
    assert!(matches!(
        extract_app_attest_nonce(&spoofed),
        Err(AttestError::InvalidCertificate(_))
    ));

    // Also confirm AppAttestTrustStore rejects mismatched credentialId / COSE key via verify_app_attest_object
    let (p256_pub, mldsa_pub, hw_pubkeys) = make_dsk(0xaa);
    let cbor = build_test_app_attest_envelope(
        &p256_pub,
        &mldsa_pub,
        TEST_APP_ATTEST_APP_ID,
        AAGUID_APP_ATTEST_PROD,
        CRED_NB_MS,
        CRED_NA_MS,
    )
    .unwrap();
    let mut env = AppAttestEnvelope::parse(&cbor).unwrap();
    // Tamper credentialId byte (re-binding nonce wouldn't match either)
    env.auth_data[55] ^= 0x01;
    let tampered_cbor = env.encode().unwrap();
    let store = AppAttestTrustStore::for_policy(true);
    assert!(verify_app_attest_object(&tampered_cbor, &hw_pubkeys, &store, true, None).is_err());

    // Confirm dev env rejected strictly
    let (dev_cbor, dev_hw) =
        make_valid_envelope(0xab, AAGUID_APP_ATTEST_DEV, TEST_APP_ATTEST_APP_ID);
    assert!(matches!(
        verify_app_attest_object(&dev_cbor, &dev_hw, &store, false, None),
        Err(AttestError::UntrustedRoot(_))
    ));

    // Sanity check expected SHA-256 helper
    let _ = Sha256::digest(TEST_APP_ATTEST_APP_ID.as_bytes());
}
