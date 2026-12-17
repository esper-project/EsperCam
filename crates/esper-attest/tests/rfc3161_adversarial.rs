use esper_attest::tsa::{
    build_tsa_request_sha256, extract_timestamp_token_from_resp, verify_rfc3161_token,
};
use esper_attest::tsa_roots::{
    build_test_tsa_response_mldsa65, build_test_tsa_token_mldsa65, test_tsa_root_cert_der,
    TsaTrustStore,
};
use esper_attest::x509::{
    verify_signature_with_spki, OID_ANY_EXTENDED_KEY_USAGE, OID_BASIC_CONSTRAINTS,
    OID_ECDSA_WITH_SHA256, OID_ECDSA_WITH_SHA384, OID_EC_PUBLIC_KEY, OID_EXTENDED_KEY_USAGE,
    OID_KEY_USAGE, OID_KP_TIME_STAMPING, OID_ML_DSA_65, OID_RSASSA_PSS, OID_SECP256R1,
    OID_SECP384R1, OID_SHA256, OID_SHA256_WITH_RSA, OID_SHA384,
};
use esper_attest::{AttestError, TimeBoundsInput, TrustStore};
use esper_types::TMaxReceipt;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::SigningKey as P256SigningKey;
use p384::ecdsa::SigningKey as P384SigningKey;
use sha2::{Digest, Sha256, Sha384};

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

fn der_set_sorted(mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort();
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(&item);
    }
    der_tlv(0x31, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_cn(cn: &str) -> Vec<u8> {
    let mut atv = vec![0x06, 0x03, 0x55, 0x04, 0x03];
    atv.extend_from_slice(&der_tlv(0x0c, cn.as_bytes()));
    der_seq(&der_tlv(0x31, &der_seq(&atv)))
}

fn der_alg_null(oid: &const_oid::ObjectIdentifier) -> Vec<u8> {
    use der::Encode;
    let mut b = oid.to_der().unwrap();
    b.extend_from_slice(&[0x05, 0x00]);
    der_seq(&b)
}

fn der_alg_no_params(oid: &const_oid::ObjectIdentifier) -> Vec<u8> {
    use der::Encode;
    der_seq(&oid.to_der().unwrap())
}

fn der_ext(oid: &const_oid::ObjectIdentifier, critical: bool, val: &[u8]) -> Vec<u8> {
    use der::Encode;
    let mut b = oid.to_der().unwrap();
    if critical {
        b.extend_from_slice(&[0x01, 0x01, 0xff]);
    }
    b.extend_from_slice(&der_tlv(0x04, val));
    der_seq(&b)
}

enum EcdsaTestKey {
    P256(P256SigningKey),
    P384(P384SigningKey),
}

impl EcdsaTestKey {
    fn spki_der(&self) -> Vec<u8> {
        use der::Encode;
        let mut alg_body = OID_EC_PUBLIC_KEY.to_der().unwrap();
        let (curve_oid, pt) = match self {
            Self::P256(sk) => (
                OID_SECP256R1,
                sk.verifying_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec(),
            ),
            Self::P384(sk) => (
                OID_SECP384R1,
                sk.verifying_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec(),
            ),
        };
        alg_body.extend_from_slice(&curve_oid.to_der().unwrap());
        let mut spki = der_seq(&alg_body);
        spki.extend_from_slice(&der_bit_string(&pt));
        der_seq(&spki)
    }

    fn sig_alg_der(&self) -> Vec<u8> {
        match self {
            Self::P256(_) => der_alg_no_params(&OID_ECDSA_WITH_SHA256),
            Self::P384(_) => der_alg_no_params(&OID_ECDSA_WITH_SHA384),
        }
    }

    fn sign_der(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::P256(sk) => {
                let sig: p256::ecdsa::Signature = sk.sign(msg);
                sig.to_der().as_bytes().to_vec()
            }
            Self::P384(sk) => {
                let sig: p384::ecdsa::Signature = sk.sign(msg);
                sig.to_der().as_bytes().to_vec()
            }
        }
    }
}

struct EcdsaCertParams<'a> {
    serial: u8,
    issuer: &'a str,
    subject: &'a str,
    subject_key: &'a EcdsaTestKey,
    issuer_key: &'a EcdsaTestKey,
    not_before: &'a [u8],
    not_after: &'a [u8],
    exts: &'a [Vec<u8>],
}

fn build_ecdsa_cert(params: &EcdsaCertParams<'_>) -> Vec<u8> {
    let sig_alg = params.issuer_key.sig_alg_der();
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_tlv(0xa0, &[0x02, 0x01, 0x02]));
    tbs.extend_from_slice(&[0x02, 0x01, params.serial]);
    tbs.extend_from_slice(&sig_alg);
    tbs.extend_from_slice(&der_cn(params.issuer));
    let mut val = der_tlv(0x18, params.not_before);
    val.extend_from_slice(&der_tlv(0x18, params.not_after));
    tbs.extend_from_slice(&der_seq(&val));
    tbs.extend_from_slice(&der_cn(params.subject));
    tbs.extend_from_slice(&params.subject_key.spki_der());
    let mut ext_seq = Vec::new();
    for e in params.exts {
        ext_seq.extend_from_slice(e);
    }
    tbs.extend_from_slice(&der_tlv(0xa3, &der_seq(&ext_seq)));
    let tbs_der = der_seq(&tbs);
    let sig = params.issuer_key.sign_der(&tbs_der);
    let mut cert = tbs_der;
    cert.extend_from_slice(&sig_alg);
    cert.extend_from_slice(&der_bit_string(&sig));
    der_seq(&cert)
}

struct EcdsaTsaSpec<'a> {
    root_key: &'a EcdsaTestKey,
    leaf_key: &'a EcdsaTestKey,
    gen_time: &'a [u8],
    digest: &'a [u8; 32],
    leaf_eku_critical: bool,
    leaf_include_eku: bool,
    leaf_is_ca: bool,
    not_before: &'a [u8],
    not_after: &'a [u8],
}

fn build_ecdsa_tsa_token(spec: &EcdsaTsaSpec<'_>) -> (Vec<u8>, Vec<u8>) {
    use der::Encode;
    let root_exts = [
        der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[0x01, 0x01, 0xff])),
        der_ext(&OID_KEY_USAGE, true, &[0x03, 0x02, 0x02, 0x04]),
    ];
    let root_cert = build_ecdsa_cert(&EcdsaCertParams {
        serial: 1,
        issuer: "Test ECDSA TSA Root",
        subject: "Test ECDSA TSA Root",
        subject_key: spec.root_key,
        issuer_key: spec.root_key,
        not_before: b"20180101000000Z",
        not_after: b"20400101000000Z",
        exts: &root_exts,
    });

    let bc_val = if spec.leaf_is_ca {
        der_seq(&[0x01, 0x01, 0xff])
    } else {
        der_seq(&[])
    };
    let mut leaf_exts = vec![
        der_ext(&OID_BASIC_CONSTRAINTS, true, &bc_val),
        der_ext(&OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]),
    ];
    if spec.leaf_include_eku {
        leaf_exts.push(der_ext(
            &OID_EXTENDED_KEY_USAGE,
            spec.leaf_eku_critical,
            &der_seq(&OID_KP_TIME_STAMPING.to_der().unwrap()),
        ));
    }
    let leaf_cert = build_ecdsa_cert(&EcdsaCertParams {
        serial: 2,
        issuer: "Test ECDSA TSA Root",
        subject: "Test ECDSA TSA Leaf",
        subject_key: spec.leaf_key,
        issuer_key: spec.root_key,
        not_before: spec.not_before,
        not_after: spec.not_after,
        exts: &leaf_exts,
    });

    // TSTInfo
    let policy_der = const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.55555.1.2")
        .to_der()
        .unwrap();
    let mut mi = der_alg_null(&OID_SHA256);
    mi.extend_from_slice(&der_tlv(0x04, spec.digest));
    let mut tst = vec![0x02, 0x01, 0x01];
    tst.extend_from_slice(&policy_der);
    tst.extend_from_slice(&der_seq(&mi));
    tst.extend_from_slice(&[0x02, 0x01, 0x07]);
    tst.extend_from_slice(&der_tlv(0x18, spec.gen_time));
    let tst_der = der_seq(&tst);

    let hash_oid = match spec.leaf_key {
        EcdsaTestKey::P256(_) => OID_SHA256,
        EcdsaTestKey::P384(_) => OID_SHA384,
    };
    let md_bytes: Vec<u8> = match spec.leaf_key {
        EcdsaTestKey::P256(_) => Sha256::digest(&tst_der).to_vec(),
        EcdsaTestKey::P384(_) => Sha384::digest(&tst_der).to_vec(),
    };
    let ct_tst = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4")
        .to_der()
        .unwrap();
    let attr_ct = {
        let mut b = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3")
            .to_der()
            .unwrap();
        b.extend_from_slice(&der_tlv(0x31, &ct_tst));
        der_seq(&b)
    };
    let attr_md = {
        let mut b = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4")
            .to_der()
            .unwrap();
        b.extend_from_slice(&der_tlv(0x31, &der_tlv(0x04, &md_bytes)));
        der_seq(&b)
    };
    let cert_hash: [u8; 32] = Sha256::digest(&leaf_cert).into();
    let ess_id = der_seq(&der_tlv(0x04, &cert_hash));
    let attr_sc2 = {
        let mut b = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47")
            .to_der()
            .unwrap();
        b.extend_from_slice(&der_tlv(0x31, &der_seq(&der_seq(&ess_id))));
        der_seq(&b)
    };
    let attrs_set = der_set_sorted(vec![attr_ct, attr_md, attr_sc2]);
    let mut attrs_imp = attrs_set.clone();
    attrs_imp[0] = 0xa0;

    let sig = spec.leaf_key.sign_der(&attrs_set);
    let sid = {
        let mut b = der_cn("Test ECDSA TSA Root");
        b.extend_from_slice(&[0x02, 0x01, 0x02]);
        der_seq(&b)
    };
    let si = {
        let mut b = vec![0x02, 0x01, 0x01];
        b.extend_from_slice(&sid);
        b.extend_from_slice(&der_alg_null(&hash_oid));
        b.extend_from_slice(&attrs_imp);
        b.extend_from_slice(&spec.leaf_key.sig_alg_der());
        b.extend_from_slice(&der_tlv(0x04, &sig));
        der_seq(&b)
    };
    let mut certs = der_set_sorted(vec![leaf_cert, root_cert.clone()]);
    certs[0] = 0xa0;
    let encap = {
        let mut b = ct_tst;
        b.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x04, &tst_der)));
        der_seq(&b)
    };
    let sd = {
        let mut b = vec![0x02, 0x01, 0x03];
        b.extend_from_slice(&der_set_sorted(vec![der_alg_null(&hash_oid)]));
        b.extend_from_slice(&encap);
        b.extend_from_slice(&certs);
        b.extend_from_slice(&der_set_sorted(vec![si]));
        der_seq(&b)
    };
    let mut ci = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2")
        .to_der()
        .unwrap();
    ci.extend_from_slice(&der_tlv(0xa0, &sd));
    (root_cert, der_seq(&ci))
}

#[test]
fn test_ecdsa_p256_p384_archival_validity_and_leaf_constraints() {
    let digest = [0x77u8; 32];

    // 1. P-256 TSA cert expired in 2022, genTime in 2021 -> archival verification succeeds!
    let p256_root = EcdsaTestKey::P256(P256SigningKey::from_slice(&[0x11u8; 32]).unwrap());
    let p256_leaf = EcdsaTestKey::P256(P256SigningKey::from_slice(&[0x22u8; 32]).unwrap());
    let (root_der, tok_p256) = build_ecdsa_tsa_token(&EcdsaTsaSpec {
        root_key: &p256_root,
        leaf_key: &p256_leaf,
        gen_time: b"20210615120000Z",
        digest: &digest,
        leaf_eku_critical: true,
        leaf_include_eku: true,
        leaf_is_ca: false,
        not_before: b"20200101000000Z",
        not_after: b"20220101000000Z",
    });
    let store = TsaTrustStore::production()
        .with_extra_root_der(&root_der)
        .unwrap();
    let v256 = verify_rfc3161_token(&tok_p256, Some(&digest), &store).expect("archival P-256");
    assert!(!v256.pq_protected);
    assert!(!v256.used_test_root);

    // 2. P-384 TSA token verifies with custom store
    let p384_root = EcdsaTestKey::P384(P384SigningKey::from_slice(&[0x33u8; 48]).unwrap());
    let p384_leaf = EcdsaTestKey::P384(P384SigningKey::from_slice(&[0x44u8; 48]).unwrap());
    let (root384_der, tok_p384) = build_ecdsa_tsa_token(&EcdsaTsaSpec {
        root_key: &p384_root,
        leaf_key: &p384_leaf,
        gen_time: b"20240229000000Z",
        digest: &digest,
        leaf_eku_critical: true,
        leaf_include_eku: true,
        leaf_is_ca: false,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
    });
    let store384 = TsaTrustStore::production()
        .with_extra_root_der(&root384_der)
        .unwrap();
    let v384 = verify_rfc3161_token(&tok_p384, Some(&digest), &store384).expect("P-384 verify");
    assert_eq!(v384.gen_time_iso, "2024-02-29T00:00:00Z");

    // 3. genTime outside leaf validity fails closed (CertificateExpired)
    let (root_exp, tok_exp) = build_ecdsa_tsa_token(&EcdsaTsaSpec {
        root_key: &p256_root,
        leaf_key: &p256_leaf,
        gen_time: b"20230615120000Z",
        digest: &digest,
        leaf_eku_critical: true,
        leaf_include_eku: true,
        leaf_is_ca: false,
        not_before: b"20200101000000Z",
        not_after: b"20220101000000Z",
    });
    let store_exp = TsaTrustStore::production()
        .with_extra_root_der(&root_exp)
        .unwrap();
    assert!(matches!(
        verify_rfc3161_token(&tok_exp, Some(&digest), &store_exp),
        Err(AttestError::CertificateExpired)
    ));

    // 4. Non-critical EKU rejected (RFC 3161 §2.3)
    let (r_nc, tok_nc) = build_ecdsa_tsa_token(&EcdsaTsaSpec {
        root_key: &p256_root,
        leaf_key: &p256_leaf,
        gen_time: b"20240101000000Z",
        digest: &digest,
        leaf_eku_critical: false,
        leaf_include_eku: true,
        leaf_is_ca: false,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
    });
    let s_nc = TsaTrustStore::production()
        .with_extra_root_der(&r_nc)
        .unwrap();
    assert!(verify_rfc3161_token(&tok_nc, Some(&digest), &s_nc).is_err());

    // 5. Missing EKU rejected
    let (r_noeku, tok_noeku) = build_ecdsa_tsa_token(&EcdsaTsaSpec {
        root_key: &p256_root,
        leaf_key: &p256_leaf,
        gen_time: b"20240101000000Z",
        digest: &digest,
        leaf_eku_critical: true,
        leaf_include_eku: false,
        leaf_is_ca: false,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
    });
    let s_noeku = TsaTrustStore::production()
        .with_extra_root_der(&r_noeku)
        .unwrap();
    assert!(verify_rfc3161_token(&tok_noeku, Some(&digest), &s_noeku).is_err());

    // 6. Leaf with cA=TRUE rejected
    let (r_ca, tok_ca) = build_ecdsa_tsa_token(&EcdsaTsaSpec {
        root_key: &p256_root,
        leaf_key: &p256_leaf,
        gen_time: b"20240101000000Z",
        digest: &digest,
        leaf_eku_critical: true,
        leaf_include_eku: true,
        leaf_is_ca: true,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
    });
    let s_ca = TsaTrustStore::production()
        .with_extra_root_der(&r_ca)
        .unwrap();
    assert!(verify_rfc3161_token(&tok_ca, Some(&digest), &s_ca).is_err());

    // 7. Untrusted root rejected even under TrustStore::with_test_roots()
    let test_store = TsaTrustStore::for_policy(true);
    assert!(matches!(
        verify_rfc3161_token(&tok_p256, Some(&digest), &test_store),
        Err(AttestError::UntrustedRoot(_))
    ));
}

#[test]
fn test_tampered_tokens_and_malformed_der_fail_closed_without_panics() {
    let digest = [0x55u8; 32];
    let gen_ms = 1_700_000_000_000u64;
    let tok = build_test_tsa_token_mldsa65(&digest, gen_ms);
    let store = TsaTrustStore::for_policy(true);

    // Flipping any single byte across regions of the token must never succeed or panic
    for stride in (0..tok.len()).step_by(37) {
        let mut mutated = tok.clone();
        mutated[stride] ^= 0xff;
        assert!(
            verify_rfc3161_token(&mutated, Some(&digest), &store).is_err(),
            "Mutated byte at offset {stride} unexpectedly verified"
        );
    }

    // Trailing byte rejected
    let mut with_trailing = tok.clone();
    with_trailing.push(0x00);
    assert!(verify_rfc3161_token(&with_trailing, Some(&digest), &store).is_err());

    // Truncations rejected cleanly without panic
    for len in [0, 1, 2, 10, 100, tok.len() - 1] {
        assert!(verify_rfc3161_token(&tok[..len], Some(&digest), &store).is_err());
    }

    // Indefinite DER length rejected
    assert!(extract_timestamp_token_from_resp(&[0x30, 0x80, 0x00, 0x00]).is_err());

    // PKIStatus rejection in TimeStampResp (outer header is 4B: 30 82 hi lo, then 30 03 02 01 00)
    let mut resp = build_test_tsa_response_mldsa65(&digest, gen_ms);
    assert_eq!(&resp[4..9], &[0x30, 0x03, 0x02, 0x01, 0x00]);
    resp[8] = 0x02;
    assert!(extract_timestamp_token_from_resp(&resp).is_err());

    // Request builder always 59 bytes
    assert_eq!(build_tsa_request_sha256(&digest).len(), 59);

    // TrustStore rejects unsupported time token types cleanly
    let ts = TrustStore::with_test_roots();
    let err_rt = ts
        .verify_time_bounds(&TimeBoundsInput {
            capture_start_unix_ms: gen_ms,
            t_min_token_type: 2,
            t_min_time_token: b"anything",
            t_max_receipt: None,
            expected_t_max_digest: None,
        })
        .unwrap_err();
    assert!(matches!(err_rt, AttestError::InvalidTimeToken(_)));

    let err_rekor = ts
        .verify_time_bounds(&TimeBoundsInput {
            capture_start_unix_ms: gen_ms,
            t_min_token_type: 1,
            t_min_time_token: &tok,
            t_max_receipt: Some(&TMaxReceipt::new(2, vec![1, 2, 3])),
            expected_t_max_digest: Some(&digest),
        })
        .unwrap_err();
    assert!(matches!(err_rekor, AttestError::TimeBoundsViolation(_)));

    // Unused helper check: test_tsa_root_cert_der parses cleanly
    assert!(!test_tsa_root_cert_der().is_empty());
}

#[test]
fn test_audit_regressions_x509_chain_pss_mldsa_and_cms() {
    use der::Encode;
    use spki::AlgorithmIdentifierOwned;
    use x509_cert::Certificate;

    let digest = [0x44u8; 32];
    let p256_root = EcdsaTestKey::P256(P256SigningKey::from_slice(&[0x15u8; 32]).unwrap());
    let p256_mid = EcdsaTestKey::P256(P256SigningKey::from_slice(&[0x25u8; 32]).unwrap());
    let p256_leaf = EcdsaTestKey::P256(P256SigningKey::from_slice(&[0x35u8; 32]).unwrap());

    // Build a helper for CMS SignedData given leaf_cert + extra_certs + custom tst_info
    let build_cms_for_certs = |leaf_cert: &[u8],
                               extra_certs: &[Vec<u8>],
                               tst_der: &[u8],
                               leaf_key: &EcdsaTestKey,
                               leaf_issuer: &str,
                               leaf_serial: u8|
     -> Vec<u8> {
        let hash_oid = OID_SHA256;
        let md_bytes = Sha256::digest(tst_der).to_vec();
        let ct_tst = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4")
            .to_der()
            .unwrap();
        let attr_ct = {
            let mut b = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3")
                .to_der()
                .unwrap();
            b.extend_from_slice(&der_tlv(0x31, &ct_tst));
            der_seq(&b)
        };
        let attr_md = {
            let mut b = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4")
                .to_der()
                .unwrap();
            b.extend_from_slice(&der_tlv(0x31, &der_tlv(0x04, &md_bytes)));
            der_seq(&b)
        };
        let cert_hash: [u8; 32] = Sha256::digest(leaf_cert).into();
        let ess_id = der_seq(&der_tlv(0x04, &cert_hash));
        let attr_sc2 = {
            let mut b = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47")
                .to_der()
                .unwrap();
            b.extend_from_slice(&der_tlv(0x31, &der_seq(&der_seq(&ess_id))));
            der_seq(&b)
        };
        let attrs_set = der_set_sorted(vec![attr_ct, attr_md, attr_sc2]);
        let mut attrs_imp = attrs_set.clone();
        attrs_imp[0] = 0xa0;
        let sig = leaf_key.sign_der(&attrs_set);
        let sid = {
            let mut b = der_cn(leaf_issuer);
            b.extend_from_slice(&[0x02, 0x01, leaf_serial]);
            der_seq(&b)
        };
        let si = {
            let mut b = vec![0x02, 0x01, 0x01];
            b.extend_from_slice(&sid);
            b.extend_from_slice(&der_alg_null(&hash_oid));
            b.extend_from_slice(&attrs_imp);
            b.extend_from_slice(&leaf_key.sig_alg_der());
            b.extend_from_slice(&der_tlv(0x04, &sig));
            der_seq(&b)
        };
        let mut all_certs = vec![leaf_cert.to_vec()];
        all_certs.extend_from_slice(extra_certs);
        let mut certs = der_set_sorted(all_certs);
        certs[0] = 0xa0;
        let encap = {
            let mut b = ct_tst;
            b.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x04, tst_der)));
            der_seq(&b)
        };
        let sd = {
            let mut b = vec![0x02, 0x01, 0x03];
            b.extend_from_slice(&der_set_sorted(vec![der_alg_null(&hash_oid)]));
            b.extend_from_slice(&encap);
            b.extend_from_slice(&certs);
            b.extend_from_slice(&der_set_sorted(vec![si]));
            der_seq(&b)
        };
        let mut ci = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2")
            .to_der()
            .unwrap();
        ci.extend_from_slice(&der_tlv(0xa0, &sd));
        der_seq(&ci)
    };

    let build_basic_tst = |extra_tail: &[u8]| -> Vec<u8> {
        let policy_der = const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.55555.1.2")
            .to_der()
            .unwrap();
        let mut mi = der_alg_null(&OID_SHA256);
        mi.extend_from_slice(&der_tlv(0x04, &digest));
        let mut tst = vec![0x02, 0x01, 0x01];
        tst.extend_from_slice(&policy_der);
        tst.extend_from_slice(&der_seq(&mi));
        tst.extend_from_slice(&[0x02, 0x01, 0x07]);
        tst.extend_from_slice(&der_tlv(0x18, b"20240601000000Z"));
        tst.extend_from_slice(extra_tail);
        der_seq(&tst)
    };

    // 1. HIGH-2: Forged root-copy intermediate cannot bypass expired real root
    let expired_real_root = build_ecdsa_cert(&EcdsaCertParams {
        serial: 1,
        issuer: "Expired Root",
        subject: "Expired Root",
        subject_key: &p256_root,
        issuer_key: &p256_root,
        not_before: b"20180101000000Z",
        not_after: b"20200101000000Z",
        exts: &[
            der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[0x01, 0x01, 0xff])),
            der_ext(&OID_KEY_USAGE, true, &[0x03, 0x02, 0x02, 0x04]),
        ],
    });
    let forged_fake_root = build_ecdsa_cert(&EcdsaCertParams {
        serial: 99,
        issuer: "Expired Root",
        subject: "Expired Root",
        subject_key: &p256_root,
        issuer_key: &p256_mid, // arbitrary bogus signature
        not_before: b"20180101000000Z",
        not_after: b"20350101000000Z",
        exts: &[
            der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[0x01, 0x01, 0xff])),
            der_ext(&OID_KEY_USAGE, true, &[0x03, 0x02, 0x02, 0x04]),
        ],
    });
    let leaf_under_expired = build_ecdsa_cert(&EcdsaCertParams {
        serial: 2,
        issuer: "Expired Root",
        subject: "Leaf",
        subject_key: &p256_leaf,
        issuer_key: &p256_root,
        not_before: b"20230101000000Z",
        not_after: b"20260101000000Z",
        exts: &[
            der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[])),
            der_ext(&OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]),
            der_ext(
                &OID_EXTENDED_KEY_USAGE,
                true,
                &der_seq(&OID_KP_TIME_STAMPING.to_der().unwrap()),
            ),
        ],
    });
    let tok_high2 = build_cms_for_certs(
        &leaf_under_expired,
        &[forged_fake_root],
        &build_basic_tst(&[]),
        &p256_leaf,
        "Expired Root",
        2,
    );
    let store_exp_root = TsaTrustStore::production()
        .with_extra_root_der(&expired_real_root)
        .unwrap();
    assert!(matches!(
        verify_rfc3161_token(&tok_high2, Some(&digest), &store_exp_root),
        Err(AttestError::UntrustedRoot(_))
    ));

    // 2. HIGH-3: Unrecognized critical extension, duplicate extension, intermediate TLS-only EKU rejected;
    //    anyExtendedKeyUsage accepted
    let valid_root = build_ecdsa_cert(&EcdsaCertParams {
        serial: 1,
        issuer: "Valid Root",
        subject: "Valid Root",
        subject_key: &p256_root,
        issuer_key: &p256_root,
        not_before: b"20200101000000Z",
        not_after: b"20350101000000Z",
        exts: &[
            der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[0x01, 0x01, 0xff])),
            der_ext(&OID_KEY_USAGE, true, &[0x03, 0x02, 0x02, 0x04]),
        ],
    });
    let store_valid = TsaTrustStore::production()
        .with_extra_root_der(&valid_root)
        .unwrap();
    let unknown_crit_oid = const_oid::ObjectIdentifier::new_unwrap("2.5.29.30"); // NameConstraints
    let leaf_unknown_crit = build_ecdsa_cert(&EcdsaCertParams {
        serial: 3,
        issuer: "Valid Root",
        subject: "Crit Leaf",
        subject_key: &p256_leaf,
        issuer_key: &p256_root,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
        exts: &[
            der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[])),
            der_ext(&OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80]),
            der_ext(
                &OID_EXTENDED_KEY_USAGE,
                true,
                &der_seq(&OID_KP_TIME_STAMPING.to_der().unwrap()),
            ),
            der_ext(&unknown_crit_oid, true, &der_seq(&[])),
        ],
    });
    let tok_crit = build_cms_for_certs(
        &leaf_unknown_crit,
        &[],
        &build_basic_tst(&[]),
        &p256_leaf,
        "Valid Root",
        3,
    );
    assert!(matches!(
        verify_rfc3161_token(&tok_crit, Some(&digest), &store_valid),
        Err(AttestError::InvalidCertificate(_))
    ));

    // Intermediate missing KeyUsage -> rejected
    let mid_no_ku = build_ecdsa_cert(&EcdsaCertParams {
        serial: 4,
        issuer: "Valid Root",
        subject: "Mid No KU",
        subject_key: &p256_mid,
        issuer_key: &p256_root,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
        exts: &[der_ext(
            &OID_BASIC_CONSTRAINTS,
            true,
            &der_seq(&[0x01, 0x01, 0xff]),
        )],
    });
    let leaf_under_mid_noku = build_ecdsa_cert(&EcdsaCertParams {
        serial: 5,
        issuer: "Mid No KU",
        subject: "Leaf",
        subject_key: &p256_leaf,
        issuer_key: &p256_mid,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
        exts: &[
            der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[])),
            der_ext(
                &OID_EXTENDED_KEY_USAGE,
                true,
                &der_seq(&OID_KP_TIME_STAMPING.to_der().unwrap()),
            ),
        ],
    });
    let tok_noku = build_cms_for_certs(
        &leaf_under_mid_noku,
        &[mid_no_ku],
        &build_basic_tst(&[]),
        &p256_leaf,
        "Mid No KU",
        5,
    );
    assert!(verify_rfc3161_token(&tok_noku, Some(&digest), &store_valid).is_err());

    // Intermediate restricted to id-kp-serverAuth -> rejected; anyExtendedKeyUsage -> accepted
    let tls_eku = const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
    let mid_tls = build_ecdsa_cert(&EcdsaCertParams {
        serial: 6,
        issuer: "Valid Root",
        subject: "Mid EKU",
        subject_key: &p256_mid,
        issuer_key: &p256_root,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
        exts: &[
            der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[0x01, 0x01, 0xff])),
            der_ext(&OID_KEY_USAGE, true, &[0x03, 0x02, 0x02, 0x04]),
            der_ext(
                &OID_EXTENDED_KEY_USAGE,
                false,
                &der_seq(&tls_eku.to_der().unwrap()),
            ),
        ],
    });
    let mid_any_eku = build_ecdsa_cert(&EcdsaCertParams {
        serial: 7,
        issuer: "Valid Root",
        subject: "Mid EKU",
        subject_key: &p256_mid,
        issuer_key: &p256_root,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
        exts: &[
            der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[0x01, 0x01, 0xff])),
            der_ext(&OID_KEY_USAGE, true, &[0x03, 0x02, 0x02, 0x04]),
            der_ext(
                &OID_EXTENDED_KEY_USAGE,
                false,
                &der_seq(&OID_ANY_EXTENDED_KEY_USAGE.to_der().unwrap()),
            ),
        ],
    });
    let leaf_under_mid_eku = build_ecdsa_cert(&EcdsaCertParams {
        serial: 8,
        issuer: "Mid EKU",
        subject: "Leaf",
        subject_key: &p256_leaf,
        issuer_key: &p256_mid,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
        exts: &[
            der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[])),
            der_ext(
                &OID_EXTENDED_KEY_USAGE,
                true,
                &der_seq(&OID_KP_TIME_STAMPING.to_der().unwrap()),
            ),
        ],
    });
    let tok_mid_tls = build_cms_for_certs(
        &leaf_under_mid_eku,
        &[mid_tls],
        &build_basic_tst(&[]),
        &p256_leaf,
        "Mid EKU",
        8,
    );
    assert!(verify_rfc3161_token(&tok_mid_tls, Some(&digest), &store_valid).is_err());

    // 3. MEDIUM-7: Cross-signed intermediate backtracking (unbundled root first, bundled root second)
    let other_root_key = EcdsaTestKey::P256(P256SigningKey::from_slice(&[0x91u8; 32]).unwrap());
    let mid_cross_unbundled = build_ecdsa_cert(&EcdsaCertParams {
        serial: 9,
        issuer: "Unbundled Cross Root",
        subject: "Mid EKU",
        subject_key: &p256_mid,
        issuer_key: &other_root_key,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
        exts: &[
            der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[0x01, 0x01, 0xff])),
            der_ext(&OID_KEY_USAGE, true, &[0x03, 0x02, 0x02, 0x04]),
        ],
    });
    let tok_cross = build_cms_for_certs(
        &leaf_under_mid_eku,
        &[mid_cross_unbundled, mid_any_eku],
        &build_basic_tst(&[]),
        &p256_leaf,
        "Mid EKU",
        8,
    );
    verify_rfc3161_token(&tok_cross, Some(&digest), &store_valid)
        .expect("backtracking DFS must skip unbundled cross-signed path and verify bundled path");

    // 4. MEDIUM-2: critical TSTInfo extension & invalid ordering fail closed
    let good_leaf = build_ecdsa_cert(&EcdsaCertParams {
        serial: 10,
        issuer: "Valid Root",
        subject: "Good Leaf",
        subject_key: &p256_leaf,
        issuer_key: &p256_root,
        not_before: b"20200101000000Z",
        not_after: b"20300101000000Z",
        exts: &[
            der_ext(&OID_BASIC_CONSTRAINTS, true, &der_seq(&[])),
            der_ext(
                &OID_EXTENDED_KEY_USAGE,
                true,
                &der_seq(&OID_KP_TIME_STAMPING.to_der().unwrap()),
            ),
        ],
    });
    let crit_tst_ext = der_tlv(0xa1, &der_ext(&unknown_crit_oid, true, &[0x05, 0x00]));
    let tok_crit_tst = build_cms_for_certs(
        &good_leaf,
        &[],
        &build_basic_tst(&crit_tst_ext),
        &p256_leaf,
        "Valid Root",
        10,
    );
    assert!(matches!(
        verify_rfc3161_token(&tok_crit_tst, Some(&digest), &store_valid),
        Err(AttestError::InvalidTimeToken(_))
    ));

    // Non-canonical ordering BOOLEAN (0x01 instead of 0xff) rejected
    let tok_bad_ord = build_cms_for_certs(
        &good_leaf,
        &[],
        &build_basic_tst(&[0x01, 0x01, 0x01]),
        &p256_leaf,
        "Valid Root",
        10,
    );
    assert!(matches!(
        verify_rfc3161_token(&tok_bad_ord, Some(&digest), &store_valid),
        Err(AttestError::InvalidTimeToken(_))
    ));

    // 5. MEDIUM-3: ML-DSA with non-absent AlgorithmIdentifier.parameters fails closed
    use der::Decode;
    let mldsa_root_cert = Certificate::from_der(&test_tsa_root_cert_der()).unwrap();
    let mut bad_sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ML_DSA_65,
        parameters: Some(der::Any::from_der(&[0x05, 0x00]).unwrap()),
    };
    let res_mldsa_params = verify_signature_with_spki(
        b"msg",
        &bad_sig_alg,
        &[0u8; 3309],
        &mldsa_root_cert.tbs_certificate.subject_public_key_info,
        None,
    );
    assert!(matches!(
        res_mldsa_params,
        Err(AttestError::InvalidCertificate(_))
    ));
    bad_sig_alg.parameters = None;

    // 6. MEDIUM-1: RSASSA-PSS without parameters rejected; PSS SPKI rejected for PKCS#1 v1.5
    let mut pss_spki = mldsa_root_cert
        .tbs_certificate
        .subject_public_key_info
        .clone();
    pss_spki.algorithm = AlgorithmIdentifierOwned {
        oid: OID_RSASSA_PSS,
        parameters: None,
    };
    let pkcs1_alg = AlgorithmIdentifierOwned {
        oid: OID_SHA256_WITH_RSA,
        parameters: None,
    };
    assert!(matches!(
        verify_signature_with_spki(b"msg", &pkcs1_alg, &[0u8; 256], &pss_spki, None),
        Err(AttestError::InvalidCertificate(_))
    ));
    let pss_no_params_alg = AlgorithmIdentifierOwned {
        oid: OID_RSASSA_PSS,
        parameters: None,
    };
    let rsa_spki = Certificate::from_der(include_bytes!(
        "../roots/microsoft_identity_verification_root_ca_2020.der"
    ))
    .unwrap()
    .tbs_certificate
    .subject_public_key_info;
    assert!(matches!(
        verify_signature_with_spki(
            b"msg",
            &pss_no_params_alg,
            &[0u8; 512],
            &rsa_spki,
            Some(esper_attest::x509::HashAlg::Sha256),
        ),
        Err(AttestError::InvalidCertificate(_))
    ));

    // Also test explicit valid RSASSA-PSS signature mismatch fails signature check (not parameter check)
    let mut mgf1_sha256 = OID_SHA256.to_der().unwrap();
    mgf1_sha256.extend_from_slice(&[0x05, 0x00]);
    let mgf1_alg = {
        let mut b = esper_attest::x509::OID_MGF1.to_der().unwrap();
        b.extend_from_slice(&der_seq(&mgf1_sha256));
        der_seq(&b)
    };
    let sha256_alg_der = der_alg_null(&OID_SHA256);
    let mut pss_params_body = der_tlv(0xa0, &sha256_alg_der);
    pss_params_body.extend_from_slice(&der_tlv(0xa1, &mgf1_alg));
    pss_params_body.extend_from_slice(&der_tlv(0xa2, &[0x02, 0x01, 0x20])); // saltLen = 32
    let pss_params_der = der_seq(&pss_params_body);
    let valid_pss_alg = AlgorithmIdentifierOwned {
        oid: OID_RSASSA_PSS,
        parameters: Some(der::Any::from_der(&pss_params_der).unwrap()),
    };
    // Passes parameter parsing + fails only because signature bytes are dummy zeros
    let pss_err = verify_signature_with_spki(
        b"msg",
        &valid_pss_alg,
        &[0u8; 512],
        &rsa_spki,
        Some(esper_attest::x509::HashAlg::Sha256),
    )
    .unwrap_err()
    .to_string();
    assert!(
        pss_err.contains("RSA-PSS SHA-256 signature invalid"),
        "Expected signature mismatch after valid PSS params, got: {pss_err}"
    );
}
