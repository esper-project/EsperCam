//! Embedded production WebPKI RFC 3161 TSA root trust anchors and
//! deterministic ML-DSA-65 Test TSA PKI (permitted only under `allow_test_roots = true`).

use crate::error::AttestError;
use crate::x509::{
    unix_ms_to_generalized_time_der, OID_BASIC_CONSTRAINTS, OID_EXTENDED_KEY_USAGE, OID_KEY_USAGE,
    OID_KP_TIME_STAMPING, OID_ML_DSA_65, OID_SHA256, OID_SHA512,
};
use der::zeroize::Zeroize as _;
use der::{Decode, Encode};
use ml_dsa::signature::Signer as _;
use ml_dsa::{Keypair as _, MlDsa65, Seed as MlDsaSeed, SigningKey as MlDsaSigningKey};
use sha2::{Digest, Sha256, Sha512};
use x509_cert::Certificate;

const PROD_ROOT_DERS: &[&[u8]] = &[
    include_bytes!("../roots/microsoft_identity_verification_root_ca_2020.der"),
    include_bytes!("../roots/usertrust_rsa_ca.der"),
    include_bytes!("../roots/aaa_certificate_services.der"),
    include_bytes!("../roots/digicert_assured_id_root_ca.der"),
    include_bytes!("../roots/digicert_trusted_root_g4.der"),
    include_bytes!("../roots/digicert_global_root_g2.der"),
    include_bytes!("../roots/digicert_global_root_g3.der"),
    include_bytes!("../roots/globalsign_root_ca.der"),
    include_bytes!("../roots/globalsign_root_r46.der"),
    include_bytes!("../roots/apple_root_ca.der"),
    include_bytes!("../roots/dfn_verein_community_root_ca_2022.der"),
];

/// Curated offline RFC 3161 TSA trust store.
#[derive(Debug, Clone)]
pub struct TsaTrustStore {
    production_roots: Vec<Certificate>,
    extra_roots: Vec<Certificate>,
    test_root: Option<Certificate>,
}

impl TsaTrustStore {
    /// Creates a production TSA trust store with embedded WebPKI TSA roots only.
    pub fn production() -> Self {
        let mut production_roots = Vec::with_capacity(PROD_ROOT_DERS.len());
        for raw in PROD_ROOT_DERS {
            if let Ok(cert) = Certificate::from_der(raw) {
                production_roots.push(cert);
            }
        }
        Self {
            production_roots,
            extra_roots: Vec::new(),
            test_root: None,
        }
    }

    /// Creates a TSA trust store for the requested policy (`allow_test_roots`).
    pub fn for_policy(allow_test_roots: bool) -> Self {
        let mut store = Self::production();
        if allow_test_roots {
            store.test_root = Certificate::from_der(&test_tsa_root_cert_der()).ok();
        }
        store
    }

    /// Adds a custom trusted root CA certificate in DER format.
    pub fn with_extra_root_der(mut self, cert_der: &[u8]) -> Result<Self, AttestError> {
        let cert = Certificate::from_der(cert_der).map_err(|e| {
            AttestError::InvalidCertificate(format!("Malformed extra TSA root DER: {e}"))
        })?;
        self.extra_roots.push(cert);
        Ok(self)
    }

    /// Adds one or more custom trusted root CA certificates from PEM or DER bytes.
    pub fn with_extra_root_bytes(mut self, bytes: &[u8]) -> Result<Self, AttestError> {
        if let Ok(text) = std::str::from_utf8(bytes) {
            if text.contains("-----BEGIN CERTIFICATE-----") {
                let mut added = 0usize;
                for block in text.split("-----END CERTIFICATE-----") {
                    if let Some(start) = block.find("-----BEGIN CERTIFICATE-----") {
                        let pem_str = format!("{}-----END CERTIFICATE-----\n", &block[start..]);
                        let (_, der_bytes) =
                            der::pem::decode_vec(pem_str.as_bytes()).map_err(|e| {
                                AttestError::InvalidCertificate(format!(
                                    "Invalid PEM TSA root certificate: {e}"
                                ))
                            })?;
                        self = self.with_extra_root_der(&der_bytes)?;
                        added += 1;
                    }
                }
                if added == 0 {
                    return Err(AttestError::InvalidCertificate(
                        "No PEM CERTIFICATE blocks found".into(),
                    ));
                }
                return Ok(self);
            }
        }
        self.with_extra_root_der(bytes)
    }

    /// Returns `(cert, is_test_root)` tuples for chain verification.
    pub fn roots_with_kind(&self) -> Vec<(&Certificate, bool)> {
        let mut out = Vec::with_capacity(
            self.production_roots.len()
                + self.extra_roots.len()
                + usize::from(self.test_root.is_some()),
        );
        for c in &self.production_roots {
            out.push((c, false));
        }
        for c in &self.extra_roots {
            out.push((c, false));
        }
        if let Some(ref test) = self.test_root {
            out.push((test, true));
        }
        out
    }
}

// ==============================================================================
// Deterministic RFC 9881 / RFC 9882 ML-DSA-65 Test TSA PKI
// ==============================================================================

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
    body.push(0x00); // unused bits = 0
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_integer_u64(val: u64) -> Vec<u8> {
    let be = val.to_be_bytes();
    let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(7);
    let slice = &be[first_nonzero..];
    let mut body = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(slice);
    der_tlv(0x02, &body)
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let oid_cn = [0x06, 0x03, 0x55, 0x04, 0x03]; // 2.5.4.3
    let val = der_tlv(0x0c, cn.as_bytes()); // UTF8String
    let mut atv = Vec::new();
    atv.extend_from_slice(&oid_cn);
    atv.extend_from_slice(&val);
    let rdn = der_tlv(0x31, &der_seq(&atv));
    der_seq(&rdn)
}

fn der_alg_id_no_params(oid: &const_oid::ObjectIdentifier) -> Vec<u8> {
    let oid_der = oid.to_der().unwrap_or_default();
    der_seq(&oid_der)
}

fn der_alg_id_null(oid: &const_oid::ObjectIdentifier) -> Vec<u8> {
    let mut body = oid.to_der().unwrap_or_default();
    body.extend_from_slice(&[0x05, 0x00]);
    der_seq(&body)
}

fn der_extension(oid: &const_oid::ObjectIdentifier, critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut body = oid.to_der().unwrap_or_default();
    if critical {
        body.extend_from_slice(&[0x01, 0x01, 0xff]);
    }
    body.extend_from_slice(&der_tlv(0x04, value_der));
    der_seq(&body)
}

fn mldsa65_sign_deterministic(seed: &[u8; 32], message: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut seed_buf = MlDsaSeed::default();
    seed_buf.as_mut_slice().copy_from_slice(seed);
    let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_buf);
    seed_buf.as_mut_slice().zeroize();
    let pk = sk.verifying_key().encode().to_vec();
    let sig = sk.sign(message).encode().to_vec();
    (pk, sig)
}

fn mldsa65_pubkey_deterministic(seed: &[u8; 32]) -> Vec<u8> {
    let mut seed_buf = MlDsaSeed::default();
    seed_buf.as_mut_slice().copy_from_slice(seed);
    let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed_buf);
    seed_buf.as_mut_slice().zeroize();
    sk.verifying_key().encode().to_vec()
}

fn test_tsa_root_seed() -> [u8; 32] {
    Sha256::digest(b"ESPER-TEST-TSA-ROOT-MLDSA65-V1").into()
}

fn test_tsa_signer_seed() -> [u8; 32] {
    Sha256::digest(b"ESPER-TEST-TSA-SIGNER-MLDSA65-V1").into()
}

const TEST_ROOT_CN: &str = "Esper Test TSA Root CA (ML-DSA-65)";
const TEST_SIGNER_CN: &str = "Esper Test TSA Signer (ML-DSA-65)";

fn build_x509_cert_mldsa65(
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pk: &[u8],
    extensions: &[Vec<u8>],
    signing_seed: &[u8; 32],
) -> Vec<u8> {
    let mut tbs = Vec::new();
    // version [0] EXPLICIT INTEGER 2 (v3)
    tbs.extend_from_slice(&der_tlv(0xa0, &[0x02, 0x01, 0x02]));
    // serialNumber
    tbs.extend_from_slice(&der_integer_u64(serial));
    // signature AlgorithmIdentifier (id-ml-dsa-65)
    let sig_alg = der_alg_id_no_params(&OID_ML_DSA_65);
    tbs.extend_from_slice(&sig_alg);
    // issuer
    tbs.extend_from_slice(&der_cn_name(issuer_cn));
    // validity: 2020-01-01T00:00:00Z .. 2040-01-01T00:00:00Z
    let mut val_body = Vec::new();
    val_body.extend_from_slice(&der_tlv(0x18, b"20200101000000Z"));
    val_body.extend_from_slice(&der_tlv(0x18, b"20400101000000Z"));
    tbs.extend_from_slice(&der_seq(&val_body));
    // subject
    tbs.extend_from_slice(&der_cn_name(subject_cn));
    // subjectPublicKeyInfo
    let mut spki_body = Vec::new();
    spki_body.extend_from_slice(&sig_alg);
    spki_body.extend_from_slice(&der_bit_string(subject_pk));
    tbs.extend_from_slice(&der_seq(&spki_body));
    // extensions [3] EXPLICIT SEQUENCE
    let mut ext_seq_body = Vec::new();
    for ext in extensions {
        ext_seq_body.extend_from_slice(ext);
    }
    tbs.extend_from_slice(&der_tlv(0xa3, &der_seq(&ext_seq_body)));

    let tbs_der = der_seq(&tbs);
    let (_, sig) = mldsa65_sign_deterministic(signing_seed, &tbs_der);

    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs_der);
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&der_bit_string(&sig));
    der_seq(&cert_body)
}

/// Returns the deterministic DER-encoded Esper Test TSA Root CA certificate (ML-DSA-65).
pub fn test_tsa_root_cert_der() -> Vec<u8> {
    let root_seed = test_tsa_root_seed();
    let root_pk = mldsa65_pubkey_deterministic(&root_seed);

    let bc_val = der_seq(&[0x01, 0x01, 0xff]); // BasicConstraints { cA = TRUE }
    let ku_val = [0x03, 0x02, 0x02, 0x04]; // KeyUsage BIT STRING: bit 5 = keyCertSign (0x04, 2 unused)

    build_x509_cert_mldsa65(
        1,
        TEST_ROOT_CN,
        TEST_ROOT_CN,
        &root_pk,
        &[
            der_extension(&OID_BASIC_CONSTRAINTS, true, &bc_val),
            der_extension(&OID_KEY_USAGE, true, &ku_val),
        ],
        &root_seed,
    )
}

/// Returns the deterministic DER-encoded Esper Test TSA Signer certificate (ML-DSA-65).
pub fn test_tsa_signer_cert_der() -> Vec<u8> {
    let root_seed = test_tsa_root_seed();
    let signer_seed = test_tsa_signer_seed();
    let signer_pk = mldsa65_pubkey_deterministic(&signer_seed);

    let bc_val = der_seq(&[]); // BasicConstraints { cA = FALSE }
    let ku_val = [0x03, 0x02, 0x07, 0x80]; // digitalSignature (bit 0)
    let eku_val = der_seq(&OID_KP_TIME_STAMPING.to_der().unwrap_or_default());

    build_x509_cert_mldsa65(
        2,
        TEST_ROOT_CN,
        TEST_SIGNER_CN,
        &signer_pk,
        &[
            der_extension(&OID_BASIC_CONSTRAINTS, true, &bc_val),
            der_extension(&OID_KEY_USAGE, true, &ku_val),
            der_extension(&OID_EXTENDED_KEY_USAGE, true, &eku_val),
        ],
        &root_seed,
    )
}

/// Builds a deterministic, standards-compliant RFC 3161 + RFC 9881/9882 CMS `TimeStampToken`
/// (`ContentInfo`) signed by the Esper Test TSA Signer (`ML-DSA-65`).
///
/// Only trusted when `allow_test_roots = true`.
pub fn build_test_tsa_token_mldsa65(digest: &[u8; 32], gen_time_unix_ms: u64) -> Vec<u8> {
    let signer_cert_der = test_tsa_signer_cert_der();
    let signer_seed = test_tsa_signer_seed();

    // 1. Build TSTInfo
    let oid_test_policy = const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.55555.1.1")
        .to_der()
        .unwrap_or_default();
    let sha256_alg = der_alg_id_null(&OID_SHA256);
    let mut imprint_body = sha256_alg;
    imprint_body.extend_from_slice(&der_tlv(0x04, digest));
    let msg_imprint = der_seq(&imprint_body);

    let mut tst_body = Vec::new();
    tst_body.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
    tst_body.extend_from_slice(&oid_test_policy); // policy
    tst_body.extend_from_slice(&msg_imprint); // messageImprint
    tst_body.extend_from_slice(&der_integer_u64(1)); // serialNumber = 1
    tst_body.extend_from_slice(&unix_ms_to_generalized_time_der(gen_time_unix_ms)); // genTime
    let tst_info_der = der_seq(&tst_body);

    // 2. Build SignedAttrs (contentType, messageDigest(SHA-512), signingCertificateV2)
    let oid_ct_tstinfo = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4")
        .to_der()
        .unwrap();
    let oid_content_type = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3")
        .to_der()
        .unwrap();
    let oid_message_digest = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4")
        .to_der()
        .unwrap();
    let oid_signing_cert_v2 = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47")
        .to_der()
        .unwrap();

    let attr_ct = {
        let mut b = oid_content_type;
        b.extend_from_slice(&der_tlv(0x31, &oid_ct_tstinfo));
        der_seq(&b)
    };

    let tst_sha512: [u8; 64] = Sha512::digest(&tst_info_der).into();
    let attr_md = {
        let mut b = oid_message_digest;
        b.extend_from_slice(&der_tlv(0x31, &der_tlv(0x04, &tst_sha512)));
        der_seq(&b)
    };

    let cert_sha256: [u8; 32] = Sha256::digest(&signer_cert_der).into();
    let issuer_serial = {
        let gen_name_dir = der_tlv(0xa4, &der_cn_name(TEST_ROOT_CN));
        let gen_names = der_seq(&gen_name_dir);
        let mut is_body = gen_names;
        is_body.extend_from_slice(&der_integer_u64(2));
        der_seq(&is_body)
    };
    let ess_cert_id_v2 = {
        // hashAlgorithm DEFAULT SHA-256 omitted per RFC 5035 §4 DER
        let mut body = der_tlv(0x04, &cert_sha256);
        body.extend_from_slice(&issuer_serial);
        der_seq(&body)
    };
    let signing_cert_v2_val = der_seq(&der_seq(&ess_cert_id_v2));
    let attr_sc2 = {
        let mut b = oid_signing_cert_v2;
        b.extend_from_slice(&der_tlv(0x31, &signing_cert_v2_val));
        der_seq(&b)
    };

    let signed_attrs_set = der_set_sorted(vec![attr_ct, attr_md, attr_sc2]);
    // Tag [0] IMPLICIT for SignedData.signerInfos[0].signedAttrs
    let mut signed_attrs_implicit = signed_attrs_set.clone();
    signed_attrs_implicit[0] = 0xa0;

    // 3. Sign canonical SET (0x31) of signedAttrs with ML-DSA-65 (RFC 9882)
    let (_, sig) = mldsa65_sign_deterministic(&signer_seed, &signed_attrs_set);

    // 4. Assemble SignerInfo
    let sha512_alg = der_alg_id_null(&OID_SHA512);
    let mldsa65_alg = der_alg_id_no_params(&OID_ML_DSA_65);
    let sid = {
        let mut b = der_cn_name(TEST_ROOT_CN);
        b.extend_from_slice(&der_integer_u64(2));
        der_seq(&b)
    };
    let signer_info = {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
        b.extend_from_slice(&sid); // IssuerAndSerialNumber
        b.extend_from_slice(&sha512_alg); // digestAlgorithm
        b.extend_from_slice(&signed_attrs_implicit); // signedAttrs [0] IMPLICIT
        b.extend_from_slice(&mldsa65_alg); // signatureAlgorithm
        b.extend_from_slice(&der_tlv(0x04, &sig)); // signature
        der_seq(&b)
    };

    // 5. Assemble SignedData
    let digest_algs = der_set_sorted(vec![sha512_alg]);
    let encap_content = {
        let mut b = oid_ct_tstinfo;
        b.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x04, &tst_info_der)));
        der_seq(&b)
    };
    // certificates [0] IMPLICIT CertificateSet (sorted DER; root CA is pinned in TsaTrustStore)
    let mut certs_set = der_set_sorted(vec![signer_cert_der]);
    certs_set[0] = 0xa0;
    let signer_infos = der_set_sorted(vec![signer_info]);

    let signed_data = {
        let mut b = Vec::new();
        b.extend_from_slice(&[0x02, 0x01, 0x03]); // version = 3
        b.extend_from_slice(&digest_algs);
        b.extend_from_slice(&encap_content);
        b.extend_from_slice(&certs_set);
        b.extend_from_slice(&signer_infos);
        der_seq(&b)
    };

    // 6. ContentInfo(id-signedData)
    let oid_signed_data = const_oid::ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2")
        .to_der()
        .unwrap();
    let mut ci_body = oid_signed_data;
    ci_body.extend_from_slice(&der_tlv(0xa0, &signed_data));
    der_seq(&ci_body)
}

/// Wraps `build_test_tsa_token_mldsa65` inside an RFC 3161 `TimeStampResp` (`PKIStatus = 0`).
pub fn build_test_tsa_response_mldsa65(digest: &[u8; 32], gen_time_unix_ms: u64) -> Vec<u8> {
    let token = build_test_tsa_token_mldsa65(digest, gen_time_unix_ms);
    let pki_status_info = der_seq(&[0x02, 0x01, 0x00]); // granted
    let mut resp_body = pki_status_info;
    resp_body.extend_from_slice(&token);
    der_seq(&resp_body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_embedded_production_roots_parse_cleanly() {
        let store = TsaTrustStore::production();
        assert_eq!(store.production_roots.len(), PROD_ROOT_DERS.len());
    }
}
