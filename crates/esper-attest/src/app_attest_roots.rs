//! Embedded official Apple App Attestation Root CA, pinned production `rpIdHash`
//! digests, and deterministic ECDSA Test App Attest PKI (permitted only under
//! `allow_test_roots = true`).

use crate::app_attest::{compute_app_attest_nonce, compute_client_data_hash, AppAttestEnvelope};
use crate::error::AttestError;
use crate::x509::{
    unix_ms_to_generalized_time_der, OID_APPLE_APP_ATTEST_NONCE, OID_BASIC_CONSTRAINTS,
    OID_ECDSA_WITH_SHA384, OID_EC_PUBLIC_KEY, OID_KEY_USAGE, OID_SECP256R1, OID_SECP384R1,
};
use der::zeroize::Zeroize as _;
use der::{Decode, Encode};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::SigningKey as P256SigningKey;
use p384::ecdsa::SigningKey as P384SigningKey;
use sha2::{Digest, Sha256, Sha512};
use x509_cert::Certificate;

/// Canonical DER encoding of Apple's official `Apple App Attestation Root CA`
/// (`CN=Apple App Attestation Root CA, O=Apple Inc., ST=California`, `secp384r1`,
/// valid `2020-03-18T18:32:53Z` to `2045-03-15T00:00:00Z`).
pub const APPLE_APP_ATTEST_ROOT_DER: &[u8] =
    include_bytes!("../roots/apple_app_attestation_root_ca.der");

/// SHA-256 digest of [`APPLE_APP_ATTEST_ROOT_DER`].
pub const APPLE_APP_ATTEST_ROOT_SHA256: [u8; 32] = [
    0x1c, 0xb9, 0x82, 0x3b, 0xa2, 0x8b, 0xa6, 0xad, 0x2d, 0x33, 0xa0, 0x06, 0x94, 0x1d, 0xe2, 0xae,
    0x4f, 0x51, 0x3e, 0xf1, 0xd4, 0xe8, 0x31, 0xb9, 0xf7, 0xe0, 0xfa, 0x7b, 0x62, 0x42, 0xc9, 0x32,
];

/// Pinned production `rpIdHash` values (`SHA256("<TeamID>.<BundleID>")`) for official
/// EsperCam releases. Only SHA-256 digests are stored so plaintext Apple Team IDs
/// stay out of the public repository.
pub const OFFICIAL_PRODUCTION_RP_ID_HASHES: &[[u8; 32]] = &[[
    0x3a, 0x2c, 0x00, 0x39, 0x4b, 0x68, 0x8e, 0x63, 0x8e, 0xb6, 0x3d, 0xed, 0xaf, 0xfc, 0x01, 0x9e,
    0x41, 0x07, 0x6c, 0x66, 0xb3, 0x01, 0x9e, 0x2d, 0x02, 0x51, 0xf2, 0xbb, 0x3a, 0xa0, 0xce, 0x70,
]];

/// App ID used by the deterministic Esper Test App Attest PKI.
pub const TEST_APP_ATTEST_APP_ID: &str = "TESTTEAM00.org.esper.app";

/// Curated offline Apple App Attest trust store.
#[derive(Debug, Clone)]
pub struct AppAttestTrustStore {
    production_roots: Vec<Certificate>,
    extra_roots: Vec<Certificate>,
    test_root: Option<Certificate>,
    allowed_rp_id_hashes: Vec<[u8; 32]>,
}

impl AppAttestTrustStore {
    /// Creates a production App Attest trust store pinned strictly to Apple's official
    /// App Attestation Root CA and [`OFFICIAL_PRODUCTION_RP_ID_HASHES`].
    pub fn production() -> Self {
        let mut production_roots = Vec::with_capacity(1);
        let root_hash: [u8; 32] = Sha256::digest(APPLE_APP_ATTEST_ROOT_DER).into();
        if root_hash == APPLE_APP_ATTEST_ROOT_SHA256 {
            if let Ok(cert) = Certificate::from_der(APPLE_APP_ATTEST_ROOT_DER) {
                production_roots.push(cert);
            }
        }
        Self {
            production_roots,
            extra_roots: Vec::new(),
            test_root: None,
            allowed_rp_id_hashes: OFFICIAL_PRODUCTION_RP_ID_HASHES.to_vec(),
        }
    }

    /// Creates an App Attest trust store for the requested policy (`allow_test_roots`).
    pub fn for_policy(allow_test_roots: bool) -> Self {
        let mut store = Self::production();
        if allow_test_roots {
            store.test_root = Certificate::from_der(&test_app_attest_root_cert_der()).ok();
        }
        store
    }

    /// Adds an allowed App ID (`"<TeamID>.<BundleID>"`) by pinning its SHA-256 `rpIdHash`.
    pub fn with_allowed_app_id(mut self, app_id: &str) -> Self {
        let digest: [u8; 32] = Sha256::digest(app_id.as_bytes()).into();
        if !self.allowed_rp_id_hashes.contains(&digest) {
            self.allowed_rp_id_hashes.push(digest);
        }
        self
    }

    /// Adds an allowed 32-byte `rpIdHash` (`SHA256("<TeamID>.<BundleID>")`).
    pub fn with_allowed_rp_id_hash(mut self, rp_id_hash: [u8; 32]) -> Self {
        if !self.allowed_rp_id_hashes.contains(&rp_id_hash) {
            self.allowed_rp_id_hashes.push(rp_id_hash);
        }
        self
    }

    /// Adds a custom trusted App Attest root CA certificate in DER format.
    pub fn with_extra_root_der(mut self, cert_der: &[u8]) -> Result<Self, AttestError> {
        let cert = Certificate::from_der(cert_der).map_err(|e| {
            AttestError::InvalidCertificate(format!("Malformed extra App Attest root DER: {e}"))
        })?;
        self.extra_roots.push(cert);
        Ok(self)
    }

    /// Adds one or more custom trusted App Attest root CA certificates from PEM or DER bytes.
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
                                    "Invalid PEM App Attest root certificate: {e}"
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

    /// Returns the list of allowed 32-byte `rpIdHash` digests.
    pub fn allowed_rp_id_hashes(&self) -> &[[u8; 32]] {
        &self.allowed_rp_id_hashes
    }
}

// ==============================================================================
// Deterministic ECDSA Test App Attest PKI (P-384 Root -> P-384 Int -> P-256 Leaf)
// ==============================================================================

const TEST_ROOT_CN: &str = "Esper Test App Attestation Root CA";
const TEST_INTERMEDIATE_CN: &str = "Esper Test App Attestation CA 1";
const TEST_LEAF_CN: &str = "Esper Test App Attest Credential";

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

fn der_ec_spki(curve_oid: &const_oid::ObjectIdentifier, uncompressed_point: &[u8]) -> Vec<u8> {
    let mut alg_body = OID_EC_PUBLIC_KEY.to_der().unwrap_or_default();
    alg_body.extend_from_slice(&curve_oid.to_der().unwrap_or_default());
    let mut spki_body = der_seq(&alg_body);
    spki_body.extend_from_slice(&der_bit_string(uncompressed_point));
    der_seq(&spki_body)
}

fn der_alg_id_no_params(oid: &const_oid::ObjectIdentifier) -> Vec<u8> {
    der_seq(&oid.to_der().unwrap_or_default())
}

fn der_extension(oid: &const_oid::ObjectIdentifier, critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut body = oid.to_der().unwrap_or_default();
    if critical {
        body.extend_from_slice(&[0x01, 0x01, 0xff]);
    }
    body.extend_from_slice(&der_tlv(0x04, value_der));
    der_seq(&body)
}

fn deterministic_p384_key(label: &[u8]) -> Result<P384SigningKey, AttestError> {
    let mut hash: [u8; 64] = Sha512::digest(label).into();
    let mut scalar = [0u8; 48];
    scalar.copy_from_slice(&hash[..48]);
    hash.zeroize();
    let key = P384SigningKey::from_slice(&scalar).map_err(|e| {
        AttestError::InvalidCertificate(format!("Failed to derive deterministic P-384 key: {e}"))
    });
    scalar.zeroize();
    key
}

fn deterministic_p256_key(label: &[u8]) -> Result<P256SigningKey, AttestError> {
    let mut hash: [u8; 32] = Sha256::digest(label).into();
    let key = P256SigningKey::from_slice(&hash).map_err(|e| {
        AttestError::InvalidCertificate(format!("Failed to derive deterministic P-256 key: {e}"))
    });
    hash.zeroize();
    key
}

#[allow(clippy::too_many_arguments)]
fn build_p384_signed_cert(
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
    subject_spki: &[u8],
    not_before_ms: u64,
    not_after_ms: u64,
    extensions: &[Vec<u8>],
    signing_key: &P384SigningKey,
) -> Vec<u8> {
    let mut tbs = Vec::new();
    // version [0] EXPLICIT INTEGER 2 (v3)
    tbs.extend_from_slice(&der_tlv(0xa0, &[0x02, 0x01, 0x02]));
    tbs.extend_from_slice(&der_integer_u64(serial));
    let sig_alg = der_alg_id_no_params(&OID_ECDSA_WITH_SHA384);
    tbs.extend_from_slice(&sig_alg);
    tbs.extend_from_slice(&der_cn_name(issuer_cn));
    let mut val_body = unix_ms_to_generalized_time_der(not_before_ms);
    val_body.extend_from_slice(&unix_ms_to_generalized_time_der(not_after_ms));
    tbs.extend_from_slice(&der_seq(&val_body));
    tbs.extend_from_slice(&der_cn_name(subject_cn));
    tbs.extend_from_slice(subject_spki);

    let mut ext_seq_body = Vec::new();
    for ext in extensions {
        ext_seq_body.extend_from_slice(ext);
    }
    tbs.extend_from_slice(&der_tlv(0xa3, &der_seq(&ext_seq_body)));

    let tbs_der = der_seq(&tbs);
    let sig: p384::ecdsa::Signature = signing_key.sign(&tbs_der);
    let sig_der = sig.to_der();

    let mut cert_body = tbs_der;
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&der_bit_string(sig_der.as_bytes()));
    der_seq(&cert_body)
}

fn ca_validity_range_ms() -> (u64, u64) {
    // 2020-01-01T00:00:00Z .. 2045-01-01T00:00:00Z
    (1_577_836_800_000, 2_366_841_600_000)
}

/// Returns the deterministic DER-encoded Esper Test App Attestation Root CA certificate (P-384).
///
/// Only trusted when `allow_test_roots = true`.
pub fn test_app_attest_root_cert_der() -> Vec<u8> {
    let Ok(root_sk) = deterministic_p384_key(b"ESPER-TEST-APP-ATTEST-ROOT-P384-V1") else {
        return Vec::new();
    };
    let root_pt = root_sk.verifying_key().to_encoded_point(false);
    let spki = der_ec_spki(&OID_SECP384R1, root_pt.as_bytes());
    let bc_val = der_seq(&[0x01, 0x01, 0xff]); // BasicConstraints { cA = TRUE }
    let ku_val = [0x03, 0x02, 0x01, 0x06]; // keyCertSign (bit 5) | cRLSign (bit 6)
    let (nb, na) = ca_validity_range_ms();

    build_p384_signed_cert(
        1,
        TEST_ROOT_CN,
        TEST_ROOT_CN,
        &spki,
        nb,
        na,
        &[
            der_extension(&OID_BASIC_CONSTRAINTS, true, &bc_val),
            der_extension(&OID_KEY_USAGE, true, &ku_val),
        ],
        &root_sk,
    )
}

/// Returns the deterministic DER-encoded Esper Test App Attestation Intermediate CA certificate (P-384).
pub fn test_app_attest_intermediate_cert_der() -> Vec<u8> {
    let Ok(root_sk) = deterministic_p384_key(b"ESPER-TEST-APP-ATTEST-ROOT-P384-V1") else {
        return Vec::new();
    };
    let Ok(int_sk) = deterministic_p384_key(b"ESPER-TEST-APP-ATTEST-INTERMEDIATE-P384-V1") else {
        return Vec::new();
    };
    let int_pt = int_sk.verifying_key().to_encoded_point(false);
    let spki = der_ec_spki(&OID_SECP384R1, int_pt.as_bytes());
    let bc_val = der_seq(&[0x01, 0x01, 0xff, 0x02, 0x01, 0x00]); // cA = TRUE, pathLenConstraint = 0
    let ku_val = [0x03, 0x02, 0x01, 0x06]; // keyCertSign | cRLSign
    let (nb, na) = ca_validity_range_ms();

    build_p384_signed_cert(
        2,
        TEST_ROOT_CN,
        TEST_INTERMEDIATE_CN,
        &spki,
        nb,
        na,
        &[
            der_extension(&OID_BASIC_CONSTRAINTS, true, &bc_val),
            der_extension(&OID_KEY_USAGE, true, &ku_val),
        ],
        &root_sk,
    )
}

/// Encodes a deterministic COSE EC2 P-256 public key map (`kty=2, alg=-7, crv=1, x, y`).
pub fn encode_cose_p256_public_key(x: &[u8; 32], y: &[u8; 32]) -> Result<Vec<u8>, AttestError> {
    let mut buf = Vec::with_capacity(80);
    let mut enc = minicbor::encode::Encoder::new(&mut buf);
    enc.map(5)
        .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
    // RFC 8152 / COSE key map ordering (sorted by length then bytewise in CDE, standard unsigned before negative)
    enc.i64(1)
        .and_then(|e| e.i64(2)) // kty = EC2
        .and_then(|e| e.i64(3))
        .and_then(|e| e.i64(-7)) // alg = ES256
        .and_then(|e| e.i64(-1))
        .and_then(|e| e.i64(1)) // crv = P-256
        .and_then(|e| e.i64(-2))
        .and_then(|e| e.bytes(x))
        .and_then(|e| e.i64(-3))
        .and_then(|e| e.bytes(y))
        .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
    Ok(buf)
}

/// Encodes the DER value for Apple App Attest nonce extension (`OID 1.2.840.113635.100.8.2`):
/// `SEQUENCE { [1] EXPLICIT OCTET STRING(nonce) }`.
pub fn encode_apple_nonce_extension_value(nonce: &[u8; 32]) -> Vec<u8> {
    let octet = der_tlv(0x04, nonce);
    let ctx1 = der_tlv(0xa1, &octet);
    der_seq(&ctx1)
}

/// Builds a deterministic, standards-compliant App Attest CBOR attestation envelope signed by
/// the Esper Test App Attestation PKI (permitted only under `allow_test_roots = true`).
pub fn build_test_app_attest_envelope(
    dsk_p256_pub: &[u8],
    dsk_mldsa_pub: &[u8],
    app_id: &str,
    aaguid: [u8; 16],
    not_before_ms: u64,
    not_after_ms: u64,
) -> Result<Vec<u8>, AttestError> {
    let int_sk = deterministic_p384_key(b"ESPER-TEST-APP-ATTEST-INTERMEDIATE-P384-V1")?;
    let leaf_sk = deterministic_p256_key(b"ESPER-TEST-APP-ATTEST-LEAF-P256-V1")?;
    build_signed_app_attest_envelope_with_keys(
        &int_sk,
        TEST_INTERMEDIATE_CN,
        &test_app_attest_intermediate_cert_der(),
        &leaf_sk,
        dsk_p256_pub,
        dsk_mldsa_pub,
        app_id,
        aaguid,
        not_before_ms,
        not_after_ms,
        0,
        0x40,
    )
}

/// Internal helper for building realistic X.509 App Attest envelopes with arbitrary signing keys
/// (used by both the test PKI and adversarial tests).
#[allow(clippy::too_many_arguments)]
pub fn build_signed_app_attest_envelope_with_keys(
    intermediate_sk: &P384SigningKey,
    intermediate_cn: &str,
    intermediate_cert_der: &[u8],
    leaf_sk: &P256SigningKey,
    dsk_p256_pub: &[u8],
    dsk_mldsa_pub: &[u8],
    app_id: &str,
    aaguid: [u8; 16],
    not_before_ms: u64,
    not_after_ms: u64,
    sign_count: u32,
    flags: u8,
) -> Result<Vec<u8>, AttestError> {
    let leaf_pt = leaf_sk.verifying_key().to_encoded_point(false);
    let leaf_uncompressed = leaf_pt.as_bytes();
    if leaf_uncompressed.len() != 65 {
        return Err(AttestError::InvalidCertificate(
            "Expected 65-byte uncompressed P-256 public key".into(),
        ));
    }
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&leaf_uncompressed[1..33]);
    y.copy_from_slice(&leaf_uncompressed[33..65]);

    let rp_id_hash: [u8; 32] = Sha256::digest(app_id.as_bytes()).into();
    let cred_id: [u8; 32] = Sha256::digest(leaf_uncompressed).into();
    let cose_key = encode_cose_p256_public_key(&x, &y)?;

    let mut auth_data = Vec::with_capacity(87 + cose_key.len());
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&aaguid);
    auth_data.extend_from_slice(&32u16.to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose_key);

    let cdh = compute_client_data_hash(dsk_p256_pub, Some(dsk_mldsa_pub));
    let nonce = compute_app_attest_nonce(&auth_data, &cdh);
    let nonce_ext_val = encode_apple_nonce_extension_value(&nonce);

    let leaf_spki = der_ec_spki(&OID_SECP256R1, leaf_uncompressed);
    let bc_val = der_seq(&[]); // BasicConstraints { cA = FALSE }
    let ku_val = [0x03, 0x02, 0x07, 0x80]; // digitalSignature (bit 0)

    let leaf_cert_der = build_p384_signed_cert(
        3,
        intermediate_cn,
        TEST_LEAF_CN,
        &leaf_spki,
        not_before_ms,
        not_after_ms,
        &[
            der_extension(&OID_BASIC_CONSTRAINTS, true, &bc_val),
            der_extension(&OID_KEY_USAGE, true, &ku_val),
            der_extension(&OID_APPLE_APP_ATTEST_NONCE, false, &nonce_ext_val),
        ],
        intermediate_sk,
    );

    let env = AppAttestEnvelope {
        fmt: "apple-appattest".to_string(),
        x5c: vec![leaf_cert_der, intermediate_cert_der.to_vec()],
        receipt: None,
        auth_data,
    };
    env.encode()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_attest::{verify_app_attest_object, AAGUID_APP_ATTEST_PROD};
    use crate::x509::verify_cert_signature;
    use x509_cert::ext::pkix::BasicConstraints;

    #[test]
    fn test_official_apple_app_attest_root_pinned_and_self_signed() {
        let digest: [u8; 32] = Sha256::digest(APPLE_APP_ATTEST_ROOT_DER).into();
        assert_eq!(digest, APPLE_APP_ATTEST_ROOT_SHA256);

        let cert = Certificate::from_der(APPLE_APP_ATTEST_ROOT_DER)
            .expect("Apple App Attestation Root CA DER must parse cleanly");
        assert_eq!(cert.tbs_certificate.issuer, cert.tbs_certificate.subject);
        assert!(
            cert.tbs_certificate
                .subject
                .to_string()
                .contains("Apple App Attestation Root CA"),
            "unexpected subject: {}",
            cert.tbs_certificate.subject
        );

        let exts = cert
            .tbs_certificate
            .extensions
            .as_deref()
            .expect("root extensions");
        let bc_ext = exts
            .iter()
            .find(|e| e.extn_id == OID_BASIC_CONSTRAINTS)
            .expect("BasicConstraints");
        let bc = BasicConstraints::from_der(bc_ext.extn_value.as_bytes()).expect("parse BC");
        assert!(bc.ca);

        let is_pq = verify_cert_signature(&cert, &cert)
            .expect("Apple App Attestation Root CA self-signature must verify");
        assert!(!is_pq);

        let store = AppAttestTrustStore::production();
        assert_eq!(store.production_roots.len(), 1);
        assert_eq!(
            store.allowed_rp_id_hashes(),
            OFFICIAL_PRODUCTION_RP_ID_HASHES
        );
    }

    #[test]
    fn test_deterministic_app_attest_pki_verifies_end_to_end() {
        let dsk_p256 = p256::ecdsa::SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let dsk_p256_pub = dsk_p256
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        let dsk_mldsa_pub = vec![0x22u8; 1952];
        let mut hw_pubkeys = dsk_p256_pub.clone();
        hw_pubkeys.extend_from_slice(&dsk_mldsa_pub);

        let env_bytes = build_test_app_attest_envelope(
            &dsk_p256_pub,
            &dsk_mldsa_pub,
            TEST_APP_ATTEST_APP_ID,
            AAGUID_APP_ATTEST_PROD,
            1_700_000_000_000,
            1_700_259_200_000,
        )
        .expect("build test envelope");

        // Strict production store must reject test App Attest root
        let prod_store = AppAttestTrustStore::production();
        assert!(verify_app_attest_object(
            &env_bytes,
            &hw_pubkeys,
            &prod_store,
            false,
            Some(1_700_000_000_000),
        )
        .is_err());

        // Test policy store must verify all 9 steps cleanly
        let test_store = AppAttestTrustStore::for_policy(true);
        let verified = verify_app_attest_object(
            &env_bytes,
            &hw_pubkeys,
            &test_store,
            true,
            Some(1_700_000_000_000),
        )
        .expect("test envelope should verify under test root");
        assert!(verified.used_test_root);
        assert_eq!(
            verified.rp_id_hash,
            <[u8; 32]>::from(Sha256::digest(TEST_APP_ATTEST_APP_ID.as_bytes()))
        );
    }
}
