//! Apple App Attest verification logic, strict ASN.1 nonce extension parsing,
//! COSE EC2 P-256 checking, and CBOR envelope helpers (see `docs/format/cddl/esper-v1.cddl`).

use crate::app_attest_roots::{AppAttestTrustStore, TEST_APP_ATTEST_APP_ID};
use crate::error::AttestError;
use crate::x509::{verify_app_attest_cert_chain, OID_APPLE_APP_ATTEST_NONCE};
use der::asn1::OctetString;
use der::{Decode, Sequence};
use esper_types::TAG_DSK_BIND;
use p256::ecdsa::VerifyingKey as P256VerifyingKey;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use x509_cert::Certificate;

/// Development / Sandbox App Attest AAGUID (`"appattestdevelop"`).
pub const AAGUID_APP_ATTEST_DEV: [u8; 16] = *b"appattestdevelop";

/// Production App Attest AAGUID (`"appattest\0\0\0\0\0\0\0"`).
pub const AAGUID_APP_ATTEST_PROD: [u8; 16] = *b"appattest\0\0\0\0\0\0\0";

/// Apple App Attest nonce extension OID: `1.2.840.113635.100.8.2`.
pub const APPLE_APP_ATTEST_NONCE_OID: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x08, 0x02];

/// Esper v1 SEC1 compressed P-256 public key length (33 bytes).
pub const ESPER_V1_P256_PUBKEY_LEN: usize = 33;

/// Esper v1 FIPS 204 ML-DSA-65 public key length (1,952 bytes).
pub const ESPER_V1_MLDSA65_PUBKEY_LEN: usize = 1952;

/// Esper v1 hybrid `hardware_pubkeys` bundle length (`33 + 1,952 = 1,985` bytes).
pub const ESPER_V1_HARDWARE_PUBKEYS_LEN: usize =
    ESPER_V1_P256_PUBKEY_LEN + ESPER_V1_MLDSA65_PUBKEY_LEN;

/// WebAuthn authenticator data `AT` flag (attested credential data present).
pub const AUTH_DATA_FLAG_AT: u8 = 0x40;

/// WebAuthn authenticator data `ED` flag (extension data present).
pub const AUTH_DATA_FLAG_ED: u8 = 0x80;

/// Apple App Attest environment derived from `authData.aaguid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppAttestEnvironment {
    Production,
    Development,
}

/// Verified details returned by [`verify_app_attest_object`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAppAttest {
    pub environment: AppAttestEnvironment,
    pub used_test_root: bool,
    pub rp_id_hash: [u8; 32],
    pub credential_id: [u8; 32],
    pub cred_not_before_ms: u64,
    pub cred_not_after_ms: u64,
    pub root_subject: String,
}

/// ASN.1 DER structure inside Apple App Attest extension `1.2.840.113635.100.8.2`:
/// `SEQUENCE { [1] EXPLICIT OCTET STRING }`.
#[derive(Debug, Clone, Sequence)]
struct AppleAppAttestNonceExt {
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT")]
    nonce: OctetString,
}

/// Computes the `clientDataHash` binding the hardware Device Signing Key (DSK) public keys:
/// `clientDataHash = SHA256("ESPER-v1-DSK-BIND" || dsk_p256_pub [|| dsk_mldsa_pub])`
pub fn compute_client_data_hash(dsk_p256_pub: &[u8], dsk_mldsa_pub: Option<&[u8]>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(TAG_DSK_BIND.as_bytes());
    hasher.update(dsk_p256_pub);
    if let Some(mldsa) = dsk_mldsa_pub {
        hasher.update(mldsa);
    }
    hasher.finalize().into()
}

/// Computes the App Attest nonce embedded into the credential certificate extension:
/// `nonce = SHA256(authData || clientDataHash)`
pub fn compute_app_attest_nonce(auth_data: &[u8], client_data_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(auth_data);
    hasher.update(client_data_hash);
    hasher.finalize().into()
}

/// Represents a parsed Authenticator Data (`authData`) structure from App Attest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub credential_pubkey: Vec<u8>,
    pub raw: Vec<u8>,
}

impl ParsedAuthData {
    /// Parses raw `authData` bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, AttestError> {
        if bytes.len() < 37 {
            return Err(AttestError::InvalidCertificate(format!(
                "authData too short: {} bytes (expected >= 37)",
                bytes.len()
            )));
        }

        let mut rp_id_hash = [0u8; 32];
        rp_id_hash.copy_from_slice(&bytes[0..32]);

        let flags = bytes[32];
        let sign_count = u32::from_be_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]);

        let mut aaguid = [0u8; 16];
        let mut credential_id = Vec::new();
        let mut credential_pubkey = Vec::new();

        if bytes.len() > 37 {
            if bytes.len() < 53 {
                return Err(AttestError::InvalidCertificate(format!(
                    "authData truncated inside AAGUID: {} bytes",
                    bytes.len()
                )));
            }
            aaguid.copy_from_slice(&bytes[37..53]);

            if bytes.len() == 54 {
                return Err(AttestError::InvalidCertificate(
                    "authData truncated inside credentialIdLength (54 bytes)".into(),
                ));
            }
            if bytes.len() >= 55 {
                let cred_id_len = u16::from_be_bytes([bytes[53], bytes[54]]) as usize;
                let end = 55usize.checked_add(cred_id_len).ok_or_else(|| {
                    AttestError::InvalidCertificate("authData credentialIdLength overflow".into())
                })?;
                if end > bytes.len() {
                    return Err(AttestError::InvalidCertificate(format!(
                        "authData truncated inside credentialId: need {} bytes, have {}",
                        end,
                        bytes.len()
                    )));
                }
                credential_id = bytes[55..end].to_vec();
                credential_pubkey = bytes[end..].to_vec();
            }
        }

        Ok(Self {
            rp_id_hash,
            flags,
            sign_count,
            aaguid,
            credential_id,
            credential_pubkey,
            raw: bytes.to_vec(),
        })
    }

    /// Validates mandatory Apple App Attest registration invariants on `authData`:
    /// - `AT` flag (`0x40`) must be set.
    /// - `signCount` must be `0`.
    /// - `credentialId` must be 32 bytes.
    /// - `aaguid` must match either production (`"appattest\0\0\0\0\0\0\0"`) or development
    ///   (`"appattestdevelop"`).
    pub fn validate_for_attestation(&self) -> Result<AppAttestEnvironment, AttestError> {
        if self.raw.len() < 87 {
            return Err(AttestError::InvalidCertificate(format!(
                "App Attest authData too short: {} bytes (expected >= 87)",
                self.raw.len()
            )));
        }
        if (self.flags & AUTH_DATA_FLAG_AT) == 0 {
            return Err(AttestError::InvalidCertificate(format!(
                "App Attest authData missing AT flag (0x40); flags=0x{:02x}",
                self.flags
            )));
        }
        if self.sign_count != 0 {
            return Err(AttestError::InvalidCertificate(format!(
                "App Attest authData signCount must be 0, got {}",
                self.sign_count
            )));
        }
        if self.credential_id.len() != 32 {
            return Err(AttestError::InvalidCertificate(format!(
                "App Attest credentialId must be 32 bytes, got {}",
                self.credential_id.len()
            )));
        }

        if self.is_prod() {
            Ok(AppAttestEnvironment::Production)
        } else if self.is_dev() {
            Ok(AppAttestEnvironment::Development)
        } else {
            Err(AttestError::InvalidCertificate(
                "Unknown App Attest AAGUID in authData".into(),
            ))
        }
    }

    /// Returns true if the attestation was generated in a development / sandbox environment.
    pub fn is_dev(&self) -> bool {
        self.aaguid == AAGUID_APP_ATTEST_DEV
    }

    /// Returns true if the attestation was generated in production.
    pub fn is_prod(&self) -> bool {
        self.aaguid == AAGUID_APP_ATTEST_PROD
    }
}

/// CBOR envelope containing an App Attest attestation object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppAttestEnvelope {
    pub fmt: String,
    pub x5c: Vec<Vec<u8>>,
    pub receipt: Option<Vec<u8>>,
    pub auth_data: Vec<u8>,
}

impl AppAttestEnvelope {
    /// Parses an App Attest CBOR attestation object.
    pub fn parse(bytes: &[u8]) -> Result<Self, AttestError> {
        let mut decoder = minicbor::decode::Decoder::new(bytes);
        let map_len = decoder
            .map()
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?
            .ok_or_else(|| {
                AttestError::InvalidCertificate("Indefinite map not supported".into())
            })?;

        let mut fmt: Option<String> = None;
        let mut auth_data: Option<Vec<u8>> = None;
        let mut x5c: Vec<Vec<u8>> = Vec::new();
        let mut receipt: Option<Vec<u8>> = None;

        let mut seen_outer = HashSet::new();
        for _ in 0..map_len {
            let key = decoder
                .str()
                .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
            if !seen_outer.insert(key) {
                return Err(AttestError::InvalidCertificate(format!(
                    "Duplicate CBOR map key '{key}' in AppAttestEnvelope"
                )));
            }
            match key {
                "fmt" => {
                    fmt = Some(
                        decoder
                            .str()
                            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?
                            .to_string(),
                    );
                }
                "authData" => {
                    auth_data = Some(
                        decoder
                            .bytes()
                            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?
                            .to_vec(),
                    );
                }
                "attStmt" => {
                    let inner_len = decoder
                        .map()
                        .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?
                        .ok_or_else(|| {
                            AttestError::InvalidCertificate("Indefinite attStmt map".into())
                        })?;
                    let mut seen_inner = HashSet::new();
                    for _ in 0..inner_len {
                        let inner_key = decoder
                            .str()
                            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
                        if !seen_inner.insert(inner_key) {
                            return Err(AttestError::InvalidCertificate(format!(
                                "Duplicate CBOR map key '{inner_key}' in attStmt"
                            )));
                        }
                        match inner_key {
                            "x5c" => {
                                let arr_len = decoder
                                    .array()
                                    .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?
                                    .ok_or_else(|| {
                                        AttestError::InvalidCertificate("Indefinite x5c".into())
                                    })?;
                                for _ in 0..arr_len {
                                    x5c.push(
                                        decoder
                                            .bytes()
                                            .map_err(|e| {
                                                AttestError::InvalidCertificate(e.to_string())
                                            })?
                                            .to_vec(),
                                    );
                                }
                            }
                            "receipt" => {
                                receipt = Some(
                                    decoder
                                        .bytes()
                                        .map_err(|e| {
                                            AttestError::InvalidCertificate(e.to_string())
                                        })?
                                        .to_vec(),
                                );
                            }
                            _ => {
                                decoder
                                    .skip()
                                    .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
                            }
                        }
                    }
                }
                _ => {
                    decoder
                        .skip()
                        .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
                }
            }
        }

        if decoder.position() != bytes.len() {
            return Err(AttestError::InvalidCertificate(format!(
                "Trailing bytes ({}) after AppAttestEnvelope CBOR",
                bytes.len() - decoder.position()
            )));
        }

        let fmt = fmt.ok_or_else(|| AttestError::InvalidCertificate("Missing fmt field".into()))?;
        let auth_data = auth_data
            .ok_or_else(|| AttestError::InvalidCertificate("Missing authData field".into()))?;

        Ok(Self {
            fmt,
            x5c,
            receipt,
            auth_data,
        })
    }

    /// Serializes the envelope into deterministic canonical CBOR.
    pub fn encode(&self) -> Result<Vec<u8>, AttestError> {
        let mut buf = Vec::new();
        let mut encoder = minicbor::encode::Encoder::new(&mut buf);

        // Canonical CBOR sort order by length then lexicographic:
        // 1. "fmt" (len 3)
        // 2. "attStmt" (len 7)
        // 3. "authData" (len 8)
        encoder
            .map(3)
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;

        encoder
            .str("fmt")
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
        encoder
            .str(&self.fmt)
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;

        let att_entries = if self.receipt.is_some() { 2 } else { 1 };
        encoder
            .str("attStmt")
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
        encoder
            .map(att_entries)
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;

        encoder
            .str("x5c")
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
        encoder
            .array(self.x5c.len() as u64)
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
        for cert in &self.x5c {
            encoder
                .bytes(cert)
                .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
        }

        if let Some(r) = &self.receipt {
            encoder
                .str("receipt")
                .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
            encoder
                .bytes(r)
                .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
        }

        encoder
            .str("authData")
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
        encoder
            .bytes(&self.auth_data)
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;

        Ok(buf)
    }
}

/// Strictly extracts the 32-byte App Attest nonce from a parsed X.509 `credCert`
/// extension (`OID 1.2.840.113635.100.8.2`, `SEQUENCE { [1] EXPLICIT OCTET STRING }`).
pub fn extract_app_attest_nonce_from_cert(cert: &Certificate) -> Result<[u8; 32], AttestError> {
    let exts = cert.tbs_certificate.extensions.as_deref().ok_or_else(|| {
        AttestError::InvalidCertificate("App Attest credCert missing X.509 extensions".into())
    })?;

    let mut matched = exts
        .iter()
        .filter(|e| e.extn_id == OID_APPLE_APP_ATTEST_NONCE);
    let ext = matched.next().ok_or_else(|| {
        AttestError::InvalidCertificate(
            "Certificate does not contain App Attest nonce extension (1.2.840.113635.100.8.2)"
                .into(),
        )
    })?;
    if matched.next().is_some() {
        return Err(AttestError::InvalidCertificate(
            "Duplicate App Attest nonce extension (1.2.840.113635.100.8.2)".into(),
        ));
    }

    let decoded = AppleAppAttestNonceExt::from_der(ext.extn_value.as_bytes()).map_err(|e| {
        AttestError::InvalidCertificate(format!(
            "Malformed App Attest nonce extension ASN.1 DER: {e}"
        ))
    })?;
    let nonce_bytes = decoded.nonce.as_bytes();
    if nonce_bytes.len() != 32 {
        return Err(AttestError::InvalidCertificate(format!(
            "Unexpected App Attest nonce length: {} bytes (expected 32)",
            nonce_bytes.len()
        )));
    }

    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(nonce_bytes);
    Ok(nonce)
}

/// Strictly parses a DER-encoded X.509 `credCert` and extracts the 32-byte App Attest nonce
/// from extension OID `1.2.840.113635.100.8.2`.
///
/// This helper does **not** verify the certificate chain signature; callers verifying
/// untrusted attestations must use [`verify_app_attest_object`] or
/// [`TrustStore::validate_signer_cert_at_time`](crate::TrustStore::validate_signer_cert_at_time).
pub fn extract_app_attest_nonce(cert_der: &[u8]) -> Result<[u8; 32], AttestError> {
    let cert = Certificate::from_der(cert_der)
        .map_err(|e| AttestError::InvalidCertificate(format!("Malformed credCert DER: {e}")))?;
    extract_app_attest_nonce_from_cert(&cert)
}

/// Parses a COSE EC2 P-256 public key map from `authData[87..]` and returns the 65-byte
/// uncompressed X9.62 point (`0x04 || x || y`).
pub fn parse_cose_p256_uncompressed(
    cose_and_ext_bytes: &[u8],
    has_extensions_flag: bool,
) -> Result<[u8; 65], AttestError> {
    let mut decoder = minicbor::decode::Decoder::new(cose_and_ext_bytes);
    let map_len = decoder
        .map()
        .map_err(|e| AttestError::InvalidCertificate(format!("Invalid COSE key CBOR: {e}")))?
        .ok_or_else(|| {
            AttestError::InvalidCertificate("Indefinite COSE key map not supported".into())
        })?;

    let mut seen_keys = HashSet::new();
    let mut kty: Option<i64> = None;
    let mut alg: Option<i64> = None;
    let mut crv: Option<i64> = None;
    let mut x: Option<[u8; 32]> = None;
    let mut y: Option<[u8; 32]> = None;

    for _ in 0..map_len {
        let key = decoder.i64().map_err(|e| {
            AttestError::InvalidCertificate(format!("Invalid COSE key map label: {e}"))
        })?;
        if !seen_keys.insert(key) {
            return Err(AttestError::InvalidCertificate(format!(
                "Duplicate COSE key label {key}"
            )));
        }
        match key {
            1 => {
                kty = Some(decoder.i64().map_err(|e| {
                    AttestError::InvalidCertificate(format!("Invalid COSE kty: {e}"))
                })?);
            }
            3 => {
                alg = Some(decoder.i64().map_err(|e| {
                    AttestError::InvalidCertificate(format!("Invalid COSE alg: {e}"))
                })?);
            }
            -1 => {
                crv = Some(decoder.i64().map_err(|e| {
                    AttestError::InvalidCertificate(format!("Invalid COSE crv: {e}"))
                })?);
            }
            -2 => {
                let bytes = decoder.bytes().map_err(|e| {
                    AttestError::InvalidCertificate(format!("Invalid COSE x coord: {e}"))
                })?;
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    AttestError::InvalidCertificate(
                        "COSE P-256 x coordinate must be 32 bytes".into(),
                    )
                })?;
                x = Some(arr);
            }
            -3 => {
                let bytes = decoder.bytes().map_err(|e| {
                    AttestError::InvalidCertificate(format!("Invalid COSE y coord: {e}"))
                })?;
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    AttestError::InvalidCertificate(
                        "COSE P-256 y coordinate must be 32 bytes".into(),
                    )
                })?;
                y = Some(arr);
            }
            _ => {
                return Err(AttestError::InvalidCertificate(format!(
                    "Unexpected COSE key label {key}"
                )));
            }
        }
    }

    if kty != Some(2) {
        return Err(AttestError::InvalidCertificate(
            "COSE key type (kty) must be 2 (EC2)".into(),
        ));
    }
    if alg != Some(-7) {
        return Err(AttestError::InvalidCertificate(
            "COSE algorithm (alg) must be -7 (ES256)".into(),
        ));
    }
    if crv != Some(1) {
        return Err(AttestError::InvalidCertificate(
            "COSE curve (crv) must be 1 (P-256)".into(),
        ));
    }
    let x = x.ok_or_else(|| AttestError::InvalidCertificate("Missing COSE x coordinate".into()))?;
    let y = y.ok_or_else(|| AttestError::InvalidCertificate("Missing COSE y coordinate".into()))?;

    if has_extensions_flag && decoder.position() < cose_and_ext_bytes.len() {
        let ext_len = decoder
            .map()
            .map_err(|e| {
                AttestError::InvalidCertificate(format!("Invalid authData extension map: {e}"))
            })?
            .ok_or_else(|| {
                AttestError::InvalidCertificate(
                    "Indefinite authData extension map not supported".into(),
                )
            })?;
        for _ in 0..ext_len {
            decoder.skip().map_err(|e| {
                AttestError::InvalidCertificate(format!("Invalid authData extension key: {e}"))
            })?;
            decoder.skip().map_err(|e| {
                AttestError::InvalidCertificate(format!("Invalid authData extension value: {e}"))
            })?;
        }
    }

    if decoder.position() != cose_and_ext_bytes.len() {
        return Err(AttestError::InvalidCertificate(format!(
            "Trailing bytes ({}) after COSE credentialPublicKey in authData",
            cose_and_ext_bytes.len() - decoder.position()
        )));
    }

    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..33].copy_from_slice(&x);
    uncompressed[33..65].copy_from_slice(&y);
    P256VerifyingKey::from_sec1_bytes(&uncompressed).map_err(|e| {
        AttestError::InvalidCertificate(format!("COSE P-256 point not valid on curve: {e}"))
    })?;
    Ok(uncompressed)
}

/// Verifies that `auth_data` and DSK public key(s) produce the exact `expected_nonce`:
/// `nonce == SHA256(authData || SHA256("ESPER-v1-DSK-BIND" || dsk_p256_pub [|| dsk_mldsa_pub]))`
pub fn verify_app_attest_binding(
    auth_data: &[u8],
    dsk_p256_pub: &[u8],
    dsk_mldsa_pub: Option<&[u8]>,
    expected_nonce: &[u8; 32],
) -> Result<(), AttestError> {
    let client_data_hash = compute_client_data_hash(dsk_p256_pub, dsk_mldsa_pub);
    let computed_nonce = compute_app_attest_nonce(auth_data, &client_data_hash);
    if &computed_nonce != expected_nonce {
        return Err(AttestError::PublicKeyMismatch);
    }
    Ok(())
}

/// Executes all 9 Apple App Attest validation steps offline against `store`:
///
/// 1. Strict CBOR envelope parsing (`fmt == "apple-appattest"`, `x5c.len() >= 2`).
/// 2. Hybrid `hardware_pubkeys` validation (`33 B` SEC1 compressed P-256 + `1,952 B` ML-DSA-65).
/// 3. `authData` parsing and invariants (`AT` flag `0x40`, `signCount == 0`, 32 B `credentialId`,
///    and known `PROD`/`DEV` AAGUID; `DEV` rejected unless `allow_dev_env`).
/// 4. X.509 chain verification from `credCert` through intermediate CA(s) to a pinned root in
///    `store` (evaluated at `credCert.notBefore` for archival offline verification).
/// 5. Strict ASN.1 DER extraction of nonce from `credCert` OID `1.2.840.113635.100.8.2`.
/// 6. Nonce equality: `SHA256(authData || SHA256("ESPER-v1-DSK-BIND" || dsk_p256 || dsk_mldsa))`.
/// 7. `SHA256(credCert uncompressed 65 B P-256 pubkey) == authData.credentialId`.
/// 8. COSE EC2 P-256 public key in `authData[87..]` (when present) equals `credCert` pubkey.
/// 9. `rpIdHash` pinning against `store.allowed_rp_id_hashes()` (or [`TEST_APP_ATTEST_APP_ID`] for
///    the test PKI root when `allow_test_roots` enabled it).
pub fn verify_app_attest_object(
    cert_bytes: &[u8],
    hardware_pubkeys: &[u8],
    store: &AppAttestTrustStore,
    allow_dev_env: bool,
    capture_time_unix_ms: Option<u64>,
) -> Result<VerifiedAppAttest, AttestError> {
    if cert_bytes.is_empty() {
        return Err(AttestError::UntrustedRoot(
            "Missing or empty Apple App Attest certificate".into(),
        ));
    }

    let env = AppAttestEnvelope::parse(cert_bytes).map_err(|e| {
        AttestError::InvalidCertificate(format!("Malformed App Attest envelope: {e}"))
    })?;
    if env.fmt != "apple-appattest" {
        return Err(AttestError::InvalidCertificate(format!(
            "Unsupported attestation format: {}",
            env.fmt
        )));
    }

    if hardware_pubkeys.len() != ESPER_V1_HARDWARE_PUBKEYS_LEN {
        return Err(AttestError::InvalidCertificate(format!(
            "Invalid hardware_pubkeys length: {} bytes (expected {ESPER_V1_HARDWARE_PUBKEYS_LEN})",
            hardware_pubkeys.len()
        )));
    }
    let dsk_p256 = &hardware_pubkeys[..ESPER_V1_P256_PUBKEY_LEN];
    let dsk_mldsa = &hardware_pubkeys[ESPER_V1_P256_PUBKEY_LEN..];
    if !matches!(dsk_p256[0], 0x02 | 0x03) {
        return Err(AttestError::InvalidCertificate(
            "DSK P-256 public key must be SEC1 compressed (0x02 or 0x03 prefix)".into(),
        ));
    }
    P256VerifyingKey::from_sec1_bytes(dsk_p256).map_err(|e| {
        AttestError::InvalidCertificate(format!("Invalid DSK P-256 public key: {e}"))
    })?;

    let auth = ParsedAuthData::parse(&env.auth_data).map_err(|e| {
        AttestError::InvalidCertificate(format!("Malformed authData in App Attest envelope: {e}"))
    })?;
    let environment = auth.validate_for_attestation()?;

    if environment == AppAttestEnvironment::Development && !allow_dev_env {
        return Err(AttestError::UntrustedRoot(
            "App Attest development environment rejected (use --allow-test-roots to permit)".into(),
        ));
    }

    let chain =
        verify_app_attest_cert_chain(&env.x5c, &store.roots_with_kind(), capture_time_unix_ms)?;

    let cert_nonce = extract_app_attest_nonce_from_cert(&chain.leaf_cert)?;
    verify_app_attest_binding(&env.auth_data, dsk_p256, Some(dsk_mldsa), &cert_nonce)?;

    let expected_cred_id: [u8; 32] = Sha256::digest(chain.leaf_uncompressed_pubkey).into();
    if auth.credential_id.as_slice() != expected_cred_id.as_slice() {
        return Err(AttestError::PublicKeyMismatch);
    }

    if !auth.credential_pubkey.is_empty() {
        let cose_uncompressed = parse_cose_p256_uncompressed(
            &auth.credential_pubkey,
            (auth.flags & AUTH_DATA_FLAG_ED) != 0,
        )?;
        if cose_uncompressed != chain.leaf_uncompressed_pubkey {
            return Err(AttestError::PublicKeyMismatch);
        }
    }

    let test_rp_id_hash: [u8; 32] = Sha256::digest(TEST_APP_ATTEST_APP_ID.as_bytes()).into();
    if !chain.used_test_root {
        if store.allowed_rp_id_hashes().is_empty() {
            return Err(AttestError::UntrustedRoot(
                "No trusted Apple App Attest App ID configured".into(),
            ));
        }
        if !store.allowed_rp_id_hashes().contains(&auth.rp_id_hash) {
            return Err(AttestError::UntrustedRoot(
                "App Attest rpIdHash does not match any trusted App ID".into(),
            ));
        }
    } else if !store.allowed_rp_id_hashes().contains(&auth.rp_id_hash)
        && auth.rp_id_hash != test_rp_id_hash
    {
        return Err(AttestError::UntrustedRoot(
            "Test App Attest rpIdHash does not match any trusted App ID".into(),
        ));
    }

    Ok(VerifiedAppAttest {
        environment,
        used_test_root: chain.used_test_root,
        rp_id_hash: auth.rp_id_hash,
        credential_id: expected_cred_id,
        cred_not_before_ms: chain.cred_not_before_ms,
        cred_not_after_ms: chain.cred_not_after_ms,
        root_subject: chain.root_subject,
    })
}

/// Checks App Attest envelope format, `authData` structure, and `ESPER-v1-DSK-BIND` nonce binding.
///
/// # Security Limitations
/// This helper does **not** verify the `x5c` X.509 certificate chain against the Apple App
/// Attestation Root CA, nor does it validate `rp_id_hash` or `credential_id`. Production callers
/// must use [`verify_app_attest_object`] or
/// [`TrustStore::validate_signer_cert_at_time`](crate::TrustStore::validate_signer_cert_at_time).
pub fn verify_app_attest_envelope(
    envelope: &AppAttestEnvelope,
    dsk_p256_pub: &[u8],
    dsk_mldsa_pub: Option<&[u8]>,
    allow_dev_env: bool,
) -> Result<(), AttestError> {
    if envelope.fmt != "apple-appattest" {
        return Err(AttestError::InvalidCertificate(format!(
            "Unsupported attestation format: {}",
            envelope.fmt
        )));
    }
    if envelope.x5c.is_empty() {
        return Err(AttestError::InvalidCertificate(
            "Missing certificate chain in x5c".into(),
        ));
    }

    let auth_data = ParsedAuthData::parse(&envelope.auth_data)?;
    if !allow_dev_env && auth_data.is_dev() {
        return Err(AttestError::UntrustedRoot(
            "App Attest development environment rejected (use --allow-test-roots to permit)".into(),
        ));
    }

    let cert_nonce = extract_app_attest_nonce(&envelope.x5c[0])?;
    verify_app_attest_binding(
        &envelope.auth_data,
        dsk_p256_pub,
        dsk_mldsa_pub,
        &cert_nonce,
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_attest_roots::{
        build_test_app_attest_envelope, encode_cose_p256_public_key, TEST_APP_ATTEST_APP_ID,
    };

    #[test]
    fn test_client_data_hash_and_nonce_computation() {
        let p256_pub = vec![0x02; 33];
        let mldsa_pub = vec![0x03; 1952];

        let cdh1 = compute_client_data_hash(&p256_pub, None);
        assert_eq!(cdh1.len(), 32);

        let cdh2 = compute_client_data_hash(&p256_pub, Some(&mldsa_pub));
        assert_eq!(cdh2.len(), 32);
        assert_ne!(cdh1, cdh2);

        let auth_data = vec![0x42; 60];
        let nonce = compute_app_attest_nonce(&auth_data, &cdh1);
        assert!(verify_app_attest_binding(&auth_data, &p256_pub, None, &nonce).is_ok());

        let mut tampered_p256 = p256_pub.clone();
        tampered_p256[5] ^= 0xff;
        assert!(verify_app_attest_binding(&auth_data, &tampered_p256, None, &nonce).is_err());
    }

    #[test]
    fn test_auth_data_parsing_and_validation() {
        let mut auth_data_bytes = vec![0u8; 87];
        auth_data_bytes[32] = AUTH_DATA_FLAG_AT;
        auth_data_bytes[37..53].copy_from_slice(&AAGUID_APP_ATTEST_PROD);
        auth_data_bytes[53..55].copy_from_slice(&32u16.to_be_bytes());

        let parsed = ParsedAuthData::parse(&auth_data_bytes).unwrap();
        assert!(parsed.is_prod());
        assert!(!parsed.is_dev());
        assert_eq!(parsed.credential_id.len(), 32);
        assert_eq!(
            parsed.validate_for_attestation().unwrap(),
            AppAttestEnvironment::Production
        );

        auth_data_bytes[37..53].copy_from_slice(&AAGUID_APP_ATTEST_DEV);
        let parsed_dev = ParsedAuthData::parse(&auth_data_bytes).unwrap();
        assert!(parsed_dev.is_dev());
        assert_eq!(
            parsed_dev.validate_for_attestation().unwrap(),
            AppAttestEnvironment::Development
        );
    }

    #[test]
    fn test_envelope_roundtrip_and_strict_nonce_extraction() {
        let dsk_sk = p256::ecdsa::SigningKey::from_slice(&[0x33u8; 32]).unwrap();
        let dsk_p256_pub = dsk_sk
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        let dsk_mldsa_pub = vec![0x44u8; 1952];

        let encoded = build_test_app_attest_envelope(
            &dsk_p256_pub,
            &dsk_mldsa_pub,
            TEST_APP_ATTEST_APP_ID,
            AAGUID_APP_ATTEST_DEV,
            1_700_000_000_000,
            1_700_259_200_000,
        )
        .unwrap();

        let decoded = AppAttestEnvelope::parse(&encoded).unwrap();
        assert_eq!(decoded.fmt, "apple-appattest");
        assert_eq!(decoded.x5c.len(), 2);

        let nonce = extract_app_attest_nonce(&decoded.x5c[0]).unwrap();
        assert!(verify_app_attest_binding(
            &decoded.auth_data,
            &dsk_p256_pub,
            Some(&dsk_mldsa_pub),
            &nonce
        )
        .is_ok());

        assert!(
            verify_app_attest_envelope(&decoded, &dsk_p256_pub, Some(&dsk_mldsa_pub), true).is_ok()
        );
        assert!(
            verify_app_attest_envelope(&decoded, &dsk_p256_pub, Some(&dsk_mldsa_pub), false)
                .is_err()
        );
    }

    #[test]
    fn test_strict_auth_data_and_envelope_reject_truncation_duplicates_and_trailing() {
        assert!(matches!(
            ParsedAuthData::parse(&[0u8; 40]),
            Err(AttestError::InvalidCertificate(_))
        ));
        assert!(matches!(
            ParsedAuthData::parse(&[0u8; 54]),
            Err(AttestError::InvalidCertificate(_))
        ));
        let mut short_cred = vec![0u8; 37 + 16 + 2 + 4];
        short_cred[53..55].copy_from_slice(&10u16.to_be_bytes());
        assert!(matches!(
            ParsedAuthData::parse(&short_cred),
            Err(AttestError::InvalidCertificate(_))
        ));

        let env = AppAttestEnvelope {
            fmt: "apple-appattest".into(),
            x5c: vec![],
            receipt: None,
            auth_data: vec![0u8; 87],
        };
        let mut with_trailing = env.encode().unwrap();
        with_trailing.extend_from_slice(&[0x00, 0x01]);
        assert!(matches!(
            AppAttestEnvelope::parse(&with_trailing),
            Err(AttestError::InvalidCertificate(ref msg)) if msg.contains("Trailing bytes")
        ));

        let mut dup_outer = Vec::new();
        {
            let mut enc = minicbor::encode::Encoder::new(&mut dup_outer);
            enc.map(3)
                .unwrap()
                .str("fmt")
                .unwrap()
                .str("apple-appattest")
                .unwrap()
                .str("fmt")
                .unwrap()
                .str("apple-appattest")
                .unwrap()
                .str("authData")
                .unwrap()
                .bytes(&[0u8; 87])
                .unwrap();
        }
        assert!(matches!(
            AppAttestEnvelope::parse(&dup_outer),
            Err(AttestError::InvalidCertificate(ref msg)) if msg.contains("Duplicate CBOR map key")
        ));

        let mut dup_inner = Vec::new();
        {
            let mut enc = minicbor::encode::Encoder::new(&mut dup_inner);
            enc.map(3)
                .unwrap()
                .str("fmt")
                .unwrap()
                .str("apple-appattest")
                .unwrap()
                .str("authData")
                .unwrap()
                .bytes(&[0u8; 87])
                .unwrap()
                .str("attStmt")
                .unwrap()
                .map(2)
                .unwrap()
                .str("x5c")
                .unwrap()
                .array(0)
                .unwrap()
                .str("x5c")
                .unwrap()
                .array(0)
                .unwrap();
        }
        assert!(matches!(
            AppAttestEnvelope::parse(&dup_inner),
            Err(AttestError::InvalidCertificate(ref msg)) if msg.contains("Duplicate CBOR map key")
        ));
    }

    #[test]
    fn test_extract_nonce_rejects_non_x509_garbage() {
        let mut fake = vec![0x30, 0x35];
        fake.extend_from_slice(&[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x08, 0x02,
        ]);
        fake.extend_from_slice(&[0x04, 0x20]);
        fake.extend_from_slice(&[0x77u8; 32]);
        assert!(matches!(
            extract_app_attest_nonce(&fake),
            Err(AttestError::InvalidCertificate(_))
        ));
    }

    #[test]
    fn test_cose_key_parser_valid_and_rejects_trailing() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[0x55u8; 32]).unwrap();
        let pt = sk.verifying_key().to_encoded_point(false);
        let bytes = pt.as_bytes();
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(&bytes[1..33]);
        y.copy_from_slice(&bytes[33..65]);
        let mut cose = encode_cose_p256_public_key(&x, &y).unwrap();
        let parsed = parse_cose_p256_uncompressed(&cose, false).unwrap();
        assert_eq!(&parsed[..], bytes);

        cose.push(0x00);
        assert!(parse_cose_p256_uncompressed(&cose, false).is_err());
    }

    #[test]
    fn test_app_attest_envelope_rejects_inflated_map_headers_without_oom() {
        let u64_max_map = [0xBB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        assert!(matches!(
            AppAttestEnvelope::parse(&u64_max_map),
            Err(AttestError::InvalidCertificate(_))
        ));

        let huge_u32_map = [0xBA, 0x20, 0x00, 0x00, 0x00];
        assert!(matches!(
            AppAttestEnvelope::parse(&huge_u32_map),
            Err(AttestError::InvalidCertificate(_))
        ));

        let mut crafted_inner = Vec::new();
        {
            let mut enc = minicbor::encode::Encoder::new(&mut crafted_inner);
            enc.map(1).unwrap().str("attStmt").unwrap();
        }
        crafted_inner.extend_from_slice(&u64_max_map);
        assert!(matches!(
            AppAttestEnvelope::parse(&crafted_inner),
            Err(AttestError::InvalidCertificate(_))
        ));
    }
}
