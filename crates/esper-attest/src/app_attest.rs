//! App Attest verification logic, nonce binding, and CBOR envelope helpers (see `docs/format/cddl/esper-v1.cddl`).

use crate::error::AttestError;
use esper_types::TAG_DSK_BIND;
use sha2::{Digest, Sha256};

/// Development / Sandbox App Attest AAGUID (`"appattestdevelop"`).
pub const AAGUID_APP_ATTEST_DEV: [u8; 16] = *b"appattestdevelop";

/// Production App Attest AAGUID (`"appattest\0\0\0\0\0\0\0"`).
pub const AAGUID_APP_ATTEST_PROD: [u8; 16] = *b"appattest\0\0\0\0\0\0\0";

/// Apple App Attest nonce extension OID: `1.2.840.113635.100.8.2`
pub const APPLE_APP_ATTEST_NONCE_OID: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x08, 0x02];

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

        let mut seen_outer = std::collections::HashSet::new();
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
                    let mut seen_inner = std::collections::HashSet::new();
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

        // Map with 3 keys: attStmt (7), authData (8), fmt (3)
        // Canonical CBOR sort order by length then lexicographic:
        // 1. "fmt" (len 3)
        // 2. "attStmt" (len 7)
        // 3. "authData" (len 8)
        encoder
            .map(3)
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;

        // 1. "fmt"
        encoder
            .str("fmt")
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
        encoder
            .str(&self.fmt)
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;

        // 2. "attStmt" -> map
        let att_entries = if self.receipt.is_some() { 2 } else { 1 };
        encoder
            .str("attStmt")
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
        encoder
            .map(att_entries)
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;

        // Keys inside attStmt: "x5c" (len 3), "receipt" (len 7)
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

        // 3. "authData"
        encoder
            .str("authData")
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;
        encoder
            .bytes(&self.auth_data)
            .map_err(|e| AttestError::InvalidCertificate(e.to_string()))?;

        Ok(buf)
    }
}

/// Extracts the 32-byte App Attest nonce from the X.509 extension (OID `1.2.840.113635.100.8.2`).
///
/// # Security Limitations
/// Scans raw DER bytes for the OID sequence rather than performing full ASN.1 X.509 certificate
/// parsing or extension signature validation. Do not treat a bare extraction pass as cryptographic
/// authenticity proof of the certificate chain.
pub fn extract_app_attest_nonce(cert_der: &[u8]) -> Result<[u8; 32], AttestError> {
    // Scan for the OID sequence: 06 09 2a 86 48 86 f7 63 64 08 02
    let needle = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x08, 0x02,
    ];
    let pos = cert_der
        .windows(needle.len())
        .position(|w| w == needle)
        .ok_or_else(|| {
            AttestError::InvalidCertificate(
                "Certificate does not contain App Attest nonce extension (1.2.840.113635.100.8.2)"
                    .into(),
            )
        })?;

    let remainder = &cert_der[pos + needle.len()..];

    // Remainder contains optional BOOLEAN criticality (01 01 xx), followed by OCTET STRING (04 len ...)
    let mut offset = 0;
    if remainder.len() >= 3 && remainder[0] == 0x01 && remainder[1] == 0x01 {
        offset += 3;
    }

    if remainder.len() <= offset + 2 {
        return Err(AttestError::InvalidCertificate(
            "Malformed extension value".into(),
        ));
    }

    if remainder[offset] != 0x04 {
        return Err(AttestError::InvalidCertificate(
            "Expected OCTET STRING in extension value".into(),
        ));
    }

    let mut ext_len = remainder[offset + 1] as usize;
    let mut val_offset = offset + 2;
    if ext_len & 0x80 != 0 {
        let num_bytes = ext_len & 0x7f;
        if !(1..=4).contains(&num_bytes) {
            return Err(AttestError::InvalidCertificate(format!(
                "Invalid DER extension length byte count: {num_bytes}"
            )));
        }
        ext_len = 0;
        for i in 0..num_bytes {
            let idx = val_offset.checked_add(i).ok_or_else(|| {
                AttestError::InvalidCertificate("Extension length offset overflow".into())
            })?;
            let byte = *remainder.get(idx).ok_or_else(|| {
                AttestError::InvalidCertificate("Truncated extension length".into())
            })?;
            ext_len = ext_len
                .checked_shl(8)
                .and_then(|v| v.checked_add(byte as usize))
                .ok_or_else(|| {
                    AttestError::InvalidCertificate("Extension length overflow".into())
                })?;
        }
        val_offset = val_offset.checked_add(num_bytes).ok_or_else(|| {
            AttestError::InvalidCertificate("Extension value offset overflow".into())
        })?;
    }

    let end = val_offset.checked_add(ext_len).ok_or_else(|| {
        AttestError::InvalidCertificate("Extension value end offset overflow".into())
    })?;
    let val = remainder
        .get(val_offset..end)
        .ok_or_else(|| AttestError::InvalidCertificate("Truncated extension value".into()))?;

    // Inside the extension value OCTET STRING, it may directly be 32 bytes or an inner OCTET STRING / SEQUENCE
    if val.len() == 32 {
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(val);
        return Ok(nonce);
    } else if val.len() >= 34 && val[0] == 0x04 && val[1] == 0x20 {
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&val[2..34]);
        return Ok(nonce);
    } else if val.len() >= 32 {
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&val[val.len() - 32..]);
        return Ok(nonce);
    }

    Err(AttestError::InvalidCertificate(format!(
        "Unexpected nonce extension length: {} bytes (expected 32)",
        val.len()
    )))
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

/// Parses an App Attest CBOR envelope, checks environment/format fields, and verifies nonce binding.
///
/// # Security Limitations
/// This function checks envelope structure, `authData` flags, and `ESPER-v1-DSK-BIND` nonce
/// equality only. It does **not** verify the `x5c` X.509 certificate chain against the Apple App
/// Attestation Root CA, nor does it validate `rp_id_hash` or `credential_id`. Production callers
/// must use [`TrustStore::validate_signer_cert`](crate::TrustStore::validate_signer_cert) with
/// `allow_test_roots = false`.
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

/// Builds a synthetic DER certificate holding the App Attest nonce extension for testing.
pub fn build_mock_app_attest_cert(nonce: &[u8; 32]) -> Vec<u8> {
    let mut cert = Vec::new();
    // Minimal outer SEQUENCE
    cert.extend_from_slice(&[0x30, 0x81, 0x5a]); // SEQUENCE (len ~90)
    cert.extend_from_slice(b"MOCK-CERT-PREFIX-DATA");
    // Extension: OID
    cert.extend_from_slice(&[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x08, 0x02,
    ]);
    // OCTET STRING containing the 32-byte nonce
    cert.extend_from_slice(&[0x04, 0x20]);
    cert.extend_from_slice(nonce);
    cert.extend_from_slice(b"MOCK-CERT-SUFFIX-DATA");
    cert
}

/// Builds a mock AppAttestEnvelope for testing.
pub fn build_mock_app_attest_envelope(
    auth_data: Vec<u8>,
    nonce: &[u8; 32],
    receipt: Option<Vec<u8>>,
) -> AppAttestEnvelope {
    let cert = build_mock_app_attest_cert(nonce);
    AppAttestEnvelope {
        fmt: "apple-appattest".into(),
        x5c: vec![cert],
        receipt,
        auth_data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_data_hash_and_nonce_computation() {
        let p256_pub = vec![0x02; 33];
        let mldsa_pub = vec![0x03; 1952];

        // P-256 only binding helper
        let cdh1 = compute_client_data_hash(&p256_pub, None);
        assert_eq!(cdh1.len(), 32);

        // Hybrid binding helper (Suites 0x0001 / 0x0002)
        let cdh2 = compute_client_data_hash(&p256_pub, Some(&mldsa_pub));
        assert_eq!(cdh2.len(), 32);
        assert_ne!(cdh1, cdh2);

        // Nonce computation
        let auth_data = vec![0x42; 60];
        let nonce = compute_app_attest_nonce(&auth_data, &cdh1);
        assert_eq!(nonce.len(), 32);

        // Binding verification should succeed
        assert!(verify_app_attest_binding(&auth_data, &p256_pub, None, &nonce).is_ok());

        // Binding verification with tampered public key should fail
        let mut tampered_p256 = p256_pub.clone();
        tampered_p256[5] ^= 0xff;
        assert!(verify_app_attest_binding(&auth_data, &tampered_p256, None, &nonce).is_err());
    }

    #[test]
    fn test_auth_data_parsing() {
        let mut auth_data_bytes = vec![0u8; 37 + 16 + 2 + 10];
        auth_data_bytes[37..53].copy_from_slice(&AAGUID_APP_ATTEST_PROD);
        auth_data_bytes[53..55].copy_from_slice(&10u16.to_be_bytes()); // cred len = 10

        let parsed = ParsedAuthData::parse(&auth_data_bytes).unwrap();
        assert!(parsed.is_prod());
        assert!(!parsed.is_dev());
        assert_eq!(parsed.credential_id.len(), 10);

        // Dev environment
        auth_data_bytes[37..53].copy_from_slice(&AAGUID_APP_ATTEST_DEV);
        let parsed_dev = ParsedAuthData::parse(&auth_data_bytes).unwrap();
        assert!(parsed_dev.is_dev());
        assert!(!parsed_dev.is_prod());
    }

    #[test]
    fn test_envelope_roundtrip_and_verification() {
        let p256_pub = vec![0x02; 33];
        let mut auth_data = vec![0x55; 37 + 16 + 2 + 10];
        auth_data[37..53].copy_from_slice(&AAGUID_APP_ATTEST_DEV);
        auth_data[53..55].copy_from_slice(&10u16.to_be_bytes());
        let cdh = compute_client_data_hash(&p256_pub, None);
        let nonce = compute_app_attest_nonce(&auth_data, &cdh);

        let env = build_mock_app_attest_envelope(auth_data, &nonce, Some(vec![1, 2, 3]));
        let encoded = env.encode().unwrap();
        let decoded = AppAttestEnvelope::parse(&encoded).unwrap();

        assert_eq!(env.fmt, decoded.fmt);
        assert_eq!(env.x5c.len(), decoded.x5c.len());
        assert_eq!(env.auth_data, decoded.auth_data);
        assert_eq!(env.receipt, decoded.receipt);

        // Verify envelope
        let res = verify_app_attest_envelope(&decoded, &p256_pub, None, true);
        assert!(res.is_ok());
    }

    #[test]
    fn test_strict_auth_data_and_envelope_reject_truncation_duplicates_and_trailing() {
        // 1. Truncated AAGUID (40 bytes)
        assert!(matches!(
            ParsedAuthData::parse(&[0u8; 40]),
            Err(AttestError::InvalidCertificate(_))
        ));
        // 2. Truncated credentialIdLength (54 bytes)
        assert!(matches!(
            ParsedAuthData::parse(&[0u8; 54]),
            Err(AttestError::InvalidCertificate(_))
        ));
        // 3. credentialIdLength exceeds remaining bytes
        let mut short_cred = vec![0u8; 37 + 16 + 2 + 4];
        short_cred[53..55].copy_from_slice(&10u16.to_be_bytes());
        assert!(matches!(
            ParsedAuthData::parse(&short_cred),
            Err(AttestError::InvalidCertificate(_))
        ));

        // 4. Trailing bytes after AppAttestEnvelope CBOR
        let mut auth_data = vec![0u8; 37 + 16 + 2 + 4];
        auth_data[53..55].copy_from_slice(&4u16.to_be_bytes());
        let env = build_mock_app_attest_envelope(auth_data.clone(), &[0x11; 32], None);
        let mut with_trailing = env.encode().unwrap();
        with_trailing.extend_from_slice(&[0x00, 0x01]);
        assert!(matches!(
            AppAttestEnvelope::parse(&with_trailing),
            Err(AttestError::InvalidCertificate(ref msg)) if msg.contains("Trailing bytes")
        ));

        // 5. Duplicate outer key ("fmt") in AppAttestEnvelope CBOR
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
                .bytes(&auth_data)
                .unwrap();
        }
        assert!(matches!(
            AppAttestEnvelope::parse(&dup_outer),
            Err(AttestError::InvalidCertificate(ref msg)) if msg.contains("Duplicate CBOR map key")
        ));

        // 6. Duplicate inner attStmt key ("x5c")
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
                .bytes(&auth_data)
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
    fn test_extract_nonce_success() {
        let expected_nonce = [0x77u8; 32];
        let cert = build_mock_app_attest_cert(&expected_nonce);
        let extracted = extract_app_attest_nonce(&cert).unwrap();
        assert_eq!(extracted, expected_nonce);
    }

    #[test]
    fn test_extract_nonce_rejects_truncated_and_overflow_der_lengths() {
        let oid_prefix = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x08, 0x02,
        ];

        // Case 1: OID + [0x04, 0x7f, 0x01, 0x02] (short-form truncated length 127 on 2 remaining bytes)
        let mut truncated_short = oid_prefix.to_vec();
        truncated_short.extend_from_slice(&[0x04, 0x7f, 0x01, 0x02]);
        assert!(matches!(
            extract_app_attest_nonce(&truncated_short),
            Err(AttestError::InvalidCertificate(_))
        ));

        // Case 2: OID + [0x04, 0x88, 0xFF*8, 0x00] (8-byte length > 4 / usize::MAX overflow)
        let mut overflow_long = oid_prefix.to_vec();
        overflow_long.extend_from_slice(&[0x04, 0x88]);
        overflow_long.extend_from_slice(&[0xFF; 8]);
        overflow_long.push(0x00);
        assert!(matches!(
            extract_app_attest_nonce(&overflow_long),
            Err(AttestError::InvalidCertificate(_))
        ));

        // Case 3: OID + [0x04, 0x80, 0x01, 0x02] (indefinite DER length)
        let mut indefinite_len = oid_prefix.to_vec();
        indefinite_len.extend_from_slice(&[0x04, 0x80, 0x01, 0x02]);
        assert!(matches!(
            extract_app_attest_nonce(&indefinite_len),
            Err(AttestError::InvalidCertificate(_))
        ));

        // Case 4: OID + [0x04, 0x84, 0xFF*4, 0x00] (max 4-byte DER length truncated)
        let mut max_u32_len = oid_prefix.to_vec();
        max_u32_len.extend_from_slice(&[0x04, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        assert!(matches!(
            extract_app_attest_nonce(&max_u32_len),
            Err(AttestError::InvalidCertificate(_))
        ));
    }

    #[test]
    fn test_app_attest_envelope_rejects_inflated_map_headers_without_oom() {
        // 1. 9-byte outer CBOR map header claiming u64::MAX keys (0xBB + 8 * 0xFF)
        let u64_max_map = [0xBB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        assert!(matches!(
            AppAttestEnvelope::parse(&u64_max_map),
            Err(AttestError::InvalidCertificate(_))
        ));

        // 2. 5-byte outer CBOR map header claiming 0x2000_0000 keys
        let huge_u32_map = [0xBA, 0x20, 0x00, 0x00, 0x00];
        assert!(matches!(
            AppAttestEnvelope::parse(&huge_u32_map),
            Err(AttestError::InvalidCertificate(_))
        ));

        // 3. Valid outer header with attStmt inner map claiming u64::MAX keys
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
