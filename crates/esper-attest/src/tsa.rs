//! RFC 3161 TimeStampReq builder and offline CMS/TSTInfo verifier
//! (see `docs/adr/ADR-008-time-anchoring-rfc3161-roughtime.md` and RFC 9881/9882).

use crate::error::AttestError;
use crate::tsa_roots::TsaTrustStore;
use crate::x509::{
    parse_generalized_time_bytes, verify_signature_with_spki, verify_tsa_cert_chain, HashAlg,
    OID_SHA256,
};
use const_oid::ObjectIdentifier;
use der::{Decode, Tag};
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::AlgorithmIdentifierOwned;
use x509_cert::name::Name;
use x509_cert::Certificate;

const MAX_TSA_TOKEN_BYTES: usize = 64 * 1024;
const MAX_ACCURACY_MS: u64 = 60_000;

const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const OID_CT_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const OID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const OID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const OID_SIGNING_CERT: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.12");
const OID_SIGNING_CERT_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const OID_SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");

/// Result of offline cryptographic RFC 3161 `TimeStampToken` verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTimestamp {
    pub gen_time_unix_ms: u64,
    pub gen_time_iso: String,
    pub accuracy_ms: u64,
    pub message_imprint: Vec<u8>,
    pub hash_alg_oid: String,
    pub tsa_subject: String,
    pub trusted_root_subject: String,
    pub used_test_root: bool,
    pub pq_protected: bool,
}

/// Builds a standard DER-encoded RFC 3161 `TimeStampReq` for a 32-byte SHA-256 digest
/// with `certReq = TRUE`.
pub fn build_tsa_request_sha256(digest: &[u8; 32]) -> Vec<u8> {
    let mut req = Vec::with_capacity(59);
    req.push(0x30); // SEQUENCE
    req.push(0x39); // Length 57
                    // version INTEGER 1
    req.extend_from_slice(&[0x02, 0x01, 0x01]);
    // messageImprint SEQUENCE
    req.extend_from_slice(&[0x30, 0x31]); // Length 49
                                          // AlgorithmIdentifier: SHA-256 with NULL parameter
    req.extend_from_slice(&[
        0x30, 0x0d, // SEQUENCE, len 13
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
        0x01, // OID 2.16.840.1.101.3.4.2.1
        0x05, 0x00, // NULL
    ]);
    // hashedMessage: OCTET STRING, len 32
    req.extend_from_slice(&[0x04, 0x20]);
    req.extend_from_slice(digest);
    // certReq: BOOLEAN TRUE
    req.extend_from_slice(&[0x01, 0x01, 0xff]);
    req
}

/// Extracts a canonical DER `TimeStampToken` (`ContentInfo`) from an HTTP `TimeStampResp`.
///
/// Enforces strict DER framing, zero trailing bytes, `PKIStatus` ∈ `{0 (granted), 1 (grantedWithMods)}`,
/// and presence of a complete `timeStampToken` `SEQUENCE`.
pub fn extract_timestamp_token_from_resp(resp_der: &[u8]) -> Result<Vec<u8>, AttestError> {
    if resp_der.is_empty() || resp_der.len() > MAX_TSA_TOKEN_BYTES {
        return Err(AttestError::InvalidTimeToken(format!(
            "Invalid TimeStampResp length: {} bytes",
            resp_der.len()
        )));
    }
    let outer = read_der_tlv_exact(resp_der, 0x30, "TimeStampResp")?;
    let (status_info_tlv, rest) = read_der_tlv(outer.body)?;
    if status_info_tlv.tag != 0x30 {
        return Err(AttestError::InvalidTimeToken(
            "TimeStampResp missing PKIStatusInfo SEQUENCE".into(),
        ));
    }
    let (pki_status_tlv, _) = read_der_tlv(status_info_tlv.body)?;
    if pki_status_tlv.tag != 0x02 || pki_status_tlv.body.len() != 1 || pki_status_tlv.body[0] > 1 {
        return Err(AttestError::InvalidTimeToken(
            "RFC 3161 TimeStampResp PKIStatus was not granted (expected 0 or 1)".into(),
        ));
    }
    if rest.is_empty() {
        return Err(AttestError::InvalidTimeToken(
            "RFC 3161 TimeStampResp missing timeStampToken".into(),
        ));
    }
    let (token_tlv, trailing) = read_der_tlv(rest)?;
    if token_tlv.tag != 0x30 || !trailing.is_empty() {
        return Err(AttestError::InvalidTimeToken(
            "RFC 3161 TimeStampResp contains malformed or trailing data after timeStampToken"
                .into(),
        ));
    }
    Ok(token_tlv.full.to_vec())
}

/// Lightweight parser returning `(gen_time_unix_ms, accuracy_ms)` from a canonical `TimeStampToken`.
/// Rejects malformed tokens or unwrapped `TimeStampResp` envelopes.
pub fn parse_timestamp_token_gen_time_and_accuracy_ms(
    token_der: &[u8],
) -> Result<(u64, u64), AttestError> {
    let parsed = parse_content_info_and_tst_info(token_der)?;
    Ok((parsed.tst.gen_time_unix_ms, parsed.tst.accuracy_ms))
}

/// Lightweight parser returning `TSTInfo.genTime` (Unix ms) from a canonical `TimeStampToken`.
/// Rejects malformed tokens or unwrapped `TimeStampResp` envelopes.
pub fn parse_timestamp_token_gen_time_ms(token_der: &[u8]) -> Result<u64, AttestError> {
    let (gen_time_unix_ms, _) = parse_timestamp_token_gen_time_and_accuracy_ms(token_der)?;
    Ok(gen_time_unix_ms)
}

/// Performs full offline cryptographic verification of a canonical DER RFC 3161 `TimeStampToken`
/// (`ContentInfo(id-signedData)`).
///
/// Rejects raw `TimeStampResp` envelopes fail-closed (call `extract_timestamp_token_from_resp` at
/// the HTTP boundary).
pub fn verify_rfc3161_token(
    token_der: &[u8],
    expected_sha256_digest: Option<&[u8; 32]>,
    trust_store: &TsaTrustStore,
) -> Result<VerifiedTimestamp, AttestError> {
    let parsed = parse_content_info_and_tst_info(token_der)?;

    // 1. Validate MessageImprint
    if let Some(expected) = expected_sha256_digest {
        if parsed.tst.hash_alg_oid != OID_SHA256 {
            return Err(AttestError::TimeBoundsViolation(format!(
                "Expected SHA-256 MessageImprint, got {}",
                parsed.tst.hash_alg_oid
            )));
        }
        if parsed.tst.message_imprint.as_slice() != expected {
            return Err(AttestError::TimeBoundsViolation(
                "RFC 3161 MessageImprint does not match expected Final_Chain_Hash".into(),
            ));
        }
    } else {
        let hash_alg = HashAlg::from_oid(&parsed.tst.hash_alg_oid).ok_or_else(|| {
            AttestError::InvalidTimeToken(format!(
                "Unsupported MessageImprint hash algorithm: {}",
                parsed.tst.hash_alg_oid
            ))
        })?;
        if parsed.tst.message_imprint.len() != hash_alg.digest_len() {
            return Err(AttestError::InvalidTimeToken(format!(
                "MessageImprint length {} does not match {:?}",
                parsed.tst.message_imprint.len(),
                hash_alg
            )));
        }
    }

    // 2. Validate SignerInfo (require exactly 1 signer)
    if parsed.signer_infos.len() != 1 {
        return Err(AttestError::InvalidTimeToken(format!(
            "Expected exactly 1 CMS SignerInfo in TimeStampToken, got {}",
            parsed.signer_infos.len()
        )));
    }
    let signer = &parsed.signer_infos[0];

    let cms_digest_alg = HashAlg::from_oid(&signer.digest_alg.oid).ok_or_else(|| {
        AttestError::InvalidTimeToken(format!(
            "Unsupported or weak CMS SignerInfo digestAlgorithm: {}",
            signer.digest_alg.oid
        ))
    })?;
    if !parsed
        .digest_algorithms
        .iter()
        .any(|alg| alg.oid == signer.digest_alg.oid)
    {
        return Err(AttestError::InvalidTimeToken(
            "SignerInfo.digestAlgorithm absent from SignedData.digestAlgorithms".into(),
        ));
    }

    // 3. Validate mandatory signedAttrs (RFC 5652 §5.3 + ESSCertID/ESSCertIDv2)
    let signed_attrs = signer.signed_attrs.as_ref().ok_or_else(|| {
        AttestError::InvalidTimeToken("CMS SignerInfo missing mandatory signedAttrs".into())
    })?;

    verify_signed_attrs_content_type_and_digest(
        &signed_attrs.attrs,
        &parsed.tst_info_raw,
        cms_digest_alg,
    )?;

    // 4. Match SignerIdentifier to embedded leaf certificate (keeping exact raw DER for ESSCertIDv2)
    if parsed.certificates.is_empty() {
        return Err(AttestError::InvalidTimeToken(
            "TimeStampToken embeds no X.509 certificates".into(),
        ));
    }
    let (leaf_idx, leaf_entry) = match_signer_certificate(&signer.sid, &parsed.certificates)?;

    // 5. Verify RFC 5816 ESSCertIDv2 (legacy SHA-1 ESSCertID v1 rejected fail-closed)
    verify_signing_certificate_attr(&signed_attrs.attrs, leaf_entry)?;

    // 6. Verify CMS SignerInfo signature over canonical SET (0x31) of signedAttrs
    let signer_is_pq = verify_signature_with_spki(
        &signed_attrs.canonical_set_der,
        &signer.signature_alg,
        &signer.signature,
        &leaf_entry.cert.tbs_certificate.subject_public_key_info,
        Some(cms_digest_alg),
    )?;

    // 7. Verify TSA certificate chain at TSTInfo.genTime (archival validity)
    let intermediates: Vec<Certificate> = parsed
        .certificates
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != leaf_idx)
        .map(|(_, c)| c.cert.clone())
        .collect();
    let roots = trust_store.roots_with_kind();
    let chain = verify_tsa_cert_chain(
        &leaf_entry.cert,
        &intermediates,
        &roots,
        parsed.tst.gen_time_unix_ms,
    )?;

    Ok(VerifiedTimestamp {
        gen_time_unix_ms: parsed.tst.gen_time_unix_ms,
        gen_time_iso: parsed.tst.gen_time_iso,
        accuracy_ms: parsed.tst.accuracy_ms,
        message_imprint: parsed.tst.message_imprint,
        hash_alg_oid: parsed.tst.hash_alg_oid.to_string(),
        tsa_subject: chain.leaf_subject,
        trusted_root_subject: chain.root_subject,
        used_test_root: chain.used_test_root,
        pq_protected: signer_is_pq && chain.all_links_pq,
    })
}

// ==============================================================================
// Internal Strict DER / CMS / TSTInfo Structures & Parsers
// ==============================================================================

struct DerTlv<'a> {
    tag: u8,
    body: &'a [u8],
    full: &'a [u8],
}

fn read_der_tlv(bytes: &[u8]) -> Result<(DerTlv<'_>, &[u8]), AttestError> {
    let tag = *bytes
        .first()
        .ok_or_else(|| AttestError::InvalidTimeToken("Empty DER element".into()))?;
    let len_byte = *bytes
        .get(1)
        .ok_or_else(|| AttestError::InvalidTimeToken("Truncated DER length".into()))?;

    let (content_len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else if len_byte == 0x80 {
        return Err(AttestError::InvalidTimeToken(
            "Indefinite DER length is forbidden".into(),
        ));
    } else {
        let count = (len_byte & 0x7F) as usize;
        if count > 4 {
            return Err(AttestError::InvalidTimeToken(
                "Oversized DER length field".into(),
            ));
        }
        let header_end = 2 + count;
        let len_slice = bytes.get(2..header_end).ok_or_else(|| {
            AttestError::InvalidTimeToken("Truncated multi-byte DER length".into())
        })?;
        if len_slice[0] == 0 {
            return Err(AttestError::InvalidTimeToken(
                "Non-minimal DER length encoding".into(),
            ));
        }
        let mut len = 0usize;
        for &b in len_slice {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return Err(AttestError::InvalidTimeToken(
                "Non-canonical long-form DER length".into(),
            ));
        }
        (len, header_end)
    };

    let content_end = header_len
        .checked_add(content_len)
        .ok_or_else(|| AttestError::InvalidTimeToken("DER length overflow".into()))?;
    let body = bytes
        .get(header_len..content_end)
        .ok_or_else(|| AttestError::InvalidTimeToken("Truncated DER content".into()))?;
    Ok((
        DerTlv {
            tag,
            body,
            full: &bytes[..content_end],
        },
        &bytes[content_end..],
    ))
}

fn read_der_tlv_exact<'a>(
    bytes: &'a [u8],
    expected_tag: u8,
    ctx: &str,
) -> Result<DerTlv<'a>, AttestError> {
    let (tlv, rest) = read_der_tlv(bytes)?;
    if tlv.tag != expected_tag {
        return Err(AttestError::InvalidTimeToken(format!(
            "{ctx}: expected tag 0x{expected_tag:02x}, got 0x{:02x}",
            tlv.tag
        )));
    }
    if !rest.is_empty() {
        return Err(AttestError::InvalidTimeToken(format!(
            "{ctx}: unexpected trailing bytes ({})",
            rest.len()
        )));
    }
    Ok(tlv)
}

struct ParsedCertEntry {
    raw_der: Vec<u8>,
    cert: Certificate,
}

struct ParsedSignedAttrs {
    canonical_set_der: Vec<u8>,
    attrs: Vec<ParsedAttribute>,
}

struct ParsedAttribute {
    oid: ObjectIdentifier,
    values: Vec<Vec<u8>>, // full DER TLVs inside the attribute SET
}

enum ParsedSid {
    IssuerAndSerialNumber { issuer: Name, serial_bytes: Vec<u8> },
    SubjectKeyIdentifier(Vec<u8>),
}

struct ParsedSignerInfo {
    sid: ParsedSid,
    digest_alg: AlgorithmIdentifierOwned,
    signed_attrs: Option<ParsedSignedAttrs>,
    signature_alg: AlgorithmIdentifierOwned,
    signature: Vec<u8>,
}

struct ParsedTstInfo {
    hash_alg_oid: ObjectIdentifier,
    message_imprint: Vec<u8>,
    gen_time_unix_ms: u64,
    gen_time_iso: String,
    accuracy_ms: u64,
}

struct ParsedToken {
    digest_algorithms: Vec<AlgorithmIdentifierOwned>,
    tst_info_raw: Vec<u8>,
    tst: ParsedTstInfo,
    certificates: Vec<ParsedCertEntry>,
    signer_infos: Vec<ParsedSignerInfo>,
}

fn parse_content_info_and_tst_info(token_der: &[u8]) -> Result<ParsedToken, AttestError> {
    if token_der.is_empty() || token_der.len() > MAX_TSA_TOKEN_BYTES {
        return Err(AttestError::InvalidTimeToken(format!(
            "Invalid TimeStampToken size: {} bytes",
            token_der.len()
        )));
    }
    let ci = read_der_tlv_exact(token_der, 0x30, "ContentInfo")?;
    let (ct_tlv, rest) = read_der_tlv(ci.body)?;
    let ct_oid = ObjectIdentifier::from_der(ct_tlv.full).map_err(|e| {
        AttestError::InvalidTimeToken(format!("Malformed ContentInfo contentType OID: {e}"))
    })?;
    if ct_oid != OID_SIGNED_DATA {
        return Err(AttestError::InvalidTimeToken(format!(
            "Expected CMS SignedData (1.2.840.113549.1.7.2), got {ct_oid}"
        )));
    }
    let explicit_content = read_der_tlv_exact(rest, 0xa0, "ContentInfo.content")?;
    let signed_data = read_der_tlv_exact(explicit_content.body, 0x30, "SignedData")?;

    // SignedData fields: version, digestAlgorithms, encapContentInfo, [0] certificates, [1] crls, signerInfos
    let (version_tlv, mut cur) = read_der_tlv(signed_data.body)?;
    if version_tlv.tag != 0x02 || version_tlv.body != [3] {
        return Err(AttestError::InvalidTimeToken(
            "SignedData.version must be 3 for id-ct-TSTInfo eContentType (RFC 5652 §5.1)".into(),
        ));
    }
    let (digest_algs_tlv, next) = read_der_tlv(cur)?;
    if digest_algs_tlv.tag != 0x31 {
        return Err(AttestError::InvalidTimeToken(
            "SignedData missing digestAlgorithms SET".into(),
        ));
    }
    cur = next;

    let mut digest_algorithms = Vec::new();
    let mut da_cur = digest_algs_tlv.body;
    while !da_cur.is_empty() {
        let (alg_tlv, da_next) = read_der_tlv(da_cur)?;
        let alg = AlgorithmIdentifierOwned::from_der(alg_tlv.full)
            .map_err(|e| AttestError::InvalidTimeToken(format!("Invalid digestAlgorithm: {e}")))?;
        digest_algorithms.push(alg);
        da_cur = da_next;
    }

    // encapContentInfo SEQUENCE
    let (encap_tlv, next) = read_der_tlv(cur)?;
    if encap_tlv.tag != 0x30 {
        return Err(AttestError::InvalidTimeToken(
            "SignedData missing encapContentInfo SEQUENCE".into(),
        ));
    }
    cur = next;

    let (econtent_type_tlv, encap_rest) = read_der_tlv(encap_tlv.body)?;
    let econtent_type = ObjectIdentifier::from_der(econtent_type_tlv.full).map_err(|e| {
        AttestError::InvalidTimeToken(format!("Malformed encapContentInfo.eContentType: {e}"))
    })?;
    if econtent_type != OID_CT_TST_INFO {
        return Err(AttestError::InvalidTimeToken(format!(
            "Expected id-ct-TSTInfo eContentType, got {econtent_type}"
        )));
    }
    let econtent_explicit = read_der_tlv_exact(encap_rest, 0xa0, "encapContentInfo.eContent")?;
    let tst_octet = read_der_tlv_exact(econtent_explicit.body, 0x04, "TSTInfo OCTET STRING")?;
    let tst_info_raw = tst_octet.body.to_vec();
    let tst = parse_tst_info(&tst_info_raw)?;

    // Optional [0] IMPLICIT certificates (tag 0xa0)
    let mut certificates = Vec::new();
    if let Some(&0xa0) = cur.first() {
        let (certs_tlv, next) = read_der_tlv(cur)?;
        cur = next;
        let mut c_cur = certs_tlv.body;
        while !c_cur.is_empty() {
            let (elem_tlv, c_next) = read_der_tlv(c_cur)?;
            if elem_tlv.tag != 0x30 {
                return Err(AttestError::InvalidCertificate(format!(
                    "Unexpected tag 0x{:02x} in SignedData.certificates (expected X.509 Certificate SEQUENCE)",
                    elem_tlv.tag
                )));
            }
            let cert = Certificate::from_der(elem_tlv.full).map_err(|e| {
                AttestError::InvalidCertificate(format!(
                    "Malformed certificate in SignedData.certificates: {e}"
                ))
            })?;
            certificates.push(ParsedCertEntry {
                raw_der: elem_tlv.full.to_vec(),
                cert,
            });
            c_cur = c_next;
        }
    }

    // Optional [1] IMPLICIT crls (tag 0xa1)
    if let Some(&0xa1) = cur.first() {
        let (_, next) = read_der_tlv(cur)?;
        cur = next;
    }

    // signerInfos SET
    let si_set = read_der_tlv_exact(cur, 0x31, "SignedData.signerInfos")?;
    let mut signer_infos = Vec::new();
    let mut si_cur = si_set.body;
    while !si_cur.is_empty() {
        let (si_tlv, si_next) = read_der_tlv(si_cur)?;
        if si_tlv.tag != 0x30 {
            return Err(AttestError::InvalidTimeToken(
                "SignerInfo must be a SEQUENCE".into(),
            ));
        }
        signer_infos.push(parse_signer_info(si_tlv.body)?);
        si_cur = si_next;
    }

    Ok(ParsedToken {
        digest_algorithms,
        tst_info_raw,
        tst,
        certificates,
        signer_infos,
    })
}

fn parse_tst_info(tst_bytes: &[u8]) -> Result<ParsedTstInfo, AttestError> {
    let seq = read_der_tlv_exact(tst_bytes, 0x30, "TSTInfo")?;
    // 1. version INTEGER 1
    let (ver_tlv, cur) = read_der_tlv(seq.body)?;
    if ver_tlv.tag != 0x02 || ver_tlv.body != [1] {
        return Err(AttestError::InvalidTimeToken(
            "TSTInfo version must be 1".into(),
        ));
    }
    // 2. policy OID
    let (policy_tlv, cur) = read_der_tlv(cur)?;
    let _policy = ObjectIdentifier::from_der(policy_tlv.full)
        .map_err(|e| AttestError::InvalidTimeToken(format!("Malformed TSTInfo policy OID: {e}")))?;
    // 3. messageImprint SEQUENCE { hashAlgorithm, hashedMessage }
    let (mi_tlv, cur) = read_der_tlv(cur)?;
    if mi_tlv.tag != 0x30 {
        return Err(AttestError::InvalidTimeToken(
            "TSTInfo missing messageImprint SEQUENCE".into(),
        ));
    }
    let (mi_alg_tlv, mi_rest) = read_der_tlv(mi_tlv.body)?;
    let mi_alg = AlgorithmIdentifierOwned::from_der(mi_alg_tlv.full).map_err(|e| {
        AttestError::InvalidTimeToken(format!("Malformed messageImprint.hashAlgorithm: {e}"))
    })?;
    let mi_hash_tlv = read_der_tlv_exact(mi_rest, 0x04, "messageImprint.hashedMessage")?;
    // 4. serialNumber INTEGER
    let (serial_tlv, cur) = read_der_tlv(cur)?;
    if serial_tlv.tag != 0x02 || serial_tlv.body.is_empty() {
        return Err(AttestError::InvalidTimeToken(
            "TSTInfo missing serialNumber INTEGER".into(),
        ));
    }
    // 5. genTime GeneralizedTime (0x18)
    let (gen_time_tlv, mut cur) = read_der_tlv(cur)?;
    if gen_time_tlv.tag != u8::from(Tag::GeneralizedTime) {
        return Err(AttestError::InvalidTimeToken(
            "TSTInfo.genTime must be GeneralizedTime (0x18)".into(),
        ));
    }
    let (gen_time_unix_ms, gen_time_iso) = parse_generalized_time_bytes(gen_time_tlv.body)?;

    // 6. Optional accuracy SEQUENCE (0x30)
    let mut accuracy_ms: u64 = 0;
    if let Some(&0x30) = cur.first() {
        let (acc_tlv, next) = read_der_tlv(cur)?;
        cur = next;
        let mut acc_cur = acc_tlv.body;
        let mut acc_secs: u64 = 0;
        let mut acc_millis: u64 = 0;
        let mut seen_secs = false;
        let mut seen_millis = false;
        let mut seen_micros = false;
        while !acc_cur.is_empty() {
            let (f_tlv, f_next) = read_der_tlv(acc_cur)?;
            acc_cur = f_next;
            match f_tlv.tag {
                0x02 => {
                    if seen_secs || seen_millis || seen_micros {
                        return Err(AttestError::InvalidTimeToken(
                            "Duplicate or out-of-order accuracy.seconds in TSTInfo".into(),
                        ));
                    }
                    seen_secs = true;
                    acc_secs = parse_small_uint(f_tlv.body)?;
                }
                0x80 => {
                    if seen_millis || seen_micros {
                        return Err(AttestError::InvalidTimeToken(
                            "Duplicate or out-of-order accuracy.millis in TSTInfo".into(),
                        ));
                    }
                    seen_millis = true;
                    acc_millis = parse_small_uint(f_tlv.body)?;
                    if acc_millis > 999 {
                        return Err(AttestError::InvalidTimeToken(
                            "TSTInfo accuracy.millis out of range (0..999)".into(),
                        ));
                    }
                }
                0x81 => {
                    if seen_micros {
                        return Err(AttestError::InvalidTimeToken(
                            "Duplicate accuracy.micros in TSTInfo".into(),
                        ));
                    }
                    seen_micros = true;
                    let micros = parse_small_uint(f_tlv.body)?;
                    if micros > 999 {
                        return Err(AttestError::InvalidTimeToken(
                            "TSTInfo accuracy.micros out of range (0..999)".into(),
                        ));
                    }
                    if micros > 0 {
                        acc_millis = acc_millis.saturating_add(1);
                    }
                }
                other => {
                    return Err(AttestError::InvalidTimeToken(format!(
                        "Unexpected tag 0x{other:02x} in TSTInfo.accuracy"
                    )));
                }
            }
        }
        accuracy_ms = acc_secs
            .checked_mul(1_000)
            .and_then(|v| v.checked_add(acc_millis))
            .ok_or_else(|| AttestError::InvalidTimeToken("TSTInfo.accuracy overflow".into()))?;
        if accuracy_ms > MAX_ACCURACY_MS {
            return Err(AttestError::InvalidTimeToken(format!(
                "TSTInfo.accuracy ({accuracy_ms} ms) exceeds maximum allowed {MAX_ACCURACY_MS} ms"
            )));
        }
    }

    // Consume optional ordering (0x01), nonce (0x02), tsa ([0] 0xa0), extensions ([1] 0xa1)
    if let Some(&0x01) = cur.first() {
        let (ord_tlv, next) = read_der_tlv(cur)?;
        if ord_tlv.body != [0xff] {
            return Err(AttestError::InvalidTimeToken(
                "Malformed or non-canonical DER BOOLEAN in TSTInfo.ordering".into(),
            ));
        }
        cur = next;
    }
    if let Some(&0x02) = cur.first() {
        let (_, next) = read_der_tlv(cur)?;
        cur = next;
    }
    if let Some(&0xa0) = cur.first() {
        let (_, next) = read_der_tlv(cur)?;
        cur = next;
    }
    if let Some(&0xa1) = cur.first() {
        let (ext_tlv, next) = read_der_tlv(cur)?;
        parse_tst_info_extensions(ext_tlv.body)?;
        cur = next;
    }
    if !cur.is_empty() {
        return Err(AttestError::InvalidTimeToken(
            "Unexpected trailing bytes inside TSTInfo".into(),
        ));
    }

    Ok(ParsedTstInfo {
        hash_alg_oid: mi_alg.oid,
        message_imprint: mi_hash_tlv.body.to_vec(),
        gen_time_unix_ms,
        gen_time_iso,
        accuracy_ms,
    })
}

fn parse_tst_info_extensions(mut body: &[u8]) -> Result<(), AttestError> {
    while !body.is_empty() {
        let (ext_tlv, rest) = read_der_tlv(body)?;
        body = rest;
        if ext_tlv.tag != 0x30 {
            return Err(AttestError::InvalidTimeToken(
                "TSTInfo extension must be SEQUENCE".into(),
            ));
        }
        let (oid_tlv, ext_cur) = read_der_tlv(ext_tlv.body)?;
        let oid = ObjectIdentifier::from_der(oid_tlv.full).map_err(|e| {
            AttestError::InvalidTimeToken(format!("Malformed TSTInfo extension OID: {e}"))
        })?;
        if let Some(&0x01) = ext_cur.first() {
            let (crit_tlv, _) = read_der_tlv(ext_cur)?;
            if crit_tlv.body != [0xff] {
                return Err(AttestError::InvalidTimeToken(
                    "Non-canonical DER BOOLEAN in TSTInfo extension critical flag".into(),
                ));
            }
            return Err(AttestError::InvalidTimeToken(format!(
                "Unsupported critical TSTInfo extension {oid} (RFC 3161 §2.4.2)"
            )));
        }
        let val_tlv = read_der_tlv_exact(ext_cur, 0x04, "TSTInfo extension extnValue")?;
        let _ = val_tlv;
    }
    Ok(())
}

fn parse_small_uint(bytes: &[u8]) -> Result<u64, AttestError> {
    if bytes.is_empty()
        || bytes.len() > 8
        || (bytes[0] & 0x80 != 0)
        || (bytes.len() > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80 == 0))
    {
        return Err(AttestError::InvalidTimeToken(
            "Invalid, non-minimal, or negative unsigned ASN.1 integer".into(),
        ));
    }
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | (b as u64);
    }
    Ok(val)
}

fn parse_signer_info(body: &[u8]) -> Result<ParsedSignerInfo, AttestError> {
    // 1. version INTEGER (1 for IssuerAndSerialNumber, 3 for SubjectKeyIdentifier)
    let (ver_tlv, cur) = read_der_tlv(body)?;
    if ver_tlv.tag != 0x02 || ver_tlv.body.len() != 1 || !matches!(ver_tlv.body[0], 1 | 3) {
        return Err(AttestError::InvalidTimeToken(
            "Unsupported CMS SignerInfo version".into(),
        ));
    }
    let ver = ver_tlv.body[0];
    // 2. sid SignerIdentifier
    let (sid_tlv, cur) = read_der_tlv(cur)?;
    let sid = match (ver, sid_tlv.tag) {
        (1, 0x30) => {
            let (issuer_tlv, ser_rest) = read_der_tlv(sid_tlv.body)?;
            let issuer = Name::from_der(issuer_tlv.full).map_err(|e| {
                AttestError::InvalidTimeToken(format!("Malformed SignerInfo issuer: {e}"))
            })?;
            let serial_tlv = read_der_tlv_exact(ser_rest, 0x02, "SignerInfo serialNumber")?;
            ParsedSid::IssuerAndSerialNumber {
                issuer,
                serial_bytes: serial_tlv.body.to_vec(),
            }
        }
        (3, 0x80) => ParsedSid::SubjectKeyIdentifier(sid_tlv.body.to_vec()),
        (_, other) => {
            return Err(AttestError::InvalidTimeToken(format!(
                "SignerInfo version {ver} incompatible with SignerIdentifier tag 0x{other:02x}"
            )));
        }
    };
    // 3. digestAlgorithm
    let (da_tlv, mut cur) = read_der_tlv(cur)?;
    let digest_alg = AlgorithmIdentifierOwned::from_der(da_tlv.full).map_err(|e| {
        AttestError::InvalidTimeToken(format!("Malformed SignerInfo digestAlgorithm: {e}"))
    })?;

    // 4. Optional signedAttrs [0] IMPLICIT
    let signed_attrs = if let Some(&0xa0) = cur.first() {
        let (sa_tlv, next) = read_der_tlv(cur)?;
        cur = next;
        let mut canonical_set_der = sa_tlv.full.to_vec();
        canonical_set_der[0] = 0x31; // Re-tag [0] IMPLICIT -> EXPLICIT SET for CMS hashing/signing
        let mut attrs = Vec::new();
        let mut a_cur = sa_tlv.body;
        while !a_cur.is_empty() {
            let (attr_tlv, a_next) = read_der_tlv(a_cur)?;
            a_cur = a_next;
            if attr_tlv.tag != 0x30 {
                return Err(AttestError::InvalidTimeToken(
                    "CMS Attribute must be SEQUENCE".into(),
                ));
            }
            let (oid_tlv, val_set_rest) = read_der_tlv(attr_tlv.body)?;
            let oid = ObjectIdentifier::from_der(oid_tlv.full).map_err(|e| {
                AttestError::InvalidTimeToken(format!("Malformed Attribute OID: {e}"))
            })?;
            if attrs
                .iter()
                .any(|existing: &ParsedAttribute| existing.oid == oid)
            {
                return Err(AttestError::InvalidTimeToken(format!(
                    "Duplicate signedAttr OID {oid} in CMS SignerInfo"
                )));
            }
            let val_set = read_der_tlv_exact(val_set_rest, 0x31, "Attribute.attrValues")?;
            let mut values = Vec::new();
            let mut v_cur = val_set.body;
            while !v_cur.is_empty() {
                let (v_tlv, v_next) = read_der_tlv(v_cur)?;
                values.push(v_tlv.full.to_vec());
                v_cur = v_next;
            }
            attrs.push(ParsedAttribute { oid, values });
        }
        Some(ParsedSignedAttrs {
            canonical_set_der,
            attrs,
        })
    } else {
        None
    };

    // 5. signatureAlgorithm
    let (sa_alg_tlv, cur) = read_der_tlv(cur)?;
    let signature_alg = AlgorithmIdentifierOwned::from_der(sa_alg_tlv.full).map_err(|e| {
        AttestError::InvalidTimeToken(format!("Malformed SignerInfo signatureAlgorithm: {e}"))
    })?;

    // 6. signature OCTET STRING
    let (sig_tlv, rest) = read_der_tlv(cur)?;
    if sig_tlv.tag != 0x04 {
        return Err(AttestError::InvalidTimeToken(
            "SignerInfo signature must be OCTET STRING".into(),
        ));
    }
    // Optional unsignedAttrs [1] IMPLICIT (ignored for verification, must still be valid TLV if present)
    if !rest.is_empty() {
        let (ua_tlv, trailing) = read_der_tlv(rest)?;
        if ua_tlv.tag != 0xa1 || !trailing.is_empty() {
            return Err(AttestError::InvalidTimeToken(
                "Malformed trailing bytes in SignerInfo".into(),
            ));
        }
    }

    Ok(ParsedSignerInfo {
        sid,
        digest_alg,
        signed_attrs,
        signature_alg,
        signature: sig_tlv.body.to_vec(),
    })
}

fn verify_signed_attrs_content_type_and_digest(
    attrs: &[ParsedAttribute],
    tst_info_raw: &[u8],
    digest_alg: HashAlg,
) -> Result<(), AttestError> {
    let ct_attr = attrs
        .iter()
        .find(|a| a.oid == OID_CONTENT_TYPE)
        .ok_or_else(|| {
            AttestError::InvalidTimeToken("signedAttrs missing id-contentType".into())
        })?;
    if ct_attr.values.len() != 1 {
        return Err(AttestError::InvalidTimeToken(
            "signedAttrs id-contentType must have exactly 1 value".into(),
        ));
    }
    let ct_val = ObjectIdentifier::from_der(&ct_attr.values[0])
        .map_err(|e| AttestError::InvalidTimeToken(format!("Invalid id-contentType value: {e}")))?;
    if ct_val != OID_CT_TST_INFO {
        return Err(AttestError::InvalidTimeToken(format!(
            "signedAttrs contentType {ct_val} != id-ct-TSTInfo"
        )));
    }

    let md_attr = attrs
        .iter()
        .find(|a| a.oid == OID_MESSAGE_DIGEST)
        .ok_or_else(|| {
            AttestError::InvalidTimeToken("signedAttrs missing id-messageDigest".into())
        })?;
    if md_attr.values.len() != 1 {
        return Err(AttestError::InvalidTimeToken(
            "signedAttrs id-messageDigest must have exactly 1 value".into(),
        ));
    }
    let md_tlv = read_der_tlv_exact(&md_attr.values[0], 0x04, "id-messageDigest")?;
    let computed: Vec<u8> = match digest_alg {
        HashAlg::Sha256 => Sha256::digest(tst_info_raw).to_vec(),
        HashAlg::Sha384 => Sha384::digest(tst_info_raw).to_vec(),
        HashAlg::Sha512 => Sha512::digest(tst_info_raw).to_vec(),
    };
    if md_tlv.body != computed.as_slice() {
        return Err(AttestError::InvalidTimeToken(
            "CMS messageDigest does not match encapsulated TSTInfo".into(),
        ));
    }

    Ok(())
}

fn match_signer_certificate<'a>(
    sid: &ParsedSid,
    certs: &'a [ParsedCertEntry],
) -> Result<(usize, &'a ParsedCertEntry), AttestError> {
    let mut matches: Vec<(usize, &'a ParsedCertEntry)> = Vec::new();
    for (idx, entry) in certs.iter().enumerate() {
        match sid {
            ParsedSid::IssuerAndSerialNumber {
                issuer,
                serial_bytes,
            } => {
                if entry.cert.tbs_certificate.issuer == *issuer
                    && entry.cert.tbs_certificate.serial_number.as_bytes()
                        == serial_bytes.as_slice()
                {
                    matches.push((idx, entry));
                }
            }
            ParsedSid::SubjectKeyIdentifier(expected_ski) => {
                if let Some(exts) = &entry.cert.tbs_certificate.extensions {
                    for ext in exts.iter() {
                        if ext.extn_id == OID_SUBJECT_KEY_IDENTIFIER {
                            if let Ok(oct) =
                                read_der_tlv_exact(ext.extn_value.as_bytes(), 0x04, "SKI")
                            {
                                if oct.body == expected_ski.as_slice() {
                                    matches.push((idx, entry));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(AttestError::InvalidTimeToken(
            "No certificate in TimeStampToken matches CMS SignerIdentifier".into(),
        )),
        n => Err(AttestError::InvalidTimeToken(format!(
            "Ambiguous CMS SignerIdentifier matched {n} certificates"
        ))),
    }
}

fn verify_signing_certificate_attr(
    attrs: &[ParsedAttribute],
    leaf: &ParsedCertEntry,
) -> Result<(), AttestError> {
    if attrs.iter().any(|a| a.oid == OID_SIGNING_CERT) {
        return Err(AttestError::InvalidTimeToken(
            "Legacy SHA-1 ESSCertID (v1) is rejected; RFC 5816 ESSCertIDv2 is required".into(),
        ));
    }

    let sc2 = attrs
        .iter()
        .find(|a| a.oid == OID_SIGNING_CERT_V2)
        .ok_or_else(|| {
            AttestError::InvalidTimeToken(
                "CMS signedAttrs missing required RFC 5816 ESSCertIDv2 attribute".into(),
            )
        })?;
    if sc2.values.len() != 1 {
        return Err(AttestError::InvalidTimeToken(
            "signingCertificateV2 must have 1 value".into(),
        ));
    }
    let seq = read_der_tlv_exact(&sc2.values[0], 0x30, "SigningCertificateV2")?;
    let (certs_seq_tlv, sc2_rest) = read_der_tlv(seq.body)?;
    if certs_seq_tlv.tag != 0x30 || certs_seq_tlv.body.is_empty() {
        return Err(AttestError::InvalidTimeToken(
            "SigningCertificateV2.certs is empty or invalid".into(),
        ));
    }
    if !sc2_rest.is_empty() {
        let _policies = read_der_tlv_exact(sc2_rest, 0x30, "SigningCertificateV2.policies")?;
    }
    // RFC 5035 §3: certs[0] identifies the signing certificate; subsequent entries are optional CA hints.
    let (first_id_tlv, _) = read_der_tlv(certs_seq_tlv.body)?;
    if first_id_tlv.tag != 0x30 {
        return Err(AttestError::InvalidTimeToken(
            "ESSCertIDv2 must be SEQUENCE".into(),
        ));
    }
    let mut cur = first_id_tlv.body;
    let hash_alg = if let Some(&0x30) = cur.first() {
        let (alg_tlv, next) = read_der_tlv(cur)?;
        cur = next;
        let alg = AlgorithmIdentifierOwned::from_der(alg_tlv.full).map_err(|e| {
            AttestError::InvalidTimeToken(format!("Malformed ESSCertIDv2 hashAlgorithm: {e}"))
        })?;
        HashAlg::from_oid(&alg.oid).ok_or_else(|| {
            AttestError::InvalidTimeToken(format!(
                "Unsupported ESSCertIDv2 hashAlgorithm: {}",
                alg.oid
            ))
        })?
    } else {
        HashAlg::Sha256 // DEFAULT id-sha256
    };

    let (cert_hash_tlv, rest) = read_der_tlv(cur)?;
    if cert_hash_tlv.tag != 0x04 {
        return Err(AttestError::InvalidTimeToken(
            "ESSCertIDv2 missing certHash OCTET STRING".into(),
        ));
    }
    let expected_hash: Vec<u8> = match hash_alg {
        HashAlg::Sha256 => Sha256::digest(&leaf.raw_der).to_vec(),
        HashAlg::Sha384 => Sha384::digest(&leaf.raw_der).to_vec(),
        HashAlg::Sha512 => Sha512::digest(&leaf.raw_der).to_vec(),
    };
    if cert_hash_tlv.body != expected_hash.as_slice() {
        return Err(AttestError::InvalidTimeToken(
            "ESSCertIDv2 certHash does not match TSA signing certificate".into(),
        ));
    }
    if !rest.is_empty() {
        verify_ess_issuer_serial(rest, leaf)?;
    }
    Ok(())
}

fn verify_ess_issuer_serial(bytes: &[u8], leaf: &ParsedCertEntry) -> Result<(), AttestError> {
    let is_tlv = read_der_tlv_exact(bytes, 0x30, "ESS IssuerSerial")?;
    let (gen_names_tlv, ser_rest) = read_der_tlv(is_tlv.body)?;
    if gen_names_tlv.tag != 0x30 {
        return Err(AttestError::InvalidTimeToken(
            "ESS IssuerSerial.issuer must be GeneralNames SEQUENCE".into(),
        ));
    }
    let ser_tlv = read_der_tlv_exact(ser_rest, 0x02, "ESS IssuerSerial.serialNumber")?;
    if ser_tlv.body != leaf.cert.tbs_certificate.serial_number.as_bytes() {
        return Err(AttestError::InvalidTimeToken(
            "ESS IssuerSerial serialNumber does not match TSA signing certificate".into(),
        ));
    }
    let first_gn = read_der_tlv_exact(
        gen_names_tlv.body,
        0xa4,
        "ESS IssuerSerial directoryName GeneralName",
    )?;
    let dir_name = Name::from_der(first_gn.body).map_err(|e| {
        AttestError::InvalidTimeToken(format!("Malformed ESS IssuerSerial directoryName: {e}"))
    })?;
    if dir_name != leaf.cert.tbs_certificate.issuer {
        return Err(AttestError::InvalidTimeToken(
            "ESS IssuerSerial issuer does not match TSA signing certificate".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tsa_roots::{build_test_tsa_response_mldsa65, build_test_tsa_token_mldsa65};

    #[test]
    fn test_build_tsa_request_length_and_structure() {
        let digest = [0xabu8; 32];
        let req = build_tsa_request_sha256(&digest);
        assert_eq!(req.len(), 59);
        assert_eq!(req[0], 0x30);
        assert_eq!(req[1], 0x39);
        assert_eq!(&req[2..5], &[0x02, 0x01, 0x01]);
        assert_eq!(&req[24..56], &digest);
        assert_eq!(&req[56..59], &[0x01, 0x01, 0xff]);
    }

    #[test]
    fn test_mldsa65_test_tsa_roundtrip_and_strict_policy() {
        let digest = [0x42u8; 32];
        let gen_ms = 1_700_000_000_000u64;
        let resp = build_test_tsa_response_mldsa65(&digest, gen_ms);
        let token = extract_timestamp_token_from_resp(&resp).expect("unwrap resp");
        assert_eq!(token, build_test_tsa_token_mldsa65(&digest, gen_ms));

        // Production store MUST reject test TSA root
        let prod = TsaTrustStore::production();
        assert!(matches!(
            verify_rfc3161_token(&token, Some(&digest), &prod),
            Err(AttestError::UntrustedRoot(_))
        ));

        // Verifier must reject raw TimeStampResp (must pass TimeStampToken)
        let test_store = TsaTrustStore::for_policy(true);
        assert!(verify_rfc3161_token(&resp, Some(&digest), &test_store).is_err());

        // Valid verification under test store
        let verified = verify_rfc3161_token(&token, Some(&digest), &test_store).expect("verify");
        assert_eq!(verified.gen_time_unix_ms, gen_ms);
        assert_eq!(verified.gen_time_iso, "2023-11-14T22:13:20Z");
        assert!(verified.used_test_root);
        assert!(verified.pq_protected);

        // Wrong digest fails closed
        let mut bad_digest = digest;
        bad_digest[0] ^= 0xff;
        assert!(matches!(
            verify_rfc3161_token(&token, Some(&bad_digest), &test_store),
            Err(AttestError::TimeBoundsViolation(_))
        ));
    }

    #[test]
    fn test_live_captured_production_tsa_fixtures_offline() {
        let prod = TsaTrustStore::production();
        let digest = [0xabu8; 32];

        for (name, resp_bytes) in [
            (
                "microsoft",
                &include_bytes!("../tests/fixtures/microsoft_tsr.der")[..],
            ),
            ("dfn", &include_bytes!("../tests/fixtures/dfn_tsr.der")[..]),
        ] {
            let token = extract_timestamp_token_from_resp(resp_bytes)
                .unwrap_or_else(|e| panic!("{name} TimeStampResp unwrap failed: {e}"));
            let verified = verify_rfc3161_token(&token, Some(&digest), &prod)
                .unwrap_or_else(|e| panic!("{name} offline verification failed: {e}"));
            assert!(
                !verified.used_test_root,
                "{name} must chain to production root"
            );
            assert!(
                !verified.pq_protected,
                "{name} classical RSA TSA must report pq_protected = false"
            );
            assert!(verified.gen_time_unix_ms > 1_700_000_000_000);
        }

        // Legacy SHA-1 ESSCertID v1 tokens (Sectigo & DigiCert) MUST be rejected fail-closed
        for (name, resp_bytes) in [
            (
                "sectigo",
                &include_bytes!("../tests/fixtures/sectigo_tsr.der")[..],
            ),
            (
                "digicert",
                &include_bytes!("../tests/fixtures/digicert_tsr.der")[..],
            ),
        ] {
            let tok = extract_timestamp_token_from_resp(resp_bytes).unwrap();
            assert!(
                matches!(
                    verify_rfc3161_token(&tok, Some(&digest), &prod),
                    Err(AttestError::InvalidTimeToken(_))
                ),
                "{name} legacy ESSCertID v1 token should be rejected"
            );
        }
    }
}
