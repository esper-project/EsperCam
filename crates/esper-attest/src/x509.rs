//! Pure-Rust X.509 certificate parsing, signature verification (ML-DSA, RSA, ECDSA),
//! and RFC 3161 TSA certificate chain validation.

use crate::error::AttestError;
use const_oid::ObjectIdentifier;
use der::asn1::{Int, Uint};
use der::{Decode, Encode, Sequence, Tag};
use ml_dsa::signature::Verifier as _;
use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, VerifyingKey as MlDsaVerifyingKey};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p384::ecdsa::signature::hazmat::PrehashVerifier as _;
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use rsa::pkcs1v15::{Signature as RsaPkcs1Signature, VerifyingKey as RsaPkcs1VerifyingKey};
use rsa::pss::{Signature as RsaPssSignature, VerifyingKey as RsaPssVerifyingKey};
use rsa::traits::PublicKeyParts;
use rsa::RsaPublicKey;
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
use x509_cert::time::Time;
use x509_cert::Certificate;

use crate::time::MAX_DEVICE_CLOCK_SKEW_MS;

// Hash OIDs (NIST CSOR)
pub const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
pub const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
pub const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

// RSA OIDs
pub const OID_RSA_ENCRYPTION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
pub const OID_SHA256_WITH_RSA: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
pub const OID_SHA384_WITH_RSA: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
pub const OID_SHA512_WITH_RSA: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
pub const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
pub const OID_MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");

// ECDSA OIDs
pub const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
pub const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
pub const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
pub const OID_ECDSA_WITH_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
pub const OID_ECDSA_WITH_SHA384: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
pub const OID_ECDSA_WITH_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");

// ML-DSA OIDs (RFC 9881 / FIPS 204)
pub const OID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
pub const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
pub const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

// X.509 Extension OIDs
pub const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
pub const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
pub const OID_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
pub const OID_ANY_EXTENDED_KEY_USAGE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.5.29.37.0");
pub const OID_KP_TIME_STAMPING: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
/// Apple App Attest nonce extension OID (`1.2.840.113635.100.8.2`).
pub const OID_APPLE_APP_ATTEST_NONCE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113635.100.8.2");

const MIN_RSA_BITS: usize = 2048;
const MAX_CHAIN_DEPTH: usize = 6;
const MAX_CHAIN_VISITS: usize = 32;
const MAX_PSS_SALT_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTsaChain {
    pub leaf_subject: String,
    pub root_subject: String,
    pub used_test_root: bool,
    pub all_links_pq: bool,
}

/// Verified Apple App Attest X.509 certificate chain (`credCert -> intermediate(s) -> root`).
#[derive(Debug, Clone)]
pub struct VerifiedAppAttestChain {
    pub leaf_cert: Certificate,
    pub leaf_uncompressed_pubkey: [u8; 65],
    pub cred_not_before_ms: u64,
    pub cred_not_after_ms: u64,
    pub root_subject: String,
    pub used_test_root: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        if *oid == OID_SHA256 {
            Some(Self::Sha256)
        } else if *oid == OID_SHA384 {
            Some(Self::Sha384)
        } else if *oid == OID_SHA512 {
            Some(Self::Sha512)
        } else {
            None
        }
    }

    pub fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => OID_SHA256,
            Self::Sha384 => OID_SHA384,
            Self::Sha512 => OID_SHA512,
        }
    }

    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// Pure-Rust RSA-PSS parameters (`RFC 4055` / `RFC 8017`).
#[derive(Debug, Clone, Sequence)]
struct RsaSsaPssParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    mask_gen_algorithm: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    salt_length: Option<Int>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    trailer_field: Option<Int>,
}

/// Decodes an RSA `RSAPublicKey` (`SEQUENCE { modulus INTEGER, publicExponent INTEGER }`).
#[derive(Debug, Clone, Sequence)]
struct RsaPublicKeyDer {
    modulus: Uint,
    public_exponent: Uint,
}

/// Verifies a signature produced by `issuer_spki` over `message`.
///
/// Supports:
/// - **RFC 9881 / FIPS 204:** `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (returns `Ok(true)`)
/// - **RSA PKCS#1 v1.5:** SHA-256/384/512 and bare `rsaEncryption` paired with `digest_hint`
/// - **RSASSA-PSS:** SHA-256/384/512 with MGF1
/// - **ECDSA:** P-256 (SHA-256) and P-384 (SHA-384, SHA-512)
///
/// Returns `Ok(is_pq)` on valid signature, or an error on mismatch/unsupported algorithm.
pub fn verify_signature_with_spki(
    message: &[u8],
    sig_alg: &AlgorithmIdentifierOwned,
    sig_bytes: &[u8],
    spki: &SubjectPublicKeyInfoOwned,
    digest_hint: Option<HashAlg>,
) -> Result<bool, AttestError> {
    let alg_oid = sig_alg.oid;

    // 1. Post-Quantum ML-DSA (RFC 9881 / RFC 9882 pure mode, empty context "")
    if alg_oid == OID_ML_DSA_44 || alg_oid == OID_ML_DSA_65 || alg_oid == OID_ML_DSA_87 {
        if sig_alg.parameters.is_some() || spki.algorithm.parameters.is_some() {
            return Err(AttestError::InvalidCertificate(
                "ML-DSA AlgorithmIdentifier.parameters MUST be absent (RFC 9881/9882)".into(),
            ));
        }
        if spki.algorithm.oid != alg_oid {
            return Err(AttestError::InvalidCertificate(format!(
                "ML-DSA SPKI OID {} does not match signature algorithm {}",
                spki.algorithm.oid, alg_oid
            )));
        }
        let pk_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
            AttestError::InvalidCertificate(
                "ML-DSA public key BIT STRING has non-zero unused bits".into(),
            )
        })?;
        if alg_oid == OID_ML_DSA_44 {
            let enc = EncodedVerifyingKey::<MlDsa44>::try_from(pk_bytes).map_err(|_| {
                AttestError::InvalidCertificate("Invalid ML-DSA-44 public key length".into())
            })?;
            let vk = MlDsaVerifyingKey::<MlDsa44>::decode(&enc);
            let sig = ml_dsa::Signature::<MlDsa44>::try_from(sig_bytes).map_err(|_| {
                AttestError::InvalidCertificate("Invalid ML-DSA-44 signature length".into())
            })?;
            vk.verify(message, &sig).map_err(|_| {
                AttestError::InvalidCertificate("ML-DSA-44 signature verification failed".into())
            })?;
        } else if alg_oid == OID_ML_DSA_65 {
            let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pk_bytes).map_err(|_| {
                AttestError::InvalidCertificate("Invalid ML-DSA-65 public key length".into())
            })?;
            let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc);
            let sig = ml_dsa::Signature::<MlDsa65>::try_from(sig_bytes).map_err(|_| {
                AttestError::InvalidCertificate("Invalid ML-DSA-65 signature length".into())
            })?;
            vk.verify(message, &sig).map_err(|_| {
                AttestError::InvalidCertificate("ML-DSA-65 signature verification failed".into())
            })?;
        } else {
            let enc = EncodedVerifyingKey::<MlDsa87>::try_from(pk_bytes).map_err(|_| {
                AttestError::InvalidCertificate("Invalid ML-DSA-87 public key length".into())
            })?;
            let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&enc);
            let sig = ml_dsa::Signature::<MlDsa87>::try_from(sig_bytes).map_err(|_| {
                AttestError::InvalidCertificate("Invalid ML-DSA-87 signature length".into())
            })?;
            vk.verify(message, &sig).map_err(|_| {
                AttestError::InvalidCertificate("ML-DSA-87 signature verification failed".into())
            })?;
        }
        return Ok(true);
    }

    // 2. RSA PKCS#1 v1.5
    let explicit_rsa_hash = if alg_oid == OID_SHA256_WITH_RSA {
        Some(HashAlg::Sha256)
    } else if alg_oid == OID_SHA384_WITH_RSA {
        Some(HashAlg::Sha384)
    } else if alg_oid == OID_SHA512_WITH_RSA {
        Some(HashAlg::Sha512)
    } else {
        None
    };

    let rsa_hash = if let Some(hash) = explicit_rsa_hash {
        if let Some(expected) = digest_hint {
            if hash != expected {
                return Err(AttestError::InvalidTimeToken(format!(
                    "CMS SignerInfo digestAlgorithm {expected:?} mismatches RSA signature hash {hash:?}"
                )));
            }
        }
        Some(hash)
    } else if alg_oid == OID_RSA_ENCRYPTION {
        // CMS SignerInfo frequently puts bare rsaEncryption here and puts the hash in digestAlgorithm.
        digest_hint
    } else {
        None
    };

    if let Some(hash) = rsa_hash {
        let rsa_pub = parse_rsa_pubkey(spki, false, None)?;
        let sig = RsaPkcs1Signature::try_from(sig_bytes).map_err(|e| {
            AttestError::InvalidCertificate(format!("Malformed RSA signature: {e}"))
        })?;
        match hash {
            HashAlg::Sha256 => RsaPkcs1VerifyingKey::<Sha256>::new(rsa_pub)
                .verify(message, &sig)
                .map_err(|_| {
                    AttestError::InvalidCertificate("RSA SHA-256 signature invalid".into())
                })?,
            HashAlg::Sha384 => RsaPkcs1VerifyingKey::<Sha384>::new(rsa_pub)
                .verify(message, &sig)
                .map_err(|_| {
                    AttestError::InvalidCertificate("RSA SHA-384 signature invalid".into())
                })?,
            HashAlg::Sha512 => RsaPkcs1VerifyingKey::<Sha512>::new(rsa_pub)
                .verify(message, &sig)
                .map_err(|_| {
                    AttestError::InvalidCertificate("RSA SHA-512 signature invalid".into())
                })?,
        }
        return Ok(false);
    }

    // 3. RSASSA-PSS
    if alg_oid == OID_RSASSA_PSS {
        let (hash, salt_len) = parse_pss_params(sig_alg)?;
        if let Some(expected) = digest_hint {
            if hash != expected {
                return Err(AttestError::InvalidTimeToken(format!(
                    "CMS SignerInfo digestAlgorithm {expected:?} mismatches RSA-PSS hash {hash:?}"
                )));
            }
        }
        let rsa_pub = parse_rsa_pubkey(spki, true, Some((hash, salt_len)))?;
        let sig = RsaPssSignature::try_from(sig_bytes).map_err(|e| {
            AttestError::InvalidCertificate(format!("Malformed RSA-PSS signature: {e}"))
        })?;
        match hash {
            HashAlg::Sha256 => RsaPssVerifyingKey::<Sha256>::new_with_salt_len(rsa_pub, salt_len)
                .verify(message, &sig)
                .map_err(|_| {
                    AttestError::InvalidCertificate("RSA-PSS SHA-256 signature invalid".into())
                })?,
            HashAlg::Sha384 => RsaPssVerifyingKey::<Sha384>::new_with_salt_len(rsa_pub, salt_len)
                .verify(message, &sig)
                .map_err(|_| {
                    AttestError::InvalidCertificate("RSA-PSS SHA-384 signature invalid".into())
                })?,
            HashAlg::Sha512 => RsaPssVerifyingKey::<Sha512>::new_with_salt_len(rsa_pub, salt_len)
                .verify(message, &sig)
                .map_err(|_| {
                    AttestError::InvalidCertificate("RSA-PSS SHA-512 signature invalid".into())
                })?,
        }
        return Ok(false);
    }

    // 4. ECDSA (P-256 & P-384)
    if alg_oid == OID_ECDSA_WITH_SHA256
        || alg_oid == OID_ECDSA_WITH_SHA384
        || alg_oid == OID_ECDSA_WITH_SHA512
        || alg_oid == OID_EC_PUBLIC_KEY
    {
        if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
            return Err(AttestError::InvalidCertificate(format!(
                "Expected EC SPKI OID for ECDSA signature, got {}",
                spki.algorithm.oid
            )));
        }
        let curve_oid = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|any| any.decode_as::<ObjectIdentifier>().ok())
            .ok_or_else(|| {
                AttestError::InvalidCertificate("Missing EC curve parameter OID in SPKI".into())
            })?;

        let explicit_ecdsa_hash = if alg_oid == OID_ECDSA_WITH_SHA256 {
            Some(HashAlg::Sha256)
        } else if alg_oid == OID_ECDSA_WITH_SHA384 {
            Some(HashAlg::Sha384)
        } else if alg_oid == OID_ECDSA_WITH_SHA512 {
            Some(HashAlg::Sha512)
        } else {
            None
        };
        let hash = if let Some(h) = explicit_ecdsa_hash {
            if let Some(expected) = digest_hint {
                if h != expected {
                    return Err(AttestError::InvalidTimeToken(format!(
                        "CMS SignerInfo digestAlgorithm {expected:?} mismatches ECDSA hash {h:?}"
                    )));
                }
            }
            h
        } else {
            digest_hint.ok_or_else(|| {
                AttestError::InvalidCertificate("Missing ECDSA digest algorithm".into())
            })?
        };

        let point_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
            AttestError::InvalidCertificate(
                "EC public key BIT STRING has non-zero unused bits".into(),
            )
        })?;
        if curve_oid == OID_SECP256R1 {
            if hash != HashAlg::Sha256 {
                return Err(AttestError::InvalidCertificate(format!(
                    "Unsupported hash {hash:?} for P-256 ECDSA"
                )));
            }
            let vk = P256VerifyingKey::from_sec1_bytes(point_bytes).map_err(|e| {
                AttestError::InvalidCertificate(format!("Invalid P-256 public key: {e}"))
            })?;
            let sig = P256Signature::from_der(sig_bytes).map_err(|e| {
                AttestError::InvalidCertificate(format!("Malformed P-256 DER signature: {e}"))
            })?;
            vk.verify(message, &sig).map_err(|_| {
                AttestError::InvalidCertificate("ECDSA P-256 signature verification failed".into())
            })?;
            return Ok(false);
        } else if curve_oid == OID_SECP384R1 {
            let vk = P384VerifyingKey::from_sec1_bytes(point_bytes).map_err(|e| {
                AttestError::InvalidCertificate(format!("Invalid P-384 public key: {e}"))
            })?;
            let sig = P384Signature::from_der(sig_bytes).map_err(|e| {
                AttestError::InvalidCertificate(format!("Malformed P-384 DER signature: {e}"))
            })?;
            match hash {
                HashAlg::Sha384 => {
                    vk.verify(message, &sig).map_err(|_| {
                        AttestError::InvalidCertificate(
                            "ECDSA P-384 SHA-384 signature invalid".into(),
                        )
                    })?;
                }
                HashAlg::Sha512 => {
                    let digest = Sha512::digest(message);
                    vk.verify_prehash(&digest, &sig).map_err(|_| {
                        AttestError::InvalidCertificate(
                            "ECDSA P-384 SHA-512 signature invalid".into(),
                        )
                    })?;
                }
                HashAlg::Sha256 => {
                    let digest = Sha256::digest(message);
                    vk.verify_prehash(&digest, &sig).map_err(|_| {
                        AttestError::InvalidCertificate(
                            "ECDSA P-384 SHA-256 signature invalid".into(),
                        )
                    })?;
                }
            }
            return Ok(false);
        } else {
            return Err(AttestError::InvalidCertificate(format!(
                "Unsupported EC curve OID: {curve_oid}"
            )));
        }
    }

    Err(AttestError::InvalidCertificate(format!(
        "Unsupported or weak signature algorithm OID: {alg_oid}"
    )))
}

fn parse_rsa_pubkey(
    spki: &SubjectPublicKeyInfoOwned,
    allow_pss_spki: bool,
    sig_pss_params: Option<(HashAlg, usize)>,
) -> Result<RsaPublicKey, AttestError> {
    if spki.algorithm.oid == OID_RSA_ENCRYPTION {
        // RFC 3279 §2.3.1: rsaEncryption key valid for PKCS#1 v1.5 and PSS
    } else if allow_pss_spki && spki.algorithm.oid == OID_RSASSA_PSS {
        if spki.algorithm.parameters.is_some() {
            let (spki_hash, spki_min_salt) = parse_pss_params(&spki.algorithm)?;
            if let Some((sig_hash, sig_salt)) = sig_pss_params {
                if spki_hash != sig_hash {
                    return Err(AttestError::InvalidCertificate(format!(
                        "RSASSA-PSS SPKI hash {spki_hash:?} disagrees with signature hash {sig_hash:?}"
                    )));
                }
                if sig_salt < spki_min_salt {
                    return Err(AttestError::InvalidCertificate(format!(
                        "RSASSA-PSS saltLength {sig_salt} is below SPKI minimum {spki_min_salt}"
                    )));
                }
            }
        }
    } else {
        return Err(AttestError::InvalidCertificate(format!(
            "Incompatible RSA SPKI OID {} for signature scheme",
            spki.algorithm.oid
        )));
    }
    let pk_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
        AttestError::InvalidCertificate("RSA public key BIT STRING has non-zero unused bits".into())
    })?;
    let der_pub = RsaPublicKeyDer::from_der(pk_bytes)
        .map_err(|e| AttestError::InvalidCertificate(format!("Malformed RSA public key: {e}")))?;
    let n = rsa::BigUint::from_bytes_be(der_pub.modulus.as_bytes());
    let e = rsa::BigUint::from_bytes_be(der_pub.public_exponent.as_bytes());
    let key = RsaPublicKey::new(n, e).map_err(|err| {
        AttestError::InvalidCertificate(format!("Invalid RSA key parameters: {err}"))
    })?;
    if key.n().bits() < MIN_RSA_BITS {
        return Err(AttestError::InvalidCertificate(format!(
            "RSA key size {} bits is below minimum {MIN_RSA_BITS} bits",
            key.n().bits()
        )));
    }
    Ok(key)
}

fn parse_pss_salt_len(salt: &Int) -> Result<usize, AttestError> {
    let raw = salt.as_bytes();
    if raw.is_empty() || (raw[0] & 0x80) != 0 {
        return Err(AttestError::InvalidCertificate(
            "RSASSA-PSS saltLength must be a non-negative INTEGER".into(),
        ));
    }
    if raw.len() > 1 && raw[0] == 0x00 && (raw[1] & 0x80) == 0 {
        return Err(AttestError::InvalidCertificate(
            "Non-minimal DER encoding in RSASSA-PSS saltLength".into(),
        ));
    }
    if raw.len() > 4 {
        return Err(AttestError::InvalidCertificate(
            "RSASSA-PSS saltLength exceeds supported maximum".into(),
        ));
    }
    let mut val = 0usize;
    for &b in raw {
        val = (val << 8) | (b as usize);
    }
    if val > MAX_PSS_SALT_BYTES {
        return Err(AttestError::InvalidCertificate(format!(
            "RSASSA-PSS saltLength {val} exceeds maximum {MAX_PSS_SALT_BYTES}"
        )));
    }
    Ok(val)
}

fn parse_pss_params(alg_id: &AlgorithmIdentifierOwned) -> Result<(HashAlg, usize), AttestError> {
    let params_any = alg_id.parameters.as_ref().ok_or_else(|| {
        AttestError::InvalidCertificate(
            "RSASSA-PSS requires explicit parameters (default SHA-1 is banned)".into(),
        )
    })?;
    let params = params_any.decode_as::<RsaSsaPssParams>().map_err(|e| {
        AttestError::InvalidCertificate(format!("Malformed RSASSA-PSS-params: {e}"))
    })?;
    if let Some(trailer) = params.trailer_field {
        if trailer.as_bytes() != [1] {
            return Err(AttestError::InvalidCertificate(
                "Unsupported RSASSA-PSS trailerField (expected 1)".into(),
            ));
        }
    }
    let hash_alg = match params.hash_algorithm {
        Some(ref alg) => HashAlg::from_oid(&alg.oid).ok_or_else(|| {
            AttestError::InvalidCertificate(format!(
                "Unsupported RSASSA-PSS hash algorithm: {}",
                alg.oid
            ))
        })?,
        None => {
            return Err(AttestError::InvalidCertificate(
                "RSASSA-PSS defaults to banned SHA-1; explicit SHA-256/384/512 required".into(),
            ));
        }
    };
    let mgf = params.mask_gen_algorithm.ok_or_else(|| {
        AttestError::InvalidCertificate(
            "RSASSA-PSS missing maskGenAlgorithm (default MGF1-SHA-1 is banned)".into(),
        )
    })?;
    if mgf.oid != OID_MGF1 {
        return Err(AttestError::InvalidCertificate(format!(
            "Unsupported RSASSA-PSS MGF OID: {}",
            mgf.oid
        )));
    }
    let mgf_param = mgf.parameters.ok_or_else(|| {
        AttestError::InvalidCertificate(
            "RSASSA-PSS MGF1 missing hash parameter (default SHA-1 is banned)".into(),
        )
    })?;
    let inner = mgf_param
        .decode_as::<AlgorithmIdentifierOwned>()
        .map_err(|e| AttestError::InvalidCertificate(format!("Malformed MGF1 hash alg: {e}")))?;
    let mgf_hash = HashAlg::from_oid(&inner.oid).ok_or_else(|| {
        AttestError::InvalidCertificate(format!("Unsupported RSASSA-PSS MGF1 hash: {}", inner.oid))
    })?;
    if mgf_hash != hash_alg {
        return Err(AttestError::InvalidCertificate(
            "RSASSA-PSS MGF1 hash differs from digest hash".into(),
        ));
    }
    let salt_len = match params.salt_length {
        Some(ref s) => parse_pss_salt_len(s)?,
        None => 20, // RFC 4055 §3.1 ASN.1 DEFAULT
    };
    Ok((hash_alg, salt_len))
}

/// Verifies that `child` was directly signed by `issuer`.
pub fn verify_cert_signature(
    child: &Certificate,
    issuer: &Certificate,
) -> Result<bool, AttestError> {
    if child.signature_algorithm != child.tbs_certificate.signature {
        return Err(AttestError::InvalidCertificate(
            "Certificate signatureAlgorithm differs from tbsCertificate.signature".into(),
        ));
    }
    let sig_bytes = child.signature.as_bytes().ok_or_else(|| {
        AttestError::InvalidCertificate(
            "Certificate signature BIT STRING has non-zero unused bits".into(),
        )
    })?;
    let tbs_der = child
        .tbs_certificate
        .to_der()
        .map_err(|e| AttestError::InvalidCertificate(format!("Failed to encode TBS cert: {e}")))?;
    verify_signature_with_spki(
        &tbs_der,
        &child.signature_algorithm,
        sig_bytes,
        &issuer.tbs_certificate.subject_public_key_info,
        None,
    )
}

/// Validates a TSA signer certificate and its intermediate chain up to a pinned trust anchor
/// at `eval_time_unix_ms` (archival validity at `TSTInfo.genTime`).
pub fn verify_tsa_cert_chain(
    leaf: &Certificate,
    intermediates: &[Certificate],
    roots: &[(&Certificate, bool /* is_test_root */)],
    eval_time_unix_ms: u64,
) -> Result<VerifiedTsaChain, AttestError> {
    validate_tsa_leaf_constraints(leaf, eval_time_unix_ms)?;

    let leaf_der = leaf.to_der().map_err(|e| {
        AttestError::InvalidCertificate(format!("Failed to encode leaf cert DER: {e}"))
    })?;

    let prod_roots: Vec<&Certificate> = roots
        .iter()
        .filter(|&&(_, is_test)| !is_test)
        .map(|&(r, _)| r)
        .collect();
    let test_roots: Vec<&Certificate> = roots
        .iter()
        .filter(|&&(_, is_test)| is_test)
        .map(|&(r, _)| r)
        .collect();

    // Always try production roots first; only fall back to test roots when enabled & needed.
    if let Some(verified) = search_chain_dfs(
        leaf,
        &leaf_der,
        intermediates,
        &prod_roots,
        false,
        eval_time_unix_ms,
        true,
    ) {
        return Ok(verified);
    }
    if !test_roots.is_empty() {
        if let Some(verified) = search_chain_dfs(
            leaf,
            &leaf_der,
            intermediates,
            &test_roots,
            true,
            eval_time_unix_ms,
            true,
        ) {
            return Ok(verified);
        }
    }

    Err(AttestError::UntrustedRoot(format!(
        "Unable to build verified TSA certificate chain from '{}' to a trusted root",
        leaf.tbs_certificate.subject
    )))
}

/// Validates an Apple App Attest `x5c` certificate chain (`credCert`, intermediate CA(s)) up to
/// a pinned trust anchor.
///
/// Archival offline validity rules:
/// - Asserts `credCert.notBefore < credCert.notAfter`.
/// - When `capture_time_unix_ms` is provided, asserts `credCert.notBefore <= capture_time + 60s`
///   (captures cannot predate hardware enrollment). Captures taken after `credCert.notAfter`
///   remain valid because Apple issues ~72h leaf certs for online submission while EsperCam
///   enrolls persistent Secure Enclave keys for offline capture.
/// - Evaluates intermediate CA and Root CA validity windows at `credCert.notBefore`.
pub fn verify_app_attest_cert_chain(
    x5c: &[Vec<u8>],
    roots: &[(&Certificate, bool /* is_test_root */)],
    capture_time_unix_ms: Option<u64>,
) -> Result<VerifiedAppAttestChain, AttestError> {
    if x5c.len() < 2 {
        return Err(AttestError::InvalidCertificate(format!(
            "App Attest x5c must contain at least 2 certificates (leaf + intermediate), got {}",
            x5c.len()
        )));
    }
    if x5c.len() > MAX_CHAIN_DEPTH {
        return Err(AttestError::InvalidCertificate(format!(
            "App Attest x5c exceeds maximum chain depth ({MAX_CHAIN_DEPTH}): {}",
            x5c.len()
        )));
    }

    let mut certs = Vec::with_capacity(x5c.len());
    for (idx, raw) in x5c.iter().enumerate() {
        let cert = Certificate::from_der(raw).map_err(|e| {
            AttestError::InvalidCertificate(format!("Malformed DER certificate at x5c[{idx}]: {e}"))
        })?;
        certs.push(cert);
    }

    let leaf = certs[0].clone();
    let intermediates = &certs[1..];
    let (cred_not_before_ms, cred_not_after_ms, leaf_uncompressed_pubkey) =
        validate_app_attest_leaf_constraints(&leaf, capture_time_unix_ms)?;

    let leaf_der = x5c[0].as_slice();
    let prod_roots: Vec<&Certificate> = roots
        .iter()
        .filter(|&&(_, is_test)| !is_test)
        .map(|&(r, _)| r)
        .collect();
    let test_roots: Vec<&Certificate> = roots
        .iter()
        .filter(|&&(_, is_test)| is_test)
        .map(|&(r, _)| r)
        .collect();

    if let Some(verified) = search_chain_dfs(
        &leaf,
        leaf_der,
        intermediates,
        &prod_roots,
        false,
        cred_not_before_ms,
        false,
    ) {
        return Ok(VerifiedAppAttestChain {
            leaf_cert: leaf,
            leaf_uncompressed_pubkey,
            cred_not_before_ms,
            cred_not_after_ms,
            root_subject: verified.root_subject,
            used_test_root: false,
        });
    }
    if !test_roots.is_empty() {
        if let Some(verified) = search_chain_dfs(
            &leaf,
            leaf_der,
            intermediates,
            &test_roots,
            true,
            cred_not_before_ms,
            false,
        ) {
            return Ok(VerifiedAppAttestChain {
                leaf_cert: leaf,
                leaf_uncompressed_pubkey,
                cred_not_before_ms,
                cred_not_after_ms,
                root_subject: verified.root_subject,
                used_test_root: true,
            });
        }
    }

    Err(AttestError::UntrustedRoot(format!(
        "Unable to build verified Apple App Attest certificate chain from '{}' to a trusted root",
        leaf.tbs_certificate.subject
    )))
}

fn validate_app_attest_leaf_constraints(
    leaf: &Certificate,
    capture_time_unix_ms: Option<u64>,
) -> Result<(u64, u64, [u8; 65]), AttestError> {
    let (not_before_ms, _) = x509_time_to_unix_ms(&leaf.tbs_certificate.validity.not_before)?;
    let (not_after_ms, _) = x509_time_to_unix_ms(&leaf.tbs_certificate.validity.not_after)?;
    if not_before_ms >= not_after_ms {
        return Err(AttestError::InvalidCertificate(
            "App Attest credCert validity notBefore must precede notAfter".into(),
        ));
    }
    if let Some(cap_ms) = capture_time_unix_ms {
        if not_before_ms > cap_ms.saturating_add(MAX_DEVICE_CLOCK_SKEW_MS) {
            return Err(AttestError::CertificateExpired);
        }
    }

    let exts = leaf.tbs_certificate.extensions.as_deref().ok_or_else(|| {
        AttestError::InvalidCertificate("App Attest credCert missing X.509 extensions".into())
    })?;
    validate_extensions_hygiene(
        exts,
        &[
            OID_BASIC_CONSTRAINTS,
            OID_KEY_USAGE,
            OID_APPLE_APP_ATTEST_NONCE,
        ],
    )?;

    if let Some(bc_ext) = exts.iter().find(|e| e.extn_id == OID_BASIC_CONSTRAINTS) {
        let bc = BasicConstraints::from_der(bc_ext.extn_value.as_bytes()).map_err(|e| {
            AttestError::InvalidCertificate(format!("Malformed BasicConstraints: {e}"))
        })?;
        if bc.ca {
            return Err(AttestError::InvalidCertificate(
                "App Attest credCert must not have BasicConstraints cA=TRUE".into(),
            ));
        }
    }

    if let Some(ku_ext) = exts.iter().find(|e| e.extn_id == OID_KEY_USAGE) {
        let ku = KeyUsage::from_der(ku_ext.extn_value.as_bytes())
            .map_err(|e| AttestError::InvalidCertificate(format!("Malformed KeyUsage: {e}")))?;
        if ku.0.contains(KeyUsages::KeyCertSign) || ku.0.contains(KeyUsages::CRLSign) {
            return Err(AttestError::InvalidCertificate(
                "App Attest credCert KeyUsage must not permit keyCertSign or cRLSign".into(),
            ));
        }
        if !ku.0.contains(KeyUsages::DigitalSignature) {
            return Err(AttestError::InvalidCertificate(
                "App Attest credCert KeyUsage lacks digitalSignature".into(),
            ));
        }
    }

    let spki = &leaf.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
        return Err(AttestError::InvalidCertificate(format!(
            "App Attest credCert SPKI must be EC public key, got {}",
            spki.algorithm.oid
        )));
    }
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|any| any.decode_as::<ObjectIdentifier>().ok())
        .ok_or_else(|| {
            AttestError::InvalidCertificate("App Attest credCert missing EC curve OID".into())
        })?;
    if curve_oid != OID_SECP256R1 {
        return Err(AttestError::InvalidCertificate(format!(
            "App Attest credCert must use secp256r1 (P-256), got {curve_oid}"
        )));
    }

    let point_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
        AttestError::InvalidCertificate(
            "App Attest credCert public key BIT STRING has non-zero unused bits".into(),
        )
    })?;
    if point_bytes.len() != 65 || point_bytes[0] != 0x04 {
        return Err(AttestError::InvalidCertificate(format!(
            "App Attest credCert must carry 65-byte uncompressed X9.62 point, got {} bytes",
            point_bytes.len()
        )));
    }
    // Validate point lies on secp256r1 curve
    P256VerifyingKey::from_sec1_bytes(point_bytes).map_err(|e| {
        AttestError::InvalidCertificate(format!("Invalid App Attest credCert P-256 point: {e}"))
    })?;
    let mut uncompressed = [0u8; 65];
    uncompressed.copy_from_slice(point_bytes);

    Ok((not_before_ms, not_after_ms, uncompressed))
}

/// Parses a DER-encoded certificate's `validity` window as ISO 8601 UTC strings
/// `(not_before_iso, not_after_iso)` for diagnostic display.
pub fn parse_cert_validity_iso(cert_der: &[u8]) -> Result<(String, String), AttestError> {
    let cert = Certificate::from_der(cert_der)
        .map_err(|e| AttestError::InvalidCertificate(format!("Malformed certificate DER: {e}")))?;
    let (_, nb) = x509_time_to_unix_ms(&cert.tbs_certificate.validity.not_before)?;
    let (_, na) = x509_time_to_unix_ms(&cert.tbs_certificate.validity.not_after)?;
    Ok((nb, na))
}

#[allow(clippy::too_many_arguments)]
fn search_chain_dfs(
    leaf: &Certificate,
    leaf_der: &[u8],
    intermediates: &[Certificate],
    roots: &[&Certificate],
    used_test_root: bool,
    eval_time_unix_ms: u64,
    require_tsa_eku: bool,
) -> Option<VerifiedTsaChain> {
    if roots.is_empty() {
        return None;
    }
    let mut path_ders = vec![leaf_der.to_vec()];
    let mut visits = 0usize;
    dfs_step(
        leaf,
        leaf,
        intermediates,
        roots,
        used_test_root,
        eval_time_unix_ms,
        0,
        true,
        require_tsa_eku,
        &mut path_ders,
        &mut visits,
    )
}

#[allow(clippy::too_many_arguments)]
fn dfs_step(
    leaf: &Certificate,
    current: &Certificate,
    intermediates: &[Certificate],
    roots: &[&Certificate],
    used_test_root: bool,
    eval_time_unix_ms: u64,
    depth: usize,
    all_links_pq: bool,
    require_tsa_eku: bool,
    path_ders: &mut Vec<Vec<u8>>,
    visits: &mut usize,
) -> Option<VerifiedTsaChain> {
    if depth >= MAX_CHAIN_DEPTH || *visits >= MAX_CHAIN_VISITS {
        return None;
    }
    *visits += 1;

    // 1. Direct verification against real pinned trust anchors
    for &root in roots {
        if current.tbs_certificate.issuer == root.tbs_certificate.subject
            && validate_ca_constraints(root, depth, eval_time_unix_ms, true, require_tsa_eku)
                .is_ok()
        {
            if let Ok(link_pq) = verify_cert_signature(current, root) {
                return Some(VerifiedTsaChain {
                    leaf_subject: leaf.tbs_certificate.subject.to_string(),
                    root_subject: root.tbs_certificate.subject.to_string(),
                    used_test_root,
                    all_links_pq: all_links_pq && link_pq,
                });
            }
        }
    }

    if depth + 1 >= MAX_CHAIN_DEPTH {
        return None;
    }

    // 2. Bounded backtracking across intermediate CAs
    for cand in intermediates {
        if *visits >= MAX_CHAIN_VISITS {
            break;
        }
        if cand.tbs_certificate.subject != current.tbs_certificate.issuer {
            continue;
        }
        let Ok(cand_der) = cand.to_der() else {
            continue;
        };
        if path_ders.iter().any(|seen| seen == &cand_der) {
            continue;
        }
        if validate_ca_constraints(cand, depth, eval_time_unix_ms, false, require_tsa_eku).is_err()
        {
            continue;
        }
        if let Ok(link_pq) = verify_cert_signature(current, cand) {
            path_ders.push(cand_der);
            let res = dfs_step(
                leaf,
                cand,
                intermediates,
                roots,
                used_test_root,
                eval_time_unix_ms,
                depth + 1,
                all_links_pq && link_pq,
                require_tsa_eku,
                path_ders,
                visits,
            );
            path_ders.pop();
            if res.is_some() {
                return res;
            }
        }
    }

    None
}

fn validate_extensions_hygiene(
    exts: &[x509_cert::ext::Extension],
    supported_critical_oids: &[ObjectIdentifier],
) -> Result<(), AttestError> {
    let mut seen: Vec<&ObjectIdentifier> = Vec::with_capacity(exts.len());
    for ext in exts {
        if seen.iter().any(|&id| *id == ext.extn_id) {
            return Err(AttestError::InvalidCertificate(format!(
                "Duplicate X.509 extension OID: {}",
                ext.extn_id
            )));
        }
        seen.push(&ext.extn_id);
        if ext.critical && !supported_critical_oids.contains(&ext.extn_id) {
            return Err(AttestError::InvalidCertificate(format!(
                "Unrecognized critical X.509 extension: {}",
                ext.extn_id
            )));
        }
    }
    Ok(())
}

fn validate_tsa_leaf_constraints(
    leaf: &Certificate,
    eval_time_unix_ms: u64,
) -> Result<(), AttestError> {
    check_validity(leaf, eval_time_unix_ms)?;

    let exts = leaf.tbs_certificate.extensions.as_deref().ok_or_else(|| {
        AttestError::InvalidCertificate("TSA certificate missing X.509 extensions".into())
    })?;
    validate_extensions_hygiene(
        exts,
        &[OID_BASIC_CONSTRAINTS, OID_KEY_USAGE, OID_EXTENDED_KEY_USAGE],
    )?;

    // BasicConstraints: if present, must NOT be a CA
    if let Some(bc_ext) = exts.iter().find(|e| e.extn_id == OID_BASIC_CONSTRAINTS) {
        let bc = BasicConstraints::from_der(bc_ext.extn_value.as_bytes()).map_err(|e| {
            AttestError::InvalidCertificate(format!("Malformed BasicConstraints: {e}"))
        })?;
        if bc.ca {
            return Err(AttestError::InvalidCertificate(
                "TSA leaf certificate must not have BasicConstraints cA=TRUE".into(),
            ));
        }
    }

    // KeyUsage: if present, must permit digitalSignature or nonRepudiation
    if let Some(ku_ext) = exts.iter().find(|e| e.extn_id == OID_KEY_USAGE) {
        let ku = KeyUsage::from_der(ku_ext.extn_value.as_bytes())
            .map_err(|e| AttestError::InvalidCertificate(format!("Malformed KeyUsage: {e}")))?;
        if !ku.0.contains(KeyUsages::DigitalSignature) && !ku.0.contains(KeyUsages::NonRepudiation)
        {
            return Err(AttestError::InvalidCertificate(
                "TSA leaf KeyUsage lacks digitalSignature/nonRepudiation".into(),
            ));
        }
    }

    // ExtendedKeyUsage: RFC 3161 §2.3 requires id-kp-timeStamping marked critical
    let eku_ext = exts
        .iter()
        .find(|e| e.extn_id == OID_EXTENDED_KEY_USAGE)
        .ok_or_else(|| {
            AttestError::InvalidCertificate("TSA leaf certificate missing ExtendedKeyUsage".into())
        })?;
    if !eku_ext.critical {
        return Err(AttestError::InvalidCertificate(
            "TSA leaf ExtendedKeyUsage extension must be marked critical (RFC 3161 §2.3)".into(),
        ));
    }
    let eku = ExtendedKeyUsage::from_der(eku_ext.extn_value.as_bytes())
        .map_err(|e| AttestError::InvalidCertificate(format!("Malformed ExtendedKeyUsage: {e}")))?;
    if !eku.0.contains(&OID_KP_TIME_STAMPING) {
        return Err(AttestError::InvalidCertificate(
            "TSA leaf ExtendedKeyUsage lacks id-kp-timeStamping (1.3.6.1.5.5.7.3.8)".into(),
        ));
    }

    Ok(())
}

fn validate_ca_constraints(
    ca: &Certificate,
    subordinate_intermediates: usize,
    eval_time_unix_ms: u64,
    is_root: bool,
    require_tsa_eku: bool,
) -> Result<(), AttestError> {
    check_validity(ca, eval_time_unix_ms)?;

    let exts = ca.tbs_certificate.extensions.as_deref().ok_or_else(|| {
        AttestError::InvalidCertificate("CA certificate missing extensions".into())
    })?;
    validate_extensions_hygiene(
        exts,
        &[OID_BASIC_CONSTRAINTS, OID_KEY_USAGE, OID_EXTENDED_KEY_USAGE],
    )?;

    let bc_ext = exts
        .iter()
        .find(|e| e.extn_id == OID_BASIC_CONSTRAINTS)
        .ok_or_else(|| {
            AttestError::InvalidCertificate("CA certificate missing BasicConstraints".into())
        })?;
    let bc = BasicConstraints::from_der(bc_ext.extn_value.as_bytes()).map_err(|e| {
        AttestError::InvalidCertificate(format!("Malformed CA BasicConstraints: {e}"))
    })?;
    if !bc.ca {
        return Err(AttestError::InvalidCertificate(
            "Intermediate/root issuer does not have BasicConstraints cA=TRUE".into(),
        ));
    }
    if let Some(path_len) = bc.path_len_constraint {
        if subordinate_intermediates > path_len as usize {
            return Err(AttestError::InvalidCertificate(
                "CA pathLenConstraint exceeded".into(),
            ));
        }
    }

    if let Some(ku_ext) = exts.iter().find(|e| e.extn_id == OID_KEY_USAGE) {
        let ku = KeyUsage::from_der(ku_ext.extn_value.as_bytes())
            .map_err(|e| AttestError::InvalidCertificate(format!("Malformed CA KeyUsage: {e}")))?;
        if !ku.0.contains(KeyUsages::KeyCertSign) {
            return Err(AttestError::InvalidCertificate(
                "CA KeyUsage lacks keyCertSign".into(),
            ));
        }
    } else if !is_root {
        return Err(AttestError::InvalidCertificate(
            "Intermediate CA certificate missing required KeyUsage extension".into(),
        ));
    }

    if require_tsa_eku {
        if let Some(eku_ext) = exts.iter().find(|e| e.extn_id == OID_EXTENDED_KEY_USAGE) {
            let eku = ExtendedKeyUsage::from_der(eku_ext.extn_value.as_bytes()).map_err(|e| {
                AttestError::InvalidCertificate(format!("Malformed CA ExtendedKeyUsage: {e}"))
            })?;
            if !eku.0.contains(&OID_KP_TIME_STAMPING)
                && !eku.0.contains(&OID_ANY_EXTENDED_KEY_USAGE)
            {
                return Err(AttestError::InvalidCertificate(
                    "Intermediate CA ExtendedKeyUsage excludes id-kp-timeStamping".into(),
                ));
            }
        }
    }

    Ok(())
}

fn check_validity(cert: &Certificate, eval_time_unix_ms: u64) -> Result<(), AttestError> {
    let (not_before_ms, _) = x509_time_to_unix_ms(&cert.tbs_certificate.validity.not_before)?;
    let (not_after_ms, _) = x509_time_to_unix_ms(&cert.tbs_certificate.validity.not_after)?;
    if eval_time_unix_ms < not_before_ms || eval_time_unix_ms > not_after_ms {
        return Err(AttestError::CertificateExpired);
    }
    Ok(())
}

pub fn x509_time_to_unix_ms(time: &Time) -> Result<(u64, String), AttestError> {
    let der_bytes = time
        .to_der()
        .map_err(|e| AttestError::InvalidCertificate(format!("Invalid X.509 time: {e}")))?;
    if der_bytes.len() < 2 {
        return Err(AttestError::InvalidCertificate(
            "Truncated X.509 time".into(),
        ));
    }
    let tag = der_bytes[0];
    let len = der_bytes[1] as usize;
    let body = der_bytes
        .get(2..2 + len)
        .ok_or_else(|| AttestError::InvalidCertificate("Truncated X.509 time body".into()))?;
    if 2 + len != der_bytes.len() {
        return Err(AttestError::InvalidCertificate(
            "Malformed X.509 time TLV".into(),
        ));
    }
    match tag {
        0x17 => parse_utc_time_bytes(body),
        0x18 => parse_generalized_time_bytes(body),
        _ => Err(AttestError::InvalidCertificate(
            "Unknown X.509 time tag".into(),
        )),
    }
}

/// Parses ASN.1 `UTCTime` (`YYMMDDHHMMSSZ`, RFC 5280 §4.1.2.5.1) deterministically.
pub fn parse_utc_time_bytes(bytes: &[u8]) -> Result<(u64, String), AttestError> {
    if !bytes.ends_with(b"Z") {
        return Err(AttestError::InvalidTimeToken(
            "UTCTime must end with 'Z'".into(),
        ));
    }
    let digits = &bytes[..bytes.len() - 1];
    if digits.len() != 12 {
        return Err(AttestError::InvalidTimeToken(
            "UTCTime must be 12-digit YYMMDDHHMMSSZ (RFC 5280)".into(),
        ));
    }
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(AttestError::InvalidTimeToken(
            "Non-digit character in UTCTime".into(),
        ));
    }
    let yy = parse_2_digits(&digits[0..2])?;
    // RFC 5280 §4.1.2.5.1: YY >= 50 -> 19YY, YY < 50 -> 20YY
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    let month = parse_2_digits(&digits[2..4])?;
    let day = parse_2_digits(&digits[4..6])?;
    let hour = parse_2_digits(&digits[6..8])?;
    let minute = parse_2_digits(&digits[8..10])?;
    let second = parse_2_digits(&digits[10..12])?;
    components_to_unix_ms_and_iso(year, month, day, hour, minute, second, 0)
}

/// Parses ASN.1 `GeneralizedTime` (`YYYYMMDDHHMMSS[.f+]Z`) deterministically.
/// Supports optional fractional seconds up to 9 digits (normalized to milliseconds),
/// which real public TSAs (Microsoft, FreeTSA) include in `TSTInfo.genTime`.
pub fn parse_generalized_time_bytes(bytes: &[u8]) -> Result<(u64, String), AttestError> {
    if !bytes.ends_with(b"Z") {
        return Err(AttestError::InvalidTimeToken(
            "GeneralizedTime must be UTC ('Z')".into(),
        ));
    }
    let body = &bytes[..bytes.len() - 1];
    let (base, millis) = if let Some(dot_pos) = body.iter().position(|&b| b == b'.') {
        let frac = &body[dot_pos + 1..];
        if frac.is_empty() || frac.len() > 9 || !frac.iter().all(u8::is_ascii_digit) {
            return Err(AttestError::InvalidTimeToken(
                "Invalid fractional seconds in GeneralizedTime".into(),
            ));
        }
        let mut ms: u64 = 0;
        for idx in 0..3 {
            let d = frac.get(idx).map(|b| (b - b'0') as u64).unwrap_or(0);
            ms = ms * 10 + d;
        }
        (&body[..dot_pos], ms)
    } else {
        (body, 0)
    };

    if base.len() != 14 || !base.iter().all(u8::is_ascii_digit) {
        return Err(AttestError::InvalidTimeToken(
            "GeneralizedTime must use YYYYMMDDHHMMSS[.f+]Z format".into(),
        ));
    }

    let year = parse_4_digits(&base[0..4])?;
    let month = parse_2_digits(&base[4..6])?;
    let day = parse_2_digits(&base[6..8])?;
    let hour = parse_2_digits(&base[8..10])?;
    let minute = parse_2_digits(&base[10..12])?;
    let second = parse_2_digits(&base[12..14])?;
    components_to_unix_ms_and_iso(year, month, day, hour, minute, second, millis)
}

fn parse_2_digits(b: &[u8]) -> Result<i64, AttestError> {
    if b.len() != 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        return Err(AttestError::InvalidTimeToken(
            "Invalid 2-digit ASN.1 field".into(),
        ));
    }
    Ok(((b[0] - b'0') as i64) * 10 + ((b[1] - b'0') as i64))
}

fn parse_4_digits(b: &[u8]) -> Result<i64, AttestError> {
    if b.len() != 4 || !b.iter().all(u8::is_ascii_digit) {
        return Err(AttestError::InvalidTimeToken(
            "Invalid 4-digit ASN.1 year".into(),
        ));
    }
    Ok(((b[0] - b'0') as i64) * 1000
        + ((b[1] - b'0') as i64) * 100
        + ((b[2] - b'0') as i64) * 10
        + ((b[3] - b'0') as i64))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn max_day_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn components_to_unix_ms_and_iso(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    millis: u64,
) -> Result<(u64, String), AttestError> {
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=max_day_in_month(year, month)).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
        || millis >= 1000
    {
        return Err(AttestError::InvalidTimeToken(format!(
            "Out-of-range calendar timestamp: {year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
        )));
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err(AttestError::InvalidTimeToken(
            "Timestamp precedes Unix epoch (1970-01-01)".into(),
        ));
    }
    let secs =
        (days as u64) * 86_400 + (hour as u64) * 3_600 + (minute as u64) * 60 + (second as u64);
    let unix_ms = secs
        .checked_mul(1_000)
        .and_then(|v| v.checked_add(millis))
        .ok_or_else(|| AttestError::InvalidTimeToken("Timestamp milliseconds overflow".into()))?;
    let iso = if millis == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
    };
    Ok((unix_ms, iso))
}

/// Converts Unix milliseconds into an ISO 8601 UTC string deterministically.
pub fn unix_ms_to_iso8601(unix_ms: u64) -> String {
    let total_secs = (unix_ms / 1_000) as i64;
    let millis = unix_ms % 1_000;
    let days = total_secs.div_euclid(86_400);
    let sod = total_secs.rem_euclid(86_400) as u64;
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    if millis == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
    }
}

/// Converts Unix seconds (`0..=253402300799`) into a DER `GeneralizedTime` TLV (`0x18 0x0f YYYYMMDDHHMMSSZ`).
pub fn unix_ms_to_generalized_time_der(unix_ms: u64) -> Vec<u8> {
    let total_secs = (unix_ms / 1_000) as i64;
    let millis = unix_ms % 1_000;
    let days = total_secs.div_euclid(86_400);
    let sod = total_secs.rem_euclid(86_400) as u64;
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let text = if millis == 0 {
        format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z")
    } else {
        let mut frac = format!("{millis:03}");
        while frac.ends_with('0') {
            frac.pop();
        }
        format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}.{frac}Z")
    };
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(2 + bytes.len());
    out.push(u8::from(Tag::GeneralizedTime));
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
    out
}

/// Howard Hinnant's civil-from-days / days-from-civil integer calendar math.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generalized_time_and_utc_time_determinism() {
        assert_eq!(
            parse_generalized_time_bytes(b"20231114221320Z").unwrap(),
            (1_700_000_000_000, "2023-11-14T22:13:20Z".to_string())
        );
        assert_eq!(
            parse_generalized_time_bytes(b"20261217135836.782Z").unwrap(),
            (1_797_515_916_782, "2026-12-17T13:58:36.782Z".to_string())
        );
        assert_eq!(
            parse_generalized_time_bytes(b"20261217135836.5Z").unwrap(),
            (1_797_515_916_500, "2026-12-17T13:58:36.500Z".to_string())
        );
        assert_eq!(
            parse_utc_time_bytes(b"261217135836Z").unwrap(),
            (1_797_515_916_000, "2026-12-17T13:58:36Z".to_string())
        );
        assert_eq!(
            parse_utc_time_bytes(b"991231235959Z").unwrap(),
            (946_684_799_000, "1999-12-31T23:59:59Z".to_string())
        );
        // Leap day 2024-02-29 valid; 2025-02-29 invalid; 10-digit UTCTime rejected (RFC 5280)
        assert!(parse_generalized_time_bytes(b"20240229000000Z").is_ok());
        assert!(parse_generalized_time_bytes(b"20250229000000Z").is_err());
        assert!(parse_generalized_time_bytes(b"20261217135836+0000").is_err());
        assert!(parse_utc_time_bytes(b"2612171358Z").is_err());
    }
}
