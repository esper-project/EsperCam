use crate::app_attest::{verify_app_attest_object, AppAttestEnvironment};
use crate::app_attest_roots::AppAttestTrustStore;
use crate::error::AttestError;
use crate::tsa_roots::TsaTrustStore;
use crate::types::{HardwareTrustRoot, IdentityMode, PqProtection, TrustVerification};
use esper_types::{
    CRYPTO_SUITE_P256_SE_MLDSA, CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_ANONYMOUS, PROFILE_STANDARD,
};

/// Trust Store holding validated hardware, Apple App Attest, and RFC 3161 TSA roots
/// and policy flags.
#[derive(Debug, Clone)]
pub struct TrustStore {
    pub allow_test_roots: bool,
    tsa_roots: TsaTrustStore,
    app_attest_roots: AppAttestTrustStore,
}

impl TrustStore {
    pub fn new(allow_test_roots: bool) -> Self {
        Self {
            allow_test_roots,
            tsa_roots: TsaTrustStore::for_policy(allow_test_roots),
            app_attest_roots: AppAttestTrustStore::for_policy(allow_test_roots),
        }
    }

    pub fn production() -> Self {
        Self::new(false)
    }

    pub fn with_test_roots() -> Self {
        Self::new(true)
    }

    pub fn with_extra_tsa_root_der(mut self, cert_der: &[u8]) -> Result<Self, AttestError> {
        self.tsa_roots = self.tsa_roots.with_extra_root_der(cert_der)?;
        Ok(self)
    }

    pub fn with_extra_tsa_root_bytes(mut self, bytes: &[u8]) -> Result<Self, AttestError> {
        self.tsa_roots = self.tsa_roots.with_extra_root_bytes(bytes)?;
        Ok(self)
    }

    /// Pins an additional Apple App Attest App ID (`"<TeamID>.<BundleID>"`).
    pub fn with_allowed_app_id(mut self, app_id: &str) -> Self {
        self.app_attest_roots = self.app_attest_roots.with_allowed_app_id(app_id);
        self
    }

    /// Pins an additional Apple App Attest 32-byte `rpIdHash`.
    pub fn with_allowed_rp_id_hash(mut self, rp_id_hash: [u8; 32]) -> Self {
        self.app_attest_roots = self.app_attest_roots.with_allowed_rp_id_hash(rp_id_hash);
        self
    }

    /// Adds a custom trusted App Attest root CA certificate in DER format.
    pub fn with_extra_app_attest_root_der(mut self, cert_der: &[u8]) -> Result<Self, AttestError> {
        self.app_attest_roots = self.app_attest_roots.with_extra_root_der(cert_der)?;
        Ok(self)
    }

    /// Adds one or more custom trusted App Attest root CA certificates from PEM or DER bytes.
    pub fn with_extra_app_attest_root_bytes(mut self, bytes: &[u8]) -> Result<Self, AttestError> {
        self.app_attest_roots = self.app_attest_roots.with_extra_root_bytes(bytes)?;
        Ok(self)
    }

    pub fn tsa_roots(&self) -> &TsaTrustStore {
        &self.tsa_roots
    }

    pub fn app_attest_roots(&self) -> &AppAttestTrustStore {
        &self.app_attest_roots
    }

    /// Validates the signer certificate without a capture timestamp bound.
    ///
    /// Prefer [`Self::validate_signer_cert_at_time`] when verifying a session anchor so
    /// `credCert.notBefore <= capture_start_unix_ms + 60s` is enforced.
    pub fn validate_signer_cert(
        &self,
        profile_id: u32,
        crypto_suite_id: u32,
        cert_type: u32,
        cert_bytes: &[u8],
        hardware_pubkeys: &[u8],
    ) -> Result<TrustVerification, AttestError> {
        self.validate_signer_cert_at_time(
            profile_id,
            crypto_suite_id,
            cert_type,
            cert_bytes,
            hardware_pubkeys,
            None,
        )
    }

    /// Validates the signer certificate and determines the root of trust, identity mode,
    /// and post-quantum protection level.
    ///
    /// # Behavior
    /// - Software mock certificates (`cert_type = 0` or `255`, or `ESPER-MOCK`/`MOCK` prefix
    ///   on known Esper cert types) are permitted only when `allow_test_roots` is `true` and
    ///   return [`HardwareTrustRoot::SoftwareMockRoot`].
    /// - Non-mock `cert_type = 1` (Apple App Attest) always executes full 9-step verification
    ///   via [`verify_app_attest_object`]: X.509 chain to pinned Apple App Attestation Root CA
    ///   (or deterministic test root when `allow_test_roots` is `true`), strict ASN.1 DER nonce
    ///   extension (`1.2.840.113635.100.8.2`), `ESPER-v1-DSK-BIND` binding to `hardware_pubkeys`,
    ///   `credCert` public key hash match against `credentialId`, COSE EC2 P-256 match,
    ///   `signCount == 0`, `AT` flag, AAGUID policy, and `rpIdHash` pinning.
    /// - `cert_type = 2`, `3`, and `16` always fail closed (unless matched as explicit mock test
    ///   certificates above) until their cryptographic chain verification is implemented.
    pub fn validate_signer_cert_at_time(
        &self,
        profile_id: u32,
        crypto_suite_id: u32,
        cert_type: u32,
        cert_bytes: &[u8],
        hardware_pubkeys: &[u8],
        capture_time_unix_ms: Option<u64>,
    ) -> Result<TrustVerification, AttestError> {
        let identity_mode = match profile_id {
            PROFILE_STANDARD => IdentityMode::DeviceCertVerified,
            PROFILE_ANONYMOUS => IdentityMode::BlindHardwareBatchVerified,
            _ => {
                return Err(AttestError::InvalidCertificate(format!(
                    "Unknown profile_id: {profile_id}"
                )))
            }
        };

        let pq_protection = match crypto_suite_id {
            CRYPTO_SUITE_P256_SW_MLDSA => PqProtection::Software,
            CRYPTO_SUITE_P256_SE_MLDSA => PqProtection::Hardware,
            _ => {
                return Err(AttestError::InvalidCertificate(format!(
                    "Unsupported crypto_suite_id: {crypto_suite_id} (Esper v1 requires hybrid ML-DSA-65 suite 0x0001 or 0x0002)"
                )))
            }
        };

        let is_known_cert_type = matches!(cert_type, 0 | 1 | 2 | 3 | 16 | 255);
        let is_mock = cert_type == 0
            || cert_type == 255
            || (is_known_cert_type
                && (cert_bytes.starts_with(b"ESPER-MOCK") || cert_bytes.starts_with(b"MOCK")));

        if is_mock {
            if !self.allow_test_roots {
                return Err(AttestError::UntrustedRoot(
                    "Signer certificate is signed by a software mock test root, but test roots are not permitted (use --allow-test-roots)".into(),
                ));
            }

            return Ok(TrustVerification {
                hardware_trust_root: HardwareTrustRoot::SoftwareMockRoot,
                identity_mode,
                pq_protection,
            });
        }

        match cert_type {
            1 => {
                let verified = verify_app_attest_object(
                    cert_bytes,
                    hardware_pubkeys,
                    &self.app_attest_roots,
                    self.allow_test_roots,
                    capture_time_unix_ms,
                )?;

                let hardware_trust_root = if verified.used_test_root {
                    HardwareTrustRoot::SoftwareMockRoot
                } else if verified.environment == AppAttestEnvironment::Production {
                    HardwareTrustRoot::AppleSepAttested
                } else {
                    HardwareTrustRoot::AppleSepDevAttested
                };

                Ok(TrustVerification {
                    hardware_trust_root,
                    identity_mode,
                    pq_protection,
                })
            }
            2 | 3 | 16 => Err(AttestError::UntrustedRoot(format!(
                "Signer certificate type {cert_type} cryptographic verification is not yet implemented"
            ))),
            _ => Err(AttestError::UntrustedRoot(format!(
                "Unsupported signer certificate type: {cert_type}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_attest::{AAGUID_APP_ATTEST_DEV, AAGUID_APP_ATTEST_PROD};
    use crate::app_attest_roots::{
        build_test_app_attest_envelope, test_app_attest_root_cert_der, TEST_APP_ATTEST_APP_ID,
    };

    fn make_dsk_pubkeys(seed_byte: u8) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let sk = p256::ecdsa::SigningKey::from_slice(&[seed_byte; 32]).unwrap();
        let p256_pub = sk
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        let mldsa_pub = vec![seed_byte.wrapping_add(1); 1952];
        let mut bundle = p256_pub.clone();
        bundle.extend_from_slice(&mldsa_pub);
        (p256_pub, mldsa_pub, bundle)
    }

    #[test]
    fn test_empty_cert_bytes_rejected_in_trust_store() {
        let (_, _, hw_pubkeys) = make_dsk_pubkeys(0x11);
        for allow_test in [false, true] {
            let store = TrustStore::new(allow_test);
            let res = store.validate_signer_cert(
                PROFILE_STANDARD,
                CRYPTO_SUITE_P256_SW_MLDSA,
                1,
                &[],
                &hw_pubkeys,
            );
            assert!(
                matches!(res, Err(AttestError::UntrustedRoot(ref msg)) if msg.contains("Missing or empty Apple App Attest certificate")),
                "allow_test={allow_test}: got {res:?}"
            );
        }
    }

    #[test]
    fn test_unsupported_suite_0_and_3_rejected_fail_closed() {
        let (p256_pub, mldsa_pub, hw_pubkeys) = make_dsk_pubkeys(0x22);
        let store = TrustStore::new(true);
        let cbor = build_test_app_attest_envelope(
            &p256_pub,
            &mldsa_pub,
            TEST_APP_ATTEST_APP_ID,
            AAGUID_APP_ATTEST_PROD,
            1_700_000_000_000,
            1_700_259_200_000,
        )
        .unwrap();
        for invalid_suite in [0u32, 3u32] {
            let res =
                store.validate_signer_cert(PROFILE_STANDARD, invalid_suite, 1, &cbor, &hw_pubkeys);
            assert!(
                matches!(res, Err(AttestError::InvalidCertificate(ref msg)) if msg.contains("Unsupported crypto_suite_id")),
                "Suite {invalid_suite} must fail closed, got {res:?}"
            );
        }
    }

    #[test]
    fn test_malformed_envelope_bytes_rejected() {
        let (_, _, hw_pubkeys) = make_dsk_pubkeys(0x33);
        let store = TrustStore::new(false);
        let res = store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1,
            b"NOT_A_VALID_CBOR_ENVELOPE",
            &hw_pubkeys,
        );
        assert!(
            matches!(res, Err(AttestError::InvalidCertificate(ref msg)) if msg.contains("Malformed App Attest envelope"))
        );
    }

    #[test]
    fn test_app_attest_dev_and_prod_policy_mapping() {
        let (p256_pub, mldsa_pub, hw_pubkeys) = make_dsk_pubkeys(0x44);
        let dev_cbor = build_test_app_attest_envelope(
            &p256_pub,
            &mldsa_pub,
            TEST_APP_ATTEST_APP_ID,
            AAGUID_APP_ATTEST_DEV,
            1_700_000_000_000,
            1_700_259_200_000,
        )
        .unwrap();
        let prod_cbor = build_test_app_attest_envelope(
            &p256_pub,
            &mldsa_pub,
            TEST_APP_ATTEST_APP_ID,
            AAGUID_APP_ATTEST_PROD,
            1_700_000_000_000,
            1_700_259_200_000,
        )
        .unwrap();

        // Strict store rejects test root for both DEV and PROD envelopes
        let strict = TrustStore::production();
        assert!(matches!(
            strict.validate_signer_cert(
                PROFILE_STANDARD,
                CRYPTO_SUITE_P256_SW_MLDSA,
                1,
                &dev_cbor,
                &hw_pubkeys
            ),
            Err(AttestError::UntrustedRoot(ref msg)) if msg.contains("development environment rejected")
        ));
        assert!(matches!(
            strict.validate_signer_cert(
                PROFILE_STANDARD,
                CRYPTO_SUITE_P256_SW_MLDSA,
                1,
                &prod_cbor,
                &hw_pubkeys
            ),
            Err(AttestError::UntrustedRoot(_))
        ));

        // Dev store verifies test PKI and marks SOFTWARE_MOCK_ROOT
        let dev_store = TrustStore::with_test_roots();
        let ver_dev = dev_store
            .validate_signer_cert(
                PROFILE_STANDARD,
                CRYPTO_SUITE_P256_SW_MLDSA,
                1,
                &dev_cbor,
                &hw_pubkeys,
            )
            .unwrap();
        assert_eq!(
            ver_dev.hardware_trust_root,
            HardwareTrustRoot::SoftwareMockRoot
        );

        // When root is registered as a production anchor + App ID pinned,
        // PROD yields APPLE_SEP_ATTESTED and DEV yields APPLE_SEP_DEV_ATTESTED (when allowed).
        let custom_prod = TrustStore::production()
            .with_extra_app_attest_root_der(&test_app_attest_root_cert_der())
            .unwrap()
            .with_allowed_app_id(TEST_APP_ATTEST_APP_ID);
        let ver_prod = custom_prod
            .validate_signer_cert_at_time(
                PROFILE_STANDARD,
                CRYPTO_SUITE_P256_SE_MLDSA,
                1,
                &prod_cbor,
                &hw_pubkeys,
                Some(1_700_000_000_000),
            )
            .unwrap();
        assert_eq!(
            ver_prod.hardware_trust_root,
            HardwareTrustRoot::AppleSepAttested
        );
        assert_eq!(ver_prod.pq_protection, PqProtection::Hardware);

        let custom_dev_allowed = TrustStore::with_test_roots()
            .with_extra_app_attest_root_der(&test_app_attest_root_cert_der())
            .unwrap()
            .with_allowed_app_id(TEST_APP_ATTEST_APP_ID);
        let ver_sep_dev = custom_dev_allowed
            .validate_signer_cert_at_time(
                PROFILE_STANDARD,
                CRYPTO_SUITE_P256_SE_MLDSA,
                1,
                &dev_cbor,
                &hw_pubkeys,
                Some(1_700_000_000_000),
            )
            .unwrap();
        assert_eq!(
            ver_sep_dev.hardware_trust_root,
            HardwareTrustRoot::AppleSepDevAttested
        );
    }

    #[test]
    fn test_unimplemented_cert_types_fail_closed() {
        for allow_test in [false, true] {
            let store = TrustStore::new(allow_test);
            for cert_type in [2u32, 3u32, 16u32] {
                for cert_bytes in [&[][..], b"arbitrary-bytes"] {
                    let res = store.validate_signer_cert(
                        PROFILE_STANDARD,
                        CRYPTO_SUITE_P256_SW_MLDSA,
                        cert_type,
                        cert_bytes,
                        b"pubkey",
                    );
                    assert!(
                        matches!(res, Err(AttestError::UntrustedRoot(_))),
                        "cert_type={cert_type} allow_test={allow_test} must fail closed, got {res:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_unknown_cert_type_with_mock_prefix_fails_closed() {
        for allow_test in [false, true] {
            let store = TrustStore::new(allow_test);
            let res = store.validate_signer_cert(
                PROFILE_STANDARD,
                CRYPTO_SUITE_P256_SW_MLDSA,
                99,
                b"ESPER-MOCK-CERT:unknown-type",
                b"pubkey",
            );
            assert!(
                matches!(res, Err(AttestError::UntrustedRoot(_))),
                "Unknown cert_type 99 with ESPER-MOCK prefix must fail closed (allow_test={allow_test}), got {res:?}"
            );
        }
    }
}
