use crate::app_attest::{AppAttestEnvelope, ParsedAuthData};
use crate::error::AttestError;
use crate::tsa_roots::TsaTrustStore;
use crate::types::{HardwareTrustRoot, IdentityMode, PqProtection, TrustVerification};
use esper_types::{
    CRYPTO_SUITE_P256_SE_MLDSA, CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_ANONYMOUS, PROFILE_STANDARD,
};

/// Trust Store holding validated hardware and RFC 3161 TSA roots and policy flags.
#[derive(Debug, Clone)]
pub struct TrustStore {
    pub allow_test_roots: bool,
    tsa_roots: TsaTrustStore,
}

impl TrustStore {
    pub fn new(allow_test_roots: bool) -> Self {
        Self {
            allow_test_roots,
            tsa_roots: TsaTrustStore::for_policy(allow_test_roots),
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

    pub fn tsa_roots(&self) -> &TsaTrustStore {
        &self.tsa_roots
    }

    /// Validates the signer certificate and determines the root of trust, identity mode,
    /// and post-quantum protection level.
    ///
    /// # Current Implementation Behavior
    /// - Software mock certificates (`cert_type = 0` or `255`, or `ESPER-MOCK`/`MOCK` prefix)
    ///   are permitted only when `allow_test_roots` is `true`.
    /// - `cert_type = 1` (Apple App Attest) parses the CBOR envelope and `authData` and rejects
    ///   development AAGUIDs when `allow_test_roots` is `false`. Because Apple App Attestation Root
    ///   CA X.509 signature-chain verification and hardware public-key nonce binding are not yet
    ///   implemented, `cert_type = 1` fails closed when `allow_test_roots` is `false`, and
    ///   returns `HardwareTrustRoot::UnknownUntrusted` when `allow_test_roots` is `true`.
    /// - `cert_type = 2`, `3`, and `16` always fail closed (unless matched as explicit mock test
    ///   certificates above) until their cryptographic chain verification is implemented.
    pub fn validate_signer_cert(
        &self,
        profile_id: u32,
        crypto_suite_id: u32,
        cert_type: u32,
        cert_bytes: &[u8],
        _hardware_pubkeys: &[u8],
    ) -> Result<TrustVerification, AttestError> {
        // Identity Mode check
        let identity_mode = match profile_id {
            PROFILE_STANDARD => IdentityMode::DeviceCertVerified,
            PROFILE_ANONYMOUS => IdentityMode::BlindHardwareBatchVerified,
            _ => {
                return Err(AttestError::InvalidCertificate(format!(
                    "Unknown profile_id: {profile_id}"
                )))
            }
        };

        // Determine PQ protection level (Esper v1 requires hybrid ML-DSA-65 suites 0x0001 or 0x0002)
        let pq_protection = match crypto_suite_id {
            CRYPTO_SUITE_P256_SW_MLDSA => PqProtection::Software,
            CRYPTO_SUITE_P256_SE_MLDSA => PqProtection::Hardware,
            _ => {
                return Err(AttestError::InvalidCertificate(format!(
                    "Unsupported crypto_suite_id: {crypto_suite_id} (Esper v1 requires hybrid ML-DSA-65 suite 0x0001 or 0x0002)"
                )))
            }
        };

        // Mock test certificates: cert_type 0 / 255, or known Esper cert_types (1, 2, 3, 16)
        // carrying an explicit "ESPER-MOCK"/"MOCK" test prefix (strictly rejected unless
        // allow_test_roots is true, and never accepted for arbitrary unknown cert_types).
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

        // Certificate validation paths (fail closed until full cryptographic chain verification is implemented)
        match cert_type {
            1 => {
                // Apple App Attest (fail-closed)
                if cert_bytes.is_empty() {
                    return Err(AttestError::UntrustedRoot(
                        "Missing or empty Apple App Attest certificate".into(),
                    ));
                }

                // Must parse as valid AppAttestEnvelope
                let env = AppAttestEnvelope::parse(cert_bytes).map_err(|e| {
                    AttestError::InvalidCertificate(format!("Malformed App Attest envelope: {e:?}"))
                })?;

                // Parse authenticator data
                let auth = ParsedAuthData::parse(&env.auth_data).map_err(|e| {
                    AttestError::InvalidCertificate(format!(
                        "Malformed authData in App Attest envelope: {e:?}"
                    ))
                })?;

                if auth.is_dev() && !self.allow_test_roots {
                    return Err(AttestError::UntrustedRoot(
                        "App Attest development environment rejected (use --allow-test-roots to permit)".into(),
                    ));
                }

                if !self.allow_test_roots {
                    return Err(AttestError::UntrustedRoot(
                        "Apple App Attest X.509 certificate-chain verification is not yet implemented (use --allow-test-roots for local development)".into(),
                    ));
                }

                Ok(TrustVerification {
                    hardware_trust_root: HardwareTrustRoot::UnknownUntrusted,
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
    use crate::app_attest::{
        build_mock_app_attest_envelope, AAGUID_APP_ATTEST_DEV, AAGUID_APP_ATTEST_PROD,
    };

    fn make_test_envelope_cbor(aaguid: [u8; 16]) -> Vec<u8> {
        let mut auth_data = vec![0u8; 37 + 16 + 2 + 10];
        auth_data[37..53].copy_from_slice(&aaguid);
        auth_data[53..55].copy_from_slice(&10u16.to_be_bytes()); // cred_len = 10
        let nonce = [0x5au8; 32];
        let env = build_mock_app_attest_envelope(auth_data, &nonce, None);
        env.encode()
            .expect("Failed to encode mock AppAttestEnvelope")
    }

    #[test]
    fn test_empty_cert_bytes_rejected_in_trust_store() {
        let store_strict = TrustStore::new(false);
        let res = store_strict.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1, // Apple App Attest
            &[],
            b"pubkey",
        );
        match res {
            Err(AttestError::UntrustedRoot(msg)) => {
                assert!(msg.contains("Missing or empty Apple App Attest certificate"));
            }
            other => panic!("Expected Err(UntrustedRoot), got: {:?}", other),
        }

        // Even with allow_test_roots = true, empty cert must be rejected
        let store_dev = TrustStore::new(true);
        let res_dev = store_dev.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1,
            &[],
            b"pubkey",
        );
        match res_dev {
            Err(AttestError::UntrustedRoot(msg)) => {
                assert!(msg.contains("Missing or empty Apple App Attest certificate"));
            }
            other => panic!("Expected Err(UntrustedRoot), got: {:?}", other),
        }
    }

    #[test]
    fn test_unsupported_suite_0_and_3_rejected_fail_closed() {
        let store = TrustStore::new(true);
        let prod_cbor = make_test_envelope_cbor(AAGUID_APP_ATTEST_PROD);
        for invalid_suite in [0u32, 3u32] {
            let res = store.validate_signer_cert(
                PROFILE_STANDARD,
                invalid_suite,
                1,
                &prod_cbor,
                b"pubkey",
            );
            assert!(
                matches!(res, Err(AttestError::InvalidCertificate(ref msg)) if msg.contains("Unsupported crypto_suite_id")),
                "Suite {invalid_suite} must fail closed, got {res:?}"
            );
        }
    }

    #[test]
    fn test_malformed_envelope_bytes_rejected() {
        let store = TrustStore::new(false);
        let res = store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1,
            b"NOT_A_VALID_CBOR_ENVELOPE",
            b"pubkey",
        );
        match res {
            Err(AttestError::InvalidCertificate(msg)) => {
                assert!(msg.contains("Malformed App Attest envelope"));
            }
            other => panic!("Expected Err(InvalidCertificate), got: {:?}", other),
        }
    }

    #[test]
    fn test_malformed_auth_data_in_envelope_rejected() {
        let store = TrustStore::new(false);
        // Valid envelope but truncated auth_data (< 37 bytes)
        let nonce = [0x5au8; 32];
        let env = build_mock_app_attest_envelope(vec![0u8; 10], &nonce, None);
        let env_cbor = env.encode().expect("encode");
        let res = store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1,
            &env_cbor,
            b"pubkey",
        );
        match res {
            Err(AttestError::InvalidCertificate(msg)) => {
                assert!(msg.contains("Malformed authData in App Attest envelope"));
            }
            other => panic!("Expected Err(InvalidCertificate), got: {:?}", other),
        }
    }

    #[test]
    fn test_app_attest_dev_environment_rejected_without_allow_test_roots() {
        let store = TrustStore::new(false);
        let dev_cbor = make_test_envelope_cbor(AAGUID_APP_ATTEST_DEV);

        let res = store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1,
            &dev_cbor,
            b"pubkey",
        );
        match res {
            Err(AttestError::UntrustedRoot(msg)) => {
                assert!(msg.contains("App Attest development environment rejected"));
            }
            other => panic!("Expected Err(UntrustedRoot), got: {:?}", other),
        }
    }

    #[test]
    fn test_app_attest_dev_environment_permitted_with_allow_test_roots() {
        let store = TrustStore::new(true);
        let dev_cbor = make_test_envelope_cbor(AAGUID_APP_ATTEST_DEV);

        let res = store.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1,
            &dev_cbor,
            b"pubkey",
        );
        assert!(res.is_ok());
        let ver = res.unwrap();
        assert_eq!(ver.hardware_trust_root, HardwareTrustRoot::UnknownUntrusted);
    }

    #[test]
    fn test_app_attest_prod_environment_fails_closed_without_x509_verification() {
        let store_strict = TrustStore::new(false);
        let prod_cbor = make_test_envelope_cbor(AAGUID_APP_ATTEST_PROD);

        let res = store_strict.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1,
            &prod_cbor,
            b"pubkey",
        );
        assert!(
            matches!(res, Err(AttestError::UntrustedRoot(ref msg)) if msg.contains("X.509")),
            "Strict store must fail closed without X.509 verification, got {res:?}"
        );

        let store_dev = TrustStore::new(true);
        let res_dev = store_dev.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1,
            &prod_cbor,
            b"pubkey",
        );
        assert!(res_dev.is_ok());
        assert_eq!(
            res_dev.unwrap().hardware_trust_root,
            HardwareTrustRoot::UnknownUntrusted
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
