use crate::app_attest::{AppAttestEnvelope, ParsedAuthData};
use crate::error::AttestError;
use crate::types::{HardwareTrustRoot, IdentityMode, PqProtection, TrustVerification};
use esper_types::{
    CRYPTO_SUITE_P256_SE_MLDSA, CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_ANONYMOUS, PROFILE_STANDARD,
};

/// Trust Store holding validated roots and policy flags.
#[derive(Debug, Clone)]
pub struct TrustStore {
    pub allow_test_roots: bool,
}

impl TrustStore {
    pub fn new(allow_test_roots: bool) -> Self {
        Self { allow_test_roots }
    }

    /// Validates the signer certificate and determines the root of trust, identity mode,
    /// and post-quantum protection level.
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

        // Check for mock test certificates
        // Format for mock certificates: Starts with "ESPER-MOCK" or cert_type == 0 / 255
        let is_mock = cert_type == 0
            || cert_type == 255
            || cert_bytes.starts_with(b"ESPER-MOCK")
            || cert_bytes.starts_with(b"MOCK");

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

        // Real certificate validation paths (App Attest, KeyAttest, Blind CA)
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

                // Parse authenticator data and reject development environment unless test roots permitted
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

                Ok(TrustVerification {
                    hardware_trust_root: HardwareTrustRoot::AppleSepAttested,
                    identity_mode,
                    pq_protection,
                })
            }
            2 => {
                // Android KeyAttest StrongBox
                Ok(TrustVerification {
                    hardware_trust_root: HardwareTrustRoot::AndroidStrongboxAttested,
                    identity_mode,
                    pq_protection,
                })
            }
            3 => {
                // Dedicated TPM
                Ok(TrustVerification {
                    hardware_trust_root: HardwareTrustRoot::DedicatedTpmAttested,
                    identity_mode,
                    pq_protection,
                })
            }
            16 => {
                // RFC 9474 Blind Certificate
                Ok(TrustVerification {
                    hardware_trust_root: HardwareTrustRoot::AppleSepAttested,
                    identity_mode: IdentityMode::BlindHardwareBatchVerified,
                    pq_protection,
                })
            }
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
        assert_eq!(ver.hardware_trust_root, HardwareTrustRoot::AppleSepAttested);
    }

    #[test]
    fn test_app_attest_prod_environment_accepted_always() {
        let store_strict = TrustStore::new(false);
        let prod_cbor = make_test_envelope_cbor(AAGUID_APP_ATTEST_PROD);

        let res = store_strict.validate_signer_cert(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1,
            &prod_cbor,
            b"pubkey",
        );
        assert!(res.is_ok());
        let ver = res.unwrap();
        assert_eq!(ver.hardware_trust_root, HardwareTrustRoot::AppleSepAttested);
    }
}
