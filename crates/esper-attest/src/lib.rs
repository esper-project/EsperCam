//! App Attest verification, RFC 3161, blind certs, trust store, time bounds.
#![forbid(unsafe_code)]

pub mod app_attest;
pub mod error;
pub mod time;
pub mod trust_store;
pub mod tsa;
pub mod tsa_roots;
pub mod types;
pub mod x509;

pub use app_attest::{
    compute_app_attest_nonce, compute_client_data_hash, extract_app_attest_nonce,
    verify_app_attest_binding, verify_app_attest_envelope, AppAttestEnvelope, ParsedAuthData,
    AAGUID_APP_ATTEST_DEV, AAGUID_APP_ATTEST_PROD, APPLE_APP_ATTEST_NONCE_OID,
};
pub use error::AttestError;
pub use time::{
    TimeBoundsInput, MAX_DEVICE_CLOCK_SKEW_MS, MAX_INTER_TSA_SKEW_MS, MAX_T_MIN_WINDOW_MS,
};
pub use trust_store::TrustStore;
pub use tsa::{
    build_tsa_request_sha256, extract_timestamp_token_from_resp,
    parse_timestamp_token_gen_time_and_accuracy_ms, parse_timestamp_token_gen_time_ms,
    verify_rfc3161_token, VerifiedTimestamp,
};
pub use tsa_roots::{
    build_test_tsa_response_mldsa65, build_test_tsa_token_mldsa65, test_tsa_root_cert_der,
    test_tsa_signer_cert_der, TsaTrustStore,
};
pub use types::{
    HardwareTrustRoot, IdentityMode, PqProtection, TimeBoundsReport, TrustVerification,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trust_store_mock_allowed() {
        let store = TrustStore::new(true);
        let res = store.validate_signer_cert(
            esper_types::PROFILE_STANDARD,
            esper_types::CRYPTO_SUITE_P256_SW_MLDSA,
            0,
            b"ESPER-MOCK-CERT:test",
            b"pubkey",
        );
        assert!(res.is_ok());
        let ver = res.unwrap();
        assert_eq!(ver.hardware_trust_root, HardwareTrustRoot::SoftwareMockRoot);
        assert_eq!(ver.identity_mode, IdentityMode::DeviceCertVerified);
        assert_eq!(ver.pq_protection, PqProtection::Software);
    }

    #[test]
    fn test_trust_store_mock_rejected_by_default() {
        let store = TrustStore::new(false);
        let res = store.validate_signer_cert(
            esper_types::PROFILE_STANDARD,
            esper_types::CRYPTO_SUITE_P256_SW_MLDSA,
            0,
            b"ESPER-MOCK-CERT:test",
            b"pubkey",
        );
        assert!(res.is_err());
    }

    #[test]
    fn test_tsa_request_builder() {
        let req = build_tsa_request_sha256(&[0x55u8; 32]);
        assert_eq!(req.len(), 59);
        assert_eq!(req[0], 0x30); // SEQUENCE
    }
}
