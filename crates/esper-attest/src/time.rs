//! Two-sided RFC 3161 time-bounds verification on `TrustStore` (`ADR-008`).

use crate::error::AttestError;
use crate::trust_store::TrustStore;
use crate::tsa::verify_rfc3161_token;
use crate::types::TimeBoundsReport;
use esper_types::TMaxReceipt;

/// Maximum permitted age of a pre-cached `T_min` token before capture start (24 hours, ADR-008).
pub const MAX_T_MIN_WINDOW_MS: u64 = 24 * 60 * 60 * 1_000;

/// Maximum permitted device wall-clock lag behind a fresh `T_min` TSA `genTime` (60 seconds).
pub const MAX_DEVICE_CLOCK_SKEW_MS: u64 = 60_000;

/// Maximum permitted inter-TSA skew between `T_min` and `T_max` beyond token accuracies (5 seconds).
pub const MAX_INTER_TSA_SKEW_MS: u64 = 5_000;

/// Inputs required to verify `L2_Session_Anchor` lower bound (`T_min`) and manifest upper bound (`T_max`).
#[derive(Debug, Clone, Copy)]
pub struct TimeBoundsInput<'a> {
    pub capture_start_unix_ms: u64,
    pub t_min_token_type: u32,
    pub t_min_time_token: &'a [u8],
    pub t_max_receipt: Option<&'a TMaxReceipt>,
    pub expected_t_max_digest: Option<&'a [u8; 32]>,
}

impl TrustStore {
    /// Cryptographically verifies `T_min` and optional `T_max` time bounds offline against
    /// this `TrustStore`'s RFC 3161 TSA roots.
    pub fn verify_time_bounds(
        &self,
        input: &TimeBoundsInput<'_>,
    ) -> Result<TimeBoundsReport, AttestError> {
        let (t_min, t_min_iso, t_min_source, t_min_acc, t_min_verified_prod, t_min_pq) = match input
            .t_min_token_type
        {
            0 => {
                if !self.allow_test_roots {
                    return Err(AttestError::InvalidTimeToken(
                        "TEST_OFFLINE t_min_token_type=0 rejected without allow_test_roots".into(),
                    ));
                }
                (
                    input.capture_start_unix_ms,
                    None,
                    "TEST_OFFLINE".to_string(),
                    0u64,
                    false,
                    false,
                )
            }
            1 => {
                if input.t_min_time_token.is_empty() {
                    return Err(AttestError::InvalidTimeToken(
                        "Empty RFC 3161 t_min_time_token bytes".into(),
                    ));
                }
                let verified =
                    verify_rfc3161_token(input.t_min_time_token, None, self.tsa_roots())?;
                if input
                    .capture_start_unix_ms
                    .saturating_add(MAX_DEVICE_CLOCK_SKEW_MS)
                    < verified.gen_time_unix_ms
                {
                    return Err(AttestError::TimeBoundsViolation(format!(
                        "capture_start_unix_ms ({}) precedes verified T_min ({}) beyond {} ms skew",
                        input.capture_start_unix_ms,
                        verified.gen_time_unix_ms,
                        MAX_DEVICE_CLOCK_SKEW_MS
                    )));
                }
                if input.capture_start_unix_ms
                    > verified
                        .gen_time_unix_ms
                        .saturating_add(MAX_T_MIN_WINDOW_MS)
                {
                    return Err(AttestError::TimeBoundsViolation(format!(
                        "capture_start_unix_ms ({}) exceeds verified T_min ({}) + 24h window",
                        input.capture_start_unix_ms, verified.gen_time_unix_ms
                    )));
                }
                (
                    verified.gen_time_unix_ms,
                    Some(verified.gen_time_iso),
                    "RFC3161_TSA".to_string(),
                    verified.accuracy_ms,
                    !verified.used_test_root,
                    verified.pq_protected,
                )
            }
            2 => {
                return Err(AttestError::InvalidTimeToken(
                    "Roughtime t_min verification is not yet implemented".into(),
                ));
            }
            other => {
                return Err(AttestError::InvalidTimeToken(format!(
                    "Unknown t_min_token_type: {other}"
                )));
            }
        };

        let (t_max, t_max_iso, t_max_source, t_max_verified_prod, t_max_pq) = match input
            .t_max_receipt
        {
            Some(receipt) => {
                if receipt.receipt_bytes.is_empty() {
                    return Err(AttestError::TimeBoundsViolation(
                        "Empty t_max receipt bytes".into(),
                    ));
                }
                match receipt.receipt_type {
                    1 => {
                        let expected_digest = input.expected_t_max_digest.ok_or_else(|| {
                            AttestError::TimeBoundsViolation(
                                "Missing Final_Chain_Hash for RFC 3161 T_max verification".into(),
                            )
                        })?;
                        let verified = verify_rfc3161_token(
                            &receipt.receipt_bytes,
                            Some(expected_digest),
                            self.tsa_roots(),
                        )?;
                        let allowed_skew = MAX_INTER_TSA_SKEW_MS
                            .saturating_add(t_min_acc)
                            .saturating_add(verified.accuracy_ms);
                        if verified.gen_time_unix_ms.saturating_add(allowed_skew) < t_min {
                            return Err(AttestError::TimeBoundsViolation(format!(
                                "T_max ({}) precedes T_min ({}) beyond {} ms skew",
                                verified.gen_time_unix_ms, t_min, allowed_skew
                            )));
                        }
                        (
                            Some(verified.gen_time_unix_ms),
                            Some(verified.gen_time_iso),
                            Some("RFC3161_TSA".to_string()),
                            !verified.used_test_root,
                            verified.pq_protected,
                        )
                    }
                    2 => {
                        return Err(AttestError::TimeBoundsViolation(
                            "Sigstore Rekor T_max verification is not yet implemented".into(),
                        ));
                    }
                    other => {
                        return Err(AttestError::TimeBoundsViolation(format!(
                            "Unknown receipt_type: {other}"
                        )));
                    }
                }
            }
            None => (None, None, None, true, true),
        };

        let verified_offline = t_min_verified_prod && t_max_verified_prod;
        let tsa_pq_protected = t_min_pq && t_max_pq;

        Ok(TimeBoundsReport {
            t_min,
            t_min_iso,
            t_min_source,
            t_max,
            t_max_iso,
            t_max_source,
            verified_offline,
            tsa_pq_protected,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tsa::extract_timestamp_token_from_resp;
    use crate::tsa_roots::build_test_tsa_token_mldsa65;

    #[test]
    fn test_offline_test_token_allowed_only_with_test_roots() {
        let strict = TrustStore::production();
        let err = strict
            .verify_time_bounds(&TimeBoundsInput {
                capture_start_unix_ms: 1_700_000_000_000,
                t_min_token_type: 0,
                t_min_time_token: b"ESPER-TEST-TSA-TOKEN",
                t_max_receipt: None,
                expected_t_max_digest: None,
            })
            .unwrap_err();
        assert!(matches!(err, AttestError::InvalidTimeToken(_)));

        let dev = TrustStore::with_test_roots();
        let report = dev
            .verify_time_bounds(&TimeBoundsInput {
                capture_start_unix_ms: 1_700_000_000_000,
                t_min_token_type: 0,
                t_min_time_token: b"ESPER-TEST-TSA-TOKEN",
                t_max_receipt: None,
                expected_t_max_digest: None,
            })
            .unwrap();
        assert_eq!(report.t_min_source, "TEST_OFFLINE");
        assert!(!report.verified_offline);
        assert!(!report.tsa_pq_protected);
    }

    #[test]
    fn test_mldsa65_two_sided_time_bounds_and_skew_checks() {
        let t_min_ms = 1_700_000_000_000u64;
        let t_max_ms = 1_700_000_005_000u64;
        let final_hash = [0x99u8; 32];
        let t_min_tok = build_test_tsa_token_mldsa65(&[0x11u8; 32], t_min_ms);
        let t_max_tok = build_test_tsa_token_mldsa65(&final_hash, t_max_ms);
        let receipt = TMaxReceipt::new(1, t_max_tok);

        // Strict production store must reject test TSA root
        assert!(matches!(
            TrustStore::production().verify_time_bounds(&TimeBoundsInput {
                capture_start_unix_ms: t_min_ms + 1000,
                t_min_token_type: 1,
                t_min_time_token: &t_min_tok,
                t_max_receipt: Some(&receipt),
                expected_t_max_digest: Some(&final_hash),
            }),
            Err(AttestError::UntrustedRoot(_))
        ));

        // Test store verifies cryptographically, populates timestamps & PQ flag,
        // while keeping verified_offline = false because a test TSA root was used.
        let store = TrustStore::with_test_roots();
        let report = store
            .verify_time_bounds(&TimeBoundsInput {
                capture_start_unix_ms: t_min_ms + 1000,
                t_min_token_type: 1,
                t_min_time_token: &t_min_tok,
                t_max_receipt: Some(&receipt),
                expected_t_max_digest: Some(&final_hash),
            })
            .expect("valid test TSA bounds");
        assert_eq!(report.t_min, t_min_ms);
        assert_eq!(report.t_max, Some(t_max_ms));
        assert_eq!(report.t_min_source, "RFC3161_TSA");
        assert_eq!(report.t_max_source.as_deref(), Some("RFC3161_TSA"));
        assert!(!report.verified_offline);
        assert!(report.tsa_pq_protected);

        // Stale T_min (> 24h) fails closed
        let stale_err = store
            .verify_time_bounds(&TimeBoundsInput {
                capture_start_unix_ms: t_min_ms + MAX_T_MIN_WINDOW_MS + 1,
                t_min_token_type: 1,
                t_min_time_token: &t_min_tok,
                t_max_receipt: None,
                expected_t_max_digest: None,
            })
            .unwrap_err();
        assert!(matches!(stale_err, AttestError::TimeBoundsViolation(_)));

        // Capture start > 60s before T_min fails closed
        let early_err = store
            .verify_time_bounds(&TimeBoundsInput {
                capture_start_unix_ms: t_min_ms - MAX_DEVICE_CLOCK_SKEW_MS - 1,
                t_min_token_type: 1,
                t_min_time_token: &t_min_tok,
                t_max_receipt: None,
                expected_t_max_digest: None,
            })
            .unwrap_err();
        assert!(matches!(early_err, AttestError::TimeBoundsViolation(_)));

        // T_max earlier than T_min beyond skew fails closed
        let bad_max_tok = build_test_tsa_token_mldsa65(&final_hash, t_min_ms - 10_000);
        let bad_max_receipt = TMaxReceipt::new(1, bad_max_tok);
        let order_err = store
            .verify_time_bounds(&TimeBoundsInput {
                capture_start_unix_ms: t_min_ms,
                t_min_token_type: 1,
                t_min_time_token: &t_min_tok,
                t_max_receipt: Some(&bad_max_receipt),
                expected_t_max_digest: Some(&final_hash),
            })
            .unwrap_err();
        assert!(matches!(order_err, AttestError::TimeBoundsViolation(_)));
    }

    #[test]
    fn test_production_live_fixtures_set_verified_offline_true() {
        let store = TrustStore::production();
        let ms_tok = extract_timestamp_token_from_resp(include_bytes!(
            "../tests/fixtures/microsoft_tsr.der"
        ))
        .unwrap();
        let dfn_tok =
            extract_timestamp_token_from_resp(include_bytes!("../tests/fixtures/dfn_tsr.der"))
                .unwrap();
        let digest = [0xabu8; 32];
        let dfn_parsed = verify_rfc3161_token(&dfn_tok, Some(&digest), store.tsa_roots()).unwrap();
        let receipt = TMaxReceipt::new(1, dfn_tok);

        let report = store
            .verify_time_bounds(&TimeBoundsInput {
                capture_start_unix_ms: dfn_parsed.gen_time_unix_ms,
                t_min_token_type: 1,
                t_min_time_token: &ms_tok,
                t_max_receipt: Some(&receipt),
                expected_t_max_digest: Some(&digest),
            })
            .expect("live production fixtures should verify offline");
        assert!(report.verified_offline);
        assert!(!report.tsa_pq_protected);
        assert!(report.t_min_iso.is_some());
        assert!(report.t_max_iso.is_some());
    }
}
