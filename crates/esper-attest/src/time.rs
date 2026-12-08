use crate::error::AttestError;
use crate::types::TimeBoundsReport;
use esper_types::TMaxReceipt;

pub fn verify_time_bounds(
    capture_start_unix_ms: u64,
    t_min_token_type: u32,
    t_min_time_token: &[u8],
    t_max_receipt: Option<&TMaxReceipt>,
) -> Result<TimeBoundsReport, AttestError> {
    verify_time_bounds_with_options(
        capture_start_unix_ms,
        t_min_token_type,
        t_min_time_token,
        t_max_receipt,
        false,
    )
}

/// Evaluates lower (`t_min`) and upper (`t_max`) time-bound metadata.
///
/// # Current Implementation Limits
/// - RFC 3161 CMS signature verification and `TSTInfo.genTime` ASN.1 parsing are not yet
///   implemented: `t_min_time_token` is checked for non-empty presence when `t_min_token_type != 0`
///   but not cryptographically verified, `t_max` remains `None`, and `verified_offline` is
///   unconditionally `false`.
pub fn verify_time_bounds_with_options(
    capture_start_unix_ms: u64,
    t_min_token_type: u32,
    t_min_time_token: &[u8],
    t_max_receipt: Option<&TMaxReceipt>,
    allow_test_roots: bool,
) -> Result<TimeBoundsReport, AttestError> {
    let t_min_source = match t_min_token_type {
        0 if allow_test_roots => "TEST_OFFLINE".to_string(),
        1 => "RFC3161_TSA".to_string(),
        2 => "ROUGHTIME".to_string(),
        _ => {
            return Err(AttestError::InvalidTimeToken(format!(
                "Unknown t_min_token_type: {t_min_token_type}"
            )))
        }
    };

    if t_min_token_type != 0 && t_min_time_token.is_empty() {
        return Err(AttestError::InvalidTimeToken(
            "Empty t_min_time_token bytes".to_string(),
        ));
    }

    let (t_max, t_max_source) = match t_max_receipt {
        Some(receipt) => {
            if receipt.receipt_bytes.is_empty() {
                return Err(AttestError::TimeBoundsViolation(
                    "Empty t_max receipt bytes".to_string(),
                ));
            }
            let source = match receipt.receipt_type {
                1 => "RFC3161_TSA".to_string(),
                2 => "REKOR_LOG".to_string(),
                other => {
                    return Err(AttestError::TimeBoundsViolation(format!(
                        "Unknown receipt_type: {other}"
                    )))
                }
            };
            // Do not fabricate an unverified t_max timestamp until CMS/TSTInfo parsing is implemented.
            (None, Some(source))
        }
        None => (None, None),
    };

    Ok(TimeBoundsReport {
        t_min: capture_start_unix_ms,
        t_min_iso: None,
        t_min_source,
        t_max,
        t_max_iso: None,
        t_max_source,
        verified_offline: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_offline_test_token_allowed_only_with_test_roots() {
        let strict = verify_time_bounds_with_options(
            1_700_000_000_000,
            0,
            b"ESPER-TEST-TSA-TOKEN",
            None,
            false,
        );
        assert!(strict.is_err());

        let dev = verify_time_bounds_with_options(
            1_700_000_000_000,
            0,
            b"ESPER-TEST-TSA-TOKEN",
            None,
            true,
        )
        .unwrap();
        assert_eq!(dev.t_min_source, "TEST_OFFLINE");
    }

    #[test]
    fn test_t_max_receipt_does_not_fabricate_timestamp_or_overflow() {
        for receipt_type in [1u32, 2u32] {
            let receipt = TMaxReceipt::new(receipt_type, vec![0x01, 0x02, 0x03]);
            let report = verify_time_bounds_with_options(
                u64::MAX,
                1,
                b"RFC3161-TOKEN",
                Some(&receipt),
                false,
            )
            .expect("valid receipt metadata should not overflow");
            assert_eq!(report.t_max, None);
            assert!(!report.verified_offline);
            assert!(report.t_max_source.is_some());
        }

        let empty_err = verify_time_bounds_with_options(
            1_700_000_000_000,
            1,
            b"RFC3161-TOKEN",
            Some(&TMaxReceipt::new(1, vec![])),
            false,
        )
        .unwrap_err();
        assert!(matches!(empty_err, AttestError::TimeBoundsViolation(_)));

        let unknown_err = verify_time_bounds_with_options(
            1_700_000_000_000,
            1,
            b"RFC3161-TOKEN",
            Some(&TMaxReceipt::new(99, vec![0x01])),
            false,
        )
        .unwrap_err();
        assert!(matches!(unknown_err, AttestError::TimeBoundsViolation(_)));
    }

    #[test]
    fn test_empty_t_min_token_rejected_when_non_test_type() {
        let err_rfc =
            verify_time_bounds_with_options(1_700_000_000_000, 1, &[], None, false).unwrap_err();
        assert!(matches!(err_rfc, AttestError::InvalidTimeToken(_)));

        let err_roughtime =
            verify_time_bounds_with_options(1_700_000_000_000, 2, &[], None, true).unwrap_err();
        assert!(matches!(err_roughtime, AttestError::InvalidTimeToken(_)));

        let ok_test = verify_time_bounds_with_options(1_700_000_000_000, 0, &[], None, true)
            .expect("type 0 allows empty token in test-root mode");
        assert_eq!(ok_test.t_min_source, "TEST_OFFLINE");
    }
}
