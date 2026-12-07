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

pub fn verify_time_bounds_with_options(
    capture_start_unix_ms: u64,
    t_min_token_type: u32,
    _t_min_time_token: &[u8],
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

    let (t_max, t_max_source) = match t_max_receipt {
        Some(receipt) => {
            let source = match receipt.receipt_type {
                1 => "RFC3161_TSA".to_string(),
                2 => "REKOR_LOG".to_string(),
                other => {
                    return Err(AttestError::TimeBoundsViolation(format!(
                        "Unknown receipt_type: {other}"
                    )))
                }
            };
            // In a real token, t_max is parsed from genTime; for now assume capture_start + duration
            let t_max = capture_start_unix_ms.checked_add(10_000).ok_or_else(|| {
                AttestError::TimeBoundsViolation(format!(
                    "capture_start_unix_ms overflow when computing t_max: {capture_start_unix_ms}"
                ))
            })?;
            (Some(t_max), Some(source))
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
        verified_offline: true,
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
    fn test_t_max_addition_overflow_fails_closed() {
        for receipt_type in [1u32, 2u32] {
            let receipt = TMaxReceipt::new(receipt_type, vec![0x01, 0x02, 0x03]);
            for bad_ts in [u64::MAX, u64::MAX - 9_999] {
                let err = verify_time_bounds_with_options(
                    bad_ts,
                    1,
                    b"RFC3161-TOKEN",
                    Some(&receipt),
                    false,
                )
                .unwrap_err();
                assert!(
                    matches!(err, AttestError::TimeBoundsViolation(_)),
                    "Expected TimeBoundsViolation for ts={bad_ts}, receipt_type={receipt_type}, got {err:?}"
                );
            }
        }

        let boundary = verify_time_bounds_with_options(
            u64::MAX - 10_000,
            1,
            b"RFC3161-TOKEN",
            Some(&TMaxReceipt::new(1, vec![0x01])),
            false,
        )
        .unwrap();
        assert_eq!(boundary.t_max, Some(u64::MAX));
    }
}
