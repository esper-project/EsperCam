//! Documented ADR-007 / ADR-008 Profile 2 network client scaffold.
//!
//! Currently re-exports [`esper_attest::build_tsa_request_sha256`] for RFC 3161 TSA
//! request construction. OHTTP (RFC 9458) encapsulation and Roughtime client
//! transport are not yet implemented.
#![forbid(unsafe_code)]

pub use esper_attest::build_tsa_request_sha256;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tsa_request_reexport() {
        let req = build_tsa_request_sha256(&[0u8; 32]);
        assert_eq!(req.len(), 59);
    }
}
