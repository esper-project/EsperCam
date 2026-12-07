//! Documented ADR-007 Profile 2 Blind Certificate Authority scaffold.
//!
//! Placeholder binary for the future `axum` + OHTTP + RFC 9474 Blind CA
//! service and signed key directory; server endpoints are not yet implemented.
#![forbid(unsafe_code)]

fn main() {
    println!("blind-ca v{}", esper_types::SPEC_VERSION);
}
