//! RFC 3161 TimeStampReq builder (ATT-04; see docs/adr/ADR-008-time-anchoring-rfc3161-roughtime.md).

use sha2::{Digest, Sha256};

/// Builds a standard DER-encoded RFC 3161 `TimeStampReq` for a SHA-256 digest with `certReq = TRUE`.
pub fn build_tsa_request(digest: &[u8]) -> Vec<u8> {
    let hash: [u8; 32] = if digest.len() == 32 {
        let mut h = [0u8; 32];
        h.copy_from_slice(digest);
        h
    } else {
        Sha256::digest(digest).into()
    };

    let mut req = Vec::with_capacity(59);
    req.push(0x30); // SEQUENCE
    req.push(0x39); // Length 57
                    // version INTEGER 1
    req.extend_from_slice(&[0x02, 0x01, 0x01]);
    // messageImprint SEQUENCE
    req.extend_from_slice(&[0x30, 0x31]); // Length 49
                                          // AlgorithmIdentifier: SHA-256 with NULL parameter
    req.extend_from_slice(&[
        0x30, 0x0d, // SEQUENCE, len 13
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
        0x01, // OID 2.16.840.1.101.3.4.2.1
        0x05, 0x00, // NULL
    ]);
    // hashedMessage: OCTET STRING, len 32
    req.extend_from_slice(&[0x04, 0x20]);
    req.extend_from_slice(&hash);
    // certReq: BOOLEAN TRUE
    req.extend_from_slice(&[0x01, 0x01, 0xff]);
    req
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_tsa_request_length_and_structure() {
        let digest = [0xabu8; 32];
        let req = build_tsa_request(&digest);
        assert_eq!(req.len(), 59);

        // SEQUENCE tag and total length
        assert_eq!(req[0], 0x30);
        assert_eq!(req[1], 0x39);

        // version INTEGER 1
        assert_eq!(&req[2..5], &[0x02, 0x01, 0x01]);

        // MessageImprint header
        assert_eq!(&req[5..7], &[0x30, 0x31]);

        // AlgorithmIdentifier SEQUENCE header
        assert_eq!(&req[7..9], &[0x30, 0x0d]);

        // SHA-256 OID: 2.16.840.1.101.3.4.2.1
        assert_eq!(&req[9..11], &[0x06, 0x09]);
        assert_eq!(
            &req[11..20],
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
        );

        // NULL parameter
        assert_eq!(&req[20..22], &[0x05, 0x00]);

        // Digest OCTET STRING
        assert_eq!(&req[22..24], &[0x04, 0x20]);
        assert_eq!(&req[24..56], &digest);

        // certReq BOOLEAN TRUE
        assert_eq!(&req[56..59], &[0x01, 0x01, 0xff]);
    }

    #[test]
    fn test_build_tsa_request_arbitrary_slice() {
        let input = b"short input";
        let req = build_tsa_request(input);
        assert_eq!(req.len(), 59);
        let expected_hash: [u8; 32] = Sha256::digest(input).into();
        assert_eq!(&req[24..56], &expected_hash);
    }
}
