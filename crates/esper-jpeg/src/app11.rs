//! ISO/IEC 19566-5 Annex D APP11 JUMBF encapsulation, chunking, reassembly,
//! and Esper APP11 stripping for Leaf 1 (JPG-01, LOG-009, LOG-010).

use crate::marker::{parse_marker_stream, MARKER_APP0, MARKER_APP1, MARKER_APP11, MARKER_SOI};
use thiserror::Error;

#[derive(Debug, Error, PartialEq)]
pub enum App11Error {
    #[error("Not a valid JPEG: missing SOI marker (0xFFD8)")]
    MissingSoi,
    #[error("No Esper APP11 JUMBF marker segment found in JPEG")]
    NoApp11Found,
    #[error("APP11 packet truncated or corrupt at offset {offset}")]
    TruncatedPacket { offset: usize },
    #[error("Missing sequence packet {missing_seq} in JUMBF reassembly")]
    MissingSequencePacket { missing_seq: u32 },
    #[error("Invalid segment length: {length}")]
    InvalidSegmentLength { length: usize },
}

pub const APP11_COMMON_IDENTIFIER: [u8; 2] = [0x4A, 0x50]; // ASCII "JP"
pub const MAX_APP11_CHUNK_PAYLOAD_SIZE: usize = 65520; // Safe chunk payload <= 65,525 bytes

/// A single ISO/IEC 19566-5 APP11 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App11Packet {
    /// Box instance number En (e.g. 0x0001).
    pub instance_id: u16,
    /// Packet sequence number Z (1-based: 1, 2, ...).
    pub packet_sequence: u32,
    /// Slice of the JUMBF superbox payload.
    pub payload: Vec<u8>,
}

/// Serialize a JUMBF superbox into one or more standard JPEG APP11 marker segments.
pub fn chunk_jumbf_to_app11(
    jumbf_bytes: &[u8],
    instance_id: u16,
) -> Result<Vec<Vec<u8>>, App11Error> {
    if jumbf_bytes.is_empty() {
        return Ok(Vec::new());
    }

    let chunks: Vec<&[u8]> = jumbf_bytes.chunks(MAX_APP11_CHUNK_PAYLOAD_SIZE).collect();

    let mut segments = Vec::with_capacity(chunks.len());

    for (i, chunk) in chunks.iter().enumerate() {
        let z = (i + 1) as u32; // 1-based sequence number
        let le = 2 + 2 + 2 + 4 + chunk.len(); // Le, "JP", En, Z, payload
        if le > 65535 {
            return Err(App11Error::InvalidSegmentLength { length: le });
        }

        let mut seg = Vec::with_capacity(2 + le);
        // Marker prefix
        seg.push(0xFF);
        seg.push(MARKER_APP11);
        // Length Le (big endian)
        seg.extend_from_slice(&(le as u16).to_be_bytes());
        // CI "JP"
        seg.extend_from_slice(&APP11_COMMON_IDENTIFIER);
        // Box instance En
        seg.extend_from_slice(&instance_id.to_be_bytes());
        // Packet sequence Z
        seg.extend_from_slice(&z.to_be_bytes());
        // Chunk payload
        seg.extend_from_slice(chunk);

        segments.push(seg);
    }

    Ok(segments)
}

/// Extract and reassemble the continuous JUMBF superbox bytes from a JPEG file.
pub fn extract_app11_jumbf(jpeg_bytes: &[u8]) -> Result<Vec<u8>, App11Error> {
    if jpeg_bytes.len() < 2 || jpeg_bytes[0] != 0xFF || jpeg_bytes[1] != MARKER_SOI {
        return Err(App11Error::MissingSoi);
    }

    let segments = parse_marker_stream(jpeg_bytes).map_err(|_| App11Error::NoApp11Found)?;

    let mut packets: Vec<App11Packet> = Vec::new();

    for seg in &segments {
        if seg.marker == MARKER_APP11 && seg.payload.len() >= 8 {
            let p = seg.payload;
            // Check Common Identifier "JP"
            if p[0..2] == APP11_COMMON_IDENTIFIER {
                let instance_id = u16::from_be_bytes([p[2], p[3]]);
                let packet_sequence = u32::from_be_bytes([p[4], p[5], p[6], p[7]]);
                let payload = p[8..].to_vec();
                packets.push(App11Packet {
                    instance_id,
                    packet_sequence,
                    payload,
                });
            }
        }
    }

    if packets.is_empty() {
        return Err(App11Error::NoApp11Found);
    }

    // Sort by sequence Z ascending
    packets.sort_by_key(|p| p.packet_sequence);

    // Verify continuous sequence 1..N
    let mut reassembled = Vec::new();
    for (idx, pkt) in packets.iter().enumerate() {
        let expected_seq = (idx + 1) as u32;
        if pkt.packet_sequence != expected_seq {
            return Err(App11Error::MissingSequencePacket {
                missing_seq: expected_seq,
            });
        }
        reassembled.extend_from_slice(&pkt.payload);
    }

    Ok(reassembled)
}

/// Strip all Esper APP11 marker segments (CI = "JP") from JPEG bytes.
///
/// Returns the canonical, bit-exact stripped JPEG bytes for Leaf 1 hashing (see docs/format/cddl/esper-v1.cddl).
pub fn strip_app11_markers(jpeg_bytes: &[u8]) -> Result<Vec<u8>, App11Error> {
    if jpeg_bytes.len() < 2 || jpeg_bytes[0] != 0xFF || jpeg_bytes[1] != MARKER_SOI {
        return Err(App11Error::MissingSoi);
    }

    let mut stripped = Vec::with_capacity(jpeg_bytes.len());
    let mut cursor = 0;

    while cursor < jpeg_bytes.len() {
        if jpeg_bytes[cursor] != 0xFF {
            stripped.push(jpeg_bytes[cursor]);
            cursor += 1;
            continue;
        }

        // Potential marker
        if cursor + 1 >= jpeg_bytes.len() {
            stripped.push(jpeg_bytes[cursor]);
            break;
        }

        // Fill bytes 0xFF
        let marker_start = cursor;
        while cursor < jpeg_bytes.len() && jpeg_bytes[cursor] == 0xFF {
            cursor += 1;
        }

        if cursor >= jpeg_bytes.len() {
            stripped.extend_from_slice(&jpeg_bytes[marker_start..]);
            break;
        }

        let marker = jpeg_bytes[cursor];
        cursor += 1;

        if marker == 0x00 {
            // Byte stuffing in entropy scan: copy both 0xFF 0x00
            stripped.extend_from_slice(&jpeg_bytes[marker_start..cursor]);
            continue;
        }

        if marker == MARKER_SOI || marker == 0xD9 /* EOI */ || (0xD0..=0xD7).contains(&marker) {
            // Standalone marker: append 0xFF <marker>
            stripped.push(0xFF);
            stripped.push(marker);
            continue;
        }

        // Variable length marker
        if cursor + 2 > jpeg_bytes.len() {
            stripped.extend_from_slice(&jpeg_bytes[marker_start..]);
            break;
        }

        let lp = u16::from_be_bytes([jpeg_bytes[cursor], jpeg_bytes[cursor + 1]]) as usize;
        let seg_end = cursor + lp;

        if seg_end > jpeg_bytes.len() {
            stripped.extend_from_slice(&jpeg_bytes[marker_start..]);
            break;
        }

        // Check if this is an Esper APP11 marker (CI == "JP")
        if marker == MARKER_APP11 && lp >= 4 {
            let ci = &jpeg_bytes[cursor + 2..cursor + 4];
            if ci == APP11_COMMON_IDENTIFIER {
                // STRIP! Advance cursor past this segment without writing to stripped output
                cursor = seg_end;
                continue;
            }
        }

        // Retain all other segments verbatim
        stripped.push(0xFF);
        stripped.push(marker);
        stripped.extend_from_slice(&jpeg_bytes[cursor..seg_end]);
        cursor = seg_end;

        // If this was SOS (0xDA), remainder of file is entropy scan data until EOI
        if marker == 0xDA {
            stripped.extend_from_slice(&jpeg_bytes[cursor..]);
            break;
        }
    }

    Ok(stripped)
}

/// Inject JUMBF APP11 markers into JPEG bytes immediately after existing APP0/APP1 markers.
///
/// Guaranteed Apple Preview / ImageIO / Photos interop (LOG-010).
pub fn inject_app11_jumbf(
    original_jpeg: &[u8],
    jumbf_bytes: &[u8],
    instance_id: u16,
) -> Result<Vec<u8>, App11Error> {
    // 1. Strip any existing Esper APP11 markers first to ensure clean state
    let stripped = strip_app11_markers(original_jpeg)?;

    // 2. Chunk JUMBF superbox into APP11 marker segments
    let app11_segments = chunk_jumbf_to_app11(jumbf_bytes, instance_id)?;
    if app11_segments.is_empty() {
        return Ok(stripped);
    }

    // 3. Find the optimal insertion offset:
    // Strictly after SOI (0xFFD8) and any immediately following APP0/APP1 markers,
    // strictly before DQT, SOF, or SOS.
    let parsed = parse_marker_stream(&stripped).map_err(|_| App11Error::MissingSoi)?;

    let mut insert_offset = 2; // Default immediately after SOI

    for seg in &parsed {
        if seg.marker == MARKER_APP0 || seg.marker == MARKER_APP1 {
            insert_offset = seg.offset + seg.length;
        } else if seg.marker != MARKER_SOI {
            // Reached non-APP0/APP1 metadata (e.g. DQT, SOF0)
            break;
        }
    }

    let mut output = Vec::with_capacity(stripped.len() + jumbf_bytes.len() + 128);
    output.extend_from_slice(&stripped[..insert_offset]);

    for seg in &app11_segments {
        output.extend_from_slice(seg);
    }

    output.extend_from_slice(&stripped[insert_offset..]);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app11_chunking_and_reassembly_multi_packet() {
        // Generate a 150 KB synthetic JUMBF payload to force 3 APP11 segments (> 65,520 bytes)
        let payload_size = 150_000;
        let mut original_jumbf = vec![0u8; payload_size];
        for (i, b) in original_jumbf.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }

        let segments = chunk_jumbf_to_app11(&original_jumbf, 1).unwrap();
        assert_eq!(segments.len(), 3); // 65520 + 65520 + 18960

        // Create a synthetic JPEG containing these APP11 segments
        let mut jpeg = vec![0xFF, MARKER_SOI];
        for seg in &segments {
            jpeg.extend_from_slice(seg);
        }
        // Add fake SOS and scan data
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x03, 0x00, 0x11, 0x22, 0xFF, 0xD9]);

        // Test extraction & reassembly
        let reassembled = extract_app11_jumbf(&jpeg).unwrap();
        assert_eq!(reassembled, original_jumbf);

        // Test stripping
        let stripped = strip_app11_markers(&jpeg).unwrap();
        assert_eq!(
            stripped,
            vec![0xFF, MARKER_SOI, 0xFF, 0xDA, 0x00, 0x03, 0x00, 0x11, 0x22, 0xFF, 0xD9]
        );
    }

    #[test]
    fn test_app11_injection_placement_after_app0_app1() {
        // JPEG with SOI, APP0, APP1, DQT, SOS
        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(&[0xFF, MARKER_SOI]);
        jpeg.extend_from_slice(&[0xFF, MARKER_APP0, 0x00, 0x05, 0x01, 0x02, 0x03]); // offset 2..9
        jpeg.extend_from_slice(&[0xFF, MARKER_APP1, 0x00, 0x05, 0x04, 0x05, 0x06]); // offset 9..16
        jpeg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x04, 0x00, 0x01]); // DQT offset 16..22
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x03, 0x00, 0xFF, 0xD9]); // SOS + EOI

        let jumbf_payload = b"TEST_ESPER_MANIFEST_JUMBF";
        let injected = inject_app11_jumbf(&jpeg, jumbf_payload, 1).unwrap();

        // Parse injected stream
        let segs = parse_marker_stream(&injected).unwrap();
        assert_eq!(segs[0].marker, MARKER_SOI);
        assert_eq!(segs[1].marker, MARKER_APP0);
        assert_eq!(segs[2].marker, MARKER_APP1);
        assert_eq!(segs[3].marker, MARKER_APP11); // Injected after APP1, before DQT!
        assert_eq!(segs[4].marker, 0xDB); // DQT

        // Verify reassembled JUMBF
        let extracted = extract_app11_jumbf(&injected).unwrap();
        assert_eq!(extracted, jumbf_payload);

        // Verify stripped matches original
        let stripped = strip_app11_markers(&injected).unwrap();
        assert_eq!(stripped, jpeg);
    }
}
