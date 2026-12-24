//! ITU-T T.81 / ISO/IEC 10918-1 JPEG marker parser and frame layout analysis.

use esper_types::TAG_JPEG_HDR;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq)]
pub enum JpegMarkerError {
    #[error("Not a valid JPEG: missing SOI marker (0xFFD8)")]
    MissingSoi,
    #[error("Truncated marker segment at offset {offset}")]
    TruncatedSegment { offset: usize },
    #[error("Missing SOF0 / SOF2 frame header")]
    MissingFrameHeader,
    #[error("Unsupported JPEG format or marker: 0x{marker:02X}")]
    UnsupportedMarker { marker: u8 },
    #[error("Invalid component count: {count}")]
    InvalidComponentCount { count: usize },
    #[error("Invalid JPEG frame dimensions: {width}x{height}")]
    InvalidDimensions { width: u32, height: u32 },
    #[error("Invalid sampling factors for component {component_id}: {h_samp}x{v_samp}")]
    InvalidSamplingFactor {
        component_id: u8,
        h_samp: u8,
        v_samp: u8,
    },
    #[error("Stray non-marker bytes before SOS at offset {offset}")]
    StrayBytesBeforeSos { offset: usize },
    #[error("Duplicate SOF frame header marker before SOS")]
    DuplicateFrameHeader,
    #[error("Missing SOS (Start of Scan) marker segment")]
    MissingSos,
    #[error("Progressive JPEG is not supported for header commitment; baseline SOF0 required")]
    UnsupportedProgressive,
    #[error("Duplicate component id {component_id} in SOF frame header")]
    DuplicateComponentId { component_id: u8 },
    #[error("Invalid quantization table id {table_id} (must be 0..=3)")]
    InvalidQuantTableId { table_id: u8 },
    #[error("Invalid or malformed DQT segment at offset {offset}")]
    InvalidDqt { offset: usize },
    #[error("Missing quantization table id {table_id} referenced by SOF frame header")]
    MissingQuantTable { table_id: u8 },
}

pub const MARKER_SOI: u8 = 0xD8; // Start of Image
pub const MARKER_EOI: u8 = 0xD9; // End of Image
pub const MARKER_SOS: u8 = 0xDA; // Start of Scan
pub const MARKER_DQT: u8 = 0xDB; // Define Quantization Table
pub const MARKER_DHT: u8 = 0xC4; // Define Huffman Table
pub const MARKER_DRI: u8 = 0xDD; // Define Restart Interval
pub const MARKER_SOF0: u8 = 0xC0; // Baseline Sequential DCT
pub const MARKER_SOF2: u8 = 0xC2; // Progressive DCT
pub const MARKER_APP0: u8 = 0xE0; // JFIF
pub const MARKER_APP1: u8 = 0xE1; // Exif
pub const MARKER_APP11: u8 = 0xEB; // ISO/IEC 19566-5 JUMBF

/// Information for a single color component in SOF frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JpegComponent {
    pub id: u8,
    pub h_samp: u8,
    pub v_samp: u8,
    pub quant_table_id: u8,
}

/// Parsed frame header information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JpegFrameHeader {
    pub is_progressive: bool,
    pub precision: u8,
    pub width: u32,
    pub height: u32,
    pub components: Vec<JpegComponent>,
    pub max_h_samp: u8,
    pub max_v_samp: u8,
    pub mcu_width: u32,
    pub mcu_height: u32,
    pub mcu_cols: u32,
    pub mcu_rows: u32,
}

impl JpegFrameHeader {
    /// Total number of MCUs in the image: mcu_cols * mcu_rows.
    pub fn total_mcus(&self) -> u32 {
        self.mcu_cols * self.mcu_rows
    }
}

/// Segment entry in the parsed JPEG marker stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkerSegment<'a> {
    pub marker: u8,
    pub offset: usize,
    pub length: usize, // Total segment bytes including marker code
    pub payload: &'a [u8],
}

/// Parse all marker segments preceding the entropy scan (SOS).
pub fn parse_marker_stream<'a>(data: &'a [u8]) -> Result<Vec<MarkerSegment<'a>>, JpegMarkerError> {
    if data.len() < 2 || data[0] != 0xFF || data[1] != MARKER_SOI {
        return Err(JpegMarkerError::MissingSoi);
    }

    let mut segments = Vec::new();
    segments.push(MarkerSegment {
        marker: MARKER_SOI,
        offset: 0,
        length: 2,
        payload: &[],
    });

    let mut cursor = 2;
    while cursor < data.len() {
        if data[cursor] != 0xFF {
            // Stray byte before SOS
            cursor += 1;
            continue;
        }

        // Skip fill bytes 0xFF
        while cursor < data.len() && data[cursor] == 0xFF {
            cursor += 1;
        }

        if cursor >= data.len() {
            break;
        }

        let marker = data[cursor];
        let marker_offset = cursor - 1;
        cursor += 1;

        // Standalone markers without length
        if marker == MARKER_SOI || marker == MARKER_EOI || (0xD0..=0xD7).contains(&marker) {
            segments.push(MarkerSegment {
                marker,
                offset: marker_offset,
                length: 2,
                payload: &[],
            });
            if marker == MARKER_EOI {
                break;
            }
            continue;
        }

        // Variable length markers
        if cursor + 2 > data.len() {
            return Err(JpegMarkerError::TruncatedSegment {
                offset: marker_offset,
            });
        }

        let lp = u16::from_be_bytes([data[cursor], data[cursor + 1]]) as usize;
        if lp < 2 || cursor + lp > data.len() {
            return Err(JpegMarkerError::TruncatedSegment {
                offset: marker_offset,
            });
        }

        let payload = &data[cursor + 2..cursor + lp];
        let total_len = cursor + lp - marker_offset;

        segments.push(MarkerSegment {
            marker,
            offset: marker_offset,
            length: total_len,
            payload,
        });

        cursor += lp;

        // Stop scanning at Start of Scan (SOS)
        if marker == MARKER_SOS {
            break;
        }
    }

    Ok(segments)
}

/// Strictly parses all marker segments preceding `SOS`, failing closed on stray non-`0xFF`
/// bytes, premature `EOI`/`RSTn` markers, duplicate frame headers, or missing `SOS`.
pub fn parse_marker_stream_strict<'a>(
    data: &'a [u8],
) -> Result<Vec<MarkerSegment<'a>>, JpegMarkerError> {
    if data.len() < 2 || data[0] != 0xFF || data[1] != MARKER_SOI {
        return Err(JpegMarkerError::MissingSoi);
    }

    let mut segments = Vec::new();
    segments.push(MarkerSegment {
        marker: MARKER_SOI,
        offset: 0,
        length: 2,
        payload: &[],
    });

    let mut cursor = 2;
    let mut saw_sof = false;
    let mut saw_sos = false;

    while cursor < data.len() {
        if data[cursor] != 0xFF {
            return Err(JpegMarkerError::StrayBytesBeforeSos { offset: cursor });
        }

        // Skip fill bytes 0xFF
        while cursor < data.len() && data[cursor] == 0xFF {
            cursor += 1;
        }
        if cursor >= data.len() {
            return Err(JpegMarkerError::TruncatedSegment { offset: cursor - 1 });
        }

        let marker = data[cursor];
        let marker_offset = cursor - 1;
        cursor += 1;

        if marker == 0x00
            || marker == 0x01
            || marker == MARKER_SOI
            || marker == MARKER_EOI
            || (0xD0..=0xD7).contains(&marker)
        {
            return Err(JpegMarkerError::UnsupportedMarker { marker });
        }

        if marker == MARKER_SOF0 || marker == MARKER_SOF2 {
            if saw_sof {
                return Err(JpegMarkerError::DuplicateFrameHeader);
            }
            saw_sof = true;
        }

        if cursor + 2 > data.len() {
            return Err(JpegMarkerError::TruncatedSegment {
                offset: marker_offset,
            });
        }

        let lp = u16::from_be_bytes([data[cursor], data[cursor + 1]]) as usize;
        if lp < 2 || cursor + lp > data.len() {
            return Err(JpegMarkerError::TruncatedSegment {
                offset: marker_offset,
            });
        }

        let payload = &data[cursor + 2..cursor + lp];
        let total_len = cursor + lp - marker_offset;

        segments.push(MarkerSegment {
            marker,
            offset: marker_offset,
            length: total_len,
            payload,
        });

        cursor += lp;

        if marker == MARKER_SOS {
            saw_sos = true;
            break;
        }
    }

    if !saw_sos {
        return Err(JpegMarkerError::MissingSos);
    }

    Ok(segments)
}

/// Computes the domain-separated commitment over all immutable pre-`SOS` JPEG header segments
/// (`SOF0`, `DQT`, `APP0`, `APP1`/EXIF, `APP2`/ICC, `APP14`/Adobe, `COM`, and any other marker
/// except `SOI`, `DHT`, `DRI`, `SOS`, and Esper `APP11` `"JP"` packets):
/// `SHA256("ESPER-v1-JPEG-HDR" || (marker || uint16_be(payload_len) || payload)*)`.
///
/// This hash is invariant across `wipe_tiles_lossless` (which rewrites only `DHT`, `DRI`, and
/// the entropy-coded `SOS` scan).
pub fn compute_jpeg_header_root(stripped_jpeg: &[u8]) -> Result<[u8; 32], JpegMarkerError> {
    let segments = parse_marker_stream_strict(stripped_jpeg)?;
    let header = parse_frame_header_from_segments(&segments)?;
    if header.is_progressive {
        return Err(JpegMarkerError::UnsupportedProgressive);
    }

    let mut hasher = Sha256::new();
    hasher.update(TAG_JPEG_HDR.as_bytes());

    for seg in &segments {
        if seg.marker == MARKER_SOI
            || seg.marker == MARKER_DHT
            || seg.marker == MARKER_DRI
            || seg.marker == MARKER_SOS
        {
            continue;
        }
        if seg.marker == MARKER_APP11 && seg.payload.len() >= 2 && &seg.payload[0..2] == b"JP" {
            continue;
        }

        let payload_len = u16::try_from(seg.payload.len())
            .map_err(|_| JpegMarkerError::TruncatedSegment { offset: seg.offset })?;
        hasher.update([seg.marker]);
        hasher.update(payload_len.to_be_bytes());
        hasher.update(seg.payload);
    }

    Ok(hasher.finalize().into())
}

/// Parse the SOF frame header (SOF0 or SOF2) from already-parsed JPEG marker segments.
pub fn parse_frame_header_from_segments(
    segments: &[MarkerSegment<'_>],
) -> Result<JpegFrameHeader, JpegMarkerError> {
    for seg in segments {
        if seg.marker == MARKER_SOF0 || seg.marker == MARKER_SOF2 {
            let p = seg.payload;
            if p.len() < 6 {
                return Err(JpegMarkerError::TruncatedSegment { offset: seg.offset });
            }

            let precision = p[0];
            let height = u16::from_be_bytes([p[1], p[2]]) as u32;
            let width = u16::from_be_bytes([p[3], p[4]]) as u32;
            let num_components = p[5] as usize;

            if width == 0 || height == 0 {
                return Err(JpegMarkerError::InvalidDimensions { width, height });
            }
            if num_components == 0 || num_components > 4 {
                return Err(JpegMarkerError::InvalidComponentCount {
                    count: num_components,
                });
            }
            if p.len() != 6 + num_components * 3 {
                return Err(JpegMarkerError::TruncatedSegment { offset: seg.offset });
            }

            let mut components = Vec::with_capacity(num_components);
            let mut max_h: u8 = 1;
            let mut max_v: u8 = 1;

            for i in 0..num_components {
                let base = 6 + i * 3;
                let id = p[base];
                let samp = p[base + 1];
                let h_samp = samp >> 4;
                let v_samp = samp & 0x0F;
                let quant_table_id = p[base + 2];

                if components.iter().any(|c: &JpegComponent| c.id == id) {
                    return Err(JpegMarkerError::DuplicateComponentId { component_id: id });
                }
                if quant_table_id > 3 {
                    return Err(JpegMarkerError::InvalidQuantTableId {
                        table_id: quant_table_id,
                    });
                }
                if !(1..=4).contains(&h_samp) || !(1..=4).contains(&v_samp) {
                    return Err(JpegMarkerError::InvalidSamplingFactor {
                        component_id: id,
                        h_samp,
                        v_samp,
                    });
                }

                max_h = max_h.max(h_samp);
                max_v = max_v.max(v_samp);

                components.push(JpegComponent {
                    id,
                    h_samp,
                    v_samp,
                    quant_table_id,
                });
            }

            let mcu_width = 8 * max_h as u32;
            let mcu_height = 8 * max_v as u32;
            let mcu_cols = (width + mcu_width - 1) / mcu_width;
            let mcu_rows = (height + mcu_height - 1) / mcu_height;

            return Ok(JpegFrameHeader {
                is_progressive: seg.marker == MARKER_SOF2,
                precision,
                width,
                height,
                components,
                max_h_samp: max_h,
                max_v_samp: max_v,
                mcu_width,
                mcu_height,
                mcu_cols,
                mcu_rows,
            });
        }
    }

    Err(JpegMarkerError::MissingFrameHeader)
}

/// Validates all `DQT` segments strictly per ITU-T T.81 Table B.5 and ensures every
/// quantization table referenced by `header.components` is defined.
pub fn validate_dqt_segments(
    segments: &[MarkerSegment<'_>],
    header: &JpegFrameHeader,
) -> Result<(), JpegMarkerError> {
    let mut defined_tables = [false; 4];

    for seg in segments {
        if seg.marker != MARKER_DQT {
            continue;
        }
        let p = seg.payload;
        if p.is_empty() {
            return Err(JpegMarkerError::InvalidDqt { offset: seg.offset });
        }
        let mut cursor = 0usize;
        while cursor < p.len() {
            let pq_tq = p[cursor];
            cursor += 1;
            let pq = pq_tq >> 4;
            let tq = pq_tq & 0x0F;
            if pq > 1 || (header.precision == 8 && pq != 0) || tq > 3 {
                return Err(JpegMarkerError::InvalidDqt { offset: seg.offset });
            }
            let table_bytes = if pq == 0 { 64usize } else { 128usize };
            cursor = cursor
                .checked_add(table_bytes)
                .ok_or(JpegMarkerError::InvalidDqt { offset: seg.offset })?;
            if cursor > p.len() {
                return Err(JpegMarkerError::InvalidDqt { offset: seg.offset });
            }
            defined_tables[tq as usize] = true;
        }
    }

    for comp in &header.components {
        if !defined_tables[comp.quant_table_id as usize] {
            return Err(JpegMarkerError::MissingQuantTable {
                table_id: comp.quant_table_id,
            });
        }
    }

    Ok(())
}

/// Parse the SOF frame header (SOF0 or SOF2) from JPEG bytes.
pub fn parse_frame_header(data: &[u8]) -> Result<JpegFrameHeader, JpegMarkerError> {
    let segments = parse_marker_stream(data)?;
    parse_frame_header_from_segments(&segments)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_marker_stream_basic() {
        // Synthetic JPEG header with SOI, APP0, SOF0 (4:2:0 1000x1000), SOS
        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(&[0xFF, MARKER_SOI]);

        // APP0 (JFIF)
        jpeg.extend_from_slice(&[0xFF, MARKER_APP0, 0x00, 0x07, b'J', b'F', b'I', b'F', 0x00]);

        // SOF0 (1000x1000, 3 components, 4:2:0 subsampling)
        // Lp = 17: 2 bytes length, 1 byte precision(8), 2 bytes height(1000), 2 bytes width(1000), 1 byte comp(3)
        // Comp 1: id=1, samp=0x22 (2x2), q=0
        // Comp 2: id=2, samp=0x11 (1x1), q=1
        // Comp 3: id=3, samp=0x11 (1x1), q=1
        jpeg.extend_from_slice(&[
            0xFF,
            MARKER_SOF0,
            0x00,
            0x11,
            0x08,
            0x03,
            0xE8,
            0x03,
            0xE8,
            0x03,
            0x01,
            0x22,
            0x00,
            0x02,
            0x11,
            0x01,
            0x03,
            0x11,
            0x01,
        ]);

        // SOS
        jpeg.extend_from_slice(&[0xFF, MARKER_SOS, 0x00, 0x03, 0x00]);

        let segs = parse_marker_stream(&jpeg).unwrap();
        assert_eq!(segs.len(), 4);
        assert_eq!(segs[0].marker, MARKER_SOI);
        assert_eq!(segs[1].marker, MARKER_APP0);
        assert_eq!(segs[2].marker, MARKER_SOF0);
        assert_eq!(segs[3].marker, MARKER_SOS);

        let header = parse_frame_header(&jpeg).unwrap();
        assert_eq!(header.width, 1000);
        assert_eq!(header.height, 1000);
        assert_eq!(header.mcu_width, 16);
        assert_eq!(header.mcu_height, 16);
        assert_eq!(header.mcu_cols, 63); // ceil(1000/16) = 63
        assert_eq!(header.mcu_rows, 63);
    }

    #[test]
    fn test_parse_frame_header_rejects_zero_dimensions_components_and_sampling() {
        // 1. Zero width (height=16, width=0)
        let zero_dim = [
            0xFF,
            MARKER_SOI,
            0xFF,
            MARKER_SOF0,
            0x00,
            0x0B,
            0x08,
            0x00,
            0x10,
            0x00,
            0x00,
            0x01,
            0x01,
            0x11,
            0x00,
        ];
        assert!(matches!(
            parse_frame_header(&zero_dim),
            Err(JpegMarkerError::InvalidDimensions {
                width: 0,
                height: 16
            })
        ));

        // 2. Zero components
        let zero_comp = [
            0xFF,
            MARKER_SOI,
            0xFF,
            MARKER_SOF0,
            0x00,
            0x08,
            0x08,
            0x00,
            0x10,
            0x00,
            0x10,
            0x00,
        ];
        assert!(matches!(
            parse_frame_header(&zero_comp),
            Err(JpegMarkerError::InvalidComponentCount { count: 0 })
        ));

        // 3. Zero horizontal/vertical sampling factor (0x01)
        let zero_samp = [
            0xFF,
            MARKER_SOI,
            0xFF,
            MARKER_SOF0,
            0x00,
            0x0B,
            0x08,
            0x00,
            0x10,
            0x00,
            0x10,
            0x01,
            0x01,
            0x01,
            0x00,
        ];
        assert!(matches!(
            parse_frame_header(&zero_samp),
            Err(JpegMarkerError::InvalidSamplingFactor {
                component_id: 1,
                h_samp: 0,
                v_samp: 1
            })
        ));

        // 4. Out-of-range sampling factor (> 4, e.g., 0x51)
        let bad_samp = [
            0xFF,
            MARKER_SOI,
            0xFF,
            MARKER_SOF0,
            0x00,
            0x0B,
            0x08,
            0x00,
            0x10,
            0x00,
            0x10,
            0x01,
            0x01,
            0x51,
            0x00,
        ];
        assert!(matches!(
            parse_frame_header(&bad_samp),
            Err(JpegMarkerError::InvalidSamplingFactor {
                component_id: 1,
                h_samp: 5,
                v_samp: 1
            })
        ));
    }

    #[test]
    fn test_jpeg_header_root_invariant_across_wipe_and_detects_header_tampering() {
        let base = crate::dct::build_synthetic_baseline_jpeg(64, 64);
        let segs = parse_marker_stream(&base).unwrap();
        let sos_off = segs.iter().find(|s| s.marker == MARKER_SOS).unwrap().offset;

        // Add APP1/EXIF, COM, and DRI markers before SOS.
        let app1 = [
            0xFF,
            MARKER_APP1,
            0x00,
            0x0E,
            b'E',
            b'x',
            b'i',
            b'f',
            0x00,
            0x00,
            0x49,
            0x49,
            0x2A,
            0x00,
            0x08,
            0x00,
        ];
        let com = [0xFF, 0xFE, 0x00, 0x06, b't', b'e', b's', b't'];
        let dri = [0xFF, MARKER_DRI, 0x00, 0x04, 0x00, 0x00];

        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(&base[..2]); // SOI
        jpeg.extend_from_slice(&app1);
        jpeg.extend_from_slice(&com);
        jpeg.extend_from_slice(&dri);
        jpeg.extend_from_slice(&base[2..sos_off]);
        jpeg.extend_from_slice(&base[sos_off..]);

        let root_before = compute_jpeg_header_root(&jpeg).expect("header root before wipe");

        // Lossless wipe rewrites DHT/DRI/SOS only -> header root MUST remain identical.
        let wiped = crate::wipe::wipe_tiles_lossless(&jpeg, &[1, 2]).expect("lossless wipe");
        let root_after = compute_jpeg_header_root(&wiped).expect("header root after wipe");
        assert_eq!(root_before, root_after);

        // Mutating DQT changes header root
        let mut bad_dqt = wiped.clone();
        let dqt_pos = parse_marker_stream_strict(&bad_dqt)
            .unwrap()
            .into_iter()
            .find(|s| s.marker == MARKER_DQT)
            .unwrap()
            .offset
            + 5;
        bad_dqt[dqt_pos] ^= 0x01;
        assert_ne!(root_before, compute_jpeg_header_root(&bad_dqt).unwrap());

        // Mutating SOF0 height changes header root
        let mut bad_sof = wiped.clone();
        let sof_pos = parse_marker_stream_strict(&bad_sof)
            .unwrap()
            .into_iter()
            .find(|s| s.marker == MARKER_SOF0)
            .unwrap()
            .offset
            + 6;
        bad_sof[sof_pos] ^= 0x01;
        assert_ne!(root_before, compute_jpeg_header_root(&bad_sof).unwrap());

        // Mutating APP1/EXIF changes header root
        let mut bad_app1 = wiped.clone();
        let app1_pos = parse_marker_stream_strict(&bad_app1)
            .unwrap()
            .into_iter()
            .find(|s| s.marker == MARKER_APP1)
            .unwrap()
            .offset
            + 12;
        bad_app1[app1_pos] ^= 0x01;
        assert_ne!(root_before, compute_jpeg_header_root(&bad_app1).unwrap());

        // Mutating COM changes header root
        let mut bad_com = wiped.clone();
        let com_pos = parse_marker_stream_strict(&bad_com)
            .unwrap()
            .into_iter()
            .find(|s| s.marker == 0xFE)
            .unwrap()
            .offset
            + 4;
        bad_com[com_pos] ^= 0x01;
        assert_ne!(root_before, compute_jpeg_header_root(&bad_com).unwrap());

        // Stray non-0xFF byte before SOS fails closed
        let mut stray = Vec::with_capacity(wiped.len() + 1);
        stray.extend_from_slice(&wiped[..2]);
        stray.push(0x42);
        stray.extend_from_slice(&wiped[2..]);
        assert!(matches!(
            compute_jpeg_header_root(&stray),
            Err(JpegMarkerError::StrayBytesBeforeSos { offset: 2 })
        ));
    }
}
