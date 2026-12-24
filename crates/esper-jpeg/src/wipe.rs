//! Lossless MCU Wipe Redaction in the Quantized DCT Domain (ITU-T T.81).
//!
//! Redacts selected 8x8 grid tiles by zeroing DC=0 (mid-gray) and AC=0 over the tile's disjoint
//! MCU range while preserving untouched neighbor tile DCT coefficients and 32-byte SHA-256
//! digests (D_k) 100% bit-identically across 4:2:0, 4:2:2, and 4:4:4 JPEGs.

use crate::dct::{extract_dct_coefficients, DctBlock, DctError, JpegDctImage};
use crate::marker::{
    parse_marker_stream_strict, JpegMarkerError, MARKER_APP11, MARKER_DHT, MARKER_DRI, MARKER_EOI,
    MARKER_SOI, MARKER_SOS,
};
use crate::mcu::compute_disjoint_grid_mcus;
use thiserror::Error;

#[derive(Debug, Error, PartialEq)]
pub enum WipeError {
    #[error("DCT processing error: {0}")]
    Dct(#[from] DctError),
    #[error("Invalid tile index for wipe: {tile_index} (must be in 1..=64)")]
    InvalidTileIndex { tile_index: u8 },
    #[error("Missing standard Huffman tables in JPEG stream")]
    MissingHuffmanTables,
    #[error("Unsupported JPEG sample precision {precision} (expected 8-bit baseline)")]
    UnsupportedPrecision { precision: u8 },
    #[error("Unsupported JPEG component count {count} (expected 1..=4)")]
    UnsupportedComponentCount { count: usize },
    #[error("Unencodable Huffman symbol 0x{symbol:02X} for standard 8-bit Annex K tables")]
    UnencodableSymbol { symbol: u8 },
}

/// Bit-level stream writer for encoding entropy scan data with 0xFF 0x00 byte stuffing.
pub struct BitWriter {
    pub bytes: Vec<u8>,
    current_byte: u8,
    bits_in_byte: u8,
}

impl Default for BitWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl BitWriter {
    pub fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(32768),
            current_byte: 0,
            bits_in_byte: 0,
        }
    }

    pub fn write_bit(&mut self, bit: u8) {
        self.current_byte = (self.current_byte << 1) | (bit & 1);
        self.bits_in_byte += 1;

        if self.bits_in_byte == 8 {
            let b = self.current_byte;
            self.bytes.push(b);
            if b == 0xFF {
                // Byte stuffing: insert 0x00 after 0xFF
                self.bytes.push(0x00);
            }
            self.current_byte = 0;
            self.bits_in_byte = 0;
        }
    }

    pub fn write_bits(&mut self, val: u16, len: u8) {
        for i in (0..len).rev() {
            let bit = ((val >> i) & 1) as u8;
            self.write_bit(bit);
        }
    }

    /// Flush remaining bits to byte boundary by padding with 1s.
    pub fn flush(&mut self) {
        if self.bits_in_byte > 0 {
            let padding = 8 - self.bits_in_byte;
            let padded_byte = (self.current_byte << padding) | ((1 << padding) - 1);
            self.bytes.push(padded_byte);
            if padded_byte == 0xFF {
                self.bytes.push(0x00);
            }
            self.current_byte = 0;
            self.bits_in_byte = 0;
        }
    }
}

/// Helper to get size category and bits representation for signed 16-bit coefficient.
#[inline]
fn get_category_and_bits(val: i16) -> (u8, u16) {
    if val == 0 {
        return (0, 0);
    }
    let abs_val = val.unsigned_abs();
    let size = 16 - abs_val.leading_zeros() as u8;
    let bits = if val > 0 {
        abs_val
    } else {
        // Negative representation: val + (2^size - 1)
        ((val as i32) + ((1i32 << size) - 1)) as u16
    };
    (size, bits)
}

/// Standard Annex K Huffman encoder table.
#[derive(Debug, Clone)]
struct HuffmanEncoder {
    // (code, length) for each symbol 0..=255
    code_table: [(u16, u8); 256],
}

impl HuffmanEncoder {
    pub fn build_from_bits_and_values(bits: &[u8; 16], values: &[u8]) -> Self {
        let mut code_table = [(0u16, 0u8); 256];
        let mut code = 0u16;
        let mut val_idx = 0;

        for (len_idx, &count) in bits.iter().enumerate() {
            let len = (len_idx + 1) as u8;
            for _ in 0..count {
                if val_idx < values.len() {
                    let sym = values[val_idx] as usize;
                    code_table[sym] = (code, len);
                    val_idx += 1;
                    code += 1;
                }
            }
            code <<= 1;
        }

        Self { code_table }
    }

    #[inline]
    pub fn encode_symbol(&self, sym: u8, writer: &mut BitWriter) -> Result<(), WipeError> {
        let (code, len) = self.code_table[sym as usize];
        if len == 0 {
            return Err(WipeError::UnencodableSymbol { symbol: sym });
        }
        writer.write_bits(code, len);
        Ok(())
    }
}

/// Standard ITU-T T.81 Annex K DC luminance Huffman table.
fn standard_dc_luma_encoder() -> HuffmanEncoder {
    let bits = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
    let vals = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    HuffmanEncoder::build_from_bits_and_values(&bits, &vals)
}

/// Standard ITU-T T.81 Annex K DC chrominance Huffman table.
fn standard_dc_chroma_encoder() -> HuffmanEncoder {
    let bits = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
    let vals = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    HuffmanEncoder::build_from_bits_and_values(&bits, &vals)
}

/// Standard ITU-T T.81 Annex K AC luminance Huffman table.
fn standard_ac_luma_encoder() -> HuffmanEncoder {
    let bits = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125];
    let vals = [
        0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61,
        0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52,
        0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25,
        0x26, 0x27, 0x28, 0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45,
        0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64,
        0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83,
        0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
        0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
        0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3,
        0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8,
        0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
    ];
    HuffmanEncoder::build_from_bits_and_values(&bits, &vals)
}

/// Standard ITU-T T.81 Annex K AC chrominance Huffman table.
fn standard_ac_chroma_encoder() -> HuffmanEncoder {
    let bits = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119];
    let vals = [
        0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61,
        0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33,
        0x52, 0xf0, 0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18,
        0x19, 0x1a, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44,
        0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63,
        0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
        0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4,
        0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca,
        0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
        0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
    ];
    HuffmanEncoder::build_from_bits_and_values(&bits, &vals)
}

/// Encode a single 8x8 DCT block to the bitstream.
fn encode_dct_block(
    block: &DctBlock,
    last_dc: &mut i16,
    dc_enc: &HuffmanEncoder,
    ac_enc: &HuffmanEncoder,
    writer: &mut BitWriter,
) -> Result<(), WipeError> {
    // 1. DC coefficient
    let dc_val = block.coeffs[0];
    let dc_diff = dc_val.wrapping_sub(*last_dc);
    *last_dc = dc_val;

    let (dc_cat, dc_bits) = get_category_and_bits(dc_diff);
    if dc_cat > 11 {
        return Err(WipeError::UnencodableSymbol { symbol: dc_cat });
    }
    dc_enc.encode_symbol(dc_cat, writer)?;
    if dc_cat > 0 {
        writer.write_bits(dc_bits, dc_cat);
    }

    // 2. AC coefficients in zigzag order
    let mut zero_run = 0u8;
    for k in 1..64 {
        let natural_idx = crate::dct::ZIGZAG[k];
        let val = block.coeffs[natural_idx];

        if val == 0 {
            zero_run += 1;
        } else {
            // Emit ZRL (0xF0) for runs >= 16
            while zero_run >= 16 {
                ac_enc.encode_symbol(0xF0, writer)?;
                zero_run -= 16;
            }

            let (cat, bits) = get_category_and_bits(val);
            if cat > 10 {
                let sym = (zero_run << 4) | (cat & 0x0F);
                return Err(WipeError::UnencodableSymbol { symbol: sym });
            }
            let rs = (zero_run << 4) | cat;
            ac_enc.encode_symbol(rs, writer)?;
            writer.write_bits(bits, cat);
            zero_run = 0;
        }
    }

    // If trailing zeros remain, emit EOB (0x00)
    if zero_run > 0 {
        ac_enc.encode_symbol(0x00, writer)?;
    }
    Ok(())
}

/// Canonically re-encodes a baseline 8-bit JPEG from `source_jpeg`'s immutable pre-`SOS`
/// header segments and a decoded `dct_image`.
///
/// Always emits:
/// - `SOI` followed by immutable pre-`SOS` segments in their original order (single-`0xFF`
///   marker framing, skipping `SOI`, `DHT`, `DRI`, `SOS`, and Esper `APP11` `"JP"` packets),
/// - the 4 standard ITU-T T.81 Annex K `DHT` segments immediately before `SOS`,
/// - a canonical `SOF0`-ordered `SOS` header (`Td/Ta = 0x00` for component 0, `0x11` for
///   components `1..N`, `Ss = 0`, `Se = 63`, `AhAl = 0`),
/// - the canonical Annex K entropy-coded scan (zero `DRI`/`RSTn`, `1`-bit flush padding),
/// - `EOI` (`0xFF 0xD9`).
pub fn encode_canonical_baseline_jpeg(
    source_jpeg: &[u8],
    dct_image: &JpegDctImage,
) -> Result<Vec<u8>, WipeError> {
    if dct_image.header.precision != 8 {
        return Err(WipeError::UnsupportedPrecision {
            precision: dct_image.header.precision,
        });
    }
    let comp_count = dct_image.header.components.len();
    if !(1..=4).contains(&comp_count) {
        return Err(WipeError::UnsupportedComponentCount { count: comp_count });
    }

    let segments = parse_marker_stream_strict(source_jpeg).map_err(DctError::MarkerError)?;

    let mut writer = BitWriter::new();
    let dc_luma = standard_dc_luma_encoder();
    let dc_chroma = standard_dc_chroma_encoder();
    let ac_luma = standard_ac_luma_encoder();
    let ac_chroma = standard_ac_chroma_encoder();

    let mut last_dc = vec![0i16; comp_count];

    for mcu in &dct_image.mcus {
        for (comp_idx, blocks) in mcu.component_blocks.iter().enumerate() {
            let (dc_enc, ac_enc) = if comp_idx == 0 {
                (&dc_luma, &ac_luma)
            } else {
                (&dc_chroma, &ac_chroma)
            };

            for block in blocks {
                encode_dct_block(block, &mut last_dc[comp_idx], dc_enc, ac_enc, &mut writer)?;
            }
        }
    }

    writer.flush();
    let encoded_scan = writer.bytes;

    let mut output = Vec::with_capacity(source_jpeg.len() + encoded_scan.len());
    output.extend_from_slice(&[0xFF, MARKER_SOI]);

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
        let lp = seg
            .payload
            .len()
            .checked_add(2)
            .and_then(|v| u16::try_from(v).ok())
            .ok_or(DctError::MarkerError(JpegMarkerError::TruncatedSegment {
                offset: seg.offset,
            }))?;
        output.push(0xFF);
        output.push(seg.marker);
        output.extend_from_slice(&lp.to_be_bytes());
        output.extend_from_slice(seg.payload);
    }

    append_standard_dht_segments(&mut output);

    // Canonical SOF0-ordered SOS segment (Ss=0, Se=63, AhAl=0)
    let sos_lp = (6 + 2 * comp_count) as u16;
    output.push(0xFF);
    output.push(MARKER_SOS);
    output.extend_from_slice(&sos_lp.to_be_bytes());
    output.push(comp_count as u8);
    for (i, comp) in dct_image.header.components.iter().enumerate() {
        output.push(comp.id);
        output.push(if i == 0 { 0x00 } else { 0x11 });
    }
    output.extend_from_slice(&[0x00, 0x3F, 0x00]);

    output.extend_from_slice(&encoded_scan);
    output.push(0xFF);
    output.push(MARKER_EOI);

    Ok(output)
}

/// Perform lossless MCU wipe redaction on specified tiles.
///
/// For each wiped tile k in `wiped_tiles`:
/// Sets DC = 0 (mid-gray 128) and AC = 0 across the tile's disjoint MCU range.
///
/// Untouched tiles retain 100% bit-identical DCT coefficients and 32-byte SHA-256 digests (D_k).
pub fn wipe_tiles_lossless(original_jpeg: &[u8], wiped_tiles: &[u8]) -> Result<Vec<u8>, WipeError> {
    for &t in wiped_tiles {
        if !(1..=64).contains(&t) {
            return Err(WipeError::InvalidTileIndex { tile_index: t });
        }
    }

    // 1. Extract DCT coefficients and verify 8-bit baseline compatibility with standard Annex K tables
    let mut dct_image = extract_dct_coefficients(original_jpeg).map_err(|e| match e {
        DctError::UnsupportedPrecision { precision } => {
            WipeError::UnsupportedPrecision { precision }
        }
        other => WipeError::Dct(other),
    })?;
    if dct_image.header.precision != 8 {
        return Err(WipeError::UnsupportedPrecision {
            precision: dct_image.header.precision,
        });
    }
    let comp_count = dct_image.header.components.len();
    if !(1..=4).contains(&comp_count) {
        return Err(WipeError::UnsupportedComponentCount { count: comp_count });
    }

    // 2. Zero coefficients in disjoint MCU range for wiped tiles
    let grid = compute_disjoint_grid_mcus(dct_image.header.mcu_cols, dct_image.header.mcu_rows);

    for &tile_idx in wiped_tiles {
        let tile = &grid[(tile_idx - 1) as usize];
        for my in tile.y_range() {
            for mx in tile.x_range() {
                let mcu_index = (my * dct_image.header.mcu_cols + mx) as usize;
                if let Some(mcu) = dct_image.mcus.get_mut(mcu_index) {
                    for blocks in &mut mcu.component_blocks {
                        for block in blocks {
                            // DC = 0 (neutral mid-gray in level-shifted domain)
                            // AC = 0 (zero frequency variation)
                            block.coeffs = [0i16; 64];
                        }
                    }
                }
            }
        }
    }

    // 3. Emit canonical Annex K baseline JPEG
    encode_canonical_baseline_jpeg(original_jpeg, &dct_image)
}

fn append_standard_dht_segments(output: &mut Vec<u8>) {
    // DC Luma (class 0, id 0)
    output.extend_from_slice(&[
        0xFF, 0xC4, 0x00, 0x1F, 0x00, 0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B,
    ]);
    // DC Chroma (class 0, id 1)
    output.extend_from_slice(&[
        0xFF, 0xC4, 0x00, 0x1F, 0x01, 0x00, 0x03, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B,
    ]);
    // AC Luma (class 1, id 0)
    let ac_luma_bits = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125];
    let ac_luma_vals = [
        0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61,
        0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52,
        0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25,
        0x26, 0x27, 0x28, 0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45,
        0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64,
        0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83,
        0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
        0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
        0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3,
        0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8,
        0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
    ];
    let lp = 2 + 1 + 16 + ac_luma_vals.len();
    output.extend_from_slice(&[0xFF, 0xC4, (lp >> 8) as u8, (lp & 0xFF) as u8, 0x10]);
    output.extend_from_slice(&ac_luma_bits);
    output.extend_from_slice(&ac_luma_vals);

    // AC Chroma (class 1, id 1)
    let ac_chroma_bits = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119];
    let ac_chroma_vals = [
        0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61,
        0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33,
        0x52, 0xf0, 0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18,
        0x19, 0x1a, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44,
        0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63,
        0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
        0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4,
        0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca,
        0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
        0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa,
    ];
    let lp = 2 + 1 + 16 + ac_chroma_vals.len();
    output.extend_from_slice(&[0xFF, 0xC4, (lp >> 8) as u8, (lp & 0xFF) as u8, 0x11]);
    output.extend_from_slice(&ac_chroma_bits);
    output.extend_from_slice(&ac_chroma_vals);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bit_writer_byte_stuffing() {
        let mut writer = BitWriter::new();
        // Write 8 ones: 0xFF
        writer.write_bits(0xFF, 8);
        assert_eq!(writer.bytes, vec![0xFF, 0x00]); // 0x00 stuffed

        // Write another byte: 0x42
        writer.write_bits(0x42, 8);
        assert_eq!(writer.bytes, vec![0xFF, 0x00, 0x42]);
    }

    #[test]
    fn test_wipe_tiles_strips_dri_and_rewrites_sos_selectors() {
        use crate::dct::{build_synthetic_baseline_jpeg, compute_tile_digests};
        use crate::marker::{parse_marker_stream, MARKER_DRI, MARKER_SOS};

        // 128x128 => 8x8 MCUs (exactly 1 MCU per 8x8 tile)
        let base_jpeg = build_synthetic_baseline_jpeg(128, 128);
        let orig_dct = extract_dct_coefficients(&base_jpeg).unwrap();
        let orig_digests = compute_tile_digests(&orig_dct);

        // Inject a DRI marker before SOS and give Cb/Cr custom Huffman selectors (dest_id = 0x22)
        // by duplicating the standard chroma DHTs under id=2 while updating SOS Td/Ta to 0x22.
        let segments = parse_marker_stream(&base_jpeg).unwrap();
        let sos_seg = segments.iter().find(|s| s.marker == MARKER_SOS).unwrap();

        let mut dri_custom_jpeg = Vec::new();
        dri_custom_jpeg.extend_from_slice(&base_jpeg[..sos_seg.offset]);
        // Duplicate DC Chroma (class 0, id 2) & AC Chroma (class 1, id 2)
        for seg in &segments {
            if seg.marker == MARKER_DHT && (seg.payload[0] & 0x0F) == 1 {
                let mut dht = base_jpeg[seg.offset..seg.offset + seg.length].to_vec();
                dht[4] = (dht[4] & 0xF0) | 0x02;
                dri_custom_jpeg.extend_from_slice(&dht);
            }
        }
        // Insert DRI (restart_interval = 4 MCUs)
        dri_custom_jpeg.extend_from_slice(&[0xFF, 0xDD, 0x00, 0x04, 0x00, 0x04]);

        // Re-encode scan with RST markers every 4 MCUs and custom SOS selectors (0x00, 0x22, 0x22)
        let mut sos = base_jpeg[sos_seg.offset..sos_seg.offset + sos_seg.length].to_vec();
        sos[5 + 2 + 1] = 0x22;
        sos[5 + 2 * 2 + 1] = 0x22;
        dri_custom_jpeg.extend_from_slice(&sos);

        let dc_luma = standard_dc_luma_encoder();
        let dc_chroma = standard_dc_chroma_encoder();
        let ac_luma = standard_ac_luma_encoder();
        let ac_chroma = standard_ac_chroma_encoder();
        let mut writer = BitWriter::new();
        let mut last_dc = [0i16; 3];
        let mut rst_idx = 0u8;
        for (m_idx, mcu) in orig_dct.mcus.iter().enumerate() {
            if m_idx > 0 && m_idx % 4 == 0 {
                writer.flush();
                writer.bytes.push(0xFF);
                writer.bytes.push(0xD0 + (rst_idx % 8));
                rst_idx += 1;
                last_dc = [0i16; 3];
            }
            for (comp_idx, blocks) in mcu.component_blocks.iter().enumerate() {
                let (dc_enc, ac_enc) = if comp_idx == 0 {
                    (&dc_luma, &ac_luma)
                } else {
                    (&dc_chroma, &ac_chroma)
                };
                for block in blocks {
                    encode_dct_block(block, &mut last_dc[comp_idx], dc_enc, ac_enc, &mut writer)
                        .unwrap();
                }
            }
        }
        writer.flush();
        dri_custom_jpeg.extend_from_slice(&writer.bytes);
        dri_custom_jpeg.extend_from_slice(&[0xFF, 0xD9]);

        // Ensure input with DRI + RST + custom selectors decodes cleanly
        assert_eq!(
            extract_dct_coefficients(&dri_custom_jpeg).unwrap().mcus,
            orig_dct.mcus
        );

        // Wipe tiles 1 and 10
        let wiped = wipe_tiles_lossless(&dri_custom_jpeg, &[1, 10]).unwrap();

        // Output must have stripped DRI and rewritten SOS selectors to 0x00, 0x11, 0x11
        let out_segments = parse_marker_stream(&wiped).unwrap();
        assert!(
            !out_segments.iter().any(|s| s.marker == MARKER_DRI),
            "DRI marker must be stripped after lossless wipe"
        );
        let out_sos = out_segments
            .iter()
            .find(|s| s.marker == MARKER_SOS)
            .unwrap();
        assert_eq!(out_sos.payload[2], 0x00);
        assert_eq!(out_sos.payload[4], 0x11);
        assert_eq!(out_sos.payload[6], 0x11);

        // Wiped JPEG must decode without CorruptBitstream
        let wiped_dct = extract_dct_coefficients(&wiped)
            .expect("wiped JPEG must decode without CorruptBitstream");
        let wiped_digests = compute_tile_digests(&wiped_dct);

        // Wiped tiles differ (and are all-zero); all other 62 tiles are bit-identical
        for tile_1based in 1..=64u8 {
            let idx = (tile_1based - 1) as usize;
            if tile_1based == 1 || tile_1based == 10 {
                assert_ne!(wiped_digests[idx], orig_digests[idx]);
                for comp in &wiped_dct.mcus[idx].component_blocks {
                    for blk in comp {
                        assert_eq!(blk.coeffs, [0i16; 64]);
                    }
                }
            } else {
                assert_eq!(wiped_digests[idx], orig_digests[idx]);
            }
        }
    }

    #[test]
    fn test_get_category_and_bits_i16_boundaries_no_panic() {
        let (size_min, bits_min) = get_category_and_bits(i16::MIN);
        assert_eq!(size_min, 16);
        assert_eq!(bits_min, 0x7FFF);

        let (size_max, bits_max) = get_category_and_bits(i16::MAX);
        assert_eq!(size_max, 15);
        assert_eq!(bits_max, 0x7FFF);

        // encode_dct_block must not panic when diff wraps across i16::MIN/MAX
        let mut block = DctBlock::default();
        block.coeffs[0] = i16::MIN;
        let mut last_dc = i16::MAX;
        let dc_enc = standard_dc_luma_encoder();
        let ac_enc = standard_ac_luma_encoder();
        let mut writer = BitWriter::new();
        encode_dct_block(&block, &mut last_dc, &dc_enc, &ac_enc, &mut writer).unwrap();
        assert_eq!(last_dc, i16::MIN);
    }

    #[test]
    fn test_wipe_rejects_unencodable_dc_ac_categories_and_non_8bit_precision() {
        let dc_enc = standard_dc_luma_encoder();
        let ac_enc = standard_ac_luma_encoder();

        // 1. DC difference reaching category 12 (diff = 2048) must fail closed
        let mut dc_block = DctBlock::default();
        dc_block.coeffs[0] = 2048;
        let mut last_dc = 0;
        let mut writer = BitWriter::new();
        assert!(matches!(
            encode_dct_block(&dc_block, &mut last_dc, &dc_enc, &ac_enc, &mut writer),
            Err(WipeError::UnencodableSymbol { symbol: 12 })
        ));

        // 2. AC coefficient reaching category 11 (val = 1024) must fail closed
        let mut ac_block = DctBlock::default();
        ac_block.coeffs[1] = 1024;
        let mut last_dc2 = 0;
        let mut writer2 = BitWriter::new();
        assert!(matches!(
            encode_dct_block(&ac_block, &mut last_dc2, &dc_enc, &ac_enc, &mut writer2),
            Err(WipeError::UnencodableSymbol { .. })
        ));

        // 3. Precision != 8 in SOF0 must fail closed in wipe_tiles_lossless
        let mut jpeg_12bit = crate::dct::build_synthetic_baseline_jpeg(64, 64);
        let sof0_pos = jpeg_12bit
            .windows(2)
            .position(|w| w == [0xFF, crate::marker::MARKER_SOF0])
            .unwrap();
        jpeg_12bit[sof0_pos + 4] = 12;
        assert!(matches!(
            wipe_tiles_lossless(&jpeg_12bit, &[1]),
            Err(WipeError::UnsupportedPrecision { precision: 12 })
        ));
    }
}
