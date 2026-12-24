//! Quantized DCT coefficient block extraction in raster MCU order and 32-byte
//! SHA-256 tile digests (D_k) per `docs/format/cddl/esper-v1.cddl`.

use crate::marker::{
    parse_frame_header_from_segments, parse_marker_stream_strict, validate_dqt_segments,
    JpegFrameHeader, MARKER_DHT, MARKER_DRI, MARKER_EOI, MARKER_SOS,
};
use crate::mcu::compute_disjoint_grid_mcus;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Upper ceiling on decoded 8x8 DCT blocks (~100 MP 4:2:0) to prevent MCU heap amplification DoS.
pub const MAX_DCT_BLOCKS: usize = 4_000_000;

#[derive(Debug, Error, PartialEq)]
pub enum DctError {
    #[error("JPEG frame header parsing failed: {0}")]
    MarkerError(#[from] crate::marker::JpegMarkerError),
    #[error("Missing SOS (Start of Scan) marker segment")]
    MissingSos,
    #[error("Missing DHT (Define Huffman Table) marker segments")]
    MissingDht,
    #[error("Corrupt Huffman bitstream at bit {bit_offset}")]
    CorruptBitstream { bit_offset: usize },
    #[error("Progressive JPEG is not supported for DCT extraction; baseline required")]
    UnsupportedProgressive,
    #[error("Unsupported JPEG sample precision {precision} (expected 8-bit baseline)")]
    UnsupportedPrecision { precision: u8 },
    #[error("Invalid DHT (Define Huffman Table) segment: {0}")]
    InvalidDht(String),
    #[error("Invalid DRI (Define Restart Interval) segment: {0}")]
    InvalidDri(String),
    #[error("Decoded DCT block count {blocks} exceeds maximum permitted {max_blocks}")]
    ImageTooLarge { blocks: usize, max_blocks: usize },
}

/// Standard JPEG zigzag scan order lookup table.
pub const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// Inverse zigzag lookup: natural raster index -> zigzag position (0..63).
pub const INVERSE_ZIGZAG: [usize; 64] = {
    let mut inv = [0usize; 64];
    let mut i = 0;
    while i < 64 {
        inv[ZIGZAG[i]] = i;
        i += 1;
    }
    inv
};

/// A single 8x8 DCT coefficient block storing 64 quantized signed 16-bit integers in natural raster order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DctBlock {
    pub coeffs: [i16; 64],
}

impl Default for DctBlock {
    fn default() -> Self {
        Self { coeffs: [0i16; 64] }
    }
}

/// A decoded Minimum Coded Unit (MCU) containing blocks for each color component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McuData {
    /// Component blocks: component_index -> list of DctBlocks in raster order.
    pub component_blocks: Vec<Vec<DctBlock>>,
}

/// Decoded image DCT coefficient representation.
#[derive(Debug, Clone)]
pub struct JpegDctImage {
    pub header: JpegFrameHeader,
    /// 2D grid of MCUs indexed by [my * mcu_cols + mx].
    pub mcus: Vec<McuData>,
}

/// Huffman decoding table.
#[derive(Debug, Clone, Default)]
pub struct HuffmanTable {
    pub class: u8, // 0 = DC, 1 = AC
    pub dest_id: u8,
    // Fast lookup tables: prefix code -> (symbol, code_length)
    codes: Vec<HuffmanCode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HuffmanCode {
    code: u16,
    len: u8,
    symbol: u8,
}

impl HuffmanTable {
    pub fn parse_strict(payload: &[u8]) -> Result<Vec<Self>, DctError> {
        if payload.is_empty() {
            return Err(DctError::InvalidDht("Empty DHT segment payload".into()));
        }
        let mut tables = Vec::new();
        let mut cursor = 0usize;

        while cursor < payload.len() {
            let header = payload[cursor];
            let class = header >> 4;
            let dest_id = header & 0x0F;
            cursor += 1;

            if class > 1 {
                return Err(DctError::InvalidDht(format!(
                    "Invalid Huffman table class {class} (must be 0 or 1)"
                )));
            }
            if dest_id > 3 {
                return Err(DctError::InvalidDht(format!(
                    "Invalid Huffman table destination id {dest_id} (must be 0..=3)"
                )));
            }

            if cursor + 16 > payload.len() {
                return Err(DctError::InvalidDht(
                    "Truncated DHT bit-length count table".into(),
                ));
            }

            let mut bits = [0u8; 16];
            bits.copy_from_slice(&payload[cursor..cursor + 16]);
            cursor += 16;

            let total_symbols: usize = bits.iter().map(|&b| b as usize).sum();
            let sym_end = cursor
                .checked_add(total_symbols)
                .ok_or_else(|| DctError::InvalidDht("DHT symbol count overflow".into()))?;
            if sym_end > payload.len() {
                return Err(DctError::InvalidDht("Truncated DHT symbol list".into()));
            }

            let mut codes = Vec::with_capacity(total_symbols);
            let mut seen_symbols = [false; 256];
            let mut code = 0u32;

            for (len_idx, &count) in bits.iter().enumerate() {
                let len = (len_idx + 1) as u8;
                let max_codes = 1u32 << len;
                for _ in 0..count {
                    if code >= max_codes {
                        return Err(DctError::InvalidDht(
                            "Over-subscribed Huffman code table (violates Kraft inequality)".into(),
                        ));
                    }
                    let symbol = payload[cursor];
                    cursor += 1;
                    if seen_symbols[symbol as usize] {
                        return Err(DctError::InvalidDht(format!(
                            "Duplicate Huffman symbol 0x{symbol:02X} in table ({class}, {dest_id})"
                        )));
                    }
                    seen_symbols[symbol as usize] = true;
                    codes.push(HuffmanCode {
                        code: code as u16,
                        len,
                        symbol,
                    });
                    code += 1;
                }
                code <<= 1;
            }

            tables.push(HuffmanTable {
                class,
                dest_id,
                codes,
            });
        }

        Ok(tables)
    }

    fn decode_symbol(&self, reader: &mut BitReader) -> Result<u8, DctError> {
        let mut current_code = 0u16;
        for len in 1..=16 {
            let bit = reader.read_bit()?;
            current_code = (current_code << 1) | (bit as u16);

            for c in &self.codes {
                if c.len == len && c.code == current_code {
                    return Ok(c.symbol);
                }
            }
        }

        Err(DctError::CorruptBitstream {
            bit_offset: reader.bit_pos,
        })
    }
}

/// Bit-level stream reader for entropy scan data, handling 0xFF 0x00 byte stuffing.
pub struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: usize, // Total bits read
    current_byte: u8,
    bits_left: u8,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_pos: 0,
            current_byte: 0,
            bits_left: 0,
        }
    }

    /// Discard remaining padding bits in the current byte and require the exact expected
    /// `0xFF + RSTn` (`0xD0 + (expected_rst_index % 8)`) restart marker at a DRI boundary.
    pub fn consume_restart_marker(&mut self, expected_rst_index: u8) -> Result<(), DctError> {
        self.bits_left = 0;
        let mut pos = self.byte_pos;
        if pos >= self.data.len() || self.data[pos] != 0xFF {
            return Err(DctError::CorruptBitstream {
                bit_offset: self.bit_pos,
            });
        }
        while pos < self.data.len() && self.data[pos] == 0xFF {
            pos += 1;
        }
        let expected_marker = 0xD0 + (expected_rst_index % 8);
        if pos >= self.data.len() || self.data[pos] != expected_marker {
            return Err(DctError::CorruptBitstream {
                bit_offset: self.bit_pos,
            });
        }
        self.byte_pos = pos + 1;
        Ok(())
    }

    pub fn read_bit(&mut self) -> Result<u8, DctError> {
        if self.bits_left == 0 {
            if self.byte_pos >= self.data.len() {
                return Err(DctError::CorruptBitstream {
                    bit_offset: self.bit_pos,
                });
            }

            let b = self.data[self.byte_pos];
            self.byte_pos += 1;

            if b == 0xFF {
                if self.byte_pos >= self.data.len() {
                    return Err(DctError::CorruptBitstream {
                        bit_offset: self.bit_pos,
                    });
                }
                let next = self.data[self.byte_pos];
                if next == 0x00 {
                    // Stuffed 0xFF 0x00 -> literal 0xFF byte
                    self.byte_pos += 1;
                } else {
                    // Unexpected marker (including mid-MCU RSTn, fill 0xFF, premature EOI, or SOS)
                    return Err(DctError::CorruptBitstream {
                        bit_offset: self.bit_pos,
                    });
                }
            }

            self.current_byte = b;
            self.bits_left = 8;
        }

        self.bits_left -= 1;
        self.bit_pos += 1;
        let bit = (self.current_byte >> self.bits_left) & 1;
        Ok(bit)
    }

    /// Verifies that Scan 1 ends directly at an `EOI` (`0xFF 0xD9`) marker with no extra scans or
    /// marker segments before `EOI`, returning the byte offset immediately after `EOI` within `scan_data`.
    pub fn finish_scan_and_expect_eoi(&mut self) -> Result<usize, DctError> {
        self.bits_left = 0;
        let mut pos = self.byte_pos;
        if pos >= self.data.len() || self.data[pos] != 0xFF {
            return Err(DctError::CorruptBitstream {
                bit_offset: self.bit_pos,
            });
        }
        while pos < self.data.len() && self.data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= self.data.len() || self.data[pos] != MARKER_EOI {
            return Err(DctError::CorruptBitstream {
                bit_offset: self.bit_pos,
            });
        }
        self.byte_pos = pos + 1;
        Ok(self.byte_pos)
    }

    pub fn read_bits(&mut self, n: u8) -> Result<u16, DctError> {
        let mut val = 0u16;
        for _ in 0..n {
            let bit = self.read_bit()?;
            val = (val << 1) | (bit as u16);
        }
        Ok(val)
    }

    /// Decode signed integer value of length `length` bits.
    pub fn decode_value(&mut self, length: u8) -> Result<i16, DctError> {
        if length == 0 {
            return Ok(0);
        }
        if length > 16 {
            return Err(DctError::CorruptBitstream {
                bit_offset: self.bit_pos,
            });
        }
        let bits = self.read_bits(length)?;
        let sign_threshold = 1u16 << (length - 1);
        if bits >= sign_threshold {
            Ok(bits as i16)
        } else {
            // Negative value in two's complement extension
            let neg = (bits as i32) - ((1i32 << length) - 1);
            Ok(neg as i16)
        }
    }
}

/// Extract all quantized DCT coefficient blocks from baseline JPEG bytes, enforcing strict
/// single-scan sequential termination (`EOI` immediately after Scan 1) and returning `(image, eoi_end_offset)`.
pub fn extract_dct_coefficients_with_eoi_offset(
    jpeg_bytes: &[u8],
) -> Result<(JpegDctImage, usize), DctError> {
    let segments = parse_marker_stream_strict(jpeg_bytes)?;
    let header = parse_frame_header_from_segments(&segments)?;
    if header.is_progressive {
        return Err(DctError::UnsupportedProgressive);
    }
    if header.precision != 8 {
        return Err(DctError::UnsupportedPrecision {
            precision: header.precision,
        });
    }
    validate_dqt_segments(&segments, &header)?;

    let mut huffman_tables = Vec::new();
    let mut seen_dht = [[false; 4]; 2];
    let mut sos_offset = None;
    let mut sos_components: Vec<(u8, u8, u8)> = Vec::new();
    let mut saw_dri = false;
    let mut restart_interval: u16 = 0;

    for seg in &segments {
        if seg.marker == MARKER_DHT {
            let tables = HuffmanTable::parse_strict(seg.payload)?;
            for t in tables {
                if seen_dht[t.class as usize][t.dest_id as usize] {
                    return Err(DctError::InvalidDht(format!(
                        "Duplicate Huffman table ({}, {})",
                        t.class, t.dest_id
                    )));
                }
                seen_dht[t.class as usize][t.dest_id as usize] = true;
                huffman_tables.push(t);
            }
        } else if seg.marker == MARKER_DRI {
            if saw_dri {
                return Err(DctError::InvalidDri("Duplicate DRI marker segment".into()));
            }
            if seg.payload.len() != 2 {
                return Err(DctError::InvalidDri(format!(
                    "Invalid DRI payload length {} (expected 2)",
                    seg.payload.len()
                )));
            }
            saw_dri = true;
            restart_interval = u16::from_be_bytes([seg.payload[0], seg.payload[1]]);
        } else if seg.marker == MARKER_SOS {
            sos_offset = Some(seg.offset + seg.length);
            let p = seg.payload;
            if p.is_empty() {
                return Err(DctError::CorruptBitstream { bit_offset: 0 });
            }
            let ns = p[0] as usize;
            if p.len() != 1 + ns * 2 + 3 || ns != header.components.len() {
                return Err(DctError::CorruptBitstream { bit_offset: 0 });
            }
            let ss = p[1 + ns * 2];
            let se = p[1 + ns * 2 + 1];
            let ah_al = p[1 + ns * 2 + 2];
            if ss != 0 || se != 63 || ah_al != 0 {
                return Err(DctError::CorruptBitstream { bit_offset: 0 });
            }
            for i in 0..ns {
                let comp_id = p[1 + i * 2];
                let tables = p[1 + i * 2 + 1];
                let dc_table = tables >> 4;
                let ac_table = tables & 0x0F;
                if dc_table > 3 || ac_table > 3 {
                    return Err(DctError::CorruptBitstream { bit_offset: 0 });
                }
                if sos_components.iter().any(|(id, _, _)| *id == comp_id) {
                    return Err(DctError::CorruptBitstream { bit_offset: 0 });
                }
                sos_components.push((comp_id, dc_table, ac_table));
            }
        }
    }

    let scan_start = sos_offset.ok_or(DctError::MissingSos)?;
    if huffman_tables.is_empty() {
        return Err(DctError::MissingDht);
    }
    if header
        .components
        .iter()
        .any(|comp| !sos_components.iter().any(|(id, _, _)| *id == comp.id))
    {
        return Err(DctError::CorruptBitstream { bit_offset: 0 });
    }

    // Resolve component decoding order strictly in SOS order (ITU-T T.81 §B.2.3).
    let mut sos_scan_plan = Vec::with_capacity(sos_components.len());
    for &(comp_id, dc_table_id, ac_table_id) in &sos_components {
        let sof_comp_idx = header
            .components
            .iter()
            .position(|c| c.id == comp_id)
            .ok_or(DctError::CorruptBitstream { bit_offset: 0 })?;
        let comp = &header.components[sof_comp_idx];
        let blocks_count = (comp.h_samp * comp.v_samp) as usize;
        let dc_huff = huffman_tables
            .iter()
            .find(|t| t.class == 0 && t.dest_id == dc_table_id)
            .ok_or(DctError::MissingDht)?;
        let ac_huff = huffman_tables
            .iter()
            .find(|t| t.class == 1 && t.dest_id == ac_table_id)
            .ok_or(DctError::MissingDht)?;
        sos_scan_plan.push((sof_comp_idx, blocks_count, dc_huff, ac_huff));
    }

    let scan_data = &jpeg_bytes[scan_start..];
    let mut reader = BitReader::new(scan_data);

    if header.components.is_empty()
        || header
            .components
            .iter()
            .any(|c| c.h_samp == 0 || c.v_samp == 0)
    {
        return Err(DctError::CorruptBitstream { bit_offset: 0 });
    }

    let mcu_cols = usize::try_from(header.mcu_cols)
        .map_err(|_| DctError::CorruptBitstream { bit_offset: 0 })?;
    let mcu_rows = usize::try_from(header.mcu_rows)
        .map_err(|_| DctError::CorruptBitstream { bit_offset: 0 })?;
    let total_mcus = mcu_cols
        .checked_mul(mcu_rows)
        .ok_or(DctError::CorruptBitstream { bit_offset: 0 })?;

    let blocks_per_mcu: usize = header
        .components
        .iter()
        .try_fold(0usize, |acc, comp| {
            acc.checked_add((comp.h_samp as usize) * (comp.v_samp as usize))
        })
        .ok_or(DctError::CorruptBitstream { bit_offset: 0 })?;
    let min_bits_required = total_mcus
        .checked_mul(blocks_per_mcu)
        .ok_or(DctError::CorruptBitstream { bit_offset: 0 })?;
    let max_possible_bits = scan_data.len().saturating_mul(8);
    if min_bits_required > max_possible_bits {
        return Err(DctError::CorruptBitstream { bit_offset: 0 });
    }
    if min_bits_required > MAX_DCT_BLOCKS {
        return Err(DctError::ImageTooLarge {
            blocks: min_bits_required,
            max_blocks: MAX_DCT_BLOCKS,
        });
    }

    let mut mcus = Vec::with_capacity(total_mcus.min(4096));
    let mut last_dc = vec![0i32; header.components.len()];
    let mut rst_index: u8 = 0;

    // Decode MCUs in raster order, components in SOS order (stored in SOF0 order)
    for mcu_idx in 0..total_mcus {
        if restart_interval > 0 && mcu_idx > 0 && (mcu_idx % (restart_interval as usize)) == 0 {
            reader.consume_restart_marker(rst_index)?;
            rst_index = rst_index.wrapping_add(1);
            last_dc.fill(0);
        }

        let mut comp_blocks: Vec<Vec<DctBlock>> = vec![Vec::new(); header.components.len()];

        for &(sof_comp_idx, blocks_count, dc_huff, ac_huff) in &sos_scan_plan {
            let mut blocks = Vec::with_capacity(blocks_count);

            for _ in 0..blocks_count {
                let mut block = DctBlock::default();

                // 1. Decode DC coefficient (8-bit baseline limits category <= 11, DC in -2048..=2047)
                let dc_len = dc_huff.decode_symbol(&mut reader)?;
                if dc_len > 11 {
                    return Err(DctError::CorruptBitstream {
                        bit_offset: reader.bit_pos,
                    });
                }
                let dc_diff = i32::from(reader.decode_value(dc_len)?);
                let next_dc = last_dc[sof_comp_idx].checked_add(dc_diff).ok_or(
                    DctError::CorruptBitstream {
                        bit_offset: reader.bit_pos,
                    },
                )?;
                if !(-2048..=2047).contains(&next_dc) {
                    return Err(DctError::CorruptBitstream {
                        bit_offset: reader.bit_pos,
                    });
                }
                last_dc[sof_comp_idx] = next_dc;
                block.coeffs[0] = next_dc as i16;

                // 2. Decode AC coefficients in zigzag order (strict ITU-T T.81 8-bit baseline bounds)
                let mut k = 1usize;
                while k < 64 {
                    let rs = ac_huff.decode_symbol(&mut reader)?;
                    if rs == 0x00 {
                        // End of block (EOB)
                        break;
                    }
                    if rs == 0xF0 {
                        // Zero run length (ZRL: 16 zero ACs)
                        k += 16;
                        if k >= 64 {
                            return Err(DctError::CorruptBitstream {
                                bit_offset: reader.bit_pos,
                            });
                        }
                        continue;
                    }

                    let run = (rs >> 4) as usize;
                    let size = rs & 0x0F;
                    if size == 0 || size > 10 {
                        return Err(DctError::CorruptBitstream {
                            bit_offset: reader.bit_pos,
                        });
                    }

                    k += run;
                    if k >= 64 {
                        return Err(DctError::CorruptBitstream {
                            bit_offset: reader.bit_pos,
                        });
                    }

                    let val = reader.decode_value(size)?;
                    let natural_idx = ZIGZAG[k];
                    block.coeffs[natural_idx] = val;
                    k += 1;
                }

                blocks.push(block);
            }

            comp_blocks[sof_comp_idx] = blocks;
        }

        mcus.push(McuData {
            component_blocks: comp_blocks,
        });
    }

    let scan_rel_eoi_end = reader.finish_scan_and_expect_eoi()?;
    Ok((JpegDctImage { header, mcus }, scan_start + scan_rel_eoi_end))
}

/// Extract all quantized DCT coefficient blocks from baseline JPEG bytes.
pub fn extract_dct_coefficients(jpeg_bytes: &[u8]) -> Result<JpegDctImage, DctError> {
    extract_dct_coefficients_with_eoi_offset(jpeg_bytes).map(|(img, _)| img)
}

/// Compute all 64 disjoint MCU tile digests D_k (32-byte SHA-256) per docs/format/cddl/esper-v1.cddl.
pub fn compute_tile_digests(dct_image: &JpegDctImage) -> [[u8; 32]; 64] {
    let grid = compute_disjoint_grid_mcus(dct_image.header.mcu_cols, dct_image.header.mcu_rows);
    let mut digests = [[0u8; 32]; 64];

    for (k_idx, tile) in grid.iter().enumerate() {
        if tile.mcu_count() == 0 {
            // Empty tile for small dimensions: SHA-256 of empty bytes
            digests[k_idx] = Sha256::digest(b"").into();
            continue;
        }

        let mut hasher = Sha256::new();

        // Iterate over disjoint MCU range in raster order: y then x
        for my in tile.y_range() {
            for mx in tile.x_range() {
                let mcu_index = (my * dct_image.header.mcu_cols + mx) as usize;
                if let Some(mcu) = dct_image.mcus.get(mcu_index) {
                    // Components in SOF order
                    for blocks in &mcu.component_blocks {
                        // Blocks in raster order
                        for block in blocks {
                            // All 64 coefficients as big-endian i16
                            for coeff in &block.coeffs {
                                hasher.update(&coeff.to_be_bytes());
                            }
                        }
                    }
                }
            }
        }

        digests[k_idx] = hasher.finalize().into();
    }

    digests
}

/// Extract 64 quantized DCT tile digests D_k directly from baseline JPEG bytes.
///
/// Fails closed on progressive scans (`SOF2`) and malformed or truncated entropy bitstreams.
pub fn extract_tile_digests_from_jpeg(jpeg_bytes: &[u8]) -> Result<[[u8; 32]; 64], DctError> {
    let dct_image = extract_dct_coefficients(jpeg_bytes)?;
    Ok(compute_tile_digests(&dct_image))
}

/// Helper to construct a valid ITU-T T.81 baseline 4:2:0 JPEG with SOF0, DQT, DHT, SOS, and valid entropy-coded MCUs.
pub fn build_synthetic_baseline_jpeg(width: u16, height: u16) -> Vec<u8> {
    let mut jpeg = Vec::new();

    // 1. SOI
    jpeg.extend_from_slice(&[0xFF, 0xD8]);

    // 2. APP0 (JFIF)
    jpeg.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);

    // 3. DQT (Quantization Table 0 and 1)
    jpeg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]); // Luma table (id 0)
    for i in 0..64 {
        jpeg.push((16 + (i % 8)) as u8);
    }
    jpeg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x01]); // Chroma table (id 1)
    for _ in 0..64 {
        jpeg.push(16);
    }

    // 4. SOF0 (Baseline 8-bit, height, width, 3 components: 4:2:0)
    let h_bytes = height.to_be_bytes();
    let w_bytes = width.to_be_bytes();
    jpeg.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x11, 0x08, h_bytes[0], h_bytes[1], w_bytes[0], w_bytes[1], 0x03,
        // Y: id=1, 2x2, q=0
        0x01, 0x22, 0x00, // Cb: id=2, 1x1, q=1
        0x02, 0x11, 0x01, // Cr: id=3, 1x1, q=1
        0x03, 0x11, 0x01,
    ]);

    // 5. DHT (Standard DC and AC tables)
    // DC Luma (class 0, id 0)
    jpeg.extend_from_slice(&[
        0xFF, 0xC4, 0x00, 0x1F, 0x00, 0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B,
    ]);
    // DC Chroma (class 0, id 1)
    jpeg.extend_from_slice(&[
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
    jpeg.extend_from_slice(&[0xFF, 0xC4, (lp >> 8) as u8, (lp & 0xFF) as u8, 0x10]);
    jpeg.extend_from_slice(&ac_luma_bits);
    jpeg.extend_from_slice(&ac_luma_vals);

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
    jpeg.extend_from_slice(&[0xFF, 0xC4, (lp >> 8) as u8, (lp & 0xFF) as u8, 0x11]);
    jpeg.extend_from_slice(&ac_chroma_bits);
    jpeg.extend_from_slice(&ac_chroma_vals);

    // 6. SOS (Start of Scan)
    jpeg.extend_from_slice(&[
        0xFF, 0xDA, 0x00, 0x0C, 0x03, // Y: id=1, dc=0, ac=0
        0x01, 0x00, // Cb: id=2, dc=1, ac=1
        0x02, 0x11, // Cr: id=3, dc=1, ac=1
        0x03, 0x11, 0x00, 0x3F, 0x00,
    ]);

    // 7. Entropy scan data
    let mcu_cols = ((width + 15) / 16) as u32;
    let mcu_rows = ((height + 15) / 16) as u32;
    let total_mcus = mcu_cols * mcu_rows;

    let mut writer = crate::wipe::BitWriter::new();
    let mut last_dc = [0i16; 3];

    for m in 0..total_mcus {
        let mx = m % mcu_cols;
        let my = m / mcu_cols;

        // 4 Y blocks
        for b in 0..4 {
            let dc_target = ((mx * 7 + my * 11 + b * 3) % 200) as i16 - 100;
            let diff = dc_target - last_dc[0];
            last_dc[0] = dc_target;

            let (cat, bits) = if diff == 0 {
                (0, 0)
            } else {
                let abs = diff.abs() as u16;
                let s = 16 - abs.leading_zeros() as u8;
                let b = if diff > 0 {
                    abs
                } else {
                    (diff + ((1 << s) - 1)) as u16
                };
                (s, b)
            };

            match cat {
                0 => writer.write_bits(0x00, 2),
                1 => writer.write_bits(0x02, 3),
                2 => writer.write_bits(0x03, 3),
                3 => writer.write_bits(0x04, 3),
                4 => writer.write_bits(0x05, 3),
                5 => writer.write_bits(0x06, 3),
                6 => writer.write_bits(0x0E, 4),
                7 => writer.write_bits(0x1E, 5),
                8 => writer.write_bits(0x3E, 6),
                _ => writer.write_bits(0x7E, 7),
            }
            if cat > 0 {
                writer.write_bits(bits, cat);
            }

            // AC 1: add a small non-zero coefficient
            writer.write_bits(0x00, 2);
            writer.write_bits(1, 1);

            // EOB: symbol 0x00 has code 0x0A (length 4: 1010)
            writer.write_bits(0x0A, 4);
        }

        // Cb block (1 block)
        {
            writer.write_bits(0x00, 2);
            writer.write_bits(0x00, 2);
        }

        // Cr block (1 block)
        {
            writer.write_bits(0x00, 2);
            writer.write_bits(0x00, 2);
        }
    }

    writer.flush();
    jpeg.extend_from_slice(&writer.bytes);

    // 8. EOI
    jpeg.extend_from_slice(&[0xFF, 0xD9]);

    jpeg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zigzag_inverse_property() {
        for i in 0..64 {
            let zig = ZIGZAG[i];
            let inv = INVERSE_ZIGZAG[zig];
            assert_eq!(inv, i);
        }
    }

    #[test]
    fn test_dri_restart_markers_and_dc_reset() {
        // Construct a baseline JPEG with DRI (restart interval = 2 MCUs) and RST0..RST7 markers,
        // mirroring Apple's hardware ISP JPEG encoder (AVCapturePhotoOutput).
        let base_jpeg = build_synthetic_baseline_jpeg(64, 64);
        let base_dct = extract_dct_coefficients(&base_jpeg).expect("base JPEG should decode");

        // Re-encode with DRI = 2 and RST markers inserted every 2 MCUs with 1-bit padding
        let segments = crate::marker::parse_marker_stream(&base_jpeg).unwrap();
        let sos_seg = segments.iter().find(|s| s.marker == MARKER_SOS).unwrap();
        let header_end = sos_seg.offset;

        let mut dri_jpeg = Vec::new();
        dri_jpeg.extend_from_slice(&base_jpeg[..header_end]);
        // Insert DRI marker (0xFF 0xDD, length 4, restart_interval = 2)
        dri_jpeg.extend_from_slice(&[0xFF, 0xDD, 0x00, 0x04, 0x00, 0x02]);
        // Append SOS header
        dri_jpeg.extend_from_slice(&base_jpeg[sos_seg.offset..sos_seg.offset + sos_seg.length]);

        let mcu_cols = 4u32;
        let mcu_rows = 4u32;
        let total_mcus = mcu_cols * mcu_rows;
        let mut writer = crate::wipe::BitWriter::new();
        let mut last_dc = [0i16; 3];
        let mut rst_idx = 0u8;

        for m in 0..total_mcus {
            if m > 0 && m % 2 == 0 {
                writer.flush();
                writer.bytes.push(0xFF);
                writer.bytes.push(0xD0 + (rst_idx % 8));
                rst_idx += 1;
                last_dc = [0i16; 3];
            }
            let mx = m % mcu_cols;
            let my = m / mcu_cols;
            for b in 0..4 {
                let dc_target = ((mx * 7 + my * 11 + b * 3) % 200) as i16 - 100;
                let diff = dc_target - last_dc[0];
                last_dc[0] = dc_target;
                let (cat, bits) = if diff == 0 {
                    (0, 0)
                } else {
                    let abs = diff.abs() as u16;
                    let s = 16 - abs.leading_zeros() as u8;
                    let b_val = if diff > 0 {
                        abs
                    } else {
                        (diff + ((1 << s) - 1)) as u16
                    };
                    (s, b_val)
                };
                match cat {
                    0 => writer.write_bits(0x00, 2),
                    1 => writer.write_bits(0x02, 3),
                    2 => writer.write_bits(0x03, 3),
                    3 => writer.write_bits(0x04, 3),
                    4 => writer.write_bits(0x05, 3),
                    5 => writer.write_bits(0x06, 3),
                    6 => writer.write_bits(0x0E, 4),
                    7 => writer.write_bits(0x1E, 5),
                    8 => writer.write_bits(0x3E, 6),
                    _ => writer.write_bits(0x7E, 7),
                }
                if cat > 0 {
                    writer.write_bits(bits, cat);
                }
                writer.write_bits(0x00, 2);
                writer.write_bits(1, 1);
                writer.write_bits(0x0A, 4);
            }
            writer.write_bits(0x00, 2);
            writer.write_bits(0x00, 2);
            writer.write_bits(0x00, 2);
            writer.write_bits(0x00, 2);
        }
        writer.flush();
        dri_jpeg.extend_from_slice(&writer.bytes);
        dri_jpeg.extend_from_slice(&[0xFF, 0xD9]);

        let dri_dct =
            extract_dct_coefficients(&dri_jpeg).expect("DRI JPEG with RST markers must decode");
        assert_eq!(
            dri_dct.mcus, base_dct.mcus,
            "Decoded MCUs with DRI/RST must match non-DRI baseline exactly"
        );
    }

    fn push_minimal_dqt(jpeg: &mut Vec<u8>) {
        jpeg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        jpeg.resize(jpeg.len() + 64, 16);
    }

    #[test]
    fn test_decode_value_rejects_length_gt_16() {
        let bytes = [0xFFu8; 8];
        let mut reader = BitReader::new(&bytes);
        assert!(matches!(
            reader.decode_value(17),
            Err(DctError::CorruptBitstream { .. })
        ));
        assert!(matches!(
            reader.decode_value(255),
            Err(DctError::CorruptBitstream { .. })
        ));

        // Craft a 1-component 8x8 baseline JPEG with a DC DHT symbol = 17 (0x11)
        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(&[0xFF, 0xD8]); // SOI
        push_minimal_dqt(&mut jpeg);
        jpeg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x08, 0x00, 0x08, 0x01, 0x01, 0x11, 0x00,
        ]); // SOF0
            // DHT DC class=0 id=0: 1 symbol of length 1 -> symbol = 17 (invalid > 16)
        jpeg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 17,
        ]);
        // DHT AC class=1 id=0: 1 symbol of length 1 -> symbol = 0x00 (EOB)
        jpeg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]); // SOS
        jpeg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0xFF, 0xD9]); // scan + EOI

        assert!(matches!(
            extract_dct_coefficients(&jpeg),
            Err(DctError::CorruptBitstream { .. })
        ));
    }

    #[test]
    fn test_dc_i16_boundary_wrapping_no_panic() {
        // 1. dc_len = 15 exceeds 8-bit baseline maximum (11) -> fail closed without panic.
        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(&[0xFF, 0xD8]); // SOI
        push_minimal_dqt(&mut jpeg);
        jpeg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x08, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00,
        ]); // SOF0: 16x8, 1 comp, 1x1
        jpeg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x15, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 15, 16,
        ]);
        jpeg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]); // SOS

        let mut writer = crate::wipe::BitWriter::new();
        for _ in 0..2 {
            writer.write_bits(0, 1);
            writer.write_bits(0x7FFF, 15);
            writer.write_bits(0, 1);
        }
        writer.flush();
        jpeg.extend_from_slice(&writer.bytes);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);

        assert!(matches!(
            extract_dct_coefficients(&jpeg),
            Err(DctError::CorruptBitstream { .. })
        ));

        // 2. Repeated dc_len = 11 (+2047 + +2047 = +4094 > 2047) -> fail closed without wrapping.
        let mut jpeg_ov = Vec::new();
        jpeg_ov.extend_from_slice(&[0xFF, 0xD8]);
        push_minimal_dqt(&mut jpeg_ov);
        jpeg_ov.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x08, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00,
        ]);
        jpeg_ov.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 11,
        ]);
        jpeg_ov.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        jpeg_ov.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        let mut w2 = crate::wipe::BitWriter::new();
        for _ in 0..2 {
            w2.write_bits(0, 1);
            w2.write_bits(0x07FF, 11);
            w2.write_bits(0, 1);
        }
        w2.flush();
        jpeg_ov.extend_from_slice(&w2.bytes);
        jpeg_ov.extend_from_slice(&[0xFF, 0xD9]);
        assert!(matches!(
            extract_dct_coefficients(&jpeg_ov),
            Err(DctError::CorruptBitstream { .. })
        ));
    }

    #[test]
    fn test_inflated_sof_dimensions_rejected_without_oom() {
        // 65535x65535 SOF0 -> 67,108,864 MCUs with only 4 bytes of scan data must fail closed cleanly.
        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(&[0xFF, 0xD8]); // SOI
        push_minimal_dqt(&mut jpeg);
        jpeg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x01, 0x11, 0x00,
        ]);
        jpeg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        jpeg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        jpeg.extend_from_slice(&[0x00, 0x00, 0xFF, 0xD9]);

        assert!(matches!(
            extract_dct_coefficients(&jpeg),
            Err(DctError::CorruptBitstream { .. })
        ));
    }

    #[test]
    fn test_extract_tile_digests_fails_closed_on_corrupt_and_progressive() {
        // 1. Corrupt entropy bitstream in a baseline JPEG must fail closed (no scan-slice fallback)
        let mut corrupt = build_synthetic_baseline_jpeg(64, 64);
        let sos_pos = corrupt
            .windows(2)
            .position(|w| w == [0xFF, crate::marker::MARKER_SOS])
            .unwrap();
        let scan_start = sos_pos + 14; // 2 + 12-byte SOS payload
        corrupt.truncate(scan_start + 2);
        corrupt.extend_from_slice(&[0xFF, 0xD9]);
        assert!(matches!(
            extract_tile_digests_from_jpeg(&corrupt),
            Err(DctError::CorruptBitstream { .. })
        ));

        // 2. Progressive JPEG (SOF2) must fail closed
        let mut progressive = build_synthetic_baseline_jpeg(64, 64);
        let sof0_pos = progressive
            .windows(2)
            .position(|w| w == [0xFF, crate::marker::MARKER_SOF0])
            .unwrap();
        progressive[sof0_pos + 1] = crate::marker::MARKER_SOF2;
        assert!(matches!(
            extract_tile_digests_from_jpeg(&progressive),
            Err(DctError::UnsupportedProgressive)
        ));
    }

    #[test]
    fn test_dct_block_cap_rejects_memory_amplification() {
        // 16008x16008 single-component 8x8 -> 2001*2001 = 4_004_001 blocks (> MAX_DCT_BLOCKS).
        // With ~501 KB of scan bytes, max_possible_bits passes, so MAX_DCT_BLOCKS must reject cleanly.
        let mut jpeg = Vec::with_capacity(510_000);
        jpeg.extend_from_slice(&[0xFF, 0xD8]);
        push_minimal_dqt(&mut jpeg);
        let dim = 16_008u16.to_be_bytes();
        jpeg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, dim[0], dim[1], dim[0], dim[1], 0x01, 0x01, 0x11, 0x00,
        ]);
        jpeg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        jpeg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        jpeg.resize(jpeg.len() + 505_000, 0x00);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);

        assert!(matches!(
            extract_dct_coefficients(&jpeg),
            Err(DctError::ImageTooLarge {
                blocks: 4_004_001,
                max_blocks: MAX_DCT_BLOCKS
            })
        ));
    }

    #[test]
    fn test_reject_second_sos_scan_and_malformed_sos_before_eoi() {
        let base = build_synthetic_baseline_jpeg(64, 64);
        assert_eq!(base[base.len() - 2..], [0xFF, 0xD9]);

        // 1. Inject a second SOS scan immediately before EOI
        let mut multi_scan = base[..base.len() - 2].to_vec();
        multi_scan.extend_from_slice(&[
            0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x00, 0xFF, 0xD9,
        ]);
        assert!(matches!(
            extract_dct_coefficients_with_eoi_offset(&multi_scan),
            Err(DctError::CorruptBitstream { .. })
        ));

        // 2. Truncate SOS to 1 component while SOF0 declares 3 components
        let mut bad_sos = base.clone();
        let sos_pos = bad_sos
            .windows(2)
            .position(|w| w == [0xFF, MARKER_SOS])
            .unwrap();
        bad_sos[sos_pos + 4] = 1; // Ns = 1 != 3
        assert!(matches!(
            extract_dct_coefficients(&bad_sos),
            Err(DctError::CorruptBitstream { .. })
        ));

        // 3. Valid synthetic JPEG returns exact eoi_end_offset == len
        let (_img, eoi_end) = extract_dct_coefficients_with_eoi_offset(&base).unwrap();
        assert_eq!(eoi_end, base.len());
    }

    #[test]
    fn test_strict_dht_rejects_duplicates_and_malformed_tables() {
        // Empty payload
        assert!(matches!(
            HuffmanTable::parse_strict(&[]),
            Err(DctError::InvalidDht(_))
        ));
        // Invalid class (2)
        let mut bad_class = vec![0x20u8];
        bad_class.extend_from_slice(&[0u8; 16]);
        assert!(matches!(
            HuffmanTable::parse_strict(&bad_class),
            Err(DctError::InvalidDht(_))
        ));
        // Invalid dest_id (4)
        let mut bad_dest = vec![0x04u8];
        bad_dest.extend_from_slice(&[0u8; 16]);
        assert!(matches!(
            HuffmanTable::parse_strict(&bad_dest),
            Err(DctError::InvalidDht(_))
        ));
        // Truncated counts
        assert!(matches!(
            HuffmanTable::parse_strict(&[0x00, 0x01, 0x02]),
            Err(DctError::InvalidDht(_))
        ));
        // Truncated symbols
        let mut trunc_syms = vec![0x00u8, 2];
        trunc_syms.extend_from_slice(&[0u8; 15]);
        trunc_syms.push(0x00);
        assert!(matches!(
            HuffmanTable::parse_strict(&trunc_syms),
            Err(DctError::InvalidDht(_))
        ));
        // Duplicate symbol inside a table
        let mut dup_sym = vec![0x00u8, 2];
        dup_sym.extend_from_slice(&[0u8; 15]);
        dup_sym.extend_from_slice(&[0x01, 0x01]);
        assert!(matches!(
            HuffmanTable::parse_strict(&dup_sym),
            Err(DctError::InvalidDht(_))
        ));
        // Kraft overflow (3 symbols of bit length 1)
        let mut kraft = vec![0x00u8, 3];
        kraft.extend_from_slice(&[0u8; 15]);
        kraft.extend_from_slice(&[0x01, 0x02, 0x03]);
        assert!(matches!(
            HuffmanTable::parse_strict(&kraft),
            Err(DctError::InvalidDht(_))
        ));

        // Duplicate (class, dest_id) across DHT segments inside a JPEG
        let base = build_synthetic_baseline_jpeg(64, 64);
        let segs = crate::marker::parse_marker_stream_strict(&base).unwrap();
        let dht = segs.iter().find(|s| s.marker == MARKER_DHT).unwrap();
        let mut dup_dht = Vec::new();
        dup_dht.extend_from_slice(&base[..dht.offset]);
        dup_dht.extend_from_slice(&base[dht.offset..dht.offset + dht.length]);
        dup_dht.extend_from_slice(&base[dht.offset..dht.offset + dht.length]);
        dup_dht.extend_from_slice(&base[dht.offset + dht.length..]);
        assert!(matches!(
            extract_dct_coefficients(&dup_dht),
            Err(DctError::InvalidDht(_))
        ));
    }

    #[test]
    fn test_sos_component_reordering_decodes_in_sos_order() {
        // 16x16 4:4:4 image with 1 MCU containing distinct Y=1, Cb=2, Cr=3.
        let mut jpeg = Vec::new();
        jpeg.extend_from_slice(&[0xFF, 0xD8]);
        push_minimal_dqt(&mut jpeg);
        jpeg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x11, 0x08, 0x00, 0x08, 0x00, 0x08, 0x03, // SOF0: 8x8, 3 comps
            0x01, 0x11, 0x00, // id=1 (Y)
            0x02, 0x11, 0x00, // id=2 (Cb)
            0x03, 0x11, 0x00, // id=3 (Cr)
        ]);
        // DHT DC id=0: cat 1 -> code '0', cat 2 -> code '10'
        jpeg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x15, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02,
        ]);
        // DHT AC id=0: EOB -> code '0'
        jpeg.extend_from_slice(&[
            0xFF, 0xC4, 0x00, 0x14, 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        // SOS in swapped order: id=1, id=3 (Cr), id=2 (Cb)
        jpeg.extend_from_slice(&[
            0xFF, 0xDA, 0x00, 0x0C, 0x03, 0x01, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x3F, 0x00,
        ]);

        let mut w = crate::wipe::BitWriter::new();
        // Block 1 (Y): +1 (cat 1, bit 1), EOB
        w.write_bits(0, 1);
        w.write_bits(1, 1);
        w.write_bits(0, 1);
        // Block 2 (Cr, id=3): +3 (cat 2, bits 11), EOB
        w.write_bits(0b10, 2);
        w.write_bits(0b11, 2);
        w.write_bits(0, 1);
        // Block 3 (Cb, id=2): -1 (cat 1, bit 0), EOB
        w.write_bits(0, 1);
        w.write_bits(0, 1);
        w.write_bits(0, 1);
        w.flush();
        jpeg.extend_from_slice(&w.bytes);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);

        let dct = extract_dct_coefficients(&jpeg).expect("reordered SOS must decode strictly");
        assert_eq!(dct.mcus[0].component_blocks[0][0].coeffs[0], 1); // Y
        assert_eq!(dct.mcus[0].component_blocks[1][0].coeffs[0], -1); // Cb (id=2)
        assert_eq!(dct.mcus[0].component_blocks[2][0].coeffs[0], 3); // Cr (id=3)
    }

    #[test]
    fn test_strict_dri_and_rstn_rejections() {
        let base = build_synthetic_baseline_jpeg(64, 64);
        let segs = crate::marker::parse_marker_stream_strict(&base).unwrap();
        let sos = segs.iter().find(|s| s.marker == MARKER_SOS).unwrap();

        // 1. Duplicate DRI
        let mut dup_dri = Vec::new();
        dup_dri.extend_from_slice(&base[..sos.offset]);
        dup_dri.extend_from_slice(&[0xFF, MARKER_DRI, 0x00, 0x04, 0x00, 0x04]);
        dup_dri.extend_from_slice(&[0xFF, MARKER_DRI, 0x00, 0x04, 0x00, 0x04]);
        dup_dri.extend_from_slice(&base[sos.offset..]);
        assert!(matches!(
            extract_dct_coefficients(&dup_dri),
            Err(DctError::InvalidDri(_))
        ));

        // 2. Invalid DRI payload length (3 bytes instead of 2)
        let mut bad_dri = Vec::new();
        bad_dri.extend_from_slice(&base[..sos.offset]);
        bad_dri.extend_from_slice(&[0xFF, MARKER_DRI, 0x00, 0x05, 0x00, 0x04, 0x00]);
        bad_dri.extend_from_slice(&base[sos.offset..]);
        assert!(matches!(
            extract_dct_coefficients(&bad_dri),
            Err(DctError::InvalidDri(_))
        ));

        // 3. DRI=1 with missing RST0 marker
        let mut missing_rst = Vec::new();
        missing_rst.extend_from_slice(&base[..sos.offset]);
        missing_rst.extend_from_slice(&[0xFF, MARKER_DRI, 0x00, 0x04, 0x00, 0x01]);
        missing_rst.extend_from_slice(&base[sos.offset..]);
        assert!(matches!(
            extract_dct_coefficients(&missing_rst),
            Err(DctError::CorruptBitstream { .. })
        ));

        // 4. Mid-scan RST0 when DRI == 0
        let mut mid_rst = base[..sos.offset + sos.length].to_vec();
        mid_rst.extend_from_slice(&[0xFF, 0xD0]);
        mid_rst.extend_from_slice(&base[sos.offset + sos.length..]);
        assert!(matches!(
            extract_dct_coefficients(&mid_rst),
            Err(DctError::CorruptBitstream { .. })
        ));

        // 5. consume_restart_marker rejects out-of-sequence RST1 when RST0 expected
        let mut reader = BitReader::new(&[0xFF, 0xD1]);
        assert!(matches!(
            reader.consume_restart_marker(0),
            Err(DctError::CorruptBitstream { .. })
        ));
    }

    #[test]
    fn test_strict_ac_overflow_zrl_zero_size_and_size_bounds() {
        let build_1mcu = |ac_syms: &[u8], scan_fn: &dyn Fn(&mut crate::wipe::BitWriter)| {
            let mut jpeg = Vec::new();
            jpeg.extend_from_slice(&[0xFF, 0xD8]);
            push_minimal_dqt(&mut jpeg);
            jpeg.extend_from_slice(&[
                0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x08, 0x00, 0x08, 0x01, 0x01, 0x11, 0x00,
            ]);
            jpeg.extend_from_slice(&[
                0xFF, 0xC4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]);
            let mut counts = [0u8; 16];
            counts[ac_syms.len() - 1] = ac_syms.len() as u8;
            let lp = (2 + 1 + 16 + ac_syms.len()) as u16;
            jpeg.extend_from_slice(&[0xFF, 0xC4, (lp >> 8) as u8, (lp & 0xFF) as u8, 0x10]);
            jpeg.extend_from_slice(&counts);
            jpeg.extend_from_slice(ac_syms);
            jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
            let mut w = crate::wipe::BitWriter::new();
            w.write_bits(0, 1); // DC = 0
            scan_fn(&mut w);
            w.flush();
            jpeg.extend_from_slice(&w.bytes);
            jpeg.extend_from_slice(&[0xFF, 0xD9]);
            jpeg
        };

        // 1. ZRL overflow (4 * ZRL -> k = 1 + 64 = 65 >= 64)
        let zrl_ov = build_1mcu(&[0xF0], &|w| {
            for _ in 0..4 {
                w.write_bits(0, 1);
            }
        });
        assert!(matches!(
            extract_dct_coefficients(&zrl_ov),
            Err(DctError::CorruptBitstream { .. })
        ));

        // 2. AC size == 0 with run > 0 (rs = 0x10)
        let zero_sz = build_1mcu(&[0x10], &|w| w.write_bits(0, 1));
        assert!(matches!(
            extract_dct_coefficients(&zero_sz),
            Err(DctError::CorruptBitstream { .. })
        ));

        // 3. AC size == 11 (> 10 for 8-bit baseline)
        let big_sz = build_1mcu(&[0x0B], &|w| {
            w.write_bits(0, 1);
            w.write_bits(0, 11);
        });
        assert!(matches!(
            extract_dct_coefficients(&big_sz),
            Err(DctError::CorruptBitstream { .. })
        ));

        // 4. AC index overflow with non-ZRL symbol (3 * ZRL -> k=49, then rs=0xF1 run=15 => k+run=64 >= 64)
        let ac_ov = build_1mcu(&[0xF0, 0xF1], &|w| {
            for _ in 0..3 {
                w.write_bits(0b00, 2); // ZRL -> k = 49
            }
            w.write_bits(0b01, 2); // rs = 0xF1 (run=15, size=1) -> 49 + 15 = 64 >= 64
        });
        assert!(matches!(
            extract_dct_coefficients(&ac_ov),
            Err(DctError::CorruptBitstream { .. })
        ));
    }

    #[test]
    fn test_encode_canonical_baseline_jpeg_idempotence() {
        let base = build_synthetic_baseline_jpeg(64, 64);
        let dct = extract_dct_coefficients(&base).unwrap();
        let c1 = crate::wipe::encode_canonical_baseline_jpeg(&base, &dct).unwrap();
        let dct1 = extract_dct_coefficients(&c1).unwrap();
        let c2 = crate::wipe::encode_canonical_baseline_jpeg(&c1, &dct1).unwrap();
        assert_eq!(c1, c2);
        assert_eq!(dct.mcus, dct1.mcus);
    }
}
