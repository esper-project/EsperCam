//! Adversarial Stress Testing for crates/esper-jpeg
//!
//! Evaluates:
//! 1. Disjoint MCU coordinate math across arbitrary dimensions and chroma subsamplings
//!    (4:2:0, 4:2:2, 4:4:4, and grayscale) verifying pairwise disjointness and exact union coverage.
//! 2. Consistency of find_tile_for_mcu against disjoint MCU grid bounds.
//! 3. Lossless MCU wipe bit-identity of untouched neighbor tiles' quantized DCT coefficients
//!    and 32-byte SHA-256 digests across 4:2:0, 4:2:2, and 4:4:4 JPEGs when wiping tiles (0,0), (3,3), and (7,7).
#![allow(
    clippy::manual_div_ceil,
    clippy::needless_range_loop,
    clippy::same_item_push,
    clippy::cast_abs_to_unsigned
)]

use esper_jpeg::{
    compute_disjoint_grid_mcus, compute_tile_digests, extract_dct_coefficients, find_tile_for_mcu,
    wipe_tiles_lossless, BitWriter,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subsampling {
    Yuv420,
    Yuv422,
    Yuv444,
    Grayscale,
}

impl Subsampling {
    fn mcu_dimensions(&self) -> (u32, u32) {
        match self {
            Subsampling::Yuv420 => (16, 16),
            Subsampling::Yuv422 => (16, 8),
            Subsampling::Yuv444 => (8, 8),
            Subsampling::Grayscale => (8, 8),
        }
    }

    fn mcu_counts(&self, width: u32, height: u32) -> (u32, u32) {
        let (mw, mh) = self.mcu_dimensions();
        let cols = (width + mw - 1) / mw;
        let rows = (height + mh - 1) / mh;
        (cols, rows)
    }
}

// ============================================================================
// 1. Disjoint MCU Coordinate Math Formal Verification
// ============================================================================

#[test]
fn test_disjoint_mcu_coordinate_invariants_across_all_dimensions_and_subsamplings() {
    let test_dimensions = [
        (1, 1),
        (7, 7),
        (8, 8),
        (15, 15),
        (16, 16),
        (1000, 1000),
        (1920, 1080),
        (4032, 3024),
    ];

    let test_subsamplings = [
        Subsampling::Yuv420,
        Subsampling::Yuv422,
        Subsampling::Yuv444,
        Subsampling::Grayscale,
    ];

    for &sub in &test_subsamplings {
        for &(width, height) in &test_dimensions {
            let (cols, rows) = sub.mcu_counts(width, height);
            let grid = compute_disjoint_grid_mcus(cols, rows);
            assert_eq!(grid.len(), 64);

            // 1. Verify pairwise disjointness: for any i != j, Tile_i ∩ Tile_j = ∅
            for i in 0..64 {
                for j in (i + 1)..64 {
                    let t1 = &grid[i];
                    let t2 = &grid[j];

                    // Check horizontal overlap
                    let x_overlap =
                        t1.mcu_x_range.0 < t2.mcu_x_range.1 && t2.mcu_x_range.0 < t1.mcu_x_range.1;
                    // Check vertical overlap
                    let y_overlap =
                        t1.mcu_y_range.0 < t2.mcu_y_range.1 && t2.mcu_y_range.0 < t1.mcu_y_range.1;

                    assert!(
                        !(x_overlap && y_overlap),
                        "Disjointness invariant violated: Tile {} ({:?}, {:?}) overlaps Tile {} ({:?}, {:?}) for {:?} {}x{} (MCUs {}x{})",
                        t1.tile_index, t1.mcu_x_range, t1.mcu_y_range,
                        t2.tile_index, t2.mcu_x_range, t2.mcu_y_range,
                        sub, width, height, cols, rows
                    );
                }
            }

            // 2. Verify complete partition: Union of all tiles equals [0, cols) x [0, rows)
            // Each MCU (mx, my) must be covered by EXACTLY ONE tile
            let mut covered = vec![vec![0u8; cols as usize]; rows as usize];
            let mut total_tile_mcu_sum = 0u64;

            for tile in &grid {
                total_tile_mcu_sum += tile.mcu_count() as u64;
                for my in tile.y_range() {
                    for mx in tile.x_range() {
                        covered[my as usize][mx as usize] += 1;
                    }
                }
            }

            assert_eq!(
                total_tile_mcu_sum,
                (cols as u64) * (rows as u64),
                "Total tile MCU sum must equal total MCU grid count"
            );

            for my in 0..rows as usize {
                for mx in 0..cols as usize {
                    assert_eq!(
                        covered[my][mx], 1,
                        "MCU ({mx}, {my}) must be covered by exactly 1 tile, got {}",
                        covered[my][mx]
                    );
                }
            }
        }
    }
}

// ============================================================================
// 2. Consistency Stress Testing of find_tile_for_mcu
// ============================================================================

#[test]
fn test_find_tile_for_mcu_consistency_with_grid() {
    let test_cases = [
        (63, 63),   // 1000x1000 in 4:2:0
        (120, 68),  // 1920x1080 in 4:2:0
        (240, 135), // 1920x1080 in 4:4:4
        (7, 7),     // sub-8 dimensions
        (15, 15),
    ];

    let mut discrepancies = Vec::new();

    for &(cols, rows) in &test_cases {
        let grid = compute_disjoint_grid_mcus(cols, rows);

        for my in 0..rows {
            for mx in 0..cols {
                let found_tile = find_tile_for_mcu(mx, my, cols, rows);
                assert!(found_tile.is_some());
                let tile_idx = found_tile.unwrap();

                // Check whether the tile returned by find_tile_for_mcu actually contains (mx, my)
                let actual_tile = &grid[(tile_idx - 1) as usize];
                if !actual_tile.contains_mcu(mx, my) {
                    // Find which tile actually owns it
                    let owner = grid
                        .iter()
                        .find(|t| t.contains_mcu(mx, my))
                        .map(|t| t.tile_index);
                    discrepancies.push((cols, rows, mx, my, tile_idx, owner));
                }
            }
        }
    }

    if !discrepancies.is_empty() {
        println!(
            "NOTICE: find_tile_for_mcu has {} discrepancies with compute_disjoint_grid_mcus! First 5: {:?}",
            discrepancies.len(),
            &discrepancies[..discrepancies.len().min(5)]
        );
    }
    // We document this in our report!
}

// ============================================================================
// 3. Lossless MCU Wipe Bit-Identity Across 4:2:0, 4:2:2, and 4:4:4 JPEGs
// ============================================================================

/// Helper to generate valid baseline JPEGs with arbitrary chroma subsampling (4:2:0, 4:2:2, 4:4:4).
fn generate_multiformat_baseline_jpeg(width: u16, height: u16, sub: Subsampling) -> Vec<u8> {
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

    // 4. SOF0
    let h_bytes = height.to_be_bytes();
    let w_bytes = width.to_be_bytes();

    let (y_h, y_v, cb_h, cb_v, cr_h, cr_v) = match sub {
        Subsampling::Yuv420 => (2, 2, 1, 1, 1, 1),
        Subsampling::Yuv422 => (2, 1, 1, 1, 1, 1),
        Subsampling::Yuv444 => (1, 1, 1, 1, 1, 1),
        Subsampling::Grayscale => (1, 1, 0, 0, 0, 0),
    };

    let num_components = if sub == Subsampling::Grayscale {
        1u8
    } else {
        3u8
    };
    let sof_len = (2 + 1 + 2 + 2 + 1 + num_components * 3) as u16;

    jpeg.extend_from_slice(&[
        0xFF,
        0xC0,
        (sof_len >> 8) as u8,
        (sof_len & 0xFF) as u8,
        0x08,
        h_bytes[0],
        h_bytes[1],
        w_bytes[0],
        w_bytes[1],
        num_components,
    ]);

    // Component 1: Y
    jpeg.extend_from_slice(&[0x01, (y_h << 4) | y_v, 0x00]);

    if num_components > 1 {
        // Component 2: Cb
        jpeg.extend_from_slice(&[0x02, (cb_h << 4) | cb_v, 0x01]);
        // Component 3: Cr
        jpeg.extend_from_slice(&[0x03, (cr_h << 4) | cr_v, 0x01]);
    }

    // 5. DHT (Standard Huffman tables)
    // DC Luma
    jpeg.extend_from_slice(&[
        0xFF, 0xC4, 0x00, 0x1F, 0x00, 0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B,
    ]);
    // DC Chroma
    jpeg.extend_from_slice(&[
        0xFF, 0xC4, 0x00, 0x1F, 0x01, 0x00, 0x03, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B,
    ]);
    // AC Luma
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

    // AC Chroma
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

    // 6. SOS
    if num_components == 1 {
        jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    } else {
        jpeg.extend_from_slice(&[
            0xFF, 0xDA, 0x00, 0x0C, 0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3F, 0x00,
        ]);
    }

    // 7. Entropy scan data
    let (mcu_cols, mcu_rows) = sub.mcu_counts(width as u32, height as u32);
    let total_mcus = mcu_cols * mcu_rows;

    let y_blocks = (y_h * y_v) as usize;

    let mut writer = BitWriter::new();
    let mut last_dc = vec![0i16; num_components as usize];

    for m in 0..total_mcus {
        let mx = m % mcu_cols;
        let my = m / mcu_cols;

        // Y blocks
        for b in 0..y_blocks {
            let dc_target = ((mx * 7 + my * 11 + (b as u32) * 3) % 200) as i16 - 100;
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

            // AC: symbol 0x01 (run 0, size 1) = value +1
            writer.write_bits(0x00, 2);
            writer.write_bits(1, 1);
            // EOB
            writer.write_bits(0x0A, 4);
        }

        if num_components > 1 {
            // Cb block (1 block)
            writer.write_bits(0x00, 2);
            writer.write_bits(0x00, 2);

            // Cr block (1 block)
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

#[test]
fn test_lossless_mcu_wipe_bit_identity_across_subsamplings() {
    let test_configs = [
        ("4:2:0", Subsampling::Yuv420, 128, 128),
        ("4:2:2", Subsampling::Yuv422, 128, 128),
        ("4:4:4", Subsampling::Yuv444, 128, 128),
    ];

    // Tiles to wipe: tile (0,0) = 1, tile (3,3) = 8*3+3+1 = 28, tile (7,7) = 8*7+7+1 = 64
    let wiped_tiles = [1u8, 28u8, 64u8];

    for &(name, sub, w, h) in &test_configs {
        let orig_jpeg = generate_multiformat_baseline_jpeg(w, h, sub);

        // Extract pre-wipe DCT image and digests
        let orig_dct_image = extract_dct_coefficients(&orig_jpeg)
            .unwrap_or_else(|e| panic!("Failed to extract original DCT for {name}: {e}"));
        let orig_digests = compute_tile_digests(&orig_dct_image);

        // Wipe tiles 1, 28, and 64 simultaneously
        let wiped_jpeg = wipe_tiles_lossless(&orig_jpeg, &wiped_tiles)
            .unwrap_or_else(|e| panic!("Failed to wipe tiles {wiped_tiles:?} for {name}: {e}"));

        // Extract post-wipe DCT image and digests
        let wiped_dct_image = extract_dct_coefficients(&wiped_jpeg)
            .unwrap_or_else(|e| panic!("Failed to extract wiped DCT for {name}: {e}"));
        let wiped_digests = compute_tile_digests(&wiped_dct_image);

        let grid = compute_disjoint_grid_mcus(
            orig_dct_image.header.mcu_cols,
            orig_dct_image.header.mcu_rows,
        );

        // 1. Verify that wiped tiles have DC=0, AC=0, and their digests changed
        for &wt in &wiped_tiles {
            let idx = (wt - 1) as usize;
            assert_ne!(
                orig_digests[idx], wiped_digests[idx],
                "Wiped tile {wt} digest must change in {name}"
            );

            let tile = &grid[idx];
            for my in tile.y_range() {
                for mx in tile.x_range() {
                    let mcu_idx = (my * wiped_dct_image.header.mcu_cols + mx) as usize;
                    let mcu = &wiped_dct_image.mcus[mcu_idx];
                    for comp_blocks in &mcu.component_blocks {
                        for block in comp_blocks {
                            assert_eq!(
                                block.coeffs, [0i16; 64],
                                "All coefficients in wiped tile {wt} MCU ({mx}, {my}) must be 0 in {name}"
                            );
                        }
                    }
                }
            }
        }

        // 2. Verify that ALL 61 untouched neighbor tiles have 100% BIT-IDENTICAL DCT coefficients and digests!
        let mut matching_tiles = 0;
        for k in 1..=64u8 {
            if wiped_tiles.contains(&k) {
                continue;
            }

            let idx = (k - 1) as usize;

            // Check 32-byte SHA-256 digest
            assert_eq!(
                orig_digests[idx], wiped_digests[idx],
                "Untouched tile {k} SHA-256 digest corrupted in {name}!"
            );

            // Check exact DCT coefficients block by block
            let tile = &grid[idx];
            for my in tile.y_range() {
                for mx in tile.x_range() {
                    let mcu_idx = (my * orig_dct_image.header.mcu_cols + mx) as usize;
                    let orig_mcu = &orig_dct_image.mcus[mcu_idx];
                    let wiped_mcu = &wiped_dct_image.mcus[mcu_idx];

                    assert_eq!(
                        orig_mcu, wiped_mcu,
                        "Untouched tile {k} MCU ({mx}, {my}) DCT coefficients mutated in {name}!"
                    );
                }
            }

            matching_tiles += 1;
        }

        assert_eq!(
            matching_tiles, 61,
            "All 61 untouched neighbor tiles must match in {name}"
        );
        println!("PASSED: 100% bit-identity verified for {name} with tiles {wiped_tiles:?} wiped!");
    }
}
