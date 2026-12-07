//! Disjoint MCU Coordinate Math for 8x8 Grid Partitioning (ITU-T T.81; L1-05, JPG-02, F-17).
//!
//! Partitions the JPEG image strictly in MCU coordinates rather than pixel space to guarantee
//! zero boundary overlap across tiles during lossless DCT MCU wiping.

use std::ops::Range;

/// Represents the half-open MCU bounding rectangle for an 8x8 grid tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TileMcuBounds {
    /// 1-based tile index in raster order: 1..=64.
    pub tile_index: u8,
    /// Row index in [0..7].
    pub row: u8,
    /// Column index in [0..7].
    pub col: u8,
    /// Half-open horizontal MCU coordinate range [x_start, x_end).
    pub mcu_x_range: (u32, u32),
    /// Half-open vertical MCU coordinate range [y_start, y_end).
    pub mcu_y_range: (u32, u32),
}

impl TileMcuBounds {
    /// Total number of MCUs owned by this tile: (x_end - x_start) * (y_end - y_start).
    pub fn mcu_count(&self) -> u32 {
        let (x0, x1) = self.mcu_x_range;
        let (y0, y1) = self.mcu_y_range;
        (x1.saturating_sub(x0)) * (y1.saturating_sub(y0))
    }

    /// Whether a given MCU coordinate (mx, my) falls strictly within this tile's boundaries.
    pub fn contains_mcu(&self, mx: u32, my: u32) -> bool {
        let (x0, x1) = self.mcu_x_range;
        let (y0, y1) = self.mcu_y_range;
        mx >= x0 && mx < x1 && my >= y0 && my < y1
    }

    /// X coordinate range as a standard Rust `Range<u32>`.
    pub fn x_range(&self) -> Range<u32> {
        self.mcu_x_range.0..self.mcu_x_range.1
    }

    /// Y coordinate range as a standard Rust `Range<u32>`.
    pub fn y_range(&self) -> Range<u32> {
        self.mcu_y_range.0..self.mcu_y_range.1
    }
}

/// Compute the disjoint MCU bounds for all 64 tiles given total MCU dimensions (mcu_cols, mcu_rows).
///
/// Mathematical Invariants:
/// - x_range for col c: [floor(c * Mx / 8), floor((c + 1) * Mx / 8))
/// - y_range for row r: [floor(r * My / 8), floor((r + 1) * My / 8))
/// - Zero intersection across distinct tiles: for any (r1, c1) != (r2, c2), intersection is empty.
/// - Complete partition: union of all 64 tiles covers [0, Mx) x [0, My).
pub fn compute_disjoint_grid_mcus(mcu_cols: u32, mcu_rows: u32) -> [TileMcuBounds; 64] {
    std::array::from_fn(|idx| {
        let r = (idx / 8) as u8;
        let c = (idx % 8) as u8;
        let y_start = (r as u32 * mcu_rows) / 8;
        let y_end = ((r as u32 + 1) * mcu_rows) / 8;
        let x_start = (c as u32 * mcu_cols) / 8;
        let x_end = ((c as u32 + 1) * mcu_cols) / 8;

        TileMcuBounds {
            tile_index: idx as u8 + 1, // 1-based index 1..64
            row: r,
            col: c,
            mcu_x_range: (x_start, x_end),
            mcu_y_range: (y_start, y_end),
        }
    })
}

/// Given an MCU coordinate (mx, my), find which tile index (1..=64) owns it.
pub fn find_tile_for_mcu(mx: u32, my: u32, mcu_cols: u32, mcu_rows: u32) -> Option<u8> {
    if mx >= mcu_cols || my >= mcu_rows {
        return None;
    }

    let c = (0..8u8).find(|&col| {
        let x0 = (col as u32 * mcu_cols) / 8;
        let x1 = ((col as u32 + 1) * mcu_cols) / 8;
        mx >= x0 && mx < x1
    })?;

    let r = (0..8u8).find(|&row| {
        let y0 = (row as u32 * mcu_rows) / 8;
        let y1 = ((row as u32 + 1) * mcu_rows) / 8;
        my >= y0 && my < y1
    })?;

    Some(r * 8 + c + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_disjoint_mcu_partition_invariants() {
        // Test multiple arbitrary image MCU dimensions, including odd and non-multiple-of-8
        let test_dimensions = [
            (63, 63),   // 1000x1000 in 4:2:0
            (120, 68),  // 1920x1080 in 4:2:0 (120 cols, 68 rows)
            (240, 135), // 1920x1080 in 4:4:4
            (4, 4),     // Small image 64x64 in 4:2:0
            (7, 11),    // Prime dimensions
            (1, 1),     // Minimal 1 MCU image
        ];

        for (cols, rows) in test_dimensions {
            let grid = compute_disjoint_grid_mcus(cols, rows);
            assert_eq!(grid.len(), 64);

            // 1. Verify coverage of every single MCU in [0, cols) x [0, rows)
            let mut covered = vec![vec![0u8; cols as usize]; rows as usize];
            let mut total_mcu_count = 0u32;

            for tile in &grid {
                total_mcu_count += tile.mcu_count();
                for y in tile.y_range() {
                    for x in tile.x_range() {
                        covered[y as usize][x as usize] += 1;
                    }
                }
            }

            assert_eq!(
                total_mcu_count,
                cols * rows,
                "Total tile MCU sum must equal image MCU count for ({cols}, {rows})"
            );

            // 2. Verify zero overlap: every MCU covered exactly once
            for y in 0..rows as usize {
                for x in 0..cols as usize {
                    assert_eq!(
                        covered[y][x], 1,
                        "MCU ({x}, {y}) must be owned by exactly 1 tile for ({cols}, {rows}), got {}",
                        covered[y][x]
                    );
                }
            }
        }
    }

    #[test]
    fn test_tile_boundaries_420_1000x1000() {
        // 1000x1000 in 4:2:0 has 63x63 MCUs
        let grid = compute_disjoint_grid_mcus(63, 63);

        // Col 0: floor(0*63/8) = 0 .. floor(1*63/8) = 7 -> [0, 7) (7 MCUs)
        assert_eq!(grid[0].mcu_x_range, (0, 7));
        // Col 1: floor(1*63/8) = 7 .. floor(2*63/8) = 15 -> [7, 15) (8 MCUs)
        assert_eq!(grid[1].mcu_x_range, (7, 15));
        // Col 7: floor(7*63/8) = 55 .. floor(8*63/8) = 63 -> [55, 63) (8 MCUs)
        assert_eq!(grid[7].mcu_x_range, (55, 63));

        // Start of Col 1 matches exactly End of Col 0
        assert_eq!(grid[0].mcu_x_range.1, grid[1].mcu_x_range.0);
    }
}
