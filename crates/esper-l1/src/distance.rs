//! Tile distance tolerance check (see docs/adr/ADR-005-media-codec-platform-shell-callback-traits.md).
//!
//! Video tile verification compares disclosed pre-encode digests against decoded frames
//! using dual per-plane thresholds (tau_y, tau_c) and an L1 norm threshold across all 24 cells.

use crate::error::TileDistanceError;

/// Default luma cell difference threshold (quantization steps).
pub const DEFAULT_TAU_Y: u8 = 3;

/// Default chroma cell difference threshold (quantization steps).
pub const DEFAULT_TAU_C: u8 = 4;

/// Default total L1 difference threshold across all 24 cells: 24 * 1.5 = 36.
pub const DEFAULT_TAU_L1_X24: u32 = 36;

/// Detailed summary report of distances between two 24-byte tile digests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileDistanceReport {
    pub max_luma_diff: u8,
    pub max_chroma_diff: u8,
    pub total_l1: u32,
    pub diffs: [u8; 24],
}

/// Computes the exact distance report between original and decoded tile digests.
pub fn compute_tile_distance(d_orig: &[u8; 24], d_decoded: &[u8; 24]) -> TileDistanceReport {
    let mut diffs = [0u8; 24];
    let mut max_luma = 0u8;
    let mut max_chroma = 0u8;
    let mut total_l1 = 0u32;

    for j in 0..16 {
        let diff = d_orig[j].abs_diff(d_decoded[j]);
        diffs[j] = diff;
        if diff > max_luma {
            max_luma = diff;
        }
        total_l1 += diff as u32;
    }

    for j in 16..24 {
        let diff = d_orig[j].abs_diff(d_decoded[j]);
        diffs[j] = diff;
        if diff > max_chroma {
            max_chroma = diff;
        }
        total_l1 += diff as u32;
    }

    TileDistanceReport {
        max_luma_diff: max_luma,
        max_chroma_diff: max_chroma,
        total_l1,
        diffs,
    }
}

/// Checks that the distance between `d_orig` and `d_decoded` falls within default tolerances:
/// `tau_y = 3`, `tau_c = 4`, `tau_l1_x24 = 36`.
pub fn check_tile_distance_default(
    d_orig: &[u8; 24],
    d_decoded: &[u8; 24],
) -> Result<(), TileDistanceError> {
    check_tile_distance(
        d_orig,
        d_decoded,
        DEFAULT_TAU_Y,
        DEFAULT_TAU_C,
        DEFAULT_TAU_L1_X24,
    )
}

/// Checks that the distance between `d_orig` and `d_decoded` satisfies:
/// - for `j in 0..16`: `|d_orig[j] - d_decoded[j]| <= tau_y`
/// - for `j in 16..24`: `|d_orig[j] - d_decoded[j]| <= tau_c`
/// - `sum_{j=0..23} |d_orig[j] - d_decoded[j]| <= tau_l1_x24`
pub fn check_tile_distance(
    d_orig: &[u8; 24],
    d_decoded: &[u8; 24],
    tau_y: u8,
    tau_c: u8,
    tau_l1_x24: u32,
) -> Result<(), TileDistanceError> {
    let mut total_l1 = 0u32;

    for j in 0..16 {
        let diff = d_orig[j].abs_diff(d_decoded[j]);
        if diff > tau_y {
            return Err(TileDistanceError::LumaThresholdExceeded {
                cell_index: j,
                diff,
                max_allowed: tau_y,
            });
        }
        total_l1 += diff as u32;
    }

    for j in 16..24 {
        let diff = d_orig[j].abs_diff(d_decoded[j]);
        if diff > tau_c {
            return Err(TileDistanceError::ChromaThresholdExceeded {
                cell_index: j,
                diff,
                max_allowed: tau_c,
            });
        }
        total_l1 += diff as u32;
    }

    if total_l1 > tau_l1_x24 {
        return Err(TileDistanceError::TotalL1Exceeded {
            total_l1,
            max_allowed: tau_l1_x24,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_match() {
        let d = [20u8; 24];
        assert_eq!(check_tile_distance_default(&d, &d), Ok(()));
        let report = compute_tile_distance(&d, &d);
        assert_eq!(report.max_luma_diff, 0);
        assert_eq!(report.max_chroma_diff, 0);
        assert_eq!(report.total_l1, 0);
    }

    #[test]
    fn test_luma_threshold_edges() {
        let d_orig = [20u8; 24];
        let mut d_dec = [20u8; 24];

        // tau_y = 3
        // diff = +1
        d_dec[0] = 21;
        assert_eq!(check_tile_distance_default(&d_orig, &d_dec), Ok(()));

        // diff = -1
        d_dec[0] = 19;
        assert_eq!(check_tile_distance_default(&d_orig, &d_dec), Ok(()));

        // diff = +3 (edge tau_y)
        d_dec[0] = 23;
        assert_eq!(check_tile_distance_default(&d_orig, &d_dec), Ok(()));

        // diff = -3 (edge tau_y)
        d_dec[0] = 17;
        assert_eq!(check_tile_distance_default(&d_orig, &d_dec), Ok(()));

        // diff = +4 (tau_y + 1 -> fail)
        d_dec[0] = 24;
        assert_eq!(
            check_tile_distance_default(&d_orig, &d_dec),
            Err(TileDistanceError::LumaThresholdExceeded {
                cell_index: 0,
                diff: 4,
                max_allowed: 3,
            })
        );

        // diff = -4 (tau_y + 1 -> fail)
        d_dec[0] = 16;
        assert_eq!(
            check_tile_distance_default(&d_orig, &d_dec),
            Err(TileDistanceError::LumaThresholdExceeded {
                cell_index: 0,
                diff: 4,
                max_allowed: 3,
            })
        );
    }

    #[test]
    fn test_chroma_threshold_edges() {
        let d_orig = [20u8; 24];
        let mut d_dec = [20u8; 24];

        // tau_c = 4
        // cell 16 (first Cb)
        // diff = +4 (edge tau_c)
        d_dec[16] = 24;
        assert_eq!(check_tile_distance_default(&d_orig, &d_dec), Ok(()));

        // diff = -4 (edge tau_c)
        d_dec[16] = 16;
        assert_eq!(check_tile_distance_default(&d_orig, &d_dec), Ok(()));

        // diff = +5 (tau_c + 1 -> fail)
        d_dec[16] = 25;
        assert_eq!(
            check_tile_distance_default(&d_orig, &d_dec),
            Err(TileDistanceError::ChromaThresholdExceeded {
                cell_index: 16,
                diff: 5,
                max_allowed: 4,
            })
        );

        // cell 23 (last Cr)
        d_dec[16] = 20; // reset
        d_dec[23] = 25;
        assert_eq!(
            check_tile_distance_default(&d_orig, &d_dec),
            Err(TileDistanceError::ChromaThresholdExceeded {
                cell_index: 23,
                diff: 5,
                max_allowed: 4,
            })
        );
    }

    #[test]
    fn test_total_l1_threshold_edges() {
        let d_orig = [20u8; 24];
        let mut d_dec = [20u8; 24];

        // tau_l1_x24 = 36
        // Set 12 cells to diff = 3 -> total = 36 (at threshold)
        for item in d_dec.iter_mut().take(12) {
            *item = 23;
        }
        assert_eq!(check_tile_distance_default(&d_orig, &d_dec), Ok(()));
        let rep = compute_tile_distance(&d_orig, &d_dec);
        assert_eq!(rep.total_l1, 36);

        // Set one more cell to diff = 1 -> total = 37 (threshold + 1 -> fail)
        d_dec[12] = 21;
        assert_eq!(
            check_tile_distance_default(&d_orig, &d_dec),
            Err(TileDistanceError::TotalL1Exceeded {
                total_l1: 37,
                max_allowed: 36,
            })
        );

        // All 24 cells with diff = 1 -> total = 24 <= 36 -> Ok
        let d_dec2 = [21u8; 24];
        assert_eq!(check_tile_distance_default(&d_orig, &d_dec2), Ok(()));
    }
}
