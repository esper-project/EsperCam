//! Redaction plan model, validation, and 8-pixel guard-band calculation (RED-01).

use crate::error::RedactionError;
use std::collections::BTreeSet;

/// 2D tile coordinate in the 8x8 spatial grid (docs/format/cddl/esper-v1.cddl).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TileId {
    pub row: u8,
    pub col: u8,
}

impl TileId {
    pub fn new(row: u8, col: u8) -> Self {
        Self { row, col }
    }

    /// Converts (row, col) to 1-based tile index in 1..=64: `k = 8 * row + col + 1`.
    pub fn to_tile_number(&self) -> u8 {
        self.row * 8 + self.col + 1
    }

    /// Constructs TileId from 1-based tile index in 1..=64.
    pub fn from_tile_number(tile_number: u8) -> Result<Self, RedactionError> {
        if !(1..=64).contains(&tile_number) {
            return Err(RedactionError::InvalidTileIndex(tile_number));
        }
        let idx = tile_number - 1;
        Ok(Self {
            row: idx / 8,
            col: idx % 8,
        })
    }

    /// Converts to 0-based tile index in 0..64.
    pub fn to_tile_index(&self) -> usize {
        (self.row * 8 + self.col) as usize
    }

    /// Converts to Merkle leaf index in 2..=65.
    pub fn to_leaf_index(&self) -> u8 {
        self.to_tile_number() + 1
    }
}

/// A bounding box in continuous pixel coordinates [x0, y0, x1, y1].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PixelBoundingBox {
    pub x0: f64,
    pub y0: f64,
    pub x1: f64,
    pub y1: f64,
}

/// Action to apply to a 50 ms audio slice during redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AudioSliceAction {
    /// Replace audio access units in this slice with canonical silent AAC-LC frames.
    Mute,
    /// Replace audio access units in this slice with canonical phase-continuous beep AAC-LC frames.
    Beep,
}

/// Per-slice audio redaction directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AudioRedactionSlice {
    pub slice_index: u8,
    pub action: AudioSliceAction,
}

/// Redaction plan targeting a specific segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionPlan {
    pub target_segment_index: u32,
    pub blurred_tiles: Vec<TileId>,
    pub muted_audio_slices: Vec<u8>,
    pub audio_slice_actions: Vec<AudioRedactionSlice>,
    pub apply_8px_guard_band: bool,
}

impl RedactionPlan {
    pub fn new(target_segment_index: u32) -> Self {
        Self {
            target_segment_index,
            blurred_tiles: Vec::new(),
            muted_audio_slices: Vec::new(),
            audio_slice_actions: Vec::new(),
            apply_8px_guard_band: false,
        }
    }

    /// Resolves the effective list of audio slice actions, combining explicit
    /// `audio_slice_actions` with legacy `muted_audio_slices` (defaulting to `Mute`).
    pub fn resolved_audio_slices(&self) -> Vec<AudioRedactionSlice> {
        let mut by_index = std::collections::BTreeMap::<u8, AudioSliceAction>::new();
        for &idx in &self.muted_audio_slices {
            by_index.insert(idx, AudioSliceAction::Mute);
        }
        for entry in &self.audio_slice_actions {
            by_index.insert(entry.slice_index, entry.action);
        }
        by_index
            .into_iter()
            .map(|(slice_index, action)| AudioRedactionSlice {
                slice_index,
                action,
            })
            .collect()
    }

    /// Validates the redaction plan invariants.
    pub fn validate(&self) -> Result<(), RedactionError> {
        if self.target_segment_index == 0 {
            return Err(RedactionError::InvalidSegmentIndex(0));
        }

        for tile in &self.blurred_tiles {
            if tile.row >= 8 || tile.col >= 8 {
                return Err(RedactionError::InvalidTileCoordinates {
                    row: tile.row,
                    col: tile.col,
                });
            }
        }

        for &slice in &self.muted_audio_slices {
            if slice >= 20 {
                return Err(RedactionError::InvalidAudioSlice(slice));
            }
        }

        for entry in &self.audio_slice_actions {
            if entry.slice_index >= 20 {
                return Err(RedactionError::InvalidAudioSlice(entry.slice_index));
            }
        }

        Ok(())
    }
}

/// Guard-band insets for a tile along its 4 edges (top, bottom, left, right).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TileGuardBandInsets {
    pub top: u32,
    pub bottom: u32,
    pub left: u32,
    pub right: u32,
}

/// Computes the 8-pixel blur insets for `tile` given the entire set of redacted tiles.
///
/// Edges bordering an unredacted neighbor require an 8-pixel inset to prevent
/// deblocking and motion vector filter bleeding into the untouched neighbor.
/// Edges bordering another redacted tile or outer image edges require no inset (0 px).
pub fn compute_tile_insets(tile: TileId, all_redacted_tiles: &[TileId]) -> TileGuardBandInsets {
    let is_redacted = |r: i8, c: i8| -> bool {
        if !(0..8).contains(&r) || !(0..8).contains(&c) {
            return true; // outer boundary
        }
        let check = TileId::new(r as u8, c as u8);
        all_redacted_tiles.contains(&check)
    };

    TileGuardBandInsets {
        top: if is_redacted(tile.row as i8 - 1, tile.col as i8) {
            0
        } else {
            8
        },
        bottom: if is_redacted(tile.row as i8 + 1, tile.col as i8) {
            0
        } else {
            8
        },
        left: if is_redacted(tile.row as i8, tile.col as i8 - 1) {
            0
        } else {
            8
        },
        right: if is_redacted(tile.row as i8, tile.col as i8 + 1) {
            0
        } else {
            8
        },
    }
}

/// Auto-expands the set of redacted tiles when target bounding box falls within 8 pixels
/// of an unredacted neighbor's boundary (RED-01; docs/format/cddl/esper-v1.cddl).
pub fn expand_guard_band_tiles(
    tiles: &[TileId],
    width: u32,
    height: u32,
    bbox: Option<&PixelBoundingBox>,
) -> Vec<TileId> {
    let mut result_set = BTreeSet::new();
    for &t in tiles {
        result_set.insert(t);
    }

    if let Some(box_coords) = bbox {
        let tile_w = width as f64 / 8.0;
        let tile_h = height as f64 / 8.0;
        let guard_band = 8.0;

        for &t in tiles {
            let t_x0 = t.col as f64 * tile_w;
            let t_x1 = (t.col + 1) as f64 * tile_w;
            let t_y0 = t.row as f64 * tile_h;
            let t_y1 = (t.row + 1) as f64 * tile_h;

            // Left boundary check
            if t.col > 0 && (box_coords.x0 - t_x0).abs() < guard_band {
                result_set.insert(TileId::new(t.row, t.col - 1));
            }
            // Right boundary check
            if t.col < 7 && (t_x1 - box_coords.x1).abs() < guard_band {
                result_set.insert(TileId::new(t.row, t.col + 1));
            }
            // Top boundary check
            if t.row > 0 && (box_coords.y0 - t_y0).abs() < guard_band {
                result_set.insert(TileId::new(t.row - 1, t.col));
            }
            // Bottom boundary check
            if t.row < 7 && (t_y1 - box_coords.y1).abs() < guard_band {
                result_set.insert(TileId::new(t.row + 1, t.col));
            }
        }
    }

    result_set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tile_id_conversions() {
        let t1 = TileId::new(0, 0);
        assert_eq!(t1.to_tile_number(), 1);
        assert_eq!(t1.to_tile_index(), 0);
        assert_eq!(t1.to_leaf_index(), 2);

        let t64 = TileId::new(7, 7);
        assert_eq!(t64.to_tile_number(), 64);
        assert_eq!(t64.to_tile_index(), 63);
        assert_eq!(t64.to_leaf_index(), 65);

        assert_eq!(TileId::from_tile_number(1).unwrap(), t1);
        assert_eq!(TileId::from_tile_number(64).unwrap(), t64);
        assert!(TileId::from_tile_number(0).is_err());
        assert!(TileId::from_tile_number(65).is_err());
    }

    #[test]
    fn test_plan_validation() {
        let mut plan = RedactionPlan::new(1);
        plan.blurred_tiles.push(TileId::new(0, 0));
        plan.muted_audio_slices.push(0);
        plan.muted_audio_slices.push(19);
        assert!(plan.validate().is_ok());

        // Segment 0 invalid (1-based!)
        plan.target_segment_index = 0;
        assert!(plan.validate().is_err());
        plan.target_segment_index = 1;

        // Tile coords > 7
        plan.blurred_tiles.push(TileId::new(8, 0));
        assert!(plan.validate().is_err());
        plan.blurred_tiles.pop();

        // Audio slice >= 20
        plan.muted_audio_slices.push(20);
        assert!(plan.validate().is_err());
    }

    #[test]
    fn test_guard_band_neighbor_expansion() {
        // 1920x1080 frame -> tile width = 240, tile height = 135
        let tile = TileId::new(2, 2); // x in [480, 720), y in [270, 405)
        let tiles = vec![tile];

        // Case 1: bounding box well inside tile -> no expansion
        let bbox_inside = PixelBoundingBox {
            x0: 500.0,
            y0: 290.0,
            x1: 700.0,
            y1: 390.0,
        };
        let expanded = expand_guard_band_tiles(&tiles, 1920, 1080, Some(&bbox_inside));
        assert_eq!(expanded, vec![tile]);

        // Case 2: bounding box close to left edge (x0 = 482 -> distance 2 < 8)
        let bbox_close_left = PixelBoundingBox {
            x0: 482.0,
            y0: 290.0,
            x1: 700.0,
            y1: 390.0,
        };
        let expanded = expand_guard_band_tiles(&tiles, 1920, 1080, Some(&bbox_close_left));
        assert_eq!(expanded.len(), 2);
        assert!(expanded.contains(&TileId::new(2, 1)));
    }

    #[test]
    fn test_compute_tile_insets() {
        let t = TileId::new(2, 2);
        // Only t is redacted -> all 4 edges border unredacted neighbors
        let insets = compute_tile_insets(t, &[t]);
        assert_eq!(
            insets,
            TileGuardBandInsets {
                top: 8,
                bottom: 8,
                left: 8,
                right: 8
            }
        );

        // If neighbor to the right (2, 3) is also redacted
        let insets2 = compute_tile_insets(t, &[t, TileId::new(2, 3)]);
        assert_eq!(insets2.right, 0);
        assert_eq!(insets2.left, 8);
    }
}
