//! Seed-tree puncturing, lossless JPEG MCU wipe, and future video redaction placeholder.
#![forbid(unsafe_code)]

pub mod error;
pub mod jpeg;
pub mod plan;
pub mod puncture;
pub mod video;

pub use error::RedactionError;
pub use jpeg::redact_jpeg_tiles;
pub use plan::{
    compute_tile_insets, expand_guard_band_tiles, AudioRedactionSlice, AudioSliceAction,
    PixelBoundingBox, RedactionPlan, TileGuardBandInsets, TileId,
};
pub use puncture::puncture_manifest_segment;
pub use video::{redact_video_segment, SegmentReencoder};

use esper_types::EsperManifest;

/// High-level entry point to apply redaction to an authenticated media file (JPEG photo in MVP).
pub fn apply_redaction(
    source_media: &[u8],
    plan: &RedactionPlan,
    _reencoder: Option<&dyn SegmentReencoder>,
) -> Result<(Vec<u8>, EsperManifest), RedactionError> {
    plan.validate()?;

    // Case 1: JPEG photo
    if source_media.starts_with(&[0xFF, 0xD8]) {
        return redact_jpeg_tiles(source_media, &plan.blurred_tiles);
    }

    // Case 2: Video/audio fMP4 redaction is deferred as a future placeholder in this MVP.
    Err(RedactionError::UnsupportedMedia(
        "Video redaction is not implemented in this MVP release (photo JPEG redaction only)".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plan_creation() {
        let plan = RedactionPlan::new(1);
        assert_eq!(plan.target_segment_index, 1);
        assert!(plan.blurred_tiles.is_empty());
    }
}
