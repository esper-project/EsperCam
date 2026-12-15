//! Future placeholder for fMP4 video segment redaction behind `SegmentReencoder`.

use crate::error::RedactionError;
use crate::plan::{RedactionPlan, TileId};

/// Callback trait reserved for future platform-shell video re-encoding (ADR-005).
pub trait SegmentReencoder: Send + Sync {
    /// Re-encodes a 1-second fMP4 video fragment, applying blur to `blur_tiles`.
    ///
    /// Accepts the stream initialization segment (`ftyp` + `moov`) and the target media fragment
    /// (`moof` + `mdat`), and returns the new media fragment bytes.
    fn reencode(
        &self,
        init: Vec<u8>,
        fragment: Vec<u8>,
        blur_tiles: Vec<TileId>,
    ) -> Result<Vec<u8>, String>;
}

/// Future placeholder for video segment redaction.
///
/// Fails closed in `0.1.0` because editing/redaction is scoped to lossless JPEG photos only.
pub fn redact_video_segment(
    _source_mp4: &[u8],
    segment_index: u32,
    plan: &RedactionPlan,
    _reencoder: &dyn SegmentReencoder,
) -> Result<Vec<u8>, RedactionError> {
    if segment_index == 0 {
        return Err(RedactionError::InvalidSegmentIndex(0));
    }
    plan.validate()?;
    Err(RedactionError::UnsupportedMedia(
        "Video redaction is not implemented in this MVP release (photo JPEG redaction only)".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockReencoder;

    impl SegmentReencoder for MockReencoder {
        fn reencode(
            &self,
            _init: Vec<u8>,
            fragment: Vec<u8>,
            _blur_tiles: Vec<TileId>,
        ) -> Result<Vec<u8>, String> {
            Ok(fragment)
        }
    }

    #[test]
    fn test_video_redaction_placeholder_returns_unsupported_media() {
        let mut plan = RedactionPlan::new(1);
        plan.blurred_tiles.push(TileId::new(0, 0));
        let err = redact_video_segment(b"ftypmp42", 1, &plan, &MockReencoder).unwrap_err();
        assert!(matches!(err, RedactionError::UnsupportedMedia(_)));
    }
}
