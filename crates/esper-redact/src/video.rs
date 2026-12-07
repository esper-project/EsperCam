//! Video segment replacement orchestration via SegmentReencoder and BMFF surgery (RED-04).

use crate::audio::redact_fragment_audio_for_track;
use crate::error::RedactionError;
use crate::plan::{RedactionPlan, TileId};
use esper_bmff::{
    merge_reencoded_video_preserve_audio, parse_init_tracks, replace_segment, Fmp4Index,
};

/// Callback trait for foreign platform shell video re-encoding (ADR-005).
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

/// Orchestrates video segment redaction:
/// 1. Extracts the target fragment (`moof` + `mdat`) and initialization segment.
/// 2. Invokes the `SegmentReencoder` to re-encode the video with blurred tiles.
/// 3. If audio slices are redacted, applies canonical silent or beep AAC access units to the fragment.
/// 4. Slices the new fragment back into the fMP4 file using `esper_bmff::replace_segment`.
///
/// Untouched fragments and all other bytes in the container remain 100% bit-identical.
pub fn redact_video_segment(
    source_mp4: &[u8],
    segment_index: u32,
    plan: &RedactionPlan,
    reencoder: &dyn SegmentReencoder,
) -> Result<Vec<u8>, RedactionError> {
    if segment_index == 0 {
        return Err(RedactionError::InvalidSegmentIndex(0));
    }

    let index = Fmp4Index::parse(source_mp4).map_err(RedactionError::Bmff)?;
    let seg_0_idx = (segment_index - 1) as usize;

    let total = index.segment_count();
    if seg_0_idx >= total {
        return Err(RedactionError::SegmentNotFound {
            index: segment_index,
            total,
        });
    }

    let init_bytes = index
        .init_segment_bytes(source_mp4)
        .ok_or_else(|| {
            RedactionError::Bmff(esper_bmff::BmffError::MalformedFragment(
                "Invalid or out-of-bounds initialization segment range".into(),
            ))
        })?
        .to_vec();
    let init_info = parse_init_tracks(&init_bytes);
    let fragment_bytes = index
        .segment_bytes(source_mp4, seg_0_idx)
        .ok_or(RedactionError::SegmentNotFound {
            index: segment_index,
            total,
        })?
        .to_vec();

    // 1. Re-encode video if blurred tiles are requested, preserving bit-exact original audio AUs
    let mut new_fragment = if !plan.blurred_tiles.is_empty() {
        let reencoded = reencoder
            .reencode(
                init_bytes.clone(),
                fragment_bytes.clone(),
                plan.blurred_tiles.clone(),
            )
            .map_err(RedactionError::Reencode)?;
        merge_reencoded_video_preserve_audio(&init_bytes, &fragment_bytes, &reencoded)
            .map_err(RedactionError::Bmff)?
    } else {
        fragment_bytes
    };

    // 2. Redact audio slices (Mute / Beep) if requested
    let resolved_audio = plan.resolved_audio_slices();
    if !resolved_audio.is_empty() {
        new_fragment = redact_fragment_audio_for_track(
            &new_fragment,
            &resolved_audio,
            init_info.audio_timescale,
            init_info.audio_sample_rate,
            init_info.audio_channels,
            init_info.audio_track_id,
        )?;
    }

    // 3. Splice fragment into fMP4 container
    let updated_mp4 =
        replace_segment(source_mp4, seg_0_idx, &new_fragment).map_err(RedactionError::Bmff)?;

    Ok(updated_mp4)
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
            // Mock re-encode: prepend 4 dummy bytes or keep same length
            let mut modified = fragment;
            if modified.len() >= 4 {
                modified[0] ^= 0x55;
            }
            Ok(modified)
        }
    }

    #[test]
    fn test_mock_reencode_dispatch() {
        let reencoder = MockReencoder;
        let init = vec![1, 2, 3];
        let frag = vec![0x10, 0x20, 0x30, 0x40];
        let out = reencoder
            .reencode(init, frag, vec![TileId::new(0, 0)])
            .unwrap();
        assert_eq!(out[0], 0x10 ^ 0x55);
    }
}
