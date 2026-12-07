//! Seed-tree puncturing, audio mute, JPEG wipe, segment replacement (Milestone 4).
#![forbid(unsafe_code)]

pub mod audio;
pub mod error;
pub mod jpeg;
pub mod plan;
pub mod puncture;
pub mod video;

pub use audio::{
    canonical_beep_aac, canonical_silent_aac, mute_aac_units, mute_fragment_audio,
    redact_aac_units, redact_fragment_audio, redact_fragment_audio_for_track,
    CANONICAL_BEEP_AAC_MONO, CANONICAL_BEEP_AAC_MONO_44100, CANONICAL_BEEP_AAC_STEREO,
    CANONICAL_BEEP_AAC_STEREO_44100, CANONICAL_SILENT_AAC_MONO, CANONICAL_SILENT_AAC_STEREO,
};
pub use error::RedactionError;
pub use jpeg::redact_jpeg_tiles;
pub use plan::{
    compute_tile_insets, expand_guard_band_tiles, AudioRedactionSlice, AudioSliceAction,
    PixelBoundingBox, RedactionPlan, TileGuardBandInsets, TileId,
};
pub use puncture::puncture_manifest_segment;
pub use video::{redact_video_segment, SegmentReencoder};

use esper_bmff::{
    extract_esper_uuid, extract_fragment_audio_units, merge_reencoded_video_preserve_audio,
    parse_init_tracks, replace_esper_uuid, replace_segment, Fmp4Index,
};
use esper_crypto::{derive_all_salts, leaf_hash};
use esper_jumbf::{extract_jumbf_manifest, wrap_jumbf_manifest};
use esper_l1::{slice_aac, AacAccessUnit};
use esper_manifest::{deserialize_manifest, serialize_manifest};
use esper_types::EsperManifest;

/// High-level entry point to apply redaction to an authenticated media file (MP4 video or JPEG photo).
pub fn apply_redaction(
    source_media: &[u8],
    plan: &RedactionPlan,
    reencoder: Option<&dyn SegmentReencoder>,
) -> Result<(Vec<u8>, EsperManifest), RedactionError> {
    plan.validate()?;

    // Case 1: JPEG photo
    if source_media.starts_with(&[0xFF, 0xD8]) {
        return redact_jpeg_tiles(source_media, &plan.blurred_tiles);
    }

    // Case 2: fMP4 video
    let index = Fmp4Index::parse(source_media).map_err(RedactionError::Bmff)?;
    let seg_0_idx = (plan.target_segment_index - 1) as usize;
    if seg_0_idx >= index.segment_count() {
        return Err(RedactionError::SegmentNotFound {
            index: plan.target_segment_index,
            total: index.segment_count(),
        });
    }

    // 1. Extract manifest
    let jumbf_payload = match extract_esper_uuid(source_media).map_err(RedactionError::Bmff)? {
        Some(p) => p,
        None => {
            return Err(RedactionError::InvalidParameters(
                "No Esper manifest found in MP4".into(),
            ));
        }
    };
    let manifest_cbor = extract_jumbf_manifest(jumbf_payload).map_err(RedactionError::Jumbf)?;
    let mut manifest = deserialize_manifest(&manifest_cbor).map_err(RedactionError::Manifest)?;

    // 2. Compute pre-redaction Leaf 1 hash
    let orig_frag_bytes = index
        .segment_bytes(source_media, seg_0_idx)
        .ok_or_else(|| RedactionError::SegmentNotFound {
            index: plan.target_segment_index,
            total: index.segment_count(),
        })?;

    let total_disclosures = manifest.segment_disclosures.len();
    let disc = manifest
        .segment_disclosures
        .iter()
        .find(|d| d.segment_index == plan.target_segment_index as u64)
        .ok_or(RedactionError::SegmentNotFound {
            index: plan.target_segment_index,
            total: total_disclosures,
        })?;

    let seed = disc
        .salt_disclosure
        .seed
        .ok_or(RedactionError::MissingSeed(plan.target_segment_index))?;

    let salts = derive_all_salts(&seed);
    let orig_leaf_1 = leaf_hash(&salts[1], orig_frag_bytes);

    // 3. Process video re-encoding (preserving bit-exact audio AUs) and/or audio redaction
    let init_bytes = index
        .init_segment_bytes(source_media)
        .ok_or_else(|| {
            RedactionError::Bmff(esper_bmff::BmffError::MalformedFragment(
                "Invalid or out-of-bounds initialization segment range".into(),
            ))
        })?
        .to_vec();
    let init_info = parse_init_tracks(&init_bytes);
    let orig_aac_units: Vec<AacAccessUnit> =
        extract_fragment_audio_units(&init_bytes, orig_frag_bytes)
            .map_err(RedactionError::Bmff)?
            .into_iter()
            .map(|u| AacAccessUnit::new(u.pts_ms, u.data))
            .collect();
    let orig_audio_slices = slice_aac(&orig_aac_units);

    let mut new_frag = orig_frag_bytes.to_vec();
    if !plan.blurred_tiles.is_empty() {
        let r = reencoder.ok_or_else(|| {
            RedactionError::InvalidParameters(
                "SegmentReencoder is required when blurred_tiles are specified".into(),
            )
        })?;
        let reencoded = r
            .reencode(init_bytes.clone(), new_frag, plan.blurred_tiles.clone())
            .map_err(RedactionError::Reencode)?;
        new_frag = merge_reencoded_video_preserve_audio(&init_bytes, orig_frag_bytes, &reencoded)
            .map_err(RedactionError::Bmff)?;
    }

    let resolved_audio = plan.resolved_audio_slices();
    if !resolved_audio.is_empty() {
        new_frag = redact_fragment_audio_for_track(
            &new_frag,
            &resolved_audio,
            init_info.audio_timescale,
            init_info.audio_sample_rate,
            init_info.audio_channels,
            init_info.audio_track_id,
        )?;
    }

    // 4. Splice new fragment into fMP4
    let updated_mp4 =
        replace_segment(source_media, seg_0_idx, &new_frag).map_err(RedactionError::Bmff)?;

    // 5. Puncture manifest
    let redacted_audio_indices: Vec<u8> = resolved_audio.iter().map(|s| s.slice_index).collect();
    puncture_manifest_segment(
        &mut manifest,
        plan.target_segment_index as u64,
        orig_leaf_1,
        &plan.blurred_tiles,
        &redacted_audio_indices,
        Some(&orig_audio_slices),
    )?;

    // 6. Replace Esper UUID box in fMP4
    let new_manifest_cbor = serialize_manifest(&manifest).map_err(RedactionError::Manifest)?;
    let new_jumbf = wrap_jumbf_manifest(&new_manifest_cbor);
    let final_mp4 = replace_esper_uuid(&updated_mp4, &new_jumbf).map_err(RedactionError::Bmff)?;

    Ok((final_mp4, manifest))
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
