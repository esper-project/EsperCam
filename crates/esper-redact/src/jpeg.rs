//! Lossless JPEG MCU wipe redaction end-to-end wrapper.

use crate::error::RedactionError;
use crate::plan::TileId;
use crate::puncture::puncture_manifest_segment;
use esper_crypto::{derive_all_salts, leaf_hash};
use esper_jumbf::{extract_jumbf_manifest, wrap_jumbf_manifest};
use esper_manifest::{deserialize_manifest, serialize_manifest};
use esper_types::EsperManifest;
use zeroize::Zeroizing;

/// Redacts selected tiles in a signed JPEG photo end-to-end:
/// 1. Extracts the JUMBF manifest and verifies unpunctured root seed.
/// 2. Computes pre-redaction `Leaf 1` hash over the stripped JPEG bytes.
/// 3. Performs lossless DCT MCU wiping over target tiles (`wipe_tiles_lossless`).
/// 4. Punctures the seed tree for Leaf 1 and the wiped tiles, recording pre-redaction hashes.
/// 5. Re-serializes the updated manifest and injects it into APP11 markers.
pub fn redact_jpeg_tiles(
    original_jpeg: &[u8],
    wiped_tiles: &[TileId],
) -> Result<(Vec<u8>, EsperManifest), RedactionError> {
    if wiped_tiles.is_empty() {
        return Err(RedactionError::InvalidParameters(
            "At least one tile must be specified for JPEG redaction".into(),
        ));
    }
    for tile in wiped_tiles {
        if tile.row >= 8 || tile.col >= 8 {
            return Err(RedactionError::InvalidTileCoordinates {
                row: tile.row,
                col: tile.col,
            });
        }
    }

    // 1. Extract manifest from APP11 segments
    let jumbf_data =
        esper_jpeg::extract_app11_jumbf(original_jpeg).map_err(RedactionError::App11)?;
    let manifest_cbor = extract_jumbf_manifest(&jumbf_data).map_err(RedactionError::Jumbf)?;
    let mut manifest = deserialize_manifest(&manifest_cbor).map_err(RedactionError::Manifest)?;

    // 2. Strip APP11 to obtain pre-redaction stripped media bytes
    let pre_redaction_stripped =
        esper_jpeg::strip_app11_markers(original_jpeg).map_err(RedactionError::App11)?;

    // Photos strictly have segment_index = 1
    let disc = manifest
        .segment_disclosures
        .iter()
        .find(|d| d.segment_index == 1)
        .ok_or(RedactionError::SegmentNotFound {
            index: 1,
            total: manifest.segment_disclosures.len(),
        })?;

    let seed = Zeroizing::new(
        disc.salt_disclosure
            .seed
            .ok_or(RedactionError::MissingSeed(1))?,
    );
    let salts = Zeroizing::new(derive_all_salts(&seed));
    let orig_leaf_1 = leaf_hash(&salts[1], &pre_redaction_stripped);

    // 3. Lossless MCU wipe in the DCT domain
    let tile_numbers: Vec<u8> = wiped_tiles.iter().map(|t| t.to_tile_number()).collect();
    let wiped_stripped = esper_jpeg::wipe_tiles_lossless(&pre_redaction_stripped, &tile_numbers)?;

    // 4. Puncture seed tree and rewrite manifest
    puncture_manifest_segment(&mut manifest, 1, orig_leaf_1, wiped_tiles, &[], None)?;

    // 5. Serialize new manifest into JUMBF and inject into APP11 markers
    let new_manifest_cbor = serialize_manifest(&manifest).map_err(RedactionError::Manifest)?;
    let new_jumbf = wrap_jumbf_manifest(&new_manifest_cbor);
    let redacted_jpeg = esper_jpeg::inject_app11_jumbf(&wiped_stripped, &new_jumbf, 1)
        .map_err(RedactionError::App11)?;

    Ok((redacted_jpeg, manifest))
}
