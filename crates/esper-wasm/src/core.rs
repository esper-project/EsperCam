//! Pure-Rust WebAssembly core helpers for browser verification, JPEG redaction,
//! and MCU-aligned 8x8 tile grid geometry.

#![forbid(unsafe_code)]

use esper_jpeg::{compute_disjoint_grid_mcus, parse_frame_header};
use esper_redact::{redact_jpeg_tiles, TileId};
use esper_verify::{verify_session, verify_session_with_app_ids};
use serde::Serialize;
use std::collections::BTreeSet;

/// Normalized `[0.0, 1.0]` and pixel rectangle of one tile in the 8x8 JPEG MCU grid.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct JpegTileRect {
    /// 1-based raster tile number (`1..=64`).
    pub tile: u8,
    /// Zero-based row (`0..8`).
    pub row: u8,
    /// Zero-based column (`0..8`).
    pub col: u8,
    pub norm_x0: f64,
    pub norm_y0: f64,
    pub norm_x1: f64,
    pub norm_y1: f64,
    pub px_x0: u32,
    pub px_y0: u32,
    pub px_x1: u32,
    pub px_y1: u32,
}

/// Exact MCU-aligned 8x8 tile grid metadata for a baseline JPEG image.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct JpegTileGrid {
    pub width: u32,
    pub height: u32,
    pub tiles: Vec<JpegTileRect>,
}

/// Verifies an `.mp4` or `.jpg` capture offline and returns a serialized `VerificationReport` JSON string.
pub fn verify_media_json(bytes: &[u8], allow_test_roots: bool) -> String {
    let report = verify_session(bytes, allow_test_roots);
    serde_json::to_string(&report)
        .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }).to_string())
}

/// Verifies an `.mp4` or `.jpg` capture offline with optional extra allowed Apple App Attest App IDs.
pub fn verify_media_json_with_app_ids(
    bytes: &[u8],
    allow_test_roots: bool,
    allowed_app_ids: &[String],
) -> String {
    let report = verify_session_with_app_ids(bytes, allow_test_roots, allowed_app_ids);
    serde_json::to_string(&report)
        .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }).to_string())
}

/// Losslessly wipes the specified 1-based tiles (`1..=64`) from a signed JPEG and punctures its manifest.
pub fn redact_jpeg_tiles_bytes(bytes: &[u8], tiles: &[u8]) -> Result<Vec<u8>, String> {
    if tiles.is_empty() {
        return Err("Select at least one tile to redact.".to_string());
    }

    let mut unique_ids = BTreeSet::new();
    for &tile_num in tiles {
        let tile_id = TileId::from_tile_number(tile_num).map_err(|e| e.to_string())?;
        unique_ids.insert(tile_id);
    }
    let tile_ids: Vec<TileId> = unique_ids.into_iter().collect();

    let (redacted_bytes, _manifest) =
        redact_jpeg_tiles(bytes, &tile_ids).map_err(|e| e.to_string())?;
    Ok(redacted_bytes)
}

/// Computes exact MCU-aligned tile rectangles (`1..=64`) for a baseline JPEG image.
pub fn compute_jpeg_tile_grid(bytes: &[u8]) -> Result<JpegTileGrid, String> {
    let header = parse_frame_header(bytes).map_err(|e| e.to_string())?;
    let bounds = compute_disjoint_grid_mcus(header.mcu_cols, header.mcu_rows);

    let w = header.width.max(1);
    let h = header.height.max(1);
    let tiles = bounds
        .into_iter()
        .map(|b| {
            let px_x0 = (b.mcu_x_range.0 * header.mcu_width).min(header.width);
            let px_x1 = (b.mcu_x_range.1 * header.mcu_width).min(header.width);
            let px_y0 = (b.mcu_y_range.0 * header.mcu_height).min(header.height);
            let px_y1 = (b.mcu_y_range.1 * header.mcu_height).min(header.height);
            JpegTileRect {
                tile: b.tile_index,
                row: b.row,
                col: b.col,
                norm_x0: px_x0 as f64 / w as f64,
                norm_y0: px_y0 as f64 / h as f64,
                norm_x1: px_x1 as f64 / w as f64,
                norm_y1: px_y1 as f64 / h as f64,
                px_x0,
                px_y0,
                px_x1,
                px_y1,
            }
        })
        .collect();

    Ok(JpegTileGrid {
        width: header.width,
        height: header.height,
        tiles,
    })
}

/// Maps a normalized `[0.0, 1.0]` drag rectangle to sorted 1-based tile indices (`1..=64`)
/// using the exact JPEG MCU tile boundaries when `jpeg_bytes` is non-empty, or uniform 8x8 fallback otherwise.
pub fn normalized_box_to_tiles(jpeg_bytes: &[u8], x0: f64, y0: f64, x1: f64, y1: f64) -> Vec<u8> {
    let min_x = x0.min(x1).clamp(0.0, 1.0);
    let max_x = x0.max(x1).clamp(0.0, 1.0);
    let min_y = y0.min(y1).clamp(0.0, 1.0);
    let max_y = y0.max(y1).clamp(0.0, 1.0);

    if max_x <= min_x || max_y <= min_y {
        return Vec::new();
    }

    if !jpeg_bytes.is_empty() {
        if let Ok(grid) = compute_jpeg_tile_grid(jpeg_bytes) {
            return grid
                .tiles
                .into_iter()
                .filter(|t| {
                    t.norm_x1 > min_x && t.norm_x0 < max_x && t.norm_y1 > min_y && t.norm_y0 < max_y
                })
                .map(|t| t.tile)
                .collect();
        }
    }

    let mut out = Vec::new();
    for r in 0..8u8 {
        let ty0 = r as f64 / 8.0;
        let ty1 = (r + 1) as f64 / 8.0;
        if ty1 <= min_y || ty0 >= max_y {
            continue;
        }
        for c in 0..8u8 {
            let tx0 = c as f64 / 8.0;
            let tx1 = (c + 1) as f64 / 8.0;
            if tx1 > min_x && tx0 < max_x {
                out.push(r * 8 + c + 1);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use esper_attest::build_test_tsa_token_mldsa65;
    use esper_crypto::EphemeralSigner;
    use esper_jpeg::{
        build_synthetic_baseline_jpeg, extract_tile_digests_from_jpeg, inject_app11_jumbf,
        strip_app11_markers,
    };
    use esper_jumbf::wrap_jumbf_manifest;
    use esper_l1::PhotoSegmentBuilder;
    use esper_l2::anchor::build_anchor;
    use esper_l2::chain::L2SessionEngine;
    use esper_l2::signer::MockHardwareSigner;
    use esper_manifest::serialize_manifest;
    use esper_types::{
        CanonicalCbor, EsperManifest, Leaf0Payload, CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_STANDARD,
        SPEC_VERSION_U8,
    };

    fn build_signed_fixture_jpeg() -> Vec<u8> {
        let raw_jpeg = build_synthetic_baseline_jpeg(128, 128);
        let stripped = strip_app11_markers(&raw_jpeg).unwrap();
        let scorecard = Leaf0Payload::default().to_cbor().unwrap();
        let tile_digests = extract_tile_digests_from_jpeg(&stripped).unwrap();

        let commitment = PhotoSegmentBuilder::new([0x42; 16])
            .with_segment_index(1)
            .with_scorecard(scorecard)
            .with_stripped_jpeg(&stripped)
            .with_tile_digests(tile_digests)
            .build()
            .unwrap();

        let signer = MockHardwareSigner::new_hybrid();
        let ephemeral = EphemeralSigner::generate();
        let header_root = esper_jpeg::compute_jpeg_header_root(&stripped).unwrap();
        let meta_hash = esper_crypto::compute_manifest_metadata_hash(&[0x11; 16], None).unwrap();
        let anchor = build_anchor(
            PROFILE_STANDARD,
            CRYPTO_SUITE_P256_SW_MLDSA,
            1_700_000_000_000,
            1,
            build_test_tsa_token_mldsa65(&[0xaa; 32], 1_700_000_000_000),
            ephemeral.pubkey(),
            header_root,
            meta_hash,
            &signer,
        )
        .unwrap();

        let mut engine = L2SessionEngine::new(anchor.clone(), ephemeral).unwrap();
        let record = engine
            .step_segment(&commitment.segment_root(), 0, true, Some(&signer))
            .unwrap();

        let manifest = EsperManifest {
            spec_version: SPEC_VERSION_U8,
            session_id: [0x11; 16],
            session_anchor: anchor,
            chain_records: vec![record],
            segment_disclosures: vec![commitment.disclosure],
            redacted_leaves: None,
            t_max_receipt: None,
            diagnostics: None,
        };

        let cbor = serialize_manifest(&manifest).unwrap();
        let jumbf = wrap_jumbf_manifest(&cbor);
        inject_app11_jumbf(&stripped, &jumbf, 1).unwrap()
    }

    #[test]
    fn test_verify_redact_and_tamper_roundtrip() {
        let signed = build_signed_fixture_jpeg();
        let initial: serde_json::Value =
            serde_json::from_str(&verify_media_json(&signed, true)).unwrap();
        assert_eq!(initial["authenticity_status"], "VERIFIED_EXACT");

        // Strict mode rejects mock root as expected.
        let strict: serde_json::Value =
            serde_json::from_str(&verify_media_json(&signed, false)).unwrap();
        assert_eq!(strict["authenticity_status"], "TAMPERED_INVALID");

        let tiles = normalized_box_to_tiles(&signed, 0.01, 0.01, 0.24, 0.24);
        assert_eq!(tiles, vec![1, 2, 9, 10]);

        let redacted = redact_jpeg_tiles_bytes(&signed, &tiles).unwrap();
        let redacted_report: serde_json::Value =
            serde_json::from_str(&verify_media_json(&redacted, true)).unwrap();
        assert_eq!(
            redacted_report["authenticity_status"],
            "VERIFIED_REDACTED_EXACT"
        );
        assert_eq!(
            redacted_report["redaction_map"][0]["redacted_tiles"],
            serde_json::json!([1, 2, 9, 10])
        );

        // Mutating an unredacted scan byte fails verification.
        let mut tampered = signed.clone();
        let len = tampered.len();
        tampered[len - 10] ^= 0x0F;
        let tampered_report: serde_json::Value =
            serde_json::from_str(&verify_media_json(&tampered, true)).unwrap();
        assert_eq!(tampered_report["authenticity_status"], "TAMPERED_INVALID");
    }

    #[test]
    fn test_grid_computation_and_error_cases() {
        let signed = build_signed_fixture_jpeg();
        let grid = compute_jpeg_tile_grid(&signed).unwrap();
        assert_eq!(grid.width, 128);
        assert_eq!(grid.height, 128);
        assert_eq!(grid.tiles.len(), 64);

        assert!(redact_jpeg_tiles_bytes(&signed, &[]).is_err());
        assert!(redact_jpeg_tiles_bytes(&signed, &[65]).is_err());
        assert!(normalized_box_to_tiles(&[], 0.5, 0.5, 0.5, 0.5).is_empty());
    }
}
