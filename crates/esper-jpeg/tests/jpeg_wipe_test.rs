use esper_jpeg::{
    build_synthetic_baseline_jpeg, extract_app11_jumbf, extract_tile_digests_from_jpeg,
    inject_app11_jumbf, strip_app11_markers, wipe_tiles_lossless,
};

#[test]
fn test_jpeg_dct_extraction_and_wipe_invariance() {
    // Generate a 128x128 synthetic JPEG (8x8 MCUs = 64 MCUs, exactly 1 MCU per tile)
    let orig_jpeg = build_synthetic_baseline_jpeg(128, 128);

    // 1. Extract baseline tile digests
    let orig_digests = extract_tile_digests_from_jpeg(&orig_jpeg)
        .expect("Failed to extract tile digests from original JPEG");

    // All 64 digests must be non-zero and non-empty
    for (k, d) in orig_digests.iter().enumerate() {
        assert_ne!(*d, [0u8; 32], "Tile {} digest must be populated", k + 1);
    }

    // 2. Perform lossless MCU wipe on Tile 10 (row 1, col 1)
    let wiped_tile = 10u8;
    let wiped_jpeg =
        wipe_tiles_lossless(&orig_jpeg, &[wiped_tile]).expect("Failed to wipe tile 10");

    // 3. Extract tile digests from wiped JPEG
    let wiped_digests = extract_tile_digests_from_jpeg(&wiped_jpeg)
        .expect("Failed to extract tile digests from wiped JPEG");

    // 4. Verify JPEG MCU wipe invariants:
    // a) The wiped tile (index 10) must change digest
    assert_ne!(
        orig_digests[(wiped_tile - 1) as usize],
        wiped_digests[(wiped_tile - 1) as usize],
        "Wiped tile 10 digest must be modified"
    );

    // b) ALL 63 untouched neighbor tiles MUST remain 100% bit-identical!
    let mut matching_neighbors = 0;
    for k in 0..64 {
        if (k + 1) as u8 != wiped_tile {
            assert_eq!(
                orig_digests[k],
                wiped_digests[k],
                "Neighbor tile {} digest corrupted by wipe of tile {}!",
                k + 1,
                wiped_tile
            );
            matching_neighbors += 1;
        }
    }
    assert_eq!(
        matching_neighbors, 63,
        "All 63 neighbor tiles must match bit-identically"
    );
}

#[test]
fn test_app11_jumbf_manifest_injection_and_strip_roundtrip() {
    let orig_jpeg = build_synthetic_baseline_jpeg(64, 64);
    let fake_jumbf = b"JUMBF_MANIFEST_BOX_DATA_1234567890";

    // Inject APP11
    let signed_jpeg =
        inject_app11_jumbf(&orig_jpeg, fake_jumbf, 1).expect("Failed to inject APP11 JUMBF");

    // Verify JUMBF can be extracted intact
    let extracted_jumbf = extract_app11_jumbf(&signed_jpeg).expect("Failed to extract APP11 JUMBF");
    assert_eq!(extracted_jumbf, fake_jumbf);

    // Verify stripping leaves raw JPEG bytes
    let stripped = strip_app11_markers(&signed_jpeg).expect("Failed to strip APP11 markers");
    assert_eq!(stripped, orig_jpeg);
}
