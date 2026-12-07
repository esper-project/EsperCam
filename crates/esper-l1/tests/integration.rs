use esper_crypto::{compute_segment_root_from_leaves, recompute_segment_root_unredacted};
use esper_l1::{
    accumulate_video_tile_digests, check_tile_distance_default, compute_tile_distance,
    empty_audio_slices, slice_aac, AacAccessUnit, SegmentBuilder, Yuv420PlanarFrame,
};
use proptest::prelude::*;

#[test]
fn test_end_to_end_pipeline() {
    let width = 64u32;
    let height = 64u32;
    let chroma_w = width / 2;
    let chroma_h = height / 2;

    // Generate 3 video frames with gradient
    let mut frames_y = Vec::new();
    let mut frames_cb = Vec::new();
    let mut frames_cr = Vec::new();

    for f in 0..3 {
        let mut y = vec![0u8; (width * height) as usize];
        for r in 0..height {
            for c in 0..width {
                y[(r * width + c) as usize] = ((r * 2 + c + f * 5) % 256) as u8;
            }
        }
        let cb = vec![128u8 + (f as u8 * 2); (chroma_w * chroma_h) as usize];
        let cr = vec![64u8 + (f as u8 * 3); (chroma_w * chroma_h) as usize];

        frames_y.push(y);
        frames_cb.push(cb);
        frames_cr.push(cr);
    }

    let frame_objs: Vec<Yuv420PlanarFrame> = (0..3)
        .map(|i| {
            Yuv420PlanarFrame::new_contiguous(
                width,
                height,
                &frames_y[i],
                &frames_cb[i],
                &frames_cr[i],
            )
            .unwrap()
        })
        .collect();

    // 1. Accumulate tile digests
    let tile_digests = accumulate_video_tile_digests(width, height, &frame_objs).unwrap();
    assert_eq!(tile_digests.len(), 64);

    // 2. Prepare audio slices (some AAC units)
    let aac_units = vec![
        AacAccessUnit::new(10, vec![0x11, 0x22]),
        AacAccessUnit::new(60, vec![0x33, 0x44, 0x55]),
        AacAccessUnit::new(990, vec![0xaa]),
    ];
    let audio_slices = slice_aac(&aac_units);

    // 3. Build segment
    let seed = [0xa5u8; 16];
    let segment_index = 42u32;
    let scorecard = vec![0x83, 0x01, 0x02, 0x03];
    let segment_bytes = b"moof-and-mdat-sample-content-bytes";

    let commitment = SegmentBuilder::new(segment_index, seed)
        .with_scorecard(scorecard.clone())
        .with_segment_bytes(segment_bytes)
        .with_tile_digests(tile_digests)
        .with_audio_slices(audio_slices)
        .build()
        .unwrap();

    // 4. Verify commitments
    assert_eq!(commitment.commit.segment_index, segment_index);
    assert_eq!(
        commitment.commit.commit_bytes[0..4],
        segment_index.to_be_bytes()
    );
    assert_eq!(
        commitment.commit.commit_bytes[4..36],
        commitment.commit.segment_root
    );

    // Merkle tree verification
    let computed_root = compute_segment_root_from_leaves(&commitment.leaves);
    assert_eq!(computed_root, commitment.commit.segment_root);

    let fast_root = recompute_segment_root_unredacted(
        &commitment.leaves[0],
        &commitment.leaves[1],
        &commitment.disclosure.branch_b.unwrap(),
    );
    assert_eq!(fast_root, commitment.commit.segment_root);

    // 5. Test tile distance on slightly perturbed digests (e.g. simulated re-encode)
    let mut decoded_digests = tile_digests;
    // Add small shift (+1 or -1) to some cells
    for d in decoded_digests.iter_mut() {
        d[0] = d[0].saturating_add(1);
        d[16] = d[16].saturating_sub(1);
        d[20] = d[20].saturating_add(2);
    }

    for (k, d_orig) in tile_digests.iter().enumerate() {
        assert!(
            check_tile_distance_default(d_orig, &decoded_digests[k]).is_ok(),
            "Tile {k} should pass distance check"
        );
    }
}

proptest! {
    #[test]
    fn proptest_tile_distance_reflexive(digest in prop::array::uniform24(any::<u8>())) {
        prop_assert_eq!(check_tile_distance_default(&digest, &digest), Ok(()));
        let rep = compute_tile_distance(&digest, &digest);
        prop_assert_eq!(rep.total_l1, 0);
        prop_assert_eq!(rep.max_luma_diff, 0);
        prop_assert_eq!(rep.max_chroma_diff, 0);
    }

    #[test]
    fn proptest_tile_distance_symmetric(
        d1 in prop::array::uniform24(any::<u8>()),
        d2 in prop::array::uniform24(any::<u8>()),
    ) {
        let rep1 = compute_tile_distance(&d1, &d2);
        let rep2 = compute_tile_distance(&d2, &d1);
        prop_assert_eq!(rep1, rep2);
    }

    #[test]
    fn proptest_streaming_leaf1_property(
        seed in prop::array::uniform16(any::<u8>()),
        seg_index in any::<u32>(),
        scorecard in prop::collection::vec(any::<u8>(), 1..64),
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..128), 1..8),
    ) {
        let mut full_bytes = Vec::new();
        for c in &chunks {
            full_bytes.extend_from_slice(c);
        }

        let tile_digests = [[0u8; 24]; 64];
        let audio_slices = empty_audio_slices();

        let single = SegmentBuilder::new(seg_index, seed)
            .with_scorecard(scorecard.clone())
            .with_segment_bytes(&full_bytes)
            .with_tile_digests(tile_digests)
            .with_audio_slices(audio_slices.clone())
            .build()
            .unwrap();

        let mut streamed_builder = SegmentBuilder::new(seg_index, seed)
            .with_scorecard(scorecard)
            .with_tile_digests(tile_digests)
            .with_audio_slices(audio_slices);

        for c in &chunks {
            streamed_builder.update_segment_bytes(c);
        }
        let streamed = streamed_builder.build().unwrap();

        prop_assert_eq!(single.leaves[1], streamed.leaves[1]);
        prop_assert_eq!(single.segment_root(), streamed.segment_root());
        prop_assert_eq!(single.commit, streamed.commit);
    }
}
