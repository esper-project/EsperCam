use crate::error::BmffError;
use crate::fourcc::FourCc;
use crate::indexer::{compute_fmp4_init_root, validate_init_segment, Fmp4Index, FragmentIndexer};
use crate::parser::{parse_hierarchical, parse_sequential, MAX_BMFF_DEPTH};
use crate::uuid::{
    append_esper_uuid, build_esper_uuid_box, build_uuid_box, extract_esper_uuid,
    find_esper_uuid_box, remove_esper_uuid, replace_esper_uuid, replace_segment,
};
use esper_types::ESPER_JUMBF_UUID;

fn make_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let size = (payload.len() + 8) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn make_fullbox(fourcc: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + body.len());
    payload.push(version);
    payload.extend_from_slice(&flags.to_be_bytes()[1..4]);
    payload.extend_from_slice(body);
    make_box(fourcc, &payload)
}

fn make_large_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let size = (payload.len() + 16) as u64;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn create_synthetic_fmp4(num_fragments: usize) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut buffer = Vec::new();

    // ftyp box
    let ftyp = make_box(b"ftyp", b"isommp42");
    buffer.extend_from_slice(&ftyp);

    // moov box with mvhd inside
    let mvhd = make_box(b"mvhd", b"\x00\x00\x00\x00dummy_header_data");
    let moov = make_box(b"moov", &mvhd);
    buffer.extend_from_slice(&moov);

    let mut expected_segments = Vec::new();

    for i in 0..num_fragments {
        let mut seg_bytes = Vec::new();
        let mfhd_payload = format!("mfhd_content_{}", i);
        let mfhd = make_box(b"mfhd", mfhd_payload.as_bytes());
        let moof = make_box(b"moof", &mfhd);
        seg_bytes.extend_from_slice(&moof);

        let mdat_payload = format!("mdat_video_samples_payload_{}", i);
        let mdat = make_box(b"mdat", mdat_payload.as_bytes());
        seg_bytes.extend_from_slice(&mdat);

        buffer.extend_from_slice(&seg_bytes);
        expected_segments.push(seg_bytes);
    }

    (buffer, expected_segments)
}

#[test]
fn test_parse_boxes_sequential() {
    let (data, _) = create_synthetic_fmp4(2);
    let boxes = parse_sequential(&data).expect("parse sequential failed");
    assert_eq!(boxes.len(), 6); // ftyp, moov, moof0, mdat0, moof1, mdat1

    assert_eq!(boxes[0].fourcc(), FourCc::FTYP);
    assert_eq!(boxes[1].fourcc(), FourCc::MOOV);
    assert_eq!(boxes[2].fourcc(), FourCc::MOOF);
    assert_eq!(boxes[3].fourcc(), FourCc::MDAT);
    assert_eq!(boxes[4].fourcc(), FourCc::MOOF);
    assert_eq!(boxes[5].fourcc(), FourCc::MDAT);
}

#[test]
fn test_parse_boxes_hierarchical() {
    let (data, _) = create_synthetic_fmp4(1);
    let tree = parse_hierarchical(&data).expect("hierarchical parse failed");
    assert_eq!(tree.len(), 4); // ftyp, moov, moof, mdat

    // moov should have mvhd as child
    let moov_node = &tree[1];
    assert_eq!(moov_node.current.fourcc(), FourCc::MOOV);
    assert_eq!(moov_node.children.len(), 1);
    assert_eq!(moov_node.children[0].current.fourcc(), FourCc::MVHD);
}

#[test]
fn test_large_size_box() {
    let payload = b"hello_large_box_content";
    let bytes = make_large_box(b"free", payload);
    let boxes = parse_sequential(&bytes).expect("large box parse failed");
    assert_eq!(boxes.len(), 1);
    assert_eq!(boxes[0].fourcc(), FourCc::FREE);
    assert_eq!(boxes[0].data, payload);
    assert_eq!(boxes[0].header.header_size, 16);
    assert_eq!(boxes[0].header.total_size, bytes.len() as u64);
}

#[test]
fn test_fragment_indexing() {
    let (data, expected_segments) = create_synthetic_fmp4(3);
    let index = FragmentIndexer::index(&data).expect("indexing failed");

    assert_eq!(index.segment_count(), 3);
    assert!(index.ftyp_range.is_some());
    assert_eq!(index.init_segment_range.start, 0);

    for (i, expected_seg) in expected_segments.iter().enumerate() {
        let seg = index.segment(i).expect("segment missing");
        assert_eq!(seg.index, i);
        let extracted = index.segment_bytes(&data, i).expect("bytes missing");
        assert_eq!(extracted, expected_seg.as_slice());
        assert_eq!(
            index.leaf1_bytes(&data, i).unwrap(),
            expected_seg.as_slice()
        );
    }
}

#[test]
fn test_esper_uuid_box_creation_and_extraction() {
    let payload = b"{\"session_anchor\":\"test_data\"}";
    let uuid_box = build_esper_uuid_box(payload);

    let boxes = parse_sequential(&uuid_box).expect("uuid box parse failed");
    assert_eq!(boxes.len(), 1);
    assert_eq!(boxes[0].fourcc(), FourCc::UUID);
    assert_eq!(boxes[0].uuid(), Some(&ESPER_JUMBF_UUID));
    assert_eq!(boxes[0].data, payload);

    let extracted = extract_esper_uuid(&uuid_box).expect("extraction failed");
    assert_eq!(extracted, Some(payload.as_slice()));

    // Custom UUID
    let custom_uuid = [0x42u8; 16];
    let custom_box = build_uuid_box(&custom_uuid, payload);
    let c_boxes = parse_sequential(&custom_box).expect("custom box parse failed");
    assert_eq!(c_boxes[0].uuid(), Some(&custom_uuid));
    // extract_esper_uuid should ignore other UUIDs
    assert!(extract_esper_uuid(&custom_box).unwrap().is_none());
}

#[test]
fn test_uuid_append_replace_remove_roundtrip() {
    let (mut fmp4, _) = create_synthetic_fmp4(2);
    let original_copy = fmp4.clone();

    // Verify initially no Esper UUID box
    assert!(extract_esper_uuid(&fmp4).unwrap().is_none());
    assert!(find_esper_uuid_box(&fmp4).unwrap().is_none());

    // 1. Append Esper UUID box
    let payload1 = b"manifest_payload_v1";
    append_esper_uuid(&mut fmp4, payload1);

    // Verify it was appended and file prefix matches exactly
    assert_eq!(&fmp4[..original_copy.len()], &original_copy[..]);
    let extracted = extract_esper_uuid(&fmp4).unwrap();
    assert_eq!(extracted, Some(payload1.as_slice()));

    // 2. Replace Esper UUID box with payload2
    let payload2 = b"manifest_payload_v2_longer_content_here";
    let replaced = replace_esper_uuid(&fmp4, payload2).expect("replace failed");
    // Verify prefix up to uuid box is unaltered
    let uuid_range = find_esper_uuid_box(&replaced).unwrap().unwrap();
    assert_eq!(&replaced[..uuid_range.start], &original_copy[..]);
    let extracted2 = extract_esper_uuid(&replaced).unwrap();
    assert_eq!(extracted2, Some(payload2.as_slice()));

    // 3. Remove Esper UUID box
    let removed = remove_esper_uuid(&replaced).expect("remove failed");
    // Verify restored file is bit-identical to original_copy!
    assert_eq!(removed, original_copy);

    // Duplicate top-level Esper UUID boxes must fail closed everywhere
    let mut dup_fmp4 = replaced.clone();
    append_esper_uuid(&mut dup_fmp4, payload1);
    assert!(extract_esper_uuid(&dup_fmp4).is_err());
    assert!(find_esper_uuid_box(&dup_fmp4).is_err());
    assert!(Fmp4Index::parse(&dup_fmp4).is_err());

    // Duplicate top-level moov boxes must fail closed in Fmp4Index::parse
    let mut dup_moov = original_copy;
    dup_moov.extend_from_slice(&make_box(b"moov", b"extra_moov"));
    assert!(Fmp4Index::parse(&dup_moov).is_err());
}

#[test]
fn test_replace_segment_no_op() {
    let (data, expected_segments) = create_synthetic_fmp4(3);
    // Replacing segment 1 with its exact bytes should produce bit-identical file
    let replaced = replace_segment(&data, 1, &expected_segments[1]).expect("replace failed");
    assert_eq!(replaced, data);

    // Replacing segment 0 with modified fragment
    let modified_seg = make_box(b"moof", b"modified_moof");
    let mut mod_bytes = modified_seg;
    mod_bytes.extend_from_slice(&make_box(b"mdat", b"modified_mdat"));

    let replaced2 = replace_segment(&data, 0, &mod_bytes).expect("replace failed");
    let new_index = Fmp4Index::parse(&replaced2).expect("parse replaced index failed");
    assert_eq!(new_index.segment_count(), 3);
    assert_eq!(new_index.segment_bytes(&replaced2, 0).unwrap(), mod_bytes);
    assert_eq!(
        new_index.segment_bytes(&replaced2, 1).unwrap(),
        expected_segments[1]
    );
    assert_eq!(
        new_index.segment_bytes(&replaced2, 2).unwrap(),
        expected_segments[2]
    );
}

#[test]
fn test_error_handling_truncated() {
    // Empty data
    assert_eq!(parse_sequential(&[]).unwrap(), vec![]);

    // Truncated header (< 8 bytes)
    assert!(matches!(
        parse_sequential(&[0x00, 0x00, 0x00]),
        Err(BmffError::TruncatedHeader { .. })
    ));

    // Declared size larger than buffer
    let mut header = [0u8; 8];
    header[0..4].copy_from_slice(&100u32.to_be_bytes());
    header[4..8].copy_from_slice(b"free");
    assert!(matches!(
        parse_sequential(&header),
        Err(BmffError::TruncatedBox { .. })
    ));

    // Invalid size (size == 4, but minimum is 8)
    let mut bad_size = [0u8; 8];
    bad_size[0..4].copy_from_slice(&4u32.to_be_bytes());
    bad_size[4..8].copy_from_slice(b"free");
    assert!(matches!(
        parse_sequential(&bad_size),
        Err(BmffError::InvalidBoxSize { .. })
    ));
}

#[test]
fn test_trun_inflated_sample_count_rejected_without_oom() {
    use crate::fragment::TrunParsed;

    // Case 1: per-sample flags set (has_size = 0x000200), sample_count = u32::MAX, only 8 bytes total.
    let mut trun_with_fields = Vec::new();
    trun_with_fields.extend_from_slice(&0x00_00_02_00u32.to_be_bytes()); // version=0, flags=0x000200
    trun_with_fields.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(TrunParsed::parse(&trun_with_fields, None, 0, 0, &[]).is_none());

    // Case 2: zero per-sample flags, sample_count = u32::MAX, empty fragment_bytes.
    let mut trun_no_fields = Vec::new();
    trun_no_fields.extend_from_slice(&0u32.to_be_bytes()); // version=0, flags=0
    trun_no_fields.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(TrunParsed::parse(&trun_no_fields, None, 0, 0, &[]).is_none());
}

#[test]
fn test_reject_moov_preceding_ftyp() {
    // moov(8) + free(8) + ftyp(20) previously produced inverted init_segment_range 16..8.
    let mut inverted_with_gap = Vec::new();
    inverted_with_gap.extend_from_slice(&make_box(b"moov", &[]));
    inverted_with_gap.extend_from_slice(&make_box(b"free", &[]));
    inverted_with_gap.extend_from_slice(&make_box(b"ftyp", b"isommp42\x00\x00\x00\x00"));
    assert!(matches!(
        Fmp4Index::parse(&inverted_with_gap),
        Err(BmffError::MalformedFragment(_))
    ));

    // Adjacent moov(8) + ftyp(16) also violates ftyp-before-moov order.
    let mut inverted_adjacent = Vec::new();
    inverted_adjacent.extend_from_slice(&make_box(b"moov", &[]));
    inverted_adjacent.extend_from_slice(&make_box(b"ftyp", b"isommp42"));
    assert!(matches!(
        Fmp4Index::parse(&inverted_adjacent),
        Err(BmffError::MalformedFragment(_))
    ));
}

#[test]
fn test_parse_hierarchical_rejects_deeply_nested_boxes() {
    fn build_nested_moov(count: usize) -> Vec<u8> {
        let mut buf = vec![0u8; count * 8];
        for i in 0..count {
            let size = ((count - i) * 8) as u32;
            let off = i * 8;
            buf[off..off + 4].copy_from_slice(&size.to_be_bytes());
            buf[off + 4..off + 8].copy_from_slice(b"moov");
        }
        buf
    }

    // Exact boundary: MAX_BMFF_DEPTH nested moov boxes (depths 0..MAX_BMFF_DEPTH) is permitted.
    let boundary_ok = build_nested_moov(MAX_BMFF_DEPTH);
    assert!(parse_hierarchical(&boundary_ok).is_ok());

    // MAX_BMFF_DEPTH + 1 nested moov boxes reaches depth MAX_BMFF_DEPTH and must fail closed.
    let boundary_err = build_nested_moov(MAX_BMFF_DEPTH + 1);
    assert_eq!(
        parse_hierarchical(&boundary_err),
        Err(BmffError::MaxDepthExceeded {
            max_depth: MAX_BMFF_DEPTH
        })
    );

    // Adversarial 50,000 nested 8-byte moov boxes (400 KB) must fail closed without stack overflow.
    let deep_50k = build_nested_moov(50_000);
    assert_eq!(
        parse_hierarchical(&deep_50k),
        Err(BmffError::MaxDepthExceeded {
            max_depth: MAX_BMFF_DEPTH
        })
    );
}

#[test]
fn test_trun_base_data_offset_overflow_and_bounds_rejected() {
    use crate::fragment::{parse_moof_children, TfhdParsed, TrunParsed};

    let tfhd = TfhdParsed {
        version: 0,
        flags: 0x000001,
        track_id: 1,
        base_data_offset: Some(i64::MAX as u64),
        sample_description_index: None,
        default_sample_duration: None,
        default_sample_size: None,
        default_sample_flags: None,
        extra_tail: Vec::new(),
    };

    // trun with data_offset = 1 and sample_count = 0
    let mut trun_data = Vec::new();
    trun_data.extend_from_slice(&0x00_00_00_01u32.to_be_bytes()); // version=0, flags=0x000001 (data_offset)
    trun_data.extend_from_slice(&0u32.to_be_bytes()); // sample_count=0
    trun_data.extend_from_slice(&1i32.to_be_bytes()); // data_offset=1

    let frag = [0u8; 64];
    assert!(TrunParsed::parse(&trun_data, Some(&tfhd), 0, 0, &frag).is_none());

    // Also test u64::MAX base_data_offset and negative combined offset
    let tfhd_u64_max = TfhdParsed {
        base_data_offset: Some(u64::MAX),
        ..tfhd.clone()
    };
    assert!(TrunParsed::parse(&trun_data, Some(&tfhd_u64_max), 0, 0, &frag).is_none());

    let tfhd_zero = TfhdParsed {
        base_data_offset: Some(0),
        ..tfhd
    };
    let mut trun_neg = Vec::new();
    trun_neg.extend_from_slice(&0x00_00_00_01u32.to_be_bytes());
    trun_neg.extend_from_slice(&0u32.to_be_bytes());
    trun_neg.extend_from_slice(&(-1i32).to_be_bytes());
    assert!(TrunParsed::parse(&trun_neg, Some(&tfhd_zero), 0, 0, &frag).is_none());

    // End-to-end through parse_moof_children with crafted tfhd(base_data_offset=i64::MAX) + trun(data_offset=1)
    let mut tfhd_box_payload = Vec::new();
    tfhd_box_payload.extend_from_slice(&0x00_00_00_01u32.to_be_bytes());
    tfhd_box_payload.extend_from_slice(&1u32.to_be_bytes());
    tfhd_box_payload.extend_from_slice(&(i64::MAX as u64).to_be_bytes());
    let tfhd_box = make_box(b"tfhd", &tfhd_box_payload);
    let trun_box = make_box(b"trun", &trun_data);
    let traf_box = make_box(b"traf", &[tfhd_box, trun_box].concat());
    let moof_box = make_box(b"moof", &traf_box);
    let parsed_moof = parse_sequential(&moof_box).unwrap();
    let res = parse_moof_children(&parsed_moof[0], moof_box.len(), &moof_box);
    assert!(matches!(res, Err(BmffError::MalformedFragment(_))));
}

#[test]
fn test_extract_fragment_audio_units_rejects_duration_overflow() {
    use crate::fragment::extract_fragment_audio_units;

    // Build minimal init with audio track_id = 2
    let tkhd = make_fullbox(
        b"tkhd",
        0,
        0,
        &[
            0, 0, 0, 0, 0, 0, 0, 0, // creation/mod
            0, 0, 0, 2, // track_id = 2
        ],
    );
    let hdlr = make_fullbox(b"hdlr", 0, 0, b"\x00\x00\x00\x00soun");
    let mdhd = make_fullbox(
        b"mdhd",
        0,
        0,
        &[
            0, 0, 0, 0, 0, 0, 0, 0, // creation/mod
            0, 0, 0xbb, 0x80, // timescale = 48000
        ],
    );
    let mdia = make_box(b"mdia", &[mdhd, hdlr].concat());
    let trak = make_box(b"trak", &[tkhd, mdia].concat());
    let moov = make_box(b"moov", &trak);
    let init = [make_box(b"ftyp", b"isommp42"), moov].concat();

    // 4_295_000 samples * u32::MAX duration overflows current_time_units * 1000
    let sample_count = 4_295_000u32;
    let mut trun_body = Vec::with_capacity(8 + (sample_count as usize) * 4);
    trun_body.extend_from_slice(&sample_count.to_be_bytes());
    trun_body.extend_from_slice(&0i32.to_be_bytes());
    for _ in 0..sample_count {
        trun_body.extend_from_slice(&u32::MAX.to_be_bytes());
    }
    let trun = make_fullbox(b"trun", 0, 0x000101, &trun_body);
    let tfhd = make_fullbox(b"tfhd", 0, 0x020000, &2u32.to_be_bytes());
    let traf = make_box(b"traf", &[tfhd, trun].concat());
    let mfhd = make_fullbox(b"mfhd", 0, 0, &1u32.to_be_bytes());
    let moof = make_box(b"moof", &[mfhd, traf].concat());
    let mdat = make_box(b"mdat", &[0u8; 16]);
    let fragment = [moof, mdat].concat();

    let err = extract_fragment_audio_units(&init, &fragment).unwrap_err();
    assert_eq!(err, BmffError::IntegerOverflow);
}

#[test]
fn test_parse_hierarchical_and_merge_reencoded_fail_closed_on_malformed() {
    // 1. Corrupt child box inside moov container must fail closed in parse_hierarchical
    let bad_moov = make_box(b"moov", &[0x00, 0x00, 0x00, 0x20, b't', b'r', b'a', b'k']);
    assert!(parse_hierarchical(&bad_moov).is_err());

    // 2. Truncated or moof/mdat-less re-encoded fragment must fail closed in merge_reencoded_video_preserve_audio
    let init = [make_box(b"ftyp", b"isommp42"), make_box(b"moov", b"")].concat();
    let (orig_fmp4, segs) = create_synthetic_fmp4(1);
    let _ = orig_fmp4;
    let orig_frag = &segs[0];

    assert!(crate::merge_reencoded_video_preserve_audio(
        &init,
        orig_frag,
        &[0x00, 0x00, 0x00, 0x10]
    )
    .is_err());
    let no_mdat = make_box(b"moof", b"moof_only");
    assert!(matches!(
        crate::merge_reencoded_video_preserve_audio(&init, orig_frag, &no_mdat),
        Err(BmffError::MalformedFragment(_))
    ));
    let no_moof = make_box(b"mdat", b"mdat_only");
    assert!(matches!(
        crate::merge_reencoded_video_preserve_audio(&init, orig_frag, &no_moof),
        Err(BmffError::MalformedFragment(_))
    ));
}

#[test]
fn test_malformed_tfhd_and_out_of_bounds_trun_fail_closed() {
    use crate::fragment::extract_fragment_audio_units;

    let tkhd = make_fullbox(
        b"tkhd",
        0,
        0,
        &[
            0, 0, 0, 0, 0, 0, 0, 0, // creation/mod
            0, 0, 0, 2, // track_id = 2
        ],
    );
    let hdlr = make_fullbox(b"hdlr", 0, 0, b"\x00\x00\x00\x00soun");
    let mdhd = make_fullbox(
        b"mdhd",
        0,
        0,
        &[
            0, 0, 0, 0, 0, 0, 0, 0, // creation/mod
            0, 0, 0xbb, 0x80, // timescale = 48000
        ],
    );
    let mdia = make_box(b"mdia", &[mdhd, hdlr].concat());
    let trak = make_box(b"trak", &[tkhd, mdia].concat());
    let moov = make_box(b"moov", &trak);
    let init = [make_box(b"ftyp", b"isommp42"), moov].concat();

    // 1. Out-of-bounds trun sample extent (sample_size = 512 while mdat payload is 16 bytes)
    let mut trun_body = Vec::new();
    trun_body.extend_from_slice(&1u32.to_be_bytes()); // sample_count = 1
    trun_body.extend_from_slice(&0i32.to_be_bytes()); // data_offset = 0 (relative to moof if flags & 0x020000)
    trun_body.extend_from_slice(&512u32.to_be_bytes()); // sample_size = 512
    let trun = make_fullbox(b"trun", 0, 0x000201, &trun_body);
    let tfhd = make_fullbox(b"tfhd", 0, 0x020000, &2u32.to_be_bytes());
    let traf = make_box(b"traf", &[tfhd, trun].concat());
    let mfhd = make_fullbox(b"mfhd", 0, 0, &1u32.to_be_bytes());
    let moof = make_box(b"moof", &[mfhd, traf].concat());
    let mdat = make_box(b"mdat", &[0u8; 16]);
    let bad_trun_frag = [moof, mdat].concat();
    assert!(matches!(
        extract_fragment_audio_units(&init, &bad_trun_frag),
        Err(BmffError::MalformedFragment(_))
    ));

    // 2. Truncated tfhd (< 4 bytes body) must also fail closed
    let bad_tfhd = make_fullbox(b"tfhd", 0, 0, &[0x00, 0x02]);
    let bad_traf = make_box(b"traf", &[bad_tfhd].concat());
    let bad_mfhd = make_fullbox(b"mfhd", 0, 0, &1u32.to_be_bytes());
    let bad_moof = make_box(b"moof", &[bad_mfhd, bad_traf].concat());
    let bad_tfhd_frag = [bad_moof, make_box(b"mdat", &[0u8; 16])].concat();
    assert!(matches!(
        extract_fragment_audio_units(&init, &bad_tfhd_frag),
        Err(BmffError::MalformedFragment(_))
    ));
}

#[test]
fn test_bmff_rejects_aliasing_oom_duplicate_traf_tfhd_moof_mdat_and_zero_byte_audio() {
    use crate::fragment::{
        extract_fragment_audio_units, extract_fragment_audio_units_with_report, parse_moof_children,
    };

    let tkhd = make_fullbox(b"tkhd", 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let hdlr = make_fullbox(b"hdlr", 0, 0, b"\x00\x00\x00\x00soun");
    let mdhd = make_fullbox(b"mdhd", 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xbb, 0x80]);
    let mdia = make_box(b"mdia", &[mdhd, hdlr].concat());
    let trak = make_box(b"trak", &[tkhd, mdia].concat());
    let moov = make_box(b"moov", &trak);
    let init = [make_box(b"ftyp", b"isommp42"), moov].concat();

    // 1. Overlapping/aliasing trun boxes pointing at the same 256-byte mdat slice must fail closed
    // without allocating quadratic heap memory.
    let tfhd = make_fullbox(b"tfhd", 0, 0x020000, &2u32.to_be_bytes());
    let mut trun_body = Vec::new();
    trun_body.extend_from_slice(&1u32.to_be_bytes()); // sample_count = 1
    trun_body.extend_from_slice(&0i32.to_be_bytes()); // will be overwritten relative to moof
    trun_body.extend_from_slice(&256u32.to_be_bytes()); // sample_size = 256
    let mdat_payload = vec![0xABu8; 256];
    let mdat = make_box(b"mdat", &mdat_payload);

    // Build 100 truns pointing at the same offset inside mdat
    let mut traf_children = tfhd.clone();
    let trun_count = 100usize;
    let placeholder_trun_len = 8 + 4 + trun_body.len();
    let est_moof_len = 8 + 16 + 8 + tfhd.len() + trun_count * placeholder_trun_len;
    let sample_data_offset = (est_moof_len + 8) as i32; // start of mdat payload relative to moof
    trun_body[4..8].copy_from_slice(&sample_data_offset.to_be_bytes());
    let aliased_trun = make_fullbox(b"trun", 0, 0x000201, &trun_body);
    for _ in 0..trun_count {
        traf_children.extend_from_slice(&aliased_trun);
    }
    let traf = make_box(b"traf", &traf_children);
    let mfhd = make_fullbox(b"mfhd", 0, 0, &1u32.to_be_bytes());
    let moof = make_box(b"moof", &[mfhd.clone(), traf.clone()].concat());
    let aliased_frag = [moof.clone(), mdat.clone()].concat();

    assert!(matches!(
        extract_fragment_audio_units(&init, &aliased_frag),
        Err(BmffError::MalformedFragment(_))
    ));
    let parsed = parse_sequential(&aliased_frag).unwrap();
    let mdat_start = parsed[1].header.offset + parsed[1].header.header_size;
    assert!(matches!(
        parse_moof_children(&parsed[0], mdat_start, &aliased_frag),
        Err(BmffError::MalformedFragment(_))
    ));

    // 2. Duplicate 'tfhd' inside a single 'traf' must fail closed
    let dup_tfhd_traf = make_box(b"traf", &[tfhd.clone(), tfhd.clone()].concat());
    let dup_tfhd_moof = make_box(b"moof", &[mfhd.clone(), dup_tfhd_traf].concat());
    let dup_tfhd_frag = [dup_tfhd_moof, mdat.clone()].concat();
    assert!(matches!(
        extract_fragment_audio_units(&init, &dup_tfhd_frag),
        Err(BmffError::MalformedFragment(_))
    ));

    // 3. Duplicate audio 'traf' boxes in single 'moof' must fail closed
    let dup_traf_moof = make_box(
        b"moof",
        &[
            mfhd.clone(),
            make_box(b"traf", &tfhd),
            make_box(b"traf", &tfhd),
        ]
        .concat(),
    );
    assert!(matches!(
        extract_fragment_audio_units(&init, &[dup_traf_moof, mdat.clone()].concat()),
        Err(BmffError::MalformedFragment(_))
    ));

    // 4. Duplicate 'moof' or duplicate 'mdat' must fail closed
    let valid_traf = make_box(b"traf", &tfhd);
    let valid_moof = make_box(b"moof", &[mfhd, valid_traf].concat());
    assert!(matches!(
        extract_fragment_audio_units(
            &init,
            &[valid_moof.clone(), valid_moof.clone(), mdat.clone()].concat()
        ),
        Err(BmffError::MalformedFragment(_))
    ));
    assert!(matches!(
        extract_fragment_audio_units(&init, &[valid_moof, mdat.clone(), mdat].concat()),
        Err(BmffError::MalformedFragment(_))
    ));

    // 5. Zero-byte audio sample with duration > 0 flags has_zero_byte_timed_sample
    let mut zb_trun_body = Vec::new();
    zb_trun_body.extend_from_slice(&1u32.to_be_bytes());
    zb_trun_body.extend_from_slice(&64i32.to_be_bytes());
    zb_trun_body.extend_from_slice(&48000u32.to_be_bytes()); // duration = 1000ms
    zb_trun_body.extend_from_slice(&0u32.to_be_bytes()); // size = 0
    let zb_trun = make_fullbox(b"trun", 0, 0x000301, &zb_trun_body);
    let zb_traf = make_box(b"traf", &[tfhd, zb_trun].concat());
    let zb_moof = make_box(
        b"moof",
        &[make_fullbox(b"mfhd", 0, 0, &1u32.to_be_bytes()), zb_traf].concat(),
    );
    let zb_mdat = make_box(b"mdat", &[0u8; 8]);
    let report =
        extract_fragment_audio_units_with_report(&init, &[zb_moof, zb_mdat].concat()).unwrap();
    assert!(report.has_zero_byte_timed_sample);
}

#[test]
fn test_init_segment_validation_hashing_and_strict_top_level_coverage() {
    let ftyp = make_box(b"ftyp", b"isom\0\0\0\x00isommp42");
    let moov = make_box(b"moov", &make_box(b"mvhd", &[0u8; 16]));
    let init = [ftyp.clone(), moov.clone()].concat();

    validate_init_segment(&init).expect("valid init segment");
    let root1 = compute_fmp4_init_root(&init);
    let root2 = compute_fmp4_init_root(&init);
    assert_eq!(root1, root2);

    // Flipping 1 byte inside moov changes init root
    let mut moov_mod = moov.clone();
    let last = moov_mod.len() - 1;
    moov_mod[last] ^= 0x01;
    assert_ne!(
        root1,
        compute_fmp4_init_root(&[ftyp.clone(), moov_mod].concat())
    );

    // Reject moof/mdat inside init segment
    let moof = make_box(b"moof", &make_box(b"mfhd", &[0u8; 8]));
    let mdat = make_box(b"mdat", &[1u8; 16]);
    assert!(validate_init_segment(&[init.clone(), moof.clone()].concat()).is_err());
    assert!(validate_init_segment(&[init.clone(), mdat.clone()].concat()).is_err());

    // Valid complete fMP4 passes strict top-level coverage
    let uuid = build_esper_uuid_box(b"manifest");
    let full = [init.clone(), moof.clone(), mdat.clone(), uuid.clone()].concat();
    let idx = Fmp4Index::parse(&full).unwrap();
    idx.validate_strict_top_level_coverage(&full)
        .expect("valid fMP4 passes strict coverage");

    // Stray 'free' box before ftyp fails strict coverage
    let free = make_box(b"free", b"junk");
    let with_leading_free = [free.clone(), full.clone()].concat();
    assert!(Fmp4Index::parse(&with_leading_free)
        .unwrap()
        .validate_strict_top_level_coverage(&with_leading_free)
        .is_err());

    // Stray 'mfra' box between moov and moof fails strict coverage
    let mfra = make_box(b"mfra", b"evil");
    let with_mid_mfra = [init.clone(), mfra, moof.clone(), mdat.clone(), uuid.clone()].concat();
    assert!(Fmp4Index::parse(&with_mid_mfra)
        .unwrap()
        .validate_strict_top_level_coverage(&with_mid_mfra)
        .is_err());

    // Stray 'mdat' box after uuid fails strict coverage
    let with_trailing_mdat = [full.clone(), mdat].concat();
    assert!(Fmp4Index::parse(&with_trailing_mdat)
        .unwrap()
        .validate_strict_top_level_coverage(&with_trailing_mdat)
        .is_err());

    // Stray 'udta' box between segments fails strict coverage
    let udta = make_box(b"udta", b"meta");
    let with_udta = [
        init,
        moof.clone(),
        make_box(b"mdat", &[1u8; 8]),
        udta,
        moof,
        make_box(b"mdat", &[2u8; 8]),
        uuid,
    ]
    .concat();
    assert!(Fmp4Index::parse(&with_udta)
        .unwrap()
        .validate_strict_top_level_coverage(&with_udta)
        .is_err());

    // Duplicate ftyp inside init fails validation
    assert!(validate_init_segment(&[ftyp.clone(), ftyp, moov].concat()).is_err());
    // Trailing box after moov inside init fails validation
    assert!(validate_init_segment(&[ftyp_moov_with_extra(&free)].concat()).is_err());
}

fn ftyp_moov_with_extra(extra: &[u8]) -> Vec<u8> {
    let ftyp = make_box(b"ftyp", b"isom\0\0\0\x00isommp42");
    let moov = make_box(b"moov", &make_box(b"mvhd", &[0u8; 16]));
    [ftyp, moov, extra.to_vec()].concat()
}
