//! Integration tests verifying end-to-end dual-track (`vide` + `soun`) capture-style AAC leaf hashing,
//! audio Mute & Beep redaction, video-only re-encoding with bit-exact audio preservation,
//! combined video+audio redaction, and fail-closed audio tamper detection.

use esper_bmff::{
    extract_fragment_audio_units, parse_init_tracks, parse_sequential, replace_esper_uuid,
    Fmp4Index, FourCc,
};
use esper_crypto::EphemeralSigner;
use esper_jumbf::wrap_jumbf_manifest;
use esper_l1::{
    accumulate_video_tile_digests, slice_aac, AacAccessUnit, SegmentBuilder, Yuv420PlanarFrame,
};
use esper_l2::anchor::AnchorBuilder;
use esper_l2::chain::L2SessionEngine;
use esper_l2::signer::MockHardwareSigner;
use esper_manifest::{serialize_manifest, ManifestBuilder};
use esper_redact::{
    apply_redaction, AudioRedactionSlice, AudioSliceAction, RedactionPlan, SegmentReencoder, TileId,
};
use esper_types::{CanonicalCbor, Leaf0Payload, CRYPTO_SUITE_P256_SW_MLDSA, PROFILE_STANDARD};
use esper_verify::{verify_session_with_decoder, AuthenticityStatus, DecodedFrame, FrameDecoder};

fn make_box(fourcc: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let total = (8 + body.len()) as u32;
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(body);
    out
}

fn make_full_box(fourcc: &[u8; 4], version: u8, flags: u32, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + payload.len());
    body.push(version);
    body.extend_from_slice(&flags.to_be_bytes()[1..4]);
    body.extend_from_slice(payload);
    make_box(fourcc, &body)
}

fn build_video_trak(track_id: u32, timescale: u32) -> Vec<u8> {
    let mut tkhd_payload = vec![0u8; 80];
    tkhd_payload[8..12].copy_from_slice(&track_id.to_be_bytes());
    let tkhd = make_full_box(b"tkhd", 0, 0x000003, &tkhd_payload);

    let mut mdhd_payload = vec![0u8; 20];
    mdhd_payload[8..12].copy_from_slice(&timescale.to_be_bytes());
    let mdhd = make_full_box(b"mdhd", 0, 0, &mdhd_payload);

    let mut hdlr_payload = vec![0u8; 21];
    hdlr_payload[4..8].copy_from_slice(b"vide");
    let hdlr = make_full_box(b"hdlr", 0, 0, &hdlr_payload);

    // Minimal stsd -> avc1 entry
    let avc1_payload = vec![0u8; 78];
    let avc1 = make_box(b"avc1", &avc1_payload);
    let mut stsd_payload = Vec::new();
    stsd_payload.extend_from_slice(&1u32.to_be_bytes());
    stsd_payload.extend_from_slice(&avc1);
    let stsd = make_full_box(b"stsd", 0, 0, &stsd_payload);

    let stts = make_full_box(b"stts", 0, 0, &0u32.to_be_bytes());
    let stsc = make_full_box(b"stsc", 0, 0, &0u32.to_be_bytes());
    let stsz = make_full_box(b"stsz", 0, 0, &[0u8; 8]);
    let stco = make_full_box(b"stco", 0, 0, &0u32.to_be_bytes());

    let mut stbl_body = Vec::new();
    stbl_body.extend_from_slice(&stsd);
    stbl_body.extend_from_slice(&stts);
    stbl_body.extend_from_slice(&stsc);
    stbl_body.extend_from_slice(&stsz);
    stbl_body.extend_from_slice(&stco);
    let stbl = make_box(b"stbl", &stbl_body);

    let minf = make_box(b"minf", &stbl);
    let mut mdia_body = Vec::new();
    mdia_body.extend_from_slice(&mdhd);
    mdia_body.extend_from_slice(&hdlr);
    mdia_body.extend_from_slice(&minf);
    let mdia = make_box(b"mdia", &mdia_body);

    let mut trak_body = Vec::new();
    trak_body.extend_from_slice(&tkhd);
    trak_body.extend_from_slice(&mdia);
    make_box(b"trak", &trak_body)
}

fn build_audio_trak(track_id: u32, timescale: u32) -> Vec<u8> {
    let mut tkhd_payload = vec![0u8; 80];
    tkhd_payload[8..12].copy_from_slice(&track_id.to_be_bytes());
    let tkhd = make_full_box(b"tkhd", 0, 0x000003, &tkhd_payload);

    let mut mdhd_payload = vec![0u8; 20];
    mdhd_payload[8..12].copy_from_slice(&timescale.to_be_bytes());
    let mdhd = make_full_box(b"mdhd", 0, 0, &mdhd_payload);

    let mut hdlr_payload = vec![0u8; 21];
    hdlr_payload[4..8].copy_from_slice(b"soun");
    let hdlr = make_full_box(b"hdlr", 0, 0, &hdlr_payload);

    // esds with 48kHz stereo AudioSpecificConfig: 0x11 0x90 (AAC-LC, sr_idx=3 (48kHz), ch=2)
    let esds_payload = vec![
        0x03, 0x19, 0x00, 0x02, 0x00, // ES_Descriptor
        0x04, 0x11, 0x40, 0x15, 0x00, 0x00, 0x00, 0x00, 0x01, 0xF4, 0x00, // DecoderConfig
        0x05, 0x02, 0x11, 0x90, // DecoderSpecificInfo: 48000 Hz stereo
        0x06, 0x01, 0x02, // SLConfig
    ];
    let esds = make_full_box(b"esds", 0, 0, &esds_payload);

    let mut mp4a_payload = vec![0u8; 28];
    mp4a_payload[7] = 1; // data_reference_index = 1
    mp4a_payload[16..18].copy_from_slice(&2u16.to_be_bytes()); // channelcount = 2
    mp4a_payload[18..20].copy_from_slice(&16u16.to_be_bytes()); // samplesize = 16
    mp4a_payload[24..26].copy_from_slice(&(timescale as u16).to_be_bytes());
    mp4a_payload.extend_from_slice(&esds);
    let mp4a = make_box(b"mp4a", &mp4a_payload);

    let mut stsd_payload = Vec::new();
    stsd_payload.extend_from_slice(&1u32.to_be_bytes());
    stsd_payload.extend_from_slice(&mp4a);
    let stsd = make_full_box(b"stsd", 0, 0, &stsd_payload);

    let stts = make_full_box(b"stts", 0, 0, &0u32.to_be_bytes());
    let stsc = make_full_box(b"stsc", 0, 0, &0u32.to_be_bytes());
    let stsz = make_full_box(b"stsz", 0, 0, &[0u8; 8]);
    let stco = make_full_box(b"stco", 0, 0, &0u32.to_be_bytes());

    let mut stbl_body = Vec::new();
    stbl_body.extend_from_slice(&stsd);
    stbl_body.extend_from_slice(&stts);
    stbl_body.extend_from_slice(&stsc);
    stbl_body.extend_from_slice(&stsz);
    stbl_body.extend_from_slice(&stco);
    let stbl = make_box(b"stbl", &stbl_body);

    let minf = make_box(b"minf", &stbl);
    let mut mdia_body = Vec::new();
    mdia_body.extend_from_slice(&mdhd);
    mdia_body.extend_from_slice(&hdlr);
    mdia_body.extend_from_slice(&minf);
    let mdia = make_box(b"mdia", &mdia_body);

    let mut trak_body = Vec::new();
    trak_body.extend_from_slice(&tkhd);
    trak_body.extend_from_slice(&mdia);
    make_box(b"trak", &trak_body)
}

fn build_init_segment(video_track_id: u32, audio_track_id: u32) -> Vec<u8> {
    let mut ftyp_body = Vec::new();
    ftyp_body.extend_from_slice(b"isom");
    ftyp_body.extend_from_slice(&0u32.to_be_bytes());
    ftyp_body.extend_from_slice(b"isom");
    ftyp_body.extend_from_slice(b"mp41");
    let ftyp = make_box(b"ftyp", &ftyp_body);

    let mut mvhd_payload = vec![0u8; 96];
    mvhd_payload[8..12].copy_from_slice(&1000u32.to_be_bytes());
    mvhd_payload[92..96].copy_from_slice(&(video_track_id.max(audio_track_id) + 1).to_be_bytes());
    let mvhd = make_full_box(b"mvhd", 0, 0, &mvhd_payload);

    let mut trex1_payload = vec![0u8; 20];
    trex1_payload[0..4].copy_from_slice(&video_track_id.to_be_bytes());
    trex1_payload[4..8].copy_from_slice(&1u32.to_be_bytes());
    let trex1 = make_full_box(b"trex", 0, 0, &trex1_payload);

    let mut trex2_payload = vec![0u8; 20];
    trex2_payload[0..4].copy_from_slice(&audio_track_id.to_be_bytes());
    trex2_payload[4..8].copy_from_slice(&1u32.to_be_bytes());
    let trex2 = make_full_box(b"trex", 0, 0, &trex2_payload);

    let mut mvex_body = Vec::new();
    mvex_body.extend_from_slice(&trex1);
    mvex_body.extend_from_slice(&trex2);
    let mvex = make_box(b"mvex", &mvex_body);

    let mut moov_body = Vec::new();
    moov_body.extend_from_slice(&mvhd);
    if video_track_id < audio_track_id {
        moov_body.extend_from_slice(&build_video_trak(video_track_id, 600));
        moov_body.extend_from_slice(&build_audio_trak(audio_track_id, 48000));
    } else {
        moov_body.extend_from_slice(&build_audio_trak(audio_track_id, 48000));
        moov_body.extend_from_slice(&build_video_trak(video_track_id, 600));
    }
    moov_body.extend_from_slice(&mvex);
    let moov = make_box(b"moov", &moov_body);

    let mut init = Vec::new();
    init.extend_from_slice(&ftyp);
    init.extend_from_slice(&moov);
    init
}

fn build_video_only_fragment(
    seq_num: u32,
    video_track_id: u32,
    video_samples: &[Vec<u8>],
) -> Vec<u8> {
    let mfhd = make_full_box(b"mfhd", 0, 0, &seq_num.to_be_bytes());
    let tfhd = make_full_box(b"tfhd", 0, 0x020000, &video_track_id.to_be_bytes());
    let tfdt = make_full_box(b"tfdt", 1, 0, &((seq_num as u64 - 1) * 600).to_be_bytes());

    let mut trun_payload = Vec::new();
    trun_payload.extend_from_slice(&(video_samples.len() as u32).to_be_bytes());
    let data_offset_idx = 4usize;
    trun_payload.extend_from_slice(&0i32.to_be_bytes());
    for s in video_samples {
        trun_payload.extend_from_slice(&300u32.to_be_bytes());
        trun_payload.extend_from_slice(&(s.len() as u32).to_be_bytes());
    }
    let trun_placeholder = make_full_box(b"trun", 0, 0x000301, &trun_payload);

    let mut traf_body = Vec::new();
    traf_body.extend_from_slice(&tfhd);
    traf_body.extend_from_slice(&tfdt);
    traf_body.extend_from_slice(&trun_placeholder);
    let traf = make_box(b"traf", &traf_body);

    let mut moof_body = Vec::new();
    moof_body.extend_from_slice(&mfhd);
    moof_body.extend_from_slice(&traf);
    let mut moof = make_box(b"moof", &moof_body);

    let mdat_offset = (moof.len() + 8) as i32;
    let patch_pos = moof.len() - trun_placeholder.len() + 12 + data_offset_idx;
    moof[patch_pos..patch_pos + 4].copy_from_slice(&mdat_offset.to_be_bytes());

    let mut mdat_payload = Vec::new();
    for s in video_samples {
        mdat_payload.extend_from_slice(s);
    }
    let mdat = make_box(b"mdat", &mdat_payload);

    let mut out = moof;
    out.extend_from_slice(&mdat);
    out
}

fn build_dual_track_fragment(
    seq_num: u32,
    video_track_id: u32,
    audio_track_id: u32,
    video_samples: &[Vec<u8>],
    audio_samples: &[Vec<u8>],
) -> Vec<u8> {
    let mfhd = make_full_box(b"mfhd", 0, 0, &seq_num.to_be_bytes());

    let v_tfhd = make_full_box(b"tfhd", 0, 0x020000, &video_track_id.to_be_bytes());
    let v_tfdt = make_full_box(b"tfdt", 1, 0, &((seq_num as u64 - 1) * 600).to_be_bytes());
    let mut v_trun_payload = Vec::new();
    v_trun_payload.extend_from_slice(&(video_samples.len() as u32).to_be_bytes());
    v_trun_payload.extend_from_slice(&0i32.to_be_bytes());
    for s in video_samples {
        v_trun_payload.extend_from_slice(&300u32.to_be_bytes());
        v_trun_payload.extend_from_slice(&(s.len() as u32).to_be_bytes());
    }
    let v_trun = make_full_box(b"trun", 0, 0x000301, &v_trun_payload);
    let mut v_traf_body = Vec::new();
    v_traf_body.extend_from_slice(&v_tfhd);
    v_traf_body.extend_from_slice(&v_tfdt);
    v_traf_body.extend_from_slice(&v_trun);
    let v_traf = make_box(b"traf", &v_traf_body);

    let a_tfhd = make_full_box(b"tfhd", 0, 0x020000, &audio_track_id.to_be_bytes());
    let a_tfdt = make_full_box(b"tfdt", 1, 0, &((seq_num as u64 - 1) * 48000).to_be_bytes());
    let mut a_trun_payload = Vec::new();
    a_trun_payload.extend_from_slice(&(audio_samples.len() as u32).to_be_bytes());
    a_trun_payload.extend_from_slice(&0i32.to_be_bytes());
    for s in audio_samples {
        a_trun_payload.extend_from_slice(&1024u32.to_be_bytes());
        a_trun_payload.extend_from_slice(&(s.len() as u32).to_be_bytes());
    }
    let a_trun = make_full_box(b"trun", 0, 0x000301, &a_trun_payload);
    let mut a_traf_body = Vec::new();
    a_traf_body.extend_from_slice(&a_tfhd);
    a_traf_body.extend_from_slice(&a_tfdt);
    a_traf_body.extend_from_slice(&a_trun);
    let a_traf = make_box(b"traf", &a_traf_body);

    let mut moof_body = Vec::new();
    moof_body.extend_from_slice(&mfhd);
    moof_body.extend_from_slice(&v_traf);
    moof_body.extend_from_slice(&a_traf);
    let mut moof = make_box(b"moof", &moof_body);

    let video_payload_len: usize = video_samples.iter().map(|s| s.len()).sum();
    let v_data_offset = (moof.len() + 8) as i32;
    let a_data_offset = (moof.len() + 8 + video_payload_len) as i32;

    let v_trun_start = 8 + mfhd.len() + 8 + v_tfhd.len() + v_tfdt.len();
    moof[v_trun_start + 16..v_trun_start + 20].copy_from_slice(&v_data_offset.to_be_bytes());

    let a_trun_start = 8 + mfhd.len() + v_traf.len() + 8 + a_tfhd.len() + a_tfdt.len();
    moof[a_trun_start + 16..a_trun_start + 20].copy_from_slice(&a_data_offset.to_be_bytes());

    let mut mdat_payload = Vec::new();
    for s in video_samples {
        mdat_payload.extend_from_slice(s);
    }
    for s in audio_samples {
        mdat_payload.extend_from_slice(s);
    }
    let mdat = make_box(b"mdat", &mdat_payload);

    let mut out = moof;
    out.extend_from_slice(&mdat);
    out
}

struct UniformDecoder {
    luma_val: u8,
    chroma_val: u8,
}

impl FrameDecoder for UniformDecoder {
    fn decode_segment(
        &self,
        _init: Vec<u8>,
        _fragment: Vec<u8>,
    ) -> Result<Vec<DecodedFrame>, String> {
        Ok(vec![DecodedFrame {
            width: 64,
            height: 64,
            y_plane: vec![self.luma_val; 64 * 64],
            cb_plane: vec![self.chroma_val; 32 * 32],
            cr_plane: vec![self.chroma_val; 32 * 32],
            y_stride: 64,
            cb_stride: 32,
            cr_stride: 32,
        }])
    }
}

/// Simulates Apple's `EsperVideoSegmentReencoder` returning a **video-only** `moof+mdat`
/// with track_id=1 (even if the init track assigned video_track_id != 1).
struct VideoOnlyReencoder {
    replacement_sample: Vec<u8>,
}

impl SegmentReencoder for VideoOnlyReencoder {
    fn reencode(
        &self,
        _init_bytes: Vec<u8>,
        _fragment_bytes: Vec<u8>,
        _blurred_tiles: Vec<TileId>,
    ) -> Result<Vec<u8>, String> {
        Ok(build_video_only_fragment(
            1,
            1,
            &[
                self.replacement_sample.clone(),
                self.replacement_sample.clone(),
            ],
        ))
    }
}

fn build_signed_dual_track_mp4(video_track_id: u32, audio_track_id: u32) -> Vec<u8> {
    let init = build_init_segment(video_track_id, audio_track_id);
    let parsed_init = parse_init_tracks(&init);
    assert_eq!(parsed_init.video_track_id, Some(video_track_id));
    assert_eq!(parsed_init.audio_track_id, Some(audio_track_id));
    assert_eq!(parsed_init.audio_timescale, 48000);
    assert_eq!(parsed_init.audio_channels, 2);

    let make_aac_samples = |seg: u8| -> Vec<Vec<u8>> {
        (0u8..46)
            .map(|i| vec![0x21, seg, i, 0x44, 0x55, 0x66, 0x77, 0x88])
            .collect()
    };

    let frag1 = build_dual_track_fragment(
        1,
        video_track_id,
        audio_track_id,
        &[
            vec![0x00, 0x00, 0x01, 0x65, 0x11],
            vec![0x00, 0x00, 0x01, 0x41, 0x12],
        ],
        &make_aac_samples(1),
    );
    let frag2 = build_dual_track_fragment(
        2,
        video_track_id,
        audio_track_id,
        &[
            vec![0x00, 0x00, 0x01, 0x65, 0x21],
            vec![0x00, 0x00, 0x01, 0x41, 0x22],
        ],
        &make_aac_samples(2),
    );

    let mut signer = MockHardwareSigner::for_suite(CRYPTO_SUITE_P256_SW_MLDSA);
    let eph = EphemeralSigner::generate();
    let session_id = [0x42u8; 16];
    let anchor = AnchorBuilder::new(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        1_700_000_000_000,
        0x00,
        b"TEST_TSA".to_vec(),
        eph.pubkey(),
        [0u8; 32],
    )
    .build(&signer)
    .unwrap();

    let mut chain = L2SessionEngine::new(anchor.clone(), eph).unwrap();
    let scorecard_cbor = Leaf0Payload::default().to_cbor().unwrap();

    // Compute authentic 64 tile digests matching UniformDecoder (64x64 y=32, cb=32, cr=32)
    let y_plane = vec![32u8; 64 * 64];
    let cb_plane = vec![32u8; 32 * 32];
    let cr_plane = vec![32u8; 32 * 32];
    let frame = Yuv420PlanarFrame {
        y: &y_plane,
        cb: &cb_plane,
        cr: &cr_plane,
        y_stride: 64,
        cb_stride: 32,
        cr_stride: 32,
    };
    let tile_digests = accumulate_video_tile_digests(64, 64, [frame]).unwrap();

    let mut builder = ManifestBuilder::new(session_id, anchor);
    for (seg_idx, frag) in [(1u32, &frag1), (2u32, &frag2)] {
        let mut seed = [0x7Au8; 16];
        seed[0] = seg_idx as u8;
        let units: Vec<AacAccessUnit> = extract_fragment_audio_units(&init, frag)
            .unwrap()
            .into_iter()
            .map(|u| AacAccessUnit {
                pts_ms: u.pts_ms,
                data: u.data,
            })
            .collect();
        let audio_slices = slice_aac(&units);

        let seg_builder = SegmentBuilder::new(seg_idx, seed)
            .with_scorecard(scorecard_cbor.clone())
            .with_segment_bytes(frag)
            .with_tile_digests(tile_digests)
            .with_audio_slices(audio_slices);
        let commit = seg_builder.build().unwrap();
        let record = chain
            .step_segment(&commit.segment_root(), 1000, seg_idx == 2, Some(&signer))
            .unwrap();
        builder.add_segment(record, commit.disclosure);
    }
    chain.stop_session(Some(&mut signer)).unwrap();

    let manifest = builder.build();
    let cbor = serialize_manifest(&manifest).unwrap();
    let jumbf = wrap_jumbf_manifest(&cbor);

    let mut raw_mp4 = init;
    raw_mp4.extend_from_slice(&frag1);
    raw_mp4.extend_from_slice(&frag2);
    replace_esper_uuid(&raw_mp4, &jumbf).unwrap()
}

#[test]
fn test_dual_track_capture_and_verify_exact() {
    let mp4 = build_signed_dual_track_mp4(1, 2);
    let report = verify_session_with_decoder(&mp4, true, None);
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedExact,
        "Dual-track MP4 with compressed AAC slices must verify EXACT: {:?}",
        report.failure_reason
    );
}

#[test]
fn test_audio_mute_redaction_verified_redacted_exact() {
    let mp4 = build_signed_dual_track_mp4(1, 2);
    let mut plan = RedactionPlan::new(2);
    plan.audio_slice_actions = vec![
        AudioRedactionSlice {
            slice_index: 0,
            action: AudioSliceAction::Mute,
        },
        AudioRedactionSlice {
            slice_index: 1,
            action: AudioSliceAction::Mute,
        },
        AudioRedactionSlice {
            slice_index: 2,
            action: AudioSliceAction::Mute,
        },
    ];

    let (redacted_mp4, _manifest) = apply_redaction(&mp4, &plan, None).unwrap();
    let decoder = UniformDecoder {
        luma_val: 32,
        chroma_val: 32,
    };
    let report = verify_session_with_decoder(&redacted_mp4, true, Some(&decoder));
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "Audio Mute redaction must verify VERIFIED_REDACTED_EXACT, got {:?}",
        report.failure_reason
    );
}

#[test]
fn test_audio_beep_redaction_verified_redacted_exact() {
    let mp4 = build_signed_dual_track_mp4(1, 2);
    let mut plan = RedactionPlan::new(1);
    plan.audio_slice_actions = vec![
        AudioRedactionSlice {
            slice_index: 4,
            action: AudioSliceAction::Beep,
        },
        AudioRedactionSlice {
            slice_index: 5,
            action: AudioSliceAction::Beep,
        },
    ];

    let (redacted_mp4, _manifest) = apply_redaction(&mp4, &plan, None).unwrap();
    let decoder = UniformDecoder {
        luma_val: 32,
        chroma_val: 32,
    };
    let report = verify_session_with_decoder(&redacted_mp4, true, Some(&decoder));
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "Audio Beep redaction must verify VERIFIED_REDACTED_EXACT, got {:?}",
        report.failure_reason
    );
}

#[test]
fn test_video_only_reencoder_preserves_audio_even_with_swapped_track_ids() {
    // Track 1 = audio (`soun`), Track 2 = video (`vide`) — catches wrong track_id merging
    let mp4 = build_signed_dual_track_mp4(2, 1);
    let mut plan = RedactionPlan::new(2);
    plan.blurred_tiles = vec![TileId::new(0, 0), TileId::new(0, 1)];
    let reencoder = VideoOnlyReencoder {
        replacement_sample: vec![0x00, 0x00, 0x01, 0x65, 0x99],
    };

    let (redacted_mp4, _manifest) = apply_redaction(&mp4, &plan, Some(&reencoder)).unwrap();
    let decoder = UniformDecoder {
        luma_val: 32,
        chroma_val: 32,
    };
    let report = verify_session_with_decoder(&redacted_mp4, true, Some(&decoder));
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "Video-only reencoder must preserve bit-exact audio and pass verification, got {:?}",
        report.failure_reason
    );
}

#[test]
fn test_combined_video_tile_plus_audio_mute_and_beep_verified_redacted_exact() {
    let mp4 = build_signed_dual_track_mp4(1, 2);
    let mut plan = RedactionPlan::new(2);
    plan.blurred_tiles = vec![TileId::new(3, 4)];
    plan.audio_slice_actions = vec![
        AudioRedactionSlice {
            slice_index: 0,
            action: AudioSliceAction::Mute,
        },
        AudioRedactionSlice {
            slice_index: 1,
            action: AudioSliceAction::Mute,
        },
        AudioRedactionSlice {
            slice_index: 6,
            action: AudioSliceAction::Beep,
        },
        AudioRedactionSlice {
            slice_index: 7,
            action: AudioSliceAction::Beep,
        },
    ];
    let reencoder = VideoOnlyReencoder {
        replacement_sample: vec![0x00, 0x00, 0x01, 0x65, 0xAA],
    };

    let (redacted_mp4, _manifest) = apply_redaction(&mp4, &plan, Some(&reencoder)).unwrap();
    let decoder = UniformDecoder {
        luma_val: 32,
        chroma_val: 32,
    };
    let report = verify_session_with_decoder(&redacted_mp4, true, Some(&decoder));
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact,
        "Combined video tile + audio Mute + audio Beep must verify VERIFIED_REDACTED_EXACT, got {:?}",
        report.failure_reason
    );
}

#[test]
fn test_tampered_unredacted_audio_slice_fails_closed() {
    let mp4 = build_signed_dual_track_mp4(1, 2);
    let mut plan = RedactionPlan::new(2);
    plan.audio_slice_actions = vec![AudioRedactionSlice {
        slice_index: 0,
        action: AudioSliceAction::Mute,
    }];

    let (mut tampered_mp4, _manifest) = apply_redaction(&mp4, &plan, None).unwrap();

    // Flip 1 byte inside an unredacted audio sample (last sample in segment 2 mdat -> slice 19)
    let index = Fmp4Index::parse(&tampered_mp4).unwrap();
    let frag2_range = index.segments[1].segment_range.clone();
    let boxes = parse_sequential(&tampered_mp4[frag2_range.clone()]).unwrap();
    let mdat_box = boxes.iter().find(|b| b.fourcc() == FourCc::MDAT).unwrap();
    let last_audio_byte_idx =
        frag2_range.start + mdat_box.header.offset + mdat_box.header.total_size as usize - 1;
    tampered_mp4[last_audio_byte_idx] ^= 0xFF;

    let decoder = UniformDecoder {
        luma_val: 32,
        chroma_val: 32,
    };
    let report = verify_session_with_decoder(&tampered_mp4, true, Some(&decoder));
    assert_eq!(
        report.authenticity_status,
        AuthenticityStatus::TamperedInvalid,
        "Tampering an unredacted audio slice MUST fail closed with TAMPERED_INVALID"
    );
}

#[test]
fn test_redacted_video_rejects_excessive_audio_duration_and_duplicate_audio_traf() {
    use esper_bmff::{
        parse_moof_children, rebuild_fragment_moof_mdat, replace_segment, MoofChild, TrafChild,
        TrunSample,
    };

    let mp4 = build_signed_dual_track_mp4(1, 2);
    // Legitimately redact slice 19 (final slice) on segment 2
    let mut plan = RedactionPlan::new(2);
    plan.audio_slice_actions = vec![AudioRedactionSlice {
        slice_index: 19,
        action: AudioSliceAction::Mute,
    }];
    let (redacted_mp4, _manifest) = apply_redaction(&mp4, &plan, None).unwrap();

    let decoder = UniformDecoder {
        luma_val: 32,
        chroma_val: 32,
    };
    let ok_report = verify_session_with_decoder(&redacted_mp4, true, Some(&decoder));
    assert_eq!(
        ok_report.authenticity_status,
        AuthenticityStatus::VerifiedRedactedExact
    );

    // 1. Append an extra 500ms audio sample inside slice 19 so total audio duration exceeds
    // max(delta_time_ms=1000, 1000) + 100ms bound (blocks hidden forged speech in redacted slice 19).
    let index = Fmp4Index::parse(&redacted_mp4).unwrap();
    let frag2 = index.segment_bytes(&redacted_mp4, 1).unwrap();
    let boxes = parse_sequential(frag2).unwrap();
    let moof = boxes.iter().find(|b| b.fourcc() == FourCc::MOOF).unwrap();
    let mdat = boxes.iter().find(|b| b.fourcc() == FourCc::MDAT).unwrap();
    let mdat_start = mdat.header.offset + mdat.header.header_size;
    let mut moof_children = parse_moof_children(moof, mdat_start, frag2).unwrap();

    for mc in &mut moof_children {
        if let MoofChild::Traf(t) = mc {
            if t.tfhd().is_some_and(|h| h.track_id == 2) {
                for tc in &mut t.children {
                    if let TrafChild::Trun(trun) = tc {
                        trun.samples.push(TrunSample {
                            duration: Some(48_000), // +1000 ms on top of existing ~1000 ms
                            size: Some(4),
                            flags: None,
                            cto: None,
                            resolved_duration: 48_000,
                            resolved_size: 4,
                            orig_offset: 0,
                            new_payload: vec![0x01, 0x18, 0x20, 0x07],
                        });
                        trun.sample_count += 1;
                    }
                }
            }
        }
    }
    let inflated_frag = rebuild_fragment_moof_mdat(
        &frag2[..moof.header.offset],
        &[],
        &[],
        mdat.header.offset,
        moof_children,
        false,
    );
    let inflated_mp4 = replace_segment(&redacted_mp4, 1, &inflated_frag).unwrap();
    let inflated_rep = verify_session_with_decoder(&inflated_mp4, true, Some(&decoder));
    assert_eq!(
        inflated_rep.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    // 2. Duplicate audio traf in fragment 2 must fail closed
    let mut dup_children = parse_moof_children(moof, mdat_start, frag2).unwrap();
    let extra_audio_traf = {
        let orig_audio = dup_children
            .iter()
            .find_map(|c| match c {
                MoofChild::Traf(t) if t.tfhd().is_some_and(|h| h.track_id == 2) => {
                    let tfhd = t.tfhd().unwrap().clone();
                    Some(MoofChild::Traf(esper_bmff::TrafParsed {
                        children: vec![TrafChild::Tfhd(tfhd)],
                    }))
                }
                _ => None,
            })
            .unwrap();
        orig_audio
    };
    dup_children.push(extra_audio_traf);
    let dup_frag = rebuild_fragment_moof_mdat(
        &frag2[..moof.header.offset],
        &[],
        &[],
        mdat.header.offset,
        dup_children,
        false,
    );
    let dup_mp4 = replace_segment(&redacted_mp4, 1, &dup_frag).unwrap();
    let dup_rep = verify_session_with_decoder(&dup_mp4, true, Some(&decoder));
    assert_eq!(
        dup_rep.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );
}
