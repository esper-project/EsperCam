//! Generates signed demo fixture JPEGs in `web/samples/` from 3 raw baseline JPEGs
//! (original, altered, screen_spoof), or builds synthetic fallback JPEGs if raw paths are omitted.
//!
//! Run:
//!   cargo run -p esper-wasm --example generate_demo_samples -- \
//!     <raw_original.jpg> <raw_altered.jpg> <raw_screen_spoof.jpg> <out_dir>

use esper_attest::build_test_tsa_token_mldsa65;
use esper_crypto::EphemeralSigner;
use esper_jpeg::{
    build_synthetic_baseline_jpeg, extract_tile_digests_from_jpeg, inject_app11_jumbf,
    parse_marker_stream, strip_app11_markers, MARKER_APP11,
};
use esper_jumbf::wrap_jumbf_manifest;
use esper_l1::PhotoSegmentBuilder;
use esper_l2::anchor::build_anchor;
use esper_l2::chain::L2SessionEngine;
use esper_l2::signer::MockHardwareSigner;
use esper_manifest::serialize_manifest;
use esper_types::{
    CanonicalCbor, EsperManifest, Leaf0Payload, TMaxReceipt, CRYPTO_SUITE_P256_SW_MLDSA,
    PROFILE_STANDARD, SPEC_VERSION_U8, T_MAX_RECEIPT_RFC3161, T_MIN_TOKEN_RFC3161,
};
use esper_verify::{verify_session, AuthenticityStatus};
use std::env;
use std::fs;
use std::path::PathBuf;

/// Valid canonical CBOR Leaf 0 (`esper-l1-v1`): `LEAF0_V1_REAR_3D_VERIFIED`.
const LEAF0_3D_VERIFIED_HEX: &str =
    "a60001011b0000018bcfe56800021904b00318700401055821a8000a0118f002185e031901cc0419040b05190d4806190ed80746699556a95556";

/// Valid canonical CBOR Leaf 0 (`esper-l1-v1`): `LEAF0_V1_REAR_PLANAR_CONSISTENT`.
const LEAF0_PLANAR_HEX: &str =
    "a60001011a00030d40021903840318700401055820a8000a0118a0021860031901b8041903de051901c20618c80746555555555555";

fn sign_jpeg_with_scorecard(raw_jpeg: &[u8], scorecard_cbor: Vec<u8>, seed: [u8; 16]) -> Vec<u8> {
    let stripped = strip_app11_markers(raw_jpeg).expect("strip APP11 markers");
    let tile_digests =
        extract_tile_digests_from_jpeg(&stripped).expect("extract baseline DCT tile digests");

    let commitment = PhotoSegmentBuilder::new(seed)
        .with_segment_index(1)
        .with_scorecard(scorecard_cbor)
        .with_stripped_jpeg(&stripped)
        .with_tile_digests(tile_digests)
        .build()
        .expect("build Layer 1 photo commitment");

    let t_min_ms = 1_765_980_000_000u64; // 2025-12-17 UTC demo capture timestamp
    let t_max_ms = t_min_ms + 3_000;

    let mut signer = MockHardwareSigner::new_hybrid();
    let ephemeral = EphemeralSigner::generate();
    let t_min_tok = build_test_tsa_token_mldsa65(&[0xaa; 32], t_min_ms);

    let header_root =
        esper_jpeg::compute_jpeg_header_root(&stripped).expect("compute JPEG header root");
    let meta_hash =
        esper_crypto::compute_manifest_metadata_hash(&seed, None).expect("compute metadata hash");
    let anchor = build_anchor(
        PROFILE_STANDARD,
        CRYPTO_SUITE_P256_SW_MLDSA,
        t_min_ms + 500,
        T_MIN_TOKEN_RFC3161,
        t_min_tok,
        ephemeral.pubkey(),
        header_root,
        meta_hash,
        &signer,
    )
    .expect("build signed anchor");

    let mut engine = L2SessionEngine::new(anchor.clone(), ephemeral).expect("create L2 engine");
    let record = engine
        .step_segment(&commitment.segment_root(), 0, true, Some(&signer))
        .expect("step segment 1");
    let final_chain = *engine.current_chain();
    engine
        .stop_session(Some(&mut signer))
        .expect("stop session");

    let t_max_tok = build_test_tsa_token_mldsa65(&final_chain, t_max_ms);
    let manifest = EsperManifest {
        spec_version: SPEC_VERSION_U8,
        session_id: seed,
        session_anchor: anchor,
        chain_records: vec![record],
        segment_disclosures: vec![commitment.disclosure],
        redacted_leaves: None,
        t_max_receipt: Some(TMaxReceipt::new(T_MAX_RECEIPT_RFC3161, t_max_tok)),
        diagnostics: None,
    };

    let cbor = serialize_manifest(&manifest).expect("serialize manifest");
    let jumbf = wrap_jumbf_manifest(&cbor);
    inject_app11_jumbf(&stripped, &jumbf, 1).expect("inject APP11 JUMBF")
}

fn copy_app11_into_altered(signed_original: &[u8], raw_altered: &[u8]) -> Vec<u8> {
    let stripped_alt = strip_app11_markers(raw_altered).expect("strip altered APP11");
    let markers = parse_marker_stream(signed_original).expect("parse original markers");
    let mut app11_bytes = Vec::new();
    for seg in markers {
        if seg.marker == MARKER_APP11 {
            let total = (seg.payload.len() + 2) as u16;
            app11_bytes.push(0xFF);
            app11_bytes.push(MARKER_APP11);
            app11_bytes.extend_from_slice(&total.to_be_bytes());
            app11_bytes.extend_from_slice(seg.payload);
        }
    }
    assert!(
        !app11_bytes.is_empty(),
        "original JPEG must contain APP11 markers"
    );

    // Insert APP11 right after SOI (0xFF 0xD8).
    let mut out = Vec::with_capacity(app11_bytes.len() + stripped_alt.len());
    out.extend_from_slice(&stripped_alt[..2]);
    out.extend_from_slice(&app11_bytes);
    out.extend_from_slice(&stripped_alt[2..]);
    out
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let (raw_orig, raw_alt, raw_spoof, out_dir) = if args.len() == 5 {
        (
            fs::read(&args[1]).expect("read raw original.jpg"),
            fs::read(&args[2]).expect("read raw altered.jpg"),
            fs::read(&args[3]).expect("read raw screen_spoof.jpg"),
            PathBuf::from(&args[4]),
        )
    } else if args.len() == 2 {
        let base = build_synthetic_baseline_jpeg(512, 384);
        let mut alt = base.clone();
        let len = alt.len();
        alt[len - 12] ^= 0x05;
        (base.clone(), alt, base, PathBuf::from(&args[1]))
    } else {
        eprintln!(
            "Usage: {} <out_dir> | <raw_orig.jpg> <raw_alt.jpg> <raw_spoof.jpg> <out_dir>",
            args[0]
        );
        std::process::exit(2);
    };

    fs::create_dir_all(&out_dir).expect("create samples dir");

    let scorecard_3d = Leaf0Payload::from_cbor_strict_leaf0(
        &hex::decode(LEAF0_3D_VERIFIED_HEX).expect("decode 3D vector hex"),
    )
    .expect("validate 3D Leaf0")
    .to_cbor()
    .expect("re-encode 3D Leaf0");

    let scorecard_planar = Leaf0Payload::from_cbor_strict_leaf0(
        &hex::decode(LEAF0_PLANAR_HEX).expect("decode planar vector hex"),
    )
    .expect("validate planar Leaf0")
    .to_cbor()
    .expect("re-encode planar Leaf0");

    let signed_orig = sign_jpeg_with_scorecard(&raw_orig, scorecard_3d, [0x11; 16]);
    let forged_alt = copy_app11_into_altered(&signed_orig, &raw_alt);
    let signed_spoof = sign_jpeg_with_scorecard(&raw_spoof, scorecard_planar, [0x22; 16]);

    let orig_rep = verify_session(&signed_orig, true);
    assert_eq!(
        orig_rep.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert_eq!(
        orig_rep
            .telemetry_evaluation
            .as_ref()
            .unwrap()
            .overall_verdict
            .as_str(),
        "3D_VERIFIED"
    );
    assert!(orig_rep.time_bounds.t_max.is_some());
    assert!(orig_rep.time_bounds.tsa_pq_protected);
    assert!(!orig_rep.time_bounds.verified_offline);

    let alt_rep = verify_session(&forged_alt, true);
    assert_eq!(
        alt_rep.authenticity_status,
        AuthenticityStatus::TamperedInvalid
    );

    let spoof_rep = verify_session(&signed_spoof, true);
    assert_eq!(
        spoof_rep.authenticity_status,
        AuthenticityStatus::VerifiedExact
    );
    assert_eq!(
        spoof_rep
            .telemetry_evaluation
            .as_ref()
            .unwrap()
            .overall_verdict
            .as_str(),
        "PLANAR_CONSISTENT"
    );

    fs::write(out_dir.join("original.jpg"), &signed_orig).expect("write original.jpg");
    fs::write(out_dir.join("altered.jpg"), &forged_alt).expect("write altered.jpg");
    fs::write(out_dir.join("screen_spoof.jpg"), &signed_spoof).expect("write screen_spoof.jpg");

    println!("Generated demo samples in {}:", out_dir.display());
    println!(
        "  original.jpg     -> {:?}, telemetry={}, verified_offline={}",
        orig_rep.authenticity_status,
        orig_rep
            .telemetry_evaluation
            .unwrap()
            .overall_verdict
            .as_str(),
        orig_rep.time_bounds.verified_offline
    );
    println!("  altered.jpg      -> {:?}", alt_rep.authenticity_status);
    println!(
        "  screen_spoof.jpg -> {:?}, telemetry={}",
        spoof_rep.authenticity_status,
        spoof_rep
            .telemetry_evaluation
            .unwrap()
            .overall_verdict
            .as_str()
    );
}
