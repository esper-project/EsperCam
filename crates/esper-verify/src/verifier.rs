use crate::report::{AuthenticityStatus, CompletenessStatus, RedactionSummary, VerificationReport};
use esper_attest::{
    HardwareTrustRoot, IdentityMode, PqProtection, TimeBoundsInput, TimeBoundsReport, TrustStore,
    TrustVerification,
};
use esper_bmff::{extract_esper_uuid, Fmp4Index};
use esper_crypto::{derive_all_salts, leaf_hash, node_hash, perfect_tree_64, rfc6962_tree_20};
use esper_jumbf::extract_jumbf_manifest;
use esper_l2::verify::{verify_anchor_signatures, verify_segment_record};
use esper_manifest::deserialize_manifest;
use esper_types::{
    CanonicalCbor, EsperManifest, FLAG_CHECKPOINT, FLAG_FINAL, MEDIA_TYPE_JPEG, MEDIA_TYPE_VIDEO,
    SPEC_VERSION, SPEC_VERSION_U8, TAG_CHAIN,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Callback trait for decoding fMP4 fragments into planar frames during tolerant verification (ADR-005).
pub trait FrameDecoder: Send + Sync {
    fn decode_segment(&self, init: Vec<u8>, fragment: Vec<u8>)
        -> Result<Vec<DecodedFrame>, String>;
}

/// Decoded planar 4:2:0 YUV frame used for tile digest computation.
#[derive(Clone, Debug)]
pub struct DecodedFrame {
    pub width: u32,
    pub height: u32,
    pub y_plane: Vec<u8>,
    pub cb_plane: Vec<u8>,
    pub cr_plane: Vec<u8>,
    pub y_stride: usize,
    pub cb_stride: usize,
    pub cr_stride: usize,
}

impl DecodedFrame {
    pub fn as_yuv420(&self) -> esper_l1::Yuv420PlanarFrame<'_> {
        esper_l1::Yuv420PlanarFrame {
            y: &self.y_plane,
            cb: &self.cb_plane,
            cr: &self.cr_plane,
            y_stride: self.y_stride,
            cb_stride: self.cb_stride,
            cr_stride: self.cr_stride,
        }
    }
}

pub fn verify_session(media_bytes: &[u8], allow_test_roots: bool) -> VerificationReport {
    verify_session_with_decoder(media_bytes, allow_test_roots, None)
}

/// Verifies an `.mp4` or `.jpg` capture with additional allowed Apple App Attest App IDs.
pub fn verify_session_with_app_ids(
    media_bytes: &[u8],
    allow_test_roots: bool,
    allowed_app_ids: &[String],
) -> VerificationReport {
    let mut trust_store = TrustStore::new(allow_test_roots);
    for app_id in allowed_app_ids {
        trust_store = trust_store.with_allowed_app_id(app_id);
    }
    verify_session_with_trust_store(media_bytes, &trust_store, None)
}

pub fn verify_session_with_decoder(
    media_bytes: &[u8],
    allow_test_roots: bool,
    decoder: Option<&dyn FrameDecoder>,
) -> VerificationReport {
    let trust_store = TrustStore::new(allow_test_roots);
    verify_session_with_trust_store(media_bytes, &trust_store, decoder)
}

pub fn verify_session_with_trust_store(
    media_bytes: &[u8],
    trust_store: &TrustStore,
    decoder: Option<&dyn FrameDecoder>,
) -> VerificationReport {
    if media_bytes.starts_with(&[0xFF, 0xD8]) {
        return verify_jpeg_session_with_trust_store(media_bytes, trust_store);
    }

    // 1. Locate top-level Esper UUID box
    let jumbf_data = match extract_esper_uuid(media_bytes) {
        Ok(Some(data)) => data,
        Ok(None) => {
            return failure_report(
                AuthenticityStatus::UnverifiableNoManifest,
                "No Esper manifest found in MP4 top-level uuid boxes".into(),
            );
        }
        Err(e) => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!("Failed to parse MP4 boxes: {e}"),
            );
        }
    };

    // 2. Extract JUMBF manifest payload
    let manifest_cbor = match extract_jumbf_manifest(jumbf_data) {
        Ok(cbor) => cbor,
        Err(e) => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!("Invalid JUMBF box packaging: {e}"),
            );
        }
    };

    // 3. Deserialize canonical CBOR manifest
    let manifest = match deserialize_manifest(&manifest_cbor) {
        Ok(m) => m,
        Err(e) => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!("Failed to parse deterministic CBOR manifest: {e}"),
            );
        }
    };

    verify_manifest_and_media_with_trust_store(&manifest, media_bytes, trust_store, decoder)
}

pub fn verify_manifest_and_media(
    manifest: &EsperManifest,
    mp4_bytes: &[u8],
    allow_test_roots: bool,
) -> VerificationReport {
    verify_manifest_and_media_with_decoder(manifest, mp4_bytes, allow_test_roots, None)
}

pub fn verify_manifest_and_media_with_decoder(
    manifest: &EsperManifest,
    mp4_bytes: &[u8],
    allow_test_roots: bool,
    decoder: Option<&dyn FrameDecoder>,
) -> VerificationReport {
    let trust_store = TrustStore::new(allow_test_roots);
    verify_manifest_and_media_with_trust_store(manifest, mp4_bytes, &trust_store, decoder)
}

struct VerifiedManifestCore {
    trust_ver: TrustVerification,
    time_bounds: TimeBoundsReport,
    completeness: CompletenessStatus,
    is_final: bool,
    checkpoints_verified: u64,
}

fn verify_manifest_core(
    manifest: &EsperManifest,
    trust_store: &TrustStore,
) -> Result<VerifiedManifestCore, String> {
    let anchor = &manifest.session_anchor;

    if manifest.spec_version != SPEC_VERSION_U8 || anchor.spec_version != SPEC_VERSION_U8 {
        return Err(format!(
            "Unsupported spec_version (manifest={}, anchor={}, expected={})",
            manifest.spec_version, anchor.spec_version, SPEC_VERSION_U8
        ));
    }

    // 1. Validate signer certificate with TrustStore
    let trust_ver = trust_store
        .validate_signer_cert_at_time(
            anchor.profile_id,
            anchor.crypto_suite_id,
            anchor.signer_certificate_type,
            &anchor.signer_certificate,
            &anchor.hardware_pubkeys,
            Some(anchor.capture_start_unix_ms),
        )
        .map_err(|e| format!("Certificate validation failed: {e}"))?;

    // 2. Verify Anchor Hardware Signatures
    verify_anchor_signatures(anchor)
        .map_err(|e| format!("Anchor hardware signature invalid: {e}"))?;

    // 2b. Verify top-level manifest metadata commitment (session_id + diagnostics)
    let expected_meta_hash = esper_crypto::compute_manifest_metadata_hash(
        &manifest.session_id,
        manifest.diagnostics.as_ref(),
    )
    .map_err(|e| format!("Failed to compute manifest metadata hash: {e}"))?;
    if anchor.metadata_hash != expected_meta_hash {
        return Err(
            "Manifest metadata (session_id/diagnostics) does not match signed anchor metadata_hash"
                .into(),
        );
    }

    // 3. Compute Chain_0 and verify Layer 2 Chain Records up to Final_Chain_Hash
    let tbs = anchor.to_tbs();
    let tbs_cbor = tbs
        .to_cbor()
        .map_err(|e| format!("Failed to encode Anchor_TBS: {e}"))?;
    let tbs_hash = Sha256::digest(&tbs_cbor);
    let mut chain_hasher = Sha256::new();
    chain_hasher.update(TAG_CHAIN.as_bytes());
    chain_hasher.update(tbs_hash);
    let mut current_chain: [u8; 32] = chain_hasher.finalize().into();

    let mut checkpoints_verified = 0u64;
    let mut last_index = 0u64;

    for (i, record) in manifest.chain_records.iter().enumerate() {
        if record.segment_index != last_index + 1 {
            return Err(format!(
                "Discontinuous segment index at index {i}: expected {}, got {}",
                last_index + 1,
                record.segment_index
            ));
        }
        last_index = record.segment_index;

        verify_segment_record(anchor, &current_chain, record)
            .map_err(|e| format!("Segment {} verification failed: {e}", record.segment_index))?;

        if (record.flags & FLAG_FINAL != 0) && (i + 1 != manifest.chain_records.len()) {
            return Err(format!(
                "FLAG_FINAL set prematurely on non-final segment {}",
                record.segment_index
            ));
        }

        if record.segment_index.is_multiple_of(5) && (record.flags & FLAG_CHECKPOINT == 0) {
            return Err(format!(
                "Segment {} missing mandatory 5-segment FLAG_CHECKPOINT hardware counter-signature",
                record.segment_index
            ));
        }

        if (record.flags & FLAG_CHECKPOINT != 0) || (record.flags & FLAG_FINAL != 0) {
            checkpoints_verified += 1;
        }

        let mut next_hasher = Sha256::new();
        next_hasher.update(current_chain);
        next_hasher.update(record.segment_root);
        next_hasher.update((record.delta_time_ms as u16).to_be_bytes());
        current_chain = next_hasher.finalize().into();
    }

    let is_final = manifest
        .chain_records
        .last()
        .map(|r| r.flags & FLAG_FINAL != 0)
        .unwrap_or(false);
    let completeness = if is_final {
        CompletenessStatus::CompleteSession
    } else {
        CompletenessStatus::TruncatedSession
    };

    // 4. Verify Two-Sided Time Bounds using computed Final_Chain_Hash
    let expected_t_max_digest = (!manifest.chain_records.is_empty()).then_some(&current_chain);
    let time_bounds = trust_store
        .verify_time_bounds(&TimeBoundsInput {
            capture_start_unix_ms: anchor.capture_start_unix_ms,
            t_min_token_type: anchor.t_min_token_type,
            t_min_time_token: &anchor.t_min_time_token,
            t_max_receipt: manifest.t_max_receipt.as_ref(),
            expected_t_max_digest,
        })
        .map_err(|e| format!("Time bounds validation failed: {e}"))?;

    Ok(VerifiedManifestCore {
        trust_ver,
        time_bounds,
        completeness,
        is_final,
        checkpoints_verified,
    })
}

pub fn verify_manifest_and_media_with_trust_store(
    manifest: &EsperManifest,
    mp4_bytes: &[u8],
    trust_store: &TrustStore,
    decoder: Option<&dyn FrameDecoder>,
) -> VerificationReport {
    let core = match verify_manifest_core(manifest, trust_store) {
        Ok(c) => c,
        Err(reason) => return failure_report(AuthenticityStatus::TamperedInvalid, reason),
    };
    let anchor = &manifest.session_anchor;
    let trust_ver = core.trust_ver;
    let time_bounds = core.time_bounds;
    let completeness = core.completeness;
    let is_final = core.is_final;
    let checkpoints_verified = core.checkpoints_verified;

    if manifest.segment_disclosures.is_empty()
        || manifest
            .segment_disclosures
            .iter()
            .all(|d| d.scorecard.is_empty())
    {
        return failure_report(
            AuthenticityStatus::TamperedInvalid,
            "No Layer 1 telemetry Leaf 0 payloads found in media container".to_string(),
        );
    }

    let device_model = manifest
        .diagnostics
        .as_ref()
        .and_then(|d| d.get("device_model"))
        .map(String::as_str)
        .unwrap_or("");

    let mut seg_evals = Vec::with_capacity(manifest.segment_disclosures.len());
    let mut segment_scorecard_reports = Vec::with_capacity(manifest.segment_disclosures.len());
    for disclosure in &manifest.segment_disclosures {
        let leaf0 = match esper_types::Leaf0Payload::from_cbor_strict_leaf0(&disclosure.scorecard) {
            Ok(l) => l,
            Err(e) => {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    format!(
                        "Invalid Leaf 0 CBOR in segment {}: {e}",
                        disclosure.segment_index
                    ),
                );
            }
        };
        let ev = match esper_telemetry::evaluate_leaf0_payload(&leaf0) {
            Ok(ev) => ev,
            Err(e) => {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    format!(
                        "Invalid Leaf 0 payload semantics in segment {}: {e}",
                        disclosure.segment_index
                    ),
                );
            }
        };
        let Some(rep) = esper_telemetry::build_segment_report(
            disclosure.segment_index as u32,
            &disclosure.scorecard,
        ) else {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!(
                    "Failed to build Leaf 0 report in segment {}",
                    disclosure.segment_index
                ),
            );
        };
        seg_evals.push((disclosure.segment_index as u32, ev));
        segment_scorecard_reports.push(rep);
    }

    let session_eval = esper_telemetry::evaluate_video_segments(&seg_evals);
    let summary_obj = esper_telemetry::summarize_reports(&segment_scorecard_reports, device_model);
    let summary_text = if session_eval.overall_verdict == esper_telemetry::Verdict::TelemetryAbsent
    {
        "Layer 1 physical telemetry not recorded (telemetry-blind video capture).".to_string()
    } else {
        esper_telemetry::generate_session_physical_context_summary(&session_eval)
    };
    let telemetry_evaluation = Some(session_eval);
    let (physical_context_summary, scorecard_summary) = (summary_text, Some(summary_obj));
    let segment_scorecards = Some(segment_scorecard_reports);

    let mut any_segment_redacted = false;
    let mut redaction_map = Vec::new();

    // Verify Layer 1 for each segment against MP4 fragments
    match Fmp4Index::parse(mp4_bytes) {
        Ok(index) => {
            if let Err(err) = index.validate_strict_top_level_coverage(mp4_bytes) {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    format!("fMP4 top-level box validation failed: {err}"),
                );
            }
            let Some(init_bytes) = index.init_segment_bytes(mp4_bytes) else {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    "Invalid or out-of-bounds fMP4 initialization segment".to_string(),
                );
            };
            let expected_init_root = esper_bmff::compute_fmp4_init_root(init_bytes);
            if anchor.segment_0_root != expected_init_root {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    "fMP4 init segment (ftyp/moov) does not match signed anchor.segment_0_root"
                        .to_string(),
                );
            }

            if index.segment_count() != manifest.chain_records.len()
                || manifest.segment_disclosures.len() != manifest.chain_records.len()
            {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    format!(
                        "Structure count mismatch: MP4 fragments ({}), chain records ({}), disclosures ({})",
                        index.segment_count(),
                        manifest.chain_records.len(),
                        manifest.segment_disclosures.len()
                    ),
                );
            }

            if let Err(err) = validate_manifest_redacted_leaves(manifest, false) {
                return failure_report(AuthenticityStatus::TamperedInvalid, err);
            }

            for (idx, (record, disclosure)) in manifest
                .chain_records
                .iter()
                .zip(manifest.segment_disclosures.iter())
                .enumerate()
            {
                if record.segment_index != disclosure.segment_index {
                    return failure_report(
                        AuthenticityStatus::TamperedInvalid,
                        format!(
                            "Mismatched segment index at position {idx}: chain record has {}, disclosure has {}",
                            record.segment_index, disclosure.segment_index
                        ),
                    );
                }

                let branch_b = match disclosure.branch_b {
                    Some(b) => b,
                    None => {
                        return failure_report(
                            AuthenticityStatus::TamperedInvalid,
                            format!(
                                "Missing branch_b in segment {} disclosure",
                                record.segment_index
                            ),
                        );
                    }
                };

                let fragment_bytes = match index.segment_bytes(mp4_bytes, idx) {
                    Some(b) => b,
                    None => {
                        return failure_report(
                            AuthenticityStatus::TamperedInvalid,
                            format!("Segment fragment {idx} missing in MP4"),
                        );
                    }
                };

                let segment_redacted_leaves: Vec<_> = manifest
                    .redacted_leaves
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter(|e| e.segment_index == record.segment_index)
                    .collect();

                let is_redacted = !segment_redacted_leaves.is_empty()
                    || disclosure.salt_disclosure.seed.is_none()
                    || disclosure.salt_disclosure.punctured_nodes.is_some();

                if !is_redacted {
                    // Path A: Unredacted video segment
                    let seed = match disclosure.salt_disclosure.seed {
                        Some(s) => s,
                        None => {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Unredacted segment {} missing seed in salt disclosure",
                                    record.segment_index
                                ),
                            );
                        }
                    };

                    let salts = derive_all_salts(&seed);
                    let leaf_0 = leaf_hash(&salts[0], &disclosure.scorecard);
                    let leaf_1 = leaf_hash(&salts[1], fragment_bytes);
                    let branch_a = node_hash(&leaf_0, &leaf_1);
                    let computed_root = node_hash(&branch_a, &branch_b);

                    if computed_root != record.segment_root {
                        return failure_report(
                            AuthenticityStatus::TamperedInvalid,
                            format!(
                                "Leaf 1 hash mismatch for segment {}: computed root does not match chain record",
                                record.segment_index
                            ),
                        );
                    }

                    if let Some(dk_table) = &disclosure.dk_table {
                        if dk_table.media_type != MEDIA_TYPE_VIDEO {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Invalid DkTable media_type {} in unredacted video segment {} (expected {})",
                                    dk_table.media_type, record.segment_index, MEDIA_TYPE_VIDEO
                                ),
                            );
                        }
                        if dk_table.tiles.len() != 64 {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Invalid DkTable size in unredacted video segment {}: expected 64, got {}",
                                    record.segment_index,
                                    dk_table.tiles.len()
                                ),
                            );
                        }
                        if dk_table.tiles.iter().any(|t| t.len() != 24) {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Invalid DkTable tile digest length in unredacted video segment {} (expected 24 bytes)",
                                    record.segment_index
                                ),
                            );
                        }
                    }
                } else {
                    // Path B: Redacted video segment
                    any_segment_redacted = true;

                    let dk_table = match &disclosure.dk_table {
                        Some(t) => t,
                        None => {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Missing DkTable in redacted segment {} disclosure",
                                    record.segment_index
                                ),
                            );
                        }
                    };

                    if dk_table.tiles.len() != 64 {
                        return failure_report(
                            AuthenticityStatus::TamperedInvalid,
                            format!(
                                "Invalid DkTable size in segment {}: expected 64, got {}",
                                record.segment_index,
                                dk_table.tiles.len()
                            ),
                        );
                    }
                    if dk_table.media_type != MEDIA_TYPE_VIDEO {
                        return failure_report(
                            AuthenticityStatus::TamperedInvalid,
                            format!(
                                "Invalid DkTable media_type {} in video segment {} (expected {})",
                                dk_table.media_type, record.segment_index, MEDIA_TYPE_VIDEO
                            ),
                        );
                    }

                    // Pre-redaction Leaf 1 hash (must be present in redacted_leaves)
                    let orig_leaf_1 = match segment_redacted_leaves
                        .iter()
                        .find(|e| e.leaf_index == 1)
                        .map(|e| e.leaf_hash)
                    {
                        Some(h) => h,
                        None => {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Missing original leaf_1 hash in redacted_leaves for redacted segment {}",
                                    record.segment_index
                                ),
                            );
                        }
                    };

                    // Map authorized redacted tile leaves (leaf 2..66 corresponds to tile k = leaf - 2 in 0..63)
                    let authorized_redacted_tile_leaves: HashMap<u8, [u8; 32]> =
                        segment_redacted_leaves
                            .iter()
                            .filter(|e| (2..66).contains(&e.leaf_index))
                            .map(|e| (e.leaf_index - 2, e.leaf_hash))
                            .collect();

                    // Map authorized redacted audio leaves (leaf 66..86 corresponds to audio slice m = leaf - 66 in 0..19)
                    let authorized_redacted_audio_leaves: HashMap<u8, [u8; 32]> =
                        segment_redacted_leaves
                            .iter()
                            .filter(|e| (66..86).contains(&e.leaf_index))
                            .map(|e| (e.leaf_index - 66, e.leaf_hash))
                            .collect();

                    // Require FrameDecoder for redacted video segments
                    let dec = match decoder {
                        Some(d) => d,
                        None => {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Cannot verify redacted video segment {}: FrameDecoder required for media tile verification",
                                    record.segment_index
                                ),
                            );
                        }
                    };

                    let init_bytes = match index.init_segment_bytes(mp4_bytes) {
                        Some(b) => b.to_vec(),
                        None => {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                "Invalid or out-of-bounds fMP4 initialization segment".to_string(),
                            );
                        }
                    };
                    let audio_report = match esper_bmff::extract_fragment_audio_units_with_report(
                        &init_bytes,
                        fragment_bytes,
                    ) {
                        Ok(report) => report,
                        Err(e) => {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Failed to extract audio units for segment {}: {e}",
                                    record.segment_index
                                ),
                            );
                        }
                    };
                    if audio_report.has_zero_byte_timed_sample {
                        return failure_report(
                            AuthenticityStatus::TamperedInvalid,
                            format!(
                                "Zero-byte timed audio sample forbidden in redacted segment {}",
                                record.segment_index
                            ),
                        );
                    }
                    let max_allowed_audio_ms = record.delta_time_ms.max(1000).saturating_add(100);
                    if audio_report.total_duration_ms > max_allowed_audio_ms {
                        return failure_report(
                            AuthenticityStatus::TamperedInvalid,
                            format!(
                                "Audio duration {} ms exceeds bound {} ms in redacted segment {}",
                                audio_report.total_duration_ms,
                                max_allowed_audio_ms,
                                record.segment_index
                            ),
                        );
                    }
                    let aac_units: Vec<esper_l1::AacAccessUnit> = audio_report
                        .units
                        .into_iter()
                        .map(|u| esper_l1::AacAccessUnit::new(u.pts_ms, u.data))
                        .collect();
                    let current_audio_slices = esper_l1::slice_aac(&aac_units);

                    let frames = match dec.decode_segment(init_bytes, fragment_bytes.to_vec()) {
                        Ok(f) => f,
                        Err(e) => {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Frame decoding failed for segment {}: {e}",
                                    record.segment_index
                                ),
                            );
                        }
                    };

                    if frames.is_empty() {
                        return failure_report(
                            AuthenticityStatus::TamperedInvalid,
                            format!(
                                "Decoder produced 0 frames for segment {}",
                                record.segment_index
                            ),
                        );
                    }

                    let width = frames[0].width;
                    let height = frames[0].height;
                    let mut accumulator = match esper_l1::VideoTileAccumulator::new(width, height) {
                        Ok(acc) => acc,
                        Err(e) => {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!("Failed to initialize tile accumulator: {e}"),
                            );
                        }
                    };

                    for frame in &frames {
                        if frame.width != width || frame.height != height {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Inconsistent decoded frame dimensions ({}x{} vs {}x{}) in segment {}",
                                    frame.width, frame.height, width, height, record.segment_index
                                ),
                            );
                        }
                        let yuv = frame.as_yuv420();
                        if let Err(e) = accumulator.add_frame(&yuv) {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!("Failed to accumulate frame: {e}"),
                            );
                        }
                    }

                    let decoded_digests = match accumulator.finish() {
                        Ok(d) => d,
                        Err(e) => {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!("Failed to finish tile digests: {e}"),
                            );
                        }
                    };

                    for (k, decoded_digest) in decoded_digests.iter().enumerate() {
                        let k_u8 = k as u8;
                        if authorized_redacted_tile_leaves.contains_key(&k_u8) {
                            if !dk_table.tiles[k].is_empty() {
                                return failure_report(
                                    AuthenticityStatus::TamperedInvalid,
                                    format!(
                                        "Redacted tile {} in segment {} leaked plaintext digest in DkTable",
                                        k + 1,
                                        record.segment_index
                                    ),
                                );
                            }
                        } else {
                            let orig_digest_slice = &dk_table.tiles[k];
                            if orig_digest_slice.len() != 24 {
                                return failure_report(
                                    AuthenticityStatus::TamperedInvalid,
                                    format!(
                                        "Invalid tile digest length {} for tile {}",
                                        orig_digest_slice.len(),
                                        k + 1
                                    ),
                                );
                            }
                            let orig_digest: &[u8; 24] =
                                match orig_digest_slice.as_slice().try_into() {
                                    Ok(d) => d,
                                    Err(_) => {
                                        return failure_report(
                                            AuthenticityStatus::TamperedInvalid,
                                            format!("Tile {k} digest is not 24 bytes"),
                                        );
                                    }
                                };

                            if let Err(e) = esper_l1::distance::check_tile_distance_default(
                                orig_digest,
                                decoded_digest,
                            ) {
                                return failure_report(
                                    AuthenticityStatus::TamperedInvalid,
                                    format!("Unredacted tile {} exceeded tolerance thresholds in segment {}: {e}", k + 1, record.segment_index),
                                );
                            }
                        }
                    }

                    // Verify punctured seed tree (unpunctured root seed is forbidden on redacted segments)
                    if disclosure.salt_disclosure.seed.is_some() {
                        return failure_report(
                            AuthenticityStatus::TamperedInvalid,
                            format!(
                                "Unpunctured root seed is forbidden in redacted segment {}",
                                record.segment_index
                            ),
                        );
                    }
                    if let Some(nodes) = &disclosure.salt_disclosure.punctured_nodes {
                        let derived_salts = match esper_crypto::derive_disclosed_salts(nodes) {
                            Ok(s) => s,
                            Err(e) => {
                                return failure_report(
                                    AuthenticityStatus::TamperedInvalid,
                                    format!(
                                        "Failed to derive disclosed salts in segment {}: {e}",
                                        record.segment_index
                                    ),
                                );
                            }
                        };

                        // Security check: Assert that NO salt for any redacted leaf is derivable
                        if derived_salts.contains_key(&1) {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!("Salt for redacted leaf 1 was improperly disclosed in segment {}", record.segment_index),
                            );
                        }
                        for &k_u8 in authorized_redacted_tile_leaves.keys() {
                            let leaf_idx = k_u8 + 2;
                            if derived_salts.contains_key(&leaf_idx) {
                                return failure_report(
                                    AuthenticityStatus::TamperedInvalid,
                                    format!("Salt for redacted tile leaf {leaf_idx} was improperly disclosed in segment {}", record.segment_index),
                                );
                            }
                        }
                        for &m_u8 in authorized_redacted_audio_leaves.keys() {
                            let leaf_idx = m_u8 + 66;
                            if derived_salts.contains_key(&leaf_idx) {
                                return failure_report(
                                    AuthenticityStatus::TamperedInvalid,
                                    format!("Salt for redacted audio leaf {leaf_idx} was improperly disclosed in segment {}", record.segment_index),
                                );
                            }
                        }

                        let salt_0 = match derived_salts.get(&0) {
                            Some(s) => s,
                            None => {
                                return failure_report(
                                    AuthenticityStatus::TamperedInvalid,
                                    format!("Missing salt for leaf 0 in punctured disclosure for segment {}", record.segment_index),
                                );
                            }
                        };

                        let leaf_0 = leaf_hash(salt_0, &disclosure.scorecard);
                        let branch_a = node_hash(&leaf_0, &orig_leaf_1);

                        let mut leaves = [[0u8; 32]; 86];
                        leaves[0] = leaf_0;
                        leaves[1] = orig_leaf_1;

                        for k in 0..64 {
                            let k_u8 = k as u8;
                            if let Some(&declared_hash) = authorized_redacted_tile_leaves.get(&k_u8)
                            {
                                leaves[k + 2] = declared_hash;
                            } else {
                                let leaf_idx = (k + 2) as u8;
                                let salt_k = match derived_salts.get(&leaf_idx) {
                                    Some(s) => s,
                                    None => {
                                        return failure_report(
                                            AuthenticityStatus::TamperedInvalid,
                                            format!("Missing salt for unredacted tile leaf {leaf_idx} in segment {}", record.segment_index),
                                        );
                                    }
                                };
                                leaves[k + 2] = leaf_hash(salt_k, &dk_table.tiles[k]);
                            }
                        }

                        for m in 0..20 {
                            let m_u8 = m as u8;
                            if let Some(&declared_hash) =
                                authorized_redacted_audio_leaves.get(&m_u8)
                            {
                                leaves[m + 66] = declared_hash;
                            } else {
                                let leaf_idx = (m + 66) as u8;
                                let salt_m = match derived_salts.get(&leaf_idx) {
                                    Some(s) => s,
                                    None => {
                                        return failure_report(
                                            AuthenticityStatus::TamperedInvalid,
                                            format!("Missing salt for audio leaf {leaf_idx} in segment {}", record.segment_index),
                                        );
                                    }
                                };
                                leaves[m + 66] = leaf_hash(salt_m, &current_audio_slices[m]);
                            }
                        }

                        let grid_leaves: [[u8; 32]; 64] = std::array::from_fn(|i| leaves[i + 2]);
                        let grid_root = perfect_tree_64(&grid_leaves);
                        let audio_leaves: [[u8; 32]; 20] = std::array::from_fn(|i| leaves[i + 66]);
                        let audio_root = rfc6962_tree_20(&audio_leaves);
                        let expected_branch_b = node_hash(&grid_root, &audio_root);
                        if expected_branch_b != branch_b {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Branch B does not match DkTable digests in segment {}",
                                    record.segment_index
                                ),
                            );
                        }

                        let computed_root = node_hash(&branch_a, &branch_b);
                        if computed_root != record.segment_root {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!(
                                    "Redacted root mismatch against chain record in segment {}",
                                    record.segment_index
                                ),
                            );
                        }
                    } else {
                        return failure_report(
                            AuthenticityStatus::TamperedInvalid,
                            format!(
                                "Missing seed and punctured nodes in segment {}",
                                record.segment_index
                            ),
                        );
                    }

                    let mut redacted_tiles: Vec<u8> = authorized_redacted_tile_leaves
                        .keys()
                        .map(|&k| k + 1)
                        .collect();
                    redacted_tiles.sort_unstable();
                    let mut redacted_audio_slices: Vec<u8> =
                        authorized_redacted_audio_leaves.keys().copied().collect();
                    redacted_audio_slices.sort_unstable();

                    redaction_map.push(RedactionSummary {
                        segment_index: record.segment_index,
                        redacted_tiles,
                        redacted_audio_slices,
                        raw_bytes_redacted: true,
                    });
                }
            }
        }
        Err(e) => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!("Failed to parse fMP4 index: {e}"),
            );
        }
    }

    // If session is complete and all checks pass
    let authenticity_status = if is_final {
        if any_segment_redacted {
            AuthenticityStatus::VerifiedRedactedExact
        } else {
            AuthenticityStatus::VerifiedExact
        }
    } else {
        AuthenticityStatus::VerifiedIncomplete
    };

    let session_id_hex = hex::encode(manifest.session_id);
    let total_delta_ms: u64 = manifest.chain_records.iter().map(|r| r.delta_time_ms).sum();
    let duration_seconds = total_delta_ms as f64 / 1000.0;

    let suite_str = format!("0x{:04x}", anchor.crypto_suite_id);

    VerificationReport {
        spec_version: SPEC_VERSION.to_string(),
        authenticity_status,
        hardware_trust_root: trust_ver.hardware_trust_root,
        identity_mode: trust_ver.identity_mode,
        crypto_suite: suite_str,
        pq_protection: trust_ver.pq_protection,
        time_bounds,
        completeness,
        redaction_map,
        physical_context_summary,
        telemetry_evaluation,
        scorecard_summary,
        segment_scorecards,
        session_id: Some(session_id_hex),
        segment_count: Some(manifest.chain_records.len() as u64),
        duration_seconds: Some(duration_seconds),
        failure_reason: None,
        tampered_segments: None,
        checkpoints_verified: Some(checkpoints_verified),
    }
}

pub fn verify_jpeg_session(jpeg_bytes: &[u8], allow_test_roots: bool) -> VerificationReport {
    let trust_store = TrustStore::new(allow_test_roots);
    verify_jpeg_session_with_trust_store(jpeg_bytes, &trust_store)
}

pub fn verify_jpeg_session_with_trust_store(
    jpeg_bytes: &[u8],
    trust_store: &TrustStore,
) -> VerificationReport {
    // 1. Locate and extract APP11 JUMBF payload
    let jumbf_data = match esper_jpeg::extract_app11_jumbf(jpeg_bytes) {
        Ok(data) => data,
        Err(esper_jpeg::App11Error::NoApp11Found) => {
            return failure_report(
                AuthenticityStatus::UnverifiableNoManifest,
                "No Esper manifest found in JPEG APP11 segments".into(),
            );
        }
        Err(e) => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!("Failed to parse JPEG APP11 markers: {e}"),
            );
        }
    };

    // 2. Extract JUMBF manifest payload
    let manifest_cbor = match extract_jumbf_manifest(&jumbf_data) {
        Ok(cbor) => cbor,
        Err(e) => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!("Invalid JUMBF box packaging: {e}"),
            );
        }
    };

    // 3. Deserialize canonical CBOR manifest
    let manifest = match deserialize_manifest(&manifest_cbor) {
        Ok(m) => m,
        Err(e) => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!("Failed to parse deterministic CBOR manifest: {e}"),
            );
        }
    };

    let core = match verify_manifest_core(&manifest, trust_store) {
        Ok(c) => c,
        Err(reason) => return failure_report(AuthenticityStatus::TamperedInvalid, reason),
    };
    let anchor = &manifest.session_anchor;
    let trust_ver = core.trust_ver;
    let time_bounds = core.time_bounds;
    let completeness = core.completeness;
    let is_final = core.is_final;
    let checkpoints_verified = core.checkpoints_verified;

    // Strip APP11 markers for canonical Leaf 1 bytes
    let stripped_jpeg = match esper_jpeg::strip_app11_markers(jpeg_bytes) {
        Ok(b) => b,
        Err(e) => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!("Failed to strip APP11 markers: {e}"),
            );
        }
    };

    // Authenticate immutable pre-SOS JPEG headers (SOF0/DQT/APP/COM) on both unredacted and redacted photos
    let expected_header_root = match esper_jpeg::compute_jpeg_header_root(&stripped_jpeg) {
        Ok(h) => h,
        Err(e) => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!("Failed to hash immutable JPEG container headers: {e}"),
            );
        }
    };
    if anchor.segment_0_root != expected_header_root {
        return failure_report(
            AuthenticityStatus::TamperedInvalid,
            "JPEG container headers (SOF0/DQT/APP/COM) do not match signed anchor.segment_0_root"
                .into(),
        );
    }

    // Enforce single-segment photo constraints (manifest.chain_records.len() == 1 and record.segment_index == 1)
    if manifest.chain_records.len() != 1 || manifest.segment_disclosures.len() != 1 {
        return failure_report(
            AuthenticityStatus::TamperedInvalid,
            format!(
                "Photo manifest violates single-segment constraint: found {} chain records, {} disclosures",
                manifest.chain_records.len(),
                manifest.segment_disclosures.len()
            ),
        );
    }

    let record = &manifest.chain_records[0];
    let disclosure = &manifest.segment_disclosures[0];

    if record.segment_index != 1 {
        return failure_report(
            AuthenticityStatus::TamperedInvalid,
            format!(
                "Photo manifest violates single-segment constraint: segment_index must be 1, got {}",
                record.segment_index
            ),
        );
    }
    if disclosure.segment_index != record.segment_index {
        return failure_report(
            AuthenticityStatus::TamperedInvalid,
            format!(
                "Mismatched segment index: chain record has {}, disclosure has {}",
                record.segment_index, disclosure.segment_index
            ),
        );
    }

    // Decode strict Leaf 0 physical telemetry CBOR (<= 128 bytes, RFC 8949 CDE)
    if disclosure.scorecard.is_empty() {
        return failure_report(
            AuthenticityStatus::TamperedInvalid,
            "No Layer 1 telemetry Leaf 0 payloads found in media container".to_string(),
        );
    }
    let device_model = manifest
        .diagnostics
        .as_ref()
        .and_then(|d| d.get("device_model"))
        .map(String::as_str)
        .unwrap_or("");
    let leaf0 = match esper_types::Leaf0Payload::from_cbor_strict_leaf0(&disclosure.scorecard) {
        Ok(l) => l,
        Err(e) => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!("Invalid Leaf 0 CBOR in photo segment: {e}"),
            );
        }
    };
    let ev = match esper_telemetry::evaluate_leaf0_payload(&leaf0) {
        Ok(ev) => ev,
        Err(e) => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!("Invalid Leaf 0 payload semantics in photo segment: {e}"),
            );
        }
    };
    let Some(seg_report) = esper_telemetry::build_segment_report(
        disclosure.segment_index as u32,
        &disclosure.scorecard,
    ) else {
        return failure_report(
            AuthenticityStatus::TamperedInvalid,
            "Failed to build Leaf 0 report in photo segment".to_string(),
        );
    };
    let physical_context_summary = esper_telemetry::generate_physical_context_summary(&leaf0);
    let session_eval = esper_telemetry::evaluate_photo_session(ev);
    let scorecard_summary = Some(esper_telemetry::summarize_reports(
        std::slice::from_ref(&seg_report),
        device_model,
    ));
    let segment_scorecards = Some(vec![seg_report]);
    let telemetry_evaluation = Some(session_eval);

    let branch_b = match disclosure.branch_b {
        Some(b) => b,
        None => {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                "Missing branch_b in photo segment disclosure".into(),
            );
        }
    };

    if let Err(err) = validate_manifest_redacted_leaves(&manifest, true) {
        return failure_report(AuthenticityStatus::TamperedInvalid, err);
    }

    let mut redaction_map = Vec::new();
    let has_redacted_leaves = manifest
        .redacted_leaves
        .as_ref()
        .map(|l| !l.is_empty())
        .unwrap_or(false);

    let is_redacted = has_redacted_leaves
        || disclosure.salt_disclosure.seed.is_none()
        || disclosure.salt_disclosure.punctured_nodes.is_some();

    let authenticity_status = if !is_redacted {
        // Path A: Unredacted photo
        let seed = match disclosure.salt_disclosure.seed {
            Some(s) => s,
            None => {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    "Unredacted photo missing seed in salt disclosure".into(),
                );
            }
        };

        let salts = derive_all_salts(&seed);
        let leaf_0 = leaf_hash(&salts[0], &disclosure.scorecard);
        let leaf_1 = leaf_hash(&salts[1], &stripped_jpeg);
        let branch_a = node_hash(&leaf_0, &leaf_1);
        let computed_root = node_hash(&branch_a, &branch_b);

        if computed_root != record.segment_root {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!(
                    "Leaf 1 hash mismatch for photo segment {}: computed root does not match chain record",
                    record.segment_index
                ),
            );
        }

        // Verify DCT tile digests against stripped JPEG if dk_table is present
        if let Some(dk_table) = &disclosure.dk_table {
            if dk_table.media_type != MEDIA_TYPE_JPEG {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    format!(
                        "Invalid DkTable media_type {} in photo disclosure (expected {})",
                        dk_table.media_type, MEDIA_TYPE_JPEG
                    ),
                );
            }
            if dk_table.tiles.len() != 64 {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    format!(
                        "Invalid DkTable size in photo disclosure: expected 64, got {}",
                        dk_table.tiles.len()
                    ),
                );
            }
            match esper_jpeg::extract_tile_digests_from_jpeg(&stripped_jpeg) {
                Ok(extracted) => {
                    for (k, expected) in dk_table.tiles.iter().enumerate() {
                        if &extracted[k][..] != expected.as_slice() {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!("Tile digest mismatch for tile {k}"),
                            );
                        }
                    }
                }
                Err(e) => {
                    return failure_report(
                        AuthenticityStatus::TamperedInvalid,
                        format!("Failed to extract tile digests: {e}"),
                    );
                }
            }
        }

        if is_final {
            AuthenticityStatus::VerifiedExact
        } else {
            AuthenticityStatus::VerifiedIncomplete
        }
    } else {
        // Path B: Redacted photo
        let (dct_image, eoi_end_offset) =
            match esper_jpeg::extract_dct_coefficients_with_eoi_offset(&stripped_jpeg) {
                Ok(res) => res,
                Err(e) => {
                    return failure_report(
                        AuthenticityStatus::TamperedInvalid,
                        format!("Failed to extract DCT coefficients: {e}"),
                    );
                }
            };
        if eoi_end_offset != stripped_jpeg.len() {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!(
                    "Redacted JPEG contains {} unauthenticated trailing bytes after EOI",
                    stripped_jpeg.len() - eoi_end_offset
                ),
            );
        }

        let current_digests = esper_jpeg::compute_tile_digests(&dct_image);

        let dk_table = match &disclosure.dk_table {
            Some(t) => t,
            None => {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    "Missing DkTable in redacted photo disclosure".into(),
                );
            }
        };

        if dk_table.tiles.len() != 64 {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!(
                    "Invalid DkTable size: expected 64, got {}",
                    dk_table.tiles.len()
                ),
            );
        }
        if dk_table.media_type != MEDIA_TYPE_JPEG {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                format!(
                    "Invalid DkTable media_type {} in redacted photo disclosure (expected {})",
                    dk_table.media_type, MEDIA_TYPE_JPEG
                ),
            );
        }

        // Collect all declared redacted leaves for this segment
        let segment_redacted_leaves = manifest
            .redacted_leaves
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .filter(|e| e.segment_index == record.segment_index)
            .collect::<Vec<_>>();

        // Pre-redaction Leaf 1 hash (must be present in redacted_leaves)
        let orig_leaf_1 = match segment_redacted_leaves
            .iter()
            .find(|e| e.leaf_index == 1)
            .map(|e| e.leaf_hash)
        {
            Some(h) => h,
            None => {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    "Missing original leaf_1 hash in redacted_leaves for redacted photo".into(),
                );
            }
        };

        // Map authorized redacted tile leaves (leaf_index in 2..66 corresponds to tile k = leaf_index - 2)
        let authorized_redacted_tile_leaves = segment_redacted_leaves
            .iter()
            .filter(|e| e.leaf_index >= 2 && e.leaf_index < 66)
            .map(|e| (e.leaf_index - 2, e.leaf_hash))
            .collect::<std::collections::HashMap<u8, [u8; 32]>>();

        let grid = esper_jpeg::compute_disjoint_grid_mcus(
            dct_image.header.mcu_cols,
            dct_image.header.mcu_rows,
        );

        let mut redacted_tiles = Vec::new();
        for (k, orig_digest) in dk_table.tiles.iter().enumerate() {
            let k_u8 = k as u8;
            if authorized_redacted_tile_leaves.contains_key(&k_u8) {
                if !orig_digest.is_empty() {
                    return failure_report(
                        AuthenticityStatus::TamperedInvalid,
                        format!("Redacted tile {} leaked plaintext digest in DkTable", k + 1),
                    );
                }

                // Security check 2: Verify canonical lossless wipe coefficients unconditionally (DC=0, AC=0)
                if let Some(tile_bounds) = grid.get(k) {
                    for my in tile_bounds.y_range() {
                        for mx in tile_bounds.x_range() {
                            let mcu_idx = (my * dct_image.header.mcu_cols + mx) as usize;
                            if let Some(mcu) = dct_image.mcus.get(mcu_idx) {
                                for blocks in &mcu.component_blocks {
                                    for block in blocks {
                                        for &coeff in &block.coeffs {
                                            if coeff != 0 {
                                                return failure_report(
                                                    AuthenticityStatus::TamperedInvalid,
                                                    format!(
                                                        "Redacted tile {} contains non-zero DCT coefficients (must be canonical lossless wipe DC=0, AC=0)",
                                                        k + 1
                                                    ),
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                redacted_tiles.push((k + 1) as u8);
            } else if &current_digests[k][..] != orig_digest.as_slice() {
                // Security check 1: Untouched tile was altered without authorized redaction disclosure
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    format!(
                        "Untouched tile {} was altered without authorized redaction disclosure (missing leaf {} in redacted_leaves)",
                        k + 1,
                        k + 2
                    ),
                );
            }
        }

        // Include any authorized tiles that had identical digests (edge case)
        for &k_u8 in authorized_redacted_tile_leaves.keys() {
            let tile_num = k_u8 + 1;
            if !redacted_tiles.contains(&tile_num) {
                redacted_tiles.push(tile_num);
            }
        }
        redacted_tiles.sort_unstable();
        redacted_tiles.dedup();

        // Security check 3: Verify Merkle tree root and Branch B with punctured salt tree
        // (unpunctured root seed is forbidden in redacted disclosures)
        if disclosure.salt_disclosure.seed.is_some() {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                "Unpunctured root seed is forbidden in redacted photo disclosure".into(),
            );
        }
        if let Some(nodes) = &disclosure.salt_disclosure.punctured_nodes {
            let derived_salts = match esper_crypto::derive_disclosed_salts(nodes) {
                Ok(s) => s,
                Err(e) => {
                    return failure_report(
                        AuthenticityStatus::TamperedInvalid,
                        format!("Failed to derive disclosed salts from punctured nodes: {e}"),
                    );
                }
            };

            // Assert that salts for redacted leaves were not disclosed
            if derived_salts.contains_key(&1) {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    "Salt for redacted leaf 1 was improperly disclosed in punctured seed tree"
                        .into(),
                );
            }
            for &k_u8 in authorized_redacted_tile_leaves.keys() {
                let leaf_idx = k_u8 + 2;
                if derived_salts.contains_key(&leaf_idx) {
                    return failure_report(
                        AuthenticityStatus::TamperedInvalid,
                        format!("Salt for redacted leaf {leaf_idx} was improperly disclosed in punctured seed tree"),
                    );
                }
            }

            let salt_0 = match derived_salts.get(&0) {
                Some(s) => s,
                None => {
                    return failure_report(
                        AuthenticityStatus::TamperedInvalid,
                        "Missing salt for leaf 0 in punctured salt disclosure".into(),
                    );
                }
            };
            let leaf_0 = leaf_hash(salt_0, &disclosure.scorecard);
            let branch_a = node_hash(&leaf_0, &orig_leaf_1);

            let mut leaves = [[0u8; 32]; 86];
            leaves[0] = leaf_0;
            leaves[1] = orig_leaf_1;

            for k in 0..64 {
                let k_u8 = k as u8;
                if let Some(&declared_hash) = authorized_redacted_tile_leaves.get(&k_u8) {
                    leaves[k + 2] = declared_hash;
                } else {
                    let leaf_idx = (k + 2) as u8;
                    let salt_k = match derived_salts.get(&leaf_idx) {
                        Some(s) => s,
                        None => {
                            return failure_report(
                                AuthenticityStatus::TamperedInvalid,
                                format!("Missing salt for unredacted leaf {leaf_idx} in punctured salt disclosure"),
                            );
                        }
                    };
                    leaves[k + 2] = leaf_hash(salt_k, &dk_table.tiles[k]);
                }
            }

            for m in 0..20 {
                let leaf_idx = (m + 66) as u8;
                let salt_m = match derived_salts.get(&leaf_idx) {
                    Some(s) => s,
                    None => {
                        return failure_report(
                            AuthenticityStatus::TamperedInvalid,
                            format!("Missing salt for audio leaf {leaf_idx} in punctured salt disclosure"),
                        );
                    }
                };
                leaves[m + 66] = leaf_hash(salt_m, b"");
            }

            let grid_leaves: [[u8; 32]; 64] = std::array::from_fn(|i| leaves[i + 2]);
            let grid_root = esper_crypto::perfect_tree_64(&grid_leaves);
            let audio_leaves: [[u8; 32]; 20] = std::array::from_fn(|i| leaves[i + 66]);
            let audio_root = esper_crypto::rfc6962_tree_20(&audio_leaves);
            let expected_branch_b = node_hash(&grid_root, &audio_root);
            if expected_branch_b != branch_b {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    "Branch B does not match DkTable digests in disclosure".into(),
                );
            }

            let computed_root = node_hash(&branch_a, &branch_b);
            if computed_root != record.segment_root {
                return failure_report(
                    AuthenticityStatus::TamperedInvalid,
                    "Redacted root mismatch against chain record".into(),
                );
            }
        } else {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                "Missing seed and punctured nodes in salt disclosure".into(),
            );
        }

        // Security check 4: Layer 2 bijective canonical Annex K baseline re-encoding check
        // Eliminates the entire class of JPEG DHT/DRI/RSTn/SOS/bitstream parser differentials.
        let canonical_jpeg =
            match esper_jpeg::encode_canonical_baseline_jpeg(&stripped_jpeg, &dct_image) {
                Ok(bytes) => bytes,
                Err(e) => {
                    return failure_report(
                        AuthenticityStatus::TamperedInvalid,
                        format!("Failed to canonicalize redacted JPEG: {e}"),
                    );
                }
            };
        if canonical_jpeg != stripped_jpeg {
            return failure_report(
                AuthenticityStatus::TamperedInvalid,
                "Redacted JPEG violates canonical Annex K baseline encoding (non-canonical DHT/DRI/SOS/bitstream)".into(),
            );
        }

        redaction_map.push(crate::report::RedactionSummary {
            segment_index: record.segment_index,
            redacted_tiles,
            redacted_audio_slices: Vec::new(),
            raw_bytes_redacted: true,
        });

        if is_final {
            AuthenticityStatus::VerifiedRedactedExact
        } else {
            AuthenticityStatus::VerifiedIncomplete
        }
    };

    let session_id_hex = hex::encode(manifest.session_id);
    let suite_str = format!("0x{:04x}", anchor.crypto_suite_id);

    VerificationReport {
        spec_version: SPEC_VERSION.to_string(),
        authenticity_status,
        hardware_trust_root: trust_ver.hardware_trust_root,
        identity_mode: trust_ver.identity_mode,
        crypto_suite: suite_str,
        pq_protection: trust_ver.pq_protection,
        time_bounds,
        completeness,
        redaction_map,
        physical_context_summary,
        telemetry_evaluation,
        scorecard_summary,
        segment_scorecards,
        session_id: Some(session_id_hex),
        segment_count: Some(manifest.chain_records.len() as u64),
        duration_seconds: Some(0.0),
        failure_reason: None,
        tampered_segments: None,
        checkpoints_verified: Some(checkpoints_verified),
    }
}

fn validate_manifest_redacted_leaves(
    manifest: &EsperManifest,
    is_jpeg: bool,
) -> Result<(), String> {
    let Some(entries) = manifest.redacted_leaves.as_deref() else {
        return Ok(());
    };
    let valid_segments: HashSet<u64> = manifest
        .chain_records
        .iter()
        .map(|r| r.segment_index)
        .collect();
    let mut seen: HashSet<(u64, u8)> = HashSet::with_capacity(entries.len());
    let mut seg_flags: std::collections::HashMap<u64, (bool, bool)> =
        std::collections::HashMap::new();

    for entry in entries {
        if !seen.insert((entry.segment_index, entry.leaf_index)) {
            return Err(format!(
                "Duplicate redacted_leaves entry for segment {}, leaf {}",
                entry.segment_index, entry.leaf_index
            ));
        }
        if !valid_segments.contains(&entry.segment_index) {
            return Err(format!(
                "redacted_leaves references unknown segment {}",
                entry.segment_index
            ));
        }
        let valid_leaf = if is_jpeg {
            (1..=65).contains(&entry.leaf_index)
        } else {
            (1..=85).contains(&entry.leaf_index)
        };
        if !valid_leaf {
            return Err(format!(
                "Invalid redacted_leaves leaf_index {} in segment {}",
                entry.leaf_index, entry.segment_index
            ));
        }
        let flags = seg_flags
            .entry(entry.segment_index)
            .or_insert((false, false));
        if entry.leaf_index == 1 {
            flags.0 = true;
        } else if (is_jpeg && (2..=65).contains(&entry.leaf_index))
            || (!is_jpeg && (2..=85).contains(&entry.leaf_index))
        {
            flags.1 = true;
        }
    }
    for (seg_idx, (has_leaf_1, has_media_leaf)) in seg_flags {
        if has_leaf_1 && !has_media_leaf {
            return Err(format!(
                "Segment {seg_idx} redacts Leaf 1 (raw bytes) without any media tile or audio slice redaction"
            ));
        }
    }
    Ok(())
}

fn failure_report(status: AuthenticityStatus, reason: String) -> VerificationReport {
    VerificationReport {
        spec_version: SPEC_VERSION.to_string(),
        authenticity_status: status,
        hardware_trust_root: HardwareTrustRoot::UnknownUntrusted,
        identity_mode: IdentityMode::DeviceCertVerified,
        crypto_suite: "UNKNOWN".to_string(),
        pq_protection: PqProtection::None,
        time_bounds: TimeBoundsReport {
            t_min: 0,
            t_min_iso: None,
            t_min_source: "NONE".to_string(),
            t_max: None,
            t_max_iso: None,
            t_max_source: None,
            verified_offline: false,
            tsa_pq_protected: false,
        },
        completeness: CompletenessStatus::MissingSegments,
        redaction_map: Vec::new(),
        physical_context_summary: "Physical context verification failed or unverified.".to_string(),
        telemetry_evaluation: None,
        scorecard_summary: None,
        segment_scorecards: None,
        session_id: None,
        segment_count: None,
        duration_seconds: None,
        failure_reason: Some(reason),
        tampered_segments: None,
        checkpoints_verified: None,
    }
}
