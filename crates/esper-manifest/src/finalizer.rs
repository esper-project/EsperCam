use crate::error::ManifestError;
use crate::journal::{JOURNAL_ENTRY_ANCHOR, JOURNAL_ENTRY_FINALIZER, JOURNAL_ENTRY_SEGMENT};
use crate::model::{deserialize_manifest, serialize_manifest};
use esper_bmff::{extract_esper_uuid, replace_esper_uuid};
use esper_jumbf::{extract_jumbf_manifest, wrap_jumbf_manifest};
use esper_types::{
    EsperManifest, L2SegmentChainRecord, L2SessionAnchor, SegmentL1Disclosure, TMaxReceipt,
    SPEC_VERSION_U8,
};

/// Embeds an Esper manifest into an fMP4 bitstream as a top-level JUMBF UUID box.
///
/// Replaces any existing top-level Esper `uuid` box in place so repeated finalization
/// or recovery remains idempotent, and fails closed on malformed BMFF or duplicate
/// Esper `uuid` boxes.
pub fn embed_manifest_in_fmp4(
    mp4_bytes: &[u8],
    manifest: &EsperManifest,
) -> Result<Vec<u8>, ManifestError> {
    let cbor_bytes = serialize_manifest(manifest)?;
    let jumbf_payload = wrap_jumbf_manifest(&cbor_bytes);
    Ok(replace_esper_uuid(mp4_bytes, &jumbf_payload)?)
}

/// Extracts and validates an Esper manifest from a top-level JUMBF UUID box in an fMP4 file.
pub fn extract_manifest_from_fmp4(mp4_bytes: &[u8]) -> Result<EsperManifest, ManifestError> {
    let jumbf_data = match extract_esper_uuid(mp4_bytes)? {
        Some(data) => data,
        None => return Err(ManifestError::MissingManifest),
    };

    let cbor_bytes = extract_jumbf_manifest(jumbf_data)?;
    let manifest = deserialize_manifest(&cbor_bytes)?;
    Ok(manifest)
}

/// Reconstructs an EsperManifest from journal entries captured during recording.
pub fn reconstruct_manifest_from_journal(
    entries: &[esper_types::SidecarJournalEntry],
    session_id: [u8; 16],
) -> Result<EsperManifest, ManifestError> {
    let mut anchor: Option<L2SessionAnchor> = None;
    let mut chain_records: Vec<L2SegmentChainRecord> = Vec::new();
    let mut disclosures: Vec<SegmentL1Disclosure> = Vec::new();
    let mut t_max_receipt: Option<TMaxReceipt> = None;
    let mut device_model: Option<String> = None;
    let mut journal_session_id: Option<[u8; 16]> = None;

    for entry in entries {
        match entry.entry_type {
            JOURNAL_ENTRY_ANCHOR => {
                if let Some(a) = &entry.session_anchor {
                    anchor = Some(a.clone());
                }
                if let Some(sid) = entry.session_id {
                    journal_session_id = Some(sid);
                }
                if let Some(model) = &entry.device_model {
                    let trimmed = model.trim();
                    if !trimmed.is_empty() {
                        device_model = Some(trimmed.to_string());
                    }
                }
            }
            JOURNAL_ENTRY_SEGMENT => {
                if let Some(r) = &entry.chain_record {
                    chain_records.push(r.clone());
                }
                if let Some(d) = &entry.disclosure {
                    disclosures.push(d.clone());
                }
            }
            JOURNAL_ENTRY_FINALIZER => {
                if let Some(t) = &entry.t_max_receipt {
                    t_max_receipt = Some(t.clone());
                }
            }
            _ => {}
        }
    }

    let session_anchor = anchor.ok_or_else(|| {
        ManifestError::InvalidManifest("Missing session anchor in journal".into())
    })?;

    let diagnostics = device_model.map(|model| {
        let mut map = std::collections::BTreeMap::new();
        map.insert("device_model".to_string(), model);
        map
    });

    Ok(EsperManifest {
        spec_version: SPEC_VERSION_U8,
        session_id: journal_session_id.unwrap_or(session_id),
        session_anchor,
        chain_records,
        segment_disclosures: disclosures,
        redacted_leaves: None,
        t_max_receipt,
        diagnostics,
    })
}
