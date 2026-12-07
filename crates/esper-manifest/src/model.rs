use crate::error::ManifestError;
use esper_types::{
    CanonicalCbor, EsperManifest, L2SegmentChainRecord, L2SessionAnchor, RedactedLeafEntry,
    SegmentL1Disclosure, TMaxReceipt, SPEC_VERSION_U8,
};
use std::collections::BTreeMap;

pub struct ManifestBuilder {
    session_id: [u8; 16],
    session_anchor: L2SessionAnchor,
    chain_records: Vec<L2SegmentChainRecord>,
    segment_disclosures: Vec<SegmentL1Disclosure>,
    redacted_leaves: Option<Vec<RedactedLeafEntry>>,
    t_max_receipt: Option<TMaxReceipt>,
    diagnostics: Option<BTreeMap<String, String>>,
}

impl ManifestBuilder {
    pub fn new(session_id: [u8; 16], session_anchor: L2SessionAnchor) -> Self {
        Self {
            session_id,
            session_anchor,
            chain_records: Vec::new(),
            segment_disclosures: Vec::new(),
            redacted_leaves: None,
            t_max_receipt: None,
            diagnostics: None,
        }
    }

    pub fn add_segment(
        &mut self,
        record: L2SegmentChainRecord,
        disclosure: SegmentL1Disclosure,
    ) -> &mut Self {
        self.chain_records.push(record);
        self.segment_disclosures.push(disclosure);
        self
    }

    pub fn set_redacted_leaves(&mut self, leaves: Vec<RedactedLeafEntry>) -> &mut Self {
        self.redacted_leaves = Some(leaves);
        self
    }

    pub fn set_t_max_receipt(&mut self, receipt: TMaxReceipt) -> &mut Self {
        self.t_max_receipt = Some(receipt);
        self
    }

    pub fn set_diagnostics(&mut self, diagnostics: BTreeMap<String, String>) -> &mut Self {
        self.diagnostics = Some(diagnostics);
        self
    }

    pub fn build(self) -> EsperManifest {
        EsperManifest {
            spec_version: SPEC_VERSION_U8,
            session_id: self.session_id,
            session_anchor: self.session_anchor,
            chain_records: self.chain_records,
            segment_disclosures: self.segment_disclosures,
            redacted_leaves: self.redacted_leaves,
            t_max_receipt: self.t_max_receipt,
            diagnostics: self.diagnostics,
        }
    }
}

/// Converts a full manifest into a compact manifest by omitting the `dk_table`
/// for unredacted segments (where `seed.is_some() && !has_redacted_leaves`).
/// On redacted segments, `dk_table` MUST be preserved.
pub fn to_compact_manifest(manifest: &EsperManifest) -> EsperManifest {
    let mut compact = manifest.clone();
    for disclosure in &mut compact.segment_disclosures {
        let has_redacted_leaves = compact.redacted_leaves.as_ref().is_some_and(|leaves| {
            leaves
                .iter()
                .any(|entry| entry.segment_index == disclosure.segment_index)
        });
        if disclosure.salt_disclosure.seed.is_some() && !has_redacted_leaves {
            disclosure.dk_table = None;
        }
    }
    compact
}

/// Serializes manifest to Canonical Deterministic CBOR bytes.
pub fn serialize_manifest(manifest: &EsperManifest) -> Result<Vec<u8>, ManifestError> {
    manifest.to_cbor().map_err(ManifestError::Types)
}

/// Deserializes manifest from Deterministic CBOR bytes with strict validation.
pub fn deserialize_manifest(bytes: &[u8]) -> Result<EsperManifest, ManifestError> {
    EsperManifest::from_cbor_strict(bytes).map_err(ManifestError::Types)
}
