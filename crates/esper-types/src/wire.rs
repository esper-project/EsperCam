//! Wire data structures matching `docs/format/cddl/esper-v1.cddl`.

use minicbor::decode::Decoder;
use minicbor::encode::{Encoder, Write};
use minicbor::{Decode, Encode};
use std::collections::BTreeMap;

pub mod bstr_vec {
    use super::*;

    pub fn encode<C, W: Write>(
        xs: &[Vec<u8>],
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(xs.len() as u64)?;
        for x in xs {
            e.bytes(x)?;
        }
        Ok(())
    }

    pub fn decode<'b, C>(
        d: &mut Decoder<'b>,
        _ctx: &mut C,
    ) -> Result<Vec<Vec<u8>>, minicbor::decode::Error> {
        let len = d
            .array()?
            .ok_or_else(|| minicbor::decode::Error::message("indefinite array not allowed"))?;
        let mut res = Vec::with_capacity((len as usize).min(64));
        for _ in 0..len {
            let b = d.bytes()?;
            res.push(b.to_vec());
        }
        Ok(res)
    }
}

pub mod canonical_opt_str_map {
    use super::*;

    pub fn is_nil(map_opt: &Option<BTreeMap<String, String>>) -> bool {
        map_opt.is_none()
    }

    pub fn nil() -> Option<BTreeMap<String, String>> {
        None
    }

    pub fn encode<C, W: Write>(
        map_opt: &Option<BTreeMap<String, String>>,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match map_opt {
            None => {
                e.null()?;
                Ok(())
            }
            Some(map) => {
                let mut entries: Vec<(&String, &String)> = map.iter().collect();
                entries.sort_by(|(a, _), (b, _)| {
                    a.len()
                        .cmp(&b.len())
                        .then_with(|| a.as_bytes().cmp(b.as_bytes()))
                });
                e.map(entries.len() as u64)?;
                for (k, v) in entries {
                    e.str(k)?;
                    e.str(v)?;
                }
                Ok(())
            }
        }
    }

    pub fn decode<'b, C>(
        d: &mut Decoder<'b>,
        _ctx: &mut C,
    ) -> Result<Option<BTreeMap<String, String>>, minicbor::decode::Error> {
        if d.datatype()? == minicbor::data::Type::Null {
            d.null()?;
            return Ok(None);
        }
        let len = d
            .map()?
            .ok_or_else(|| minicbor::decode::Error::message("indefinite map not allowed"))?;
        let mut map = BTreeMap::new();
        for _ in 0..len {
            let k = d.str()?.to_string();
            let v = d.str()?.to_string();
            map.insert(k, v);
        }
        Ok(Some(map))
    }
}

/// Canonical CBOR payload hashed into `Anchor_TBS.metadata_hash`:
/// `[ session_id: bstr .size 16, diagnostics: { * tstr => tstr } / null ]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestMetadataTbs {
    pub session_id: [u8; 16],
    pub diagnostics: Option<BTreeMap<String, String>>,
}

impl<C> Encode<C> for ManifestMetadataTbs {
    fn encode<W: Write>(
        &self,
        e: &mut Encoder<W>,
        ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(2)?;
        e.bytes(&self.session_id)?;
        canonical_opt_str_map::encode(&self.diagnostics, e, ctx)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for ManifestMetadataTbs {
    fn decode(d: &mut Decoder<'b>, ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let len = d
            .array()?
            .ok_or_else(|| minicbor::decode::Error::message("indefinite array not allowed"))?;
        if len != 2 {
            return Err(minicbor::decode::Error::message(
                "ManifestMetadataTbs must have exactly 2 elements",
            ));
        }
        let sid_bytes = d.bytes()?;
        let session_id: [u8; 16] = sid_bytes.try_into().map_err(|_| {
            minicbor::decode::Error::message("ManifestMetadataTbs session_id must be 16 bytes")
        })?;
        let diagnostics = canonical_opt_str_map::decode(d, ctx)?;
        Ok(Self {
            session_id,
            diagnostics,
        })
    }
}

/// Signature container: `[ sig_format: uint, signature_bytes: bstr ]`.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct Signature {
    #[n(0)]
    pub sig_format: u32,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub signature_bytes: Vec<u8>,
}

impl Signature {
    pub fn new(sig_format: u32, signature_bytes: Vec<u8>) -> Self {
        Self {
            sig_format,
            signature_bytes,
        }
    }
}

/// Anchor TBS (To-Be-Signed) structure: exact first 12 fields of `L2_Session_Anchor`.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct AnchorTbs {
    #[n(0)]
    pub spec_version: u8,
    #[n(1)]
    pub profile_id: u32,
    #[n(2)]
    pub crypto_suite_id: u32,
    #[n(3)]
    pub capture_start_unix_ms: u64,
    #[n(4)]
    pub t_min_token_type: u32,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub t_min_time_token: Vec<u8>,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub ephemeral_pubkey: [u8; 32],
    #[cbor(n(7), with = "minicbor::bytes")]
    pub segment_0_root: [u8; 32],
    #[cbor(n(8), with = "minicbor::bytes")]
    pub hardware_pubkeys: Vec<u8>,
    #[n(9)]
    pub signer_certificate_type: u32,
    #[cbor(n(10), with = "minicbor::bytes")]
    pub signer_certificate: Vec<u8>,
    #[cbor(n(11), with = "minicbor::bytes")]
    pub metadata_hash: [u8; 32],
}

impl AnchorTbs {
    pub fn into_anchor(self, anchor_hardware_sigs: Vec<Signature>) -> L2SessionAnchor {
        L2SessionAnchor {
            spec_version: self.spec_version,
            profile_id: self.profile_id,
            crypto_suite_id: self.crypto_suite_id,
            capture_start_unix_ms: self.capture_start_unix_ms,
            t_min_token_type: self.t_min_token_type,
            t_min_time_token: self.t_min_time_token,
            ephemeral_pubkey: self.ephemeral_pubkey,
            segment_0_root: self.segment_0_root,
            hardware_pubkeys: self.hardware_pubkeys,
            signer_certificate_type: self.signer_certificate_type,
            signer_certificate: self.signer_certificate,
            metadata_hash: self.metadata_hash,
            anchor_hardware_sigs,
        }
    }
}

/// L2_Session_Anchor: bindings of ephemeral key, segment 0 root, hardware public keys,
/// time token, attestation certificates, and manifest metadata hash with hardware signatures.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct L2SessionAnchor {
    #[n(0)]
    pub spec_version: u8,
    #[n(1)]
    pub profile_id: u32,
    #[n(2)]
    pub crypto_suite_id: u32,
    #[n(3)]
    pub capture_start_unix_ms: u64,
    #[n(4)]
    pub t_min_token_type: u32,
    #[cbor(n(5), with = "minicbor::bytes")]
    pub t_min_time_token: Vec<u8>,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub ephemeral_pubkey: [u8; 32],
    #[cbor(n(7), with = "minicbor::bytes")]
    pub segment_0_root: [u8; 32],
    #[cbor(n(8), with = "minicbor::bytes")]
    pub hardware_pubkeys: Vec<u8>,
    #[n(9)]
    pub signer_certificate_type: u32,
    #[cbor(n(10), with = "minicbor::bytes")]
    pub signer_certificate: Vec<u8>,
    #[cbor(n(11), with = "minicbor::bytes")]
    pub metadata_hash: [u8; 32],
    #[n(12)]
    pub anchor_hardware_sigs: Vec<Signature>,
}

impl L2SessionAnchor {
    pub fn to_tbs(&self) -> AnchorTbs {
        AnchorTbs {
            spec_version: self.spec_version,
            profile_id: self.profile_id,
            crypto_suite_id: self.crypto_suite_id,
            capture_start_unix_ms: self.capture_start_unix_ms,
            t_min_token_type: self.t_min_token_type,
            t_min_time_token: self.t_min_time_token.clone(),
            ephemeral_pubkey: self.ephemeral_pubkey,
            segment_0_root: self.segment_0_root,
            hardware_pubkeys: self.hardware_pubkeys.clone(),
            signer_certificate_type: self.signer_certificate_type,
            signer_certificate: self.signer_certificate.clone(),
            metadata_hash: self.metadata_hash,
        }
    }
}

/// L2_Segment_Chain_Record: record for segment `i >= 1` in rolling hash chain.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct L2SegmentChainRecord {
    #[n(0)]
    pub segment_index: u64,
    #[n(1)]
    pub delta_time_ms: u64,
    #[n(2)]
    pub flags: u32,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub segment_root: [u8; 32],
    #[cbor(n(4), with = "minicbor::bytes")]
    pub ephemeral_sig: [u8; 64],
    #[n(5)]
    pub checkpoint_sigs: Vec<Signature>,
}

/// RFC 9474 Blind Certificate container (Profile 2).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RFC9474BlindCertificate {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub ca_key_id: Vec<u8>,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub token_pubkey_bundle: Vec<u8>,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub rsa_blind_sig: Vec<u8>,
    /// 32-byte random prefix generated by RFC 9474 `PrepareRandomize`.
    #[cbor(n(3), with = "minicbor::bytes")]
    pub msg_prefix: [u8; 32],
}

/// Seed Tree Punctured Node in 7-level GGM tree: `[ depth, index, 16-byte value ]`.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct PuncturedNode {
    #[n(0)]
    pub depth: u8,
    #[n(1)]
    pub index: u32,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub value: [u8; 16],
}

impl PuncturedNode {
    pub fn new(depth: u8, index: u32, value: [u8; 16]) -> Self {
        Self {
            depth,
            index,
            value,
        }
    }
}

/// Salt disclosure: either unredacted (16-byte root seed) or punctured (internal covering nodes).
#[derive(Clone, Debug, PartialEq, Eq, Default, Encode, Decode)]
#[cbor(map)]
pub struct SaltDisclosure {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub seed: Option<[u8; 16]>,
    #[n(1)]
    pub punctured_nodes: Option<Vec<PuncturedNode>>,
}

impl SaltDisclosure {
    pub fn unredacted(seed: [u8; 16]) -> Self {
        Self {
            seed: Some(seed),
            punctured_nodes: None,
        }
    }

    pub fn punctured(nodes: Vec<PuncturedNode>) -> Self {
        Self {
            seed: None,
            punctured_nodes: Some(nodes),
        }
    }
}

/// Quantized Structural Tile Digest Table (D_k).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct DkTable {
    #[n(0)]
    pub media_type: u32,
    #[cbor(n(1), with = "bstr_vec")]
    pub tiles: Vec<Vec<u8>>,
}

/// Layer 1 to Layer 2 handoff commitment for a segment.
///
/// Contains the segment index (big-endian uint32) and the 32-byte Merkle Segment Root
/// as an internal Layer 1 -> Layer 2 36-byte big-endian handoff struct.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Encode, Decode)]
#[cbor(map)]
pub struct L1ToL2Commit {
    #[n(0)]
    pub segment_index: u32,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub segment_root: [u8; 32],
    #[cbor(n(2), with = "minicbor::bytes")]
    pub commit_bytes: [u8; 36],
}

impl L1ToL2Commit {
    pub fn new(segment_index: u32, segment_root: [u8; 32]) -> Self {
        let mut commit_bytes = [0u8; 36];
        commit_bytes[0..4].copy_from_slice(&segment_index.to_be_bytes());
        commit_bytes[4..36].copy_from_slice(&segment_root);
        Self {
            segment_index,
            segment_root,
            commit_bytes,
        }
    }

    pub fn from_commit_bytes(commit_bytes: [u8; 36]) -> Self {
        let mut idx_bytes = [0u8; 4];
        idx_bytes.copy_from_slice(&commit_bytes[0..4]);
        let segment_index = u32::from_be_bytes(idx_bytes);
        let mut segment_root = [0u8; 32];
        segment_root.copy_from_slice(&commit_bytes[4..36]);
        Self {
            segment_index,
            segment_root,
            commit_bytes,
        }
    }
}

/// Per-Segment Layer 1 Disclosure.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SegmentL1Disclosure {
    #[n(0)]
    pub segment_index: u64,
    #[n(1)]
    pub salt_disclosure: SaltDisclosure,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub scorecard: Vec<u8>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub branch_b: Option<[u8; 32]>,
    #[n(4)]
    pub dk_table: Option<DkTable>,
}

/// Redacted leaf entry tracking pre-redaction LeafHash.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct RedactedLeafEntry {
    #[n(0)]
    pub segment_index: u64,
    #[n(1)]
    pub leaf_index: u8,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub leaf_hash: [u8; 32],
}

impl RedactedLeafEntry {
    pub fn new(segment_index: u64, leaf_index: u8, leaf_hash: [u8; 32]) -> Self {
        Self {
            segment_index,
            leaf_index,
            leaf_hash,
        }
    }
}

/// Upper-bound time receipt (T_max).
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(array)]
pub struct TMaxReceipt {
    #[n(0)]
    pub receipt_type: u32,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub receipt_bytes: Vec<u8>,
}

impl TMaxReceipt {
    pub fn new(receipt_type: u32, receipt_bytes: Vec<u8>) -> Self {
        Self {
            receipt_type,
            receipt_bytes,
        }
    }
}

/// Top-level Layer 3 JUMBF Manifest container.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct EsperManifest {
    #[n(0)]
    pub spec_version: u8,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub session_id: [u8; 16],
    #[n(2)]
    pub session_anchor: L2SessionAnchor,
    #[n(3)]
    pub chain_records: Vec<L2SegmentChainRecord>,
    #[n(4)]
    pub segment_disclosures: Vec<SegmentL1Disclosure>,
    #[n(5)]
    pub redacted_leaves: Option<Vec<RedactedLeafEntry>>,
    #[n(6)]
    pub t_max_receipt: Option<TMaxReceipt>,
    #[cbor(n(7), with = "canonical_opt_str_map")]
    pub diagnostics: Option<BTreeMap<String, String>>,
}

/// Crash-recovery journal entry appended per segment during recording.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SidecarJournalEntry {
    #[n(0)]
    pub entry_type: u32,
    #[n(1)]
    pub session_anchor: Option<L2SessionAnchor>,
    #[n(2)]
    pub chain_record: Option<L2SegmentChainRecord>,
    #[n(3)]
    pub disclosure: Option<SegmentL1Disclosure>,
    #[n(4)]
    pub t_max_receipt: Option<TMaxReceipt>,
    #[n(5)]
    pub device_model: Option<String>,
    #[cbor(n(6), with = "minicbor::bytes")]
    pub session_id: Option<[u8; 16]>,
}
