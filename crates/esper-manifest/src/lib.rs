//! Layer 3 manifest model, sidecar journal, finalizer, compact/full export.
#![forbid(unsafe_code)]

pub mod error;
pub mod finalizer;
pub mod journal;
pub mod model;

pub use error::ManifestError;
pub use finalizer::{
    embed_manifest_in_fmp4, extract_manifest_from_fmp4, reconstruct_manifest_from_journal,
};
pub use journal::{read_journal, SidecarJournal, MAX_JOURNAL_ENTRY_BYTES};
pub use model::{deserialize_manifest, serialize_manifest, to_compact_manifest, ManifestBuilder};

#[cfg(test)]
mod tests {
    use super::*;
    use esper_types::{
        L2SegmentChainRecord, L2SessionAnchor, SaltDisclosure, SegmentL1Disclosure, Signature,
        SPEC_VERSION_U8,
    };

    fn make_test_anchor() -> L2SessionAnchor {
        L2SessionAnchor {
            spec_version: SPEC_VERSION_U8,
            profile_id: 1,
            crypto_suite_id: 1,
            capture_start_unix_ms: 1_700_000_000_000,
            t_min_token_type: 1,
            t_min_time_token: vec![1, 2, 3],
            ephemeral_pubkey: [0x42; 32],
            segment_0_root: [0x55; 32],
            hardware_pubkeys: vec![0x02; 33 + 1952],
            signer_certificate_type: 0,
            signer_certificate: b"ESPER-MOCK-CERT:test".to_vec(),
            metadata_hash: [0x66; 32],
            anchor_hardware_sigs: vec![Signature {
                sig_format: 1,
                signature_bytes: vec![0x99; 64],
            }],
        }
    }

    fn make_test_chain_record(index: u64) -> L2SegmentChainRecord {
        L2SegmentChainRecord {
            segment_index: index,
            delta_time_ms: 1000,
            flags: 0,
            segment_root: [index as u8; 32],
            ephemeral_sig: [0xaa; 64],
            checkpoint_sigs: Vec::new(),
        }
    }

    fn make_test_disclosure(index: u64) -> SegmentL1Disclosure {
        SegmentL1Disclosure {
            segment_index: index,
            salt_disclosure: SaltDisclosure {
                seed: Some([0x77; 16]),
                punctured_nodes: None,
            },
            scorecard: vec![0x80], // minimal CBOR
            branch_b: Some([0xbb; 32]),
            dk_table: None,
        }
    }

    #[test]
    fn test_manifest_builder_and_roundtrip() {
        let anchor = make_test_anchor();
        let session_id = [0x11; 16];
        let mut builder = ManifestBuilder::new(session_id, anchor);
        builder.add_segment(make_test_chain_record(1), make_test_disclosure(1));
        let manifest = builder.build();

        let bytes = serialize_manifest(&manifest).unwrap();
        let decoded = deserialize_manifest(&bytes).unwrap();
        assert_eq!(manifest.session_id, decoded.session_id);
        assert_eq!(manifest.chain_records.len(), 1);
    }

    #[test]
    fn test_journal_append_and_recovery() {
        let mut buffer = Vec::new();
        {
            let mut journal = SidecarJournal::new(&mut buffer);
            let anchor = make_test_anchor();
            journal.append_anchor(&anchor).unwrap();
            journal
                .append_segment(&make_test_chain_record(1), &make_test_disclosure(1))
                .unwrap();
        }

        // Test normal read
        let entries = read_journal(&buffer[..]).unwrap();
        assert_eq!(entries.len(), 2);

        // Test device_model propagation through anchor journal entry
        let mut model_buf = Vec::new();
        {
            let mut journal = SidecarJournal::new(&mut model_buf);
            let anchor = make_test_anchor();
            journal
                .append_anchor_with_device_model(&anchor, Some("iPhone16,1"))
                .unwrap();
            journal
                .append_segment(&make_test_chain_record(1), &make_test_disclosure(1))
                .unwrap();
        }
        let model_entries = read_journal(&model_buf[..]).unwrap();
        let manifest = reconstruct_manifest_from_journal(&model_entries, [0x44; 16]).unwrap();
        assert_eq!(
            manifest
                .diagnostics
                .as_ref()
                .and_then(|d| d.get("device_model"))
                .map(String::as_str),
            Some("iPhone16,1")
        );

        // Test torn write recovery: truncate buffer in the middle of entry 2
        let truncated = &buffer[..buffer.len() - 5];
        let recovered = read_journal(truncated).unwrap();
        assert_eq!(recovered.len(), 1); // Only entry 1 recovered cleanly
    }

    #[test]
    fn test_embed_and_extract_mp4() {
        // Minimal synthetic fMP4: ftyp (16 bytes) + moov (8 bytes)
        let mut mp4 = Vec::new();
        // ftyp: 4 (size) + 4 (fourcc) + 4 (brand) + 4 (minor_ver) = 16
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"ftyp");
        mp4.extend_from_slice(b"isom");
        mp4.extend_from_slice(&[0u8; 4]);
        // moov: 4 (size) + 4 (fourcc) = 8
        mp4.extend_from_slice(&8u32.to_be_bytes());
        mp4.extend_from_slice(b"moov");

        let anchor = make_test_anchor();
        let session_id = [0x22; 16];
        let mut builder = ManifestBuilder::new(session_id, anchor);
        builder.add_segment(make_test_chain_record(1), make_test_disclosure(1));
        let manifest = builder.build();

        let embedded = embed_manifest_in_fmp4(&mp4, &manifest).unwrap();
        assert!(embedded.len() > mp4.len());

        let extracted = extract_manifest_from_fmp4(&embedded).unwrap();
        assert_eq!(extracted.session_id, manifest.session_id);
    }

    #[test]
    fn test_embed_manifest_in_fmp4_is_idempotent_replaces_existing_uuid() {
        // Minimal synthetic fMP4: ftyp (16 bytes) + moov (8 bytes)
        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&16u32.to_be_bytes());
        mp4.extend_from_slice(b"ftyp");
        mp4.extend_from_slice(b"isom");
        mp4.extend_from_slice(&[0u8; 4]);
        mp4.extend_from_slice(&8u32.to_be_bytes());
        mp4.extend_from_slice(b"moov");

        let mut builder1 = ManifestBuilder::new([0x22; 16], make_test_anchor());
        builder1.add_segment(make_test_chain_record(1), make_test_disclosure(1));
        let manifest1 = builder1.build();

        let embedded1 = embed_manifest_in_fmp4(&mp4, &manifest1).unwrap();
        let embedded1_repeat = embed_manifest_in_fmp4(&embedded1, &manifest1).unwrap();
        assert_eq!(embedded1, embedded1_repeat);

        // Re-embedding with an updated manifest replaces the existing Esper uuid box cleanly.
        let mut builder2 = ManifestBuilder::new([0x23; 16], make_test_anchor());
        builder2.add_segment(make_test_chain_record(1), make_test_disclosure(1));
        builder2.add_segment(make_test_chain_record(2), make_test_disclosure(2));
        let manifest2 = builder2.build();

        let embedded2 = embed_manifest_in_fmp4(&embedded1, &manifest2).unwrap();
        let extracted = extract_manifest_from_fmp4(&embedded2).unwrap();
        assert_eq!(extracted.session_id, manifest2.session_id);
        assert_eq!(extracted.chain_records.len(), 2);

        // Duplicate top-level Esper uuid boxes already in the container must still fail closed.
        let mut dup = embedded1.clone();
        let cbor1 = serialize_manifest(&manifest1).unwrap();
        let jumbf1 = esper_jumbf::wrap_jumbf_manifest(&cbor1);
        esper_bmff::append_esper_uuid(&mut dup, &jumbf1);
        assert!(matches!(
            embed_manifest_in_fmp4(&dup, &manifest2),
            Err(ManifestError::Bmff(_))
        ));
    }

    #[test]
    fn test_to_compact_manifest_preserves_dk_table_on_redacted_segments() {
        let anchor = make_test_anchor();
        let session_id = [0x33; 16];
        let mut builder = ManifestBuilder::new(session_id, anchor);

        let mut disc1 = make_test_disclosure(1);
        disc1.dk_table = Some(esper_types::DkTable {
            media_type: 1,
            tiles: vec![vec![1, 2, 3]],
        });

        let mut disc2 = make_test_disclosure(2);
        disc2.salt_disclosure = SaltDisclosure {
            seed: None,
            punctured_nodes: Some(vec![]),
        };
        disc2.dk_table = Some(esper_types::DkTable {
            media_type: 1,
            tiles: vec![vec![4, 5, 6]],
        });

        builder.add_segment(make_test_chain_record(1), disc1);
        builder.add_segment(make_test_chain_record(2), disc2);
        builder.set_redacted_leaves(vec![esper_types::RedactedLeafEntry::new(2, 1, [0xaa; 32])]);

        let manifest = builder.build();
        let compact = to_compact_manifest(&manifest);

        // Segment 1 (unredacted) has dk_table stripped
        assert!(compact.segment_disclosures[0].dk_table.is_none());
        // Segment 2 (redacted) MUST preserve dk_table
        assert!(compact.segment_disclosures[1].dk_table.is_some());
    }

    #[test]
    fn test_deserialize_manifest_rejects_deeply_nested_cbor() {
        let mut deep_cbor = vec![0x81u8; 50_000];
        deep_cbor.push(0x00);
        let err = deserialize_manifest(&deep_cbor).unwrap_err();
        assert!(matches!(
            err,
            ManifestError::Types(esper_types::TypesError::Cbor(
                esper_types::CborError::MaxDepthExceeded { .. }
            ))
        ));
    }

    #[test]
    fn test_read_journal_rejects_oversized_and_truncated_length_prefixes_without_oom() {
        // 1. 4-byte 0xFFFF_FFFF prefix must NOT attempt a 4 GiB allocation.
        let entries_max = read_journal(&[0xFF, 0xFF, 0xFF, 0xFF][..]).unwrap();
        assert!(entries_max.is_empty());

        // 2. Prefix strictly above MAX_JOURNAL_ENTRY_BYTES on a 4-byte stream must recover cleanly.
        let over_limit = ((MAX_JOURNAL_ENTRY_BYTES + 1) as u32).to_be_bytes();
        let entries_over = read_journal(&over_limit[..]).unwrap();
        assert!(entries_over.is_empty());

        // 3. Large prefix within MAX_JOURNAL_ENTRY_BYTES on a tiny stream must not pre-allocate 16 MiB.
        let mut tiny_stream = Vec::new();
        tiny_stream.extend_from_slice(&(MAX_JOURNAL_ENTRY_BYTES as u32).to_be_bytes());
        tiny_stream.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        let entries_tiny = read_journal(&tiny_stream[..]).unwrap();
        assert!(entries_tiny.is_empty());

        // 4. Valid entry followed by 0xFFFF_FFFF corrupt length prefix preserves the valid prefix.
        let mut mixed = Vec::new();
        {
            let mut journal = SidecarJournal::new(&mut mixed);
            journal.append_anchor(&make_test_anchor()).unwrap();
        }
        mixed.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        let recovered = read_journal(&mixed[..]).unwrap();
        assert_eq!(recovered.len(), 1);
    }
}
