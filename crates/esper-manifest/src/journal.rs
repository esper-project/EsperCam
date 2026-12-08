use crate::error::ManifestError;
use esper_types::{
    CanonicalCbor, L2SegmentChainRecord, L2SessionAnchor, SegmentL1Disclosure, SidecarJournalEntry,
    TMaxReceipt,
};
use std::io::{Read, Write};

pub const JOURNAL_ENTRY_ANCHOR: u32 = 1;
pub const JOURNAL_ENTRY_SEGMENT: u32 = 2;
pub const JOURNAL_ENTRY_FINALIZER: u32 = 3;

/// Maximum permitted serialized CBOR size of a single sidecar journal entry (16 MiB).
pub const MAX_JOURNAL_ENTRY_BYTES: usize = 16 * 1024 * 1024;

pub struct SidecarJournal<W: Write> {
    writer: W,
}

impl<W: Write> SidecarJournal<W> {
    pub fn new(writer: W) -> Self {
        Self { writer }
    }

    pub fn writer_mut(&mut self) -> &mut W {
        &mut self.writer
    }

    pub fn write_entry(&mut self, entry: &SidecarJournalEntry) -> Result<(), ManifestError> {
        let cbor_bytes = entry.to_cbor().map_err(ManifestError::Types)?;
        if cbor_bytes.len() > MAX_JOURNAL_ENTRY_BYTES {
            return Err(ManifestError::InvalidManifest(format!(
                "Journal entry size {} exceeds maximum allowed {}",
                cbor_bytes.len(),
                MAX_JOURNAL_ENTRY_BYTES
            )));
        }
        let len_u32 = u32::try_from(cbor_bytes.len()).map_err(|_| {
            ManifestError::InvalidManifest("Journal entry length exceeds u32::MAX".into())
        })?;
        let len_be = len_u32.to_be_bytes();
        self.writer.write_all(&len_be)?;
        self.writer.write_all(&cbor_bytes)?;
        self.writer.flush()?;
        Ok(())
    }

    pub fn append_anchor(&mut self, anchor: &L2SessionAnchor) -> Result<(), ManifestError> {
        self.append_anchor_with_device_model(anchor, None)
    }

    pub fn append_anchor_with_device_model(
        &mut self,
        anchor: &L2SessionAnchor,
        device_model: Option<&str>,
    ) -> Result<(), ManifestError> {
        self.append_anchor_with_metadata(anchor, device_model, None)
    }

    pub fn append_anchor_with_metadata(
        &mut self,
        anchor: &L2SessionAnchor,
        device_model: Option<&str>,
        session_id: Option<[u8; 16]>,
    ) -> Result<(), ManifestError> {
        let model_opt = device_model
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let entry = SidecarJournalEntry {
            entry_type: JOURNAL_ENTRY_ANCHOR,
            session_anchor: Some(anchor.clone()),
            chain_record: None,
            disclosure: None,
            t_max_receipt: None,
            device_model: model_opt,
            session_id,
        };
        self.write_entry(&entry)
    }

    pub fn append_segment(
        &mut self,
        record: &L2SegmentChainRecord,
        disclosure: &SegmentL1Disclosure,
    ) -> Result<(), ManifestError> {
        let entry = SidecarJournalEntry {
            entry_type: JOURNAL_ENTRY_SEGMENT,
            session_anchor: None,
            chain_record: Some(record.clone()),
            disclosure: Some(disclosure.clone()),
            t_max_receipt: None,
            device_model: None,
            session_id: None,
        };
        self.write_entry(&entry)
    }

    pub fn append_finalizer(&mut self, receipt: Option<&TMaxReceipt>) -> Result<(), ManifestError> {
        let entry = SidecarJournalEntry {
            entry_type: JOURNAL_ENTRY_FINALIZER,
            session_anchor: None,
            chain_record: None,
            disclosure: None,
            t_max_receipt: receipt.cloned(),
            device_model: None,
            session_id: None,
        };
        self.write_entry(&entry)
    }
}

/// Reads journal entries from an input stream, recovering valid entries even if
/// the last entry is truncated due to a sudden crash (torn write recovery).
pub fn read_journal<R: Read>(mut reader: R) -> Result<Vec<SidecarJournalEntry>, ManifestError> {
    let mut entries = Vec::new();
    let mut len_buf = [0u8; 4];

    loop {
        match reader.read_exact(&mut len_buf) {
            Ok(()) => {
                let entry_len = u32::from_be_bytes(len_buf) as usize;
                if entry_len > MAX_JOURNAL_ENTRY_BYTES {
                    // Corrupted or oversized entry length prefix: stop and return valid prefix
                    break;
                }
                let mut data_buf = Vec::new();
                match reader
                    .by_ref()
                    .take(entry_len as u64)
                    .read_to_end(&mut data_buf)
                {
                    Ok(_) if data_buf.len() == entry_len => {
                        match SidecarJournalEntry::from_cbor_strict(&data_buf) {
                            Ok(entry) => entries.push(entry),
                            Err(_) => {
                                // Corrupted or non-canonical entry: stop and return valid prefix
                                break;
                            }
                        }
                    }
                    Ok(_) | Err(_) => {
                        // Torn entry data: stop and return valid prefix
                        break;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                // Clean EOF on entry boundary
                break;
            }
            Err(e) => return Err(ManifestError::Io(e)),
        }
    }

    Ok(entries)
}
