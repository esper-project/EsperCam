//! Fragment indexer for fragmented MP4 (fMP4) streams.

use crate::error::BmffError;
use crate::fourcc::FourCc;
use crate::parser::{parse_sequential, BmffBox};
use esper_types::{ESPER_JUMBF_UUID, TAG_INIT};
use sha2::{Digest, Sha256};
use std::ops::Range;

/// Metadata for a fragmented media segment (`moof` + `mdat`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaSegment {
    /// 0-based sequential segment index.
    pub index: usize,
    /// Absolute byte range of the `moof` box.
    pub moof_range: Range<usize>,
    /// Absolute byte range of the `mdat` box.
    pub mdat_range: Range<usize>,
    /// Exact byte range from the start of `moof` to the end of `mdat`.
    /// In Esper, this byte slice is hashed to compute `Leaf 1` of the segment Merkle tree.
    pub segment_range: Range<usize>,
}

/// Parsed index of an fMP4 file containing init segment and media fragment ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fmp4Index {
    /// Byte range of the initialization segment (`ftyp` + `moov` and any intermediate setup boxes).
    pub init_segment_range: Range<usize>,
    /// Byte range of `ftyp` box, if present.
    pub ftyp_range: Option<Range<usize>>,
    /// Byte range of `moov` box.
    pub moov_range: Range<usize>,
    /// List of indexed media segments (`moof` + `mdat`).
    pub segments: Vec<MediaSegment>,
    /// Byte range of the top-level Esper UUID box, if present.
    pub esper_uuid_range: Option<Range<usize>>,
}

impl Fmp4Index {
    /// Parses an fMP4 byte buffer and builds the fragment index.
    pub fn parse(data: &[u8]) -> Result<Self, BmffError> {
        let boxes = parse_sequential(data)?;
        if boxes.is_empty() {
            return Err(BmffError::MissingInitSegment);
        }

        let mut ftyp_box: Option<&BmffBox<'_>> = None;
        let mut moov_box: Option<&BmffBox<'_>> = None;
        let mut esper_uuid_range: Option<Range<usize>> = None;

        // Pass 1: find ftyp, moov, and Esper uuid
        for b in &boxes {
            match b.fourcc() {
                FourCc::FTYP if ftyp_box.is_none() => {
                    ftyp_box = Some(b);
                }
                FourCc::MOOV => {
                    if moov_box.is_some() {
                        return Err(BmffError::MalformedFragment(
                            "Duplicate top-level 'moov' boxes".into(),
                        ));
                    }
                    moov_box = Some(b);
                }
                FourCc::UUID => {
                    if let Some(uuid) = b.uuid() {
                        if uuid == &ESPER_JUMBF_UUID {
                            if esper_uuid_range.is_some() {
                                return Err(BmffError::MalformedFragment(
                                    "Duplicate top-level Esper 'uuid' boxes".into(),
                                ));
                            }
                            esper_uuid_range = Some(b.box_range());
                        }
                    }
                }
                _ => {}
            }
        }

        let moov = moov_box.ok_or(BmffError::MissingMoov)?;
        let ftyp_range = ftyp_box.map(|f| f.box_range());
        let moov_range = moov.box_range();

        if let Some(ftyp) = ftyp_box {
            if moov.header.offset < ftyp.header.offset {
                return Err(BmffError::MalformedFragment(format!(
                    "'moov' box at offset {} precedes 'ftyp' box at offset {}",
                    moov.header.offset, ftyp.header.offset
                )));
            }
        }

        let init_start = ftyp_box.map(|f| f.header.offset).unwrap_or(0);
        let moov_size =
            usize::try_from(moov.header.total_size).map_err(|_| BmffError::IntegerOverflow)?;
        let init_end = moov
            .header
            .offset
            .checked_add(moov_size)
            .ok_or(BmffError::IntegerOverflow)?;

        if init_start > init_end || init_end > data.len() {
            return Err(BmffError::MalformedFragment(format!(
                "Invalid init segment range {init_start}..{init_end} for buffer length {}",
                data.len()
            )));
        }
        if moov_range.start > moov_range.end || moov_range.end > data.len() {
            return Err(BmffError::MalformedFragment(format!(
                "Invalid 'moov' range {:?} for buffer length {}",
                moov_range,
                data.len()
            )));
        }
        if let Some(ref r) = ftyp_range {
            if r.start > r.end || r.end > data.len() {
                return Err(BmffError::MalformedFragment(format!(
                    "Invalid 'ftyp' range {:?} for buffer length {}",
                    r,
                    data.len()
                )));
            }
        }
        if let Some(ref r) = esper_uuid_range {
            if r.start > r.end || r.end > data.len() {
                return Err(BmffError::MalformedFragment(format!(
                    "Invalid Esper 'uuid' range {:?} for buffer length {}",
                    r,
                    data.len()
                )));
            }
        }

        let init_segment_range = init_start..init_end;

        // Pass 2: find media segments (moof + mdat pairs)
        let mut segments = Vec::new();
        let mut iter = boxes.iter().peekable();

        while let Some(b) = iter.next() {
            if b.fourcc() == FourCc::MOOF {
                let moof_range = b.box_range();
                let next_box = iter.next().ok_or_else(|| {
                    BmffError::MalformedFragment("Expected 'mdat' after 'moof', reached EOF".into())
                })?;

                if next_box.fourcc() != FourCc::MDAT {
                    return Err(BmffError::MalformedFragment(format!(
                        "Expected 'mdat' immediately after 'moof' at offset {}, found '{}'",
                        moof_range.end,
                        next_box.fourcc()
                    )));
                }

                let mdat_range = next_box.box_range();
                if moof_range.start > moof_range.end
                    || moof_range.end > mdat_range.start
                    || mdat_range.start > mdat_range.end
                    || mdat_range.end > data.len()
                {
                    return Err(BmffError::MalformedFragment(format!(
                        "Invalid fragment range moof={moof_range:?}, mdat={mdat_range:?} for buffer length {}",
                        data.len()
                    )));
                }

                let segment_range = moof_range.start..mdat_range.end;
                let index = segments.len();

                segments.push(MediaSegment {
                    index,
                    moof_range,
                    mdat_range,
                    segment_range,
                });
            }
        }

        Ok(Fmp4Index {
            init_segment_range,
            ftyp_range,
            moov_range,
            segments,
            esper_uuid_range,
        })
    }

    /// Number of media segments found.
    #[inline]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Gets media segment by index.
    #[inline]
    pub fn segment(&self, index: usize) -> Option<&MediaSegment> {
        self.segments.get(index)
    }

    /// Returns the exact raw bytes of a segment (`Leaf 1` payload).
    pub fn segment_bytes<'a>(&self, data: &'a [u8], index: usize) -> Option<&'a [u8]> {
        self.segment(index)
            .and_then(|seg| data.get(seg.segment_range.clone()))
    }

    /// Alias for `segment_bytes` matching Esper Spec nomenclature.
    #[inline]
    pub fn leaf1_bytes<'a>(&self, data: &'a [u8], index: usize) -> Option<&'a [u8]> {
        self.segment_bytes(data, index)
    }

    /// Returns the initialization segment raw bytes.
    pub fn init_segment_bytes<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        data.get(self.init_segment_range.clone())
    }

    /// Returns the raw Esper UUID box bytes if present.
    pub fn esper_uuid_bytes<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        self.esper_uuid_range
            .as_ref()
            .and_then(|r| data.get(r.clone()))
    }

    /// Validates that every top-level ISO BMFF box in `data` is covered by the init segment
    /// (`ftyp..=moov`), an indexed `(moof, mdat)` segment pair, or the single Esper `uuid` box.
    /// Rejects stray/unauthenticated boxes (such as extra `free`, `mfra`, `sidx`, `udta`, `meta`,
    /// or `mdat` boxes) and any gaps or overlaps.
    pub fn validate_strict_top_level_coverage(&self, data: &[u8]) -> Result<(), BmffError> {
        if self.init_segment_range.start != 0 || self.init_segment_range.end > data.len() {
            return Err(BmffError::MalformedFragment(format!(
                "Init segment must start at offset 0 (got {:?} for buffer length {})",
                self.init_segment_range,
                data.len()
            )));
        }

        for seg in &self.segments {
            if seg.moof_range.start < self.init_segment_range.end {
                return Err(BmffError::MalformedFragment(format!(
                    "Media fragment {} overlaps init segment (moof starts at {}, init ends at {})",
                    seg.index, seg.moof_range.start, self.init_segment_range.end
                )));
            }
            if seg.moof_range.end != seg.mdat_range.start {
                return Err(BmffError::MalformedFragment(format!(
                    "Media fragment {} has non-contiguous moof/mdat ({} != {})",
                    seg.index, seg.moof_range.end, seg.mdat_range.start
                )));
            }
        }

        let boxes = parse_sequential(data)?;
        let mut cursor = 0usize;
        for b in &boxes {
            let r = b.box_range();
            if r.start != cursor {
                return Err(BmffError::MalformedFragment(format!(
                    "Unexpected gap or overlap before box '{}' at offset {} (expected {})",
                    b.fourcc(),
                    r.start,
                    cursor
                )));
            }
            cursor = r.end;

            let in_init =
                r.start >= self.init_segment_range.start && r.end <= self.init_segment_range.end;
            let in_segment = self
                .segments
                .iter()
                .any(|seg| r == seg.moof_range || r == seg.mdat_range);
            let is_esper_uuid = self.esper_uuid_range.as_ref() == Some(&r);

            if !in_init && !in_segment && !is_esper_uuid {
                return Err(BmffError::MalformedFragment(format!(
                    "Unauthenticated top-level box '{}' at {}..{}",
                    b.fourcc(),
                    r.start,
                    r.end
                )));
            }
        }

        if cursor != data.len() {
            return Err(BmffError::MalformedFragment(format!(
                "Trailing unauthenticated bytes after last box ({cursor} != {})",
                data.len()
            )));
        }

        Ok(())
    }
}

/// Computes the domain-separated fMP4 initialization segment commitment stored in
/// `anchor.segment_0_root`: `SHA256("ESPER-v1-INIT" || init_segment_bytes)`.
pub fn compute_fmp4_init_root(init_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(TAG_INIT.as_bytes());
    hasher.update(init_bytes);
    hasher.finalize().into()
}

/// Validates an fMP4 initialization segment delivered prior to media segments:
/// must start at offset 0, contain a single `moov` ending at `init_bytes.len()`,
/// optional single `ftyp` at offset 0 preceding `moov`, and no `moof`/`mdat`/Esper `uuid` boxes.
pub fn validate_init_segment(init_bytes: &[u8]) -> Result<(), BmffError> {
    let boxes = parse_sequential(init_bytes)?;
    if boxes.is_empty() {
        return Err(BmffError::MissingInitSegment);
    }

    let mut ftyp_box: Option<&BmffBox<'_>> = None;
    let mut moov_box: Option<&BmffBox<'_>> = None;
    let mut cursor = 0usize;

    for b in &boxes {
        let r = b.box_range();
        if r.start != cursor {
            return Err(BmffError::MalformedFragment(format!(
                "Gap or overlap in init segment before '{}' at {}",
                b.fourcc(),
                r.start
            )));
        }
        cursor = r.end;

        match b.fourcc() {
            FourCc::FTYP => {
                if ftyp_box.is_some() {
                    return Err(BmffError::MalformedFragment(
                        "Duplicate 'ftyp' boxes in init segment".into(),
                    ));
                }
                if r.start != 0 {
                    return Err(BmffError::MalformedFragment(format!(
                        "'ftyp' box must start at offset 0 (got {})",
                        r.start
                    )));
                }
                ftyp_box = Some(b);
            }
            FourCc::MOOV => {
                if moov_box.is_some() {
                    return Err(BmffError::MalformedFragment(
                        "Duplicate 'moov' boxes in init segment".into(),
                    ));
                }
                moov_box = Some(b);
            }
            FourCc::MOOF | FourCc::MDAT => {
                return Err(BmffError::MalformedFragment(format!(
                    "Unexpected '{}' box inside init segment",
                    b.fourcc()
                )));
            }
            FourCc::UUID if b.uuid() == Some(&ESPER_JUMBF_UUID) => {
                return Err(BmffError::MalformedFragment(
                    "Unexpected Esper 'uuid' box inside init segment".into(),
                ));
            }
            _ => {}
        }
    }

    let moov = moov_box.ok_or(BmffError::MissingMoov)?;
    if let Some(ftyp) = ftyp_box {
        if moov.header.offset < ftyp.header.offset {
            return Err(BmffError::MalformedFragment(
                "'moov' precedes 'ftyp' in init segment".into(),
            ));
        }
    }
    if moov.box_range().end != init_bytes.len() || cursor != init_bytes.len() {
        return Err(BmffError::MalformedFragment(format!(
            "Init segment must end at 'moov' (moov ends at {}, buffer length {})",
            moov.box_range().end,
            init_bytes.len()
        )));
    }

    Ok(())
}

/// Fragment indexer utility for ISO BMFF fMP4 segments.
pub struct FragmentIndexer;

impl FragmentIndexer {
    /// Indexes an fMP4 file buffer.
    pub fn index(data: &[u8]) -> Result<Fmp4Index, BmffError> {
        Fmp4Index::parse(data)
    }
}
