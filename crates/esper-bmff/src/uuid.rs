//! Top-level UUID box manipulation and fragment replacement for Esper.

use crate::error::BmffError;
use crate::fourcc::FourCc;
use crate::indexer::Fmp4Index;
use crate::parser::parse_sequential;
use esper_types::ESPER_JUMBF_UUID;
use std::ops::Range;

/// Constructs a top-level ISO BMFF `uuid` box containing the specified UUID and payload.
pub fn build_uuid_box(uuid: &[u8; 16], payload: &[u8]) -> Vec<u8> {
    let standard_size = payload.len() + 24;
    if standard_size <= u32::MAX as usize {
        let mut out = Vec::with_capacity(standard_size);
        out.extend_from_slice(&(standard_size as u32).to_be_bytes());
        out.extend_from_slice(FourCc::UUID.as_bytes());
        out.extend_from_slice(uuid);
        out.extend_from_slice(payload);
        out
    } else {
        let large_size = (payload.len() + 32) as u64;
        let mut out = Vec::with_capacity(payload.len() + 32);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(FourCc::UUID.as_bytes());
        out.extend_from_slice(&large_size.to_be_bytes());
        out.extend_from_slice(uuid);
        out.extend_from_slice(payload);
        out
    }
}

/// Constructs a top-level Esper `uuid` box wrapping a JUMBF manifest payload.
pub fn build_esper_uuid_box(payload: &[u8]) -> Vec<u8> {
    build_uuid_box(&ESPER_JUMBF_UUID, payload)
}

/// Locates the byte range of the single top-level Esper `uuid` box in an fMP4 buffer.
pub fn find_esper_uuid_box(buffer: &[u8]) -> Result<Option<Range<usize>>, BmffError> {
    let boxes = parse_sequential(buffer)?;
    let mut found: Option<Range<usize>> = None;
    for b in boxes {
        if b.fourcc() == FourCc::UUID && b.uuid() == Some(&ESPER_JUMBF_UUID) {
            if found.is_some() {
                return Err(BmffError::MalformedFragment(
                    "Duplicate top-level Esper 'uuid' boxes".into(),
                ));
            }
            found = Some(b.box_range());
        }
    }
    Ok(found)
}

/// Extracts the payload of the single top-level Esper `uuid` box from an fMP4 buffer.
pub fn extract_esper_uuid(buffer: &[u8]) -> Result<Option<&[u8]>, BmffError> {
    let boxes = parse_sequential(buffer)?;
    let mut found: Option<&[u8]> = None;
    for b in boxes {
        if b.fourcc() == FourCc::UUID && b.uuid() == Some(&ESPER_JUMBF_UUID) {
            if found.is_some() {
                return Err(BmffError::MalformedFragment(
                    "Duplicate top-level Esper 'uuid' boxes".into(),
                ));
            }
            found = Some(b.data);
        }
    }
    Ok(found)
}

/// Appends an Esper `uuid` box to the end of a buffer.
pub fn append_esper_uuid(buffer: &mut Vec<u8>, payload: &[u8]) {
    let uuid_box = build_esper_uuid_box(payload);
    buffer.extend_from_slice(&uuid_box);
}

/// Injects or appends an Esper `uuid` box into an fMP4 file buffer.
///
/// If an Esper `uuid` box is already present, it is replaced in-place.
/// Otherwise, the box is appended to the end of the file.
/// All other bytes in the buffer remain completely unaltered.
pub fn replace_esper_uuid(buffer: &[u8], new_payload: &[u8]) -> Result<Vec<u8>, BmffError> {
    let new_box = build_esper_uuid_box(new_payload);
    if let Some(existing_range) = find_esper_uuid_box(buffer)? {
        let mut out = Vec::with_capacity(buffer.len() - existing_range.len() + new_box.len());
        out.extend_from_slice(&buffer[..existing_range.start]);
        out.extend_from_slice(&new_box);
        out.extend_from_slice(&buffer[existing_range.end..]);
        Ok(out)
    } else {
        let mut out = Vec::with_capacity(buffer.len() + new_box.len());
        out.extend_from_slice(buffer);
        out.extend_from_slice(&new_box);
        Ok(out)
    }
}

/// Removes the top-level Esper `uuid` box from an fMP4 buffer without altering any other byte.
///
/// If no Esper `uuid` box is present, the original buffer is returned unchanged.
pub fn remove_esper_uuid(buffer: &[u8]) -> Result<Vec<u8>, BmffError> {
    if let Some(existing_range) = find_esper_uuid_box(buffer)? {
        let mut out = Vec::with_capacity(buffer.len() - existing_range.len());
        out.extend_from_slice(&buffer[..existing_range.start]);
        out.extend_from_slice(&buffer[existing_range.end..]);
        Ok(out)
    } else {
        Ok(buffer.to_vec())
    }
}

/// Replaces a media fragment (`moof` + `mdat`) with new fragment bytes (e.g., for redaction).
///
/// Ensures no other byte in the file is modified.
pub fn replace_segment(
    buffer: &[u8],
    segment_index: usize,
    new_segment_bytes: &[u8],
) -> Result<Vec<u8>, BmffError> {
    let index = Fmp4Index::parse(buffer)?;
    let seg = index
        .segment(segment_index)
        .ok_or(BmffError::SegmentNotFound {
            index: segment_index,
            total: index.segment_count(),
        })?;

    let mut out =
        Vec::with_capacity(buffer.len() - seg.segment_range.len() + new_segment_bytes.len());
    out.extend_from_slice(&buffer[..seg.segment_range.start]);
    out.extend_from_slice(new_segment_bytes);
    out.extend_from_slice(&buffer[seg.segment_range.end..]);
    Ok(out)
}
