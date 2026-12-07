//! Low-level ISO BMFF box layout helpers for JUMBF.

use crate::error::JumbfError;

pub const TYPE_JUMB: [u8; 4] = *b"jumb";
pub const TYPE_JUMD: [u8; 4] = *b"jumd";
pub const TYPE_CBOR: [u8; 4] = *b"cbor";
pub const TYPE_UUID: [u8; 4] = *b"uuid";
pub const TYPE_FREE: [u8; 4] = *b"free";

/// Header information parsed from a raw box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawBoxHeader {
    pub fourcc: [u8; 4],
    pub header_size: usize,
    pub total_size: u64,
}

/// A parsed box slice pointing into input data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawBox<'a> {
    pub header: RawBoxHeader,
    pub payload: &'a [u8],
    pub raw: &'a [u8],
}

impl<'a> RawBox<'a> {
    #[inline]
    pub fn fourcc(&self) -> [u8; 4] {
        self.header.fourcc
    }
}

/// Parses a box header from a byte slice at a given offset.
pub fn read_box_header(slice: &[u8], offset: usize) -> Result<RawBoxHeader, JumbfError> {
    if slice.len() < 8 {
        return Err(JumbfError::TruncatedHeader {
            needed: 8,
            available: slice.len(),
        });
    }

    let size_u32 = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    let mut fourcc = [0u8; 4];
    fourcc.copy_from_slice(&slice[4..8]);

    let (total_size, header_size) = match size_u32 {
        0 => (slice.len() as u64, 8usize),
        1 => {
            if slice.len() < 16 {
                return Err(JumbfError::TruncatedHeader {
                    needed: 16,
                    available: slice.len(),
                });
            }
            let large_size = u64::from_be_bytes([
                slice[8], slice[9], slice[10], slice[11], slice[12], slice[13], slice[14],
                slice[15],
            ]);
            if large_size < 16 {
                return Err(JumbfError::InvalidBoxSize {
                    offset,
                    size: large_size,
                    min_required: 16,
                });
            }
            (large_size, 16usize)
        }
        2..=7 => {
            return Err(JumbfError::InvalidBoxSize {
                offset,
                size: size_u32 as u64,
                min_required: 8,
            });
        }
        _ => (size_u32 as u64, 8usize),
    };

    if (slice.len() as u64) < total_size {
        return Err(JumbfError::TruncatedBox {
            needed: total_size,
            available: slice.len(),
        });
    }

    Ok(RawBoxHeader {
        fourcc,
        header_size,
        total_size,
    })
}

/// Parses a series of contiguous boxes from `data`.
pub fn parse_raw_boxes(data: &[u8]) -> Result<Vec<RawBox<'_>>, JumbfError> {
    let mut boxes = Vec::new();
    let mut cursor = 0usize;

    while cursor < data.len() {
        let remaining = &data[cursor..];
        let header = read_box_header(remaining, cursor)?;
        let total_size =
            usize::try_from(header.total_size).map_err(|_| JumbfError::IntegerOverflow)?;
        if total_size < header.header_size {
            return Err(JumbfError::InvalidBoxSize {
                offset: cursor,
                size: header.total_size,
                min_required: header.header_size,
            });
        }

        let raw = remaining
            .get(..total_size)
            .ok_or(JumbfError::TruncatedBox {
                needed: header.total_size,
                available: remaining.len(),
            })?;
        let payload = raw
            .get(header.header_size..)
            .ok_or(JumbfError::TruncatedBox {
                needed: header.header_size as u64,
                available: raw.len(),
            })?;

        boxes.push(RawBox {
            header,
            payload,
            raw,
        });

        cursor = cursor
            .checked_add(total_size)
            .ok_or(JumbfError::IntegerOverflow)?;
    }

    Ok(boxes)
}

/// Serializes a box with FourCC and payload.
pub fn write_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let standard_size = payload.len() + 8;
    if standard_size <= u32::MAX as usize {
        let mut out = Vec::with_capacity(standard_size);
        out.extend_from_slice(&(standard_size as u32).to_be_bytes());
        out.extend_from_slice(fourcc);
        out.extend_from_slice(payload);
        out
    } else {
        let large_size = (payload.len() + 16) as u64;
        let mut out = Vec::with_capacity(payload.len() + 16);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(fourcc);
        out.extend_from_slice(&large_size.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }
}
