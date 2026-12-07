//! ISO BMFF box parser (ISO/IEC 14496-12).

use crate::error::BmffError;
use crate::fourcc::FourCc;
use std::ops::Range;

/// Maximum permitted container box nesting depth in [`parse_hierarchical`].
pub const MAX_BMFF_DEPTH: usize = 32;

/// Header metadata for an ISO BMFF box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxHeader {
    /// 4-byte FourCC identifier.
    pub fourcc: FourCc,
    /// Absolute byte offset in the root stream where this box begins.
    pub offset: usize,
    /// Header size in bytes:
    /// - 8 bytes for standard boxes
    /// - 16 bytes for standard boxes with 64-bit large size (`size == 1`)
    /// - 24 bytes for standard `uuid` boxes (8 + 16-byte UUID)
    /// - 32 bytes for `uuid` boxes with 64-bit large size (16 + 16-byte UUID)
    pub header_size: usize,
    /// Total box size including header and payload.
    pub total_size: u64,
    /// Extended 16-byte type UUID if `fourcc == FourCc::UUID`.
    pub uuid: Option<[u8; 16]>,
}

/// A parsed ISO BMFF box referencing borrowed slice data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BmffBox<'a> {
    /// Parsed box header.
    pub header: BoxHeader,
    /// Box payload data (excluding box header and UUID for `uuid` boxes).
    pub data: &'a [u8],
    /// Raw unparsed bytes of the entire box (including header and UUID).
    pub raw: &'a [u8],
}

impl<'a> BmffBox<'a> {
    /// Returns the box type FourCC.
    #[inline]
    pub fn fourcc(&self) -> FourCc {
        self.header.fourcc
    }

    /// Returns the 16-byte UUID if this is an extended `uuid` box.
    #[inline]
    pub fn uuid(&self) -> Option<&[u8; 16]> {
        self.header.uuid.as_ref()
    }

    /// Returns the absolute byte range `[start, end)` of this box in the original buffer.
    #[inline]
    pub fn box_range(&self) -> Range<usize> {
        let start = self.header.offset;
        let end = start.saturating_add(self.header.total_size as usize);
        start..end
    }

    /// Returns the payload byte range `[start, end)` of this box in the original buffer.
    #[inline]
    pub fn data_range(&self) -> Range<usize> {
        let start = self.header.offset.saturating_add(self.header.header_size);
        let end = self
            .header
            .offset
            .saturating_add(usize::try_from(self.header.total_size).unwrap_or(usize::MAX));
        start..end
    }

    /// Parses the payload of this box as a sequence of nested child boxes.
    pub fn child_boxes(&self) -> Result<Vec<BmffBox<'a>>, BmffError> {
        let child_offset = self
            .header
            .offset
            .checked_add(self.header.header_size)
            .ok_or(BmffError::IntegerOverflow)?;
        parse_boxes_internal(self.data, child_offset)
    }

    /// Finds the first child box matching `fourcc`.
    pub fn find_child(&self, fourcc: FourCc) -> Result<Option<BmffBox<'a>>, BmffError> {
        let children = self.child_boxes()?;
        Ok(children.into_iter().find(|b| b.fourcc() == fourcc))
    }

    /// Finds all child boxes matching `fourcc`.
    pub fn find_children(&self, fourcc: FourCc) -> Result<Vec<BmffBox<'a>>, BmffError> {
        let children = self.child_boxes()?;
        Ok(children
            .into_iter()
            .filter(|b| b.fourcc() == fourcc)
            .collect())
    }

    /// Parses a single box header at the start of `slice`.
    pub fn read_header(slice: &[u8], base_offset: usize) -> Result<BoxHeader, BmffError> {
        if slice.len() < 8 {
            return Err(BmffError::TruncatedHeader {
                needed: 8,
                available: slice.len(),
            });
        }

        let size_u32 = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
        let fourcc = FourCc([slice[4], slice[5], slice[6], slice[7]]);

        let (total_size, mut header_size) = match size_u32 {
            0 => {
                // Box extends to end of input slice
                (slice.len() as u64, 8usize)
            }
            1 => {
                // 64-bit large size follows
                if slice.len() < 16 {
                    return Err(BmffError::TruncatedHeader {
                        needed: 16,
                        available: slice.len(),
                    });
                }
                let large_size = u64::from_be_bytes([
                    slice[8], slice[9], slice[10], slice[11], slice[12], slice[13], slice[14],
                    slice[15],
                ]);
                if large_size < 16 {
                    return Err(BmffError::InvalidBoxSize {
                        offset: base_offset,
                        size: large_size,
                        min_required: 16,
                    });
                }
                (large_size, 16usize)
            }
            2..=7 => {
                return Err(BmffError::InvalidBoxSize {
                    offset: base_offset,
                    size: size_u32 as u64,
                    min_required: 8,
                });
            }
            _ => (size_u32 as u64, 8usize),
        };

        let uuid = if fourcc == FourCc::UUID {
            let required_header = header_size + 16;
            if total_size < required_header as u64 && size_u32 != 0 {
                return Err(BmffError::InvalidBoxSize {
                    offset: base_offset,
                    size: total_size,
                    min_required: required_header,
                });
            }
            if slice.len() < required_header {
                return Err(BmffError::TruncatedHeader {
                    needed: required_header,
                    available: slice.len(),
                });
            }
            let mut id = [0u8; 16];
            id.copy_from_slice(&slice[header_size..header_size + 16]);
            header_size += 16;
            Some(id)
        } else {
            None
        };

        if (slice.len() as u64) < total_size {
            return Err(BmffError::TruncatedBox {
                needed: total_size,
                available: slice.len(),
            });
        }

        Ok(BoxHeader {
            fourcc,
            offset: base_offset,
            header_size,
            total_size,
            uuid,
        })
    }
}

/// Parses top-level sequential ISO BMFF boxes from a byte slice.
pub fn parse_sequential<'a>(data: &'a [u8]) -> Result<Vec<BmffBox<'a>>, BmffError> {
    parse_boxes_internal(data, 0)
}

/// Hierarchical box node for recursive tree structures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HierarchicalBox<'a> {
    pub current: BmffBox<'a>,
    pub children: Vec<HierarchicalBox<'a>>,
}

/// Parses container boxes hierarchically (e.g., `moov`, `moof`, `trak`, `traf`, `mdia`, `minf`, `stbl`).
pub fn parse_hierarchical<'a>(data: &'a [u8]) -> Result<Vec<HierarchicalBox<'a>>, BmffError> {
    let top_boxes = parse_sequential(data)?;
    let mut result = Vec::with_capacity(top_boxes.len());
    for b in top_boxes {
        result.push(parse_hierarchical_box(b, 0)?);
    }
    Ok(result)
}

fn is_container_box(fourcc: FourCc) -> bool {
    matches!(
        fourcc,
        FourCc::MOOV
            | FourCc::MOOF
            | FourCc::TRAK
            | FourCc::TRAF
            | FourCc::MDIA
            | FourCc::MINF
            | FourCc::STBL
            | FourCc::JUMB
    )
}

fn parse_hierarchical_box<'a>(
    b: BmffBox<'a>,
    depth: usize,
) -> Result<HierarchicalBox<'a>, BmffError> {
    if depth >= MAX_BMFF_DEPTH {
        return Err(BmffError::MaxDepthExceeded {
            max_depth: MAX_BMFF_DEPTH,
        });
    }

    let children = if is_container_box(b.fourcc()) {
        match b.child_boxes() {
            Ok(child_list) => {
                let mut nested = Vec::with_capacity(child_list.len());
                for child in child_list {
                    nested.push(parse_hierarchical_box(child, depth + 1)?);
                }
                nested
            }
            Err(_) => Vec::new(),
        }
    } else {
        Vec::new()
    };

    Ok(HierarchicalBox {
        current: b,
        children,
    })
}

fn parse_boxes_internal<'a>(
    data: &'a [u8],
    base_offset: usize,
) -> Result<Vec<BmffBox<'a>>, BmffError> {
    let mut boxes = Vec::new();
    let mut cursor = 0usize;

    while cursor < data.len() {
        let remaining = data.get(cursor..).ok_or(BmffError::IntegerOverflow)?;
        let current_offset = base_offset
            .checked_add(cursor)
            .ok_or(BmffError::IntegerOverflow)?;

        let header = BmffBox::read_header(remaining, current_offset)?;
        let total_size =
            usize::try_from(header.total_size).map_err(|_| BmffError::IntegerOverflow)?;

        let raw = remaining.get(..total_size).ok_or(BmffError::TruncatedBox {
            needed: header.total_size,
            available: remaining.len(),
        })?;
        let data_slice = raw
            .get(header.header_size..)
            .ok_or(BmffError::TruncatedHeader {
                needed: header.header_size,
                available: raw.len(),
            })?;

        boxes.push(BmffBox {
            header,
            data: data_slice,
            raw,
        });

        cursor = cursor
            .checked_add(total_size)
            .ok_or(BmffError::IntegerOverflow)?;
    }

    Ok(boxes)
}
