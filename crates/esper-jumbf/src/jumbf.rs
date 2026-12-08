//! High-level JUMBF (ISO/IEC 19566-5) description, content, and superbox processing.

use crate::box_format::{
    parse_raw_boxes, read_box_header, write_box, TYPE_CBOR, TYPE_JUMB, TYPE_JUMD, TYPE_UUID,
};
use crate::error::JumbfError;
use esper_types::ESPER_JUMBF_UUID;

/// Default label string for Esper JUMBF manifests.
pub const ESPER_MANIFEST_LABEL: &str = "esper/manifest";

/// JUMBF Description Box (`jumd`) representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumbfDescription {
    /// 16-byte UUID identifying content type.
    pub content_type_uuid: [u8; 16],
    /// 1-byte toggle flag bitfield.
    pub toggle: u8,
    /// Optional label string (present if toggle bit 1 `0x02` is set).
    pub label: Option<String>,
    /// Optional 32-bit ID (present if toggle bit 2 `0x04` is set).
    pub id: Option<u32>,
    /// Optional 32-byte SHA-256 signature / hash (present if toggle bit 3 `0x08` is set).
    pub signature: Option<[u8; 32]>,
}

impl JumbfDescription {
    /// Creates a new description box for Esper with the Esper content UUID and optional label.
    pub fn new_esper(label: Option<&str>) -> Self {
        let (toggle, label_str) = match label {
            Some(l) => (0x02u8, Some(l.to_string())),
            None => (0x00u8, None),
        };

        JumbfDescription {
            content_type_uuid: ESPER_JUMBF_UUID,
            toggle,
            label: label_str,
            id: None,
            signature: None,
        }
    }

    /// Serializes the description box payload (excluding the 8-byte `jumd` box header).
    pub fn to_payload_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32);
        out.extend_from_slice(&self.content_type_uuid);
        out.push(self.toggle);

        if (self.toggle & 0x02) != 0 {
            if let Some(ref lbl) = self.label {
                out.extend_from_slice(lbl.as_bytes());
            }
            out.push(0x00); // null terminator
        }

        if (self.toggle & 0x04) != 0 {
            if let Some(id_val) = self.id {
                out.extend_from_slice(&id_val.to_be_bytes());
            }
        }

        if (self.toggle & 0x08) != 0 {
            if let Some(ref sig) = self.signature {
                out.extend_from_slice(sig);
            }
        }

        out
    }

    /// Serializes the complete `jumd` box (header + payload).
    pub fn to_box_bytes(&self) -> Vec<u8> {
        let payload = self.to_payload_bytes();
        write_box(&TYPE_JUMD, &payload)
    }

    /// Parses a description box from its payload bytes (excluding the 8-byte `jumd` header).
    pub fn parse_payload(data: &[u8]) -> Result<Self, JumbfError> {
        if data.len() < 17 {
            return Err(JumbfError::TruncatedBox {
                needed: 17,
                available: data.len(),
            });
        }

        let mut content_type_uuid = [0u8; 16];
        content_type_uuid.copy_from_slice(&data[0..16]);
        let toggle = data[16];
        let mut cursor = 17usize;

        let mut label = None;
        if (toggle & 0x02) != 0 {
            let label_bytes = &data[cursor..];
            let null_pos = label_bytes
                .iter()
                .position(|&b| b == 0x00)
                .ok_or_else(|| JumbfError::InvalidLabel("Missing null terminator".into()))?;

            let s = std::str::from_utf8(&label_bytes[..null_pos])
                .map_err(|e| JumbfError::InvalidLabel(e.to_string()))?;
            label = Some(s.to_string());
            cursor += null_pos + 1;
        }

        let mut id = None;
        if (toggle & 0x04) != 0 {
            let needed = cursor.checked_add(4).ok_or(JumbfError::IntegerOverflow)?;
            let id_bytes = data.get(cursor..needed).ok_or(JumbfError::TruncatedBox {
                needed: needed as u64,
                available: data.len(),
            })?;
            id = Some(u32::from_be_bytes([
                id_bytes[0],
                id_bytes[1],
                id_bytes[2],
                id_bytes[3],
            ]));
            cursor = needed;
        }

        let mut signature = None;
        if (toggle & 0x08) != 0 {
            let needed = cursor.checked_add(32).ok_or(JumbfError::IntegerOverflow)?;
            let sig_slice = data.get(cursor..needed).ok_or(JumbfError::TruncatedBox {
                needed: needed as u64,
                available: data.len(),
            })?;
            let mut sig_bytes = [0u8; 32];
            sig_bytes.copy_from_slice(sig_slice);
            signature = Some(sig_bytes);
            cursor = needed;
        }

        if cursor != data.len() {
            return Err(JumbfError::TrailingBytes {
                trailing: data.len() - cursor,
            });
        }

        Ok(JumbfDescription {
            content_type_uuid,
            toggle,
            label,
            id,
            signature,
        })
    }
}

/// JUMBF Content box containing payload data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumbfContent {
    pub fourcc: [u8; 4],
    pub data: Vec<u8>,
}

impl JumbfContent {
    pub fn to_box_bytes(&self) -> Vec<u8> {
        write_box(&self.fourcc, &self.data)
    }
}

/// A parsed or constructed JUMBF Superbox (`jumb`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumbfBox {
    pub description: JumbfDescription,
    pub content: JumbfContent,
}

impl JumbfBox {
    /// Serializes the entire JUMBF superbox into bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let desc_bytes = self.description.to_box_bytes();
        let content_bytes = self.content.to_box_bytes();

        let mut superbox_payload = Vec::with_capacity(desc_bytes.len() + content_bytes.len());
        superbox_payload.extend_from_slice(&desc_bytes);
        superbox_payload.extend_from_slice(&content_bytes);

        write_box(&TYPE_JUMB, &superbox_payload)
    }

    /// Parses a JUMBF superbox from raw bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, JumbfError> {
        let header = read_box_header(data, 0)?;
        if header.fourcc != TYPE_JUMB {
            return Err(JumbfError::UnexpectedBoxType {
                expected: "jumb",
                actual: String::from_utf8_lossy(&header.fourcc).to_string(),
            });
        }

        let total_size =
            usize::try_from(header.total_size).map_err(|_| JumbfError::IntegerOverflow)?;
        if total_size < header.header_size {
            return Err(JumbfError::InvalidBoxSize {
                offset: 0,
                size: header.total_size,
                min_required: header.header_size,
            });
        }
        let superbox_payload =
            data.get(header.header_size..total_size)
                .ok_or(JumbfError::TruncatedBox {
                    needed: header.total_size,
                    available: data.len(),
                })?;
        if total_size != data.len() {
            return Err(JumbfError::TrailingBytes {
                trailing: data.len() - total_size,
            });
        }
        let children = parse_raw_boxes(superbox_payload)?;

        if children.is_empty() {
            return Err(JumbfError::MissingDescriptionBox);
        }

        let desc_box = &children[0];
        if desc_box.fourcc() != TYPE_JUMD {
            return Err(JumbfError::UnexpectedBoxType {
                expected: "jumd",
                actual: String::from_utf8_lossy(&desc_box.fourcc()).to_string(),
            });
        }

        let description = JumbfDescription::parse_payload(desc_box.payload)?;

        if children.len() < 2 {
            return Err(JumbfError::MissingContentBox);
        }
        if children.len() > 2 {
            return Err(JumbfError::ExtraChildBoxes {
                expected: 2,
                found: children.len(),
            });
        }

        let content_box = &children[1];
        let content = JumbfContent {
            fourcc: content_box.fourcc(),
            data: content_box.payload.to_vec(),
        };

        Ok(JumbfBox {
            description,
            content,
        })
    }
}

/// Wraps an Esper CBOR manifest payload into a conforming ISO/IEC 19566-5 JUMBF superbox.
///
/// Uses the default label `"esper/manifest"` and Esper Content UUID.
pub fn wrap_jumbf_manifest(manifest_cbor: &[u8]) -> Vec<u8> {
    wrap_jumbf_manifest_with_label(manifest_cbor, Some(ESPER_MANIFEST_LABEL))
}

/// Wraps an Esper CBOR manifest payload into a JUMBF superbox with an optional label.
pub fn wrap_jumbf_manifest_with_label(manifest_cbor: &[u8], label: Option<&str>) -> Vec<u8> {
    let description = JumbfDescription::new_esper(label);
    let content = JumbfContent {
        fourcc: TYPE_CBOR,
        data: manifest_cbor.to_vec(),
    };

    let jumb_box = JumbfBox {
        description,
        content,
    };

    jumb_box.to_bytes()
}

/// Parses a JUMBF superbox, validates the Esper Content Type UUID, and extracts the manifest payload.
///
/// Accepts:
/// - A standard JUMBF superbox (`jumb`)
/// - An MP4 top-level `uuid` box wrapping a JUMBF superbox
///
/// Supports content boxes with FourCC `cbor`, or `uuid` prefixed with `ESPER_JUMBF_UUID`.
pub fn extract_jumbf_manifest(jumbf_bytes: &[u8]) -> Result<Vec<u8>, JumbfError> {
    if jumbf_bytes.is_empty() {
        return Err(JumbfError::TruncatedHeader {
            needed: 8,
            available: 0,
        });
    }

    let header = read_box_header(jumbf_bytes, 0)?;

    let total_size = usize::try_from(header.total_size).map_err(|_| JumbfError::IntegerOverflow)?;
    if total_size < header.header_size {
        return Err(JumbfError::InvalidBoxSize {
            offset: 0,
            size: header.total_size,
            min_required: header.header_size,
        });
    }
    if total_size > jumbf_bytes.len() {
        return Err(JumbfError::TruncatedBox {
            needed: header.total_size,
            available: jumbf_bytes.len(),
        });
    }

    // Handle MP4 `uuid` box wrapping
    let superbox_slice = if header.fourcc == TYPE_UUID {
        let uuid_end_u64 = (header.header_size as u64)
            .checked_add(16)
            .ok_or(JumbfError::IntegerOverflow)?;
        let uuid_end = usize::try_from(uuid_end_u64).map_err(|_| JumbfError::IntegerOverflow)?;
        if header.total_size < uuid_end_u64 {
            return Err(JumbfError::InvalidBoxSize {
                offset: 0,
                size: header.total_size,
                min_required: uuid_end,
            });
        }
        let uuid_in_header =
            jumbf_bytes
                .get(header.header_size..uuid_end)
                .ok_or(JumbfError::TruncatedBox {
                    needed: uuid_end_u64,
                    available: jumbf_bytes.len(),
                })?;
        if uuid_in_header != ESPER_JUMBF_UUID {
            return Err(JumbfError::InvalidContentTypeUuid {
                expected: hex::encode(ESPER_JUMBF_UUID),
                found: hex::encode(uuid_in_header),
            });
        }
        jumbf_bytes
            .get(uuid_end..total_size)
            .ok_or(JumbfError::TruncatedBox {
                needed: header.total_size,
                available: jumbf_bytes.len(),
            })?
    } else {
        jumbf_bytes
            .get(..total_size)
            .ok_or(JumbfError::TruncatedBox {
                needed: header.total_size,
                available: jumbf_bytes.len(),
            })?
    };

    if total_size != jumbf_bytes.len() {
        return Err(JumbfError::TrailingBytes {
            trailing: jumbf_bytes.len() - total_size,
        });
    }

    let inner_header = read_box_header(superbox_slice, 0)?;
    if inner_header.fourcc != TYPE_JUMB {
        return Err(JumbfError::UnexpectedBoxType {
            expected: "jumb",
            actual: String::from_utf8_lossy(&inner_header.fourcc).to_string(),
        });
    }

    let inner_total_size =
        usize::try_from(inner_header.total_size).map_err(|_| JumbfError::IntegerOverflow)?;
    if inner_total_size < inner_header.header_size {
        return Err(JumbfError::InvalidBoxSize {
            offset: 0,
            size: inner_header.total_size,
            min_required: inner_header.header_size,
        });
    }
    let superbox_payload = superbox_slice
        .get(inner_header.header_size..inner_total_size)
        .ok_or(JumbfError::TruncatedBox {
            needed: inner_header.total_size,
            available: superbox_slice.len(),
        })?;
    if inner_total_size != superbox_slice.len() {
        return Err(JumbfError::TrailingBytes {
            trailing: superbox_slice.len() - inner_total_size,
        });
    }
    let children = parse_raw_boxes(superbox_payload)?;

    if children.is_empty() {
        return Err(JumbfError::MissingDescriptionBox);
    }

    let desc_box = &children[0];
    if desc_box.fourcc() != TYPE_JUMD {
        return Err(JumbfError::UnexpectedBoxType {
            expected: "jumd",
            actual: String::from_utf8_lossy(&desc_box.fourcc()).to_string(),
        });
    }

    let description = JumbfDescription::parse_payload(desc_box.payload)?;

    // Validate Esper Content UUID
    if description.content_type_uuid != ESPER_JUMBF_UUID {
        return Err(JumbfError::InvalidContentTypeUuid {
            expected: hex::encode(ESPER_JUMBF_UUID),
            found: hex::encode(description.content_type_uuid),
        });
    }

    // Locate content box
    if children.len() < 2 {
        return Err(JumbfError::MissingContentBox);
    }
    if children.len() > 2 {
        return Err(JumbfError::ExtraChildBoxes {
            expected: 2,
            found: children.len(),
        });
    }

    let content_box = &children[1];
    let fourcc = content_box.fourcc();

    if fourcc == TYPE_CBOR {
        Ok(content_box.payload.to_vec())
    } else if fourcc == TYPE_UUID {
        if content_box.payload.len() < 16 {
            return Err(JumbfError::TruncatedBox {
                needed: 16,
                available: content_box.payload.len(),
            });
        }
        if content_box.payload[..16] != ESPER_JUMBF_UUID {
            return Err(JumbfError::InvalidContentTypeUuid {
                expected: hex::encode(ESPER_JUMBF_UUID),
                found: hex::encode(&content_box.payload[..16]),
            });
        }
        Ok(content_box.payload[16..].to_vec())
    } else {
        Err(JumbfError::UnexpectedBoxType {
            expected: "cbor",
            actual: String::from_utf8_lossy(&fourcc).to_string(),
        })
    }
}
