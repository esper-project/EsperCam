//! JUMBF (ISO/IEC 19566-5) box serializer and parser for Esper manifests.
#![forbid(unsafe_code)]

pub mod box_format;
pub mod error;
pub mod jumbf;

pub use box_format::{
    parse_raw_boxes, read_box_header, write_box, RawBox, RawBoxHeader, TYPE_CBOR, TYPE_FREE,
    TYPE_JUMB, TYPE_JUMD, TYPE_UUID,
};
pub use error::JumbfError;
pub use jumbf::{
    extract_jumbf_manifest, wrap_jumbf_manifest, wrap_jumbf_manifest_with_label, JumbfBox,
    JumbfContent, JumbfDescription, ESPER_MANIFEST_LABEL,
};

#[cfg(test)]
mod tests;
