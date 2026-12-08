use crate::box_format::{write_box, TYPE_CBOR, TYPE_FREE, TYPE_JUMB, TYPE_JUMD, TYPE_UUID};
use crate::error::JumbfError;
use crate::jumbf::{
    extract_jumbf_manifest, wrap_jumbf_manifest, wrap_jumbf_manifest_with_label, JumbfBox,
    JumbfContent, JumbfDescription, ESPER_MANIFEST_LABEL,
};
use esper_types::ESPER_JUMBF_UUID;

#[test]
fn test_roundtrip_wrap_and_extract() {
    let payload = b"\xa2\x67version\x631.0\x64data\x44abcd"; // synthetic CBOR
    let jumbf = wrap_jumbf_manifest(payload);

    let extracted = extract_jumbf_manifest(&jumbf).expect("extraction failed");
    assert_eq!(extracted, payload);
}

#[test]
fn test_roundtrip_empty_payload() {
    let payload = b"";
    let jumbf = wrap_jumbf_manifest(payload);
    let extracted = extract_jumbf_manifest(&jumbf).expect("empty payload extraction failed");
    assert_eq!(extracted, payload);
}

#[test]
fn test_wrap_with_custom_or_none_label() {
    let payload = b"cbor_manifest_payload";

    // With custom label
    let jumbf_custom = wrap_jumbf_manifest_with_label(payload, Some("custom/esper/v1"));
    let parsed = JumbfBox::from_bytes(&jumbf_custom).expect("parse custom label failed");
    assert_eq!(parsed.description.label.as_deref(), Some("custom/esper/v1"));
    assert_eq!(parsed.description.toggle & 0x02, 0x02);
    let extracted = extract_jumbf_manifest(&jumbf_custom).unwrap();
    assert_eq!(extracted, payload);

    // With None label
    let jumbf_none = wrap_jumbf_manifest_with_label(payload, None);
    let parsed_none = JumbfBox::from_bytes(&jumbf_none).expect("parse none label failed");
    assert_eq!(parsed_none.description.label, None);
    assert_eq!(parsed_none.description.toggle & 0x02, 0x00);
    let extracted_none = extract_jumbf_manifest(&jumbf_none).unwrap();
    assert_eq!(extracted_none, payload);
}

#[test]
fn test_extract_from_mp4_uuid_wrapper() {
    let payload = b"manifest_cbor_inner";
    let jumbf_superbox = wrap_jumbf_manifest(payload);

    // Wrap in top-level MP4 UUID box
    let total_size = (jumbf_superbox.len() + 24) as u32;
    let mut mp4_uuid_box = Vec::new();
    mp4_uuid_box.extend_from_slice(&total_size.to_be_bytes());
    mp4_uuid_box.extend_from_slice(&TYPE_UUID);
    mp4_uuid_box.extend_from_slice(&ESPER_JUMBF_UUID);
    mp4_uuid_box.extend_from_slice(&jumbf_superbox);

    let extracted = extract_jumbf_manifest(&mp4_uuid_box).expect("extraction from uuid failed");
    assert_eq!(extracted, payload);
}

#[test]
fn test_wrong_uuid_rejection() {
    let wrong_uuid = [0x55u8; 16];
    let mut desc = JumbfDescription::new_esper(Some(ESPER_MANIFEST_LABEL));
    desc.content_type_uuid = wrong_uuid;

    let content = JumbfContent {
        fourcc: TYPE_CBOR,
        data: b"some_cbor".to_vec(),
    };

    let jumb_box = JumbfBox {
        description: desc,
        content,
    };
    let serialized = jumb_box.to_bytes();

    let err = extract_jumbf_manifest(&serialized).unwrap_err();
    assert!(matches!(err, JumbfError::InvalidContentTypeUuid { .. }));
}

#[test]
fn test_wrong_outer_box_type() {
    let bad_box = write_box(b"moov", b"not_a_jumb_box");
    let err = extract_jumbf_manifest(&bad_box).unwrap_err();
    assert!(matches!(
        err,
        JumbfError::UnexpectedBoxType {
            expected: "jumb",
            ..
        }
    ));
}

#[test]
fn test_missing_description_box() {
    // Superbox containing only a CBOR content box (no jumd)
    let cbor_box = write_box(&TYPE_CBOR, b"test_payload");
    let superbox = write_box(&TYPE_JUMB, &cbor_box);

    let err = extract_jumbf_manifest(&superbox).unwrap_err();
    assert!(matches!(
        err,
        JumbfError::UnexpectedBoxType {
            expected: "jumd",
            ..
        }
    ));
}

#[test]
fn test_missing_content_box() {
    // Superbox containing ONLY description box, no content box
    let desc = JumbfDescription::new_esper(Some("esper/manifest"));
    let desc_box = desc.to_box_bytes();
    let superbox = write_box(&TYPE_JUMB, &desc_box);

    let err = extract_jumbf_manifest(&superbox).unwrap_err();
    assert!(matches!(err, JumbfError::MissingContentBox));
}

#[test]
fn test_truncated_header_and_boxes() {
    // 0 bytes
    assert!(matches!(
        extract_jumbf_manifest(&[]),
        Err(JumbfError::TruncatedHeader {
            needed: 8,
            available: 0
        })
    ));

    // 4 bytes
    assert!(matches!(
        extract_jumbf_manifest(&[0x00, 0x00, 0x00, 0x10]),
        Err(JumbfError::TruncatedHeader {
            needed: 8,
            available: 4
        })
    ));

    // Declared size larger than buffer
    let mut header = Vec::new();
    header.extend_from_slice(&100u32.to_be_bytes());
    header.extend_from_slice(&TYPE_JUMB);
    header.extend_from_slice(b"short");
    assert!(matches!(
        extract_jumbf_manifest(&header),
        Err(JumbfError::TruncatedBox {
            needed: 100,
            available: 13
        })
    ));
}

#[test]
fn test_invalid_sizes() {
    // Size == 4 (< 8)
    let mut bad_size = Vec::new();
    bad_size.extend_from_slice(&4u32.to_be_bytes());
    bad_size.extend_from_slice(&TYPE_JUMB);
    assert!(matches!(
        extract_jumbf_manifest(&bad_size),
        Err(JumbfError::InvalidBoxSize {
            size: 4,
            min_required: 8,
            ..
        })
    ));
}

#[test]
fn test_label_missing_null_terminator() {
    // Construct jumd payload with toggle 0x02 but no null byte
    let mut bad_jumd_payload = Vec::new();
    bad_jumd_payload.extend_from_slice(&ESPER_JUMBF_UUID);
    bad_jumd_payload.push(0x02); // label toggle
    bad_jumd_payload.extend_from_slice(b"unterminated_label_string"); // no 0x00 !

    let bad_jumd_box = write_box(&TYPE_JUMD, &bad_jumd_payload);
    let cbor_box = write_box(&TYPE_CBOR, b"data");
    let mut superbox_payload = bad_jumd_box;
    superbox_payload.extend_from_slice(&cbor_box);

    let superbox = write_box(&TYPE_JUMB, &superbox_payload);
    let err = extract_jumbf_manifest(&superbox).unwrap_err();
    assert!(matches!(err, JumbfError::InvalidLabel(_)));
}

#[test]
fn test_strict_content_box_types_and_trailing_or_extra_boxes_rejected() {
    let desc = JumbfDescription::new_esper(Some("esper/manifest"));
    let desc_bytes = desc.to_box_bytes();

    // 1. Unexpected content box types (TYPE_FREE, "xml ") must fail closed
    let free_box = write_box(&TYPE_FREE, b"free_box_manifest");
    let super_free = write_box(&TYPE_JUMB, &[desc_bytes.as_slice(), &free_box].concat());
    assert!(matches!(
        extract_jumbf_manifest(&super_free),
        Err(JumbfError::UnexpectedBoxType {
            expected: "cbor",
            ..
        })
    ));

    let custom_box = write_box(b"xml ", b"custom_box_payload");
    let super_xml = write_box(&TYPE_JUMB, &[desc_bytes.as_slice(), &custom_box].concat());
    assert!(matches!(
        extract_jumbf_manifest(&super_xml),
        Err(JumbfError::UnexpectedBoxType {
            expected: "cbor",
            ..
        })
    ));

    // 2. Content box as TYPE_UUID: valid Esper UUID prefix succeeds; <16 bytes or wrong UUID fails
    let mut uuid_content = ESPER_JUMBF_UUID.to_vec();
    uuid_content.extend_from_slice(b"cbor_inner");
    let uuid_box = write_box(&TYPE_UUID, &uuid_content);
    let super_uuid = write_box(&TYPE_JUMB, &[desc_bytes.as_slice(), &uuid_box].concat());
    assert_eq!(extract_jumbf_manifest(&super_uuid).unwrap(), b"cbor_inner");

    let short_uuid_box = write_box(&TYPE_UUID, b"short");
    let super_short_uuid = write_box(
        &TYPE_JUMB,
        &[desc_bytes.as_slice(), &short_uuid_box].concat(),
    );
    assert!(matches!(
        extract_jumbf_manifest(&super_short_uuid),
        Err(JumbfError::TruncatedBox {
            needed: 16,
            available: 5
        })
    ));

    // 3. Trailing bytes in jumd payload fail closed
    let mut jumd_with_trailing = ESPER_JUMBF_UUID.to_vec();
    jumd_with_trailing.push(0x00); // toggle = 0 (no label/id/sig)
    jumd_with_trailing.extend_from_slice(b"extra");
    assert!(matches!(
        JumbfDescription::parse_payload(&jumd_with_trailing),
        Err(JumbfError::TrailingBytes { trailing: 5 })
    ));

    // 4. Trailing bytes after jumb box fail closed
    let mut with_trailing = wrap_jumbf_manifest(b"payload");
    with_trailing.extend_from_slice(&[0xDE, 0xAD]);
    assert!(matches!(
        JumbfBox::from_bytes(&with_trailing),
        Err(JumbfError::TrailingBytes { trailing: 2 })
    ));
    assert!(matches!(
        extract_jumbf_manifest(&with_trailing),
        Err(JumbfError::TrailingBytes { trailing: 2 })
    ));

    // 5. Extra child boxes in jumb superbox fail closed
    let cbor_box = write_box(&TYPE_CBOR, b"payload");
    let extra_box = write_box(&TYPE_FREE, b"extra");
    let super_extra = write_box(
        &TYPE_JUMB,
        &[desc_bytes.as_slice(), &cbor_box, &extra_box].concat(),
    );
    assert!(matches!(
        JumbfBox::from_bytes(&super_extra),
        Err(JumbfError::ExtraChildBoxes {
            expected: 2,
            found: 3
        })
    ));
    assert!(matches!(
        extract_jumbf_manifest(&super_extra),
        Err(JumbfError::ExtraChildBoxes {
            expected: 2,
            found: 3
        })
    ));
}

#[test]
fn test_crafted_uuid_large_size_24_fails_closed() {
    // 24-byte uuid box with size=1 (header_size=16) and large_size=24:
    // header_size + 16 = 32 > large_size (24), must fail closed without panicking.
    let mut uuid_24 = Vec::new();
    uuid_24.extend_from_slice(&1u32.to_be_bytes());
    uuid_24.extend_from_slice(&TYPE_UUID);
    uuid_24.extend_from_slice(&24u64.to_be_bytes());
    uuid_24.extend_from_slice(&[0xAAu8; 8]);
    assert!(matches!(
        extract_jumbf_manifest(&uuid_24),
        Err(JumbfError::InvalidBoxSize {
            offset: 0,
            size: 24,
            min_required: 32,
        })
    ));

    // 32-byte buffer with ESPER_JUMBF_UUID but large_size=24: must also fail closed.
    let mut uuid_24_with_esper = Vec::new();
    uuid_24_with_esper.extend_from_slice(&1u32.to_be_bytes());
    uuid_24_with_esper.extend_from_slice(&TYPE_UUID);
    uuid_24_with_esper.extend_from_slice(&24u64.to_be_bytes());
    uuid_24_with_esper.extend_from_slice(&ESPER_JUMBF_UUID);
    assert!(matches!(
        extract_jumbf_manifest(&uuid_24_with_esper),
        Err(JumbfError::InvalidBoxSize {
            offset: 0,
            size: 24,
            min_required: 32,
        })
    ));
}

#[test]
fn test_crafted_uuid_large_size_32_with_esper_uuid_fails_closed() {
    // 32-byte uuid box with size=1, large_size=32, and ESPER_JUMBF_UUID (empty inner payload):
    // must fail closed on missing/truncated inner jumb header without panicking.
    let mut uuid_32 = Vec::new();
    uuid_32.extend_from_slice(&1u32.to_be_bytes());
    uuid_32.extend_from_slice(&TYPE_UUID);
    uuid_32.extend_from_slice(&32u64.to_be_bytes());
    uuid_32.extend_from_slice(&ESPER_JUMBF_UUID);
    assert!(matches!(
        extract_jumbf_manifest(&uuid_32),
        Err(JumbfError::TruncatedHeader {
            needed: 8,
            available: 0,
        })
    ));
}
