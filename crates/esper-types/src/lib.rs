//! Wire structs, deterministic CBOR, constants, domain tags, errors for Esper.
#![forbid(unsafe_code)]

pub mod cbor;
pub mod error;
pub mod leaf0;
pub mod wire;

pub use cbor::{validate_strict_cbor, CanonicalCbor, MAX_CBOR_DEPTH};
pub use error::{CborError, TypesError};
pub use leaf0::{
    CameraFacing, CaptureStatus, FrontExtV1, Leaf0Extension, Leaf0Flags, Leaf0Payload, RearExtV1,
    TileMap6x4, TileState, EXT_ID_FRONT_V1, EXT_ID_NONE, EXT_ID_REAR_V1, LEAF0_MAX_BYTES,
    LEAF0_SCHEMA_VER, LENS_PAIR_NONE, LENS_PAIR_TELE_W, LENS_PAIR_UW_W, LENS_PAIR_W_UW, TILE_COLS,
    TILE_COUNT, TILE_ROWS,
};
pub use wire::{
    AnchorTbs, DkTable, EsperManifest, L1ToL2Commit, L2SegmentChainRecord, L2SessionAnchor,
    ManifestMetadataTbs, PuncturedNode, RFC9474BlindCertificate, RedactedLeafEntry, SaltDisclosure,
    SegmentL1Disclosure, SidecarJournalEntry, Signature, TMaxReceipt,
};

// ==============================================================================
// 1. SPECIFICATION & DOMAIN SEPARATION CONSTANTS
// ==============================================================================

pub const SPEC_VERSION: &str = "1.0";
pub const SPEC_VERSION_U8: u8 = 1; // 0x01 (Esper v1)

/// HMAC seed tree derivation: `HMAC(k, "ESPER-SALT" || b)`
pub const TAG_SALT: &str = "ESPER-SALT";
/// Rolling chain seed: `SHA256("ESPER-v1-CHAIN" || SHA256(Anchor_TBS))`
pub const TAG_CHAIN: &str = "ESPER-v1-CHAIN";
/// Ephemeral signature over `"ESPER-v1-SEG" || Chain_i`
pub const TAG_SEG: &str = "ESPER-v1-SEG";
/// Hardware signature over `"ESPER-v1-CKPT" || Chain_i || i || flags`
pub const TAG_CKPT: &str = "ESPER-v1-CKPT";
/// Hardware signature over `"ESPER-v1-ANCHOR" || SHA256(Anchor_TBS)`
pub const TAG_ANCHOR: &str = "ESPER-v1-ANCHOR";
/// App Attest clientDataHash: `SHA256("ESPER-v1-DSK-BIND" || dsk_p256 || [dsk_mldsa])`
pub const TAG_DSK_BIND: &str = "ESPER-v1-DSK-BIND";
/// RFC 9474 `RSABSSA-SHA384-PSS-Randomized` prepared input:
/// `msg_prefix (32B) || "ESPER-v1-BLINDCERT" || pubkey_bundle`
pub const TAG_BLINDCERT: &str = "ESPER-v1-BLINDCERT";
/// fMP4 init segment commitment: `SHA256("ESPER-v1-INIT" || init_segment_bytes)`
pub const TAG_INIT: &str = "ESPER-v1-INIT";
/// JPEG immutable header commitment: `SHA256("ESPER-v1-JPEG-HDR" || canonical_immutable_headers)`
pub const TAG_JPEG_HDR: &str = "ESPER-v1-JPEG-HDR";
/// Manifest metadata commitment: `SHA256("ESPER-v1-META" || canonical_cbor(Manifest_Metadata_TBS))`
pub const TAG_META: &str = "ESPER-v1-META";

/// 16-byte UUID identifying Esper JUMBF boxes and top-level MP4 UUID boxes.
/// Hex: ASCII "ESPERv1-jumbf\0\0\0"
pub const ESPER_JUMBF_UUID: [u8; 16] = [
    0x45, 0x53, 0x50, 0x45, 0x52, 0x76, 0x31, 0x2d, 0x6a, 0x75, 0x6d, 0x62, 0x66, 0x00, 0x00, 0x00,
];

// ==============================================================================
// 2. LAYER 2 FLAGS & FORMAT IDENTIFIERS
// ==============================================================================

pub const FLAG_CHECKPOINT: u32 = 0x01;
pub const FLAG_FINAL: u32 = 0x02;

pub const SIG_FORMAT_ECDSA_P256: u32 = 0x01;
pub const SIG_FORMAT_ED25519: u32 = 0x02;
pub const SIG_FORMAT_ML_DSA_65: u32 = 0x03;

pub const PROFILE_STANDARD: u32 = 1;
pub const PROFILE_ANONYMOUS: u32 = 2;

pub const CRYPTO_SUITE_P256_SW_MLDSA: u32 = 1;
pub const CRYPTO_SUITE_P256_SE_MLDSA: u32 = 2;

pub const T_MIN_TOKEN_RFC3161: u32 = 1;
pub const T_MIN_TOKEN_ROUGHTIME: u32 = 2;

pub const SIGNER_CERT_APP_ATTEST: u32 = 1;
pub const SIGNER_CERT_ANDROID_KEY_ATTEST: u32 = 2;
pub const SIGNER_CERT_TPM_ATECC: u32 = 3;
pub const SIGNER_CERT_RFC9474_BLIND: u32 = 16;

pub const MEDIA_TYPE_VIDEO: u32 = 1;
pub const MEDIA_TYPE_JPEG: u32 = 2;

pub const T_MAX_RECEIPT_RFC3161: u32 = 1;
pub const T_MAX_RECEIPT_REKOR: u32 = 2;

pub const JOURNAL_ENTRY_ANCHOR: u32 = 1;
pub const JOURNAL_ENTRY_SEGMENT: u32 = 2;
pub const JOURNAL_ENTRY_FINALIZER: u32 = 3;
