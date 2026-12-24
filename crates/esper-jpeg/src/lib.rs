//! JPEG markers, APP11 JUMBF, DCT coefficient digests, MCU wipe.
#![forbid(unsafe_code)]
#![allow(
    clippy::len_zero,
    clippy::needless_borrows_for_generic_args,
    clippy::needless_range_loop,
    clippy::same_item_push,
    clippy::manual_div_ceil,
    clippy::cast_abs_to_unsigned
)]

pub mod app11;
pub mod dct;
pub mod marker;
pub mod mcu;
pub mod wipe;

pub use app11::{
    chunk_jumbf_to_app11, extract_app11_jumbf, inject_app11_jumbf, strip_app11_markers, App11Error,
    App11Packet, MAX_APP11_CHUNK_PAYLOAD_SIZE,
};
pub use dct::{
    build_synthetic_baseline_jpeg, compute_tile_digests, extract_dct_coefficients,
    extract_dct_coefficients_with_eoi_offset, extract_tile_digests_from_jpeg, DctBlock, DctError,
    JpegDctImage, McuData, INVERSE_ZIGZAG, ZIGZAG,
};
pub use marker::{
    compute_jpeg_header_root, parse_frame_header, parse_marker_stream, parse_marker_stream_strict,
    JpegComponent, JpegFrameHeader, JpegMarkerError, MarkerSegment, MARKER_APP0, MARKER_APP1,
    MARKER_APP11, MARKER_DHT, MARKER_DQT, MARKER_DRI, MARKER_EOI, MARKER_SOF0, MARKER_SOF2,
    MARKER_SOI, MARKER_SOS,
};
pub use mcu::{compute_disjoint_grid_mcus, find_tile_for_mcu, TileMcuBounds};
pub use wipe::{encode_canonical_baseline_jpeg, wipe_tiles_lossless, BitWriter, WipeError};
