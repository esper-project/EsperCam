//! Layer 1 Commitment Engine: tile digests, distance checking, audio slicing, and segment building.
#![forbid(unsafe_code)]

pub mod audio_slicer;
pub mod distance;
pub mod error;
pub mod photo_segment_builder;
pub mod segment_builder;
pub mod tile_digest;

pub use audio_slicer::{empty_audio_slices, slice_aac, slice_pcm, AacAccessUnit};
pub use distance::{
    check_tile_distance, check_tile_distance_default, compute_tile_distance, TileDistanceReport,
    DEFAULT_TAU_C, DEFAULT_TAU_L1_X24, DEFAULT_TAU_Y,
};
pub use error::{AudioSliceError, SegmentBuilderError, TileDigestError, TileDistanceError};
pub use esper_types::L1ToL2Commit;
pub use photo_segment_builder::PhotoSegmentBuilder;
pub use segment_builder::{build_segment, SegmentBuilder, SegmentCommitment};
pub use tile_digest::{accumulate_video_tile_digests, VideoTileAccumulator, Yuv420PlanarFrame};
