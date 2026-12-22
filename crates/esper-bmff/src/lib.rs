//! ISO BMFF / fMP4 parser, fragment indexer, uuid box, and fragment replacement for Esper.
#![forbid(unsafe_code)]

pub mod error;
pub mod fourcc;
pub mod fragment;
pub mod indexer;
pub mod parser;
pub mod uuid;

pub use error::BmffError;
pub use fourcc::FourCc;
pub use fragment::{
    extract_fragment_audio_units, extract_fragment_audio_units_with_report, find_audio_traf_index,
    merge_reencoded_video_preserve_audio, parse_init_tracks, parse_moof_children,
    rebuild_fragment_moof_mdat, FragmentAudioReport, FragmentAudioUnit, InitTrackInfo, MoofChild,
    TfhdParsed, TrafChild, TrafParsed, TrunParsed, TrunSample,
};
pub use indexer::{
    compute_fmp4_init_root, validate_init_segment, Fmp4Index, FragmentIndexer, MediaSegment,
};
pub use parser::{
    parse_hierarchical, parse_sequential, BmffBox, BoxHeader, HierarchicalBox, MAX_BMFF_DEPTH,
};
pub use uuid::{
    append_esper_uuid, build_esper_uuid_box, build_uuid_box, extract_esper_uuid,
    find_esper_uuid_box, remove_esper_uuid, replace_esper_uuid, replace_segment,
};

#[cfg(test)]
mod tests;
