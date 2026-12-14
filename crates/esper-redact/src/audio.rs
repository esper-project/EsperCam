//! Canonical silent and phase-continuous beep AAC audio redaction and full
//! `moof`/`trun`/`mdat` BMFF remuxing.

use crate::error::RedactionError;
use crate::plan::{AudioRedactionSlice, AudioSliceAction};
use esper_bmff::fourcc::FourCc;
use esper_bmff::fragment::{
    find_audio_traf_index, parse_init_tracks, parse_moof_children, rebuild_fragment_moof_mdat,
    MoofChild, TrafChild,
};
use esper_bmff::parser::parse_sequential;
use esper_l1::AacAccessUnit;

/// Canonical silent AAC-LC access units for common configurations (44.1/48 kHz, mono/stereo).
///
/// In MPEG-4 Audio / AAC-LC:
/// - Mono: Single Channel Element (ID_SCE = 0) with zero spectral coefficients and ID_END terminator = 4 bytes.
/// - Stereo: Channel Pair Element (ID_CPE = 1) with zero spectral coefficients and ID_END terminator = 6 bytes.
///
/// Raw AAC-LC access units do not encode the sampling frequency in the payload itself
/// (sample rate is conveyed via AudioSpecificConfig / esds in moov), so these canonical
/// sequences apply equally to both 44.1 kHz and 48 kHz bitstreams.
pub const CANONICAL_SILENT_AAC_MONO: [u8; 4] = [0x01, 0x18, 0x20, 0x07];
pub const CANONICAL_SILENT_AAC_STEREO: [u8; 6] = [0x21, 0x10, 0x04, 0x60, 0x8c, 0x1c];

/// Canonical phase-continuous beep AAC-LC access unit for 48 kHz mono.
///
/// Frequency = 984.375 Hz = 21 * 48000 / 1024 (exact integer 21 cycles per 1024-sample window),
/// so consecutive repeated access units start and end at phase 0 with zero boundary clicks.
pub const CANONICAL_BEEP_AAC_MONO: [u8; 245] = [
    0x00, 0xe8, 0x2e, 0xaf, 0x10, 0x32, 0x10, 0xfb, 0x87, 0xe9, 0xff, 0x6f, 0xf8, 0xff, 0xff, 0x3f,
    0xad, 0xd2, 0xff, 0x7f, 0x1f, 0x89, 0xce, 0xb9, 0xfc, 0xe3, 0x74, 0x1a, 0x5a, 0x9a, 0x5a, 0x9a,
    0x5a, 0xbb, 0x57, 0xba, 0xb8, 0xb7, 0x16, 0x7e, 0xe9, 0xfe, 0x34, 0x44, 0x08, 0x24, 0xb8, 0xe4,
    0x66, 0xe0, 0x49, 0x00, 0xe4, 0x57, 0x0f, 0x9f, 0xc8, 0x9b, 0x93, 0xe0, 0xf8, 0x2b, 0x32, 0xe6,
    0xf5, 0x28, 0x8c, 0x07, 0x92, 0x28, 0xbe, 0xcb, 0xa3, 0x88, 0xa4, 0xd8, 0x10, 0x39, 0xa6, 0x62,
    0x9a, 0x28, 0xc4, 0xa6, 0xd9, 0xba, 0x9d, 0xa7, 0xa9, 0xda, 0x7a, 0x9d, 0xa7, 0xa9, 0xdc, 0x4b,
    0x11, 0xc4, 0xb1, 0x12, 0x4e, 0x88, 0x45, 0xb0, 0xc9, 0x32, 0x11, 0x15, 0xc1, 0x24, 0xa8, 0x24,
    0x53, 0x03, 0xea, 0xdf, 0x55, 0xfb, 0x77, 0xc8, 0xfc, 0x97, 0xd7, 0x49, 0x48, 0xa4, 0x46, 0x3d,
    0x12, 0x51, 0x68, 0x11, 0x89, 0x38, 0x94, 0x39, 0xa4, 0x61, 0x4c, 0x25, 0x1a, 0x89, 0x18, 0xb4,
    0x09, 0x44, 0x9e, 0x46, 0x1c, 0xe2, 0x50, 0xa6, 0x91, 0x85, 0x30, 0x90, 0xd2, 0x44, 0x69, 0x24,
    0x24, 0x11, 0x12, 0x09, 0x04, 0xe4, 0x42, 0x72, 0x40, 0x31, 0x10, 0x18, 0x91, 0xe0, 0x11, 0x3b,
    0xc9, 0x19, 0xc4, 0x4c, 0xe2, 0x45, 0x71, 0x12, 0xb4, 0x91, 0x18, 0x44, 0x8c, 0xc1, 0x81, 0x82,
    0x83, 0x06, 0x07, 0xf0, 0x7f, 0x55, 0xfa, 0x9f, 0xd5, 0x7d, 0x87, 0xec, 0x5f, 0x49, 0xa5, 0x46,
    0x95, 0x1a, 0x54, 0x69, 0x51, 0xa5, 0x45, 0x24, 0x52, 0x45, 0x24, 0x52, 0x45, 0x24, 0x52, 0x45,
    0x24, 0x52, 0x45, 0x24, 0x52, 0x45, 0x24, 0x52, 0x47, 0xe9, 0xf4, 0x79, 0xe7, 0x9e, 0x79, 0xe7,
    0x9e, 0x79, 0xe7, 0x9e, 0xe0,
];

/// Canonical phase-continuous beep AAC-LC access unit for 48 kHz stereo.
///
/// Frequency = 984.375 Hz = 21 * 48000 / 1024 (exact integer 21 cycles per 1024-sample window).
pub const CANONICAL_BEEP_AAC_STEREO: [u8; 252] = [
    0x21, 0x17, 0x93, 0xa5, 0xda, 0x88, 0x44, 0x1f, 0x70, 0xfd, 0x3f, 0xed, 0xff, 0x1f, 0xff, 0xe7,
    0xf5, 0x85, 0xfd, 0xf9, 0xf8, 0x73, 0x99, 0xea, 0x6e, 0xa4, 0x0d, 0x2d, 0x4d, 0x2d, 0x4d, 0x2d,
    0x5d, 0xab, 0xdd, 0x5c, 0x5b, 0x8b, 0x3f, 0x74, 0xff, 0x1a, 0x22, 0x04, 0x12, 0x5c, 0x72, 0x33,
    0x70, 0x24, 0x80, 0x72, 0x2b, 0x87, 0xcf, 0xe4, 0x4d, 0xc9, 0xf0, 0x7c, 0x15, 0x99, 0x73, 0x7a,
    0x94, 0x46, 0x03, 0xc9, 0x14, 0x5f, 0x65, 0xd1, 0xc4, 0x52, 0x6c, 0x08, 0x1c, 0xd3, 0x31, 0x3c,
    0x3d, 0xbb, 0xa3, 0x19, 0xba, 0x9d, 0xa7, 0xa9, 0xda, 0x7a, 0x9d, 0xa7, 0xa9, 0xdc, 0x4b, 0x11,
    0xc4, 0xb1, 0x12, 0x44, 0x41, 0x11, 0xa0, 0x90, 0xce, 0x44, 0x47, 0x24, 0x23, 0x11, 0x09, 0x7e,
    0xbd, 0xf5, 0xdf, 0x86, 0xf3, 0x9f, 0x3a, 0xf3, 0x92, 0x47, 0x71, 0x13, 0xb4, 0x91, 0x98, 0x44,
    0xcc, 0x24, 0x55, 0x91, 0x22, 0x89, 0x11, 0x44, 0x46, 0x92, 0x43, 0x49, 0x11, 0x20, 0x90, 0x8e,
    0x44, 0x27, 0xf9, 0x2f, 0x91, 0xf8, 0x2f, 0x85, 0xf8, 0x6f, 0x85, 0xf4, 0xee, 0xdd, 0xf0, 0x5c,
    0xa7, 0x95, 0x72, 0x9e, 0x55, 0xca, 0x78, 0xae, 0x27, 0x25, 0x91, 0xc9, 0x59, 0x6c, 0xd6, 0x5a,
    0xf5, 0x76, 0xbd, 0x5d, 0x18, 0x51, 0x85, 0x18, 0x51, 0x85, 0x18, 0x51, 0x85, 0x18, 0x51, 0x85,
    0x18, 0x51, 0x85, 0x18, 0x5f, 0xa7, 0xd3, 0xe9, 0xce, 0xf3, 0xcf, 0x3c, 0xf3, 0xcf, 0x3c, 0xf3,
    0xcf, 0x3c, 0xf3, 0xcf, 0x3c, 0xf3, 0xcf, 0x3c, 0xf3, 0xcf, 0x3c, 0xe8, 0x3e, 0x1f, 0x70, 0xfd,
    0x3f, 0xed, 0xff, 0x1f, 0xff, 0xe7, 0xf5, 0x85, 0xfd, 0xf9, 0xf8, 0x73, 0x99, 0xea, 0x6e, 0xa4,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c,
];

/// Canonical phase-continuous beep AAC-LC access unit for 44.1 kHz mono.
///
/// Frequency = 990.52734375 Hz = 23 * 44100 / 1024 (exact integer 23 cycles per 1024-sample window).
pub const CANONICAL_BEEP_AAC_MONO_44100: [u8; 274] = [
    0x00, 0xda, 0x2f, 0x2f, 0x10, 0x42, 0x13, 0xed, 0xff, 0x5f, 0xcf, 0xb7, 0x6f, 0x8f, 0xe3, 0xed,
    0xff, 0x0f, 0xff, 0x2d, 0x7d, 0xe9, 0xa9, 0x7a, 0x93, 0x3e, 0x7c, 0x71, 0x9d, 0x86, 0x61, 0xcc,
    0x49, 0x53, 0x11, 0x73, 0x89, 0x39, 0xd9, 0x87, 0x31, 0x11, 0x00, 0x3f, 0xfe, 0xcc, 0x34, 0xd3,
    0x66, 0x12, 0x48, 0x70, 0x88, 0xc7, 0xb9, 0x83, 0x00, 0x88, 0x95, 0xe9, 0xd9, 0x34, 0x57, 0xde,
    0x75, 0xd8, 0x93, 0xd3, 0x7c, 0x5b, 0x21, 0xf0, 0x7b, 0x62, 0x47, 0x4c, 0x1a, 0xa0, 0x51, 0x88,
    0xc9, 0x88, 0x49, 0x47, 0xc7, 0xa1, 0xef, 0x2e, 0x69, 0x98, 0x9e, 0x14, 0x7f, 0x2d, 0x95, 0x45,
    0x9d, 0x86, 0x44, 0x04, 0xc9, 0xc2, 0xc9, 0xa2, 0xce, 0xc2, 0xc9, 0xa2, 0xc9, 0xc1, 0xc9, 0xa1,
    0xc9, 0xc1, 0xca, 0xa0, 0x24, 0x33, 0x91, 0x19, 0xc9, 0x08, 0xc4, 0x42, 0x62, 0x41, 0x29, 0x10,
    0x10, 0x90, 0x8e, 0x44, 0x46, 0x24, 0x12, 0x91, 0x09, 0x49, 0x00, 0x84, 0x40, 0x42, 0x44, 0x49,
    0x11, 0xa0, 0x90, 0xd0, 0x44, 0x47, 0x24, 0x23, 0x91, 0x09, 0x89, 0x22, 0x01, 0x14, 0x3c, 0x91,
    0xdc, 0x44, 0xee, 0x24, 0x66, 0x91, 0x33, 0x09, 0x21, 0xe4, 0x4e, 0xf2, 0x47, 0x71, 0x13, 0x34,
    0x91, 0x5a, 0x44, 0xac, 0x24, 0x46, 0x11, 0x22, 0xc9, 0x19, 0xc4, 0x4a, 0xe2, 0x45, 0x69, 0x12,
    0xb4, 0x91, 0x18, 0x44, 0x6c, 0x24, 0x35, 0x91, 0x12, 0xb2, 0x71, 0x32, 0x69, 0x32, 0xb0, 0xf2,
    0xa8, 0xf2, 0xb0, 0xf2, 0xa8, 0xb2, 0x10, 0xb2, 0x08, 0xb2, 0x10, 0x70, 0x50, 0xec, 0xb6, 0x3b,
    0x2d, 0x8e, 0xcb, 0x63, 0xb2, 0xd8, 0xec, 0xb2, 0x52, 0x45, 0x24, 0x52, 0x45, 0x24, 0x52, 0x45,
    0x24, 0x69, 0x51, 0xa5, 0x46, 0x95, 0x1a, 0x52, 0x65, 0x49, 0x94, 0x8a, 0x48, 0xa4, 0x8a, 0x48,
    0xa4, 0x8a, 0x48, 0xa4, 0x8a, 0x48, 0xbc, 0xf3, 0xcf, 0x3c, 0xf3, 0xcf, 0x3c, 0xf3, 0xcf, 0x3c,
    0xf3, 0xdc,
];

/// Canonical phase-continuous beep AAC-LC access unit for 44.1 kHz stereo.
///
/// Frequency = 990.52734375 Hz = 23 * 44100 / 1024 (exact integer 23 cycles per 1024-sample window).
pub const CANONICAL_BEEP_AAC_STEREO_44100: [u8; 272] = [
    0x21, 0x17, 0xd3, 0x55, 0xde, 0x86, 0x45, 0x28, 0xbe, 0xf5, 0xeb, 0xdf, 0xfd, 0x5f, 0xfe, 0x77,
    0xd3, 0x8d, 0xf5, 0xcf, 0x9d, 0x57, 0x7c, 0xef, 0x75, 0x25, 0x0f, 0xa8, 0xfd, 0x4b, 0xea, 0x3f,
    0x52, 0xec, 0x9e, 0xca, 0xec, 0x9e, 0xca, 0xe2, 0xdd, 0x8d, 0xd9, 0x39, 0xa9, 0x55, 0xbb, 0xe2,
    0x59, 0x34, 0xbf, 0x62, 0x22, 0x03, 0xfd, 0x28, 0x88, 0x0b, 0xae, 0xc8, 0x8f, 0x89, 0x93, 0xe0,
    0x9f, 0x43, 0x88, 0x7c, 0xbf, 0xe2, 0x64, 0x78, 0x21, 0xb4, 0x21, 0xd1, 0x88, 0xcf, 0x92, 0x49,
    0xca, 0x22, 0x30, 0xfc, 0xd7, 0x34, 0xcc, 0x4f, 0x0a, 0x39, 0x4b, 0x70, 0xf3, 0x17, 0x30, 0xf6,
    0xf7, 0x9c, 0xf9, 0xd7, 0x70, 0xe4, 0xe0, 0xe4, 0xd0, 0xe4, 0xe0, 0xe5, 0x50, 0x79, 0xd7, 0x30,
    0xf3, 0x17, 0x30, 0xf3, 0x17, 0x1a, 0xe4, 0xe0, 0xe4, 0xd0, 0xe5, 0x60, 0xe5, 0x50, 0x64, 0x20,
    0x7f, 0x77, 0x71, 0x6e, 0x1d, 0x25, 0x9f, 0x73, 0xf6, 0x7d, 0xca, 0xc1, 0xc8, 0x20, 0xc8, 0x40,
    0xfe, 0xef, 0xf0, 0xbf, 0x82, 0x48, 0x05, 0x22, 0x02, 0xe7, 0x62, 0x67, 0x52, 0x64, 0xe2, 0x64,
    0xd1, 0xe4, 0xe1, 0xe5, 0x51, 0x60, 0xc0, 0xfe, 0x0f, 0xf0, 0xbf, 0x83, 0xfa, 0xaf, 0xb0, 0xfd,
    0x8b, 0xec, 0x3c, 0x17, 0x03, 0xc1, 0x70, 0x3b, 0x16, 0x47, 0x25, 0x91, 0xc9, 0x64, 0x59, 0x31,
    0x64, 0xc5, 0x93, 0x16, 0x4c, 0x59, 0x31, 0x18, 0x51, 0x85, 0x18, 0x51, 0x85, 0x18, 0x51, 0x85,
    0xfa, 0x7d, 0x3e, 0x9f, 0x4f, 0xa7, 0xd1, 0xe7, 0x9e, 0x79, 0xe7, 0x9e, 0x79, 0xe7, 0x9e, 0x79,
    0xe7, 0x9e, 0x79, 0xe7, 0x9e, 0x79, 0xe7, 0x9e, 0x79, 0xe7, 0x9e, 0x79, 0xe0, 0xd4, 0x3f, 0x01,
    0x45, 0xf7, 0xaf, 0x5e, 0xff, 0xea, 0xff, 0xf3, 0xbe, 0x9c, 0x6f, 0xae, 0x7c, 0xea, 0xbb, 0xe7,
    0x7b, 0xa9, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70,
];

/// Returns the canonical silent AAC access unit bytes for a given channel count.
pub fn canonical_silent_aac(channels: u16) -> &'static [u8] {
    if channels == 1 {
        &CANONICAL_SILENT_AAC_MONO
    } else {
        &CANONICAL_SILENT_AAC_STEREO
    }
}

/// Returns the canonical phase-continuous beep AAC access unit bytes for a given sample rate and channel count.
pub fn canonical_beep_aac(sample_rate: u32, channels: u16) -> &'static [u8] {
    match (sample_rate, channels) {
        (44100, 1) => &CANONICAL_BEEP_AAC_MONO_44100,
        (44100, _) => &CANONICAL_BEEP_AAC_STEREO_44100,
        (_, 1) => &CANONICAL_BEEP_AAC_MONO,
        (_, _) => &CANONICAL_BEEP_AAC_STEREO,
    }
}

/// Replaces AAC access units falling within target redacted 50ms slices with canonical silence or beep.
///
/// The other slices remain 100% bit-identical.
pub fn redact_aac_units(
    units: &[AacAccessUnit],
    slices: &[AudioRedactionSlice],
    sample_rate: u32,
    channels: u16,
) -> Vec<AacAccessUnit> {
    let silence = canonical_silent_aac(channels);
    let beep = canonical_beep_aac(sample_rate, channels);
    let mut out = Vec::with_capacity(units.len());

    for unit in units {
        let slice_idx = (unit.pts_ms / 50).min(19) as u8;
        if let Some(entry) = slices.iter().find(|s| s.slice_index == slice_idx) {
            let replacement = match entry.action {
                AudioSliceAction::Mute => silence,
                AudioSliceAction::Beep => beep,
            };
            out.push(AacAccessUnit::new(unit.pts_ms, replacement.to_vec()));
            continue;
        }
        out.push(unit.clone());
    }

    out
}

/// Replaces AAC access units falling within target muted 50ms slices with canonical silence.
///
/// The other 19 slices remain 100% bit-identical.
pub fn mute_aac_units(
    units: &[AacAccessUnit],
    muted_slices: &[u8],
    channels: u16,
) -> Vec<AacAccessUnit> {
    let slices: Vec<AudioRedactionSlice> = muted_slices
        .iter()
        .map(|&slice_index| AudioRedactionSlice {
            slice_index,
            action: AudioSliceAction::Mute,
        })
        .collect();
    redact_aac_units(units, &slices, 48000, channels)
}

/// Infers `(sample_rate, channels)` from an fMP4 initialization segment (`ftyp` + `moov`),
/// inspecting the `mp4a` sample entry and `esds` `AudioSpecificConfig`.
/// Falls back to `(48000, 2)` if no AAC audio track descriptor is found.
pub fn infer_audio_config_from_init(init_bytes: &[u8]) -> (u32, u16) {
    let info = parse_init_tracks(init_bytes);
    (info.audio_sample_rate, info.audio_channels)
}

/// Redacts target 50 ms audio slices inside an fMP4 fragment (`moof` + `mdat`) by replacing
/// target AAC access units with canonical silence (`Mute`) or phase-continuous beep (`Beep`),
/// expanding `trun` with `0x000200` (`sample-size-present`) if `tfhd` used
/// `default-sample-size-present`, rebuilding `mdat`, updating the outer `mdat` box size,
/// and recomputing `moof` byte length before updating `data_offset` across all `traf`/`trun` boxes.
pub fn redact_fragment_audio(
    fragment_bytes: &[u8],
    audio_slices: &[AudioRedactionSlice],
    sample_rate: u32,
    channels: u16,
) -> Result<Vec<u8>, RedactionError> {
    let timescale = if sample_rate > 0 { sample_rate } else { 48000 };
    redact_fragment_audio_for_track(
        fragment_bytes,
        audio_slices,
        timescale,
        sample_rate,
        channels,
        None,
    )
}

/// Variant of [`redact_fragment_audio`] allowing explicit `audio_track_id` and `timescale`
/// obtained from the initialization segment (`moov`).
pub fn redact_fragment_audio_for_track(
    fragment_bytes: &[u8],
    audio_slices: &[AudioRedactionSlice],
    timescale: u32,
    sample_rate: u32,
    channels: u16,
    audio_track_id: Option<u32>,
) -> Result<Vec<u8>, RedactionError> {
    if audio_slices.is_empty() {
        return Ok(fragment_bytes.to_vec());
    }

    let boxes = parse_sequential(fragment_bytes).map_err(RedactionError::Bmff)?;
    let mut moof_idx: Option<usize> = None;
    let mut mdat_idx: Option<usize> = None;
    for (idx, b) in boxes.iter().enumerate() {
        if b.fourcc() == FourCc::MOOF {
            if moof_idx.is_some() {
                return Err(RedactionError::Bmff(
                    esper_bmff::BmffError::MalformedFragment(
                        "Multiple 'moof' boxes in fragment".into(),
                    ),
                ));
            }
            moof_idx = Some(idx);
        } else if b.fourcc() == FourCc::MDAT {
            if mdat_idx.is_some() {
                return Err(RedactionError::Bmff(
                    esper_bmff::BmffError::MalformedFragment(
                        "Multiple 'mdat' boxes in fragment".into(),
                    ),
                ));
            }
            mdat_idx = Some(idx);
        }
    }
    let Some(moof_idx) = moof_idx else {
        return Ok(fragment_bytes.to_vec());
    };
    let Some(mdat_idx) = mdat_idx else {
        return Ok(fragment_bytes.to_vec());
    };

    let moof = &boxes[moof_idx];
    let mdat = &boxes[mdat_idx];
    let mdat_payload_start = mdat
        .header
        .offset
        .checked_add(mdat.header.header_size)
        .ok_or(RedactionError::Bmff(esper_bmff::BmffError::IntegerOverflow))?;

    let mut parsed_moof_children = parse_moof_children(moof, mdat_payload_start, fragment_bytes)
        .map_err(RedactionError::Bmff)?;

    if let Some(tid) = audio_track_id {
        let matching_count = parsed_moof_children
            .iter()
            .filter(|c| match c {
                MoofChild::Traf(t) => t.tfhd().is_some_and(|h| h.track_id == tid),
                _ => false,
            })
            .count();
        if matching_count > 1 {
            return Err(RedactionError::Bmff(
                esper_bmff::BmffError::MalformedFragment(format!(
                    "Duplicate audio 'traf' boxes for track_id {tid}"
                )),
            ));
        }
    }

    let audio_traf_idx = match find_audio_traf_index(&parsed_moof_children, audio_track_id) {
        Some(idx) => idx,
        None => return Ok(fragment_bytes.to_vec()),
    };

    let silence = canonical_silent_aac(channels);
    let beep = canonical_beep_aac(sample_rate, channels);
    let resolved_timescale = if timescale > 0 {
        timescale as u64
    } else if sample_rate > 0 {
        sample_rate as u64
    } else {
        48000
    };

    let mut any_modified = false;
    if let MoofChild::Traf(audio_traf) = &mut parsed_moof_children[audio_traf_idx] {
        let mut current_time_units = 0u64;
        for tc in &mut audio_traf.children {
            if let TrafChild::Trun(trun) = tc {
                let mut trun_modified = false;
                for sample in &mut trun.samples {
                    let dur = sample.resolved_duration as u64;
                    let scaled_time = current_time_units.checked_mul(1000).ok_or_else(|| {
                        RedactionError::InvalidParameters(
                            "Audio sample timestamp overflow when scaling to milliseconds".into(),
                        )
                    })?;
                    let pts_ms = scaled_time / resolved_timescale;
                    current_time_units = current_time_units.checked_add(dur).ok_or_else(|| {
                        RedactionError::InvalidParameters(
                            "Audio sample cumulative duration overflow".into(),
                        )
                    })?;

                    let slice_idx = (pts_ms / 50).min(19) as u8;
                    if let Some(entry) = audio_slices.iter().find(|s| s.slice_index == slice_idx) {
                        let replacement = match entry.action {
                            AudioSliceAction::Mute => silence,
                            AudioSliceAction::Beep => beep,
                        };
                        sample.new_payload = replacement.to_vec();
                        sample.size = Some(replacement.len() as u32);
                        trun_modified = true;
                        any_modified = true;
                    }
                }
                if trun_modified {
                    if trun.flags & 0x000200 == 0 {
                        trun.flags |= 0x000200;
                        for sample in &mut trun.samples {
                            if sample.size.is_none() {
                                sample.size = Some(sample.new_payload.len() as u32);
                            }
                        }
                    }
                    if trun.flags & 0x000001 == 0 {
                        trun.flags |= 0x000001;
                    }
                }
            }
        }
    }

    if !any_modified {
        return Ok(fragment_bytes.to_vec());
    }

    let leading_bytes = fragment_bytes.get(..moof.header.offset).ok_or_else(|| {
        RedactionError::Bmff(esper_bmff::BmffError::MalformedFragment(
            "Invalid 'moof' offset".into(),
        ))
    })?;
    let moof_size = usize::try_from(moof.header.total_size)
        .map_err(|_| RedactionError::Bmff(esper_bmff::BmffError::IntegerOverflow))?;
    let between_start = moof
        .header
        .offset
        .checked_add(moof_size)
        .ok_or(RedactionError::Bmff(esper_bmff::BmffError::IntegerOverflow))?;
    if mdat.header.offset < between_start {
        return Err(RedactionError::Bmff(
            esper_bmff::BmffError::MalformedFragment(format!(
                "'mdat' box at offset {} precedes or overlaps end of 'moof' at offset {}",
                mdat.header.offset, between_start
            )),
        ));
    }
    let between_bytes = fragment_bytes
        .get(between_start..mdat.header.offset)
        .ok_or_else(|| {
            RedactionError::Bmff(esper_bmff::BmffError::MalformedFragment(
                "Invalid byte range between 'moof' and 'mdat'".into(),
            ))
        })?;
    let mdat_size = usize::try_from(mdat.header.total_size)
        .map_err(|_| RedactionError::Bmff(esper_bmff::BmffError::IntegerOverflow))?;
    let trailing_start = mdat
        .header
        .offset
        .checked_add(mdat_size)
        .ok_or(RedactionError::Bmff(esper_bmff::BmffError::IntegerOverflow))?;
    let trailing_bytes = fragment_bytes.get(trailing_start..).unwrap_or(&[]);

    Ok(rebuild_fragment_moof_mdat(
        leading_bytes,
        between_bytes,
        trailing_bytes,
        mdat.header.offset,
        parsed_moof_children,
        true,
    ))
}

/// Mutes target audio slices inside an fMP4 fragment (`moof` + `mdat`) by updating
/// `mdat` access units and adjusting `trun` sample sizes and data offsets.
pub fn mute_fragment_audio(
    fragment_bytes: &[u8],
    muted_slices: &[u8],
    sample_rate: u32,
    channels: u16,
) -> Result<Vec<u8>, RedactionError> {
    let slices: Vec<AudioRedactionSlice> = muted_slices
        .iter()
        .map(|&slice_index| AudioRedactionSlice {
            slice_index,
            action: AudioSliceAction::Mute,
        })
        .collect();
    redact_fragment_audio(fragment_bytes, &slices, sample_rate, channels)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canonical_silent_aac_constants() {
        let mono = canonical_silent_aac(1);
        assert_eq!(mono, &[0x01, 0x18, 0x20, 0x07]);

        let stereo = canonical_silent_aac(2);
        assert_eq!(stereo, &[0x21, 0x10, 0x04, 0x60, 0x8c, 0x1c]);
    }

    #[test]
    fn test_canonical_beep_aac_constants() {
        let mono_48 = canonical_beep_aac(48000, 1);
        assert_eq!(mono_48.len(), 245);
        assert_eq!(mono_48[0] >> 5, 0); // ID_SCE = 0

        let stereo_48 = canonical_beep_aac(48000, 2);
        assert_eq!(stereo_48.len(), 252);
        assert_eq!(stereo_48[0] >> 5, 1); // ID_CPE = 1

        let mono_44 = canonical_beep_aac(44100, 1);
        assert_eq!(mono_44.len(), 274);
        assert_eq!(mono_44[0] >> 5, 0);

        let stereo_44 = canonical_beep_aac(44100, 2);
        assert_eq!(stereo_44.len(), 272);
        assert_eq!(stereo_44[0] >> 5, 1);
    }

    #[test]
    fn test_mute_aac_units() {
        let u0 = AacAccessUnit::new(0, vec![1, 2, 3]); // slice 0
        let u1 = AacAccessUnit::new(55, vec![4, 5, 6]); // slice 1
        let u2 = AacAccessUnit::new(105, vec![7, 8, 9]); // slice 2
        let units = vec![u0, u1, u2];

        // Mute slice 1 only
        let muted = mute_aac_units(&units, &[1], 2);
        assert_eq!(muted.len(), 3);

        // Slice 0 untouched
        assert_eq!(muted[0].data, vec![1, 2, 3]);
        // Slice 1 replaced with canonical stereo silence
        assert_eq!(muted[1].data, CANONICAL_SILENT_AAC_STEREO.to_vec());
        // Slice 2 untouched
        assert_eq!(muted[2].data, vec![7, 8, 9]);
    }

    #[test]
    fn test_redact_aac_units_mute_and_beep() {
        let u0 = AacAccessUnit::new(0, vec![1, 2, 3]); // slice 0
        let u1 = AacAccessUnit::new(55, vec![4, 5, 6]); // slice 1
        let u2 = AacAccessUnit::new(105, vec![7, 8, 9]); // slice 2
        let units = vec![u0, u1, u2];

        let slices = vec![
            AudioRedactionSlice {
                slice_index: 0,
                action: AudioSliceAction::Beep,
            },
            AudioRedactionSlice {
                slice_index: 2,
                action: AudioSliceAction::Mute,
            },
        ];
        let redacted = redact_aac_units(&units, &slices, 48000, 2);
        assert_eq!(redacted[0].data, CANONICAL_BEEP_AAC_STEREO.to_vec());
        assert_eq!(redacted[1].data, vec![4, 5, 6]);
        assert_eq!(redacted[2].data, CANONICAL_SILENT_AAC_STEREO.to_vec());
    }

    fn make_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let size = (8 + payload.len()) as u32;
        let mut b = Vec::with_capacity(8 + payload.len());
        b.extend_from_slice(&size.to_be_bytes());
        b.extend_from_slice(fourcc);
        b.extend_from_slice(payload);
        b
    }

    fn make_fullbox(fourcc: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
        let mut payload = Vec::with_capacity(4 + body.len());
        payload.push(version);
        payload.extend_from_slice(&flags.to_be_bytes()[1..4]);
        payload.extend_from_slice(body);
        make_box(fourcc, &payload)
    }

    #[test]
    fn test_redact_fragment_audio_trun_expansion_and_offsets() {
        // Build a fragment with 2 trafs:
        // - traf 1 (video): 2 samples of 100 bytes each, trun has sample-size-present (0x000200) & data-offset-present (0x000001)
        // - traf 2 (audio): 3 samples of 50 bytes each (duration 1024 at 48kHz => pts_ms = 0, 21, 42 -> all in slice 0, or let's use 3000 duration => 0ms, 62ms, 125ms)
        //   Wait: let's use 48kHz, duration 2400 -> 0ms (slice 0), 50ms (slice 1), 100ms (slice 2)!
        //   AND audio traf uses tfhd default-sample-size-present (0x000010, size=50) and NO sample-size-present in trun!
        let mfhd = make_fullbox(b"mfhd", 0, 0, &1u32.to_be_bytes());

        // Video tfhd: track_id=1, default-base-is-moof (0x020000)
        let v_tfhd = make_fullbox(b"tfhd", 0, 0x020000, &1u32.to_be_bytes());
        // Video trun: flags = 0x000001 (data_offset) | 0x000200 (sample_size) | 0x000800 (cto)
        let mut v_trun_body = Vec::new();
        v_trun_body.extend_from_slice(&2u32.to_be_bytes()); // sample_count = 2
        let v_data_offset_placeholder_pos = v_trun_body.len();
        v_trun_body.extend_from_slice(&0i32.to_be_bytes()); // data_offset
        v_trun_body.extend_from_slice(&100u32.to_be_bytes()); // sample 0 size
        v_trun_body.extend_from_slice(&0u32.to_be_bytes()); // sample 0 cto
        v_trun_body.extend_from_slice(&120u32.to_be_bytes()); // sample 1 size
        v_trun_body.extend_from_slice(&0u32.to_be_bytes()); // sample 1 cto
        let v_trun = make_fullbox(b"trun", 0, 0x000a01, &v_trun_body);
        let v_traf = make_box(b"traf", &[v_tfhd.clone(), v_trun.clone()].concat());

        // Audio tfhd: track_id=2, flags = 0x020018 (default-base-is-moof | default-sample-duration | default-sample-size)
        let mut a_tfhd_body = Vec::new();
        a_tfhd_body.extend_from_slice(&2u32.to_be_bytes()); // track_id
        a_tfhd_body.extend_from_slice(&2400u32.to_be_bytes()); // default_sample_duration (50ms at 48kHz)
        a_tfhd_body.extend_from_slice(&50u32.to_be_bytes()); // default_sample_size = 50
        let a_tfhd = make_fullbox(b"tfhd", 0, 0x020018, &a_tfhd_body);

        // Audio trun: flags = 0x000001 (data_offset ONLY — NO 0x000200 sample-size-present!)
        let mut a_trun_body = Vec::new();
        a_trun_body.extend_from_slice(&3u32.to_be_bytes()); // sample_count = 3
        let a_data_offset_placeholder_pos = a_trun_body.len();
        a_trun_body.extend_from_slice(&0i32.to_be_bytes()); // data_offset
        let a_trun = make_fullbox(b"trun", 0, 0x000001, &a_trun_body);
        let a_traf = make_box(b"traf", &[a_tfhd.clone(), a_trun.clone()].concat());

        let mut moof = make_box(b"moof", &[mfhd, v_traf, a_traf].concat());
        let orig_moof_len = moof.len();

        // Patch initial data_offsets in moof
        let v_data_off = (orig_moof_len + 8) as i32;
        let a_data_off = (orig_moof_len + 8 + 220) as i32;
        // Locate v_trun and a_trun data_offset in moof:
        let v_trun_off_in_moof = 8 + 16 + 8 + v_tfhd.len() + 12 + v_data_offset_placeholder_pos;
        moof[v_trun_off_in_moof..v_trun_off_in_moof + 4].copy_from_slice(&v_data_off.to_be_bytes());
        let a_trun_off_in_moof = 8
            + 16
            + (8 + v_tfhd.len() + v_trun.len())
            + 8
            + a_tfhd.len()
            + 12
            + a_data_offset_placeholder_pos;
        moof[a_trun_off_in_moof..a_trun_off_in_moof + 4].copy_from_slice(&a_data_off.to_be_bytes());

        let mut mdat_payload = Vec::new();
        mdat_payload.extend(vec![0xAAu8; 220]); // video samples
        mdat_payload.extend(vec![0x11u8; 50]); // audio sample 0 (slice 0)
        mdat_payload.extend(vec![0x22u8; 50]); // audio sample 1 (slice 1)
        mdat_payload.extend(vec![0x33u8; 50]); // audio sample 2 (slice 2)
        let mdat = make_box(b"mdat", &mdat_payload);

        let fragment = [moof, mdat].concat();

        // Redact slice 0 with Beep (252 bytes > 50!) and slice 2 with Mute (6 bytes < 50!)
        let slices = vec![
            AudioRedactionSlice {
                slice_index: 0,
                action: AudioSliceAction::Beep,
            },
            AudioRedactionSlice {
                slice_index: 2,
                action: AudioSliceAction::Mute,
            },
        ];

        let out = redact_fragment_audio(&fragment, &slices, 48000, 2).unwrap();

        // Parse output fragment and verify!
        let out_boxes = parse_sequential(&out).unwrap();
        assert_eq!(out_boxes.len(), 2);
        let out_moof = &out_boxes[0];
        let out_mdat = &out_boxes[1];
        assert_eq!(out_moof.fourcc(), FourCc::MOOF);
        assert_eq!(out_mdat.fourcc(), FourCc::MDAT);

        // moof grew by 3 * 4 = 12 bytes because audio trun expanded with sample-size-present!
        assert_eq!(out_moof.header.total_size as usize, orig_moof_len + 12);

        // Expected mdat payload size: 220 (video) + 252 (beep) + 50 (untouched) + 6 (mute) = 528
        assert_eq!(out_mdat.data.len(), 528);
        assert_eq!(out_mdat.header.total_size as usize, 8 + 528);

        let out_trafs = out_moof.find_children(FourCc::TRAF).unwrap();
        assert_eq!(out_trafs.len(), 2);

        // Video trun data_offset must equal new moof_len + 8
        let out_v_trun = out_trafs[0].find_child(FourCc::TRUN).unwrap().unwrap();
        let out_v_data_offset = i32::from_be_bytes(out_v_trun.data[8..12].try_into().unwrap());
        assert_eq!(
            out_v_data_offset as usize,
            out_moof.header.total_size as usize + 8
        );

        // Audio trun must now have 0x000200 set, data_offset = out_moof.len + 8 + 220, and exact per-sample sizes [252, 50, 6]
        let out_a_trun = out_trafs[1].find_child(FourCc::TRUN).unwrap().unwrap();
        let out_a_flags = u32::from_be_bytes([
            0,
            out_a_trun.data[1],
            out_a_trun.data[2],
            out_a_trun.data[3],
        ]);
        assert_ne!(
            out_a_flags & 0x000200,
            0,
            "sample-size-present must be enabled"
        );
        let out_a_data_offset = i32::from_be_bytes(out_a_trun.data[8..12].try_into().unwrap());
        assert_eq!(
            out_a_data_offset as usize,
            out_moof.header.total_size as usize + 8 + 220
        );

        let s0_sz = u32::from_be_bytes(out_a_trun.data[12..16].try_into().unwrap());
        let s1_sz = u32::from_be_bytes(out_a_trun.data[16..20].try_into().unwrap());
        let s2_sz = u32::from_be_bytes(out_a_trun.data[20..24].try_into().unwrap());
        assert_eq!(s0_sz, 252);
        assert_eq!(s1_sz, 50);
        assert_eq!(s2_sz, 6);

        // Verify mdat payload contents at exact offsets
        assert_eq!(&out_mdat.data[0..220], &[0xAAu8; 220]);
        assert_eq!(&out_mdat.data[220..220 + 252], &CANONICAL_BEEP_AAC_STEREO);
        assert_eq!(&out_mdat.data[220 + 252..220 + 252 + 50], &[0x22u8; 50]);
        assert_eq!(
            &out_mdat.data[220 + 252 + 50..220 + 252 + 50 + 6],
            &CANONICAL_SILENT_AAC_STEREO
        );
    }

    fn build_audio_init_box(
        mp4a_channels: u16,
        mp4a_sr: u32,
        esds_audio_specific_config: Option<[u8; 2]>,
    ) -> Vec<u8> {
        let mut mp4a_payload = Vec::new();
        mp4a_payload.extend_from_slice(&[0u8; 6]); // reserved
        mp4a_payload.extend_from_slice(&1u16.to_be_bytes()); // data_reference_index
        mp4a_payload.extend_from_slice(&[0u8; 8]); // version/revision/vendor
        mp4a_payload.extend_from_slice(&mp4a_channels.to_be_bytes()); // channelcount (offset 16..18)
        mp4a_payload.extend_from_slice(&16u16.to_be_bytes()); // samplesize
        mp4a_payload.extend_from_slice(&[0u8; 4]); // pre_defined + reserved
        mp4a_payload.extend_from_slice(&(mp4a_sr << 16).to_be_bytes()); // 16.16 sample rate (offset 24..28)

        if let Some(asc) = esds_audio_specific_config {
            // ES_Descriptor (0x03) -> DecoderConfigDescriptor (0x04) -> DecoderSpecificInfo (0x05, len 2, asc)
            let dsi = [0x05u8, 0x02, asc[0], asc[1]];
            let mut dcd = vec![0x04u8, (13 + dsi.len()) as u8];
            dcd.extend_from_slice(&[0x40, 0x15, 0x00, 0x00, 0x00, 0x00, 0x01, 0xF4, 0x00]);
            dcd.extend_from_slice(&[0x00, 0x01, 0xF4, 0x00]);
            dcd.extend_from_slice(&dsi);
            let mut es = vec![0x03u8, (3 + dcd.len()) as u8, 0x00, 0x01, 0x00];
            es.extend_from_slice(&dcd);
            let esds = make_fullbox(b"esds", 0, 0, &es);
            mp4a_payload.extend_from_slice(&esds);
        }

        let mp4a = make_box(b"mp4a", &mp4a_payload);
        let mut stsd_body = Vec::new();
        stsd_body.extend_from_slice(&1u32.to_be_bytes()); // entry_count = 1
        stsd_body.extend_from_slice(&mp4a);
        let stsd = make_fullbox(b"stsd", 0, 0, &stsd_body);
        let stbl = make_box(b"stbl", &stsd);
        let minf = make_box(b"minf", &stbl);
        let mdia = make_box(b"mdia", &minf);
        let trak = make_box(b"trak", &mdia);
        let moov = make_box(b"moov", &trak);
        let ftyp = make_box(b"ftyp", b"isom\x00\x00\x02\x00isom");
        [ftyp, moov].concat()
    }

    #[test]
    fn test_infer_audio_config_from_init_mono_and_stereo() {
        // Mono 48 kHz: AudioSpecificConfig = 0x11, 0x88 (LC=2, sr_idx=3 (48kHz), ch_cfg=1)
        let mono_init = build_audio_init_box(1, 48000, Some([0x11, 0x88]));
        assert_eq!(infer_audio_config_from_init(&mono_init), (48000, 1));

        // Stereo 44.1 kHz: AudioSpecificConfig = 0x12, 0x10 (LC=2, sr_idx=4 (44.1kHz), ch_cfg=2)
        let stereo_init = build_audio_init_box(2, 44100, Some([0x12, 0x10]));
        assert_eq!(infer_audio_config_from_init(&stereo_init), (44100, 2));

        // mp4a without esds falls back to mp4a header sample rate / channels
        let no_esds = build_audio_init_box(1, 44100, None);
        assert_eq!(infer_audio_config_from_init(&no_esds), (44100, 1));

        // Invalid/empty bytes fall back to default (48000, 2)
        assert_eq!(infer_audio_config_from_init(&[]), (48000, 2));
        assert_eq!(infer_audio_config_from_init(b"not_bmff"), (48000, 2));
    }

    #[test]
    fn test_canonical_stereo_cpe_bitstream_and_apple_asc_compatibility() {
        // Verify MPEG-4 AudioSpecificConfig for 48 kHz AAC-LC Stereo (ch_cfg = 2 => [0x11, 0x90]):
        // audioObjectType=2 (5 bits: 00010), samplingFreqIndex=3 (4 bits: 0011), channelConfig=2 (4 bits: 0010)
        // => 00010_001 = 0x11, 1_0010_000 = 0x90.
        let stereo_48_init = build_audio_init_box(2, 48000, Some([0x11, 0x90]));
        assert_eq!(infer_audio_config_from_init(&stereo_48_init), (48000, 2));

        // Verify all canonical stereo access units start with ID_CPE=1 (0b001),
        // element_instance_tag=0 (0b0000), common_window=1 (0b1) => first byte 0x21,
        // matching Apple AudioToolbox AAC-LC stereo CPE syntax (without ADTS header).
        for unit in [
            &CANONICAL_SILENT_AAC_STEREO[..],
            &CANONICAL_BEEP_AAC_STEREO[..],
            &CANONICAL_BEEP_AAC_STEREO_44100[..],
        ] {
            assert_eq!(unit[0] >> 5, 1, "expected ID_CPE = 1");
            assert_eq!(
                (unit[0] >> 1) & 0x0F,
                0,
                "expected element_instance_tag = 0"
            );
            assert_eq!(unit[0] & 0x01, 1, "expected common_window = 1");
        }

        // Verify exact ID_END terminator alignment in CANONICAL_SILENT_AAC_STEREO
        // Bits: 001_0000_1 0001_0000 0000_0100 0110_0000 1000_1100 0001_1100
        // Notice final element ID_END (0b111) + byte padding zeros = 0x1c.
        assert_eq!(CANONICAL_SILENT_AAC_STEREO[5], 0x1c);
    }

    #[test]
    fn test_redact_fragment_audio_rejects_timestamp_overflow_and_high_pts_aliasing() {
        // 1. High PTS (12,800 ms -> 256 * 50ms) must NOT alias slice 0 via u8 truncation.
        let high_pts_unit = AacAccessUnit::new(12_800, vec![0xAA, 0xBB, 0xCC]);
        let redacted_units = redact_aac_units(
            std::slice::from_ref(&high_pts_unit),
            &[AudioRedactionSlice {
                slice_index: 0,
                action: AudioSliceAction::Mute,
            }],
            48000,
            2,
        );
        assert_eq!(redacted_units[0].data, high_pts_unit.data);

        // 2. Duration overflow in redact_fragment_audio_for_track must fail closed with Err.
        // u64::MAX / 1000 = 18_446_744_073_709_551 (~4,294,967 max-u32 samples);
        // 4_295_000 samples * u32::MAX duration overflows current_time_units * 1000.
        let sample_count = 4_295_000u32;
        let mdat = make_box(b"mdat", &[0u8; 16]);
        let mut trun_dur_body = Vec::with_capacity(8 + (sample_count as usize) * 4);
        trun_dur_body.extend_from_slice(&sample_count.to_be_bytes());
        trun_dur_body.extend_from_slice(&0i32.to_be_bytes());
        for _ in 0..sample_count {
            trun_dur_body.extend_from_slice(&u32::MAX.to_be_bytes());
        }
        let trun_dur = make_fullbox(b"trun", 0, 0x000101, &trun_dur_body);
        let tfhd_simple = make_fullbox(b"tfhd", 0, 0x020000, &2u32.to_be_bytes());
        let traf_dur = make_box(b"traf", &[tfhd_simple, trun_dur].concat());
        let mfhd2 = make_fullbox(b"mfhd", 0, 0, &1u32.to_be_bytes());
        let moof_dur = make_box(b"moof", &[mfhd2, traf_dur].concat());
        let fragment_dur = [moof_dur, mdat].concat();

        let slices = vec![AudioRedactionSlice {
            slice_index: 0,
            action: AudioSliceAction::Mute,
        }];
        let res = redact_fragment_audio_for_track(&fragment_dur, &slices, 48000, 48000, 2, Some(2));
        assert!(
            matches!(res, Err(RedactionError::InvalidParameters(_))),
            "Expected Err(InvalidParameters) on cumulative duration overflow, got {res:?}"
        );
    }
}
