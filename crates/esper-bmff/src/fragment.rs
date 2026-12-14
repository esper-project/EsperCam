//! ISO BMFF track inspection, `moof`/`traf`/`trun`/`mdat` parsing/rebuilding,
//! AAC access-unit extraction, and bit-exact audio-track preservation during video re-encoding.

use crate::error::BmffError;
use crate::fourcc::FourCc;
use crate::parser::{parse_sequential, BmffBox};

const AUDIO_SAMPLE_RATES: [u32; 13] = [
    96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350,
];

/// Track metadata discovered from an fMP4 initialization segment (`ftyp` + `moov`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitTrackInfo {
    pub video_track_id: Option<u32>,
    pub audio_track_id: Option<u32>,
    pub audio_timescale: u32,
    pub audio_sample_rate: u32,
    pub audio_channels: u16,
}

impl Default for InitTrackInfo {
    fn default() -> Self {
        Self {
            video_track_id: None,
            audio_track_id: None,
            audio_timescale: 48000,
            audio_sample_rate: 48000,
            audio_channels: 2,
        }
    }
}

/// Raw AAC access unit extracted from an fMP4 fragment with fragment-relative PTS in milliseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FragmentAudioUnit {
    pub pts_ms: u64,
    pub data: Vec<u8>,
}

/// Extracted audio access units and cumulative timeline metadata for a single fMP4 fragment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FragmentAudioReport {
    pub units: Vec<FragmentAudioUnit>,
    pub total_duration_ms: u64,
    pub has_zero_byte_timed_sample: bool,
}

#[derive(Debug)]
struct FragmentParseBudget {
    total_zero_entry_samples: usize,
    max_zero_entry_samples: usize,
    total_referenced_bytes: usize,
    max_referenced_bytes: usize,
    min_sample_offset: usize,
    max_sample_offset: usize,
    sample_ranges: Vec<(usize, usize)>,
}

impl FragmentParseBudget {
    fn new(fragment_len: usize, min_sample_offset: usize, max_sample_offset: usize) -> Self {
        Self {
            total_zero_entry_samples: 0,
            max_zero_entry_samples: fragment_len.max(1024),
            total_referenced_bytes: 0,
            max_referenced_bytes: fragment_len,
            min_sample_offset,
            max_sample_offset: max_sample_offset.min(fragment_len),
            sample_ranges: Vec::new(),
        }
    }

    fn record_zero_entry_samples(&mut self, count: usize) -> bool {
        match self.total_zero_entry_samples.checked_add(count) {
            Some(next) if next <= self.max_zero_entry_samples => {
                self.total_zero_entry_samples = next;
                true
            }
            _ => false,
        }
    }

    fn record_sample(&mut self, offset: usize, size: usize) -> bool {
        let Some(end) = offset.checked_add(size) else {
            return false;
        };
        if end > isize::MAX as usize {
            return false;
        }
        if size > 0 {
            if offset < self.min_sample_offset || end > self.max_sample_offset {
                return false;
            }
            match self.total_referenced_bytes.checked_add(size) {
                Some(next) if next <= self.max_referenced_bytes => {
                    self.total_referenced_bytes = next;
                }
                _ => return false,
            }
            self.sample_ranges.push((offset, end));
        }
        true
    }

    fn validate_non_overlapping(&mut self) -> Result<(), BmffError> {
        if self.sample_ranges.len() <= 1 {
            return Ok(());
        }
        self.sample_ranges.sort_unstable_by_key(|&(start, _)| start);
        for w in self.sample_ranges.windows(2) {
            if w[0].1 > w[1].0 {
                return Err(BmffError::MalformedFragment(
                    "Overlapping 'trun' sample byte ranges".into(),
                ));
            }
        }
        Ok(())
    }
}

struct ParsedTrunHeader {
    version: u8,
    flags: u32,
    sample_count: u32,
    data_offset: Option<i32>,
    first_sample_flags: Option<u32>,
    orig_start_offset: usize,
    has_duration: bool,
    has_size: bool,
    has_flags: bool,
    has_cto: bool,
    default_dur: u32,
    default_size: u32,
    cursor: usize,
}

#[derive(Debug, Clone, Copy)]
struct TrunSampleMeta {
    duration: Option<u32>,
    size: Option<u32>,
    flags: Option<u32>,
    cto: Option<u32>,
    resolved_duration: u32,
    resolved_size: usize,
    orig_offset: usize,
}

fn parse_esds_audio_specific_config(esds_data: &[u8]) -> Option<(u32, u16)> {
    // FullBox: 4 bytes version/flags, then ISO 14496-1 descriptors.
    if esds_data.len() < 8 {
        return None;
    }
    let mut i = 4usize;
    while i + 2 < esds_data.len() {
        if esds_data[i] == 0x05 {
            // DecoderSpecificInfo tag
            let mut len_bytes = 0usize;
            let mut size = 0usize;
            while i + 1 + len_bytes < esds_data.len() && len_bytes < 4 {
                let b = esds_data[i + 1 + len_bytes];
                len_bytes += 1;
                size = (size << 7) | ((b & 0x7F) as usize);
                if b & 0x80 == 0 {
                    break;
                }
            }
            let payload_start = i + 1 + len_bytes;
            if size >= 2 && payload_start + 2 <= esds_data.len() {
                let b0 = esds_data[payload_start];
                let b1 = esds_data[payload_start + 1];
                let sr_idx = (((b0 & 0x07) << 1) | (b1 >> 7)) as usize;
                let ch_cfg = ((b1 >> 3) & 0x0F) as u16;
                let sr = AUDIO_SAMPLE_RATES.get(sr_idx).copied().unwrap_or(48000);
                if ch_cfg >= 1 {
                    return Some((sr, ch_cfg));
                }
            }
        }
        i += 1;
    }
    None
}

fn parse_tkhd_track_id(data: &[u8]) -> Option<u32> {
    if data.len() < 4 {
        return None;
    }
    let version = data[0];
    let offset = if version == 1 { 20 } else { 12 };
    if data.len() < offset + 4 {
        return None;
    }
    Some(u32::from_be_bytes(
        data[offset..offset + 4].try_into().ok()?,
    ))
}

fn parse_mdhd_timescale(data: &[u8]) -> Option<u32> {
    if data.len() < 4 {
        return None;
    }
    let version = data[0];
    let offset = if version == 1 { 20 } else { 12 };
    if data.len() < offset + 4 {
        return None;
    }
    Some(u32::from_be_bytes(
        data[offset..offset + 4].try_into().ok()?,
    ))
}

fn parse_hdlr_type(data: &[u8]) -> Option<[u8; 4]> {
    if data.len() < 12 {
        return None;
    }
    data[8..12].try_into().ok()
}

fn parse_mp4a_config(stbl_children: &[BmffBox<'_>]) -> Option<(u32, u16)> {
    for stsd in stbl_children {
        if &stsd.fourcc().0 != b"stsd" || stsd.data.len() < 8 {
            continue;
        }
        let Ok(entries) = parse_sequential(&stsd.data[8..]) else {
            continue;
        };
        for entry in entries {
            if &entry.fourcc().0 == b"mp4a" && entry.data.len() >= 28 {
                let channels = u16::from_be_bytes([entry.data[16], entry.data[17]]);
                let sr_fixed = u32::from_be_bytes([
                    entry.data[24],
                    entry.data[25],
                    entry.data[26],
                    entry.data[27],
                ]);
                let sr = sr_fixed >> 16;
                if let Ok(sub_boxes) = parse_sequential(&entry.data[28..]) {
                    for sb in sub_boxes {
                        if &sb.fourcc().0 == b"esds" {
                            if let Some((esds_sr, esds_ch)) =
                                parse_esds_audio_specific_config(sb.data)
                            {
                                return Some((esds_sr, esds_ch));
                            }
                        }
                    }
                }
                return Some((
                    if sr > 0 { sr } else { 48000 },
                    if channels > 0 { channels } else { 1 },
                ));
            }
        }
    }
    None
}

/// Parses video and audio track IDs, timescale, sample rate, and channels from an initialization segment.
pub fn parse_init_tracks(init_bytes: &[u8]) -> InitTrackInfo {
    let mut info = InitTrackInfo::default();
    let Ok(top_boxes) = parse_sequential(init_bytes) else {
        return info;
    };

    for b in top_boxes {
        if b.fourcc() != FourCc::MOOV {
            continue;
        }
        let Ok(moov_children) = parse_sequential(b.data) else {
            continue;
        };
        for trak in moov_children {
            if trak.fourcc() != FourCc::TRAK {
                continue;
            }
            let Ok(trak_children) = parse_sequential(trak.data) else {
                continue;
            };

            let mut track_id: Option<u32> = None;
            let mut handler_type: Option<[u8; 4]> = None;
            let mut mdhd_timescale: Option<u32> = None;
            let mut mp4a_cfg: Option<(u32, u16)> = None;

            for tc in &trak_children {
                if tc.fourcc() == FourCc::TKHD {
                    track_id = parse_tkhd_track_id(tc.data);
                } else if tc.fourcc() == FourCc::MDIA {
                    if let Ok(mdia_children) = parse_sequential(tc.data) {
                        for mc in &mdia_children {
                            if &mc.fourcc().0 == b"hdlr" {
                                handler_type = parse_hdlr_type(mc.data);
                            } else if &mc.fourcc().0 == b"mdhd" {
                                mdhd_timescale = parse_mdhd_timescale(mc.data);
                            } else if mc.fourcc() == FourCc::MINF {
                                if let Ok(minf_children) = parse_sequential(mc.data) {
                                    for minfc in &minf_children {
                                        if minfc.fourcc() == FourCc::STBL {
                                            if let Ok(stbl_children) = parse_sequential(minfc.data)
                                            {
                                                if let Some(cfg) = parse_mp4a_config(&stbl_children)
                                                {
                                                    mp4a_cfg = Some(cfg);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if handler_type.as_ref() == Some(b"vide") && info.video_track_id.is_none() {
                info.video_track_id = track_id;
            } else if (handler_type.as_ref() == Some(b"soun") || mp4a_cfg.is_some())
                && info.audio_track_id.is_none()
            {
                if track_id.is_some() {
                    info.audio_track_id = track_id;
                }
                if let Some((sr, ch)) = mp4a_cfg {
                    info.audio_sample_rate = sr;
                    info.audio_channels = ch;
                }
                info.audio_timescale = mdhd_timescale
                    .filter(|&ts| ts > 0)
                    .unwrap_or(info.audio_sample_rate);
            }
        }
    }

    info
}

#[derive(Debug, Clone)]
pub struct TfhdParsed {
    pub version: u8,
    pub flags: u32,
    pub track_id: u32,
    pub base_data_offset: Option<u64>,
    pub sample_description_index: Option<u32>,
    pub default_sample_duration: Option<u32>,
    pub default_sample_size: Option<u32>,
    pub default_sample_flags: Option<u32>,
    pub extra_tail: Vec<u8>,
}

impl TfhdParsed {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 8 {
            return None;
        }
        let version = data[0];
        let flags = u32::from_be_bytes([0, data[1], data[2], data[3]]);
        let track_id = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let mut cursor = 8;

        let mut base_data_offset = None;
        if flags & 0x000001 != 0 {
            if cursor + 8 > data.len() {
                return None;
            }
            base_data_offset = Some(u64::from_be_bytes(
                data[cursor..cursor + 8].try_into().ok()?,
            ));
            cursor += 8;
        }

        let mut sample_description_index = None;
        if flags & 0x000002 != 0 {
            if cursor + 4 > data.len() {
                return None;
            }
            sample_description_index = Some(u32::from_be_bytes(
                data[cursor..cursor + 4].try_into().ok()?,
            ));
            cursor += 4;
        }

        let mut default_sample_duration = None;
        if flags & 0x000008 != 0 {
            if cursor + 4 > data.len() {
                return None;
            }
            default_sample_duration = Some(u32::from_be_bytes(
                data[cursor..cursor + 4].try_into().ok()?,
            ));
            cursor += 4;
        }

        let mut default_sample_size = None;
        if flags & 0x000010 != 0 {
            if cursor + 4 > data.len() {
                return None;
            }
            default_sample_size = Some(u32::from_be_bytes(
                data[cursor..cursor + 4].try_into().ok()?,
            ));
            cursor += 4;
        }

        let mut default_sample_flags = None;
        if flags & 0x000020 != 0 {
            if cursor + 4 > data.len() {
                return None;
            }
            default_sample_flags = Some(u32::from_be_bytes(
                data[cursor..cursor + 4].try_into().ok()?,
            ));
            cursor += 4;
        }

        let extra_tail = data[cursor..].to_vec();

        Some(Self {
            version,
            flags,
            track_id,
            base_data_offset,
            sample_description_index,
            default_sample_duration,
            default_sample_size,
            default_sample_flags,
            extra_tail,
        })
    }

    pub fn serialize_box(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.push(self.version);
        payload.extend_from_slice(&self.flags.to_be_bytes()[1..4]);
        payload.extend_from_slice(&self.track_id.to_be_bytes());
        if let Some(v) = self.base_data_offset {
            payload.extend_from_slice(&v.to_be_bytes());
        }
        if let Some(v) = self.sample_description_index {
            payload.extend_from_slice(&v.to_be_bytes());
        }
        if let Some(v) = self.default_sample_duration {
            payload.extend_from_slice(&v.to_be_bytes());
        }
        if let Some(v) = self.default_sample_size {
            payload.extend_from_slice(&v.to_be_bytes());
        }
        if let Some(v) = self.default_sample_flags {
            payload.extend_from_slice(&v.to_be_bytes());
        }
        payload.extend_from_slice(&self.extra_tail);

        let total_size = (8 + payload.len()) as u32;
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&total_size.to_be_bytes());
        out.extend_from_slice(b"tfhd");
        out.extend_from_slice(&payload);
        out
    }
}

#[derive(Debug, Clone)]
pub struct TrunSample {
    pub duration: Option<u32>,
    pub size: Option<u32>,
    pub flags: Option<u32>,
    pub cto: Option<u32>,
    pub resolved_duration: u32,
    pub resolved_size: usize,
    pub orig_offset: usize,
    pub new_payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct TrunParsed {
    pub version: u8,
    pub flags: u32,
    pub sample_count: u32,
    pub data_offset: Option<i32>,
    pub first_sample_flags: Option<u32>,
    pub samples: Vec<TrunSample>,
    pub orig_start_offset: usize,
    pub new_mdat_rel_offset: usize,
}

impl TrunParsed {
    fn parse_sample_metas(
        data: &[u8],
        tfhd: Option<&TfhdParsed>,
        moof_offset: usize,
        fallback_start_offset: usize,
        fragment_len: usize,
        budget: &mut FragmentParseBudget,
    ) -> Option<(ParsedTrunHeader, Vec<TrunSampleMeta>, usize)> {
        if data.len() < 8 {
            return None;
        }
        let version = data[0];
        let flags = u32::from_be_bytes([0, data[1], data[2], data[3]]);
        let sample_count = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let mut cursor = 8;

        let mut data_offset = None;
        if flags & 0x000001 != 0 {
            if cursor + 4 > data.len() {
                return None;
            }
            data_offset = Some(i32::from_be_bytes(
                data[cursor..cursor + 4].try_into().ok()?,
            ));
            cursor += 4;
        }

        let mut first_sample_flags = None;
        if flags & 0x000004 != 0 {
            if cursor + 4 > data.len() {
                return None;
            }
            first_sample_flags = Some(u32::from_be_bytes(
                data[cursor..cursor + 4].try_into().ok()?,
            ));
            cursor += 4;
        }

        let has_duration = flags & 0x000100 != 0;
        let has_size = flags & 0x000200 != 0;
        let has_flags = flags & 0x000400 != 0;
        let has_cto = flags & 0x000800 != 0;

        let default_dur = tfhd.and_then(|t| t.default_sample_duration).unwrap_or(1024);
        let default_size = tfhd.and_then(|t| t.default_sample_size).unwrap_or(0);

        let base_offset: i128 = match tfhd.and_then(|t| t.base_data_offset) {
            Some(bdo) => i128::from(bdo),
            None => i128::try_from(moof_offset).ok()?,
        };

        let orig_start_offset: usize = if let Some(d_off) = data_offset {
            let combined = base_offset.checked_add(i128::from(d_off))?;
            if combined < 0 || combined > isize::MAX as i128 || combined > fragment_len as i128 {
                return None;
            }
            usize::try_from(combined).ok()?
        } else {
            if fallback_start_offset > isize::MAX as usize || fallback_start_offset > fragment_len {
                return None;
            }
            fallback_start_offset
        };

        let entry_bytes: usize = (usize::from(has_duration)
            + usize::from(has_size)
            + usize::from(has_flags)
            + usize::from(has_cto))
            * 4;
        let remaining = data.len().saturating_sub(cursor);
        if entry_bytes > 0 {
            let required = (sample_count as u64).checked_mul(entry_bytes as u64);
            if !required.is_some_and(|req| req <= remaining as u64) {
                return None;
            }
        } else if !budget.record_zero_entry_samples(sample_count as usize) {
            return None;
        }

        let header = ParsedTrunHeader {
            version,
            flags,
            sample_count,
            data_offset,
            first_sample_flags,
            orig_start_offset,
            has_duration,
            has_size,
            has_flags,
            has_cto,
            default_dur,
            default_size,
            cursor,
        };

        let mut samples = Vec::with_capacity((sample_count as usize).min(1024));
        let mut sample_offset = orig_start_offset;
        let mut cur = header.cursor;

        for _ in 0..sample_count {
            let duration = if header.has_duration {
                if cur + 4 > data.len() {
                    return None;
                }
                let v = u32::from_be_bytes(data[cur..cur + 4].try_into().ok()?);
                cur += 4;
                Some(v)
            } else {
                None
            };

            let size = if header.has_size {
                if cur + 4 > data.len() {
                    return None;
                }
                let v = u32::from_be_bytes(data[cur..cur + 4].try_into().ok()?);
                cur += 4;
                Some(v)
            } else {
                None
            };

            let s_flags = if header.has_flags {
                if cur + 4 > data.len() {
                    return None;
                }
                let v = u32::from_be_bytes(data[cur..cur + 4].try_into().ok()?);
                cur += 4;
                Some(v)
            } else {
                None
            };

            let cto = if header.has_cto {
                if cur + 4 > data.len() {
                    return None;
                }
                let v = u32::from_be_bytes(data[cur..cur + 4].try_into().ok()?);
                cur += 4;
                Some(v)
            } else {
                None
            };

            let resolved_dur = duration.unwrap_or(header.default_dur);
            let resolved_sz = size.unwrap_or(header.default_size) as usize;

            if !budget.record_sample(sample_offset, resolved_sz) {
                return None;
            }

            samples.push(TrunSampleMeta {
                duration,
                size,
                flags: s_flags,
                cto,
                resolved_duration: resolved_dur,
                resolved_size: resolved_sz,
                orig_offset: sample_offset,
            });

            sample_offset = sample_offset.saturating_add(resolved_sz);
        }

        let end_offset = samples
            .last()
            .map(|s| s.orig_offset.saturating_add(s.resolved_size))
            .unwrap_or(header.orig_start_offset);

        Some((header, samples, end_offset))
    }

    pub fn parse(
        data: &[u8],
        tfhd: Option<&TfhdParsed>,
        moof_offset: usize,
        fallback_start_offset: usize,
        fragment_bytes: &[u8],
    ) -> Option<Self> {
        let mut budget = FragmentParseBudget::new(fragment_bytes.len(), 0, fragment_bytes.len());
        let parsed = Self::parse_with_budget(
            data,
            tfhd,
            moof_offset,
            fallback_start_offset,
            fragment_bytes,
            &mut budget,
        )?;
        budget.validate_non_overlapping().ok()?;
        Some(parsed)
    }

    fn parse_with_budget(
        data: &[u8],
        tfhd: Option<&TfhdParsed>,
        moof_offset: usize,
        fallback_start_offset: usize,
        fragment_bytes: &[u8],
        budget: &mut FragmentParseBudget,
    ) -> Option<Self> {
        let (header, metas, _) = Self::parse_sample_metas(
            data,
            tfhd,
            moof_offset,
            fallback_start_offset,
            fragment_bytes.len(),
            budget,
        )?;

        let mut samples = Vec::with_capacity(metas.len());
        for m in metas {
            let new_payload = if m
                .orig_offset
                .checked_add(m.resolved_size)
                .is_some_and(|end| end <= fragment_bytes.len())
            {
                fragment_bytes[m.orig_offset..m.orig_offset + m.resolved_size].to_vec()
            } else {
                return None;
            };
            samples.push(TrunSample {
                duration: m.duration,
                size: m.size,
                flags: m.flags,
                cto: m.cto,
                resolved_duration: m.resolved_duration,
                resolved_size: m.resolved_size,
                orig_offset: m.orig_offset,
                new_payload,
            });
        }

        Some(Self {
            version: header.version,
            flags: header.flags,
            sample_count: header.sample_count,
            data_offset: header.data_offset,
            first_sample_flags: header.first_sample_flags,
            samples,
            orig_start_offset: header.orig_start_offset,
            new_mdat_rel_offset: 0,
        })
    }

    pub fn end_offset(&self) -> usize {
        self.samples
            .last()
            .map(|s| s.orig_offset.saturating_add(s.resolved_size))
            .unwrap_or(self.orig_start_offset)
    }

    /// Serializes the `trun` box and returns `(box_bytes, data_offset_byte_pos_in_box)`.
    pub fn serialize_box(&self) -> (Vec<u8>, Option<usize>) {
        let mut payload = Vec::new();
        payload.push(self.version);
        payload.extend_from_slice(&self.flags.to_be_bytes()[1..4]);
        payload.extend_from_slice(&self.sample_count.to_be_bytes());

        let mut data_offset_pos_in_payload = None;
        if self.flags & 0x000001 != 0 {
            data_offset_pos_in_payload = Some(payload.len());
            payload.extend_from_slice(&self.data_offset.unwrap_or(0).to_be_bytes());
        }
        if self.flags & 0x000004 != 0 {
            payload.extend_from_slice(&self.first_sample_flags.unwrap_or(0).to_be_bytes());
        }

        let has_duration = self.flags & 0x000100 != 0;
        let has_size = self.flags & 0x000200 != 0;
        let has_flags = self.flags & 0x000400 != 0;
        let has_cto = self.flags & 0x000800 != 0;

        for s in &self.samples {
            if has_duration {
                payload.extend_from_slice(&s.duration.unwrap_or(s.resolved_duration).to_be_bytes());
            }
            if has_size {
                payload.extend_from_slice(&(s.new_payload.len() as u32).to_be_bytes());
            }
            if has_flags {
                payload.extend_from_slice(&s.flags.unwrap_or(0).to_be_bytes());
            }
            if has_cto {
                payload.extend_from_slice(&s.cto.unwrap_or(0).to_be_bytes());
            }
        }

        let total_size = (8 + payload.len()) as u32;
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&total_size.to_be_bytes());
        out.extend_from_slice(b"trun");
        out.extend_from_slice(&payload);
        (out, data_offset_pos_in_payload.map(|p| 8 + p))
    }
}

pub enum TrafChild {
    Tfhd(TfhdParsed),
    Trun(TrunParsed),
    Other(Vec<u8>),
}

pub struct TrafParsed {
    pub children: Vec<TrafChild>,
}

impl TrafParsed {
    pub fn tfhd(&self) -> Option<&TfhdParsed> {
        self.children.iter().find_map(|c| match c {
            TrafChild::Tfhd(t) => Some(t),
            _ => None,
        })
    }

    pub fn tfhd_mut(&mut self) -> Option<&mut TfhdParsed> {
        self.children.iter_mut().find_map(|c| match c {
            TrafChild::Tfhd(t) => Some(t),
            _ => None,
        })
    }

    pub fn truns(&self) -> impl Iterator<Item = &TrunParsed> {
        self.children.iter().filter_map(|c| match c {
            TrafChild::Trun(t) => Some(t),
            _ => None,
        })
    }

    pub fn audio_likelihood_score(&self) -> i32 {
        let mut score = 0i32;
        if let Some(tfhd) = self.tfhd() {
            if let Some(dur) = tfhd.default_sample_duration {
                if dur == 1024 || dur == 960 {
                    score += 10;
                }
            }
            if let Some(sz) = tfhd.default_sample_size {
                if sz > 0 && sz < 2048 {
                    score += 3;
                }
            }
        }

        for trun in self.truns() {
            if trun.flags & 0x000800 != 0 {
                score -= 10; // composition time offsets => video
            } else {
                score += 3;
            }
            if trun.flags & 0x000004 != 0 {
                score -= 5; // first-sample-flags => usually video
            } else {
                score += 2;
            }
            if let Some(first) = trun.samples.first() {
                if first.resolved_duration == 1024 || first.resolved_duration == 960 {
                    score += 10;
                }
            }
            if !trun.samples.is_empty() {
                let total_sz: u64 = trun
                    .samples
                    .iter()
                    .fold(0u64, |acc, s| acc.saturating_add(s.resolved_size as u64));
                let avg_sz = total_sz / (trun.samples.len() as u64);
                if avg_sz < 2048 {
                    score += 3;
                } else if avg_sz > 8192 {
                    score -= 5;
                }
            }
        }
        score
    }
}

pub enum MoofChild {
    Traf(TrafParsed),
    Other(Vec<u8>),
}

pub fn parse_moof_children(
    moof: &BmffBox<'_>,
    mdat_payload_start: usize,
    fragment_bytes: &[u8],
) -> Result<Vec<MoofChild>, BmffError> {
    let moof_offset = moof.header.offset;
    let moof_children = parse_sequential(moof.data)?;
    let mut parsed_moof_children: Vec<MoofChild> = Vec::with_capacity(moof_children.len());
    let mut fallback_sample_offset = mdat_payload_start;
    let mut budget = FragmentParseBudget::new(fragment_bytes.len(), 0, fragment_bytes.len());

    for child in &moof_children {
        if child.fourcc() == FourCc::TRAF {
            let traf_children = parse_sequential(child.data)?;
            let mut tfhd_opt: Option<TfhdParsed> = None;
            for tc in &traf_children {
                if tc.fourcc() == FourCc::TFHD {
                    if tfhd_opt.is_some() {
                        return Err(BmffError::MalformedFragment(
                            "Multiple 'tfhd' boxes inside single 'traf'".into(),
                        ));
                    }
                    tfhd_opt = Some(TfhdParsed::parse(tc.data).ok_or_else(|| {
                        BmffError::MalformedFragment("Malformed 'tfhd' box in 'traf'".into())
                    })?);
                }
            }
            if tfhd_opt.is_none() {
                return Err(BmffError::MalformedFragment(
                    "Missing 'tfhd' box in 'traf'".into(),
                ));
            }

            let mut parsed_traf_children = Vec::with_capacity(traf_children.len());
            for tc in &traf_children {
                if tc.fourcc() == FourCc::TFHD {
                    let tfhd = TfhdParsed::parse(tc.data).ok_or_else(|| {
                        BmffError::MalformedFragment("Malformed 'tfhd' box in 'traf'".into())
                    })?;
                    parsed_traf_children.push(TrafChild::Tfhd(tfhd));
                } else if tc.fourcc() == FourCc::TRUN {
                    let trun = TrunParsed::parse_with_budget(
                        tc.data,
                        tfhd_opt.as_ref(),
                        moof_offset,
                        fallback_sample_offset,
                        fragment_bytes,
                        &mut budget,
                    )
                    .ok_or_else(|| {
                        BmffError::MalformedFragment("Malformed 'trun' box in 'traf'".into())
                    })?;
                    fallback_sample_offset = trun.end_offset();
                    parsed_traf_children.push(TrafChild::Trun(trun));
                } else {
                    parsed_traf_children.push(TrafChild::Other(tc.raw.to_vec()));
                }
            }
            parsed_moof_children.push(MoofChild::Traf(TrafParsed {
                children: parsed_traf_children,
            }));
        } else {
            parsed_moof_children.push(MoofChild::Other(child.raw.to_vec()));
        }
    }

    budget.validate_non_overlapping()?;
    Ok(parsed_moof_children)
}

/// Locates the audio `traf` index in `parsed_moof_children`, preferring exact `track_id`
/// match when provided and falling back to heuristic scoring otherwise.
pub fn find_audio_traf_index(
    parsed_moof_children: &[MoofChild],
    audio_track_id: Option<u32>,
) -> Option<usize> {
    if let Some(tid) = audio_track_id {
        if let Some(idx) = parsed_moof_children.iter().position(|c| match c {
            MoofChild::Traf(t) => t.tfhd().is_some_and(|h| h.track_id == tid),
            _ => false,
        }) {
            return Some(idx);
        }
        return None;
    }

    parsed_moof_children
        .iter()
        .enumerate()
        .filter_map(|(idx, c)| match c {
            MoofChild::Traf(t) if t.truns().next().is_some() => {
                Some((idx, t.audio_likelihood_score()))
            }
            _ => None,
        })
        .max_by_key(|&(_, score)| score)
        .map(|(idx, _)| idx)
}

/// Rebuilds `[leading_bytes, moof, between_bytes, mdat, trailing_bytes]` after sample/trun mutations,
/// packing `trun` payloads into `mdat` and patching `tfhd.base_data_offset` & `trun.data_offset`.
pub fn rebuild_fragment_moof_mdat(
    leading_bytes: &[u8],
    between_bytes: &[u8],
    trailing_bytes: &[u8],
    orig_mdat_offset: usize,
    mut parsed_moof_children: Vec<MoofChild>,
    sort_by_orig_offset: bool,
) -> Vec<u8> {
    let mut trun_order: Vec<(usize, usize, usize)> = Vec::new();
    for (mc_idx, mc) in parsed_moof_children.iter().enumerate() {
        if let MoofChild::Traf(traf) = mc {
            for (tc_idx, tc) in traf.children.iter().enumerate() {
                if let TrafChild::Trun(trun) = tc {
                    trun_order.push((mc_idx, tc_idx, trun.orig_start_offset));
                }
            }
        }
    }
    if sort_by_orig_offset {
        trun_order.sort_by_key(|&(_, _, off)| off);
    }

    let mut new_mdat_payload: Vec<u8> = Vec::new();
    for (mc_idx, tc_idx, _) in &trun_order {
        if let MoofChild::Traf(traf) = &mut parsed_moof_children[*mc_idx] {
            if let TrafChild::Trun(trun) = &mut traf.children[*tc_idx] {
                trun.new_mdat_rel_offset = new_mdat_payload.len();
                for sample in &trun.samples {
                    new_mdat_payload.extend_from_slice(&sample.new_payload);
                }
            }
        }
    }

    let new_moof_offset = leading_bytes.len();

    struct TrunOffsetPatch {
        data_offset_byte_pos_in_moof: usize,
        trun_mdat_rel_offset: usize,
        base_offset: usize,
    }
    struct TfhdOffsetPatch {
        base_data_offset_byte_pos_in_moof: usize,
        new_base_data_offset: u64,
    }

    let mut moof_body = Vec::new();
    let mut trun_patches: Vec<TrunOffsetPatch> = Vec::new();
    let mut tfhd_patches: Vec<TfhdOffsetPatch> = Vec::new();

    for mc in &parsed_moof_children {
        match mc {
            MoofChild::Other(raw) => {
                moof_body.extend_from_slice(raw);
            }
            MoofChild::Traf(traf) => {
                let traf_start_in_moof = 8 + moof_body.len();
                let mut traf_body = Vec::new();

                let first_trun_rel = traf
                    .truns()
                    .next()
                    .map(|t| t.new_mdat_rel_offset)
                    .unwrap_or(0);
                let orig_bdo = traf.tfhd().and_then(|t| t.base_data_offset);
                let bdo_points_to_mdat = orig_bdo.is_some_and(|b| b >= orig_mdat_offset as u64);

                for tc in &traf.children {
                    match tc {
                        TrafChild::Other(raw) => {
                            traf_body.extend_from_slice(raw);
                        }
                        TrafChild::Tfhd(tfhd) => {
                            let tfhd_start_in_moof = traf_start_in_moof + 8 + traf_body.len();
                            let tfhd_bytes = tfhd.serialize_box();
                            if tfhd.base_data_offset.is_some() {
                                tfhd_patches.push(TfhdOffsetPatch {
                                    base_data_offset_byte_pos_in_moof: tfhd_start_in_moof + 16,
                                    new_base_data_offset: if bdo_points_to_mdat {
                                        first_trun_rel as u64
                                    } else {
                                        new_moof_offset as u64
                                    },
                                });
                            }
                            traf_body.extend_from_slice(&tfhd_bytes);
                        }
                        TrafChild::Trun(trun) => {
                            let trun_start_in_moof = traf_start_in_moof + 8 + traf_body.len();
                            let (trun_bytes, data_off_pos) = trun.serialize_box();
                            if let Some(rel_pos) = data_off_pos {
                                trun_patches.push(TrunOffsetPatch {
                                    data_offset_byte_pos_in_moof: trun_start_in_moof + rel_pos,
                                    trun_mdat_rel_offset: trun.new_mdat_rel_offset,
                                    base_offset: if bdo_points_to_mdat {
                                        usize::MAX
                                    } else {
                                        new_moof_offset
                                    },
                                });
                            }
                            traf_body.extend_from_slice(&trun_bytes);
                        }
                    }
                }

                let traf_size = (8 + traf_body.len()) as u32;
                moof_body.extend_from_slice(&traf_size.to_be_bytes());
                moof_body.extend_from_slice(b"traf");
                moof_body.extend_from_slice(&traf_body);
            }
        }
    }

    let new_moof_size = 8 + moof_body.len();
    let mut new_moof_bytes = Vec::with_capacity(new_moof_size);
    new_moof_bytes.extend_from_slice(&(new_moof_size as u32).to_be_bytes());
    new_moof_bytes.extend_from_slice(b"moof");
    new_moof_bytes.extend_from_slice(&moof_body);

    let new_mdat_payload_offset = new_moof_offset + new_moof_size + between_bytes.len() + 8;

    for patch in tfhd_patches {
        let final_bdo = if patch.new_base_data_offset != new_moof_offset as u64
            && patch.new_base_data_offset < new_mdat_payload_offset as u64
        {
            new_mdat_payload_offset as u64 + patch.new_base_data_offset
        } else {
            patch.new_base_data_offset
        };
        let pos = patch.base_data_offset_byte_pos_in_moof;
        new_moof_bytes[pos..pos + 8].copy_from_slice(&final_bdo.to_be_bytes());
    }

    for patch in trun_patches {
        let abs_sample_offset = new_mdat_payload_offset + patch.trun_mdat_rel_offset;
        let base = if patch.base_offset == usize::MAX {
            abs_sample_offset
        } else {
            patch.base_offset
        };
        let new_data_offset = (abs_sample_offset as i64 - base as i64) as i32;
        let pos = patch.data_offset_byte_pos_in_moof;
        new_moof_bytes[pos..pos + 4].copy_from_slice(&new_data_offset.to_be_bytes());
    }

    let new_mdat_size = (8 + new_mdat_payload.len()) as u32;
    let mut out = Vec::with_capacity(
        leading_bytes.len()
            + new_moof_bytes.len()
            + between_bytes.len()
            + 8
            + new_mdat_payload.len()
            + trailing_bytes.len(),
    );
    out.extend_from_slice(leading_bytes);
    out.extend_from_slice(&new_moof_bytes);
    out.extend_from_slice(between_bytes);
    out.extend_from_slice(&new_mdat_size.to_be_bytes());
    out.extend_from_slice(b"mdat");
    out.extend_from_slice(&new_mdat_payload);
    out.extend_from_slice(trailing_bytes);
    out
}

/// Extracts all AAC access units for the audio track identified in `init_bytes`
/// from a single fMP4 fragment (`moof` + `mdat`), computing fragment-relative PTS in ms.
///
/// Uses a zero-copy validation pass over non-audio tracks and enforces strict container uniqueness
/// (at most one `moof`/`mdat`, unique `tfhd` per `traf`, unique `track_id` across `traf`s,
/// disjoint `mdat` sample extents, and no undeclared `track_id`s).
pub fn extract_fragment_audio_units_with_report(
    init_bytes: &[u8],
    fragment_bytes: &[u8],
) -> Result<FragmentAudioReport, BmffError> {
    let init_info = parse_init_tracks(init_bytes);
    let timescale = if init_info.audio_timescale > 0 {
        init_info.audio_timescale as u64
    } else {
        48000
    };

    let boxes = parse_sequential(fragment_bytes)?;
    let mut moof_opt: Option<&BmffBox<'_>> = None;
    let mut mdat_opt: Option<&BmffBox<'_>> = None;
    for b in &boxes {
        if b.fourcc() == FourCc::MOOF {
            if moof_opt.is_some() {
                return Err(BmffError::MalformedFragment(
                    "Multiple 'moof' boxes in single fragment".into(),
                ));
            }
            moof_opt = Some(b);
        } else if b.fourcc() == FourCc::MDAT {
            if mdat_opt.is_some() {
                return Err(BmffError::MalformedFragment(
                    "Multiple 'mdat' boxes in single fragment".into(),
                ));
            }
            mdat_opt = Some(b);
        }
    }

    let (Some(moof), Some(mdat)) = (moof_opt, mdat_opt) else {
        return Ok(FragmentAudioReport::default());
    };
    if init_info.audio_track_id.is_none() && init_info.video_track_id.is_none() {
        return Ok(FragmentAudioReport::default());
    }

    let mdat_payload_start = mdat
        .header
        .offset
        .checked_add(mdat.header.header_size)
        .ok_or(BmffError::IntegerOverflow)?;
    let mdat_total =
        usize::try_from(mdat.header.total_size).map_err(|_| BmffError::IntegerOverflow)?;
    let mdat_end = mdat
        .header
        .offset
        .checked_add(mdat_total)
        .ok_or(BmffError::IntegerOverflow)?;
    if mdat_end > fragment_bytes.len() || mdat_payload_start > mdat_end {
        return Err(BmffError::MalformedFragment(
            "Out-of-bounds 'mdat' box in fragment".into(),
        ));
    }

    let mut budget = FragmentParseBudget::new(fragment_bytes.len(), mdat_payload_start, mdat_end);
    let mut seen_track_ids: Vec<u32> = Vec::new();
    let mut fallback_sample_offset = mdat_payload_start;
    let mut audio_sample_metas: Vec<TrunSampleMeta> = Vec::new();

    for child in parse_sequential(moof.data)? {
        if child.fourcc() != FourCc::TRAF {
            continue;
        }
        let traf_children = parse_sequential(child.data)?;
        let mut tfhd_opt: Option<TfhdParsed> = None;
        for tc in &traf_children {
            if tc.fourcc() == FourCc::TFHD {
                if tfhd_opt.is_some() {
                    return Err(BmffError::MalformedFragment(
                        "Multiple 'tfhd' boxes inside single 'traf'".into(),
                    ));
                }
                tfhd_opt = Some(TfhdParsed::parse(tc.data).ok_or_else(|| {
                    BmffError::MalformedFragment("Malformed 'tfhd' box in 'traf'".into())
                })?);
            }
        }
        let tfhd = tfhd_opt
            .ok_or_else(|| BmffError::MalformedFragment("Missing 'tfhd' box in 'traf'".into()))?;

        if seen_track_ids.contains(&tfhd.track_id) {
            return Err(BmffError::MalformedFragment(format!(
                "Duplicate 'traf' box for track_id {}",
                tfhd.track_id
            )));
        }
        if Some(tfhd.track_id) != init_info.audio_track_id
            && Some(tfhd.track_id) != init_info.video_track_id
        {
            return Err(BmffError::MalformedFragment(format!(
                "Undeclared 'traf' track_id {} in fragment",
                tfhd.track_id
            )));
        }
        seen_track_ids.push(tfhd.track_id);

        let is_audio_traf = init_info.audio_track_id == Some(tfhd.track_id);
        for tc in &traf_children {
            if tc.fourcc() == FourCc::TRUN {
                let (_, metas, next_off) = TrunParsed::parse_sample_metas(
                    tc.data,
                    Some(&tfhd),
                    moof.header.offset,
                    fallback_sample_offset,
                    fragment_bytes.len(),
                    &mut budget,
                )
                .ok_or_else(|| {
                    BmffError::MalformedFragment("Malformed 'trun' box in 'traf'".into())
                })?;
                fallback_sample_offset = next_off;
                if is_audio_traf {
                    audio_sample_metas.extend(metas);
                }
            }
        }
    }

    budget.validate_non_overlapping()?;

    if init_info.audio_track_id.is_none() {
        return Ok(FragmentAudioReport::default());
    }

    let mut units = Vec::new();
    let mut current_time_units = 0u64;
    let mut has_zero_byte_timed_sample = false;

    for sample in audio_sample_metas {
        let scaled_time = current_time_units
            .checked_mul(1000)
            .ok_or(BmffError::IntegerOverflow)?;
        let pts_ms = scaled_time / timescale;
        current_time_units = current_time_units
            .checked_add(sample.resolved_duration as u64)
            .ok_or(BmffError::IntegerOverflow)?;
        if sample.resolved_size == 0 {
            if sample.resolved_duration > 0 {
                has_zero_byte_timed_sample = true;
            }
        } else {
            let end = sample.orig_offset + sample.resolved_size;
            units.push(FragmentAudioUnit {
                pts_ms,
                data: fragment_bytes[sample.orig_offset..end].to_vec(),
            });
        }
    }

    let total_scaled = current_time_units
        .checked_mul(1000)
        .ok_or(BmffError::IntegerOverflow)?;
    let total_duration_ms = total_scaled / timescale;

    Ok(FragmentAudioReport {
        units,
        total_duration_ms,
        has_zero_byte_timed_sample,
    })
}

/// Extracts all AAC access units for the audio track identified in `init_bytes`
/// from a single fMP4 fragment (`moof` + `mdat`), computing fragment-relative PTS in ms.
///
/// Returns `Ok(Vec::new())` if `init_bytes` does not declare an audio track or `fragment_bytes`
/// contains no matching audio `traf`. Returns `Err(BmffError)` on malformed BMFF or timestamp overflow.
pub fn extract_fragment_audio_units(
    init_bytes: &[u8],
    fragment_bytes: &[u8],
) -> Result<Vec<FragmentAudioUnit>, BmffError> {
    extract_fragment_audio_units_with_report(init_bytes, fragment_bytes).map(|r| r.units)
}

/// Preserves the original audio `traf` and bit-exact AAC sample payloads from `orig_fragment`
/// when splicing a video-only `reencoded_video_fragment`.
///
/// Also aligns the re-encoded video `traf` `track_id` with `init_bytes` so `moov` track references
/// stay valid across single-track `AVAssetWriter` re-encoding.
pub fn merge_reencoded_video_preserve_audio(
    init_bytes: &[u8],
    orig_fragment: &[u8],
    reencoded_video_fragment: &[u8],
) -> Result<Vec<u8>, BmffError> {
    let init_info = parse_init_tracks(init_bytes);

    let re_boxes = parse_sequential(reencoded_video_fragment)?;
    let re_moof = re_boxes
        .iter()
        .find(|b| b.fourcc() == FourCc::MOOF)
        .ok_or_else(|| {
            BmffError::MalformedFragment("Missing 'moof' box in re-encoded video fragment".into())
        })?;
    let re_mdat = re_boxes
        .iter()
        .find(|b| b.fourcc() == FourCc::MDAT)
        .ok_or_else(|| {
            BmffError::MalformedFragment("Missing 'mdat' box in re-encoded video fragment".into())
        })?;

    let re_mdat_payload_start = re_mdat
        .header
        .offset
        .checked_add(re_mdat.header.header_size)
        .ok_or(BmffError::IntegerOverflow)?;
    let mut re_moof_children =
        parse_moof_children(re_moof, re_mdat_payload_start, reencoded_video_fragment)?;

    // Ensure the re-encoded video traf uses the original video track_id from moov.
    let re_traf_count = re_moof_children
        .iter()
        .filter(|c| matches!(c, MoofChild::Traf(_)))
        .count();
    if let Some(video_tid) = init_info.video_track_id {
        for mc in &mut re_moof_children {
            if let MoofChild::Traf(traf) = mc {
                let is_audio_traf = re_traf_count > 1
                    && init_info
                        .audio_track_id
                        .is_some_and(|aid| traf.tfhd().is_some_and(|h| h.track_id == aid));
                if !is_audio_traf {
                    if let Some(tfhd) = traf.tfhd_mut() {
                        tfhd.track_id = video_tid;
                    }
                    break;
                }
            }
        }
    }

    // Check if orig_fragment has an audio traf to preserve.
    if let Some(audio_tid) = init_info.audio_track_id {
        let already_has_audio = re_moof_children.iter().any(|c| match c {
            MoofChild::Traf(t) => t.tfhd().is_some_and(|h| h.track_id == audio_tid),
            _ => false,
        });

        if !already_has_audio {
            if let Ok(orig_boxes) = parse_sequential(orig_fragment) {
                if let (Some(orig_moof), Some(orig_mdat)) = (
                    orig_boxes.iter().find(|b| b.fourcc() == FourCc::MOOF),
                    orig_boxes.iter().find(|b| b.fourcc() == FourCc::MDAT),
                ) {
                    let orig_mdat_payload_start = orig_mdat
                        .header
                        .offset
                        .checked_add(orig_mdat.header.header_size)
                        .ok_or(BmffError::IntegerOverflow)?;
                    if let Ok(mut orig_moof_children) =
                        parse_moof_children(orig_moof, orig_mdat_payload_start, orig_fragment)
                    {
                        if let Some(audio_idx) =
                            find_audio_traf_index(&orig_moof_children, Some(audio_tid))
                        {
                            let audio_child = orig_moof_children.remove(audio_idx);
                            if let MoofChild::Traf(mut audio_traf) = audio_child {
                                // Normalize base_data_offset to moof-relative and ensure data_offset is explicit.
                                if let Some(tfhd) = audio_traf.tfhd_mut() {
                                    tfhd.base_data_offset = None;
                                    tfhd.flags &= !0x000001;
                                    tfhd.flags |= 0x020000;
                                }
                                for tc in &mut audio_traf.children {
                                    if let TrafChild::Trun(trun) = tc {
                                        trun.flags |= 0x000001;
                                    }
                                }
                                re_moof_children.push(MoofChild::Traf(audio_traf));
                            }
                        }
                    }
                }
            }
        }
    }

    // Normalize video traf offsets and strip any leading styp before rebuilding clean moof + mdat.
    for mc in &mut re_moof_children {
        if let MoofChild::Traf(traf) = mc {
            if let Some(tfhd) = traf.tfhd_mut() {
                tfhd.base_data_offset = None;
                tfhd.flags &= !0x000001;
                tfhd.flags |= 0x020000;
            }
            for tc in &mut traf.children {
                if let TrafChild::Trun(trun) = tc {
                    trun.flags |= 0x000001;
                }
            }
        }
    }

    Ok(rebuild_fragment_moof_mdat(
        &[],
        &[],
        &[],
        re_mdat.header.offset,
        re_moof_children,
        false,
    ))
}
