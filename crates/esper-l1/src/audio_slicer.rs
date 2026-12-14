//! Audio slicing into 20 independent 50ms slices per docs/format/cddl/esper-v1.cddl.
//!
//! Slice m in {1..20} covers window [50*(m-1) .. 50*m) ms relative to segment start.
//! - AAC: concatenation of `len_be32 || access_unit_bytes` for units with PTS in the window.
//! - PCM / WAV: exact sample bytes in the window.
//! - Photo / silent: empty byte strings.

use crate::error::AudioSliceError;

pub const NUM_AUDIO_SLICES: usize = 20;
pub const SLICE_DURATION_MS: u64 = 50;
pub const NOMINAL_SEGMENT_DURATION_MS: u64 = 1000;

/// Represents an AAC access unit with its presentation timestamp (PTS) in milliseconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AacAccessUnit {
    /// Presentation timestamp in milliseconds relative to the start of the segment.
    pub pts_ms: u64,
    /// Raw bytes of the AAC access unit.
    pub data: Vec<u8>,
}

impl AacAccessUnit {
    pub fn new(pts_ms: u64, data: Vec<u8>) -> Self {
        Self { pts_ms, data }
    }
}

/// Slices AAC access units into 20 50ms slices.
///
/// Each slice `s in 0..19` covers `[50*s .. 50*(s+1))` ms, and the final slice `19` covers
/// `[950 .. infinity)` ms so slight encoder frame-boundary overshoots (e.g. ~1002 ms in
/// 48 kHz `AVAssetWriter` segments) are bound into Leaf 85 instead of dropped unauthenticated.
/// Access units falling into slice `s` are encoded as:
/// `uint32_be(len) || access_unit_bytes`
/// concatenated in the order provided.
pub fn slice_aac<'a, I>(units: I) -> [Vec<u8>; NUM_AUDIO_SLICES]
where
    I: IntoIterator<Item = &'a AacAccessUnit>,
{
    let mut slices: [Vec<u8>; NUM_AUDIO_SLICES] = Default::default();

    for unit in units {
        let slice_idx = ((unit.pts_ms / SLICE_DURATION_MS) as usize).min(NUM_AUDIO_SLICES - 1);
        let len_be = (unit.data.len() as u32).to_be_bytes();
        slices[slice_idx].extend_from_slice(&len_be);
        slices[slice_idx].extend_from_slice(&unit.data);
    }

    slices
}

fn checked_sample_byte_range(
    sample_start: u64,
    sample_end: u64,
    bytes_per_frame: usize,
) -> Result<(usize, usize), AudioSliceError> {
    let byte_start = usize::try_from(sample_start)
        .ok()
        .and_then(|s| s.checked_mul(bytes_per_frame))
        .ok_or_else(|| {
            AudioSliceError::InvalidParameters("Audio slice byte_start overflow".into())
        })?;
    let byte_end = usize::try_from(sample_end)
        .ok()
        .and_then(|s| s.checked_mul(bytes_per_frame))
        .ok_or_else(|| {
            AudioSliceError::InvalidParameters("Audio slice byte_end overflow".into())
        })?;
    Ok((byte_start, byte_end))
}

/// Slices raw PCM audio bytes into 20 50ms slices.
///
/// Sample start and end indices are calculated using exact arithmetic:
/// `sample_index = (time_ms * sample_rate) / 1000`.
///
/// Works with any standard sample rate (e.g., 44.1 kHz, 48 kHz).
pub fn slice_pcm(
    pcm_bytes: &[u8],
    sample_rate: u32,
    channels: u16,
    bytes_per_sample: u16,
) -> Result<[Vec<u8>; NUM_AUDIO_SLICES], AudioSliceError> {
    if sample_rate == 0 || channels == 0 || bytes_per_sample == 0 {
        return Err(AudioSliceError::InvalidParameters(
            "sample_rate, channels, and bytes_per_sample must be > 0".into(),
        ));
    }

    let bytes_per_frame = usize::from(channels)
        .checked_mul(usize::from(bytes_per_sample))
        .ok_or_else(|| AudioSliceError::InvalidParameters("Frame size overflow".into()))?;

    if !pcm_bytes.len().is_multiple_of(bytes_per_frame) {
        return Err(AudioSliceError::BufferMisaligned);
    }

    let mut slices: [Vec<u8>; NUM_AUDIO_SLICES] = Default::default();

    for (s, slice) in slices.iter_mut().enumerate() {
        let t0_ms = (s as u64)
            .checked_mul(SLICE_DURATION_MS)
            .ok_or_else(|| AudioSliceError::InvalidParameters("Slice time overflow".into()))?;
        let t1_ms = (s as u64)
            .checked_add(1)
            .and_then(|n| n.checked_mul(SLICE_DURATION_MS))
            .ok_or_else(|| AudioSliceError::InvalidParameters("Slice time overflow".into()))?;

        let sample_start = t0_ms
            .checked_mul(u64::from(sample_rate))
            .ok_or_else(|| AudioSliceError::InvalidParameters("Sample index overflow".into()))?
            / 1000;
        let sample_end = t1_ms
            .checked_mul(u64::from(sample_rate))
            .ok_or_else(|| AudioSliceError::InvalidParameters("Sample index overflow".into()))?
            / 1000;

        let (byte_start, byte_end) =
            checked_sample_byte_range(sample_start, sample_end, bytes_per_frame)?;

        if byte_start < pcm_bytes.len() {
            let actual_end = byte_end.min(pcm_bytes.len());
            if let Some(sub) = pcm_bytes.get(byte_start..actual_end) {
                *slice = sub.to_vec();
            }
        }
    }

    Ok(slices)
}

/// Returns 20 empty audio slices (e.g. for photo mode or segments without audio).
pub fn empty_audio_slices() -> [Vec<u8>; NUM_AUDIO_SLICES] {
    Default::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slice_aac() {
        let u1 = AacAccessUnit::new(0, vec![1, 2, 3]);
        let u2 = AacAccessUnit::new(49, vec![4, 5]);
        let u3 = AacAccessUnit::new(50, vec![6]);
        let u4 = AacAccessUnit::new(950, vec![7, 8, 9, 10]);
        let u_overshoot = AacAccessUnit::new(1000, vec![99]); // slight GOP overshoot binds into final slice 19

        let units = vec![u1, u2, u3, u4, u_overshoot];
        let slices = slice_aac(&units);

        // Slice 0: [0..50) ms -> u1 and u2
        let mut expected_s0 = Vec::new();
        expected_s0.extend_from_slice(&(3u32).to_be_bytes());
        expected_s0.extend_from_slice(&[1, 2, 3]);
        expected_s0.extend_from_slice(&(2u32).to_be_bytes());
        expected_s0.extend_from_slice(&[4, 5]);
        assert_eq!(slices[0], expected_s0);

        // Slice 1: [50..100) ms -> u3
        let mut expected_s1 = Vec::new();
        expected_s1.extend_from_slice(&(1u32).to_be_bytes());
        expected_s1.extend_from_slice(&[6]);
        assert_eq!(slices[1], expected_s1);

        // Slices 2..18 should be empty
        for (s, slice) in slices.iter().enumerate().take(19).skip(2) {
            assert!(slice.is_empty(), "Slice {s} should be empty");
        }

        // Slice 19: [950..inf) ms -> u4 followed by u_overshoot
        let mut expected_s19 = Vec::new();
        expected_s19.extend_from_slice(&(4u32).to_be_bytes());
        expected_s19.extend_from_slice(&[7, 8, 9, 10]);
        expected_s19.extend_from_slice(&(1u32).to_be_bytes());
        expected_s19.extend_from_slice(&[99]);
        assert_eq!(slices[19], expected_s19);
    }

    #[test]
    fn test_slice_pcm_48khz_stereo() {
        // 48 kHz, stereo (2 channels), 16-bit (2 bytes) = 4 bytes per sample frame
        // 1 second = 48000 frames * 4 = 192000 bytes
        // Each 50ms slice = 2400 frames * 4 = 9600 bytes
        let total_bytes = 48000 * 4;
        let pcm_data: Vec<u8> = (0..total_bytes).map(|i| (i % 256) as u8).collect();

        let slices = slice_pcm(&pcm_data, 48000, 2, 2).unwrap();
        assert_eq!(slices.len(), 20);

        for (s, slice) in slices.iter().enumerate() {
            assert_eq!(slice.len(), 9600, "Slice {s} length mismatch");
            assert_eq!(*slice, pcm_data[s * 9600..(s + 1) * 9600]);
        }
    }

    #[test]
    fn test_slice_pcm_44_1khz_mono() {
        // 44.1 kHz, mono (1 channel), 16-bit (2 bytes) = 2 bytes per sample frame
        // 1 second = 44100 frames * 2 = 88200 bytes
        // Each 50ms slice = 2205 frames * 2 = 4410 bytes
        let total_bytes = 44100 * 2;
        let pcm_data: Vec<u8> = (0..total_bytes).map(|i| (i % 256) as u8).collect();

        let slices = slice_pcm(&pcm_data, 44100, 1, 2).unwrap();
        assert_eq!(slices.len(), 20);

        for (s, slice) in slices.iter().enumerate() {
            assert_eq!(slice.len(), 4410, "Slice {s} length mismatch");
            assert_eq!(*slice, pcm_data[s * 4410..(s + 1) * 4410]);
        }
    }

    #[test]
    fn test_slice_pcm_truncated() {
        // 48 kHz stereo, but only 100ms of data (2 slices)
        let bytes_100ms = 4800 * 4; // 19200 bytes
        let pcm_data = vec![0x42u8; bytes_100ms];

        let slices = slice_pcm(&pcm_data, 48000, 2, 2).unwrap();
        assert_eq!(slices[0].len(), 9600);
        assert_eq!(slices[1].len(), 9600);
        for slice in slices.iter().skip(2) {
            assert!(slice.is_empty());
        }
    }

    #[test]
    fn test_slice_pcm_errors() {
        assert!(slice_pcm(&[0u8; 10], 0, 1, 2).is_err());
        assert!(slice_pcm(&[0u8; 10], 48000, 0, 2).is_err());
        // Misaligned buffer (frame size 4, but buffer length 5)
        assert_eq!(
            slice_pcm(&[0u8; 5], 48000, 2, 2).unwrap_err(),
            AudioSliceError::BufferMisaligned
        );
    }

    #[test]
    fn test_empty_audio_slices() {
        let slices = empty_audio_slices();
        assert_eq!(slices.len(), 20);
        for s in slices {
            assert!(s.is_empty());
        }
    }

    #[test]
    fn test_slice_pcm_checked_arithmetic_no_overflow_panic() {
        // Extreme valid u32/u16 parameters on an empty aligned buffer must not panic on overflow.
        let slices = slice_pcm(&[], u32::MAX, u16::MAX, u16::MAX).unwrap();
        assert_eq!(slices.len(), 20);

        // Direct checked range helper rejects overflow cleanly with typed error.
        assert!(matches!(
            checked_sample_byte_range(u64::MAX, u64::MAX, 4),
            Err(AudioSliceError::InvalidParameters(_))
        ));
        assert!(matches!(
            checked_sample_byte_range(0, 1024, usize::MAX),
            Err(AudioSliceError::InvalidParameters(_))
        ));
    }
}
