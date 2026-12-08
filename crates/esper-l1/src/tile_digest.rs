//! Video tile digest calculation and accumulation per docs/format/cddl/esper-v1.cddl.
//!
//! Divides each video frame into an 8x8 spatial grid (64 tiles), each containing
//! 4x4 luma cells, 2x2 Cb chroma cells, and 2x2 Cr chroma cells.
//! Computes integer arithmetic mean over all frames in the segment, quantized to 6 bits (`mean >> 2`).
//! Each tile digest is 24 bytes: 16 Y bytes || 4 Cb bytes || 4 Cr bytes.

use crate::error::TileDigestError;
use std::borrow::Borrow;

pub const GRID_ROWS: usize = 8;
pub const GRID_COLS: usize = 8;
pub const NUM_TILES: usize = 64;
pub const TILE_DIGEST_LEN: usize = 24;

pub const LUMA_CELL_ROWS: usize = 4;
pub const LUMA_CELL_COLS: usize = 4;
pub const LUMA_CELLS_PER_TILE: usize = 16;

pub const CHROMA_CELL_ROWS: usize = 2;
pub const CHROMA_CELL_COLS: usize = 2;
pub const CHROMA_CELLS_PER_TILE: usize = 4;

/// Represents a single planar 4:2:0 YUV video frame.
#[derive(Clone, Copy, Debug)]
pub struct Yuv420PlanarFrame<'a> {
    pub y: &'a [u8],
    pub cb: &'a [u8],
    pub cr: &'a [u8],
    pub y_stride: usize,
    pub cb_stride: usize,
    pub cr_stride: usize,
}

impl<'a> Yuv420PlanarFrame<'a> {
    /// Creates a planar frame where planes are contiguous with natural strides.
    pub fn new_contiguous(
        width: u32,
        height: u32,
        y: &'a [u8],
        cb: &'a [u8],
        cr: &'a [u8],
    ) -> Result<Self, TileDigestError> {
        let frame = Self {
            y,
            cb,
            cr,
            y_stride: width as usize,
            cb_stride: (width / 2) as usize,
            cr_stride: (width / 2) as usize,
        };
        frame.validate(width, height)?;
        Ok(frame)
    }

    /// Validates that buffer lengths are sufficient for the given dimensions and strides.
    pub fn validate(&self, width: u32, height: u32) -> Result<(), TileDigestError> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(TileDigestError::InvalidDimensions { width, height });
        }

        let width_usize = usize::try_from(width)
            .map_err(|_| TileDigestError::InvalidDimensions { width, height })?;
        let height_usize = usize::try_from(height)
            .map_err(|_| TileDigestError::InvalidDimensions { width, height })?;

        if self.y_stride < width_usize {
            return Err(TileDigestError::StrideOverflow {
                plane: "Y",
                stride: self.y_stride,
                height,
            });
        }
        let min_y_len = (height_usize - 1)
            .checked_mul(self.y_stride)
            .and_then(|v| v.checked_add(width_usize))
            .ok_or(TileDigestError::StrideOverflow {
                plane: "Y",
                stride: self.y_stride,
                height,
            })?;
        if self.y.len() < min_y_len {
            return Err(TileDigestError::BufferTooSmall {
                plane: "Y",
                expected: min_y_len,
                actual: self.y.len(),
            });
        }

        let chroma_w = width_usize / 2;
        let chroma_h = height_usize / 2;

        if self.cb_stride < chroma_w {
            return Err(TileDigestError::StrideOverflow {
                plane: "Cb",
                stride: self.cb_stride,
                height,
            });
        }
        let min_cb_len = (chroma_h - 1)
            .checked_mul(self.cb_stride)
            .and_then(|v| v.checked_add(chroma_w))
            .ok_or(TileDigestError::StrideOverflow {
                plane: "Cb",
                stride: self.cb_stride,
                height,
            })?;
        if self.cb.len() < min_cb_len {
            return Err(TileDigestError::BufferTooSmall {
                plane: "Cb",
                expected: min_cb_len,
                actual: self.cb.len(),
            });
        }

        if self.cr_stride < chroma_w {
            return Err(TileDigestError::StrideOverflow {
                plane: "Cr",
                stride: self.cr_stride,
                height,
            });
        }
        let min_cr_len = (chroma_h - 1)
            .checked_mul(self.cr_stride)
            .and_then(|v| v.checked_add(chroma_w))
            .ok_or(TileDigestError::StrideOverflow {
                plane: "Cr",
                stride: self.cr_stride,
                height,
            })?;
        if self.cr.len() < min_cr_len {
            return Err(TileDigestError::BufferTooSmall {
                plane: "Cr",
                expected: min_cr_len,
                actual: self.cr.len(),
            });
        }

        Ok(())
    }
}

/// Precomputed rectangle for a cell in pixel coordinates: [x0, x1) x [y0, y1).
#[derive(Clone, Copy, Debug)]
struct Rect {
    x0: usize,
    x1: usize,
    y0: usize,
    y1: usize,
}

impl Rect {
    #[inline(always)]
    fn pixel_count(&self) -> usize {
        (self.x1 - self.x0) * (self.y1 - self.y0)
    }
}

/// Accumulator for video tile digests across multiple frames in a 1-second segment.
#[derive(Clone, Debug)]
pub struct VideoTileAccumulator {
    width: u32,
    height: u32,
    frame_count: usize,
    luma_rects: Box<[[Rect; LUMA_CELLS_PER_TILE]; NUM_TILES]>,
    chroma_rects: Box<[[Rect; CHROMA_CELLS_PER_TILE]; NUM_TILES]>,
    luma_sums: Box<[[u64; LUMA_CELLS_PER_TILE]; NUM_TILES]>,
    cb_sums: Box<[[u64; CHROMA_CELLS_PER_TILE]; NUM_TILES]>,
    cr_sums: Box<[[u64; CHROMA_CELLS_PER_TILE]; NUM_TILES]>,
}

impl VideoTileAccumulator {
    /// Creates a new accumulator for video of size `width` x `height`.
    pub fn new(width: u32, height: u32) -> Result<Self, TileDigestError> {
        if width == 0 || height == 0 || !width.is_multiple_of(2) || !height.is_multiple_of(2) {
            return Err(TileDigestError::InvalidDimensions { width, height });
        }

        let chroma_w = width / 2;
        let chroma_h = height / 2;

        let zero_rect = Rect {
            x0: 0,
            x1: 0,
            y0: 0,
            y1: 0,
        };
        let mut luma_rects: Box<[[Rect; LUMA_CELLS_PER_TILE]; NUM_TILES]> =
            vec![[zero_rect; LUMA_CELLS_PER_TILE]; NUM_TILES]
                .into_boxed_slice()
                .try_into()
                .map_err(|_| TileDigestError::InvalidDimensions { width, height })?;
        let mut chroma_rects: Box<[[Rect; CHROMA_CELLS_PER_TILE]; NUM_TILES]> =
            vec![[zero_rect; CHROMA_CELLS_PER_TILE]; NUM_TILES]
                .into_boxed_slice()
                .try_into()
                .map_err(|_| TileDigestError::InvalidDimensions { width, height })?;
        let luma_sums: Box<[[u64; LUMA_CELLS_PER_TILE]; NUM_TILES]> =
            vec![[0u64; LUMA_CELLS_PER_TILE]; NUM_TILES]
                .into_boxed_slice()
                .try_into()
                .map_err(|_| TileDigestError::InvalidDimensions { width, height })?;
        let cb_sums: Box<[[u64; CHROMA_CELLS_PER_TILE]; NUM_TILES]> =
            vec![[0u64; CHROMA_CELLS_PER_TILE]; NUM_TILES]
                .into_boxed_slice()
                .try_into()
                .map_err(|_| TileDigestError::InvalidDimensions { width, height })?;
        let cr_sums: Box<[[u64; CHROMA_CELLS_PER_TILE]; NUM_TILES]> =
            vec![[0u64; CHROMA_CELLS_PER_TILE]; NUM_TILES]
                .into_boxed_slice()
                .try_into()
                .map_err(|_| TileDigestError::InvalidDimensions { width, height })?;

        for r in 0..GRID_ROWS {
            for c in 0..GRID_COLS {
                let tile_idx = r * GRID_COLS + c;

                // Luma tile bounds: [floor(c*W/8), floor((c+1)*W/8))
                let tx0 = ((c as u64 * width as u64) / 8) as usize;
                let tx1 = (((c + 1) as u64 * width as u64) / 8) as usize;
                let ty0 = ((r as u64 * height as u64) / 8) as usize;
                let ty1 = (((r + 1) as u64 * height as u64) / 8) as usize;
                let tile_w = tx1 - tx0;
                let tile_h = ty1 - ty0;

                // 4x4 luma cells
                for cr in 0..LUMA_CELL_ROWS {
                    for cc in 0..LUMA_CELL_COLS {
                        let cell_idx = cr * LUMA_CELL_COLS + cc;
                        let cx0 = tx0 + ((cc as u64 * tile_w as u64) / 4) as usize;
                        let cx1 = tx0 + (((cc + 1) as u64 * tile_w as u64) / 4) as usize;
                        let cy0 = ty0 + ((cr as u64 * tile_h as u64) / 4) as usize;
                        let cy1 = ty0 + (((cr + 1) as u64 * tile_h as u64) / 4) as usize;

                        luma_rects[tile_idx][cell_idx] = Rect {
                            x0: cx0,
                            x1: cx1,
                            y0: cy0,
                            y1: cy1,
                        };
                    }
                }

                // Chroma tile bounds on (W/2 x H/2): [floor(c*(W/2)/8), floor((c+1)*(W/2)/8))
                let ctx0 = ((c as u64 * chroma_w as u64) / 8) as usize;
                let ctx1 = (((c + 1) as u64 * chroma_w as u64) / 8) as usize;
                let cty0 = ((r as u64 * chroma_h as u64) / 8) as usize;
                let cty1 = (((r + 1) as u64 * chroma_h as u64) / 8) as usize;
                let ctile_w = ctx1 - ctx0;
                let ctile_h = cty1 - cty0;

                // 2x2 chroma cells
                for cr in 0..CHROMA_CELL_ROWS {
                    for cc in 0..CHROMA_CELL_COLS {
                        let cell_idx = cr * CHROMA_CELL_COLS + cc;
                        let cx0 = ctx0 + ((cc as u64 * ctile_w as u64) / 2) as usize;
                        let cx1 = ctx0 + (((cc + 1) as u64 * ctile_w as u64) / 2) as usize;
                        let cy0 = cty0 + ((cr as u64 * ctile_h as u64) / 2) as usize;
                        let cy1 = cty0 + (((cr + 1) as u64 * ctile_h as u64) / 2) as usize;

                        chroma_rects[tile_idx][cell_idx] = Rect {
                            x0: cx0,
                            x1: cx1,
                            y0: cy0,
                            y1: cy1,
                        };
                    }
                }
            }
        }

        Ok(Self {
            width,
            height,
            frame_count: 0,
            luma_rects,
            chroma_rects,
            luma_sums,
            cb_sums,
            cr_sums,
        })
    }

    /// Adds a frame to the accumulator.
    pub fn add_frame(&mut self, frame: &Yuv420PlanarFrame<'_>) -> Result<(), TileDigestError> {
        frame.validate(self.width, self.height)?;

        // Sum luma cells
        for tile_idx in 0..NUM_TILES {
            for cell_idx in 0..LUMA_CELLS_PER_TILE {
                let rect = self.luma_rects[tile_idx][cell_idx];
                let mut sum = 0u64;
                for y in rect.y0..rect.y1 {
                    let row_start = y * frame.y_stride + rect.x0;
                    let row_end = y * frame.y_stride + rect.x1;
                    for &p in &frame.y[row_start..row_end] {
                        sum += p as u64;
                    }
                }
                self.luma_sums[tile_idx][cell_idx] += sum;
            }
        }

        // Sum Cb and Cr cells
        for tile_idx in 0..NUM_TILES {
            for cell_idx in 0..CHROMA_CELLS_PER_TILE {
                let rect = self.chroma_rects[tile_idx][cell_idx];

                let mut cb_sum = 0u64;
                for y in rect.y0..rect.y1 {
                    let row_start = y * frame.cb_stride + rect.x0;
                    let row_end = y * frame.cb_stride + rect.x1;
                    for &p in &frame.cb[row_start..row_end] {
                        cb_sum += p as u64;
                    }
                }
                self.cb_sums[tile_idx][cell_idx] += cb_sum;

                let mut cr_sum = 0u64;
                for y in rect.y0..rect.y1 {
                    let row_start = y * frame.cr_stride + rect.x0;
                    let row_end = y * frame.cr_stride + rect.x1;
                    for &p in &frame.cr[row_start..row_end] {
                        cr_sum += p as u64;
                    }
                }
                self.cr_sums[tile_idx][cell_idx] += cr_sum;
            }
        }

        self.frame_count += 1;
        Ok(())
    }

    /// Number of frames accumulated so far.
    pub fn frame_count(&self) -> usize {
        self.frame_count
    }

    /// Finalizes the accumulation and produces the 64 tile digests.
    pub fn finish(self) -> Result<[[u8; TILE_DIGEST_LEN]; NUM_TILES], TileDigestError> {
        if self.frame_count == 0 {
            return Err(TileDigestError::EmptyFrames);
        }

        let mut digests = [[0u8; TILE_DIGEST_LEN]; NUM_TILES];

        for (tile_idx, digest) in digests.iter_mut().enumerate() {
            // 16 luma cells -> bytes 0..16
            for (cell_idx, d_byte) in digest[..LUMA_CELLS_PER_TILE].iter_mut().enumerate() {
                let rect = self.luma_rects[tile_idx][cell_idx];
                let total_pixels = rect.pixel_count() * self.frame_count;
                let mean = if total_pixels > 0 {
                    self.luma_sums[tile_idx][cell_idx] / (total_pixels as u64)
                } else {
                    0
                };
                *d_byte = (mean >> 2) as u8;
            }

            // 4 Cb cells -> bytes 16..20
            for (cell_idx, d_byte) in digest[16..20].iter_mut().enumerate() {
                let rect = self.chroma_rects[tile_idx][cell_idx];
                let total_pixels = rect.pixel_count() * self.frame_count;
                let mean = if total_pixels > 0 {
                    self.cb_sums[tile_idx][cell_idx] / (total_pixels as u64)
                } else {
                    0
                };
                *d_byte = (mean >> 2) as u8;
            }

            // 4 Cr cells -> bytes 20..24
            for (cell_idx, d_byte) in digest[20..24].iter_mut().enumerate() {
                let rect = self.chroma_rects[tile_idx][cell_idx];
                let total_pixels = rect.pixel_count() * self.frame_count;
                let mean = if total_pixels > 0 {
                    self.cr_sums[tile_idx][cell_idx] / (total_pixels as u64)
                } else {
                    0
                };
                *d_byte = (mean >> 2) as u8;
            }
        }

        Ok(digests)
    }
}

/// Accumulates video tile digests for an iterable sequence of frames.
///
/// Divides each frame into 64 tiles (8x8 grid). Each tile has 16 luma cells, 4 Cb cells,
/// and 4 Cr cells. Computes the integer arithmetic mean per cell across all frames,
/// quantized to 6 bits (`mean >> 2`).
///
/// Returns 64 tile digests of 24 bytes each: `[[u8; 24]; 64]`.
pub fn accumulate_video_tile_digests<'a, I>(
    width: u32,
    height: u32,
    frames: I,
) -> Result<[[u8; TILE_DIGEST_LEN]; NUM_TILES], TileDigestError>
where
    I: IntoIterator,
    I::Item: Borrow<Yuv420PlanarFrame<'a>>,
{
    let mut accumulator = VideoTileAccumulator::new(width, height)?;
    for item in frames {
        accumulator.add_frame(item.borrow())?;
    }
    accumulator.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_color_single_frame() {
        let width = 64u32;
        let height = 64u32;
        let chroma_w = width / 2;
        let chroma_h = height / 2;

        let y_val = 128u8;
        let cb_val = 64u8;
        let cr_val = 192u8;

        let y = vec![y_val; (width * height) as usize];
        let cb = vec![cb_val; (chroma_w * chroma_h) as usize];
        let cr = vec![cr_val; (chroma_w * chroma_h) as usize];

        let frame = Yuv420PlanarFrame::new_contiguous(width, height, &y, &cb, &cr).unwrap();
        let digests = accumulate_video_tile_digests(width, height, [frame]).unwrap();

        // 128 >> 2 = 32
        // 64 >> 2 = 16
        // 192 >> 2 = 48
        let expected_y = y_val >> 2;
        let expected_cb = cb_val >> 2;
        let expected_cr = cr_val >> 2;

        for (k, digest) in digests.iter().enumerate() {
            for (j, &val) in digest[..16].iter().enumerate() {
                assert_eq!(
                    val, expected_y,
                    "Tile {k} luma cell {j} mismatch: got {val}, expected {expected_y}",
                );
            }
            for (j, &val) in digest[16..20].iter().enumerate() {
                assert_eq!(
                    val, expected_cb,
                    "Tile {k} Cb cell {j} mismatch: got {val}, expected {expected_cb}",
                );
            }
            for (j, &val) in digest[20..24].iter().enumerate() {
                assert_eq!(
                    val, expected_cr,
                    "Tile {k} Cr cell {j} mismatch: got {val}, expected {expected_cr}",
                );
            }
        }
    }

    #[test]
    fn test_multi_frame_averaging() {
        let width = 32u32;
        let height = 32u32;
        let chroma_w = width / 2;
        let chroma_h = height / 2;

        // Frame 1: all 100
        let y1 = vec![100u8; (width * height) as usize];
        let cb1 = vec![80u8; (chroma_w * chroma_h) as usize];
        let cr1 = vec![40u8; (chroma_w * chroma_h) as usize];
        let f1 = Yuv420PlanarFrame::new_contiguous(width, height, &y1, &cb1, &cr1).unwrap();

        // Frame 2: all 200
        let y2 = vec![200u8; (width * height) as usize];
        let cb2 = vec![120u8; (chroma_w * chroma_h) as usize];
        let cr2 = vec![60u8; (chroma_w * chroma_h) as usize];
        let f2 = Yuv420PlanarFrame::new_contiguous(width, height, &y2, &cb2, &cr2).unwrap();

        // Mean Y: (100 + 200) / 2 = 150 -> 150 >> 2 = 37
        // Mean Cb: (80 + 120) / 2 = 100 -> 100 >> 2 = 25
        // Mean Cr: (40 + 60) / 2 = 50 -> 50 >> 2 = 12
        let digests = accumulate_video_tile_digests(width, height, &[f1, f2]).unwrap();

        assert_eq!(digests[0][0], 37);
        assert_eq!(digests[0][16], 25);
        assert_eq!(digests[0][20], 12);
    }

    #[test]
    fn test_1080p_dimension_partitioning() {
        // 1920x1080: 1080 is not a multiple of 16 or 32 (1080 / 8 = 135; 135 / 4 = 33 with rem 3)
        let width = 1920u32;
        let height = 1080u32;
        let chroma_w = width / 2;
        let chroma_h = height / 2;

        let y = vec![128u8; (width * height) as usize];
        let cb = vec![128u8; (chroma_w * chroma_h) as usize];
        let cr = vec![128u8; (chroma_w * chroma_h) as usize];

        let frame = Yuv420PlanarFrame::new_contiguous(width, height, &y, &cb, &cr).unwrap();
        let digests = accumulate_video_tile_digests(width, height, [frame]).unwrap();

        assert_eq!(digests.len(), 64);
        for digest in &digests {
            assert_eq!(digest[0], 128 >> 2);
            assert_eq!(digest[16], 128 >> 2);
            assert_eq!(digest[20], 128 >> 2);
        }
    }

    #[test]
    fn test_error_cases() {
        // Odd width or height
        assert!(VideoTileAccumulator::new(63, 64).is_err());
        assert!(VideoTileAccumulator::new(64, 63).is_err());
        assert!(VideoTileAccumulator::new(0, 64).is_err());

        // Empty frames
        let acc = VideoTileAccumulator::new(64, 64).unwrap();
        assert_eq!(acc.finish().unwrap_err(), TileDigestError::EmptyFrames);
    }

    #[test]
    fn test_accumulator_struct_size() {
        assert_eq!(
            std::mem::size_of::<VideoTileAccumulator>(),
            56,
            "VideoTileAccumulator must be 56 bytes on heap to protect cooperative task stack"
        );
    }

    #[test]
    fn test_validate_rejects_stride_overflow_without_panic() {
        let y = [0u8; 16];
        let cb = [0u8; 4];
        let cr = [0u8; 4];

        let bad_y = Yuv420PlanarFrame {
            y: &y,
            cb: &cb,
            cr: &cr,
            y_stride: usize::MAX,
            cb_stride: 2,
            cr_stride: 2,
        };
        assert_eq!(
            bad_y.validate(4, 4).unwrap_err(),
            TileDigestError::StrideOverflow {
                plane: "Y",
                stride: usize::MAX,
                height: 4,
            }
        );

        let bad_cb = Yuv420PlanarFrame {
            y: &y,
            cb: &cb,
            cr: &cr,
            y_stride: 4,
            cb_stride: usize::MAX,
            cr_stride: 2,
        };
        assert_eq!(
            bad_cb.validate(4, 4).unwrap_err(),
            TileDigestError::StrideOverflow {
                plane: "Cb",
                stride: usize::MAX,
                height: 4,
            }
        );

        let bad_cr = Yuv420PlanarFrame {
            y: &y,
            cb: &cb,
            cr: &cr,
            y_stride: 4,
            cb_stride: 2,
            cr_stride: usize::MAX,
        };
        assert_eq!(
            bad_cr.validate(4, 4).unwrap_err(),
            TileDigestError::StrideOverflow {
                plane: "Cr",
                stride: usize::MAX,
                height: 4,
            }
        );
    }
}
