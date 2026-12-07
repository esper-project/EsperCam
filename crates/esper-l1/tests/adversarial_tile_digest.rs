use esper_l1::error::TileDigestError;
use esper_l1::tile_digest::{
    VideoTileAccumulator, Yuv420PlanarFrame, CHROMA_CELL_COLS, CHROMA_CELL_ROWS, GRID_COLS,
    GRID_ROWS, LUMA_CELL_COLS, LUMA_CELL_ROWS, NUM_TILES, TILE_DIGEST_LEN,
};
use std::thread;

/// --------------------------------------------------------------------------
/// 1. Struct Sizing and Layout Verification
/// --------------------------------------------------------------------------
#[test]
fn test_adversarial_struct_size_and_alignment() {
    let size = std::mem::size_of::<VideoTileAccumulator>();
    assert_eq!(
        size, 56,
        "VideoTileAccumulator must be EXACTLY 56 bytes (found {size} bytes). Larger struct will threaten Swift cooperative task stack!"
    );

    let opt_box_size = std::mem::size_of::<Option<Box<VideoTileAccumulator>>>();
    assert_eq!(
        opt_box_size, 8,
        "Option<Box<VideoTileAccumulator>> must be exactly 8 bytes via null-pointer optimization."
    );

    let align = std::mem::align_of::<VideoTileAccumulator>();
    assert_eq!(align, 8, "VideoTileAccumulator alignment must be 8 bytes");
}

/// --------------------------------------------------------------------------
/// 2. Swift Cooperative Task Stack Simulation (32 KiB Stack Limit)
/// --------------------------------------------------------------------------
#[test]
fn test_restricted_32kb_stack_execution() {
    // Swift cooperative tasks default to ~35 KiB.
    // If VideoTileAccumulator used 53 KiB or large stack frames, this would instantly crash with a guard page hit.
    let handle = thread::Builder::new()
        .name("swift_stack_sim".into())
        .stack_size(32 * 1024) // 32 KiB stack!
        .spawn(|| {
            let width = 64u32;
            let height = 64u32;
            let mut acc = VideoTileAccumulator::new(width, height).expect("new failed on 32KB stack");

            let y_plane = vec![128u8; (width * height) as usize];
            let cb_plane = vec![64u8; ((width / 2) * (height / 2)) as usize];
            let cr_plane = vec![64u8; ((width / 2) * (height / 2)) as usize];

            let frame = Yuv420PlanarFrame::new_contiguous(
                width,
                height,
                &y_plane,
                &cb_plane,
                &cr_plane,
            )
            .unwrap();

            for _ in 0..10 {
                acc.add_frame(&frame).unwrap();
            }

            let digests = acc.finish().unwrap();
            assert_eq!(digests.len(), 64);
            assert_eq!(digests[0][0], 128 >> 2);
        })
        .expect("failed to spawn restricted stack thread");

    handle.join().expect("Thread crashed on 32 KiB stack!");
}

/// Recursive accumulator creation on a 32 KiB stack to verify stack frame lightness
#[test]
fn test_stack_depth_recursion_on_32kb_stack() {
    fn recurse(depth: usize, max_depth: usize) {
        let width = 64u32;
        let height = 64u32;
        let acc = VideoTileAccumulator::new(width, height).unwrap();
        assert_eq!(acc.frame_count(), 0);

        if depth < max_depth {
            recurse(depth + 1, max_depth);
        }
    }

    let handle = thread::Builder::new()
        .name("recursion_sim".into())
        .stack_size(32 * 1024) // 32 KiB stack
        .spawn(|| {
            // Depth 15: on old 53KB struct, depth 1 failed. At depth 15 with 56B, it must succeed easily.
            recurse(0, 15);
        })
        .expect("spawn failed");

    handle
        .join()
        .expect("Recursion on 32 KiB stack overflowed!");
}

/// --------------------------------------------------------------------------
/// 3. Rapid Instantiation and Multi-Threaded Stress Test
/// --------------------------------------------------------------------------
#[test]
fn test_rapid_instantiations() {
    // Rapidly instantiate and drop 2,000 accumulators to test heap allocator stability and no leaks
    for _ in 0..2000 {
        let acc = VideoTileAccumulator::new(64, 64).unwrap();
        assert_eq!(acc.frame_count(), 0);
    }
}

#[test]
fn test_multithreaded_concurrent_accumulation() {
    let num_threads = 8;
    let iterations_per_thread = 50;

    let mut handles = Vec::new();
    for thread_idx in 0..num_threads {
        let handle = thread::spawn(move || {
            let width = 64u32;
            let height = 64u32;
            let val = ((thread_idx * 20) % 256) as u8;

            let y_plane = vec![val; (width * height) as usize];
            let cb_plane = vec![val; ((width / 2) * (height / 2)) as usize];
            let cr_plane = vec![val; ((width / 2) * (height / 2)) as usize];

            for _ in 0..iterations_per_thread {
                let mut acc = VideoTileAccumulator::new(width, height).unwrap();
                let frame = Yuv420PlanarFrame::new_contiguous(
                    width, height, &y_plane, &cb_plane, &cr_plane,
                )
                .unwrap();
                acc.add_frame(&frame).unwrap();
                let digests = acc.finish().unwrap();
                assert_eq!(digests[0][0], val >> 2);
                assert_eq!(digests[0][16], val >> 2);
                assert_eq!(digests[0][20], val >> 2);
            }
        });
        handles.push(handle);
    }

    for h in handles {
        h.join().unwrap();
    }
}

/// --------------------------------------------------------------------------
/// 4. Boundary and Invalid Dimensions
/// --------------------------------------------------------------------------
#[test]
fn test_boundary_dimensions_validation() {
    // 1. Zeros
    assert!(matches!(
        VideoTileAccumulator::new(0, 0),
        Err(TileDigestError::InvalidDimensions {
            width: 0,
            height: 0
        })
    ));
    assert!(matches!(
        VideoTileAccumulator::new(0, 64),
        Err(TileDigestError::InvalidDimensions {
            width: 0,
            height: 64
        })
    ));
    assert!(matches!(
        VideoTileAccumulator::new(64, 0),
        Err(TileDigestError::InvalidDimensions {
            width: 64,
            height: 0
        })
    ));

    // 2. Odd dimensions
    assert!(matches!(
        VideoTileAccumulator::new(63, 64),
        Err(TileDigestError::InvalidDimensions {
            width: 63,
            height: 64
        })
    ));
    assert!(matches!(
        VideoTileAccumulator::new(64, 63),
        Err(TileDigestError::InvalidDimensions {
            width: 64,
            height: 63
        })
    ));
    assert!(matches!(
        VideoTileAccumulator::new(1919, 1080),
        Err(TileDigestError::InvalidDimensions {
            width: 1919,
            height: 1080
        })
    ));
    assert!(matches!(
        VideoTileAccumulator::new(1920, 1079),
        Err(TileDigestError::InvalidDimensions {
            width: 1920,
            height: 1079
        })
    ));

    // 3. Smallest valid even dimensions
    assert!(VideoTileAccumulator::new(2, 2).is_ok());
    assert!(VideoTileAccumulator::new(4, 4).is_ok());
    assert!(VideoTileAccumulator::new(8, 8).is_ok());
    assert!(VideoTileAccumulator::new(16, 16).is_ok());
    assert!(VideoTileAccumulator::new(32, 32).is_ok());
    assert!(VideoTileAccumulator::new(64, 64).is_ok());

    // 4. Non-standard even dimensions
    assert!(VideoTileAccumulator::new(66, 68).is_ok());
    assert!(VideoTileAccumulator::new(70, 70).is_ok());
    assert!(VideoTileAccumulator::new(100, 100).is_ok());
    assert!(VideoTileAccumulator::new(1366, 768).is_ok());

    // 5. HD, 4K, 8K
    assert!(VideoTileAccumulator::new(1280, 720).is_ok());
    assert!(VideoTileAccumulator::new(1920, 1080).is_ok());
    assert!(VideoTileAccumulator::new(3840, 2160).is_ok());
    assert!(VideoTileAccumulator::new(7680, 4320).is_ok());
}

/// --------------------------------------------------------------------------
/// 5. Buffer Validation and Stride Adversarial Testing
/// --------------------------------------------------------------------------
#[test]
fn test_frame_buffer_validation() {
    let width = 64u32;
    let height = 64u32;

    let y_full = vec![0u8; (width * height) as usize];
    let cb_full = vec![0u8; ((width / 2) * (height / 2)) as usize];
    let cr_full = vec![0u8; ((width / 2) * (height / 2)) as usize];

    // Truncated Y
    let y_short = vec![0u8; (width * height) as usize - 1];
    assert!(matches!(
        Yuv420PlanarFrame::new_contiguous(width, height, &y_short, &cb_full, &cr_full),
        Err(TileDigestError::BufferTooSmall { plane: "Y", .. })
    ));

    // Truncated Cb
    let cb_short = vec![0u8; ((width / 2) * (height / 2)) as usize - 1];
    assert!(matches!(
        Yuv420PlanarFrame::new_contiguous(width, height, &y_full, &cb_short, &cr_full),
        Err(TileDigestError::BufferTooSmall { plane: "Cb", .. })
    ));

    // Truncated Cr
    let cr_short = vec![0u8; ((width / 2) * (height / 2)) as usize - 1];
    assert!(matches!(
        Yuv420PlanarFrame::new_contiguous(width, height, &y_full, &cb_full, &cr_short),
        Err(TileDigestError::BufferTooSmall { plane: "Cr", .. })
    ));

    // Custom row strides (e.g. padded stride 128 instead of 64)
    let padded_stride_y = 128usize;
    let padded_stride_c = 64usize;
    let y_padded = vec![200u8; (height as usize - 1) * padded_stride_y + width as usize];
    let cb_padded =
        vec![100u8; ((height / 2) as usize - 1) * padded_stride_c + (width / 2) as usize];
    let cr_padded =
        vec![50u8; ((height / 2) as usize - 1) * padded_stride_c + (width / 2) as usize];

    let padded_frame = Yuv420PlanarFrame {
        y: &y_padded,
        cb: &cb_padded,
        cr: &cr_padded,
        y_stride: padded_stride_y,
        cb_stride: padded_stride_c,
        cr_stride: padded_stride_c,
    };
    assert!(padded_frame.validate(width, height).is_ok());

    let mut acc = VideoTileAccumulator::new(width, height).unwrap();
    acc.add_frame(&padded_frame).unwrap();
    let digests = acc.finish().unwrap();
    assert_eq!(digests[0][0], 200 >> 2);
    assert_eq!(digests[0][16], 100 >> 2);
    assert_eq!(digests[0][20], 50 >> 2);
}

/// --------------------------------------------------------------------------
/// 6. Independent Reference Oracle vs VideoTileAccumulator
/// --------------------------------------------------------------------------
fn reference_oracle_tile_digest(
    width: u32,
    height: u32,
    frames: &[Yuv420PlanarFrame<'_>],
) -> [[u8; TILE_DIGEST_LEN]; NUM_TILES] {
    let chroma_w = width / 2;
    let chroma_h = height / 2;
    let frame_count = frames.len();
    assert!(frame_count > 0);

    let mut result = [[0u8; TILE_DIGEST_LEN]; NUM_TILES];

    for r in 0..GRID_ROWS {
        for c in 0..GRID_COLS {
            let tile_idx = r * GRID_COLS + c;

            // Luma tile bounds
            let tx0 = ((c as u64 * width as u64) / 8) as usize;
            let tx1 = (((c + 1) as u64 * width as u64) / 8) as usize;
            let ty0 = ((r as u64 * height as u64) / 8) as usize;
            let ty1 = (((r + 1) as u64 * height as u64) / 8) as usize;
            let tile_w = tx1 - tx0;
            let tile_h = ty1 - ty0;

            // 16 Luma cells
            for cr in 0..LUMA_CELL_ROWS {
                for cc in 0..LUMA_CELL_COLS {
                    let cell_idx = cr * LUMA_CELL_COLS + cc;
                    let cx0 = tx0 + ((cc as u64 * tile_w as u64) / 4) as usize;
                    let cx1 = tx0 + (((cc + 1) as u64 * tile_w as u64) / 4) as usize;
                    let cy0 = ty0 + ((cr as u64 * tile_h as u64) / 4) as usize;
                    let cy1 = ty0 + (((cr + 1) as u64 * tile_h as u64) / 4) as usize;
                    let pixel_count = (cx1 - cx0) * (cy1 - cy0);

                    let mut sum = 0u64;
                    for frame in frames {
                        for y in cy0..cy1 {
                            for x in cx0..cx1 {
                                sum += frame.y[y * frame.y_stride + x] as u64;
                            }
                        }
                    }

                    let mean = if pixel_count > 0 && frame_count > 0 {
                        sum / ((pixel_count * frame_count) as u64)
                    } else {
                        0
                    };
                    result[tile_idx][cell_idx] = (mean >> 2) as u8;
                }
            }

            // Chroma tile bounds
            let ctx0 = ((c as u64 * chroma_w as u64) / 8) as usize;
            let ctx1 = (((c + 1) as u64 * chroma_w as u64) / 8) as usize;
            let cty0 = ((r as u64 * chroma_h as u64) / 8) as usize;
            let cty1 = (((r + 1) as u64 * chroma_h as u64) / 8) as usize;
            let ctile_w = ctx1 - ctx0;
            let ctile_h = cty1 - cty0;

            // 4 Cb and 4 Cr cells
            for cr in 0..CHROMA_CELL_ROWS {
                for cc in 0..CHROMA_CELL_COLS {
                    let cell_idx = cr * CHROMA_CELL_COLS + cc;
                    let cx0 = ctx0 + ((cc as u64 * ctile_w as u64) / 2) as usize;
                    let cx1 = ctx0 + (((cc + 1) as u64 * ctile_w as u64) / 2) as usize;
                    let cy0 = cty0 + ((cr as u64 * ctile_h as u64) / 2) as usize;
                    let cy1 = cty0 + (((cr + 1) as u64 * ctile_h as u64) / 2) as usize;
                    let pixel_count = (cx1 - cx0) * (cy1 - cy0);

                    let mut cb_sum = 0u64;
                    let mut cr_sum = 0u64;
                    for frame in frames {
                        for y in cy0..cy1 {
                            for x in cx0..cx1 {
                                cb_sum += frame.cb[y * frame.cb_stride + x] as u64;
                                cr_sum += frame.cr[y * frame.cr_stride + x] as u64;
                            }
                        }
                    }

                    let cb_mean = if pixel_count > 0 && frame_count > 0 {
                        cb_sum / ((pixel_count * frame_count) as u64)
                    } else {
                        0
                    };
                    let cr_mean = if pixel_count > 0 && frame_count > 0 {
                        cr_sum / ((pixel_count * frame_count) as u64)
                    } else {
                        0
                    };

                    result[tile_idx][16 + cell_idx] = (cb_mean >> 2) as u8;
                    result[tile_idx][20 + cell_idx] = (cr_mean >> 2) as u8;
                }
            }
        }
    }

    result
}

#[test]
fn test_oracle_differential_comparison() {
    let test_resolutions = [(64, 64), (66, 68), (70, 70), (128, 96), (160, 120)];

    for &(w, h) in &test_resolutions {
        let cw = w / 2;
        let ch = h / 2;

        let frame_count: usize = 4;
        let mut y_planes = Vec::new();
        let mut cb_planes = Vec::new();
        let mut cr_planes = Vec::new();

        for f in 0..frame_count {
            let mut y = vec![0u8; (w * h) as usize];
            for r in 0..h {
                for c in 0..w {
                    y[(r * w + c) as usize] = ((r * 3 + c * 7 + (f as u32) * 11) % 256) as u8;
                }
            }
            let mut cb = vec![0u8; (cw * ch) as usize];
            let mut cr = vec![0u8; (cw * ch) as usize];
            for r in 0..ch {
                for c in 0..cw {
                    cb[(r * cw + c) as usize] = ((r * 5 + c * 2 + (f as u32) * 13) % 256) as u8;
                    cr[(r * cw + c) as usize] = ((r * 4 + c * 9 + (f as u32) * 17) % 256) as u8;
                }
            }
            y_planes.push(y);
            cb_planes.push(cb);
            cr_planes.push(cr);
        }

        let frame_objs: Vec<Yuv420PlanarFrame> = (0..frame_count)
            .map(|i| {
                Yuv420PlanarFrame::new_contiguous(w, h, &y_planes[i], &cb_planes[i], &cr_planes[i])
                    .unwrap()
            })
            .collect();

        // 1. Accumulator result
        let mut acc = VideoTileAccumulator::new(w, h).unwrap();
        for f in &frame_objs {
            acc.add_frame(f).unwrap();
        }
        let acc_result = acc.finish().unwrap();

        // 2. Reference oracle result
        let oracle_result = reference_oracle_tile_digest(w, h, &frame_objs);

        // 3. Compare byte-for-byte across all 64 tiles (1536 bytes)
        assert_eq!(
            acc_result, oracle_result,
            "Discrepancy found between VideoTileAccumulator and reference oracle at resolution {w}x{h}!"
        );
    }
}

/// --------------------------------------------------------------------------
/// 7. Large Frame Count Stress Test (No Overflow or Precision Issues)
/// --------------------------------------------------------------------------
#[test]
fn test_large_frame_count_accumulation() {
    let width = 64u32;
    let height = 64u32;

    let y_plane = vec![255u8; (width * height) as usize];
    let cb_plane = vec![255u8; ((width / 2) * (height / 2)) as usize];
    let cr_plane = vec![255u8; ((width / 2) * (height / 2)) as usize];

    let frame =
        Yuv420PlanarFrame::new_contiguous(width, height, &y_plane, &cb_plane, &cr_plane).unwrap();

    let mut acc = VideoTileAccumulator::new(width, height).unwrap();

    // 1,000 frames of max brightness 255
    let num_frames = 1000;
    for _ in 0..num_frames {
        acc.add_frame(&frame).unwrap();
    }
    assert_eq!(acc.frame_count(), num_frames);

    let digests = acc.finish().unwrap();
    for tile in &digests {
        for &byte in tile {
            assert_eq!(byte, 255 >> 2); // 63
        }
    }
}
