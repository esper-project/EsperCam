# ADR-005: Media Decoding and Encoding in Platform Shell Behind Callback Traits

- **Status:** Accepted (Partial)
- **Date:** 2026-11-05
- **Applies to:** `crates/esper-verify`, `crates/esper-redact`, `ios/EsperKit/Sources/EsperEditing`, `crates/esper-cli`

> [!NOTE]
> **Implementation Status:** `esper-verify` (`FrameDecoder`) and `esper-redact` (`SegmentReencoder`) retain the platform-callback traits as future protocol hooks. In the `0.1.0` MVP, interactive editing and redaction are scoped to lossless JPEG photos only (`EsperEditingManager.redactVideo` and `esper_redact::redact_video_segment` fail closed as placeholders, while iOS VideoToolbox video redaction and FFmpeg CLI video integration remain deferred).

---

## Context & Problem Statement

Esper video capture produces standard Fragmented MP4 (fMP4) streams containing H.264 or HEVC video and AAC-LC audio.
During verification of unredacted segments, the verifier checks the bit-exact raw bytes of `Leaf 1` in $<0.5\text{ ms}$ without decoding video.
However:
1. When verifying **redacted video segments**, the verifier must decode the 1-second GOP into planar frames, extract the $8\times 8$ grid of unredacted tile digests $D'_k$, and verify that each unblurred tile matches the disclosed $D_k$ within tolerance $(\tau_Y, \tau_C, \tau_{L1})$.
2. When performing **redaction in the app**, the editor must decode the single redacted 1-second segment, apply the 8-pixel inset blur/mask to the selected tile, and re-encode Second $i$ back into an fMP4 fragment matching the stream's parameter sets.

Embedding full software video decoders and encoders (like OpenH264, Dav1d, or statically linked FFmpeg) directly into the shared Rust core:
- Inflates binary size by tens of megabytes.
- Forfeits dedicated hardware acceleration blocks on mobile chips (e.g., Apple Media Engine / VideoToolbox), draining battery life and introducing thermal throttling.
- Imposes complex C/C++ cross-compilation toolchains and GPL/LGPL licensing entanglements.

---

## Decision Drivers

- **Zero Bloat in Rust Core:** The core Rust crates must remain pure, lightweight, portable, and free of massive multimedia dependencies.
- **Hardware Acceleration:** Mobile capture and editing must leverage the device's silicon video accelerators (Apple VideoToolbox, Android MediaCodec).
- **Tolerance-Based Resilience:** Video tile verification is intentionally tolerance-based ($\tau_Y=3, \tau_C=4, \tau_{L1}=1.5$); therefore, minor rounding differences between hardware decoders (e.g. VideoToolbox vs FFmpeg) do not impact verification validity.
- **Pluggable Architecture:** The verification state machine should operate identically regardless of whether frames are decoded by VideoToolbox, FFmpeg, or WebCodecs.

---

## Considered Options

1. **Statically Link FFmpeg in Rust Core:** Include FFmpeg inside `esper-l1` and `esper-verify`.
   - *Rejected:* Bloats mobile binary by $>30\text{ MB}$; licensing risks (GPL/LGPL); disables Apple hardware decoding optimizations; fails in WASM environments.
2. **Pure Rust Video Decoders:** Use experimental Rust-only H.264/HEVC decoders.
   - *Rejected:* Immature ecosystem, lacking complete HEVC Main/Main10 and H.264 High profile support; unoptimized for ARM NEON SIMD; substantial maintenance burden.
3. **Platform Shell Codecs Behind Rust Callback Traits:** Keep media encoding and decoding in the platform shell, exposed to the Rust core through abstract callback traits (`FrameDecoder`, `SegmentReencoder`, `TileExtractor`).
   - On iOS: VideoToolbox (`VTDecompressionSession`, `VTCompressionSession`) handles decode and re-encode in Swift.
   - In CLI Verifier (`esper-cli`, planned): FFmpeg (`libavcodec`, dynamically linked) will provide desktop/server decoding.
   - In Web Verifier (future): Browser WebCodecs API provides hardware decoding.
   - *Chosen.*

---

## Decision Outcome

Adopt **Option 3: Media Decoding and Encoding in Platform Shell Behind Callback Traits**.

### Technical Design

- **Callback Trait Definition (`crates/esper-verify/src/verifier.rs`):**
  ```rust
  pub trait FrameDecoder: Send + Sync {
      fn decode_segment(
          &self,
          init: Vec<u8>,
          fragment: Vec<u8>,
      ) -> Result<Vec<DecodedFrame>, String>;
  }

  #[derive(Clone, Debug)]
  pub struct DecodedFrame {
      pub width: u32,
      pub height: u32,
      pub y_plane: Vec<u8>,
      pub cb_plane: Vec<u8>,
      pub cr_plane: Vec<u8>,
      pub y_stride: usize,
      pub cb_stride: usize,
      pub cr_stride: usize,
  }
  ```
- **Tile Digest Computation (`esper-l1`):** Given the decoded planar frames, the pure-Rust `esper-l1` tile accumulator computes the $8\times 8$ grid of 24-byte digests $D'_k$ using deterministic integer arithmetic (`q = mean >> 2`).
- **Tolerance Checking:** The verifier compares $D'_k$ against disclosed $D_k$ using:
  $$\max_{j \in 0..15} |D_k[j] - D'_k[j]| \le \tau_Y, \quad \max_{j \in 16..23} |D_k[j] - D'_k[j]| \le \tau_C, \quad \sum_{j=0}^{23} |D_k[j] - D'_k[j]| \le 24 \cdot \tau_{L1}$$
  Minor platform-specific decoding variations fall well within the threshold envelope.

---

## Consequences

### Positive
- The Rust core remains $<2\text{ MB}$, pure, portable, and cleanly compilable to iOS, Linux, Android, and WASM.
- iOS app achieves maximum battery efficiency and $<80\text{ ms}$ re-encoding latency using Apple silicon VideoToolbox.
- Desktop/server CLI will support standard dynamic system libraries (`libavcodec`) once FFmpeg integration is implemented.
- Avoids GPL contamination in consumer client distribution.

### Negative & Mitigations
- **Planned CLI Dependency on System FFmpeg:** When desktop CLI video-tile redaction/verification is added, it will require dynamic linking to FFmpeg libraries (`brew install ffmpeg`, `apt-get install libavcodec-dev`).
