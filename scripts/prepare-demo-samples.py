#!/usr/bin/env python3
"""
Helper to prepare real iPhone EsperCam captures for the GitHub Pages showcase (`web/samples/`).

Usage:
  1. Copy your real iPhone captures to a staging folder (e.g. original.jpg, screen_spoof.jpg),
     and create a visually plausible edited version (e.g. ai_edited_raw.jpg) using an image/AI editor.
  2. Run:
     python3 scripts/prepare-demo-samples.py \
       --original path/to/real_iphone_original.jpg \
       --altered path/to/ai_edited_raw.jpg \
       --spoof path/to/real_iphone_screen_spoof.jpg

What this script does:
  - Copies original.jpg and screen_spoof.jpg into web/samples/.
  - Verifies EXIF Orientation (warns if != 1, since non-upright EXIF rotation shifts visual tiles).
  - Extracts Esper APP11 JUMBF segments from original.jpg and injects them into altered.jpg
    (so the demo realistically simulates an attacker attempting to reuse a valid Esper proof on
    an edited image -> TAMPERED_INVALID rather than merely missing a manifest).
  - Verifies all 3 output files with `esper verify --allow-test-roots` and prints their verdicts.
"""

from __future__ import annotations

import argparse
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = REPO_ROOT / "web" / "samples"

JPEG_SOI = b"\xff\xd8"
MARKER_APP1 = 0xE1
MARKER_APP11 = 0xEB
MARKER_SOS = 0xDA


def split_jpeg_segments(data: bytes) -> tuple[list[tuple[int, bytes]], bytes]:
    if not data.startswith(JPEG_SOI):
        raise ValueError("Not a valid JPEG (missing SOI 0xFFD8)")
    pos = 2
    segments: list[tuple[int, bytes]] = []
    n = len(data)
    while pos + 2 <= n:
        if data[pos] != 0xFF:
            raise ValueError(f"Expected 0xFF marker at offset {pos}, found 0x{data[pos]:02x}")
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            raise ValueError("Unexpected EOF after marker prefix")
        marker = data[pos]
        pos += 1
        if marker == 0x00 or (0xD0 <= marker <= 0xD9):
            raise ValueError(f"Unexpected standalone marker 0x{marker:02x} before SOS")
        if pos + 2 > n:
            raise ValueError("Truncated segment length")
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            raise ValueError(f"Invalid segment length {seg_len} at offset {pos}")
        payload = data[pos + 2 : pos + seg_len]
        pos += seg_len
        segments.append((marker, payload))
        if marker == MARKER_SOS:
            return segments, data[pos:]
    raise ValueError("Missing SOS marker in JPEG")


def check_exif_orientation(data: bytes, label: str) -> None:
    segments, _ = split_jpeg_segments(data)
    for marker, payload in segments:
        if marker != MARKER_APP1 or not payload.startswith(b"Exif\x00\x00"):
            continue
        tiff = payload[6:]
        if len(tiff) < 8:
            return
        endian = "<" if tiff[:2] == b"II" else ">" if tiff[:2] == b"MM" else None
        if not endian:
            return
        ifd0_off = struct.unpack(endian + "I", tiff[4:8])[0]
        if ifd0_off + 2 > len(tiff):
            return
        count = struct.unpack(endian + "H", tiff[ifd0_off : ifd0_off + 2])[0]
        for i in range(count):
            ent_off = ifd0_off + 2 + i * 12
            if ent_off + 12 > len(tiff):
                break
            tag, typ, cnt, val = struct.unpack(endian + "HHII", tiff[ent_off : ent_off + 12])
            if tag == 0x0112:  # Orientation
                orient = (
                    struct.unpack(endian + "H", tiff[ent_off + 8 : ent_off + 10])[0]
                    if typ == 3 and cnt == 1
                    else val
                )
                if orient != 1:
                    print(
                        f"WARNING: {label} has EXIF Orientation={orient} (expected 1). "
                        "Browser auto-rotation may shift drag-to-redact boxes vs DCT tiles.",
                        file=sys.stderr,
                    )
                return


def transplant_app11(original_jpeg: bytes, altered_jpeg: bytes) -> bytes:
    orig_segs, _ = split_jpeg_segments(original_jpeg)
    app11_segs = [(m, p) for (m, p) in orig_segs if m == MARKER_APP11]
    if not app11_segs:
        raise ValueError("original.jpg contains no APP11 JUMBF segments to copy")

    alt_segs, alt_tail = split_jpeg_segments(altered_jpeg)
    cleaned_alt_segs = [(m, p) for (m, p) in alt_segs if m != MARKER_APP11]

    out = bytearray(JPEG_SOI)
    # Insert transplanted APP11 segments right after SOI (matching EsperCam JPEG layout).
    for marker, payload in app11_segs + cleaned_alt_segs:
        out.extend(bytes([0xFF, marker]))
        out.extend(struct.pack(">H", len(payload) + 2))
        out.extend(payload)
    out.extend(alt_tail)
    return bytes(out)


def run_verify(path: Path, allow_test_roots: bool = False) -> dict:
    cmd = ["cargo", "run", "--quiet", "-p", "esper-cli", "--", "verify", "--json"]
    if allow_test_roots:
        cmd.append("--allow-test-roots")
    cmd.append(str(path))
    proc = subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if not proc.stdout.strip():
        raise RuntimeError(f"esper verify produced no output for {path}: {proc.stderr}")
    return json.loads(proc.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare real EsperCam JPEGs for web/samples/")
    parser.add_argument("--original", required=True, type=Path, help="Original signed EsperCam JPEG")
    parser.add_argument("--altered", required=True, type=Path, help="Edited/AI-altered JPEG derived from original")
    parser.add_argument("--spoof", required=True, type=Path, help="EsperCam JPEG captured of a flat screen")
    parser.add_argument(
        "--allow-test-roots",
        action="store_true",
        help="Pass --allow-test-roots when verifying prepared samples (default: strict production mode)",
    )
    args = parser.parse_args()

    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    orig_bytes = args.original.read_bytes()
    alt_bytes = args.altered.read_bytes()
    spoof_bytes = args.spoof.read_bytes()

    check_exif_orientation(orig_bytes, "original.jpg")
    check_exif_orientation(alt_bytes, "altered.jpg")
    check_exif_orientation(spoof_bytes, "screen_spoof.jpg")

    shutil.copyfile(args.original, SAMPLES_DIR / "original.jpg")
    shutil.copyfile(args.spoof, SAMPLES_DIR / "screen_spoof.jpg")
    (SAMPLES_DIR / "altered.jpg").write_bytes(transplant_app11(orig_bytes, alt_bytes))

    for name in ("original.jpg", "altered.jpg", "screen_spoof.jpg"):
        report = run_verify(SAMPLES_DIR / name, allow_test_roots=args.allow_test_roots)
        tel = (report.get("telemetry_evaluation") or {}).get("overall_verdict", "N/A")
        trust = report.get("hardware_trust_root", "UNKNOWN")
        print(f"{name:18s} -> status={report['authenticity_status']}, trust={trust}, telemetry={tel}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
