#!/usr/bin/env python3
"""Opaque-box End-to-End & Publish-Readiness Verification Suite for EsperCam.

Zero third-party dependencies: Python 3.12+ standard library only.
"""

import sys

sys.dont_write_bytecode = True

import argparse
import difflib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Runtime configuration populated by CLI entrypoint.
_CONFIG = {
    "esper_bin": None,
    "strict_tools": False,
    "verbose": False,
}

_CACHED_METADATA = None
_CACHED_ESPER_BIN = None


def run_cmd(
    cmd: list[str],
    cwd: Path = REPO_ROOT,
    timeout: int = 600,
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess capturing stdout/stderr as UTF-8 text."""
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def format_proc_diag(cmd: list[str], proc: subprocess.CompletedProcess[str]) -> str:
    """Format concise command diagnostics on failure."""
    stdout_tail = "\n".join(proc.stdout.strip().splitlines()[-30:])
    stderr_tail = "\n".join(proc.stderr.strip().splitlines()[-30:])
    return (
        f"Command failed (exit={proc.returncode}): {' '.join(cmd)}\n"
        f"--- stdout (tail) ---\n{stdout_tail or '<empty>'}\n"
        f"--- stderr (tail) ---\n{stderr_tail or '<empty>'}"
    )


def get_cargo_metadata() -> dict:
    """Resolve and cache `cargo metadata --format-version 1 --no-deps`."""
    global _CACHED_METADATA
    if _CACHED_METADATA is None:
        cmd = ["cargo", "metadata", "--format-version", "1", "--no-deps"]
        proc = run_cmd(cmd)
        if proc.returncode != 0:
            raise RuntimeError(format_proc_diag(cmd, proc))
        _CACHED_METADATA = json.loads(proc.stdout)
    return _CACHED_METADATA


def get_esper_bin() -> Path:
    """Resolve `--esper-bin` or build `esper-cli` once and return binary path."""
    global _CACHED_ESPER_BIN
    if _CACHED_ESPER_BIN is not None:
        return _CACHED_ESPER_BIN

    override = _CONFIG.get("esper_bin")
    if override:
        candidate = Path(override).expanduser().resolve()
        if not candidate.is_file():
            raise FileNotFoundError(f"--esper-bin does not exist: {candidate}")
        _CACHED_ESPER_BIN = candidate
        return _CACHED_ESPER_BIN

    meta = get_cargo_metadata()
    target_dir = Path(meta["target_directory"])
    build_cmd = ["cargo", "build", "-p", "esper-cli"]
    proc = run_cmd(build_cmd)
    if proc.returncode != 0:
        raise RuntimeError(format_proc_diag(build_cmd, proc))

    exe_name = "esper.exe" if sys.platform == "win32" else "esper"
    bin_path = target_dir / "debug" / exe_name
    if not bin_path.is_file():
        raise FileNotFoundError(f"Built esper binary not found at expected path: {bin_path}")
    _CACHED_ESPER_BIN = bin_path
    return _CACHED_ESPER_BIN


def resolve_json_pointer(root_schema: dict, ref: str) -> dict:
    """Resolve an internal JSON Pointer `#/...` inside root_schema."""
    if not ref.startswith("#/"):
        raise ValueError(f"Unsupported external $ref: {ref}")
    node = root_schema
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            raise KeyError(f"Unresolvable $ref pointer {ref} at segment {part!r}")
        node = node[part]
    return node


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _matches_type(value: object, expected_type: str) -> bool:
    if expected_type == "object":
        return isinstance(value, dict)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "integer":
        return _is_int(value)
    if expected_type == "number":
        return _is_number(value)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "null":
        return value is None
    raise ValueError(f"Unsupported JSON Schema type: {expected_type!r}")


def _typed_equal(a: object, b: object) -> bool:
    """Strict JSON value equality (prevents Python True == 1 / False == 0)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a is b
    if _is_number(a) and _is_number(b):
        return a == b
    if type(a) is not type(b):
        return False
    return a == b


def _ecma_pattern_to_python_regex(pattern: str) -> str:
    """Translate ECMA-262 Draft-07 ^/$ string anchors (outside [...]) to Python \\A/\\Z."""
    out: list[str] = []
    escaped = False
    in_char_class = False
    char_class_pos = 0
    for ch in pattern:
        if escaped:
            out.append("\\" + ch)
            escaped = False
            if in_char_class:
                char_class_pos += 1
            continue
        if ch == "\\":
            escaped = True
            continue
        if in_char_class:
            if ch == "]" and not (char_class_pos == 0 or (char_class_pos == 1 and out[-1] == "^")):
                in_char_class = False
            else:
                char_class_pos += 1
            out.append(ch)
            continue
        if ch == "[":
            in_char_class = True
            char_class_pos = 0
            out.append(ch)
        elif ch == "^":
            out.append(r"\A")
        elif ch == "$":
            out.append(r"\Z")
        else:
            out.append(ch)
    if escaped:
        out.append("\\")
    return "".join(out)


def validate_json_schema(
    instance: object,
    schema: dict,
    root_schema: dict | None = None,
    path: str = "$",
) -> list[str]:
    """Genuine stdlib Draft-07 JSON Schema validator for Esper verification reports."""
    if root_schema is None:
        root_schema = schema

    errors: list[str] = []

    if "$ref" in schema:
        target = resolve_json_pointer(root_schema, schema["$ref"])
        errors.extend(validate_json_schema(instance, target, root_schema, path))
        return errors

    if "anyOf" in schema:
        sub_errors = [
            validate_json_schema(instance, sub, root_schema, path) for sub in schema["anyOf"]
        ]
        if not any(len(errs) == 0 for errs in sub_errors):
            errors.append(f"{path}: value did not match anyOf branches")

    if "oneOf" in schema:
        matches = sum(
            1
            for sub in schema["oneOf"]
            if len(validate_json_schema(instance, sub, root_schema, path)) == 0
        )
        if matches != 1:
            errors.append(f"{path}: value matched {matches} oneOf branches (expected 1)")

    if "type" in schema:
        type_spec = schema["type"]
        allowed_types = [type_spec] if isinstance(type_spec, str) else list(type_spec)
        if not any(_matches_type(instance, t) for t in allowed_types):
            errors.append(
                f"{path}: expected type {type_spec!r}, got {type(instance).__name__} ({instance!r})"
            )
            return errors

    if "enum" in schema:
        if not any(_typed_equal(instance, item) for item in schema["enum"]):
            errors.append(f"{path}: value {instance!r} not in enum {schema['enum']!r}")

    if isinstance(instance, dict):
        for req_key in schema.get("required", []):
            if req_key not in instance:
                errors.append(f"{path}: missing required property {req_key!r}")

        props = schema.get("properties", {})
        addl = schema.get("additionalProperties", True)

        for key, val in instance.items():
            child_path = f"{path}.{key}"
            if key in props:
                errors.extend(validate_json_schema(val, props[key], root_schema, child_path))
            elif addl is False:
                errors.append(f"{child_path}: unexpected additional property")
            elif isinstance(addl, dict):
                errors.extend(validate_json_schema(val, addl, root_schema, child_path))

    elif isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(
                f"{path}: array length {len(instance)} < minItems {schema['minItems']}"
            )
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append(
                f"{path}: array length {len(instance)} > maxItems {schema['maxItems']}"
            )
        if "items" in schema and isinstance(schema["items"], dict):
            item_schema = schema["items"]
            for idx, elem in enumerate(instance):
                errors.extend(
                    validate_json_schema(elem, item_schema, root_schema, f"{path}[{idx}]")
                )

    elif isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(
                f"{path}: string length {len(instance)} < minLength {schema['minLength']}"
            )
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append(
                f"{path}: string length {len(instance)} > maxLength {schema['maxLength']}"
            )
        if "pattern" in schema:
            py_pattern = _ecma_pattern_to_python_regex(schema["pattern"])
            if re.search(py_pattern, instance) is None:
                errors.append(
                    f"{path}: string {instance!r} does not match pattern {schema['pattern']!r}"
                )

    elif _is_number(instance):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: value {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append(f"{path}: value {instance} > maximum {schema['maximum']}")

    return errors


def load_report_schema() -> dict:
    schema_path = REPO_ROOT / "docs" / "format" / "json-schema" / "verification-report.json"
    return json.loads(schema_path.read_text(encoding="utf-8"))


def build_synthetic_plain_fmp4() -> bytes:
    """Construct a valid minimal top-level fMP4 stream without any Esper uuid box."""
    ftyp = struct.pack(">I4s4sI4s", 20, b"ftyp", b"isom", 512, b"isom")
    moov = struct.pack(">I4s", 8, b"moov")
    moof = struct.pack(">I4s", 8, b"moof")
    mdat_payload = b"\x00" * 16
    mdat = struct.pack(">I4s", 8 + len(mdat_payload), b"mdat") + mdat_payload
    return ftyp + moov + moof + mdat


def iter_repo_files(
    root: Path,
    exclude_dirs: set[str] | None = None,
) -> list[Path]:
    """Walk `root` deterministically while pruning excluded directory names."""
    if exclude_dirs is None:
        exclude_dirs = {".git", "target", ".agents"}
    results: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in exclude_dirs)
        for fname in sorted(filenames):
            results.append(Path(dirpath) / fname)
    return results


class Tier1SmokeTests(unittest.TestCase):
    """Tier 1: Build, Schema & Fail-Closed Smoke Tests."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.esper_bin = get_esper_bin()
        cls.schema = load_report_schema()

    def test_01_esper_binary_exists_and_runs_help(self) -> None:
        self.assertTrue(self.esper_bin.is_file(), f"Missing esper binary: {self.esper_bin}")
        proc = run_cmd([str(self.esper_bin), "--help"])
        self.assertEqual(proc.returncode, 0, format_proc_diag([str(self.esper_bin), "--help"], proc))
        self.assertIn("verify", proc.stdout)
        self.assertIn("vectors", proc.stdout)

    def test_02_normative_schemas_and_scorecard_vectors_valid(self) -> None:
        self.assertEqual(self.schema.get("type"), "object")
        self.assertIn("authenticity_status", self.schema.get("required", []))
        self.assertIn("properties", self.schema)

        scorecard_path = REPO_ROOT / "test-vectors" / "v1" / "format" / "scorecard.json"
        self.assertTrue(scorecard_path.is_file(), f"Missing {scorecard_path}")
        scorecard = json.loads(scorecard_path.read_text(encoding="utf-8"))
        self.assertEqual(scorecard.get("rule_set_id"), "esper-l1-v1")
        self.assertEqual(scorecard.get("leaf0_schema_ver"), 1)
        self.assertEqual(scorecard.get("leaf0_max_bytes"), 128)
        self.assertGreater(len(scorecard.get("positive_vectors", [])), 0)
        self.assertGreater(len(scorecard.get("negative_vectors", [])), 0)

        for cddl_name in ("esper-v1.cddl", "scorecard.cddl"):
            cddl_path = REPO_ROOT / "docs" / "format" / "cddl" / cddl_name
            self.assertTrue(cddl_path.is_file() and cddl_path.stat().st_size > 0, f"Missing/empty {cddl_path}")

        manifest_cbor = REPO_ROOT / "test-vectors" / "v1" / "golden_manifest.cbor"
        self.assertTrue(
            manifest_cbor.is_file() and manifest_cbor.stat().st_size > 0,
            f"Missing/empty {manifest_cbor}",
        )

        hex_pattern_schema = {"type": "string", "pattern": "^[0-9a-f]{2,256}$"}
        self.assertEqual(validate_json_schema("00", hex_pattern_schema), [])
        self.assertNotEqual(
            validate_json_schema("00\n", hex_pattern_schema),
            [],
            "Draft-07 pattern validation must reject trailing newline against '$'",
        )

    def test_03_fail_closed_untrusted_and_missing_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="esper_e2e_t1_") as tmp:
            tmp_dir = Path(tmp)

            # 1. Non-existent file
            missing_path = tmp_dir / "missing_capture.mp4"
            proc_missing = run_cmd([str(self.esper_bin), "verify", "--json", str(missing_path)])
            self.assertEqual(proc_missing.returncode, 1)
            self.assertTrue(proc_missing.stderr.strip(), "Expected stderr error for missing file")

            # 2. Empty file
            empty_path = tmp_dir / "empty.mp4"
            empty_path.write_bytes(b"")
            proc_empty = run_cmd([str(self.esper_bin), "verify", "--json", str(empty_path)])
            self.assertEqual(proc_empty.returncode, 1, format_proc_diag(["esper verify empty.mp4"], proc_empty))
            report_empty = json.loads(proc_empty.stdout)
            self.assertEqual(report_empty["authenticity_status"], "UNVERIFIABLE_NO_MANIFEST")
            self.assertEqual(validate_json_schema(report_empty, self.schema), [])

            # 3. Synthetic plain fMP4 without Esper manifest
            plain_mp4 = tmp_dir / "plain_fmp4.mp4"
            plain_mp4.write_bytes(build_synthetic_plain_fmp4())
            proc_mp4 = run_cmd([str(self.esper_bin), "verify", "--json", str(plain_mp4)])
            self.assertEqual(proc_mp4.returncode, 1, format_proc_diag(["esper verify plain_fmp4.mp4"], proc_mp4))
            report_mp4 = json.loads(proc_mp4.stdout)
            self.assertEqual(report_mp4["authenticity_status"], "UNVERIFIABLE_NO_MANIFEST")
            self.assertEqual(validate_json_schema(report_mp4, self.schema), [])

            # 4. Synthetic minimal JPEG (FF D8 FF D9)
            min_jpg = tmp_dir / "minimal.jpg"
            min_jpg.write_bytes(b"\xff\xd8\xff\xd9")
            proc_jpg = run_cmd([str(self.esper_bin), "verify", "--json", str(min_jpg)])
            self.assertEqual(proc_jpg.returncode, 1, format_proc_diag(["esper verify minimal.jpg"], proc_jpg))
            report_jpg = json.loads(proc_jpg.stdout)
            self.assertEqual(report_jpg["authenticity_status"], "UNVERIFIABLE_NO_MANIFEST")
            self.assertEqual(validate_json_schema(report_jpg, self.schema), [])


class Tier2ConformanceTests(unittest.TestCase):
    """Tier 2: Golden & 22 Tamper Vectors + Draft-07 JSON Schema Validation."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.esper_bin = get_esper_bin()
        cls.schema = load_report_schema()
        cls.vectors_dir = REPO_ROOT / "test-vectors" / "v1"

    def test_01_golden_rejected_without_allow_test_roots(self) -> None:
        golden = self.vectors_dir / "golden_session.mp4"
        cmd = [str(self.esper_bin), "verify", "--json", str(golden)]
        proc = run_cmd(cmd)
        self.assertEqual(proc.returncode, 1, format_proc_diag(cmd, proc))

        report = json.loads(proc.stdout)
        schema_errors = validate_json_schema(report, self.schema)
        self.assertEqual(schema_errors, [], f"Schema errors: {schema_errors}")
        self.assertEqual(report["authenticity_status"], "TAMPERED_INVALID")
        self.assertIn("untrusted root", report.get("failure_reason", "").lower())

    def test_02_golden_verified_with_allow_test_roots_and_schema(self) -> None:
        golden = self.vectors_dir / "golden_session.mp4"
        cmd = [str(self.esper_bin), "verify", "--json", "--allow-test-roots", str(golden)]
        proc = run_cmd(cmd)
        self.assertEqual(proc.returncode, 0, format_proc_diag(cmd, proc))

        report = json.loads(proc.stdout)
        schema_errors = validate_json_schema(report, self.schema)
        self.assertEqual(schema_errors, [], f"Schema errors: {schema_errors}")

        self.assertEqual(report["authenticity_status"], "VERIFIED_EXACT")
        self.assertEqual(report["completeness"], "COMPLETE_SESSION")
        self.assertEqual(report["hardware_trust_root"], "SOFTWARE_MOCK_ROOT")
        self.assertEqual(report.get("segment_count"), 5)
        self.assertEqual(report.get("checkpoints_verified"), 1)

        # Also smoke-check human-readable CLI output.
        human_cmd = [str(self.esper_bin), "verify", "--allow-test-roots", str(golden)]
        human_proc = run_cmd(human_cmd)
        self.assertEqual(human_proc.returncode, 0, format_proc_diag(human_cmd, human_proc))
        self.assertIn("Esper Verification Report", human_proc.stdout)
        self.assertIn("VerifiedExact", human_proc.stdout)

    def test_03_all_22_tamper_vectors_rejected_and_schema_valid(self) -> None:
        tamper_files = sorted(self.vectors_dir.glob("tamper_*.mp4"))
        self.assertEqual(
            len(tamper_files),
            22,
            f"Expected 22 tamper vectors in {self.vectors_dir}, found {len(tamper_files)}",
        )

        for tamper_path in tamper_files:
            with self.subTest(vector=tamper_path.name):
                cmd = [
                    str(self.esper_bin),
                    "verify",
                    "--json",
                    "--allow-test-roots",
                    str(tamper_path),
                ]
                proc = run_cmd(cmd)
                self.assertEqual(proc.returncode, 1, format_proc_diag(cmd, proc))

                report = json.loads(proc.stdout)
                schema_errors = validate_json_schema(report, self.schema)
                self.assertEqual(
                    schema_errors,
                    [],
                    f"{tamper_path.name} schema validation failed: {schema_errors}",
                )

                expected_status = (
                    "UNVERIFIABLE_NO_MANIFEST"
                    if tamper_path.name == "tamper_21_invalid_manifest_uuid.mp4"
                    else "TAMPERED_INVALID"
                )
                self.assertEqual(
                    report["authenticity_status"],
                    expected_status,
                    f"{tamper_path.name}: unexpected status {report['authenticity_status']}",
                )
                self.assertTrue(
                    bool(report.get("failure_reason", "").strip()),
                    f"{tamper_path.name}: missing non-empty failure_reason",
                )


class Tier3RoundtripAndCliTests(unittest.TestCase):
    """Tier 3: Vector Generation Round-Trip, Dump & Redact Fail-Closed."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.esper_bin = get_esper_bin()
        cls.schema = load_report_schema()

    def test_01_vectors_gen_roundtrip_matches_checked_in_and_verifies(self) -> None:
        with tempfile.TemporaryDirectory(prefix="esper_e2e_vec_") as tmp:
            out_dir = Path(tmp)
            gen_cmd = [str(self.esper_bin), "vectors", "gen", "--out-dir", str(out_dir)]
            gen_proc = run_cmd(gen_cmd)
            self.assertEqual(gen_proc.returncode, 0, format_proc_diag(gen_cmd, gen_proc))

            gen_golden = out_dir / "golden_session.mp4"
            gen_manifest = out_dir / "golden_manifest.cbor"
            gen_scorecard = out_dir / "format" / "scorecard.json"
            self.assertTrue(gen_golden.is_file(), "Generated golden_session.mp4 missing")
            self.assertTrue(gen_manifest.is_file(), "Generated golden_manifest.cbor missing")
            self.assertTrue(gen_scorecard.is_file(), "Generated format/scorecard.json missing")

            checked_in_scorecard = REPO_ROOT / "test-vectors" / "v1" / "format" / "scorecard.json"
            self.assertEqual(
                gen_scorecard.read_bytes(),
                checked_in_scorecard.read_bytes(),
                "Generated format/scorecard.json differs from checked-in test-vectors/v1/format/scorecard.json",
            )

            gen_tampers = sorted(out_dir.glob("tamper_*.mp4"))
            self.assertEqual(len(gen_tampers), 22, f"Expected 22 generated tamper vectors, got {len(gen_tampers)}")

            verify_golden = run_cmd(
                [str(self.esper_bin), "verify", "--json", "--allow-test-roots", str(gen_golden)]
            )
            self.assertEqual(verify_golden.returncode, 0)
            golden_report = json.loads(verify_golden.stdout)
            self.assertEqual(golden_report["authenticity_status"], "VERIFIED_EXACT")
            self.assertEqual(validate_json_schema(golden_report, self.schema), [])

            for tamper_path in gen_tampers:
                proc = run_cmd(
                    [str(self.esper_bin), "verify", "--json", "--allow-test-roots", str(tamper_path)]
                )
                self.assertEqual(proc.returncode, 1, f"Generated {tamper_path.name} should exit 1")
                report = json.loads(proc.stdout)
                expected_status = (
                    "UNVERIFIABLE_NO_MANIFEST"
                    if tamper_path.name == "tamper_21_invalid_manifest_uuid.mp4"
                    else "TAMPERED_INVALID"
                )
                self.assertEqual(report["authenticity_status"], expected_status)

    def test_02_esper_dump_valid_and_missing(self) -> None:
        golden = REPO_ROOT / "test-vectors" / "v1" / "golden_session.mp4"
        dump_cmd = [str(self.esper_bin), "dump", str(golden)]
        proc = run_cmd(dump_cmd)
        self.assertEqual(proc.returncode, 0, format_proc_diag(dump_cmd, proc))
        self.assertTrue(proc.stdout.strip(), "esper dump produced empty stdout")
        self.assertIn("Fragment", proc.stdout)
        self.assertRegex(proc.stdout, r"Chain Records:\s+5\b")

        with tempfile.TemporaryDirectory(prefix="esper_e2e_dump_") as tmp:
            missing = Path(tmp) / "missing.mp4"
            proc_missing = run_cmd([str(self.esper_bin), "dump", str(missing)])
            self.assertEqual(proc_missing.returncode, 1)
            self.assertTrue(proc_missing.stderr.strip())

    def test_03_esper_redact_fails_closed_without_reencoder(self) -> None:
        golden = REPO_ROOT / "test-vectors" / "v1" / "golden_session.mp4"
        with tempfile.TemporaryDirectory(prefix="esper_e2e_redact_") as tmp:
            tmp_dir = Path(tmp)

            for seg in ("0", "1"):
                out_mp4 = tmp_dir / f"redacted_seg{seg}.mp4"
                cmd = [
                    str(self.esper_bin),
                    "redact",
                    "--segment",
                    seg,
                    "--tiles",
                    "1",
                    "-o",
                    str(out_mp4),
                    str(golden),
                ]
                proc = run_cmd(cmd)
                self.assertEqual(proc.returncode, 1, format_proc_diag(cmd, proc))
                self.assertFalse(out_mp4.exists(), f"Fail-closed redact unexpectedly wrote {out_mp4}")

            # Explicit invalid tile/audio-slice parameter rejection.
            bad_tile = run_cmd(
                [
                    str(self.esper_bin),
                    "redact",
                    "--segment",
                    "1",
                    "--tiles",
                    "0",
                    "-o",
                    str(tmp_dir / "bad_tile.mp4"),
                    str(golden),
                ]
            )
            self.assertEqual(bad_tile.returncode, 1)


class Tier4ArchitectureAndFfiTests(unittest.TestCase):
    """Tier 4: Dependency Rules, UniFFI Sync, C-ABI Parity, Lab Retention & Example."""

    def test_01_dependency_rules_and_workspace_coverage(self) -> None:
        cmd = [sys.executable, str(REPO_ROOT / "scripts" / "check-dependency-rules.py")]
        proc = run_cmd(cmd)
        self.assertEqual(proc.returncode, 0, format_proc_diag(cmd, proc))

        meta = get_cargo_metadata()
        workspace_ids = set(meta["workspace_members"])
        workspace_names = {
            pkg["name"] for pkg in meta["packages"] if pkg["id"] in workspace_ids
        }
        script_text = (REPO_ROOT / "scripts" / "check-dependency-rules.py").read_text(encoding="utf-8")
        declared_levels = set(re.findall(r'"([a-z0-9-]+)"\s*:\s*\d+', script_text))
        self.assertEqual(
            workspace_names,
            declared_levels,
            f"Workspace crates {workspace_names} != check-dependency-rules LEVELS {declared_levels}",
        )

    def test_02_uniffi_swift_bindings_match_generated_byte_for_byte(self) -> None:
        build_cmd = ["cargo", "build", "-p", "esper-ffi"]
        build_proc = run_cmd(build_cmd)
        self.assertEqual(build_proc.returncode, 0, format_proc_diag(build_cmd, build_proc))

        meta = get_cargo_metadata()
        target_dir = Path(meta["target_directory"])
        if sys.platform == "darwin":
            cdylib_name = "libesper_ffi.dylib"
        elif sys.platform == "win32":
            cdylib_name = "esper_ffi.dll"
        else:
            cdylib_name = "libesper_ffi.so"
        cdylib = target_dir / "debug" / cdylib_name
        self.assertTrue(cdylib.is_file(), f"Missing esper-ffi cdylib at {cdylib}")

        generated_dir = REPO_ROOT / "ios" / "EsperKit" / "Sources" / "EsperCore" / "Generated"
        expected_names = {"esper_ffi.swift", "esper_ffiFFI.h", "esper_ffiFFI.modulemap"}
        actual_names = {p.name for p in generated_dir.iterdir() if p.is_file()}
        self.assertEqual(
            actual_names,
            expected_names,
            f"Unexpected files in {generated_dir}: {sorted(actual_names)}",
        )

        with tempfile.TemporaryDirectory(prefix="esper_e2e_uniffi_") as tmp:
            tmp_dir = Path(tmp)
            bindgen_cmd = [
                "cargo",
                "run",
                "-p",
                "esper-ffi",
                "--bin",
                "uniffi-bindgen",
                "--",
                "generate",
                "--no-format",
                "--library",
                str(cdylib),
                "--language",
                "swift",
                "--out-dir",
                str(tmp_dir),
            ]
            bindgen_proc = run_cmd(bindgen_cmd)
            self.assertEqual(bindgen_proc.returncode, 0, format_proc_diag(bindgen_cmd, bindgen_proc))

            produced_names = {p.name for p in tmp_dir.iterdir() if p.is_file()}
            self.assertEqual(
                produced_names,
                expected_names,
                f"uniffi-bindgen emitted {sorted(produced_names)}, expected {sorted(expected_names)}",
            )

            for fname in sorted(expected_names):
                fresh_bytes = (tmp_dir / fname).read_bytes()
                repo_bytes = (generated_dir / fname).read_bytes()
                if fresh_bytes != repo_bytes:
                    diff = "\n".join(
                        list(
                            difflib.unified_diff(
                                repo_bytes.decode("utf-8", errors="replace").splitlines(),
                                fresh_bytes.decode("utf-8", errors="replace").splitlines(),
                                fromfile=f"repo/{fname}",
                                tofile=f"fresh/{fname}",
                                n=3,
                            )
                        )[:60]
                    )
                    self.fail(f"UniFFI generated file out of sync: {fname}\n{diff}")

    def test_03_c_abi_header_and_swift_bridge_parity(self) -> None:
        c_abi_text = (REPO_ROOT / "crates" / "esper-ffi" / "src" / "c_abi.rs").read_text(encoding="utf-8")
        header_text = (REPO_ROOT / "crates" / "esper-ffi" / "include" / "esper_l1_ffi.h").read_text(
            encoding="utf-8"
        )
        swift_text = (
            REPO_ROOT / "ios" / "EsperKit" / "Sources" / "EsperCore" / "EsperL1Bridge.swift"
        ).read_text(encoding="utf-8")

        expected_fns = {
            "esper_l1_process_rear_photo",
            "esper_l1_process_front_photo",
            "esper_l1_evaluate_leaf0",
        }
        rust_fns = set(re.findall(r'pub\s+unsafe\s+extern\s+"C"\s+fn\s+(esper_l1_\w+)', c_abi_text))
        hdr_fns = set(re.findall(r"int32_t\s+(esper_l1_\w+)\s*\(", header_text))
        self.assertEqual(rust_fns, expected_fns, f"c_abi.rs C functions mismatch: {rust_fns}")
        self.assertEqual(hdr_fns, expected_fns, f"esper_l1_ffi.h C functions mismatch: {hdr_fns}")
        for fn_name in sorted(expected_fns):
            self.assertIn(f"{fn_name}(", swift_text, f"{fn_name} missing in EsperL1Bridge.swift")

        expected_structs = {
            "EsperIntrinsics",
            "EsperExtrinsics",
            "EsperRearPhotoInput",
            "EsperFrontPhotoInput",
            "EsperEvalResult",
        }
        rust_structs = set(
            re.findall(
                r"#\[repr\(C\)\](?:\s*#\[derive\([^\]]*\)\])*\s*pub\s+struct\s+(Esper\w+)",
                c_abi_text,
            )
        )
        hdr_structs = set(re.findall(r"typedef\s+struct\s*\{[^}]*\}\s*(Esper\w+)\s*;", header_text))
        self.assertEqual(rust_structs, expected_structs, f"c_abi.rs structs mismatch: {rust_structs}")
        self.assertEqual(hdr_structs, expected_structs, f"esper_l1_ffi.h structs mismatch: {hdr_structs}")
        for struct_name in sorted(expected_structs):
            self.assertIn(struct_name, swift_text, f"{struct_name} missing in EsperL1Bridge.swift")

    def test_04_replay_lab_bundles_example_compiles_and_retained_paths_exist(self) -> None:
        cmd = ["cargo", "check", "-p", "esper-telemetry", "--example", "replay_lab_bundles"]
        proc = run_cmd(cmd)
        self.assertEqual(proc.returncode, 0, format_proc_diag(cmd, proc))

        retained_dirs = [
            "E2Logs",
            "E3Logs",
            "E4Logs",
            "E5Logs",
            "EsperLab_2026-12-03T16-46-33Z",
            "FrontLogs",
            "OutsideLogs",
            "RearFlatScreenLogs",
            "RearIndoorAndWall",
            "ios/EsperLab",
            "services/blind-ca",
            "crates/esper-net",
        ]
        for rel in retained_dirs:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_dir(), f"Retained directory missing: {rel}")
            self.assertTrue(any(path.iterdir()), f"Retained directory is empty: {rel}")

        retained_files = [
            "tools/lab/stage0_oracle.py",
            "tools/lab/stage2_holistic.py",
        ]
        for rel in retained_files:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file() and path.stat().st_size > 0, f"Retained file missing/empty: {rel}")


class PublishHygieneTests(unittest.TestCase):
    """Publish-Readiness & Hygiene Track (HYG-01 through HYG-04)."""

    def test_hyg_01_removed_artifacts_and_caches_absent(self) -> None:
        removed_paths = [
            "esper-stab-lab-1794577700.json",
            "EsperLogo.png",
            "HANDOVER_TELEMETRY.md",
            "test-vectors/v1/telemetry",
            "test-vectors/v1/sample_vector.json",
            "tools/generate_telemetry_dataset.py",
            "test-vectors/v1/crypto/.gitkeep",
            "test-vectors/v1/format/.gitkeep",
            "test-vectors/v1/sessions/invalid/.gitkeep",
            "test-vectors/v1/sessions/valid/.gitkeep",
        ]
        present = [rel for rel in removed_paths if (REPO_ROOT / rel).exists()]

        eval_dir = REPO_ROOT / "docs" / "eval"
        if eval_dir.is_dir():
            for match in sorted(eval_dir.glob("TEL-08*")) + sorted(eval_dir.glob("TEL-09*")):
                present.append(str(match.relative_to(REPO_ROOT)))

        self.assertEqual(present, [], f"Removed artifacts still exist: {present}")

        junk_hits: list[str] = []
        prune = {".git", "target", ".agents"}
        for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
            kept_dirs = []
            for d in sorted(dirnames):
                if d in prune:
                    continue
                full_d = Path(dirpath) / d
                if d in {"__pycache__", ".ruff_cache", ".swiftpm"} or d.endswith(".xcresult"):
                    junk_hits.append(str(full_d.relative_to(REPO_ROOT)))
                else:
                    kept_dirs.append(d)
            dirnames[:] = kept_dirs
            for f in sorted(filenames):
                full_f = Path(dirpath) / f
                if f == ".DS_Store" or f.endswith(".pyc"):
                    junk_hits.append(str(full_f.relative_to(REPO_ROOT)))

        self.assertEqual(junk_hits, [], f"Cache/junk artifacts found on disk: {junk_hits}")

    def test_hyg_02_xcframework_removed_and_gitignore_hygiene(self) -> None:
        xcframework_rel = "ios/EsperKit/Frameworks/EsperCore.xcframework"
        xcframework_path = REPO_ROOT / xcframework_rel
        self.assertFalse(
            xcframework_path.exists(),
            f"Prebuilt XCFramework still exists on disk: {xcframework_rel}",
        )

        ls_proc = run_cmd(["git", "ls-files", xcframework_rel])
        self.assertEqual(ls_proc.returncode, 0, format_proc_diag(["git ls-files"], ls_proc))
        self.assertEqual(
            ls_proc.stdout.strip(),
            "",
            f"XCFramework files still tracked in git index:\n{ls_proc.stdout.strip()}",
        )

        ign_dir = run_cmd(["git", "check-ignore", "-q", f"{xcframework_rel}/"])
        ign_child = run_cmd(["git", "check-ignore", "-q", f"{xcframework_rel}/Info.plist"])
        self.assertEqual(
            ign_dir.returncode,
            0,
            f"git check-ignore failed for {xcframework_rel}/ (not ignored in .gitignore)",
        )
        self.assertEqual(
            ign_child.returncode,
            0,
            f"git check-ignore failed for {xcframework_rel}/Info.plist (not ignored in .gitignore)",
        )

        gitignore_text = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        for required_pattern in (
            "__pycache__",
            "*.pyc",
            ".ruff_cache",
            "*.xcresult",
            ".swiftpm",
            "EsperCore.xcframework",
        ):
            self.assertIn(
                required_pattern,
                gitignore_text,
                f".gitignore missing pattern {required_pattern!r}",
            )

        tracked_junk_proc = run_cmd(["git", "ls-files"])
        self.assertEqual(tracked_junk_proc.returncode, 0)
        bad_tracked = [
            line
            for line in tracked_junk_proc.stdout.splitlines()
            if any(
                tok in line
                for tok in ("__pycache__/", ".ruff_cache/", ".swiftpm/", ".xcresult", ".DS_Store")
            )
            or line.endswith(".pyc")
        ]
        self.assertEqual(bad_tracked, [], f"Tracked junk files in git index: {bad_tracked}")

    def test_hyg_03_stale_references_and_config_hygiene(self) -> None:
        violations: list[str] = []

        # 1. Docs, scripts, normative schemas, Rust/services, Swift (excluding EsperLab), and CI workflows.
        banned_doc_tokens = (
            "Spec.md",
            "IMPLEMENTATION.md",
            "Spec §",
            "FRICTION.md",
            "HANDOVER_TELEMETRY.md",
            "TEL-08",
            "TEL-09",
            "EsperApp",
        )
        banned_code_config_tokens = (
            "digicert",
        )
        binary_suffixes = {".a", ".so", ".dylib", ".png", ".jpg", ".mp4", ".cbor"}
        scan_prefixes = (
            "scripts/",
            "docs/format/",
            "crates/",
            "services/",
            "ios/EsperKit/",
            "ios/EsperCam/",
            ".github/",
        )
        hyg_exclude_dirs = {
            ".git",
            "target",
            ".agents",
            "__pycache__",
            "E2Logs",
            "E3Logs",
            "E4Logs",
            "E5Logs",
            "FrontLogs",
            "OutsideLogs",
            "RearFlatScreenLogs",
            "RearIndoorAndWall",
            "EsperLab_2026-12-03T16-46-33Z",
        }
        doc_targets: list[Path] = []
        for path in iter_repo_files(REPO_ROOT, exclude_dirs=hyg_exclude_dirs):
            rel = path.relative_to(REPO_ROOT)
            rel_str = rel.as_posix()
            if (
                rel_str.startswith(("tests/e2e/", "ios/EsperLab/", "tools/lab/", "EsperLab_"))
                or any(part.endswith("Logs") or part.startswith("EsperLab_") for part in rel.parts)
                or "EsperCore.xcframework" in rel.parts
                or path.suffix in binary_suffixes
            ):
                continue
            if path.suffix == ".md" or rel_str.startswith(scan_prefixes):
                doc_targets.append(path)

        for path in doc_targets:
            text = path.read_text(encoding="utf-8", errors="replace")
            rel_str = path.relative_to(REPO_ROOT).as_posix()
            for token in banned_doc_tokens:
                if token in text:
                    violations.append(f"{rel_str}: contains stale reference {token!r}")
            if rel_str.startswith(scan_prefixes):
                for token in banned_code_config_tokens:
                    if token in text:
                        violations.append(f"{rel_str}: contains stale config/team reference {token!r}")

        readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        if re.search(r"stanwski/(?:esper|lraf)\b", readme_text, re.IGNORECASE):
            violations.append("README.md: contains stale StanWski/Esper or StanWski/LRAF repository URL or badge")

        # 2. Cargo.toml package URL & unused x509-parser check.
        cargo_toml = tomllib.loads((REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        ws_pkg = cargo_toml.get("workspace", {}).get("package", {})
        repo_url = ws_pkg.get("repository", "")
        if "StanWski/EsperCam" not in repo_url:
            violations.append(f"Cargo.toml: [workspace.package].repository={repo_url!r} (expected StanWski/EsperCam)")
        ws_deps = cargo_toml.get("workspace", {}).get("dependencies", {})
        if "x509-parser" in ws_deps:
            violations.append("Cargo.toml: unused dependency 'x509-parser' still declared")

        # 3. Profile 2 blind-token FFI stubs absent from esper-ffi and Generated Swift/C headers.
        blind_tokens = (
            "BlindCaKey",
            "BlindBatch",
            "blind_token_requests",
            "finalize_blind_tokens",
            "blindTokenRequests",
            "finalizeBlindTokens",
        )
        for root_rel in ("crates/esper-ffi", "ios/EsperKit/Sources/EsperCore/Generated"):
            root_path = REPO_ROOT / root_rel
            for path in iter_repo_files(root_path):
                if path.suffix in {".a", ".so", ".dylib", ".png"}:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                rel_str = path.relative_to(REPO_ROOT).as_posix()
                for token in blind_tokens:
                    if token in text:
                        violations.append(f"{rel_str}: contains removed Profile 2 FFI stub {token!r}")

        # 4. Hardcoded Apple Team ID absent across iOS projects and scripts.
        team_id_re = re.compile(r"\bDEVELOPMENT_TEAM\s*=\s*[A-Z0-9]{10}\b")
        for root_rel in ("ios/EsperCam", "ios/EsperKit", "ios/EsperLab", "scripts"):
            root_path = REPO_ROOT / root_rel
            for path in iter_repo_files(root_path):
                if (
                    "EsperCore.xcframework" in path.parts
                    or "xcuserdata" in path.parts
                    or path.suffix in {".a", ".png", ".jpg", ".xcuserstate"}
                ):
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                if team_id_re.search(text):
                    violations.append(f"{path.relative_to(REPO_ROOT).as_posix()}: contains hardcoded DEVELOPMENT_TEAM")

        # 5. Info.plist timestamp.digicert.com HTTP ATS exception absent.
        plist_path = REPO_ROOT / "ios" / "EsperCam" / "Resources" / "Info.plist"
        if "timestamp.digicert.com" in plist_path.read_text(encoding="utf-8"):
            violations.append("ios/EsperCam/Resources/Info.plist: contains unused timestamp.digicert.com exception")

        # 6. Hardcoded /tmp/ path literals absent in tests, EsperKit, and scripts.
        tmp_literal_re = re.compile(r"""["']/tmp(?:/[^"'\n]*)?["']""")
        for root_rel in ("crates/esper-verify/tests", "ios/EsperKit", "scripts"):
            root_path = REPO_ROOT / root_rel
            for path in iter_repo_files(root_path):
                if "EsperCore.xcframework" in path.parts or path.suffix in {".a", ".png", ".jpg"}:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                match = tmp_literal_re.search(text)
                if match:
                    violations.append(
                        f"{path.relative_to(REPO_ROOT).as_posix()}: contains hardcoded /tmp literal {match.group(0)!r}"
                    )

        # 7. ADR-011 header marked Superseded by ADR-012.
        adr11 = REPO_ROOT / "docs" / "adr" / "ADR-011-l1-telemetry-peer-review-hardening.md"
        adr11_header = "\n".join(adr11.read_text(encoding="utf-8").splitlines()[:25])
        if "Superseded by ADR-012" not in adr11_header:
            violations.append(
                "docs/adr/ADR-011-l1-telemetry-peer-review-hardening.md: header missing 'Superseded by ADR-012'"
            )

        self.assertEqual(
            violations,
            [],
            "Stale reference / hygiene violations found:\n  - " + "\n  - ".join(violations),
        )

    def test_hyg_04_markdown_relative_links_resolve(self) -> None:
        exclude_dirs = {
            ".git",
            "target",
            ".agents",
            "__pycache__",
            ".ruff_cache",
            ".build",
            "DerivedData",
        }
        inline_link_re = re.compile(r'!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(([^)\s]+)(?:\s+"[^"]*")?\)')
        ref_def_re = re.compile(r"^\s*\[[^\]]+\]:\s*(\S+)")
        inline_code_re = re.compile(r"`[^`]*`")

        broken_links: list[str] = []
        checked_files = 0

        for path in iter_repo_files(REPO_ROOT, exclude_dirs=exclude_dirs):
            if path.suffix != ".md":
                continue
            rel_str = path.relative_to(REPO_ROOT).as_posix()
            if rel_str.startswith("tests/e2e/"):
                continue

            checked_files += 1
            fence_char = ""
            fence_len = 0
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()

            for lineno, raw_line in enumerate(lines, start=1):
                stripped = raw_line.lstrip()
                fence_match = re.match(r"^(`{3,}|~{3,})", stripped)
                if fence_match:
                    marker = fence_match.group(1)
                    if not fence_char:
                        fence_char = marker[0]
                        fence_len = len(marker)
                        continue
                    if marker[0] == fence_char and len(marker) >= fence_len:
                        fence_char = ""
                        fence_len = 0
                        continue

                if fence_char:
                    continue

                cleaned_line = inline_code_re.sub("", raw_line)
                targets = inline_link_re.findall(cleaned_line)
                ref_match = ref_def_re.match(cleaned_line)
                if ref_match:
                    targets.append(ref_match.group(1))

                for target in targets:
                    if target.startswith("<") and target.endswith(">"):
                        target = target[1:-1]
                    if target.startswith(("http://", "https://", "mailto:", "tel:", "#")):
                        continue
                    target_path = target.split("#", 1)[0].split("?", 1)[0]
                    if not target_path:
                        continue
                    resolved = Path(os.path.normpath(path.parent / target_path))
                    if not resolved.exists():
                        broken_links.append(f"{rel_str}:{lineno} -> {target} (resolved {resolved})")

        self.assertGreater(checked_files, 0, "No markdown files discovered for link check")
        self.assertEqual(
            broken_links,
            [],
            "Broken markdown relative links found:\n  - " + "\n  - ".join(broken_links),
        )


class WorkspaceGateTests(unittest.TestCase):
    """HYG-05: Workspace Rust Quality Gate & Optional Schema/Supply-Chain Tools."""

    def test_hyg_05_cargo_fmt_check(self) -> None:
        cmd = ["cargo", "fmt", "--all", "--", "--check"]
        proc = run_cmd(cmd)
        self.assertEqual(proc.returncode, 0, format_proc_diag(cmd, proc))

    def test_hyg_05_cargo_clippy_clean_without_manifest_warnings(self) -> None:
        cmd = ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]
        proc = run_cmd(cmd)
        self.assertEqual(proc.returncode, 0, format_proc_diag(cmd, proc))

        stderr_lower = proc.stderr.lower()
        for banned_warn in (
            "unused dependency",
            "unused_dependencies",
            "missing_lints_inheritance",
        ):
            self.assertNotIn(
                banned_warn,
                stderr_lower,
                f"Cargo emitted workspace manifest warning ({banned_warn}):\n{proc.stderr}",
            )

    def test_hyg_05_cargo_test_workspace_all_targets(self) -> None:
        cmd = ["cargo", "test", "--workspace", "--all-targets"]
        proc = run_cmd(cmd)
        self.assertEqual(proc.returncode, 0, format_proc_diag(cmd, proc))

    def test_hyg_05_cddl_validation(self) -> None:
        cddl_files = [
            REPO_ROOT / "docs" / "format" / "cddl" / "esper-v1.cddl",
            REPO_ROOT / "docs" / "format" / "cddl" / "scorecard.cddl",
        ]
        for cddl_file in cddl_files:
            self.assertTrue(
                cddl_file.is_file() and cddl_file.stat().st_size > 0,
                f"Missing/empty CDDL schema: {cddl_file}",
            )

        cddl_bin = shutil.which("cddl")
        if not cddl_bin:
            msg = "Optional tool 'cddl' not installed on PATH"
            if _CONFIG.get("strict_tools"):
                self.fail(msg)
            self.skipTest(msg)

        for cddl_file in cddl_files:
            cmd = [cddl_bin, "compile-cddl", "--cddl", str(cddl_file)]
            proc = run_cmd(cmd)
            self.assertEqual(proc.returncode, 0, format_proc_diag(cmd, proc))

    def test_hyg_05_cargo_deny(self) -> None:
        deny_toml = REPO_ROOT / "deny.toml"
        self.assertTrue(deny_toml.is_file() and deny_toml.stat().st_size > 0, "Missing/empty deny.toml")

        has_cargo_deny = shutil.which("cargo-deny") is not None
        if not has_cargo_deny:
            ver_proc = run_cmd(["cargo", "deny", "--version"])
            has_cargo_deny = ver_proc.returncode == 0

        if not has_cargo_deny:
            msg = "Optional tool 'cargo-deny' not installed on PATH"
            if _CONFIG.get("strict_tools"):
                self.fail(msg)
            self.skipTest(msg)

        cmd = ["cargo", "deny", "check", "licenses", "bans", "sources"]
        proc = run_cmd(cmd)
        self.assertEqual(proc.returncode, 0, format_proc_diag(cmd, proc))


def build_suite(mode: str) -> unittest.TestSuite:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    functional_classes = (
        Tier1SmokeTests,
        Tier2ConformanceTests,
        Tier3RoundtripAndCliTests,
        Tier4ArchitectureAndFfiTests,
    )
    hygiene_classes = (
        PublishHygieneTests,
        WorkspaceGateTests,
    )

    if mode in ("all", "functional"):
        for cls in functional_classes:
            suite.addTests(loader.loadTestsFromTestCase(cls))
    if mode in ("all", "hygiene"):
        for cls in hygiene_classes:
            suite.addTests(loader.loadTestsFromTestCase(cls))
    return suite


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run EsperCam opaque-box E2E and publish-readiness verification tests."
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--all",
        action="store_true",
        help="Run Functional Tiers 1-4 + Publish-Readiness Hygiene + Workspace Gate (default).",
    )
    mode_group.add_argument(
        "--functional-only",
        action="store_true",
        help="Run Functional Tiers 1-4 only.",
    )
    mode_group.add_argument(
        "--hygiene-only",
        action="store_true",
        help="Run Publish-Readiness Hygiene + Workspace Gate only.",
    )
    parser.add_argument(
        "--esper-bin",
        type=str,
        default=None,
        help="Optional path to prebuilt esper CLI binary (skips `cargo build -p esper-cli`).",
    )
    parser.add_argument(
        "--strict-tools",
        action="store_true",
        help="Fail instead of [SKIP] when optional external tools (cddl, cargo-deny) are missing.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Verbose unittest output.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.functional_only:
        mode = "functional"
    elif args.hygiene_only:
        mode = "hygiene"
    else:
        mode = "all"

    _CONFIG["esper_bin"] = args.esper_bin
    _CONFIG["strict_tools"] = args.strict_tools
    _CONFIG["verbose"] = args.verbose

    suite = build_suite(mode)
    runner = unittest.TextTestRunner(
        stream=sys.stdout,
        verbosity=2 if args.verbose else 1,
    )
    result = runner.run(suite)

    if result.skipped:
        print("\nSkipped checks:")
        for test_case, reason in result.skipped:
            print(f"  [SKIP] {test_case.id()}: {reason}")

    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
