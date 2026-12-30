#!/usr/bin/env python3
"""Classify changed repository paths into CI job flags for GitHub Actions."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ALL_KEYS = ("cddl", "rust", "cargo_deny", "e2e", "ios")
ALL_TRUE_FILES = {".github/workflows/ci.yml", "scripts/ci-changed-areas.py"}

RUST_PREFIXES = ("crates/", "services/", "test-vectors/", ".cargo/")
RUST_FILES = {"Cargo.toml", "Cargo.lock", ".rustfmt.toml", "clippy.toml"}

CARGO_DENY_FILES = {"Cargo.toml", "Cargo.lock", "deny.toml"}
CARGO_MANIFEST_PREFIXES = ("crates/", "services/")

IOS_PREFIXES = ("ios/", ".cargo/")
IOS_FILES = {"scripts/build-xcframework.sh", "Cargo.toml", "Cargo.lock"}
IOS_EXCLUDED_CRATES = ("crates/esper-wasm/", "crates/esper-cli/", "crates/esper-net/")

ZERO_SHA = "0" * 40


def classify_paths(paths: list[str]) -> dict[str, bool]:
    """Return CI area flags for a list of repo-relative POSIX paths."""
    flags = {k: False for k in ALL_KEYS}

    for raw in paths:
        path = raw.strip()
        while path.startswith("./"):
            path = path[2:]
        if not path:
            continue

        if path in ALL_TRUE_FILES:
            return {k: True for k in ALL_KEYS}

        if path.startswith("docs/format/cddl/"):
            flags["cddl"] = True

        if path in RUST_FILES or path.startswith(RUST_PREFIXES):
            flags["rust"] = True
            flags["e2e"] = True

        if path in CARGO_DENY_FILES or (
            path.startswith(CARGO_MANIFEST_PREFIXES) and path.endswith("/Cargo.toml")
        ):
            flags["cargo_deny"] = True

        if path.startswith("tests/") or path == "scripts/check-dependency-rules.py":
            flags["e2e"] = True

        is_ios_doc = path.startswith("ios/") and path.endswith(".md")
        if (
            path in IOS_FILES
            or (path.startswith(IOS_PREFIXES) and not is_ios_doc)
            or (path.startswith("crates/") and not path.startswith(IOS_EXCLUDED_CRATES))
        ):
            flags["ios"] = True

    return flags


def _commit_exists(sha: str) -> bool:
    res = subprocess.run(
        ["git", "cat-file", "-e", f"{sha}^{{commit}}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return res.returncode == 0


def detect_changed_paths(event_name: str, base_sha: str, head_sha: str) -> list[str] | None:
    """Return changed file paths via git diff, or None to fail closed (run all jobs)."""
    if event_name == "workflow_dispatch" or not base_sha or base_sha == ZERO_SHA or not head_sha:
        return None

    if not _commit_exists(base_sha) or not _commit_exists(head_sha):
        return None

    cmd = (
        ["git", "diff", "--name-only", f"{base_sha}...{head_sha}"]
        if event_name == "pull_request"
        else ["git", "diff", "--name-only", base_sha, head_sha]
    )
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if res.returncode != 0:
        print(f"git diff failed (rc={res.returncode}): {res.stderr.strip()}", file=sys.stderr)
        return None

    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


def run_self_test() -> int:
    """Verify path classification rules against representative repository paths."""
    cases: list[tuple[list[str], dict[str, bool]]] = [
        ([], {"cddl": False, "rust": False, "cargo_deny": False, "e2e": False, "ios": False}),
        (["web/index.html"], {"cddl": False, "rust": False, "cargo_deny": False, "e2e": False, "ios": False}),
        (["docs/threat-model.md"], {"cddl": False, "rust": False, "cargo_deny": False, "e2e": False, "ios": False}),
        (["ios/README.md"], {"cddl": False, "rust": False, "cargo_deny": False, "e2e": False, "ios": False}),
        (["ios/EsperCam/NOTES.md"], {"cddl": False, "rust": False, "cargo_deny": False, "e2e": False, "ios": False}),
        (
            ["docs/format/cddl/esper-v1.cddl"],
            {"cddl": True, "rust": False, "cargo_deny": False, "e2e": False, "ios": False},
        ),
        (
            ["crates/esper-wasm/src/lib.rs"],
            {"cddl": False, "rust": True, "cargo_deny": False, "e2e": True, "ios": False},
        ),
        (
            ["crates/esper-cli/src/main.rs"],
            {"cddl": False, "rust": True, "cargo_deny": False, "e2e": True, "ios": False},
        ),
        (
            ["crates/esper-net/src/lib.rs"],
            {"cddl": False, "rust": True, "cargo_deny": False, "e2e": True, "ios": False},
        ),
        (
            ["crates/esper-verify/src/lib.rs"],
            {"cddl": False, "rust": True, "cargo_deny": False, "e2e": True, "ios": True},
        ),
        (
            ["crates/esper-verify/Cargo.toml"],
            {"cddl": False, "rust": True, "cargo_deny": True, "e2e": True, "ios": True},
        ),
        (
            ["crates/esper-wasm/Cargo.toml"],
            {"cddl": False, "rust": True, "cargo_deny": True, "e2e": True, "ios": False},
        ),
        (
            ["services/blind-ca/src/main.rs"],
            {"cddl": False, "rust": True, "cargo_deny": False, "e2e": True, "ios": False},
        ),
        (
            ["ios/EsperCam/App.swift"],
            {"cddl": False, "rust": False, "cargo_deny": False, "e2e": False, "ios": True},
        ),
        (
            ["scripts/build-xcframework.sh"],
            {"cddl": False, "rust": False, "cargo_deny": False, "e2e": False, "ios": True},
        ),
        (
            ["scripts/check-dependency-rules.py"],
            {"cddl": False, "rust": False, "cargo_deny": False, "e2e": True, "ios": False},
        ),
        (
            ["tests/e2e/run_e2e.py"],
            {"cddl": False, "rust": False, "cargo_deny": False, "e2e": True, "ios": False},
        ),
        (
            ["deny.toml"],
            {"cddl": False, "rust": False, "cargo_deny": True, "e2e": False, "ios": False},
        ),
        (
            ["Cargo.lock"],
            {"cddl": False, "rust": True, "cargo_deny": True, "e2e": True, "ios": True},
        ),
        (
            [".github/workflows/ci.yml"],
            {"cddl": True, "rust": True, "cargo_deny": True, "e2e": True, "ios": True},
        ),
        (
            ["./.github/workflows/ci.yml"],
            {"cddl": True, "rust": True, "cargo_deny": True, "e2e": True, "ios": True},
        ),
        (
            [".cargo/config.toml"],
            {"cddl": False, "rust": True, "cargo_deny": False, "e2e": True, "ios": True},
        ),
        (
            [".rustfmt.toml"],
            {"cddl": False, "rust": True, "cargo_deny": False, "e2e": True, "ios": False},
        ),
        (
            ["scripts/ci-changed-areas.py"],
            {"cddl": True, "rust": True, "cargo_deny": True, "e2e": True, "ios": True},
        ),
    ]

    for paths, expected in cases:
        actual = classify_paths(paths)
        if actual != expected:
            print(f"FAIL for {paths}: expected {expected}, got {actual}", file=sys.stderr)
            return 1

    print(f"Self-test PASSED ({len(cases)} cases).")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--self-test" in args:
        return run_self_test()

    event_name = os.environ.get("EVENT_NAME", "")
    base_sha = os.environ.get("BASE_SHA", "")
    head_sha = os.environ.get("HEAD_SHA", "")
    github_output = os.environ.get("GITHUB_OUTPUT", "")

    changed = detect_changed_paths(event_name, base_sha, head_sha)
    if changed is None:
        flags = {k: True for k in ALL_KEYS}
        print(
            f"Fail-closed: running all CI areas "
            f"(event={event_name!r}, base={base_sha!r}, head={head_sha!r})."
        )
    else:
        flags = classify_paths(changed)
        print(f"Detected {len(changed)} changed file(s) for event={event_name!r}:")
        for path in changed[:50]:
            print(f"  - {path}")
        if len(changed) > 50:
            print(f"  ... ({len(changed) - 50} more)")

    for key in ALL_KEYS:
        val = "true" if flags[key] else "false"
        print(f"{key}={val}")

    if github_output:
        with Path(github_output).open("a", encoding="utf-8") as fh:
            for key in ALL_KEYS:
                val = "true" if flags[key] else "false"
                fh.write(f"{key}={val}\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
