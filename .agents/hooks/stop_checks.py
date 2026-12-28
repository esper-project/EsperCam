#!/usr/bin/env python3
"""Stop hook: runs targeted formatting, layering, and FFI drift checks once per turn."""

import sys

sys.dont_write_bytecode = True

import json
import subprocess
from pathlib import Path


def emit(payload: dict) -> None:
    print(json.dumps(payload))


def resolve_repo_root(payload: dict) -> Path:
    workspace_paths = payload.get("workspacePaths")
    if isinstance(workspace_paths, list) and workspace_paths and isinstance(workspace_paths[0], str):
        return Path(workspace_paths[0]).resolve()
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd:
        return Path(cwd).resolve()
    return Path(__file__).resolve().parents[2]


def tail_output(proc: subprocess.CompletedProcess[str], limit: int = 20) -> str:
    combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    lines = combined.splitlines()
    return "\n".join(lines[-limit:]) if lines else "<no output>"


def main() -> None:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            emit({"decision": "allow"})
            return
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            emit({"decision": "allow"})
            return
    except Exception:
        emit({"decision": "allow"})
        return

    if (
        payload.get("terminationReason") != "NO_TOOL_CALL"
        or bool(payload.get("continuationActive"))
        or payload.get("fullyIdle") is False
    ):
        emit({"decision": "allow"})
        return

    artifact_dir = payload.get("artifactDirectoryPath")
    if not isinstance(artifact_dir, str) or not artifact_dir.strip():
        emit({"decision": "allow"})
        return

    conv_id = payload.get("conversationId")
    if not isinstance(conv_id, str) or not conv_id.strip():
        conv_id = "default"

    state_file = Path(artifact_dir) / "scratch" / ".esper_edited_files.json"
    if not state_file.is_file():
        emit({"decision": "allow"})
        return

    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
        if not isinstance(state, dict):
            emit({"decision": "allow"})
            return
    except Exception:
        emit({"decision": "allow"})
        return

    edited = state.get(conv_id)
    if not isinstance(edited, list) or not edited:
        emit({"decision": "allow"})
        return

    # Clear tracked edits before running checks to prevent repeat nagging.
    state[conv_id] = []
    try:
        state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except OSError:
        pass

    repo_root = resolve_repo_root(payload)
    edited_paths = [p for p in edited if isinstance(p, str)]
    issues: list[str] = []

    if any(p.endswith(".rs") for p in edited_paths):
        try:
            proc = subprocess.run(
                ["cargo", "fmt", "--all", "--", "--check"],
                cwd=str(repo_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            if proc.returncode != 0:
                issues.append(
                    "Rust formatting check failed (`cargo fmt --all -- --check`). "
                    "Run `cargo fmt --all` before finishing."
                )
        except (OSError, subprocess.TimeoutExpired):
            pass

    if any(p.endswith("Cargo.toml") for p in edited_paths):
        script_path = repo_root / "scripts" / "check-dependency-rules.py"
        if script_path.is_file():
            try:
                proc = subprocess.run(
                    [sys.executable, "-B", str(script_path)],
                    cwd=str(repo_root),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                if proc.returncode != 0:
                    issues.append(
                        "Crate dependency layering check failed (`scripts/check-dependency-rules.py`):\n"
                        + tail_output(proc)
                    )
            except (OSError, subprocess.TimeoutExpired):
                pass

    touched_ffi = any(p.startswith("crates/esper-ffi/") for p in edited_paths)
    touched_generated = any(
        p.startswith("ios/EsperKit/Sources/EsperCore/Generated/") for p in edited_paths
    )
    if touched_ffi and not touched_generated:
        try:
            proc = subprocess.run(
                ["git", "status", "--porcelain", "ios/EsperKit/Sources/EsperCore/Generated"],
                cwd=str(repo_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if proc.returncode == 0 and not (proc.stdout or "").strip():
                issues.append(
                    "crates/esper-ffi/ was modified without updating "
                    "ios/EsperKit/Sources/EsperCore/Generated. "
                    "Run ./scripts/build-xcframework.sh release or note why binding regeneration is deferred."
                )
        except (OSError, subprocess.TimeoutExpired):
            pass

    if issues:
        emit({"decision": "continue", "reason": "\n\n".join(issues)})
    else:
        emit({"decision": "allow"})


if __name__ == "__main__":
    main()
