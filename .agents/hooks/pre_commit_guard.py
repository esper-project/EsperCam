#!/usr/bin/env python3
"""PreToolUse hook: guards git commit commands against hygiene, format, and layering issues."""

import sys

sys.dont_write_bytecode = True

import json
import re
import subprocess
from pathlib import Path

GIT_COMMIT_RE = re.compile(r"(?:^|[;&|]\s*)git\s+(?:-[^\s]+\s+)*commit\b")

DISALLOWED_PREFIXES = (
    ".agents/teamwork/",
    "tools/lab/sessions/",
    "ios/EsperKit/Frameworks/EsperCore.xcframework/",
)
DISALLOWED_SUFFIXES = (
    "LocalSigning.xcconfig",
    ".xcuserstate",
    ".DS_Store",
)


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

    tool_call = payload.get("toolCall")
    args = tool_call.get("args") if isinstance(tool_call, dict) else None
    cmd = args.get("CommandLine", "") if isinstance(args, dict) else ""
    if not isinstance(cmd, str) or not GIT_COMMIT_RE.search(cmd):
        emit({"decision": "allow"})
        return

    repo_root = resolve_repo_root(payload)
    try:
        diff_proc = subprocess.run(
            ["git", "diff", "--cached", "--name-only"],
            cwd=str(repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        if diff_proc.returncode != 0:
            emit({"decision": "allow"})
            return
    except (OSError, subprocess.TimeoutExpired):
        emit({"decision": "allow"})
        return

    staged = [line.strip() for line in (diff_proc.stdout or "").splitlines() if line.strip()]
    if not staged:
        emit({"decision": "allow"})
        return

    bad_paths = [
        p
        for p in staged
        if p.startswith(DISALLOWED_PREFIXES) or p.endswith(DISALLOWED_SUFFIXES)
    ]
    if bad_paths:
        emit(
            {
                "decision": "deny",
                "reason": (
                    "Disallowed local or generated paths are staged for commit: "
                    + ", ".join(bad_paths)
                    + ". Unstage them before committing."
                ),
            }
        )
        return

    if any(p.endswith(".rs") for p in staged):
        try:
            fmt_proc = subprocess.run(
                ["cargo", "fmt", "--all", "--", "--check"],
                cwd=str(repo_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            if fmt_proc.returncode != 0:
                emit(
                    {
                        "decision": "deny",
                        "reason": (
                            "Rust formatting check failed (cargo fmt --all -- --check). "
                            "Run cargo fmt --all and re-stage before committing."
                        ),
                    }
                )
                return
        except (OSError, subprocess.TimeoutExpired):
            pass

    if any(p.endswith("Cargo.toml") for p in staged):
        script_path = repo_root / "scripts" / "check-dependency-rules.py"
        if script_path.is_file():
            try:
                dep_proc = subprocess.run(
                    [sys.executable, "-B", str(script_path)],
                    cwd=str(repo_root),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                if dep_proc.returncode != 0:
                    emit(
                        {
                            "decision": "deny",
                            "reason": (
                                "Crate dependency layering check failed "
                                "(scripts/check-dependency-rules.py):\n" + tail_output(dep_proc)
                            ),
                        }
                    )
                    return
            except (OSError, subprocess.TimeoutExpired):
                pass

    staged_ffi = any(p.startswith("crates/esper-ffi/") for p in staged)
    staged_generated = any(
        p.startswith("ios/EsperKit/Sources/EsperCore/Generated/") for p in staged
    )
    if staged_ffi and not staged_generated:
        emit(
            {
                "decision": "ask",
                "reason": (
                    "crates/esper-ffi/ is staged without updates to "
                    "ios/EsperKit/Sources/EsperCore/Generated. "
                    "Confirm commit or run ./scripts/build-xcframework.sh release first."
                ),
            }
        )
        return

    emit({"decision": "allow"})


if __name__ == "__main__":
    main()
