#!/usr/bin/env python3
"""PostToolUse hook: records repo-relative paths edited during a turn."""

import sys

sys.dont_write_bytecode = True

import json
from pathlib import Path


def resolve_repo_root(payload: dict) -> Path:
    workspace_paths = payload.get("workspacePaths")
    if isinstance(workspace_paths, list) and workspace_paths and isinstance(workspace_paths[0], str):
        return Path(workspace_paths[0]).resolve()
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd:
        return Path(cwd).resolve()
    return Path(__file__).resolve().parents[2]


def extract_edited_path(payload: dict) -> str | None:
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return None
    args = tool_call.get("args")
    if not isinstance(args, dict):
        return None
    for key in ("Path", "TargetFile", "AbsolutePath"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def main() -> None:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            print("{}")
            return
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            print("{}")
            return
        if payload.get("error"):
            print("{}")
            return

        artifact_dir = payload.get("artifactDirectoryPath")
        if not isinstance(artifact_dir, str) or not artifact_dir.strip():
            print("{}")
            return

        edited_raw = extract_edited_path(payload)
        if not edited_raw:
            print("{}")
            return

        repo_root = resolve_repo_root(payload)
        edited_path = Path(edited_raw)
        if not edited_path.is_absolute():
            edited_path = (repo_root / edited_path).resolve()
        else:
            edited_path = edited_path.resolve()

        try:
            rel_path = edited_path.relative_to(repo_root).as_posix()
        except ValueError:
            print("{}")
            return

        conv_id = payload.get("conversationId")
        if not isinstance(conv_id, str) or not conv_id.strip():
            conv_id = "default"

        scratch_dir = Path(artifact_dir) / "scratch"
        scratch_dir.mkdir(parents=True, exist_ok=True)
        state_file = scratch_dir / ".esper_edited_files.json"

        state: dict[str, list[str]] = {}
        if state_file.is_file():
            try:
                loaded = json.loads(state_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    state = loaded
            except (OSError, json.JSONDecodeError):
                state = {}

        entries = state.get(conv_id)
        if not isinstance(entries, list):
            entries = []
        if rel_path not in entries:
            entries.append(rel_path)
        state[conv_id] = entries

        state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except Exception:
        pass
    print("{}")


if __name__ == "__main__":
    main()
