"""EsperCam release security audit workflow (run_workflow).

Usage:
    run_workflow(
        ScriptPath="<repo>/.agents/workflows/release-security-audit.py",
        Description="EsperCam release security audit",
        Args={"model": "flash"},
    )

Optional Args:
    model (str): Model tier for parallel audit agents ("flash", "pro", or "inherit"). Default: "flash".
    base_ref (str): Optional git ref (e.g. "main"). Tells agents to inspect `git diff <base_ref>...HEAD`
        in addition to checking repo-wide invariants.
    max_tokens (int): Token budget cap across parallel agents. Default: 600000.
    max_seconds (int): Wall-clock budget cap in seconds for Phase 2. Default: 600.
"""

import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(WORKSPACES[0]).resolve() if WORKSPACES else Path.cwd().resolve()
MODEL = str(args.get("model", "flash"))
BASE_REF = str(args.get("base_ref", "")).strip()
MAX_TOKENS = int(args.get("max_tokens", 600_000))
MAX_SECONDS = int(args.get("max_seconds", 600))

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

AUDIT_SCHEMA = {
    "type": "object",
    "properties": {
        "track": {"type": "string"},
        "status": {"type": "string", "enum": ["pass", "findings"]},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low"],
                    },
                    "file": {"type": "string"},
                    "symbol": {"type": "string"},
                    "issue": {"type": "string"},
                    "evidence": {"type": "string"},
                    "recommendation": {"type": "string"},
                },
                "required": [
                    "severity",
                    "file",
                    "symbol",
                    "issue",
                    "evidence",
                    "recommendation",
                ],
            },
        },
        "checked_files": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["track", "status", "findings", "checked_files"],
}


def run_gate(name: str, cmd: list[str], required_bin: str | None = None, timeout: int = 120) -> dict:
    if required_bin and shutil.which(required_bin) is None:
        return {
            "name": name,
            "status": f"SKIPPED ({required_bin} not installed)",
            "detail": "",
        }
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"name": name, "status": "FAIL", "detail": str(exc)}

    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    tail = "\n".join(output.splitlines()[-12:])
    if proc.returncode == 0:
        return {"name": name, "status": "PASS", "detail": tail}
    return {"name": name, "status": f"FAIL (exit {proc.returncode})", "detail": tail}


def has_cargo_subcommand(subcmd: str) -> bool:
    if shutil.which("cargo") is None:
        return False
    try:
        proc = subprocess.run(
            ["cargo", subcmd, "--version"],
            cwd=str(REPO_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


# ------------------------------------------------------------------------------
# Phase 1: Deterministic Gates (0 LLM tokens)
# ------------------------------------------------------------------------------
phase("Deterministic Gates")

gate_results = [
    run_gate(
        "Dependency Layering Rules",
        ["python3", "-B", "scripts/check-dependency-rules.py"],
        required_bin="python3",
    ),
    run_gate(
        "Publish Hygiene Tests",
        ["python3", "-B", "-m", "unittest", "tests.e2e.run_e2e.PublishHygieneTests"],
        required_bin="python3",
    ),
    run_gate(
        "Rust Formatting",
        ["cargo", "fmt", "--all", "--", "--check"],
        required_bin="cargo",
    ),
]

if has_cargo_subcommand("deny"):
    gate_results.append(
        run_gate(
            "Cargo Deny",
            ["cargo", "deny", "check", "advisories", "licenses", "bans", "sources"],
            required_bin="cargo",
        )
    )
else:
    gate_results.append(
        {
            "name": "Cargo Deny",
            "status": "SKIPPED (cargo-deny not installed)",
            "detail": "",
        }
    )

if shutil.which("cddl") is not None:
    gate_results.append(
        run_gate(
            "CDDL esper-v1.cddl",
            ["cddl", "compile-cddl", "--cddl", "docs/format/cddl/esper-v1.cddl"],
            required_bin="cddl",
        )
    )
    gate_results.append(
        run_gate(
            "CDDL scorecard.cddl",
            ["cddl", "compile-cddl", "--cddl", "docs/format/cddl/scorecard.cddl"],
            required_bin="cddl",
        )
    )
else:
    gate_results.append(
        {
            "name": "CDDL Compile Checks",
            "status": "SKIPPED (cddl not installed)",
            "detail": "",
        }
    )

for g in gate_results:
    log(f"[{g['status']}] {g['name']}")

# ------------------------------------------------------------------------------
# Phase 2: Parallel Security Audit
# ------------------------------------------------------------------------------
phase("Parallel Security Audit")

diff_note = (
    f"\nFocus extra attention on changes in `git diff {BASE_REF}...HEAD` while still checking "
    "the repo-wide invariants listed below.\n"
    if BASE_REF
    else "\nInspect the current repository state thoroughly.\n"
)

TRACKS = [
    {
        "track": "Parser & Panic Audit",
        "role": "Parser & Panic Auditor",
        "prompt": (
            "Audit EsperCam parsers, verifiers, and FFI boundaries for fail-closed safety.\n"
            "Scope: crates/esper-bmff, crates/esper-jpeg, crates/esper-jumbf, "
            "crates/esper-manifest, crates/esper-attest, crates/esper-verify, crates/esper-ffi.\n"
            f"{diff_note}\n"
            "Check:\n"
            "1. unwrap(), expect(), panic!(), or unchecked indexing on untrusted media/manifest/certificate inputs.\n"
            "2. Integer overflows or unbounded allocations on malformed box/marker/CBOR lengths.\n"
            "3. Non-canonical CBOR acceptance or truncated stream acceptance.\n"
            "4. Core library crates retain `#![forbid(unsafe_code)]`; every `unsafe` block in `crates/esper-ffi` has a `// SAFETY:` comment proving memory and concurrency invariants.\n"
            "Return structured findings with exact file paths, symbols, and concrete evidence. "
            "If no real issues exist, return status 'pass' and an empty findings list."
        ),
    },
    {
        "track": "Crypto, Zeroization & Redaction Audit",
        "role": "Crypto & Zeroization Auditor",
        "prompt": (
            "Audit EsperCam cryptographic invariants, secret zeroization, and redaction secrecy.\n"
            "Scope: crates/esper-crypto, crates/esper-l2, crates/esper-attest, "
            "crates/esper-redact, crates/esper-ffi, docs/format/cddl/esper-v1.cddl.\n"
            f"{diff_note}\n"
            "Check:\n"
            "1. Domain separation tags in code match `docs/format/cddl/esper-v1.cddl` byte-for-byte.\n"
            "2. Ephemeral signing keys and software ML-DSA seeds are zeroized in memory (`Zeroizing` / in-place wipe) on drop/termination.\n"
            "3. Strict verification rejects mock/test roots (`SOFTWARE_MOCK_ROOT` / `UNKNOWN_UNTRUSTED`) with no silent downgrade or fallback.\n"
            "4. Redacted regions (JPEG DCT wiping, fMP4 audio muting, GGM seed-tree puncturing) prevent recovery of redacted payloads or salts.\n"
            "5. Standards-only primitives (SHA-256, HMAC-SHA256, Ed25519, ECDSA P-256, ML-DSA-65, RFC 9474, RFC 3161).\n"
            "Return structured findings with exact file paths, symbols, and concrete evidence. "
            "If no real issues exist, return status 'pass' and an empty findings list."
        ),
    },
    {
        "track": "Spec, Vector & Doc Honesty Audit",
        "role": "Spec & Honesty Auditor",
        "prompt": (
            "Audit EsperCam documentation honesty and spec/vector synchronization.\n"
            "Scope: README.md, SECURITY.md, docs/threat-model.md, docs/verification.md, "
            "docs/architecture.md, docs/format/, docs/adr/, test-vectors/.\n"
            f"{diff_note}\n"
            "Cross-check documented security guarantees, App Attest/TSA status, and v0.1.0 "
            "limitations against actual code in crates/esper-attest, crates/esper-verify, "
            "and crates/esper-manifest.\n"
            "Flag:\n"
            "1. Overclaimed guarantees or flags emitted without the underlying cryptographic check.\n"
            "2. Stale limitations or outdated counts/names across README.md, SECURITY.md, docs/, and test-vectors/README.md.\n"
            "3. Wire-format or domain-tag drift between docs/format/cddl/ and Rust implementations.\n"
            "Return structured findings with exact file paths, symbols, and concrete evidence. "
            "If no real issues exist, return status 'pass' and an empty findings list."
        ),
    },
    {
        "track": "Telemetry Determinism & Calibration Audit",
        "role": "Telemetry Determinism Auditor",
        "prompt": (
            "Audit EsperCam Layer 1 physical telemetry for determinism and calibration parity.\n"
            "Scope: crates/esper-telemetry, crates/esper-l1, docs/format/cddl/scorecard.cddl, "
            "docs/adr/ADR-012-stage3-holistic-l1-v1.md, tools/lab/stage3_deterministic.py.\n"
            f"{diff_note}\n"
            "Check:\n"
            "1. Cross-architecture determinism (IEEE-754 f64 via `libm`; avoid platform-dependent transcendental calls or non-deterministic HashMap iteration).\n"
            "2. Leaf 0 canonical CBOR `<= 128` byte bounds and strict handling of unknown/oversized `ext_id` values.\n"
            "3. Symmetric estimators (no noise floor computed over a filtered subset while scoring residuals over an unfiltered set) and no ungrounded constants.\n"
            "4. Parity between thresholds/algorithms in `tools/lab/stage3_deterministic.py`, `ADR-012`, and `crates/esper-telemetry`.\n"
            "Return structured findings with exact file paths, symbols, and concrete evidence. "
            "If no real issues exist, return status 'pass' and an empty findings list."
        ),
    },
]

audit_results: list[dict] = []
budget_note = ""


async def run_tracks(scope):
    return await parallel(
        TRACKS,
        lambda t: agent(
            t["prompt"],
            schema=AUDIT_SCHEMA,
            role=t["role"],
            type_name="research",
            model=MODEL,
        ),
    )


try:
    audit_results = await with_budget(
        run_tracks,
        max_tokens=MAX_TOKENS,
        max_agents=5,
        max_seconds=MAX_SECONDS,
    )
    log(f"Completed {len(audit_results)} audit tracks.")
except BudgetExceeded as exc:
    budget_note = f"Phase 2 stopped early due to budget limit: {exc}"
    log(budget_note)

# ------------------------------------------------------------------------------
# Phase 3: Consolidated Report
# ------------------------------------------------------------------------------
phase("Consolidated Report")

lines = ["# EsperCam Release Security Audit", ""]
if BASE_REF:
    lines.append(f"- **Diff focus:** `{BASE_REF}...HEAD`")
lines.append(f"- **Model tier:** `{MODEL}`")
if budget_note:
    lines.append(f"- **Budget notice:** {budget_note}")
lines.append("")

lines.append("## Phase 1 — Deterministic Gates")
lines.append("")
lines.append("| Gate | Status |")
lines.append("| --- | --- |")
for g in gate_results:
    lines.append(f"| {g['name']} | {g['status']} |")
for g in gate_results:
    if g["status"].startswith("FAIL") and g["detail"]:
        lines.append("")
        lines.append(f"**{g['name']} output:**")
        lines.append("```text")
        lines.append(g["detail"])
        lines.append("```")

lines.append("")
lines.append("## Phase 2 — Parallel Audit Findings")
lines.append("")

all_findings = []
for res in audit_results:
    track_name = res.get("track", "unknown")
    checked = res.get("checked_files", [])
    track_findings = res.get("findings", [])
    lines.append(
        f"- **{track_name}**: `{res.get('status', 'unknown')}` "
        f"({len(track_findings)} finding(s), {len(checked)} file(s) checked)"
    )
    for finding in track_findings:
        item = dict(finding)
        item["track"] = track_name
        all_findings.append(item)

all_findings.sort(key=lambda f: SEVERITY_ORDER.get(f.get("severity", "low"), 99))

if not all_findings:
    lines.append("")
    lines.append("No findings reported by completed audit tracks.")
else:
    lines.append("")
    lines.append("| Severity | Track | Location | Issue |")
    lines.append("| --- | --- | --- | --- |")
    for f in all_findings:
        loc = f"`{f.get('file', '')}` (`{f.get('symbol', '')}`)"
        lines.append(
            f"| **{f.get('severity', '').upper()}** | {f.get('track', '')} | {loc} | {f.get('issue', '')} |"
        )
    lines.append("")
    for idx, f in enumerate(all_findings, 1):
        lines.append(
            f"### {idx}. [{f.get('severity', '').upper()}] {f.get('track', '')} — "
            f"`{f.get('file', '')}` (`{f.get('symbol', '')}`)"
        )
        lines.append(f"- **Issue:** {f.get('issue', '')}")
        lines.append(f"- **Evidence:** {f.get('evidence', '')}")
        lines.append(f"- **Recommendation:** {f.get('recommendation', '')}")
        lines.append("")

usage = tokens_used()
lines.append("## Token Usage")
lines.append("")
lines.append(
    f"- Total: `{usage.get('total_tokens', 0)}` "
    f"(input: `{usage.get('input_tokens', 0)}`, "
    f"output: `{usage.get('output_tokens', 0)}`, "
    f"cache_read: `{usage.get('cache_read_tokens', 0)}`)"
)

report = "\n".join(lines)
print(report)
