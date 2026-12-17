#!/usr/bin/env python3
"""
Validates Esper workspace architectural dependency rules (layering & docs/adr/):
- Hierarchy levels:
    Level 0: esper-types
    Level 1: esper-crypto
    Level 2: esper-l1, esper-telemetry, esper-l2, esper-bmff, esper-jpeg, esper-jumbf
    Level 3: esper-manifest, esper-attest
    Level 4: esper-redact, esper-verify, esper-net
    Level 5: esper-ffi, esper-cli, blind-ca
- Downward rule: Crate at level X can only depend on crates at level < X
  (except intra-level dependencies if explicitly documented).
- Media blindness rule: esper-l2 MUST NOT depend directly or transitively on any media crate
  (esper-bmff, esper-jpeg, esper-jumbf, esper-l1).
"""

import json
import subprocess
import sys

LEVELS = {
    "esper-types": 0,
    "esper-crypto": 1,
    "esper-l1": 2,
    "esper-telemetry": 2,
    "esper-l2": 2,
    "esper-bmff": 2,
    "esper-jpeg": 2,
    "esper-jumbf": 2,
    "esper-manifest": 3,
    "esper-attest": 3,
    "esper-redact": 4,
    "esper-verify": 4,
    "esper-net": 4,
    "esper-ffi": 5,
    "esper-cli": 5,
    "esper-wasm": 5,
    "blind-ca": 5,
}

MEDIA_CRATES = {"esper-bmff", "esper-jpeg", "esper-jumbf", "esper-l1"}

def get_metadata():
    cmd = ["cargo", "metadata", "--format-version", "1", "--no-deps"]
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
    return json.loads(res.stdout)

def main():
    metadata = get_metadata()
    packages = {pkg["name"]: pkg for pkg in metadata["packages"] if pkg["name"] in LEVELS}
    
    errors = []
    
    for name, pkg in packages.items():
        src_level = LEVELS[name]
        for dep in pkg["dependencies"]:
            dep_name = dep["name"]
            if dep_name not in LEVELS:
                continue
            dst_level = LEVELS[dep_name]
            
            # Rule 1: strictly downward (dst_level < src_level)
            if dst_level >= src_level:
                errors.append(
                    f"Downward rule violation: '{name}' (level {src_level}) depends on '{dep_name}' (level {dst_level})."
                )
            
            # Rule 2: esper-l2 MUST NOT depend on any media crate
            if name == "esper-l2" and dep_name in MEDIA_CRATES:
                errors.append(
                    f"Layer 2 blindness violation: 'esper-l2' MUST NOT depend on media crate '{dep_name}'."
                )

    if errors:
        print("Dependency rule check FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        sys.exit(1)

    print(f"Dependency rule check PASSED: all {len(packages)} workspace crates comply with workspace layering rules.")

if __name__ == "__main__":
    main()
