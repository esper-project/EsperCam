## Summary

<!-- Describe what changed and why. -->

## Verification

- [ ] `cargo test --workspace --all-targets`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo fmt --all -- --check`
- [ ] `python3 scripts/check-dependency-rules.py`
- [ ] `python3 tests/e2e/run_e2e.py --functional-only`

## Synchronization Checklist (if applicable)

- [ ] Updated `docs/format/cddl/` and validated with `cddl compile-cddl`
- [ ] Updated `test-vectors/` with positive and negative vectors
- [ ] Updated `docs/threat-model.md` or added/updated an ADR in `docs/adr/`
- [ ] Rebuilt/tested `ios/EsperKit` (`./scripts/build-xcframework.sh release && swift test --package-path ios/EsperKit`)
