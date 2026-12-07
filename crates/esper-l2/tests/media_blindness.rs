//! Ensures that esper-l2 strictly adheres to the Layer 2 blindness requirement
//! per workspace layering rules in scripts/check-dependency-rules.py (MUST NOT depend on any media crate).

use std::fs;
use std::path::Path;

#[test]
fn test_l2_has_no_media_dependencies() {
    let cargo_toml_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let content = fs::read_to_string(&cargo_toml_path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {e}", cargo_toml_path.display()));

    let media_crates = ["esper-bmff", "esper-jpeg", "esper-jumbf", "esper-l1"];

    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            // Section header
            continue;
        }
        for media_crate in &media_crates {
            assert!(
                !line.starts_with(media_crate),
                "Violation of Layer 2 Blindness (scripts/check-dependency-rules.py): esper-l2 must not depend on media crate '{media_crate}'!"
            );
        }
    }
}
