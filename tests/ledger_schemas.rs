//! @verifies REQ-0028

#[path = "support/schema_comparison.rs"]
mod comparison;
#[path = "support/ledger_differences.rs"]
mod intended;

use std::{fs, path::Path};

#[test]
fn ingest_schemas_differ_from_the_ledger_only_as_intended() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let pin = fs::read_to_string(root.join("mise.toml"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("LEDGER_SCHEMA_VERSION = "))
        .expect("mise.toml pins LEDGER_SCHEMA_VERSION")
        .trim_matches('"')
        .to_owned();
    let vendored = root.join("vendor/ledger-schemas").join(&pin);
    assert!(
        vendored.is_dir(),
        "the schemas of ledger {pin} are missing: run `mise run setup`"
    );
    let gateway = comparison::Schemas::read(&root.join("why/contracts/ingest"));
    let ledger = comparison::Schemas::read(&vendored);

    let mut found = comparison::compare(gateway, &ledger);
    let mut stale = Vec::new();
    for expected in intended::all() {
        match found
            .iter()
            .position(|difference| expected.matches(difference))
        {
            Some(index) => {
                found.remove(index);
            }
            None => stale.push(expected.to_string()),
        }
    }
    assert!(
        found.is_empty() && stale.is_empty(),
        "differences to ledger {pin} that are not listed as intended:\n{}\n\
         listed differences that do not exist:\n{}",
        found
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n"),
        stale.join("\n"),
    );
}
