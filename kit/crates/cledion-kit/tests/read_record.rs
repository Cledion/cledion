//! Each `read` records in the store the privacy level and the content setting it used, so a
//! change to `audit.toml` after the read leaves the record as it was.

mod support;

use cledion_db::types::PrivacyLevel;
use cledion_db::StoredContent;
use support::{file_source, open_engine, Audit, WINDOW_END};

const KEY: &str = "3e1c3b5d29f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615f";

#[test]
fn a_read_at_standard_stays_recorded_at_standard_when_the_file_says_strict() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::with_key(&tmp.path().join("audit"), KEY);
    audit.ok(&[
        "init",
        "--name",
        "Record audit",
        "--window-end",
        WINDOW_END,
        "--privacy",
        "standard",
        "--content",
        "none",
    ]);
    audit.append_config(&file_source("vertex", "vertex"));
    audit.ok(&["read", "--offline"]);

    let config = std::fs::read_to_string(audit.path("audit.toml")).unwrap();
    std::fs::write(
        audit.path("audit.toml"),
        config.replace("privacy = \"standard\"", "privacy = \"strict\""),
    )
    .unwrap();
    // The store's own level follows the file on this open.
    audit.ok(&["map", "--offline"]);

    let engine = open_engine(&audit, KEY, "Record audit");
    assert_eq!(
        engine.privacy().unwrap(),
        cledion_redact::PrivacyLevel::Strict
    );
    let records = engine.read_records().unwrap();
    let sources = engine.trace_sources().unwrap();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].source_id, sources[0].id);
    assert_eq!(
        (records[0].privacy_level, records[0].content),
        (PrivacyLevel::Standard, StoredContent::None)
    );
}
