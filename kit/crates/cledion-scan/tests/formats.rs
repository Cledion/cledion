//! The files a version before wrote still read: the scan file and the `--add` file.

use cledion_scan::model::{Additions, RejectionCode, ScanFile};

/// The planted repository's scan file as v0.1.2 wrote it.
const V012_SCAN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/scan/v0.1.2/planted.scan.json"
);

#[test]
fn a_scan_file_and_an_additions_file_written_by_v0_1_2_still_read() {
    let text = std::fs::read_to_string(V012_SCAN).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["schema_version"], "1.1.0");
    // A refused entry and a lead explained by one, as v0.1.2 wrote them.
    v["additions_rejected"] = serde_json::json!([
        {"index": 0, "path": "app/a.py", "line": 3, "code": "line_changed"}
    ]);
    v["leads"][0]["state"] = "explained_by_agent".into();
    let file: ScanFile = serde_json::from_value(v).unwrap();
    assert_eq!(file.additions_rejected[0].code, RejectionCode::LineChanged);
    assert!(!file.call_sites.is_empty());
    let additions: Additions = serde_json::from_str(
        r#"{"calls": [{"path": "app/a.py", "line": 3, "text": "return call(x)", "call": "call", "library": "openai", "method": "chat.completions.create", "explains": ["app/a.py:1"]}]}"#,
    )
    .unwrap();
    assert_eq!(additions.calls.len(), 1);
}
