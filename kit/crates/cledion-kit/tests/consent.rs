//! A source whose consent is withdrawn: its calls leave the store, and no output counts them.

mod support;

use std::path::Path;

use serde_json::Value;
use support::{file_source, off, open_engine, Audit, WINDOW_END};

const NAME: &str = "Consent audit";

fn key() -> String {
    "6d".repeat(32)
}

fn audit_of(dir: &Path, kinds: &[&str]) -> Audit {
    let audit = Audit::with_key(dir, &key());
    audit.ok(&["init", "--name", NAME, "--window-end", WINDOW_END]);
    for kind in kinds {
        audit.append_config(&file_source(kind, kind));
    }
    audit.ok(&off(&["read"]));
    audit
}

/// The map's process keys, sorted.
fn process_keys(map: &Value) -> Vec<String> {
    let mut keys: Vec<String> = map["processes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["key"].as_str().unwrap().to_string())
        .collect();
    keys.sort();
    keys
}

/// The calls the report counts for the sources of `kind`.
fn report_calls(audit: &Audit, kind: &str) -> u64 {
    audit.ok(&off(&["report"]));
    let report: Value =
        serde_json::from_slice(&std::fs::read(audit.path("report/report.json")).unwrap()).unwrap();
    report["data_flows"]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["kind"] == kind)
        .map(|s| s["calls"].as_u64().unwrap())
        .sum()
}

#[test]
fn a_source_whose_consent_is_withdrawn_leaves_no_call_in_the_store_the_map_or_the_report() {
    let tmp = tempfile::tempdir().unwrap();
    let otel_only = audit_of(&tmp.path().join("otel-only"), &["otel"]);
    let wanted = process_keys(&otel_only.ok(&off(&["map"])));

    let audit = audit_of(&tmp.path().join("audit"), &["otel", "bedrock"]);
    let before = process_keys(&audit.ok(&off(&["map"])));
    assert!(before.len() > wanted.len(), "{before:?} {wanted:?}");
    assert!(report_calls(&audit, "bedrock") > 0);

    // The second source's consent is withdrawn in audit.toml.
    let path = audit.path("audit.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    let at = config.rfind("consent = true").unwrap();
    let withdrawn = format!("{}consent = false{}", &config[..at], &config[at + 14..]);
    std::fs::write(&path, withdrawn).unwrap();
    audit.refused(&off(&["read"]), 1, "consent_required");

    let engine = open_engine(&audit, &key(), NAME);
    for source in engine.trace_sources().unwrap() {
        let rows = engine.source_traces(&source.id).unwrap();
        if source.kind == "bedrock" {
            assert!(rows.is_empty(), "{} calls kept", rows.len());
        } else {
            assert!(!rows.is_empty());
        }
    }
    drop(engine);
    assert_eq!(process_keys(&audit.ok(&off(&["map"]))), wanted);
    assert_eq!(report_calls(&audit, "bedrock"), 0);
    assert!(report_calls(&audit, "otel") > 0);
}
