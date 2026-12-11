//! A value planted through `read` reaches no plain file. `map/` and `report/` hold counts and ids;
//! trace text lives only in the encrypted store, so nothing `close` only unlinks keeps a secret
//! on the disk.
//!
//! Every planted value is built at run time (`cledion-redact`'s `tests/support/samples.rs`).

#[path = "../../cledion-redact/tests/support/samples.rs"]
mod samples;
mod support;

use std::path::{Path, PathBuf};

use samples::Sample;
use serde_json::{json, Value};
use support::{every_path, off, path_source, Audit, WINDOW_END};

/// The provider keys an audit of AI traces meets, the Stripe key a test campaign found in a
/// plain file among them.
fn planted() -> Vec<Sample> {
    samples::provider_keys()
}

/// An OTel export with one call per planted value: the value, as a person would write it, in its
/// instructions, its input, its answer, its prompt's name and its prompt's version.
fn planted_export(dir: &Path, values: &[Sample]) -> PathBuf {
    let attr = |k: &str, v: Value| json!({"key": k, "value": v});
    let text = |s: String| json!({"stringValue": s});
    let spans: Vec<Value> = values
        .iter()
        .enumerate()
        .map(|(n, s)| {
            let start = 1_795_165_200 + 60 * n as i64;
            let message = |role: &str| {
                json!([{"role": role, "parts": [{"type": "text", "content": s.text}]}]).to_string()
            };
            json!({
                "traceId": format!("{:032x}", 0x6000 + n),
                "spanId": format!("{:016x}", 0x6000 + n),
                "name": "chat gpt-5.6-luna",
                "kind": 3,
                "startTimeUnixNano": format!("{start}000000000"),
                "endTimeUnixNano": format!("{start}900000000"),
                "attributes": [
                    attr("gen_ai.operation.name", text("chat".into())),
                    attr("gen_ai.provider.name", text("openai".into())),
                    attr("gen_ai.request.model", text("gpt-5.6-luna".into())),
                    attr("gen_ai.usage.input_tokens", json!({"intValue": "420"})),
                    attr("gen_ai.usage.output_tokens", json!({"intValue": "12"})),
                    attr("gen_ai.prompt.name", text(format!("triage {}", s.text))),
                    attr("gen_ai.prompt.version", text(format!("v3 {}", s.text))),
                    attr("gen_ai.system_instructions", text(
                        json!([{"type": "text", "content": s.text}]).to_string())),
                    attr("gen_ai.input.messages", text(message("user"))),
                    attr("gen_ai.output.messages", text(message("assistant"))),
                ],
                "status": {"code": 1}
            })
        })
        .collect();
    let doc = json!({"resourceSpans": [{
        "resource": {"attributes": [attr("service.name", text("desk".into()))]},
        "scopeSpans": [{"scope": {"name": "test"}, "spans": spans}]
    }]});
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join("planted.json");
    std::fs::write(&path, doc.to_string()).unwrap();
    path
}

/// Every file of the audit folder but the encrypted store and its key, with each planted value
/// it holds.
fn plain_files_holding(audit: &Audit, values: &[Sample]) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    for path in every_path(&audit.dir) {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let is_file = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
        if !is_file || name.starts_with("store.db") || name == "key" {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        let mut readable = text.to_string();
        if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
            readable.push_str(&v.to_string());
        }
        for s in values {
            if readable.contains(&s.secret) {
                found.push((path.clone(), s.rule.clone()));
            }
        }
    }
    found
}

#[test]
fn a_value_planted_through_read_reaches_no_plain_file() {
    let values = planted();
    let tmp = tempfile::tempdir().unwrap();
    let export = planted_export(&tmp.path().join("export"), &values);
    for (privacy, content) in [
        ("standard", "redacted"),
        ("strict", "redacted"),
        ("standard", "none"),
    ] {
        let audit = Audit::with_key(
            &tmp.path().join(format!("{privacy}-{content}")),
            &"7e".repeat(32),
        );
        audit.ok(&[
            "init",
            "--name",
            "Plain files audit",
            "--window-end",
            WINDOW_END,
            "--privacy",
            privacy,
            "--content",
            content,
        ]);
        audit.append_config(&path_source("otel", &export, Some("planted")));
        audit.ok(&off(&["read"]));
        let map = audit.ok(&off(&["map"]));
        assert!(
            !map["processes"].as_array().unwrap().is_empty(),
            "the planted calls are mapped: {map}"
        );
        // money may find nothing to price; whatever it does, it writes no planted value
        audit.run(&off(&["money"]));
        audit.ok(&off(&["report"]));
        for written in ["map/map.json", "map/map.html", "report/report.json"] {
            assert!(audit.path(written).exists(), "{written}");
        }
        let found = plain_files_holding(&audit, &values);
        assert!(
            found.is_empty(),
            "{privacy}, {content}: planted values in plain files: {found:?}"
        );
    }
}
