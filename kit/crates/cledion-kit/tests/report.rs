//! `report` on the synthetic exports: the three files, the JSON against its committed schema, a
//! page that loads nothing, and no planted content in any of them.

mod support;

use std::path::Path;

use cledion_audit::pdf::page_texts;
use cledion_engine::Engine;
use cledion_traces::TraceRow;
use serde_json::{json, Map, Value};

use support::{
    assert_codes_lowercase, file_source, insert_golden_set, path_source, settle_file, slug, Audit,
    GOLDEN_1_1, WINDOW_END,
};

const KEY: &str = "7e1c3b1a29f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615f";
const MARKER: &str = "PLANTEDMARKER7Q";
const PERSON: &str = "Wilhelmina Quarterbridge";
const SCHEMA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../shared/schemas/audit/audit_report.schema.json"
);
const GOLDEN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../cledion-engine/tests/golden/audit_report.json"
);
/// The report's schema as it was at 1.0.0.
const SCHEMA_1_0_0: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/audit_report-1.0.0.schema.json"
);
const GOLDEN_1_2: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/golden/1.2");
const INVOICES: &str = "prompt:invoice-extract";

/// A new audit in `dir`, its key from the environment, made with `init`'s `flags`.
fn new_audit(dir: &Path, flags: &[&str]) -> Audit {
    let mut audit = Audit::new(dir);
    audit.env.push(("CLEDION_AUDIT_KEY".into(), KEY.into()));
    let mut init = vec!["init", "--name", "Report audit", "--window-end", WINDOW_END];
    init.extend_from_slice(flags);
    audit.ok(&init);
    audit
}

fn read_audit(dir: &Path) -> Audit {
    let audit = new_audit(&dir.join("audit"), &["--privacy", "strict"]);
    for kind in ["otel", "bedrock", "vertex"] {
        audit.append_config(&file_source(kind, kind));
    }
    audit.ok(&["read", "--offline"]);
    audit.ok(&["map", "--offline"]);
    audit
}

/// Calls whose every content column holds the marker and a person's name, in a process the
/// report lists.
fn plant(audit: &Audit) {
    let engine = Engine::open(
        &audit.path("store.db"),
        KEY,
        cledion_engine::http_client().unwrap(),
        cledion_engine::StoredContent::Redacted,
    )
    .unwrap();
    engine.ensure_workspace("Report audit").unwrap();
    let source = engine.trace_sources().unwrap()[0].id.clone();
    let text = format!("{MARKER} case text for {PERSON}");
    let rows: Vec<TraceRow> = (0..3)
        .map(|i| TraceRow {
            external_trace_id: format!("planted-trace-{i}"),
            external_span_id: format!("planted-span-{i}"),
            process_key: Some("name:doc-type-classify".into()),
            prompt_name: None,
            prompt_version: None,
            span_name: None,
            provider: Some("anthropic".into()),
            model: Some("claude-haiku-5".into()),
            system_text: Some(text.clone()),
            input_json: Some(json!([{"role": "user", "content": text}]).to_string()),
            tools_json: Some(json!([{"name": MARKER, "description": text}]).to_string()),
            output_json: Some(json!({"label": MARKER, "note": text}).to_string()),
            tokens_in: Some(800),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(4),
            cost_usd: Some(0.01),
            latency_ms: Some(700),
            is_error: false,
            split_group: Some(format!("{MARKER}-group")),
            user_group: Some(format!("{MARKER}-user")),
            session_group: Some(format!("{MARKER}-session")),
            redaction_count: 2,
            started_at: format!("2026-11-29T10:00:0{i}Z"),
        })
        .collect();
    assert_eq!(
        engine
            .db()
            .insert_traces(
                &source,
                &rows,
                cledion_db::StoredContent::Redacted,
                &cledion_db::Writer {
                    read_id: None,
                    fingerprint: &|t: &str| engine.fingerprint(t)
                }
            )
            .unwrap(),
        3
    );
}

fn job_record(audit: &Audit) {
    let record = json!({
        "schema_version": "1.1.0",
        "job_id": "job-01JREPORTTEST000000000000",
        "mode": "local",
        "region": null,
        "started_at": "2026-11-30T09:00:00Z",
        "finished_at": "2026-11-30T09:01:00Z",
        "deleted": [{
            "kind": "working_folder", "ref": "work", "action": "deleted", "verified": true,
            "evidence": "path_absent", "bytes": 4096, "count": 2, "cleanup": null
        }],
        "kept": [{"path": "result.json", "bytes": 512, "sha256": "ab".repeat(32)}],
        "all_verified": true,
        "work_sha256": "cd".repeat(32)
    });
    std::fs::create_dir_all(audit.path("measuring-job")).unwrap();
    std::fs::write(
        audit.path("measuring-job/deletion-record.json"),
        record.to_string(),
    )
    .unwrap();
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[test]
fn the_report_is_written_valid_offline_and_holds_no_case_text() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    plant(&audit);
    audit.ok(&["map", "--offline"]);
    job_record(&audit);

    let result = audit.ok(&["report", "--offline"]);
    assert_eq!(
        result["files"],
        json!([
            "report/report.json",
            "report/report.html",
            "report/report.pdf"
        ])
    );
    assert_eq!(result["kind"], "cledion.audit_report");
    assert_eq!(result["quality_measured"], false);

    let json_bytes = std::fs::read(audit.path("report/report.json")).unwrap();
    let html = std::fs::read(audit.path("report/report.html")).unwrap();
    let pdf = std::fs::read(audit.path("report/report.pdf")).unwrap();
    for (name, bytes) in [("json", &json_bytes), ("html", &html), ("pdf", &pdf)] {
        for planted in [MARKER, PERSON, "Wilhelmina", "case text for"] {
            assert!(!contains(bytes, planted), "{planted} reached the {name}");
        }
    }
    assert!(pdf.starts_with(b"%PDF-1.4"));
    assert!(page_texts(&pdf)
        .iter()
        .any(|p| contains(p, "doc-type-classify")));
    let page = String::from_utf8(html).unwrap();
    for banned in ["http:", "https:", "//", "src=", "href=", "url(", "@import"] {
        assert!(!page.contains(banned), "{banned} in report.html");
    }
    assert!(page.contains("doc-type-classify"));

    let report: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_codes_lowercase(&report, "report.json");
    validate(&schema(), &report);
    assert_eq!(report["schema_version"], "1.2.0");
    let handling = &report["data_handling"];
    let read: u64 = report["data_flows"]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["calls"].as_u64().unwrap())
        .sum();
    assert_eq!(handling["calls_read"], read);
    assert!(handling["items_redacted"].as_u64().unwrap() >= 6);
    assert_eq!(handling["job_record"]["mode"], "local");
    assert_eq!(
        handling["job_record"]["deleted"][0]["what"],
        "working folder work (2)"
    );
    assert!(handling["close_record"].is_null());
    assert_eq!(report["map"]["processes"].as_array().unwrap().len(), 3);

    for rel in [
        "report/report.json",
        "report/report.html",
        "report/report.pdf",
    ] {
        std::fs::write(audit.path(rel), b"sentinel").unwrap();
    }
    let again = audit.ok(&["report", "--offline"]);
    assert_eq!(
        again["files"], result["files"],
        "a second report replaces the first"
    );
    for rel in [
        "report/report.json",
        "report/report.html",
        "report/report.pdf",
    ] {
        let bytes = std::fs::read(audit.path(rel)).unwrap();
        assert!(
            bytes != b"sentinel" && contains(&bytes, "doc-type-classify"),
            "{rel}"
        );
    }
}

#[test]
fn a_map_file_that_is_not_the_maps_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    std::fs::write(audit.path("map/map.json"), b"{\"kind\": 1}").unwrap();
    audit.refused(&["report", "--offline"], 1, "map_file_invalid");
}

#[test]
fn the_golden_report_agrees_with_the_committed_schema() {
    let golden: Value = serde_json::from_slice(&std::fs::read(GOLDEN).unwrap()).unwrap();
    validate(&schema(), &golden);
    let mut extra = golden.clone();
    extra["summary"]["unknown"] = json!(1);
    assert!(check(&schema(), &schema(), &extra, "").is_err());
    let mut kind = golden.clone();
    kind["kind"] = json!("cledion.audit_map");
    assert!(check(&schema(), &schema(), &kind, "").is_err(), "kind");
    let mut marked = golden.clone();
    marked["map"]["processes"][0]["estimate"]["marked"] = json!("measured");
    assert!(check(&schema(), &schema(), &marked, "").is_err(), "marked");
    for version in ["2.0.0", "1.0", "01.0.0", "1.0.0-rc1"] {
        let mut wrong = golden.clone();
        wrong["schema_version"] = json!(version);
        assert!(
            check(&schema(), &schema(), &wrong, "").is_err(),
            "{version}"
        );
    }
    let mut later = golden.clone();
    later["schema_version"] = json!("1.12.0");
    validate(&schema(), &later);
}

fn schema() -> Value {
    serde_json::from_slice(&std::fs::read(SCHEMA).unwrap()).unwrap()
}

fn validate(schema: &Value, value: &Value) {
    if let Err(at) = check(schema, schema, value, "") {
        panic!("the report does not match its schema at {at}");
    }
}

/// The JSON Schema keywords schemars writes for the report's types: enough to hold a report to
/// its committed schema in a test.
fn check(root: &Value, s: &Value, v: &Value, at: &str) -> Result<(), String> {
    let fail = || {
        Err(if at.is_empty() {
            "/".into()
        } else {
            at.to_owned()
        })
    };
    if let Some(b) = s.as_bool() {
        return if b { Ok(()) } else { fail() };
    }
    if let Some(r) = s.get("$ref").and_then(Value::as_str) {
        let name = r.strip_prefix("#/$defs/").ok_or_else(|| at.to_owned())?;
        check(root, &root["$defs"][name], v, at)?;
    }
    if let Some(ty) = s.get("type") {
        let types: Vec<&str> = match ty {
            Value::String(t) => vec![t.as_str()],
            Value::Array(ts) => ts.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !types.iter().any(|t| type_is(t, v)) {
            return fail();
        }
    }
    if let (Some(p), Some(text)) = (s.get("pattern").and_then(Value::as_str), v.as_str()) {
        // The one pattern the report's schema holds; any other is refused until taught here.
        if p != cledion_audit::standalone::VERSION_PATTERN || !whole_version_of_major_1(text) {
            return fail();
        }
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array) {
        if !e.contains(v) {
            return fail();
        }
    }
    if let Some(c) = s.get("const") {
        if c != v {
            return fail();
        }
    }
    if let (Some(min), Some(n)) = (s.get("minimum").and_then(Value::as_f64), v.as_f64()) {
        if n < min {
            return fail();
        }
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(options) = s.get(key).and_then(Value::as_array) {
            let passing = options
                .iter()
                .filter(|o| check(root, o, v, at).is_ok())
                .count();
            if passing == 0 || (key == "oneOf" && passing > 1) {
                return fail();
            }
        }
    }
    if let Some(all) = s.get("allOf").and_then(Value::as_array) {
        for o in all {
            check(root, o, v, at)?;
        }
    }
    if let Some(obj) = v.as_object() {
        object(root, s, obj, at)?;
    }
    if let (Some(items), Some(arr)) = (s.get("items"), v.as_array()) {
        for (i, item) in arr.iter().enumerate() {
            check(root, items, item, &format!("{at}/{i}"))?;
        }
    }
    Ok(())
}

fn object(root: &Value, s: &Value, obj: &Map<String, Value>, at: &str) -> Result<(), String> {
    let props = s.get("properties").and_then(Value::as_object);
    for key in s
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if !obj.contains_key(key) {
            return Err(format!("{at}/{key}"));
        }
    }
    for (key, value) in obj {
        let here = format!("{at}/{key}");
        match (
            props.and_then(|p| p.get(key)),
            s.get("additionalProperties"),
        ) {
            (Some(sub), _) => check(root, sub, value, &here)?,
            (None, Some(extra)) => check(root, extra, value, &here)?,
            (None, None) => {}
        }
    }
    Ok(())
}

/// `^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`, without a regex crate.
fn whole_version_of_major_1(text: &str) -> bool {
    let number = |s: &str| {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
    };
    matches!(text.split('.').collect::<Vec<_>>().as_slice(), ["1", minor, patch] if number(minor) && number(patch))
}

fn type_is(t: &str, v: &Value) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "number" => v.is_number(),
        "integer" => v.is_i64() || v.is_u64(),
        _ => false,
    }
}

fn lines(report: &Value, section: &str) -> Vec<String> {
    report[section]["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap().to_owned())
        .collect()
}

fn says(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

fn report_json(audit: &Audit) -> Value {
    serde_json::from_slice(&std::fs::read(audit.path("report/report.json")).unwrap()).unwrap()
}

fn engine(audit: &Audit, key: &str) -> Engine {
    let engine = Engine::open(
        &audit.path("store.db"),
        key,
        cledion_engine::http_client().unwrap(),
        cledion_engine::StoredContent::Redacted,
    )
    .unwrap();
    engine.ensure_workspace("Report audit").unwrap();
    engine
}

fn write_job_record(audit: &Audit, record: &Value) {
    std::fs::create_dir_all(audit.path("measuring-job")).unwrap();
    std::fs::write(
        audit.path("measuring-job/deletion-record.json"),
        record.to_string(),
    )
    .unwrap();
}

fn valid_job_record() -> Value {
    json!({
        "schema_version": "1.1.0",
        "job_id": "job-01JREPORTTEST000000000000",
        "mode": "aws",
        "region": "eu-west-3",
        "started_at": "2026-11-30T09:00:00Z",
        "finished_at": "2026-11-30T09:01:00Z",
        "deleted": [{
            "kind": "instance", "ref": "i-0probe", "action": "terminated", "verified": true,
            "evidence": "instance_state_terminated"
        }],
        "kept": [{"path": "result.json", "bytes": 512, "sha256": "ab".repeat(32)}],
        "all_verified": true
    })
}

/// A store holding the golden 1.1 frozen set and its verdict for invoice-extract, whose calls
/// the store also holds, and the map made again for it.
fn with_a_verdict(audit: &Audit) {
    with_a_verdict_edited(audit, |_| {});
}

/// As [`with_a_verdict`], the golden verdict changed by `edit` first.
fn with_a_verdict_edited(audit: &Audit, edit: fn(&mut Value)) {
    let engine = engine(audit, KEY);
    golden_set_and_calls(&engine);
    let mut verdict: Value =
        serde_json::from_slice(&std::fs::read(Path::new(GOLDEN_1_1).join("verdict.json")).unwrap())
            .unwrap();
    edit(&mut verdict);
    engine
        .import_verdict_bytes(INVOICES, serde_json::to_vec(&verdict).unwrap())
        .unwrap();
    drop(engine);
    audit.ok(&["map", "--offline"]);
}

/// As [`with_a_verdict`], with no verdict.
fn with_the_golden_set(audit: &Audit) {
    golden_set_and_calls(&engine(audit, KEY));
    audit.ok(&["map", "--offline"]);
}

/// The golden predictions in `golden`, `predictions.json` changed by `edit`, copied to a job's
/// folder under `dir` and imported with `answers import`, whose result it returns.
fn import_answers(audit: &Audit, dir: &Path, golden: &str, edit: fn(&mut Value)) -> Value {
    let from = dir.join("job-out");
    std::fs::create_dir_all(&from).unwrap();
    let mut header: Value =
        serde_json::from_slice(&std::fs::read(Path::new(golden).join("predictions.json")).unwrap())
            .unwrap();
    edit(&mut header);
    std::fs::write(from.join("predictions.json"), header.to_string()).unwrap();
    std::fs::copy(
        Path::new(golden).join("predictions.jsonl"),
        from.join("predictions.jsonl"),
    )
    .unwrap();
    let from = from.to_str().unwrap();
    audit.ok(&["answers", "import", "--process", INVOICES, "--from", from])
}

/// Three calls of invoice-extract and the golden 1.1 frozen set for it.
fn golden_set_and_calls(engine: &Engine) {
    let source = engine.trace_sources().unwrap()[0].id.clone();
    let rows: Vec<TraceRow> = (0..3)
        .map(|i| TraceRow {
            external_trace_id: format!("inv-trace-{i}"),
            external_span_id: format!("inv-span-{i}"),
            process_key: Some("prompt:invoice-extract".into()),
            prompt_name: None,
            prompt_version: None,
            span_name: None,
            provider: Some("anthropic".into()),
            model: Some("claude-sonnet-5-5".into()),
            system_text: None,
            input_json: None,
            tools_json: None,
            output_json: None,
            tokens_in: Some(800),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(40),
            cost_usd: Some(0.01),
            latency_ms: Some(900),
            is_error: false,
            split_group: None,
            user_group: None,
            session_group: None,
            redaction_count: 0,
            started_at: format!("2026-11-29T11:00:0{i}Z"),
        })
        .collect();
    engine
        .db()
        .insert_traces(
            &source,
            &rows,
            cledion_db::StoredContent::Redacted,
            &cledion_db::Writer {
                read_id: None,
                fingerprint: &|t: &str| engine.fingerprint(t),
            },
        )
        .unwrap();
    insert_golden_set(engine, INVOICES);
}

#[test]
fn a_verdict_in_the_store_reads_as_measured_in_every_section() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_a_verdict(&audit);
    let result = audit.ok(&["report", "--offline"]);
    assert_eq!(result["quality_measured"], true);
    let row = result["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["key"] == "prompt:invoice-extract")
        .unwrap()
        .clone();
    assert_eq!(row["basis"], "measured", "{row}");
    assert_eq!(row["outcome"], "measured_not_priced", "{row}");
    let report = report_json(&audit);
    assert!(!says(
        &lines(&report, "summary"),
        "none was measured on the company"
    ));
    assert!(says(
        &lines(&report, "money"),
        "invoice-extract: measured, not priced yet"
    ));
    assert!(says(
        &lines(&report, "not_measured"),
        "Quality was measured on the company's own cases for invoice-extract"
    ));
    let html = std::fs::read_to_string(audit.path("report/report.html")).unwrap();
    assert!(!html.contains("none was measured on the company"));
    assert!(html.contains("invoice-extract: measured, not priced yet"));
}

/// `n` label calls of invoice-extract, each `latency_ms` long, beside the store's own: enough
/// usable cases for the map to rank it measurable.
fn invoice_labels(audit: &Audit, n: usize, latency_ms: i64) {
    let engine = engine(audit, KEY);
    let source = engine.trace_sources().unwrap()[0].id.clone();
    let rows: Vec<TraceRow> = (0..n)
        .map(|i| TraceRow {
            external_trace_id: format!("inv-label-trace-{i}"),
            external_span_id: format!("inv-label-span-{i}"),
            process_key: Some(INVOICES.into()),
            prompt_name: None,
            prompt_version: None,
            span_name: None,
            provider: Some("anthropic".into()),
            model: Some("claude-sonnet-5-5".into()),
            system_text: None,
            input_json: Some(
                json!({"messages": [{"role": "user", "content": format!("Invoice {i}")}]})
                    .to_string(),
            ),
            tools_json: None,
            output_json: Some(json!("invoice").to_string()),
            tokens_in: Some(800),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(40),
            cost_usd: Some(0.01),
            latency_ms: Some(latency_ms),
            is_error: false,
            split_group: None,
            user_group: None,
            session_group: None,
            redaction_count: 0,
            started_at: format!("2026-11-28T{:02}:{:02}:00Z", i / 60, i % 60),
        })
        .collect();
    let stored = engine
        .db()
        .insert_traces(
            &source,
            &rows,
            cledion_db::StoredContent::Redacted,
            &cledion_db::Writer {
                read_id: None,
                fingerprint: &|t: &str| engine.fingerprint(t),
            },
        )
        .unwrap();
    assert_eq!(stored, n);
}

/// The report's row and its money lines for invoice-extract read as measured, not priced yet.
fn reads_measured(audit: &Audit) {
    let result = audit.ok(&["report", "--offline"]);
    let row = result["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["key"] == INVOICES)
        .unwrap()
        .clone();
    assert_eq!(
        (&row["outcome"], &row["basis"]),
        (&json!("measured_not_priced"), &json!("measured")),
        "{row}"
    );
    let money = lines(&report_json(audit), "money");
    let about: Vec<&String> = money
        .iter()
        .filter(|l| l.starts_with("invoice-extract:"))
        .collect();
    assert_eq!(about.len(), 1, "{about:?}");
    assert!(
        about[0].starts_with("invoice-extract: measured, not priced yet: quality was measured"),
        "{about:?}"
    );
}

#[test]
fn an_estimated_price_never_replaces_a_measured_verdict() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_a_verdict(&audit);
    // 320 label calls of 6,000 ms, so the map ranks invoice-extract
    // measurable and the money model prices its estimate.
    invoice_labels(&audit, 320, 6000);
    audit.ok(&["map", "--offline"]);
    reads_measured(&audit);
    let money = audit.ok(&["money", "--offline"]);
    assert!(
        money["processes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["process_key"] == INVOICES && !p["chosen"].is_null()),
        "the money model priced its estimate: {money}"
    );
    reads_measured(&audit);
}

#[test]
fn the_report_says_what_the_store_holds() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    let why = lines(&report, "not_measured");
    assert_eq!(
        why[0],
        "In this audit the quality of a cheaper model on the company's own cases was not measured."
    );
    assert!(says(
        &lines(&report, "data_handling"),
        "Redacted prompt and answer content was stored"
    ));

    let mut empty = Audit::new(&tmp.path().join("empty"));
    empty.env.push(("CLEDION_AUDIT_KEY".into(), KEY.into()));
    empty.ok(&["init", "--name", "Report audit", "--window-end", WINDOW_END]);
    let engine = engine(&empty, KEY);
    let ws = engine.db().settings().unwrap().active_workspace_id;
    let source = engine
        .db()
        .insert_trace_source(&cledion_db::NewTraceSource {
            workspace_id: ws.as_deref(),
            kind: "otel",
            name: "otel export",
            base_url: None,
            keychain_ref: None,
            consent_sha256: "ab",
        })
        .unwrap();
    let rows: Vec<TraceRow> = (0..2)
        .map(|i| TraceRow {
            external_trace_id: format!("t-{i}"),
            external_span_id: format!("s-{i}"),
            process_key: Some("name:doc-type-classify".into()),
            prompt_name: None,
            prompt_version: None,
            span_name: None,
            provider: Some("anthropic".into()),
            model: Some("claude-haiku-5".into()),
            system_text: None,
            input_json: None,
            tools_json: None,
            output_json: None,
            tokens_in: Some(800),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(4),
            cost_usd: Some(0.01),
            latency_ms: Some(700),
            is_error: false,
            split_group: None,
            user_group: None,
            session_group: None,
            redaction_count: 0,
            started_at: format!("2026-11-29T10:00:0{i}Z"),
        })
        .collect();
    engine
        .db()
        .insert_traces(
            &source,
            &rows,
            cledion_db::StoredContent::Redacted,
            &cledion_db::Writer {
                read_id: None,
                fingerprint: &|t: &str| engine.fingerprint(t),
            },
        )
        .unwrap();
    drop(engine);
    empty.ok(&["report", "--offline"]);
    let report = report_json(&empty);
    assert!(says(
        &lines(&report, "not_measured"),
        "because the store holds no prompt or answer"
    ));
    assert!(says(
        &lines(&report, "data_handling"),
        "The store holds no prompt or answer content"
    ));
}

#[test]
fn a_deleted_source_leaves_no_claim_that_content_was_never_stored() {
    let tmp = tempfile::tempdir().unwrap();
    let fixtures = Path::new(support::FIXTURES);
    let vertex = path_source("vertex", &fixtures.join("vertex"), Some("vertex files"));
    let audit = redacted_read(&tmp.path().join("audit"), &vertex);
    let (held, _) = content_now(&audit);
    assert!(held > 0);
    let engine = engine(&audit, KEY);
    let source = engine.trace_sources().unwrap()[0].id.clone();
    engine.delete_trace_source(&source).unwrap();
    drop(engine);
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    let said: Vec<String> = ["not_measured", "data_handling"]
        .into_iter()
        .flat_map(|section| lines(&report, section))
        .collect();
    for never in ["was stored for any call", "no prompt or answer was stored"] {
        assert!(!says(&said, never), "{said:?}");
    }
    assert!(
        says(&said, "because the store holds no prompt or answer."),
        "{said:?}"
    );
    assert!(
        says(&said, "The store holds no prompt or answer content."),
        "{said:?}"
    );
}

#[test]
fn a_changed_privacy_level_is_not_claimed_for_traces_read_before() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = new_audit(&tmp.path().join("audit"), &["--privacy", "standard"]);
    audit.append_config(&file_source("otel", "otel"));
    audit.ok(&["read", "--offline"]);
    edit_config(&audit, "privacy = \"standard\"", "privacy = \"strict\"");
    audit.ok(&["report", "--offline"]);
    let h = lines(&report_json(&audit), "data_handling");
    assert!(!says(&h, "at the strict privacy level"), "{h:?}");
    assert!(
        says(
            &h,
            "Every read the store records, finished or not, used audit.toml's privacy = \
             \"standard\" and content = \"redacted\": 1 read."
        ),
        "{h:?}"
    );
    assert!(!says(&h, "privacy = \"strict\""), "{h:?}");
}

/// A new audit that reads `source` under `content = "redacted"`, the default.
fn redacted_read(dir: &Path, source: &str) -> Audit {
    let audit = new_audit(dir, &[]);
    audit.append_config(source);
    audit.ok(&["read", "--offline"]);
    audit
}

/// `audit.toml` with `from` replaced by `to`.
fn edit_config(audit: &Audit, from: &str, to: &str) {
    let path = audit.path("audit.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    assert!(config.contains(from), "{config}");
    std::fs::write(&path, config.replace(from, to)).unwrap();
}

/// The calls holding content and section 8's lines, from a fresh report.
fn content_now(audit: &Audit) -> (u64, Vec<String>) {
    audit.ok(&["report", "--offline"]);
    let report = report_json(audit);
    (
        report["data_handling"]["calls_with_content"]
            .as_u64()
            .unwrap(),
        lines(&report, "data_handling"),
    )
}

#[test]
fn the_report_names_each_content_setting_the_reads_used_with_the_count() {
    let tmp = tempfile::tempdir().unwrap();
    let fixtures = Path::new(support::FIXTURES);
    let vertex = path_source("vertex", &fixtures.join("vertex"), Some("vertex files"));
    let redacted = "content = \"redacted\"";
    let none = "content = \"none\"";

    let audit = redacted_read(&tmp.path().join("one"), &vertex);
    let (held, h) = content_now(&audit);
    assert!(held > 0);
    assert!(
        says(
            &h,
            "Every read the store records, finished or not, used audit.toml's privacy = \
             \"strict\" and content = \"redacted\": 1 read."
        ),
        "{h:?}"
    );
    edit_config(&audit, redacted, none);
    audit.ok(&["read", "--offline"]);
    let (now, h) = content_now(&audit);
    assert_eq!(now, 0);
    let both = "The reads used different settings of audit.toml, by the store's record of each \
                read, finished or not: vertex files: privacy = \"strict\" and content = \"redacted\" (1 read), then \
                privacy = \"strict\" and content = \"none\" (1 read).";
    let at = h
        .iter()
        .position(|l| l == both)
        .unwrap_or_else(|| panic!("{h:?}"));
    assert_eq!(
        h[at + 1],
        "No call the store still holds keeps prompt or answer content."
    );
    assert_eq!(
        h[at + 2],
        format!(
            "Reads with content = \"none\" cleared the content earlier reads stored from {held} \
             calls."
        )
    );
    assert!(
        !says(&h, "The store holds no prompt or answer content"),
        "{h:?}"
    );

    let audit = redacted_read(&tmp.path().join("two"), &vertex);
    let (held, _) = content_now(&audit);
    let bedrock = path_source("bedrock", &fixtures.join("bedrock"), Some("bedrock files"));
    edit_config(&audit, &vertex, &bedrock);
    edit_config(&audit, redacted, none);
    audit.ok(&["read", "--offline"]);
    let (now, h) = content_now(&audit);
    assert_eq!(now, held, "the source no read cleared keeps its content");
    let report = report_json(&audit);
    let calls = report["data_handling"]["calls_read"].as_u64().unwrap();
    let apart = "The reads used different settings of audit.toml, by the store's record of each \
                 read, finished or not: vertex files: privacy = \"strict\" and content = \"redacted\" (1 read); bedrock \
                 files: privacy = \"strict\" and content = \"none\" (1 read).";
    let at = h
        .iter()
        .position(|l| l == apart)
        .unwrap_or_else(|| panic!("{h:?}"));
    assert_eq!(
        h[at + 1],
        format!(
            "Redacted prompt and answer content was stored for {held} of {calls} calls, in the \
             encrypted store; close deletes it with the store."
        )
    );
    assert!(!says(&h, "cleared the content"), "{h:?}");
    let sources = report["data_flows"]["sources"].as_array().unwrap();
    let named = |name: &str| {
        sources
            .iter()
            .find(|s| s["name"] == name)
            .unwrap_or_else(|| panic!("{sources:?}"))["read_with"]
            .clone()
    };
    assert_eq!(
        named("vertex files"),
        json!([{"privacy": "strict", "content": "redacted", "reads": 1, "cleared": 0}])
    );
    assert_eq!(
        named("bedrock files"),
        json!([{"privacy": "strict", "content": "none", "reads": 1, "cleared": 0}])
    );
}

#[test]
fn an_imported_predictions_file_is_counted_beside_the_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    assert!(
        !lines(&report, "data_handling").contains(&HELD_IMPORT.to_owned()),
        "{report}"
    );
    assert_eq!(report["data_handling"]["predictions_imported"], 0);

    with_a_verdict(&audit);
    import_answers(&audit, tmp.path(), GOLDEN_1_1, |_| {});
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    let h = lines(&report, "data_handling");
    let counted = h
        .iter()
        .position(|l| l == HELD_IMPORT)
        .unwrap_or_else(|| panic!("{h:?}"));
    let calls = h
        .iter()
        .position(|l| l.starts_with("Redacted prompt and answer content was stored for"))
        .unwrap_or_else(|| panic!("{h:?}"));
    assert!(
        counted > calls && counted - calls <= 2,
        "beside the calls: {h:?}"
    );
    assert_eq!(report["data_handling"]["predictions_imported"], 1);
}

const HELD_IMPORT: &str = "Of the measuring job's answers, the encrypted store keeps only those \
                           in the settlement queue of 1 answers import whose list holds cases to \
                           settle, with the input of each listed case; close deletes them with \
                           the store.";

#[test]
fn a_speed_imported_before_any_verdict_is_not_said_to_be_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_the_golden_set(&audit);
    import_answers(&audit, tmp.path(), GOLDEN_1_2, |header| {
        assert!(
            header["systems"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["throughput"].is_object()),
            "the golden 1.2 predictions carry a measured speed"
        );
    });
    write_job_record(&audit, &valid_job_record());
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    assert!(report["data_handling"]["job_record"].is_object());
    let h = lines(&report, "data_handling");
    assert!(!says(&h, "no measured speed"), "{h:?}");
    assert!(
        says(
            &h,
            "No verdict has been made yet, but answers import stored 1 import of a measuring \
             job's predictions whose list holds cases to settle: the job's answers, and the \
             speed it measured where its predictions carry one, reached this audit that way."
        ),
        "{h:?}"
    );
}

/// `answers import` of the golden 1.1 predictions with no case to settle, audit or sample.
fn import_an_empty_list(audit: &Audit, dir: &Path) -> Value {
    import_answers(audit, dir, GOLDEN_1_1, |header| {
        header["to_settle"] = json!([]);
        let header = header.as_object_mut().unwrap();
        header.remove("to_audit");
        header.remove("to_sample");
    })
}

#[test]
fn an_import_that_lists_no_case_to_settle_is_claimed_to_hold_no_content() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_the_golden_set(&audit);
    import_an_empty_list(&audit, tmp.path());
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    let h = lines(&report, "data_handling");
    assert!(!h.contains(&HELD_IMPORT.to_owned()), "{h:?}");
    assert_eq!(report["data_handling"]["predictions_imported"], 0);
}

/// `n` with its thousands grouped by commas, as the report prints a size.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(d);
    }
    out
}

#[test]
fn the_predictions_files_an_import_keeps_are_named_by_path_and_size() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_the_golden_set(&audit);
    audit.ok(&["report", "--offline"]);
    let before = lines(&report_json(&audit), "data_handling");
    assert!(!says(&before, "predictions.json"), "{before:?}");

    let imported = import_an_empty_list(&audit, tmp.path());
    let kept = files_of_the_import(&audit, &imported);
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    assert_eq!(report["data_handling"]["predictions_imported"], 0);
    let after = lines(&report, "data_handling");
    let new: Vec<&String> = after.iter().filter(|l| !before.contains(l)).collect();
    assert_eq!(new.len(), 1, "one line is new: {after:?}");
    for (rel, bytes) in &kept {
        let named = format!("{rel}, {} bytes", grouped(*bytes));
        assert!(new[0].contains(&named), "{named}: {}", new[0]);
    }
    assert!(new[0].contains("does not read them"), "{}", new[0]);
    let store: Vec<&String> = after.iter().filter(|l| *l != new[0]).collect();
    assert_eq!(
        store,
        before.iter().collect::<Vec<_>>(),
        "the store's lines are unchanged"
    );
}

/// The two predictions files in the folder `answers import` gave in its result, by path and size.
fn files_of_the_import(audit: &Audit, imported: &Value) -> Vec<(String, u64)> {
    let folder = imported["folder"].as_str().unwrap();
    cledion_kit::PREDICTIONS_FILES
        .iter()
        .map(|name| {
            let rel = format!("{folder}/{name}");
            let bytes = std::fs::metadata(audit.path(&rel)).unwrap().len();
            (rel, bytes)
        })
        .collect()
}

#[test]
fn a_staging_leftover_and_a_hand_placed_file_are_never_named() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_the_golden_set(&audit);
    let imported = import_an_empty_list(&audit, tmp.path());
    let kept = files_of_the_import(&audit, &imported);
    let process = imported["folder"]
        .as_str()
        .unwrap()
        .rsplit_once('/')
        .unwrap()
        .0;
    let planted = [
        format!("{process}/.01JRVSTAGING00000000000000.staging/predictions.json"),
        format!("{process}/.01JRVSTAGING00000000000000.staging/predictions.jsonl"),
        "answers/notes/predictions.json".to_owned(),
        "answers/predictions.jsonl".to_owned(),
        format!("{process}/predictions.json"),
    ];
    for rel in &planted {
        let path = audit.path(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"{}").unwrap();
    }
    audit.ok(&["report", "--offline"]);
    let whole = std::fs::read_to_string(audit.path("report/report.json")).unwrap();
    for rel in &planted {
        assert!(!whole.contains(rel.as_str()), "{rel} is named: {whole}");
    }
    let h = lines(&report_json(&audit), "data_handling");
    let named: Vec<&String> = h
        .iter()
        .filter(|l| l.contains("predictions.json"))
        .collect();
    assert_eq!(named.len(), 1, "{h:?}");
    let listed = kept
        .iter()
        .map(|(rel, bytes)| format!("{rel}, {} bytes", grouped(*bytes)))
        .collect::<Vec<_>>()
        .join("; ");
    assert!(named[0].ends_with(&format!(": {listed}.")), "{}", named[0]);

    audit.ok(&["close", "--yes"]);
    let record: Value =
        serde_json::from_slice(&std::fs::read(audit.path("deletion-record.json")).unwrap())
            .unwrap();
    let paths = |member: &str| -> Vec<String> {
        record[member]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap().to_owned())
            .collect()
    };
    // The job's answers in clear: close removes them (an answer may echo a secret).
    for (rel, _) in &kept {
        assert!(
            paths("deleted").contains(rel),
            "close deletes {rel}: {record}"
        );
        assert!(!paths("kept").contains(rel), "close keeps {rel}: {record}");
    }
    for rel in &planted[..2] {
        assert!(
            paths("deleted").contains(rel),
            "close deletes {rel}: {record}"
        );
    }
}

/// Section 8's line for the predictions files found where `answers import` keeps its copies.
const KEPT_WHERE_IMPORTS_KEEP: &str = "These predictions files are in the folders where answers \
                                       import keeps the measuring job's answers it checked, \
                                       answers/<process>/<labelling id>/, and close removes them \
                                       and the copies verdict makes, as an answer may echo a \
                                       secret (a verdict keeps their hash); this report names \
                                       them by path and size and does not read them, so it does \
                                       not show that answers import wrote each one";

#[test]
fn a_hand_placed_file_in_a_labelling_folder_is_named_only_as_found_there() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_the_golden_set(&audit);
    let imported = import_an_empty_list(&audit, tmp.path());
    let folder = imported["folder"].as_str().unwrap();
    let process = folder.rsplit_once('/').unwrap().0;
    let in_place = format!("{folder}/predictions.jsonl");
    std::fs::write(audit.path(&in_place), b"placed by hand\n").unwrap();
    let beside = format!("{process}/01JRVHANDMADE0000000000000/predictions.json");
    std::fs::create_dir_all(audit.path(&beside).parent().unwrap()).unwrap();
    std::fs::write(audit.path(&beside), b"{}").unwrap();
    let mut found = files_of_the_import(&audit, &imported);
    found.push((beside.clone(), 2));
    found.sort();

    audit.ok(&["report", "--offline"]);
    let h = lines(&report_json(&audit), "data_handling");
    let named: Vec<&String> = h
        .iter()
        .filter(|l| l.contains("predictions.json"))
        .collect();
    let listed = found
        .iter()
        .map(|(rel, bytes)| format!("{rel}, {} bytes", grouped(*bytes)))
        .collect::<Vec<_>>()
        .join("; ");
    assert_eq!(
        named,
        [&format!("{KEPT_WHERE_IMPORTS_KEEP}: {listed}.")],
        "{h:?}"
    );

    audit.ok(&["close", "--yes"]);
    let record: Value =
        serde_json::from_slice(&std::fs::read(audit.path("deletion-record.json")).unwrap())
            .unwrap();
    let deleted: Vec<&str> = record["deleted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    // Predictions files in a labelling's folder are the job's answers in clear: close removes
    // them, by where they are, as the report names them.
    for (rel, _) in &found {
        assert!(
            deleted.contains(&rel.as_str()),
            "close deletes {rel}: {record}"
        );
    }
}

#[cfg(unix)]
#[test]
fn an_unreadable_staging_leftover_does_not_stop_the_report() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_the_golden_set(&audit);
    let imported = import_an_empty_list(&audit, tmp.path());
    let process = imported["folder"]
        .as_str()
        .unwrap()
        .rsplit_once('/')
        .unwrap()
        .0;
    audit.ok(&["report", "--offline"]);
    let without = lines(&report_json(&audit), "data_handling");

    let staging = audit.path(&format!("{process}/.01JRVSTAGING00000000000000.staging"));
    std::fs::create_dir(&staging).unwrap();
    std::fs::write(staging.join("predictions.json"), b"{}").unwrap();
    std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o000)).unwrap();
    let ran = audit.run(&["report", "--offline"]);
    std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(ran.exit, 0, "{}", ran.json);
    assert_eq!(lines(&report_json(&audit), "data_handling"), without);
}

#[test]
fn an_import_that_lists_no_case_is_not_said_to_bring_answers_before_a_verdict() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_the_golden_set(&audit);
    import_an_empty_list(&audit, tmp.path());
    write_job_record(&audit, &valid_job_record());
    audit.ok(&["report", "--offline"]);
    let h = lines(&report_json(&audit), "data_handling");
    assert!(!says(&h, "reached this audit that way"), "{h:?}");
    assert!(!says(&h, "stored no predictions"), "{h:?}");
    assert!(
        says(
            &h,
            "No verdict has been made yet, and no predictions answers import stored list a case \
             to settle, so the store holds none of a measuring job's answers."
        ),
        "{h:?}"
    );
}

#[test]
fn the_answers_people_settled_are_named_where_content_is_held() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_the_golden_set(&audit);
    import_answers(&audit, tmp.path(), GOLDEN_1_1, |_| {});
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    assert!(
        !says(&lines(&report, "data_handling"), "People's answers"),
        "{report}"
    );
    assert_eq!(report["data_handling"]["settled_answers"], 0);

    let queued = audit.ok(&["settle", "queue", "--process", INVOICES]);
    let cases = queued["cases"].as_u64().unwrap();
    assert!(cases > 0);
    let first = settle_file(
        &audit,
        &format!("settle/{}-first.json", slug("invoice-extract", INVOICES)),
        "clerk",
    );
    audit.ok(&["settle", "import", "--file", &first]);
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    let h = lines(&report, "data_handling");
    let import = h
        .iter()
        .position(|l| l == HELD_IMPORT)
        .unwrap_or_else(|| panic!("{h:?}"));
    assert_eq!(
        h[import + 1],
        format!(
            "People's answers remain in the encrypted store: {cases} answers that settle import \
             stored, one for each case each person settled; close deletes them with the store."
        ),
        "{h:?}"
    );
    assert_eq!(report["data_handling"]["settled_answers"], cases);
}

/// The 1.0.0 schema, and the members of `report` it refuses, each removed from `report`.
fn strip_to_1_0_0(report: &mut Value) -> (Value, Vec<String>) {
    let old: Value = serde_json::from_slice(&std::fs::read(SCHEMA_1_0_0).unwrap()).unwrap();
    let mut refused = Vec::new();
    while let Err(at) = check(&old, &old, report, "") {
        assert!(refused.len() < 16, "{refused:?}");
        let (parent, member) = at.rsplit_once('/').unwrap();
        let held = report
            .pointer_mut(parent)
            .and_then(Value::as_object_mut)
            .and_then(|o| o.remove(member));
        assert!(held.is_some(), "{at} is not a member 1.0.0 lacks");
        refused.push(at);
    }
    (old, refused)
}

#[test]
fn a_1_0_0_report_read_and_written_again_is_still_1_0_0() {
    let mut report: Value = serde_json::from_slice(&std::fs::read(GOLDEN).unwrap()).unwrap();
    report["schema_version"] = json!("1.0.0");
    let (old, _) = strip_to_1_0_0(&mut report);
    let read: cledion_audit::standalone::AuditReport =
        serde_json::from_value(report.clone()).unwrap();
    let again = serde_json::to_value(&read).unwrap();
    assert_eq!(again["schema_version"], "1.0.0");
    validate(&old, &again);
    assert_eq!(again, report);
}

#[test]
fn a_1_1_0_report_that_omits_a_count_is_not_written_back_with_zero() {
    let mut report: Value = serde_json::from_slice(&std::fs::read(GOLDEN).unwrap()).unwrap();
    // A 1.2.0 report without its scan section and the window's first and last call is a 1.1.0
    // report in all but its version.
    assert_eq!(report["schema_version"], "1.2.0");
    let report_obj = report.as_object_mut().unwrap();
    assert!(report_obj.remove("scan").is_some());
    let window = report["window"].as_object_mut().unwrap();
    assert!(window.remove("first_call_at").is_some() && window.remove("last_call_at").is_some());
    report["schema_version"] = json!("1.1.0");
    let handling = report["data_handling"].as_object_mut().unwrap();
    assert!(handling.remove("predictions_imported").is_some());
    assert!(handling.contains_key("settled_answers"));
    let read: cledion_audit::standalone::AuditReport =
        serde_json::from_value(report.clone()).unwrap();
    let again = serde_json::to_value(&read).unwrap();
    assert_eq!(again["data_handling"].get("predictions_imported"), None);
    assert_eq!(again, report);
}

#[test]
fn every_member_a_1_0_0_checker_refuses_is_named_in_the_skill() {
    let mut report: Value = serde_json::from_slice(&std::fs::read(GOLDEN).unwrap()).unwrap();
    let (_, mut refused) = strip_to_1_0_0(&mut report);
    refused.sort();
    assert_eq!(
        refused,
        [
            "/data_flows/sources/0/read_with",
            "/data_flows/sources/1/read_with",
            "/data_handling/predictions_imported",
            "/data_handling/settled_answers",
            "/scan",
            "/window/first_call_at",
            "/window/last_call_at",
        ]
    );
    let skill = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/SKILL.md"))
        .unwrap()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for member in [
        "read_with",
        "predictions_imported",
        "settled_answers",
        "scan",
        "window.first_call_at",
        "window.last_call_at",
    ] {
        assert!(skill.contains(&format!("`{member}`")), "{member}");
    }
    assert!(
        skill.contains("refuses members it does not know refuses every 1.1.0 report"),
        "SKILL.md says which 1.1.0 reports a 1.0.0 checker refuses"
    );
}

#[test]
fn a_malformed_half_made_judgement_is_refused_as_invalid() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let mut map: Value =
        serde_json::from_slice(&std::fs::read(audit.path("map/map.json")).unwrap()).unwrap();
    map["flags"] = json!("not a list of flags");
    std::fs::write(audit.path("map/map.json"), map.to_string()).unwrap();
    audit.refused(&["report", "--offline"], 1, "map_file_invalid");
}

#[test]
fn a_job_record_that_breaks_its_writers_rules_is_named_unreadable() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let probes: [fn(&mut Value); 4] = [
        |r| r["mode"] = json!("gcp"),
        |r| r["deleted"][0]["verified"] = json!(false),
        |r| r["deleted"] = json!([]),
        |r| r["region"] = Value::Null,
    ];
    for probe in probes {
        let mut record = valid_job_record();
        probe(&mut record);
        write_job_record(&audit, &record);
        audit.ok(&["report", "--offline"]);
        let report = report_json(&audit);
        let h = lines(&report, "data_handling");
        assert!(says(&h, "deletion_record_inconsistent"), "{record}: {h:?}");
        assert!(!says(&h, "every deletion verified"), "{h:?}");
        assert!(!says(&lines(&report, "data_flows"), "ran in AWS"));
    }
}

#[test]
fn a_bad_job_record_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    for version in ["2.0.0", "1.x", "1"] {
        let mut record = valid_job_record();
        record["schema_version"] = json!(version);
        write_job_record(&audit, &record);
        audit.refused(&["report", "--offline"], 1, "deletion_record_invalid");
    }
    std::fs::write(
        audit.path("measuring-job/deletion-record.json"),
        b"{not json",
    )
    .unwrap();
    audit.refused(&["report", "--offline"], 1, "deletion_record_invalid");
}

#[test]
fn the_line_before_close_says_where_the_key_is() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    audit.ok(&["report", "--offline"]);
    let h = lines(&report_json(&audit), "data_handling");
    assert!(!says(&h, "deletes the store and its key"), "{h:?}");
    assert!(says(&h, "CLEDION_AUDIT_KEY"), "{h:?}");

    let own = Audit::new(&tmp.path().join("own-key"));
    own.ok(&["init", "--name", "Key audit", "--window-end", WINDOW_END]);
    own.ok(&["report", "--offline"]);
    let h = lines(&report_json(&own), "data_handling");
    assert!(says(&h, "deletes the store and its key"), "{h:?}");
}

#[test]
fn a_map_file_of_another_kind_or_major_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let original = std::fs::read(audit.path("map/map.json")).unwrap();
    let map: Value = serde_json::from_slice(&original).unwrap();
    for (member, value) in [
        ("kind", "cledion.audit_report"),
        ("schema_version", "9.0.0"),
    ] {
        let mut wrong = map.clone();
        wrong[member] = json!(value);
        std::fs::write(audit.path("map/map.json"), wrong.to_string()).unwrap();
        audit.refused(&["report", "--offline"], 1, "map_file_invalid");
    }
}

#[test]
fn the_folders_money_defaults_are_read() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let bundled = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/audit/money-defaults.json"
    );
    let mut defaults: Value = serde_json::from_slice(&std::fs::read(bundled).unwrap()).unwrap();
    defaults["headroom"] = json!(1.4);
    std::fs::write(audit.path("money-defaults.json"), defaults.to_string()).unwrap();
    // The map's estimates were made with the defaults before: map again first.
    audit.refused(&["report", "--offline"], 1, "map_file_mismatch");
    audit.ok(&["map", "--offline"]);
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    assert_eq!(report["money"]["defaults"]["file"], "money-defaults.json");
    assert_eq!(report["money"]["defaults"]["edited"], true);
    assert!(says(&lines(&report, "method"), "N × 1.4 (headroom)"));
}

fn frozen_set(audit: &Audit, cases: &str) {
    let dir = audit.path("testsets/invoice-extract-0123/invoice-extract-test-set-v1");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("cases.jsonl"), cases).unwrap();
    std::fs::write(dir.join("manifest.json"), b"{\"cases\": 2}\n").unwrap();
}

#[test]
fn the_outbox_sets_reach_the_report_and_unreadable_cases_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    frozen_set(&audit, "{\"id\": \"c1\"}\n{\"id\": \"c2\"}\n");
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    let left = report["data_handling"]["left"].as_array().unwrap();
    assert_eq!(left.len(), 2, "{left:?}");
    let cases = left
        .iter()
        .find(|s| s["path"].as_str().unwrap().ends_with("cases.jsonl"))
        .unwrap();
    assert_eq!(cases["cases"], 2);
    assert_eq!(cases["sha256"].as_str().unwrap().len(), 64);
    assert!(says(
        &lines(&report, "data_handling"),
        "In the outbox, for the measuring job, once the outbox review is done: 2 files"
    ));

    frozen_set(&audit, "{\"id\": \"c1\"}\nnot json\n");
    audit.refused(&["report", "--offline"], 1, "outbox_file_invalid");
}

#[test]
fn planted_content_reaches_neither_the_map_nor_the_report() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    plant(&audit);
    audit.ok(&["map", "--offline"]);
    audit.ok(&["report", "--offline"]);
    for rel in [
        "map/map.html",
        "map/map.json",
        "report/report.json",
        "report/report.html",
        "report/report.pdf",
    ] {
        let bytes = std::fs::read(audit.path(rel)).unwrap();
        for planted in [MARKER, PERSON, "Wilhelmina", "case text for"] {
            assert!(!contains(&bytes, planted), "{planted} reached {rel}");
        }
    }
}

#[cfg(unix)]
#[test]
fn linked_optional_inputs_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let elsewhere = tmp.path().join("elsewhere.json");
    std::fs::write(&elsewhere, b"{}").unwrap();
    std::os::unix::fs::symlink(&elsewhere, audit.path("money-defaults.json")).unwrap();
    audit.refused(&["report", "--offline"], 1, "link_in_folder");
    std::fs::remove_file(audit.path("money-defaults.json")).unwrap();
    std::fs::copy(audit.path("map/map.json"), &elsewhere).unwrap();
    std::fs::remove_file(audit.path("map/map.json")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, audit.path("map/map.json")).unwrap();
    audit.refused(&["report", "--offline"], 1, "link_in_folder");
}

#[test]
fn the_report_counts_only_inside_its_stated_window() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let engine = engine(&audit, KEY);
    let source = engine.trace_sources().unwrap()[0].id.clone();
    let rows: Vec<TraceRow> = [
        ("name:after-the-window", "2026-12-02T10:00:00Z"),
        ("name:before-the-window", "2026-10-15T10:00:00Z"),
    ]
    .iter()
    .enumerate()
    .map(|(i, (key, at))| TraceRow {
        external_trace_id: format!("window-trace-{i}"),
        external_span_id: format!("window-span-{i}"),
        process_key: Some((*key).into()),
        prompt_name: None,
        prompt_version: None,
        span_name: None,
        provider: Some("anthropic".into()),
        model: Some("claude-haiku-5".into()),
        system_text: None,
        input_json: None,
        tools_json: None,
        output_json: None,
        tokens_in: Some(800),
        cache_read_tokens: None,
        cache_write_tokens: None,
        tokens_out: Some(4),
        cost_usd: Some(1.0),
        latency_ms: Some(700),
        is_error: false,
        split_group: None,
        user_group: None,
        session_group: None,
        redaction_count: 0,
        started_at: (*at).into(),
    })
    .collect();
    assert_eq!(
        engine
            .db()
            .insert_traces(
                &source,
                &rows,
                cledion_db::StoredContent::Redacted,
                &cledion_db::Writer {
                    read_id: None,
                    fingerprint: &|t: &str| engine.fingerprint(t)
                }
            )
            .unwrap(),
        2
    );
    drop(engine);
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    assert_eq!(report["window"]["end"], WINDOW_END);
    assert!(report["window"]["covered_days"].as_f64().unwrap() <= 30.0);
    for p in report["map"]["processes"].as_array().unwrap() {
        let key = p["process_key"].as_str().unwrap();
        assert!(
            !key.ends_with("-the-window"),
            "{key} counted outside the window"
        );
    }
}

#[test]
fn the_cli_result_names_the_redacted_items() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    plant(&audit);
    audit.ok(&["map", "--offline"]);
    let result = audit.ok(&["report", "--offline"]);
    assert!(result["items_redacted"].as_u64().unwrap() >= 6, "{result}");
    assert!(result.get("secrets_redacted").is_none());
}

fn close_record_naming(path: &str) -> Value {
    json!({
        "schema_version": "1.0.0",
        "kind": "cledion.audit_deletion_record",
        "audit": "Report audit",
        "key_source": "environment",
        "started_at": "2026-11-30T10:00:00Z",
        "finished_at": "2026-11-30T10:00:01Z",
        "deleted": [{
            "path": path, "bytes": 100, "method": "overwritten_then_removed", "verified": true
        }],
        "planned": [],
        "kept": [],
        "left_in_place": [],
        "all_verified": true
    })
}

#[test]
fn a_close_record_is_printed_verified_only_when_its_files_are_gone() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    assert!(audit.path("store.db").exists());
    std::fs::write(
        audit.path("deletion-record.json"),
        close_record_naming("store.db").to_string(),
    )
    .unwrap();
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    let h = lines(&report, "data_handling");
    assert!(!says(&h, "Close's deletion record is in"), "{h:?}");
    assert!(says(&h, "deleted_file_present"), "{h:?}");
    assert!(report["data_handling"]["close_record"].is_null());
    assert_eq!(
        report["data_handling"]["not_printed"][0]["code"],
        "deleted_file_present"
    );

    std::fs::write(
        audit.path("deletion-record.json"),
        close_record_naming("gone-already.tmp").to_string(),
    )
    .unwrap();
    audit.ok(&["report", "--offline"]);
    let h = lines(&report_json(&audit), "data_handling");
    assert!(says(&h, "Close's deletion record is in"), "{h:?}");
}

#[test]
fn a_map_file_from_another_audit_or_window_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let original = std::fs::read(audit.path("map/map.json")).unwrap();
    let map: Value = serde_json::from_slice(&original).unwrap();
    let probes: [fn(&mut Value); 3] = [
        |m| m["audit"] = json!("Another audit"),
        |m| m["window_end"] = json!("2026-10-31T00:00:00Z"),
        |m| m["inventory"]["window_days"] = json!(7),
    ];
    for probe in probes {
        let mut wrong = map.clone();
        probe(&mut wrong);
        std::fs::write(audit.path("map/map.json"), wrong.to_string()).unwrap();
        let ran = audit.refused(&["report", "--offline"], 1, "map_file_mismatch");
        assert_rerun_named(&ran);
    }
    std::fs::write(audit.path("map/map.json"), &original).unwrap();
    audit.ok(&["report", "--offline"]);
}

/// The refusal's reason says to run `map` again.
fn assert_rerun_named(ran: &support::Ran) {
    let reason = ran.json["lines"].to_string();
    assert!(reason.contains("run map again"), "{reason}");
}

/// Calls of a day ago in a process of their own, so a rolling window always holds some.
fn recent_calls(audit: &Audit, process: &str, n: usize) {
    use time::format_description::well_known::Rfc3339;
    let at = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    let at = at.replace_nanosecond(0).unwrap().format(&Rfc3339).unwrap();
    let engine = engine(audit, KEY);
    let source = engine.trace_sources().unwrap()[0].id.clone();
    let rows: Vec<TraceRow> = (0..n)
        .map(|i| TraceRow {
            external_trace_id: format!("{process}-trace-{i}"),
            external_span_id: format!("{process}-span-{i}"),
            process_key: Some(process.into()),
            prompt_name: None,
            prompt_version: None,
            span_name: None,
            provider: Some("anthropic".into()),
            model: Some("claude-haiku-5".into()),
            system_text: None,
            input_json: None,
            tools_json: None,
            output_json: None,
            tokens_in: Some(800),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(4),
            cost_usd: Some(0.01),
            latency_ms: Some(700),
            is_error: false,
            split_group: None,
            user_group: None,
            session_group: None,
            redaction_count: 0,
            started_at: at.clone(),
        })
        .collect();
    let stored = engine
        .db()
        .insert_traces(
            &source,
            &rows,
            cledion_db::StoredContent::Redacted,
            &cledion_db::Writer {
                read_id: None,
                fingerprint: &|t: &str| engine.fingerprint(t),
            },
        )
        .unwrap();
    assert_eq!(stored, n);
}

#[test]
fn a_rolling_windows_map_must_describe_the_store_it_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = Audit::new(&tmp.path().join("rolling"));
    audit.env.push(("CLEDION_AUDIT_KEY".into(), KEY.into()));
    audit.ok(&["init", "--name", "Report audit", "--privacy", "strict"]);
    audit.append_config(&file_source("otel", "otel"));
    audit.ok(&["read", "--offline"]);
    recent_calls(&audit, "name:recent-process", 2);
    audit.ok(&["map", "--offline"]);
    audit.ok(&["report", "--offline"]);
    let original = std::fs::read(audit.path("map/map.json")).unwrap();
    let map: Value = serde_json::from_slice(&original).unwrap();
    let probes: [fn(&mut Value); 5] = [
        |m| m["window_end"] = json!("2020-01-01T00:00:00Z"),
        |m| m["inventory"]["window_days"] = json!(7),
        |m| {
            let n = m["inventory"]["traces"].as_i64().unwrap();
            m["inventory"]["traces"] = json!(n + 1);
        },
        |m| {
            let d = m["inventory"]["covered_days"].as_f64().unwrap();
            m["inventory"]["covered_days"] = json!(d + 3.0);
        },
        |m| m["inventory"]["processes"][0]["key"] = json!("name:another-process"),
    ];
    for probe in probes {
        let mut wrong = map.clone();
        probe(&mut wrong);
        std::fs::write(audit.path("map/map.json"), wrong.to_string()).unwrap();
        let ran = audit.refused(&["report", "--offline"], 1, "map_file_mismatch");
        assert_rerun_named(&ran);
    }
    std::fs::write(audit.path("map/map.json"), &original).unwrap();
    audit.ok(&["report", "--offline"]);
    recent_calls(&audit, "name:read-after-the-map", 1);
    audit.refused(&["report", "--offline"], 1, "map_file_mismatch");
    audit.ok(&["map", "--offline"]);
    audit.ok(&["report", "--offline"]);
}

#[test]
fn a_map_whose_process_counts_are_swapped_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let original = std::fs::read(audit.path("map/map.json")).unwrap();
    let mut map: Value = serde_json::from_slice(&original).unwrap();
    let processes = map["inventory"]["processes"].as_array_mut().unwrap();
    let n = processes.len();
    let (a, b) = (0..n)
        .flat_map(|a| (a + 1..n).map(move |b| (a, b)))
        .find(|&(a, b)| processes[a]["requests"] != processes[b]["requests"])
        .unwrap();
    let (ra, rb) = (
        processes[a]["requests"].clone(),
        processes[b]["requests"].clone(),
    );
    processes[a]["requests"] = rb;
    processes[b]["requests"] = ra;
    std::fs::write(audit.path("map/map.json"), map.to_string()).unwrap();
    let ran = audit.refused(&["report", "--offline"], 1, "map_file_mismatch");
    assert_rerun_named(&ran);
    std::fs::write(audit.path("map/map.json"), &original).unwrap();
    audit.ok(&["report", "--offline"]);
}

#[test]
fn a_refused_map_names_the_reports_left_from_an_earlier_run() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let original = std::fs::read(audit.path("map/map.json")).unwrap();
    let mut wrong: Value = serde_json::from_slice(&original).unwrap();
    wrong["audit"] = json!("Another audit");
    std::fs::write(audit.path("map/map.json"), wrong.to_string()).unwrap();
    let ran = audit.refused(&["report", "--offline"], 1, "map_file_mismatch");
    let reason = ran.json["lines"].to_string();
    assert!(!reason.contains("report/report.json"), "{reason}");
    assert!(!reason.contains("from an earlier run"), "{reason}");

    std::fs::write(audit.path("map/map.json"), &original).unwrap();
    audit.ok(&["report", "--offline"]);
    std::fs::write(audit.path("map/map.json"), wrong.to_string()).unwrap();
    let ran = audit.refused(&["report", "--offline"], 1, "map_file_mismatch");
    let reason = ran.json["lines"].to_string();
    for file in [
        "report/report.json",
        "report/report.html",
        "report/report.pdf",
    ] {
        assert!(reason.contains(file), "{file}: {reason}");
        assert!(audit.path(file).exists(), "{file} was deleted");
    }
    assert!(
        reason.contains("from an earlier run, not from this one"),
        "{reason}"
    );
}

/// A refusal's code, the audit that runs `report`, and what breaks the folder for it.
type Refusal<'a> = (&'a str, &'a Audit, Box<dyn Fn() + 'a>);

#[test]
fn every_refusal_names_the_reports_an_earlier_run_left() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let original = std::fs::read(audit.path("map/map.json")).unwrap();
    let map: Value = serde_json::from_slice(&original).unwrap();
    let held = map["inventory"]["processes"][0]["key"].clone();
    let write_map = |edit: &dyn Fn(&mut Value)| {
        let mut m = map.clone();
        edit(&mut m);
        std::fs::write(audit.path("map/map.json"), m.to_string()).unwrap();
    };
    audit.ok(&["report", "--offline"]);
    let files = [
        "report/report.json",
        "report/report.html",
        "report/report.pdf",
    ];
    let earlier: Vec<Vec<u8>> = files
        .iter()
        .map(|f| std::fs::read(audit.path(f)).unwrap())
        .collect();
    let no_key = Audit::new(&audit.dir);
    let refusals: Vec<Refusal> = vec![
        (
            "map_file_invalid",
            &audit,
            Box::new(|| std::fs::write(audit.path("map/map.json"), b"{\"kind\": 1}").unwrap()),
        ),
        (
            "flag_date_invalid",
            &audit,
            Box::new(|| {
                write_map(&|m| {
                    m["flags"] = json!([{
                        "process_key": held, "kind": "source_deletes_soon", "evidence": [],
                        "thresholds": [], "effect_usd_month": null,
                        "effect": "The source deletes the cases on 2026-02-30.", "models": [],
                        "source": null
                    }]);
                })
            }),
        ),
        (
            "deletion_record_invalid",
            &audit,
            Box::new(|| {
                let mut record = valid_job_record();
                record["schema_version"] = json!("2.0.0");
                write_job_record(&audit, &record);
            }),
        ),
        (
            "outbox_file_invalid",
            &audit,
            Box::new(|| frozen_set(&audit, "not json\n")),
        ),
        (
            "money_defaults_invalid",
            &audit,
            Box::new(|| std::fs::write(audit.path("money-defaults.json"), b"{}").unwrap()),
        ),
        ("key_missing", &no_key, Box::new(|| {})),
    ];
    let mut unnamed = Vec::new();
    for (code, by, break_it) in refusals {
        break_it();
        let ran = by.refused(&["report", "--offline"], 1, code);
        let reason = ran.json["lines"].to_string();
        let named = files.iter().all(|f| reason.contains(f))
            && reason.contains("from an earlier run, not from this one");
        if !named {
            unnamed.push(format!("{code}: {reason}"));
        }
        for (f, bytes) in files.iter().zip(&earlier) {
            assert_eq!(&std::fs::read(audit.path(f)).unwrap(), bytes, "{code}: {f}");
        }
        std::fs::write(audit.path("map/map.json"), &original).unwrap();
        for rel in ["measuring-job", "testsets"] {
            let _ = std::fs::remove_dir_all(audit.path(rel));
        }
        let _ = std::fs::remove_file(audit.path("money-defaults.json"));
    }
    assert!(unnamed.is_empty(), "{unnamed:#?}");
}

/// `report` once, so the three report files are in place from an earlier run.
fn with_an_earlier_report(dir: &Path) -> Audit {
    let audit = read_audit(dir);
    audit.ok(&["report", "--offline"]);
    audit
}

#[test]
fn a_folder_in_place_of_the_json_names_every_file_this_run_did_not_write() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = with_an_earlier_report(tmp.path());
    let json = audit.path("report/report.json");
    std::fs::remove_file(&json).unwrap();
    std::fs::create_dir(&json).unwrap();
    std::fs::write(json.join("kept.txt"), b"x").unwrap();
    let ran = audit.refused(&["report", "--offline"], 1, "write_failed");
    // The system's error code, which differs between systems, sits between the two parts.
    let said = ran.json["lines"][0].as_str().unwrap();
    assert!(
        said.starts_with("report/report.json cannot be written (OS error ")
            && said.ends_with(
                "; report/report.html, report/report.pdf are left from an earlier run, not from \
                 this one"
            ),
        "{said}"
    );
}

#[test]
fn a_folder_in_place_of_the_html_names_only_the_file_this_run_did_not_write() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = with_an_earlier_report(tmp.path());
    let html = audit.path("report/report.html");
    std::fs::remove_file(&html).unwrap();
    std::fs::create_dir(&html).unwrap();
    std::fs::write(html.join("kept.txt"), b"x").unwrap();
    let ran = audit.refused(&["report", "--offline"], 1, "write_failed");
    let said = ran.json["lines"][0].as_str().unwrap();
    assert!(
        said.starts_with("report/report.html cannot be written (OS error ")
            && said.ends_with("; report/report.pdf is left from an earlier run, not from this one"),
        "{said}"
    );
}

#[test]
fn a_busy_folder_names_no_report_file_as_earlier() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = with_an_earlier_report(tmp.path());
    let held = std::fs::OpenOptions::new()
        .write(true)
        .open(audit.path("audit.lock"))
        .unwrap();
    held.try_lock().unwrap();
    let ran = audit.refused(&["report", "--offline"], 1, "audit_folder_busy");
    drop(held);
    assert_eq!(
        ran.json["lines"][0],
        "another cledion-audit process holds this audit folder"
    );
}

#[cfg(unix)]
#[test]
fn the_notice_names_no_link_and_nothing_outside_the_audit() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    std::fs::write(audit.path("map/map.json"), b"{\"kind\": 1}").unwrap();
    let bare = audit.refused(&["report", "--offline"], 1, "map_file_invalid");
    let bare = bare.json["lines"][0].as_str().unwrap().to_owned();

    let outside = tmp.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("report.json"), b"{}").unwrap();
    std::os::unix::fs::symlink(&outside, audit.path("report")).unwrap();
    let ran = audit.refused(&["report", "--offline"], 1, "map_file_invalid");
    assert_eq!(ran.json["lines"][0], bare.as_str(), "a linked report/");

    std::fs::remove_file(audit.path("report")).unwrap();
    std::fs::create_dir(audit.path("report")).unwrap();
    let unrelated = tmp.path().join("unrelated.txt");
    std::fs::write(&unrelated, b"text").unwrap();
    std::os::unix::fs::symlink(&unrelated, audit.path("report/report.json")).unwrap();
    std::os::unix::fs::symlink(tmp.path().join("gone"), audit.path("report/report.pdf")).unwrap();
    std::fs::write(audit.path("report/report.html"), b"<p>earlier</p>").unwrap();
    let ran = audit.refused(&["report", "--offline"], 1, "map_file_invalid");
    assert_eq!(
        ran.json["lines"][0],
        format!("{bare}; report/report.html is left from an earlier run, not from this one"),
        "a linked file and a dangling link"
    );
}

#[test]
fn a_map_entry_for_a_process_the_store_does_not_hold_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let map: Value =
        serde_json::from_slice(&std::fs::read(audit.path("map/map.json")).unwrap()).unwrap();
    let held = map["inventory"]["processes"][0]["key"]
        .as_str()
        .unwrap()
        .to_owned();
    let flag = |key: &str| {
        json!({
            "process_key": key, "kind": "errors_and_retries", "evidence": [], "thresholds": [],
            "effect_usd_month": null, "effect": "A planted effect.", "models": [], "source": null
        })
    };
    let ranked = |key: &str| {
        json!({
            "rank": 1, "process_key": key, "monthly_cost_usd": null, "output": "label",
            "rule_checkable": true, "test_set_cases": 100, "people_settle_expected": 10,
            "estimate": {
                "verdict": null, "premise": "if quality holds", "shape": "label",
                "candidates": [], "money": null, "reason": "A planted reason.", "reason_code": null
            }
        })
    };
    let mapped = |key: &str| {
        json!({
            "process_key": key, "monthly_cost_usd": null, "output": "free_text",
            "verdict": "out_of_scope", "reasons": ["free_text_output"]
        })
    };
    let judged = |flags: Value, measurable: Value, mapped_only: Value, proposed: Value| {
        let mut m = map.clone();
        m["flags"] = flags;
        m["ranking"] = json!({
            "measurable": measurable, "mapped_only": mapped_only, "proposed": proposed,
            "proposal": "A planted proposal."
        });
        std::fs::write(audit.path("map/map.json"), m.to_string()).unwrap();
    };
    judged(
        json!([flag(&held)]),
        json!([ranked(&held)]),
        json!([mapped(&held)]),
        json!([held]),
    );
    audit.ok(&["report", "--offline"]);
    let ghost = "name:rvprobe-ghost";
    for at in 0..4 {
        let pick = |i: usize| if i == at { ghost } else { held.as_str() };
        judged(
            json!([flag(pick(0))]),
            json!([ranked(pick(1))]),
            json!([mapped(pick(2))]),
            json!([pick(3)]),
        );
        let ran = audit.refused(&["report", "--offline"], 1, "map_file_mismatch");
        assert_rerun_named(&ran);
    }
}

#[test]
fn a_map_with_a_process_row_twice_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let original = std::fs::read(audit.path("map/map.json")).unwrap();
    let mut map: Value = serde_json::from_slice(&original).unwrap();
    let processes = map["inventory"]["processes"].as_array_mut().unwrap();
    let copy = processes[0].clone();
    processes.push(copy);
    std::fs::write(audit.path("map/map.json"), map.to_string()).unwrap();
    let ran = audit.refused(&["report", "--offline"], 1, "map_file_mismatch");
    assert_rerun_named(&ran);
    std::fs::write(audit.path("map/map.json"), &original).unwrap();
    audit.ok(&["report", "--offline"]);
}

#[test]
fn a_half_made_judgement_is_checked_for_processes_the_store_does_not_hold() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let original = std::fs::read(audit.path("map/map.json")).unwrap();
    let map: Value = serde_json::from_slice(&original).unwrap();
    assert!(
        map["flags"].is_array() && map["ranking"].is_object(),
        "{map}"
    );
    let held = map["inventory"]["processes"][0]["key"]
        .as_str()
        .unwrap()
        .to_owned();
    let flags = |key: &str| {
        json!([{
            "process_key": key, "kind": "errors_and_retries", "evidence": [], "thresholds": [],
            "effect_usd_month": null, "effect": "A planted effect.", "models": [], "source": null
        }])
    };
    let ranking = |key: &str| {
        json!({
            "measurable": [], "mapped_only": [], "proposed": [key],
            "proposal": "A planted proposal."
        })
    };
    let half = |flags: Value, ranking: Value| {
        let mut m = map.clone();
        m["flags"] = flags;
        m["ranking"] = ranking;
        std::fs::write(audit.path("map/map.json"), m.to_string()).unwrap();
    };
    let ghost = "name:rvprobe-ghost";
    half(flags(ghost), Value::Null);
    audit.refused(&["report", "--offline"], 1, "map_file_mismatch");
    half(Value::Null, ranking(ghost));
    audit.refused(&["report", "--offline"], 1, "map_file_mismatch");
    half(flags(&held), Value::Null);
    audit.ok(&["report", "--offline"]);
    half(Value::Null, ranking(&held));
    audit.ok(&["report", "--offline"]);
    std::fs::write(audit.path("map/map.json"), &original).unwrap();
    audit.ok(&["report", "--offline"]);
}

#[test]
fn a_flags_only_maps_deadline_is_checked() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let original = std::fs::read(audit.path("map/map.json")).unwrap();
    let map: Value = serde_json::from_slice(&original).unwrap();
    let held = map["inventory"]["processes"][0]["key"].clone();
    let flags_only = |date: &str| {
        let mut m = map.clone();
        m["flags"] = json!([{
            "process_key": held, "kind": "source_deletes_soon", "evidence": [],
            "thresholds": [], "effect_usd_month": null,
            "effect": format!("The source deletes the cases on {date}."), "models": [],
            "source": null
        }]);
        m["ranking"] = Value::Null;
        std::fs::write(audit.path("map/map.json"), m.to_string()).unwrap();
    };
    flags_only("2026-02-30");
    audit.refused(&["report", "--offline"], 1, "flag_date_invalid");
    flags_only("2026-12-20");
    audit.ok(&["report", "--offline"]);
    let flagged = report_json(&audit);
    let mut unjudged = map.clone();
    unjudged["flags"] = Value::Null;
    unjudged["ranking"] = Value::Null;
    std::fs::write(audit.path("map/map.json"), unjudged.to_string()).unwrap();
    audit.ok(&["report", "--offline"]);
    let plain = report_json(&audit);
    std::fs::write(audit.path("map/map.json"), &original).unwrap();
    assert_eq!(
        flagged["map"], plain["map"],
        "no judgement reaches the report"
    );
    assert!(!flagged
        .to_string()
        .contains("The source deletes the cases on"));
}

const TODAY: &str =
    "a new open model family, a price change, a prompt change or a doubling of volume";
const GAP: &str = "Gate 4 decided this verdict: the margin is 3.0 points; the first untuned \
                   candidate in the testing order that failed, open-model-4b, has a 95% \
                   interval for its difference with the current model whose lower bound is \
                   -7.2 points on the whole set (22 cases), 4.2 points below minus the margin, \
                   and -10.0 points on its worst slice, lang: de (11 cases), 7.0 points below \
                   minus the margin.";

/// What would change the measured verdict, in `report.json` and in `report.html`.
fn would_change(audit: &Audit) -> (String, String) {
    audit.ok(&["report", "--offline"]);
    let report = report_json(audit);
    let item = report["measured_when"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["figure"] == "invoice-extract: measured verdict")
        .unwrap()["would_change"]
        .as_str()
        .unwrap()
        .to_owned();
    let html = std::fs::read_to_string(audit.path("report/report.html")).unwrap();
    (item, html)
}

#[test]
fn gate_fours_gap_is_stated_only_for_a_verdict_gate_4_decided() {
    // An edit of the verdict, and whether gate 4's gap is stated for it.
    type Edit = (fn(&mut Value), bool);
    let edits: [Edit; 4] = [
        (|_| {}, true),
        (
            |v| {
                v["verdict"] = json!("not_yet");
                v["gates"][2] = json!({"gate": 3, "status": "not_run", "reason": "not_run"});
            },
            true,
        ),
        (
            |v| {
                v["verdict"] = json!("not_yet");
                v["gates"][2] = json!({"gate": 3, "status": "failed", "reason": "people_disagree"});
                v["decided_by"] = json!({"gate": 3, "reason": "people_disagree"});
            },
            false,
        ),
        (
            |v| {
                v["verdict"] = json!("now");
                v["gates"][3] = json!({"gate": 4, "status": "passed", "reason": "within_margin"});
                v["decided_by"] = json!({"gate": 4, "reason": "within_margin"});
            },
            false,
        ),
    ];
    for (i, (edit, gap)) in edits.into_iter().enumerate() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = read_audit(tmp.path());
        with_a_verdict_edited(&audit, edit);
        let (item, html) = would_change(&audit);
        assert!(item.starts_with(TODAY), "{i}: {item}");
        if gap {
            assert_eq!(item, format!("{TODAY}. {GAP}"), "{i}");
            assert!(html.contains(GAP), "{i}");
        } else {
            assert_eq!(item, TODAY, "{i}");
            assert!(!html.contains("Gate 4 decided this verdict"), "{i}");
        }
    }
}

#[test]
fn gate_4_unstable_between_repeats_is_said_with_no_gap() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_a_verdict_edited(&audit, |v| {
        v["gates"][3] =
            json!({"gate": 4, "status": "failed", "reason": "unstable_between_repeats"});
        v["decided_by"] = json!({"gate": 4, "reason": "unstable_between_repeats"});
    });
    let (item, html) = would_change(&audit);
    let unstable = "Gate 4 decided this verdict: its result was unstable between repeats, the \
                    first candidate in the testing order passing the margin on one repeat and \
                    failing it on the other, so no gap is stated.";
    assert_eq!(item, format!("{TODAY}. {unstable}"));
    assert!(html.contains(unstable));
    assert!(!item.contains("lower bound"));
}

#[test]
fn no_storage_reason_while_a_frozen_set_holds_cases() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = Audit::new(&tmp.path().join("frozen"));
    audit.env.push(("CLEDION_AUDIT_KEY".into(), KEY.into()));
    audit.ok(&["init", "--name", "Report audit", "--window-end", WINDOW_END]);
    insert_golden_set(&engine(&audit, KEY), "prompt:invoice-extract");
    audit.ok(&["report", "--offline"]);
    let report = report_json(&audit);
    let why = lines(&report, "not_measured");
    assert!(
        !says(&why, "because the store holds no prompt or answer"),
        "{why:?}"
    );
    let h = lines(&report, "data_handling");
    assert!(says(&h, "remain in the encrypted store"), "{h:?}");
    assert!(!says(&h, "no test set was frozen"), "{h:?}");
    assert!(
        !says(&h, "The store holds no prompt or answer content"),
        "{h:?}"
    );
}

#[test]
fn the_job_records_tie_to_this_audit_is_told_apart_from_its_claims() {
    use sha2::Digest as _;
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let predictions = b"{\"systems\": []}\n";
    let digest = hex::encode(sha2::Sha256::digest(predictions));
    let mut record = valid_job_record();
    record["kept"] = json!([
        {"path": "sets/a/predictions.json", "bytes": predictions.len(), "sha256": digest},
        {"path": "result.json", "bytes": 2, "sha256": "ab".repeat(32)}
    ]);
    write_job_record(&audit, &record);
    let none = "The files the record says the job kept have 2 distinct SHA-256 digests, and \
                answers import stored no predictions for this audit to compare with, so nothing \
                this report can check ties the record to this audit.";
    audit.ok(&["report", "--offline"]);
    let h = lines(&report_json(&audit), "data_handling");
    assert!(says(&h, "as the record's own claim"), "{h:?}");
    assert!(says(&h, none), "{h:?}");
    assert!(
        says(
            &h,
            "The record names job job-01JREPORTTEST000000000000, which nothing else in this \
             folder records."
        ),
        "{h:?}"
    );
    let named = h
        .iter()
        .filter(|l| l.contains("job-01JREPORTTEST000000000000"))
        .count();
    assert_eq!(named, 1, "{h:?}");
    let answers = audit.path("answers/invoice-extract/lab-1");
    std::fs::create_dir_all(&answers).unwrap();
    std::fs::write(answers.join("predictions.json"), predictions).unwrap();
    audit.ok(&["report", "--offline"]);
    let h = lines(&report_json(&audit), "data_handling");
    assert!(says(&h, none), "a file written by hand ties nothing: {h:?}");
}

#[test]
fn a_predictions_file_no_import_kept_ties_nothing() {
    use sha2::Digest as _;
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let planted = b"{\"systems\": [\"planted\"]}\n";
    let digest = hex::encode(sha2::Sha256::digest(planted));
    let staging = audit.path("answers/anything/.leftover.staging");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("predictions.json"), planted).unwrap();
    let mut record = valid_job_record();
    let kept = json!({"path": "predictions.json", "bytes": planted.len(), "sha256": digest});
    record["kept"] = json!([kept.clone(), kept.clone(), kept]);
    write_job_record(&audit, &record);
    audit.ok(&["report", "--offline"]);
    let h = lines(&report_json(&audit), "data_handling");
    assert!(
        says(
            &h,
            "The files the record says the job kept have 1 distinct SHA-256 digest, and answers \
             import stored no predictions for this audit to compare with, so nothing this report \
             can check ties the record to this audit."
        ),
        "{h:?}"
    );
}

#[test]
fn a_real_imports_predictions_match_once() {
    use sha2::Digest as _;
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    with_a_verdict(&audit);
    let from = tmp.path().join("job-out");
    std::fs::create_dir_all(&from).unwrap();
    for file in ["predictions.json", "predictions.jsonl"] {
        std::fs::copy(Path::new(GOLDEN_1_1).join(file), from.join(file)).unwrap();
    }
    audit.ok(&[
        "answers",
        "import",
        "--process",
        "prompt:invoice-extract",
        "--from",
        from.to_str().unwrap(),
    ]);
    let bytes = std::fs::read(from.join("predictions.json")).unwrap();
    let digest = hex::encode(sha2::Sha256::digest(&bytes));
    let mut record = valid_job_record();
    let kept = json!({"path": "predictions.json", "bytes": bytes.len(), "sha256": digest});
    record["kept"] = json!([
        kept.clone(),
        kept,
        {"path": "result.json", "bytes": 2, "sha256": "ab".repeat(32)}
    ]);
    write_job_record(&audit, &record);
    audit.ok(&["report", "--offline"]);
    let h = lines(&report_json(&audit), "data_handling");
    assert!(
        says(
            &h,
            "The files the record says the job kept have 2 distinct SHA-256 digests, 1 of which \
             matches one of the predictions files that answers import checked and stored for \
             this audit."
        ),
        "{h:?}"
    );
}

#[test]
fn a_job_records_kept_path_outside_the_folder_is_not_printed() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    for path in ["/etc/hostname", "../../outside.csv", "a\\b.csv", ""] {
        let mut record = valid_job_record();
        record["kept"] = json!([{"path": path, "bytes": 1, "sha256": "ab".repeat(32)}]);
        write_job_record(&audit, &record);
        audit.ok(&["report", "--offline"]);
        let report = report_json(&audit);
        assert!(report["data_handling"]["job_record"].is_null(), "{path}");
        assert_eq!(
            report["data_handling"]["not_printed"][0]["code"], "deletion_record_inconsistent",
            "{path}"
        );
        assert!(!says(&lines(&report, "data_handling"), "Kept: "), "{path}");
    }
}

#[test]
fn every_path_a_close_record_prints_is_checked() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let probes: [fn(&mut Value); 3] = [
        |r| r["kept"] = json!([{"path": "/etc/hostname", "bytes": 1, "sha256": "ab".repeat(32)}]),
        |r| r["left_in_place"] = json!([{"path": "../outside.csv", "bytes": 1}]),
        |r| {
            r["deleted"][0]["verified"] = json!(false);
            r["deleted"][0]["path"] = json!("/var/tmp/x");
            r["all_verified"] = json!(false);
        },
    ];
    for probe in probes {
        let mut record = close_record_naming("gone-already.tmp");
        probe(&mut record);
        std::fs::write(audit.path("deletion-record.json"), record.to_string()).unwrap();
        audit.ok(&["report", "--offline"]);
        let report = report_json(&audit);
        let h = lines(&report, "data_handling");
        assert!(
            !says(&h, "Close's deletion record is in"),
            "{record}: {h:?}"
        );
        assert_eq!(
            report["data_handling"]["not_printed"][0]["code"], "deletion_record_inconsistent",
            "{record}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_close_records_path_through_a_link_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let elsewhere = tmp.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("f"), b"x").unwrap();
    std::os::unix::fs::symlink(&elsewhere, audit.path("linked")).unwrap();
    std::fs::write(
        audit.path("deletion-record.json"),
        close_record_naming("linked/f").to_string(),
    )
    .unwrap();
    audit.refused(&["report", "--offline"], 1, "link_in_folder");
}

#[cfg(unix)]
#[test]
fn a_linked_map_folder_is_refused_when_its_target_has_no_map() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let empty = tmp.path().join("empty-map");
    std::fs::create_dir_all(&empty).unwrap();
    std::fs::remove_dir_all(audit.path("map")).unwrap();
    std::os::unix::fs::symlink(&empty, audit.path("map")).unwrap();
    audit.refused(&["report", "--offline"], 1, "link_in_folder");
}

#[test]
fn the_pdf_check_reads_a_page_and_its_text() {
    let bogus = b"%PDF-1.4\n1 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n";
    assert!(
        contains(bogus, "/Type /Page"),
        "the old check took this file"
    );
    assert!(page_texts(bogus).is_empty());
}
