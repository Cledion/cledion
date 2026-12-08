//! `audit.toml`'s `content`: `redacted` (the default) behaves as before; `none` stores no prompt
//! or answer content, and the commands that need it refuse.

mod support;

use std::path::{Path, PathBuf};

use cledion_traces::TraceRow;
use serde_json::{json, Value};
use support::{
    file_source, fill_card, insert_golden_set, job_out, off, open_engine, path_source, settle_file,
    slug, Audit, CAPTURE, WINDOW_END,
};

const KEY: &str = "7a1c3b5d29f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170615f";
const NAME: &str = "Content audit";
const DOCS: &str = "name:doc-type-classify";
const INVOICES: &str = "prompt:invoice-extract";

/// A new audit folder under `dir` with `content`, its key in the environment.
fn audit(dir: &Path, content: Option<&str>) -> Audit {
    let audit = Audit::with_key(dir, KEY);
    let mut args = vec!["init", "--name", NAME, "--window-end", WINDOW_END];
    if let Some(c) = content {
        args.extend(["--content", c]);
    }
    let made = audit.ok(&args);
    if let Some(c) = content {
        assert_eq!(made["content"], c);
    }
    audit
}

fn with_fixtures(audit: &Audit) {
    for kind in ["otel", "bedrock", "vertex"] {
        audit.append_config(&file_source(kind, kind));
    }
}

fn engine(audit: &Audit) -> cledion_engine::Engine {
    open_engine(audit, KEY, NAME)
}

fn source_at(path: &Path) -> String {
    let name = path.file_stem().unwrap().to_string_lossy();
    path_source("otel", path, Some(&name))
}

/// Sets `audit.toml`'s content setting to `content`.
fn set_content(audit: &Audit, content: &str) {
    let path = audit.path("audit.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    let other = if content == "none" {
        "redacted"
    } else {
        "none"
    };
    let changed = text.replace(
        &format!("content = \"{other}\""),
        &format!("content = \"{content}\""),
    );
    std::fs::write(&path, changed).unwrap();
}

/// The capture recipe's output as it is with content capture off: its spans without their
/// instructions, input and output messages.
fn capture_without_content(dir: &Path) -> PathBuf {
    let content = [
        "gen_ai.input.messages",
        "gen_ai.output.messages",
        "gen_ai.system_instructions",
    ];
    let mut out = String::new();
    for line in std::fs::read_to_string(CAPTURE).unwrap().lines() {
        let mut doc: Value = serde_json::from_str(line).unwrap();
        for rs in doc["resourceSpans"].as_array_mut().unwrap() {
            for ss in rs["scopeSpans"].as_array_mut().unwrap() {
                for span in ss["spans"].as_array_mut().unwrap() {
                    span["attributes"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|a| !content.contains(&a["key"].as_str().unwrap_or("")));
                }
            }
        }
        out.push_str(&format!("{doc}\n"));
    }
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join("collector-traces.jsonl");
    std::fs::write(&path, out).unwrap();
    path
}

/// An export of one process whose calls repeat their inputs: a third of them are repeats.
fn repeats(dir: &Path) -> PathBuf {
    let attr = |k: &str, v: Value| json!({"key": k, "value": v});
    let spans: Vec<Value> = (0..9)
        .map(|i| {
            let start = 1_795_420_800 + i * 3_600;
            let input = json!([{"role": "user", "parts": [{"type": "text",
                "content": format!("Route ticket {}", i % 6)}]}]);
            json!({
                "traceId": format!("{:032x}", 0x5000 + i),
                "spanId": format!("{:016x}", 0x6000 + i),
                "name": "chat claude-sonnet-5-5",
                "kind": 3,
                "startTimeUnixNano": format!("{start}000000000"),
                "endTimeUnixNano": format!("{start}900000000"),
                "attributes": [
                    attr("gen_ai.operation.name", json!({"stringValue": "chat"})),
                    attr("gen_ai.provider.name", json!({"stringValue": "anthropic"})),
                    attr("gen_ai.request.model", json!({"stringValue": "claude-sonnet-5-5"})),
                    attr("gen_ai.usage.input_tokens", json!({"intValue": "420"})),
                    attr("gen_ai.usage.output_tokens", json!({"intValue": "12"})),
                    attr("gen_ai.prompt.name", json!({"stringValue": "ticket-route"})),
                    attr("gen_ai.input.messages", json!({"stringValue": input.to_string()})),
                ],
                "status": {"code": 1}
            })
        })
        .collect();
    let doc = json!({"resourceSpans": [{
        "resource": {"attributes": [attr("service.name", json!({"stringValue": "desk"}))]},
        "scopeSpans": [{"scope": {"name": "test"}, "spans": spans}]
    }]});
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join("repeats.json");
    std::fs::write(&path, doc.to_string()).unwrap();
    path
}

#[test]
fn init_writes_redacted_unless_told_none() {
    let tmp = tempfile::tempdir().unwrap();
    for (content, written) in [(None, "redacted"), (Some("none"), "none")] {
        let audit = audit(&tmp.path().join(written), content);
        let text = std::fs::read_to_string(audit.path("audit.toml")).unwrap();
        assert!(text.contains("schema_version = \"1.1.0\"\n"), "{text}");
        assert!(
            text.contains(&format!("\ncontent = \"{written}\"\n")),
            "{text}"
        );
    }
}

#[test]
fn a_1_0_file_reads_as_redacted_and_an_unknown_value_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = audit(&tmp.path().join("audit"), Some("none"));
    audit.append_config(&file_source("vertex", "vertex"));
    let written = std::fs::read_to_string(audit.path("audit.toml")).unwrap();
    let set = |text: String| std::fs::write(audit.path("audit.toml"), text).unwrap();

    set(written
        .replace("schema_version = \"1.1.0\"", "schema_version = \"1.0.0\"")
        .replace("content = \"none\"\n", ""));
    assert_eq!(audit.ok(&off(&["read"]))["content"], "redacted");

    set(written.clone());
    assert_eq!(audit.ok(&off(&["read"]))["content"], "none");

    set(written.replace("content = \"none\"", "content = \"everything\""));
    audit.refused(&off(&["read"]), 2, "config_invalid");
}

#[test]
fn read_under_none_stores_no_content_from_any_file_format() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = audit(&tmp.path().join("audit"), Some("none"));
    with_fixtures(&audit);
    audit.append_config(&source_at(Path::new(CAPTURE)));
    audit.append_config(&source_at(&repeats(&tmp.path().join("repeats"))));
    audit.ok(&off(&["read"]));
    let engine = engine(&audit);
    let sources = engine.trace_sources().unwrap();
    assert_eq!(sources.len(), 5);
    for s in sources {
        let rows = engine.source_traces(&s.id).unwrap();
        assert!(!rows.is_empty(), "{}", s.kind);
        for r in rows {
            assert_eq!(
                (&r.system_text, &r.input_json, &r.tools_json, &r.output_json),
                (&None, &None, &None, &None),
                "{} {}",
                s.name,
                r.external_span_id
            );
            assert!(r.model.is_some(), "the model is kept");
        }
    }
}

#[test]
fn the_maps_inventory_is_the_same_with_and_without_content() {
    let tmp = tempfile::tempdir().unwrap();
    let repeats = repeats(&tmp.path().join("repeats"));
    let mut maps = Vec::new();
    for content in ["none", "redacted"] {
        let audit = audit(&tmp.path().join(content), Some(content));
        with_fixtures(&audit);
        audit.append_config(&source_at(&repeats));
        audit.ok(&off(&["read"]));
        audit.ok(&off(&["map"]));
        let mut json: Value =
            serde_json::from_slice(&std::fs::read(audit.path("map/map.json")).unwrap()).unwrap();
        json["generated_at"] = Value::Null;
        let html = std::fs::read(audit.path("map/map.html")).unwrap();
        maps.push((serde_json::to_vec_pretty(&json).unwrap(), html, json));
    }
    let repeated = maps[0].2["inventory"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["key"] == "prompt:ticket-route")
        .map(|p| p["duplicate_rate"].as_f64().unwrap());
    assert_eq!(
        repeated,
        Some(3.0 / 9.0),
        "repeats are counted without content"
    );
    assert_eq!(
        maps[0].2["inventory"], maps[1].2["inventory"],
        "the inventory differs"
    );
    // Without content no reply is recorded, so no process is measurable (`map::facts`'s output
    // and usable cases); with it, the same processes are judged on their replies.
    let measurable = |m: &Value| m["ranking"]["measurable"].as_array().unwrap().len();
    assert_eq!(measurable(&maps[0].2), 0, "{}", maps[0].2["ranking"]);
    for m in maps[0].2["ranking"]["mapped_only"].as_array().unwrap() {
        assert!(
            m["reasons"]
                .as_array()
                .unwrap()
                .contains(&Value::from("output_not_recorded")),
            "{m}"
        );
    }
}

/// Every file under `dir` with its bytes, links never followed.
fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    support::every_path(dir)
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .map(|p| {
            let bytes = std::fs::read(&p).unwrap();
            (p, bytes)
        })
        .collect()
}

/// Runs `args` under none, then under redacted, and says what is wrong: under none it must
/// refuse and write nothing; under redacted it must end with `expected` (exit and code) and
/// write (outbox, which never writes, must show cases).
fn under_both(audit: &Audit, args: &[&str], expected: (i32, &str)) -> Vec<String> {
    let mut wrong = Vec::new();
    set_content(audit, "none");
    let before = snapshot(&audit.dir);
    let ran = audit.run(args);
    if (ran.exit, ran.code()) != (1, "content_not_stored") {
        wrong.push(format!(
            "{args:?} under none: exit {} {}",
            ran.exit,
            ran.code()
        ));
    } else if !ran.json["lines"][0]
        .as_str()
        .is_some_and(|l| l.contains("content: none (audit.toml sets content = \"none\""))
    {
        wrong.push(format!("{args:?} under none: {}", ran.json["lines"][0]));
    }
    if snapshot(&audit.dir) != before {
        wrong.push(format!("{args:?} under none changed the folder"));
    }
    set_content(audit, "redacted");
    let before = snapshot(&audit.dir);
    let ran = audit.run(args);
    if (ran.exit, ran.code()) != expected {
        wrong.push(format!(
            "{args:?} under redacted: exit {} {}, not {expected:?}",
            ran.exit,
            ran.code()
        ));
        return wrong;
    }
    let shown = args[0] == "outbox"
        && ran.exit == 0
        && ran.result()["samples"]
            .as_array()
            .is_some_and(|s| !s.is_empty());
    if !shown && snapshot(&audit.dir) == before {
        wrong.push(format!(
            "{args:?} under redacted wrote nothing: exit {} {}",
            ran.exit,
            ran.code()
        ));
    }
    wrong
}

#[test]
fn commands_that_need_content_write_under_redacted_and_nothing_under_none() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = audit(&tmp.path().join("audit"), None);
    with_fixtures(&audit);
    audit.ok(&off(&["read"]));
    let draft = format!("drafts/{}.card.json", slug("doc-type-classify", DOCS));
    audit.ok(&off(&["card", "draft", "--process", DOCS, "--template"]));
    let filled = fill_card(&audit, &draft, "label");
    audit.ok(&off(&[
        "card",
        "confirm",
        "--process",
        DOCS,
        "--file",
        filled.to_str().unwrap(),
    ]));
    insert_golden_set(&engine(&audit), INVOICES);
    let from = job_out(tmp.path(), "job-out");
    let invoices = slug("invoice-extract", INVOICES);
    let mut wrong = Vec::new();
    let done = (0, "");
    wrong.extend(under_both(
        &audit,
        &off(&["freeze", "--process", DOCS]),
        done,
    ));
    wrong.extend(under_both(&audit, &off(&["outbox"]), done));
    wrong.extend(under_both(
        &audit,
        &[
            "answers",
            "import",
            "--process",
            INVOICES,
            "--from",
            from.to_str().unwrap(),
        ],
        done,
    ));
    wrong.extend(under_both(
        &audit,
        &["settle", "queue", "--process", INVOICES],
        done,
    ));
    let first = settle_file(&audit, &format!("settle/{invoices}-first.json"), "clerk");
    wrong.extend(under_both(
        &audit,
        &["settle", "import", "--file", &first],
        done,
    ));
    audit.ok(&["settle", "queue", "--process", INVOICES, "--pass", "second"]);
    let second = settle_file(&audit, &format!("settle/{invoices}-second.json"), "lead");
    audit.ok(&["settle", "import", "--file", &second]);
    // With no cledion on the path, verdict writes its exchange folder and is refused, saying how
    // to go on: the manual exchange.
    let empty_bin = tmp.path().join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    audit.path_env = Some(empty_bin.to_str().unwrap().to_string());
    wrong.extend(under_both(
        &audit,
        &[
            "verdict",
            "--process",
            INVOICES,
            "--margin",
            "0.05",
            "--bar",
            "0.9",
        ],
        (1, "cledion_not_on_path"),
    ));
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Calls in the store that still hold any prompt or answer content.
fn holding_content(engine: &cledion_engine::Engine) -> usize {
    engine
        .trace_sources()
        .unwrap()
        .iter()
        .flat_map(|s| engine.source_traces(&s.id).unwrap())
        .filter(|r| {
            r.system_text.is_some()
                || r.input_json.is_some()
                || r.tools_json.is_some()
                || r.output_json.is_some()
        })
        .count()
}

#[test]
fn a_switch_to_none_clears_what_an_earlier_read_stored() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = audit(&tmp.path().join("audit"), None);
    with_fixtures(&audit);
    audit.ok(&off(&["read"]));
    let held = holding_content(&engine(&audit));
    assert!(held > 0);
    set_content(&audit, "none");
    let read = audit.ok(&off(&["read"]));
    assert_eq!(
        (&read["content"], &read["cleared"]),
        (&json!("none"), &json!(held))
    );
    let printed = audit.printed(&off(&["read"]));
    assert!(
        printed.contains("content: none (no prompt or answer content"),
        "{printed}"
    );
    let engine = engine(&audit);
    assert_eq!(holding_content(&engine), 0, "{read}");
    let records = engine.read_records().unwrap();
    let rows: usize = engine
        .trace_sources()
        .unwrap()
        .iter()
        .map(|s| engine.source_traces(&s.id).unwrap().len())
        .sum();
    // Three sources, read three times: under redacted, under none (clearing), and none again,
    // which changes nothing.
    assert_eq!(records.len(), 9, "{records:?}");
    let cleared: Vec<u64> = records.iter().map(|r| r.cleared).collect();
    assert_eq!(
        cleared[3..6].iter().sum::<u64>(),
        held as u64,
        "{records:?}"
    );
    assert!(cleared[..3].iter().chain(&cleared[6..]).all(|&n| n == 0));
    let named = |reads: &[cledion_db::ReadRecord]| reads.iter().map(|r| r.rows).sum::<u64>();
    assert_eq!(
        (
            named(&records[..3]),
            named(&records[3..6]),
            named(&records[6..])
        ),
        (rows as u64 - held as u64, held as u64, 0),
        "each row names the read that last stored or cleared it: {records:?}"
    );
    assert!(records
        .iter()
        .all(|r| r.status == cledion_db::ReadStatus::Done));
}

#[test]
fn a_read_that_fails_on_one_source_reports_what_the_others_cleared() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = audit(&tmp.path().join("audit"), None);
    audit.append_config(&file_source("vertex", "vertex"));
    audit.ok(&off(&["read"]));
    let held = holding_content(&engine(&audit));
    assert!(held > 0);
    audit.append_config(
        &file_source("bedrock", "bedrock").replace("consent = true", "consent = false"),
    );
    set_content(&audit, "none");
    let ran = audit.refused(&off(&["read"]), 1, "consent_required");
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(
        reason.contains(&format!(
            "cleared the content an earlier read stored from {held} calls"
        )),
        "{reason}"
    );
    assert_eq!(holding_content(&engine(&audit)), 0);
}

/// An API source's keys, named in the environment and never set: under --offline it is skipped.
const LANGFUSE: &str = "\n[[source]]\nkind = \"langfuse\"\nhost = \"http://127.0.0.1:9\"\n\
    public_key_env = \"CONTENT_LF_PUBLIC\"\nsecret_key_env = \"CONTENT_LF_SECRET\"\n\
    consent = true\n";

/// Stores `calls` calls with content for audit.toml's langfuse source, as a redacted read of it
/// would have.
fn langfuse_read_earlier(audit: &Audit, calls: usize) {
    let engine = engine(audit);
    let ws = engine.db().settings().unwrap().active_workspace_id;
    let source = engine
        .db()
        .insert_trace_source(&cledion_db::NewTraceSource {
            workspace_id: ws.as_deref(),
            kind: "langfuse",
            name: "Langfuse",
            base_url: Some("http://127.0.0.1:9"),
            keychain_ref: Some("env:CONTENT_LF_PUBLIC,CONTENT_LF_SECRET"),
            consent_sha256: "ab",
        })
        .unwrap();
    let rows: Vec<TraceRow> = (0..calls)
        .map(|i| TraceRow {
            external_trace_id: format!("lf-t-{i}"),
            external_span_id: format!("lf-s-{i}"),
            process_key: Some("prompt:invoice-extract".into()),
            prompt_name: Some("invoice-extract".into()),
            prompt_version: None,
            span_name: None,
            provider: Some("anthropic".into()),
            model: Some("claude-sonnet-5-5".into()),
            system_text: None,
            input_json: Some(format!("{{\"invoice\":{i}}}")),
            tools_json: None,
            output_json: Some("{}".into()),
            tokens_in: Some(800),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(60),
            cost_usd: Some(0.003),
            latency_ms: Some(900),
            is_error: false,
            split_group: None,
            user_group: None,
            session_group: None,
            redaction_count: 0,
            started_at: format!("2026-11-29T10:00:0{i}Z"),
        })
        .collect();
    let fingerprint = |text: &str| engine.fingerprint(text);
    engine
        .db()
        .insert_traces(
            &source,
            &rows,
            cledion_db::StoredContent::Redacted,
            &cledion_db::Writer {
                read_id: None,
                fingerprint: &fingerprint,
            },
        )
        .unwrap();
}

#[test]
fn read_under_none_counts_the_content_a_skipped_source_still_holds() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = audit(&tmp.path().join("audit"), None);
    audit.append_config(&file_source("vertex", "vertex"));
    audit.append_config(LANGFUSE);
    audit.ok(&off(&["read"]));
    langfuse_read_earlier(&audit, 3);
    set_content(&audit, "none");
    let read = audit.ok(&off(&["read"]));
    assert_eq!(read["calls_with_content"], 3, "{read}");
    let printed = audit.printed(&off(&["read"]));
    assert!(
        printed.contains(
            "3 calls still hold content earlier reads stored: 3 from source 2 (langfuse)"
        ),
        "{printed}"
    );
    assert!(
        !printed.contains("no prompt or answer content is stored"),
        "{printed}"
    );
    assert_eq!(holding_content(&engine(&audit)), 3);
}

/// What a line may not claim when only `audit.toml` was read: that the store holds no content.
const STORE_CLAIMS: [&str; 2] = ["no prompt or answer content is stored", "not stored"];

#[test]
fn after_a_switch_with_a_source_skipped_the_refusal_and_probe_state_only_the_setting() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = audit(&tmp.path().join("audit"), None);
    audit.append_config(&file_source("vertex", "vertex"));
    audit.append_config(LANGFUSE);
    audit.ok(&off(&["read"]));
    langfuse_read_earlier(&audit, 3);
    set_content(&audit, "none");
    audit.ok(&off(&["read"]));
    assert_eq!(holding_content(&engine(&audit)), 3, "the skipped source");
    let lines = |ran: &support::Ran| -> Vec<String> {
        ran.json["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l.as_str().unwrap().to_string())
            .collect()
    };
    let refusal = audit.refused(
        &off(&["freeze", "--process", DOCS]),
        1,
        "content_not_stored",
    );
    let probe = audit.ok(&off(&["probe"]));
    assert_eq!(probe["content"], "none");
    for (what, said) in [
        ("the refusal", lines(&refusal).join("\n")),
        ("probe", audit.printed(&off(&["probe"]))),
    ] {
        assert!(said.contains("content = \"none\""), "{what}: {said}");
        for claim in STORE_CLAIMS {
            assert!(!said.contains(claim), "{what} says {claim:?}: {said}");
        }
    }
    for claim in STORE_CLAIMS {
        assert!(
            !probe.to_string().contains(claim),
            "probe says {claim:?}: {probe}"
        );
    }
}

#[test]
fn card_draft_under_none_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    for content in ["none", "redacted"] {
        let audit = audit(&tmp.path().join(content), Some(content));
        with_fixtures(&audit);
        audit.ok(&off(&["read"]));
        let drafted = audit.ok(&off(&["card", "draft", "--process", DOCS, "--template"]));
        assert_eq!(drafted["content"], content);
    }
}

#[test]
fn read_states_the_setting_in_plain_and_in_json() {
    let tmp = tempfile::tempdir().unwrap();
    for (content, said) in [
        (
            "none",
            "content: none (no prompt or answer content is stored",
        ),
        (
            "redacted",
            "content: redacted (redacted prompt and answer content",
        ),
    ] {
        let audit = audit(&tmp.path().join(content), Some(content));
        audit.append_config(&file_source("vertex", "vertex"));
        assert_eq!(audit.ok(&off(&["read"]))["content"], content);
        let printed = audit.printed(&off(&["read"]));
        assert!(printed.contains(said), "{printed}");
    }
}

const ADVICE: [&str; 3] = [
    "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT",
    "message content capture",
    "export the logs",
];

#[test]
fn probe_under_none_never_advises_switching_content_on() {
    let tmp = tempfile::tempdir().unwrap();
    let capture = capture_without_content(&tmp.path().join("capture"));
    for content in ["none", "redacted"] {
        let audit = audit(&tmp.path().join(content), Some(content));
        audit.append_config(&source_at(&capture));
        let json = audit.ok(&off(&["probe"]));
        let printed = audit.printed(&off(&["probe"]));
        let probe = &json["sources"][0]["probe"];
        assert_eq!(probe["calls"], 10);
        let fields = probe["fields"].as_array().unwrap();
        for f in &fields[..2] {
            assert_eq!(f["missing"], 10, "{f}");
        }
        let advised = |text: &str| ADVICE.iter().any(|a| text.contains(a));
        if content == "none" {
            assert_eq!(json["content"], "none");
            for f in &fields[..2] {
                assert!(f["fix"].is_null(), "{f}");
                assert!(f["not_stored"].as_str().unwrap().contains("by design"));
            }
            assert!(!advised(&json.to_string()), "{json}");
            assert!(!advised(&printed), "{printed}");
            assert!(
                printed.contains("stores no prompt or answer content, by design"),
                "{printed}"
            );
        } else {
            assert!(
                advised(&json.to_string()),
                "redacted probes as before: {json}"
            );
            assert!(advised(&printed), "{printed}");
            assert!(fields[0].get("not_stored").is_none(), "{json}");
        }
    }
}
