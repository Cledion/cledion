//! The map's judgement, the money model and the report on the synthetic exports
//! (`tests/fixtures/traces`, the traces of the README's quick start) and on calls made up here,
//! and the help text.

mod support;

use std::collections::BTreeSet;
use std::path::Path;

use cledion_traces::TraceRow;
use serde_json::{json, Value};

use support::{file_source, off, open_engine, path_source, Audit, WINDOW_END};

const DOCS: &str = "name:doc-type-classify";
const TICKETS: &str = "prompt:ticket-fields";
const KEY: &str = "4f6a2c9e8b1d7035f2e4a6c8b0d1e3f5a7c9e1b3d5f7092a4c6e8b0d2f4a6c8e";
const NAME: &str = "Synthetic audit";

/// An audit of the synthetic exports with `content`, read.
fn read_audit(dir: &Path, content: &str) -> Audit {
    let audit = Audit::new(&dir.join("audit"));
    audit.ok(&[
        "init",
        "--name",
        "Synthetic audit",
        "--window-end",
        WINDOW_END,
        "--content",
        content,
    ]);
    for kind in ["otel", "bedrock", "vertex"] {
        audit.append_config(&file_source(kind, kind));
    }
    audit.ok(&off(&["read"]));
    audit
}

/// An audit of the synthetic exports, read and mapped.
fn mapped(dir: &Path) -> Audit {
    let audit = read_audit(dir, "redacted");
    audit.ok(&off(&["map"]));
    audit
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// A new audit at `dir`, its store key in the environment, that has read `sources`.
fn keyed_audit(dir: &Path, sources: &[String]) -> Audit {
    let audit = Audit::with_key(dir, KEY);
    audit.ok(&["init", "--name", NAME, "--window-end", WINDOW_END]);
    for s in sources {
        audit.append_config(s);
    }
    audit.ok(&off(&["read"]));
    audit
}

fn synthetic_exports() -> Vec<String> {
    ["otel", "bedrock", "vertex"]
        .iter()
        .map(|kind| file_source(kind, kind))
        .collect()
}

/// `records` as one JSON Lines file in the new folder `dir/name`, a source of `kind`.
fn records_source(dir: &Path, kind: &str, name: &str, records: &[Value]) -> String {
    let folder = dir.join(name);
    std::fs::create_dir_all(&folder).unwrap();
    let lines: String = records.iter().map(|r| format!("{r}\n")).collect();
    std::fs::write(folder.join("records.jsonl"), lines).unwrap();
    path_source(kind, &folder, Some(name))
}

/// A Gemini call on Vertex of the prompt `prompt`, the `i`th minute of 27 Nov 2026, whose user
/// turn holds `parts` and whose reply is `reply`.
fn gemini(prompt: &str, i: usize, parts: Value, reply: &str) -> Value {
    json!({
        "logging_time": format!("2026-11-27 {:02}:{:02}:00.000 UTC", i / 60 % 24, i % 60),
        "request_id": format!("{prompt}-{i}"),
        "model": "projects/synthetic/locations/europe-west4/publishers/google/models/gemini-3.8-flash",
        "model_version": "default",
        "api_method": "generateContent",
        "full_request": {
            "contents": [{"role": "user", "parts": parts}],
            "labels": {"prompt_name": prompt}
        },
        "full_response": {
            "candidates": [{
                "content": {"role": "model", "parts": [{"text": reply}]},
                "finishReason": "STOP", "index": 0
            }],
            "usageMetadata": {"promptTokenCount": 300, "candidatesTokenCount": 2}
        },
        "metadata": {"request_latency": "0.900s"}
    })
}

/// A Claude call on Vertex, as [`gemini`]: its user turn holds the blocks `content`.
fn claude_on_vertex(prompt: &str, i: usize, content: Value, reply: &str) -> Value {
    json!({
        "logging_time": format!("2026-11-27 {:02}:{:02}:00.000 UTC", i / 60 % 24, i % 60),
        "request_id": format!("{prompt}-{i}"),
        "model": "projects/synthetic/locations/europe-west4/publishers/anthropic/models/claude-sonnet-5-5",
        "model_version": "default",
        "api_method": "rawPredict",
        "full_request": {
            "anthropic_version": "vertex-2023-10-16",
            "messages": [{"role": "user", "content": content}],
            "max_tokens": 64,
            "labels": {"prompt_name": prompt}
        },
        "full_response": {
            "type": "message", "role": "assistant",
            "content": [{"type": "text", "text": reply}],
            "usage": {"input_tokens": 300, "output_tokens": 2}
        },
        "metadata": {"request_latency": "0.900s"}
    })
}

/// A Bedrock Converse call, as [`gemini`]: its user turn holds the blocks `content`.
fn converse(prompt: &str, i: usize, content: Value, reply: &str) -> Value {
    json!({
        "schemaType": "ModelInvocationLog", "schemaVersion": "1.0",
        "timestamp": format!("2026-11-27T{:02}:{:02}:00Z", i / 60 % 24, i % 60),
        "accountId": "123456789012", "region": "eu-central-1",
        "requestId": format!("{prompt}-{i}"), "operation": "Converse",
        "modelId": "eu.anthropic.claude-sonnet-5-5-v1:0",
        "requestMetadata": {"prompt_name": prompt},
        "input": {
            "inputContentType": "application/json", "inputTokenCount": 300,
            "inputBodyJson": {"messages": [{"role": "user", "content": content}]}
        },
        "output": {
            "outputContentType": "application/json", "outputTokenCount": 2,
            "outputBodyJson": {
                "output": {"message": {"role": "assistant", "content": [{"text": reply}]}},
                "usage": {"inputTokens": 300, "outputTokens": 2},
                "metrics": {"latencyMs": 900}
            }
        }
    })
}

/// An audit that has read one Gemini call, so that calls can be stored in its source.
fn seeded_audit(dir: &Path) -> Audit {
    let seed = gemini(
        "seed",
        0,
        json!([{"text": "Say hello."}]),
        "Hello, how can I help?",
    );
    keyed_audit(
        &dir.join("audit"),
        &[records_source(dir, "vertex", "seed", &[seed])],
    )
}

/// A label call of `process` at the `i`th minute of 28 Nov 2026, `latency_ms` long, as a read
/// stores it: 800 tokens in, 40 out, a cent, the input its own.
fn label_call(process: &str, i: usize, reply: &str, latency_ms: i64) -> TraceRow {
    TraceRow {
        external_trace_id: format!("{process}-trace-{i}"),
        external_span_id: format!("{process}-span-{i}"),
        process_key: Some(process.to_owned()),
        prompt_name: None,
        prompt_version: None,
        span_name: None,
        provider: Some("anthropic".into()),
        model: Some("claude-sonnet-5-5".into()),
        system_text: None,
        input_json: Some(
            json!({"messages": [{"role": "user", "content": format!("Case {i} of {process}")}]})
                .to_string(),
        ),
        tools_json: None,
        output_json: Some(json!(reply).to_string()),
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
        started_at: format!(
            "2026-11-{:02}T{:02}:{:02}:00Z",
            28 + i / 1440,
            i / 60 % 24,
            i % 60
        ),
    }
}

/// `rows` stored in the audit's first source, as a read stores them.
fn store(audit: &Audit, rows: &[TraceRow]) {
    let engine = open_engine(audit, KEY, NAME);
    let source = engine.trace_sources().unwrap()[0].id.clone();
    let stored = engine
        .db()
        .insert_traces(
            &source,
            rows,
            cledion_db::StoredContent::Redacted,
            &cledion_db::Writer {
                read_id: None,
                fingerprint: &|t: &str| engine.fingerprint(t),
            },
        )
        .unwrap();
    assert_eq!(stored, rows.len());
}

/// The map's entry for a process mapped only.
fn mapped_only<'a>(map: &'a Value, key: &str) -> &'a Value {
    map["ranking"]["mapped_only"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["process_key"] == key)
        .unwrap_or_else(|| panic!("{key} is not mapped only: {}", map["ranking"]))
}

fn measurable_keys(map: &Value) -> Vec<String> {
    map["ranking"]["measurable"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["process_key"].as_str().unwrap().to_owned())
        .collect()
}

fn lines(report: &Value, section: &str) -> Vec<String> {
    report[section]["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap().to_owned())
        .collect()
}

/// The expected saving a month of a money choice's priced candidate.
fn expected_saving(choice: &Value) -> Value {
    let chosen = choice["chosen"].as_u64().expect("a priced candidate") as usize;
    choice["candidates"][chosen]["cases"]["expected"]["saving_usd_month"].clone()
}

/// `audit.toml` with `from` replaced by `to`.
fn edit_config(audit: &Audit, from: &str, to: &str) {
    let path = audit.path("audit.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    assert!(config.contains(from), "{config}");
    std::fs::write(&path, config.replace(from, to)).unwrap();
}

/// The map's judgement cut to what it decides: each flag's kind and effect, each process's rank,
/// output, shape, estimated outcome with its code, candidates and cases, and each priced
/// candidate's expected saving; its wording left out, so a reworded reason leaves it alone.
fn digest(map: &Value) -> Value {
    let flags: Vec<Value> = map["flags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            json!({"process_key": f["process_key"], "kind": f["kind"],
            "effect_usd_month": f["effect_usd_month"]})
        })
        .collect();
    let r = &map["ranking"];
    let measurable: Vec<Value> = r["measurable"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let e = &p["estimate"];
            let money = &e["money"];
            json!({
                "rank": p["rank"],
                "process_key": p["process_key"],
                "monthly_cost_usd": p["monthly_cost_usd"],
                "output": p["output"],
                "rule_checkable": p["rule_checkable"],
                "test_set_cases": p["test_set_cases"],
                "people_settle_expected": p["people_settle_expected"],
                "shape": e["shape"],
                "verdict": e["verdict"],
                "premise": e["premise"],
                "reason_code": e["reason_code"],
                "candidates": e["candidates"].as_array().unwrap().iter()
                    .map(|c| c["model"].clone()).collect::<Vec<_>>(),
                "chosen": money["chosen"],
                "outcome": money["outcome"],
                "expected_saving_usd_month": money["candidates"].as_array()
                    .map(|cs| cs.iter().map(|c| c["cases"]["expected"]["saving_usd_month"].clone())
                        .collect::<Vec<_>>()),
            })
        })
        .collect();
    json!({
        "flags": flags,
        "measurable": measurable,
        "mapped_only": r["mapped_only"],
        "proposed": r["proposed"],
    })
}

fn golden_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/map_synthetic.json")
}

#[test]
fn the_map_holds_flags_and_a_ranking_held_by_its_golden_file() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = mapped(tmp.path());
    let map = read_json(&audit.path("map/map.json"));
    assert!(
        map["flags"].is_array() && map["ranking"].is_object(),
        "{map}"
    );
    let got = serde_json::to_string_pretty(&digest(&map)).unwrap() + "\n";
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(golden_path(), &got).unwrap();
    }
    assert_eq!(got, std::fs::read_to_string(golden_path()).unwrap());

    // As the processes are in the bundled estimates: doc-type-classify a label, priced with
    // the label candidates; ticket-fields and refund-decision too few cases in these exports.
    let r = &map["ranking"];
    let measurable = r["measurable"].as_array().unwrap();
    let [docs] = measurable.as_slice() else {
        panic!("one measurable process: {r}");
    };
    assert_eq!(docs["process_key"], DOCS);
    assert_eq!(docs["output"], "label");
    assert_eq!(docs["estimate"]["shape"], "label");
    let models: Vec<&str> = docs["estimate"]["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["model"].as_str().unwrap())
        .collect();
    assert_eq!(models, ["qwen3.5-4b", "qwen3.5-9b"]);
    assert_eq!(docs["estimate"]["premise"], "if quality holds");
    let mapped: Vec<(&str, &Value)> = r["mapped_only"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["process_key"].as_str().unwrap(), &m["reasons"]))
        .collect();
    assert_eq!(mapped.len(), 2, "{r}");
    for (key, reasons) in mapped {
        assert!(
            reasons
                .as_array()
                .unwrap()
                .contains(&json!("too_few_cases")),
            "{key}: {reasons}"
        );
    }
    let text = serde_json::to_string(&map["ranking"]).unwrap();
    for word in ["\"move\"", "close_call", "\"keep\"", "accuracy", "\"score"] {
        assert!(!text.contains(word), "{word}");
    }
    let page = std::fs::read_to_string(audit.path("map/map.html")).unwrap();
    assert!(page.contains("What to measure") && page.contains("if quality holds"));
}

#[test]
fn without_content_every_process_is_mapped_only() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path(), "none");
    audit.ok(&off(&["map"]));
    let map = read_json(&audit.path("map/map.json"));
    let r = &map["ranking"];
    assert_eq!(r["measurable"], json!([]), "{r}");
    for m in r["mapped_only"].as_array().unwrap() {
        let reasons = m["reasons"].as_array().unwrap();
        assert!(reasons.contains(&json!("output_not_recorded")), "{m}");
        assert!(reasons.contains(&json!("too_few_cases")), "{m}");
    }
    audit.refused(&off(&["money"]), 1, "money_nothing_to_price");
}

#[test]
fn the_report_states_each_processs_estimated_outcome() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = mapped(tmp.path());
    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    let processes = report["summary"]["processes"].as_array().unwrap();
    assert_eq!(processes.len(), 3, "{report}");
    for p in processes {
        let reason = p["reason"].as_str().unwrap_or_default();
        assert!(!reason.starts_with("Not judged"), "{p}");
        assert!(!p["outcome"].is_null(), "{p}");
    }
    let outcome = |key: &str| {
        processes
            .iter()
            .find(|p| p["process_key"] == key)
            .map(|p| (p["outcome"].clone(), p["basis"].clone()))
            .unwrap()
    };
    let (docs, basis) = outcome(DOCS);
    assert!(
        ["worth_measuring", "unlikely_to_pay", "measure_to_know"].contains(&docs.as_str().unwrap()),
        "{docs}"
    );
    assert_eq!(basis, "estimated");
    assert_eq!(outcome(TICKETS).0, "out_of_scope");
    let html = std::fs::read_to_string(audit.path("report/report.html")).unwrap();
    assert!(!html.contains("Not judged"));
}

/// One span of a helpdesk call as its tracer writes it, on 29 Nov 2026, `minute` minutes into the
/// day: `ids` its trace, its span and its parent span (empty for none), and `usage` its token
/// counts by attribute name.
fn usage_span(
    ids: (&str, &str, &str),
    name: &str,
    (provider, model): (&str, &str),
    minute: u64,
    usage: &[(&str, i64)],
) -> Value {
    let start = (1_795_910_400 + minute * 60) * 1_000_000_000;
    let text = |key: &str, value: &str| json!({"key": key, "value": {"stringValue": value}});
    let mut attributes = vec![
        text("gen_ai.operation.name", "chat"),
        text("gen_ai.provider.name", provider),
        text("gen_ai.request.model", model),
        text("gen_ai.response.model", model),
    ];
    for (key, n) in usage {
        attributes.push(json!({"key": key, "value": {"intValue": n.to_string()}}));
    }
    json!({
        "traceId": ids.0, "spanId": ids.1, "parentSpanId": ids.2,
        "name": name, "kind": 3,
        "startTimeUnixNano": start.to_string(),
        "endTimeUnixNano": (start + 500_000_000).to_string(),
        "attributes": attributes,
    })
}

/// The guides' own Anthropic tracers, the SDK's tracing and the official instrumentation around
/// it, write the tokens written to a prompt cache as `gen_ai.usage.cache_write.input_tokens`:
/// those are priced at the cache write rate, not the input rate. A helpdesk batch of one day: 60
/// calls to claude-haiku-5-5 and 34 to claude-sonnet-5-5, each recorded by both tracers, one span
/// inside the other (1104 tokens in, 800 of them read from the cache and 200 written to it, 14
/// out), and 60 calls to gpt-5.6-luna and 22 to gpt-5.6-terra (101 in, 64 of them read from the
/// cache, 11 out). By hand, a call costs, per million tokens (uncached in, cache read, cache
/// write, out): haiku 104 × 0.1, 800 × 0.01, 200 × 0.125 and 14 × 0.5, so 50.4; sonnet 104 × 2,
/// 800 × 0.1, 200 × 2.5 and 14 × 10, so 928; luna 37 × 0.2, 64 × 0.02 and 11 × 1.2, so 21.88;
/// terra 37 × 2, 64 × 0.2 and 11 × 12, so 218.8. The day costs 60 calls at 50.4, 34 at 928, 60
/// at 21.88 and 22 at 218.8: 40,702.4 per million, $0.0407024. A month of 730 hours is 30 × 730
/// / 720 such days: $1.2380. With the written tokens at the input rate it would be $1.1255.
#[test]
fn cache_writes_the_guides_anthropic_tracers_record_are_priced_at_the_write_rate() {
    let anthropic_usage = [
        ("gen_ai.usage.input_tokens", 1104),
        ("gen_ai.usage.output_tokens", 14),
        ("gen_ai.usage.cache_read.input_tokens", 800),
        ("gen_ai.usage.cache_write.input_tokens", 200),
    ];
    let openai_usage = [
        ("gen_ai.usage.input_tokens", 101),
        ("gen_ai.usage.output_tokens", 11),
        ("gen_ai.usage.cache_read.input_tokens", 64),
    ];
    let (mut outer, mut inner, mut openai) = (Vec::new(), Vec::new(), Vec::new());
    let mut minute = 0u64;
    for (model, calls) in [("claude-haiku-5-5", 60), ("claude-sonnet-5-5", 34)] {
        for _ in 0..calls {
            let trace = format!("{:032x}", 0xa140_0000 + minute);
            let parent = format!("{:016x}", 0x1_0000 + minute);
            let child = format!("{:016x}", 0x2_0000 + minute);
            let model = ("anthropic", model);
            outer.push(usage_span(
                (&trace, &parent, ""),
                &format!("chat {}", model.1),
                model,
                minute,
                &anthropic_usage,
            ));
            inner.push(usage_span(
                (&trace, &child, &parent),
                "anthropic.messages.create",
                model,
                minute,
                &anthropic_usage,
            ));
            minute += 1;
        }
    }
    for (model, calls) in [("gpt-5.6-luna", 60), ("gpt-5.6-terra", 22)] {
        for _ in 0..calls {
            let trace = format!("{:032x}", 0xa140_0000 + minute);
            let span = format!("{:016x}", 0x3_0000 + minute);
            openai.push(usage_span(
                (&trace, &span, ""),
                &format!("chat {model}"),
                ("openai", model),
                minute,
                &openai_usage,
            ));
            minute += 1;
        }
    }
    let doc = json!({"resourceSpans": [{
        "resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": "helpdesk"}}
        ]},
        "scopeSpans": [
            {"scope": {"name": "opentelemetry.instrumentation.genai.anthropic"}, "spans": outer},
            {"scope": {"name": "com.anthropic.sdk.python"}, "spans": inner},
            {"scope": {"name": "opentelemetry.instrumentation.genai.openai"}, "spans": openai},
        ],
    }]});
    let tmp = tempfile::tempdir().unwrap();
    let audit = keyed_audit(
        &tmp.path().join("audit"),
        &[records_source(tmp.path(), "otel", "helpdesk", &[doc])],
    );
    let map = audit.ok(&off(&["map"]));
    assert_eq!(map["traces"], 176, "each call once: {map}");
    let helpdesk = map["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["key"] == "name:helpdesk")
        .unwrap_or_else(|| panic!("no name:helpdesk: {map}"));
    let day = (60.0 * 50.4 + 34.0 * 928.0 + 60.0 * 21.88 + 22.0 * 218.8) / 1e6;
    let by_hand = day * 30.0 * 730.0 / 720.0;
    let got = helpdesk["monthly_cost_usd"].as_f64().unwrap();
    assert!(
        (got - by_hand).abs() < 1e-6,
        "{got} a month, by hand {by_hand} (the written tokens at the input rate give 1.1255)"
    );
    assert_eq!(format!("{got:.4}"), "1.2380");
}

#[test]
fn money_refuses_without_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Empty audit", "--window-end", WINDOW_END]);
    audit.refused(&off(&["money"]), 1, "money_no_calls");
}

/// A number of `assumptions` by its key.
fn assumed(c: &Value, key: &str) -> f64 {
    c["assumptions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["key"] == key)
        .and_then(|a| a["value"].as_f64())
        .unwrap_or_else(|| panic!("no assumption {key}"))
}

#[track_caller]
fn cents(got: &Value, want: f64, what: &str) {
    let got = got.as_f64().unwrap_or_else(|| panic!("{what}: {got}"));
    assert_eq!(
        (got * 100.0).round(),
        (want * 100.0).round(),
        "{what}: {got} != {want}"
    );
}

#[test]
fn money_figures_equal_a_hand_calculation() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = mapped(tmp.path());
    let ran = audit.ok(&off(&["money"]));
    assert_eq!(ran["files"], json!(["map/money.json"]));
    assert_eq!(ran["defaults_file"], "bundled");
    let file = read_json(&audit.path("map/money.json"));
    assert_eq!(
        (&file["kind"], &file["schema_version"]),
        (&json!("cledion.audit_money"), &json!("1.1.0"))
    );
    let processes = file["processes"].as_array().unwrap();
    let [docs] = processes.as_slice() else {
        panic!("one priced process: {file}");
    };
    assert_eq!(docs["process_key"], DOCS);
    let chosen = docs["chosen"].as_u64().expect("a priced candidate") as usize;
    let c = &docs["candidates"][chosen];
    assert_eq!(c["basis"], "estimated");
    assert_eq!(c["premise"], "if quality holds");

    // The inputs: today's cost is the map's cost a month, which map.json gives in the money
    // model's 730-hour month, as every output does.
    let map = read_json(&audit.path("map/map.json"));
    let row = map["inventory"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["key"] == DOCS)
        .unwrap()
        .clone();
    let today = row["monthly_cost_usd"].as_f64().unwrap();
    cents(&json!(assumed(c, "today_usd_month")), today, "today");
    let output = assumed(c, "output_tokens");
    let peak = assumed(c, "peak_rps");

    // The candidate's estimate on the L4, from the bundled defaults' table: qwen3.5-4b,
    // 180 ms to the first token, 38 tokens a second, c* 24.
    assert_eq!(
        c["assumptions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["key"] == "model")
            .unwrap()["value"],
        "qwen3.5-4b"
    );
    let (ttft_s, decode, c_star) = (0.180, 38.0, 24.0);
    let price = 1.0064;
    // W = time to first token + output ÷ decode; N = peak × W.
    let w = ttft_s + output / decode;
    let n = peak * w;
    cents(&c["hold_seconds"], w, "W");
    // The month's upkeep at its stated rule: (GPU-hours × list price + hours × rate) × times a
    // year ÷ 12; one process, so the shared people-hours are all its own.
    let operations = 8.0 * 100.0;
    let labelling = 2.0 * 60.0;
    let evaluation = 1.0 * price;
    let rescoring = (4.0 * price + 2.0 * 100.0) * 4.0 / 12.0;
    let new_base_model = (8.0 * price + 16.0 * 100.0) / 12.0;
    let triage = 1.0 * 100.0;
    let upkeep = labelling + evaluation + rescoring + new_base_model + triage;
    // Low, expected, high: throughput × 0.75 / 1 / 1.25, upkeep × 2 / 1 / 0.5, fallback 10% /
    // 5% / 2%. Uptime 99.5% < 99.9%: no spare. G = max(1, ceil(N × 1.3 ÷ (c* × factor))).
    let mut savings = Vec::new();
    for (case, throughput, upkeep_factor, fallback) in [
        ("low", 0.75, 2.0, 0.10),
        ("expected", 1.0, 1.0, 0.05),
        ("high", 1.25, 0.5, 0.02),
    ] {
        let gpus = (n * 1.3 / (c_star * throughput)).ceil().max(1.0);
        let gpu_line = gpus * 730.0 * price;
        let running = gpu_line * 0.05;
        let fallback_line = today * fallback;
        let hosted = gpu_line + running + operations + upkeep * upkeep_factor + fallback_line;
        let saving = today - hosted;
        let got = &c["cases"][case];
        let lines = &got["lines"];
        cents(&lines["gpus"], gpu_line, &format!("{case} gpus"));
        cents(&lines["running"], running, &format!("{case} running"));
        cents(
            &lines["operations"],
            operations,
            &format!("{case} operations"),
        );
        cents(&lines["labelling"], labelling * upkeep_factor, case);
        cents(&lines["evaluation"], evaluation * upkeep_factor, case);
        cents(&lines["rescoring"], rescoring * upkeep_factor, case);
        cents(&lines["retraining"], 0.0, case);
        cents(
            &lines["new_base_model"],
            new_base_model * upkeep_factor,
            case,
        );
        cents(&lines["triage"], triage * upkeep_factor, case);
        cents(
            &lines["fallback"],
            fallback_line,
            &format!("{case} fallback"),
        );
        cents(
            &got["self_hosted_usd_month"],
            hosted,
            &format!("{case} hosted"),
        );
        cents(&got["saving_usd_month"], saving, &format!("{case} saving"));
        savings.push(saving);
    }
    // Worth measuring when the expected saving meets the larger of $250 and 10% of today's cost.
    let bar = f64::max(250.0, 0.1 * today);
    let want = if savings[1] >= bar {
        "worth_measuring"
    } else {
        "unlikely_to_pay"
    };
    assert_eq!(c["outcome"], want);
    assert_eq!(docs["outcome"], want);
}

#[test]
fn defaults_edited_after_the_map_are_refused_until_map_and_money_run_again() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = mapped(tmp.path());
    audit.ok(&off(&["money"]));
    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    let priced = report["money"]["processes"].as_array().unwrap();
    assert!(priced.iter().any(|p| p["process_key"] == DOCS), "{report}");
    let bundled = expected_saving(&read_json(&audit.path("map/money.json"))["processes"][0]);

    // The folder's defaults, edited after `map`.
    let mut defaults: Value =
        serde_json::from_str(include_str!("../../../config/audit/money-defaults.json")).unwrap();
    defaults["running_share"] = json!(0.06);
    std::fs::write(
        audit.path("money-defaults.json"),
        serde_json::to_vec_pretty(&defaults).unwrap(),
    )
    .unwrap();
    for command in ["report", "money"] {
        let ran = audit.refused(&off(&[command]), 1, "map_file_mismatch");
        let reason = ran.json["lines"][0].as_str().unwrap();
        assert!(reason.contains("run map again, then money"), "{reason}");
    }

    // SKILL.md's remedy: map, then money, then report.
    let mapped_again = audit.ok(&off(&["map"]));
    assert_eq!(mapped_again["removed"], json!(["map/money.json"]));
    let again = audit.ok(&off(&["money"]));
    assert_eq!(again["defaults_file"], "money-defaults.json");
    audit.ok(&off(&["report"]));

    // One figure everywhere: the money file, the map's estimate, the summary, the money section
    // and the map section's line.
    let money = read_json(&audit.path("map/money.json"));
    let figure = expected_saving(&money["processes"][0]);
    assert_ne!(figure, bundled, "the edited defaults priced it");
    let map = read_json(&audit.path("map/map.json"));
    let estimate = &map["ranking"]["measurable"][0]["estimate"];
    assert_eq!(expected_saving(&estimate["money"]), figure);
    let report = read_json(&audit.path("report/report.json"));
    let summary: Vec<&Value> = report["summary"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["process_key"] == DOCS)
        .collect();
    assert_eq!(summary.len(), 1);
    assert_eq!(summary[0]["saving_usd_month"]["expected"], figure);
    let priced: Vec<&Value> = report["money"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["process_key"] == DOCS)
        .collect();
    assert_eq!(priced.len(), 1, "{}", report["money"]);
    assert_eq!(priced[0]["saving_usd_month"]["expected"], figure);
    let line = format!(
        "doc-type-classify: {}",
        estimate["reason"].as_str().unwrap()
    );
    assert!(lines(&report, "map").contains(&line), "{line}");
    assert_eq!(report["money"]["defaults"]["file"], "money-defaults.json");

    std::fs::write(audit.path("map/money.json"), "{}").unwrap();
    audit.refused(&off(&["report"]), 1, "money_file_invalid");
}

#[test]
fn money_made_from_another_map_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = mapped(tmp.path());
    audit.ok(&off(&["money"]));
    let earlier = std::fs::read(audit.path("map/money.json")).unwrap();
    // Another read, so the next map records another read of the store: another map.json.
    audit.ok(&off(&["read"]));
    audit.ok(&off(&["map"]));
    assert!(!audit.path("map/money.json").exists());
    audit.ok(&off(&["report"]));
    std::fs::write(audit.path("map/money.json"), &earlier).unwrap();
    audit.refused(&off(&["report"]), 1, "money_file_mismatch");
}

#[test]
fn a_money_file_or_a_map_that_claims_a_measurement_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = mapped(tmp.path());
    audit.ok(&off(&["money"]));
    let money = std::fs::read(audit.path("map/money.json")).unwrap();
    // A money file that says move, measured, of a process nothing measured.
    let mut claimed: Value = serde_json::from_slice(&money).unwrap();
    let p = &mut claimed["processes"][0];
    let chosen = p["chosen"].as_u64().unwrap() as usize;
    p["outcome"] = json!("move");
    let c = &mut p["candidates"][chosen];
    c["outcome"] = json!("move");
    c["basis"] = json!("measured");
    c["premise"] = Value::Null;
    c["throughput"]["estimated"] = json!(false);
    std::fs::write(audit.path("map/money.json"), claimed.to_string()).unwrap();
    audit.refused(&off(&["report"]), 1, "money_file_mismatch");
    // Its outcome alone differs from the map's.
    let mut moved: Value = serde_json::from_slice(&money).unwrap();
    moved["processes"][0]["outcome"] = json!("move");
    std::fs::write(audit.path("map/money.json"), moved.to_string()).unwrap();
    audit.refused(&off(&["report"]), 1, "money_file_mismatch");
    std::fs::write(audit.path("map/money.json"), &money).unwrap();
    audit.ok(&off(&["report"]));

    // The map's own estimate given a measured basis, with no money file; then
    // a move as its money's outcome.
    std::fs::remove_file(audit.path("map/money.json")).unwrap();
    let map = std::fs::read(audit.path("map/map.json")).unwrap();
    for edit in [
        (|m: &mut Value| m["candidates"][0]["basis"] = json!("measured")) as fn(&mut Value),
        |m: &mut Value| m["outcome"] = json!("move"),
        |m: &mut Value| m["candidates"][0]["throughput"]["estimated"] = json!(false),
    ] {
        let mut claimed: Value = serde_json::from_slice(&map).unwrap();
        edit(&mut claimed["ranking"]["measurable"][0]["estimate"]["money"]);
        std::fs::write(audit.path("map/map.json"), claimed.to_string()).unwrap();
        audit.refused(&off(&["report"]), 1, "map_file_invalid");
    }
    std::fs::write(audit.path("map/map.json"), &map).unwrap();
    let report = audit.ok(&off(&["report"]));
    for p in report["processes"].as_array().unwrap() {
        assert_ne!(p["basis"], "measured", "{p}");
        assert_ne!(p["outcome"], "move", "{p}");
    }
}

#[test]
fn a_read_after_the_map_refuses_the_map_until_it_runs_again() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = mapped(tmp.path());
    audit.ok(&off(&["money"]));
    audit.ok(&off(&["report"]));
    // The same calls, read again under content = "none".
    edit_config(&audit, "content = \"redacted\"", "content = \"none\"");
    audit.ok(&off(&["read"]));
    for command in ["report", "money"] {
        audit.refused(&off(&[command]), 1, "map_file_mismatch");
    }
    audit.ok(&off(&["map"]));
    // Without content every process is mapped only: nothing to price, nothing priced shown.
    audit.refused(&off(&["money"]), 1, "money_nothing_to_price");
    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    for p in report["summary"]["processes"].as_array().unwrap() {
        assert_eq!(p["outcome"], "out_of_scope", "{p}");
    }
    assert_eq!(report["money"]["processes"], json!([]));
}

#[test]
fn an_image_or_audio_is_seen_in_gemini_claude_and_converse_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let question = |i: usize| json!({"text": format!("Which document is scan {i}?")});
    let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk";
    let vertex: Vec<Value> = (0..3)
        .flat_map(|i| {
            [
                // An image in a Gemini call, and the same in a Claude call.
                gemini(
                    "scan-gemini",
                    i,
                    json!([question(i), {"inlineData": {"mimeType": "image/png", "data": png}}]),
                    "invoice",
                ),
                claude_on_vertex(
                    "scan-claude",
                    i,
                    json!([
                        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png}},
                        {"type": "text", "text": format!("Which document is scan {i}?")}
                    ]),
                    "invoice",
                ),
                gemini(
                    "scan-gemini-file",
                    i,
                    json!([question(i), {"fileData": {"mimeType": "image/png", "fileUri": "gs://synthetic-bucket/scan.png"}}]),
                    "invoice",
                ),
                gemini(
                    "voice-gemini",
                    i,
                    json!([question(i), {"inlineData": {"mimeType": "audio/wav", "data": "UklGRiQAAABXQVZF"}}]),
                    "invoice",
                ),
                gemini("text-gemini", i, json!([question(i)]), "invoice"),
            ]
        })
        .collect();
    let bedrock: Vec<Value> = (0..3)
        .map(|i| {
            converse(
                "scan-converse",
                i,
                json!([question(i), {"image": {"format": "png", "source": {"bytes": png}}}]),
                "invoice",
            )
        })
        .collect();
    let audit = keyed_audit(
        &tmp.path().join("audit"),
        &[
            records_source(tmp.path(), "vertex", "vertex-calls", &vertex),
            records_source(tmp.path(), "bedrock", "bedrock-calls", &bedrock),
        ],
    );
    audit.ok(&off(&["map"]));
    let map = read_json(&audit.path("map/map.json"));
    let media = json!("image_or_audio_input");
    for key in [
        "prompt:scan-gemini",
        "prompt:scan-claude",
        "prompt:scan-gemini-file",
        "prompt:voice-gemini",
        "prompt:scan-converse",
    ] {
        let reasons = &mapped_only(&map, key)["reasons"];
        assert!(
            reasons.as_array().unwrap().contains(&media),
            "{key}: {reasons}"
        );
    }
    let text = &mapped_only(&map, "prompt:text-gemini")["reasons"];
    assert!(!text.as_array().unwrap().contains(&media), "{text}");
}

#[test]
fn a_label_of_several_words_is_a_label() {
    let tmp = tempfile::tempdir().unwrap();
    // Labels of one word and of two.
    let calls: Vec<Value> = ["invoice", "credit note", "invoice"]
        .iter()
        .enumerate()
        .map(|(i, reply)| {
            gemini(
                "doc-route",
                i,
                json!([{"text": format!("Document {i}")}]),
                reply,
            )
        })
        .collect();
    let audit = keyed_audit(
        &tmp.path().join("audit"),
        &[records_source(tmp.path(), "vertex", "vertex-calls", &calls)],
    );
    audit.ok(&off(&["map"]));
    let map = read_json(&audit.path("map/map.json"));
    let route = mapped_only(&map, "prompt:doc-route");
    assert_eq!(route["output"], "label", "{route}");
    assert_eq!(route["reasons"], json!(["too_few_cases"]), "{route}");
    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    let said = lines(&report, "map");
    assert!(
        !said.iter().any(|l| l.contains("output is not recorded")),
        "{said:?}"
    );
    assert!(
        said.iter().any(|l| l.starts_with("doc-route: mapped only")),
        "{said:?}"
    );
}

#[test]
fn a_call_no_count_may_hold_is_left_out_and_the_map_is_made() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = seeded_audit(tmp.path());
    // 330 good calls, and 3 calls whose model name is 250 characters.
    let long = "m".repeat(250);
    let mut rows: Vec<TraceRow> = (0..330)
        .map(|i| label_call("prompt:good-process", i, "invoice", 900))
        .collect();
    rows.extend((0..3).map(|i| TraceRow {
        model: Some(long.clone()),
        ..label_call("prompt:bad-model-process", i, "invoice", 900)
    }));
    store(&audit, &rows);
    audit.ok(&off(&["map"]));
    let map = read_json(&audit.path("map/map.json"));
    assert_eq!(
        map["calls_left_out"],
        json!([{
            "process_key": "prompt:bad-model-process", "calls": 3, "of_calls": 3,
            "reasons": ["model_name_not_plain"]
        }])
    );
    assert_eq!(measurable_keys(&map), ["prompt:good-process"]);
    let bad = mapped_only(&map, "prompt:bad-model-process");
    assert_eq!(bad["reasons"], json!(["too_few_cases"]), "{bad}");
    assert_eq!(
        bad["monthly_cost_usd"],
        Value::Null,
        "no figure from a call left out"
    );
    for judged in [&map["flags"], &map["ranking"]] {
        assert!(!judged.to_string().contains(&long), "{judged}");
    }
    let page = std::fs::read_to_string(audit.path("map/map.html")).unwrap();
    assert!(page.contains("Calls left out of the counts"));
    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    let said = lines(&report, "map");
    assert!(
        said.iter().any(|l| l
            .starts_with("bad-model-process: 3 of its 3 calls were left out of the map's counts")),
        "{said:?}"
    );
}

#[test]
fn money_refuses_when_it_priced_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = seeded_audit(tmp.path());
    // 320 label calls of 900 ms, a goal the candidates are not estimated at: measure to know.
    let rows: Vec<TraceRow> = (0..320)
        .map(|i| label_call("prompt:route-claims", i, "claims", 900))
        .collect();
    store(&audit, &rows);
    audit.ok(&off(&["map"]));
    let map = read_json(&audit.path("map/map.json"));
    let estimate = &map["ranking"]["measurable"][0]["estimate"];
    assert_eq!(estimate["verdict"], "measure_to_know", "{estimate}");
    let ran = audit.refused(&off(&["money"]), 1, "money_nothing_to_price");
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(reason.contains("prompt:route-claims"), "{reason}");
    assert!(!audit.path("map/money.json").exists());
}

#[test]
fn the_report_lists_each_process_once_beside_one_money_did_not_price() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = keyed_audit(&tmp.path().join("audit"), &synthetic_exports());
    let rows: Vec<TraceRow> = (0..320)
        .map(|i| label_call("prompt:route-claims", i, "claims", 900))
        .collect();
    store(&audit, &rows);
    audit.ok(&off(&["map"]));
    let money = audit.ok(&off(&["money"]));
    let priced: Vec<&str> = money["processes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["process_key"].as_str().unwrap())
        .collect();
    assert_eq!(priced, [DOCS], "only what was priced is written");
    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    let shown: Vec<&str> = report["money"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["process_key"].as_str().unwrap())
        .collect();
    let once: BTreeSet<&str> = shown.iter().copied().collect();
    assert_eq!(shown.len(), once.len(), "{shown:?}");
    assert!(
        once.contains(DOCS) && once.contains("prompt:route-claims"),
        "{shown:?}"
    );
}

#[test]
fn money_names_each_process_it_did_not_price_with_the_maps_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = keyed_audit(&tmp.path().join("audit"), &synthetic_exports());
    // Beside the exports' priced label and their processes mapped only: labels of 900 ms, a goal
    // the candidates are not estimated at (no candidate priced), and labels with no known cost
    // (no money estimate at all).
    let mut rows: Vec<TraceRow> = (0..320)
        .map(|i| label_call("prompt:route-claims", i, "claims", 900))
        .collect();
    rows.extend((0..320).map(|i| TraceRow {
        cost_usd: None,
        ..label_call("prompt:no-cost", i, "claims", 6000)
    }));
    store(&audit, &rows);
    audit.ok(&off(&["map"]));
    let map = read_json(&audit.path("map/map.json"));
    let ranking = &map["ranking"];
    let measurable = ranking["measurable"].as_array().unwrap();
    let estimate = |key: &str| {
        &measurable
            .iter()
            .find(|p| p["process_key"] == key)
            .unwrap_or_else(|| panic!("{key} is not measurable: {ranking}"))["estimate"]
    };
    // One process of each kind money leaves out: no money estimate, no priced candidate, mapped
    // only.
    let no_cost = estimate("prompt:no-cost");
    assert_eq!(no_cost["money"], Value::Null, "{no_cost}");
    assert_eq!(no_cost["reason_code"], "map_cost_unknown", "{no_cost}");
    let route = estimate("prompt:route-claims");
    assert!(route["money"].is_object(), "{route}");
    assert_eq!(route["money"]["chosen"], Value::Null, "{route}");
    assert!(route["reason_code"].is_string(), "{route}");
    let mapped = ranking["mapped_only"].as_array().unwrap();
    assert!(!mapped.is_empty(), "{ranking}");

    // In the ranking's order, each with the map's own reason: the measurable ones, then those
    // mapped only.
    let mut want: Vec<Value> = measurable
        .iter()
        .filter(|p| p["process_key"] != DOCS)
        .map(|p| json!({"process_key": p["process_key"], "reason": p["estimate"]["reason_code"]}))
        .collect();
    want.extend(mapped.iter().map(|m| {
        let reasons: Vec<&str> = m["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect();
        json!({
            "process_key": m["process_key"],
            "reason": format!("out_of_scope ({})", reasons.join(", ")),
        })
    }));
    assert_eq!(want.len(), 2 + mapped.len());

    let result = audit.ok(&off(&["money"]));
    let file = read_json(&audit.path("map/money.json"));
    // The priced one as before: alone in `processes`, as the map's estimate holds it.
    assert_eq!(
        file["processes"],
        json!([estimate(DOCS)["money"]]),
        "{file}"
    );
    assert_eq!(file["not_priced"], json!(want), "{file}");
    assert_eq!(result["not_priced"], json!(want), "{result}");

    // The plain-text lines: the first as before, what the figure covers (no scan was run, so it
    // names none), the priced process, then each one not priced.
    let printed = audit.printed(&off(&["money"]));
    let said: Vec<&str> = printed.lines().collect();
    let [first, covers, priced, unpriced @ ..] = said.as_slice() else {
        panic!("{printed}");
    };
    assert!(
        first.starts_with("1 process priced with the defaults bundled (sha256 ")
            && first.ends_with("; written map/money.json"),
        "{first}"
    );
    assert_eq!(
        *covers,
        "the figure covers only the calls read from traces: a process that records none is not \
         in it"
    );
    assert!(
        priced.starts_with(&format!("  {DOCS}  ")) && priced.contains("saving a month"),
        "{priced}"
    );
    let named: Vec<String> = want
        .iter()
        .map(|w| {
            format!(
                "  {}  not priced: {}",
                w["process_key"].as_str().unwrap(),
                w["reason"].as_str().unwrap()
            )
        })
        .collect();
    // Then the bar a saving must meet, and, with a process of too few cases, what one needs.
    let (each, after) = unpriced.split_at(named.len().min(unpriced.len()));
    assert_eq!(each, named.as_slice());
    assert!(
        matches!(after, [bar, cases] if bar.starts_with("the bar: ")
            && cases.starts_with("too few cases: ")),
        "{after:?}"
    );
}

#[test]
fn three_hundred_measurable_processes_map_price_and_report() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = seeded_audit(tmp.path());
    let rows: Vec<TraceRow> = (0..300)
        .flat_map(|p| {
            let key = format!("prompt:bulk-{p:03}");
            (0..300).map(move |i| label_call(&key, i, "invoice", 6000))
        })
        .collect();
    store(&audit, &rows);
    audit.ok(&off(&["map"]));
    let map = read_json(&audit.path("map/map.json"));
    assert_eq!(measurable_keys(&map).len(), 300);
    let money = audit.ok(&off(&["money"]));
    assert_eq!(money["processes"].as_array().unwrap().len(), 300);
    let report = audit.ok(&off(&["report"]));
    assert_eq!(report["processes"].as_array().unwrap().len(), 301);
}

#[test]
fn a_flag_is_raised_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = seeded_audit(tmp.path());
    // Labels of 40 tokens from the largest model of a vendor on every call.
    let rows: Vec<TraceRow> = (0..3)
        .map(|i| TraceRow {
            model: Some("claude-opus-5".into()),
            ..label_call("prompt:tier-check", i, "approved", 900)
        })
        .collect();
    store(&audit, &rows);
    audit.ok(&off(&["map"]));
    let map = read_json(&audit.path("map/map.json"));
    let flags: Vec<(&str, &str)> = map["flags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["process_key"].as_str().unwrap(),
                f["kind"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(flags, [("prompt:tier-check", "top_tier_on_short_output")]);
    let page = std::fs::read_to_string(audit.path("map/map.html")).unwrap();
    assert!(
        page.contains("top-tier") || page.contains("top tier"),
        "{page}"
    );
    audit.ok(&off(&["report"]));
    let report = read_json(&audit.path("report/report.json"));
    let said = lines(&report, "map");
    assert!(
        said.iter().any(|l| l.starts_with("Flag on tier-check:")),
        "{said:?}"
    );
}

#[test]
fn close_deletes_the_money_file() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = mapped(tmp.path());
    audit.ok(&off(&["money"]));
    assert!(audit.path("map/money.json").is_file());
    audit.ok(&off(&["close", "--yes"]));
    assert!(!audit.path("map/money.json").exists());
    let record = read_json(&audit.path("deletion-record.json"));
    let deleted: Vec<(&str, &str)> = record["deleted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["path"].as_str().unwrap(), d["method"].as_str().unwrap()))
        .collect();
    assert!(
        deleted.contains(&("map/money.json", "removed")),
        "{deleted:?}"
    );
}

#[test]
fn the_help_and_the_refusals_name_no_internal_package() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    let internal = |text: &str| {
        text.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| {
            w.len() >= 2 && w.starts_with('K') && w[1..].starts_with(|c: char| c.is_ascii_digit())
        })
    };
    let mut texts = vec![audit.printed(&["--help"])];
    for command in ["map", "money", "report"] {
        texts.push(audit.printed(&[command, "--help"]));
    }
    for text in &texts {
        assert!(!internal(text), "{text}");
    }
    assert!(texts[0].contains("money") && texts[0].contains("report"));
    assert!(!texts[0].contains("not built"), "{}", texts[0]);
    audit.ok(&["init", "--name", "Empty audit", "--window-end", WINDOW_END]);
    let refused = audit.refused(&off(&["money"]), 1, "money_no_calls");
    assert!(!internal(&refused.json.to_string()), "{}", refused.json);
}
