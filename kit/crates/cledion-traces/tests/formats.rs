//! Every trace format against its golden rows, and every format against the generator's truth.
//!
//! `tests/fixtures/synthetic/` holds the same 17 synthetic model calls in all ten formats, as
//! `example.traces` writes them, and `calls.json`, what the generator knows of each call. Each
//! format must give exactly its golden rows (`tests/fixtures/golden/<format>.jsonl`), and the
//! rows of every format must agree with `calls.json` wherever the format carries the fact. The
//! two Parquet exports (Langfuse's blob export, LangSmith's bulk export) are refused until a
//! Parquet reader that cannot abort is back; their inputs and golden rows wait for it.
//!
//! After a deliberate change to a reader, rewrite the golden files with
//! `CLEDION_UPDATE_GOLDEN=1 cargo test -p cledion-traces --test formats` and review the diff.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use cledion_redact::PrivacyLevel;
use cledion_traces::batch::{self, Batch};
use cledion_traces::langfuse::{self, Observation};
use cledion_traces::normal::parse_time;
use cledion_traces::{
    bedrock, files, langfuse_blob, langsmith, mapped, otel, probe, process_label, vertex,
    Pseudonymiser, TraceRow,
};
use serde_json::{json, Value};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn synthetic() -> PathBuf {
    fixtures().join("synthetic")
}

fn pseudo() -> Pseudonymiser {
    Pseudonymiser::new([7; 32])
}

const LEVEL: PrivacyLevel = PrivacyLevel::Standard;

fn sorted(mut rows: Vec<TraceRow>) -> Vec<TraceRow> {
    rows.sort_by(|a, b| {
        (&a.started_at, &a.external_span_id).cmp(&(&b.started_at, &b.external_span_id))
    });
    rows
}

/// Compares rows with `tests/fixtures/golden/<name>.jsonl`, as JSON values (so a cost reads
/// back the same way on both sides), or rewrites the file when asked to.
fn golden(name: &str, rows: &[TraceRow]) {
    let path = fixtures().join("golden").join(format!("{name}.jsonl"));
    let got: Vec<Value> = rows
        .iter()
        .map(|r| serde_json::from_str(&serde_json::to_string(r).unwrap()).unwrap())
        .collect();
    if std::env::var_os("CLEDION_UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let text: String = got.iter().map(|v| format!("{v}\n")).collect();
        std::fs::write(&path, text).unwrap();
        return;
    }
    let want_text = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!(
            "{} is missing: run with CLEDION_UPDATE_GOLDEN=1",
            path.display()
        )
    });
    let want: Vec<Value> = want_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(want.len(), got.len(), "{name}: the number of rows");
    for (w, g) in want.iter().zip(&got) {
        assert_eq!(w, g, "{name}: row {}", g["external_span_id"]);
    }
}

fn docs(path: &Path) -> Vec<Value> {
    let mut read = files::Read::default();
    let out = files::list(path)
        .unwrap()
        .iter()
        .flat_map(|f| files::documents(f, &mut read))
        .collect();
    assert_eq!((read.skipped_files, read.bad_lines), (0, 0), "{path:?}");
    out
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    out.sort();
    out
}

/// When the caller says each synthetic batch was created.
const BATCH_CREATED_AT: &str = "2026-11-30T00:00:00Z";

/// Every batch folder (`<process>/<batch id>/`) of one API.
fn batch_rows(kind: &str) -> Vec<TraceRow> {
    let mut rows = Vec::new();
    for process_dir in subdirs(&synthetic().join(kind)) {
        let process = process_dir
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        for dir in subdirs(&process_dir) {
            let b = Batch {
                dir: &dir,
                process: Some(&process),
                // An Anthropic batch's files carry no time; the caller knows the batch's.
                created_at: parse_time(BATCH_CREATED_AT),
            };
            rows.extend(batch::read(&b, &pseudo(), LEVEL).unwrap().rows);
        }
    }
    rows
}

/// The rows of one format, by its name.
fn read(format: &str) -> Vec<TraceRow> {
    let s = synthetic();
    let p = pseudo();
    sorted(match format {
        "langfuse_api" => {
            let text = std::fs::read_to_string(s.join("langfuse-api/observations.json")).unwrap();
            let obs: Vec<Observation> = serde_json::from_str(&text).unwrap();
            obs.iter()
                .filter_map(|o| langfuse::to_row(o, &p, LEVEL))
                .collect()
        }
        "otel" => otel::rows_with_logs(&docs(&s.join("otel")), &p, LEVEL),
        "bedrock" => docs(&s.join("bedrock"))
            .iter()
            .filter_map(|d| bedrock::row(d, &p, LEVEL))
            .collect(),
        "vertex" => docs(&s.join("vertex"))
            .iter()
            .filter_map(|d| vertex::row(d, &p, LEVEL))
            .collect(),
        "openai_batch" => batch_rows("openai-batch"),
        "anthropic_batch" => batch_rows("anthropic-batch"),
        "csv" => {
            let m = mapped::load_mapping(&fixtures().join("mappings/csv.json")).unwrap();
            mapped::read_csv(&s.join("csv/calls.csv"), &m, &p, LEVEL)
                .unwrap()
                .rows
        }
        "chat_jsonl" => {
            let m = mapped::load_mapping(&fixtures().join("mappings/chat.json")).unwrap();
            mapped::read_jsonl(&s.join("chat-jsonl/calls.jsonl"), &m, &p, LEVEL)
                .unwrap()
                .rows
        }
        other => panic!("no format {other}"),
    })
}

/// Each format, where `calls.json` keeps its id, and how well it knows when a call started.
const FORMATS: [(&str, &str, &str, Start); 8] = [
    ("langfuse_api", "langfuse", "observation_id", Start::Millis),
    ("otel", "otel", "span_id", Start::Millis),
    ("bedrock", "bedrock", "request_id", Start::Seconds),
    ("vertex", "vertex", "request_id", Start::Millis),
    (
        "openai_batch",
        "openai_batch",
        "custom_id",
        Start::Completion,
    ),
    (
        "anthropic_batch",
        "anthropic_batch",
        "custom_id",
        Start::Batch,
    ),
    ("csv", "csv", "id", Start::Millis),
    ("chat_jsonl", "chat_jsonl", "id", Start::Millis),
];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Start {
    /// The call's own start, to the millisecond.
    Millis,
    /// The call's start in whole seconds (Bedrock's `timestamp`).
    Seconds,
    /// A completion's `created`, in whole seconds; a request without one has the batch's time.
    Completion,
    /// The batch's time, which the caller gives.
    Batch,
}

fn calls() -> Vec<Value> {
    let text = std::fs::read_to_string(synthetic().join("calls.json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    v["calls"].as_array().unwrap().clone()
}

fn millis(rfc3339: &str) -> i128 {
    parse_time(rfc3339).unwrap().unix_timestamp_nanos() / 1_000_000
}

#[test]
fn every_format_gives_its_golden_rows() {
    for (format, ..) in FORMATS {
        golden(format, &read(format));
    }
}

#[test]
fn every_format_agrees_with_the_generator_where_it_carries_the_fact() {
    let truth = calls();
    let mut wrong = Vec::new();
    // Each call's user, session and split groups, over every format that carries them.
    let mut groups: BTreeMap<String, [BTreeSet<String>; 3]> = BTreeMap::new();
    let batch_time = millis(BATCH_CREATED_AT);
    for (format, key, field, start) in FORMATS {
        let rows = read(format);
        let by_id: BTreeMap<String, &Value> = truth
            .iter()
            .map(|c| (pseudo().link_id(c["ids"][key][field].as_str().unwrap()), c))
            .collect();
        let found: BTreeSet<&String> = rows.iter().map(|r| &r.external_span_id).collect();
        let batch = matches!(start, Start::Completion | Start::Batch);
        // A batch cannot hold a call whose prompt and answer both went unlogged.
        let expected: BTreeSet<&String> = by_id
            .iter()
            .filter(|(_, c)| !batch || c["input_logged"] == true || c["output_logged"] == true)
            .map(|(id, _)| id)
            .collect();
        if found != expected || rows.len() != expected.len() {
            wrong.push(format!(
                "{format}: {} rows, calls {found:?}, expected {expected:?}",
                rows.len()
            ));
            continue;
        }
        let vertex = format == "vertex";
        for r in &rows {
            let c = by_id[&r.external_span_id];
            let call = c["call"].as_str().unwrap();
            let mut check = |what: &str, ok: bool, detail: String| {
                if !ok {
                    wrong.push(format!("{format} {call}: {what} {detail}"));
                }
            };
            let failed = c["status"] == "error";
            // Vertex logs a failed call without a response and without an error.
            check(
                "is_error",
                r.is_error == (failed && !vertex),
                format!("{}", r.is_error),
            );
            let input_logged = c["input_logged"] == true;
            let has_input = r.input_json.is_some() || r.system_text.is_some();
            check("input", has_input == input_logged, format!("{has_input}"));
            let output_logged = c["output_logged"] == true && c["has_output"] == true;
            check(
                "output",
                r.output_json.is_some() == output_logged,
                format!(
                    "{:?}",
                    r.output_json
                        .as_deref()
                        .map(|o| o.chars().take(40).collect::<String>())
                ),
            );
            if !failed {
                // Vertex's and a batch's tokens are in the response, when it was kept.
                let want = if (vertex || batch) && !output_logged {
                    (None, None)
                } else {
                    (c["tokens_in"].as_i64(), c["tokens_out"].as_i64())
                };
                check(
                    "tokens",
                    (r.tokens_in, r.tokens_out) == want,
                    format!("{:?} vs {want:?}", (r.tokens_in, r.tokens_out)),
                );
            }
            let want_ms = i128::from(c["started_at_ms"].as_i64().unwrap());
            let got_ms = millis(&r.started_at);
            let start_ok = match start {
                Start::Millis => got_ms == want_ms,
                Start::Seconds => (0..1000).contains(&(want_ms - got_ms)),
                Start::Completion if !output_logged => got_ms == batch_time,
                Start::Completion => (0..1000).contains(&(want_ms - got_ms)),
                Start::Batch => got_ms == batch_time,
            };
            check(
                "started_at",
                start_ok,
                format!("{} vs {want_ms}", r.started_at),
            );
            if let Some(ms) = r.latency_ms {
                let want =
                    c["ended_at_ms"].as_i64().unwrap() - c["started_at_ms"].as_i64().unwrap();
                check("latency", ms == want, format!("{ms} vs {want}"));
            }
            if let Some(v) = r.prompt_version.as_deref() {
                check(
                    "prompt version",
                    Some(v) == c["prompt_version"].as_str(),
                    format!("{v:?} vs {}", c["prompt_version"]),
                );
            }
            let seen = groups.entry(call.to_string()).or_default();
            for (i, g) in [&r.user_group, &r.session_group, &r.split_group]
                .into_iter()
                .enumerate()
            {
                seen[i].extend(g.clone());
            }
            let process = r.process_key.as_deref().map(process_label);
            // Vertex's labels are in the request: none when the request went unlogged, and a
            // raw partner request (Anthropic's rawPredict) carries none, so its system text's
            // template names the process.
            let raw_partner = vertex && c["provider"] == "anthropic";
            let process_ok = match (vertex, input_logged) {
                (true, false) => process.is_none(),
                _ if raw_partner => r
                    .process_key
                    .as_deref()
                    .is_some_and(|k| k.starts_with("template:")),
                _ => process.as_deref() == c["process"].as_str(),
            };
            check("process", process_ok, format!("{process:?}"));
            let model = c["model"].as_str().unwrap();
            check(
                "model",
                r.model.as_deref().is_some_and(|m| m.contains(model)),
                format!("{:?}", r.model),
            );
            if c["tool_call"] == true && output_logged {
                let out: Value =
                    serde_json::from_str(r.output_json.as_deref().unwrap()).unwrap_or_default();
                check(
                    "tool call",
                    out["tool_calls"][0]["name"].is_string(),
                    format!("{out}"),
                );
            }
        }
    }
    for (call, [users, sessions, splits]) in &groups {
        for (what, set) in [("user", users), ("session", sessions), ("split", splits)] {
            if set.len() > 1 {
                wrong.push(format!(
                    "{call}: {} {what} groups across formats",
                    set.len()
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} disagreements:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn the_otel_log_records_of_node_s_openai_instrumentation_join_their_spans() {
    let rows = sorted(otel::rows_with_logs(
        &docs(&fixtures().join("otel-logs")),
        &pseudo(),
        LEVEL,
    ));
    golden("otel_logs", &rows);
    assert_eq!(
        rows.len(),
        4,
        "four chat spans; the orphan record is no call"
    );
    let input = |r: &TraceRow| -> Value {
        serde_json::from_str(r.input_json.as_deref().unwrap_or("null")).unwrap()
    };
    let (a, b, c, d) = (&rows[0], &rows[1], &rows[2], &rows[3]);

    assert_eq!(
        a.system_text.as_deref(),
        Some("Route the ticket to one team: billing, delivery or returns.")
    );
    assert_eq!(
        input(a)["messages"][1]["content"],
        "My parcel has not arrived."
    );
    assert_eq!(a.output_json.as_deref(), Some("\"delivery\""));
    assert_eq!(a.process_key.as_deref(), Some("name:ticket-router"));
    assert!(
        !input(a).to_string().contains("/v1/chat"),
        "not a GenAI event"
    );

    // event.name attributes, records out of order and upper-case ids.
    assert_eq!(
        b.system_text.as_deref(),
        Some("Change orders with the tools.")
    );
    let msgs = input(b)["messages"].as_array().unwrap().clone();
    let roles: Vec<&str> = msgs.iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["system", "user", "assistant", "tool"]);
    assert_eq!(msgs[2]["tool_calls"][0]["id"], "call_q0");
    assert_eq!(msgs[3]["tool_call_id"], "call_q0");
    let out: Value = serde_json::from_str(b.output_json.as_deref().unwrap()).unwrap();
    assert_eq!(
        out,
        serde_json::json!({"tool_calls": [{"id": "call_q1", "name": "lookup_order",
            "arguments": {"order_id": "B-1001"}}]})
    );

    // The span's own content wins over its log record.
    assert!(!input(c).to_string().contains("not read"));
    assert_eq!(c.output_json.as_deref(), Some("\"delivery\""));

    assert!(d.is_error && d.output_json.is_none());
    assert_eq!(input(d)["messages"][0]["content"], "Is order B-1003 paid?");
    assert_eq!((d.tokens_in, d.tokens_out), (None, None));
}

/// The collector's golden file, read where it lives (`capture/tests/fixtures/`): ten chat calls
/// from the collector, seven of `invoice-reader` (one failed) and three of `ticket-router`.
#[test]
fn the_capture_collector_s_golden_file_reads_as_ten_calls() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../capture/tests/fixtures/collector-traces.jsonl");
    let rows = sorted(otel::rows_with_logs(&docs(&path), &pseudo(), LEVEL));
    assert_eq!(rows.len(), 10);
    let count = |key: &str| {
        rows.iter()
            .filter(|r| r.process_key.as_deref() == Some(key))
            .count()
    };
    assert_eq!(count("name:invoice-reader"), 7);
    assert_eq!(count("name:ticket-router"), 3);
    let failed: Vec<&TraceRow> = rows.iter().filter(|r| r.is_error).collect();
    assert_eq!(failed.len(), 1);
    assert!(failed[0].output_json.is_none() && failed[0].input_json.is_some());
    for r in rows.iter().filter(|r| !r.is_error) {
        assert!(
            r.input_json.is_some() && r.output_json.is_some(),
            "{}",
            r.external_span_id
        );
        assert!(r.tokens_in.is_some() && r.tokens_out.is_some());
        assert_eq!(r.model.as_deref(), Some("gpt-4o-mini"));
        assert_eq!(r.provider.as_deref(), Some("openai"));
    }
    let p = probe::otel(&path).unwrap();
    assert_eq!((p.calls, p.errors, p.records), (10, 1, 10));
    let prompts = p.field("prompt_names").unwrap();
    assert_eq!(prompts.missing, 10);
    assert_eq!(prompts.fix.as_ref().unwrap().code, "prompt_attributes");
}

/// litellm's own `otel` callback (`litellm.callbacks = ["otel"]`, litellm 1.102.1), calling a fake
/// model server on localhost on 13 routes: one `litellm_request` span a call, whose
/// `gen_ai.operation.name` is litellm's call type (`acompletion`), each with a child
/// `raw_gen_ai_request` span that names no operation. Two calls failed (`vertex_ai`, which had no
/// credentials, and `cohere_chat`); their tracebacks are cut.
#[test]
fn litellm_s_own_otel_callback_reads_as_one_call_a_request_span() {
    let path = fixtures().join("litellm-otel");
    let rows = sorted(otel::rows_with_logs(&docs(&path), &pseudo(), LEVEL));
    assert_eq!(
        rows.len(),
        13,
        "one call a litellm_request span, none a raw_gen_ai_request span"
    );
    let (failed, ok): (Vec<&TraceRow>, Vec<&TraceRow>) = rows.iter().partition(|r| r.is_error);
    assert_eq!(failed.len(), 2);
    for r in &failed {
        assert!(r.input_json.is_some() && r.output_json.is_none());
        assert_eq!((r.tokens_in, r.tokens_out), (None, None));
    }
    for r in &ok {
        assert!(
            r.input_json.is_some() && r.output_json.is_some() && r.system_text.is_some(),
            "{}",
            r.external_span_id
        );
        assert_eq!(r.process_key.as_deref(), Some("name:litellm-otel1"));
    }
    let tokens = |f: fn(&TraceRow) -> Option<i64>| ok.iter().map(|r| f(r).unwrap()).sum::<i64>();
    assert_eq!(
        (tokens(|r| r.tokens_in), tokens(|r| r.tokens_out)),
        (1153, 163)
    );
    let providers: BTreeSet<&str> = ok.iter().filter_map(|r| r.provider.as_deref()).collect();
    assert_eq!(
        providers,
        BTreeSet::from([
            "anthropic",
            "azure",
            "bedrock",
            "gemini",
            "mistral",
            "ollama",
            "ollama_chat",
            "openai"
        ])
    );
    let first = &rows[0];
    assert_eq!(
        (first.provider.as_deref(), first.model.as_deref()),
        (Some("openai"), Some("gpt-5.6-luna"))
    );
    assert_eq!((first.tokens_in, first.tokens_out), (Some(101), Some(11)));
    assert_eq!(
        first.system_text.as_deref(),
        Some("You translate. Route openai.")
    );
    assert!(first
        .output_json
        .as_deref()
        .unwrap()
        .contains("Fake reply from openai."));
    let p = probe::otel(&path).unwrap();
    assert_eq!((p.calls, p.errors, p.records), (13, 2, 13));
}

/// Node's OpenAI instrumentation (`@opentelemetry/instrumentation-openai` 0.24.1) on a Responses
/// API call: the span holds the model, the tokens and the system text, and the prompt and the
/// reply come as two log records named `gen_ai.client.inference.operation.details`, the messages
/// in their attributes and their body empty.
#[test]
fn a_node_responses_call_takes_its_content_from_its_operation_details_records() {
    let rows = otel::rows_with_logs(&docs(&fixtures().join("otel-responses")), &pseudo(), LEVEL);
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(
        (r.model.as_deref(), r.provider.as_deref()),
        (Some("gpt-5.6-luna"), Some("openai"))
    );
    assert_eq!((r.tokens_in, r.tokens_out), (Some(101), Some(11)));
    assert_eq!(r.system_text.as_deref(), Some("You write short replies."));
    let input: Value = serde_json::from_str(r.input_json.as_deref().unwrap()).unwrap();
    let messages = input["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2, "{input}");
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[1]["role"], "user");
    assert_eq!(
        messages[1]["content"],
        "Thank the customer for order B-1001."
    );
    let output = r.output_json.as_deref().expect("the reply");
    assert!(
        output.contains("Thank you for your order B-1001."),
        "{output}"
    );
}

/// The Vercel AI SDK's own telemetry (`ai` 7.1.3 with `@ai-sdk/otel` 1.0.193), four calls against
/// a fake model server: each call writes a `chat` span, which is the call, inside a `step 1` span
/// and an `invoke_agent` span. The `invoke_agent` span carries the same tokens again: counting it
/// would count every call twice.
#[test]
fn the_ai_sdk_s_chat_spans_are_its_calls_and_its_invoke_agent_spans_are_not() {
    let path = fixtures().join("otel-aisdk");
    let rows = otel::rows_with_logs(&docs(&path), &pseudo(), LEVEL);
    assert_eq!(
        rows.len(),
        4,
        "one call a chat span, none an invoke_agent or step span"
    );
    let tokens_in: i64 = rows.iter().filter_map(|r| r.tokens_in).sum();
    let tokens_out: i64 = rows.iter().filter_map(|r| r.tokens_out).sum();
    assert_eq!((tokens_in, tokens_out), (3 * 101 + 104, 3 * 11 + 14));
    for r in &rows {
        assert!(r.input_json.is_some() && r.output_json.is_some());
        assert_eq!(r.process_key.as_deref(), Some("name:chat-writer"));
    }
    assert_eq!(probe::otel(&path).unwrap().calls, 4);
}

/// One call recorded by two tracers, one span inside the other, counts once. Two shapes: Anthropic
/// SDK 1.17's own span inside the OpenTelemetry instrumentation's `chat` span (two calls); and a
/// LangChain span, with the content but no tokens, over a step that is no call and the SDK's own
/// span with the tokens, sent in a later batch. The tokens and the model come from the innermost
/// span that has them, the content from whichever span has it, the times from the outermost, and
/// the ids from the innermost call span: it ends, and is written, first, so a read that sees it
/// alone keys the call as a later read of the whole chain does.
#[test]
fn a_call_recorded_by_two_nested_tracers_counts_once() {
    let path = fixtures().join("otel-nested");
    let rows = sorted(otel::rows_with_logs(&docs(&path), &pseudo(), LEVEL));
    assert_eq!(rows.len(), 3, "one call a chain of nested call spans");
    let by_span = |id: &str| {
        rows.iter()
            .find(|r| r.external_span_id == id)
            .unwrap_or_else(|| panic!("no row for span {id}"))
    };
    for (span, reply) in [
        ("0a0000000000a002", "billing"),
        ("0b0000000000b002", "delivery"),
    ] {
        let r = by_span(span);
        assert_eq!((r.tokens_in, r.tokens_out), (Some(104), Some(14)));
        assert!(r.output_json.as_deref().unwrap().contains(reply));
        assert_eq!(r.process_key.as_deref(), Some("name:mail-triage"));
    }
    let lc = by_span("0c0000000000c003");
    assert_eq!((lc.tokens_in, lc.tokens_out), (Some(104), Some(14)));
    assert_eq!(lc.model.as_deref(), Some("claude-sonnet-5-5"));
    assert_eq!(lc.system_text.as_deref(), Some("You translate."));
    assert!(lc.output_json.as_deref().unwrap().contains("Bonjour."));
    assert_eq!(lc.process_key.as_deref(), Some("name:translator"));
    assert_eq!(probe::otel(&path).unwrap().calls, 3);
}

/// litellm under OpenLLMetry's litellm instrumentation beside the official openai instrumentation:
/// each call through litellm's `openai/` and `azure/` routes is recorded twice, as two root spans
/// of two traces, never one inside the other. Twelve calls, four of them recorded twice: a
/// `litellm.chat` span and a `chat <model>` span 3 ms later, with one response id, model and
/// token counts. The fake server answers every OpenAI-shaped call with the id `chatcmpl-fake`, and
/// the calls are 300 ms apart, so the three `openai/` calls share an id and counts within 5 s.
#[test]
fn a_call_two_tracers_record_as_two_root_spans_counts_once() {
    let path = fixtures().join("otel-two-tracers");
    let rows = sorted(otel::rows_with_logs(&docs(&path), &pseudo(), LEVEL));
    assert_eq!(rows.len(), 12, "one call a litellm.chat span");
    let tokens_in: i64 = rows.iter().filter_map(|r| r.tokens_in).sum();
    let tokens_out: i64 = rows.iter().filter_map(|r| r.tokens_out).sum();
    assert_eq!((tokens_in, tokens_out), (1145, 155));
    for r in &rows {
        assert_eq!(r.process_key.as_deref(), Some("name:litellm-two-tracers"));
    }
    // A joined call is keyed by its openai span, the call made inside litellm's, which ends and is
    // written first: a read that saw it alone stored it under those ids, and a read of both fills
    // that row. Every other call keeps its litellm span's ids.
    let joined = rows
        .iter()
        .filter(|r| r.external_span_id.starts_with("22bb"))
        .count();
    let alone = rows
        .iter()
        .filter(|r| r.external_span_id.starts_with("11aa"))
        .count();
    assert_eq!((joined, alone), (4, 8));
    // Each openai/ call is joined to its own twin, the nearest in time, and has the route of that
    // call.
    let routes: BTreeMap<&str, &str> = rows
        .iter()
        .filter(|r| r.model.as_deref() == Some("gpt-5.6-luna"))
        .map(|r| {
            (
                r.external_span_id.as_str(),
                r.system_text.as_deref().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        routes,
        BTreeMap::from([
            ("22bb000000000001", "You translate. Route openai."),
            ("22bb000000000002", "You translate. Route azure."),
            ("22bb00000000000a", "You translate. Route openai sync."),
            ("22bb00000000000c", "You translate. Route openai stream."),
        ])
    );
    assert_eq!(rows.iter().filter(|r| r.is_error).count(), 1);
    assert_eq!(probe::otel(&path).unwrap().calls, 12);
}

/// Some OpenAI-compatible servers answer every call with one response id, so the id alone never
/// joins two calls. Ten real calls, all with the id `chatcmpl-fake`: two of other output counts,
/// two 6 s apart, two that one tracer wrote, two of other models, two of other services.
#[test]
fn calls_that_share_a_reused_response_id_stay_apart() {
    let path = fixtures().join("otel-same-id");
    let rows = otel::rows_with_logs(&docs(&path), &pseudo(), LEVEL);
    assert_eq!(rows.len(), 10);
    assert_eq!(probe::otel(&path).unwrap().calls, 10);
}

/// OpenLLMetry's ollama, cohere and mistralai instrumentations (0.63.1) write no
/// `gen_ai.operation.name`: their `llm.request.type` of `chat` or `completion` marks the call, the
/// content comes as `gen_ai.prompt.N` and `gen_ai.completion.N` attributes, and `gen_ai.system`
/// names the provider in its own case (`Ollama`, `Cohere`, `MistralAI`). An embedding is no call,
/// and mistralai's own SDK span, which names neither, stays no call: its request counts once.
#[test]
fn openllmetry_spans_without_an_operation_name_are_calls_by_their_request_type() {
    let path = fixtures().join("otel-openllmetry");
    let rows = sorted(otel::rows_with_logs(&docs(&path), &pseudo(), LEVEL));
    assert_eq!(
        rows.len(),
        4,
        "two ollama calls, one cohere call, one mistralai call"
    );
    let by_span = |id: &str| {
        rows.iter()
            .find(|r| r.external_span_id == id)
            .unwrap_or_else(|| panic!("no row for span {id}"))
    };
    let input = |r: &TraceRow| -> Value {
        serde_json::from_str(r.input_json.as_deref().expect("the prompt")).unwrap()
    };

    let chat = by_span("3a00000000000001");
    assert_eq!(
        (chat.provider.as_deref(), chat.model.as_deref()),
        (Some("ollama"), Some("llama3.2"))
    );
    assert_eq!((chat.tokens_in, chat.tokens_out), (Some(109), Some(19)));
    assert_eq!(chat.system_text.as_deref(), Some("You translate."));
    let messages = input(chat)["messages"].clone();
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[1]["role"], "user");
    assert_eq!(messages[1]["content"], "Say hello in French.");
    assert_eq!(
        chat.output_json.as_deref(),
        Some("\"Fake reply from ollama.\"")
    );

    let generate = by_span("3a00000000000002");
    assert_eq!(generate.provider.as_deref(), Some("ollama"));
    assert_eq!(
        (generate.tokens_in, generate.tokens_out),
        (Some(111), Some(21))
    );
    assert_eq!(
        input(generate)["messages"][0]["content"],
        "Say goodbye in French."
    );
    assert_eq!(
        generate.output_json.as_deref(),
        Some("\"Fake goodbye from ollama.\"")
    );

    // Cohere's counts come as doubles, its reply as JSON text of content blocks.
    let cohere = by_span("3b00000000000001");
    assert_eq!(
        (cohere.provider.as_deref(), cohere.model.as_deref()),
        (Some("cohere"), Some("command-r"))
    );
    assert_eq!((cohere.tokens_in, cohere.tokens_out), (Some(110), Some(20)));
    assert_eq!(cohere.system_text.as_deref(), Some("You translate."));
    assert_eq!(
        cohere.output_json.as_deref(),
        Some("\"Fake reply from cohere.\"")
    );

    let mistral = by_span("3d00000000000001");
    assert_eq!(
        (mistral.provider.as_deref(), mistral.model.as_deref()),
        (Some("mistralai"), Some("mistral-large-4"))
    );
    assert_eq!(
        (mistral.tokens_in, mistral.tokens_out),
        (Some(103), Some(13))
    );
    assert_eq!(
        mistral.output_json.as_deref(),
        Some("\"Fake reply from mistral.\"")
    );
    for r in &rows {
        assert_eq!(r.process_key.as_deref(), Some("name:others-app"));
    }
    assert_eq!(probe::otel(&path).unwrap().calls, 4);
}

/// Cache counts, under the conventions' names (`gen_ai.usage.cache_read.input_tokens`,
/// `gen_ai.usage.cache_creation.input_tokens`) and OpenLLMetry's (`..._input_tokens`). The
/// conventions ask that the input count include them, as OpenAI's does; Anthropic's counts them
/// apart, and an input smaller than its cache cannot include it. Every row's input holds its cache.
#[test]
fn otel_cache_counts_are_read_inside_the_input() {
    let path = fixtures().join("otel-cache");
    let rows = otel::rows_with_logs(&docs(&path), &pseudo(), LEVEL);
    let by_span = |id: &str| {
        let r = rows
            .iter()
            .find(|r| r.external_span_id == id)
            .unwrap_or_else(|| panic!("no row for span {id}"));
        (r.tokens_in, r.cache_read_tokens, r.cache_write_tokens)
    };
    assert_eq!(rows.len(), 5);
    // Anthropic's: the cache is added to the input.
    assert_eq!(
        by_span("4a0000000000000a"),
        (Some(8200), Some(0), Some(8000))
    );
    assert_eq!(by_span("4a0000000000000b"), (Some(8200), Some(8000), None));
    assert_eq!(
        by_span("4a0000000000000c"),
        (Some(8300), Some(8000), Some(100))
    );
    // OpenAI's: the input holds the cache already.
    assert_eq!(by_span("4b0000000000000a"), (Some(9000), Some(8192), None));
    assert_eq!(by_span("4b0000000000000b"), (Some(900), None, None));
}

/// Anthropic's SDK, which traces itself, and the official instrumentation of it write the tokens
/// written to a prompt cache as `gen_ai.usage.cache_write.input_tokens`, inside the input count;
/// an exporter that flattens names writes `gen_ai.usage.cache_write_input_tokens`. Each is read
/// as cache writes, as `cache_creation` is, so they are priced at the cache write rate.
#[test]
fn otel_cache_writes_under_the_anthropic_tracers_name_are_cache_writes() {
    let call = |trace: &str, scope: &str, name: &str, write: &str| {
        json!({"resourceSpans": [{
            "resource": {"attributes": [
                {"key": "service.name", "value": {"stringValue": "helpdesk"}}
            ]},
            "scopeSpans": [{"scope": {"name": scope}, "spans": [{
                "traceId": trace, "spanId": "5c00000000000001", "parentSpanId": "",
                "name": name, "kind": 3,
                "startTimeUnixNano": "1795132800000000000",
                "endTimeUnixNano": "1795132801000000000",
                "attributes": [
                    {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                    {"key": "gen_ai.provider.name", "value": {"stringValue": "anthropic"}},
                    {"key": "gen_ai.request.model", "value": {"stringValue": "claude-haiku-5-5"}},
                    {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "1104"}},
                    {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "14"}},
                    {"key": "gen_ai.usage.cache_read.input_tokens", "value": {"intValue": "800"}},
                    {"key": write, "value": {"intValue": "200"}}
                ]
            }]}]
        }]})
    };
    let docs = [
        call(
            &"5c".repeat(16),
            "com.anthropic.sdk.python",
            "anthropic.messages.create",
            "gen_ai.usage.cache_write.input_tokens",
        ),
        call(
            &"5d".repeat(16),
            "opentelemetry.instrumentation.genai.anthropic",
            "chat claude-haiku-5-5",
            "gen_ai.usage.cache_write.input_tokens",
        ),
        call(
            &"5e".repeat(16),
            "flattened",
            "chat claude-haiku-5-5",
            "gen_ai.usage.cache_write_input_tokens",
        ),
    ];
    let rows = otel::rows_with_logs(&docs, &pseudo(), LEVEL);
    assert_eq!(rows.len(), 3);
    for r in &rows {
        assert_eq!(
            (r.tokens_in, r.cache_read_tokens, r.cache_write_tokens),
            (Some(1104), Some(800), Some(200)),
            "trace {}",
            r.external_trace_id
        );
    }
}

/// One synthetic `chat` span on `gpt-4o-mini`, its tokens when given, under `parent`.
fn call_span(span: &str, parent: &str, tokens: (Option<i64>, Option<i64>)) -> Value {
    let mut attrs = vec![
        json!({"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}}),
        json!({"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o-mini"}}),
    ];
    for (key, count) in [
        ("gen_ai.usage.input_tokens", tokens.0),
        ("gen_ai.usage.output_tokens", tokens.1),
    ] {
        if let Some(n) = count {
            attrs.push(json!({"key": key, "value": {"intValue": n.to_string()}}));
        }
    }
    json!({
        "traceId": "7e0000000000000000000000000000a1",
        "spanId": span,
        "parentSpanId": parent,
        "name": "chat gpt-4o-mini",
        "kind": 3,
        "startTimeUnixNano": "1795132800000000000",
        "endTimeUnixNano": "1795132801000000000",
        "attributes": attrs,
    })
}

/// A trace request holding `spans`, of the service `merge-check`.
fn trace_doc(spans: Vec<Value>) -> Value {
    json!({"resourceSpans": [{
        "resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": "merge-check"}}
        ]},
        "scopeSpans": [{"scope": {"name": "synthetic"}, "spans": spans}],
    }]})
}

/// A call span over two call spans is no tracer's second record of one call: it wraps two calls,
/// each counted with its own tokens, and the wrapper is not counted.
#[test]
fn a_call_span_over_two_call_spans_is_a_wrapper_of_two_calls() {
    let doc = trace_doc(vec![
        call_span("00000000000000f0", "", (Some(3_000_000), Some(300_000))),
        call_span(
            "00000000000000f1",
            "00000000000000f0",
            (Some(1_000_000), Some(100_000)),
        ),
        call_span(
            "00000000000000f2",
            "00000000000000f0",
            (Some(2_000_000), Some(200_000)),
        ),
    ]);
    let rows = sorted(otel::rows_with_logs(&[doc], &pseudo(), LEVEL));
    let mut tokens: Vec<(Option<i64>, Option<i64>)> =
        rows.iter().map(|r| (r.tokens_in, r.tokens_out)).collect();
    tokens.sort();
    assert_eq!(
        tokens,
        [
            (Some(1_000_000), Some(100_000)),
            (Some(2_000_000), Some(200_000))
        ]
    );
}

/// Two services, each with a call of its own, one's call span under the other's on one trace (a
/// service that calls another, the trace carried between them): two calls, each with its own
/// service's name and counts. Only the spans of one process are one call's two records.
#[test]
fn nested_call_spans_of_two_services_stay_two_calls() {
    let service = |name: &str, span: Value| {
        json!({
            "resource": {"attributes": [
                {"key": "service.name", "value": {"stringValue": name}}
            ]},
            "scopeSpans": [{"scope": {"name": "synthetic"}, "spans": [span]}],
        })
    };
    let doc = json!({"resourceSpans": [
        service("front-desk", call_span("0000000000000a10", "", (Some(10), Some(2)))),
        service(
            "back-office",
            call_span("0000000000000a11", "0000000000000a10", (Some(30), Some(4))),
        ),
    ]});
    let rows = otel::rows_with_logs(&[doc], &pseudo(), LEVEL);
    let mut seen: Vec<(Option<&str>, Option<i64>, Option<i64>)> = rows
        .iter()
        .map(|r| (r.process_key.as_deref(), r.tokens_in, r.tokens_out))
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        [
            (Some("name:back-office"), Some(30), Some(4)),
            (Some("name:front-desk"), Some(10), Some(2))
        ]
    );
}

/// The tokens of a call two tracers wrote come one count at a time from the innermost span that
/// has each: an inner span with no output count leaves the outer span's.
#[test]
fn a_partial_inner_usage_keeps_the_outer_span_s_other_counts() {
    let doc = trace_doc(vec![
        call_span("00000000000000e0", "", (Some(1_000_000), Some(100_000))),
        call_span(
            "00000000000000e1",
            "00000000000000e0",
            (Some(1_000_000), None),
        ),
    ]);
    let rows = otel::rows_with_logs(&[doc], &pseudo(), LEVEL);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].tokens_in, rows[0].tokens_out),
        (Some(1_000_000), Some(100_000))
    );
}

/// The inner span of a nested pair ends, and is written, first. A read that sees it alone, and a
/// later read of the pair, key the call alike: the store keeps one row.
#[test]
fn a_nested_pair_read_in_two_reads_keeps_one_key() {
    let inner = call_span("00000000000000d1", "00000000000000d0", (Some(10), Some(2)));
    let outer = call_span("00000000000000d0", "", (Some(10), Some(2)));
    let first = otel::rows_with_logs(&[trace_doc(vec![inner.clone()])], &pseudo(), LEVEL);
    let later = otel::rows_with_logs(&[trace_doc(vec![inner, outer])], &pseudo(), LEVEL);
    assert_eq!((first.len(), later.len()), (1, 1));
    assert_eq!(first[0].external_span_id, later[0].external_span_id);
}

/// A log record of Node's OpenAI instrumentation for the span `0000000000000c10`, with `key`'s
/// messages as a JSON string.
fn details_record(at: &str, key: &str, messages: Value) -> Value {
    json!({
        "timeUnixNano": at,
        "body": {},
        "attributes": [{"key": key, "value": {"stringValue": messages.to_string()}}],
        "traceId": "7e0000000000000000000000000000a1",
        "spanId": "0000000000000c10",
        "eventName": "gen_ai.client.inference.operation.details",
    })
}

/// A streamed Responses call writes one details record for each output item: the answer holds
/// every item, in order. The Responses items' link id is `call_id`, not the item's own `id`: a
/// tool call and a tool result keep it.
#[test]
fn a_streamed_responses_call_keeps_every_output_item_and_its_call_ids() {
    let span = call_span("0000000000000c10", "", (Some(50), Some(20)));
    let input = json!([
        {"role": "user", "parts": [{"type": "text", "content": "Look up order B-7 and refund it."}]},
        {"role": "assistant", "parts": [
            {"type": "tool_call", "id": "fc_0", "call_id": "call_0", "name": "lookup", "arguments": "{}"}
        ]},
        {"role": "tool", "parts": [
            {"type": "tool_call_response", "call_id": "call_0", "response": "order B-7 found"}
        ]},
    ]);
    let first = json!([{"role": "assistant", "parts": [
        {"type": "tool_call", "id": "fc_1", "call_id": "call_1", "name": "lookup", "arguments": "{\"order\": \"B-7\"}"}
    ]}]);
    let second = json!([{"role": "assistant", "parts": [
        {"type": "tool_call", "id": "fc_2", "call_id": "call_2", "name": "refund", "arguments": "{\"order\": \"B-7\"}"}
    ]}]);
    let logs = json!({"resourceLogs": [{"resource": {"attributes": []}, "scopeLogs": [{
        "scope": {"name": "@opentelemetry/instrumentation-openai"},
        "logRecords": [
            details_record("1795132800100000000", "gen_ai.input.messages", input),
            details_record("1795132800500000000", "gen_ai.output.messages", first),
            details_record("1795132800600000000", "gen_ai.output.messages", second),
        ],
    }]}]});
    let rows = otel::rows_with_logs(&[trace_doc(vec![span]), logs], &pseudo(), LEVEL);
    assert_eq!(rows.len(), 1);
    let output: Value = serde_json::from_str(rows[0].output_json.as_deref().unwrap()).unwrap();
    let calls: Vec<(&str, &str)> = output["tool_calls"]
        .as_array()
        .unwrap_or_else(|| panic!("no tool calls in {output}"))
        .iter()
        .map(|c| (c["id"].as_str().unwrap(), c["name"].as_str().unwrap()))
        .collect();
    assert_eq!(calls, [("call_1", "lookup"), ("call_2", "refund")]);
    let input: Value = serde_json::from_str(rows[0].input_json.as_deref().unwrap()).unwrap();
    let messages = input["messages"].as_array().unwrap();
    let asked = messages
        .iter()
        .find(|m| m.get("tool_calls").is_some())
        .unwrap_or_else(|| panic!("no assistant call in {input}"));
    assert_eq!(asked["tool_calls"][0]["id"], "call_0", "{input}");
    let tool = messages
        .iter()
        .find(|m| m["role"] == "tool")
        .unwrap_or_else(|| panic!("no tool message in {input}"));
    assert_eq!(tool["tool_call_id"], "call_0", "{input}");
}

#[test]
fn every_file_source_has_a_probe_that_counts_what_its_files_carry() {
    let s = synthetic();
    let csv = mapped::load_mapping(&fixtures().join("mappings/csv.json")).unwrap();
    let chat = mapped::load_mapping(&fixtures().join("mappings/chat.json")).unwrap();
    assert_eq!(csv, mapped::identity(false));
    assert_eq!(chat, mapped::identity(true));
    let one_batch = |kind: &str, process: &str| {
        let dir = subdirs(&s.join(kind).join(process)).remove(0);
        (dir, process.to_string())
    };
    let (oa_dir, oa_process) = one_batch("openai-batch", "order-change-agent");
    let (an_dir, an_process) = one_batch("anthropic-batch", "order-change-agent");
    let at = parse_time("2026-11-30T00:00:00Z");
    let probes = [
        probe::langfuse(&read("langfuse_api")),
        probe::otel(&s.join("otel")).unwrap(),
        probe::bedrock(&s.join("bedrock")).unwrap(),
        probe::vertex(&s.join("vertex")).unwrap(),
        probe::csv(&s.join("csv/calls.csv"), &csv).unwrap(),
        probe::jsonl(&s.join("chat-jsonl/calls.jsonl"), &chat).unwrap(),
    ];
    for p in &probes {
        assert_eq!(p.calls, 17, "{:?}", p.source);
        // Vertex logs a failed call with no error to read.
        let errors = if p.source == probe::Source::Vertex {
            0
        } else {
            2
        };
        assert_eq!(p.errors, errors, "{:?}", p.source);
        let input = p.field("input").unwrap();
        assert_eq!((input.present, input.missing), (13, 4), "{:?}", p.source);
        assert!(input.fix.is_some());
    }
    let oa = probe::openai_batch(&Batch {
        dir: &oa_dir,
        process: Some(&oa_process),
        created_at: at,
    })
    .unwrap();
    assert_eq!((oa.calls, oa.errors), (6, 1));
    assert_eq!(
        oa.field("latency").unwrap().fix.as_ref().unwrap().code,
        "not_in_format"
    );
    let an_batch = Batch {
        dir: &an_dir,
        process: Some(&an_process),
        created_at: at,
    };
    let an = probe::anthropic_batch(&an_batch).unwrap();
    assert_eq!((an.calls, an.errors), (6, 1));
    let traces = an.field("trace_ids").unwrap();
    assert_eq!((traces.present, traces.missing), (0, 6));
    assert_eq!(traces.fix.as_ref().unwrap().code, "not_in_format");
    assert!(
        probe::openai_batch(&an_batch).is_err(),
        "not an OpenAI folder"
    );
    let bedrock = probe::bedrock(&s.join("bedrock")).unwrap();
    assert_eq!(bedrock.field("cost").unwrap().present, 0, "no cost");
}

/// The bytes of a Parquet file with no rows whose schema nests `depth` optional groups: the
/// stack-overflow reproducer, its footer written in Thrift's compact protocol.
fn deep_schema(depth: usize) -> Vec<u8> {
    fn varint(out: &mut Vec<u8>, mut n: u64) {
        while n >= 0x80 {
            out.push((n as u8) | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
    }
    // Every value written is a small non-negative i32, whose zigzag form is twice it.
    let element = |out: &mut Vec<u8>, name: &str, leaf: bool| {
        if leaf {
            out.extend([0x15, 2, 0x25, 2]);
        } else {
            out.extend([0x35, 2]);
        }
        out.push(0x18);
        varint(out, name.len() as u64);
        out.extend(name.as_bytes());
        if !leaf {
            out.extend([0x15, 2]);
        }
        out.push(0);
    };
    let mut footer = vec![0x15, 2, 0x19, 0xfc];
    varint(&mut footer, depth as u64 + 2);
    footer.extend([0x48, 6]);
    footer.extend(b"schema");
    footer.extend([0x15, 2, 0]);
    for i in 0..depth {
        element(&mut footer, &format!("g{i}"), false);
    }
    element(&mut footer, "v", true);
    footer.extend([0x16, 0, 0x19, 0x0c, 0]);
    let mut file = b"PAR1".to_vec();
    file.extend(&footer);
    file.extend((footer.len() as u32).to_le_bytes());
    file.extend(b"PAR1");
    file
}

/// One fixture file with byte edits (offset, new value).
fn edited(from: &str, edits: &[(usize, u8)]) -> Vec<u8> {
    let mut bytes = std::fs::read(synthetic().join(from)).unwrap();
    for (at, value) in edits {
        bytes[*at] = *value;
    }
    bytes
}

#[test]
fn every_parquet_source_is_refused_with_a_lower_snake_code_and_never_opened() {
    let dir = tempfile::tempdir().unwrap();
    let reproducers = [
        (
            "a",
            edited(
                "langsmith-bulk/export_id=e1/tenant_id=t1/session_id=s2/runs/year=2026/month=11/day=23/part-00000.parquet",
                &[(2820, 200), (1933, 124), (126, 144), (11295, 233), (4538, 5), (2873, 134)],
            ),
        ),
        (
            "b",
            edited(
                "langfuse-blob/cmeUTHHbjlVmfoW6ppCfwdYpM/observations/2026-11-20T00-00-00.parquet",
                &[(464, 219), (6278, 111), (2541, 0)],
            ),
        ),
        ("c", deep_schema(5000)),
    ];
    let mut sources = vec![
        synthetic().join("langfuse-blob"),
        synthetic().join("langsmith-bulk"),
    ];
    for (name, bytes) in reproducers {
        let folder = dir.path().join(name).join("observations_v2");
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("2026-11-20T00-00-00.parquet");
        std::fs::write(&file, bytes).unwrap();
        sources.push(dir.path().join(name));
        sources.push(file);
    }
    let refused = |what: &str, r: Result<(), cledion_traces::TraceError>| {
        let e = r.expect_err(what);
        assert_eq!(e.code().to_ascii_lowercase(), "parquet_not_read", "{what}");
    };
    for s in &sources {
        let at = s.display().to_string();
        refused(&at, files::list(s).map(drop));
        refused(
            &at,
            langfuse_blob::read_export(s, &pseudo(), LEVEL).map(drop),
        );
        refused(&at, langsmith::read_bulk_export(s).map(drop));
        refused(&at, probe::langfuse_blob(s).map(drop));
        refused(&at, probe::langsmith_bulk(s).map(drop));
        refused(&at, probe::otel(s).map(drop));
        refused(&at, probe::bedrock(s).map(drop));
        refused(&at, probe::vertex(s).map(drop));
    }
}
