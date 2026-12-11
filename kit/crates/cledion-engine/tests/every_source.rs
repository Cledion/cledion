//! Every rule's synthetic secret, read from every kind of source (OTel, Bedrock and Vertex files;
//! Langfuse, LangSmith and Datadog through a fake of their API on localhost), at both privacy
//! levels: none of them reaches the store. The provider keys an audit of AI traces meets (LangSmith,
//! Hugging Face, Stripe, Groq, xAI, Replicate, GitLab, npm, SendGrid, Azure, Langfuse) are named
//! samples among them.
//!
//! Every secret is built at run time (`cledion-redact`'s `tests/support/samples.rs`).

#[path = "../../cledion-redact/tests/support/samples.rs"]
mod samples;
mod support;

use std::collections::HashMap;
use std::path::Path;

use cledion_engine::{http_client, ApiSource, Clock, Engine, FileImport};
use cledion_redact::PrivacyLevel;
use samples::Sample;
use serde_json::{json, Value};
use support::{open_store, KEY_HEX};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// 2026-11-20T09:00:00Z, inside the window of the tests' clock.
const START: i64 = 1_795_165_200;

fn engine(store: &Path, level: PrivacyLevel) -> Engine {
    let engine = Engine::open(
        store,
        KEY_HEX,
        http_client().expect("client"),
        cledion_engine::StoredContent::Redacted,
    )
    .expect("open")
    .with_clock(Clock::Fixed(support::now()));
    engine.ensure_workspace("Every source").expect("workspace");
    engine.set_privacy(level).expect("level");
    engine
}

/// The `n`th call's start, RFC 3339.
fn at(n: usize) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(START + 60 * n as i64).unwrap();
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// The instructions, the user's message and the answer of the `n`th call: each holds the
/// sample.
fn parts(n: usize, s: &Sample) -> (String, String, String) {
    (
        format!("Instructions r{n}: keep {}", s.text),
        format!("Message r{n}: {}", s.text),
        format!("Answer r{n}: {}", s.text),
    )
}

/// Every value of every row of the store's `trace` table, one a line.
fn stored(store: &Path) -> String {
    let conn = open_store(store);
    let mut stmt = conn.prepare("SELECT * FROM trace").unwrap();
    let columns = stmt.column_count();
    let mut out = String::new();
    let mut rows = stmt.query([]).unwrap();
    while let Some(r) = rows.next().unwrap() {
        for i in 0..columns {
            if let rusqlite::types::Value::Text(t) = r.get::<_, rusqlite::types::Value>(i).unwrap()
            {
                out.push_str(&t);
                out.push('\n');
            }
        }
    }
    out
}

fn row_count(store: &Path) -> usize {
    open_store(store)
        .query_row("SELECT count(*) FROM trace", [], |r| r.get::<_, i64>(0))
        .unwrap() as usize
}

/// The store holds every call, with its marker, and no sample's secret.
fn assert_stored_clean(store: &Path, all: &[Sample], what: &str) {
    assert_eq!(row_count(store), all.len(), "{what}: every call is stored");
    let text = stored(store);
    // JSON text in the store escapes quotes and backslashes: read it both ways.
    let unescaped = text
        .replace("\\\"", "\"")
        .replace("\\\\", "\\")
        .replace("\\n", "\n");
    for n in [0, all.len() / 2, all.len() - 1] {
        assert!(
            text.contains(&format!("r{n}:")),
            "{what}: call {n} is stored"
        );
    }
    let leaked: Vec<&str> = all
        .iter()
        .filter(|s| text.contains(&s.secret) || unescaped.contains(&s.secret))
        .map(|s| s.rule.as_str())
        .collect();
    assert!(
        leaked.is_empty(),
        "{what}: {} rules' secrets reached the store: {leaked:?}",
        leaked.len()
    );
}

fn otel(all: &[Sample]) -> String {
    let attr = |k: &str, v: Value| json!({"key": k, "value": v});
    let text = |s: String| json!({"stringValue": s});
    let spans: Vec<Value> = all
        .iter()
        .enumerate()
        .map(|(n, s)| {
            let (system, user, answer) = parts(n, s);
            let start = START + 60 * n as i64;
            json!({
                "traceId": format!("{:032x}", 0x7000 + n),
                "spanId": format!("{:016x}", 0x8000 + n),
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
                    attr("gen_ai.prompt.name", text("key-check".into())),
                    attr("gen_ai.system_instructions", text(
                        json!([{"type": "text", "content": system}]).to_string())),
                    attr("gen_ai.input.messages", text(json!([{"role": "user", "parts":
                        [{"type": "text", "content": user}]}]).to_string())),
                    attr("gen_ai.output.messages", text(json!([{"role": "assistant", "parts":
                        [{"type": "text", "content": answer}]}]).to_string())),
                ],
                "status": {"code": 1}
            })
        })
        .collect();
    json!({"resourceSpans": [{
        "resource": {"attributes": [attr("service.name", text("desk".into()))]},
        "scopeSpans": [{"scope": {"name": "test"}, "spans": spans}]
    }]})
    .to_string()
}

fn bedrock(all: &[Sample]) -> String {
    all.iter()
        .enumerate()
        .map(|(n, s)| {
            let (system, user, answer) = parts(n, s);
            let record = json!({"schemaType": "ModelInvocationLog", "schemaVersion": "1.0",
                "timestamp": at(n), "accountId": "123456789012", "region": "eu-central-1",
                "requestId": format!("req-{n}"), "operation": "Converse",
                "modelId": "eu.anthropic.claude-sonnet-5-5-v1:0",
                "input": {"inputContentType": "application/json", "inputTokenCount": 25,
                    "inputBodyJson": {"system": [{"text": system}],
                        "messages": [{"role": "user", "content": [{"text": user}]}]}},
                "output": {"outputContentType": "application/json", "outputTokenCount": 5,
                    "outputBodyJson": {"output": {"message": {"role": "assistant",
                        "content": [{"text": answer}]}},
                        "usage": {"inputTokens": 25, "outputTokens": 5}}}});
            format!("{record}\n")
        })
        .collect()
}

fn vertex(all: &[Sample]) -> String {
    all.iter()
        .enumerate()
        .map(|(n, s)| {
            let (system, user, answer) = parts(n, s);
            let response = json!({"candidates": [{"content": {"role": "model",
                "parts": [{"text": answer}]}}],
                "usageMetadata": {"promptTokenCount": 7, "candidatesTokenCount": 3},
                "modelVersion": "gemini-3.8-flash"});
            let record = json!({"logging_time": at(n), "request_id": format!("{}", 9000 + n),
                "model": "projects/p/locations/europe-west4/publishers/google/models/gemini-3.8-flash",
                "model_version": "default", "api_method": "generateContent",
                "full_request": {"systemInstruction": {"parts": [{"text": system}]},
                    "contents": [{"role": "user", "parts": [{"text": user}]}],
                    "labels": {"prompt_name": "key-check"}},
                "full_response": response.to_string()});
            format!("{record}\n")
        })
        .collect()
}

fn import(engine: &Engine, kind: &str, folder: &Path, name: &str, body: &str) {
    std::fs::create_dir_all(folder).unwrap();
    std::fs::write(folder.join(name), body).unwrap();
    engine
        .import_trace_files(&FileImport {
            kind: kind.into(),
            source_id: None,
            name: kind.into(),
            path: folder.to_path_buf(),
            consent: true,
        })
        .expect("import");
}

const LEVELS: [PrivacyLevel; 2] = [PrivacyLevel::Standard, PrivacyLevel::Strict];

#[test]
fn no_rules_secret_read_from_a_file_of_any_kind_reaches_the_store() {
    let all = samples::all_samples();
    let tmp = tempfile::tempdir().unwrap();
    for level in LEVELS {
        for (kind, name, body) in [
            ("otel", "traces.json", otel(&all)),
            ("bedrock", "records.jsonl", bedrock(&all)),
            ("vertex", "records.jsonl", vertex(&all)),
        ] {
            let store = tmp.path().join(format!("{kind}-{level:?}.db"));
            let folder = tmp.path().join(format!("{kind}-{level:?}"));
            import(&engine(&store, level), kind, &folder, name, &body);
            assert_stored_clean(&store, &all, &format!("{kind} at {level:?}"));
        }
    }
}

fn langfuse(all: &[Sample]) -> Value {
    let data: Vec<Value> = all
        .iter()
        .enumerate()
        .map(|(n, s)| {
            let (system, user, answer) = parts(n, s);
            json!({
                "id": format!("o{n}"), "traceId": format!("tr-{n}"), "type": "GENERATION",
                "startTime": at(n), "name": "key-check", "level": "DEFAULT",
                "input": {"messages": [{"role": "system", "content": system},
                    {"role": "user", "content": user}]},
                "output": {"role": "assistant", "content": answer},
                "model": "claude-sonnet-5-5", "inputUsage": 800.0, "outputUsage": 60.0,
                "totalCost": 0.003, "promptName": "key-check", "promptVersion": 1
            })
        })
        .collect();
    json!({"data": data, "meta": {"cursor": null}})
}

fn langsmith(all: &[Sample]) -> Value {
    let message = |class: &str, content: &str| {
        json!({"lc": 1, "type": "constructor",
            "id": ["langchain", "schema", "messages", class], "kwargs": {"content": content}})
    };
    let items: Vec<Value> = all
        .iter()
        .enumerate()
        .map(|(n, s)| {
            let (system, user, answer) = parts(n, s);
            json!({"id": format!("run-{n}"), "trace_id": format!("tr-{n}"), "name": "ChatOpenAI",
                "run_type": "llm", "status": "success", "start_time": at(n),
                "latency_seconds": 1.5,
                "metadata": {"ls_provider": "openai", "ls_model_name": "gpt-5.6-luna"},
                "inputs": {"messages": [[message("SystemMessage", &system),
                    message("HumanMessage", &user)]]},
                "outputs": {"generations": [[{"text": answer,
                    "message": message("AIMessage", &answer)}]]},
                "prompt_tokens": 12, "completion_tokens": 3, "total_cost": "0.000021"})
        })
        .collect();
    json!({"items": items, "next_cursor": null})
}

fn datadog(all: &[Sample]) -> Value {
    let data: Vec<Value> = all
        .iter()
        .enumerate()
        .map(|(n, s)| {
            let (system, user, answer) = parts(n, s);
            let start = (START + 60 * n as i64) * 1_000_000_000;
            json!({"id": format!("{}", 1000 + n), "type": "span", "attributes": {
                "span_id": format!("{}", 1000 + n), "trace_id": format!("{:032x}", 0x9000 + n),
                "name": "key-check", "span_kind": "llm", "ml_app": "desk",
                "model_name": "gemini-3.8-flash", "model_provider": "google",
                "start_ns": start, "duration": 1_250_000_000, "status": "ok",
                "input": {"messages": [{"role": "system", "content": system},
                    {"role": "user", "content": user}]},
                "output": {"messages": [{"role": "assistant", "content": answer}]},
                "metrics": {"input_tokens": 10, "output_tokens": 4},
                "tags": ["env:prod"]}})
        })
        .collect();
    json!({"data": data, "meta": {"status": "done", "page": {"after": null}}})
}

/// A fake of `kind`'s API on localhost answering with one page that holds every call; the keys
/// the engine sends it.
async fn fake_api(kind: &str, all: &[Sample]) -> (MockServer, HashMap<String, String>) {
    let server = MockServer::start().await;
    let keys = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    let keys = match kind {
        "langfuse" => {
            Mock::given(method("GET"))
                .and(path("/api/public/v2/observations"))
                .respond_with(ResponseTemplate::new(200).set_body_json(langfuse(all)))
                .mount(&server)
                .await;
            keys(&[("public_key", "pk-test"), ("secret_key", "made-up")])
        }
        "langsmith" => {
            Mock::given(method("GET"))
                .and(path("/api/v1/sessions"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!([{"id": "p1", "name": "desk"}])),
                )
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/api/v2/runs/query"))
                .respond_with(ResponseTemplate::new(200).set_body_json(langsmith(all)))
                .mount(&server)
                .await;
            keys(&[("api_key", "made-up")])
        }
        _ => {
            Mock::given(method("GET"))
                .and(path("/api/v2/llm-obs/v1/spans/events"))
                .respond_with(ResponseTemplate::new(200).set_body_json(datadog(all)))
                .mount(&server)
                .await;
            keys(&[("api_key", "made-up"), ("app_key", "made-up")])
        }
    };
    (server, keys)
}

#[tokio::test]
async fn no_rules_secret_pulled_from_an_api_source_of_any_kind_reaches_the_store() {
    let all = samples::all_samples();
    let tmp = tempfile::tempdir().unwrap();
    for level in LEVELS {
        for kind in ["langfuse", "langsmith", "datadog"] {
            let (server, keys) = fake_api(kind, &all).await;
            let store = tmp.path().join(format!("{kind}-{level:?}.db"));
            let engine = engine(&store, level);
            let checked = engine
                .check_api_source(&ApiSource {
                    kind: kind.into(),
                    name: String::new(),
                    base_url: server.uri(),
                    keys: keys.clone(),
                    consent: true,
                })
                .await
                .unwrap_or_else(|e| panic!("{kind}: {e:?}"));
            let source = engine.insert_api_source(&checked, None).expect("insert");
            let pulling = engine
                .start_pull(&source.id)
                .expect("start")
                .expect("not pulling");
            let pulled = engine.pull_api_source(&pulling, &keys, |_| {}).await;
            engine
                .finish_pull(&pulling, pulled.as_ref().err().map(|e| e.code()))
                .expect("finish");
            pulled.unwrap_or_else(|e| panic!("{kind}: {e:?}"));
            drop(engine);
            assert_stored_clean(&store, &all, &format!("{kind} at {level:?}"));
        }
    }
}

#[test]
fn every_named_provider_key_is_among_the_samples() {
    let names: Vec<String> = samples::provider_keys()
        .into_iter()
        .map(|s| s.rule)
        .collect();
    for want in [
        "langsmith-personal",
        "langsmith-service",
        "huggingface",
        "stripe-live",
        "stripe-restricted",
        "groq",
        "xai",
        "replicate",
        "gitlab",
        "npm",
        "sendgrid",
        "azure-storage",
        "langfuse-public",
    ] {
        assert!(
            names.contains(&format!("kit:key-{want}")),
            "{want} in {names:?}"
        );
    }
}
