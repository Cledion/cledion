//! Every rule's synthetic secret through every path that freezes, shows or sends text: `freeze`
//! and `outbox` over a store an earlier version filled unredacted, `scan --understand` and
//! `card draft` against a fake model server on localhost that records what it receives and
//! answers with the secrets back. No secret reaches a file, a request, a draft or the store; and
//! `outbox` counts a key left in a case, never the tool's own ids beside it.
//!
//! Every secret is built at run time (`cledion-redact`'s `tests/support/samples.rs`).

#[path = "../../cledion-redact/tests/support/samples.rs"]
mod samples;
mod support;

use std::path::{Path, PathBuf};

use cledion_traces::TraceRow;
use samples::Sample;
use serde_json::{json, Value};
use support::{every_path, fill_card, off, open_engine, path_source, Audit, WINDOW_END};

const NAME: &str = "Privacy audit";
const PROCESS: &str = "prompt:privacy-check";

fn key() -> String {
    "5c".repeat(32)
}

/// Every text in `v`, keys and values, one a line.
fn strings(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Array(items) => items.iter().for_each(|i| strings(i, out)),
        Value::Object(map) => map.iter().for_each(|(k, v)| {
            out.push_str(k);
            out.push('\n');
            strings(v, out);
        }),
        _ => {}
    }
}

/// `text` as it is, and every JSON document in it (the whole, or each line) read as its texts.
fn readable(text: &str) -> String {
    let mut out = text.to_string();
    out.push('\n');
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        strings(&v, &mut out);
    } else {
        for line in text.lines() {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                strings(&v, &mut out);
            }
        }
    }
    out
}

/// The rules among `all` whose secret `text` holds.
fn leaked<'a>(all: &'a [Sample], text: &str) -> Vec<&'a str> {
    let text = readable(text);
    all.iter()
        .filter(|s| text.contains(&s.secret))
        .map(|s| s.rule.as_str())
        .collect()
}

fn assert_clean(all: &[Sample], what: &str, text: &str) {
    let found = leaked(all, text);
    assert!(
        found.is_empty(),
        "{what} holds the secret of {} rules: {found:?}",
        found.len()
    );
}

/// Every file in the audit folder but the encrypted store holds no secret.
fn assert_folder_clean(all: &[Sample], audit: &Audit) {
    for p in every_path(&audit.dir) {
        let is_file = std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file());
        let name = p.file_name().unwrap().to_string_lossy();
        if !is_file || name.starts_with("store.db") {
            continue;
        }
        let text = String::from_utf8_lossy(&std::fs::read(&p).unwrap()).into_owned();
        assert_clean(all, &p.display().to_string(), &text);
    }
}

fn init(dir: &Path, level: &str) -> Audit {
    let audit = Audit::with_key(dir, &key());
    audit.ok(&[
        "init",
        "--name",
        NAME,
        "--window-end",
        WINDOW_END,
        "--privacy",
        level,
    ]);
    audit
}

/// An OTel export of one plain call of the process, so a read stores its source.
fn seed_export(dir: &Path) -> PathBuf {
    let attr = |k: &str, v: Value| json!({"key": k, "value": v});
    let input = json!([{"role": "user", "parts": [{"type": "text", "content": "Sort this."}]}]);
    let doc = json!({"resourceSpans": [{
        "resource": {"attributes": [attr("service.name", json!({"stringValue": "desk"}))]},
        "scopeSpans": [{"scope": {"name": "test"}, "spans": [{
            "traceId": format!("{:032x}", 0x4000),
            "spanId": format!("{:016x}", 0x4000),
            "name": "chat gpt-5.6-luna",
            "kind": 3,
            "startTimeUnixNano": "1795165200000000000",
            "endTimeUnixNano": "1795165200900000000",
            "attributes": [
                attr("gen_ai.operation.name", json!({"stringValue": "chat"})),
                attr("gen_ai.provider.name", json!({"stringValue": "openai"})),
                attr("gen_ai.request.model", json!({"stringValue": "gpt-5.6-luna"})),
                attr("gen_ai.prompt.name", json!({"stringValue": "privacy-check"})),
                attr("gen_ai.input.messages", json!({"stringValue": input.to_string()})),
            ],
            "status": {"code": 1}
        }]}]
    }]});
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join("seed.json");
    std::fs::write(&path, doc.to_string()).unwrap();
    path
}

const WORDS: &[&str] = &[
    "parcel", "copper", "flange", "gasket", "bracket", "valve", "sensor", "cable", "spring",
    "hinge", "bearing", "rotor", "filter", "nozzle", "clamp", "washer", "bolt", "panel", "relay",
    "socket", "switch", "lever", "pulley", "chain", "gear", "shaft", "seal", "tube", "frame",
];

/// 24 words drawn from `seed`, so no two calls' texts are near each other.
fn filler(seed: u64) -> String {
    let mut x = seed.wrapping_mul(6_364_136_223_846_793_005) ^ 0x9e37_79b9;
    (0..24)
        .map(|_| {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            WORDS[((x >> 33) % WORDS.len() as u64) as usize]
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A call of `process` as an earlier version stored it: its texts as they were sent.
fn raw_row(
    process: &str,
    n: usize,
    system: Option<String>,
    input: String,
    output: String,
) -> TraceRow {
    TraceRow {
        external_trace_id: format!("{:032x}", 0x5000 + n),
        external_span_id: format!("{process}-{n}"),
        process_key: Some(process.into()),
        prompt_name: Some(process.trim_start_matches("prompt:").into()),
        prompt_version: Some("1".into()),
        span_name: None,
        provider: Some("openai".into()),
        model: Some("gpt-5.6-luna".into()),
        system_text: system,
        input_json: Some(input),
        tools_json: None,
        output_json: Some(output),
        tokens_in: Some(500),
        cache_read_tokens: None,
        cache_write_tokens: None,
        tokens_out: Some(40),
        cost_usd: None,
        latency_ms: Some(700),
        is_error: false,
        split_group: None,
        user_group: None,
        session_group: None,
        redaction_count: 0,
        started_at: format!(
            "2026-11-2{}T{:02}:{:02}:00Z",
            1 + n / 600,
            8 + (n / 60) % 10,
            n % 60
        ),
    }
}

/// Stores `rows` in the audit's first source, as a read before this version would have left
/// them: unredacted.
fn store_raw(audit: &Audit, rows: &[TraceRow]) {
    let key = key();
    let engine = open_engine(audit, &key, NAME);
    let source = engine.trace_sources().unwrap()[0].id.clone();
    engine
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
}

/// A read audit folder whose store holds the seed call.
fn read_audit(tmp: &Path, level: &str) -> Audit {
    let audit = init(&tmp.join("audit"), level);
    audit.append_config(&path_source(
        "otel",
        &seed_export(&tmp.join("seed")),
        Some("seed"),
    ));
    audit.ok(&off(&["read"]));
    audit
}

#[test]
fn a_frozen_set_and_the_outbox_hold_no_secret_a_store_from_before_kept() {
    let all = samples::all_samples();
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path(), "standard");
    let rows: Vec<TraceRow> = (0..all.len().max(320))
        .map(|n| {
            let s = &all[n % all.len()];
            let input = json!({"messages": [
                {"role": "system", "content": format!("Sort it. Note: {}", s.text)},
                {"role": "user", "content": format!("Order {n}: {} r{n}: {}", filler(n as u64), s.text)}
            ]});
            let output = json!({"category": format!("type {} r{n}: {}", n % 5, s.text)});
            raw_row(PROCESS, n, None, input.to_string(), output.to_string())
        })
        .collect();
    store_raw(&audit, &rows);

    let blank = audit.ok(&off(&["card", "draft", "--process", PROCESS, "--template"]));
    let filled = fill_card(&audit, blank["file"].as_str().unwrap(), "json");
    audit.ok(&off(&[
        "card",
        "confirm",
        "--process",
        PROCESS,
        "--file",
        filled.to_str().unwrap(),
    ]));
    let frozen = audit.ok(&off(&["freeze", "--process", PROCESS]));
    assert!(frozen["cases"].as_u64().unwrap() >= 300, "{frozen}");
    let folder = audit.path(frozen["folder"].as_str().unwrap());
    let cases = std::fs::read_to_string(folder.join("cases.jsonl")).unwrap();
    for n in [0, all.len() / 2, all.len() - 1] {
        assert!(cases.contains(&format!("r{n}:")), "call {n} is in the set");
    }
    for p in every_path(&folder) {
        if p.is_file() {
            let text = std::fs::read_to_string(&p).unwrap();
            assert_clean(&all, &p.display().to_string(), &text);
        }
    }

    let outbox = audit.run(&off(&["outbox"]));
    assert_eq!(outbox.exit, 0, "{}", outbox.json);
    assert_clean(&all, "the outbox's result", &outbox.json.to_string());
    let printed = audit.printed(&off(&["outbox"]));
    assert_clean(&all, "the outbox's printed lines", &printed);
    assert_folder_clean(&all, &audit);
}

/// One case of a frozen set, as `freeze` writes it: the tool's own case id (a ULID), group, time and
/// source trace and span ids, and `content` in the user's message.
fn case_line(rng: &mut samples::Seeded, n: usize, process: &str, content: &str) -> String {
    const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let ulid: String = "01M9GN"
        .chars()
        .chain((0..20).map(|_| CROCKFORD[rng.below(CROCKFORD.len())] as char))
        .collect();
    json!({
        "id": ulid,
        "process": process,
        "group": format!("g{:04}", n + 1),
        "started_at": format!("2026-11-2{}T10:{:02}:00Z", 1 + n % 8, n % 60),
        "input": {"messages": [
            {"role": "system", "content": "Sort each ticket. Never print an api_key or a token."},
            {"role": "user", "content": format!("Ticket {n}: {content}")}
        ], "tools": null},
        "reference": {"output": {"category": format!("type {}", n % 5)},
            "origin": "provider_output", "provider": "openai", "model": "gpt-5.6-terra",
            "prompt_version": null, "tokens_in": 300, "tokens_out": 40, "latency_ms": 900},
        "slices": {},
        "source": {"kind": "otel", "trace_id": samples::random_hex(rng, 32),
            "span_id": samples::random_hex(rng, 16)},
    })
    .to_string()
}

/// Writes `lines` as a set's `cases.jsonl` under `testsets/`, where `outbox` looks.
fn write_set(audit: &Audit, name: &str, lines: &[String]) {
    let folder = audit.path(&format!("testsets/{name}/{name}-test-set-v1"));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("cases.jsonl"), lines.join("\n") + "\n").unwrap();
}

#[test]
fn the_outbox_counts_no_id_of_the_tools_own_and_still_counts_a_key_in_a_case() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = init(&tmp.path().join("audit"), "strict");
    let mut rng = samples::Seeded(0x0b0c_5e75_0013);
    // A set frozen from calls whose texts held keys, masked: a key word on every line, and the
    // tool's own random-looking ids after it.
    let clean: Vec<String> = (0..40)
        .map(|n| {
            case_line(
                &mut rng,
                n,
                "name:token-usage-report",
                "api_key: [API_KEY] and the token [TOKEN], stripe_key: [API_KEY] |",
            )
        })
        .collect();
    write_set(&audit, "token-usage", &clean);
    let out = audit.ok(&off(&["outbox"]));
    let found = &out["files"][0]["found"];
    assert_eq!(out["files"][0]["cases"], 40, "{out}");
    assert_eq!(found["secrets"], 0, "the tool's own ids are no keys: {out}");
    assert!(out["warnings"].as_array().unwrap().is_empty(), "{out}");

    // A key left in a case's content still counts: one by its shape, one after a key word.
    let stripe = format!("sk_live_{}", samples::random_value(&mut rng, 24));
    let labelled = samples::random_value(&mut rng, 32);
    let mut planted = clean.clone();
    planted.push(case_line(
        &mut rng,
        40,
        "name:token-usage-report",
        &format!("the new key is {stripe}"),
    ));
    planted.push(case_line(
        &mut rng,
        41,
        "name:token-usage-report",
        &format!("api_key: {labelled}"),
    ));
    write_set(&audit, "token-usage", &planted);
    let out = audit.ok(&off(&["outbox"]));
    let found = &out["files"][0]["found"];
    assert_eq!(found["secrets"], 2, "{out}");
    assert_eq!(found["secret_kinds"], json!({"api_key": 2}), "{out}");
    assert_eq!(out["warnings"].as_array().unwrap().len(), 1, "{out}");
    let shown = out.to_string();
    assert!(
        !shown.contains(&stripe) && !shown.contains(&labelled),
        "{out}"
    );
}

/// The texts of every request the fake server received, decoded.
async fn received(server: &wiremock::MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| readable(&String::from_utf8_lossy(&r.body)))
        .collect()
}

/// A model server on localhost that answers every request with `content`.
async fn model_server(content: &Value) -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let reply = json!({
        "id": "chatcmpl-1", "object": "chat.completion", "model": "local",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content.to_string(), "refusal": null}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 900, "completion_tokens": 120, "total_tokens": 1020}
    });
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(reply))
        .mount(&server)
        .await;
    server
}

/// Runs `args` off the runtime the model server answers on.
async fn run_off(audit: Audit, args: Vec<String>) -> (Audit, support::Ran) {
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let ran = audit.run(&refs);
        (audit, ran)
    })
    .await
    .unwrap()
}

/// The part of a sample's text around its secret, at most `max` characters when it can be.
fn around(s: &Sample, max: usize) -> String {
    let at = s.text.find(&s.secret).unwrap();
    let end = at + s.secret.len();
    let boundary = |mut i: usize, up: bool| {
        while !s.text.is_char_boundary(i) {
            if up {
                i += 1
            } else {
                i -= 1
            }
        }
        i
    };
    let from = boundary(at.saturating_sub(60), false);
    let to = boundary((end + 20).min(s.text.len()), true);
    for (a, b) in [(from, to), (from, end), (at, end)] {
        if s.text[a..b].chars().count() <= max || (a, b) == (at, end) {
            return s.text[a..b].to_string();
        }
    }
    unreachable!()
}

/// A card answer that repeats the samples in every field a draft keeps.
fn echoing_card(chunk: &[&Sample]) -> Value {
    let mut texts = chunk.iter().map(|s| around(s, 190));
    let mut next = || texts.next().unwrap_or_default();
    let task = next();
    let note = next();
    let rules: Vec<Value> = (0..8)
        .map(|_| json!({"text": next(), "evidence": ["s1"]}))
        .collect();
    let questions: Vec<Value> = (0..5).map(|_| json!(next())).collect();
    let mut fields = |from: usize| -> Vec<Value> {
        (from..from + 30)
            .map(|j| {
                json!({"name": format!("field_{j}"), "kind": "text", "required": true,
                    "description": next()})
            })
            .collect()
    };
    let input_fields = fields(0);
    let output_fields = fields(30);
    json!({"task": task, "input_kind": "text", "output_kind": "json",
        "input_fields": input_fields, "output_fields": output_fields, "rules": rules,
        "error_cost": "high", "error_cost_note": note, "labelers": "intake staff",
        "open_questions": questions})
}

/// How many processes the card test spreads the samples over: a draft reads 12 calls, and an
/// answer holds 75 texts.
const CARD_PROCESSES: usize = 5;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_card_draft_sends_and_keeps_no_secret_of_any_rule() {
    let all = samples::all_samples();
    assert!(all.len() <= CARD_PROCESSES * 72, "{} samples", all.len());
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = read_audit(tmp.path(), "standard");
    // Each process: 12 calls, each with two samples in its instructions, input and answer.
    let mut rows = Vec::new();
    let shares: Vec<Vec<(usize, &Sample)>> = (0..CARD_PROCESSES)
        .map(|k| {
            all.iter()
                .enumerate()
                .filter(|(n, _)| n % CARD_PROCESSES == k)
                .collect()
        })
        .collect();
    for (k, share) in shares.iter().enumerate() {
        let process = format!("prompt:card-check-{k}");
        for (j, calls) in share.chunks(6).enumerate() {
            let part = |range: std::ops::Range<usize>| -> String {
                calls
                    .get(range.start.min(calls.len())..range.end.min(calls.len()))
                    .unwrap_or(&[])
                    .iter()
                    .map(|(n, s)| format!("r{n}: {}", s.text))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            let input = json!({"messages": [{"role": "user", "content": part(2..4)}]});
            let output = json!({"answer": part(4..6)});
            rows.push(raw_row(
                &process,
                k * 100 + j,
                Some(format!("Instructions {j}.\n{}", part(0..2))),
                input.to_string(),
                output.to_string(),
            ));
        }
        for j in share.chunks(6).count()..12 {
            rows.push(raw_row(
                &process,
                k * 100 + j,
                Some(format!("Instructions {j}.")),
                json!({"messages": [{"role": "user", "content": filler(j as u64)}]}).to_string(),
                json!({"answer": "done"}).to_string(),
            ));
        }
    }
    store_raw(&audit, &rows);

    for (k, share) in shares.iter().enumerate() {
        let process = format!("prompt:card-check-{k}");
        let chunk: Vec<&Sample> = share.iter().map(|(_, s)| *s).collect();
        let server = model_server(&echoing_card(&chunk)).await;
        let args: Vec<String> = [
            "card",
            "draft",
            "--process",
            &process,
            "--provider",
            "openai-compatible",
            "--base-url",
            &server.uri(),
            "--model",
            "local",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // The first run is the preview and sends nothing; the person's yes sends that plan.
        let (back, preview) = run_off(audit, args.clone()).await;
        assert_eq!(preview.code(), "yes_required", "{}", preview.json);
        assert_clean(
            &all,
            &format!("the preview for {process}"),
            &preview.json.to_string(),
        );
        assert!(received(&server).await.is_empty(), "sent before the yes");
        let approved = plan_hash(preview.json["lines"][0].as_str().unwrap());
        let args = [
            args,
            vec!["--yes".to_string(), "--plan".to_string(), approved],
        ]
        .concat();
        let (back, ran) = run_off(back, args).await;
        audit = back;
        assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
        let sent = received(&server).await;
        assert_eq!(sent.len(), 1);
        for (n, _) in share {
            assert!(sent[0].contains(&format!("r{n}:")), "call {n} was sent");
        }
        assert_clean(&all, &format!("the request for {process}"), &sent[0]);
        assert_clean(
            &all,
            &format!("the draft of {process}"),
            &ran.json.to_string(),
        );
        let file = audit.path(ran.result()["file"].as_str().unwrap());
        assert_clean(
            &all,
            &file.display().to_string(),
            &std::fs::read_to_string(&file).unwrap(),
        );
        let shown = audit.ok(&off(&["card", "show", "--process", &process]));
        assert_clean(
            &all,
            &format!("the stored card of {process}"),
            &shown.to_string(),
        );
    }
    assert_folder_clean(&all, &audit);
}

/// A repository whose functions each hold a few samples, as comments and as literals, beside a
/// model call: what `--understand` reads.
fn leaky_repo(tmp: &Path, all: &[Sample]) -> PathBuf {
    let root = tmp.join("repo");
    std::fs::create_dir_all(root.join("app")).unwrap();
    for (k, chunk) in all.chunks(10).enumerate() {
        let mut code =
            String::from("from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\n");
        code.push_str(&format!("def check_{k}(text):\n"));
        for (i, s) in chunk.iter().enumerate() {
            let n = k * 10 + i;
            code.push_str(&format!(
                "    # r{n}: {}\n",
                s.text.replace('\n', "\n    # ")
            ));
            if !s.text.contains(['"', '\\', '\n']) {
                code.push_str(&format!("    v{i} = \"{}\"\n", s.text));
            }
        }
        code.push_str(
            "    return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \"user\", \"content\": text}])\n",
        );
        std::fs::write(root.join(format!("app/check_{k}.py")), code).unwrap();
    }
    root
}

/// The plan's hash a preview's reason gives after `--plan`.
fn plan_hash(reason: &str) -> String {
    let at = reason
        .find("--plan ")
        .unwrap_or_else(|| panic!("the preview names no plan's hash: {reason}"))
        + "--plan ".len();
    reason[at..]
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn understand_sends_no_secret_of_any_rule_and_shows_none() {
    let all = samples::all_samples();
    let reading = json!({
        "purpose": "Checks a planted message.", "task": "classify", "inputs": ["user_text"],
        "feeds": ["code_branch"], "wrong_answer_cost": "low",
        "wrong_answer_why": "A wrong label is fixed by hand.", "problems": [],
        "confidence": "medium"
    });
    let server = model_server(&reading).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = leaky_repo(tmp.path(), &all);
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Scan audit", "--privacy", "standard"]);
    let mut args: Vec<String> = [
        "scan",
        root.to_str().unwrap(),
        "--understand",
        "--provider",
        "openai-compatible",
        "--base-url",
        &server.uri(),
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (audit, preview) = run_off(audit, args.clone()).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    assert_clean(&all, "the preview", &preview.json.to_string());
    let approved = plan_hash(preview.json["lines"][0].as_str().unwrap());
    args.extend(["--yes".to_string(), "--plan".to_string(), approved]);
    let (audit, ran) = run_off(audit, args).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    assert_clean(&all, "the scan's result", &ran.json.to_string());
    let sent = received(&server).await.join("\n");
    for n in [0, all.len() / 2, all.len() - 1] {
        assert!(sent.contains(&format!("r{n}:")), "call {n}'s code was sent");
    }
    assert_clean(&all, "the requests", &sent);
    assert_folder_clean(&all, &audit);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_preview_writes_the_requests_as_sent_and_the_plan_is_their_hash() {
    use sha2::Digest as _;

    let all = samples::all_samples();
    let reading = json!({
        "purpose": "Checks a planted message.", "task": "classify", "inputs": ["user_text"],
        "feeds": ["code_branch"], "wrong_answer_cost": "low",
        "wrong_answer_why": "A wrong label is fixed by hand.", "problems": [],
        "confidence": "medium"
    });
    let server = model_server(&reading).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = leaky_repo(tmp.path(), &all[..30]);
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Scan audit", "--privacy", "standard"]);
    let mut args: Vec<String> = [
        "scan",
        root.to_str().unwrap(),
        "--understand",
        "--provider",
        "openai-compatible",
        "--base-url",
        &server.uri(),
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (audit, preview) = run_off(audit, args.clone()).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    let reason = preview.json["lines"][0].as_str().unwrap();
    let rel = "scan/repo.plan.txt";
    assert!(reason.contains(rel), "the preview names the file: {reason}");
    let file = std::fs::read(audit.path(rel)).unwrap();
    let hash = plan_hash(reason);
    assert_eq!(hex::encode(sha2::Sha256::digest(&file)), hash);
    let written = String::from_utf8(file).unwrap();
    assert_clean(&all, rel, &written);

    args.extend(["--yes".to_string(), "--plan".to_string(), hash]);
    let (audit, ran) = run_off(audit, args).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    let received = server.received_requests().await.unwrap();
    assert!(!received.is_empty());
    for r in &received {
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        for m in body["messages"].as_array().unwrap() {
            let content = m["content"].as_str().unwrap();
            assert!(
                written.contains(content),
                "a text was sent that the plan file does not hold:\n{content}"
            );
        }
    }
    let closed = audit.ok(&["close", "--yes"]);
    assert_eq!(closed["left_in_place"], 0, "{closed}");
    assert!(!audit.path(rel).exists());
}

#[test]
fn a_frozen_set_holds_no_secret_in_its_model_provider_prompt_version_or_process_key() {
    let keys = samples::provider_keys();
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path(), "standard");
    let mut rows: Vec<TraceRow> = (0..320)
        .map(|n| {
            let s = &keys[n % keys.len()];
            let input = json!({"messages": [
                {"role": "user", "content": format!("Order {n}: {}", filler(n as u64))}
            ]});
            let output = json!({"category": format!("type {}", n % 5)});
            let mut row = raw_row(PROCESS, n, None, input.to_string(), output.to_string());
            row.prompt_version = Some(format!("v3 {}", s.text));
            row.model = Some(format!("gpt-5.6-luna {}", s.text));
            row.provider = Some(format!("openai {}", s.text));
            row
        })
        .collect();
    // a process whose key an earlier version stored with a secret in it
    let secret_key = format!("prompt:triage {}", keys[0].text);
    rows.push(raw_row(
        &secret_key,
        900,
        None,
        json!({"messages": [{"role": "user", "content": "Sort this."}]}).to_string(),
        json!({"category": "type 1"}).to_string(),
    ));
    store_raw(&audit, &rows);

    let blank = audit.ok(&off(&["card", "draft", "--process", PROCESS, "--template"]));
    let filled = fill_card(&audit, blank["file"].as_str().unwrap(), "json");
    audit.ok(&off(&[
        "card",
        "confirm",
        "--process",
        PROCESS,
        "--file",
        filled.to_str().unwrap(),
    ]));
    let frozen = audit.ok(&off(&["freeze", "--process", PROCESS]));
    let folder = audit.path(frozen["folder"].as_str().unwrap());
    for p in every_path(&folder) {
        if p.is_file() {
            assert_clean(
                &keys,
                &p.display().to_string(),
                &std::fs::read_to_string(&p).unwrap(),
            );
        }
    }
    // the person names the key on the command line; nothing is written with it
    audit.refused(
        &off(&["freeze", "--process", &secret_key]),
        1,
        "process_key_secret",
    );
    assert_folder_clean(&keys, &audit);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn understand_cleans_the_models_answer_before_it_is_kept() {
    let keys = samples::provider_keys();
    let stripe = keys
        .iter()
        .find(|s| s.rule == "kit:key-stripe-live")
        .unwrap();
    let reading = json!({
        "purpose": format!("Sorts a message; {}", stripe.text), "task": "classify",
        "inputs": ["user_text"], "feeds": ["code_branch"], "wrong_answer_cost": "low",
        "wrong_answer_why": format!("A wrong label is fixed by hand; {}", stripe.text),
        "problems": [], "confidence": "medium"
    });
    let server = model_server(&reading).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = leaky_repo(tmp.path(), &samples::all_samples()[..10]);
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Scan audit", "--privacy", "standard"]);
    let mut args: Vec<String> = [
        "scan",
        root.to_str().unwrap(),
        "--understand",
        "--provider",
        "openai-compatible",
        "--base-url",
        &server.uri(),
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (audit, preview) = run_off(audit, args.clone()).await;
    let approved = plan_hash(preview.json["lines"][0].as_str().unwrap());
    args.extend(["--yes".to_string(), "--plan".to_string(), approved]);
    let (audit, ran) = run_off(audit, args).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    assert!(
        ran.json.to_string().contains("Sorts a message"),
        "the reading is kept: {}",
        ran.json
    );
    assert_clean(&keys, "the scan's result", &ran.json.to_string());
    assert_folder_clean(&keys, &audit);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn understand_cleans_the_reading_at_the_audits_level() {
    let email = ["ops.lead", "@", "example-corp.test"].concat();
    let reading = json!({
        "purpose": format!("Sorts a message for {email}"), "task": "classify",
        "inputs": ["user_text"], "feeds": ["code_branch"], "wrong_answer_cost": "low",
        "wrong_answer_why": format!("A wrong label is fixed by hand by {email}"),
        "problems": [], "confidence": "medium"
    });
    let server = model_server(&reading).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = leaky_repo(tmp.path(), &samples::all_samples()[..2]);
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.ok(&["init", "--name", "Scan audit", "--privacy", "strict"]);
    let mut args: Vec<String> = [
        "scan",
        root.to_str().unwrap(),
        "--understand",
        "--provider",
        "openai-compatible",
        "--base-url",
        &server.uri(),
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (audit, preview) = run_off(audit, args.clone()).await;
    let approved = plan_hash(preview.json["lines"][0].as_str().unwrap());
    args.extend(["--yes".to_string(), "--plan".to_string(), approved]);
    let (_audit, ran) = run_off(audit, args).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    let result = ran.json.to_string();
    assert!(result.contains("Sorts a message for"), "{result}");
    assert!(
        !result.contains(&email),
        "strict keeps no email address: {result}"
    );
}

/// A card as a model drafts it, of the card's shape.
fn drafted_card() -> Value {
    json!({"task": "Sorts orders by type.", "input_kind": "text", "output_kind": "label",
        "input_fields": [], "output_fields": [{"name": "category", "kind": "choice",
        "required": true, "description": "The order's type."}], "rules": [],
        "error_cost": "low", "error_cost_note": "A wrong type is fixed by hand.",
        "labelers": "intake staff", "open_questions": []})
}

/// What `card draft`'s plan states, word for word, that the one more request sent when the answer
/// cannot be read adds to the end of its user text.
const CARD_REPAIR: &str = "\n\nYour previous answer could not be read as JSON that matches the \
                           schema. Answer again with only JSON that matches the schema.";

/// The options lines `card draft`'s plan holds without `--replace`: that, and the one more
/// request it may send, with the sentence that request adds.
fn card_plan_options() -> Vec<String> {
    vec![
        "replace: no".to_string(),
        format!(
            "repair: if the answer is not JSON that matches the schema, request 1 is sent once \
             more, the same, with this at the end of its user text: {CARD_REPAIR:?}"
        ),
    ]
}

/// A model server on localhost that answers the first request with the text `first` and every
/// later one with `then`.
async fn model_server_then(first: &str, then: &Value) -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let reply = |content: String| {
        json!({
            "id": "chatcmpl-1", "object": "chat.completion", "model": "local",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": content, "refusal": null}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 900, "completion_tokens": 120, "total_tokens": 1020}
        })
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(reply(first.to_string())))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(reply(then.to_string())))
        .with_priority(2)
        .mount(&server)
        .await;
    server
}

/// The model's first answer is no JSON: `card draft` sends one more request, and that request is
/// the plan's, byte for byte, with the sentence the plan states added to its user text; the plan
/// file the yes is bound to states both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn card_draft_states_its_repair_request_in_the_plan_and_sends_it_word_for_word() {
    use sha2::Digest as _;

    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path(), "standard");
    let process = "prompt:repair-check";
    let rows: Vec<TraceRow> = (0..6)
        .map(|n| {
            let input = json!({"messages": [
                {"role": "user", "content": format!("Order {n}: {}", filler(n as u64))}
            ]});
            let output = json!({"answer": format!("type {}", n % 3)});
            let mut row = raw_row(
                process,
                n,
                Some(format!("Instructions {n}.")),
                input.to_string(),
                output.to_string(),
            );
            row.model = Some("gpt-5.6-luna".into());
            row
        })
        .collect();
    store_raw(&audit, &rows);
    let server = model_server_then("This is not JSON.", &drafted_card()).await;
    let mut args: Vec<String> = [
        "card",
        "draft",
        "--process",
        process,
        "--provider",
        "openai-compatible",
        "--base-url",
        &server.uri(),
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    let (audit, preview) = run_off(audit, args.clone()).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    let reason = preview.json["lines"][0].as_str().unwrap();
    let rel = plan_file_named(reason);
    let approved = plan_hash(reason);
    let file = std::fs::read(audit.path(&rel)).unwrap();
    assert_eq!(hex::encode(sha2::Sha256::digest(&file)), approved);
    let file = String::from_utf8(file).unwrap();

    args.extend(["--yes".to_string(), "--plan".to_string(), approved]);
    let (_audit, ran) = run_off(audit, args).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        2,
        "the answer was no JSON: one more request"
    );
    let first: Value = serde_json::from_slice(&requests[0].body).unwrap();
    let second: Value = serde_json::from_slice(&requests[1].body).unwrap();
    // the plan is the first request, and states the sentence the second adds
    assert_eq!(
        card_plan_of(&first, &server.uri(), process, &card_plan_options()),
        file
    );
    // the second is the plan's request, its user text followed by the stated sentence
    let user = first["messages"][1]["content"].as_str().unwrap();
    let mut planned = first.clone();
    planned["messages"][1]["content"] = json!(format!("{user}{CARD_REPAIR}"));
    assert_eq!(second, planned, "the second request is not the plan's");
}

/// The plan text `card draft` writes for its one openai-compatible request to `base_url`, rebuilt
/// from the body the server received, its `options` lines as given: what the plan file must
/// hold, byte for byte, for the request to be the one the person approved.
fn card_plan_of(body: &Value, base_url: &str, process: &str, options: &[String]) -> String {
    let messages = body["messages"].as_array().expect("messages");
    let text = |role: &str| {
        messages
            .iter()
            .find(|m| m["role"] == role)
            .and_then(|m| m["content"].as_str())
            .unwrap_or_else(|| panic!("no {role} message: {body}"))
            .to_string()
    };
    let format = &body["response_format"]["json_schema"];
    let mut out = format!(
        "The requests card draft sends for this plan, each exactly as it is sent.\n\
         provider: open_ai_compatible\nmodel: {}\nbase url: {base_url}\n\
         key from: (no key is sent)\n",
        body["model"].as_str().expect("a model")
    );
    for option in options {
        out.push_str(&format!("{option}\n"));
    }
    out.push_str(&format!(
        "requests: 1\n\n=== request 1 of 1: process {process} ===\nmax tokens: {}\n\
         temperature: {}\n",
        body["max_tokens"], body["temperature"]
    ));
    for (what, t) in [
        ("system".to_string(), text("system")),
        ("user".to_string(), text("user")),
        (
            format!("schema {}", format["name"].as_str().expect("a schema name")),
            serde_json::to_string_pretty(&format["schema"]).unwrap(),
        ),
    ] {
        out.push_str(&format!("--- {what}, {} bytes ---\n{t}\n", t.len()));
    }
    out
}

/// The plan file a preview's reason names.
fn plan_file_named(reason: &str) -> String {
    reason
        .split_whitespace()
        .map(|w| w.trim_end_matches([':', ',', ';']))
        .find(|w| w.ends_with(".plan.txt"))
        .unwrap_or_else(|| panic!("the preview names no plan file: {reason}"))
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn card_draft_writes_what_it_sends_to_its_plan_file_and_a_changed_sample_sends_nothing() {
    use sha2::Digest as _;

    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path(), "standard");
    let process = "prompt:plan-check";
    let row = |n: usize, model: &str| {
        let input = json!({"messages": [
            {"role": "user", "content": format!("Order {n}: {}", filler(n as u64))}
        ]});
        let output = json!({"answer": format!("type {}", n % 3)});
        let mut row = raw_row(
            process,
            n,
            Some(format!("Instructions {n}.")),
            input.to_string(),
            output.to_string(),
        );
        row.model = Some(model.into());
        row
    };
    // Six calls: fewer than a draft reads, so each is in its sample.
    store_raw(
        &audit,
        &(0..6).map(|n| row(n, "gpt-5.6-luna")).collect::<Vec<_>>(),
    );
    let server = model_server(&drafted_card()).await;
    let args: Vec<String> = [
        "card",
        "draft",
        "--process",
        process,
        "--provider",
        "openai-compatible",
        "--base-url",
        &server.uri(),
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let yes = |hash: &str| {
        let mut out = args.clone();
        out.extend(["--yes".to_string(), "--plan".to_string(), hash.to_string()]);
        out
    };
    let sha = |bytes: &[u8]| hex::encode(sha2::Sha256::digest(bytes));

    // The preview names the plan file, whose SHA-256 is the plan's hash; nothing is sent.
    let (audit, preview) = run_off(audit, args.clone()).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    let reason = preview.json["lines"][0].as_str().unwrap();
    let rel = plan_file_named(reason);
    assert!(rel.starts_with("drafts/"), "{reason}");
    let approved = plan_hash(reason);
    assert_eq!(sha(&std::fs::read(audit.path(&rel)).unwrap()), approved);
    assert!(received(&server).await.is_empty(), "sent before the yes");

    // A sample changes after the person's yes: the plan is another one, and nothing is sent.
    store_raw(&audit, &[row(6, "gpt-5.6-terra")]);
    let (audit, changed) = run_off(audit, yes(&approved)).await;
    assert_eq!(
        (changed.exit, changed.code()),
        (1, "plan_changed"),
        "{}",
        changed.json
    );
    assert!(
        received(&server).await.is_empty(),
        "sent after a sample changed"
    );
    let again = plan_hash(changed.json["lines"][0].as_str().unwrap());
    assert_ne!(again, approved);
    let file = std::fs::read(audit.path(&rel)).unwrap();
    assert_eq!(
        sha(&file),
        again,
        "the file holds the plan the new preview shows"
    );
    let written = String::from_utf8(file).unwrap();
    assert!(
        written.contains("Order 6:"),
        "the new sample is in the file"
    );

    // The yes to that plan sends exactly what the file holds: the plan rebuilt from the request
    // the server received is the file, byte for byte.
    let (audit, ran) = run_off(audit, yes(&again)).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let body: Value = serde_json::from_slice(&requests[0].body).unwrap();
    let sent = card_plan_of(&body, &server.uri(), process, &card_plan_options());
    assert_eq!(
        sent,
        std::fs::read_to_string(audit.path(&rel)).unwrap(),
        "the request sent is not the plan file's"
    );
    assert_eq!(sent, written);
    assert_eq!(ran.result()["plan"], again.as_str());
    // close removes the plan file with the draft
    let closed = audit.ok(&["close", "--yes"]);
    assert_eq!(closed["left_in_place"], 0, "{closed}");
    assert!(!audit.path(&rel).exists());
}
