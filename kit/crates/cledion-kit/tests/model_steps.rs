//! The steps that call a model, `scan --understand` and `card draft`, against fake model servers
//! on localhost: the providers, addresses, keys and models; the checks before the yes; the time
//! limit; the exit codes and the messages. No request leaves this computer.

mod support;

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use support::{file_source, off, Audit, WINDOW_END};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A repository with two processes, one per file: `app/one.py::one` and `app/two.py::two`.
fn two_processes(tmp: &Path) -> PathBuf {
    let root = tmp.join("repo");
    std::fs::create_dir_all(root.join("app")).unwrap();
    for name in ["one", "two"] {
        std::fs::write(
            root.join(format!("app/{name}.py")),
            format!(
                "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef {name}(text):\n    return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{{\"role\": \"user\", \"content\": text}}])\n"
            ),
        )
        .unwrap();
    }
    root
}

fn scan_audit(tmp: &Path) -> Audit {
    let audit = Audit::new(&tmp.join("audit"));
    audit.ok(&["init", "--name", "Model steps", "--privacy", "standard"]);
    audit
}

/// A reading of a process that matches the scan's schema.
fn reading() -> Value {
    json!({
        "purpose": "Sorts a planted message.",
        "task": "classify",
        "inputs": ["user_text"],
        "feeds": ["code_branch"],
        "wrong_answer_cost": "low",
        "wrong_answer_why": "A wrong label is fixed by hand.",
        "problems": [],
        "confidence": "medium"
    })
}

/// An OpenAI-compatible chat completion whose message is `content`: 111 tokens in, 22 out.
fn chat_reply(content: &str) -> Value {
    json!({
        "id": "chatcmpl-1", "object": "chat.completion", "model": "local",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content, "refusal": null}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 111, "completion_tokens": 22, "total_tokens": 133}
    })
}

fn read_ok() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(chat_reply(&reading().to_string()))
}

/// A 400, which is not retried: each process is asked once.
fn bad_request() -> ResponseTemplate {
    ResponseTemplate::new(400).set_body_json(
        json!({"error": {"type": "invalid_request_error", "message": "made up for the test"}}),
    )
}

/// `scan <root> --understand` with `openai-compatible` at `uri`, model `local`, and `extra`.
fn understand(root: &Path, uri: &str, extra: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = [
        "scan",
        root.to_str().unwrap(),
        "--understand",
        "--provider",
        "openai-compatible",
        "--base-url",
        uri,
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.extend(extra.iter().map(|s| s.to_string()));
    args
}

/// Runs `args` off the runtime the fake servers answer on.
async fn run_off(audit: Audit, args: Vec<String>) -> (Audit, support::Ran) {
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let ran = audit.run(&refs);
        (audit, ran)
    })
    .await
    .unwrap()
}

/// Runs `args` without `--json`, expecting success; what it printed.
async fn printed_off(audit: Audit, args: Vec<String>) -> (Audit, String) {
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let printed = audit.printed(&refs);
        (audit, printed)
    })
    .await
    .unwrap()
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

/// `args` with `--yes --plan <hash>`.
fn with_yes(args: &[String], hash: &str) -> Vec<String> {
    let mut out = args.to_vec();
    out.extend(["--yes".to_string(), "--plan".to_string(), hash.to_string()]);
    out
}

/// Runs `args`; when the run stops at a preview (`yes_required` with a plan's hash), runs it
/// again with `--yes --plan <hash>`, as a person's yes would. The preview, if one came, and the
/// last run.
async fn approved(audit: Audit, args: Vec<String>) -> (Audit, Option<support::Ran>, support::Ran) {
    let (audit, first) = run_off(audit, args.clone()).await;
    if first.code() != "yes_required" {
        return (audit, None, first);
    }
    let hash = plan_hash(first.json["lines"][0].as_str().unwrap());
    let (audit, ran) = run_off(audit, with_yes(&args, &hash)).await;
    (audit, Some(first), ran)
}

/// The codes of `result.warnings`.
fn warning_codes(result: &Value) -> Vec<&str> {
    result["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("no warnings in {result}"))
        .iter()
        .map(|w| w["code"].as_str().unwrap())
        .collect()
}

/// The message of the warning `code` in `result.warnings`.
fn warning<'a>(result: &'a Value, code: &str) -> &'a str {
    result["warnings"]
        .as_array()
        .and_then(|w| w.iter().find(|w| w["code"] == code))
        .and_then(|w| w["message"].as_str())
        .unwrap_or_else(|| panic!("no {code} in {}", result["warnings"]))
}

fn assert_says(text: &str, said: &[&str]) {
    for s in said {
        assert!(text.contains(s), "{s:?} is not in:\n{text}");
    }
}

/// Every read failed: the run refuses with the count and a code of its own, and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_whose_every_read_failed_refuses_with_the_count_and_writes_nothing() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(bad_request())
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let audit = scan_audit(tmp.path());

    let (audit, preview, ran) = approved(audit, understand(&root, &server.uri(), &[])).await;
    assert!(preview.is_some(), "no preview came first");
    assert_eq!(
        (ran.exit, ran.code()),
        (1, "model_reads_failed"),
        "{}",
        ran.json
    );
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert_says(reason, &["none of the 2 processes", "2 calls failed (http"]);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    assert!(
        !audit.path("scan/repo.json.sealed").exists(),
        "a scan file was written"
    );
}

/// Some reads failed: the run is done, and the JSON and the text count the reads and the failures.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_with_some_reads_failed_counts_them_in_the_json_and_the_text() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(body_string_contains("Process: code:app/two.py::two"))
        .respond_with(bad_request())
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(read_ok())
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let audit = scan_audit(tmp.path());

    let args = understand(&root, &server.uri(), &[]);
    let (audit, preview, ran) = approved(audit, args.clone()).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    let understanding = &ran.result()["understanding"];
    assert_eq!(understanding["processes_read"], 1, "{understanding}");
    assert_eq!(understanding["processes_sent"], 2, "{understanding}");
    assert_eq!(understanding["answers_invalid"], 0, "{understanding}");
    assert_eq!(understanding["calls_failed"], json!({"http": 1}));
    assert!(warning_codes(ran.result()).contains(&"model_reads_failed"));
    assert_says(
        warning(ran.result(), "model_reads_failed"),
        &["1 of 2 processes", "1 call failed (http)"],
    );

    // The text says it too.
    let hash = plan_hash(preview.unwrap().json["lines"][0].as_str().unwrap());
    let (_, printed) = printed_off(audit, with_yes(&args, &hash)).await;
    assert_says(&printed, &["1 of 2 processes", "1 call failed (http"]);
}

/// A key made up for the test, and one the fake server refuses.
const LOCAL_KEY: &str = "made-up-local-server-key-1";
const REFUSED_KEY: &str = "made-up-key-the-server-refuses";

/// A server that reads with [`LOCAL_KEY`] only, and answers 401 to any other key or none.
async fn keyed_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(wiremock::matchers::header(
            "authorization",
            format!("Bearer {LOCAL_KEY}").as_str(),
        ))
        .respond_with(read_ok())
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(401).set_body_json(
            json!({"error": {"type": "invalid_api_key", "message": "made up for the test"}}),
        ))
        .mount(&server)
        .await;
    server
}

/// The requests `server` got with `key`.
async fn sent_with(server: &MockServer, key: &str) -> usize {
    let bearer = format!("Bearer {key}");
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| {
            r.headers
                .get("authorization")
                .is_some_and(|v| v.as_bytes() == bearer.as_bytes())
        })
        .count()
}

/// `openai-compatible` sends `OPENAI_API_KEY` when it is set and `--key-env` names no other: a
/// company server that needs a key gets the one set the usual way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openai_compatible_sends_openai_api_key_when_it_is_set() {
    let server = keyed_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let mut audit = scan_audit(tmp.path());
    audit
        .env
        .push(("OPENAI_API_KEY".into(), LOCAL_KEY.to_string()));

    let (audit, preview, ran) = approved(audit, understand(&root, &server.uri(), &[])).await;
    let preview = preview.expect("a preview");
    assert_says(
        preview.json["lines"][0].as_str().unwrap(),
        &["with the key in OPENAI_API_KEY"],
    );
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    assert_eq!(ran.result()["understanding"]["processes_read"], 2);
    assert_eq!(sent_with(&server, LOCAL_KEY).await, 2);
    assert!(audit.path("scan/repo.json.sealed").is_file());
}

/// A key the server refuses stops the run at the first refusal: no more code goes to it, the run
/// refuses with `llm_auth` and exit 1, names the key's variable, and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_key_stops_the_run_with_llm_auth_and_writes_nothing() {
    let server = keyed_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let mut audit = scan_audit(tmp.path());
    audit
        .env
        .push(("SCAN_TEST_LOCAL_KEY".into(), REFUSED_KEY.to_string()));

    let args = understand(&root, &server.uri(), &["--key-env", "SCAN_TEST_LOCAL_KEY"]);
    let (audit, _, ran) = approved(audit, args).await;
    assert_eq!((ran.exit, ran.code()), (1, "llm_auth"), "{}", ran.json);
    assert_says(
        ran.json["lines"][0].as_str().unwrap(),
        &["refused the key", "SCAN_TEST_LOCAL_KEY", "--key-env"],
    );
    assert_eq!(
        sent_with(&server, REFUSED_KEY).await,
        1,
        "code went on to a server that had refused the key"
    );
    assert!(
        !audit.path("scan/repo.json.sealed").exists(),
        "a scan file was written"
    );
    assert!(!ran.json.to_string().contains(REFUSED_KEY));
    assert!(!ran.stderr.contains(REFUSED_KEY));
}

/// A server that answers every request with a reading, after `delay`.
async fn slow_server(delay: Duration) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(read_ok().set_delay(delay))
        .mount(&server)
        .await;
    server
}

/// A model that does not answer within `--model-timeout` is asked twice for each process, no
/// more; when it read none, the run refuses, says the limit and how to raise it, and writes
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_model_slower_than_the_time_limit_is_asked_twice_then_the_scan_says_to_raise_it() {
    let server = slow_server(Duration::from_secs(5)).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let audit = scan_audit(tmp.path());

    let args = understand(&root, &server.uri(), &["--model-timeout", "1"]);
    let (audit, _, ran) = approved(audit, args).await;
    assert_eq!(
        (ran.exit, ran.code()),
        (1, "model_reads_failed"),
        "{}",
        ran.json
    );
    assert_says(
        ran.json["lines"][0].as_str().unwrap(),
        &["did not answer within 1 s", "raise --model-timeout"],
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        4,
        "each of the 2 processes is asked twice"
    );
    assert!(
        !audit.path("scan/repo.json.sealed").exists(),
        "a scan file was written"
    );
}

/// The process `card draft` drafts in these tests, from the synthetic exports.
const DOCS: &str = "name:doc-type-classify";

/// An audit folder with the synthetic exports read.
fn read_audit(tmp: &Path) -> Audit {
    let audit = Audit::new(&tmp.join("audit"));
    audit.ok(&[
        "init",
        "--name",
        "Model steps",
        "--window-end",
        WINDOW_END,
        "--privacy",
        "strict",
    ]);
    for kind in ["otel", "bedrock", "vertex"] {
        audit.append_config(&file_source(kind, kind));
    }
    audit.ok(&off(&["read"]));
    audit
}

/// Whether a card file is in `drafts/`: the plan file a preview writes there is none.
fn card_written(audit: &Audit) -> bool {
    std::fs::read_dir(audit.path("drafts")).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|e| e.file_name().to_string_lossy().ends_with(".card.json"))
    })
}

/// `card draft --process <DOCS>` with `openai-compatible` at `uri`, model `local`, and `extra`.
fn draft(uri: &str, extra: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = [
        "card",
        "draft",
        "--process",
        DOCS,
        "--provider",
        "openai-compatible",
        "--base-url",
        uri,
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.extend(extra.iter().map(|s| s.to_string()));
    args
}

/// `card draft` keeps the same time limit: a model slower than it is asked twice, and the draft
/// refuses with `llm_timeout`, says the limit and how to raise it, and writes no card.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn card_draft_keeps_the_same_time_limit() {
    let server = slow_server(Duration::from_secs(5)).await;
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());

    let (audit, _, ran) = approved(audit, draft(&server.uri(), &["--model-timeout", "1"])).await;
    assert_eq!((ran.exit, ran.code()), (1, "llm_timeout"), "{}", ran.json);
    assert_says(
        ran.json["lines"][0].as_str().unwrap(),
        &["did not answer within 1 s", "raise --model-timeout"],
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    assert!(!card_written(&audit), "a card was written");
}

/// The limit is in whole seconds, from 1; `--help` gives each provider's default.
#[test]
fn the_time_limits_defaults_are_in_the_help_and_zero_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(tmp.path());
    for command in [&["scan"][..], &["card", "draft"][..]] {
        let help = audit.run(&[command, &["--help"]].concat());
        let text: Vec<&str> = help.json["lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l.as_str().unwrap())
            .collect();
        assert_says(&text.join("\n"), &["--model-timeout", "120", "600"]);
    }
    let root = tmp.path().to_str().unwrap();
    let zero = [
        "scan",
        root,
        "--understand",
        "--provider",
        "ollama",
        "--model-timeout",
        "0",
    ];
    audit.refused(&zero, 2, "usage");
}

/// A card as the model drafts it, matching the card's schema.
fn card_answer() -> Value {
    json!({
        "task": "Sorts incoming documents by type.",
        "input_kind": "text",
        "output_kind": "label",
        "input_fields": [],
        "output_fields": [{"name": "doc_type", "kind": "choice", "required": true, "description": "The document's type."}],
        "rules": [],
        "error_cost": "low",
        "error_cost_note": "A wrong type is fixed by hand.",
        "labelers": "document intake staff",
        "open_questions": []
    })
}

/// `card draft` with a model shows its plan first and sends nothing: the provider, the address,
/// the key's variable, the tokens and the cost, and the plan's hash. A wrong hash sends nothing;
/// `--yes --plan <hash>` sends that plan, and the draft says the tokens and the cost it used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn card_draft_shows_its_plan_and_sends_only_the_one_approved() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(chat_reply(&card_answer().to_string())),
        )
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let args = draft(&server.uri(), &[]);

    let (audit, first) = run_off(audit, args.clone()).await;
    assert_eq!(
        (first.exit, first.code()),
        (2, "yes_required"),
        "{}",
        first.json
    );
    let preview = first.json["lines"][0].as_str().unwrap().to_string();
    let to = format!("sent to openai-compatible at {}", server.uri());
    assert_says(
        &preview,
        &[
            &to,
            "with no key",
            "tokens in",
            "list price",
            "--yes --plan ",
        ],
    );
    let hash = plan_hash(&preview);
    assert_eq!(hash.len(), 64, "{preview}");

    let mut yes_alone = args.clone();
    yes_alone.push("--yes".to_string());
    let (audit, alone) = run_off(audit, yes_alone).await;
    assert_eq!((alone.exit, alone.code()), (2, "yes_required"));
    let (audit, wrong) = run_off(audit, with_yes(&args, &"0".repeat(64))).await;
    assert_eq!(
        (wrong.exit, wrong.code()),
        (1, "plan_changed"),
        "{}",
        wrong.json
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 0);
    assert!(!card_written(&audit), "a card was written");

    let (audit, ran) = run_off(audit, with_yes(&args, &hash)).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    let result = ran.result();
    assert_eq!(result["tokens_in"], 111, "{result}");
    assert_eq!(result["tokens_out"], 22, "{result}");
    assert_eq!(result["plan"], hash.as_str());
    assert_eq!(result["address"], server.uri().as_str());
    assert!(result.get("cost_usd").is_some(), "{result}");
    let file = audit.path(result["file"].as_str().unwrap());
    assert!(file.is_file());
    // Once the draft file is gone, the same plan drafts again, and the text says what it used.
    std::fs::remove_file(&file).unwrap();
    let (_, printed) = printed_off(audit, with_yes(&args, &hash)).await;
    assert_says(&printed, &["111 tokens in and 22 out"]);
}

/// Ollama's answer to every chat: `content`, with the prompt's count as Ollama gives it, the
/// tool's estimate ([`prompt_tokens`]).
fn ollama_answers(model: &str, content: String) -> impl wiremock::Respond {
    let model = model.to_string();
    move |r: &wiremock::Request| {
        let body: Value = serde_json::from_slice(&r.body).unwrap_or_default();
        ResponseTemplate::new(200).set_body_json(json!({
            "model": model,
            "message": {"role": "assistant", "content": content},
            "done": true, "done_reason": "stop",
            "prompt_eval_count": prompt_tokens(&body), "eval_count": 22
        }))
    }
}

/// An ollama server on localhost at its own port, as a second `ollama serve` runs: it lists
/// `model`, and reads each process with [`reading`].
async fn ollama_server(model: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": model, "model": model, "size": 1}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_answers(model, reading().to_string()))
        .mount(&server)
        .await;
    server
}

/// `ollama` takes `--base-url` by the rules `openai-compatible` keeps: here a server on localhost
/// at another port than 11434. The preview names that address, and the run reads there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ollama_takes_a_base_url_by_the_rules_of_the_other_servers() {
    let server = ollama_server("qwen3.5:4b").await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let audit = scan_audit(tmp.path());
    let uri = server.uri();
    let args: Vec<String> = [
        "scan",
        root.to_str().unwrap(),
        "--understand",
        "--provider",
        "ollama",
        "--base-url",
        uri.as_str(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    let (_, preview, ran) = approved(audit, args).await;
    let preview = preview.unwrap_or_else(|| panic!("no preview: {}", ran.json));
    assert_says(
        preview.json["lines"][0].as_str().unwrap(),
        &[&format!("for qwen3.5:4b to read, sent to ollama at {uri}")],
    );
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    assert_eq!(ran.result()["understanding"]["processes_read"], 2);
}

/// A provider setting that cannot work is refused at the preview, before any yes, and the
/// refusal says what is allowed. Nothing is sent, and nothing is written.
#[test]
fn a_setting_that_cannot_work_is_refused_before_the_yes_and_says_what_is_allowed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let mut audit = scan_audit(tmp.path());
    for var in ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"] {
        audit.env.push((var.into(), "made-up-key".into()));
    }
    let root = root.to_str().unwrap();
    let cases: [(&[&str], &str, &[&str]); 4] = [
        (
            &[
                "--provider",
                "ollama",
                "--base-url",
                "http://10.0.0.5:11434",
            ],
            "host_not_allowed",
            &["https on any host", "http on 127.0.0.1 or localhost"],
        ),
        (
            &["--provider", "openai-compatible"],
            "not_configured",
            &["needs --base-url", "https on any host"],
        ),
        (
            &["--provider", "openai", "--base-url", "http://127.0.0.1:9"],
            "host_not_allowed",
            &["https://api.openai.com", "openai-compatible"],
        ),
        (
            &["--provider", "anthropic", "--model", "no-such-model"],
            "not_configured",
            &["no model no-such-model", "--model one of"],
        ),
    ];
    for (given, code, said) in cases {
        let args = [&["scan", root, "--understand"][..], given].concat();
        let ran = audit.refused(&args, 1, code);
        assert_says(ran.json["lines"][0].as_str().unwrap(), said);
    }
    assert!(!audit.path("scan").exists(), "a scan file was written");
}

/// `card draft` checks its settings before the yes too.
#[test]
fn card_draft_checks_its_settings_before_the_yes_too() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = read_audit(tmp.path());
    audit
        .env
        .push(("ANTHROPIC_API_KEY".into(), "made-up-key".into()));
    let ran = audit.refused(
        &[
            "card",
            "draft",
            "--process",
            DOCS,
            "--provider",
            "anthropic",
            "--model",
            "no-such-model",
        ],
        1,
        "not_configured",
    );
    assert_says(ran.json["lines"][0].as_str().unwrap(), &["--model one of"]);
    assert!(!audit.path("drafts").exists(), "a card was written");
}

/// `scan --understand` with ollama at `uri` and the default model.
fn understand_ollama(root: &Path, uri: &str) -> Vec<String> {
    [
        "scan",
        root.to_str().unwrap(),
        "--understand",
        "--provider",
        "ollama",
        "--base-url",
        uri,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// An ollama that has not the model is refused at the preview, before any yes: the refusal names
/// the model, the command that fetches it and the models the server has. Nothing is sent to read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ollama_without_the_model_is_refused_at_the_preview_with_the_pull_command() {
    let server = ollama_server("llama3.2:1b").await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let audit = scan_audit(tmp.path());

    let (audit, ran) = run_off(audit, understand_ollama(&root, &server.uri())).await;
    assert_eq!(
        (ran.exit, ran.code()),
        (1, "model_not_found"),
        "{}",
        ran.json
    );
    assert_says(
        ran.json["lines"][0].as_str().unwrap(),
        &[
            "no model qwen3.5:4b",
            "ollama pull qwen3.5:4b",
            "llama3.2:1b",
        ],
    );
    let chats = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/api/chat")
        .count();
    assert_eq!(chats, 0, "a process was sent");

    // No ollama at the address: refused too, saying so.
    let (audit, ran) = run_off(audit, understand_ollama(&root, "http://127.0.0.1:9")).await;
    assert_eq!((ran.exit, ran.code()), (1, "llm_transport"), "{}", ran.json);
    assert_says(
        ran.json["lines"][0].as_str().unwrap(),
        &["ollama at http://127.0.0.1:9", "could not list its models"],
    );
    assert!(!audit.path("scan").exists(), "a scan file was written");
}

/// `scan --help` names each provider's default model.
#[test]
fn the_help_names_each_providers_default_model() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(tmp.path());
    let help = audit.run(&["scan", "--help"]);
    let text: Vec<&str> = help.json["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap())
        .collect();
    assert_says(
        &text.join("\n"),
        &["qwen3.5:4b", "gpt-6.2-sol", "claude-sonnet-5-5"],
    );
}

/// `error.message` is the whole reason, as `lines` holds it, not only what the exit code means: at
/// a preview, the preview, whose first line says to show it to the person, then to run the same
/// command again with `--yes --plan` and the hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_error_message_says_the_actual_reason_and_what_to_do() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(bad_request())
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let audit = scan_audit(tmp.path());
    let args = understand(&root, &server.uri(), &[]);

    let (audit, preview) = run_off(audit, args.clone()).await;
    let hash = plan_hash(preview.json["lines"][0].as_str().unwrap());
    let message = preview.json["error"]["message"].as_str().unwrap();
    assert_eq!(message, preview.json["lines"][0], "{}", preview.json);
    assert_says(
        message,
        &["show the person this plan", &format!("--yes --plan {hash}")],
    );

    let (audit, changed) = run_off(audit, with_yes(&args, &"0".repeat(64))).await;
    assert_eq!(changed.code(), "plan_changed");
    let message = changed.json["error"]["message"].as_str().unwrap();
    assert_eq!(message, changed.json["lines"][0], "{}", changed.json);
    assert_says(
        message,
        &["not the one approved", &format!("--yes --plan {hash}")],
    );

    let (_, failed) = run_off(audit, with_yes(&args, &hash)).await;
    assert_eq!(failed.code(), "model_reads_failed");
    let message = failed.json["error"]["message"].as_str().unwrap();
    assert_eq!(message, failed.json["lines"][0], "{}", failed.json);
    assert_says(message, &["none of the 2 processes"]);
}

/// A scan without `--understand` replaces a scan file that held the model's readings: it says
/// plainly, in the JSON and in the text, that it dropped them, why, and how to have them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_scan_after_understand_says_it_dropped_the_readings_and_why() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(read_ok())
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let audit = scan_audit(tmp.path());
    let read = understand(&root, &server.uri(), &[]);
    let plain: Vec<String> = ["scan", root.to_str().unwrap(), "--offline"]
        .iter()
        .map(|s| s.to_string())
        .collect();

    let (audit, _, ran) = approved(audit, read.clone()).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    let (audit, ran) = run_off(audit, plain.clone()).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    assert!(ran.result()["understanding"].is_null());
    assert_says(
        warning(ran.result(), "readings_replaced"),
        &[
            "2 processes",
            "without --understand",
            "run the scan with --understand",
        ],
    );

    // The text says it too.
    let (audit, _, ran) = approved(audit, read).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    let (_, printed) = printed_off(audit, plain).await;
    assert_says(&printed, &["dropped", "2 processes"]);
}

/// A model that wraps its JSON in one code fence, as small models and servers that ignore
/// `response_format` do, is read: the fence is taken off, with its language name in any case,
/// and the answer is checked as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_in_a_code_fence_is_read() {
    let server = MockServer::start().await;
    let fenced = |info: &str| format!("```{info}\n{}\n```", reading());
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(body_string_contains("Process: code:app/two.py::two"))
        .respond_with(ResponseTemplate::new(200).set_body_json(chat_reply(&fenced("JSON"))))
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(chat_reply(&fenced("json"))))
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let audit = scan_audit(tmp.path());

    let (_, _, ran) = approved(audit, understand(&root, &server.uri(), &[])).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    let understanding = &ran.result()["understanding"];
    assert_eq!(understanding["processes_read"], 2, "{understanding}");
    assert_eq!(understanding["answers_invalid"], 0, "{understanding}");
}

/// Every code and status the steps that call a model can give, each in a table row of the
/// agent's guide, the kit's skill, the plugin's skill and the README, with what it means.
#[test]
fn every_model_step_code_and_status_is_in_each_code_table() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let docs = [
        root.join("../../AGENTS.md"),
        root.join("SKILL.md"),
        root.join("../../README.md"),
        root.join("../../../release/public/plugins/cledion-audit/skills/cledion-audit/SKILL.md"),
    ];
    let codes = [
        // Refusals, with their exit.
        "provider_missing",
        "key_env_invalid",
        "max_processes_zero",
        "offline",
        "model_key_missing",
        "host_not_allowed",
        "not_configured",
        "model_not_found",
        "yes_required",
        "plan_changed",
        "model_reads_failed",
        "no_traces",
        "llm_auth",
        "llm_rate_limited",
        "llm_http",
        "llm_transport",
        "llm_timeout",
        "llm_decode",
        "llm_schema_invalid",
        "llm_refused",
        "llm_context_too_small",
        "llm_prompt_cut",
        // A process's read_status in the scan file.
        "read",
        "not_read_by_a_model",
        "answer_invalid",
        "call_failed",
        "over_the_cap",
        // A failed call's read_error, as understanding.calls_failed counts them.
        "auth",
        "rate_limited",
        "http",
        "transport",
        "timeout",
        "refused",
        "context_too_small",
        "prompt_cut",
        // The warnings.
        "readings_replaced",
        "context_unchecked",
        "prompt_uncounted",
    ];
    for doc in &docs {
        let text = std::fs::read_to_string(doc).unwrap();
        let rows: Vec<&str> = text.lines().filter(|l| l.starts_with('|')).collect();
        let missing: Vec<&str> = codes
            .iter()
            .copied()
            .filter(|code| !rows.iter().any(|r| r.contains(&format!("`{code}`"))))
            .collect();
        assert!(
            missing.is_empty(),
            "{}: no row for {missing:?}",
            doc.display()
        );
    }
}

/// The requests `server` got that carried a key, of any kind.
async fn keyed_requests(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.headers.get("authorization").is_some())
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect()
}

/// `--understand` with ollama at `uri`, its key in the variable `SCAN_TEST_GATEWAY_KEY`.
fn understand_ollama_keyed(root: &Path, uri: &str) -> Vec<String> {
    let mut args = understand_ollama(root, uri);
    args.extend(["--key-env".to_string(), "SCAN_TEST_GATEWAY_KEY".to_string()]);
    args
}

/// The run that previews sends no key: ollama is asked for its models without one, and the key
/// named with `--key-env` leaves only with the reads, after the person's yes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_preview_asks_ollama_for_its_models_without_the_key() {
    let server = ollama_server("qwen3.5:4b").await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let mut audit = scan_audit(tmp.path());
    audit
        .env
        .push(("SCAN_TEST_GATEWAY_KEY".into(), LOCAL_KEY.to_string()));
    let args = understand_ollama_keyed(&root, &server.uri());

    let (audit, preview) = run_off(audit, args.clone()).await;
    assert_eq!(
        (preview.exit, preview.code()),
        (2, "yes_required"),
        "{}",
        preview.json
    );
    let reason = preview.json["lines"][0].as_str().unwrap().to_string();
    assert_says(&reason, &["with the key in SCAN_TEST_GATEWAY_KEY"]);
    assert!(
        !server.received_requests().await.unwrap().is_empty(),
        "ollama was not asked for its models"
    );
    assert_eq!(
        keyed_requests(&server).await,
        Vec::<String>::new(),
        "a key left before the yes"
    );

    // After the yes, the key goes with each read, and only there.
    let (_, ran) = run_off(audit, with_yes(&args, &plan_hash(&reason))).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    assert_eq!(
        keyed_requests(&server).await,
        ["POST /api/chat", "POST /api/chat"]
    );
    assert_eq!(sent_with(&server, LOCAL_KEY).await, 2);
}

/// An ollama behind a gateway that refuses a request without a key still gets a preview: the
/// model check is left out, and the run after the yes meets the gateway with the key and refuses
/// with `llm_auth`, naming the variable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ollama_that_refuses_the_keyless_list_still_previews_then_refuses_llm_auth() {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(
            ResponseTemplate::new(401).set_body_json(json!({"error": "made up for the test"})),
        )
        .mount(&server)
        .await;
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let mut audit = scan_audit(tmp.path());
    audit
        .env
        .push(("SCAN_TEST_GATEWAY_KEY".into(), REFUSED_KEY.to_string()));
    let args = understand_ollama_keyed(&root, &server.uri());

    let (audit, preview, ran) = approved(audit, args).await;
    let preview = preview.unwrap_or_else(|| panic!("no preview: {}", ran.json));
    assert_says(
        preview.json["lines"][0].as_str().unwrap(),
        &["with the key in SCAN_TEST_GATEWAY_KEY"],
    );
    assert_eq!((ran.exit, ran.code()), (1, "llm_auth"), "{}", ran.json);
    assert_says(
        ran.json["lines"][0].as_str().unwrap(),
        &["SCAN_TEST_GATEWAY_KEY", "--key-env"],
    );
    // The key left once, with the first read after the yes; the lists went without it.
    assert_eq!(keyed_requests(&server).await, ["POST /api/chat"]);
    assert_eq!(sent_with(&server, REFUSED_KEY).await, 1);
    assert!(
        !audit.path("scan/repo.json.sealed").exists(),
        "a scan file was written"
    );
}

/// The plan's hash is the SHA-256 of the plan file the preview names, and that file holds where
/// the requests go, the model and the key's variable beside the requests: a yes given for one
/// address, model or key's variable sends nothing with another, to either server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_yes_binds_the_address_the_model_and_the_keys_variable() {
    use sha2::Digest as _;

    let approved_server = MockServer::start().await;
    let other_server = MockServer::start().await;
    for server in [&approved_server, &other_server] {
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(read_ok())
            .mount(server)
            .await;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = two_processes(tmp.path());
    let mut audit = scan_audit(tmp.path());
    for var in ["SCAN_TEST_GATEWAY_KEY", "SCAN_TEST_OTHER_KEY"] {
        audit.env.push((var.into(), LOCAL_KEY.to_string()));
    }
    let args = understand(
        &root,
        &approved_server.uri(),
        &["--key-env", "SCAN_TEST_GATEWAY_KEY"],
    );

    let (mut audit, preview) = run_off(audit, args.clone()).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    let hash = plan_hash(preview.json["lines"][0].as_str().unwrap());
    let file = std::fs::read(audit.path("scan/repo.plan.txt")).unwrap();
    assert_eq!(hex::encode(sha2::Sha256::digest(&file)), hash);
    let text = String::from_utf8(file).unwrap();
    assert_says(
        &text,
        &[
            &format!("base url: {}", approved_server.uri()),
            "model: local",
            "key from: SCAN_TEST_GATEWAY_KEY",
        ],
    );
    assert!(!text.contains(LOCAL_KEY), "the key is in the plan file");

    let other_uri = other_server.uri();
    let changed = [
        ("--base-url", other_uri.as_str()),
        ("--model", "local-2"),
        ("--key-env", "SCAN_TEST_OTHER_KEY"),
    ];
    for (flag, value) in changed {
        let mut given = with_yes(&args, &hash);
        let at = given.iter().position(|a| a == flag).unwrap() + 1;
        given[at] = value.to_string();
        let (back, ran) = run_off(audit, given).await;
        audit = back;
        assert_eq!(
            (ran.exit, ran.code()),
            (1, "plan_changed"),
            "{flag}: {}",
            ran.json
        );
        assert_ne!(
            plan_hash(ran.json["lines"][0].as_str().unwrap()),
            hash,
            "{flag}"
        );
    }
    for server in [&approved_server, &other_server] {
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            0,
            "a request left without its yes"
        );
    }
    assert!(!audit.path("scan/repo.json.sealed").exists());

    // The yes as given sends to the address approved, and only there.
    let (_, ran) = run_off(audit, with_yes(&args, &hash)).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    assert_eq!(sent_with(&approved_server, LOCAL_KEY).await, 2);
    assert_eq!(other_server.received_requests().await.unwrap().len(), 0);
}

/// An ollama on localhost that serves `model` and drafts each card with [`card_answer`].
async fn ollama_card_server(model: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": model, "model": model, "size": 1}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ollama_answers(model, card_answer().to_string()))
        .mount(&server)
        .await;
    server
}

/// The requests `server` got, as "METHOD /path".
async fn requests(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect()
}

/// `card draft` refuses to replace a draft file before its preview, before even asking ollama
/// for its models, so a person never approves a draft that is then refused; and `--replace` is
/// part of the plan's hash, so a yes to a draft that replaces nothing sends nothing with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn card_draft_refuses_to_replace_before_its_preview_and_hashes_replace() {
    let server = ollama_card_server("local").await;
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let args: Vec<String> = [
        "card",
        "draft",
        "--process",
        DOCS,
        "--provider",
        "ollama",
        "--base-url",
        &server.uri(),
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let replace = |args: &[String]| {
        let mut out = args.to_vec();
        out.push("--replace".to_string());
        out
    };

    // Nothing there yet: a yes without --replace is not a yes with it.
    let (audit, first) = run_off(audit, args.clone()).await;
    assert_eq!(first.code(), "yes_required", "{}", first.json);
    let without = plan_hash(first.json["lines"][0].as_str().unwrap());
    let (audit, ran) = run_off(audit, with_yes(&replace(&args), &without)).await;
    assert_eq!((ran.exit, ran.code()), (1, "plan_changed"), "{}", ran.json);
    assert!(!requests(&server)
        .await
        .contains(&"POST /api/chat".to_string()));

    // A draft file there: refused before anything, the yes given or not.
    let template = off(&["card", "draft", "--process", DOCS, "--template"]);
    let file = audit.ok(&template)["file"].as_str().unwrap().to_owned();
    let asked = requests(&server).await.len();
    let (audit, ran) = run_off(audit, args.clone()).await;
    assert_eq!((ran.exit, ran.code()), (1, "card_exists"), "{}", ran.json);
    let (audit, ran) = run_off(audit, with_yes(&args, &without)).await;
    assert_eq!((ran.exit, ran.code()), (1, "card_exists"), "{}", ran.json);
    assert_eq!(
        requests(&server).await.len(),
        asked,
        "ollama was asked before the refusal"
    );

    // With --replace: its own preview, saying so, and its own hash, which sends.
    let (audit, preview) = run_off(audit, replace(&args)).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    let reason = preview.json["lines"][0].as_str().unwrap();
    assert_says(reason, &["with --replace"]);
    let with = plan_hash(reason);
    assert_ne!(with, without);
    let (audit, ran) = run_off(audit, with_yes(&replace(&args), &with)).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    assert_eq!(ran.result()["existing_card"], true, "{}", ran.json);
    let chats = requests(&server)
        .await
        .iter()
        .filter(|r| r.as_str() == "POST /api/chat")
        .count();
    assert_eq!(chats, 1);
    let written: Value =
        serde_json::from_slice(&std::fs::read(audit.path(&file)).unwrap()).unwrap();
    assert_eq!(
        written["task"], "Sorts incoming documents by type.",
        "the model's draft did not replace the template"
    );
}

/// A chat request's prompt in tokens, as the tool estimates them (within a few percent of what
/// Ollama counted for a prompt of 20,000 tokens), and 16 tokens of chat template.
fn prompt_tokens(body: &Value) -> u64 {
    let messages = body["messages"].as_array().cloned().unwrap_or_default();
    16 + messages
        .iter()
        .map(|m| {
            u64::from(cledion_llm::approx_tokens(
                m["content"].as_str().unwrap_or(""),
            ))
        })
        .sum::<u64>()
}

/// An ollama on localhost that serves the model `local`, of `context` tokens, and answers every
/// chat with `answer`, or with `when_cut` when it cut the prompt. It keeps what Ollama keeps:
/// the context asked for (`num_ctx`), up to the model's, else 4,096; for the prompt, half of that
/// and two tokens, a longer prompt cut to that from its start and counted so, as Ollama cut a
/// 16,477-token card prompt to 2,050. With `honours_num_ctx` false it keeps 4,096 whatever it is
/// asked, as a gateway that drops the options would.
async fn fake_ollama(
    context: u64,
    honours_num_ctx: bool,
    answer: String,
    when_cut: Option<String>,
) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "local", "model": "local", "size": 1}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/show"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "details": {"family": "qwen2"},
            "model_info": {"general.architecture": "qwen2", "qwen2.context_length": context}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(move |r: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&r.body).unwrap_or_default();
            let tokens = prompt_tokens(&body);
            let asked = body["options"]["num_ctx"]
                .as_u64()
                .filter(|_| honours_num_ctx)
                .unwrap_or(4_096)
                .min(context);
            let kept = (asked + 4) / 2;
            let content = match &when_cut {
                Some(cut) if tokens > kept => cut.clone(),
                _ => answer.clone(),
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "model": "local",
                "message": {"role": "assistant", "content": content},
                "done": true, "done_reason": "stop",
                "prompt_eval_count": tokens.min(kept), "eval_count": 22
            }))
        })
        .mount(&server)
        .await;
    server
}

/// The bodies of the chats `server` got.
async fn chat_bodies(server: &MockServer) -> Vec<Value> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/api/chat")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect()
}

/// The process `name:ticket-notes`: 24 calls whose instructions, inputs and answers are long, so
/// that its card prompt is as long as the one Ollama cut, about 16,000 tokens.
fn long_card_audit(dir: &Path) -> Audit {
    let traces = dir.join("traces");
    std::fs::create_dir_all(&traces).unwrap();
    let kv = |k: &str, v: Value| json!({"key": k, "value": v});
    let text = |k: &str, s: &str| kv(k, json!({"stringValue": s}));
    let count = |k: &str, n: u64| kv(k, json!({"intValue": n.to_string()}));
    // The instructions are cut at 4,000 characters, each input and answer at 2,000: all are at
    // the cut.
    let rules: String = (0..60)
        .map(|j| format!("Rule {j}: keep the order number, the slot and the depot as written. "))
        .collect();
    let mut spans = Vec::new();
    for i in 0..24u64 {
        let ask: String = (0..34)
            .map(|j| {
                format!(
                    "Ticket {i}-{j}: move order {j} of batch {i} to slot {} at depot {}. ",
                    j % 9,
                    i % 5
                )
            })
            .collect();
        let reply: String = (0..60)
            .map(|j| format!("Moved order {j} of batch {i} to slot {}. ", j % 9))
            .collect();
        let input = json!([{"role": "user", "parts": [{"type": "text", "content": ask}]}]);
        let output = json!([{"role": "assistant", "parts": [{"type": "text", "content": reply}]}]);
        // 28 Nov 2026, a minute apart.
        let start = (1_795_824_000 + i * 60) * 1_000_000_000;
        spans.push(json!({
            "traceId": format!("{:032x}", 0xc0de_0000 + i),
            "spanId": format!("{:016x}", 0xc0de_0000 + i),
            "name": "chat gpt-5.6-luna", "kind": 3,
            "startTimeUnixNano": start.to_string(),
            "endTimeUnixNano": (start + 900_000_000).to_string(),
            "attributes": [
                text("gen_ai.operation.name", "chat"),
                text("gen_ai.provider.name", "openai"),
                text("gen_ai.request.model", "gpt-5.6-luna"),
                count("gen_ai.usage.input_tokens", 900),
                count("gen_ai.usage.output_tokens", 450),
                text("gen_ai.system_instructions", &rules),
                text("gen_ai.input.messages", &input.to_string()),
                text("gen_ai.output.messages", &output.to_string()),
            ],
        }));
    }
    let doc = json!({"resourceSpans": [{
        "resource": {"attributes": [text("service.name", "ticket-notes")]},
        "scopeSpans": [{"scope": {"name": "synthetic"}, "spans": spans}],
    }]});
    std::fs::write(traces.join("traces.jsonl"), format!("{doc}\n")).unwrap();
    let audit = Audit::new(&dir.join("audit"));
    audit.ok(&[
        "init",
        "--name",
        "Model steps",
        "--window-end",
        WINDOW_END,
        "--privacy",
        "strict",
    ]);
    audit.append_config(&support::path_source("otel", &traces, None));
    audit.ok(&off(&["read"]));
    audit
}

/// `card draft` of `name:ticket-notes` with ollama at `uri`, model `local`.
fn long_draft(uri: &str) -> Vec<String> {
    [
        "card",
        "draft",
        "--process",
        "name:ticket-notes",
        "--provider",
        "ollama",
        "--base-url",
        uri,
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// A card prompt of about 16,000 tokens gets the context it needs, or a refusal that says why;
/// never a draft written from a prompt the server cut, as a draft was once written from the last
/// 2,050 tokens of such a prompt, its instructions and 11 of its 12 samples cut away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_card_prompt_of_16k_tokens_gets_the_context_it_needs_or_a_clear_refusal() {
    let tmp = tempfile::tempdir().unwrap();
    let card = card_answer().to_string();

    // A model of 131,072 tokens: the context asked for keeps the whole prompt.
    let roomy = fake_ollama(131_072, true, card.clone(), None).await;
    let audit = long_card_audit(&tmp.path().join("roomy"));
    let (audit, _, ran) = approved(audit, long_draft(&roomy.uri())).await;
    let sent = chat_bodies(&roomy).await;
    assert_eq!(sent.len(), 1, "{}", ran.json);
    let tokens = prompt_tokens(&sent[0]);
    let asked = sent[0]["options"]["num_ctx"].as_u64();
    let kept = (asked.unwrap_or(4_096).min(131_072) + 4) / 2;
    assert!(
        kept >= tokens,
        "num_ctx {asked:?} keeps {kept} tokens of a prompt of {tokens}: the server cut it, and \
         the run said {}",
        ran.json
    );
    assert!(tokens >= 16_000, "the card prompt is only {tokens} tokens");
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    assert!(audit.path(ran.result()["file"].as_str().unwrap()).is_file());

    // A model of 8,192 tokens: refused before the prompt is sent, saying why; nothing written.
    let small = fake_ollama(8_192, true, card.clone(), None).await;
    let audit = long_card_audit(&tmp.path().join("small"));
    let (audit, _, ran) = approved(audit, long_draft(&small.uri())).await;
    assert_eq!(
        (ran.exit, ran.code()),
        (1, "llm_context_too_small"),
        "{}",
        ran.json
    );
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert_says(reason, &["longer context", "nothing was sent", "--model"]);
    assert!(!reason.contains("larger model"), "{reason}");
    assert!(chat_bodies(&small).await.is_empty(), "the prompt was sent");
    assert!(!audit.path("drafts").exists(), "a card was written");

    // A server that keeps 4,096 whatever it is asked cuts the prompt: the draft is refused.
    let gateway = fake_ollama(131_072, false, card, None).await;
    let audit = long_card_audit(&tmp.path().join("gateway"));
    let (audit, _, ran) = approved(audit, long_draft(&gateway.uri())).await;
    assert_eq!(
        (ran.exit, ran.code()),
        (1, "llm_prompt_cut"),
        "{}",
        ran.json
    );
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert_says(reason, &["cut", "num_ctx"]);
    assert!(!reason.contains("larger model"), "{reason}");
    assert_eq!(chat_bodies(&gateway).await.len(), 1);
    assert!(
        !card_written(&audit),
        "a card was written from a cut prompt"
    );
}

/// A repository with one process, a function of 400 short rules before its model call: a slice
/// at the cap.
fn long_function(tmp: &Path) -> PathBuf {
    function_of(tmp, 400, english_rule)
}

/// A rule of the router, its words in English: about 31 tokens.
fn english_rule(i: usize) -> String {
    format!(
        "    rule_{i:03} = text.count('keyword_{i:03}') > {}  # rule {i:03} of the router\n",
        i % 7
    )
}

/// The same rule, its words in Russian.
fn russian_rule(i: usize) -> String {
    format!(
        "    rule_{i:03} = text.count('ключевое_слово_{i:03}') > {}  # правило {i:03} \
         маршрутизатора заявок\n",
        i % 7
    )
}

/// A repository with one process, a function of `rules` rules, each written by `rule`, before its
/// model call.
fn function_of(tmp: &Path, rules: usize, rule: fn(usize) -> String) -> PathBuf {
    let root = tmp.join("repo");
    std::fs::create_dir_all(root.join("app")).unwrap();
    let mut code = String::from(
        "from openai import OpenAI\n\nclient = OpenAI(timeout=30)\n\n\ndef route_ticket(text):\n",
    );
    for i in 0..rules {
        code.push_str(&rule(i));
    }
    code.push_str(
        "    return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \
         \"user\", \"content\": text}])\n",
    );
    std::fs::write(root.join("app/big.py"), code).unwrap();
    root
}

/// A process's code the server cut to fit its context is refused as cut and sent once; the
/// refusal says so, and never sends the person after a larger model, as a reading that failed
/// the schema on a cut prompt did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slice_the_server_cut_is_refused_as_cut_not_blamed_on_the_model() {
    let server = fake_ollama(
        32_768,
        false,
        reading().to_string(),
        Some("Sure! This code routes support tickets.".to_string()),
    )
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let root = long_function(tmp.path());
    let audit = scan_audit(tmp.path());
    let uri = server.uri();
    let args: Vec<String> = [
        "scan",
        root.to_str().unwrap(),
        "--understand",
        "--provider",
        "ollama",
        "--base-url",
        uri.as_str(),
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    let (audit, _, ran) = approved(audit, args).await;
    assert_eq!(
        (ran.exit, ran.code()),
        (1, "model_reads_failed"),
        "{}",
        ran.json
    );
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(!reason.contains("larger model"), "{reason}");
    assert_says(reason, &["1 call failed (prompt_cut"]);
    assert_eq!(
        chat_bodies(&server).await.len(),
        1,
        "a cut prompt was sent again"
    );
    assert!(!audit.path("scan/repo.json.sealed").exists());
}

/// An ollama whose model, `local`, has a context of 131,072 tokens: `/api/show` says `first` the
/// first time it is asked, and `later` after. It counts a prompt at 1.5 times the tool's estimate,
/// and keeps what Ollama keeps of it: half of the context asked for and two tokens.
async fn planned_ollama(first: u64, later: u64) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "local", "model": "local", "size": 1}]
        })))
        .mount(&server)
        .await;
    let show = |length: u64| {
        ResponseTemplate::new(200).set_body_json(json!({
            "model_info": {"general.architecture": "qwen2", "qwen2.context_length": length}
        }))
    };
    Mock::given(method("POST"))
        .and(path("/api/show"))
        .respond_with(show(first))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/show"))
        .respond_with(show(later))
        .with_priority(2)
        .mount(&server)
        .await;
    let answer = reading().to_string();
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(move |r: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&r.body).unwrap_or_default();
            let real = prompt_tokens(&body) * 3 / 2;
            let asked = body["options"]["num_ctx"].as_u64().unwrap_or(4_096);
            let kept = (asked.min(131_072) + 4) / 2;
            ResponseTemplate::new(200).set_body_json(json!({
                "model": "local",
                "message": {"role": "assistant", "content": answer},
                "done": true, "done_reason": "stop",
                "prompt_eval_count": real.min(kept), "eval_count": 22
            }))
        })
        .mount(&server)
        .await;
    server
}

/// `scan --understand` of [`long_function`] with ollama at `uri`, model `local`.
fn understand_local(root: &Path, uri: &str) -> Vec<String> {
    [
        "scan",
        root.to_str().unwrap(),
        "--understand",
        "--provider",
        "ollama",
        "--base-url",
        uri,
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// After the person's yes, what ollama is sent is the plan they approved, to the byte. Before the
/// yes, only the model list and the model's context length are asked, both without the key. The
/// plan names the context each request asks for (`num_ctx`) and the one resend at twice it, should
/// ollama cut the request; the chats carry exactly those. A context length that changed since the
/// preview changes the plan, and nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_ollama_is_sent_after_the_yes_is_the_plan_its_context_and_one_resend_included() {
    let server = planned_ollama(131_072, 131_072).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = long_function(tmp.path());
    let audit = scan_audit(tmp.path());
    let args = understand_local(&root, &server.uri());

    let (audit, preview) = run_off(audit, args.clone()).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    assert_eq!(
        requests(&server).await,
        ["GET /api/tags", "POST /api/show"],
        "before the yes"
    );
    assert_eq!(keyed_requests(&server).await, Vec::<String>::new());
    let asked = server.received_requests().await.unwrap();
    assert_eq!(asked[1].body, br#"{"model":"local"}"#);
    let plan = std::fs::read_to_string(audit.path("scan/repo.plan.txt")).unwrap();
    assert_says(
        &plan,
        &[
            "model's context length: 131072",
            "num_ctx: ",
            "if ollama cuts it",
        ],
    );

    let hash = plan_hash(preview.json["lines"][0].as_str().unwrap());
    let (_, ran) = run_off(audit, with_yes(&args, &hash)).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    let chats = chat_bodies(&server).await;
    assert_eq!(
        chats.len(),
        2,
        "the first context cut the prompt: one resend"
    );
    let contexts: Vec<u64> = chats
        .iter()
        .map(|c| c["options"]["num_ctx"].as_u64().unwrap())
        .collect();
    for n in &contexts {
        assert!(
            plan.contains(&format!("num_ctx: {n}\n")),
            "the chat's num_ctx {n} is not in the plan the person approved"
        );
    }
    assert_eq!(contexts[1], 2 * contexts[0]);
    let (mut first, mut again) = (chats[0].clone(), chats[1].clone());
    first["options"]["num_ctx"] = Value::Null;
    again["options"]["num_ctx"] = Value::Null;
    assert_eq!(first, again, "the resend is the same request");
    assert_eq!(
        requests(&server).await[2..],
        [
            "GET /api/tags",
            "POST /api/show",
            "POST /api/chat",
            "POST /api/chat"
        ],
        "after the preview"
    );

    // The model's context length changed after the preview: the plan changed, nothing is sent.
    let moved = planned_ollama(131_072, 16_384).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = long_function(tmp.path());
    let audit = scan_audit(tmp.path());
    let args = understand_local(&root, &moved.uri());
    let (audit, preview) = run_off(audit, args.clone()).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    let hash = plan_hash(preview.json["lines"][0].as_str().unwrap());
    let (_, ran) = run_off(audit, with_yes(&args, &hash)).await;
    assert_eq!((ran.exit, ran.code()), (1, "plan_changed"), "{}", ran.json);
    assert!(chat_bodies(&moved).await.is_empty(), "a request was sent");
}

/// How a fake ollama behaves: see [`ollama_like`].
#[derive(Clone, Copy)]
struct Like {
    /// The model's context length.
    context: u64,
    /// Whether it keeps the context asked for: a gateway that drops the options keeps 4,096.
    honours: bool,
    /// Whether it answers `/api/show` without the key: a gateway that wants the key answers 401.
    shows: bool,
    /// How it counts a prompt, in percent of the tool's estimate (a tokenizer that reads the text
    /// in longer pieces counts under 100); `None`: its answers give no count.
    counts: Option<u64>,
}

/// An ollama on localhost that serves the model `local` as `like` says, and answers every chat
/// with `answer`, or with `when_cut` when it cut the prompt to half of the context it keeps and
/// two tokens, as [`fake_ollama`] does.
async fn ollama_like(like: Like, answer: Value, when_cut: Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "local", "model": "local", "size": 1}]
        })))
        .mount(&server)
        .await;
    let shown = if like.shows {
        ResponseTemplate::new(200).set_body_json(json!({
            "model_info": {"general.architecture": "qwen2", "qwen2.context_length": like.context}
        }))
    } else {
        ResponseTemplate::new(401).set_body_json(json!({"error": "a key is needed"}))
    };
    Mock::given(method("POST"))
        .and(path("/api/show"))
        .respond_with(shown)
        .mount(&server)
        .await;
    let (answer, when_cut) = (answer.to_string(), when_cut.to_string());
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(move |r: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&r.body).unwrap_or_default();
            let tokens = prompt_tokens(&body) * like.counts.unwrap_or(100) / 100;
            let asked = body["options"]["num_ctx"]
                .as_u64()
                .filter(|_| like.honours)
                .unwrap_or(4_096)
                .min(like.context);
            let kept = (asked + 4) / 2;
            let content = if tokens > kept { &when_cut } else { &answer };
            let mut reply = json!({
                "model": "local",
                "message": {"role": "assistant", "content": content},
                "done": true, "done_reason": "stop", "eval_count": 22
            });
            if like.counts.is_some() {
                reply["prompt_eval_count"] = json!(tokens.min(kept));
            }
            ResponseTemplate::new(200).set_body_json(reply)
        })
        .mount(&server)
        .await;
    server
}

/// A reading that matches the scan's schema, as a model answers the end of a prompt cut from its
/// start: only the count can tell.
fn cut_reading() -> Value {
    let mut cut = reading();
    cut["purpose"] = json!("Answered from the end of a cut prompt.");
    cut
}

/// A prompt the server cut is never kept, also where the server keeps less than the context asked
/// for, which the half of that context does not show: a gateway that drops `num_ctx`, and a server
/// whose `/api/show` wants the key, so the tool does not know the model is shorter than the context
/// it asks for. Each answer is a valid reading.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prompt_the_server_cut_is_never_kept_silently() {
    for (label, rules, context, honours, shows) in [
        ("a gateway that drops num_ctx", 160, 131_072, false, true),
        (
            "/api/show refused, a model of 8,192",
            160,
            8_192,
            true,
            false,
        ),
        (
            "/api/show refused, a model of 2,048",
            50,
            2_048,
            true,
            false,
        ),
    ] {
        let like = Like {
            context,
            honours,
            shows,
            counts: Some(100),
        };
        let server = ollama_like(like, reading(), cut_reading()).await;
        let tmp = tempfile::tempdir().unwrap();
        let root = function_of(tmp.path(), rules, english_rule);
        let audit = scan_audit(tmp.path());
        let (_, _, ran) = approved(audit, understand_local(&root, &server.uri())).await;
        let chats: Vec<String> = chat_bodies(&server)
            .await
            .iter()
            .map(|c| {
                format!(
                    "prompt {} tokens, num_ctx {}",
                    prompt_tokens(c),
                    c["options"]["num_ctx"]
                )
            })
            .collect();
        assert_eq!(
            (ran.exit, ran.code()),
            (1, "model_reads_failed"),
            "{label}: the answer to a cut prompt was kept; chats {chats:?}\n{}",
            ran.json
        );
        assert_says(
            ran.json["lines"][0].as_str().unwrap(),
            &["1 call failed (prompt_cut"],
        );
    }
}

/// The estimate and the cut check together. A function in Russian whose prompt fits a model of
/// 16,384 tokens is sent and its reading kept, though the server counts it in a fifth fewer tokens
/// than the tool's estimate, as a tokenizer that reads Cyrillic in longer pieces would: neither
/// refused for its length nor taken for a cut. The same function in English, which a gateway that
/// drops `num_ctx` cut, is not kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_russian_prompt_that_fits_is_read_and_an_english_one_the_server_cut_is_not() {
    let tmp = tempfile::tempdir().unwrap();
    let fits = Like {
        context: 16_384,
        honours: true,
        shows: true,
        counts: Some(80),
    };
    let server = ollama_like(fits, reading(), cut_reading()).await;
    let dir = tmp.path().join("ru");
    let root = function_of(&dir, 160, russian_rule);
    let audit = scan_audit(&dir);
    let (audit, _, ran) = approved(audit, understand_local(&root, &server.uri())).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    let plan = std::fs::read_to_string(audit.path("scan/repo.plan.txt")).unwrap();
    assert!(!plan.contains("not sent: it needs"), "{plan}");
    let chats = chat_bodies(&server).await;
    assert_eq!(chats.len(), 1, "sent again");
    let tokens = prompt_tokens(&chats[0]);
    assert!(tokens > 5_000, "the Russian prompt is only {tokens} tokens");
    let process = &ran.result()["processes"][0];
    assert_eq!(process["read_status"], "read", "{process}");
    assert!(
        process["reading"]
            .to_string()
            .contains("Sorts a planted message"),
        "{process}"
    );

    let gateway = Like {
        context: 16_384,
        honours: false,
        shows: true,
        counts: Some(100),
    };
    let server = ollama_like(gateway, reading(), cut_reading()).await;
    let dir = tmp.path().join("en");
    let root = function_of(&dir, 160, english_rule);
    let audit = scan_audit(&dir);
    let (_, _, ran) = approved(audit, understand_local(&root, &server.uri())).await;
    assert_eq!(
        (ran.exit, ran.code()),
        (1, "model_reads_failed"),
        "the answer to a cut prompt was kept: {}",
        ran.json
    );
    assert_says(
        ran.json["lines"][0].as_str().unwrap(),
        &["1 call failed (prompt_cut"],
    );
}

/// What ollama did not tell the tool is said in the result, never passed over: the model's context
/// length, which a gateway gives only with the key (`context_unchecked`), and the prompt's count,
/// without which a cut cannot be seen (`prompt_uncounted`). The readings are kept, and the warnings
/// say what was not checked; `card draft` says the same in its result.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_ollama_did_not_tell_is_said_in_the_result() {
    let tmp = tempfile::tempdir().unwrap();
    for (name, shows, counts, code, said) in [
        (
            "unchecked",
            false,
            Some(100),
            "context_unchecked",
            "context length",
        ),
        (
            "uncounted",
            true,
            None,
            "prompt_uncounted",
            "no prompt count",
        ),
    ] {
        let like = Like {
            context: 131_072,
            honours: true,
            shows,
            counts,
        };
        let server = ollama_like(like, reading(), cut_reading()).await;
        let dir = tmp.path().join(name);
        let root = function_of(&dir, 20, english_rule);
        let audit = scan_audit(&dir);
        let (_, _, ran) = approved(audit, understand_local(&root, &server.uri())).await;
        assert_eq!(ran.exit, 0, "{name}: {}\n{}", ran.json, ran.stderr);
        let result = ran.result();
        assert_eq!(unsaid(result), [code], "{name}: {result}");
        assert_says(warning(result, code), &[said]);
        assert_eq!(result["processes"][0]["read_status"], "read", "{name}");
    }

    let quiet = Like {
        context: 131_072,
        honours: true,
        shows: false,
        counts: None,
    };
    let server = ollama_like(quiet, card_answer(), card_answer()).await;
    let dir = tmp.path().join("card");
    std::fs::create_dir_all(&dir).unwrap();
    let audit = read_audit(&dir);
    let uri = server.uri();
    let args: Vec<String> = [
        "card",
        "draft",
        "--process",
        DOCS,
        "--provider",
        "ollama",
        "--base-url",
        uri.as_str(),
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (_, _, ran) = approved(audit, args).await;
    assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
    assert_eq!(
        unsaid(ran.result()),
        ["context_unchecked", "prompt_uncounted"],
        "{}",
        ran.json
    );
}

/// The sentence `card draft`'s one repair request adds to the end of its user text, as its plan
/// states it (`cledion_structure::REPAIR`).
const REPAIR: &str = "\n\nYour previous answer could not be read as JSON that matches the schema. \
                      Answer again with only JSON that matches the schema.";

/// The text of the plan file a `card draft` preview wrote under `drafts/`.
fn card_plan_text(audit: &Audit) -> String {
    let drafts = audit.path("drafts");
    let file = std::fs::read_dir(&drafts)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().ends_with(".plan.txt"))
        .unwrap_or_else(|| panic!("no plan file in {}", drafts.display()));
    std::fs::read_to_string(file.path()).unwrap()
}

/// An ollama on localhost that serves the model `local`, of 131,072 tokens, and answers a card
/// draft's first request with JSON that is not a card. It answers the repair request (the first
/// one with the plan's sentence added) with a card, counting its prompt as sent; or, with `cut`,
/// counting it at half the context asked for, as when ollama cut it to fit.
async fn repairing_ollama(cut: bool) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{"name": "local", "model": "local", "size": 1}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/show"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model_info": {"general.architecture": "qwen2", "qwen2.context_length": 131_072}
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(move |r: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&r.body).unwrap_or_default();
            let asked = body["options"]["num_ctx"].as_u64().unwrap_or(4_096);
            let repair = body["messages"][1]["content"]
                .as_str()
                .is_some_and(|u| u.ends_with(REPAIR));
            let (content, count) = match (repair, cut) {
                (false, _) => (json!({"nothing": true}), prompt_tokens(&body)),
                (true, false) => (card_answer(), prompt_tokens(&body)),
                (true, true) => (card_answer(), asked / 2),
            };
            ResponseTemplate::new(200).set_body_json(json!({
                "model": "local",
                "message": {"role": "assistant", "content": content.to_string()},
                "done": true, "done_reason": "stop",
                "prompt_eval_count": count, "eval_count": 22
            }))
        })
        .mount(&server)
        .await;
    server
}

/// `card draft` with ollama: its one repair request, sent when the answer is not a card, is the
/// first request with the plan's sentence added, at the context the plan states (`num_ctx`). A
/// repair that ollama cuts is sent once more at the plan's twice that context, as any request is,
/// and when cut again it is refused like any other: `llm_prompt_cut`, and no card written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn card_draft_sends_its_repair_to_ollama_at_the_plans_context_and_refuses_it_cut() {
    let tmp = tempfile::tempdir().unwrap();
    for (name, cut) in [("read", false), ("cut", true)] {
        let server = repairing_ollama(cut).await;
        let dir = tmp.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let audit = read_audit(&dir);
        let uri = server.uri();
        let args: Vec<String> = [
            "card",
            "draft",
            "--process",
            DOCS,
            "--provider",
            "ollama",
            "--base-url",
            uri.as_str(),
            "--model",
            "local",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (audit, _, ran) = approved(audit, args).await;
        let plan = card_plan_text(&audit);
        let repair_line = format!(
            "repair: if the answer is not JSON that matches the schema, request 1 is sent once \
             more, the same at the same num_ctx and with the same resend, with this at the end of \
             its user text: {REPAIR:?}\n"
        );
        assert_says(&plan, &[&repair_line, "if ollama cuts it"]);
        let chats = chat_bodies(&server).await;
        assert_eq!(chats.len(), if cut { 3 } else { 2 }, "{name}: {}", ran.json);
        let contexts: Vec<u64> = chats
            .iter()
            .map(|c| c["options"]["num_ctx"].as_u64().unwrap())
            .collect();
        for n in &contexts {
            assert!(
                plan.contains(&format!("num_ctx: {n}\n")),
                "{name}: the chat's num_ctx {n} is not in the plan:\n{plan}"
            );
        }
        assert_eq!(contexts[1], contexts[0], "{name}: the repair's context");
        let user = |c: &Value| c["messages"][1]["content"].as_str().unwrap().to_owned();
        assert_eq!(user(&chats[1]), format!("{}{REPAIR}", user(&chats[0])));
        let (mut first, mut repair) = (chats[0].clone(), chats[1].clone());
        first["messages"][1]["content"] = Value::Null;
        repair["messages"][1]["content"] = Value::Null;
        assert_eq!(
            first, repair,
            "{name}: the repair is the same request but for its sentence"
        );
        if cut {
            assert_eq!(contexts[2], 2 * contexts[0], "the cut repair's resend");
            assert_eq!(user(&chats[2]), user(&chats[1]));
            assert_eq!(
                (ran.exit, ran.code()),
                (1, "llm_prompt_cut"),
                "{}",
                ran.json
            );
            assert!(
                !card_written(&audit),
                "a card was written from a cut repair"
            );
        } else {
            assert_eq!(ran.exit, 0, "{}\n{}", ran.json, ran.stderr);
            assert!(card_written(&audit), "{}", ran.json);
        }
    }
}

/// The warnings of `result` that say what ollama did not tell the tool, in that order.
fn unsaid(result: &Value) -> Vec<&str> {
    let codes = warning_codes(result);
    ["context_unchecked", "prompt_uncounted"]
        .into_iter()
        .filter(|c| codes.contains(c))
        .collect()
}
