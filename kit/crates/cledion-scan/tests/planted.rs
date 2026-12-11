//! The planted repository, scanned: its golden file byte for byte, a fake key that never leaves
//! memory, the prompt hash a trace makes, and the understanding with stub providers.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use async_trait::async_trait;
use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_llm::{JsonRequest, JsonResponse, LlmError, Provider, ProviderKind, StubProvider};
use cledion_redact::PrivacyLevel;
use cledion_scan::model::{Decision, ReadStatus, ScanFile};
use cledion_scan::rules::{self, Context};
use cledion_scan::{understand, Options, Scanned};
use serde_json::{json, Value};

const PLANTED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/scan/planted");
const GOLDEN_SCAN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/scan/planted.scan.json"
);
const GOLDEN_UNDERSTOOD: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/scan/planted.understood.json"
);
const SCANNED_AT: &str = "2026-12-07T00:00:00Z";
const BIG_BYTES: usize = 2 * 1024 * 1024 + 1;

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let kind = e.file_type().unwrap();
        let dest = to.join(e.file_name());
        if kind.is_dir() {
            copy_tree(&e.path(), &dest);
        } else if kind.is_file() {
            std::fs::copy(e.path(), &dest).unwrap();
        }
    }
}

/// A link to a folder outside the repository; false where this system will not make one.
fn link_outside(link: &Path, target: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link).is_ok()
    }
}

/// The planted repository in `tmp/planted`, with what is not committed added: a `.env` file, a
/// link pointing outside, and a file over 2 MiB. `None` when no link can be made here.
fn planted(tmp: &Path) -> Option<PathBuf> {
    let root = tmp.join("planted");
    copy_tree(Path::new(PLANTED), &root);
    std::fs::write(root.join(".env"), "LOG_LEVEL=info\n").unwrap();
    let outside = tmp.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(
        outside.join("hidden.py"),
        "import openai\nopenai.chat.completions.create(model='x')\n",
    )
    .unwrap();
    let big: String = "# a generated line of padding\n".repeat(BIG_BYTES / 30 + 1);
    std::fs::write(root.join("app/generated_table.py"), big).unwrap();
    if !link_outside(&root.join("app/outside"), &outside) {
        eprintln!("this system makes no link: the planted test is skipped here");
        return None;
    }
    Some(root)
}

struct Bundled {
    rules: rules::MoveRules,
    estimates: estimates::Estimates,
    money: defaults::MoneyDefaults,
}

fn bundled() -> Bundled {
    Bundled {
        rules: rules::bundled().unwrap(),
        estimates: estimates::bundled().unwrap(),
        money: defaults::bundled().unwrap(),
    }
}

fn scan(root: &Path, b: &Bundled) -> Scanned {
    let cx = Context {
        rules: &b.rules,
        estimates: &b.estimates,
        money: &b.money,
    };
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    cledion_scan::scan(root, "planted", SCANNED_AT.to_string(), &opts, &cx).unwrap()
}

fn pretty(file: &ScanFile) -> String {
    serde_json::to_string_pretty(file).unwrap() + "\n"
}

fn golden(path: &str, text: &str) {
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(path, text).unwrap();
        return;
    }
    let want = std::fs::read_to_string(path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        want == text,
        "{path} differs; run with UPDATE_GOLDEN=1 and read the diff.\n{text}"
    );
}

#[test]
fn the_planted_repository_matches_its_golden_file() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(root) = planted(tmp.path()) else {
        return;
    };
    let b = bundled();
    let s = scan(&root, &b);
    golden(GOLDEN_SCAN, &pretty(&s.file));
    // Without --understand every process is decided on the code facts alone.
    assert!(s
        .file
        .processes
        .iter()
        .all(|p| p.read_status == ReadStatus::NotReadByAModel));
    assert!(s.file.processes.iter().any(|p| p
        .outcome
        .reasons
        .iter()
        .any(|r| r.rule == "not_read_by_a_model")));
}

/// A fake key, built at run time so no key-shaped text is committed.
fn fake_key() -> String {
    let body: String = ["Zq", "8m", "Wt", "4x"].concat().repeat(6);
    format!("sk-{}{}", "planted", body)
}

/// Answers each process from its own stub, chosen by the process key in the request; records
/// every request it was given.
struct ByProcess {
    stubs: HashMap<String, StubProvider>,
    fallback: StubProvider,
    seen: Mutex<Vec<JsonRequest>>,
}

#[async_trait]
impl Provider for ByProcess {
    fn kind(&self) -> ProviderKind {
        ProviderKind::OpenAiCompatible
    }

    fn model(&self) -> &str {
        "claude-haiku-5-5"
    }

    async fn complete_json(&self, req: &JsonRequest) -> Result<JsonResponse, LlmError> {
        self.seen.lock().unwrap().push(req.clone());
        let key = req
            .user
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("Process: "))
            .unwrap_or("");
        match self.stubs.get(key) {
            Some(stub) => stub.complete_json(req).await,
            None => self.fallback.complete_json(req).await,
        }
    }
}

fn reading(task: &str, inputs: &[&str], feeds: &[&str], cost: &str) -> Value {
    json!({
        "purpose": format!("A planted process that does {task}."),
        "task": task,
        "inputs": inputs,
        "feeds": feeds,
        "wrong_answer_cost": cost,
        "wrong_answer_why": "What the code does next with the answer.",
        "problems": [],
        "confidence": "medium"
    })
}

fn stub(value: Value) -> StubProvider {
    StubProvider::with_identity(ProviderKind::OpenAiCompatible, "claude-haiku-5-5")
        .with_response(understand::SCHEMA_NAME, value)
}

fn by_process() -> ByProcess {
    let mut stubs = HashMap::new();
    let mut put = |key: &str, s: StubProvider| {
        stubs.insert(key.to_string(), s);
    };
    put(
        "code:app/agent.py::run_agent",
        stub(reading(
            "act_with_tools",
            &["user_text", "tool_results"],
            &["person"],
            "medium",
        )),
    );
    put(
        "code:app/calls.py::summarise_call",
        stub(reading("summarise", &["document"], &["stored_data"], "low")),
    );
    put(
        "code:app/chains.py::answer_policy",
        stub(reading(
            "answer_from_documents",
            &["user_text", "retrieved_documents"],
            &["person"],
            "medium",
        )),
    );
    put(
        "code:app/chains.py::caption",
        stub(reading(
            "write_for_person",
            &["user_text"],
            &["person"],
            "low",
        )),
    );
    put(
        "code:app/chains.py::contact_from_email",
        stub(reading("extract", &["document"], &["stored_data"], "low")),
    );
    put(
        "code:app/extract.py::extract_invoice",
        stub(reading("extract", &["document"], &["stored_data"], "high")),
    );
    put(
        "code:app/jobs.py::draft_reply",
        stub(reading(
            "write_for_person",
            &["record_fields"],
            &["person"],
            "medium",
        )),
    );
    put(
        "code:app/jobs.py::summarise_ticket",
        stub(reading(
            "summarise",
            &["user_text"],
            &["stored_data"],
            "low",
        )),
    );
    let mut bad = reading("classify", &["user_text"], &["code_branch"], "low");
    bad["task"] = json!("dance");
    put("code:app/jobs.py::translate_note", stub(bad));
    put(
        "code:app/local.py::double_check",
        stub(reading("classify", &["user_text"], &["code_branch"], "low")),
    );
    put(
        "code:app/local.py::legacy_label",
        stub(reading("other", &["user_text"], &["stored_data"], "low")),
    );
    put(
        "code:app/local.py::tag_language",
        stub(reading("classify", &["user_text"], &["stored_data"], "low")),
    );
    put(
        "code:app/triage.py::route_ticket",
        stub(reading("classify", &["user_text"], &["code_branch"], "low")),
    );
    // The code builds an image part; this reading says no image goes in: the code wins.
    put(
        "code:app/vision.py::parcel_damaged",
        stub(reading("classify", &["document"], &["code_branch"], "low")),
    );
    put(
        "code:web/src/classify.ts::prioritise",
        stub(reading(
            "classify",
            &["user_text"],
            &["code_branch"],
            "medium",
        )),
    );
    let failing = stub(reading("classify", &["user_text"], &["code_branch"], "low"));
    failing.fail_times(1, LlmError::Auth);
    put("code:web/src/more.ts::headline", failing);
    put(
        "code:web/src/more.ts::rewrite",
        stub(reading("transform", &["user_text"], &["person"], "low")),
    );
    put(
        "code:web/src/more.ts::shortTitle",
        stub(reading(
            "summarise",
            &["user_text"],
            &["stored_data"],
            "low",
        )),
    );
    put(
        "code:web/src/more.ts::tagRegion",
        stub(reading("classify", &["user_text"], &["stored_data"], "low")),
    );
    put(
        "code:web/src/reply.ts::draftEmail",
        stub(reading(
            "write_for_person",
            &["user_text", "record_fields"],
            &["person"],
            "medium",
        )),
    );
    ByProcess {
        stubs,
        fallback: stub(reading("other", &["user_text"], &["person"], "high")),
        seen: Mutex::new(Vec::new()),
    }
}

#[tokio::test]
async fn the_understood_planted_repository_matches_its_golden_file() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(root) = planted(tmp.path()) else {
        return;
    };
    let b = bundled();
    let cx = Context {
        rules: &b.rules,
        estimates: &b.estimates,
        money: &b.money,
    };
    let mut s = scan(&root, &b);
    let total = s.file.processes.len();
    // One fewer than the processes: the last is past the cap.
    let plan = cledion_scan::plan(
        &s,
        &root,
        PrivacyLevel::Standard,
        "claude-haiku-5-5",
        total - 1,
    );
    assert_eq!(plan.over_the_cap.len(), 1);
    assert!(plan.input_tokens > 0 && plan.cost_usd.is_some());
    let provider = by_process();
    cledion_scan::understand(&mut s, plan, &provider, &cx).await;
    golden(GOLDEN_UNDERSTOOD, &pretty(&s.file));

    let by_key = |k: &str| {
        s.file
            .processes
            .iter()
            .find(|p| p.key == k)
            .unwrap_or_else(|| panic!("{k} is a process"))
    };
    let rules_of = |k: &str| -> Vec<String> {
        by_key(k)
            .outcome
            .reasons
            .iter()
            .map(|r| r.rule.clone())
            .collect()
    };
    assert_eq!(
        by_key("code:app/triage.py::route_ticket").outcome.decision,
        Decision::CanMove
    );
    assert_eq!(
        by_key("code:web/src/classify.ts::prioritise")
            .outcome
            .decision,
        Decision::CanMove
    );
    assert_eq!(
        by_key("code:app/local.py::tag_language").outcome.decision,
        Decision::Keep
    );
    assert!(rules_of("code:app/local.py::tag_language").contains(&"little_to_gain".to_string()));
    assert!(rules_of("code:app/agent.py::run_agent").contains(&"loop".to_string()));
    assert!(rules_of("code:app/chains.py::caption").contains(&"written_for_a_person".to_string()));
    let vision = by_key("code:app/vision.py::parcel_damaged");
    assert_eq!(vision.disagrees, ["images"]);
    assert!(rules_of("code:app/vision.py::parcel_damaged").contains(&"disagrees".to_string()));
    assert_eq!(
        by_key("code:app/jobs.py::translate_note").read_status,
        ReadStatus::AnswerInvalid
    );
    assert_eq!(
        by_key("code:web/src/more.ts::headline").read_status,
        ReadStatus::CallFailed
    );
    assert_eq!(
        by_key("code:web/src/more.ts::headline")
            .read_error
            .as_deref(),
        Some("auth")
    );
    assert_eq!(
        s.file.processes.last().unwrap().read_status,
        ReadStatus::OverTheCap
    );
    assert_eq!(
        by_key("code:app/extract.py::extract_invoice")
            .outcome
            .reasons[0]
            .rule,
        "high_wrong_answer_cost"
    );
    let u = s.file.understanding.as_ref().unwrap();
    // The provider as --provider and the preview spell it.
    assert_eq!(u.provider, "openai-compatible");
    assert!(u.input_tokens > 0);
    // The schema failure was asked twice; every other process once.
    let seen = provider.seen.lock().unwrap();
    assert_eq!(seen.len(), total - 1 + 1);
}

#[tokio::test]
async fn a_planted_key_is_found_by_place_and_never_leaves_memory() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(root) = planted(tmp.path()) else {
        return;
    };
    let key = fake_key();
    // The key in a setting, and in a system prompt the slice of a process holds.
    std::fs::write(
        root.join("app/keyed.py"),
        format!(
            "from openai import OpenAI\n\nAPI_KEY = \"{key}\"\nclient = OpenAI(api_key=API_KEY)\n\n\ndef keyed(text):\n    return client.chat.completions.create(\n        model=\"gpt-5.6-luna\",\n        messages=[{{\"role\": \"system\", \"content\": \"Use {key} to sign.\"}}, {{\"role\": \"user\", \"content\": text}}],\n    )\n"
        ),
    )
    .unwrap();
    let b = bundled();
    let cx = Context {
        rules: &b.rules,
        estimates: &b.estimates,
        money: &b.money,
    };
    let mut s = scan(&root, &b);
    let places: Vec<_> = s
        .file
        .key_places
        .iter()
        .filter(|k| k.path == "app/keyed.py")
        .collect();
    assert!(
        places.iter().any(|k| k.line == 3 && k.kind == "api_key"),
        "{places:?}"
    );
    assert!(places.iter().any(|k| k.line == 10), "{places:?}");
    let keyed = s
        .file
        .processes
        .iter()
        .find(|p| p.key == "code:app/keyed.py::keyed")
        .unwrap();
    assert!(keyed
        .problems
        .iter()
        .any(|p| p.kind == cledion_scan::model::ProblemKind::HardCodedKey && p.line == 3));

    let plan = cledion_scan::plan(&s, &root, PrivacyLevel::Standard, "claude-haiku-5-5", 500);
    let provider = by_process();
    cledion_scan::understand(&mut s, plan, &provider, &cx).await;
    let seen = provider.seen.lock().unwrap();
    assert!(seen
        .iter()
        .any(|r| r.user.contains("Process: code:app/keyed.py::keyed")));
    for r in seen.iter() {
        assert!(
            !r.user.contains(&key) && !r.system.contains(&key),
            "the key reached a provider"
        );
        assert!(!r.user.contains("LOG_LEVEL"), ".env reached a provider");
    }
    let written = pretty(&s.file);
    assert!(!written.contains(&key));
    assert!(!written.contains(&key[3..20]));
}

/// The request a wrapper's caller sends holds the wrapper's function, its system prompt, the
/// caller's call line and the line that uses the answer; a small cap cuts and says so.
#[tokio::test]
async fn the_slice_holds_the_function_the_prompt_the_caller_and_the_use() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("planted");
    copy_tree(Path::new(PLANTED), &root);
    let b = bundled();
    let cx = Context {
        rules: &b.rules,
        estimates: &b.estimates,
        money: &b.money,
    };
    let mut s = scan(&root, &b);
    let key = "code:app/jobs.py::draft_reply";
    let at = s.file.processes.iter().position(|p| p.key == key).unwrap();
    let pieces = s.pieces[at].clone();
    let sites: Vec<_> = s.file.processes[at]
        .call_sites
        .iter()
        .map(|i| s.file.call_sites[*i as usize].clone())
        .collect();

    let plan = cledion_scan::plan(&s, &root, PrivacyLevel::Standard, "claude-haiku-5-5", 500);
    let provider = by_process();
    cledion_scan::understand(&mut s, plan, &provider, &cx).await;
    let seen = provider.seen.lock().unwrap();
    let sent = seen
        .iter()
        .find(|r| r.user.starts_with(&format!("Process: {key}\n")))
        .unwrap();
    let user = &sent.user;
    assert!(
        user.contains("--- app/llm.py lines 11-21 (function) ---"),
        "{user}"
    );
    assert!(user.contains("def ask(question):"), "{user}");
    assert!(
        user.contains("You answer questions about orders. Keep it under 3 sentences."),
        "{user}"
    );
    assert!(user.contains("(caller) ---"), "{user}");
    assert!(
        user.contains("reply = ask(\"Write a reply about order \" + order[\"id\"])"),
        "{user}"
    );
    assert!(user.contains("(use of the answer) ---"), "{user}");
    assert!(user.contains("send(reply)"), "{user}");
    assert!(!user.contains("Some code was cut"), "{user}");

    // A small cap: the function is cut partway, the rest is cut whole, and both are marked.
    let small = cledion_scan::slice::build(&root, &pieces, PrivacyLevel::Standard, 20);
    assert!(
        small.cut[0].starts_with("function: app/llm.py lines "),
        "{:?}",
        small.cut
    );
    assert!(
        small
            .cut
            .iter()
            .any(|c| c.starts_with("caller: app/jobs.py lines ")),
        "{:?}",
        small.cut
    );
    assert!(
        small
            .cut
            .iter()
            .any(|c| c.starts_with("use of the answer: app/jobs.py lines ")),
        "{:?}",
        small.cut
    );
    assert!(!small.text.contains("send(reply)"));
    let site_refs: Vec<&cledion_scan::model::CallSite> = sites.iter().collect();
    let req = understand::request(
        key,
        &site_refs,
        &small,
        cledion_redact::PrivacyLevel::Standard,
    );
    assert!(req.user.contains("Some code was cut"), "{}", req.user);
}

#[test]
fn the_prompt_hash_is_the_one_a_trace_with_that_prompt_makes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("planted");
    copy_tree(Path::new(PLANTED), &root);
    let b = bundled();
    let s = scan(&root, &b);
    let site = s
        .file
        .call_sites
        .iter()
        .find(|c| c.path == "app/llm.py")
        .unwrap();
    let system = "You answer questions about orders. Keep it under 3 sentences.";
    let from_trace = cledion_traces::process_key(None, None, Some(system)).unwrap();
    assert_eq!(
        from_trace,
        format!("template:{}", site.prompt_hash.as_deref().unwrap())
    );
    // A system prompt with a placeholder has no hash.
    let reply = s
        .file
        .call_sites
        .iter()
        .find(|c| c.path == "web/src/reply.ts")
        .unwrap();
    assert_eq!(reply.prompt_hash, None);
}
