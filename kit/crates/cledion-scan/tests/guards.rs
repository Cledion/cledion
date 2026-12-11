//! What a model reads and what its reading may change: no file outside the repository reaches
//! it, problems the code checked stay the code's, a line outside the slice makes the answer
//! invalid, and a tool count the code cannot read is not one forced tool.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_llm::{Provider, ProviderKind, StubProvider};
use cledion_redact::PrivacyLevel;
use cledion_scan::model::{
    Answer, AnswerShape, CallSite, CodeFacts, Decision, Feed, Input, Level, ModelRef, ProblemKind,
    ReadStatus, Reading, Task, Tools,
};
use cledion_scan::rules::{self, Context};
use cledion_scan::{understand, Options, Scanned};
use serde_json::{json, Value};

#[cfg(unix)]
const MARKER: &str = "OUTSIDE-THE-REPOSITORY-MARKER";
const MODEL: &str = "claude-haiku-5-5";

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

fn cx(b: &Bundled) -> Context<'_> {
    Context {
        rules: &b.rules,
        estimates: &b.estimates,
        money: &b.money,
    }
}

fn scan(root: &Path, b: &Bundled) -> Scanned {
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    cledion_scan::scan(
        root,
        "guarded",
        "2026-12-07T00:00:00Z".into(),
        &opts,
        &cx(b),
    )
    .unwrap()
}

/// A repository holding `app/<name>` with `text`.
fn repo(tmp: &Path, name: &str, text: &str) -> PathBuf {
    let root = tmp.join("repo");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(root.join("app").join(name), text).unwrap();
    root
}

fn stub(value: Value) -> StubProvider {
    StubProvider::with_identity(ProviderKind::OpenAiCompatible, MODEL)
        .with_response(understand::SCHEMA_NAME, value)
}

fn reading(problems: Value) -> Value {
    json!({
        "purpose": "Sorts a message into a queue.",
        "task": "classify",
        "inputs": ["user_text"],
        "feeds": ["code_branch"],
        "wrong_answer_cost": "low",
        "wrong_answer_why": "A wrong queue is moved by hand.",
        "problems": problems,
        "confidence": "medium"
    })
}

async fn understood(root: &Path, b: &Bundled, provider: &dyn Provider) -> Scanned {
    let mut s = scan(root, b);
    let plan = cledion_scan::plan(&s, root, PrivacyLevel::Standard, MODEL, 10);
    cledion_scan::understand(&mut s, plan, provider, &cx(b)).await;
    s
}

#[cfg(unix)]
const LINKED: &str = "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef triage(text):\n    system = open(\"prompts/notes.txt\").read()\n    return client.chat.completions.create(\n        model=\"gpt-5.6-luna\",\n        messages=[{\"role\": \"system\", \"content\": system}, {\"role\": \"user\", \"content\": text}],\n    )\n";

#[cfg(unix)]
#[tokio::test]
async fn a_prompt_file_behind_a_linked_folder_never_reaches_the_model() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), "triage.py", LINKED);
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("notes.txt"), format!("{MARKER}\n")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("app/prompts")).unwrap();

    let b = bundled();
    let provider = stub(reading(json!([])));
    let s = understood(&root, &b, &provider).await;
    let seen = provider.requests();
    assert!(!seen.is_empty());
    for r in &seen {
        assert!(
            !r.user.contains(MARKER) && !r.system.contains(MARKER),
            "a file outside the repository is in the request to the model"
        );
    }
    let written = serde_json::to_string(&s.file).unwrap();
    assert!(!written.contains(MARKER));
    let p = &s.file.processes[0];
    assert_eq!(p.key, "code:app/triage.py::triage");
    assert_eq!(p.read_status, ReadStatus::Read);
    assert!(
        p.slice_cut
            .contains(&"prompt file: app/prompts/notes.txt skipped (link)".to_string()),
        "{:?}",
        p.slice_cut
    );
}

/// A call with a timeout on its client: the code checked `no_timeout` and found none.
const TIMED: &str = "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef route(text):\n    return client.chat.completions.create(\n        model=\"gpt-5.6-luna\",\n        messages=[{\"role\": \"user\", \"content\": text}],\n    )\n";

#[tokio::test]
async fn a_reading_cannot_add_a_problem_the_code_checked_and_ruled_out() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), "route.py", TIMED);
    let b = bundled();
    let provider = stub(reading(json!([
        {"kind": "no_timeout", "line": 7},
        {"kind": "no_cache_identical_calls", "line": 7}
    ])));
    let s = understood(&root, &b, &provider).await;
    assert!(s.file.call_sites[0].facts.timeout_set);
    let p = &s.file.processes[0];
    assert_eq!(p.read_status, ReadStatus::Read);
    assert!(
        !p.problems.iter().any(|q| q.kind == ProblemKind::NoTimeout),
        "{:?}",
        p.problems
    );
    assert!(p
        .problems
        .iter()
        .any(|q| q.kind == ProblemKind::NoCacheIdenticalCalls));
    assert!(
        p.disagrees.contains(&"problem:no_timeout".to_string()),
        "{:?}",
        p.disagrees
    );
    assert!(!p.outcome.reasons.iter().any(|r| r.rule == "disagrees"));
}

#[tokio::test]
async fn a_reading_naming_a_line_outside_the_slice_is_invalid() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), "route.py", TIMED);
    let b = bundled();
    let provider = stub(reading(json!([
        {"kind": "no_cache_identical_calls", "line": 999}
    ])));
    let s = understood(&root, &b, &provider).await;
    assert_eq!(s.file.processes[0].read_status, ReadStatus::AnswerInvalid);
    assert!(s.file.processes[0].reading.is_none());
    assert_eq!(provider.requests().len(), 2, "retried once");
}

fn site(tools: Option<Tools>) -> CallSite {
    CallSite {
        path: "app/a.py".into(),
        function: "f".into(),
        line: 7,
        provider: "openai".into(),
        library: "openai".into(),
        method: "chat.completions.create".into(),
        model: ModelRef::Literal("gpt-5.6-luna".into()),
        answer: Answer {
            shape: AnswerShape::Label,
            fields: Some(1),
            labels: Some(3),
            schema: Some("Route".into()),
        },
        stream: false,
        prompt_hash: None,
        facts: CodeFacts {
            temperature: None,
            max_output_tokens: None,
            tools,
            images: false,
            in_loop: false,
            calls_in_function: 1,
            validated: true,
            string_parsed: false,
            timeout: Some(10.0),
            timeout_set: true,
            timeout_may_be_set: false,
            retries: None,
            retries_unbounded: false,
            user_text_in_system: false,
        },
        found_by: Default::default(),
        priced: true,
        reason: None,
        without_lead: false,
    }
}

#[test]
fn a_tool_count_the_code_cannot_read_is_not_one_forced_tool() {
    let b = bundled();
    let cx = cx(&b);
    let read = Reading {
        purpose: "routes a ticket".into(),
        task: Task::Classify,
        inputs: vec![Input::UserText],
        feeds: vec![Feed::CodeBranch],
        wrong_answer_cost: Level::Low,
        wrong_answer_why: "a person sees the queue".into(),
        problems: Vec::new(),
        confidence: Level::High,
    };
    let one = site(Some(Tools {
        count: Some(1),
        forced: true,
    }));
    assert_eq!(
        rules::decide(&cx, &[&one], Some(&read), &[]).decision,
        Decision::CanMove
    );
    let unknown = site(Some(Tools {
        count: None,
        forced: true,
    }));
    let out = rules::decide(&cx, &[&unknown], Some(&read), &[]);
    assert_ne!(out.decision, Decision::CanMove, "{out:?}");
}
