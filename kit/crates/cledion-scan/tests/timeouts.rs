//! `no_timeout`: raised only where no timeout can be given. A timeout on the call, on a client the
//! scan sees or through `with_options` is seen; a splat or a client made where the scan cannot see
//! it may carry one; a call with none anywhere is still flagged.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{ProblemKind, ScanFile};
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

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

fn scan(root: &Path) -> ScanFile {
    let b = bundled();
    let cx = Context {
        rules: &b.rules,
        estimates: &b.estimates,
        money: &b.money,
    };
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    cledion_scan::scan(root, "timeouts", "2026-12-09T00:00:00Z".into(), &opts, &cx)
        .unwrap()
        .file
}

/// A repository holding each `(path, text)`.
fn repo(tmp: &Path, files: &[(&str, &str)]) -> PathBuf {
    let root = tmp.join("repo");
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

/// Every call site, by path and line.
fn sites(file: &ScanFile) -> Vec<(String, u32)> {
    file.call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line))
        .collect()
}

/// The places flagged `no_timeout`, by path and line, once each.
fn no_timeout(file: &ScanFile) -> Vec<(String, u32)> {
    let mut out: Vec<(String, u32)> = file
        .processes
        .iter()
        .flat_map(|p| p.problems.iter())
        .filter(|q| q.kind == ProblemKind::NoTimeout)
        .map(|q| (q.path.clone(), q.line))
        .collect();
    out.sort();
    out.dedup();
    out
}

fn at(path: &str, line: u32) -> (String, u32) {
    (path.to_string(), line)
}

/// A client built with a timeout, and a call that sets its own.
const TIMED: &str = "from openai import OpenAI\n\nclient = OpenAI(timeout=20)\nuntimed = OpenAI()\n\n\ndef ask(text):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])\n\n\ndef own(text):\n    return untimed.chat.completions.create(model=\"gpt-4o-mini\", messages=[], timeout=20)\n";

/// Clients made where the scan cannot see them: a parameter, and an attribute set from one.
const PASSED_IN: &str = "from openai import OpenAI\n\n\ndef ask(client: OpenAI, text):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n";
const ON_SELF: &str = "import anthropic\n\n\nclass Bot:\n    def __init__(self, client: anthropic.Anthropic):\n        self.client = client\n\n    def ask(self, text):\n        return self.client.messages.create(model=\"claude-haiku-5-5\", max_tokens=9, messages=[])\n";

#[test]
fn a_timeout_the_client_or_the_call_can_carry_is_not_flagged() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/timed.py", TIMED),
            ("app/passed.py", PASSED_IN),
            ("app/bot.py", ON_SELF),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            at("app/bot.py", 9),
            at("app/passed.py", 5),
            at("app/timed.py", 8),
            at("app/timed.py", 12),
        ]
    );
    assert_eq!(no_timeout(&file), Vec::<(String, u32)>::new());
}

/// Splats that may carry a timeout: on the call, and on the client's constructor.
const SPLATS: &str = "from openai import OpenAI\n\nclient = OpenAI()\nsettings = {\"timeout\": 20}\ntuned = OpenAI(**settings)\n\n\ndef ask(**arguments):\n    return client.chat.completions.create(**arguments)\n\n\ndef tuned_ask(text):\n    return tuned.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n";

/// JavaScript: a spread in the request options, and a timeout in them (the second argument).
const SPREAD_TS: &str = "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function ask(options: object) {\n  return client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] }, { ...options });\n}\n\nexport async function timed(text: string) {\n  return client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] }, { timeout: 20000 });\n}\n";

/// Splats that cannot carry a timeout: openai-node takes it in the request options, never in the
/// body; a Python positional splat gives no keyword; an abort signal is a cancellation.
const BODY_SPREAD_TS: &str = "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function ask(params: object) {\n  return client.chat.completions.create({ ...params });\n}\n\nexport async function stop(ctrl: AbortController) {\n  return client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] }, { signal: ctrl.signal });\n}\n";
const POSITIONAL_SPLAT: &str = "from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef ask(*args):\n    return client.chat.completions.create(*args)\n";

#[test]
fn a_splat_or_a_signal_that_cannot_carry_the_timeout_is_still_flagged() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/body.ts", BODY_SPREAD_TS),
            ("app/positional.py", POSITIONAL_SPLAT),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            at("app/positional.py", 7),
            at("web/body.ts", 6),
            at("web/body.ts", 10),
        ]
    );
    assert_eq!(
        no_timeout(&file),
        [
            at("app/positional.py", 7),
            at("web/body.ts", 6),
            at("web/body.ts", 10),
        ]
    );
}

/// The Assistants methods that take ids first: the request options come after the body, not
/// second.
const IDS_FIRST_TS: &str = "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function go(threadId: string, runId: string) {\n  return client.beta.threads.runs.submitToolOutputsStream(threadId, runId, { tool_outputs: [] });\n}\n\nexport async function timed(threadId: string) {\n  return client.beta.threads.runs.createAndPoll(threadId, { assistant_id: \"a\" }, { timeout: 5000 });\n}\n";

#[test]
fn the_request_options_of_a_call_that_takes_ids_first_are_read_after_its_body() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("web/runs.ts", IDS_FIRST_TS)]);
    let file = scan(&root);
    assert_eq!(sites(&file), [at("web/runs.ts", 6), at("web/runs.ts", 10)]);
    assert_eq!(no_timeout(&file), [at("web/runs.ts", 6)]);
    let timed = file.call_sites.iter().find(|s| s.line == 10).unwrap();
    assert!(timed.facts.timeout_set);
}

/// A body passed as a parameter, then the request options: the options are still the argument
/// after the body, whether the body is a literal or not.
const PARAMS_TS: &str = "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function ask(params: any) {\n  return client.chat.completions.create(params, { timeout: 30000 });\n}\n\nexport async function plain(params: any) {\n  return client.chat.completions.create(params);\n}\n\nexport async function tools(threadId: string, runId: string, body: any) {\n  return client.beta.threads.runs.submitToolOutputs(threadId, runId, body, { timeout: 5000 });\n}\n";

#[test]
fn the_request_options_after_a_body_passed_as_a_parameter_are_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("web/params.ts", PARAMS_TS)]);
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            at("web/params.ts", 6),
            at("web/params.ts", 10),
            at("web/params.ts", 14)
        ]
    );
    assert_eq!(no_timeout(&file), [at("web/params.ts", 10)]);
    for line in [6, 14] {
        let timed = file.call_sites.iter().find(|s| s.line == line).unwrap();
        assert!(timed.facts.timeout_set, "line {line}");
    }
}

/// The thread's id under a name that does not say it is one: the method takes it first, so the
/// body and the request options are read after it whatever its name.
const THREAD_NAMED_TS: &str = "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function run(thread: string) {\n  return client.beta.threads.runs.createAndPoll(thread, { assistant_id: \"a\" }, { timeout: 5000 });\n}\n\nexport async function v5(run: string, thread: string, outputs: any[]) {\n  return client.beta.threads.runs.submitToolOutputs(run, { thread_id: thread, tool_outputs: outputs }, { timeout: 5000 });\n}\n";

#[test]
fn the_request_options_follow_the_methods_ids_whatever_their_names() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("web/thread.ts", THREAD_NAMED_TS)]);
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [at("web/thread.ts", 6), at("web/thread.ts", 10)]
    );
    assert_eq!(no_timeout(&file), Vec::<(String, u32)>::new());
    for line in [6, 10] {
        let timed = file.call_sites.iter().find(|s| s.line == line).unwrap();
        assert!(timed.facts.timeout_set, "line {line}");
    }
}

/// A client made in one module and imported into another: its constructor is read where it is
/// made, with or without a timeout.
const LLM_MODULE: &str =
    "from openai import OpenAI\n\nclient = OpenAI()\ntimed = OpenAI(timeout=20)\n";
const USES_LLM: &str = "from app.llm import client, timed\n\n\ndef s(t):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n\n\ndef u(t):\n    return timed.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n";
const AI_MODULE_TS: &str = "import OpenAI from \"openai\";\nexport const ai = new OpenAI();\n";
const USES_AI_TS: &str = "import { ai } from \"./lib/ai\";\n\nexport async function go() {\n  return ai.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] });\n}\n";

#[test]
fn a_shared_client_made_with_no_timeout_is_flagged_where_it_is_called() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/__init__.py", ""),
            ("app/llm.py", LLM_MODULE),
            ("app/svc.py", USES_LLM),
            ("web/lib/ai.ts", AI_MODULE_TS),
            ("web/use.ts", USES_AI_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            at("app/svc.py", 5),
            at("app/svc.py", 9),
            at("web/use.ts", 4)
        ]
    );
    assert_eq!(
        no_timeout(&file),
        [at("app/svc.py", 5), at("web/use.ts", 4)]
    );
    let timed = file.call_sites.iter().find(|s| s.line == 9).unwrap();
    assert!(timed.facts.timeout_set);
}

#[test]
fn a_splat_that_may_carry_the_timeout_is_not_flagged() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/splats.py", SPLATS), ("web/spread.ts", SPREAD_TS)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            at("app/splats.py", 9),
            at("app/splats.py", 13),
            at("web/spread.ts", 6),
            at("web/spread.ts", 10),
        ]
    );
    assert_eq!(no_timeout(&file), Vec::<(String, u32)>::new());
}

/// `with_options` gives the call a timeout, chained or through a name.
const WITH_OPTIONS: &str = "from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef ask(text):\n    return client.with_options(timeout=20).chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n\n\ndef quick(text):\n    fast = client.with_options(timeout=5)\n    return fast.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n";

#[test]
fn a_timeout_given_through_with_options_is_found_and_not_flagged() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/options.py", WITH_OPTIONS)]);
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [at("app/options.py", 7), at("app/options.py", 12)]
    );
    assert!(file.call_sites.iter().all(|s| s.facts.timeout_set));
    assert_eq!(no_timeout(&file), Vec::<(String, u32)>::new());
}

/// No timeout anywhere: a client the scan sees, built without one, and calls that pass none. A
/// list splat inside an argument carries no timeout, nor does `with_options` without one.
const UNTIMED: &str = "from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef ask(text, history):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[*history, {\"role\": \"user\", \"content\": text}])\n\n\ndef retried(text):\n    return client.with_options(max_retries=2).chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n";
const UNTIMED_TS: &str = "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function plain(text: string) {\n  return client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] });\n}\n";

#[test]
fn a_call_with_no_timeout_anywhere_is_still_flagged() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/untimed.py", UNTIMED), ("web/plain.ts", UNTIMED_TS)],
    );
    let file = scan(&root);
    let want = [
        at("app/untimed.py", 7),
        at("app/untimed.py", 11),
        at("web/plain.ts", 6),
    ];
    assert_eq!(sites(&file), want);
    assert_eq!(no_timeout(&file), want);
}
