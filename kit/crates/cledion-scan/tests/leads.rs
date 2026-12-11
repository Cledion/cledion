//! Leads and additions: every import of an AI library is a lead; a call the scan cannot follow is
//! found from the agent's pointer, checked strictly, and a bad pointer is refused alone.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{
    Addition, AdditionList, CallSite, FoundBy, Lead, LeadKind, LeadState, ModelRef, NoCall,
    RejectionCode, ScanFile,
};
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

/// The scan of `root`, with the agent's additions. An entry with no `text` gets the text of its
/// line, as the agent copies it.
fn scan(root: &Path, additions: Vec<Addition>) -> ScanFile {
    scan_with(root, additions, Vec::new())
}

/// The scan of `root`, with the agent's call entries and `no_calls` entries.
fn scan_with(root: &Path, additions: Vec<Addition>, no_calls: Vec<NoCall>) -> ScanFile {
    let b = bundled();
    let cx = Context {
        rules: &b.rules,
        estimates: &b.estimates,
        money: &b.money,
    };
    let opts = Options {
        threads: 2,
        additions: additions.into_iter().map(|a| copied(root, a)).collect(),
        no_calls,
        ..Options::default()
    };
    cledion_scan::scan(root, "leads", "2026-12-08T00:00:00Z".into(), &opts, &cx)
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

fn add(
    path: &str,
    line: u32,
    call: &str,
    library: &str,
    method: &str,
    explains: &[&str],
) -> Addition {
    Addition {
        path: path.into(),
        line,
        text: String::new(),
        call: call.into(),
        library: library.into(),
        method: method.into(),
        explains: explains.iter().map(|s| s.to_string()).collect(),
        reason: None,
    }
}

/// The entry, with the text of its line in `root`, trimmed, when it has none.
fn copied(root: &Path, mut a: Addition) -> Addition {
    if a.text.is_empty() {
        let src = std::fs::read_to_string(root.join(&a.path)).unwrap_or_default();
        let at = (a.line as usize).saturating_sub(1);
        a.text = src.split('\n').nth(at).unwrap_or("").trim().to_string();
    }
    a
}

fn lead(path: &str, line: u32, library: &str, priced: bool, state: LeadState) -> Lead {
    Lead {
        path: path.into(),
        line,
        library: library.into(),
        priced,
        state,
        kind: LeadKind::Import,
        no_call: None,
    }
}

fn lines(sites: &[CallSite]) -> Vec<(u32, FoundBy)> {
    sites.iter().map(|s| (s.line, s.found_by)).collect()
}

/// A helper hands back litellm's function; a method calls it through `self._call`.
const HELPER: &str = "import litellm\n\
\n\
\n\
def _pick():\n    \
    return litellm.acompletion\n\
\n\
\n\
class Assistant:\n    \
    def __init__(self):\n        \
        self._call = _pick()\n\
\n    \
    async def ask(self, text):\n        \
        return await self._call(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])\n";

#[test]
fn a_call_behind_a_helper_leaves_an_unexplained_lead() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/assist.py", HELPER)]);
    let file = scan(&root, Vec::new());
    assert!(file.call_sites.is_empty(), "{:?}", file.call_sites);
    assert_eq!(
        file.leads,
        [lead(
            "app/assist.py",
            1,
            "litellm",
            true,
            LeadState::NotExplained
        )]
    );
    assert!(file.additions_rejected.is_empty());
}

#[test]
fn an_addition_finds_the_call_behind_a_helper() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/assist.py", HELPER)]);
    let file = scan(
        &root,
        vec![add(
            "app/assist.py",
            13,
            "self._call",
            "litellm",
            "acompletion",
            &["app/assist.py:1"],
        )],
    );
    assert!(
        file.additions_rejected.is_empty(),
        "{:?}",
        file.additions_rejected
    );
    assert_eq!(file.call_sites.len(), 1, "{:?}", file.call_sites);
    let site = &file.call_sites[0];
    assert_eq!(site.found_by, FoundBy::Agent);
    assert_eq!(site.path, "app/assist.py");
    assert_eq!(site.line, 13);
    assert_eq!(site.function, "Assistant.ask");
    assert_eq!(site.library, "litellm");
    assert_eq!(site.method, "acompletion");
    assert_eq!(site.model, ModelRef::Literal("gpt-4o-mini".into()));
    assert_eq!(file.processes.len(), 1);
    assert_eq!(file.processes[0].key, "code:app/assist.py::Assistant.ask");
    assert_eq!(
        file.leads,
        [lead(
            "app/assist.py",
            1,
            "litellm",
            true,
            LeadState::ExplainedByAgent
        )]
    );
}

/// litellm fixes no provider: a call found through an entry reads it from the model literal, and
/// is `unknown` without one.
#[test]
fn an_entry_of_a_library_that_fixes_no_provider_reads_it_from_the_model() {
    let from_parameter = HELPER.replace("model=\"gpt-4o-mini\"", "model=text");
    for (code, provider) in [(HELPER.to_string(), "openai"), (from_parameter, "unknown")] {
        let tmp = tempfile::tempdir().unwrap();
        let root = repo(tmp.path(), &[("app/assist.py", code.as_str())]);
        let file = scan(
            &root,
            vec![add(
                "app/assist.py",
                13,
                "self._call",
                "litellm",
                "acompletion",
                &["app/assist.py:1"],
            )],
        );
        assert!(codes(&file).is_empty(), "{:?}", file.additions_rejected);
        assert_eq!(lines(&file.call_sites), [(13, FoundBy::Agent)]);
        assert_eq!(file.call_sites[0].provider, provider, "{code}");
    }
}

#[test]
fn an_addition_in_one_file_explains_a_lead_in_another() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/helper.py",
                "import litellm\n\n\ndef completion_fn():\n    return litellm.acompletion\n",
            ),
            (
                "app/ask.py",
                "from app.helper import completion_fn\n\n\nasync def ask(text):\n    call = completion_fn()\n    return await call(model=\"gpt-4o-mini\", messages=[])\n",
            ),
        ],
    );
    let without = scan(&root, Vec::new());
    assert!(without.call_sites.is_empty());
    let file = scan(
        &root,
        vec![add(
            "app/ask.py",
            6,
            "call",
            "litellm",
            "acompletion",
            &["app/helper.py:1"],
        )],
    );
    assert!(
        file.additions_rejected.is_empty(),
        "{:?}",
        file.additions_rejected
    );
    assert_eq!(lines(&file.call_sites), [(6, FoundBy::Agent)]);
    assert_eq!(file.call_sites[0].path, "app/ask.py");
    assert_eq!(
        file.leads,
        [lead(
            "app/helper.py",
            1,
            "litellm",
            true,
            LeadState::ExplainedByAgent
        )]
    );
}

/// Five calls behind a helper, at lines 11, 16, 21, 26 and 31.
fn many() -> String {
    let mut text = String::from(
        "import litellm\nimport openai\n\n\ndef _pick():\n    return litellm.acompletion\n",
    );
    for i in 1..=5 {
        text.push_str(&format!(
            "\n\nasync def f{i}(text):\n    call = _pick()\n    return await call(model=\"gpt-4o-mini\", messages=[])\n"
        ));
    }
    text
}

#[test]
fn each_bad_addition_is_refused_alone_with_its_code() {
    let tmp = tempfile::tempdir().unwrap();
    let text = many();
    let root = repo(
        tmp.path(),
        &[
            ("app/many.py", text.as_str()),
            (
                "tests/test_many.py",
                "from app.many import _pick\n\n\nasync def test_f():\n    call = _pick()\n    await call(model=\"gpt-4o-mini\", messages=[])\n",
            ),
        ],
    );
    let lead_1 = ["app/many.py:1"];
    let file = scan(
        &root,
        vec![
            // 0: accepted.
            add("app/many.py", 11, "call", "litellm", "acompletion", &lead_1),
            // 1: tests are not walked without --include-tests.
            add(
                "tests/test_many.py",
                6,
                "call",
                "litellm",
                "acompletion",
                &lead_1,
            ),
            // 2: no call starts on that line.
            add("app/many.py", 12, "call", "litellm", "acompletion", &lead_1),
            // 3: line 5 holds no import.
            add(
                "app/many.py",
                16,
                "call",
                "litellm",
                "acompletion",
                &["app/many.py:5"],
            ),
            // 4: an openai entry explaining a litellm lead.
            add(
                "app/many.py",
                21,
                "call",
                "openai",
                "chat.completions.create",
                &lead_1,
            ),
            // 5: a library the catalog does not know, nor its leads name.
            add(
                "app/many.py",
                26,
                "call",
                "acme-llm",
                "chat.completions.create",
                &lead_1,
            ),
            // 6: a method that is not a method name.
            add(
                "app/many.py",
                31,
                "call",
                "litellm",
                "acompletion; rm",
                &lead_1,
            ),
            // 7: accepted, on the line entry 6 named.
            add("app/many.py", 31, "call", "litellm", "acompletion", &lead_1),
        ],
    );
    let rejected: Vec<(u32, &str, u32, RejectionCode)> = file
        .additions_rejected
        .iter()
        .map(|r| (r.index, r.path.as_str(), r.line, r.code))
        .collect();
    assert_eq!(
        rejected,
        [
            (1, "tests/test_many.py", 6, RejectionCode::NotWalked),
            (2, "app/many.py", 12, RejectionCode::NoMatchingCall),
            (3, "app/many.py", 16, RejectionCode::LeadNotFound),
            (4, "app/many.py", 21, RejectionCode::LibraryMismatch),
            (5, "app/many.py", 26, RejectionCode::LibraryUnknown),
            (6, "app/many.py", 31, RejectionCode::MethodInvalid),
        ]
    );
    assert_eq!(
        lines(&file.call_sites),
        [(11, FoundBy::Agent), (31, FoundBy::Agent)]
    );
    assert!(file.call_sites.iter().all(|s| s.path == "app/many.py"));
    assert_eq!(
        file.leads,
        [
            lead(
                "app/many.py",
                1,
                "litellm",
                true,
                LeadState::ExplainedByAgent
            ),
            lead("app/many.py", 2, "openai", true, LeadState::NotExplained),
        ]
    );
}

const DIRECT: &str = "import litellm\n\n\nasync def ask(text):\n    return await litellm.acompletion(model=\"gpt-4o-mini\", messages=[])\n";

#[test]
fn an_addition_on_a_call_the_scan_finds_leaves_one_site_found_by_the_scan() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/direct.py", DIRECT)]);
    let file = scan(
        &root,
        vec![add(
            "app/direct.py",
            5,
            "litellm.acompletion",
            "litellm",
            "acompletion",
            &["app/direct.py:1"],
        )],
    );
    assert!(
        file.additions_rejected.is_empty(),
        "{:?}",
        file.additions_rejected
    );
    assert_eq!(lines(&file.call_sites), [(5, FoundBy::Scan)]);
    assert_eq!(
        file.leads,
        [lead(
            "app/direct.py",
            1,
            "litellm",
            true,
            LeadState::ExplainedByScan
        )]
    );
}

#[test]
fn a_direct_call_explains_its_lead() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/direct.py", DIRECT)]);
    let file = scan(&root, Vec::new());
    assert_eq!(lines(&file.call_sites), [(5, FoundBy::Scan)]);
    assert_eq!(
        file.leads,
        [lead(
            "app/direct.py",
            1,
            "litellm",
            true,
            LeadState::ExplainedByScan
        )]
    );
}

#[test]
fn a_library_the_audit_does_not_price_is_a_lead_not_priced() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "app/fast.py",
            "import cohere\n\nclient = cohere.ClientV2()\n\n\ndef ask(text):\n    return client.chat(model=\"m\", messages=[])\n",
        )],
    );
    let file = scan(&root, Vec::new());
    assert!(file.call_sites.is_empty());
    assert_eq!(
        file.leads,
        [lead(
            "app/fast.py",
            1,
            "cohere",
            false,
            LeadState::NotExplained
        )]
    );
}

#[test]
fn boto3_is_a_lead_only_where_the_file_names_bedrock() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/store.py",
                "import boto3\n\ns3 = boto3.client(\"s3\")\n",
            ),
            (
                "app/model.py",
                "import boto3\n\nrt = boto3.client(\"bedrock-runtime\")\n",
            ),
        ],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        file.leads,
        [lead(
            "app/model.py",
            1,
            "boto3",
            true,
            LeadState::NotExplained
        )]
    );
}

#[test]
fn dynamic_imports_and_require_are_leads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/late.py",
                "import importlib\n\n\ndef load():\n    return importlib.import_module(\"litellm\")\n",
            ),
            (
                "app/builtin.py",
                "def load():\n    return __import__(\"openai\")\n",
            ),
            (
                "web/late.js",
                "export async function load() {\n  const m = await import(\"openai\");\n  return m;\n}\n",
            ),
            (
                "web/old.js",
                "const OpenAI = require(\"openai\");\n\nmodule.exports = { OpenAI };\n",
            ),
        ],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        file.leads,
        [
            lead("app/builtin.py", 2, "openai", true, LeadState::NotExplained),
            lead("app/late.py", 5, "litellm", true, LeadState::NotExplained),
            lead("web/late.js", 2, "openai", true, LeadState::NotExplained),
            lead("web/old.js", 1, "openai", true, LeadState::NotExplained),
        ]
    );
}

fn codes(file: &ScanFile) -> Vec<(u32, RejectionCode)> {
    file.additions_rejected
        .iter()
        .map(|r| (r.index, r.code))
        .collect()
}

fn scattered(file: &ScanFile) -> usize {
    file.processes
        .iter()
        .flat_map(|p| p.problems.iter())
        .filter(|q| q.kind == cledion_scan::model::ProblemKind::ModelNameScattered)
        .count()
}

/// Three calls the catalog knows with one model, and a fourth behind a helper (line 20).
const PLACES: &str = "import openai\n\nclient = openai.OpenAI()\n\n\ndef a(t):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n\n\ndef b(t):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n\n\ndef c(t):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n\n\ndef d(t):\n    call = _pick()\n    return call(model=\"gpt-4o-mini\", messages=[])\n\n\ndef _pick():\n    return client.chat.completions.create\n";

#[test]
fn a_refused_entry_never_counts_its_model_literal() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/places.py", PLACES)]);
    let without = scan(&root, Vec::new());
    // Line 2 holds no lead: the entry is refused, and its call's model must not count.
    let refused = scan(
        &root,
        vec![add(
            "app/places.py",
            20,
            "call",
            "openai",
            "chat.completions.create",
            &["app/places.py:2"],
        )],
    );
    assert_eq!(codes(&refused), [(0, RejectionCode::LeadNotFound)]);
    assert_eq!(refused.call_sites, without.call_sites);
    assert_eq!(scattered(&without), 0);
    assert_eq!(scattered(&refused), 0);
}

/// The hidden helper with a second import on line 2; the call starts on line 14.
const HELPER_TWO: &str = "import litellm\nimport json\n\n\ndef _pick():\n    return litellm.acompletion\n\n\nclass Assistant:\n    def __init__(self):\n        self._call = _pick()\n\n    async def ask(self, text):\n        return await self._call(model=\"gpt-4o-mini\", messages=[])\n";

#[test]
fn a_refused_entry_never_takes_the_call_from_an_accepted_one() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/assist.py", HELPER_TWO)]);
    // Line 2 holds no lead.
    let bad = add(
        "app/assist.py",
        14,
        "self._call",
        "litellm",
        "acompletion",
        &["app/assist.py:2"],
    );
    let good = add(
        "app/assist.py",
        14,
        "self._call",
        "litellm",
        "acompletion",
        &["app/assist.py:1"],
    );
    for (entries, bad_at) in [(vec![bad.clone(), good.clone()], 0), (vec![good, bad], 1)] {
        let file = scan(&root, entries);
        assert_eq!(codes(&file), [(bad_at, RejectionCode::LeadNotFound)]);
        assert_eq!(lines(&file.call_sites), [(14, FoundBy::Agent)]);
        assert_eq!(
            file.leads,
            [lead(
                "app/assist.py",
                1,
                "litellm",
                true,
                LeadState::ExplainedByAgent
            )]
        );
    }
}

#[test]
fn the_kept_site_is_read_as_its_accepted_entry_says() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/assist.py", HELPER_TWO)]);
    let file = scan(
        &root,
        vec![
            // Refused: line 1 is a litellm lead.
            add(
                "app/assist.py",
                14,
                "self._call",
                "openai",
                "chat.completions.create",
                &["app/assist.py:1"],
            ),
            add(
                "app/assist.py",
                14,
                "self._call",
                "litellm",
                "acompletion",
                &["app/assist.py:1"],
            ),
        ],
    );
    assert_eq!(codes(&file), [(0, RejectionCode::LibraryMismatch)]);
    assert_eq!(lines(&file.call_sites), [(14, FoundBy::Agent)]);
    assert_eq!(file.call_sites[0].library, "litellm");
    assert_eq!(file.call_sites[0].method, "acompletion");
}

/// A helper module and its caller both import litellm; the call is on `app/ask.py` line 7.
const HELPER_MODULE: &str =
    "import litellm\n\n\ndef completion_fn():\n    return litellm.acompletion\n";
const ASK_MODULE: &str = "import litellm\n\nfrom app.helper import completion_fn\n\n\nasync def ask(text):\n    return await completion_fn()(model=\"gpt-4o-mini\", messages=[])\n";

#[test]
fn two_entries_on_one_call_each_explain_their_own_lead() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/helper.py", HELPER_MODULE), ("app/ask.py", ASK_MODULE)],
    );
    let entry = |explains: &str| {
        add(
            "app/ask.py",
            7,
            "completion_fn()",
            "litellm",
            "acompletion",
            &[explains],
        )
    };
    let file = scan(&root, vec![entry("app/helper.py:1"), entry("app/ask.py:1")]);
    assert!(codes(&file).is_empty(), "{:?}", file.additions_rejected);
    assert_eq!(lines(&file.call_sites), [(7, FoundBy::Agent)]);
    assert_eq!(file.call_sites[0].facts.calls_in_function, 1);
    assert_eq!(
        file.leads,
        [
            lead(
                "app/ask.py",
                1,
                "litellm",
                true,
                LeadState::ExplainedByAgent
            ),
            lead(
                "app/helper.py",
                1,
                "litellm",
                true,
                LeadState::ExplainedByAgent
            ),
        ]
    );
}

/// A litellm import, and a call the catalog knows as openai's (line 8).
const MIXED: &str = "import litellm\nfrom openai import OpenAI\n\nclient = OpenAI()\n\n\ndef ask(text):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n";

#[test]
fn an_entry_of_another_family_on_a_call_the_catalog_knows_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/mixed.py", MIXED)]);
    let call = "client.chat.completions.create";
    let wrong = scan(
        &root,
        vec![add(
            "app/mixed.py",
            8,
            call,
            "litellm",
            "acompletion",
            &["app/mixed.py:1"],
        )],
    );
    assert_eq!(codes(&wrong), [(0, RejectionCode::LibraryMismatch)]);
    assert_eq!(lines(&wrong.call_sites), [(8, FoundBy::Scan)]);
    assert_eq!(
        wrong.leads,
        [
            lead("app/mixed.py", 1, "litellm", true, LeadState::NotExplained),
            lead(
                "app/mixed.py",
                2,
                "openai",
                true,
                LeadState::ExplainedByScan
            ),
        ]
    );
    let right = scan(
        &root,
        vec![add(
            "app/mixed.py",
            8,
            call,
            "openai",
            "chat.completions.create",
            &["app/mixed.py:2"],
        )],
    );
    assert!(codes(&right).is_empty(), "{:?}", right.additions_rejected);
    assert_eq!(lines(&right.call_sites), [(8, FoundBy::Scan)]);
}

/// The hidden helper with a litellm import (line 1), an openai import (line 2) and an openai
/// address (line 17); the call behind the helper starts on line 14.
const TWO_LIBRARIES: &str = "import litellm\nimport openai\n\n\ndef _pick():\n    return litellm.acompletion\n\n\nclass Assistant:\n    def __init__(self):\n        self._call = _pick()\n\n    async def ask(self, text):\n        return await self._call(model=\"gpt-4o-mini\", messages=[])\n\n\nOPENAI_URL = \"https://api.openai.com/v1/chat/completions\"\n";

fn url_lead(path: &str, line: u32, library: &str, state: LeadState) -> Lead {
    Lead {
        kind: LeadKind::ProviderUrl,
        ..lead(path, line, library, true, state)
    }
}

#[test]
fn a_second_entry_of_another_family_on_one_hidden_call_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/assist.py", TWO_LIBRARIES)]);
    let at = |library: &str, method: &str, explains: &[&str]| {
        add("app/assist.py", 14, "self._call", library, method, explains)
    };
    let litellm = at("litellm", "acompletion", &["app/assist.py:1"]);
    let openai = at("openai", "chat.completions.create", &["app/assist.py:2"]);
    // One call is one library: the first accepted entry says which, and the other is refused.
    for (entries, kept, states) in [
        (
            vec![litellm.clone(), openai.clone()],
            "litellm",
            [LeadState::ExplainedByAgent, LeadState::NotExplained],
        ),
        (
            vec![openai.clone(), litellm.clone()],
            "openai",
            [LeadState::NotExplained, LeadState::ExplainedByAgent],
        ),
    ] {
        let file = scan(&root, entries);
        assert_eq!(codes(&file), [(1, RejectionCode::LibraryMismatch)]);
        assert_eq!(lines(&file.call_sites), [(14, FoundBy::Agent)]);
        assert_eq!(file.call_sites[0].library, kept);
        assert_eq!(
            file.leads,
            [
                lead("app/assist.py", 1, "litellm", true, states[0]),
                lead("app/assist.py", 2, "openai", true, states[1]),
                url_lead("app/assist.py", 17, "openai", LeadState::NotExplained),
            ]
        );
    }

    // An entry naming only an address of its library may stand on another family's call: the
    // address may configure it. Naming the import too, it is refused.
    let address = at("openai", "chat.completions.create", &["app/assist.py:17"]);
    let file = scan(&root, vec![litellm.clone(), address]);
    assert!(codes(&file).is_empty(), "{:?}", file.additions_rejected);
    assert_eq!(file.call_sites[0].library, "litellm");
    assert_eq!(
        file.leads,
        [
            lead(
                "app/assist.py",
                1,
                "litellm",
                true,
                LeadState::ExplainedByAgent
            ),
            lead("app/assist.py", 2, "openai", true, LeadState::NotExplained),
            url_lead("app/assist.py", 17, "openai", LeadState::ExplainedByAgent),
        ]
    );
    let both = at(
        "openai",
        "chat.completions.create",
        &["app/assist.py:2", "app/assist.py:17"],
    );
    let file = scan(&root, vec![litellm, both]);
    assert_eq!(codes(&file), [(1, RejectionCode::LibraryMismatch)]);
    assert_eq!(
        file.leads,
        [
            lead(
                "app/assist.py",
                1,
                "litellm",
                true,
                LeadState::ExplainedByAgent
            ),
            lead("app/assist.py", 2, "openai", true, LeadState::NotExplained),
            url_lead("app/assist.py", 17, "openai", LeadState::NotExplained),
        ]
    );
}

#[test]
fn an_entry_naming_only_an_address_never_decides_a_hidden_calls_library() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/assist.py", TWO_LIBRARIES)]);
    let at = |library: &str, method: &str, explains: &[&str]| {
        add("app/assist.py", 14, "self._call", library, method, explains)
    };
    let address = at("openai", "chat.completions.create", &["app/assist.py:17"]);
    let litellm = at("litellm", "acompletion", &["app/assist.py:1"]);
    // Either order: the entry naming the import says the call's library, and both stand.
    for entries in [
        vec![address.clone(), litellm.clone()],
        vec![litellm, address],
    ] {
        let file = scan(&root, entries);
        assert!(codes(&file).is_empty(), "{:?}", file.additions_rejected);
        assert_eq!(lines(&file.call_sites), [(14, FoundBy::Agent)]);
        assert_eq!(file.call_sites[0].library, "litellm");
        assert_eq!(file.call_sites[0].method, "acompletion");
        assert_eq!(
            file.leads,
            [
                lead(
                    "app/assist.py",
                    1,
                    "litellm",
                    true,
                    LeadState::ExplainedByAgent
                ),
                lead("app/assist.py", 2, "openai", true, LeadState::NotExplained),
                url_lead("app/assist.py", 17, "openai", LeadState::ExplainedByAgent),
            ]
        );
    }
}

#[test]
fn refused_entries_that_alone_name_a_lead_leave_it_unexplained() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/assist.py", HELPER)]);
    let file = scan(
        &root,
        vec![
            // No call starts on line 12.
            add(
                "app/assist.py",
                12,
                "self._call",
                "litellm",
                "acompletion",
                &["app/assist.py:1"],
            ),
            // Tests are not walked.
            add(
                "tests/test_assist.py",
                13,
                "self._call",
                "litellm",
                "acompletion",
                &["app/assist.py:1"],
            ),
        ],
    );
    assert_eq!(
        codes(&file),
        [
            (0, RejectionCode::NoMatchingCall),
            (1, RejectionCode::NotWalked)
        ]
    );
    assert!(file.call_sites.is_empty(), "{:?}", file.call_sites);
    assert_eq!(
        file.leads,
        [lead(
            "app/assist.py",
            1,
            "litellm",
            true,
            LeadState::NotExplained
        )]
    );
}

#[test]
fn a_refused_entry_echoes_its_path_cut_and_without_control_characters() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/assist.py", HELPER)]);
    let long = format!("app/{}\n\u{1b}[2J.py", "a".repeat(300));
    let file = scan(
        &root,
        vec![add(
            &long,
            13,
            "self._call",
            "litellm",
            "acompletion",
            &["app/assist.py:1"],
        )],
    );
    assert_eq!(codes(&file), [(0, RejectionCode::NotWalked)]);
    let echoed = &file.additions_rejected[0].path;
    assert_eq!(echoed.chars().count(), 200, "{echoed:?}");
    assert!(echoed.starts_with("app/aaa"), "{echoed:?}");
    assert!(!echoed.chars().any(char::is_control), "{echoed:?}");
}

/// `ask` makes a call the catalog knows (line 9) and one behind a helper (line 10).
const TWO_IN_ONE: &str = "import openai\nimport json\n\nclient = openai.OpenAI()\n\n\ndef ask(t):\n    call = _pick()\n    first = client.chat.completions.create(model=\"m\", messages=[])\n    return call(model=\"m\", messages=[])\n\n\ndef _pick():\n    return client.chat.completions.create\n";

#[test]
fn calls_in_a_function_are_counted_from_the_sites_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/one.py", TWO_IN_ONE)]);
    let entry = |explains: &str| {
        add(
            "app/one.py",
            10,
            "call",
            "openai",
            "chat.completions.create",
            &[explains],
        )
    };
    let counts = |file: &ScanFile| -> Vec<(u32, u32)> {
        file.call_sites
            .iter()
            .map(|s| (s.line, s.facts.calls_in_function))
            .collect()
    };
    // Refused (line 2 is no lead): the catalog's call is alone in `ask`.
    let refused = scan(&root, vec![entry("app/one.py:2")]);
    assert_eq!(codes(&refused), [(0, RejectionCode::LeadNotFound)]);
    assert_eq!(counts(&refused), [(9, 1)]);
    // Accepted: two calls kept, two counted.
    let accepted = scan(&root, vec![entry("app/one.py:1")]);
    assert!(codes(&accepted).is_empty(), "{:?}", codes(&accepted));
    assert_eq!(counts(&accepted), [(9, 2), (10, 2)]);
}

#[test]
fn a_renamed_import_module_still_makes_a_lead() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "app/load.py",
            "from importlib import import_module as load\n\nengine = load(\"openai\")\n",
        )],
    );
    let file = scan(&root, Vec::new());
    assert_eq!(
        file.leads,
        [lead(
            "app/load.py",
            3,
            "openai",
            true,
            LeadState::NotExplained
        )]
    );
}

/// `invoke(model="m")` hands back litellm's function, called at once (line 9): two calls that
/// start on the same byte.
const NESTED: &str = "import litellm\n\n\ndef invoke(model):\n    return litellm.acompletion\n\n\nasync def ask(text):\n    return await invoke(model=\"m\")(model=\"n\", messages=[])\n";

#[test]
fn entries_on_an_inner_and_an_outer_call_each_keep_their_site() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/nested.py", NESTED)]);
    let entry = |call: &str| {
        add(
            "app/nested.py",
            9,
            call,
            "litellm",
            "acompletion",
            &["app/nested.py:1"],
        )
    };
    let file = scan(&root, vec![entry("invoke"), entry("invoke(model=\"m\")")]);
    assert!(codes(&file).is_empty(), "{:?}", codes(&file));
    assert_eq!(
        lines(&file.call_sites),
        [(9, FoundBy::Agent), (9, FoundBy::Agent)]
    );
}

/// Two handlers whose keys differ only by a space; the call on line 7 uses `"chatv2"`.
const HANDLERS: &str = "import litellm\n\nhandlers = {\"chat v2\": litellm.acompletion, \"chatv2\": litellm.acompletion}\n\n\nasync def ask(text):\n    return await handlers[\"chatv2\"](model=\"m\", messages=[])\n";

#[test]
fn a_callee_keeps_the_spaces_inside_its_strings() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/handlers.py", HANDLERS)]);
    let entry = |call: &str| {
        add(
            "app/handlers.py",
            7,
            call,
            "litellm",
            "acompletion",
            &["app/handlers.py:1"],
        )
    };
    let other = scan(&root, vec![entry("handlers[\"chat v2\"]")]);
    assert_eq!(codes(&other), [(0, RejectionCode::NoMatchingCall)]);
    let spaced = scan(&root, vec![entry("handlers[ \"chatv2\" ]")]);
    assert!(codes(&spaced).is_empty(), "{:?}", codes(&spaced));
    assert_eq!(lines(&spaced.call_sites), [(7, FoundBy::Agent)]);
}

/// The entry with the text of its line, read as the `--add` file holds it.
fn with_text(a: Addition, text: &str) -> Addition {
    let mut v = serde_json::to_value(&a).unwrap();
    v["text"] = text.into();
    serde_json::from_value(v).unwrap()
}

/// The refused entries, with their codes as the file names them.
fn code_names(file: &ScanFile) -> Vec<(u32, &'static str)> {
    file.additions_rejected
        .iter()
        .map(|r| (r.index, r.code.as_str()))
        .collect()
}

/// `ask`'s call behind a helper starts on line 10.
const ASK_BEFORE: &str = "import litellm\n\n\ndef _pick():\n    return litellm.acompletion\n\n\nasync def ask(text):\n    call = _pick()\n    return await call(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])\n";

/// After a change: `summarize`'s call, with the same callee, now starts on line 10, and `ask`'s
/// moved to line 15.
const ASK_SWAPPED: &str = "import litellm\n\n\ndef _pick():\n    return litellm.acompletion\n\n\nasync def summarize(text):\n    call = _pick()\n    return await call(model=\"gpt-4o-mini\", messages=[{\"role\": \"system\", \"content\": text}])\n\n\nasync def ask(text):\n    call = _pick()\n    return await call(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])\n";

/// After another change: `ask`'s call moved to line 11, and line 10 holds no call.
const ASK_MOVED: &str = "import litellm\n\n\ndef _pick():\n    return litellm.acompletion\n\n\nasync def ask(text):\n    call = _pick()\n    # The call follows.\n    return await call(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])\n";

/// The line `ask`'s call starts on, as the agent copied it, trimmed.
const ASK_LINE: &str =
    "return await call(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])";

/// An entry for `ask`'s call, on `line`, explaining `lead`.
fn on_ask(line: u32, lead: &str) -> Addition {
    with_text(
        add(
            "app/ask.py",
            line,
            "call",
            "litellm",
            "acompletion",
            &[lead],
        ),
        ASK_LINE,
    )
}

#[test]
fn an_entry_whose_line_now_reads_differently_is_refused_line_changed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/ask.py", ASK_BEFORE)]);
    let before = scan(&root, vec![on_ask(10, "app/ask.py:1")]);
    assert!(codes(&before).is_empty(), "{:?}", before.additions_rejected);
    assert_eq!(lines(&before.call_sites), [(10, FoundBy::Agent)]);
    std::fs::write(root.join("app/ask.py"), ASK_SWAPPED).unwrap();
    // The second entry also explains line 2, no lead: the line is checked first.
    let file = scan(
        &root,
        vec![on_ask(10, "app/ask.py:1"), on_ask(10, "app/ask.py:2")],
    );
    assert_eq!(
        code_names(&file),
        [(0, "line_changed"), (1, "line_changed")]
    );
    assert!(file.call_sites.is_empty(), "{:?}", file.call_sites);
    assert_eq!(
        file.leads,
        [lead(
            "app/ask.py",
            1,
            "litellm",
            true,
            LeadState::NotExplained
        )]
    );
}

#[test]
fn an_entry_whose_line_reads_the_same_is_accepted_whatever_its_ends() {
    let crlf = ASK_SWAPPED.replace('\n', "\r\n");
    for code in [ASK_SWAPPED.to_string(), crlf] {
        let tmp = tempfile::tempdir().unwrap();
        let root = repo(tmp.path(), &[("app/ask.py", code.as_str())]);
        for text in [
            ASK_LINE.to_string(),
            format!("    {ASK_LINE}"),
            format!(" \t{ASK_LINE}  \r"),
        ] {
            let entry = with_text(
                add(
                    "app/ask.py",
                    15,
                    "call",
                    "litellm",
                    "acompletion",
                    &["app/ask.py:1"],
                ),
                &text,
            );
            let file = scan(&root, vec![entry]);
            assert!(
                codes(&file).is_empty(),
                "{text:?}: {:?}",
                file.additions_rejected
            );
            assert_eq!(lines(&file.call_sites), [(15, FoundBy::Agent)]);
            assert_eq!(
                file.leads,
                [lead(
                    "app/ask.py",
                    1,
                    "litellm",
                    true,
                    LeadState::ExplainedByAgent
                )]
            );
        }
    }
}

#[test]
fn an_entry_on_a_call_the_catalog_knows_is_checked_against_its_line_too() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/direct.py", DIRECT)]);
    let entry = |text: &str| {
        with_text(
            add(
                "app/direct.py",
                5,
                "litellm.acompletion",
                "litellm",
                "acompletion",
                &["app/direct.py:1"],
            ),
            text,
        )
    };
    let same = scan(
        &root,
        vec![entry(
            "return await litellm.acompletion(model=\"gpt-4o-mini\", messages=[])",
        )],
    );
    assert!(codes(&same).is_empty(), "{:?}", same.additions_rejected);
    let changed = scan(
        &root,
        vec![entry(
            "return await litellm.acompletion(model=\"gpt-4o\", messages=[])",
        )],
    );
    assert_eq!(code_names(&changed), [(0, "line_changed")]);
    // The scan's own call stays, and explains its lead.
    assert_eq!(lines(&changed.call_sites), [(5, FoundBy::Scan)]);
    assert_eq!(changed.leads[0].state, LeadState::ExplainedByScan);
}

/// How many entries the timing test gives one file, each on its own call and line.
const MANY_ENTRIES: u32 = 4000;
/// How long the scan of that file may take. Matching was cubic in the entries of a file: at this
/// count it ran for minutes.
const MANY_ENTRIES_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);

#[test]
fn thousands_of_entries_in_one_file_are_matched_in_time() {
    let mut text =
        String::from("import litellm\n\n\ndef _pick():\n    return litellm.acompletion\n");
    let mut entries = Vec::new();
    for i in 0..MANY_ENTRIES {
        // Four lines per function; the call is on its last. Each function names its own callee,
        // so the time measured is the matching's.
        text.push_str(&format!(
            "\n\nasync def f{i}(text):\n    call{i} = _pick()\n    return await call{i}(model=\"m\", messages=[])\n"
        ));
        entries.push(with_text(
            add(
                "app/many.py",
                10 + 5 * i,
                &format!("call{i}"),
                "litellm",
                "acompletion",
                &["app/many.py:1"],
            ),
            &format!("return await call{i}(model=\"m\", messages=[])"),
        ));
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/many.py", text.as_str())]);
    let (tx, rx) = std::sync::mpsc::channel();
    // The scan runs on its own thread, so a slow one fails at the limit instead of hanging.
    std::thread::spawn(move || {
        let start = std::time::Instant::now();
        let file = scan(&root, entries);
        let _ = tx.send((
            file.additions_rejected.len(),
            file.call_sites.len(),
            start.elapsed(),
        ));
    });
    let (rejected, sites, took) = rx
        .recv_timeout(MANY_ENTRIES_LIMIT)
        .unwrap_or_else(|_| panic!("{MANY_ENTRIES} entries took over {MANY_ENTRIES_LIMIT:?}"));
    println!("{MANY_ENTRIES} entries scanned in {took:?}");
    assert_eq!(rejected, 0);
    assert_eq!(sites, MANY_ENTRIES as usize);
}

#[test]
fn an_entry_whose_call_moved_off_its_line_is_still_no_matching_call() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/ask.py", ASK_MOVED)]);
    let file = scan(&root, vec![on_ask(10, "app/ask.py:1")]);
    assert_eq!(code_names(&file), [(0, "no_matching_call")]);
    assert!(file.call_sites.is_empty(), "{:?}", file.call_sites);
    assert_eq!(file.leads[0].state, LeadState::NotExplained);
}

/// A `no_calls` entry for the lead on `line` of `path`, its text read from the file.
fn no_call(root: &Path, path: &str, line: u32, library: &str, reason: &str) -> NoCall {
    let src = std::fs::read_to_string(root.join(path)).unwrap();
    NoCall {
        path: path.into(),
        line,
        text: src
            .split('\n')
            .nth(line as usize - 1)
            .unwrap()
            .trim()
            .into(),
        library: library.into(),
        reason: reason.into(),
    }
}

#[test]
fn a_no_calls_entry_explains_only_a_lead_nothing_else_explains() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/assist.py", HELPER),
            ("app/direct.py", DIRECT),
            (
                "app/types.py",
                "from openai import OpenAIError\n\nDOCS = \"https://api.openai.com/v1/chat/completions\"\nKNOWN = (OpenAIError,)\n",
            ),
        ],
    );
    let reason = "read: the library is used here for no model call";
    let entries = vec![
        // 0: the lead a call entry also explains keeps the call's explanation.
        no_call(&root, "app/assist.py", 1, "litellm", reason),
        // 1: a call the scan found explains this lead.
        no_call(&root, "app/direct.py", 1, "litellm", reason),
        // 2 and 3: an import and an address with no call behind them.
        no_call(
            &root,
            "app/types.py",
            1,
            "openai",
            "imported for its errors only",
        ),
        no_call(
            &root,
            "app/types.py",
            3,
            "openai",
            "a link in the help text",
        ),
    ];
    let call = add(
        "app/assist.py",
        13,
        "self._call",
        "litellm",
        "acompletion",
        &["app/assist.py:1"],
    );
    let file = scan_with(&root, vec![call], entries);
    assert!(
        file.additions_rejected.is_empty(),
        "{:?}",
        file.additions_rejected
    );
    let got: Vec<(&str, u32, LeadState, Option<&str>)> = file
        .leads
        .iter()
        .map(|l| (l.path.as_str(), l.line, l.state, l.no_call.as_deref()))
        .collect();
    assert_eq!(
        got,
        [
            ("app/assist.py", 1, LeadState::ExplainedByAgent, None),
            ("app/direct.py", 1, LeadState::ExplainedByScan, None),
            (
                "app/types.py",
                1,
                LeadState::ExplainedByAgent,
                Some("imported for its errors only")
            ),
            (
                "app/types.py",
                3,
                LeadState::ExplainedByAgent,
                Some("a link in the help text")
            ),
        ]
    );
    assert_eq!(
        lines(&file.call_sites),
        [(13, FoundBy::Agent), (5, FoundBy::Scan)]
    );
}

#[test]
fn a_refused_no_calls_entry_is_listed_after_the_call_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/assist.py", HELPER)]);
    let long = "x".repeat(201);
    let file = scan_with(
        &root,
        // No call starts on line 12.
        vec![add(
            "app/assist.py",
            12,
            "self._call",
            "litellm",
            "acompletion",
            &["app/assist.py:1"],
        )],
        vec![no_call(&root, "app/assist.py", 1, "litellm", &long)],
    );
    let got: Vec<(AdditionList, u32, RejectionCode)> = file
        .additions_rejected
        .iter()
        .map(|r| (r.list, r.index, r.code))
        .collect();
    assert_eq!(
        got,
        [
            (AdditionList::Calls, 0, RejectionCode::NoMatchingCall),
            (AdditionList::NoCalls, 0, RejectionCode::ReasonInvalid),
        ]
    );
    assert_eq!(file.leads[0].state, LeadState::NotExplained);
    assert_eq!(file.leads[0].no_call, None);
}

/// The codes of the scan's warnings, as the JSON writes them.
fn warning_codes(file: &ScanFile) -> Vec<String> {
    let v = serde_json::to_value(&file.warnings).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .map(|w| w["code"].as_str().unwrap_or("").to_string())
        .collect()
}

/// A repository whose only AI import is for its errors, used as a value. Left
/// unread, the zero is not trustworthy; once a `no_calls` entry reads it, no call is hidden
/// there, and the JSON warns of nothing, as the summary.
#[test]
fn a_zero_whose_only_lead_was_read_as_no_model_call_is_not_warned_of() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "app/types.py",
            "from openai import OpenAIError\n\n\ndef failed(e):\n    return isinstance(e, OpenAIError)\n",
        )],
    );
    let unread = scan_with(&root, Vec::new(), Vec::new());
    assert!(unread.call_sites.is_empty());
    assert_eq!(
        warning_codes(&unread),
        ["leads_not_explained", "zero_not_trustworthy"]
    );
    let entry = no_call(
        &root,
        "app/types.py",
        1,
        "openai",
        "imported for its errors only",
    );
    let read = scan_with(&root, Vec::new(), vec![entry]);
    assert!(
        read.additions_rejected.is_empty(),
        "{:?}",
        read.additions_rejected
    );
    assert_eq!(read.leads[0].state, LeadState::ExplainedByAgent);
    assert_eq!(read.counts.leads.not_explained, 0);
    assert_eq!(warning_codes(&read), Vec::<String>::new());
}
