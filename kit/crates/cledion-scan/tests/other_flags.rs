//! Other false flags: `retries_unbounded` only where an error is caught and the call made again
//! without a limit (an agent's loop that re-raises is none); searching or replacing in a free-text
//! answer is no parsing; a model read into a variable from settings is a variable whose value is
//! not known, not a constant; Django's `tests.py`, `*_tests.py` and `conftest.py` are tests.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::ScanFile;
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

fn scan(root: &Path) -> ScanFile {
    let rules = rules::bundled().unwrap();
    let estimates = estimates::bundled().unwrap();
    let money = defaults::bundled().unwrap();
    let cx = Context {
        rules: &rules,
        estimates: &estimates,
        money: &money,
    };
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    cledion_scan::scan(root, "flags", "2026-12-09T00:00:00Z".into(), &opts, &cx)
        .unwrap()
        .file
}

fn repo(tmp: &Path, files: &[(&str, &str)]) -> PathBuf {
    let root = tmp.join("repo");
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

const LOOPS_PY: &str = "import anthropic

client = anthropic.Anthropic(max_retries=4)


def agent(messages):
    while True:
        try:
            reply = client.messages.create(model=\"claude-haiku-5-5\", max_tokens=99, messages=messages)
        except anthropic.APIError as e:
            raise e
        if reply.stop_reason != \"tool_use\":
            return reply
        messages.append({\"role\": \"user\", \"content\": \"tool result\"})


def retry(messages):
    while True:
        try:
            return client.messages.create(model=\"claude-haiku-5-5\", max_tokens=99, messages=messages)
        except anthropic.APIError:
            continue
";

const TEXT_PY: &str = "from django.conf import settings
import anthropic

client = anthropic.Anthropic(timeout=20)


def links(text):
    result = client.messages.create(model=\"claude-haiku-5-5\", max_tokens=99, messages=[{\"role\": \"user\", \"content\": text}])
    answer = result.content[0].text
    if \"http\" in answer and answer.find(\"short\") >= 0:
        answer = answer.replace(\"short\", \"long\")
    return answer


def fields(text):
    result = client.messages.create(model=\"claude-haiku-5-5\", max_tokens=99, messages=[{\"role\": \"user\", \"content\": text}])
    return result.content[0].text.split(\",\")


def summary(text):
    model = settings.SUMMARY_MODEL
    return client.messages.create(model=model, max_tokens=99, messages=[{\"role\": \"user\", \"content\": text}])
";

const DJANGO_TESTS_PY: &str = "import anthropic

client = anthropic.Anthropic(timeout=20)


def test_reply():
    return client.messages.create(model=\"claude-haiku-5-5\", max_tokens=9, messages=[])
";

#[test]
fn only_a_caught_error_called_again_is_an_unbounded_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/loops.py", LOOPS_PY)]);
    let file = scan(&root);
    let unbounded: Vec<(u32, bool)> = file
        .call_sites
        .iter()
        .map(|s| (s.line, s.facts.retries_unbounded))
        .collect();
    assert_eq!(unbounded, [(9, false), (20, true)]);
}

#[test]
fn searching_an_answer_is_no_parsing_and_a_settings_model_is_a_variable() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/text.py", TEXT_PY)]);
    let file = scan(&root);
    let parsed: Vec<(u32, bool)> = file
        .call_sites
        .iter()
        .map(|s| (s.line, s.facts.string_parsed))
        .collect();
    assert_eq!(parsed, [(8, false), (16, true), (22, false)]);
    let model = serde_json::to_value(&file.call_sites[2].model).unwrap();
    assert_eq!(model, serde_json::json!({"variable": "model"}));
}

#[test]
fn djangos_test_modules_and_conftest_are_tests() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/hooks/tests.py", DJANGO_TESTS_PY),
            ("app/hooks/api_tests.py", DJANGO_TESTS_PY),
            ("app/conftest.py", DJANGO_TESTS_PY),
            ("app/hooks/views.py", DJANGO_TESTS_PY),
        ],
    );
    let file = scan(&root);
    let paths: Vec<&str> = file.call_sites.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(paths, ["app/hooks/views.py"]);
    assert_eq!(file.counts.left_out_files.get("test"), Some(&3));
}
