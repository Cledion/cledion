//! A callee bound to two libraries by a switch makes one call per library at that site, each
//! explaining its own lead; a client bound to one library's clients of several providers names
//! them all, never the last branch alone, and is priced only when each one is.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{LeadState, ScanFile};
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
    cledion_scan::scan(root, "routes", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// `completion` is litellm's function or the OpenAI client's method, by a setting.
const SWITCH: &str = "import os

if os.environ.get(\"USE_LITELLM\") == \"true\":
    import litellm
    completion = litellm.completion
else:
    from openai import OpenAI
    client = OpenAI(timeout=30)
    completion = client.chat.completions.create


def handle(prompt):
    return completion(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": prompt}])
";

/// The client is Anthropic's own, Vertex's or Bedrock's, by a setting.
const PROVIDERS: &str = "import os

from anthropic import Anthropic, AnthropicBedrock, AnthropicVertex


def sampling_loop(provider, messages):
    if provider == \"anthropic\":
        client = Anthropic(api_key=os.environ[\"KEY\"], max_retries=4)
    elif provider == \"vertex\":
        client = AnthropicVertex()
    else:
        client = AnthropicBedrock()
    return client.messages.create(model=\"claude-x\", max_tokens=100, messages=messages)
";

/// The same choice in a conditional expression.
const TERNARY: &str = "from anthropic import AsyncAnthropic, AsyncAnthropicBedrock


class Agent:
    def __init__(self, settings):
        self.client = AsyncAnthropicBedrock() if settings.bedrock else AsyncAnthropic()

    async def ask(self, messages):
        return await self.client.messages.create(model=\"claude-x\", max_tokens=9, messages=messages)
";

/// The model is Anthropic's or OpenAI's LangChain class, by a setting.
const CLASSES: &str = "import os

from langchain_anthropic import ChatAnthropic
from langchain_openai import ChatOpenAI


def ask(text):
    if os.environ.get(\"LLM\") == \"anthropic\":
        llm = ChatAnthropic(model=\"claude-haiku-5-5\")
    else:
        llm = ChatOpenAI(model=\"gpt-5.6-luna\")
    return llm.invoke(text)
";

/// The model is Anthropic's LangChain class or Groq's, by a setting: the audit prices one of the
/// two providers.
const PRICED_OR_NOT: &str = "import os

from langchain_anthropic import ChatAnthropic
from langchain_groq import ChatGroq


def ask(text):
    if os.environ.get(\"LLM\") == \"anthropic\":
        llm = ChatAnthropic(model=\"claude-haiku-5-5\")
    else:
        llm = ChatGroq(model=\"llama-3.3-70b-versatile\")
    return llm.invoke(text)
";

/// The client is a local Ollama server's or OpenAI's, by a setting: the two differ only by their
/// base URL.
const ADDRESSES: &str = "import os

from openai import OpenAI


def ask(text):
    if os.environ.get(\"LOCAL\"):
        client = OpenAI(base_url=\"http://localhost:11434/v1\")
    else:
        client = OpenAI()
    return client.chat.completions.create(model=\"m\", messages=[])
";

#[test]
fn a_callee_bound_to_two_libraries_is_one_call_per_library() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/handler.py", SWITCH)]);
    let file = scan(&root);
    let mut got: Vec<(u32, String, String, u32)> = file
        .call_sites
        .iter()
        .map(|s| {
            (
                s.line,
                s.library.clone(),
                s.method.clone(),
                s.facts.calls_in_function,
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            (13, "litellm".into(), "completion".into(), 1),
            (13, "openai".into(), "chat.completions.create".into(), 1),
        ]
    );
    let leads: Vec<(u32, &str, LeadState)> = file
        .leads
        .iter()
        .map(|l| (l.line, l.library.as_str(), l.state))
        .collect();
    assert_eq!(
        leads,
        [
            (4, "litellm", LeadState::ExplainedByScan),
            (7, "openai", LeadState::ExplainedByScan),
        ]
    );
    assert_eq!(file.processes.len(), 1);
    assert_eq!(file.processes[0].call_sites.len(), 2);
    // Each binding is read with its own client: the OpenAI one carries its timeout.
    let openai = file
        .call_sites
        .iter()
        .find(|s| s.library == "openai")
        .unwrap();
    assert!(openai.facts.timeout_set);
    assert!(file.processes.iter().all(|p| !p
        .outcome
        .reasons
        .iter()
        .any(|r| r.rule == "several_calls")));
}

#[test]
fn a_client_bound_to_several_providers_names_them_all() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/loop.py", PROVIDERS), ("app/agent.py", TERNARY)],
    );
    let file = scan(&root);
    let mut got: Vec<(String, u32, String, String)> = file
        .call_sites
        .iter()
        .map(|s| {
            (
                s.path.clone(),
                s.line,
                s.library.clone(),
                s.provider.clone(),
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            (
                "app/agent.py".into(),
                9,
                "anthropic".into(),
                "bedrock or anthropic".into()
            ),
            (
                "app/loop.py".into(),
                13,
                "anthropic".into(),
                "anthropic or vertex or bedrock".into()
            ),
        ]
    );
}

/// Clients of one library that differ only by their class (LangChain's) or by their base URL
/// name every provider too, and the tracer follows each class's own provider.
#[test]
fn clients_that_differ_by_class_or_by_address_name_every_provider() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/chain.py", CLASSES), ("app/local.py", ADDRESSES)],
    );
    let file = scan(&root);
    let mut got: Vec<(String, u32, String, String)> = file
        .call_sites
        .iter()
        .map(|s| {
            (
                s.path.clone(),
                s.line,
                s.library.clone(),
                s.provider.clone(),
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            (
                "app/chain.py".into(),
                12,
                "langchain".into(),
                "anthropic or openai".into()
            ),
            (
                "app/local.py".into(),
                11,
                "openai".into(),
                "ollama or openai".into()
            ),
        ]
    );
    let tracer = serde_json::to_value(&file.tracer).unwrap();
    let python = &tracer["python"];
    assert_eq!(
        python["libraries"],
        serde_json::json!([
            {"library": "langchain", "guide": "capture/guides/anthropic.md"},
            {"library": "langchain", "guide": "capture/guides/python-openai.md"},
            {"library": "openai", "guide": "capture/guides/python-openai.md"},
        ]),
        "{python}"
    );
    let line = python["line"].as_str().unwrap_or("");
    assert!(!line.contains("No guide covers"), "{line}");
}

/// Where the switch's site meets the rule that prices a framework's call only when the audit
/// prices its provider: the one site is priced only when every provider it may go to is.
#[test]
fn a_site_bound_to_several_providers_is_priced_only_when_each_one_is() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/both.py", CLASSES), ("app/mixed.py", PRICED_OR_NOT)],
    );
    let file = scan(&root);
    let mut got: Vec<(String, u32, String, bool)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line, s.provider.clone(), s.priced))
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            ("app/both.py".into(), 12, "anthropic or openai".into(), true),
            ("app/mixed.py".into(), 12, "anthropic or groq".into(), false),
        ]
    );
}
