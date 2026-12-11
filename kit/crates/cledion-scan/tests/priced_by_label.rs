//! A call's `priced` follows the provider its label names, for the OpenAI SDK and the frameworks
//! alike: a client pointed at Groq, at a local server (`self-hosted`, `ollama`) or at an address
//! the kit does not know (`openai-compatible (...)`) is not priced, whatever its class; a plain
//! OpenAI client stays priced; and a site a switch binds to several providers is priced only when
//! each one is. A lead follows the calls that explain it: priced only when each one is.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{LeadKind, ScanFile};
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
    cledion_scan::scan(root, "labels", "2026-12-10T00:00:00Z".into(), &opts, &cx)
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

/// Each call site's file, line, library, provider and `priced`, sorted.
fn priced(file: &ScanFile) -> Vec<(String, u32, String, String, bool)> {
    let mut got: Vec<(String, u32, String, String, bool)> = file
        .call_sites
        .iter()
        .map(|s| {
            (
                s.path.clone(),
                s.line,
                s.library.clone(),
                s.provider.clone(),
                s.priced,
            )
        })
        .collect();
    got.sort();
    got
}

fn at(
    path: &str,
    line: u32,
    library: &str,
    provider: &str,
    priced: bool,
) -> (String, u32, String, String, bool) {
    (path.into(), line, library.into(), provider.into(), priced)
}

/// A Python client of the OpenAI SDK made with these arguments, called once on line 7.
fn sdk(args: &str) -> String {
    format!(
        "from openai import OpenAI\n\nclient = OpenAI({args})\n\n\ndef ask(text):\n    return client.chat.completions.create(model=\"m\", messages=[])\n"
    )
}

/// LangChain's OpenAI class pointed at Groq, beside LangChain's own Groq class.
const CHAIN_GROQ: &str = r#"from langchain_groq import ChatGroq
from langchain_openai import ChatOpenAI

pointed = ChatOpenAI(model="llama-3.3-70b-versatile", base_url="https://api.groq.com/openai/v1")
native = ChatGroq(model="llama-3.3-70b-versatile")


def ask(text):
    a = pointed.invoke(text)
    b = native.invoke(text)
    return a, b
"#;

#[test]
fn a_client_pointed_at_groq_is_not_priced_whatever_its_class() {
    let tmp = tempfile::tempdir().unwrap();
    let groq = sdk("base_url=\"https://api.groq.com/openai/v1\", timeout=30");
    let plain = sdk("timeout=30");
    let official = sdk("base_url=\"https://api.openai.com/v1\", timeout=30");
    let root = repo(
        tmp.path(),
        &[
            ("app/chain.py", CHAIN_GROQ),
            ("app/groq.py", groq.as_str()),
            ("app/plain.py", plain.as_str()),
            ("app/official.py", official.as_str()),
        ],
    );
    assert_eq!(
        priced(&scan(&root)),
        [
            at("app/chain.py", 9, "langchain", "groq", false),
            at("app/chain.py", 10, "langchain", "groq", false),
            at("app/groq.py", 7, "openai", "groq", false),
            at("app/official.py", 7, "openai", "openai", true),
            at("app/plain.py", 7, "openai", "openai", true),
        ]
    );
}

/// The client is OpenAI's own or Groq's through the OpenAI SDK, by a setting.
const SDK_SWITCH: &str = "import os

from openai import OpenAI


def ask(text):
    if os.environ.get(\"FAST\"):
        client = OpenAI(base_url=\"https://api.groq.com/openai/v1\")
    else:
        client = OpenAI()
    return client.chat.completions.create(model=\"m\", messages=[])
";

/// The same choice with LangChain's OpenAI class.
const CHAIN_SWITCH: &str = "import os

from langchain_openai import ChatOpenAI


def ask(text):
    if os.environ.get(\"FAST\"):
        llm = ChatOpenAI(model=\"m\", base_url=\"https://api.groq.com/openai/v1\")
    else:
        llm = ChatOpenAI(model=\"m\")
    return llm.invoke(text)
";

#[test]
fn a_switch_with_one_groq_branch_is_not_priced() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/sdk.py", SDK_SWITCH), ("app/chain.py", CHAIN_SWITCH)],
    );
    assert_eq!(
        priced(&scan(&root)),
        [
            at("app/chain.py", 11, "langchain", "groq or openai", false),
            at("app/sdk.py", 11, "openai", "groq or openai", false),
        ]
    );
}

/// LangChain's OpenAI class pointed at a server in the same compose file, and its Ollama class.
const CHAIN_LOCAL: &str = r#"from langchain_ollama import ChatOllama
from langchain_openai import ChatOpenAI

served = ChatOpenAI(model="qwen", base_url="http://vllm:8000/v1", api_key="none")
local = ChatOllama(model="llama3.2")


def ask(text):
    a = served.invoke(text)
    b = local.invoke(text)
    return a, b
"#;

/// Ollama's own client.
const OLLAMA: &str = "import ollama


def ask(text):
    return ollama.chat(model=\"llama3.2\", messages=[{\"role\": \"user\", \"content\": text}])
";

#[test]
fn a_local_server_or_an_address_the_kit_does_not_know_is_not_priced() {
    let tmp = tempfile::tempdir().unwrap();
    let ollama_port = sdk("base_url=\"http://localhost:11434/v1\", timeout=30");
    let local = sdk("base_url=\"http://localhost:1234/v1\", timeout=30");
    let unknown_host = sdk("base_url=\"https://llm.example.test/v1\", timeout=30");
    let setting = sdk("base_url=os.environ[\"LLM_BASE_URL\"], timeout=30").replace(
        "from openai import OpenAI\n",
        "import os\n\nfrom openai import OpenAI\n",
    );
    let root = repo(
        tmp.path(),
        &[
            ("app/chain.py", CHAIN_LOCAL),
            ("app/native.py", OLLAMA),
            ("app/ollama_port.py", ollama_port.as_str()),
            ("app/local.py", local.as_str()),
            ("app/unknown_host.py", unknown_host.as_str()),
            ("app/setting.py", setting.as_str()),
        ],
    );
    assert_eq!(
        priced(&scan(&root)),
        [
            at("app/chain.py", 9, "langchain", "self-hosted", false),
            at("app/chain.py", 10, "langchain", "ollama", false),
            at("app/local.py", 7, "openai", "self-hosted", false),
            at("app/native.py", 5, "ollama", "ollama", false),
            at("app/ollama_port.py", 7, "openai", "ollama", false),
            at(
                "app/setting.py",
                9,
                "openai",
                "openai-compatible (base URL from LLM_BASE_URL)",
                false
            ),
            at(
                "app/unknown_host.py",
                7,
                "openai",
                "openai-compatible (base URL llm.example.test)",
                false
            ),
        ]
    );
}

/// Each import lead's file, line, library and `priced`, sorted.
fn import_leads(file: &ScanFile) -> Vec<(String, u32, String, bool)> {
    let mut got: Vec<(String, u32, String, bool)> = file
        .leads
        .iter()
        .filter(|l| l.kind == LeadKind::Import)
        .map(|l| (l.path.clone(), l.line, l.library.clone(), l.priced))
        .collect();
    got.sort();
    got
}

fn lead(path: &str, line: u32, library: &str, priced: bool) -> (String, u32, String, bool) {
    (path.into(), line, library.into(), priced)
}

/// Two clients of one SDK in one file: OpenAI's own, and one pointed at Groq.
const BOTH: &str = "from openai import OpenAI

plain = OpenAI(timeout=30)
fast = OpenAI(base_url=\"https://api.groq.com/openai/v1\", timeout=30)


def ask(text):
    a = plain.chat.completions.create(model=\"m\", messages=[])
    b = fast.chat.completions.create(model=\"m\", messages=[])
    return a, b
";

/// LangChain's Ollama class.
const CHAIN_OLLAMA: &str = "from langchain_ollama import ChatOllama

llm = ChatOllama(model=\"llama3.2\")


def ask(text):
    return llm.invoke(text)
";

/// Ollama's own client, in TypeScript.
const OLLAMA_TS: &str = "import ollama from \"ollama\";
export async function ask(text: string) {
  return ollama.chat({ model: \"llama3.2\", messages: [] });
}
";

#[test]
fn a_lead_is_priced_only_when_each_call_it_explains_is() {
    let tmp = tempfile::tempdir().unwrap();
    let groq = sdk("base_url=\"https://api.groq.com/openai/v1\", timeout=30");
    let plain = sdk("timeout=30");
    let root = repo(
        tmp.path(),
        &[
            ("app/both.py", BOTH),
            ("app/chain.py", CHAIN_OLLAMA),
            ("app/groq.py", groq.as_str()),
            ("app/local.py", OLLAMA),
            ("app/plain.py", plain.as_str()),
            ("app/unused.py", "import ollama\n"),
            ("web/local.ts", OLLAMA_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        priced(&file),
        [
            at("app/both.py", 8, "openai", "openai", true),
            at("app/both.py", 9, "openai", "groq", false),
            at("app/chain.py", 7, "langchain", "ollama", false),
            at("app/groq.py", 7, "openai", "groq", false),
            at("app/local.py", 5, "ollama", "ollama", false),
            at("app/plain.py", 7, "openai", "openai", true),
            at("web/local.ts", 3, "ollama", "ollama", false),
        ]
    );
    // Each lead the calls explain is priced only when each of its calls is; an import no call
    // explains is priced as its library is, and ollama's never is.
    assert_eq!(
        import_leads(&file),
        [
            lead("app/both.py", 1, "openai", false),
            lead("app/chain.py", 1, "langchain", false),
            lead("app/groq.py", 1, "openai", false),
            lead("app/local.py", 1, "ollama", false),
            lead("app/plain.py", 1, "openai", true),
            lead("app/unused.py", 1, "ollama", false),
            lead("web/local.ts", 1, "ollama", false),
        ]
    );
}

/// An Azure AI Foundry resource's address (`azure`) is Azure's own service, as `azure_openai` is:
/// the price list prices its calls by their model, so the OpenAI SDK pointed at it stays priced,
/// and so does the import its call explains.
#[test]
fn an_openai_client_at_an_azure_ai_foundry_address_is_priced() {
    let tmp = tempfile::tempdir().unwrap();
    let foundry = sdk("base_url=\"https://myres.services.ai.azure.com/openai/v1\", timeout=30");
    let models = sdk("base_url=\"https://myres.models.ai.azure.com\", timeout=30");
    let root = repo(
        tmp.path(),
        &[
            ("app/foundry.py", foundry.as_str()),
            ("app/models.py", models.as_str()),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        priced(&file),
        [
            at("app/foundry.py", 7, "openai", "azure", true),
            at("app/models.py", 7, "openai", "azure", true),
        ]
    );
    assert_eq!(
        import_leads(&file),
        [
            lead("app/foundry.py", 1, "openai", true),
            lead("app/models.py", 1, "openai", true),
        ]
    );
}
