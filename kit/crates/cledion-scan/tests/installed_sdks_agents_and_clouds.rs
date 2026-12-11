//! The catalog against the real SDK packages (the comparison of 9 Dec 2026):
//! LangGraph's prebuilt agent (`create_react_agent`, `createReactAgent`), Anthropic's cloud
//! clients (Foundry, AWS, Bedrock Mantle, Google Cloud, the `Client` alias, and Node's bedrock,
//! vertex and foundry SDKs), with a message thread, sessions and the legacy completions, the
//! LangChain classes the catalog lacked, and the chain calls that keep a model's class
//! (`.bind()`, `.with_fallbacks()`, `.withFallbacks()`).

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
    cledion_scan::scan(
        root,
        "agents-and-clouds",
        "2026-12-10T00:00:00Z".into(),
        &opts,
        &cx,
    )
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

/// The sites of one file: line, library, method, provider and whether it is priced.
fn sites(file: &ScanFile, path: &str) -> Vec<(u32, String, String, String, bool)> {
    file.call_sites
        .iter()
        .filter(|s| s.path == path)
        .map(|s| {
            (
                s.line,
                s.library.clone(),
                s.method.clone(),
                s.provider.clone(),
                s.priced,
            )
        })
        .collect()
}

fn s(
    line: u32,
    library: &str,
    method: &str,
    provider: &str,
    priced: bool,
) -> (u32, String, String, String, bool) {
    (line, library.into(), method.into(), provider.into(), priced)
}

/// One file's leads: line, library and state.
fn leads(file: &ScanFile, path: &str) -> Vec<(u32, String, String)> {
    let v = serde_json::to_value(&file.leads).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .filter(|l| l["path"] == path)
        .map(|l| {
            (
                l["line"].as_u64().unwrap() as u32,
                l["library"].as_str().unwrap().to_string(),
                l["state"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn l(line: u32, library: &str, state: &str) -> (u32, String, String) {
    (line, library.into(), state.into())
}

const GRAPH_PY: &str = "from langgraph.prebuilt import create_react_agent
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model=\"gpt-4o-mini\", timeout=30)
agent = create_react_agent(llm, tools=[])
by_name = create_react_agent(\"anthropic:claude-haiku-5-5\", tools=[])


async def run(text):
    a = agent.invoke({\"messages\": [(\"user\", text)]})
    b = await by_name.ainvoke({\"messages\": [(\"user\", text)]})
    return a, b
";

const GRAPH_TS: &str = "import { createReactAgent } from \"@langchain/langgraph/prebuilt\";
import { ChatAnthropic } from \"@langchain/anthropic\";
const llm = new ChatAnthropic({ model: \"claude-haiku-5-5\" });
const agent = createReactAgent({ llm, tools: [] });
export async function run(text: string) {
  return agent.invoke({ messages: [{ role: \"user\", content: text }] });
}
";

#[test]
fn a_langgraph_prebuilt_agent_runs_its_model() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/graph.py", GRAPH_PY), ("web/graph.ts", GRAPH_TS)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/graph.py"),
        [
            s(10, "langchain", "invoke", "openai", true),
            s(11, "langchain", "ainvoke", "anthropic", true),
        ]
    );
    assert_eq!(
        leads(&file, "app/graph.py"),
        [
            l(1, "langchain", "explained_by_scan"),
            l(2, "langchain", "explained_by_scan"),
        ]
    );
    assert_eq!(
        sites(&file, "web/graph.ts"),
        [s(6, "@langchain", "invoke", "anthropic", true)]
    );
    assert_eq!(
        leads(&file, "web/graph.ts"),
        [
            l(1, "@langchain", "explained_by_scan"),
            l(2, "@langchain", "explained_by_scan"),
        ]
    );
}

const CLOUDS_PY: &str = "import anthropic

foundry = anthropic.AnthropicFoundry()
aws = anthropic.AsyncAnthropicAWS()
mantle = anthropic.AnthropicBedrockMantle()
gcloud = anthropic.AnthropicGoogleCloud()
alias = anthropic.Client()


async def run(text):
    a = foundry.messages.create(model=\"claude-haiku-5-5\", max_tokens=9, messages=[])
    b = await aws.messages.create(model=\"claude-haiku-5-5\", max_tokens=9, messages=[])
    c = mantle.messages.create(model=\"claude-haiku-5-5\", max_tokens=9, messages=[])
    d = gcloud.messages.create(model=\"claude-haiku-5-5\", max_tokens=9, messages=[])
    e = alias.messages.create(model=\"claude-haiku-5-5\", max_tokens=9, messages=[])
    thread = alias.beta.messages.thread(model=\"claude-haiku-5-5\", max_tokens=9)
    f = thread.send(text)
    g = alias.beta.sessions.create(agent=\"a\", initial_events=[])
    h = alias.completions.create(model=\"claude-2.1\", max_tokens_to_sample=9, prompt=text)
    return a, b, c, d, e, f, g, h
";

const CLOUDS_TS: &str = "import { AnthropicBedrock } from \"@anthropic-ai/bedrock-sdk\";
import { AnthropicVertex } from \"@anthropic-ai/vertex-sdk\";
import AnthropicFoundry from \"@anthropic-ai/foundry-sdk\";
const bedrock = new AnthropicBedrock();
const vertex = new AnthropicVertex();
const foundry = new AnthropicFoundry();
export async function run() {
  const a = await bedrock.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 9, messages: [] });
  const b = await vertex.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 9, messages: [] });
  const c = await foundry.beta.messages.toolRunner({ model: \"claude-haiku-5-5\", max_tokens: 9, messages: [], tools: [] });
  return [a, b, c];
}
";

#[test]
fn anthropics_cloud_clients_threads_sessions_and_legacy_completions_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/clouds.py", CLOUDS_PY), ("web/clouds.ts", CLOUDS_TS)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/clouds.py"),
        [
            s(11, "anthropic", "messages.create", "foundry", true),
            s(12, "anthropic", "messages.create", "aws", true),
            s(13, "anthropic", "messages.create", "bedrock", true),
            s(14, "anthropic", "messages.create", "vertex", true),
            s(15, "anthropic", "messages.create", "anthropic", true),
            s(17, "anthropic", "send", "anthropic", true),
            // A session starts a hosted agent's turn: not priced.
            s(18, "anthropic", "beta.sessions.create", "anthropic", false),
            s(19, "anthropic", "completions.create", "anthropic", true),
        ]
    );
    assert_eq!(
        sites(&file, "web/clouds.ts"),
        [
            s(8, "@anthropic-ai/sdk", "messages.create", "bedrock", true),
            s(9, "@anthropic-ai/sdk", "messages.create", "vertex", true),
            s(
                10,
                "@anthropic-ai/sdk",
                "beta.messages.toolRunner",
                "foundry",
                true
            ),
        ]
    );
    assert_eq!(
        leads(&file, "web/clouds.ts"),
        [
            l(1, "@anthropic-ai/sdk", "explained_by_scan"),
            l(2, "@anthropic-ai/sdk", "explained_by_scan"),
            l(3, "@anthropic-ai/sdk", "explained_by_scan"),
        ]
    );
}

const CLASSES_PY: &str = "from langchain_nvidia_ai_endpoints import ChatNVIDIA
from langchain_aws import ChatAnthropicBedrock
from langchain_huggingface import ChatHuggingFace

nv = ChatNVIDIA(model=\"meta/llama-3.1-8b-instruct\")
claude = ChatAnthropicBedrock(model=\"anthropic.claude-haiku-5-5\")
hf = ChatHuggingFace(llm=None)


def run(text):
    return nv.invoke(text), claude.invoke(text), hf.stream_events(text)
";

const CLASSES_TS: &str = "import { ChatOpenAIResponses } from \"@langchain/openai\";
import { ChatCerebras } from \"@langchain/cerebras\";
const responses = new ChatOpenAIResponses({ model: \"gpt-5-mini\" });
const cerebras = new ChatCerebras({ model: \"llama3.1-8b\" });
export async function run(text: string) {
  const a = await responses.invoke(text);
  const b = await cerebras.streamV2(text);
  return [a, b];
}
";

#[test]
fn the_langchain_classes_the_catalog_lacked_are_models() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/classes.py", CLASSES_PY),
            ("web/classes.ts", CLASSES_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/classes.py"),
        [
            s(11, "langchain", "invoke", "nvidia", false),
            s(11, "langchain", "invoke", "bedrock", true),
            s(11, "langchain", "stream_events", "huggingface", false),
        ]
    );
    assert_eq!(
        sites(&file, "web/classes.ts"),
        [
            s(6, "@langchain", "invoke", "openai", true),
            s(7, "@langchain", "streamV2", "cerebras", false),
        ]
    );
}

const CHAINS_PY: &str = "from langchain_openai import ChatOpenAI
from langchain_anthropic import ChatAnthropic

llm = ChatOpenAI(model=\"gpt-4o-mini\", timeout=30)
backup = ChatAnthropic(model=\"claude-haiku-5-5\")


def run(text):
    a = llm.bind(stop=[\"END\"]).invoke(text)
    b = llm.with_fallbacks([backup]).invoke(text)
    return a, b
";

const CHAINS_TS: &str = "import { ChatOpenAI } from \"@langchain/openai\";
import { ChatAnthropic } from \"@langchain/anthropic\";
const model = new ChatOpenAI({ model: \"gpt-4o-mini\" });
const backup = new ChatAnthropic({ model: \"claude-haiku-5-5\" });
export async function run(text: string) {
  return model.withFallbacks([backup]).invoke(text);
}
";

#[test]
fn bind_and_fallbacks_keep_the_models_class() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/chains.py", CHAINS_PY), ("web/chains.ts", CHAINS_TS)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/chains.py"),
        [
            s(9, "langchain", "invoke", "openai", true),
            s(10, "langchain", "invoke", "openai", true),
        ]
    );
    assert_eq!(
        sites(&file, "web/chains.ts"),
        [s(6, "@langchain", "invoke", "openai", true)]
    );
}
