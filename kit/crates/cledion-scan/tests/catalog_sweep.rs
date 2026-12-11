//! The catalog's completeness check: the methods that run a model that the first sweep missed.
//! The Claude Agent SDK's `query()` and client (Python `claude_agent_sdk` and `claude_code_sdk`,
//! Node `@anthropic-ai/claude-agent-sdk`), OpenAI's realtime sessions, batches and videos, Gemini's
//! live sessions and batches, LangChain's agents and text models, LlamaIndex's embeddings, a
//! litellm router, Bedrock's async invokes, reranking and Node agent commands, the AI SDK's agents
//! and ollama's Node embeddings. Each is found, `priced` false where the audit cannot price it from
//! tokens (a batch, a realtime or live session, a video, a hosted or local agent's turns), and
//! the calls beside them that run no model are left out.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::catalog::{self, Family};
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
    cledion_scan::scan(root, "sweep", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// The sites of one file: line, library, method and whether it is priced.
fn sites(file: &ScanFile, path: &str) -> Vec<(u32, String, String, bool)> {
    let v = serde_json::to_value(&file.call_sites).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .filter(|s| s["path"] == path)
        .map(|s| {
            (
                s["line"].as_u64().unwrap() as u32,
                s["library"].as_str().unwrap().to_string(),
                s["method"].as_str().unwrap().to_string(),
                s["priced"].as_bool().unwrap_or(true),
            )
        })
        .collect()
}

fn s(line: u32, library: &str, method: &str, priced: bool) -> (u32, String, String, bool) {
    (line, library.into(), method.into(), priced)
}

/// The providers and models of one file's sites, as the scan file writes them.
fn providers_and_models(file: &ScanFile, path: &str) -> Vec<(String, serde_json::Value)> {
    let v = serde_json::to_value(&file.call_sites).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .filter(|s| s["path"] == path)
        .map(|s| {
            (
                s["provider"].as_str().unwrap().to_string(),
                s["model"].clone(),
            )
        })
        .collect()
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

const AGENT_PY: &str = "from claude_agent_sdk import ClaudeAgentOptions, ClaudeSDKClient, query

OPTIONS = ClaudeAgentOptions(model=\"claude-sonnet-5-5\", max_turns=3)


async def ask(text):
    async for message in query(prompt=text, options=OPTIONS):
        print(message)


async def chat(text):
    async with ClaudeSDKClient(options=OPTIONS) as client:
        await client.query(text)
        async for message in client.receive_response():
            print(message)


def rows(db):
    return db.query(\"select 1\")
";

const SESSION_PY: &str = "from claude_code_sdk import ClaudeSDKClient


async def run_session(client: ClaudeSDKClient, message: str):
    await client.query(message)
    async for reply in client.receive_response():
        yield reply
";

const AGENT_TS: &str = "import { query } from \"@anthropic-ai/claude-agent-sdk\";
export async function ask(prompt: string) {
  for await (const message of query({ prompt, options: { model: \"claude-sonnet-5-5\", maxTurns: 3 } })) {
    console.log(message);
  }
}
";

#[test]
fn the_claude_agent_sdks_query_and_client_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/agent.py", AGENT_PY),
            ("agents/session.py", SESSION_PY),
            ("web/agent.ts", AGENT_TS),
        ],
    );
    let file = scan(&root);
    // A query and a client's query run the agent's turns: calls, not priced (the SDK's own
    // process calls the model, out of the app's traces). A `.query` on another object is none.
    assert_eq!(
        sites(&file, "app/agent.py"),
        [
            s(7, "claude-agent-sdk", "query", false),
            s(13, "claude-agent-sdk", "query", false),
        ]
    );
    assert_eq!(
        sites(&file, "agents/session.py"),
        [s(5, "claude-code-sdk", "query", false)]
    );
    assert_eq!(
        sites(&file, "web/agent.ts"),
        [s(3, "@anthropic-ai/claude-agent-sdk", "query", false)]
    );
    let model = serde_json::json!({"literal": "claude-sonnet-5-5"});
    assert_eq!(
        providers_and_models(&file, "app/agent.py"),
        [
            ("anthropic".to_string(), model.clone()),
            ("anthropic".to_string(), model.clone()),
        ]
    );
    assert_eq!(
        providers_and_models(&file, "web/agent.ts"),
        [("anthropic".to_string(), model)]
    );
    // Each import is a lead, explained by the calls found beside it; one used only as a
    // parameter's type is its file's only import of the library, so a lead too, and the call
    // through the typed parameter is found and explains it.
    assert_eq!(
        leads(&file, "app/agent.py"),
        [l(1, "claude-agent-sdk", "explained_by_scan")]
    );
    assert_eq!(
        leads(&file, "agents/session.py"),
        [l(1, "claude-code-sdk", "explained_by_scan")]
    );
    assert_eq!(
        leads(&file, "web/agent.ts"),
        [l(1, "@anthropic-ai/claude-agent-sdk", "explained_by_scan")]
    );
    // An `--add` entry may name them: read as Anthropic's, not priced.
    for library in [
        "claude-agent-sdk",
        "claude-code-sdk",
        "@anthropic-ai/claude-agent-sdk",
        "@anthropic-ai/claude-code",
    ] {
        let read = catalog::library_read(library).unwrap();
        assert_eq!(
            (read.family, read.provider, read.priced),
            (Family::Anthropic, Some("anthropic"), false),
            "{library}"
        );
    }
}

const VOICE_PY: &str = "from openai import AsyncOpenAI

client = AsyncOpenAI()


async def talk(text, batch_file):
    async with client.realtime.connect(model=\"gpt-realtime\") as conn:
        await conn.session.update(session={\"type\": \"realtime\"})
    job = await client.batches.create(input_file_id=batch_file, endpoint=\"/v1/chat/completions\", completion_window=\"24h\")
    clip = await client.videos.create(model=\"sora-2\", prompt=text)
    return job, clip
";

const REALTIME_PY: &str = "import openai


class Realtime:
    def __init__(self, client: openai.AsyncOpenAI):
        self.client = client

    async def open(self):
        return self.client.realtime.connect(model=\"gpt-realtime\")
";

const VOICE_TS: &str = "import { OpenAIRealtimeWS } from \"openai/realtime/ws\";
import OpenAI from \"openai\";
const client = new OpenAI();
export async function talk() {
  const rt = new OpenAIRealtimeWS({ model: \"gpt-realtime\" });
  const other = await OpenAIRealtimeWS.create(client, { model: \"gpt-realtime\" });
  const batch = await client.batches.create({ input_file_id: \"f\", endpoint: \"/v1/responses\", completion_window: \"24h\" });
  return [rt, other, batch];
}
";

#[test]
fn openai_realtime_sessions_batches_and_videos_are_calls_not_priced() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/voice.py", VOICE_PY),
            ("app/realtime.py", REALTIME_PY),
            ("web/voice.ts", VOICE_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/voice.py"),
        [
            s(7, "openai", "realtime.connect", false),
            s(9, "openai", "batches.create", false),
            s(10, "openai", "videos.create", false),
        ]
    );
    // On a client passed in, read by the client class its parameter's type names (with no type,
    // the call is none, and the file's import stays a lead).
    assert_eq!(
        sites(&file, "app/realtime.py"),
        [s(9, "openai", "realtime.connect", false)]
    );
    assert_eq!(
        sites(&file, "web/voice.ts"),
        [
            s(5, "openai", "OpenAIRealtimeWS", false),
            s(6, "openai", "OpenAIRealtimeWS.create", false),
            s(7, "openai", "batches.create", false),
        ]
    );
}

const LIVE_PY: &str = "from google import genai

client = genai.Client()


async def run(text, image):
    async with client.aio.live.connect(model=\"gemini-live-2.5-flash\", config={}) as session:
        await session.send_client_content(turns=[])
    a = await client.aio.models.generate_videos(model=\"veo-3.1-generate-preview\", prompt=text)
    b = client.models.segment_image(model=\"image-segmentation-001\", source=image)
    c = client.batches.create(model=\"gemini-2.5-flash\", src=\"files/x\")
    return a, b, c
";

const LIVE_TS: &str = "import { GoogleGenAI } from \"@google/genai\";
const ai = new GoogleGenAI({});
export async function run() {
  const session = await ai.live.connect({ model: \"gemini-live-2.5-flash\", callbacks: {} });
  const batch = await ai.batches.create({ model: \"gemini-2.5-flash\", src: \"files/x\" });
  return [session, batch];
}
";

const ANTHROPIC_TS: &str = "import Anthropic from \"@anthropic-ai/sdk\";
const client = new Anthropic();
export async function run() {
  return client.messages.batches.create({ requests: [] });
}
";

#[test]
fn gemini_live_sessions_and_batches_are_calls_and_no_batch_is_priced() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/live.py", LIVE_PY),
            ("web/live.ts", LIVE_TS),
            ("web/batch.ts", ANTHROPIC_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/live.py"),
        [
            s(7, "google-genai", "aio.live.connect", false),
            s(9, "google-genai", "aio.models.generate_videos", false),
            s(10, "google-genai", "models.segment_image", false),
            s(11, "google-genai", "batches.create", false),
        ]
    );
    assert_eq!(
        sites(&file, "web/live.ts"),
        [
            s(4, "@google/genai", "live.connect", false),
            s(5, "@google/genai", "batches.create", false),
        ]
    );
    // The prices are standard, not batch, rates: a batch is not priced.
    assert_eq!(
        sites(&file, "web/batch.ts"),
        [s(4, "@anthropic-ai/sdk", "messages.batches.create", false)]
    );
}

const CHAIN_PY: &str = "from langchain.agents import create_agent
from langchain_openai import OpenAI


def run(text):
    agent = create_agent(model=\"openai:gpt-5-mini\", tools=[])
    a = agent.invoke({\"messages\": [{\"role\": \"user\", \"content\": text}]})
    llm = OpenAI(model=\"gpt-3.5-turbo-instruct\")
    b = llm.generate_prompt([text])
    return a, b
";

const GRAPH_TS: &str = "import { createAgent } from \"langchain\";
export async function run(text: string) {
  const agent = createAgent({ model: \"openai:gpt-5-mini\", tools: [] });
  return agent.invoke({ messages: [{ role: \"user\", content: text }] });
}
";

const INDEX_PY: &str = "from llama_index.embeddings.openai import OpenAIEmbedding
from llama_index.llms.anthropic import Anthropic

embedder = OpenAIEmbedding(model=\"text-embedding-3-small\")
llm = Anthropic(model=\"claude-haiku-5-5\")


def run(text, tools):
    a = embedder.get_text_embedding(text)
    b = llm.chat_with_tools(tools, user_msg=text)
    return a, b
";

const ROUTER_PY: &str = "from litellm import Router

router = Router(model_list=[])


async def run(text):
    return await router.acompletion(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])
";

#[test]
fn langchain_agents_and_text_models_llama_index_embeddings_and_litellm_routers_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/chain.py", CHAIN_PY),
            ("web/graph.ts", GRAPH_TS),
            ("app/index.py", INDEX_PY),
            ("app/router.py", ROUTER_PY),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/chain.py"),
        [
            s(7, "langchain", "invoke", true),
            s(9, "langchain", "generate_prompt", true),
        ]
    );
    let chain: Vec<String> = providers_and_models(&file, "app/chain.py")
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(chain, ["openai", "openai"]);
    assert_eq!(
        leads(&file, "app/chain.py"),
        [
            l(1, "langchain", "explained_by_scan"),
            l(2, "langchain", "explained_by_scan"),
        ]
    );
    assert_eq!(
        sites(&file, "web/graph.ts"),
        [s(4, "@langchain", "invoke", true)]
    );
    assert_eq!(
        leads(&file, "web/graph.ts"),
        [l(1, "@langchain", "explained_by_scan")]
    );
    assert_eq!(
        sites(&file, "app/index.py"),
        [
            s(9, "llama-index", "get_text_embedding", true),
            s(10, "llama-index", "chat_with_tools", true),
        ]
    );
    let index: Vec<String> = providers_and_models(&file, "app/index.py")
        .into_iter()
        .map(|(p, _)| p)
        .collect();
    assert_eq!(index, ["openai", "anthropic"]);
    assert_eq!(
        sites(&file, "app/router.py"),
        [s(7, "litellm", "acompletion", true)]
    );
}

const BEDROCK_PY: &str = "import boto3

runtime = boto3.client(\"bedrock-runtime\")
agents = boto3.client(\"bedrock-agent-runtime\")


def run(text):
    a = runtime.start_async_invoke(modelId=\"amazon.nova-reel-v1:1\", modelInput={}, outputDataConfig={})
    b = agents.rerank(queries=[], sources=[], rerankingConfiguration={})
    return a, b
";

const BEDROCK_TS: &str = "import { BedrockAgentRuntimeClient, InvokeAgentCommand } from \"@aws-sdk/client-bedrock-agent-runtime\";
import { StartAsyncInvokeCommand } from \"@aws-sdk/client-bedrock-runtime\";
const agents = new BedrockAgentRuntimeClient({});
export async function run(text: string) {
  const a = await agents.send(new InvokeAgentCommand({ agentId: \"a\", agentAliasId: \"b\", sessionId: \"s\", inputText: text }));
  const b = new StartAsyncInvokeCommand({ modelId: \"amazon.nova-reel-v1:1\", modelInput: {}, outputDataConfig: {} });
  return [a, b];
}
";

const AGENT_AI_TS: &str = "import { ToolLoopAgent } from \"ai\";
import { openai } from \"@ai-sdk/openai\";
const agent = new ToolLoopAgent({ model: openai(\"gpt-5-mini\"), tools: {} });
export async function run(prompt: string) {
  return agent.generate({ prompt });
}
";

const OLLAMA_TS: &str = "import ollama from \"ollama\";
export async function run(text: string) {
  return ollama.embed({ model: \"nomic-embed-text\", input: text });
}
";

const UNPRICED_PY: &str = "from mistralai import Mistral
from groq import Groq

mistral = Mistral(api_key=\"k\")
gq = Groq()


def run(text):
    a = mistral.classifiers.classify(model=\"mistral-moderation-latest\", inputs=[text])
    b = mistral.beta.conversations.restart(conversation_id=\"c\", inputs=text, from_entry_id=\"e\")
    c = gq.batches.create(input_file_id=\"f\", endpoint=\"/v1/chat/completions\", completion_window=\"24h\")
    return a, b, c
";

#[test]
fn bedrock_async_invokes_and_agent_commands_ai_sdk_agents_and_the_rest_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/bedrock.py", BEDROCK_PY),
            ("web/bedrock.ts", BEDROCK_TS),
            ("web/agent_ai.ts", AGENT_AI_TS),
            ("web/embed.ts", OLLAMA_TS),
            ("app/unpriced.py", UNPRICED_PY),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/bedrock.py"),
        [
            s(8, "boto3", "start_async_invoke", false),
            s(9, "boto3", "rerank", false),
        ]
    );
    assert_eq!(
        sites(&file, "web/bedrock.ts"),
        [
            s(
                5,
                "@aws-sdk/client-bedrock-agent-runtime",
                "InvokeAgentCommand",
                false
            ),
            s(
                6,
                "@aws-sdk/client-bedrock-runtime",
                "StartAsyncInvokeCommand",
                false
            ),
        ]
    );
    assert_eq!(
        leads(&file, "web/bedrock.ts"),
        [
            l(
                1,
                "@aws-sdk/client-bedrock-agent-runtime",
                "explained_by_scan"
            ),
            l(2, "@aws-sdk/client-bedrock-runtime", "explained_by_scan"),
        ]
    );
    assert_eq!(
        sites(&file, "web/agent_ai.ts"),
        [s(5, "ai", "generate", true)]
    );
    assert_eq!(
        providers_and_models(&file, "web/agent_ai.ts"),
        [(
            "openai".to_string(),
            serde_json::json!({"literal": "gpt-5-mini"})
        )]
    );
    // Found; not priced, as a call to a local server's model never is.
    assert_eq!(
        sites(&file, "web/embed.ts"),
        [s(3, "ollama", "embed", false)]
    );
    assert_eq!(
        sites(&file, "app/unpriced.py"),
        [
            s(9, "mistralai", "classifiers.classify", false),
            s(10, "mistralai", "beta.conversations.restart", false),
            s(11, "groq", "batches.create", false),
        ]
    );
}
