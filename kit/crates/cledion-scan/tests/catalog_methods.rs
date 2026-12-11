//! The catalog's methods that run a model, per SDK, read from each SDK's public API (openai,
//! anthropic, google-genai, mistralai and groq in Python and Node, litellm, LangChain and
//! LangChain.js, the Vercel AI SDK, boto3's Bedrock): each found, `priced` false where the audit
//! cannot price it (audio, images, moderation, hosted agent turns, unpriced libraries), and the
//! client methods that run no model left out.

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
    cledion_scan::scan(root, "catalog", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

const OPENAI_TS: &str = "import OpenAI from \"openai\";
const client = new OpenAI();
export async function run(threadId: string, runId: string, file: File) {
  const a = client.beta.threads.runs.stream(threadId, { assistant_id: \"x\" });
  const b = await client.beta.threads.runs.createAndPoll(threadId, { assistant_id: \"x\" });
  const c = client.beta.threads.runs.submitToolOutputsStream(threadId, runId, { tool_outputs: [] });
  const d = await client.beta.threads.createAndRun({ assistant_id: \"x\" });
  const e = client.chat.completions.stream({ model: \"gpt-4o-mini\", messages: [] });
  const f = client.responses.stream({ model: \"gpt-4.1\", input: \"hi\" });
  const g = await client.audio.transcriptions.create({ file, model: \"whisper-1\" });
  const h = await client.images.generate({ prompt: \"a cat\" });
  const i = await client.embeddings.create({ model: \"text-embedding-3-small\", input: \"hi\" });
  const j = await client.files.create({ file, purpose: \"assistants\" });
  const k = await client.beta.threads.create();
  return [a, b, c, d, e, f, g, h, i, j, k];
}
";

const OPENAI_PY: &str = "from openai import OpenAI

client = OpenAI()


def run(thread_id, text):
    a = client.beta.threads.runs.create_and_poll(thread_id=thread_id, assistant_id=\"x\")
    b = client.chat.completions.stream(model=\"gpt-4o-mini\", messages=[])
    c = client.responses.parse(model=\"gpt-4.1\", input=text)
    d = client.audio.speech.create(model=\"tts-1\", voice=\"alloy\", input=text)
    e = client.moderations.create(input=text)
    return a, b, c, d, e
";

#[test]
fn openai_runs_streams_audio_and_images_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("web/openai.ts", OPENAI_TS), ("app/openai.py", OPENAI_PY)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "web/openai.ts"),
        [
            s(4, "openai", "beta.threads.runs.stream", true),
            s(5, "openai", "beta.threads.runs.createAndPoll", true),
            s(
                6,
                "openai",
                "beta.threads.runs.submitToolOutputsStream",
                true
            ),
            s(7, "openai", "beta.threads.createAndRun", true),
            s(8, "openai", "chat.completions.stream", true),
            s(9, "openai", "responses.stream", true),
            s(10, "openai", "audio.transcriptions.create", false),
            s(11, "openai", "images.generate", false),
            s(12, "openai", "embeddings.create", true),
        ]
    );
    assert_eq!(
        sites(&file, "app/openai.py"),
        [
            s(7, "openai", "beta.threads.runs.create_and_poll", true),
            s(8, "openai", "chat.completions.stream", true),
            s(9, "openai", "responses.parse", true),
            s(10, "openai", "audio.speech.create", false),
            s(11, "openai", "moderations.create", false),
        ]
    );
}

const ANTHROPIC_TS: &str = "import Anthropic from \"@anthropic-ai/sdk\";
const client = new Anthropic();
export async function run(sessionId: string) {
  const runner = client.beta.messages.toolRunner({ model: \"claude-sonnet-5-5\", max_tokens: 99, messages: [], tools: [] });
  const batch = await client.messages.batches.create({ requests: [] });
  const sent = await client.beta.sessions.events.send(sessionId, { events: [{ type: \"user.message\", content: [] }] });
  const counted = await client.messages.countTokens({ model: \"claude-sonnet-5-5\", messages: [] });
  return [runner, batch, sent, counted];
}
";

const ANTHROPIC_PY: &str = "import anthropic

client = anthropic.Anthropic()


def run(text):
    a = client.beta.messages.tool_runner(model=\"claude-sonnet-5-5\", max_tokens=99, messages=[], tools=[])
    b = client.messages.parse(model=\"claude-sonnet-5-5\", max_tokens=99, messages=[])
    c = client.messages.count_tokens(model=\"claude-sonnet-5-5\", messages=[])
    return a, b, c
";

#[test]
fn anthropic_tool_runners_batches_and_agent_turns_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/anthropic.ts", ANTHROPIC_TS),
            ("app/anthropic.py", ANTHROPIC_PY),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "web/anthropic.ts"),
        [
            s(4, "@anthropic-ai/sdk", "beta.messages.toolRunner", true),
            s(5, "@anthropic-ai/sdk", "messages.batches.create", false),
            s(6, "@anthropic-ai/sdk", "beta.sessions.events.send", false),
        ]
    );
    assert_eq!(
        sites(&file, "app/anthropic.py"),
        [
            s(7, "anthropic", "beta.messages.tool_runner", true),
            s(8, "anthropic", "messages.parse", true),
        ]
    );
    // A tool runner loops the model over the tools' results.
    let runner = file
        .call_sites
        .iter()
        .find(|c| c.method == "beta.messages.toolRunner")
        .unwrap();
    assert!(runner.facts.in_loop);
}

const GROQ_TS: &str = "import Groq from \"groq-sdk\";
const groq = new Groq();
export async function run(file: File) {
  const a = await groq.chat.completions.create({ model: \"llama-3.3-70b-versatile\", messages: [] });
  const b = await groq.audio.transcriptions.create({ file, model: \"whisper-large-v3\" });
  return [a, b];
}
";

const MISTRAL_PY: &str = "from mistralai import Mistral

client = Mistral(api_key=\"k\")


def run(text):
    a = client.chat.complete(model=\"mistral-small-latest\", messages=[])
    b = client.embeddings.create(model=\"mistral-embed\", inputs=[text])
    c = client.fim.complete(model=\"codestral-latest\", prompt=text)
    return a, b, c
";

const MISTRAL_TS: &str = "import { Mistral } from \"@mistralai/mistralai\";
const client = new Mistral();
export async function run() {
  return client.chat.stream({ model: \"mistral-small-latest\", messages: [] });
}
";

#[test]
fn groq_and_mistral_calls_are_found_unpriced_under_their_own_library() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/groq.ts", GROQ_TS),
            ("app/mistral.py", MISTRAL_PY),
            ("web/mistral.ts", MISTRAL_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "web/groq.ts"),
        [
            s(4, "groq-sdk", "chat.completions.create", false),
            s(5, "groq-sdk", "audio.transcriptions.create", false),
        ]
    );
    assert_eq!(
        sites(&file, "app/mistral.py"),
        [
            s(7, "mistralai", "chat.complete", false),
            s(8, "mistralai", "embeddings.create", false),
            s(9, "mistralai", "fim.complete", false),
        ]
    );
    assert_eq!(
        sites(&file, "web/mistral.ts"),
        [s(4, "@mistralai/mistralai", "chat.stream", false)]
    );
    let providers: Vec<&str> = file
        .call_sites
        .iter()
        .map(|c| c.provider.as_str())
        .collect();
    assert_eq!(
        providers,
        ["mistral", "mistral", "mistral", "groq", "groq", "mistral"]
    );
}

const GENAI_PY: &str = "from google import genai

client = genai.Client()


def run(text):
    chat = client.chats.create(model=\"gemini-2.5-flash\")
    a = chat.send_message(text)
    b = client.models.embed_content(model=\"gemini-embedding-001\", contents=text)
    c = client.models.count_tokens(model=\"gemini-2.5-flash\", contents=text)
    return a, b, c
";

const LITELLM_PY: &str = "import litellm


def run(text, audio):
    a = litellm.text_completion(model=\"gpt-3.5-turbo-instruct\", prompt=text)
    b = litellm.embedding(model=\"text-embedding-3-small\", input=[text])
    c = litellm.responses(model=\"gpt-4.1\", input=text)
    d = litellm.transcription(model=\"whisper-1\", file=audio)
    return a, b, c, d
";

const BEDROCK_PY: &str = "import boto3

agents = boto3.client(\"bedrock-agent-runtime\")


def run(text):
    return agents.invoke_agent(agentId=\"a\", agentAliasId=\"b\", sessionId=\"s\", inputText=text)
";

#[test]
fn genai_chats_litellm_functions_and_bedrock_agents_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/genai.py", GENAI_PY),
            ("app/lite.py", LITELLM_PY),
            ("app/agents.py", BEDROCK_PY),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/genai.py"),
        [
            s(8, "google-genai", "send_message", true),
            s(9, "google-genai", "models.embed_content", true),
        ]
    );
    let chat = file
        .call_sites
        .iter()
        .find(|c| c.method == "send_message")
        .unwrap();
    assert_eq!(
        serde_json::to_value(&chat.model).unwrap(),
        serde_json::json!({"literal": "gemini-2.5-flash"})
    );
    assert_eq!(
        sites(&file, "app/lite.py"),
        [
            s(5, "litellm", "text_completion", true),
            s(6, "litellm", "embedding", true),
            s(7, "litellm", "responses", true),
            s(8, "litellm", "transcription", false),
        ]
    );
    assert_eq!(
        sites(&file, "app/agents.py"),
        [s(7, "boto3", "invoke_agent", false)]
    );
}

const UNIVERSAL_TS: &str = "import { initChatModel } from \"langchain/chat_models/universal\";
export async function reflect(text: string) {
  const model = await initChatModel(\"gpt-4o\", { temperature: 0 });
  return model.invoke([{ role: \"user\", content: text }]);
}
";

const AI_TS: &str =
    "import { embed, embedMany, experimental_generateImage as generateImage } from \"ai\";
import { openai } from \"@ai-sdk/openai\";
export async function run(values: string[]) {
  const a = await embed({ model: openai.embedding(\"text-embedding-3-small\"), value: values[0] });
  const b = await embedMany({ model: openai.embedding(\"text-embedding-3-small\"), values });
  const c = await generateImage({ model: openai.image(\"gpt-image-1\"), prompt: values[0] });
  return [a, b, c];
}
";

#[test]
fn langchain_js_universal_models_and_ai_sdk_embeddings_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("agents/reflect.ts", UNIVERSAL_TS), ("web/ai.ts", AI_TS)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "agents/reflect.ts"),
        [s(4, "@langchain", "invoke", true)]
    );
    let lead: Vec<(String, u32, String)> = file
        .leads
        .iter()
        .filter(|l| l.path == "agents/reflect.ts")
        .map(|l| (l.path.clone(), l.line, l.library.clone()))
        .collect();
    assert_eq!(
        lead,
        [("agents/reflect.ts".to_string(), 1, "@langchain".to_string())]
    );
    assert_eq!(
        sites(&file, "web/ai.ts"),
        [
            s(4, "ai", "embed", true),
            s(5, "ai", "embedMany", true),
            s(6, "ai", "experimental_generateImage", false),
        ]
    );
}

const GEMINI_TS: &str = "import { GoogleGenerativeAI } from \"@google/generative-ai\";
const genAI = new GoogleGenerativeAI(\"k\");
export async function reply(text: string) {
  const model = genAI.getGenerativeModel({ model: \"gemini-1.5-flash\" });
  const one = await model.generateContent(text);
  const chat = model.startChat({ history: [] });
  const two = await chat.sendMessageStream(text);
  const counted = await model.countTokens(text);
  return [one, two, counted];
}
";

const GEMINI_PY: &str = "import google.generativeai as genai

model = genai.GenerativeModel(\"gemini-1.5-flash\")


def reply(text):
    chat = model.start_chat(history=[])
    a = chat.send_message(text)
    b = genai.embed_content(model=\"models/text-embedding-004\", content=text)
    return a, b
";

#[test]
fn googles_older_generative_ai_sdks_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/gemini.ts", GEMINI_TS), ("app/gemini.py", GEMINI_PY)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/gemini.ts"),
        [
            s(5, "@google/generative-ai", "generateContent", true),
            s(7, "@google/generative-ai", "sendMessageStream", true),
        ]
    );
    assert_eq!(
        sites(&file, "app/gemini.py"),
        [
            s(8, "google-generativeai", "send_message", true),
            s(9, "google-generativeai", "embed_content", true),
        ]
    );
    // The model is the one given to `getGenerativeModel`, not the constructor's key.
    let ts = file
        .call_sites
        .iter()
        .find(|c| c.method == "generateContent")
        .unwrap();
    assert_eq!(
        serde_json::to_value(&ts.model).unwrap(),
        serde_json::json!({"literal": "gemini-1.5-flash"})
    );
    let leads: Vec<(String, u32, String)> = file
        .leads
        .iter()
        .map(|l| (l.path.clone(), l.line, l.library.clone()))
        .collect();
    assert_eq!(
        leads,
        [
            (
                "app/gemini.py".to_string(),
                1,
                "google-generativeai".to_string()
            ),
            (
                "app/gemini.ts".to_string(),
                1,
                "@google/generative-ai".to_string()
            ),
        ]
    );
}

const SPEECH_TS: &str = "import { generateText, experimental_generateSpeech as generateSpeech, experimental_transcribe as transcribe, generateImage } from \"ai\";
import { openai } from \"@ai-sdk/openai\";
export async function run(text: string, audio: Uint8Array) {
  const a = await generateSpeech({ model: openai.speech(\"tts-1\"), text });
  const b = await transcribe({ model: openai.transcription(\"whisper-1\"), audio });
  const c = await generateImage({ model: openai.image(\"gpt-image-1\"), prompt: text });
  const d = await generateText({ model: openai(\"gpt-4o\"), prompt: text });
  return [a, b, c, d];
}
";

/// Audio, image and video calls are never priced, however their names are cased:
/// `generateSpeech` as much as `audio.speech.create`.
#[test]
fn audio_image_and_video_calls_are_unpriced_whatever_their_case() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("web/speech.ts", SPEECH_TS)]);
    let file = scan(&root);
    assert_eq!(
        sites(&file, "web/speech.ts"),
        [
            s(4, "ai", "experimental_generateSpeech", false),
            s(5, "ai", "experimental_transcribe", false),
            s(6, "ai", "generateImage", false),
            s(7, "ai", "generateText", true),
        ]
    );
    use cledion_scan::catalog::priced;
    for (library, method) in [
        ("ai", "generateSpeech"),
        ("ai", "experimental_generateSpeech"),
        ("ai", "transcribe"),
        ("ai", "experimental_transcribe"),
        ("ai", "generateImage"),
        ("ai", "experimental_generateImage"),
        ("@google/genai", "models.generateImages"),
        ("@google/genai", "models.generateVideos"),
        ("google-genai", "models.generate_images"),
        ("google-genai", "models.generate_videos"),
        ("openai", "audio.speech.create"),
        ("openai", "audio.transcriptions.create"),
        ("openai", "audio.translations.create"),
        ("openai", "images.generate"),
        ("openai", "images.edit"),
        ("openai", "moderations.create"),
    ] {
        assert!(!priced(library, method), "{library} {method}");
    }
    for (library, method) in [
        ("ai", "generateText"),
        ("ai", "embed"),
        ("openai", "chat.completions.create"),
        ("@google/genai", "models.generateContent"),
    ] {
        assert!(priced(library, method), "{library} {method}");
    }
}
