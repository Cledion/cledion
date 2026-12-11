//! The catalog against the real SDK packages (the comparison of 9 Dec 2026), the smaller libraries:
//! Mistral's Azure client, google-genai's interactions, ollama's `systemone` and browser build,
//! LlamaIndex's multi-modal models, google-generativeai's `ChatSession`, and the Claude Agent
//! SDK's `connect` and browser build.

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
        "smaller-libraries",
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

const REST_PY: &str = "import ollama
import google.generativeai as genai_old
from google import genai
from mistralai.azure.client import MistralAzure
from llama_index.multi_modal_llms.openai import OpenAIMultiModal
from claude_agent_sdk import ClaudeSDKClient

azure = MistralAzure(azure_endpoint=\"https://mistral.example.test\")
gclient = genai.Client()
mm = OpenAIMultiModal(model=\"gpt-4o\")
session = genai_old.ChatSession(model=genai_old.GenerativeModel(\"gemini-1.5-flash\"))


async def run(text):
    a = azure.chat.complete(model=\"mistral-large-latest\", messages=[])
    b = gclient.interactions.create(model=\"gemini-2.5-flash\", input=text)
    c = ollama.systemone(model=\"llama3\", prompt=text)
    d = mm.complete(prompt=text, image_documents=[])
    e = session.send_message(text)
    client = ClaudeSDKClient()
    await client.connect(text)
    return a, b, c, d, e
";

const REST_TS: &str = "import { query } from \"@anthropic-ai/claude-agent-sdk/browser\";
import ollama from \"ollama/browser\";
export async function run(prompt: string) {
  const a = query({ prompt });
  const b = await ollama.chat({ model: \"llama3\", messages: [] });
  return [a, b];
}
";

#[test]
fn the_smaller_groups_calls_are_found() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/rest.py", REST_PY), ("web/rest.ts", REST_TS)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/rest.py"),
        [
            s(15, "mistralai", "chat.complete", "azure_ai", false),
            s(16, "google-genai", "interactions.create", "google", true),
            // A local server's model: found, never priced.
            s(17, "ollama", "systemone", "ollama", false),
            s(18, "llama-index", "complete", "openai", true),
            s(19, "google-generativeai", "send_message", "google", true),
            s(21, "claude-agent-sdk", "connect", "anthropic", false),
        ]
    );
    assert_eq!(
        sites(&file, "web/rest.ts"),
        [
            s(
                4,
                "@anthropic-ai/claude-agent-sdk",
                "query",
                "anthropic",
                false
            ),
            s(5, "ollama", "chat", "ollama", false),
        ]
    );
}
