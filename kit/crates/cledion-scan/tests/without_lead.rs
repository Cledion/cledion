//! A model call the agent finds where the scan has no lead: a raw HTTP call to a provider
//! outside the catalog (`library: "other"`), a call through an SDK the catalog does not know or
//! inside a dependency (the real package name), and an app's call into a framework that holds
//! the model call (semantic-kernel's registered service). Each entry gives a reason and is kept
//! as a call added without a lead, never priced; its process is the app's call. Without a reason
//! such an entry is still refused.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{Addition, ScanFile};
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;
use serde_json::{json, Value};

fn scan(root: &Path, additions: Vec<Addition>) -> ScanFile {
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
        additions,
        ..Options::default()
    };
    cledion_scan::scan(root, "unled", "2026-12-10T00:00:00Z".into(), &opts, &cx)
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

/// An entry as the `--add` file holds it, its `text` read from the file.
fn entry(root: &Path, mut v: Value) -> Addition {
    let path = v["path"].as_str().unwrap().to_string();
    let line = v["line"].as_u64().unwrap() as usize;
    let src = std::fs::read_to_string(root.join(path)).unwrap();
    v["text"] = src.split('\n').nth(line - 1).unwrap().trim().into();
    serde_json::from_value(v).unwrap()
}

/// A raw POST to a provider the catalog does not know (line 7).
const SARVAM_PY: &str = "import requests

URL = \"https://api.sarvam.ai/v1/chat/completions\"


def translate(text):
    reply = requests.post(URL, json={\"model\": \"sarvam-m\", \"messages\": [{\"role\": \"user\", \"content\": text}]}, timeout=30)
    return reply.json()[\"choices\"][0][\"message\"][\"content\"]
";

/// An SDK the catalog does not know (line 10).
const AZURE_PY: &str = "from azure.ai.inference import ChatCompletionsClient
from azure.core.credentials import AzureKeyCredential


class AzureCompletion:
    def __init__(self, endpoint, key):
        self.client = ChatCompletionsClient(endpoint=endpoint, credential=AzureKeyCredential(key))

    def complete(self, messages):
        return self.client.complete(messages=messages, model=\"gpt-4o-mini\")
";

/// A dependency's embedding function that calls a model inside the dependency (line 8).
const STORE_PY: &str = "import os

from chromadb.utils import embedding_functions


def embed(texts):
    embedder = embedding_functions.CohereEmbeddingFunction(api_key=os.environ[\"COHERE_KEY\"], model_name=\"embed-english-v3.0\")
    return embedder(texts)
";

/// The app's call into a framework's registered chat service (line 10).
const CHATBOT_PY: &str = "from semantic_kernel import Kernel
from semantic_kernel.connectors.ai.open_ai import OpenAIChatCompletion

kernel = Kernel()
kernel.add_service(OpenAIChatCompletion(service_id=\"chat\"))


async def answer(history, settings):
    service = kernel.get_service(\"chat\")
    response = await service.get_chat_message_content(history, settings)
    return str(response)
";

/// A raw POST to an OpenAI-style server whose address the caller gives (line 5): a priced
/// library, but no lead.
const COMPAT_PY: &str = "import httpx


def ask(base, text):
    return httpx.post(base + \"/chat/completions\", json={\"model\": \"m\", \"messages\": []}, timeout=10)
";

/// A raw POST with no lead, for the entries that give no reason (line 5).
const PLAIN_PY: &str = "import requests


def ping(text):
    return requests.post(\"https://llm.internal.test/v1/chat\", json={\"q\": text}, timeout=5)
";

#[test]
fn a_call_with_no_lead_is_kept_unpriced_with_its_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/sarvam.py", SARVAM_PY),
            ("app/azure.py", AZURE_PY),
            ("app/store.py", STORE_PY),
            ("app/chatbot.py", CHATBOT_PY),
            ("app/compat.py", COMPAT_PY),
            ("app/plain.py", PLAIN_PY),
        ],
    );
    let e = |v: Value| entry(&root, v);
    let file = scan(
        &root,
        vec![
            e(
                json!({"path": "app/sarvam.py", "line": 7, "call": "requests.post",
                     "library": "other", "method": "chat.completions.create", "explains": [],
                     "reason": "a raw POST to Sarvam's chat completions, a provider outside the catalog"}),
            ),
            e(
                json!({"path": "app/azure.py", "line": 10, "call": "self.client.complete",
                     "library": "azure-ai-inference", "method": "complete", "explains": [],
                     "reason": "azure-ai-inference's ChatCompletionsClient sends the messages to a hosted model"}),
            ),
            e(
                json!({"path": "app/store.py", "line": 8, "call": "embedder",
                     "library": "chromadb", "method": "embed", "explains": [],
                     "reason": "chromadb's Cohere embedding function calls Cohere's embed API inside chromadb"}),
            ),
            e(
                json!({"path": "app/chatbot.py", "line": 10, "call": "service.get_chat_message_content",
                     "library": "semantic-kernel", "method": "get_chat_message_content", "explains": [],
                     "reason": "the kernel's registered OpenAI chat service answers the history"}),
            ),
            e(
                json!({"path": "app/compat.py", "line": 5, "call": "httpx.post",
                     "library": "openai", "method": "chat.completions.create", "explains": [],
                     "reason": "a raw POST to an OpenAI-style server the caller names"}),
            ),
            e(
                json!({"path": "app/plain.py", "line": 5, "call": "requests.post",
                     "library": "other", "method": "chat", "explains": []}),
            ),
            e(
                json!({"path": "app/plain.py", "line": 5, "call": "requests.post",
                     "library": "openai", "method": "chat.completions.create", "explains": []}),
            ),
        ],
    );
    let refused: Vec<(u32, &str)> = file
        .additions_rejected
        .iter()
        .map(|r| (r.index, r.code.as_str()))
        .collect();
    assert_eq!(refused, [(5, "library_unknown"), (6, "lead_not_found")]);
    let mut sites: Vec<(String, u32, String, bool, bool, bool)> = file
        .call_sites
        .iter()
        .map(|s| {
            let v = serde_json::to_value(s).unwrap();
            (
                s.path.clone(),
                s.line,
                s.library.clone(),
                s.priced,
                v["without_lead"] == json!(true),
                s.reason.is_some(),
            )
        })
        .collect();
    sites.sort();
    let added = |p: &str, l: u32, lib: &str| (p.to_string(), l, lib.to_string(), false, true, true);
    assert_eq!(
        sites,
        [
            added("app/azure.py", 10, "azure-ai-inference"),
            added("app/chatbot.py", 10, "semantic-kernel"),
            added("app/compat.py", 5, "openai"),
            added("app/sarvam.py", 7, "other"),
            added("app/store.py", 8, "chromadb"),
        ]
    );
    // The app's own call is the process, not the framework's handler.
    assert!(file
        .processes
        .iter()
        .any(|p| p.key == "code:app/chatbot.py::answer"));
    // An uncatalogued library names no provider.
    let azure = file
        .call_sites
        .iter()
        .find(|s| s.path == "app/azure.py")
        .unwrap();
    assert_eq!(azure.provider, "unknown");
}
