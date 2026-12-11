//! The leads beyond a catalog library's import: a read of a provider's key variable
//! (`key_variable`), an import of a framework's model base type (`model_type`), and the AI
//! libraries an app may import that the catalog did not name. Each is a place where a model call
//! may be that the scan cannot follow.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{Addition, NoCall, ScanFile};
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

fn scan_with(root: &Path, additions: Vec<Addition>, no_calls: Vec<NoCall>) -> ScanFile {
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
        no_calls,
        ..Options::default()
    };
    cledion_scan::scan(
        root,
        "lead-kinds",
        "2026-12-09T00:00:00Z".into(),
        &opts,
        &cx,
    )
    .unwrap()
    .file
}

fn scan(root: &Path) -> ScanFile {
    scan_with(root, Vec::new(), Vec::new())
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

/// The text of `line` in `rel`, trimmed, as an agent copies it.
fn line_text(root: &Path, rel: &str, line: u32) -> String {
    let src = std::fs::read_to_string(root.join(rel)).unwrap();
    src.split('\n')
        .nth(line as usize - 1)
        .unwrap()
        .trim()
        .to_string()
}

/// One file's leads: line, library, priced, kind and state, as the scan file writes them.
fn leads(file: &ScanFile, path: &str) -> Vec<(u32, String, bool, String, String)> {
    let v = serde_json::to_value(&file.leads).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .filter(|l| l["path"] == path)
        .map(|l| {
            (
                l["line"].as_u64().unwrap() as u32,
                l["library"].as_str().unwrap().to_string(),
                l["priced"].as_bool().unwrap(),
                l["kind"].as_str().unwrap().to_string(),
                l["state"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn l(
    line: u32,
    library: &str,
    priced: bool,
    kind: &str,
    state: &str,
) -> (u32, String, bool, String, String) {
    (line, library.into(), priced, kind.into(), state.into())
}

const KEYS_PY: &str = "import os
from os import environ, getenv

a = os.environ[\"OPENAI_API_KEY\"]
b = os.getenv(\"ANTHROPIC_API_KEY\")
c = os.environ.get(\"GEMINI_API_KEY\", \"\")
d = environ[\"GROQ_API_KEY\"]
e = os.environ[\"DATABASE_URL\"]
f = getenv(\"MISTRAL_API_KEY\")
g = os.environ.get(\"OPENAI_API_KEY_NAME_HINT\")
";

const KEYS_TS: &str = "const a = process.env.OPENAI_API_KEY;
const b = process.env[\"ANTHROPIC_API_KEY\"];
const c = process.env.GOOGLE_API_KEY ?? \"\";
const d = process.env.NODE_ENV;
export { a, b, c, d };
";

/// The file imports the library: its import is the lead, and the key read adds none.
const CLIENT_PY: &str = "import os
from openai import OpenAI

client = OpenAI(api_key=os.environ[\"OPENAI_API_KEY\"])
";

/// A call the scan finds through a framework explains the key of the provider it calls.
const CHAIN_PY: &str = "import os
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model=\"gpt-4o-mini\", api_key=os.environ[\"OPENAI_API_KEY\"])


def ask(q):
    return llm.invoke(q)
";

#[test]
fn a_read_of_a_provider_key_variable_is_a_lead() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/keys.py", KEYS_PY),
            ("web/keys.ts", KEYS_TS),
            ("app/client.py", CLIENT_PY),
            ("app/chain.py", CHAIN_PY),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        leads(&file, "app/keys.py"),
        [
            l(4, "openai", true, "key_variable", "not_explained"),
            l(5, "anthropic", true, "key_variable", "not_explained"),
            l(6, "google-genai", true, "key_variable", "not_explained"),
            l(7, "groq", false, "key_variable", "not_explained"),
            l(9, "mistralai", false, "key_variable", "not_explained"),
        ]
    );
    assert_eq!(
        leads(&file, "web/keys.ts"),
        [
            l(1, "openai", true, "key_variable", "not_explained"),
            l(
                2,
                "@anthropic-ai/sdk",
                true,
                "key_variable",
                "not_explained"
            ),
            l(3, "@google/genai", true, "key_variable", "not_explained"),
        ]
    );
    assert_eq!(
        leads(&file, "app/client.py"),
        [l(2, "openai", true, "import", "not_explained")]
    );
    assert_eq!(
        leads(&file, "app/chain.py"),
        [
            l(2, "langchain", true, "import", "explained_by_scan"),
            l(4, "openai", true, "key_variable", "explained_by_scan"),
        ]
    );

    // A `no_calls` entry reads a key lead where no call is made, like any other lead.
    let entry = NoCall {
        path: "app/keys.py".into(),
        line: 4,
        text: line_text(&root, "app/keys.py", 4),
        library: "openai".into(),
        reason: "reads the key for a client made in another module".into(),
    };
    let file = scan_with(&root, Vec::new(), vec![entry]);
    assert!(
        file.additions_rejected.is_empty(),
        "{:?}",
        file.additions_rejected
    );
    assert_eq!(
        leads(&file, "app/keys.py")[0],
        l(4, "openai", true, "key_variable", "explained_by_agent")
    );
}

const NODE_TS: &str =
    "import type { BaseChatModel } from \"@langchain/core/language_models/chat_models\";
import { HumanMessage } from \"@langchain/core/messages\";

export async function run(model: BaseChatModel, text: string) {
  return model.invoke([new HumanMessage(text)]);
}
";

const EMBED_TS: &str = "import { Embeddings } from \"@langchain/core/embeddings\";

export async function embed(e: Embeddings, text: string) {
  return e.embedQuery(text);
}
";

const NODE_PY: &str = "from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage


def run(model: BaseChatModel, text: str):
    return model.invoke([HumanMessage(content=text)])
";

const RAG_PY: &str = "from llama_index.core.llms import ChatMessage, LLM


def ask(llm: LLM, q: str):
    return llm.chat([ChatMessage(role=\"user\", content=q)])
";

const MESSAGES_PY: &str = "from llama_index.core.llms import ChatMessage


def message(q):
    return ChatMessage(role=\"user\", content=q)
";

#[test]
fn an_import_of_a_frameworks_model_base_type_is_a_lead() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("nodes/llm.ts", NODE_TS),
            ("nodes/embed.ts", EMBED_TS),
            ("app/node.py", NODE_PY),
            ("app/rag.py", RAG_PY),
            ("app/messages.py", MESSAGES_PY),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        leads(&file, "nodes/llm.ts"),
        [l(1, "@langchain", true, "model_type", "not_explained")]
    );
    assert_eq!(
        leads(&file, "nodes/embed.ts"),
        [l(1, "@langchain", true, "model_type", "not_explained")]
    );
    assert_eq!(
        leads(&file, "app/node.py"),
        [l(1, "langchain", true, "model_type", "not_explained")]
    );
    assert_eq!(
        leads(&file, "app/rag.py"),
        [l(1, "llama-index", true, "model_type", "not_explained")]
    );
    assert_eq!(leads(&file, "app/messages.py"), []);

    // The call on the model handed in is added by the agent, and explains the lead.
    let entry = Addition {
        path: "nodes/llm.ts".into(),
        line: 5,
        text: line_text(&root, "nodes/llm.ts", 5),
        call: "model.invoke".into(),
        library: "@langchain".into(),
        method: "invoke".into(),
        explains: vec!["nodes/llm.ts:1".into()],
        reason: Some("the model a flow node is given".into()),
    };
    let file = scan_with(&root, vec![entry], Vec::new());
    assert!(
        file.additions_rejected.is_empty(),
        "{:?}",
        file.additions_rejected
    );
    assert_eq!(
        leads(&file, "nodes/llm.ts"),
        [l(1, "@langchain", true, "model_type", "explained_by_agent")]
    );
}

const RERANK_TS: &str = "import { ZeroEntropy } from \"zeroentropy\";
const client = new ZeroEntropy();
export const rerank = (q: string, docs: string[]) => client.models.rerank({ query: q, documents: docs });
";

const VERTEX_TS: &str = "import { PredictionServiceClient } from \"@google-cloud/aiplatform\";
const client = new PredictionServiceClient();
export const embed = (request: object) => client.predict(request);
";

const RERANK_PY: &str = "from zeroentropy import ZeroEntropy

client = ZeroEntropy()
";

const VERTEX_PY: &str = "from google.cloud import aiplatform

aiplatform.init(project=\"p\")
";

const SARVAM_PY: &str = "import requests

URL = \"https://api.sarvam.ai/v1/chat/completions\"


def ask(body):
    return requests.post(URL, json=body, timeout=30)
";

#[test]
fn the_ai_libraries_the_catalog_missed_are_leads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/rerank.ts", RERANK_TS),
            ("web/vertex.ts", VERTEX_TS),
            ("app/rerank.py", RERANK_PY),
            ("app/vertex.py", VERTEX_PY),
            ("app/sarvam.py", SARVAM_PY),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        leads(&file, "web/rerank.ts"),
        [l(1, "zeroentropy", false, "import", "not_explained")]
    );
    // The prediction service's `predict` is a call the catalog knows since its comparison with
    // the installed package: it explains its import.
    assert_eq!(
        leads(&file, "web/vertex.ts"),
        [l(
            1,
            "@google-cloud/aiplatform",
            false,
            "import",
            "explained_by_scan"
        )]
    );
    assert_eq!(
        leads(&file, "app/rerank.py"),
        [l(1, "zeroentropy", false, "import", "not_explained")]
    );
    assert_eq!(
        leads(&file, "app/vertex.py"),
        [l(
            1,
            "google-cloud-aiplatform",
            false,
            "import",
            "not_explained"
        )]
    );
    assert_eq!(
        leads(&file, "app/sarvam.py"),
        [l(3, "sarvamai", false, "provider_url", "not_explained")]
    );
}
