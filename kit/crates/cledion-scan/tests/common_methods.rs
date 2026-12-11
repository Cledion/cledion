//! Common, documented methods of priced libraries that a corpus of synthetic apps found missed:
//! OpenAI's stream helpers, a google-genai chat's message and embeddings, Vertex AI's
//! async content, litellm's embedding and router, LlamaIndex's streamed completion and the AI
//! SDK's `embed`. Each is a call.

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
    cledion_scan::scan(root, "methods", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// The sites of one file: line, library and method.
fn sites(file: &ScanFile, path: &str) -> Vec<(u32, String, String)> {
    file.call_sites
        .iter()
        .filter(|s| s.path == path)
        .map(|s| (s.line, s.library.clone(), s.method.clone()))
        .collect()
}

fn s(line: u32, library: &str, method: &str) -> (u32, String, String) {
    (line, library.into(), method.into())
}

const METHODS_PY: &str = "from openai import OpenAI
from google import genai
from vertexai.generative_models import GenerativeModel
import litellm
from llama_index.llms.openai import OpenAI as IndexOpenAI

oa = OpenAI(timeout=30)
gc = genai.Client()
vx = GenerativeModel(\"gemini-1.5-flash-002\")
router = litellm.Router(model_list=[])
llm = IndexOpenAI(model=\"gpt-4o-mini\", timeout=30)


def run(text):
    with oa.beta.chat.completions.stream(model=\"gpt-4o-mini\", messages=[]) as s:
        a = s.get_final_completion()
    with oa.responses.stream(model=\"gpt-4o-mini\", input=text) as r:
        b = r.get_final_response()
    session = gc.chats.create(model=\"gemini-2.0-flash\")
    c = session.send_message(text)
    d = gc.models.embed_content(model=\"text-embedding-004\", contents=[text])
    e = litellm.embedding(model=\"text-embedding-3-small\", input=[text])
    f = router.completion(model=\"fast\", messages=[])
    g = list(llm.stream_complete(text))
    return a, b, c, d, e, f, g


async def later(text):
    return await vx.generate_content_async(text)
";

const METHODS_TS: &str = "import OpenAI from \"openai\";
import { embed } from \"ai\";
import { openai } from \"@ai-sdk/openai\";
const client = new OpenAI({ timeout: 20000 });
export async function run(text: string) {
  const stream = client.chat.completions.stream({ model: \"gpt-4o-mini\", messages: [] });
  const { embedding } = await embed({ model: openai.embedding(\"text-embedding-3-small\"), value: text });
  return [stream, embedding];
}
";

#[test]
fn the_common_methods_the_corpus_found_missed_are_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/methods.py", METHODS_PY),
            ("web/methods.ts", METHODS_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/methods.py"),
        [
            s(15, "openai", "beta.chat.completions.stream"),
            s(17, "openai", "responses.stream"),
            s(20, "google-genai", "send_message"),
            s(21, "google-genai", "models.embed_content"),
            s(22, "litellm", "embedding"),
            s(23, "litellm", "completion"),
            s(24, "llama-index", "stream_complete"),
            s(29, "vertexai", "generate_content_async"),
        ]
    );
    assert_eq!(
        sites(&file, "web/methods.ts"),
        [
            s(6, "openai", "chat.completions.stream"),
            s(7, "ai", "embed"),
        ]
    );
}
