//! A call through a framework (LangChain, litellm, the AI SDK) is priced only when its provider
//! is one the audit prices, as a lead of the framework's provider package is: a call to NVIDIA,
//! Mistral or Groq through one is `priced: false`, one to OpenAI stays priced.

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
        "unpriced-providers",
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

/// The sites of one file: line, provider and whether it is priced.
fn sites(file: &ScanFile, path: &str) -> Vec<(u32, String, bool)> {
    file.call_sites
        .iter()
        .filter(|s| s.path == path)
        .map(|s| (s.line, s.provider.clone(), s.priced))
        .collect()
}

fn s(line: u32, provider: &str, priced: bool) -> (u32, String, bool) {
    (line, provider.into(), priced)
}

const MODELS_PY: &str = "import litellm
from langchain_nvidia_ai_endpoints import ChatNVIDIA
from langchain_mistralai import ChatMistralAI
from langchain_openai import ChatOpenAI

nv = ChatNVIDIA(model=\"meta/llama-3.1-8b-instruct\")
mistral = ChatMistralAI(model=\"mistral-small-latest\")
gpt = ChatOpenAI(model=\"gpt-4o-mini\")


def run(text):
    a = nv.invoke(text)
    b = mistral.invoke(text)
    c = gpt.invoke(text)
    d = litellm.completion(model=\"groq/llama-3.3-70b-versatile\", messages=[])
    e = litellm.completion(model=\"gpt-4o-mini\", messages=[])
    return a, b, c, d, e
";

const MODELS_TS: &str = "import { generateText } from \"ai\";
import { groq } from \"@ai-sdk/groq\";
import { openai } from \"@ai-sdk/openai\";
export async function run(prompt: string) {
  const a = await generateText({ model: groq(\"llama-3.3-70b-versatile\"), prompt });
  const b = await generateText({ model: openai(\"gpt-4o-mini\"), prompt });
  return [a, b];
}
";

#[test]
fn a_framework_call_to_a_provider_the_audit_does_not_price_is_not_priced() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/models.py", MODELS_PY), ("web/models.ts", MODELS_TS)],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file, "app/models.py"),
        [
            s(12, "nvidia", false),
            s(13, "mistral", false),
            s(14, "openai", true),
            s(15, "groq", false),
            s(16, "openai", true),
        ]
    );
    assert_eq!(
        sites(&file, "web/models.ts"),
        [s(5, "groq", false), s(6, "openai", true)]
    );
}
