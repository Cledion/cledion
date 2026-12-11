//! An SDK loaded when it is needed: JavaScript's `await import("sdk")` (kept as a namespace,
//! taken apart, or used in place) and Python's `importlib.import_module("sdk")`. Its client's
//! calls are calls.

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
    cledion_scan::scan(root, "lazy", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// A loader keeps the client on `this` (the call on line 11).
const LOADER_TS: &str = "export class LazyChat {
  private client: any = null;

  private async load() {
    const sdk = await import(\"@anthropic-ai/sdk\");
    this.client = new sdk.default({ timeout: 30000 });
  }

  async ask(text: string) {
    await this.load();
    return this.client.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [{ role: \"user\", content: text }] });
  }
}
";

/// The module taken apart (lines 4 and 10).
const PARTS_TS: &str = "export async function local(text: string) {
  const { Ollama } = await import(\"ollama\");
  const ollama = new Ollama({ host: \"http://localhost:11434\" });
  return ollama.chat({ model: \"llama3.1\", messages: [{ role: \"user\", content: text }] });
}

export async function hosted(text: string) {
  const { default: OpenAI } = await import(\"openai\");
  const client = new OpenAI({ timeout: 20000 });
  return client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] });
}
";

/// The module used in place (line 3).
const INLINE_TS: &str = "export async function once(text: string) {
  const client = new (await import(\"openai\")).default({ timeout: 20000 });
  return client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] });
}
";

/// Python's import by name (line 7).
const LAZY_PY: &str = "import importlib


def ask(text):
    openai = importlib.import_module(\"openai\")
    client = openai.OpenAI(timeout=20)
    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])
";

#[test]
fn a_client_of_an_sdk_loaded_when_needed_makes_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/loader.ts", LOADER_TS),
            ("web/parts.ts", PARTS_TS),
            ("web/inline.ts", INLINE_TS),
            ("app/lazy.py", LAZY_PY),
        ],
    );
    let file = scan(&root);
    let mut sites: Vec<(String, u32, String)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line, s.library.clone()))
        .collect();
    sites.sort();
    let site = |p: &str, l: u32, lib: &str| (p.to_string(), l, lib.to_string());
    assert_eq!(
        sites,
        [
            site("app/lazy.py", 7, "openai"),
            site("web/inline.ts", 3, "openai"),
            site("web/loader.ts", 11, "@anthropic-ai/sdk"),
            site("web/parts.ts", 4, "ollama"),
            site("web/parts.ts", 10, "openai"),
        ]
    );
}
