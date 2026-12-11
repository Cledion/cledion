//! A client made at the top of one module and used in others: the usual layout of a Next.js or
//! Express app (`export const openai = new OpenAI()` in one file, `import { openai } from
//! "@/lib/openai"` in each route) and of a Python package (`from app.llm import client`). Each call
//! through it is found, and the lead of the module that makes it is explained.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{LeadState, ScanFile};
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
    cledion_scan::scan(root, "shared", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// Every call site: path, line, library and method.
fn sites(file: &ScanFile) -> Vec<(String, u32, String, String)> {
    file.call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line, s.library.clone(), s.method.clone()))
        .collect()
}

fn site(path: &str, line: u32, library: &str, method: &str) -> (String, u32, String, String) {
    (path.into(), line, library.into(), method.into())
}

/// Every lead: path, line and state.
fn leads(file: &ScanFile) -> Vec<(String, u32, LeadState)> {
    file.leads
        .iter()
        .map(|l| (l.path.clone(), l.line, l.state))
        .collect()
}

#[test]
fn a_typescript_client_exported_from_one_module_is_followed_into_others() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/openai.ts",
                "import OpenAI from \"openai\";\n\nexport const openai = new OpenAI();\n",
            ),
            // A relative import.
            (
                "app/user.ts",
                "import { openai } from \"./openai\";\n\nexport async function reply(text: string) {\n  return openai.chat.completions.create({ model: \"gpt-4o-mini\", messages: [{ role: \"user\", content: text }] });\n}\n",
            ),
            // The `@/` path of a Next.js app, and a second client of the same module.
            (
                "app/api/chat/route.ts",
                "import { openai as client } from \"@/app/openai\";\n\nexport async function POST(req: Request) {\n  const body = await req.json();\n  return client.responses.create({ model: \"gpt-4.1\", input: body.text });\n}\n",
            ),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("app/api/chat/route.ts", 5, "openai", "responses.create"),
            site("app/user.ts", 4, "openai", "chat.completions.create"),
        ]
    );
    assert_eq!(
        leads(&file),
        [("app/openai.ts".into(), 1, LeadState::ExplainedByScan)]
    );
    let keys: Vec<&str> = file.processes.iter().map(|p| p.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "code:app/api/chat/route.ts::POST",
            "code:app/user.ts::reply"
        ]
    );
}

#[test]
fn a_default_export_and_a_commonjs_export_are_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "lib/anthropic.ts",
                "import Anthropic from \"@anthropic-ai/sdk\";\n\nconst anthropic = new Anthropic();\nexport default anthropic;\n",
            ),
            (
                "src/ask.ts",
                "import anthropic from \"../lib/anthropic\";\n\nexport async function ask(q: string) {\n  return anthropic.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [{ role: \"user\", content: q }] });\n}\n",
            ),
            (
                "server/openai.js",
                "const OpenAI = require(\"openai\");\n\nconst client = new OpenAI();\n\nmodule.exports = { client };\n",
            ),
            (
                "server/routes.js",
                "const { client } = require(\"./openai\");\n\nasync function summarize(text) {\n  return client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [{ role: \"user\", content: text }] });\n}\n\nmodule.exports = { summarize };\n",
            ),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("server/routes.js", 4, "openai", "chat.completions.create"),
            site("src/ask.ts", 4, "@anthropic-ai/sdk", "messages.create"),
        ]
    );
    assert!(
        file.leads
            .iter()
            .all(|l| l.state == LeadState::ExplainedByScan),
        "{:?}",
        file.leads
    );
}

#[test]
fn a_python_client_imported_from_another_module_is_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/llm.py",
                "from openai import OpenAI\n\nclient = OpenAI()\n",
            ),
            (
                "app/ask.py",
                "from app.llm import client\n\n\ndef ask(text):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])\n",
            ),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [site("app/ask.py", 5, "openai", "chat.completions.create")]
    );
    assert_eq!(
        leads(&file),
        [("app/llm.py".into(), 1, LeadState::ExplainedByScan)]
    );
}

/// The decoys: a module's object that is no client, with a client's method names, and a name the
/// module does not make a client.
#[test]
fn an_imported_object_that_is_no_client_makes_no_call() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "lib/store.ts",
                "import OpenAI from \"openai\";\n\nexport const store = new Map<string, string>();\nexport const openai = new OpenAI();\n",
            ),
            (
                "lib/queue.ts",
                "export const chat = { completions: { create: (x: object) => x } };\n",
            ),
            (
                "src/use.ts",
                "import { store } from \"../lib/store\";\nimport { chat } from \"../lib/queue\";\n\nexport function keep(k: string) {\n  store.set(k, k);\n  return chat.completions.create({ model: \"m\" });\n}\n",
            ),
        ],
    );
    let file = scan(&root);
    assert!(file.call_sites.is_empty(), "{:?}", file.call_sites);
    assert_eq!(
        leads(&file),
        [("lib/store.ts".into(), 1, LeadState::NotExplained)]
    );
}

/// A module that re-exports litellm, and its users: the Python twin of a shared client.
#[test]
fn a_python_module_that_re_exports_an_ai_library_is_followed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "app/llm.py",
                "import litellm\nfrom litellm import completion\n\n__all__ = [\"litellm\", \"completion\"]\n",
            ),
            (
                "app/coder.py",
                "from app.llm import completion\n\n\ndef code(task):\n    return completion(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": task}])\n",
            ),
            (
                "app/chat.py",
                "from app.llm import litellm as lm\n\n\nasync def chat(text):\n    return await lm.acompletion(model=\"claude-haiku-5-5\", messages=[])\n",
            ),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        sites(&file),
        [
            site("app/chat.py", 5, "litellm", "acompletion"),
            site("app/coder.py", 5, "litellm", "completion"),
        ]
    );
    assert_eq!(
        leads(&file),
        [
            ("app/llm.py".into(), 1, LeadState::ExplainedByScan),
            ("app/llm.py".into(), 2, LeadState::ExplainedByScan),
        ]
    );
}
