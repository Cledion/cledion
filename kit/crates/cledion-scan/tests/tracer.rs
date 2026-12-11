//! The tracer step: the advice follows the AI libraries each language uses, names a guide only
//! for a library that guide covers, names the libraries no guide covers, and does not take one
//! file for the whole app. Read through the scan file's JSON, as an agent reads it.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::Addition;
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;
use serde_json::{json, Value};

/// The scan of `root`, as the JSON the scan file holds.
fn scan(root: &Path) -> Value {
    scan_with(root, Vec::new())
}

/// The scan of `root` with an agent's `--add` entries.
fn scan_with(root: &Path, additions: Vec<Addition>) -> Value {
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
    let scanned =
        cledion_scan::scan(root, "tracer", "2026-12-09T00:00:00Z".into(), &opts, &cx).unwrap();
    serde_json::to_value(&scanned.file).unwrap()
}

/// An `--add` entry for the call on `line` of `path` in `root`, its text copied from the file, as
/// an agent writes it.
fn added(root: &Path, path: &str, line: u32, call: &str, library: &str, lead: &str) -> Addition {
    let src = std::fs::read_to_string(root.join(path)).unwrap();
    Addition {
        path: path.into(),
        line,
        text: src
            .split('\n')
            .nth(line as usize - 1)
            .unwrap()
            .trim()
            .into(),
        call: call.into(),
        library: library.into(),
        method: "chat.completions.create".into(),
        explains: vec![lead.into()],
        reason: None,
    }
}

fn gaps(entry: &Value) -> Vec<(String, String)> {
    entry["not_covered"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|g| (text(&g["what"]).to_string(), text(&g["path"]).to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn gap(what: &str, path: &str) -> (String, String) {
    (what.to_string(), path.to_string())
}

/// A repository holding each `(path, text)`.
fn repo(tmp: &Path, files: &[(&str, &str)]) -> PathBuf {
    let root = tmp.join("repo");
    std::fs::create_dir_all(&root).unwrap();
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn checks(entry: &Value) -> Vec<&str> {
    entry["checks"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// A web app that calls models through litellm only, on routes of three providers.
const LITELLM_APP: &str = "from fastapi import FastAPI\n\
import litellm\n\
\n\
app = FastAPI()\n\
\n\
\n\
@app.post(\"/ask\")\n\
def ask(text: str):\n    \
    first = litellm.completion(model=\"mistral/mistral-small-latest\", messages=[{\"role\": \"user\", \"content\": text}])\n    \
    second = litellm.completion(model=\"anthropic/claude-haiku-5-5\", messages=[{\"role\": \"user\", \"content\": text}])\n    \
    return litellm.completion(model=\"openai/gpt-5.6-luna\", messages=[{\"role\": \"user\", \"content\": text}])\n";

#[test]
fn a_litellm_app_gets_the_litellm_guide_and_no_openai_guide() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/main.py", LITELLM_APP)]);
    let file = scan(&root);
    assert_eq!(file["schema_version"], "1.2.0");
    let py = &file["tracer"]["python"];
    assert_eq!(py["file"], "app/main.py", "{py}");
    let line = text(&py["line"]);
    assert!(line.contains("opentelemetry-instrument"), "{line}");
    assert!(line.contains("capture/guides/litellm.md"), "{line}");
    assert!(!line.contains("python-openai.md"), "{line}");
    assert!(!line.contains("anthropic.md"), "{line}");
    assert!(!line.contains("No guide covers"), "{line}");
    assert_eq!(
        py["libraries"],
        json!([{"library": "litellm", "guide": "capture/guides/litellm.md"}]),
        "{py}"
    );
    assert_eq!(file["tracer"]["node"], Value::Null);
}

/// litellm beside the `openai` SDK called directly: one instrumentation records both, and the
/// OpenAI guide's package beside it would record each `openai/` and `azure/` call twice (two
/// spans for one call), whatever the reader later makes of them.
#[test]
fn litellm_beside_the_openai_sdk_gets_the_instead_of_rule() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/main.py", LITELLM_APP),
            ("app/direct.py", OPENAI_SCRIPT),
        ],
    );
    let py = &scan(&root)["tracer"]["python"];
    assert_eq!(
        py["libraries"],
        json!([
            {"library": "litellm", "guide": "capture/guides/litellm.md"},
            {"library": "openai", "guide": "capture/guides/litellm.md"}
        ]),
        "{py}"
    );
    let line = text(&py["line"]);
    for said in [
        "opentelemetry-instrumentation-openai",
        "instead of",
        "opentelemetry-instrumentation-genai-openai",
        "recorded twice",
    ] {
        assert!(line.contains(said), "{said:?} is not in {line}");
    }
    assert!(!line.contains("counted twice"), "{line}");
}

const ANTHROPIC_BOT: &str = "import anthropic\n\
\n\
client = anthropic.Anthropic()\n\
\n\
\n\
def reply(text):\n    \
    return client.messages.create(model=\"claude-haiku-5-5\", max_tokens=100, messages=[{\"role\": \"user\", \"content\": text}])\n\
\n\
\n\
if __name__ == \"__main__\":\n    \
    print(reply(\"hello\"))\n";

#[test]
fn an_anthropic_call_gets_the_anthropic_guide_only() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("bot.py", ANTHROPIC_BOT)]);
    let py = &scan(&root)["tracer"]["python"];
    let line = text(&py["line"]);
    assert!(line.contains("capture/guides/anthropic.md"), "{line}");
    assert!(line.contains("opentelemetry-instrument"), "{line}");
    assert!(!line.contains("python-openai.md"), "{line}");
    assert!(!line.contains("No guide covers"), "{line}");
    assert_eq!(
        py["libraries"],
        json!([{"library": "anthropic", "guide": "capture/guides/anthropic.md"}]),
        "{py}"
    );
}

const BEDROCK_JOB: &str = "import boto3\n\
\n\
bedrock = boto3.client(\"bedrock-runtime\", region_name=\"eu-central-1\")\n\
\n\
\n\
def summarise(text):\n    \
    return bedrock.converse(modelId=\"anthropic.claude-haiku-5-5-v1:0\", messages=[{\"role\": \"user\", \"content\": [{\"text\": text}]}])\n\
\n\
\n\
if __name__ == \"__main__\":\n    \
    summarise(\"hello\")\n";

#[test]
fn a_bedrock_call_gets_the_clouds_guide_and_no_launcher() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("job.py", BEDROCK_JOB)]);
    let py = &scan(&root)["tracer"]["python"];
    let line = text(&py["line"]);
    assert!(line.contains("capture/guides/clouds.md"), "{line}");
    assert!(!line.contains("opentelemetry-instrument"), "{line}");
    assert!(!line.contains("python-openai.md"), "{line}");
    assert_eq!(
        py["libraries"],
        json!([{"library": "boto3", "guide": "capture/guides/clouds.md"}]),
        "{py}"
    );
}

const OPENAI_SCRIPT: &str = "from openai import OpenAI\n\
\n\
client = OpenAI(timeout=10)\n\
\n\
\n\
def ask(text):\n    \
    return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \"user\", \"content\": text}])\n\
\n\
\n\
if __name__ == \"__main__\":\n    \
    ask(\"hello\")\n";

#[test]
fn javascript_without_an_ai_call_or_lead_gets_no_node_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("run.py", OPENAI_SCRIPT),
            (
                "web/package.json",
                r#"{"name": "web", "main": "index.js", "dependencies": {"openai": "^6.4.0"}}"#,
            ),
            (
                "web/index.js",
                "console.log(\"a page with no model in it\");\n",
            ),
        ],
    );
    let file = scan(&root);
    assert_eq!(file["tracer"]["node"], Value::Null, "{}", file["tracer"]);
    let py = &file["tracer"]["python"];
    assert_eq!(py["file"], "run.py");
    assert_eq!(
        py["libraries"],
        json!([{"library": "openai", "guide": "capture/guides/python-openai.md"}]),
        "{py}"
    );

    // An import of an AI library is enough for the entry: a lead is a place to trace.
    std::fs::write(
        root.join("web/index.js"),
        "import OpenAI from \"openai\";\nconsole.log(OpenAI);\n",
    )
    .unwrap();
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(node["file"], "web/index.js", "{node}");
    assert_eq!(
        node["libraries"],
        json!([{"library": "openai", "guide": "capture/guides/node.md"}]),
        "{node}"
    );
}

/// A module the app imports: no main guard, no web app, no start file's name.
const HELPER_ONLY: &str = "from openai import OpenAI\n\
\n\
client = OpenAI(timeout=10)\n\
\n\
\n\
def ask(text):\n    \
    return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \"user\", \"content\": text}])\n";

#[test]
fn with_no_start_file_the_advice_still_makes_sense() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("lib/ask.py", HELPER_ONLY)]);
    let py = &scan(&root)["tracer"]["python"];
    assert_eq!(py["file"], Value::Null);
    assert_eq!(py["candidates"], json!([]));
    let line = text(&py["line"]);
    // Nothing for "it" to point at.
    assert!(!line.contains("start it"), "{line}");
    assert!(
        line.contains("the command that starts each process"),
        "{line}"
    );
    assert_eq!(checks(py), ["no_start_file"], "{py}");
}

const FLASK_SERVER: &str = "from flask import Flask\n\
from openai import OpenAI\n\
\n\
app = Flask(__name__)\n\
client = OpenAI(timeout=10)\n\
\n\
\n\
@app.post(\"/ask\")\n\
def ask():\n    \
    return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \"user\", \"content\": \"hello\"}])\n";

/// A fake key, built at run time so no key-shaped text is committed.
fn fake_key() -> String {
    format!("sk-procfile{}", ["Rt", "6w", "Lp", "2c"].concat().repeat(6))
}

#[test]
fn a_procfile_with_two_processes_names_both() {
    let tmp = tempfile::tempdir().unwrap();
    let key = fake_key();
    let procfile = format!(
        "# the app's processes\n\
         web: gunicorn app.server:app --workers 2\n\
         worker: python worker.py\n\
         release: OPENAI_API_KEY={key} python migrate.py\n"
    );
    let root = repo(
        tmp.path(),
        &[
            ("Procfile", procfile.as_str()),
            ("app/server.py", FLASK_SERVER),
            ("worker.py", ANTHROPIC_BOT),
        ],
    );
    let file = scan(&root);
    let tracer = &file["tracer"];
    assert_eq!(
        tracer["starts"],
        json!([
            {"path": "Procfile", "name": "web", "file": "app/server.py"},
            {"path": "Procfile", "name": "worker", "file": "worker.py"},
            {"path": "Procfile", "name": "release", "file": null}
        ]),
        "{tracer}"
    );
    let py = &tracer["python"];
    assert!(checks(py).contains(&"several_processes"), "{py}");
    // Several processes: the web app is one candidate, never the sure start file.
    assert_eq!(py["file"], Value::Null, "{py}");
    assert_eq!(py["candidates"], json!(["app/server.py"]), "{py}");
    assert_eq!(
        py["libraries"],
        json!([
            {"library": "anthropic", "guide": "capture/guides/anthropic.md"},
            {"library": "openai", "guide": "capture/guides/python-openai.md"}
        ]),
        "{py}"
    );
    // Only the names and the files the scan read come from the Procfile: never a command.
    assert!(
        !file.to_string().contains(&key),
        "a Procfile's command was written"
    );
    assert!(!file.to_string().contains("--workers"), "{tracer}");
}

/// No Procfile: a script beside the web app that calls a model too is named as another start,
/// not dropped. With two starts, the web app is a candidate, not a sure start file: "sure" is
/// for exactly one candidate.
#[test]
fn a_second_start_that_calls_a_model_is_named_beside_the_web_app() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/server.py", FLASK_SERVER),
            ("worker.py", ANTHROPIC_BOT),
            (
                "tools/notes.py",
                "if __name__ == \"__main__\":\n    print(\"no model here\")\n",
            ),
        ],
    );
    let py = &scan(&root)["tracer"]["python"];
    assert_eq!(py["file"], Value::Null, "{py}");
    assert_eq!(py["candidates"], json!(["app/server.py"]), "{py}");
    assert_eq!(py["others"], json!(["worker.py"]), "{py}");
    assert!(checks(py).contains(&"several_processes"), "{py}");
}

#[test]
fn a_start_file_in_a_build_folder_is_named_as_build_output() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "gateway/package.json",
                r#"{"name": "gateway", "main": "dist/server.js", "scripts": {"build": "tsc", "start": "node dist/server.js"}, "dependencies": {"openai": "^6.4.0"}}"#,
            ),
            (
                "gateway/src/server.ts",
                "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function ask(text: string) {\n  return client.chat.completions.create({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] });\n}\n",
            ),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    // Not in the repository, so not a start file: named as build output instead.
    assert_eq!(node["file"], Value::Null, "{node}");
    assert_eq!(node["candidates"], json!([]), "{node}");
    assert_eq!(node["built"], json!(["gateway/dist/server.js"]), "{node}");
    assert_eq!(checks(node), ["build_output"], "{node}");
    assert!(text(&node["line"]).contains("capture/guides/node.md"));
}

/// Candidates are start files that exist, of packages that hold an AI call or lead: not the
/// build output of `main`, nor a package that calls no model.
#[test]
fn candidates_are_files_that_exist_in_packages_that_use_an_ai_library() {
    let tmp = tempfile::tempdir().unwrap();
    let call = "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function ask(text) {\n  return client.chat.completions.create({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] });\n}\n";
    let root = repo(
        tmp.path(),
        &[
            (
                "apps/agents/package.json",
                r#"{"name": "agents", "main": "dist/index.js"}"#,
            ),
            ("apps/agents/src/index.js", call),
            (
                "apps/api/package.json",
                r#"{"name": "api", "main": "server.js"}"#,
            ),
            ("apps/api/server.js", call),
            (
                "packages/shared/package.json",
                r#"{"name": "shared", "main": "index.js"}"#,
            ),
            (
                "packages/shared/index.js",
                "module.exports = { greet: () => \"hello\" };\n",
            ),
            (
                "tools/package.json",
                r#"{"name": "tools", "main": "gone.js"}"#,
            ),
            ("tools/run.js", call),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    // A second process, built: the one start file found is a candidate, not a sure one.
    assert_eq!(node["file"], Value::Null, "{node}");
    assert_eq!(node["candidates"], json!(["apps/api/server.js"]), "{node}");
    assert_eq!(
        node["built"],
        json!(["apps/agents/dist/index.js"]),
        "{node}"
    );
    assert!(checks(node).contains(&"several_processes"), "{node}");
    assert!(checks(node).contains(&"build_output"), "{node}");
}

/// A Node workspace: a library package (`main` its source) that calls Anthropic, a worker that
/// runs it through a workspace dependency and starts from its build output, and a Next.js app
/// that calls OpenAI. The worker is the process the library's calls run in, the library's `main`
/// is never a start file, and two processes start.
#[test]
fn a_workspace_package_that_runs_a_library_is_its_process_never_the_library() {
    let tmp = tempfile::tempdir().unwrap();
    let library = "import Anthropic from \"@anthropic-ai/sdk\";\n\nconst client = new Anthropic();\n\nexport async function complete(prompt: string) {\n  return client.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [{ role: \"user\", content: prompt }] });\n}\n";
    let worker = "import { complete } from \"@ws/llm\";\n\nexport async function nightly(items: string[]) {\n  for (const item of items) console.log(await complete(item));\n}\n";
    let job = "const { complete } = require(\"@ws/llm\");\n\nasync function main() {\n  console.log(await complete(\"hello\"));\n}\n\nmain();\n";
    let root = repo(
        tmp.path(),
        &[
            (
                "package.json",
                r#"{"name": "ws", "private": true, "workspaces": ["web", "services/worker", "packages/*"]}"#,
            ),
            (
                "packages/llm/package.json",
                r#"{"name": "@ws/llm", "main": "src/index.ts", "dependencies": {"@anthropic-ai/sdk": "^0.140.0"}}"#,
            ),
            ("packages/llm/src/index.ts", library),
            (
                "services/worker/package.json",
                r#"{"name": "worker", "main": "dist/index.js", "scripts": {"build": "tsc", "start": "node dist/index.js"}, "dependencies": {"@ws/llm": "workspace:*"}}"#,
            ),
            ("services/worker/src/index.ts", worker),
            (
                "web/package.json",
                r#"{"name": "web", "scripts": {"build": "next build", "start": "next start"}, "dependencies": {"next": "16.0.0", "openai": "7.2.0"}}"#,
            ),
            ("web/app/api/summary/route.ts", NEXT_ROUTE),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    // The library is no start file, sure or not; the worker's start is named, as build output.
    assert_eq!(node["file"], Value::Null, "{node}");
    assert_eq!(node["candidates"], json!([]), "{node}");
    assert_eq!(
        node["built"],
        json!(["services/worker/dist/index.js"]),
        "{node}"
    );
    // The worker and the Next.js app: more than one process starts.
    assert!(checks(node).contains(&"several_processes"), "{node}");
    assert!(checks(node).contains(&"build_output"), "{node}");

    // Two packages reach the library, one through another library: each one's start file is a
    // candidate, and the library's `main` is none.
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "packages/llm/package.json",
                r#"{"name": "@ws/llm", "main": "src/index.ts", "dependencies": {"@anthropic-ai/sdk": "^0.140.0"}}"#,
            ),
            ("packages/llm/src/index.ts", library),
            (
                "packages/core/package.json",
                r#"{"name": "@ws/core", "main": "index.js", "dependencies": {"@ws/llm": "workspace:*"}}"#,
            ),
            (
                "packages/core/index.js",
                "const { complete } = require(\"@ws/llm\");\n\nmodule.exports = { tag: (t) => complete(t) };\n",
            ),
            (
                "services/jobs/package.json",
                r#"{"name": "jobs", "scripts": {"start": "node src/run.js"}, "dependencies": {"@ws/llm": "workspace:*"}}"#,
            ),
            ("services/jobs/src/run.js", job),
            (
                "services/api/package.json",
                r#"{"name": "api", "main": "server.js", "dependencies": {"@ws/core": "workspace:*"}}"#,
            ),
            (
                "services/api/server.js",
                "const { tag } = require(\"@ws/core\");\n\nmodule.exports = (t) => tag(t);\n",
            ),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(node["file"], Value::Null, "{node}");
    assert_eq!(
        node["candidates"],
        json!(["services/api/server.js", "services/jobs/src/run.js"]),
        "{node}"
    );
    assert!(checks(node).contains(&"several_processes"), "{node}");

    // One package runs the library: its start file is the one sure start file.
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "packages/llm/package.json",
                r#"{"name": "@ws/llm", "main": "src/index.ts", "dependencies": {"@anthropic-ai/sdk": "^0.140.0"}}"#,
            ),
            ("packages/llm/src/index.ts", library),
            (
                "services/jobs/package.json",
                r#"{"name": "jobs", "scripts": {"start": "node src/run.js"}, "dependencies": {"@ws/llm": "workspace:*"}}"#,
            ),
            ("services/jobs/src/run.js", job),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(node["file"], "services/jobs/src/run.js", "{node}");
    assert_eq!(node["candidates"], json!([]), "{node}");
    assert!(!checks(node).contains(&"several_processes"), "{node}");
}

/// A library calling OpenAI, for the workspaces below.
const LIBRARY_JS: &str = "const OpenAI = require(\"openai\");\n\nconst client = new OpenAI();\n\nmodule.exports = { ask: (text) => client.chat.completions.create({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] }) };\n";

/// A server that runs the library: no AI library of its own.
const SERVER_JS: &str =
    "const { ask } = require(\"llm\");\n\nmodule.exports = (text) => ask(text);\n";

/// Three more workspaces. The workspace's root package runs the library: its start file is the
/// sure one, never the library's `main`. A library no package declares (reached through a path
/// alias) is at most a candidate. A package that names the library only among its
/// `devDependencies` (a benchmark, a test tool) does not run it.
#[test]
fn a_workspaces_root_runs_its_library_and_a_library_alone_is_never_the_sure_start_file() {
    // The root runs the library.
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "package.json",
                r#"{"name": "app", "workspaces": ["packages/*"], "main": "server.js", "scripts": {"start": "node server.js"}, "dependencies": {"llm": "workspace:*"}}"#,
            ),
            ("server.js", SERVER_JS),
            (
                "packages/llm/package.json",
                r#"{"name": "llm", "main": "index.js", "dependencies": {"openai": "^7.2.0"}}"#,
            ),
            ("packages/llm/index.js", LIBRARY_JS),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(node["file"], "server.js", "{node}");
    assert_eq!(node["candidates"], json!([]), "{node}");

    // The app reaches the library through an alias, not a dependency the workspace names.
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "package.json",
                r#"{"name": "ws", "private": true, "workspaces": ["apps/*", "packages/*"]}"#,
            ),
            (
                "apps/api/package.json",
                r#"{"name": "api", "main": "server.js", "dependencies": {"llm": "^1.0.0"}}"#,
            ),
            ("apps/api/server.js", SERVER_JS),
            (
                "packages/llm/package.json",
                r#"{"name": "@ws/llm", "main": "index.js", "dependencies": {"openai": "^7.2.0"}}"#,
            ),
            ("packages/llm/index.js", LIBRARY_JS),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(node["file"], Value::Null, "{node}");
    assert_eq!(
        node["candidates"],
        json!(["packages/llm/index.js"]),
        "{node}"
    );

    // A benchmark names the library among its devDependencies only: the API is the process.
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "apps/api/package.json",
                r#"{"name": "api", "main": "server.js", "scripts": {"start": "node server.js"}, "dependencies": {"llm": "workspace:*"}}"#,
            ),
            ("apps/api/server.js", SERVER_JS),
            (
                "tools/bench/package.json",
                r#"{"name": "bench", "main": "bench.js", "devDependencies": {"llm": "workspace:*"}}"#,
            ),
            ("tools/bench/bench.js", SERVER_JS),
            (
                "packages/llm/package.json",
                r#"{"name": "llm", "main": "index.js", "dependencies": {"openai": "^7.2.0"}}"#,
            ),
            ("packages/llm/index.js", LIBRARY_JS),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(node["file"], "apps/api/server.js", "{node}");
    assert_eq!(node["candidates"], json!([]), "{node}");
}

#[test]
fn two_node_packages_that_each_start_are_several_processes() {
    let tmp = tempfile::tempdir().unwrap();
    let call = "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function ask(text) {\n  return client.chat.completions.create({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] });\n}\n";
    let root = repo(
        tmp.path(),
        &[
            ("api/package.json", r#"{"name": "api", "main": "index.js"}"#),
            ("api/index.js", call),
            (
                "jobs/package.json",
                r#"{"name": "jobs", "scripts": {"start": "node run.js"}}"#,
            ),
            ("jobs/run.js", call),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(node["candidates"], json!(["api/index.js", "jobs/run.js"]));
    assert!(checks(node).contains(&"several_processes"), "{node}");
}

/// A scan file written by the version before, with the tracer block it wrote, still reads.
#[test]
fn a_scan_file_of_version_1_1_0_still_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/main.py", LITELLM_APP)]);
    let mut file = scan(&root);
    file["schema_version"] = json!("1.1.0");
    file["tracer"] = json!({
        "python": {
            "file": "app/main.py",
            "candidates": [],
            "line": "no code change: start it under opentelemetry-instrument, as capture/guides/python-openai.md or capture/guides/anthropic.md in the kit's repository says"
        },
        "node": null
    });
    let read: cledion_scan::model::ScanFile = serde_json::from_value(file).unwrap();
    let python = read.tracer.python.unwrap();
    assert_eq!(python.file.as_deref(), Some("app/main.py"));
    assert!(python.libraries.is_empty() && python.others.is_empty() && python.checks.is_empty());
    assert!(read.tracer.starts.is_empty());
}

/// A string holding a provider's address, which a raw HTTP call may use: no guide records that.
#[test]
fn a_provider_address_is_named_as_a_check() {
    let tmp = tempfile::tempdir().unwrap();
    let raw = "import requests\n\
\n\
URL = \"https://api.mistral.ai/v1/chat/completions\"\n\
\n\
\n\
def ask(text):\n    \
    return requests.post(URL, json={\"model\": \"mistral-small-latest\", \"messages\": [{\"role\": \"user\", \"content\": text}]})\n\
\n\
\n\
if __name__ == \"__main__\":\n    \
    ask(\"hello\")\n";
    let root = repo(tmp.path(), &[("raw.py", raw)]);
    let py = &scan(&root)["tracer"]["python"];
    assert!(checks(py).contains(&"provider_address"), "{py}");
    assert!(
        text(&py["line"]).contains("No guide in the kit's repository"),
        "{py}"
    );
}

/// A route of a Next.js app, calling the `openai` package.
const NEXT_ROUTE: &str = "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function POST(req: Request) {\n  const { text } = await req.json();\n  return client.chat.completions.create({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] });\n}\n";

/// A Next.js route on the Edge runtime, calling `@anthropic-ai/sdk`.
const EDGE_ROUTE: &str = "import Anthropic from \"@anthropic-ai/sdk\";\n\nexport const runtime = \"edge\";\n\nconst client = new Anthropic();\n\nexport async function POST(req: Request) {\n  const { text } = await req.json();\n  return client.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [{ role: \"user\", content: text }] });\n}\n";

/// A plain Node module calling the `openai` package.
const NODE_CALL: &str = "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function ask(text) {\n  return client.chat.completions.create({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] });\n}\n";

/// A Next.js app: the kit's preload goes in from `instrumentation.ts`, and `openai` stays out of
/// the bundle. A route on the Edge runtime never runs in Node, and no guide records it.
#[test]
fn a_next_js_app_gets_the_preload_and_its_edge_route_none() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "package.json",
                r#"{"name": "web", "scripts": {"build": "next build", "start": "next start"}, "dependencies": {"next": "16.0.0", "openai": "6.0.0", "@anthropic-ai/sdk": "1.17.0"}}"#,
            ),
            ("app/api/chat/route.ts", NEXT_ROUTE),
            ("app/api/finance/route.ts", EDGE_ROUTE),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(
        gaps(node),
        [gap("edge_runtime", "app/api/finance/route.ts")],
        "{node}"
    );
    assert_eq!(
        node["libraries"],
        json!([{"library": "openai", "guide": "capture/guides/node.md"}]),
        "{node}"
    );
    let line = text(&node["line"]);
    for said in [
        "instrumentation.ts",
        "serverExternalPackages",
        "No guide covers Edge routes yet",
    ] {
        assert!(line.contains(said), "{said:?} is not in {line}");
    }
    assert!(!checks(node).contains(&"no_start_file"), "{node}");
}

#[test]
fn an_instrumentation_file_marks_a_next_js_app() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("package.json", r#"{"name": "web"}"#),
            ("src/instrumentation.ts", "export function register() {}\n"),
            ("src/app/api/chat/route.ts", NEXT_ROUTE),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(gaps(node), [], "{node}");
    assert!(text(&node["line"]).contains("instrumentation.ts"));
}

/// An ES-module app (by `"type": "module"`, or an `.mjs` start file): the preload's ES-module
/// form, for every library it records.
#[test]
fn an_es_module_app_gets_the_preload_s_es_module_form() {
    let tmp = tempfile::tempdir().unwrap();
    let anthropic = "import Anthropic from \"@anthropic-ai/sdk\";\n\nconst client = new Anthropic();\n\nexport async function ask(text) {\n  return client.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [{ role: \"user\", content: text }] });\n}\n";
    let root = repo(
        tmp.path(),
        &[
            (
                "package.json",
                r#"{"name": "api", "type": "module", "main": "server.js", "dependencies": {"openai": "^7.2.0"}}"#,
            ),
            ("server.js", NODE_CALL),
            (
                "jobs/package.json",
                r#"{"name": "jobs", "main": "run.mjs", "dependencies": {"openai": "6.49.0"}}"#,
            ),
            ("jobs/run.mjs", NODE_CALL),
            (
                "bot/package.json",
                r#"{"name": "bot", "type": "module", "main": "bot.js"}"#,
            ),
            ("bot/bot.js", anthropic),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(gaps(node), [], "{node}");
    assert_eq!(
        node["libraries"],
        json!([
            {"library": "@anthropic-ai/sdk", "guide": "capture/guides/node.md"},
            {"library": "openai", "guide": "capture/guides/node.md"}
        ]),
        "{node}"
    );
    assert_eq!(
        node["candidates"],
        json!(["server.js", "bot/bot.js", "jobs/run.mjs"]),
        "{node}"
    );
    let line = text(&node["line"]);
    assert!(line.contains("capture/node/preload.cjs"), "{line}");
    assert!(
        line.contains("For an ES-module app, start it with node --import"),
        "{line}"
    );
    assert!(line.contains("capture/node/preload.mjs"), "{line}");
    // The Anthropic SDK traces itself only from 0.134.0: the advice gives the floor.
    assert!(
        line.contains("The Anthropic SDK is recorded from 0.134.0 on"),
        "{line}"
    );
}

/// An app started with tsx: the preload goes in through `NODE_OPTIONS`. tsx loads a CommonJS
/// app's modules past the hook the OpenAI instrumentation sets on `require`, so `openai` is
/// recorded under tsx only in ES modules (`"type": "module"`, or an `.mts` file); the Anthropic
/// SDK, which traces itself, is recorded either way.
#[test]
fn a_tsx_start_gets_the_preload_through_node_options() {
    let tmp = tempfile::tempdir().unwrap();
    let bot = "import Anthropic from \"@anthropic-ai/sdk\";\n\nconst client = new Anthropic();\n\nexport async function ask(text: string) {\n  return client.messages.create({ model: \"claude-haiku-5-5\", max_tokens: 100, messages: [{ role: \"user\", content: text }] });\n}\n";
    let root = repo(
        tmp.path(),
        &[
            (
                "package.json",
                r#"{"name": "agent", "type": "module", "scripts": {"start": "tsx run.ts"}}"#,
            ),
            ("run.ts", NODE_CALL),
            (
                "chat/package.json",
                r#"{"name": "chat", "scripts": {"start": "node --import tsx src/main.ts"}}"#,
            ),
            ("chat/src/main.ts", NODE_CALL),
            ("chat/src/bot.ts", bot),
            ("chat/src/jobs.mts", NODE_CALL),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(
        gaps(node),
        [gap("tsx_commonjs", "chat/src/main.ts")],
        "{node}"
    );
    assert_eq!(
        node["libraries"],
        json!([
            {"library": "@anthropic-ai/sdk", "guide": "capture/guides/node.md"},
            {"library": "openai", "guide": "capture/guides/node.md"}
        ]),
        "{node}"
    );
    let line = text(&node["line"]);
    for said in [
        "NODE_OPTIONS",
        "No guide covers openai in an app tsx runs as CommonJS yet",
    ] {
        assert!(line.contains(said), "{said:?} is not in {line}");
    }
}

/// LangChain.js and the Vercel AI SDK: the preload records LangChain.js through the SDK under it,
/// and the AI SDK through its own telemetry package, which needs `ai` 7.
#[test]
fn langchain_js_and_the_ai_sdk_get_the_preload() {
    let tmp = tempfile::tempdir().unwrap();
    let chain = "import { ChatOpenAI } from \"@langchain/openai\";\n\nconst llm = new ChatOpenAI({ model: \"gpt-5.6-luna\" });\n\nexport async function ask(text) {\n  return llm.invoke(text);\n}\n";
    let ai = "import { generateText } from \"ai\";\nimport { openai } from \"@ai-sdk/openai\";\n\nexport async function write(prompt) {\n  return generateText({ model: openai(\"gpt-5.6-luna\"), prompt });\n}\n";
    let root = repo(
        tmp.path(),
        &[
            ("package.json", r#"{"name": "app", "main": "chain.js"}"#),
            ("chain.js", chain),
            ("write.js", ai),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(gaps(node), [], "{node}");
    assert_eq!(
        node["libraries"],
        json!([
            {"library": "@langchain", "guide": "capture/guides/node.md"},
            {"library": "ai", "guide": "capture/guides/node.md"}
        ]),
        "{node}"
    );
    let line = text(&node["line"]);
    assert!(line.contains("capture/node/preload.cjs"), "{line}");
    assert!(line.contains("@ai-sdk/otel"), "{line}");
}

/// An Express server that posts to a provider's address with `fetch`: the agent adds the call,
/// and no guide records it.
#[test]
fn a_raw_fetch_call_is_named_as_not_covered() {
    let tmp = tempfile::tempdir().unwrap();
    let server = "const express = require(\"express\");\nconst app = express();\nconst URL = \"https://api.openai.com/v1/chat/completions\";\n\napp.post(\"/ask\", async (req, res) => {\n  const reply = await fetch(URL, { method: \"POST\", body: JSON.stringify({ model: \"gpt-5.6-luna\" }) });\n  res.json(await reply.json());\n});\n\napp.listen(3000);\n";
    let root = repo(
        tmp.path(),
        &[
            ("package.json", r#"{"name": "rt", "main": "server.js"}"#),
            ("server.js", server),
        ],
    );
    let entry = added(&root, "server.js", 6, "fetch", "openai", "server.js:3");
    let file = scan_with(&root, vec![entry]);
    assert_eq!(file["additions_rejected"], json!([]), "{file}");
    let node = &file["tracer"]["node"];
    assert_eq!(gaps(node), [gap("raw_http", "server.js")], "{node}");
    assert_eq!(node["libraries"], json!([]), "{node}");
    assert!(checks(node).contains(&"provider_address"), "{node}");
    let line = text(&node["line"]);
    assert!(!line.contains("--require"), "{line}");
    assert!(
        line.contains("No guide covers raw HTTP calls yet"),
        "{line}"
    );
}

/// Calls made from the browser: a component under `client/` posting with `fetch`, and a
/// `"use client"` module calling the `openai` package. No server-side tracer sees them.
#[test]
fn calls_made_from_the_browser_are_named_as_not_covered() {
    let tmp = tempfile::tempdir().unwrap();
    let app = "const URL = \"https://api.openai.com/v1/chat/completions\";\n\nexport default function App() {\n  async function send(text) {\n    const reply = await fetch(URL, { method: \"POST\", body: JSON.stringify({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] }) });\n    return reply.json();\n  }\n  return <button onClick={() => send(\"hello\")}>Send</button>;\n}\n";
    let chat = "\"use client\";\nimport OpenAI from \"openai\";\n\nconst client = new OpenAI({ dangerouslyAllowBrowser: true });\n\nexport async function ask(text: string) {\n  return client.chat.completions.create({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] });\n}\n";
    let root = repo(
        tmp.path(),
        &[
            (
                "package.json",
                r#"{"name": "chat", "scripts": {"dev": "vite"}, "dependencies": {"vite": "7.0.0", "openai": "6.0.0"}}"#,
            ),
            ("client/components/App.jsx", app),
            ("src/Chat.tsx", chat),
        ],
    );
    let entry = added(
        &root,
        "client/components/App.jsx",
        5,
        "fetch",
        "openai",
        "client/components/App.jsx:1",
    );
    let file = scan_with(&root, vec![entry]);
    assert_eq!(file["additions_rejected"], json!([]), "{file}");
    let node = &file["tracer"]["node"];
    assert_eq!(
        gaps(node),
        [
            gap("browser", "client/components/App.jsx"),
            gap("browser", "src/Chat.tsx"),
            gap("raw_http", "client/components/App.jsx")
        ],
        "{node}"
    );
    assert_eq!(node["libraries"], json!([]), "{node}");
    let line = text(&node["line"]);
    assert!(!line.contains("--require"), "{line}");
    assert!(
        line.contains("No guide covers calls made from the browser or raw HTTP calls yet"),
        "{line}"
    );
}

/// The kit's preload records `openai` 7, what `npm install openai` gives today, as it records 6:
/// every version gets the Node guide and its command.
#[test]
fn openai_7_gets_the_preload_as_openai_6_does() {
    let tmp = tempfile::tempdir().unwrap();
    let call = "const OpenAI = require(\"openai\");\n\nconst client = new OpenAI();\n\nasync function ask(text) {\n  return client.chat.completions.create({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] });\n}\n\nmodule.exports = { ask };\n";
    let root = repo(
        tmp.path(),
        &[
            (
                "api/package.json",
                r#"{"name": "api", "main": "server.js", "dependencies": {"openai": "^7.2.0"}}"#,
            ),
            ("api/server.js", call),
            (
                "jobs/package.json",
                r#"{"name": "jobs", "main": "run.js", "dependencies": {"openai": "~6.4.1"}}"#,
            ),
            ("jobs/run.js", call),
            (
                "tools/package.json",
                r#"{"name": "tools", "main": "tool.js", "dependencies": {"openai": "latest"}}"#,
            ),
            ("tools/tool.js", call),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(gaps(node), [], "{node}");
    assert_eq!(
        node["libraries"],
        json!([{"library": "openai", "guide": "capture/guides/node.md"}]),
        "{node}"
    );
    assert_eq!(
        node["candidates"],
        json!(["api/server.js", "jobs/run.js", "tools/tool.js"]),
        "{node}"
    );
    let line = text(&node["line"]);
    assert!(
        line.contains("node --require <kit>/capture/node/preload.cjs"),
        "{line}"
    );
    // process.exit() does not wait for the preload to send the last calls: the advice says so.
    assert!(line.contains("process.exit()"), "{line}");
}

/// The Gemini Developer API gets its own guide, which says which instrumentation fits which
/// version of the SDK. LangChain follows the guide of the provider package under each of its
/// classes: `langchain-openai` the OpenAI guide, `langchain-anthropic` the Anthropic one.
#[test]
fn google_genai_and_langchain_follow_their_guides() {
    let tmp = tempfile::tempdir().unwrap();
    let gemini = "from google import genai\n\nclient = genai.Client()\n\n\ndef ask(text):\n    return client.models.generate_content(model=\"gemini-3.8-flash\", contents=text)\n\n\nif __name__ == \"__main__\":\n    ask(\"hello\")\n";
    let chain = "from langchain_anthropic import ChatAnthropic\nfrom langchain_openai import ChatOpenAI\n\nfast = ChatOpenAI(model=\"gpt-5.6-luna\")\ncareful = ChatAnthropic(model=\"claude-haiku-5-5\")\n\n\ndef ask(text):\n    return fast.invoke(text), careful.invoke(text)\n";
    let root = repo(tmp.path(), &[("gemini.py", gemini), ("chain.py", chain)]);
    let py = &scan(&root)["tracer"]["python"];
    assert_eq!(
        py["libraries"],
        json!([
            {"library": "google-genai", "guide": "capture/guides/google-genai.md"},
            {"library": "langchain", "guide": "capture/guides/anthropic.md"},
            {"library": "langchain", "guide": "capture/guides/python-openai.md"}
        ]),
        "{py}"
    );
    let line = text(&py["line"]);
    for said in [
        "opentelemetry-instrument",
        "For google-genai, follow capture/guides/google-genai.md.",
        "For langchain, follow capture/guides/anthropic.md.",
        "For langchain, follow capture/guides/python-openai.md.",
        "a streamed ChatAnthropic call has no output content",
    ] {
        assert!(line.contains(said), "{said:?} is not in {line}");
    }
}

/// Ollama and Cohere follow the OpenLLMetry guide: its instrumentations record their calls, and
/// the kit's reader reads those spans. Mistral's SDK has no guide yet. boto3 keeps Bedrock's own
/// logging, and the launcher's botocore route is named beside it. LangChain over Bedrock follows
/// Bedrock's logging too.
#[test]
fn ollama_cohere_mistral_and_bedrock_get_their_routes() {
    let tmp = tempfile::tempdir().unwrap();
    let local = "import ollama\n\n\ndef ask(text):\n    return ollama.chat(model=\"llama3.2\", messages=[{\"role\": \"user\", \"content\": text}])\n";
    let others = "import cohere\nimport mistralai\n\nco = cohere.ClientV2()\n";
    let bedrock = "import boto3\n\nclient = boto3.client(\"bedrock-runtime\")\n\n\ndef ask(text):\n    return client.converse(modelId=\"anthropic.claude-haiku-5-5-v1:0\", messages=[{\"role\": \"user\", \"content\": [{\"text\": text}]}])\n";
    let chain = "from langchain_aws import ChatBedrockConverse\n\nllm = ChatBedrockConverse(model=\"anthropic.claude-haiku-5-5-v1:0\")\n\n\ndef ask(text):\n    return llm.invoke(text)\n";
    let root = repo(
        tmp.path(),
        &[
            ("local.py", local),
            ("others.py", others),
            ("bedrock.py", bedrock),
            ("chain.py", chain),
        ],
    );
    let py = &scan(&root)["tracer"]["python"];
    assert_eq!(
        py["libraries"],
        json!([
            {"library": "boto3", "guide": "capture/guides/clouds.md"},
            {"library": "cohere", "guide": "capture/guides/openllmetry.md"},
            {"library": "langchain", "guide": "capture/guides/clouds.md"},
            {"library": "mistralai", "guide": null},
            {"library": "ollama", "guide": "capture/guides/openllmetry.md"}
        ]),
        "{py}"
    );
    let line = text(&py["line"]);
    for said in [
        "opentelemetry-instrument",
        "For cohere and ollama, follow capture/guides/openllmetry.md.",
        "For boto3 and langchain, switch on the cloud provider's own logging",
        "capture/guides/bedrock.md",
        "No guide covers mistralai yet: do not count on the guides to record its calls.",
    ] {
        assert!(line.contains(said), "{said:?} is not in {line}");
    }
    for unsaid in ["cohere yet", "ollama yet", "cohere,", "or ollama"] {
        assert!(!line.contains(unsaid), "{unsaid:?} is in {line}");
    }
}

/// A Lambda handler that calls Bedrock through a client a helper builds: the scan follows the
/// helper's factory to the call, which points at Bedrock's own logging; an agent's entry on the
/// same call is matched by the scan and changes nothing.
#[test]
fn a_bedrock_client_from_a_helper_gets_the_clouds_guide() {
    let tmp = tempfile::tempdir().unwrap();
    let helpers = "import boto3\n\n\ndef bedrock():\n    return boto3.client(\"bedrock-runtime\", region_name=\"eu-central-1\")\n";
    let handler = "from helpers import bedrock\n\n\ndef handler(event, context):\n    client = bedrock()\n    return client.converse(modelId=\"anthropic.claude-haiku-5-5-v1:0\", messages=[{\"role\": \"user\", \"content\": [{\"text\": event[\"text\"]}]}])\n";
    let root = repo(
        tmp.path(),
        &[("helpers.py", helpers), ("handler.py", handler)],
    );
    let want = json!([{"library": "boto3", "guide": "capture/guides/clouds.md"}]);
    let found = &scan(&root)["tracer"]["python"];
    assert_eq!(found["libraries"], want, "{found}");
    let mut entry = added(
        &root,
        "handler.py",
        6,
        "client.converse",
        "boto3",
        "helpers.py:1",
    );
    entry.method = "converse".into();
    let file = scan_with(&root, vec![entry]);
    assert_eq!(file["additions_rejected"], json!([]), "{file}");
    let py = &file["tracer"]["python"];
    assert_eq!(py["libraries"], want, "{py}");
    let line = text(&py["line"]);
    assert!(line.contains("capture/guides/clouds.md"), "{line}");
    assert!(!line.contains("opentelemetry-instrument"), "{line}");
}

/// Start files under `examples/`, `demos/`, `scripts/`, `docs/` or a test folder are not the app's,
/// unless nothing else is left.
#[test]
fn examples_demos_and_scripts_are_no_start_files_while_the_app_has_one() {
    let tmp = tempfile::tempdir().unwrap();
    let node_call = "const { OpenAI } = require(\"openai\");\n\nconst client = new OpenAI();\n\nmodule.exports = (text) => client.chat.completions.create({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] });\n";
    let root = repo(
        tmp.path(),
        &[
            ("src/agent/main.py", OPENAI_SCRIPT),
            ("examples/demo.py", OPENAI_SCRIPT),
            ("demos/try_it.py", ANTHROPIC_BOT),
            (
                "scripts/seed.py",
                "if __name__ == \"__main__\":\n    print(\"seeded\")\n",
            ),
            (
                "server/package.json",
                r#"{"name": "server", "main": "server.js", "dependencies": {"openai": "^6.4.0"}}"#,
            ),
            ("server/server.js", node_call),
            (
                "examples/node-demo/package.json",
                r#"{"name": "demo", "main": "index.js", "dependencies": {"openai": "^6.4.0"}}"#,
            ),
            ("examples/node-demo/index.js", node_call),
        ],
    );
    let tracer = &scan(&root)["tracer"];
    let py = &tracer["python"];
    assert_eq!(py["file"], "src/agent/main.py", "{py}");
    assert_eq!(py["candidates"], json!([]), "{py}");
    assert_eq!(py["others"], json!([]), "{py}");
    assert!(!checks(py).contains(&"several_processes"), "{py}");
    let node = &tracer["node"];
    assert_eq!(node["file"], "server/server.js", "{node}");
    assert!(!checks(node).contains(&"several_processes"), "{node}");

    // With only an example left, the example is the start file.
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("examples/demo.py", OPENAI_SCRIPT)]);
    assert_eq!(scan(&root)["tracer"]["python"]["file"], "examples/demo.py");
}

/// A browser-only app: an Electron app whose calls are all in its renderer, and a Vite bundle
/// whose calls are all in `src/`. No start file on the server side records them: none is named,
/// and the advice says the guides cannot record calls made from the browser.
#[test]
fn a_browser_only_app_gets_no_start_file_and_hears_why() {
    let tmp = tempfile::tempdir().unwrap();
    let call = "import OpenAI from \"openai\";\n\nconst client = new OpenAI({ dangerouslyAllowBrowser: true });\n\nexport async function ask(text) {\n  return client.chat.completions.create({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] });\n}\n";
    let main = "const { app, BrowserWindow } = require(\"electron\");\n\napp.whenReady().then(() => new BrowserWindow().loadFile(\"index.html\"));\n";
    let root = repo(
        tmp.path(),
        &[
            (
                "desk/package.json",
                r#"{"name": "desk", "main": "main.js", "dependencies": {"electron": "^39.0.0", "openai": "^6.4.0"}}"#,
            ),
            ("desk/main.js", main),
            ("desk/renderer/chat.js", call),
            (
                "web/package.json",
                r#"{"name": "web", "main": "src/main.jsx", "scripts": {"dev": "vite"}, "dependencies": {"openai": "^6.4.0"}, "devDependencies": {"vite": "^7.0.0"}}"#,
            ),
            ("web/index.html", "<div id=\"root\"></div>\n"),
            ("web/src/main.jsx", call),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(
        gaps(node),
        [
            gap("browser", "desk/renderer/chat.js"),
            gap("browser", "web/src/main.jsx")
        ],
        "{node}"
    );
    assert_eq!(node["file"], Value::Null, "{node}");
    assert_eq!(node["candidates"], json!([]), "{node}");
    assert!(!checks(node).contains(&"no_start_file"), "{node}");
    let line = text(&node["line"]);
    assert!(
        line.contains("Every AI call found here runs in the browser"),
        "{line}"
    );
    assert!(!line.contains("--require"), "{line}");
}

/// A Django project: its server loads `wsgi.py` or `asgi.py`, which are the candidates. Neither
/// `manage.py`, whose main guard runs the development server and the admin commands, nor a script
/// is.
#[test]
fn a_django_project_s_candidates_are_its_wsgi_and_asgi_files() {
    let tmp = tempfile::tempdir().unwrap();
    let manage = "import sys\n\n\ndef main():\n    from django.core.management import execute_from_command_line\n    execute_from_command_line(sys.argv)\n\n\nif __name__ == \"__main__\":\n    main()\n";
    let wsgi = "import os\n\nfrom django.core.wsgi import get_wsgi_application\n\nos.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"mysite.settings\")\napplication = get_wsgi_application()\n";
    let asgi = "import os\n\nfrom django.core.asgi import get_asgi_application\n\nos.environ.setdefault(\"DJANGO_SETTINGS_MODULE\", \"mysite.settings\")\napplication = get_asgi_application()\n";
    let root = repo(
        tmp.path(),
        &[
            ("manage.py", manage),
            ("mysite/wsgi.py", wsgi),
            ("mysite/asgi.py", asgi),
            ("mysite/views.py", HELPER_ONLY),
            ("tools/backfill.py", OPENAI_SCRIPT),
        ],
    );
    let py = &scan(&root)["tracer"]["python"];
    assert_eq!(py["file"], Value::Null, "{py}");
    assert_eq!(
        py["candidates"],
        json!(["mysite/asgi.py", "mysite/wsgi.py"]),
        "{py}"
    );
    // The script calls a model itself: a start of its own, beside the server.
    assert_eq!(py["others"], json!(["tools/backfill.py"]), "{py}");
}

/// A Typer command-line tool with no main guard.
const TYPER_CLI: &str = "import typer\nfrom openai import OpenAI\n\napp = typer.Typer()\nclient = OpenAI(timeout=10)\n\n\n@app.command()\ndef ask(text: str):\n    print(client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \"user\", \"content\": text}]))\n";

/// A command-line tool run as `python -m mytool`: its package's `__main__.py` is the start,
/// though no file has a main guard.
#[test]
fn a_package_s_main_module_is_its_start() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("mytool/__init__.py", ""),
            (
                "mytool/__main__.py",
                "from mytool.cli import app\n\napp()\n",
            ),
            ("mytool/cli.py", TYPER_CLI),
        ],
    );
    let py = &scan(&root)["tracer"]["python"];
    assert_eq!(py["file"], "mytool/__main__.py", "{py}");
}

/// A console script: `pyproject.toml`'s `[project.scripts]` names `module:function`, and the
/// module's file is the start, in the package's folder or under `src/`.
#[test]
fn a_console_script_s_module_is_its_start() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "pyproject.toml",
                "[project]\nname = \"mytool\"\n\n[project.scripts]\nmytool = \"mytool.cli:app\"\n\n[tool.ruff]\nline-length = 100\n",
            ),
            ("src/mytool/__init__.py", ""),
            ("src/mytool/cli.py", TYPER_CLI),
            ("src/mytool/helpers.py", HELPER_ONLY),
        ],
    );
    let py = &scan(&root)["tracer"]["python"];
    assert_eq!(py["file"], "src/mytool/cli.py", "{py}");
}

/// An app that already sends traces somewhere: the advice says first to ask the company, before
/// any line on a tracer. Langfuse and LangSmith by their packages or LangSmith's settings,
/// OpenTelemetry by `@vercel/otel` or `@opentelemetry/sdk-node`.
#[test]
fn an_app_that_already_traces_is_asked_about_first() {
    let tmp = tempfile::tempdir().unwrap();
    let observed = "from langfuse import observe\nfrom openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\n@observe()\ndef ask(text):\n    return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \"user\", \"content\": text}])\n\n\nif __name__ == \"__main__\":\n    ask(\"hello\")\n";
    let otel = "import { registerOTel } from \"@vercel/otel\";\n\nexport function register() {\n  registerOTel({ serviceName: \"web\" });\n}\n";
    let chain = "import { ChatOpenAI } from \"@langchain/openai\";\n\nprocess.env.LANGCHAIN_TRACING_V2 = \"true\";\nconst llm = new ChatOpenAI({ model: \"gpt-5.6-luna\" });\n\nexport async function ask(text) {\n  return llm.invoke(text);\n}\n";
    let root = repo(
        tmp.path(),
        &[
            ("bot.py", observed),
            (
                "web/package.json",
                r#"{"name": "web", "scripts": {"start": "next start"}, "dependencies": {"next": "16.0.0", "openai": "7.2.0"}}"#,
            ),
            ("web/instrumentation.ts", otel),
            ("web/app/api/chat/route.ts", NEXT_ROUTE),
            ("web/lib/chain.js", chain),
        ],
    );
    let tracer = &scan(&root)["tracer"];
    let py = text(&tracer["python"]["line"]);
    assert!(
        py.starts_with(
            "This app may already send traces to Langfuse: ask the company which processes send \
             traces there; name it as a source (kind \"langfuse\") for those, and add the tracer \
             below to the others."
        ),
        "{py}"
    );
    assert!(py.contains("opentelemetry-instrument"), "{py}");
    let node = text(&tracer["node"]["line"]);
    for said in ["LangSmith", "@vercel/otel"] {
        let at = node.find(said).unwrap_or(usize::MAX);
        assert!(
            at < node.find("instrumentation.ts").unwrap(),
            "{said:?} in {node}"
        );
    }
    assert!(
        node.starts_with("This app may already send traces to"),
        "{node}"
    );

    // Without them, no such sentence.
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("bot.py", OPENAI_SCRIPT)]);
    let py = text(&scan(&root)["tracer"]["python"]["line"]).to_string();
    assert!(!py.contains("may already send traces"), "{py}");
}

/// A Python file that only imports an AI library, beside a Node app that calls one: no Python
/// entry, since no Python file holds a call.
#[test]
fn no_python_entry_without_a_python_call() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("package.json", r#"{"name": "api", "main": "server.js"}"#),
            ("server.js", NODE_CALL),
            (
                "scripts/types.py",
                "import openai\n\nModel = openai.types.ChatModel\n",
            ),
        ],
    );
    let tracer = &scan(&root)["tracer"];
    assert_eq!(tracer["python"], Value::Null, "{tracer}");
    assert_eq!(tracer["node"]["file"], "server.js", "{tracer}");
}

/// The file the `start` script runs decides whether the app is an ES module before `main` does:
/// a package whose library entry is `lib.mjs` but whose start is `tsx run.ts`, with no `"type"`,
/// runs as CommonJS under tsx.
#[test]
fn the_start_script_s_file_decides_the_module_mode_before_main() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "package.json",
                r#"{"name": "agent", "main": "lib.mjs", "scripts": {"start": "tsx run.ts"}}"#,
            ),
            ("lib.mjs", "export const name = \"agent\";\n"),
            ("run.ts", NODE_CALL),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(gaps(node), [gap("tsx_commonjs", "run.ts")], "{node}");
}

/// The file a `start` script runs is no option's operand: `node --import ./setup.mjs --import tsx
/// run.ts` runs `run.ts`, as CommonJS under tsx, and `setup.mjs` makes no ES-module app of it.
#[test]
fn an_option_s_operand_is_not_the_start_script_s_file() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "package.json",
                r#"{"name": "agent", "scripts": {"start": "node --import ./setup.mjs --import tsx run.ts"}}"#,
            ),
            ("setup.mjs", "export const ready = true;\n"),
            ("run.ts", NODE_CALL),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(gaps(node), [gap("tsx_commonjs", "run.ts")], "{node}");
}

/// A server file the `start` script runs is not browser code, even in the `src/` of a package
/// that Vite builds a page from.
#[test]
fn a_start_script_s_server_file_is_not_browser_code() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (
                "package.json",
                r#"{"name": "chat", "scripts": {"dev": "vite", "start": "node src/server.js"}, "dependencies": {"vite": "7.0.0"}}"#,
            ),
            ("index.html", "<div id=\"root\"></div>\n"),
            ("src/server.js", NODE_CALL),
        ],
    );
    let node = &scan(&root)["tracer"]["node"];
    assert_eq!(gaps(node), [], "{node}");
    assert_eq!(node["file"], "src/server.js", "{node}");
    assert_eq!(
        node["libraries"],
        json!([{"library": "openai", "guide": "capture/guides/node.md"}]),
        "{node}"
    );
}

/// Only the import of a library whose calls the scan does not read stands for a call. A key
/// variable's read, a model base type, and the import of a library whose calls it reads, priced
/// or not (`mistralai`, LangChain's Mistral package, the Claude Agent SDK), are leads to follow
/// first: with no call found, they make no entry.
#[test]
fn only_the_import_of_a_library_the_scan_does_not_read_stands_for_a_call() {
    let tmp = tempfile::tempdir().unwrap();
    let leads_only = repo(
        tmp.path(),
        &[
            (
                "app/settings.py",
                "import os\n\nGROQ_KEY = os.environ[\"GROQ_API_KEY\"]\n",
            ),
            (
                "app/models.py",
                "import mistralai\nfrom langchain_mistralai import ChatMistralAI\nfrom claude_agent_sdk import query\n\nUSED = (mistralai, ChatMistralAI, query)\n",
            ),
            (
                "app/base.py",
                "from langchain_core.language_models import BaseChatModel\n\n\nclass Mine(BaseChatModel):\n    pass\n",
            ),
        ],
    );
    let file = scan(&leads_only);
    assert_eq!(file["tracer"]["python"], Value::Null, "{}", file["tracer"]);

    let tmp = tempfile::tempdir().unwrap();
    let unread = repo(
        tmp.path(),
        &[("app/rerank.py", "import cohere\n\nco = cohere.ClientV2()\n")],
    );
    let py = &scan(&unread)["tracer"]["python"];
    assert_eq!(
        py["libraries"],
        json!([{"library": "cohere", "guide": "capture/guides/openllmetry.md"}]),
        "{py}"
    );
}

/// The Claude Agent SDK's turns run in the SDK's own process: no guide records them, and
/// Anthropic's guide is not named for them.
#[test]
fn the_claude_agent_sdk_is_named_as_no_guide_s() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[(
            "main.py",
            "from claude_agent_sdk import query\n\n\nasync def run(text):\n    async for message in query(prompt=text):\n        print(message)\n",
        )],
    );
    let py = &scan(&root)["tracer"]["python"];
    assert_eq!(
        py["libraries"],
        json!([{"library": "claude-agent-sdk", "guide": null}]),
        "{py}"
    );
    let line = text(&py["line"]);
    assert!(
        line.contains("No guide covers claude-agent-sdk yet"),
        "{line}"
    );
    assert!(!line.contains("anthropic.md"), "{line}");
}

/// A start file under a build folder a `.gitignore` lists is build output, even when a local
/// build left it on disk; one under a build folder the repository holds is its start file.
#[test]
fn a_start_file_in_an_ignored_build_folder_is_build_output_even_on_disk() {
    let package = r#"{"name": "gateway", "main": "dist/server.js", "scripts": {"build": "tsc", "start": "node dist/server.js"}, "dependencies": {"openai": "^6.4.0"}}"#;
    let tmp = tempfile::tempdir().unwrap();
    let ignored = repo(
        tmp.path(),
        &[
            (".gitignore", "node_modules/\ndist/\n"),
            ("gateway/package.json", package),
            ("gateway/src/server.js", NODE_CALL),
            ("gateway/dist/server.js", NODE_CALL),
        ],
    );
    let node = &scan(&ignored)["tracer"]["node"];
    assert_eq!(node["file"], Value::Null, "{node}");
    assert_eq!(node["built"], json!(["gateway/dist/server.js"]), "{node}");
    assert_eq!(checks(node), ["build_output"], "{node}");

    let tmp = tempfile::tempdir().unwrap();
    let held = repo(
        tmp.path(),
        &[
            ("gateway/package.json", package),
            ("gateway/src/server.js", NODE_CALL),
            ("gateway/dist/server.js", NODE_CALL),
        ],
    );
    let node = &scan(&held)["tracer"]["node"];
    assert_eq!(node["file"], "gateway/dist/server.js", "{node}");
    assert!(!checks(node).contains(&"build_output"), "{node}");
}
