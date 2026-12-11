//! The rules an `--add` call entry is held to: a method the catalog does not know for its library
//! is kept with a warning that names the ones it knows, and never refused; a real call through a
//! library the catalog does not price is kept, named and marked unpriced, with the entry's
//! reason; the leads it explains must be in its file or in a file that file imports (a module
//! imported from its package counts), a framework's entry explaining the provider leads of what
//! it wraps; and an entry on a call to a wrapper whose call the scan found is refused, while one
//! on another call of that line is kept.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{Addition, LeadState, ScanFile};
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
    cledion_scan::scan(root, "rules", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// The refused entries: index and code, as the file names it.
fn refused(file: &ScanFile) -> Vec<(u32, String)> {
    file.additions_rejected
        .iter()
        .map(|r| (r.index, r.code.as_str().to_string()))
        .collect()
}

/// The entries kept with a warning: index, code, and the methods the warning names.
fn warned(file: &ScanFile) -> Vec<(u64, String, Vec<String>)> {
    let v = serde_json::to_value(file).unwrap();
    v["additions_warned"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|w| {
            let methods = w["methods"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|m| m.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            (
                w["index"].as_u64().unwrap_or(u64::MAX),
                w["code"].as_str().unwrap_or("").to_string(),
                methods,
            )
        })
        .collect()
}

/// The call sites, by path and line.
fn sites(file: &ScanFile) -> Vec<(String, u32)> {
    file.call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line))
        .collect()
}

fn at(path: &str, line: u32) -> (String, u32) {
    (path.to_string(), line)
}

/// A work queue on the Anthropic client (no model), and a model call behind a helper.
const QUEUE: &str = "import Anthropic from \"@anthropic-ai/sdk\";\n\nconst BASE = \"https://api.anthropic.com\";\nconst client = new Anthropic({ baseURL: BASE });\nconst pick = () => client.messages.create;\n\nexport async function work(id: string) {\n  await client.beta.environments.work.ack(id);\n  const send = pick();\n  return send({ model: \"claude-haiku-5-5\", max_tokens: 9, messages: [] });\n}\n";

#[test]
fn an_entry_whose_method_the_catalog_does_not_know_is_kept_with_a_warning() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("web/queue.ts", QUEUE)]);
    let file = scan(
        &root,
        vec![
            // 0: a work queue's method: kept, as a file written for an earlier version was, with
            // a warning naming the methods the catalog knows.
            entry(
                &root,
                json!({"path": "web/queue.ts", "line": 8, "call": "client.beta.environments.work.ack",
                       "library": "@anthropic-ai/sdk", "method": "beta.environments.work.ack",
                       "explains": ["web/queue.ts:3"]}),
            ),
            // 1: the model call: accepted.
            entry(
                &root,
                json!({"path": "web/queue.ts", "line": 10, "call": "send",
                       "library": "@anthropic-ai/sdk", "method": "messages.create",
                       "explains": ["web/queue.ts:1"]}),
            ),
        ],
    );
    assert!(refused(&file).is_empty(), "{:?}", file.additions_rejected);
    let warnings = warned(&file);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(
        (warnings[0].0, warnings[0].1.as_str()),
        (0, "method_unknown")
    );
    assert!(
        warnings[0].2.contains(&"messages.create".to_string()),
        "{warnings:?}"
    );
    let lines: Vec<u32> = file.call_sites.iter().map(|s| s.line).collect();
    assert_eq!(lines, [8, 10]);
}

/// An entry written for an earlier version, with a method that reads a raw response: kept, with
/// the warning.
const RAW_RESPONSE: &str = "from openai import OpenAI\n\nclient = OpenAI(timeout=20)\n\n\ndef ask(text):\n    raw = client.chat.completions.with_raw_response.create(model=\"gpt-4o-mini\", messages=[])\n    return raw.parse()\n";

#[test]
fn an_entry_an_earlier_version_accepted_is_still_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/raw.py", RAW_RESPONSE)]);
    let file = scan(
        &root,
        vec![entry(
            &root,
            json!({"path": "app/raw.py", "line": 7,
                   "call": "client.chat.completions.with_raw_response.create",
                   "library": "openai", "method": "chat.completions.with_raw_response.create",
                   "explains": ["app/raw.py:1"]}),
        )],
    );
    assert!(refused(&file).is_empty(), "{:?}", file.additions_rejected);
    assert_eq!(sites(&file), [at("app/raw.py", 7)]);
    let warnings = warned(&file);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(warnings[0].1, "method_unknown");
}

/// A raw post to an OpenAI-style endpoint of a local Ollama server, and one to Vertex AI's
/// `:generateContent`.
const OLLAMA_RAW: &str = "import requests\n\nURL = \"http://localhost:11434/v1/chat/completions\"\n\n\ndef ask(t):\n    r = requests.post(URL, json={\"model\": \"llama3\", \"messages\": []}, timeout=30)\n    return r.json()\n";
const VERTEX_RAW: &str = "import requests\n\nURL = \"https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.0-flash:generateContent\"\n\n\ndef ask(t):\n    r = requests.post(URL, json={\"contents\": []}, timeout=30)\n    return r.json()\n";

/// The entry the docs give for a provider's address names the endpoint's SDK method: accepted
/// with no warning, whatever methods the library's own client takes.
#[test]
fn an_entry_for_a_provider_address_takes_the_endpoints_method() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/raw.py", OLLAMA_RAW), ("app/vertex.py", VERTEX_RAW)],
    );
    let file = scan(
        &root,
        vec![
            entry(
                &root,
                json!({"path": "app/raw.py", "line": 7, "call": "requests.post",
                       "library": "ollama", "method": "chat.completions.create",
                       "explains": ["app/raw.py:3"]}),
            ),
            entry(
                &root,
                json!({"path": "app/vertex.py", "line": 7, "call": "requests.post",
                       "library": "vertexai", "method": "models.generate_content",
                       "explains": ["app/vertex.py:3"]}),
            ),
        ],
    );
    assert!(refused(&file).is_empty(), "{:?}", file.additions_rejected);
    assert!(warned(&file).is_empty(), "{:?}", warned(&file));
    assert_eq!(sites(&file), [at("app/raw.py", 7), at("app/vertex.py", 7)]);
    let states: Vec<(String, u32, LeadState)> = file
        .leads
        .iter()
        .map(|l| (l.path.clone(), l.line, l.state))
        .collect();
    assert_eq!(
        states,
        [
            ("app/raw.py".to_string(), 3, LeadState::ExplainedByAgent),
            ("app/vertex.py".to_string(), 3, LeadState::ExplainedByAgent),
        ]
    );
}

/// Leads in modules the call's file imports from their package: `from app import conf`, `from .
/// import conf2` and `from .sub import conf3`.
const CONF: &str = "URL = \"https://api.anthropic.com/v1/messages\"\n";
const USES_CONF: &str = "from app import conf\nfrom . import conf2\nfrom .sub import conf3\n\n\ndef m(t, llm):\n    return llm.generate(prompt=t, url=conf.URL)\n\n\ndef n(t, llm):\n    return llm.generate(prompt=t, url=conf2.URL)\n\n\ndef o(t, llm):\n    return llm.generate(prompt=t, url=conf3.URL)\n";

#[test]
fn a_lead_in_a_module_imported_from_its_package_is_in_reach() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/__init__.py", ""),
            ("app/conf.py", CONF),
            ("app/conf2.py", CONF),
            ("app/sub/__init__.py", ""),
            ("app/sub/conf3.py", CONF),
            ("app/use.py", USES_CONF),
        ],
    );
    let on = |line: u32, lead: &str| {
        entry(
            &root,
            json!({"path": "app/use.py", "line": line, "call": "llm.generate",
                   "library": "anthropic", "method": "messages.create", "explains": [lead]}),
        )
    };
    let file = scan(
        &root,
        vec![
            on(7, "app/conf.py:1"),
            on(11, "app/conf2.py:1"),
            on(15, "app/sub/conf3.py:1"),
        ],
    );
    assert!(refused(&file).is_empty(), "{:?}", file.additions_rejected);
    assert_eq!(
        sites(&file),
        [
            at("app/use.py", 7),
            at("app/use.py", 11),
            at("app/use.py", 15)
        ]
    );
}

/// A model call whose argument calls a wrapper the scan found: the call itself is no call to the
/// wrapper, and its entry is kept. An entry on the wrapper's call is still refused.
const WRAP: &str = "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef summarize(t):\n    return client.chat.completions.create(model=\"gpt-4o\", messages=[{\"role\": \"user\", \"content\": t}])\n";
const OUTER: &str = "from app.wrap import summarize\nimport app.conf as conf\n\n\ndef k(t, llm):\n    return llm.generate(prompt=summarize(t), url=conf.URL)\n\n\ndef h(t):\n    return summarize(t)\n";

#[test]
fn an_entry_on_a_call_whose_argument_calls_a_wrapper_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/__init__.py", ""),
            ("app/wrap.py", WRAP),
            ("app/conf.py", CONF),
            ("app/use.py", OUTER),
        ],
    );
    let file = scan(
        &root,
        vec![
            entry(
                &root,
                json!({"path": "app/use.py", "line": 6, "call": "llm.generate",
                       "library": "anthropic", "method": "messages.create",
                       "explains": ["app/conf.py:1"]}),
            ),
            entry(
                &root,
                json!({"path": "app/use.py", "line": 10, "call": "summarize",
                       "library": "openai", "method": "chat.completions.create",
                       "explains": ["app/wrap.py:1"]}),
            ),
        ],
    );
    assert_eq!(refused(&file), [(1, "already_counted".to_string())]);
    assert_eq!(sites(&file), [at("app/use.py", 6), at("app/wrap.py", 7)]);
}

/// A chat call through `together-ai`, a library the leads name but the catalog does not know
/// the calls of, nor price.
const TOGETHER: &str = "import Together from \"together-ai\";\n\nconst together = new Together();\n\nexport async function ask(text: string) {\n  return together.chat.completions.create({ model: \"meta-llama/Llama-3.3-70B-Instruct-Turbo\", messages: [] });\n}\n";

#[test]
fn a_call_through_a_library_the_catalog_does_not_price_is_kept_unpriced_with_its_reason() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("web/ask.ts", TOGETHER)]);
    let reason = "Together's hosted Llama model answers the question";
    let file = scan(
        &root,
        vec![entry(
            &root,
            json!({"path": "web/ask.ts", "line": 6, "call": "together.chat.completions.create",
                   "library": "together-ai", "method": "chat.completions.create",
                   "explains": ["web/ask.ts:1"], "reason": reason}),
        )],
    );
    assert!(refused(&file).is_empty(), "{:?}", file.additions_rejected);
    assert_eq!(file.call_sites.len(), 1, "{:?}", file.call_sites);
    let site = serde_json::to_value(&file.call_sites[0]).unwrap();
    assert_eq!(site["library"], "together-ai");
    assert_eq!(site["provider"], "together");
    assert_eq!(site["found_by"], "agent");
    assert_eq!(site["priced"], false);
    assert_eq!(site["reason"], reason);
    assert_eq!(file.leads[0].state, LeadState::ExplainedByAgent);
}

/// A helper module builds the model (its address a lead); a node in another file imports it and
/// calls the model; a third file is unrelated and has its own lead.
const HELPER: &str = "import { initChatModel } from \"langchain/chat_models/universal\";\n\nexport async function getModel(name: string) {\n  return initChatModel(name, { baseUrl: \"http://localhost:11434\" });\n}\n";
const NODE: &str = "import { getModel } from \"./utils\";\n\nexport async function reflect(text: string) {\n  const model = await getModel(\"llama3\");\n  return model.invoke([{ role: \"user\", content: text }]);\n}\n";
const OTHER: &str =
    "import { ChatOpenAI } from \"@langchain/openai\";\n\nexport const name = ChatOpenAI.name;\n";

#[test]
fn an_entry_explains_only_leads_in_its_file_or_a_file_it_imports() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("agents/utils.ts", HELPER),
            ("agents/reflect.ts", NODE),
            ("other/names.ts", OTHER),
        ],
    );
    let on_reflect = |explains: &str| {
        entry(
            &root,
            json!({"path": "agents/reflect.ts", "line": 5, "call": "model.invoke",
                   "library": "@langchain", "method": "invoke", "explains": [explains]}),
        )
    };
    let file = scan(
        &root,
        vec![
            // 0: a lead in another graph: refused.
            on_reflect("other/names.ts:1"),
            // 1: a framework's entry explains the provider address of the helper it imports.
            on_reflect("agents/utils.ts:4"),
        ],
    );
    assert_eq!(refused(&file), [(0, "lead_out_of_reach".to_string())]);
    let lines: Vec<(String, u32)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line))
        .collect();
    assert_eq!(lines, [("agents/reflect.ts".to_string(), 5)]);
    let explained: Vec<(String, u32, LeadState)> = file
        .leads
        .iter()
        .map(|l| (l.path.clone(), l.line, l.state))
        .collect();
    assert!(
        explained.contains(&(
            "agents/utils.ts".to_string(),
            4,
            LeadState::ExplainedByAgent
        )),
        "{explained:?}"
    );
    assert!(
        explained.contains(&("other/names.ts".to_string(), 1, LeadState::NotExplained)),
        "{explained:?}"
    );
}

/// A call behind a helper, and a second import of its library on line 2.
const TWO_LEADS: &str = "import litellm\nfrom litellm import completion as unused\n\n\ndef _pick():\n    return litellm.acompletion\n\n\nasync def ask(text):\n    call = _pick()\n    return await call(model=\"gpt-4o-mini\", messages=[])\n";

#[test]
fn an_added_call_explains_its_librarys_leads_in_its_file_and_a_warning_lists_the_methods() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/ask.py", TWO_LEADS)]);
    let file = scan(
        &root,
        vec![
            entry(
                &root,
                json!({"path": "app/ask.py", "line": 11, "call": "call", "library": "litellm",
                       "method": "acompletion", "explains": ["app/ask.py:1"]}),
            ),
            entry(
                &root,
                json!({"path": "app/ask.py", "line": 11, "call": "call", "library": "litellm",
                       "method": "chat_complete", "explains": ["app/ask.py:1"]}),
            ),
        ],
    );
    // Like a call the scan finds, the added call explains every lead of its library in its file.
    let states: Vec<(u32, LeadState)> = file.leads.iter().map(|l| (l.line, l.state)).collect();
    assert_eq!(
        states,
        [
            (1, LeadState::ExplainedByAgent),
            (2, LeadState::ExplainedByAgent)
        ]
    );
    // The second entry is kept; its warning names the methods the catalog knows for the library.
    assert!(refused(&file).is_empty(), "{:?}", file.additions_rejected);
    let warnings = warned(&file);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(
        (warnings[0].0, warnings[0].1.as_str()),
        (1, "method_unknown")
    );
    assert!(
        warnings[0].2.contains(&"completion".to_string()),
        "{warnings:?}"
    );
    assert!(
        warnings[0].2.contains(&"acompletion".to_string()),
        "{warnings:?}"
    );
}

const LLM_PY: &str = "from openai import OpenAI\n\nclient = OpenAI()\n\n\ndef complete(prompt):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": prompt}])\n";
const TASKS_PY: &str = "from app.llm import complete\n\n\ndef summarize(text):\n    return complete(\"Summarize: \" + text)\n\n\ndef title(text):\n    return complete(\"A title for: \" + text)\n";

#[test]
fn an_entry_on_a_line_that_reaches_a_found_call_is_refused_already_counted() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/llm.py", LLM_PY), ("app/tasks.py", TASKS_PY)],
    );
    let file = scan(
        &root,
        vec![entry(
            &root,
            json!({"path": "app/tasks.py", "line": 5, "call": "complete", "library": "openai",
                   "method": "chat.completions.create", "explains": ["app/llm.py:1"]}),
        )],
    );
    let v = serde_json::to_value(&file.additions_rejected).unwrap();
    assert_eq!(v[0]["code"], "already_counted", "{v}");
    assert_eq!(v[0]["counted"], "app/llm.py:7", "{v}");
    // The call is counted once, in the helper; its callers are the processes.
    let lines: Vec<(String, u32)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.clone(), s.line))
        .collect();
    assert_eq!(lines, [("app/llm.py".to_string(), 7)]);
}

/// A chain of wrappers: `top` calls `middle`, which calls `leaf`, whose model call the scan
/// finds. `top.py` imports the library's errors, a lead, so an entry there has a lead in reach.
const LEAF_PY: &str = "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef leaf(q):\n    return client.chat.completions.create(model=\"gpt-4o\", messages=[{\"role\": \"user\", \"content\": q}])\n";
const MIDDLE_PY: &str = "from app.leaf import leaf\n\n\ndef middle(q):\n    return leaf(q)\n";
const TOP_PY: &str = "from openai import APIError\nfrom app.middle import middle\n\n\ndef top(q):\n    return middle(q)\n";
const OTHER_PY: &str = "from app.leaf import leaf\n\n\ndef other(q):\n    return leaf(q)\n";

/// The chain's files, with a second caller of `leaf` when `two`.
fn chain(tmp: &Path, two: bool) -> PathBuf {
    let mut files = vec![
        ("app/__init__.py", ""),
        ("app/leaf.py", LEAF_PY),
        ("app/middle.py", MIDDLE_PY),
        ("app/top.py", TOP_PY),
    ];
    if two {
        files.push(("app/other.py", OTHER_PY));
    }
    repo(tmp, &files)
}

#[test]
fn an_entry_on_a_call_that_reaches_a_found_call_through_a_wrapper_is_refused_already_counted() {
    for two in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = chain(tmp.path(), two);
        // 0: on `top`'s call of `middle`, which calls `leaf`.
        // 1: on `middle`'s call of `leaf`, the direct case.
        let file = scan(
            &root,
            vec![
                entry(
                    &root,
                    json!({"path": "app/top.py", "line": 6, "call": "middle", "library": "openai",
                           "method": "chat.completions.create", "explains": ["app/top.py:1"]}),
                ),
                entry(
                    &root,
                    json!({"path": "app/middle.py", "line": 5, "call": "leaf", "library": "openai",
                           "method": "chat.completions.create", "explains": ["app/leaf.py:1"]}),
                ),
            ],
        );
        let v = serde_json::to_value(&file.additions_rejected).unwrap();
        let got: Vec<(u64, &str, &str)> = v
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["index"].as_u64().unwrap(),
                    r["code"].as_str().unwrap(),
                    r["counted"].as_str().unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (0, "already_counted", "app/leaf.py:7"),
                (1, "already_counted", "app/leaf.py:7"),
            ],
            "two callers of leaf: {two}"
        );
        // One model call, one call site.
        assert_eq!(sites(&file), [at("app/leaf.py", 7)], "two callers: {two}");
    }
}

/// A chain `top → w1 → … → w{depth} → leaf`, each function in its own module, `leaf`'s call found
/// by the scan; `other` calls `leaf` too when `two`.
fn deep_chain(tmp: &Path, depth: usize, two: bool) -> PathBuf {
    let mut files: Vec<(String, String)> = vec![
        ("app/__init__.py".into(), String::new()),
        ("app/leaf.py".into(), LEAF_PY.into()),
        (
            "app/top.py".into(),
            "from openai import APIError\nfrom app.w1 import w1\n\n\ndef top(q):\n    return w1(q)\n".into(),
        ),
    ];
    for i in 1..=depth {
        let (module, callee) = if i == depth {
            ("app.leaf".to_string(), "leaf".to_string())
        } else {
            (format!("app.w{}", i + 1), format!("w{}", i + 1))
        };
        files.push((
            format!("app/w{i}.py"),
            format!("from {module} import {callee}\n\n\ndef w{i}(q):\n    return {callee}(q)\n"),
        ));
    }
    if two {
        files.push(("app/other.py".into(), OTHER_PY.into()));
    }
    let refs: Vec<(&str, &str)> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    repo(tmp, &refs)
}

/// An entry on `top`'s call, two and three wrappers above the found call, with one or two callers
/// of `leaf`: the call is counted already, however far up.
#[test]
fn an_entry_on_a_call_that_reaches_a_found_call_through_many_wrappers_is_refused() {
    for (depth, two) in [(2, false), (2, true), (3, false)] {
        let tmp = tempfile::tempdir().unwrap();
        let root = deep_chain(tmp.path(), depth, two);
        let file = scan(
            &root,
            vec![entry(
                &root,
                json!({"path": "app/top.py", "line": 6, "call": "w1", "library": "openai",
                       "method": "chat.completions.create", "explains": ["app/top.py:1"]}),
            )],
        );
        let v = serde_json::to_value(&file.additions_rejected).unwrap();
        assert_eq!(
            v[0]["code"], "already_counted",
            "depth {depth}, two {two}: {v}"
        );
        assert_eq!(
            v[0]["counted"], "app/leaf.py:7",
            "depth {depth}, two {two}: {v}"
        );
        assert_eq!(
            sites(&file),
            [at("app/leaf.py", 7)],
            "depth {depth}, two {two}"
        );
    }
}
