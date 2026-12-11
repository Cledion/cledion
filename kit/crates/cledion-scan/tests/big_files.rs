//! Big and minified files never hang the scan: resolving a name assigned many times stays within
//! a budget, and a minified or bundled file is left out by its name (counted and named). An
//! ordinary file with long lines is read, a name given a client in many functions is followed in
//! each, and an `--add` entry in a file left out says why it was.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{Addition, LeadState, ScanFile};
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;
use serde_json::{json, Value};

fn scan_opts(root: &Path, opts: &Options) -> ScanFile {
    let rules = rules::bundled().unwrap();
    let estimates = estimates::bundled().unwrap();
    let money = defaults::bundled().unwrap();
    let cx = Context {
        rules: &rules,
        estimates: &estimates,
        money: &money,
    };
    cledion_scan::scan(root, "big", "2026-12-09T00:00:00Z".into(), opts, &cx)
        .unwrap()
        .file
}

fn scan(root: &Path) -> ScanFile {
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    scan_opts(root, &opts)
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

/// The scan of `root` on its own thread: `None` past `limit`, so a hang fails the test.
fn scan_within(root: PathBuf, limit: Duration) -> Option<(ScanFile, Duration)> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let start = Instant::now();
        let file = scan(&root);
        let _ = tx.send((file, start.elapsed()));
    });
    rx.recv_timeout(limit).ok()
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

/// About 1 MB of short lines, as a bundler writes with line breaks kept: 26 one-letter names
/// each assigned thousands of times from one another, and calls on them. Resolving one of those
/// names tried every value of every name it led to.
fn tangled() -> String {
    let names: Vec<char> = ('a'..='z').collect();
    let mut out = String::from("import OpenAI from \"openai\";\nconst client = new OpenAI();\n");
    let mut i = 0usize;
    while out.len() < 1_000_000 {
        let a = names[i % 26];
        let b = names[(i * 7 + 3) % 26];
        out.push_str(&format!("{a} = {b};\n"));
        if i.is_multiple_of(40) {
            out.push_str(&format!("{a}.p({b});\n"));
        }
        i += 1;
    }
    out.push_str(
        "export async function ask(t) {\n  return client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [] });\n}\n",
    );
    out
}

#[test]
fn a_megabyte_of_tangled_names_scans_in_seconds() {
    let tmp = tempfile::tempdir().unwrap();
    let text = tangled();
    let root = repo(tmp.path(), &[("web/vendor-like.js", text.as_str())]);
    let (file, took) = scan_within(root, Duration::from_secs(30))
        .expect("the scan of 1 MB of tangled names ran past 30 s");
    println!("1 MB of tangled names scanned in {took:?}");
    assert_eq!(file.call_sites.len(), 1, "{:?}", file.call_sites);
    assert_eq!(file.call_sites[0].method, "chat.completions.create");
}

/// One line of 200 KB: a bundle written without line breaks.
fn one_long_line() -> String {
    let mut out = String::from("var x=1;");
    while out.len() < 200_000 {
        out.push_str("x=x+1;");
    }
    out.push('\n');
    out
}

/// A `.min.` or `.bundle.` file is left out by its name, counted and named. A file with a line of
/// 200 KB but an ordinary name is read, and reading it does not hang.
#[test]
fn minified_and_bundled_files_are_left_out_by_name_counted_and_named() {
    let tmp = tempfile::tempdir().unwrap();
    let long = one_long_line();
    let root = repo(
        tmp.path(),
        &[
            ("web/public/widget.min.js", "var a=1;\n"),
            ("web/static/app.bundle.js", "var b=2;\n"),
            ("web/public/pdf.worker.js", long.as_str()),
            (
                "web/real.js",
                "import OpenAI from \"openai\";\nconst c = new OpenAI();\nexport const f = () => c.chat.completions.create({ model: \"m\", messages: [] });\n",
            ),
        ],
    );
    let (file, _) = scan_within(root, Duration::from_secs(30)).expect("the scan hung");
    assert_eq!(file.counts.left_out_files.get("minified"), Some(&2));
    assert_eq!(file.counts.scanned, 2);
    let v: Value = serde_json::to_value(&file).unwrap();
    let named: Vec<(String, String)> = v["files_left_out"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|f| {
            (
                f["path"].as_str().unwrap_or("").to_string(),
                f["reason"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    assert_eq!(
        named,
        [
            (
                "web/public/widget.min.js".to_string(),
                "minified".to_string()
            ),
            (
                "web/static/app.bundle.js".to_string(),
                "minified".to_string()
            ),
        ]
    );
    assert_eq!(file.call_sites.len(), 1);
}

/// Prose of `n` characters, for a prompt written in one string.
fn prose(n: usize) -> String {
    let words = "You are a careful assistant for an invoicing team. Answer in plain English, cite the invoice number, and never invent an amount. ";
    words.repeat(n / words.len() + 1)[..n].to_string()
}

/// A TypeScript module whose prompt lines are `prompt`, then a model call that sends them.
fn prompt_module(prompt: &str) -> String {
    format!(
        "import OpenAI from \"openai\";\nconst client = new OpenAI({{ timeout: 20000 }});\n{prompt}\nexport async function ask(q: string) {{\n  return client.chat.completions.create({{ model: \"gpt-4o\", messages: [{{ role: \"system\", content: SYSTEM }}, {{ role: \"user\", content: q }}] }});\n}}\n"
    )
}

/// A system prompt written in one string of 6,000 characters, and prompts written in twelve
/// lines of 2,000: ordinary source, read whole, its call and its lead found.
#[test]
fn a_source_file_with_long_prompt_strings_is_read() {
    let one = prompt_module(&format!("const SYSTEM = \"{}\";", prose(6000)));
    let lines: Vec<String> = (0..12)
        .map(|i| format!("const P{i} = \"{}\";", prose(2000)))
        .collect();
    let many = prompt_module(&format!("{}\nconst SYSTEM = P0 + P1;", lines.join("\n")));
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/prompt.ts", one.as_str()),
            ("web/prompts.ts", many.as_str()),
        ],
    );
    let (file, _) = scan_within(root, Duration::from_secs(60)).expect("the scan hung");
    assert!(file.files_left_out.is_empty(), "{:?}", file.files_left_out);
    assert_eq!(file.counts.scanned, 2);
    assert_eq!(
        sites(&file),
        [at("web/prompt.ts", 5), at("web/prompts.ts", 17)]
    );
    assert!(
        file.leads
            .iter()
            .all(|l| l.state == LeadState::ExplainedByScan),
        "{:?}",
        file.leads
    );
}

/// A bundler's output on one line, past 1 MB: modules written as functions that each give the
/// same one-letter names their values, as a minifier names them.
fn bundle() -> String {
    let mut out = String::from(
        "!function(e){var t={};function n(r){if(t[r])return t[r].exports;var o=t[r]={i:r,l:!1,exports:{}};return e[r].call(o.exports,o,o.exports,n),o.l=!0,o.exports}n(0)}([",
    );
    let mut i = 0usize;
    while out.len() < 1_200_000 {
        out.push_str(&format!(
            "function(e,t,n){{\"use strict\";var r=n({a}),o=n({b}),i=r.a,a=o.b(i);t.f{i}=function(s){{var c=a.c(s),u=i.d(c,{i});return r.e(u)}}}},",
            a = (i * 7) % 500,
            b = (i * 13) % 500,
        ));
        i += 1;
    }
    out.push_str("function(e,t,n){\"use strict\";t.z=1}]);\n");
    out
}

/// A real bundle's shape, with an ordinary name: read within its budget, and never a hang.
#[test]
fn a_minified_bundle_with_an_ordinary_name_scans_without_hanging() {
    let tmp = tempfile::tempdir().unwrap();
    let text = bundle();
    let root = repo(tmp.path(), &[("web/assets/main.js", text.as_str())]);
    let (file, took) =
        scan_within(root, Duration::from_secs(60)).expect("the scan of a bundle hung");
    println!("a bundle of {} bytes scanned in {took:?}", text.len());
    assert_eq!(
        file.counts.scanned + file.files_left_out.len() as u64,
        1,
        "{:?}",
        file.files_left_out
    );
}

/// Seventy functions, each making its own client under one name and calling it: each call is
/// found, in TypeScript and in Python.
#[test]
fn a_name_given_a_client_in_each_of_seventy_functions_is_followed_in_each() {
    let mut ts = String::from("import { GoogleGenAI } from \"@google/genai\";\n");
    let mut py = String::from("from google import genai\n");
    for i in 0..70 {
        ts.push_str(&format!(
            "export async function t{i}(q: string) {{\n  const ai = new GoogleGenAI({{}});\n  return ai.models.generateContent({{ model: \"gemini-2.5-flash\", contents: q }});\n}}\n"
        ));
        py.push_str(&format!(
            "def t{i}(q):\n    client = genai.Client()\n    return client.models.generate_content(model=\"gemini-2.5-flash\", contents=q)\n"
        ));
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/tasks.ts", ts.as_str()),
            ("evals/tasks.py", py.as_str()),
        ],
    );
    let file = scan(&root);
    let count = |path: &str| file.call_sites.iter().filter(|s| s.path == path).count();
    assert_eq!(count("web/tasks.ts"), 70);
    assert_eq!(count("evals/tasks.py"), 70);
    assert!(
        file.leads
            .iter()
            .all(|l| l.state == LeadState::ExplainedByScan),
        "{:?}",
        file.leads
    );
}

/// The same name given a client in each of seventy functions, and used in a function inside
/// each (a closure, as a bundler's modules use their names): followed out to the value of the
/// function around it.
#[test]
fn a_name_given_many_values_is_followed_from_a_function_inside_the_one_that_gives_it() {
    let mut ts = String::from("import { GoogleGenAI } from \"@google/genai\";\n");
    let mut py = String::from("from google import genai\n");
    for i in 0..70 {
        ts.push_str(&format!(
            "export function t{i}() {{\n  const ai = new GoogleGenAI({{}});\n  return async (q: string) => ai.models.generateContent({{ model: \"gemini-2.5-flash\", contents: q }});\n}}\n"
        ));
        py.push_str(&format!(
            "def t{i}():\n    client = genai.Client()\n    def run(q):\n        return client.models.generate_content(model=\"gemini-2.5-flash\", contents=q)\n    return run\n"
        ));
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/closures.ts", ts.as_str()),
            ("evals/closures.py", py.as_str()),
        ],
    );
    let file = scan(&root);
    let count = |path: &str| file.call_sites.iter().filter(|s| s.path == path).count();
    assert_eq!(count("web/closures.ts"), 70);
    assert_eq!(count("evals/closures.py"), 70);
}

/// An entry as the `--add` file holds it.
fn addition(path: &str, line: u32, text: &str) -> Addition {
    serde_json::from_value(json!({
        "path": path, "line": line, "text": text, "call": "c.chat.completions.create",
        "library": "openai", "method": "chat.completions.create",
        "explains": [format!("{path}:1")]
    }))
    .unwrap()
}

/// An entry in a file the scan left out (by its name, by `--exclude`, or in a folder `--exclude`
/// left out) is refused `not_walked` with the reason the file was left out; one in a file that is
/// not there, with none. The folder is named too.
#[test]
fn an_entry_in_a_left_out_file_is_refused_with_the_reason_it_was_left_out() {
    let js = "import OpenAI from \"openai\";\nconst c = new OpenAI();\nexport const f = () => c.chat.completions.create({ model: \"m\", messages: [] });\n";
    let text = "export const f = () => c.chat.completions.create({ model: \"m\", messages: [] });";
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/public/widget.min.js", js),
            ("web/gen/client.gen.js", js),
            ("web/fixtures/client.js", js),
            ("web/real.js", js),
        ],
    );
    let opts = Options {
        threads: 2,
        exclude: vec!["web/gen/*.gen.js".into(), "fixtures".into()],
        additions: vec![
            addition("web/public/widget.min.js", 3, text),
            addition("web/gen/client.gen.js", 3, text),
            addition("web/fixtures/client.js", 3, text),
            addition("web/gone.js", 3, text),
        ],
        ..Options::default()
    };
    let file = scan_opts(&root, &opts);
    let v: Value = serde_json::to_value(&file).unwrap();
    let refused: Vec<(u64, String, String)> = v["additions_rejected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["index"].as_u64().unwrap(),
                r["code"].as_str().unwrap().to_string(),
                r["left_out"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    let r = |i: u64, code: &str, why: &str| (i, code.to_string(), why.to_string());
    assert_eq!(
        refused,
        [
            r(0, "not_walked", "minified"),
            r(1, "not_walked", "excluded"),
            r(2, "not_walked", "excluded"),
            r(3, "not_walked", ""),
        ]
    );
    let named: Vec<(&str, &str)> = file
        .files_left_out
        .iter()
        .map(|f| (f.path.as_str(), f.reason.as_str()))
        .collect();
    assert_eq!(
        named,
        [
            ("web/fixtures", "excluded"),
            ("web/gen/client.gen.js", "excluded"),
            ("web/public/widget.min.js", "minified"),
        ]
    );
    assert_eq!(sites(&file), [at("web/real.js", 3)]);
}

/// A generated Python module of 5,000 imports, one of them litellm's `completion`, which another
/// module imports from it and calls: read in seconds, the re-export followed as before.
#[test]
fn a_module_of_thousands_of_imports_is_read_in_time() {
    let mut llm = String::from("from litellm import completion\n");
    for i in 0..5000 {
        llm.push_str(&format!("from os import path as p{i}\n"));
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/__init__.py", ""),
            ("app/llm.py", llm.as_str()),
            (
                "app/use.py",
                "from app.llm import completion\n\n\ndef ask(q):\n    return completion(model=\"gpt-4o\", messages=[{\"role\": \"user\", \"content\": q}])\n",
            ),
        ],
    );
    let (file, took) = scan_within(root, Duration::from_secs(10))
        .expect("a module of 5,000 imports ran past 10 s");
    println!("5,000 imports scanned in {took:?}");
    assert!(file.files_left_out.is_empty(), "{:?}", file.files_left_out);
    assert_eq!(sites(&file), [at("app/use.py", 5)]);
    assert_eq!(file.call_sites[0].library, "litellm");
}
