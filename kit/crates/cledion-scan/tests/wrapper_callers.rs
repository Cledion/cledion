//! Callers of a wrapper method that receive its object as a parameter: linked when the parameter's
//! type names the wrapper's class, which the file imports or defines.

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
    cledion_scan::scan(root, "callers", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// The processes found through `wrapper`, by key.
fn through(file: &ScanFile, wrapper: &str) -> Vec<String> {
    let mut out: Vec<String> = file
        .processes
        .iter()
        .filter(|p| p.via_wrapper.as_deref() == Some(wrapper))
        .map(|p| p.key.clone())
        .collect();
    out.sort();
    out
}

const ASSISTANT_PY: &str = "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\nclass Assistant:\n    def ask(self, question):\n        return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": question}])\n";
/// One caller makes the object; the others receive it, with a type or without one.
const SERVER_PY: &str = "from llm.assistant import Assistant\n\nassistant = Assistant()\n\n\ndef ask_route(question):\n    return assistant.ask(question)\n";
const SEARCH_PY: &str = "from typing import Optional\n\nfrom llm.assistant import Assistant\n\n\ndef answer(helper: Assistant, question):\n    return helper.ask(question)\n\n\ndef explain(helper: \"Assistant\", note):\n    return helper.ask(note)\n\n\ndef maybe(helper: Optional[Assistant], note):\n    return helper.ask(note)\n";
const PLAIN_PY: &str = "def summarize(helper, note):\n    return helper.ask(note)\n";

#[test]
fn python_callers_that_receive_the_object_with_its_type_are_linked() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("llm/assistant.py", ASSISTANT_PY),
            ("server.py", SERVER_PY),
            ("services/search.py", SEARCH_PY),
            ("services/plain.py", PLAIN_PY),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        through(&file, "code:llm/assistant.py::Assistant.ask"),
        [
            "code:server.py::ask_route",
            "code:services/search.py::answer",
            "code:services/search.py::explain",
            "code:services/search.py::maybe",
        ]
    );
    // A parameter with no type is not linked: a known limit.
    assert!(!file
        .processes
        .iter()
        .any(|p| p.key == "code:services/plain.py::summarize"));
}

const ASSISTANT_TS: &str = "import OpenAI from \"openai\";\n\nconst client = new OpenAI({ timeout: 10000 });\n\nexport class Assistant {\n  async ask(question: string) {\n    return client.chat.completions.create({ model: \"gpt-4o-mini\", messages: [{ role: \"user\", content: question }] });\n  }\n}\n";
const ROUTES_TS: &str = "import { Assistant } from \"./assistant\";\n\nexport async function answer(helper: Assistant, question: string) {\n  return helper.ask(question);\n}\n\nexport async function maybe(helper: Assistant | undefined, question: string) {\n  return helper?.ask(question);\n}\n\nexport async function plain(helper: any, question: string) {\n  return helper.ask(question);\n}\n";

#[test]
fn typescript_callers_that_receive_the_object_with_its_type_are_linked() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/assistant.ts", ASSISTANT_TS),
            ("web/routes.ts", ROUTES_TS),
        ],
    );
    let file = scan(&root);
    assert_eq!(
        through(&file, "code:web/assistant.ts::Assistant.ask"),
        ["code:web/routes.ts::answer", "code:web/routes.ts::maybe"]
    );
}
