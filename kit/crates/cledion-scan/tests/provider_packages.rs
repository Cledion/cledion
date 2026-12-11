//! Every LangChain provider package is a lead, by the framework-provider rule:
//! `langchain_<provider>` in Python and `@langchain/<provider>` in Node, priced when its provider
//! is one the audit prices. The framework's own packages (`langchain_text_splitters`,
//! `@langchain/textsplitters`) are none.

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
    cledion_scan::scan(root, "packages", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

/// One file's leads: line, library and whether it is priced.
fn leads(file: &ScanFile, path: &str) -> Vec<(u32, String, bool)> {
    file.leads
        .iter()
        .filter(|l| l.path == path)
        .map(|l| (l.line, l.library.clone(), l.priced))
        .collect()
}

const MODELS_PY: &str = "from langchain_mistralai import ChatMistralAI
from langchain_nvidia_ai_endpoints import ChatNVIDIA
from langchain_openai import ChatOpenAI
from langchain_text_splitters import RecursiveCharacterTextSplitter

models = [ChatMistralAI(model=\"mistral-small-latest\"), ChatNVIDIA(model=\"m\"), ChatOpenAI(model=\"gpt-4o-mini\")]
splitter = RecursiveCharacterTextSplitter()
";

const MODELS_TS: &str = "import { ChatMistralAI } from \"@langchain/mistralai\";
import { ChatCerebras } from \"@langchain/cerebras\";
import { RecursiveCharacterTextSplitter } from \"@langchain/textsplitters\";
import { ChatOpenAI } from \"@langchain/openai\";
export const models = [new ChatMistralAI({}), new ChatCerebras({}), new ChatOpenAI({})];
export const splitter = new RecursiveCharacterTextSplitter();
";

#[test]
fn every_langchain_provider_package_is_a_lead_priced_by_its_provider() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[("app/models.py", MODELS_PY), ("web/models.ts", MODELS_TS)],
    );
    let file = scan(&root);
    assert_eq!(
        leads(&file, "app/models.py"),
        [
            (1, "langchain".to_string(), false),
            (2, "langchain".to_string(), false),
            (3, "langchain".to_string(), true),
        ]
    );
    assert_eq!(
        leads(&file, "web/models.ts"),
        [
            (1, "@langchain".to_string(), false),
            (2, "@langchain".to_string(), false),
            (4, "@langchain".to_string(), true),
        ]
    );
}
