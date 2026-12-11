//! A call added with `--add` takes what the scan knows of its client when it resolves the client:
//! its provider, from the client's class (the model is a setting, so it names none),
//! and its timeout, from the client's constructor.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{Addition, FoundBy, ScanFile};
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

fn scan_with(root: &Path, additions: Vec<Addition>) -> ScanFile {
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
    cledion_scan::scan(root, "added", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

const CHAIN_PY: &str = "import os

from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model=os.environ[\"CHAT_MODEL\"], timeout=30)


def listened(text):
    return llm.with_listeners(on_end=print).invoke(text)
";

#[test]
fn an_added_call_takes_its_clients_provider_and_timeout() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/chain.py", CHAIN_PY)]);
    let line = "return llm.with_listeners(on_end=print).invoke(text)";
    let entry = Addition {
        path: "app/chain.py".into(),
        line: 9,
        text: line.into(),
        call: "llm.with_listeners(on_end=print).invoke".into(),
        library: "langchain".into(),
        method: "invoke".into(),
        explains: vec!["app/chain.py:3".into()],
        reason: None,
    };
    let file = scan_with(&root, vec![entry]);
    assert!(
        file.additions_rejected.is_empty(),
        "{:?}",
        file.additions_rejected
    );
    let site = file
        .call_sites
        .iter()
        .find(|s| s.path == "app/chain.py" && s.line == 9)
        .unwrap();
    assert_eq!(site.found_by, FoundBy::Agent);
    assert_eq!(site.provider, "openai");
    assert!(site.facts.timeout_set);
    assert_eq!(site.facts.timeout, Some(30.0));
}
