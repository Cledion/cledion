//! A folder named `build` or `dist` is source unless a `.gitignore` lists it: an app's
//! own `build` package is read. A refused `--add` entry in a file the walk left out says why
//! (`left_out`), and every left-out folder is counted by name.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::{Addition, RejectionCode, ScanFile};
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
    cledion_scan::scan(root, "folders", "2026-12-09T00:00:00Z".into(), &opts, &cx)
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

const BUILDER_PY: &str = "from openai import OpenAI

client = OpenAI(timeout=20)


def build_prompt(text):
    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])
";

const MAIN_PY: &str = "from app.build.prompt_builder import build_prompt

print(build_prompt(\"hi\"))
";

#[test]
fn an_apps_own_build_package_is_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("src/app/build/prompt_builder.py", BUILDER_PY),
            ("src/app/main.py", MAIN_PY),
        ],
    );
    let file = scan_with(&root, Vec::new());
    let sites: Vec<(&str, u32)> = file
        .call_sites
        .iter()
        .map(|s| (s.path.as_str(), s.line))
        .collect();
    assert_eq!(sites, [("src/app/build/prompt_builder.py", 7)]);
    assert!(file.counts.left_out_folders.is_empty());
}

fn entry(path: &str) -> Addition {
    Addition {
        path: path.into(),
        line: 7,
        text: "return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[{\"role\": \"user\", \"content\": text}])".into(),
        call: "client.chat.completions.create".into(),
        library: "openai".into(),
        method: "chat.completions.create".into(),
        explains: vec![format!("{path}:1")],
        reason: None,
    }
}

#[test]
fn a_build_folder_the_gitignore_lists_is_left_out_and_a_refusal_names_the_rule() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            (".gitignore", "# outputs\n/build/\ndist\n"),
            ("build/lib/app.py", BUILDER_PY),
            ("web/dist/app.py", BUILDER_PY),
            ("node_modules/pkg/app.py", BUILDER_PY),
            ("tests/app.py", BUILDER_PY),
            ("app/test_app.py", BUILDER_PY),
            ("app/main.py", BUILDER_PY),
        ],
    );
    let additions = vec![
        entry("build/lib/app.py"),
        entry("web/dist/app.py"),
        entry("node_modules/pkg/app.py"),
        entry("tests/app.py"),
        entry("app/test_app.py"),
    ];
    let file = scan_with(&root, additions);
    let sites: Vec<&str> = file.call_sites.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(sites, ["app/main.py"]);
    let folders: Vec<(&str, u64)> = file
        .counts
        .left_out_folders
        .iter()
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    assert_eq!(
        folders,
        [("build", 1), ("dist", 1), ("node_modules", 1), ("tests", 1)]
    );
    let mut refused: Vec<(&str, RejectionCode, Option<&str>)> = file
        .additions_rejected
        .iter()
        .map(|r| (r.path.as_str(), r.code, r.left_out.as_deref()))
        .collect();
    refused.sort();
    let not_walked = RejectionCode::NotWalked;
    assert_eq!(
        refused,
        [
            ("app/test_app.py", not_walked, Some("test")),
            ("build/lib/app.py", not_walked, Some("build")),
            ("node_modules/pkg/app.py", not_walked, Some("node_modules")),
            ("tests/app.py", not_walked, Some("tests")),
            ("web/dist/app.py", not_walked, Some("dist")),
        ]
    );
}
