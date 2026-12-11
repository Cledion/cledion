//! The reading of one file stops at a fixed number of steps, never at a time on the clock: a file
//! past them is left out and named, the same on every run and on any machine, while an ordinary
//! big file is read whole.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::ScanFile;
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

fn scan(root: &Path, opts: &Options) -> ScanFile {
    let rules = rules::bundled().unwrap();
    let estimates = estimates::bundled().unwrap();
    let money = defaults::bundled().unwrap();
    let cx = Context {
        rules: &rules,
        estimates: &estimates,
        money: &money,
    };
    cledion_scan::scan(root, "steps", "2026-12-09T00:00:00Z".into(), opts, &cx)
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

/// A file past the steps one file may take is left out as `analysis_limit` and named, the same
/// on each run and with any number of workers; `--exclude` leaves out what it matches, and names
/// a folder it leaves out.
#[test]
fn a_file_past_its_steps_is_left_out_and_named_the_same_on_every_run() {
    let tmp = tempfile::tempdir().unwrap();
    let mut long = String::from("import OpenAI from \"openai\";\nconst c = new OpenAI();\n");
    for i in 0..3000 {
        long.push_str(&format!("export const v{i} = [{i}, {i}, {i}];\n"));
    }
    let root = repo(
        tmp.path(),
        &[
            ("web/long.js", long.as_str()),
            ("web/fixtures/a.js", "var a = 1;\n"),
            ("web/gen/schema.gen.ts", "export const b = 2;\n"),
            ("web/short.js", "export const c = 3;\n"),
        ],
    );
    let named = |threads: usize| {
        let opts = Options {
            threads,
            analysis_steps: 2_000,
            exclude: vec!["fixtures".into(), "web/gen/*.gen.ts".into()],
            ..Options::default()
        };
        let file = scan(&root, &opts);
        let named: Vec<(String, String)> = file
            .files_left_out
            .iter()
            .map(|f| (f.path.clone(), f.reason.clone()))
            .collect();
        (named, file)
    };
    let (first, file) = named(1);
    let n = |p: &str, r: &str| (p.to_string(), r.to_string());
    assert_eq!(
        first,
        [
            n("web/fixtures", "excluded"),
            n("web/gen/schema.gen.ts", "excluded"),
            n("web/long.js", "analysis_limit"),
        ]
    );
    assert_eq!(file.counts.left_out_folders.get("excluded"), Some(&1));
    assert_eq!(file.counts.left_out_files.get("analysis_limit"), Some(&1));
    assert_eq!(file.counts.scanned, 1);
    for threads in [2, 4, 8] {
        assert_eq!(named(threads).0, first);
    }
}

/// A generated API client of 1.5 MB, its model call at the end: read whole with the default
/// steps.
#[test]
fn an_ordinary_big_file_is_read_whole() {
    let mut body = vec![
        "import OpenAI from \"openai\";".to_string(),
        "const openai = new OpenAI({ timeout: 10000 });".to_string(),
    ];
    let mut size = 0usize;
    let mut i = 0usize;
    while size < 1_500_000 {
        let f = [
            format!("export async function getResource{i}(id: string, opts: Record<string, string> = {{}}) {{"),
            format!("  const url = `/api/v1/resources/{i}/${{id}}`;"),
            "  const res = await fetch(url, { method: \"GET\", headers: { ...opts } });".to_string(),
            "  const data = await res.json();".to_string(),
            format!("  return transform{}(data);", i % 50),
            "}".to_string(),
        ];
        size += f.iter().map(|l| l.len() + 1).sum::<usize>();
        body.extend(f);
        i += 1;
    }
    body.push("export async function ask(q: string) {".to_string());
    body.push(
        "  return openai.chat.completions.create({ model: \"gpt-4o\", messages: [{ role: \"user\", content: q }] });"
            .to_string(),
    );
    body.push("}".to_string());
    let call_line = body.len() as u32 - 1;
    let text = body.join("\n") + "\n";
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("web/generated.ts", text.as_str())]);
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    let file = scan(&root, &opts);
    assert!(file.files_left_out.is_empty(), "{:?}", file.files_left_out);
    let lines: Vec<u32> = file.call_sites.iter().map(|s| s.line).collect();
    assert_eq!(lines, [call_line]);
}
