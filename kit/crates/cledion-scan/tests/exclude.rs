//! `--exclude`: `**/` takes whole folders, never part of a name; a pattern of many `*` is matched
//! in time; an excluded file is gone before the manifests and the other languages are read; and
//! a prompt file in an excluded place is not put in a slice for `--understand`.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::rules::{self, Context};
use cledion_scan::walk::excluded;
use cledion_scan::{Options, Scanned};

fn scan(root: &Path, exclude: &[&str]) -> Scanned {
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
        exclude: exclude.iter().map(|p| p.to_string()).collect(),
        ..Options::default()
    };
    cledion_scan::scan(root, "exclude", "2026-12-09T00:00:00Z".into(), &opts, &cx).unwrap()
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

/// `f` on its own thread: its answer and time, or `None` past `limit`.
fn within<T: Send + 'static>(
    limit: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<(T, Duration)> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let start = Instant::now();
        let out = f();
        let _ = tx.send((out, start.elapsed()));
    });
    rx.recv_timeout(limit).ok()
}

const CALL_TS: &str = "import OpenAI from \"openai\";\nconst client = new OpenAI({ timeout: 10000 });\nexport const ask = (q: string) => client.chat.completions.create({ model: \"gpt-4o\", messages: [{ role: \"user\", content: q }] });\n";

#[test]
fn a_double_star_folder_pattern_never_matches_part_of_a_name() {
    assert!(excluded("**/generated.ts", "generated.ts"));
    assert!(excluded("**/generated.ts", "web/generated.ts"));
    assert!(excluded("**/generated.ts", "web/api/generated.ts"));
    assert!(!excluded("**/generated.ts", "web/notgenerated.ts"));
    assert!(excluded("web/**/gen.ts", "web/gen.ts"));
    assert!(excluded("web/**/gen.ts", "web/a/b/gen.ts"));
    assert!(!excluded("web/**/gen.ts", "web/a/regen.ts"));
    assert!(excluded("web/public/**", "web/public/x/y.js"));

    // The file whose name only ends like the pattern keeps its call.
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("web/generated.ts", CALL_TS),
            ("web/notgenerated.ts", CALL_TS),
        ],
    );
    let file = scan(&root, &["**/generated.ts"]).file;
    let sites: Vec<&str> = file.call_sites.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(sites, ["web/notgenerated.ts"]);
}

#[test]
fn a_pattern_of_many_stars_is_matched_in_time() {
    let pattern = "*a*a*a*a*a*a*a*a*b";
    let (matched, took) = within(Duration::from_secs(1), move || {
        excluded(pattern, &"a".repeat(38))
    })
    .expect("38 characters against eight stars ran past a second");
    assert!(!matched);
    println!("38 characters: {took:?}");
    let (matched, took) = within(Duration::from_secs(1), move || {
        excluded(pattern, &"a".repeat(60))
    })
    .expect("60 characters against eight stars ran past a second");
    assert!(!matched);
    assert!(took < Duration::from_millis(200), "{took:?}");
    // The three rules hold: `*` stays in a name, `**` crosses folders, `?` is one character.
    assert!(excluded("*a*b", "xaxb"));
    assert!(!excluded("web/*.ts", "web/a/b.ts"));
    assert!(excluded("web/**.ts", "web/a/b.ts"));
    assert!(excluded("web/?.ts", "web/a.ts"));
    assert!(!excluded("web/?.ts", "web/ab.ts"));
}

#[test]
fn an_excluded_file_is_never_read_as_a_manifest_nor_counted_as_another_language() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("svc/a.go", "package main\n"),
            ("svc/b.go", "package main\n"),
            (
                "web/package.json",
                "{\"name\": \"web\", \"scripts\": {\"start\": \"node boot-from-manifest.js\"}}\n",
            ),
            ("web/app.ts", CALL_TS),
        ],
    );
    let file = scan(&root, &["*.go", "package.json"]).file;
    assert!(
        !file.counts.not_scanned.contains_key(".go"),
        "{:?}",
        file.counts.not_scanned
    );
    let v = serde_json::to_value(&file).unwrap();
    let warned: Vec<&str> = v["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|w| w["code"].as_str())
        .collect();
    assert!(!warned.contains(&"languages_not_read"), "{warned:?}");
    assert!(
        !v["tracer"].to_string().contains("boot-from-manifest"),
        "{}",
        v["tracer"]
    );
    assert_eq!(file.call_sites.len(), 1);
}

/// Every file `--exclude` takes out is counted as `excluded`, of any language; only those of a
/// language the scan reads are named.
#[test]
fn every_file_exclude_takes_out_is_counted() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("svc/a.go", "package main\n"),
            ("svc/b.go", "package main\n"),
            ("web/package.json", "{\"name\": \"web\"}\n"),
            ("web/gen.ts", CALL_TS),
            ("web/app.ts", CALL_TS),
        ],
    );
    let file = scan(&root, &["*.go", "package.json", "gen.ts"]).file;
    assert_eq!(file.counts.left_out_files.get("excluded"), Some(&4));
    let named: Vec<(&str, &str)> = file
        .files_left_out
        .iter()
        .map(|f| (f.path.as_str(), f.reason.as_str()))
        .collect();
    assert_eq!(named, [("web/gen.ts", "excluded")]);
}

const ASK_PY: &str = "from openai import OpenAI\nclient = OpenAI(timeout=10)\n\n\ndef ask(q):\n    system = open(\"prompts/system.txt\").read()\n    return client.chat.completions.create(model=\"gpt-4o\", messages=[{\"role\": \"system\", \"content\": system}, {\"role\": \"user\", \"content\": q}])\n";

#[test]
fn a_prompt_file_in_an_excluded_place_is_kept_out_of_the_slice() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/ask.py", ASK_PY),
            ("prompts/system.txt", "You are a careful assistant.\n"),
        ],
    );
    let prompt_files = |scanned: &Scanned| -> Vec<String> {
        scanned
            .pieces
            .iter()
            .flatten()
            .filter(|p| p.what == "prompt file")
            .map(|p| p.path.clone())
            .collect()
    };
    let kept = scan(&root, &[]);
    assert!(
        prompt_files(&kept).contains(&"prompts/system.txt".to_string()),
        "{:?}",
        prompt_files(&kept)
    );
    let left = scan(&root, &["prompts"]);
    assert!(
        prompt_files(&left)
            .iter()
            .all(|p| !p.starts_with("prompts/")),
        "{:?}",
        prompt_files(&left)
    );
}

/// The same prompt file opened as `prompts/./system.txt`, which the slice's reader reads as
/// `prompts/system.txt`: an exclusion by its path still keeps it out.
#[test]
fn an_excluded_prompt_file_named_through_a_dot_is_kept_out_of_the_slice() {
    let ask = ASK_PY.replace("prompts/system.txt", "prompts/./system.txt");
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(
        tmp.path(),
        &[
            ("app/ask.py", ask.as_str()),
            ("prompts/system.txt", "You are a careful assistant.\n"),
        ],
    );
    let read_as: Vec<String> = scan(&root, &["prompts/system.txt"])
        .pieces
        .iter()
        .flatten()
        .filter(|p| p.what == "prompt file")
        .map(|p| {
            p.path
                .split('/')
                .filter(|part| !part.is_empty() && *part != ".")
                .collect::<Vec<_>>()
                .join("/")
        })
        .collect();
    assert!(
        !read_as.contains(&"prompts/system.txt".to_string()),
        "{read_as:?}"
    );
}

/// `?` is one character, however many bytes it takes; a name of characters past ASCII is
/// matched as any other, and never cut inside a character.
#[test]
fn a_question_mark_takes_one_character_of_any_width() {
    assert!(excluded("web/?.ts", "web/é.ts"));
    assert!(excluded("web/?.ts", "web/a.ts"));
    assert!(!excluded("web/?.ts", "web/éé.ts"));
    assert!(excluded("web/??.ts", "web/日本.ts"));
    assert!(excluded("*.ts", "web/日本.ts"));
    assert!(excluded("**/é*", "a/éclair.ts"));
    assert!(excluded("**/日本/*.ts", "x/日本/a.ts"));
    assert!(!excluded("web/?.ts", "web/é/x.ts"));
    assert!(!excluded("日本*", "本日.ts"));
}
