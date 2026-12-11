//! Runs the built `cledion-audit` on an audit folder and reads its envelope.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

pub const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/traces");
pub const GOLDEN_1_1: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/golden/1.1");
/// The synthetic exports end the day before 2026-11-30 (`--anchor`); the window ends there.
pub const WINDOW_END: &str = "2026-11-30T00:00:00Z";
/// The capture recipe's collector output.
pub const CAPTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../capture/tests/fixtures/collector-traces.jsonl"
);

/// `args` with `--offline`.
pub fn off<'a>(args: &[&'a str]) -> Vec<&'a str> {
    [args, &["--offline"]].concat()
}

/// The audit's store, opened with `key`, its workspace named `name`.
pub fn open_engine(audit: &Audit, key: &str, name: &str) -> cledion_engine::Engine {
    let engine = cledion_engine::Engine::open(
        &audit.path("store.db"),
        key,
        cledion_engine::http_client().expect("client"),
        cledion_engine::StoredContent::Redacted,
    )
    .expect("open the store");
    engine.ensure_workspace(name).expect("workspace");
    engine
}

pub struct Audit {
    pub dir: PathBuf,
    pub env: Vec<(String, String)>,
    pub path_env: Option<String>,
}

pub struct Ran {
    pub exit: i32,
    pub json: Value,
    pub stderr: String,
}

impl Ran {
    pub fn result(&self) -> &Value {
        &self.json["result"]
    }

    pub fn code(&self) -> &str {
        self.json["error"]["code"].as_str().unwrap_or("")
    }
}

impl Audit {
    pub fn new(dir: &Path) -> Audit {
        Audit {
            dir: dir.to_path_buf(),
            env: Vec::new(),
            path_env: None,
        }
    }

    /// An audit folder at `dir` whose store key is `key`, given in the environment.
    pub fn with_key(dir: &Path, key: &str) -> Audit {
        let mut audit = Audit::new(dir);
        audit.env.push(("CLEDION_AUDIT_KEY".into(), key.into()));
        audit
    }

    /// The command for `args` with `--dir` and `--json`, in this audit's environment.
    pub fn command(&self, args: &[&str]) -> Command {
        let mut cmd = self.base_command(args);
        cmd.arg("--json");
        cmd
    }

    /// The command for `args` with `--dir`, in this audit's environment.
    fn base_command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cledion-audit"));
        cmd.args(args)
            .arg("--dir")
            .arg(&self.dir)
            .env_remove("CLEDION_AUDIT_KEY");
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        if let Some(path) = &self.path_env {
            cmd.env("PATH", path);
        }
        cmd
    }

    /// Runs `args` with `--dir` and `--json`; the envelope is the only thing on stdout.
    pub fn run(&self, args: &[&str]) -> Ran {
        let mut cmd = self.command(args);
        let out = cmd.output().expect("run cledion-audit");
        let stdout = String::from_utf8(out.stdout).expect("utf-8");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "one JSON object on stdout: {stdout}\n{stderr}"
        );
        let json: Value = serde_json::from_str(lines[0]).expect("an envelope");
        let exit = out.status.code().expect("an exit code");
        assert_eq!(json["exit"], exit, "{json}");
        assert_eq!(json["format"], "cledion.cli.v1");
        assert_codes_lowercase(&json, "the envelope");
        if exit != 0 {
            let reason = json["lines"][0].as_str().unwrap_or("");
            assert!(
                !reason.is_empty(),
                "a refusal gives its reason in lines: {json}"
            );
            assert_eq!(
                json["error"]["message"], reason,
                "error.message is the reason lines gives: {json}"
            );
        }
        Ran { exit, json, stderr }
    }

    /// Runs `args` with `--dir` but without `--json`, and returns what it printed on stdout.
    pub fn printed(&self, args: &[&str]) -> String {
        let out = self.base_command(args).output().expect("run cledion-audit");
        assert!(out.status.success(), "{args:?}");
        String::from_utf8(out.stdout).expect("utf-8")
    }

    /// Runs and expects exit 0.
    pub fn ok(&self, args: &[&str]) -> Value {
        let ran = self.run(args);
        assert_eq!(ran.exit, 0, "{args:?}: {}\n{}", ran.json, ran.stderr);
        ran.json["result"].clone()
    }

    /// Runs and expects a refusal or usage error with `code`.
    pub fn refused(&self, args: &[&str], exit: i32, code: &str) -> Ran {
        let ran = self.run(args);
        assert_eq!(
            (ran.exit, ran.code()),
            (exit, code),
            "{args:?}: {}",
            ran.stderr
        );
        ran
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    pub fn append_config(&self, text: &str) {
        let path = self.path("audit.toml");
        let mut config = std::fs::read_to_string(&path).expect("audit.toml");
        config.push_str(text);
        std::fs::write(&path, config).expect("write audit.toml");
    }
}

/// Whether a JSON key holds a code: `code`, `codes`, `blocked`, or a name ending in `_code`.
fn holds_code(key: &str) -> bool {
    key == "code" || key == "codes" || key == "blocked" || key.ends_with("_code")
}

/// Whether `code` is lower snake case, as every code leaving the tool must be.
pub fn snake(code: &str) -> bool {
    !code.is_empty()
        && code
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn bad_codes<'a>(v: &'a Value, under_code: bool, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) if under_code && !snake(s) => out.push(s),
        Value::Array(items) => items.iter().for_each(|i| bad_codes(i, under_code, out)),
        Value::Object(map) => map
            .iter()
            .for_each(|(k, v)| bad_codes(v, holds_code(k), out)),
        _ => {}
    }
}

/// Every code in `v` matches `^[a-z0-9_]+$`.
pub fn assert_codes_lowercase(v: &Value, what: &str) {
    let mut found = Vec::new();
    bad_codes(v, false, &mut found);
    assert!(
        found.is_empty(),
        "codes not in lower snake case in {what}: {found:?}"
    );
}

/// Every JSON file in the audit folder, the engine's exports included. JSON Lines files hold
/// cases, answers and labels, not codes.
pub fn tool_files(dir: &Path) -> Vec<PathBuf> {
    every_path(dir)
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect()
}

/// No code outside lower snake case in any JSON file in `dir`.
pub fn assert_files_codes_lowercase(dir: &Path) {
    let files = tool_files(dir);
    assert!(!files.is_empty(), "no file to check in {}", dir.display());
    for path in files {
        let v: Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("a JSON file");
        assert_codes_lowercase(&v, &path.display().to_string());
    }
}

/// The tool's name for a process's files: its label, then the start of its key's SHA-256.
pub fn slug(label: &str, key: &str) -> String {
    use sha2::Digest as _;
    let hash = hex::encode(sha2::Sha256::digest(key.as_bytes()));
    format!("{label}-{}", &hash[..32])
}

/// Everything under `dir`, itself first, links never followed.
pub fn every_path(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![dir.to_path_buf()];
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).expect("read dir").flatten() {
            if e.file_type().expect("file type").is_dir() {
                stack.push(e.path());
            }
            out.push(e.path());
        }
    }
    out.sort();
    out
}

/// A `[[source]]` reading exported files of `kind` from the fixture's `folder`.
pub fn file_source(kind: &str, folder: &str) -> String {
    path_source(kind, &Path::new(FIXTURES).join(folder), None)
}

/// A `[[source]]` reading exported files of `kind` at `path`, under `name` when given; the path
/// and the name written as TOML strings, whatever quote marks they hold.
pub fn path_source(kind: &str, path: &Path, name: Option<&str>) -> String {
    let string = |s: &str| toml::Value::String(s.to_string()).to_string();
    let name = name
        .map(|n| format!("name = {}\n", string(n)))
        .unwrap_or_default();
    format!(
        "\n[[source]]\nkind = \"{kind}\"\n{name}path = {}\nconsent = true\n",
        string(&path.display().to_string())
    )
}

/// The golden 1.1 frozen set, stored for `process_key` as if it had been frozen here; its case
/// ids, in the file's order.
pub fn insert_golden_set(engine: &cledion_engine::Engine, process_key: &str) -> Vec<String> {
    let golden = Path::new(GOLDEN_1_1);
    let manifest = std::fs::read_to_string(golden.join("manifest.json")).expect("manifest");
    let m: Value = serde_json::from_str(&manifest).expect("manifest json");
    let cases: Vec<(String, String)> = std::fs::read_to_string(golden.join("cases.jsonl"))
        .expect("cases")
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).expect("case json");
            (
                v["id"].as_str().expect("case id").to_string(),
                l.to_string(),
            )
        })
        .collect();
    let ids = cases.iter().map(|(id, _)| id.clone()).collect();
    engine
        .db()
        .insert_test_set(&cledion_db::NewTestSet {
            id: m["test_set_id"].as_str().expect("id"),
            process_key,
            version: m["version"].as_i64().expect("version"),
            cutoff_at: m["cutoff_at"].as_str().expect("cutoff"),
            window_weeks: m["window_weeks"].as_i64().expect("weeks"),
            cases_sha256: m["cases_sha256"].as_str().expect("sha"),
            manifest: &manifest,
            created_at: m["created_at"].as_str().expect("created"),
            cases,
        })
        .expect("insert the golden set");
    ids
}

/// The golden predictions copied into `name` under `dir`, as the job returns them.
pub fn job_out(dir: &Path, name: &str) -> PathBuf {
    let from = dir.join(name);
    std::fs::create_dir_all(&from).expect("job folder");
    for file in ["predictions.json", "predictions.jsonl"] {
        std::fs::copy(Path::new(GOLDEN_1_1).join(file), from.join(file)).expect("copy");
    }
    from
}

/// Fills a queue file: the role, and the first shown answer for every case.
pub fn settle_file(audit: &Audit, file: &str, role: &str) -> String {
    let path = audit.path(file);
    let mut q: Value = serde_json::from_slice(&std::fs::read(&path).expect("queue")).expect("json");
    q["role"] = role.into();
    for case in q["cases"].as_array_mut().expect("cases") {
        case["choice"] = 0.into();
    }
    std::fs::write(&path, serde_json::to_vec_pretty(&q).expect("json")).expect("write queue");
    path.to_str().expect("utf-8 path").to_string()
}

/// The names of what is directly in `dir`, sorted.
pub fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[cfg(unix)]
pub fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

/// Fills a blank card file from `card draft --template` and returns its path.
pub fn fill_card(audit: &Audit, file: &str, output_kind: &str) -> PathBuf {
    let path = audit.path(file);
    let mut card: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("card file")).expect("card json");
    card["task"] = "Sort each incoming document into one of five types".into();
    card["input_kind"] = "text".into();
    card["output_kind"] = output_kind.into();
    if output_kind == "json" {
        card["output_fields"] = serde_json::json!([{
            "name": "category", "kind": "text", "required": true,
            "description": "The ticket's category"
        }]);
    }
    card["error_cost"] = "medium".into();
    card["labelers"] = "document intake staff".into();
    card["data_rights"] = "allowed".into();
    card["data_rights_note"] = "Synthetic data made for the test.".into();
    std::fs::write(&path, serde_json::to_vec_pretty(&card).expect("json")).expect("write card");
    path
}
