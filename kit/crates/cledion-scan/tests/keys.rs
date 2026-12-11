//! Key places: only values that are secrets, each with the right kind, and never the value. A
//! password is a password, a status name or a message is no secret, and a real-looking secret is
//! still flagged. Every secret-shaped value below is built at run time, so none is committed.

use std::path::{Path, PathBuf};

use cledion_audit::map::estimates;
use cledion_audit::money::defaults;
use cledion_scan::model::ScanFile;
use cledion_scan::rules::{self, Context};
use cledion_scan::Options;

struct Bundled {
    rules: rules::MoveRules,
    estimates: estimates::Estimates,
    money: defaults::MoneyDefaults,
}

fn bundled() -> Bundled {
    Bundled {
        rules: rules::bundled().unwrap(),
        estimates: estimates::bundled().unwrap(),
        money: defaults::bundled().unwrap(),
    }
}

fn scan(root: &Path) -> ScanFile {
    let b = bundled();
    let cx = Context {
        rules: &b.rules,
        estimates: &b.estimates,
        money: &b.money,
    };
    let opts = Options {
        threads: 2,
        ..Options::default()
    };
    cledion_scan::scan(root, "keys", "2026-12-09T00:00:00Z".into(), &opts, &cx)
        .unwrap()
        .file
}

/// A repository holding each `(path, text)`.
fn repo(tmp: &Path, files: &[(&str, &str)]) -> PathBuf {
    let root = tmp.join("repo");
    for (rel, text) in files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    root
}

/// A made-up secret, built at run time.
fn secret(seed: &str) -> String {
    format!("{seed}{}", ["Xk9", "mQ2", "vLp", "7wR"].concat())
}

/// The key places, by line and kind, for one file.
fn kinds(file: &ScanFile, path: &str) -> Vec<(u32, String)> {
    file.key_places
        .iter()
        .filter(|k| k.path == path)
        .map(|k| (k.line, k.kind.clone()))
        .collect()
}

fn kind(line: u32, kind: &str) -> (u32, String) {
    (line, kind.to_string())
}

/// No flagged value is written: the scan file holds places and kinds only.
fn holds_none(file: &ScanFile, values: &[&str]) {
    let written = serde_json::to_string(file).unwrap();
    for v in values {
        assert!(!written.contains(v), "a flagged value is in the scan file");
    }
}

#[test]
fn a_plain_password_is_labelled_password_and_a_connection_string_connection() {
    let (a, b, c, d) = (secret("a"), secret("b"), secret("c"), secret("d"));
    let py = format!(
        "import psycopg\n\
         \n\
         password = \"{a}\"\n\
         conn = psycopg.connect(host=\"db\", password=\"{b}\")\n\
         DATABASE_URL = \"postgres://app:{c}@db.internal:5432/app\"\n\
         ADO = \"Server=db;Database=app;User Id=app;Password={d};\"\n"
    );
    let e = secret("e");
    let ts = format!("export const settings = {{ password: \"{e}\", user: \"app\" }};\n");
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/db.py", &py), ("web/settings.ts", &ts)]);
    let file = scan(&root);
    assert_eq!(
        kinds(&file, "app/db.py"),
        [
            kind(3, "password"),
            kind(4, "password"),
            kind(5, "connection"),
            kind(6, "connection"),
        ]
    );
    assert_eq!(kinds(&file, "web/settings.ts"), [kind(1, "password")]);
    holds_none(&file, &[&a, &b, &c, &d, &e]);
}

#[test]
fn a_constant_that_names_a_status_is_not_a_secret() {
    let real = secret("admin");
    let py = format!(
        "from enum import Enum\n\
         \n\
         WRONG_PASSWORD = \"wrong_password\"\n\
         ERR_RESET_PASSWORD = \"reset-password\"\n\
         \n\
         \n\
         class Status(Enum):\n    \
             EXPIRED_PASSWORD = \"EXPIRED_PASSWORD\"\n\
         \n\
         \n\
         ADMIN_PASSWORD = \"{real}\"\n"
    );
    let ts = "export const WrongPassword = \"wrongPassword\";\nexport const errors = { password: \"password_required\" };\n";
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/status.py", &py), ("web/status.ts", ts)]);
    let file = scan(&root);
    assert_eq!(kinds(&file, "app/status.py"), [kind(11, "password")]);
    assert_eq!(kinds(&file, "web/status.ts"), []);
    holds_none(&file, &[&real]);
}

/// A service's default password, the one word of its own name, is a hard-coded password; a value
/// of two words that all name the constant is still a status.
#[test]
fn a_default_password_named_after_its_service_is_a_secret() {
    let py = "POSTGRES_PASSWORD = \"postgres\"\nRABBITMQ_PASSWORD = \"rabbitmq\"\nWRONG_PASSWORD = \"wrong_password\"\n";
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/settings.py", py)]);
    let file = scan(&root);
    assert_eq!(
        kinds(&file, "app/settings.py"),
        [kind(1, "password"), kind(2, "password")]
    );
}

#[test]
fn a_log_or_error_message_is_not_a_secret() {
    let (logged, mapped, url) = (secret("logged"), secret("mapped"), secret("url"));
    let py = format!(
        "import logging\n\
         \n\
         log = logging.getLogger(__name__)\n\
         ERRORS = {{\"password\": \"The password is too short.\"}}\n\
         \n\
         \n\
         def check(user, given):\n    \
             log.info(\"password: %s\", \"*\" * len(given))\n    \
             log.debug(\"password=%s\" % user)\n    \
             raise ValueError(\"Wrong password: try again\")\n\
         \n\
         \n\
         def leaky():\n    \
             log.info(\"password: {logged}\")\n    \
             log.info(\"using postgres://app:{url}@db.internal/app\")\n    \
             return {{\"password\": \"{mapped}\"}}\n"
    );
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &[("app/check.py", &py)]);
    let file = scan(&root);
    assert_eq!(
        kinds(&file, "app/check.py"),
        [
            kind(14, "password"),
            kind(15, "connection"),
            kind(16, "password"),
        ]
    );
    holds_none(&file, &[&logged, &mapped, &url]);
}
