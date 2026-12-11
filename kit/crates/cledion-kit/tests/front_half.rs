//! The front half of an audit on the synthetic exports (`tests/fixtures/traces`, written by
//! `example/traces`), offline beside API sources and proxies that point at a listener of the test.

mod support;

use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;

// The modes every_path is checked for are Unix's.
#[cfg(unix)]
use support::every_path;
use support::{
    assert_files_codes_lowercase, entries, file_source, fill_card, off, path_source, slug, Audit,
    WINDOW_END,
};

const DOCS: &str = "name:doc-type-classify";
const TICKETS: &str = "prompt:ticket-fields";

fn docs() -> String {
    slug("doc-type-classify", DOCS)
}

fn port(listener: &TcpListener) -> u16 {
    listener.local_addr().unwrap().port()
}

/// The three API kinds at `listener`, with their keys' variables set to made-up values.
fn api_sources(audit: &mut Audit, listener: &TcpListener) {
    let host = format!("http://127.0.0.1:{}", port(listener));
    for name in [
        "KIT_TEST_PUBLIC",
        "KIT_TEST_SECRET",
        "KIT_TEST_API",
        "KIT_TEST_APP",
    ] {
        audit.env.push((name.into(), "made-up".into()));
    }
    audit.append_config(&format!(
        "\n[[source]]\nkind = \"langfuse\"\nhost = \"{host}\"\npublic_key_env = \
         \"KIT_TEST_PUBLIC\"\nsecret_key_env = \"KIT_TEST_SECRET\"\nconsent = true\n\
         \n[[source]]\nkind = \"langsmith\"\nhost = \"{host}\"\napi_key_env = \"KIT_TEST_API\"\n\
         consent = true\n\
         \n[[source]]\nkind = \"datadog\"\nhost = \"{host}\"\napi_key_env = \"KIT_TEST_API\"\n\
         app_key_env = \"KIT_TEST_APP\"\nconsent = true\n"
    ));
}

/// Every HTTP request any path makes, to any host, goes to `listener`.
fn proxied(audit: &mut Audit, listener: &TcpListener) {
    let proxy = format!("http://127.0.0.1:{}", port(listener));
    for name in [
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "ALL_PROXY",
        "https_proxy",
        "http_proxy",
        "all_proxy",
    ] {
        audit.env.push((name.into(), proxy.clone()));
    }
    for name in ["NO_PROXY", "no_proxy"] {
        audit.env.push((name.into(), String::new()));
    }
}

fn no_connection(listener: &TcpListener, after: &str) {
    match listener.accept() {
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        other => panic!("{after} called the network: {other:?}"),
    }
}

fn init(audit: &Audit) -> Value {
    audit.ok(&[
        "init",
        "--name",
        "Fixture audit",
        "--window-end",
        WINDOW_END,
        "--privacy",
        "strict",
    ])
}

/// An audit folder with the three file formats read.
fn read_audit(dir: &Path) -> Audit {
    let audit = Audit::new(&dir.join("audit"));
    init(&audit);
    for kind in ["otel", "bedrock", "vertex"] {
        audit.append_config(&file_source(kind, kind));
    }
    audit.ok(&off(&["read"]));
    audit
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Fills and confirms the card `card draft --template` wrote for `key`.
fn confirm_card(audit: &Audit, key: &str, file: &str, output_kind: &str) {
    audit.ok(&off(&["card", "draft", "--process", key, "--template"]));
    let filled = fill_card(audit, file, output_kind);
    audit.ok(&off(&[
        "card",
        "confirm",
        "--process",
        key,
        "--file",
        filled.to_str().unwrap(),
    ]));
}

#[test]
fn the_front_half_runs_end_to_end_offline_and_close_keeps_only_what_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = Audit::new(&tmp.path().join("audit"));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    proxied(&mut audit, &listener);

    let made = init(&audit);
    assert_eq!(made["key"], "file");
    assert_eq!(made["protection"], "owner_only");
    assert_eq!(
        made["files"],
        serde_json::json!(["audit.toml", "key", "store.db"])
    );
    for kind in ["otel", "bedrock", "vertex"] {
        audit.append_config(&file_source(kind, kind));
    }
    api_sources(&mut audit, &listener);

    let read = audit.ok(&off(&["read"]));
    let sources = read["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 6);
    for s in &sources[..3] {
        assert_eq!(s["status"], "read", "{s}");
        assert!(s["inserted"].as_u64().unwrap() > 0, "{s}");
    }
    for s in &sources[3..] {
        assert_eq!(
            (&s["status"], &s["code"]),
            (&"skipped".into(), &"offline".into())
        );
    }
    let again = audit.ok(&off(&["read"]));
    for s in &again["sources"].as_array().unwrap()[..3] {
        assert_eq!(s["inserted"], 0, "a second read stores nothing twice: {s}");
    }

    let probe = audit.ok(&off(&["probe"]));
    let probed = probe["sources"].as_array().unwrap();
    for p in &probed[..3] {
        assert_eq!(p["status"], "probed", "{p}");
        let fields = p["probe"]["fields"].as_array().unwrap();
        assert_eq!(fields.len(), 8);
        let calls = p["probe"]["calls"].as_u64().unwrap();
        assert!(calls > 0);
        for f in fields {
            let present = f["present"].as_u64().unwrap();
            assert_eq!(present + f["missing"].as_u64().unwrap(), calls);
            assert_eq!(f["fix"].is_null(), present == calls, "{f}");
        }
    }
    let otel_input = &probed[0]["probe"]["fields"][0];
    assert!(
        otel_input["missing"].as_u64().unwrap() > 0,
        "the exports plant calls without content: {otel_input}"
    );
    for p in &probed[3..] {
        assert_eq!(p["code"], "offline");
    }

    let map = audit.ok(&off(&["map"]));
    let keys: Vec<&str> = map["processes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys.len(), 3, "{keys:?}");
    for want in [DOCS, TICKETS] {
        assert!(keys.contains(&want), "{want} in {keys:?}");
    }
    // Anthropic-on-Vertex lines (rawPredict) carry no labels, so the reader keys the process by
    // its instructions' hash.
    assert!(keys.iter().any(|k| k.starts_with("template:")), "{keys:?}");
    let page = std::fs::read_to_string(audit.path("map/map.html")).unwrap();
    assert!(page.contains("doc-type-classify") && !page.contains("<script"));
    let written = read_json(&audit.path("map/map.json"));
    assert_eq!(written["kind"], "cledion.audit_map");
    assert_eq!(written["window_end"], WINDOW_END);
    assert!(written["flags"].is_array() && written["ranking"].is_object());

    let draft_file = format!("drafts/{}.card.json", docs());
    let draft = audit.ok(&off(&["card", "draft", "--process", DOCS, "--template"]));
    assert_eq!(draft["file"], draft_file.as_str());
    assert_eq!(draft["drafted_with"], "template");
    let blank = read_json(&audit.path(&draft_file));
    assert!(blank["error_cost"].is_null() && blank["task"] == "");
    let filled = fill_card(&audit, &draft_file, "label");
    let confirmed = audit.ok(&off(&[
        "card",
        "confirm",
        "--process",
        "doc-type-classify",
        "--file",
        filled.to_str().unwrap(),
    ]));
    assert_eq!(confirmed["file"], format!("cards/{}.json", docs()));
    let shown = audit.ok(&off(&["card", "show", "--process", DOCS]));
    assert_eq!(shown["status"], "confirmed");
    assert_eq!(shown["data_rights"], "allowed");

    let frozen = audit.ok(&off(&["freeze", "--process", DOCS]));
    let cases = frozen["cases"].as_u64().unwrap();
    assert!(cases >= 300, "{frozen}");
    assert_eq!(frozen["version"], 1);
    let folder = frozen["folder"].as_str().unwrap();
    assert_eq!(
        folder,
        format!("testsets/{}/doc-type-classify-test-set-v1", docs())
    );
    let manifest = read_json(&audit.path(folder).join("manifest.json"));
    assert_eq!(manifest["kind"], "cledion.test_set_manifest");
    // cledion-datasets writes the trace test set 1.0.0 until its 1.2.0 lands.
    assert_eq!(manifest["schema_version"], "1.0.0");

    let outbox = audit.ok(&off(&["outbox"]));
    let files = outbox["files"].as_array().unwrap();
    assert_eq!(files.len(), 2, "{outbox}");
    let cases_file = files.iter().find(|f| f["cases"].is_number()).unwrap();
    assert_eq!(cases_file["cases"].as_u64().unwrap(), cases);
    assert_eq!(cases_file["sha256"], frozen["cases_sha256"]);
    assert!(outbox["flagged"].as_array().unwrap().is_empty(), "{outbox}");
    let samples = outbox["samples"].as_array().unwrap();
    assert!(!samples.is_empty() && samples.len() <= 3);
    for s in samples {
        let text = s["input"].as_str().unwrap();
        assert!(!text.contains('@'), "a sample is redacted: {text}");
    }

    #[cfg(unix)]
    for path in every_path(&audit.dir) {
        let want = if path.is_dir() { 0o700 } else { 0o600 };
        assert_eq!(support::mode(&path), want, "{}", path.display());
    }
    assert_files_codes_lowercase(&audit.dir);

    let closed = audit.ok(&off(&["close", "--yes"]));
    assert_eq!(closed["all_verified"], true);
    assert_eq!(closed["left_in_place"], 0);
    assert_eq!(closed["key_source"], "file");
    assert_eq!(closed["resumed"], false);
    assert_eq!(
        entries(&audit.dir),
        ["cards", "deletion-record.json", "testsets"],
        "close leaves the kept folders and the record"
    );
    let record = read_json(&audit.path("deletion-record.json"));
    assert_eq!(record["kind"], "cledion.audit_deletion_record");
    assert!(record["planned"].as_array().unwrap().is_empty());
    let deleted: Vec<(&str, &str)> = record["deleted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["path"].as_str().unwrap(), d["method"].as_str().unwrap()))
        .collect();
    for want in [
        ("store.db", "overwritten_then_removed"),
        ("key", "overwritten_then_removed"),
        ("audit.toml", "removed"),
        ("map/map.html", "removed"),
        (draft_file.as_str(), "removed"),
    ] {
        assert!(deleted.contains(&want), "{want:?} in {deleted:?}");
    }
    for kept in record["kept"].as_array().unwrap() {
        let bytes = std::fs::read(audit.path(kept["path"].as_str().unwrap())).unwrap();
        assert_eq!(kept["bytes"], bytes.len());
        use sha2::Digest as _;
        assert_eq!(kept["sha256"], hex::encode(sha2::Sha256::digest(&bytes)));
    }
    assert_files_codes_lowercase(&audit.dir);
    no_connection(&listener, "the offline front half");
    let closed = audit.refused(&off(&["map"]), 2, "not_an_audit_folder");
    let reason = closed.json["lines"][0].as_str().unwrap();
    assert!(reason.contains("closed"), "{reason}");
}

#[test]
fn the_steps_refuse_what_is_not_ready_yet() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let draft_file = format!("drafts/{}.card.json", docs());
    audit.ok(&off(&["card", "draft", "--process", DOCS, "--template"]));
    audit.refused(
        &off(&["freeze", "--process", DOCS]),
        1,
        "card_not_confirmed",
    );
    let unfilled = audit.path(&draft_file);
    let incomplete = audit.refused(
        &off(&[
            "card",
            "confirm",
            "--process",
            DOCS,
            "--file",
            unfilled.to_str().unwrap(),
        ]),
        1,
        "card_incomplete",
    );
    assert!(
        incomplete.stderr.contains("error_cost"),
        "{}",
        incomplete.stderr
    );

    // The draft is there: only --replace writes it again.
    audit.refused(
        &off(&["card", "draft", "--process", DOCS, "--template"]),
        1,
        "card_exists",
    );
    let again = audit.ok(&off(&[
        "card",
        "draft",
        "--process",
        DOCS,
        "--template",
        "--replace",
    ]));
    assert_eq!(
        again["existing_card"], true,
        "the stored card is written, not a blank"
    );

    let filled = fill_card(&audit, &draft_file, "label");
    audit.ok(&off(&[
        "card",
        "confirm",
        "--process",
        DOCS,
        "--file",
        filled.to_str().unwrap(),
    ]));
    audit.ok(&off(&["freeze", "--process", DOCS]));
    audit.refused(
        &off(&["freeze", "--process", DOCS]),
        1,
        "test_set_unchanged",
    );

    let tickets = format!("drafts/{}.card.json", slug("ticket-fields", TICKETS));
    confirm_card(&audit, TICKETS, &tickets, "json");
    let too_small = audit.refused(
        &off(&["freeze", "--process", TICKETS]),
        1,
        "test_set_too_small",
    );
    assert!(
        too_small.stderr.contains("a test set needs 300"),
        "{}",
        too_small.stderr
    );

    audit.refused(&off(&["money"]), 1, "money_map_missing");
    audit.ok(&off(&["map"]));
    let priced = audit.ok(&off(&["money"]));
    assert_eq!(priced["files"], serde_json::json!(["map/money.json"]));
    audit.refused(&off(&["close"]), 2, "yes_required");
    assert_files_codes_lowercase(&audit.dir);
}

#[test]
fn a_frozen_set_whose_folder_went_missing_is_written_again() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    confirm_card(
        &audit,
        DOCS,
        &format!("drafts/{}.card.json", docs()),
        "label",
    );
    let first = audit.ok(&off(&["freeze", "--process", DOCS]));
    std::fs::remove_dir_all(audit.path(first["folder"].as_str().unwrap())).unwrap();
    let again = audit.ok(&off(&["freeze", "--process", DOCS]));
    assert_eq!(again["written_again"], true);
    assert_eq!(again["version"], first["version"]);
    assert_eq!(again["cases_sha256"], first["cases_sha256"]);

    // The cases intact and the manifest gone: incomplete as well, so written again.
    let folder = audit.path(first["folder"].as_str().unwrap());
    let manifest = std::fs::read(folder.join("manifest.json")).unwrap();
    std::fs::remove_file(folder.join("manifest.json")).unwrap();
    let restored = audit.ok(&off(&["freeze", "--process", DOCS]));
    assert_eq!(restored["written_again"], true);
    assert_eq!(
        std::fs::read(folder.join("manifest.json")).unwrap(),
        manifest
    );
    audit.refused(
        &off(&["freeze", "--process", DOCS]),
        1,
        "test_set_unchanged",
    );
}

#[test]
fn card_draft_with_a_model_is_refused_offline_before_any_call() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = read_audit(tmp.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    proxied(&mut audit, &listener);
    audit
        .env
        .push(("ANTHROPIC_API_KEY".into(), "made-up".into()));
    let base = format!("http://127.0.0.1:{}", port(&listener));
    for provider in [
        vec!["--provider", "anthropic", "--model", "m"],
        vec![
            "--provider",
            "openai-compatible",
            "--model",
            "m",
            "--base-url",
            base.as_str(),
        ],
    ] {
        let args = [&["card", "draft", "--process", DOCS][..], &provider[..]].concat();
        audit.refused(&off(&args), 1, "offline");
    }
    assert!(!audit.path("drafts").exists());
    no_connection(&listener, "card draft --offline");
}

#[test]
fn without_offline_the_same_api_source_is_called() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = Audit::new(&tmp.path().join("audit"));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    init(&audit);
    let host = format!("http://127.0.0.1:{}", port(&listener));
    audit.env.push(("KIT_TEST_PUBLIC".into(), "made-up".into()));
    audit.env.push(("KIT_TEST_SECRET".into(), "made-up".into()));
    audit.append_config(&format!(
        "\n[[source]]\nkind = \"langfuse\"\nhost = \"{host}\"\npublic_key_env = \
         \"KIT_TEST_PUBLIC\"\nsecret_key_env = \"KIT_TEST_SECRET\"\nconsent = true\n"
    ));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopped = stop.clone();
    let accepted = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            match listener.accept() {
                Ok(_) => return true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    // The run is over: a call it made was accepted already, or none came.
                    if stopped.load(std::sync::atomic::Ordering::SeqCst) {
                        return false;
                    }
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(_) => return false,
            }
        }
        false
    });
    let ran = audit.command(&["read"]).output().unwrap();
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let called = accepted.join().unwrap();
    assert_eq!(ran.status.code(), Some(1), "{ran:?}");
    assert!(called, "the source's host was called");
}

#[test]
fn a_second_process_is_refused_while_one_holds_the_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    let held = std::fs::OpenOptions::new()
        .write(true)
        .open(audit.path("audit.lock"))
        .unwrap();
    held.try_lock().unwrap();
    audit.refused(&["map"], 1, "audit_folder_busy");
    drop(held);
    audit.ok(&["map"]);
}

#[test]
fn the_key_can_come_from_the_environment_and_a_shared_key_file_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = Audit::new(&tmp.path().join("audit"));
    audit
        .env
        .push(("CLEDION_AUDIT_KEY".into(), "ab".repeat(32)));
    let made = init(&audit);
    assert_eq!(made["key"], "environment");
    assert!(!audit.path("key").exists());
    audit.ok(&["map"]);
    audit.env[0].1 = "not a key".into();
    audit.refused(&["map"], 2, "key_env_invalid");
    audit.env.clear();
    audit.refused(&["map"], 1, "key_missing");

    let other = Audit::new(&tmp.path().join("second"));
    init(&other);
    std::fs::write(other.path("key"), "not a key").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let key = other.path("key");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        other.refused(&["map"], 1, "key_invalid");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        other.refused(&["map"], 1, "key_permissions");
    }
}

#[test]
fn the_store_keys_variable_is_never_a_source_or_model_key() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    audit.refused(
        &[
            "card",
            "draft",
            "--process",
            DOCS,
            "--provider",
            "anthropic",
            "--model",
            "m",
            "--key-env",
            "CLEDION_AUDIT_KEY",
        ],
        2,
        "key_env_invalid",
    );
    audit.append_config(
        "\n[[source]]\nkind = \"datadog\"\nhost = \"https://h\"\napi_key_env = \
         \"CLEDION_AUDIT_KEY\"\napp_key_env = \"DD_APP\"\nconsent = true\n",
    );
    let ran = audit.refused(&off(&["read"]), 2, "config_invalid");
    assert!(ran.stderr.contains("store key"), "{}", ran.stderr);
}

#[test]
fn a_source_without_consent_is_neither_read_nor_probed() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    audit.append_config(&file_source("otel", "otel").replace("consent = true", "consent = false"));
    audit.refused(&off(&["read"]), 1, "consent_required");
    let probe = audit.ok(&off(&["probe"]));
    assert_eq!(probe["sources"][0]["status"], "refused");
    assert_eq!(probe["sources"][0]["code"], "consent_required");
    assert!(probe["sources"][0]["probe"].is_null());

    let withdrawn = read_audit(&tmp.path().join("withdrawn"));
    let config = std::fs::read_to_string(withdrawn.path("audit.toml")).unwrap();
    let first = config.find("\n[[source]]").unwrap();
    let (head, sources) = config.split_at(first);
    let sources = sources.replacen("\nconsent = true", "\nconsent = false", 1);
    std::fs::write(withdrawn.path("audit.toml"), format!("{head}{sources}")).unwrap();
    withdrawn.refused(&off(&["read"]), 1, "consent_required");
    let probe = withdrawn.ok(&off(&["probe"]));
    assert_eq!(probe["sources"][0]["status"], "refused");
    assert_eq!(probe["sources"][1]["status"], "probed");
}

#[test]
fn path_source_gives_an_audit_toml_the_command_line_reads_for_a_path_holding_an_apostrophe() {
    let tmp = tempfile::tempdir().unwrap();
    let copy = tmp.path().join("the team's checkout");
    std::fs::create_dir_all(&copy).unwrap();
    for entry in std::fs::read_dir(Path::new(support::FIXTURES).join("otel")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), copy.join(entry.file_name())).unwrap();
    }
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    audit.append_config(&path_source(
        "otel",
        &copy,
        Some("an \"otel\" export's copy"),
    ));
    let read = audit.ok(&off(&["read"]));
    assert_eq!(read["sources"].as_array().map(Vec::len), Some(1), "{read}");
}

#[test]
fn a_wrong_call_is_a_usage_error_in_the_envelope() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(tmp.path());
    audit.refused(&["frobnicate"], 2, "usage");
    audit.refused(&["map"], 2, "not_an_audit_folder");
    audit.refused(&["card", "draft", "--process", "p"], 2, "usage");
}

#[test]
fn a_stops_error_message_is_its_reason_as_lines_gives_it() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    // A refusal, a wrong call the command finds, and one the command line itself rejects.
    for ran in [
        audit.refused(&off(&["read"]), 1, "no_sources"),
        Audit::new(&tmp.path().join("none")).refused(&["map"], 2, "not_an_audit_folder"),
        audit.refused(&["map", "--bogus"], 2, "usage"),
    ] {
        let reason = ran.json["lines"][0].as_str().unwrap();
        assert_eq!(ran.json["error"]["message"], reason, "{}", ran.json);
        assert_eq!(ran.json["error"]["exit"], ran.json["exit"], "{}", ran.json);
    }
}

#[test]
fn a_missing_option_is_named_in_error_message() {
    let tmp = tempfile::tempdir().unwrap();
    // The command line is checked before the folder: none is needed.
    let audit = Audit::new(tmp.path());
    for (args, option) in [
        (vec!["card", "draft", "--template"], "--process"),
        (off(&["scan", ".", "--understand"]), "--provider"),
    ] {
        let ran = audit.refused(&args, 2, "usage");
        let message = ran.json["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(option), "{args:?}: {}", ran.json);
        assert!(!message.contains("Usage:"), "{args:?}: {}", ran.json);
        assert_eq!(ran.json["lines"], serde_json::json!([message]), "{args:?}");
    }
}

#[test]
fn a_margin_or_bar_that_is_not_finite_is_a_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    for value in ["NaN", "inf", "-inf"] {
        let margin = format!("--margin={value}");
        let bar = format!("--bar={value}");
        for (m, b) in [
            (margin.as_str(), "--bar=0.9"),
            ("--margin=0.03", bar.as_str()),
        ] {
            let ran = audit.refused(&["verdict", "--process", DOCS, m, b], 2, "usage");
            let reason = ran.json["lines"][0].as_str().unwrap();
            assert!(reason.contains("finite"), "{m} {b}: {reason}");
        }
    }
}

#[test]
fn help_and_the_version_come_in_the_envelope_with_json() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(tmp.path());
    let help = audit.run(&["map", "--help"]);
    assert_eq!(help.exit, 0);
    assert_eq!(help.json["command"], "map");
    let lines = help.json["lines"].as_array().unwrap();
    assert!(lines.iter().any(|l| l.as_str().unwrap().contains("Usage")));
    let version = audit.run(&["--version"]);
    assert_eq!(version.exit, 0);
    assert_eq!(version.result()["version"], env!("CARGO_PKG_VERSION"));
}

/// The tool's own `--help` says what it does: it scans the company's code first, reads its traces
/// when it has any, and maps and reports its AI processes; not that it works from traces alone.
#[test]
fn the_help_says_the_tool_scans_the_code_then_reads_traces_maps_and_reports() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(tmp.path());
    let help = audit.printed(&["--help"]);
    let about = help.lines().next().unwrap_or_default();
    for said in ["scans", "code", "traces", "map", "report"] {
        assert!(about.contains(said), "{said:?} is not in {about:?}");
    }
    assert!(!about.contains("from their traces"), "{about}");
}

#[cfg(unix)]
#[test]
fn an_interrupted_run_ends_130_with_its_envelope_and_leaves_the_folder_usable() {
    use std::process::Stdio;

    let tmp = tempfile::tempdir().unwrap();
    let mut audit = Audit::new(&tmp.path().join("audit"));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    init(&audit);
    let host = format!("http://127.0.0.1:{}", port(&listener));
    audit.env.push(("KIT_TEST_PUBLIC".into(), "made-up".into()));
    audit.env.push(("KIT_TEST_SECRET".into(), "made-up".into()));
    audit.append_config(&format!(
        "\n[[source]]\nkind = \"langfuse\"\nhost = \"{host}\"\npublic_key_env = \
         \"KIT_TEST_PUBLIC\"\nsecret_key_env = \"KIT_TEST_SECRET\"\nconsent = true\n"
    ));
    let (called, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let held = listener.accept();
        let _ = called.send(());
        std::thread::sleep(Duration::from_secs(30));
        drop(held);
    });
    /// Kills and reaps the child on any early way out of the test.
    struct Reaped(Option<std::process::Child>);
    impl Drop for Reaped {
        fn drop(&mut self) {
            if let Some(child) = &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    let mut child = Reaped(Some(
        audit
            .command(&["read"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    heard
        .recv_timeout(Duration::from_secs(30))
        .expect("the source is called and never answers");
    let id = child.0.as_ref().map(std::process::Child::id).unwrap();
    let sent = std::process::Command::new("kill")
        .args(["-INT", &id.to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    let out = child.0.take().unwrap().wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(130));
    let envelope: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(envelope["exit"], 130);
    assert_eq!(envelope["error"]["code"], "interrupted");
    assert_eq!(envelope["command"], "read");
    audit.ok(&["map"]);
}

#[test]
fn init_wants_a_new_or_empty_folder() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("notes.txt"), "the company's own file").unwrap();
    Audit::new(tmp.path()).refused(&["init", "--name", "A"], 1, "folder_not_empty");
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    audit.refused(&["init", "--name", "Again"], 1, "audit_exists");
}

#[cfg(unix)]
#[test]
fn init_refuses_a_folder_that_is_a_link() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("empty");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&target, tmp.path().join("audit")).unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    audit.refused(&["init", "--name", "Fixture audit"], 1, "link_in_folder");
    assert!(entries(&target).is_empty());
    assert_eq!(support::mode(&target), 0o755, "the target's mode is left");
}

#[cfg(unix)]
#[test]
fn a_file_given_or_a_source_read_through_a_linked_folder_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = read_audit(tmp.path());
    let draft = format!("drafts/{}.card.json", docs());
    audit.ok(&off(&["card", "draft", "--process", DOCS, "--template"]));
    let filled = fill_card(&audit, &draft, "label");
    let real = tmp.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::copy(&filled, real.join("card.json")).unwrap();
    std::os::unix::fs::symlink(&real, tmp.path().join("linked")).unwrap();
    let through = tmp.path().join("linked/card.json");
    audit.refused(
        &off(&[
            "card",
            "confirm",
            "--process",
            DOCS,
            "--file",
            through.to_str().unwrap(),
        ]),
        1,
        "link_in_path",
    );

    let linked = tmp.path().join("linked-otel");
    std::os::unix::fs::symlink(Path::new(support::FIXTURES).join("otel"), &linked).unwrap();
    audit.append_config(&path_source("otel", &linked, Some("linked")));
    audit.refused(&off(&["read"]), 1, "link_in_path");
    let probe = audit.ok(&off(&["probe"]));
    let last = probe["sources"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(
        (&last["status"], &last["code"]),
        (&"refused".into(), &"link_in_path".into())
    );
}

#[test]
fn init_finishes_what_a_stopped_init_left() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    let key = std::fs::read(audit.path("key")).unwrap();
    std::fs::remove_file(audit.path("audit.toml")).unwrap();
    let made = init(&audit);
    assert_eq!(made["key"], "file");
    assert_eq!(
        std::fs::read(audit.path("key")).unwrap(),
        key,
        "the key is kept"
    );
    audit.ok(&["map"]);

    let lost = Audit::new(&tmp.path().join("lost"));
    init(&lost);
    std::fs::remove_file(lost.path("audit.toml")).unwrap();
    std::fs::remove_file(lost.path("key")).unwrap();
    lost.refused(&["init", "--name", "Fixture audit"], 1, "store_without_key");
}

/// The files of `dir`, by name, with their bytes.
// Only the Unix symbolic-link test below takes one.
#[cfg(unix)]
fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    entries(dir)
        .into_iter()
        .map(|n| {
            let bytes = std::fs::read(dir.join(&n)).unwrap_or_default();
            (n, bytes)
        })
        .collect()
}

#[cfg(unix)]
#[test]
fn a_linked_temporary_folder_is_refused_before_anything_is_deleted() {
    for name in ["map", "drafts", "settle"] {
        let tmp = tempfile::tempdir().unwrap();
        let audit = Audit::new(&tmp.path().join("audit"));
        init(&audit);
        let outside = tmp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("map.json"), "the company's").unwrap();
        std::fs::write(outside.join("x.card.json"), "the company's").unwrap();
        std::fs::write(outside.join("q.json"), "the company's").unwrap();
        std::os::unix::fs::symlink(&outside, audit.path(name)).unwrap();
        let before = snapshot(&audit.dir);
        audit.refused(&["close", "--yes"], 1, "link_in_folder");
        assert_eq!(
            entries(&outside),
            ["map.json", "q.json", "x.card.json"],
            "{name}"
        );
        assert_eq!(
            snapshot(&audit.dir),
            before,
            "{name}: nothing in the folder changed"
        );
        if name == "map" {
            audit.refused(&["map"], 1, "link_in_folder");
            assert_eq!(entries(&outside).len(), 3);
        }
    }
}

#[cfg(unix)]
#[test]
fn a_linked_key_is_refused_and_never_recorded_as_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let mut audit = Audit::new(&tmp.path().join("audit"));
    audit
        .env
        .push(("CLEDION_AUDIT_KEY".into(), "cd".repeat(32)));
    init(&audit);
    let outside = tmp.path().join("outside-key");
    std::fs::write(&outside, "ef".repeat(32)).unwrap();
    std::os::unix::fs::symlink(&outside, audit.path("key")).unwrap();
    audit.refused(&["close", "--yes"], 1, "link_in_folder");
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "ef".repeat(32));
    assert!(!audit.path("deletion-record.json").exists());
    assert!(!audit.path("deletion-record.partial.json").exists());
    assert!(audit.path("store.db").exists() && audit.path("audit.toml").exists());

    let filed = Audit::new(&tmp.path().join("filed"));
    init(&filed);
    let moved = tmp.path().join("moved-key");
    std::fs::rename(filed.path("key"), &moved).unwrap();
    std::os::unix::fs::symlink(&moved, filed.path("key")).unwrap();
    filed.refused(&["map"], 1, "link_in_folder");
    filed.refused(&["close", "--yes"], 1, "link_in_folder");
    assert!(moved.is_file());
}

/// Replaces `name` in the audit folder by a hard link to a copy of it outside, and returns the
/// copy's path. macOS has no `protected_hardlinks`, so there anyone may plant such a link to a
/// file they can read: the refusal is tested on every platform, macOS and Windows (NTFS hard
/// links, counted by GetFileInformationByHandle) included.
fn hard_link_outside(audit: &Audit, tmp: &Path, name: &str) -> std::path::PathBuf {
    let outside = tmp.join(format!("outside-{name}"));
    std::fs::copy(audit.path(name), &outside).unwrap();
    std::fs::remove_file(audit.path(name)).unwrap();
    std::fs::hard_link(&outside, audit.path(name)).unwrap();
    outside
}

#[test]
fn a_hard_linked_key_or_store_is_refused_before_anything_is_overwritten() {
    for name in ["key", "store.db"] {
        let tmp = tempfile::tempdir().unwrap();
        let audit = Audit::new(&tmp.path().join("audit"));
        init(&audit);
        let outside = hard_link_outside(&audit, tmp.path(), name);
        let before = std::fs::read(&outside).unwrap();
        audit.refused(&["close", "--yes"], 1, "hard_link_in_folder");
        assert_eq!(std::fs::read(&outside).unwrap(), before, "{name}");
        assert!(!audit.path("deletion-record.json").exists(), "{name}");
        assert!(
            !audit.path("deletion-record.partial.json").exists(),
            "{name}: refused while planning"
        );
        assert!(audit.path("store.db").is_file() && audit.path("key").is_file());
    }
}

#[test]
fn a_resumed_close_refuses_a_hard_linked_key_before_overwriting_it() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    let outside = hard_link_outside(&audit, tmp.path(), "key");
    let before = std::fs::read(&outside).unwrap();
    partial_record(
        &audit,
        serde_json::json!([]),
        serde_json::json!([
            {"path": "key", "bytes": 64, "method": "overwritten_then_removed"},
            {"path": "store.db", "bytes": 6, "method": "overwritten_then_removed"}
        ]),
    );
    audit.refused(&["close", "--yes"], 1, "hard_link_in_folder");
    assert_eq!(std::fs::read(&outside).unwrap(), before);
    assert!(audit.path("key").is_file() && audit.path("store.db").is_file());
    assert!(audit.path("deletion-record.partial.json").is_file());
    assert!(!audit.path("deletion-record.json").exists());
}

#[cfg(unix)]
#[test]
fn a_close_that_stops_part_way_is_finished_by_the_next() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    audit.ok(&["map"]);
    let map = audit.path("map");
    std::fs::set_permissions(&map, std::fs::Permissions::from_mode(0o500)).unwrap();
    audit.refused(&["close", "--yes"], 1, "write_failed");
    let partial = read_json(&audit.path("deletion-record.partial.json"));
    let done: Vec<&str> = partial["deleted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["path"].as_str().unwrap())
        .collect();
    assert_eq!(done[..2], ["store.db", "key"], "{partial}");
    assert!(partial["planned"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["path"] == "audit.toml"));
    assert!(
        audit.path("audit.toml").is_file(),
        "the settings stay until the record is written"
    );
    audit.refused(&["map"], 1, "close_unfinished");

    std::fs::set_permissions(&map, std::fs::Permissions::from_mode(0o700)).unwrap();
    let closed = audit.ok(&["close", "--yes"]);
    assert_eq!(closed["resumed"], true);
    assert_eq!(closed["all_verified"], true);
    assert_eq!(entries(&audit.dir), ["deletion-record.json"]);
    let record = read_json(&audit.path("deletion-record.json"));
    let deleted: Vec<(&str, &str)> = record["deleted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["path"].as_str().unwrap(), d["method"].as_str().unwrap()))
        .collect();
    for want in [
        ("store.db", "overwritten_then_removed"),
        ("key", "overwritten_then_removed"),
        ("map/map.json", "removed"),
        ("audit.toml", "removed"),
    ] {
        assert!(deleted.contains(&want), "{want:?} in {deleted:?}");
    }
    assert!(record["finished_at"].is_string());
}

#[cfg(unix)]
#[test]
fn a_resumed_close_refuses_a_folder_replaced_by_a_link() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    audit.ok(&["map"]);
    let map = audit.path("map");
    std::fs::set_permissions(&map, std::fs::Permissions::from_mode(0o500)).unwrap();
    audit.refused(&["close", "--yes"], 1, "write_failed");
    assert!(audit.path("deletion-record.partial.json").is_file());

    std::fs::set_permissions(&map, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_dir_all(&map).unwrap();
    let outside = tmp.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("map.json"), "the company's").unwrap();
    std::fs::write(outside.join("map.html"), "the company's").unwrap();
    std::os::unix::fs::symlink(&outside, &map).unwrap();

    audit.refused(&["close", "--yes"], 1, "link_in_folder");
    assert_eq!(entries(&outside), ["map.html", "map.json"]);
    assert!(audit.path("audit.toml").is_file());
}

#[cfg(unix)]
#[test]
fn a_file_close_cannot_look_at_is_neither_gone_nor_verified() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    audit.ok(&["map"]);
    std::fs::create_dir(audit.path("settle")).unwrap();
    let queue = audit.path("settle/q-first.json");
    std::fs::write(&queue, "{}").unwrap();
    let map = audit.path("map");
    let settle = audit.path("settle");
    let set_mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    set_mode(&map, 0o500);
    if std::fs::write(map.join("probe"), "").is_ok() {
        // Run as root: a mode does not keep it out, so there is nothing to show.
        set_mode(&map, 0o700);
        return;
    }
    audit.refused(&["close", "--yes"], 1, "write_failed");
    set_mode(&map, 0o700);

    set_mode(&settle, 0o000);
    let resumed = audit.run(&["close", "--yes"]);
    set_mode(&settle, 0o700);
    assert_eq!(
        (resumed.exit, resumed.code()),
        (1, "read_failed"),
        "{}",
        resumed.json
    );
    assert!(!audit.path("deletion-record.json").exists());
    assert!(audit.path("deletion-record.partial.json").is_file());
    assert_eq!(std::fs::read_to_string(&queue).unwrap(), "{}");

    let closed = audit.ok(&["close", "--yes"]);
    assert_eq!(closed["all_verified"], true);
    assert!(!queue.exists());
}

/// Close's unfinished record as a stopped run leaves it, with these entries.
fn partial_record(audit: &Audit, deleted: Value, planned: Value) {
    let partial = serde_json::json!({
        "schema_version": "1.0.0",
        "kind": "cledion.audit_deletion_record",
        "audit": "Fixture audit",
        "key_source": "file",
        "started_at": "2026-12-05T23:50:00Z",
        "finished_at": null,
        "deleted": deleted,
        "planned": planned,
        "kept": [],
        "left_in_place": [],
        "all_verified": false,
    });
    std::fs::write(
        audit.path("deletion-record.partial.json"),
        serde_json::to_vec_pretty(&partial).unwrap(),
    )
    .unwrap();
}

/// `planned` after the store and the key, as close plans them.
fn with_the_store_and_key(planned: Value) -> Value {
    let mut all = serde_json::json!([
        {"path": "store.db", "bytes": 6, "method": "overwritten_then_removed"},
        {"path": "key", "bytes": 64, "method": "overwritten_then_removed"}
    ]);
    all.as_array_mut()
        .unwrap()
        .extend(planned.as_array().unwrap().iter().cloned());
    all
}

/// Close's unfinished record as a stopped run leaves it, planning `path` alone.
fn partial_planning(audit: &Audit, path: &str, method: &str) {
    partial_record(
        audit,
        serde_json::json!([]),
        serde_json::json!([{"path": path, "bytes": 6, "method": method}]),
    );
}

#[test]
fn a_resumed_close_refuses_a_planned_path_outside_the_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside.txt");
    let absolute = tmp.path().join("absolute.txt");
    for (name, planned, method) in [
        ("climbs", "../outside.txt".to_string(), "removed"),
        (
            "absolute",
            absolute.to_str().unwrap().to_string(),
            "overwritten_then_removed",
        ),
    ] {
        std::fs::write(&outside, "theirs").unwrap();
        std::fs::write(&absolute, "theirs").unwrap();
        let audit = Audit::new(&tmp.path().join(name));
        init(&audit);
        partial_planning(&audit, &planned, method);
        audit.refused(&["close", "--yes"], 1, "outside_folder");
        for file in [&outside, &absolute] {
            assert_eq!(std::fs::read_to_string(file).unwrap(), "theirs", "{name}");
        }
        assert!(
            audit.path("deletion-record.partial.json").is_file(),
            "{name}"
        );
        assert!(!audit.path("deletion-record.json").exists(), "{name}");
        assert!(
            audit.path("store.db").is_file(),
            "{name}: nothing was deleted"
        );
    }
}

#[test]
fn a_resumed_close_refuses_a_backslash_in_a_planned_path() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    // On Windows `\` parts a path, and the link check, which parts on `/`, would miss a
    // junction at `settle`; on Unix it is one name in the folder.
    std::fs::create_dir(audit.path("settle")).unwrap();
    let file = audit.path("settle\\x.json");
    std::fs::write(&file, "theirs").unwrap();
    partial_planning(&audit, "settle\\x.json", "removed");
    audit.refused(&["close", "--yes"], 1, "outside_folder");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "theirs");
    assert!(audit.path("deletion-record.partial.json").is_file());
    assert!(!audit.path("deletion-record.json").exists());
    assert!(audit.path("store.db").is_file(), "nothing was deleted");
}

#[cfg(unix)]
#[test]
fn a_deleted_file_close_cannot_look_at_in_the_final_check_is_not_verified() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    let settle = audit.path("settle");
    std::fs::create_dir(&settle).unwrap();
    let queue = audit.path("settle/q-first.json");
    std::fs::write(&queue, "{}").unwrap();
    std::fs::write(audit.path("settle/q-second.json"), "{}").unwrap();
    partial_record(
        &audit,
        serde_json::json!([
            {"path": "settle/q-first.json", "bytes": 2, "method": "removed", "verified": false}
        ]),
        with_the_store_and_key(serde_json::json!([
            {"path": "audit.toml", "bytes": 6, "method": "removed"}
        ])),
    );
    let set_mode = |mode: u32| {
        std::fs::set_permissions(&settle, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    set_mode(0o000);
    if std::fs::symlink_metadata(&queue).is_ok() {
        // Run as root: a mode does not keep it out, so there is nothing to show.
        set_mode(0o700);
        return;
    }
    let resumed = audit.run(&["close", "--yes"]);
    set_mode(0o700);
    assert_eq!(
        (resumed.exit, resumed.code()),
        (1, "read_failed"),
        "{}",
        resumed.json
    );
    assert!(!audit.path("deletion-record.json").exists());
    assert!(audit.path("deletion-record.partial.json").is_file());
    assert_eq!(std::fs::read_to_string(&queue).unwrap(), "{}");
}

#[test]
fn a_close_that_cannot_verify_a_deletion_writes_its_record_and_ends_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    std::fs::create_dir(audit.path("settle")).unwrap();
    std::fs::write(audit.path("settle/q-first.json"), "{}").unwrap();
    // A stopped close recorded the queue as deleted, but it is still there.
    partial_record(
        &audit,
        serde_json::json!([
            {"path": "settle/q-first.json", "bytes": 2, "method": "removed", "verified": false}
        ]),
        with_the_store_and_key(serde_json::json!([
            {"path": "audit.toml", "bytes": 6, "method": "removed"}
        ])),
    );
    let ran = audit.refused(&["close", "--yes"], 1, "deletion_not_verified");
    let record = read_json(&audit.path("deletion-record.json"));
    assert_eq!(record["all_verified"], false);
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(reason.contains("deletion-record.json"), "{reason}");
    assert!(!audit.path("deletion-record.partial.json").exists());
    assert!(!audit.path("audit.lock").exists());
}

#[test]
fn a_resumed_close_refuses_a_deleted_path_outside_the_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    partial_record(
        &audit,
        serde_json::json!([
            {"path": "../elsewhere.txt", "bytes": 2, "method": "removed", "verified": false}
        ]),
        serde_json::json!([{"path": "audit.toml", "bytes": 6, "method": "removed"}]),
    );
    audit.refused(&["close", "--yes"], 1, "outside_folder");
    assert!(!audit.path("deletion-record.json").exists());
    assert!(audit.path("audit.toml").is_file(), "nothing was deleted");
}

#[test]
fn a_planted_final_record_does_not_finish_a_close_that_still_has_files_to_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let other = Audit::new(&tmp.path().join("other"));
    init(&other);
    other.ok(&["close", "--yes"]);

    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    partial_planning(&audit, "store.db", "overwritten_then_removed");
    std::fs::copy(
        other.path("deletion-record.json"),
        audit.path("deletion-record.json"),
    )
    .unwrap();
    std::fs::remove_file(audit.path("audit.toml")).unwrap();
    std::fs::write(audit.path("audit.lock"), "").unwrap();
    audit.refused(&["close", "--yes"], 1, "record_invalid");
    assert!(
        audit.path("deletion-record.partial.json").is_file(),
        "the way back is kept"
    );
    assert!(audit.path("store.db").is_file() && audit.path("key").is_file());

    // The same record with no unfinished record beside it: the store it says is gone is there.
    std::fs::remove_file(audit.path("deletion-record.partial.json")).unwrap();
    audit.refused(&["close", "--yes"], 1, "record_invalid");
    assert!(audit.path("store.db").is_file());
}

#[test]
fn a_lock_an_unfinished_record_lists_is_left_to_the_end_and_verified() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    // An earlier close planned the lock among the files it deletes, and stopped after it.
    partial_record(
        &audit,
        serde_json::json!([
            {"path": "store.db", "bytes": 6, "method": "overwritten_then_removed", "verified": false},
            {"path": "key", "bytes": 64, "method": "overwritten_then_removed", "verified": false},
            {"path": "audit.lock", "bytes": 0, "method": "removed", "verified": false}
        ]),
        serde_json::json!([{"path": "audit.toml", "bytes": 6, "method": "removed"}]),
    );
    std::fs::remove_file(audit.path("store.db")).unwrap();
    std::fs::remove_file(audit.path("key")).unwrap();
    let closed = audit.ok(&["close", "--yes"]);
    let record = read_json(&audit.path("deletion-record.json"));
    assert_eq!(closed["all_verified"], true, "{record}");
    assert_eq!(record["all_verified"], true, "{record}");
    assert!(
        record["deleted"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["path"] != "audit.lock" && d["verified"] == true),
        "{record}"
    );
    assert_eq!(entries(&audit.dir), ["deletion-record.json"]);
}

#[test]
fn a_close_whose_final_record_was_not_written_finishes_with_no_lock_left() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    audit.ok(&["map"]);
    audit.ok(&["close", "--yes"]);
    // A folder whose final write failed: audit.toml deleted, the partial record saved with
    // nothing left planned (each deletion verified as it was made), no final record, and no
    // lock. The map's folder is gone, so its entry could not be verified again.
    let mut partial = read_json(&audit.path("deletion-record.json"));
    partial["finished_at"] = Value::Null;
    partial["all_verified"] = Value::Bool(false);
    assert_eq!(partial["planned"].as_array().map(Vec::len), Some(0));
    std::fs::write(
        audit.path("deletion-record.partial.json"),
        serde_json::to_vec_pretty(&partial).unwrap(),
    )
    .unwrap();
    std::fs::remove_file(audit.path("deletion-record.json")).unwrap();
    assert!(!audit.path("audit.lock").exists() && !audit.path("audit.toml").exists());

    let closed = audit.ok(&["close", "--yes"]);
    assert_eq!(closed["resumed"], true);
    assert_eq!(closed["all_verified"], true);
    assert!(!audit.path("audit.lock").exists());
    assert_eq!(entries(&audit.dir), ["deletion-record.json"]);
}

#[test]
fn a_close_that_published_its_record_and_stopped_before_its_cleanup_is_finished() {
    for left in [
        &["deletion-record.partial.json", "audit.lock"][..],
        &["audit.lock"],
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let audit = Audit::new(&tmp.path().join("audit"));
        init(&audit);
        audit.ok(&["map"]);
        let closed = audit.ok(&["close", "--yes"]);
        let published = std::fs::read(audit.path("deletion-record.json")).unwrap();
        // What the run that stopped left beside its published record.
        let mut partial = read_json(&audit.path("deletion-record.json"));
        partial["finished_at"] = Value::Null;
        partial["all_verified"] = Value::Bool(false);
        for d in partial["deleted"].as_array_mut().unwrap() {
            d["verified"] = Value::Bool(false);
        }
        for name in left {
            let bytes = if *name == "audit.lock" {
                Vec::new()
            } else {
                serde_json::to_vec_pretty(&partial).unwrap()
            };
            std::fs::write(audit.path(name), bytes).unwrap();
        }

        let again = audit.ok(&["close", "--yes"]);
        assert_eq!(again["record_sha256"], closed["record_sha256"], "{left:?}");
        assert_eq!(again["resumed"], true);
        assert_eq!(
            std::fs::read(audit.path("deletion-record.json")).unwrap(),
            published,
            "{left:?}: the published record is unchanged"
        );
        assert_eq!(entries(&audit.dir), ["deletion-record.json"], "{left:?}");
    }
}

/// The published record of a close that stopped before its cleanup, with what it left: the
/// unfinished record with nothing planned, and the lock.
fn stopped_after_publishing(audit: &Audit) {
    let mut partial = read_json(&audit.path("deletion-record.json"));
    partial["finished_at"] = Value::Null;
    std::fs::write(
        audit.path("deletion-record.partial.json"),
        serde_json::to_vec_pretty(&partial).unwrap(),
    )
    .unwrap();
    std::fs::write(audit.path("audit.lock"), "").unwrap();
}

#[test]
fn a_planted_final_record_that_names_no_deletion_does_not_finish_close() {
    let tmp = tempfile::tempdir().unwrap();
    let other = Audit::new(&tmp.path().join("other"));
    init(&other);
    other.ok(&["close", "--yes"]);
    let mut planted = read_json(&other.path("deletion-record.json"));
    planted["deleted"] = serde_json::json!([]);
    planted["all_verified"] = serde_json::json!(true);

    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    std::fs::write(audit.path("deletion-record.json"), planted.to_string()).unwrap();
    std::fs::remove_file(audit.path("audit.toml")).unwrap();
    std::fs::write(audit.path("audit.lock"), "").unwrap();
    audit.refused(&["close", "--yes"], 1, "record_invalid");
    assert!(audit.path("store.db").is_file() && audit.path("key").is_file());
    assert!(audit.path("audit.lock").exists(), "nothing is cleaned up");
}

#[test]
fn a_close_stopped_after_publishing_an_unverified_record_is_finished_and_stays_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    std::fs::create_dir(audit.path("settle")).unwrap();
    std::fs::write(audit.path("settle/q-first.json"), "{}").unwrap();
    // A stopped close had deleted the store and the key, and recorded the queue as deleted
    // while it is still there.
    std::fs::remove_file(audit.path("store.db")).unwrap();
    std::fs::remove_file(audit.path("key")).unwrap();
    partial_record(
        &audit,
        serde_json::json!([
            {"path": "store.db", "bytes": 6, "method": "overwritten_then_removed", "verified": false},
            {"path": "key", "bytes": 64, "method": "overwritten_then_removed", "verified": false},
            {"path": "settle/q-first.json", "bytes": 2, "method": "removed", "verified": false}
        ]),
        serde_json::json!([{"path": "audit.toml", "bytes": 6, "method": "removed"}]),
    );
    audit.refused(&["close", "--yes"], 1, "deletion_not_verified");
    let published = std::fs::read(audit.path("deletion-record.json")).unwrap();

    stopped_after_publishing(&audit);
    let ran = audit.refused(&["close", "--yes"], 1, "deletion_not_verified");
    assert!(ran.json["lines"][0]
        .as_str()
        .unwrap()
        .contains("deletion-record.json"));
    assert_eq!(
        std::fs::read(audit.path("deletion-record.json")).unwrap(),
        published
    );
    assert_eq!(entries(&audit.dir), ["deletion-record.json", "settle"]);
}

#[test]
fn a_final_record_that_says_verified_for_a_file_still_there_does_not_finish_close() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    audit.ok(&["map"]);
    audit.ok(&["close", "--yes"]);
    // The map close deleted, and verified, is back, and so is what a stop leaves.
    std::fs::create_dir(audit.path("map")).unwrap();
    std::fs::write(audit.path("map/map.json"), "{}").unwrap();
    stopped_after_publishing(&audit);
    audit.refused(&["close", "--yes"], 1, "record_invalid");
    assert!(audit.path("deletion-record.partial.json").is_file());
    assert!(audit.path("map/map.json").is_file());
}

#[test]
fn close_wipes_the_key_copy_or_second_name_a_stopped_write_left() {
    for linked in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let audit = Audit::new(&tmp.path().join("audit"));
        init(&audit);
        let leftover = audit.path(".key.01JF3QW5Z8K2M4N6P8R0T2V4X6.tmp");
        if linked {
            std::fs::hard_link(audit.path("key"), &leftover).unwrap();
        } else {
            std::fs::copy(audit.path("key"), &leftover).unwrap();
        }
        let closed = audit.ok(&["close", "--yes"]);
        assert_eq!(closed["all_verified"], true, "linked {linked}");
        assert_eq!(
            entries(&audit.dir),
            ["deletion-record.json"],
            "linked {linked}"
        );
        let record = read_json(&audit.path("deletion-record.json"));
        let deleted: Vec<(&str, &str)> = record["deleted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| (d["path"].as_str().unwrap(), d["method"].as_str().unwrap()))
            .collect();
        let method = if linked {
            "removed"
        } else {
            "overwritten_then_removed"
        };
        assert!(
            deleted.contains(&(".key.01JF3QW5Z8K2M4N6P8R0T2V4X6.tmp", method)),
            "{deleted:?}"
        );
        assert!(deleted.contains(&("key", "overwritten_then_removed")));
    }
}

/// A `close` that cannot write its deletion record refuses with `write_failed`; its
/// `error.details` give the system's error, a number and a kind (codes, never a path), and its
/// reason says that running `close --yes` again is safe. Run again once the folder can be
/// written, it finishes.
#[cfg(unix)]
#[test]
fn a_close_that_cannot_write_its_record_gives_the_error_and_says_a_second_close_is_safe() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    let set_mode = |mode: u32| {
        std::fs::set_permissions(&audit.dir, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    // The folder takes no new file: the lock file is there already, the record cannot be made.
    set_mode(0o500);
    if std::fs::write(audit.path("probe"), "").is_ok() {
        // Run as root: a mode does not keep it out, so there is nothing to show.
        set_mode(0o700);
        return;
    }
    let ran = audit.refused(&["close", "--yes"], 1, "write_failed");
    set_mode(0o700);
    let error = &ran.json["error"];
    assert_eq!(
        error["details"],
        serde_json::json!({"os_error": 13, "kind": "permission_denied"}),
        "{}",
        ran.json
    );
    let reason = error["message"].as_str().unwrap();
    assert!(reason.contains("the deletion record"), "{reason}");
    assert!(reason.contains("close --yes again is safe"), "{reason}");
    assert!(
        !reason.contains(&tmp.path().display().to_string()),
        "{reason}"
    );

    let closed = audit.ok(&["close", "--yes"]);
    assert_eq!(closed["all_verified"], true);
}

#[test]
fn close_leaves_names_like_its_temporary_ones_that_it_did_not_make() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    let theirs = [
        (".key.backup.tmp", "the person's backup"),
        (".store.db.notes.tmp", "the person's notes"),
    ];
    for (name, bytes) in theirs {
        std::fs::write(audit.path(name), bytes).unwrap();
    }
    let ours = ".key.01JF3QW5Z8K2M4N6P8R0T2V4X6.tmp";
    std::fs::copy(audit.path("key"), audit.path(ours)).unwrap();
    let closed = audit.ok(&["close", "--yes"]);
    assert_eq!(closed["all_verified"], true);
    for (name, bytes) in theirs {
        assert_eq!(std::fs::read_to_string(audit.path(name)).unwrap(), bytes);
    }
    assert!(
        !audit.path(ours).exists(),
        "a stopped write's copy of the key is wiped"
    );
    let record = read_json(&audit.path("deletion-record.json"));
    let left: Vec<&str> = record["left_in_place"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["path"].as_str().unwrap())
        .collect();
    assert_eq!(left, [".key.backup.tmp", ".store.db.notes.tmp"], "{record}");
    assert!(record["deleted"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["path"] == ours && d["method"] == "overwritten_then_removed"));
}

#[test]
fn a_close_with_the_store_already_gone_finishes_after_stopping_before_its_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    std::fs::remove_file(audit.path("store.db")).unwrap();
    let closed = audit.ok(&["close", "--yes"]);
    let published = std::fs::read(audit.path("deletion-record.json")).unwrap();

    stopped_after_publishing(&audit);
    let again = audit.ok(&["close", "--yes"]);
    assert_eq!(again["record_sha256"], closed["record_sha256"]);
    assert_eq!(again["resumed"], true);
    assert_eq!(
        std::fs::read(audit.path("deletion-record.json")).unwrap(),
        published
    );
    assert_eq!(entries(&audit.dir), ["deletion-record.json"]);
    let record = read_json(&audit.path("deletion-record.json"));
    let store = record["deleted"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["path"] == "store.db")
        .cloned()
        .unwrap_or_default();
    assert_eq!(store["method"], "already_gone", "{record}");
    assert_eq!(store["verified"], true, "{record}");
}

#[test]
fn a_planted_unfinished_record_that_names_nothing_deletes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    let key = std::fs::read(audit.path("key")).unwrap();
    let store = std::fs::read(audit.path("store.db")).unwrap();
    partial_record(&audit, serde_json::json!([]), serde_json::json!([]));
    audit.refused(&["close", "--yes"], 1, "record_invalid");
    assert_eq!(std::fs::read(audit.path("key")).unwrap(), key);
    assert_eq!(std::fs::read(audit.path("store.db")).unwrap(), store);
    assert!(audit.path("deletion-record.partial.json").is_file());
    assert!(!audit.path("deletion-record.json").exists());
}

#[test]
fn a_planted_unfinished_record_that_leaves_out_the_store_publishes_no_record() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(&tmp.path().join("audit"));
    init(&audit);
    partial_record(
        &audit,
        serde_json::json!([]),
        serde_json::json!([
            {"path": "key", "bytes": 64, "method": "overwritten_then_removed"},
            {"path": "audit.toml", "bytes": 6, "method": "removed"}
        ]),
    );
    audit.refused(&["close", "--yes"], 1, "record_invalid");
    assert!(!audit.path("deletion-record.json").exists());
    assert!(audit.path("store.db").is_file());
    assert!(
        audit.path("key").is_file() && audit.path("audit.toml").is_file(),
        "nothing is deleted"
    );
    assert!(audit.path("deletion-record.partial.json").is_file());
}

#[test]
fn a_failed_command_whose_stderr_has_no_reader_still_ends() {
    use std::process::Stdio;

    let tmp = tempfile::tempdir().unwrap();
    let audit = Audit::new(tmp.path());
    // close without --yes fails at once; its reason goes to a stderr no one reads.
    let mut child = audit
        .command(&["close"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stderr.take());
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if started.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let status = status.expect("the process ends instead of hanging");
    assert!(
        matches!(status.code(), Some(2 | 4)),
        "an exit code: {status:?}"
    );
}

#[cfg(unix)]
#[test]
fn init_refuses_a_linked_folder_named_with_a_trailing_slash() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("empty");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&target, tmp.path().join("audit")).unwrap();
    for spelled in ["audit/", "audit/."] {
        let given = format!("{}/{spelled}", tmp.path().display());
        let audit = Audit::new(Path::new(&given));
        audit.refused(&["init", "--name", "Fixture audit"], 1, "link_in_folder");
        assert!(entries(&target).is_empty(), "{spelled}");
        assert_eq!(
            support::mode(&target),
            0o755,
            "{spelled}: the target's mode is left"
        );
    }
}

#[cfg(unix)]
#[test]
fn init_refuses_a_folder_under_a_linked_parent() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("real");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&target, tmp.path().join("linked")).unwrap();
    let audit = Audit::new(&tmp.path().join("linked").join("audit"));
    audit.refused(&["init", "--name", "Fixture audit"], 1, "link_in_path");
    assert!(entries(&target).is_empty(), "nothing is made at the target");
    assert_eq!(support::mode(&target), 0o755, "the target's mode is left");
}
