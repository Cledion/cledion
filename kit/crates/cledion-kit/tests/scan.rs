//! `scan`: the planted repository through the built tool. A fake key planted at run time is
//! found by place and never written; a model key given in the environment never lands in a byte
//! the run wrote or printed; `--git` clones with no hook and `close` removes the clone.

mod support;

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use support::{every_path, Audit};

const PLANTED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/scan/planted");

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let kind = e.file_type().unwrap();
        let dest = to.join(e.file_name());
        if kind.is_dir() {
            copy_tree(&e.path(), &dest);
        } else if kind.is_file() {
            std::fs::copy(e.path(), &dest).unwrap();
        }
    }
}

/// A fake key, built at run time so no key-shaped text is committed.
fn fake_key(seed: &str) -> String {
    format!("sk-{seed}{}", ["Kp", "3v", "Qy", "7n"].concat().repeat(6))
}

/// The planted repository in `tmp/repo`, with a `.env` file and a hard-coded fake key.
fn repo(tmp: &Path, key: &str) -> PathBuf {
    let root = tmp.join("repo");
    copy_tree(Path::new(PLANTED), &root);
    std::fs::write(root.join(".env"), format!("OPENAI_API_KEY={key}\n")).unwrap();
    std::fs::write(
        root.join("app/keyed.py"),
        format!(
            "from openai import OpenAI\n\nclient = OpenAI(api_key=\"{key}\")\n\n\ndef keyed(text):\n    return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{{\"role\": \"user\", \"content\": text}}])\n"
        ),
    )
    .unwrap();
    root
}

fn new_audit(tmp: &Path) -> Audit {
    let audit = Audit::new(&tmp.join("audit"));
    audit.ok(&["init", "--name", "Scan audit", "--privacy", "standard"]);
    audit
}

/// The scan file, opened with the audit's key.
fn opened(audit: &Audit, name: &str) -> Value {
    let key = std::fs::read_to_string(audit.path("key")).unwrap();
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(key.trim(), &mut bytes).unwrap();
    let master = cledion_crypto::MasterKey::from_bytes(bytes);
    let sealed = std::fs::read(audit.path(&format!("scan/{name}.json.sealed"))).unwrap();
    assert!(!sealed.starts_with(b"{"), "the scan file is sealed");
    let plain = master.open("audit-scan", &sealed).unwrap();
    serde_json::from_slice(&plain).unwrap()
}

/// Every file under `dir` that holds `needle`, links never followed.
fn holding(dir: &Path, needle: &str) -> Vec<PathBuf> {
    every_path(dir)
        .into_iter()
        .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()))
        .filter(|p| {
            let bytes = std::fs::read(p).unwrap();
            bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
        })
        .collect()
}

#[test]
fn a_planted_key_is_reported_by_place_and_written_nowhere() {
    let tmp = tempfile::tempdir().unwrap();
    let key = fake_key("plantedfile");
    let root = repo(tmp.path(), &key);
    let audit = new_audit(tmp.path());
    let root_arg = root.to_str().unwrap();

    let mut cmd = audit.command(&["scan", root_arg]);
    let out = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{stdout}\n{stderr}");
    let printed = audit.printed(&["scan", root_arg]);
    for text in [&stdout, &stderr, &printed] {
        assert!(!text.contains(&key), "the key was printed");
    }
    assert!(printed.contains("app/keyed.py:3 (api_key)"), "{printed}");

    let file = opened(&audit, "repo");
    assert_eq!(file["kind"], "cledion.audit_scan");
    let places = file["key_places"].as_array().unwrap();
    assert!(places.contains(&json!({"path": "app/keyed.py", "line": 3, "kind": "api_key"})));
    assert!(file.to_string().find(&key).is_none());
    assert_eq!(file["counts"]["left_out_files"]["env_file"], 1);
    assert!(
        holding(&audit.dir, &key).is_empty(),
        "the key is in the audit folder"
    );
    assert!(holding(&audit.dir, &key[3..24]).is_empty());
}

#[test]
fn offline_refuses_what_calls_out_and_understand_needs_a_yes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &fake_key("offline"));
    let audit = new_audit(tmp.path());
    let root_arg = root.to_str().unwrap();
    audit.refused(
        &[
            "scan",
            root_arg,
            "--understand",
            "--provider",
            "ollama",
            "--offline",
        ],
        1,
        "offline",
    );
    audit.refused(
        &[
            "scan",
            "--git",
            "https://git.example.test/a.git",
            "--offline",
        ],
        1,
        "offline",
    );
    audit.refused(
        &["scan", "--git", "https://user:pw@git.example.test/a.git"],
        2,
        "git_url_invalid",
    );
    // No address is reached: the refusal comes before any call.
    let ran = audit.refused(
        &[
            "scan",
            root_arg,
            "--understand",
            "--provider",
            "openai-compatible",
            "--base-url",
            "http://127.0.0.1:9",
            "--model",
            "local",
        ],
        2,
        "yes_required",
    );
    let line = ran.json["lines"][0].as_str().unwrap();
    assert!(line.contains("processes for local to read"), "{line}");
    assert!(!audit.path("scan").exists());
}

fn reading() -> Value {
    json!({
        "purpose": "Sorts a planted message.",
        "task": "classify",
        "inputs": ["user_text"],
        "feeds": ["code_branch"],
        "wrong_answer_cost": "low",
        "wrong_answer_why": "A wrong label is fixed by hand.",
        "problems": [],
        "confidence": "medium"
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_model_key_from_the_environment_lands_in_no_byte_the_run_wrote() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let reply = json!({
        "id": "chatcmpl-1", "object": "chat.completion", "model": "local",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": reading().to_string(), "refusal": null}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 900, "completion_tokens": 120, "total_tokens": 1020}
    });
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(reply))
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let file_key = fake_key("inthecode");
    let root = repo(tmp.path(), &file_key);
    let mut audit = new_audit(tmp.path());
    let model_key = fake_key("modelkey");
    audit
        .env
        .push(("SCAN_TEST_MODEL_KEY".into(), model_key.clone()));
    let args: Vec<String> = [
        "scan",
        root.to_str().unwrap(),
        "--understand",
        "--provider",
        "openai-compatible",
        "--base-url",
        &server.uri(),
        "--model",
        "local",
        "--key-env",
        "SCAN_TEST_MODEL_KEY",
        "--yes",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let out = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = audit.command(&refs).output().unwrap();
        (audit, out)
    })
    .await
    .unwrap();
    let (audit, out) = out;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{stdout}\n{stderr}");

    let received = server.received_requests().await.unwrap();
    assert!(!received.is_empty());
    for r in &received {
        let body = String::from_utf8_lossy(&r.body);
        assert!(
            !body.contains(&file_key),
            "a key in the code reached the model"
        );
        assert!(!body.contains("OPENAI_API_KEY="), ".env reached the model");
    }
    for needle in [&model_key, &file_key] {
        assert!(!stdout.contains(needle.as_str()) && !stderr.contains(needle.as_str()));
        assert!(
            holding(&audit.dir, needle).is_empty(),
            "a key is in the audit folder"
        );
    }
    let file = opened(&audit, "repo");
    assert_eq!(file["understanding"]["provider"], "open_ai_compatible");
    assert_eq!(file["understanding"]["processes_read"], received.len());
    assert!(file["processes"]
        .as_array()
        .unwrap()
        .iter()
        .all(|p| p["read_status"] == "read"));
}

#[cfg(unix)]
fn git(dir: &Path, args: &[&str], env: &[(&str, &Path)]) {
    let mut cmd = std::process::Command::new("git");
    cmd.args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let status = cmd.status().unwrap();
    assert!(status.success(), "git {args:?}");
}

/// A bare repository the test makes from the planted app, `change` applied to its work tree
/// first, and a git configuration of the user's own whose post-checkout hook and `marker` filter
/// driver would each write a marker file. The configuration, the `file://` address, and the two
/// markers (hook, filter).
#[cfg(unix)]
struct Bare {
    config: PathBuf,
    url: String,
    hook_ran: PathBuf,
    filter_ran: PathBuf,
}

#[cfg(unix)]
fn bare_repo(tmp: &Path, change: impl Fn(&Path)) -> Bare {
    use std::os::unix::fs::PermissionsExt as _;

    let hooks = tmp.join("hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    let hook_ran = tmp.join("hook-ran");
    let filter_ran = tmp.join("filter-ran");
    let hook = hooks.join("post-checkout");
    std::fs::write(
        &hook,
        format!("#!/bin/sh\ntouch '{}'\n", hook_ran.display()),
    )
    .unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    let config = tmp.join("gitconfig");
    std::fs::write(
        &config,
        format!(
            "[core]\n\thooksPath = {}\n[user]\n\tname = Planted\n\temail = planted@example.test\n[init]\n\tdefaultBranch = main\n[filter \"marker\"]\n\tsmudge = sh -c 'touch {} && cat'\n\tclean = cat\n",
            hooks.display(),
            filter_ran.display()
        ),
    )
    .unwrap();
    let env = [("GIT_CONFIG_GLOBAL", config.as_path())];

    let work = tmp.join("work");
    copy_tree(Path::new(PLANTED), &work);
    change(&work);
    git(&work, &["init", "-q"], &env);
    git(&work, &["add", "-A"], &env);
    git(&work, &["commit", "-q", "-m", "planted"], &env);
    let bare = tmp.join("planted.git");
    git(
        tmp,
        &[
            "clone",
            "-q",
            "--bare",
            work.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
        &env,
    );
    std::fs::remove_file(&hook_ran).ok();
    std::fs::remove_file(&filter_ran).ok();
    Bare {
        config,
        url: format!("file://{}", bare.display()),
        hook_ran,
        filter_ran,
    }
}

#[cfg(unix)]
fn git_audit(tmp: &Path, bare: &Bare) -> Audit {
    let mut audit = new_audit(tmp);
    audit.env.push((
        "GIT_CONFIG_GLOBAL".into(),
        bare.config.display().to_string(),
    ));
    audit
}

#[cfg(unix)]
#[test]
fn git_clones_into_repos_with_no_hook_and_close_removes_the_clone() {
    let tmp = tempfile::tempdir().unwrap();
    // A link pointing outside the repository, committed.
    let bare = bare_repo(tmp.path(), |work| {
        std::os::unix::fs::symlink("/etc", work.join("app/etc-link")).unwrap();
    });
    let marker = &bare.hook_ran;
    let audit = git_audit(tmp.path(), &bare);
    let url = bare.url.clone();
    let result = audit.ok(&["scan", "--git", &url]);
    assert_eq!(result["repository"], "planted");
    assert!(result["commit"].as_str().is_some_and(|c| c.len() == 40));
    assert!(!marker.exists(), "a hook ran during the clone");
    assert!(audit.path("repos/planted/app/llm.py").is_file());
    assert!(audit.path("scan/planted.json.sealed").is_file());
    assert_eq!(result["counts"]["left_out_files"]["link"], 1);

    let closed = audit.ok(&["close", "--yes"]);
    assert_eq!(closed["all_verified"], true);
    assert!(!audit.path("repos").exists(), "close left the clone");
    assert!(!audit.path("scan").exists(), "close left the scan");
    assert!(Path::new("/etc").is_dir(), "close followed a link");
    let record: Value =
        serde_json::from_slice(&std::fs::read(audit.path("deletion-record.json")).unwrap())
            .unwrap();
    let deleted: Vec<&str> = record["deleted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["path"].as_str().unwrap())
        .collect();
    assert!(deleted.contains(&"repos/planted"), "{deleted:?}");
    assert!(deleted.contains(&"scan/planted.json.sealed"), "{deleted:?}");
    assert!(
        record["deleted"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["verified"] == true),
        "{record}"
    );
}

#[cfg(unix)]
#[test]
fn a_second_git_scan_replaces_the_first_clone_and_leaves_the_outside_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = bare_repo(tmp.path(), |_| {});
    let audit = git_audit(tmp.path(), &bare);
    audit.ok(&["scan", "--git", &bare.url]);

    // The first clone, changed: a file of its own and a link to a folder outside.
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), "kept").unwrap();
    std::fs::write(audit.path("repos/planted/left-behind.txt"), "old").unwrap();
    std::os::unix::fs::symlink(&outside, audit.path("repos/planted/out")).unwrap();

    let again = audit.ok(&["scan", "--git", &bare.url]);
    assert_eq!(again["repository"], "planted");
    assert!(audit.path("repos/planted/app/llm.py").is_file());
    assert!(!audit.path("repos/planted/left-behind.txt").exists());
    assert!(std::fs::symlink_metadata(audit.path("repos/planted/out")).is_err());
    assert_eq!(
        std::fs::read_to_string(outside.join("keep.txt")).unwrap(),
        "kept"
    );
}

#[cfg(unix)]
#[test]
fn the_clone_runs_no_filter_driver() {
    let tmp = tempfile::tempdir().unwrap();
    let bare = bare_repo(tmp.path(), |work| {
        std::fs::write(work.join(".gitattributes"), "*.py filter=marker\n").unwrap();
    });
    // The driver is real: a plain clone runs it.
    let plain = tmp.path().join("plain");
    git(
        tmp.path(),
        &["clone", "-q", &bare.url, plain.to_str().unwrap()],
        &[("GIT_CONFIG_GLOBAL", bare.config.as_path())],
    );
    assert!(
        bare.filter_ran.exists(),
        "the planted filter driver is not run by git"
    );
    std::fs::remove_file(&bare.filter_ran).unwrap();
    std::fs::remove_file(&bare.hook_ran).ok();
    let audit = git_audit(tmp.path(), &bare);
    audit.ok(&["scan", "--git", &bare.url]);
    assert!(!bare.filter_ran.exists(), "a filter driver ran");
    assert!(!bare.hook_ran.exists(), "a hook ran");
    assert_eq!(
        std::fs::read(audit.path("repos/planted/app/llm.py")).unwrap(),
        std::fs::read(Path::new(PLANTED).join("app/llm.py")).unwrap()
    );
}

/// A file outside the repository, reached through a linked folder the code names.
#[cfg(unix)]
const OUTSIDE_MARKER: &str = "OUTSIDE-THE-REPOSITORY-MARKER";

#[cfg(unix)]
const LINKED_PROMPT: &str = "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef triage(text):\n    system = open(\"prompts/notes.txt\").read()\n    return client.chat.completions.create(\n        model=\"gpt-5.6-luna\",\n        messages=[{\"role\": \"system\", \"content\": system}, {\"role\": \"user\", \"content\": text}],\n    )\n";

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_linked_folder_in_a_clone_sends_nothing_from_outside_to_the_model() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let reply = json!({
        "id": "chatcmpl-1", "object": "chat.completion", "model": "local",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": reading().to_string(), "refusal": null}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 900, "completion_tokens": 120, "total_tokens": 1020}
    });
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(reply))
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("notes.txt"), OUTSIDE_MARKER).unwrap();
    let bare = bare_repo(tmp.path(), |work| {
        std::fs::write(work.join("app/linked.py"), LINKED_PROMPT).unwrap();
        std::os::unix::fs::symlink(&outside, work.join("app/prompts")).unwrap();
    });
    let audit = git_audit(tmp.path(), &bare);
    let args: Vec<String> = [
        "scan",
        "--git",
        &bare.url,
        "--understand",
        "--provider",
        "openai-compatible",
        "--base-url",
        &server.uri(),
        "--model",
        "local",
        "--yes",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let (audit, out) = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = audit.command(&refs).output().unwrap();
        (audit, out)
    })
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{stdout}\n{stderr}");

    let received = server.received_requests().await.unwrap();
    assert!(!received.is_empty());
    for r in &received {
        let body = String::from_utf8_lossy(&r.body);
        assert!(
            !body.contains(OUTSIDE_MARKER),
            "a file outside the repository reached the model"
        );
    }
    assert!(!stdout.contains(OUTSIDE_MARKER) && !stderr.contains(OUTSIDE_MARKER));
    assert!(
        holding(&audit.dir, OUTSIDE_MARKER).is_empty(),
        "the marker is in the audit folder"
    );
    let file = opened(&audit, "planted");
    let linked = file["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["key"] == "code:app/linked.py::triage")
        .unwrap();
    assert!(
        linked["slice_cut"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "prompt file: app/prompts/notes.txt skipped (link)"),
        "{linked}"
    );
}

#[test]
fn a_git_address_with_user_information_is_refused_and_written_nowhere() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = new_audit(tmp.path());
    for (url, secret) in [
        ("https://planted-user@127.0.0.1:9/a.git", "planted-user"),
        (
            "https://planted-user:planted-secret-9f3@127.0.0.1:9/a.git",
            "planted-secret-9f3",
        ),
        (
            "https://planted-token-77ab@127.0.0.1:9/a.git",
            "planted-token-77ab",
        ),
    ] {
        let ran = audit.refused(&["scan", "--git", url], 2, "git_url_invalid");
        let reason = ran.json["lines"][0].as_str().unwrap_or("");
        assert!(reason.contains("credential helper"), "{reason}");
        assert!(!ran.json.to_string().contains(secret), "{}", ran.json);
        assert!(!ran.stderr.contains(secret));
        assert!(!audit.path("repos").exists(), "a clone was started");
        assert!(holding(&audit.dir, secret).is_empty());
    }
}

/// A function that opens a data file: the plan names it, with its size, before any yes.
#[test]
fn the_plan_names_every_file_each_process_sends() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("reader");
    std::fs::create_dir_all(root.join("app/data")).unwrap();
    std::fs::write(
        root.join("app/reader.py"),
        "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef answer(question):\n    notes = open(\"data/customers.txt\").read()\n    return client.chat.completions.create(\n        model=\"gpt-5.6-luna\",\n        messages=[{\"role\": \"user\", \"content\": notes + question}],\n    )\n",
    )
    .unwrap();
    let data = "Planted customer notes, synthetic.\n";
    std::fs::write(root.join("app/data/customers.txt"), data).unwrap();
    let audit = new_audit(tmp.path());
    let ran = audit.refused(
        &[
            "scan",
            root.to_str().unwrap(),
            "--understand",
            "--provider",
            "openai-compatible",
            "--base-url",
            "http://127.0.0.1:9",
            "--model",
            "local",
        ],
        2,
        "yes_required",
    );
    let plan = ran.json["lines"][0].as_str().unwrap();
    assert!(
        plan.contains(&format!("app/data/customers.txt ({} bytes)", data.len())),
        "{plan}"
    );
    assert!(
        plan.contains("code:app/reader.py::answer sends: app/reader.py ("),
        "{plan}"
    );
}

/// A helper hands back the OpenAI SDK's function: no call the scan can follow, and one lead (line 1).
/// The call behind the helper starts on line 10.
const HIDDEN: &str = "import openai\n\n\ndef _pick():\n    return openai.chat.completions.create\n\n\nasync def ask(text):\n    call = _pick()\n    return await call(model=\"gpt-4o-mini\", messages=[])\n";

fn hidden_repo(tmp: &Path) -> PathBuf {
    let root = tmp.join("hidden");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(root.join("app/hidden.py"), HIDDEN).unwrap();
    root
}

/// An additions file outside the repository and the audit folder.
fn additions(tmp: &Path, text: &str) -> PathBuf {
    let path = tmp.join("additions.json");
    std::fs::write(&path, text).unwrap();
    path
}

const ADDITION: &str = r#"{"path": "app/hidden.py", "line": 10, "text": "return await call(model=\"gpt-4o-mini\", messages=[])", "call": "call", "library": "openai", "method": "chat.completions.create", "explains": ["app/hidden.py:1"]}"#;

#[test]
fn a_malformed_additions_file_refuses_the_run() {
    let tmp = tempfile::tempdir().unwrap();
    let root = hidden_repo(tmp.path());
    let audit = new_audit(tmp.path());
    let entry = ADDITION.replace('}', r#", "note": "an unknown field"}"#);
    let add = additions(tmp.path(), &format!(r#"{{"calls": [{entry}]}}"#));
    let ran = audit.refused(
        &[
            "scan",
            root.to_str().unwrap(),
            "--offline",
            "--add",
            add.to_str().unwrap(),
        ],
        1,
        "additions_invalid",
    );
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(reason.contains("additions file"), "{reason}");
    assert!(!reason.contains("an unknown field"), "{reason}");
    assert!(!audit.path("scan").exists());
}

/// An entry without `text`, the line it points at.
const WITHOUT_TEXT: &str = r#"{"path": "app/hidden.py", "line": 10, "call": "call", "library": "openai", "method": "chat.completions.create", "explains": ["app/hidden.py:1"]}"#;

#[test]
fn an_entry_without_the_text_of_its_line_refuses_the_run() {
    let tmp = tempfile::tempdir().unwrap();
    let root = hidden_repo(tmp.path());
    let audit = new_audit(tmp.path());
    let add = additions(tmp.path(), &format!(r#"{{"calls": [{WITHOUT_TEXT}]}}"#));
    let ran = audit.refused(
        &[
            "scan",
            root.to_str().unwrap(),
            "--offline",
            "--add",
            add.to_str().unwrap(),
        ],
        1,
        "additions_invalid",
    );
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(reason.contains("path, line, text, call"), "{reason}");
    assert!(!audit.path("scan").exists());
}

#[test]
fn an_addition_puts_a_call_found_by_reading_in_the_sealed_file() {
    let tmp = tempfile::tempdir().unwrap();
    let root = hidden_repo(tmp.path());
    let audit = new_audit(tmp.path());
    let add = additions(tmp.path(), &format!(r#"{{"calls": [{ADDITION}]}}"#));
    let result = audit.ok(&[
        "scan",
        root.to_str().unwrap(),
        "--offline",
        "--add",
        add.to_str().unwrap(),
    ]);
    assert_eq!(result["additions_rejected"], json!([]));
    let file = opened(&audit, "hidden");
    assert_eq!(file["schema_version"], "1.1.0");
    let sites = file["call_sites"].as_array().unwrap();
    assert_eq!(sites.len(), 1, "{file}");
    assert_eq!(sites[0]["path"], "app/hidden.py");
    assert_eq!(sites[0]["line"], 10);
    assert_eq!(sites[0]["found_by"], "agent");
    let leads = file["leads"].as_array().unwrap();
    assert_eq!(leads.len(), 1, "{file}");
    assert_eq!(leads[0]["path"], "app/hidden.py");
    assert_eq!(leads[0]["line"], 1);
    assert_eq!(leads[0]["library"], "openai");
    assert_eq!(leads[0]["priced"], true);
    assert_eq!(leads[0]["state"], "explained_by_agent");
}

#[test]
fn an_additions_file_of_arrays_refuses_the_run() {
    let tmp = tempfile::tempdir().unwrap();
    let root = hidden_repo(tmp.path());
    let audit = new_audit(tmp.path());
    let positional = r#"["app/hidden.py", 10, "call", "openai", "chat.completions.create", ["app/hidden.py:1"]]"#;
    for text in [
        "[[]]".to_string(),
        format!(r#"{{"calls": [{positional}]}}"#),
    ] {
        let add = additions(tmp.path(), &text);
        audit.refused(
            &[
                "scan",
                root.to_str().unwrap(),
                "--offline",
                "--add",
                add.to_str().unwrap(),
            ],
            1,
            "additions_invalid",
        );
    }
    let empty = additions(tmp.path(), r#"{"calls": []}"#);
    let result = audit.ok(&[
        "scan",
        root.to_str().unwrap(),
        "--offline",
        "--add",
        empty.to_str().unwrap(),
    ]);
    assert_eq!(result["additions_rejected"], json!([]));
}

/// A file name with a terminal escape sequence, which only Unix allows.
#[cfg(unix)]
#[test]
fn the_summary_escapes_control_characters_in_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("escaped");
    std::fs::create_dir_all(root.join("app")).unwrap();
    let name = "app/\u{1b}[2J\u{1b}[Hlead.py";
    std::fs::write(root.join(name), "import openai\n").unwrap();
    let audit = new_audit(tmp.path());
    let printed = audit.printed(&["scan", root.to_str().unwrap(), "--offline"]);
    assert!(!printed.contains('\u{1b}'), "{printed:?}");
    assert!(printed.contains("lead.py:1 openai"), "{printed}");
    let result = audit.ok(&["scan", root.to_str().unwrap(), "--offline"]);
    assert_eq!(result["leads"][0]["path"], name);
}

#[test]
fn a_zero_with_an_unexplained_lead_is_not_trustworthy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = hidden_repo(tmp.path());
    let audit = new_audit(tmp.path());
    let printed = audit.printed(&["scan", root.to_str().unwrap(), "--offline"]);
    for said in [
        "AI libraries imported: 1 places (0 explained by a call the scan found, ",
        ", 0 by calls added from reading, 1 not explained)\n",
        "  not explained: app/hidden.py:1 openai\n",
        "No AI call was found, but AI libraries are imported: this zero is not trustworthy until \
         the places above are read",
    ] {
        assert!(printed.contains(said), "{said:?} is not in:\n{printed}");
    }
}

#[test]
fn a_malformed_additions_file_is_refused_before_any_clone() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = new_audit(tmp.path());
    let add = additions(tmp.path(), r#"{"calls": 1}"#);
    // The address itself would be refused too: the additions file must be read first.
    audit.refused(
        &["scan", "--git", "ext::x", "--add", add.to_str().unwrap()],
        1,
        "additions_invalid",
    );
    assert!(!audit.path("repos").exists());
}
#[test]
fn understand_without_a_model_key_says_how_to_scan_without_one() {
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &fake_key("nokey"));
    let audit = new_audit(tmp.path());
    let ran = audit.refused(
        &[
            "scan",
            root.to_str().unwrap(),
            "--understand",
            "--provider",
            "openai",
            "--key-env",
            "SCAN_TEST_KEY_NOT_SET",
        ],
        1,
        "model_key_missing",
    );
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert!(reason.contains("without --understand"), "{reason}");
}
