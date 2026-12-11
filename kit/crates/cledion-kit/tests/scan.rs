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
    assert!(!audit.path("scan/repo.json.sealed").exists());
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
    let mut args = understand_args(&root, &server.uri(), &["--key-env", "SCAN_TEST_MODEL_KEY"]);
    // The preview first: the person approves the plan by its hash.
    let (audit, preview) = run_off(audit, args.clone()).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    assert!(!preview.json.to_string().contains(&model_key));
    assert!(!preview.stderr.contains(&model_key));
    let approved = plan_hash(preview.json["lines"][0].as_str().unwrap());
    args.extend(["--yes".to_string(), "--plan".to_string(), approved]);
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
    // The provider as --provider and the preview spell it.
    assert_eq!(file["understanding"]["provider"], "openai-compatible");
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
    let mut args: Vec<String> = [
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
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // The preview first, from its own clone: the clone made again gives the same plan.
    let (audit, preview) = run_off(audit, args.clone()).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    let approved = plan_hash(preview.json["lines"][0].as_str().unwrap());
    args.extend(["--yes".to_string(), "--plan".to_string(), approved]);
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
    assert_eq!(file["schema_version"], "1.2.0");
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

/// An entry with no lead, under a library the catalog does not know, with its reason.
const WITHOUT_LEAD: &str = r#"{"path": "app/hidden.py", "line": 10, "text": "return await call(model=\"gpt-4o-mini\", messages=[])", "call": "call", "library": "other", "method": "chat", "explains": [], "reason": "a raw call to a provider outside the catalog"}"#;

#[test]
fn a_call_added_without_a_lead_is_named_so_in_the_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let root = hidden_repo(tmp.path());
    let audit = new_audit(tmp.path());
    let add = additions(tmp.path(), &format!(r#"{{"calls": [{WITHOUT_LEAD}]}}"#));
    let printed = audit.printed(&[
        "scan",
        root.to_str().unwrap(),
        "--offline",
        "--add",
        add.to_str().unwrap(),
    ]);
    let said = "  app/hidden.py:10 other chat (not priced by this audit, added without a lead): \
                a raw call to a provider outside the catalog";
    assert!(printed.contains(said), "{said:?} is not in:\n{printed}");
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

/// The SDK imported for its errors only (line 1, a lead), and no model call anywhere. (An import
/// for types only would be a lead too, as the file's only import of the library.)
const TYPES_ONLY: &str = "from openai import OpenAIError\n\n\ndef failed(e: Exception) -> bool:\n    return isinstance(e, OpenAIError)\n";
const TYPES_LINE: &str = "from openai import OpenAIError";

fn types_repo(tmp: &Path) -> PathBuf {
    let root = tmp.join("typed");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(root.join("app/types.py"), TYPES_ONLY).unwrap();
    root
}

/// A `no_calls` entry, as JSON.
fn no_call(path: &str, line: u32, text: &str, library: &str, reason: &str) -> Value {
    json!({"path": path, "line": line, "text": text, "library": library, "reason": reason})
}

#[test]
fn an_entry_explains_a_lead_that_makes_no_model_call() {
    let tmp = tempfile::tempdir().unwrap();
    let root = types_repo(tmp.path());
    let audit = new_audit(tmp.path());
    let root_arg = root.to_str().unwrap();
    let before = audit.ok(&["scan", root_arg, "--offline"]);
    assert_eq!(before["leads"][0]["state"], "not_explained", "{before}");

    let reason = "imported for its errors only";
    let text = json!({"no_calls": [no_call("app/types.py", 1, TYPES_LINE, "openai", reason)]});
    let add = additions(tmp.path(), &text.to_string());
    let args = [
        "scan",
        root_arg,
        "--offline",
        "--add",
        add.to_str().unwrap(),
    ];
    let result = audit.ok(&args);
    assert_eq!(result["additions_rejected"], json!([]), "{result}");
    let lead = &result["leads"][0];
    assert_eq!(lead["path"], "app/types.py");
    assert_eq!(lead["line"], 1);
    assert_eq!(lead["state"], "explained_by_agent");
    assert_eq!(lead["no_call"], reason);
    assert_eq!(result["call_sites"], json!([]));
    let file = opened(&audit, "typed");
    assert_eq!(file["leads"][0]["no_call"], reason);

    let printed = audit.printed(&args);
    for said in [
        "1 read as no model call, 0 not explained)\n",
        "  read: no model call here: imported for its errors only (app/types.py:1 openai)\n",
    ] {
        assert!(printed.contains(said), "{said:?} is not in:\n{printed}");
    }
    assert!(
        !printed.contains("this zero is not trustworthy"),
        "{printed}"
    );
}

#[test]
fn an_entry_for_a_lead_that_is_not_there_or_changed_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = types_repo(tmp.path());
    let audit = new_audit(tmp.path());
    let reason = "imported for its errors only";
    let text = json!({
        "calls": [],
        "no_calls": [
            // 0: accepted.
            no_call("app/types.py", 1, TYPES_LINE, "openai", reason),
            // 1: line 2 holds no lead.
            no_call("app/types.py", 2, "", "openai", reason),
            // 2: the line reads differently now.
            no_call("app/types.py", 1, "from openai import OpenAI", "openai", reason),
            // 3: the lead is not of that library.
            no_call("app/types.py", 1, TYPES_LINE, "anthropic", reason),
            // 4: not a file the scan read.
            no_call("tests/test_types.py", 1, TYPES_LINE, "openai", reason),
            // 5: a reason on more than one line.
            no_call("app/types.py", 1, TYPES_LINE, "openai", "types\nonly"),
            // 6: no reason.
            no_call("app/types.py", 1, TYPES_LINE, "openai", " "),
        ]
    });
    let add = additions(tmp.path(), &text.to_string());
    let result = audit.ok(&[
        "scan",
        root.to_str().unwrap(),
        "--offline",
        "--add",
        add.to_str().unwrap(),
    ]);
    let refused: Vec<(u64, &str, &str)> = result["additions_rejected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["index"].as_u64().unwrap(),
                r["list"].as_str().unwrap(),
                r["code"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        refused,
        [
            (1, "no_calls", "lead_not_found"),
            (2, "no_calls", "line_changed"),
            (3, "no_calls", "library_mismatch"),
            (4, "no_calls", "not_walked"),
            (5, "no_calls", "reason_invalid"),
            (6, "no_calls", "reason_invalid"),
        ],
        "{result}"
    );
    assert_eq!(result["leads"][0]["state"], "explained_by_agent");
    assert_eq!(result["leads"][0]["no_call"], reason);
}

#[test]
fn a_no_calls_entry_shaped_as_a_call_refuses_the_run() {
    let tmp = tempfile::tempdir().unwrap();
    let root = hidden_repo(tmp.path());
    let audit = new_audit(tmp.path());
    // A call entry in the no-call list, and a no-call entry in the call list: neither is read.
    for text in [
        format!(r#"{{"no_calls": [{ADDITION}]}}"#),
        format!(
            r#"{{"calls": [{}]}}"#,
            no_call("app/hidden.py", 1, "import openai", "openai", "read")
        ),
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

/// The codes of `result.warnings`, each with a sentence.
fn warning_codes(result: &Value) -> Vec<&str> {
    result["warnings"]
        .as_array()
        .unwrap_or_else(|| panic!("no warnings in {result}"))
        .iter()
        .map(|w| {
            assert!(w["message"].as_str().is_some_and(|m| !m.is_empty()), "{w}");
            w["code"].as_str().unwrap()
        })
        .collect()
}

/// With `--json` no summary is printed: the result itself counts the leads and warns.
#[test]
fn the_json_result_counts_the_leads_and_warns_of_a_zero_not_trustworthy() {
    let tmp = tempfile::tempdir().unwrap();
    let root = hidden_repo(tmp.path());
    let audit = new_audit(tmp.path());
    let ran = audit.run(&["scan", root.to_str().unwrap(), "--offline"]);
    assert_eq!(ran.exit, 0, "{}", ran.json);
    assert_eq!(ran.json["lines"], json!([]));
    let result = ran.result();
    assert_eq!(
        result["counts"]["leads"],
        json!({"explained_by_scan": 0, "explained_by_agent": 0, "not_explained": 1})
    );
    assert_eq!(
        warning_codes(result),
        ["leads_not_explained", "zero_not_trustworthy"]
    );
    // Two members added, so the file's version moves by a minor step.
    assert_eq!(result["schema_version"], "1.2.0");
    // The sealed file holds the same.
    let file = opened(&audit, "hidden");
    assert_eq!(file["counts"]["leads"], result["counts"]["leads"]);
    assert_eq!(file["warnings"], result["warnings"]);

    // Once an entry explains the lead, nothing is left to warn of.
    let add = additions(tmp.path(), &format!(r#"{{"calls": [{ADDITION}]}}"#));
    let result = audit.ok(&[
        "scan",
        root.to_str().unwrap(),
        "--offline",
        "--add",
        add.to_str().unwrap(),
    ]);
    assert_eq!(
        result["counts"]["leads"],
        json!({"explained_by_scan": 0, "explained_by_agent": 1, "not_explained": 0})
    );
    assert!(warning_codes(&result).is_empty(), "{}", result["warnings"]);
}

/// Calls found and a lead left: the leads are not all read, but the zero warning is not given.
#[test]
fn a_lead_left_beside_calls_found_warns_without_the_zero() {
    let tmp = tempfile::tempdir().unwrap();
    let root = hidden_repo(tmp.path());
    std::fs::write(
        root.join("app/direct.py"),
        "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef direct(text):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n",
    )
    .unwrap();
    let audit = new_audit(tmp.path());
    let result = audit.ok(&["scan", root.to_str().unwrap(), "--offline"]);
    assert_eq!(result["call_sites"].as_array().unwrap().len(), 1);
    assert_eq!(
        result["counts"]["leads"],
        json!({"explained_by_scan": 1, "explained_by_agent": 0, "not_explained": 1})
    );
    assert_eq!(warning_codes(&result), ["leads_not_explained"]);
}

/// The message of the warning `code` in `result.warnings`.
fn warning<'a>(result: &'a Value, code: &str) -> &'a str {
    result["warnings"]
        .as_array()
        .and_then(|w| w.iter().find(|w| w["code"] == code))
        .and_then(|w| w["message"].as_str())
        .unwrap_or_else(|| panic!("no {code} in {}", result["warnings"]))
}

/// Code in a language the scan does not read holds calls it can neither find nor count: the
/// result warns of it, naming the languages and their files, even beside calls it found.
#[test]
fn files_in_languages_the_scan_does_not_read_are_warned_of() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("polyglot");
    for (rel, text) in [
        ("app/direct.py", "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef direct(text):\n    return client.chat.completions.create(model=\"gpt-4o-mini\", messages=[])\n"),
        ("svc/models/openai.go", "package models\n"),
        ("svc/models/anthropic.go", "package models\n"),
        ("dotnet/Kernel.cs", "namespace Kernel;\n"),
    ] {
        std::fs::create_dir_all(root.join(rel).parent().unwrap()).unwrap();
        std::fs::write(root.join(rel), text).unwrap();
    }
    let audit = new_audit(tmp.path());
    let result = audit.ok(&["scan", root.to_str().unwrap(), "--offline"]);
    assert_eq!(result["call_sites"].as_array().unwrap().len(), 1);
    assert_eq!(result["counts"]["not_scanned"], json!({".cs": 1, ".go": 2}));
    assert_eq!(warning_codes(&result), ["languages_not_read"]);
    let said = warning(&result, "languages_not_read");
    for named in ["3 files", "Go 2", "C# 1"] {
        assert!(said.contains(named), "{named:?} is not in {said:?}");
    }

    // Without the Python file the scan finds no call: its zero is not trustworthy either.
    std::fs::remove_file(root.join("app/direct.py")).unwrap();
    let result = audit.ok(&["scan", root.to_str().unwrap(), "--offline"]);
    assert_eq!(result["call_sites"], json!([]));
    assert_eq!(
        warning_codes(&result),
        ["zero_not_trustworthy", "languages_not_read"]
    );
    let zero = warning(&result, "zero_not_trustworthy");
    assert!(zero.contains("languages"), "{zero:?}");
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
/// A module the app imports that calls models through Mistral's SDK: no start file, and no guide.
const MISTRAL_MODULE: &str = "from mistralai import Mistral\n\nclient = Mistral()\n\n\ndef ask(text):\n    return client.chat.complete(model=\"mistral-small-latest\", messages=[{\"role\": \"user\", \"content\": text}])\n";

#[test]
fn the_tracer_summary_names_what_no_guide_covers_and_reads_well_with_no_start_file() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("helper");
    std::fs::create_dir_all(root.join("lib")).unwrap();
    std::fs::write(root.join("lib/ask.py"), MISTRAL_MODULE).unwrap();
    std::fs::write(
        root.join("lib/page.js"),
        "console.log(\"no model here\");\n",
    )
    .unwrap();
    let audit = new_audit(tmp.path());
    let printed = audit.printed(&["scan", root.to_str().unwrap(), "--offline"]);
    for said in [
        "tracer (python): no start file found\n",
        "  No guide covers mistralai yet: do not count on the guides to record its calls.\n",
        "  check: find the command that starts each process",
    ] {
        assert!(printed.contains(said), "{said:?} is not in:\n{printed}");
    }
    for not in ["python-openai.md", "start it", "tracer (node)"] {
        assert!(!printed.contains(not), "{not:?} is in:\n{printed}");
    }
}

const PROCFILE_SERVER: &str = "from flask import Flask\nfrom openai import OpenAI\n\napp = Flask(__name__)\nclient = OpenAI(timeout=10)\n\n\n@app.post(\"/ask\")\ndef ask():\n    return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \"user\", \"content\": \"hello\"}])\n";

const PROCFILE_WORKER: &str = "import anthropic\n\nclient = anthropic.Anthropic()\n\n\ndef run():\n    return client.messages.create(model=\"claude-haiku-5-5\", max_tokens=100, messages=[{\"role\": \"user\", \"content\": \"hello\"}])\n\n\nif __name__ == \"__main__\":\n    run()\n";

#[test]
fn the_tracer_summary_names_each_process_a_procfile_starts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("procs");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(
        root.join("Procfile"),
        "web: gunicorn app.server:app\nworker: python worker.py\n",
    )
    .unwrap();
    std::fs::write(root.join("app/server.py"), PROCFILE_SERVER).unwrap();
    std::fs::write(root.join("worker.py"), PROCFILE_WORKER).unwrap();
    let audit = new_audit(tmp.path());
    let printed = audit.printed(&["scan", root.to_str().unwrap(), "--offline"]);
    // Two processes: the web app is a possible start file, not a sure one.
    for said in [
        "tracer (python): possible start files: app/server.py\n",
        "For anthropic, follow capture/guides/anthropic.md.",
        "For openai, follow capture/guides/python-openai.md.",
        "  check: more than one process starts here",
        "processes started by Procfile: web (app/server.py), worker (worker.py)\n",
    ] {
        assert!(printed.contains(said), "{said:?} is not in:\n{printed}");
    }
}

const NEXT_ROUTE: &str = "import OpenAI from \"openai\";\n\nconst client = new OpenAI();\n\nexport async function POST(req: Request) {\n  const { text } = await req.json();\n  return client.chat.completions.create({ model: \"gpt-5.6-luna\", messages: [{ role: \"user\", content: text }] });\n}\n";

/// A Next.js app: the summary says to load the kit's preload from `instrumentation.ts`, and asks
/// for no start file, which a Next.js app does not have.
#[test]
fn the_tracer_summary_gives_a_next_js_app_the_preload() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("web");
    std::fs::create_dir_all(root.join("app/api/chat")).unwrap();
    std::fs::write(
        root.join("package.json"),
        r#"{"name": "web", "scripts": {"start": "next start"}, "dependencies": {"next": "16.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(root.join("app/api/chat/route.ts"), NEXT_ROUTE).unwrap();
    let audit = new_audit(tmp.path());
    let printed = audit.printed(&["scan", root.to_str().unwrap(), "--offline"]);
    for said in [
        "tracer (node): no start file found\n",
        "instrumentation.ts",
        "CLEDION_PRELOAD",
        "serverExternalPackages",
    ] {
        assert!(printed.contains(said), "{said:?} is not in:\n{printed}");
    }
    for not in ["not covered yet", "check: find the command"] {
        assert!(!printed.contains(not), "{not:?} is in:\n{printed}");
    }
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

/// A model server on localhost that answers every reading with [`reading`].
async fn model_server() -> wiremock::MockServer {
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
    server
}

/// `scan <root> --understand` against the model server at `uri`, with `extra` flags.
fn understand_args(root: &Path, uri: &str, extra: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = [
        "scan",
        root.to_str().unwrap(),
        "--understand",
        "--provider",
        "openai-compatible",
        "--base-url",
        uri,
        "--model",
        "local",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.extend(extra.iter().map(|s| s.to_string()));
    args
}

/// Runs `args` off the runtime the model server answers on.
async fn run_off(audit: Audit, args: Vec<String>) -> (Audit, support::Ran) {
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let ran = audit.run(&refs);
        (audit, ran)
    })
    .await
    .unwrap()
}

/// The plan's hash a preview's reason gives after `--plan`.
fn plan_hash(reason: &str) -> String {
    let at = reason
        .find("--plan ")
        .unwrap_or_else(|| panic!("the preview names no plan's hash: {reason}"))
        + "--plan ".len();
    reason[at..]
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_yes_without_the_plans_hash_sends_nothing() {
    let server = model_server().await;
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &fake_key("noplan"));
    let audit = new_audit(tmp.path());
    let (audit, ran) = run_off(audit, understand_args(&root, &server.uri(), &["--yes"])).await;
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "a request was sent with no plan approved"
    );
    assert_eq!((ran.exit, ran.code()), (2, "yes_required"), "{}", ran.json);
    let reason = ran.json["lines"][0].as_str().unwrap();
    assert_eq!(plan_hash(reason).len(), 64, "{reason}");
    assert!(!audit.path("scan/repo.json.sealed").exists());
}

/// A process added after the preview, with text the person never saw.
const LATER_MARKER: &str = "LATER-PROCESS-MARKER";
const LATER: &str = "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef later(text):\n    return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \"system\", \"content\": \"LATER-PROCESS-MARKER\"}, {\"role\": \"user\", \"content\": text}])\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plan_changed_after_its_preview_sends_nothing() {
    let server = model_server().await;
    let uri = server.uri();
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &fake_key("changed"));
    let audit = new_audit(tmp.path());

    // The preview sends nothing and names the plan's hash; the same code gives the same hash.
    let (audit, preview) = run_off(audit, understand_args(&root, &uri, &[])).await;
    assert_eq!((preview.exit, preview.code()), (2, "yes_required"));
    let approved = plan_hash(preview.json["lines"][0].as_str().unwrap());
    assert_eq!(approved.len(), 64, "{}", preview.json);
    let (audit, again) = run_off(audit, understand_args(&root, &uri, &[])).await;
    assert_eq!(
        plan_hash(again.json["lines"][0].as_str().unwrap()),
        approved
    );

    // Another model than the one approved: refused, nothing sent.
    let mut other_model = understand_args(&root, &uri, &["--yes", "--plan", &approved]);
    other_model[8] = "local-2".into();
    let (audit, ran) = run_off(audit, other_model).await;
    assert_eq!((ran.exit, ran.code()), (1, "plan_changed"), "{}", ran.json);

    // The code changes after the person said yes: refused, nothing sent, nothing written.
    std::fs::write(root.join("app/later.py"), LATER).unwrap();
    let (audit, changed) = run_off(
        audit,
        understand_args(&root, &uri, &["--yes", "--plan", &approved]),
    )
    .await;
    assert_eq!(
        (changed.exit, changed.code()),
        (1, "plan_changed"),
        "{}",
        changed.json
    );
    assert!(server.received_requests().await.unwrap().is_empty());
    assert!(!audit.path("scan/repo.json.sealed").exists());

    // The new plan, shown again and approved, is sent.
    let new_plan = plan_hash(changed.json["lines"][0].as_str().unwrap());
    assert_eq!(new_plan.len(), 64, "{}", changed.json);
    assert_ne!(new_plan, approved);
    let (audit, sent) = run_off(
        audit,
        understand_args(&root, &uri, &["--yes", "--plan", &new_plan]),
    )
    .await;
    assert_eq!(sent.exit, 0, "{}\n{}", sent.json, sent.stderr);
    let received = server.received_requests().await.unwrap();
    assert!(received
        .iter()
        .any(|r| String::from_utf8_lossy(&r.body).contains(LATER_MARKER)));
    let file = opened(&audit, "repo");
    assert_eq!(file["understanding"]["processes_read"], received.len());
}

/// A function that calls a model, for a file whose name holds a character the preview escapes.
const READER: &str = "from openai import OpenAI\n\nclient = OpenAI(timeout=10)\n\n\ndef answer(question):\n    return client.chat.completions.create(model=\"gpt-5.6-luna\", messages=[{\"role\": \"user\", \"content\": question}])\n";

/// A file name with a terminal escape sequence, which only Unix allows: the preview on stderr and
/// in `lines`, and the lines of the run that sends, show it escaped.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_understand_preview_escapes_control_characters_in_paths() {
    let server = model_server().await;
    let uri = server.uri();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("escaped");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(root.join("app/\u{1b}[2J\u{1b}[Hreader.py"), READER).unwrap();
    let audit = new_audit(tmp.path());

    let (audit, preview) = run_off(audit, understand_args(&root, &uri, &[])).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    let reason = preview.json["lines"][0].as_str().unwrap();
    assert!(!reason.contains('\u{1b}'), "{reason:?}");
    assert!(!preview.stderr.contains('\u{1b}'), "{:?}", preview.stderr);
    assert!(reason.contains("reader.py"), "{reason}");

    let args = understand_args(&root, &uri, &["--yes", "--plan", &plan_hash(reason)]);
    let printed = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        audit.printed(&refs)
    })
    .await
    .unwrap();
    assert!(!printed.contains('\u{1b}'), "{printed:?}");
    assert!(printed.contains("reader.py"), "{printed}");
    assert!(!server.received_requests().await.unwrap().is_empty());
}

/// A right-to-left override in a file name: `notes<U+202E>txt.py` would show as `notesyp.txt`.
/// The preview and the lines of the run that sends show it escaped, so the name reads as sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_understand_preview_escapes_a_right_to_left_override_in_paths() {
    let server = model_server().await;
    let uri = server.uri();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("bidi");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(root.join("app/notes\u{202e}txt.py"), READER).unwrap();
    let audit = new_audit(tmp.path());

    let (audit, preview) = run_off(audit, understand_args(&root, &uri, &[])).await;
    assert_eq!(preview.code(), "yes_required", "{}", preview.json);
    let reason = preview.json["lines"][0].as_str().unwrap();
    assert!(!reason.contains('\u{202e}'), "{reason:?}");
    assert!(!preview.stderr.contains('\u{202e}'), "{:?}", preview.stderr);
    assert!(reason.contains("app/notes\\u{202e}txt.py"), "{reason}");

    let args = understand_args(&root, &uri, &["--yes", "--plan", &plan_hash(reason)]);
    let printed = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        audit.printed(&refs)
    })
    .await
    .unwrap();
    assert!(!printed.contains('\u{202e}'), "{printed:?}");
    assert!(printed.contains("app/notes\\u{202e}txt.py"), "{printed}");
    assert!(!server.received_requests().await.unwrap().is_empty());
}

/// The plan's hash binds where the code goes: the preview, the lines of the run that sends and
/// the sealed file name the provider and the address, as the run uses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_preview_names_the_provider_and_the_address_it_sends_to() {
    let server = model_server().await;
    let uri = server.uri();
    let tmp = tempfile::tempdir().unwrap();
    let root = repo(tmp.path(), &fake_key("where"));
    let mut audit = new_audit(tmp.path());
    audit
        .env
        .push(("SCAN_TEST_FAKE_MODEL_KEY".into(), fake_key("nowhere")));

    let (audit, preview) = run_off(audit, understand_args(&root, &uri, &[])).await;
    let reason = preview.json["lines"][0].as_str().unwrap().to_string();
    let to_server = format!("sent to openai-compatible at {uri}");
    assert!(reason.contains(&to_server), "{reason}");

    // A provider's own address, when none is given: the host the run sends to.
    let mut audit = audit;
    for (provider, address) in [
        ("openai", "https://api.openai.com"),
        ("anthropic", "https://api.anthropic.com"),
        ("ollama", "http://127.0.0.1:11434"),
    ] {
        let mut args: Vec<String> = [
            "scan",
            root.to_str().unwrap(),
            "--understand",
            "--provider",
            provider,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if provider != "ollama" {
            args.extend(["--key-env".into(), "SCAN_TEST_FAKE_MODEL_KEY".into()]);
        }
        let (back, ran) = run_off(audit, args).await;
        audit = back;
        let said = ran.json["lines"][0].as_str().unwrap();
        // Ollama is asked for its models before the preview: with none at the address, the
        // refusal names the address instead.
        let to = match (provider, ran.code()) {
            ("ollama", "llm_transport" | "model_not_found") => format!("{provider} at {address}"),
            _ => {
                assert_eq!(ran.code(), "yes_required", "{}", ran.json);
                format!("sent to {provider} at {address}")
            }
        };
        assert!(said.contains(&to), "{to:?} is not in {said}");
    }

    // The run that sends says it too, and the sealed file keeps the address and the plan's hash.
    let approved = plan_hash(&reason);
    let args = understand_args(&root, &uri, &["--yes", "--plan", &approved]);
    let (audit, printed) = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let printed = audit.printed(&refs);
        (audit, printed)
    })
    .await
    .unwrap();
    assert!(printed.contains(&to_server), "{printed}");
    assert!(printed.contains(&format!("plan {approved}")), "{printed}");
    let file = opened(&audit, "repo");
    assert_eq!(file["understanding"]["address"], uri.as_str());
    assert_eq!(file["understanding"]["plan"], approved.as_str());
}
