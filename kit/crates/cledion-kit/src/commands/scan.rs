//! `scan`: reads a repository's code, never runs it, never writes inside it; writes
//! `scan/<name>.json.sealed` (the JSON file, sealed) under the audit's key. With `--understand`, the company's own model
//! reads each process, after the count, tokens, cost and files are printed with the plan's hash,
//! and `--yes --plan <hash>` confirms that plan: a run whose plan has another hash sends nothing.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use cledion_crypto::MasterKey;
use cledion_engine::held::{HeldDir, Kind as HeldKind, Refused};
use cledion_engine::Clock;
use cledion_llm::{JsonRequest, ProviderConfig, ProviderKind};
use cledion_scan::model::{
    AdditionList, Additions, Decision, FoundBy, Lead, LeadState, ModelRef, ReadStatus, ScanFile,
    ScanWarning, TracerCheck, TracerGapKind, TracerStep, WarningCode,
};
use cledion_scan::rules::{self, Context};
use cledion_scan::{Options, Scanned};
use sha2::{Digest as _, Sha256};

use crate::cli::ScanArgs;
use crate::commands::{model, read_given, read_json_given, usd, Audit};
use crate::failure::{cannot_read, os_code, refused, usage, write_failed, Failure, Outcome};
use crate::folder::{link_refused, no_link_in_path, Write};
use crate::Done;

/// The purpose the scan file is sealed under.
pub const SEAL_PURPOSE: &str = "audit-scan";
pub const SCAN_DIR: &str = "scan";
pub const REPOS_DIR: &str = "repos";
/// The scan file's ending: it is JSON, sealed with the audit's key.
pub const SCAN_SUFFIX: &str = ".json.sealed";
/// The suffix of `--understand`'s plan file under [`SCAN_DIR`]: every request exactly as it is
/// sent, for the person to read before a yes.
pub const PLAN_SUFFIX: &str = ".plan.txt";

/// A repository's name made safe for a file name: letters, digits, `.`, `-` and `_`.
pub fn safe_name(raw: &str) -> String {
    let mut s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .take(100)
        .collect();
    while s.starts_with('.') || s.starts_with('-') {
        s.remove(0);
    }
    if s.is_empty() {
        "repository".to_string()
    } else {
        s
    }
}

/// The repository's name from a git address: its last part, without `.git`.
fn name_of_url(url: &str) -> String {
    let trimmed = url.trim_end_matches('/');
    let last = trimmed.rsplit(['/', ':']).next().unwrap_or(trimmed);
    safe_name(last.strip_suffix(".git").unwrap_or(last))
}

/// An address git may be given: no option, no user name, token or password in it, no `ext::`
/// transport. An `ssh` address keeps a user name (`ssh://git@host/...`), which is no secret.
fn checked_url(url: &str) -> Outcome<()> {
    let bad = |why: &str| usage("git_url_invalid", format!("--git {why}"));
    if url.is_empty() || url.starts_with('-') || url.chars().any(char::is_control) {
        return Err(bad("must be a repository address"));
    }
    if url.starts_with("ext::") || url.contains("::") {
        return Err(bad("may not name a remote helper"));
    }
    if let Some((scheme, rest)) = url.split_once("://") {
        if !matches!(scheme, "https" | "http" | "ssh" | "git" | "file") {
            return Err(bad("must use https, ssh, git or file"));
        }
        let authority = rest.split('/').next().unwrap_or("");
        if let Some((userinfo, _)) = authority.rsplit_once('@') {
            if scheme != "ssh" || userinfo.contains(':') {
                return Err(bad(
                    "may not carry a user name, token or password: give git the company's \
                     access through a git credential helper",
                ));
            }
        }
    }
    Ok(())
}

/// `repos/`, held from the audit folder's root: a link there is refused as any link in the
/// folder is, and any other error with the system's error in `error.details`.
fn held_repos(audit: &Audit) -> Outcome<HeldDir> {
    audit
        .folder
        .held_root()?
        .child(REPOS_DIR)
        .map_err(|e| match e {
            Refused::Io(io) => write_failed(
                format!("the clones folder cannot be held{}", os_code(&io)),
                &io,
            ),
            Refused::Link(_) => link_refused(REPOS_DIR),
        })
}

/// Removes `repos/<name>` through the held `repos/`, so a folder swapped for a link meanwhile is
/// never followed.
fn remove_clone(audit: &Audit, name: &str) -> Outcome<()> {
    held_repos(audit)?.remove_dir_all(name).map_err(|e| {
        write_failed(
            format!("the earlier clone cannot be removed{}", os_code(&e)),
            &e,
        )
    })?;
    Ok(())
}

/// Runs the system git with hooks off, no `ext::` transport and no file-system monitor.
fn run_git(args: &[&OsStr]) -> Outcome<ExitStatus> {
    let hooks = format!("core.hooksPath={}", no_hooks());
    Command::new("git")
        .args(["-c", &hooks, "-c", "protocol.ext.allow=never"])
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| refused("git_missing", "git could not be started"))
}

/// No filter driver of any kind for any path: `$GIT_DIR/info/attributes` wins over the
/// repository's `.gitattributes`, so neither Git LFS nor any other configured program runs.
const NO_FILTERS: &[u8] = b"* -filter\n";

/// The null device, for `core.hooksPath`: no hook of any kind runs.
fn no_hooks() -> &'static str {
    if cfg!(windows) {
        "NUL"
    } else {
        "/dev/null"
    }
}

/// Clones `url` into `repos/<name>`, replacing an earlier clone of ours; its path.
fn clone(audit: &Audit, url: &str, name: &str) -> Outcome<PathBuf> {
    checked_url(url)?;
    let folder = &audit.folder;
    let repos = folder.path(REPOS_DIR);
    folder.make_dirs(&repos)?;
    let target = repos.join(name);
    no_link_in_path(&target)?;
    match held_repos(audit)?
        .entry(name)
        .map_err(cannot_read("the clones folder"))?
    {
        None => {}
        Some(e) if e.kind == HeldKind::Dir => remove_clone(audit, name)?,
        Some(_) => {
            return Err(refused(
                "repos_not_ours",
                "repos/ holds something of that name the tool did not clone",
            ))
        }
    }
    let hooks = format!("core.hooksPath={}", no_hooks());
    // Cloned without a checkout, then checked out with every filter driver off.
    let cloned = run_git(&[
        OsStr::new("clone"),
        OsStr::new("--no-checkout"),
        OsStr::new("--depth"),
        OsStr::new("1"),
        OsStr::new("--no-tags"),
        OsStr::new("--single-branch"),
        OsStr::new("-c"),
        OsStr::new(&hooks),
        OsStr::new("--"),
        OsStr::new(url),
        target.as_os_str(),
    ])?;
    let status = if cloned.success() {
        folder.write(
            &target.join(".git").join("info").join("attributes"),
            NO_FILTERS,
            Write::Replace,
            "the clone's attributes",
        )?;
        run_git(&[
            OsStr::new("-C"),
            target.as_os_str(),
            OsStr::new("reset"),
            OsStr::new("-q"),
            OsStr::new("--hard"),
            OsStr::new("HEAD"),
        ])?
    } else {
        cloned
    };
    if !status.success() {
        let _ = remove_clone(audit, name);
        return Err(refused(
            "git_clone_failed",
            format!(
                "git clone ended with code {}",
                status.code().map_or("none".to_string(), |c| c.to_string())
            ),
        ));
    }
    Ok(target)
}

/// The most an `--add` file may hold.
const MAX_ADDITIONS_BYTES: u64 = 4 * 1024 * 1024;

/// What a JSON error is, for a message that names the problem and its place, never the text.
fn json_problem(e: &serde_json::Error) -> String {
    let what = match e.classify() {
        serde_json::error::Category::Io => "cannot be read",
        serde_json::error::Category::Syntax => "is not JSON",
        serde_json::error::Category::Data => "does not have the expected fields and types",
        serde_json::error::Category::Eof => "ends too early",
    };
    format!("{what} (line {}, column {})", e.line(), e.column())
}

/// Whether a given file is an object, and every item of each of its `lists` an object: serde
/// would also take a struct written as an array (`[[]]`).
fn objects_only(bytes: &[u8], lists: &[&str]) -> bool {
    let Ok(serde_json::Value::Object(top)) = serde_json::from_slice(bytes) else {
        return false;
    };
    lists.iter().all(|list| match top.get(*list) {
        Some(serde_json::Value::Array(items)) => items.iter().all(serde_json::Value::is_object),
        _ => true,
    })
}

/// The `--add` file, read and parsed strictly: a file that does not parse refuses the run.
fn additions(path: &Path) -> Outcome<Additions> {
    let bytes = read_json_given(path, MAX_ADDITIONS_BYTES, "the additions file")?;
    let parsed: Additions = serde_json::from_slice(&bytes).map_err(|e| {
        refused(
            "additions_invalid",
            format!(
                "the additions file {}: it must be {{\"calls\": [...], \"no_calls\": [...]}}, \
                 each call with path, line, text, call, library, method, explains and an \
                 optional reason, each no-call with path, line, text, library and reason, and \
                 nothing else",
                json_problem(&e)
            ),
        )
    })?;
    if !objects_only(&bytes, &["calls", "no_calls"]) {
        return Err(refused(
            "additions_invalid",
            "the additions file must be {\"calls\": [...], \"no_calls\": [...]}, an object whose \
             entries are objects, not arrays",
        ));
    }
    Ok(parsed)
}

/// The kit's bundled rules, candidates and money defaults.
struct Bundled {
    rules: rules::MoveRules,
    estimates: cledion_audit::map::Estimates,
    money: cledion_audit::money::MoneyDefaults,
}

fn bundled() -> Outcome<Bundled> {
    let rules = rules::bundled().map_err(|e| refused(e.code(), e.to_string()))?;
    let estimates = cledion_audit::map::estimates::bundled()
        .map_err(|_| refused("estimates_invalid", "the bundled estimates cannot be read"))?;
    let money = cledion_audit::money::defaults::bundled()
        .map_err(|e| refused(e.code(), "the bundled money defaults cannot be read"))?;
    Ok(Bundled {
        rules,
        estimates,
        money,
    })
}

/// What a scan reads: a folder, by its absolute path, or a repository `--git` clones.
enum Source {
    Folder(PathBuf),
    Git(String),
}

/// What the scan reads, where that comes from and the scan's name, before anything is cloned:
/// the folder given (its absolute path, links resolved, is where it comes from), or the `--git`
/// address checked (the address, without a trailing `/` or `.git`). The name is `--name`, made
/// safe, or else the folder's or the address's last part.
fn source(args: &ScanArgs) -> Outcome<(Source, String, String)> {
    let (source, origin, name) = match (&args.folder, &args.git) {
        (_, Some(url)) => {
            checked_url(url)?;
            let trimmed = url.trim_end_matches('/');
            let origin = trimmed.strip_suffix(".git").unwrap_or(trimmed).to_string();
            (Source::Git(url.clone()), origin, name_of_url(url))
        }
        (Some(folder), None) => {
            let meta = std::fs::symlink_metadata(folder)
                .map_err(|_| refused("scan_folder_missing", "the folder to scan cannot be read"))?;
            if !meta.is_dir() {
                return Err(refused(
                    "scan_folder_missing",
                    "the folder to scan is not a folder (a link is not followed)",
                ));
            }
            let abs = std::path::absolute(folder)
                .map_err(|_| refused("scan_folder_missing", "the folder to scan cannot be read"))?;
            // One folder reached by two paths (`../app`, a link above it, on Windows another
            // case) is one repository, named as it is on disk.
            let real = std::fs::canonicalize(&abs).unwrap_or_else(|_| abs.clone());
            let name = real
                .file_name()
                .or_else(|| abs.file_name())
                .map(|n| safe_name(&n.to_string_lossy()))
                .unwrap_or_else(|| "repository".to_string());
            (Source::Folder(abs), as_written(&real), name)
        }
        (None, None) => return Err(usage("scan_folder_missing", "give a folder or --git")),
    };
    let name = args.name.as_deref().map(safe_name).unwrap_or(name);
    Ok((source, origin, name))
}

/// Whether two sources are one: the same text, or on Windows, where a folder's path is not case
/// sensitive, the same folder's path in any case (when it could not be resolved, the path is the
/// one given, in the case given). An address is compared as written.
fn same_source(a: &str, b: &str) -> bool {
    a == b
        || (cfg!(windows)
            && Path::new(a).is_absolute()
            && Path::new(b).is_absolute()
            && a.to_lowercase() == b.to_lowercase())
}

/// A path as a person writes it: on Windows, without the `\\?\` prefix a resolved path takes.
fn as_written(path: &Path) -> String {
    let text = path.to_string_lossy().into_owned();
    if cfg!(windows) {
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            return rest.to_string();
        }
    }
    text
}

/// A name for a scan of `origin` beside an earlier scan named `name`: the folder above it (or
/// the address's part before the last) and the name, such as `two-app` for `.../two/app`.
fn other_name(origin: &str, name: &str) -> String {
    let parts: Vec<&str> = origin
        .split(['/', '\\', ':'])
        .filter(|p| !p.is_empty())
        .collect();
    match parts.len().checked_sub(2).and_then(|i| parts.get(i)) {
        Some(parent) => safe_name(&format!("{parent}-{name}")),
        None => safe_name(&format!("{name}-2")),
    }
}

/// The refusal of a scan of `ours` under a name whose scan file, `rel` (at `file`), holds the scan
/// of another source, `theirs`: it would replace it, and the earlier repository's processes,
/// decisions and problems would leave the map and the report. Another repository takes a name of
/// its own; the same repository, moved or cloned again, takes the old file's place once that
/// file is removed, so its processes are never counted twice.
fn name_taken(rel: &str, file: &Path, name: &str, theirs: &str, ours: &str) -> Failure {
    refused(
        "scan_name_taken",
        format!(
            "{rel} holds the scan of {theirs}; this scan reads {ours}, which has the same name \
             ({name}), and would replace it. If it is another repository, give this scan a name \
             of its own with --name, such as --name {other}. If it is the same repository, moved \
             or cloned again, remove the old scan file, {file}, or move it out of the audit \
             folder, then run this scan again",
            other = other_name(ours, name),
            theirs = shown(theirs),
            ours = shown(ours),
            file = shown(&as_written(file)),
        ),
    )
}

/// The refusal of a scan of `ours` under `name` when the scan file `rel` (at `file`) holds the
/// same source under its own name, `held`: two files of one repository would count its processes
/// twice.
fn source_taken(rel: &str, file: &Path, held: &str, name: &str, ours: &str) -> Failure {
    refused(
        "scan_source_taken",
        format!(
            "{rel} holds the scan of {ours} already, under the name {held}; a scan of it as {name} \
             would count its processes twice. Scan it again under that name (--name {held}), or \
             remove that file, {file}, or move it out of the audit folder, to scan it as {name}",
            ours = shown(ours),
            file = shown(&as_written(file)),
        ),
    )
}

/// The other scan file of the audit folder (not `name`'s) that holds `origin`'s scan already: its
/// name and its path. Links are never followed; a file the key does not open says nothing.
fn holding_source(
    audit: &Audit,
    master: &MasterKey,
    origin: &str,
    name: &str,
) -> Outcome<Option<(String, PathBuf)>> {
    let dir = audit.folder.path(SCAN_DIR);
    let Some(held) = audit.folder.held_at(&dir)? else {
        return Ok(None);
    };
    let mut names: Vec<String> = held
        .names()
        .map_err(cannot_read("the scan folder"))?
        .into_iter()
        .filter(|(n, kind)| *kind == HeldKind::File && n.ends_with(SCAN_SUFFIX))
        .map(|(n, _)| n)
        .collect();
    names.sort();
    let own = format!("{name}{SCAN_SUFFIX}");
    for file_name in names {
        if file_name == own || (cfg!(windows) && file_name.to_lowercase() == own.to_lowercase()) {
            continue;
        }
        let path = dir.join(&file_name);
        let holds = earlier_scan(&path, master)
            .as_ref()
            .and_then(|f| f["scanned_from"].as_str().map(|s| same_source(s, origin)))
            .unwrap_or(false);
        if holds {
            let stem = file_name.strip_suffix(SCAN_SUFFIX).unwrap_or(&file_name);
            return Ok(Some((stem.to_string(), path)));
        }
    }
    Ok(None)
}

pub async fn run(audit: &Audit, offline: bool, args: &ScanArgs) -> Outcome<Done> {
    if offline && (args.understand || args.git.is_some()) {
        return Err(refused(
            "offline",
            "--understand calls a model and --git calls the git host: drop --offline",
        ));
    }
    if args.max_processes == 0 {
        return Err(usage(
            "max_processes_zero",
            "--max-processes must be at least 1",
        ));
    }
    // The key is checked first: the file is sealed under it.
    let key = audit.folder.key()?;
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(key.as_bytes(), &mut bytes)
        .map_err(|_| refused("key_invalid", "the store key is not 64 hex characters"))?;
    let master = MasterKey::from_bytes(bytes);
    bytes.fill(0);

    let added = match &args.add {
        Some(path) => additions(path)?,
        None => Additions::default(),
    };

    // The files given are read before anything is cloned.
    let (source, origin, name) = source(args)?;
    let path = audit
        .folder
        .path(SCAN_DIR)
        .join(format!("{name}{SCAN_SUFFIX}"));
    // A scan file of another source under this name is never replaced, and a source never gets
    // a second scan file under another name: the scan is refused before anything is cloned, read
    // or sent. A file written before the file named its source names none: it is replaced, as
    // before.
    let earlier = earlier_scan(&path, &master);
    if let Some(theirs) = earlier
        .as_ref()
        .and_then(|f| f["scanned_from"].as_str())
        .filter(|theirs| !same_source(theirs, &origin))
    {
        let rel = audit.folder.rel(&path);
        return Err(name_taken(&rel, &path, &name, theirs, &origin));
    }
    if let Some((held, file)) = holding_source(audit, &master, &origin, &name)? {
        let rel = audit.folder.rel(&file);
        return Err(source_taken(&rel, &file, &held, &name, &origin));
    }
    let root = match source {
        Source::Git(url) => clone(audit, &url, &name)?,
        Source::Folder(abs) => abs,
    };
    let b = bundled()?;
    let cx = Context {
        rules: &b.rules,
        estimates: &b.estimates,
        money: &b.money,
    };
    let opts = Options {
        include_tests: args.include_tests,
        additions: added.calls,
        no_calls: added.no_calls,
        exclude: args.exclude.clone(),
        ..Options::default()
    };
    let mut scanned = cledion_scan::scan(&root, &name, Clock::System.iso(), &opts, &cx)
        .map_err(|e| refused(e.code(), e.to_string()))?;
    scanned.file.scanned_from = Some(origin);

    let mut lines = Vec::new();
    if args.understand {
        understand(audit, args, &root, &name, &mut scanned, &cx, &mut lines).await?;
    }

    // A scan without --understand that replaces the model's readings says so, and why.
    let replaced = if args.understand {
        None
    } else {
        earlier.as_ref().and_then(readings_in)
    };
    let dropped = replaced.map(|(read, by)| {
        format!(
            "the scan file this run replaced held the readings of {read} processes by {by}; this \
             scan ran without --understand, so they were dropped and the file holds the code \
             facts alone. To have them again, run the scan with --understand and approve its plan"
        )
    });
    if let Some(message) = &dropped {
        scanned.file.warnings.push(ScanWarning {
            code: WarningCode::ReadingsReplaced,
            message: message.clone(),
        });
    }
    audit.folder.make_dirs(&audit.folder.path(SCAN_DIR))?;
    let plain = crate::records::pretty(&scanned.file)?;
    let sealed = master.seal(SEAL_PURPOSE, &plain);
    drop(plain);
    audit
        .folder
        .write(&path, &sealed, Write::Replace, "the scan file")?;
    let rel = audit.folder.rel(&path);

    lines.extend(summary(&scanned.file));
    if let Some(message) = &dropped {
        lines.push(shown(message));
    }
    lines.push(format!("written {rel}, sealed under the audit's key"));
    let result =
        serde_json::to_value(&scanned.file).map_err(|_| Failure::Unexpected { kind: "json" })?;
    Ok(Done { result, lines })
}

/// The most a scan file read back for [`earlier_scan`] may hold.
const MAX_SCAN_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// The scan file at `path`, opened, before this run replaces it: for where its code came from,
/// and the model's readings it holds. A file that is missing, cannot be read or opened, or is no
/// JSON, is none.
fn earlier_scan(path: &Path, master: &MasterKey) -> Option<serde_json::Value> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let sealed = read_given(path, MAX_SCAN_FILE_BYTES, "the scan file").ok()?;
    let plain = master.open(SEAL_PURPOSE, &sealed).ok()?;
    serde_json::from_slice(&plain).ok()
}

/// How many processes an earlier scan file holds the model's readings of, and by which provider
/// and model, for the warning when a scan without `--understand` replaces it. A file that holds
/// no reading has none to tell of.
fn readings_in(file: &serde_json::Value) -> Option<(usize, String)> {
    let read = file["processes"]
        .as_array()?
        .iter()
        .filter(|p| !p["reading"].is_null())
        .count();
    if read == 0 {
        return None;
    }
    let u = &file["understanding"];
    let by = [
        u["provider"].as_str().map(ProviderKind::named),
        u["model"].as_str(),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" ");
    Some((
        read,
        if by.is_empty() {
            "a model".to_string()
        } else {
            by
        },
    ))
}

async fn understand(
    audit: &Audit,
    args: &ScanArgs,
    root: &Path,
    name: &str,
    scanned: &mut Scanned,
    cx: &Context<'_>,
    lines: &mut Vec<String>,
) -> Outcome<()> {
    let Some(provider_arg) = args.provider else {
        return Err(usage("provider_missing", "--understand needs --provider"));
    };
    let given = model::ModelArgs {
        provider: provider_arg,
        model: args.model.as_deref(),
        base_url: args.base_url.as_deref(),
        key_env: args.key_env.as_deref(),
    };
    let model::Configured { config, key_var } = model::configured(
        &given,
        ", or run scan without --understand for the code facts alone",
    )?;
    let model = config.model.clone();
    // Where the requests go, as the provider will send them: the plan's hash binds it. The
    // provider is built now, before the preview, so a setting that cannot work is refused first.
    let address = model::address(&config)?;
    let kind = config.kind;
    let limit = model::time_limit(kind, args.model_timeout);
    let provider = model::built(config.clone(), limit)?;
    let length = model::has_model(&config, &address, limit).await?;
    let level = audit.config.privacy.level();
    let mut plan = cledion_scan::plan(scanned, root, level, &model, args.max_processes.max(1));
    // Ollama's context is decided now, before the yes, and the plan states it: one for the run.
    let context = (kind == ProviderKind::Ollama).then(|| {
        let all: Vec<&JsonRequest> = plan.requests.iter().map(|(_, r)| r).collect();
        cledion_llm::plan_context(&all, length)
    });
    for (_, r) in &mut plan.requests {
        r.context = context;
    }
    // Every request exactly as it is sent goes to a file the person reads, with where it goes and
    // the key's variable; the hash is over it.
    let processes = &scanned.file.processes;
    let requests: Vec<(String, &JsonRequest)> = plan
        .requests
        .iter()
        .map(|(i, r)| (format!("process {}", processes[*i].key), r))
        .collect();
    let text = plan_text(
        "scan --understand",
        &config,
        key_var.as_deref(),
        &[],
        &requests,
    );
    let hash = plan_hash(&text);
    let dir = audit.folder.path(SCAN_DIR);
    audit.folder.make_dirs(&dir)?;
    let plan_path = dir.join(format!("{name}{PLAN_SUFFIX}"));
    audit
        .folder
        .write(&plan_path, text.as_bytes(), Write::Replace, "the plan file")?;
    drop(text);
    let plan_rel = audit.folder.rel(&plan_path);
    let count = plan.requests.len();
    let over = plan.over_the_cap.len();
    let ask = format!(
        "{count} processes for {model} to read, sent to {} at {address}, {}: about {} tokens in \
         and {} out, {} at its list price{}; every request, masked, exactly as it is sent: \
         {plan_rel}",
        provider_name(config.kind),
        model::key_said(key_var.as_deref()),
        plan.input_tokens,
        plan.output_tokens,
        usd(plan.cost_usd),
        if over > 0 {
            format!("; {over} more past --max-processes are not read")
        } else {
            String::new()
        }
    );
    // Every file each process sends, by path and size, so the person sees them before a yes.
    let mut sent = Vec::new();
    for ((i, _), files) in plan.requests.iter().zip(&plan.files) {
        let listed: Vec<String> = files
            .iter()
            .map(|(path, bytes)| format!("{path} ({bytes} bytes)"))
            .collect();
        sent.push(format!(
            "  {} sends: {}",
            scanned.file.processes[*i].key,
            listed.join(", ")
        ));
    }
    if let Some(c) = &context {
        sent.push(model::context_said(c));
    }
    // The person approves this plan by its hash; a run whose plan differs sends nothing.
    approve(
        args.yes,
        args.plan.as_deref(),
        &hash,
        &ask,
        &sent,
        "the code, the --add file, the settings or the options",
    )?;
    lines.push(shown(&ask));
    lines.extend(sent.iter().map(|l| shown(l.as_str())));
    lines.push(format!("plan {hash}: approved, sent"));
    // Once the server refuses the key, nothing more is sent to it.
    let provider = cledion_llm::stopping_at_auth(provider);
    cledion_scan::understand(scanned, plan, provider.as_ref(), cx).await;
    if let Some(u) = scanned.file.understanding.as_mut() {
        // A refused key stops the run, and no read came back: either refuses and writes nothing.
        if u.calls_failed.contains_key("auth") {
            return Err(model::auth_refused(
                provider_name(kind),
                &address,
                key_var.as_deref(),
            ));
        }
        if u.processes_sent > 0 && u.processes_read == 0 {
            return Err(model::none_read(u, provider_name(kind), &address, limit));
        }
        u.address = Some(address);
        u.plan = Some(hash);
    }
    Ok(())
}

/// The provider as `--provider` names it.
pub(crate) fn provider_name(kind: ProviderKind) -> &'static str {
    kind.name()
}

/// What the person approves before a step sends anything to a model (`scan --understand`, `card
/// draft`), as `scan --understand`'s plan file holds it: the provider, the model, its address,
/// the variable the key is read from (a key the person did not see named is not sent), the
/// step's own `options`, and every request exactly as it will be sent, each with what it reads
/// and each text with its length in bytes so no two plans read alike. The key is not part of it.
pub(crate) fn plan_text(
    step: &str,
    config: &ProviderConfig,
    key_var: Option<&str>,
    options: &[String],
    requests: &[(String, &JsonRequest)],
) -> String {
    let n = requests.len();
    let mut out = format!(
        "The requests {step} sends for this plan, each exactly as it is sent.\n\
         provider: {}\nmodel: {}\nbase url: {}\nkey from: {}\n",
        config.kind.as_str(),
        config.model,
        config.base_url.as_deref().unwrap_or("(the provider's own)"),
        key_var.unwrap_or("(no key is sent)"),
    );
    for option in options {
        out.push_str(&format!("{option}\n"));
    }
    out.push_str(&format!("requests: {n}\n"));
    for (at, (reads, r)) in requests.iter().enumerate() {
        out.push_str(&format!(
            "\n=== request {} of {n}: {reads} ===\nmax tokens: {}\ntemperature: {}\n",
            at + 1,
            r.max_tokens,
            r.temperature
        ));
        if let Some(c) = &r.context {
            out.push_str(&context_lines(r, c));
        }
        let schema = serde_json::to_string_pretty(&r.schema).unwrap_or_default();
        for (what, text) in [
            ("system".to_string(), r.system.as_str()),
            ("user".to_string(), r.user.as_str()),
            (format!("schema {}", r.schema_name), schema.as_str()),
        ] {
            out.push_str(&format!("--- {what}, {} bytes ---\n{text}\n", text.len()));
        }
    }
    out
}

/// The context a request asks ollama for, as its plan states it: `num_ctx`, the one resend at
/// twice it when ollama cuts the request at half that context, and the model's length; or that
/// the request is not sent, as it needs more than the model has.
fn context_lines(r: &JsonRequest, c: &cledion_llm::Context) -> String {
    let length = match c.length {
        Some(length) => format!("model's context length: {length}\n"),
        None => "model's context length: not given by ollama\n".to_string(),
    };
    let needed = cledion_llm::context_needed(r).1;
    if needed > c.num_ctx {
        return format!(
            "not sent: it needs a context of {needed} tokens, more than the model has\n{length}"
        );
    }
    let again = match c.again {
        Some(again) => format!(
            "if ollama cuts it at half that context: sent once more, the same, with num_ctx: \
             {again}\n"
        ),
        None => "if ollama cuts it: not sent again\n".to_string(),
    };
    format!("num_ctx: {}\n{again}{length}", c.num_ctx)
}

/// The plan's hash, in hex: the SHA-256 of its text ([`plan_text`]), the plan file's for `scan
/// --understand`. The key's variable is part of it; the key is not.
pub(crate) fn plan_hash(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// The person's yes to a plan: `--yes` with the hash of the plan they were shown (`given`).
/// Without it, the refusal is the preview; with another hash, nothing is sent, and `changed` says
/// what can change a plan.
pub(crate) fn approve(
    yes: bool,
    given: Option<&str>,
    hash: &str,
    ask: &str,
    sent: &[String],
    changed: &str,
) -> Outcome<()> {
    match (yes, given) {
        (false, _) => Err(usage("yes_required", preview("", ask, hash, sent))),
        (true, None) => Err(usage(
            "yes_required",
            preview(
                "--yes needs --plan, the hash of the plan the person approved. ",
                ask,
                hash,
                sent,
            ),
        )),
        (true, Some(approved)) if approved != hash => Err(refused(
            "plan_changed",
            preview(
                &format!(
                    "the plan is not the one approved, so nothing was sent: {changed} changed \
                     since its preview. "
                ),
                ask,
                hash,
                sent,
            ),
        )),
        (true, Some(_)) => Ok(()),
    }
}

/// The preview of a plan, for a refusal: `why`, the count, tokens and cost, the command that
/// sends it, and what each request sends. Paths come from the repository, so every line is shown
/// with its control characters escaped.
pub(crate) fn preview(why: &str, ask: &str, hash: &str, sent: &[String]) -> String {
    std::iter::once(format!(
        "{why}{ask}: show the person this plan; to send exactly it, run the same command \
         again with --yes --plan {hash}"
    ))
    .chain(sent.iter().cloned())
    .map(|l| shown(&l))
    .collect::<Vec<_>>()
    .join("\n")
}

fn model_text(m: &ModelRef) -> String {
    match m {
        ModelRef::Literal(s) => s.clone(),
        ModelRef::Setting(s) => format!("from the setting {s}"),
        ModelRef::Constant {
            name,
            literal: Some(s),
        } => format!("{s} (the constant {name})"),
        ModelRef::Constant {
            name,
            literal: None,
        }
        | ModelRef::Variable(name) => format!("from the variable {name} (value not known)"),
        ModelRef::Unknown => "not known".to_string(),
    }
}

fn decision_text(d: Decision) -> &'static str {
    match d {
        Decision::CanMove => "can move",
        Decision::TestFirst => "test first",
        Decision::Keep => "keep",
    }
}

/// The most unexplained leads the summary lists.
const MAX_UNEXPLAINED_LISTED: usize = 50;

/// An unexplained lead's line.
fn unexplained_line(l: &Lead) -> String {
    format!(
        "  not explained: {}:{} {}{}{}",
        l.path,
        l.line,
        l.library,
        match l.kind {
            cledion_scan::model::LeadKind::Import => "",
            cledion_scan::model::LeadKind::ProviderUrl => " (provider address)",
            cledion_scan::model::LeadKind::KeyVariable => " (provider key read)",
            cledion_scan::model::LeadKind::ModelType => " (model base type)",
        },
        if l.priced {
            ""
        } else {
            " (not priced by this audit)"
        }
    )
}

/// The leads: how many, what explains them, the unexplained ones, and the refused entries.
fn leads_summary(file: &ScanFile) -> Vec<String> {
    let mut out = Vec::new();
    if file.leads.is_empty()
        && file.additions_rejected.is_empty()
        && file.additions_warned.is_empty()
    {
        return out;
    }
    let count = |s: LeadState| file.leads.iter().filter(|l| l.state == s).count();
    let unexplained: Vec<&Lead> = file
        .leads
        .iter()
        .filter(|l| l.state == LeadState::NotExplained)
        .collect();
    let no_call: Vec<&Lead> = file.leads.iter().filter(|l| l.no_call.is_some()).collect();
    out.push(format!(
        "AI libraries imported: {} places ({} explained by a call the scan found, {} by calls \
         added from reading, {}{} not explained)",
        file.leads.len(),
        count(LeadState::ExplainedByScan),
        count(LeadState::ExplainedByAgent) - no_call.len(),
        if no_call.is_empty() {
            String::new()
        } else {
            format!("{} read as no model call, ", no_call.len())
        },
        unexplained.len()
    ));
    for l in unexplained.iter().take(MAX_UNEXPLAINED_LISTED) {
        out.push(unexplained_line(l));
    }
    if unexplained.len() > MAX_UNEXPLAINED_LISTED {
        out.push(format!(
            "  and {} more",
            unexplained.len() - MAX_UNEXPLAINED_LISTED
        ));
    }
    for l in no_call.iter().take(MAX_UNEXPLAINED_LISTED) {
        out.push(format!(
            "  read: no model call here: {} ({}:{} {})",
            l.no_call.as_deref().unwrap_or(""),
            l.path,
            l.line,
            l.library
        ));
    }
    if no_call.len() > MAX_UNEXPLAINED_LISTED {
        out.push(format!(
            "  and {} more read as no model call",
            no_call.len() - MAX_UNEXPLAINED_LISTED
        ));
    }
    for r in &file.additions_rejected {
        let more = match (&r.counted, &r.left_out) {
            (Some(at), _) => format!("; the call is counted at {at}"),
            (None, Some(why)) => format!("; the scan left the file out ({why})"),
            (None, None) => String::new(),
        };
        out.push(format!(
            "  {} {} rejected: {} ({}:{}){more}",
            match r.list {
                AdditionList::Calls => "addition",
                AdditionList::NoCalls => "no_calls entry",
            },
            r.index,
            r.code.as_str(),
            r.path,
            r.line
        ));
    }
    for w in &file.additions_warned {
        out.push(format!(
            "  addition {} kept with a warning: {} ({}:{}); check the call reaches a model; the \
             methods the catalog knows: {}",
            w.index,
            w.code.as_str(),
            w.path,
            w.line,
            w.methods.join(", ")
        ));
    }
    if file.call_sites.is_empty() && !unexplained.is_empty() {
        out.push(
            "No AI call was found, but AI libraries are imported: this zero is not trustworthy \
             until the places above are read (kit/AGENTS.md, \"Checking a scan\")."
                .to_string(),
        );
    }
    out
}

/// What to check by hand, in a sentence.
fn check_text(c: TracerCheck) -> &'static str {
    match c {
        TracerCheck::NoStartFile => {
            "find the command that starts each process (a Dockerfile CMD, a Procfile, a compose \
             file, a package.json script) and put the tracer on it"
        }
        TracerCheck::SeveralProcesses => {
            "more than one process starts here: put the tracer on each one's start command, not \
             only on one"
        }
        TracerCheck::BuildOutput => {
            "a start file is build output, ignored by git or not built yet: put the tracer on \
             the command that runs it after the build"
        }
        TracerCheck::ProviderAddress => {
            "a string holds a provider's address (a lead of kind provider_url): no guide records \
             a raw HTTP call that uses it"
        }
    }
}

/// One place no guide covers yet, in words.
fn gap_text(kind: TracerGapKind) -> &'static str {
    match kind {
        TracerGapKind::EdgeRuntime => "Edge route",
        TracerGapKind::Browser => "call from the browser",
        TracerGapKind::RawHttp => "raw HTTP call",
        TracerGapKind::TsxCommonjs => "openai under tsx in CommonJS",
    }
}

/// The tracer step: for each language, its start files, what to do, the places no guide covers,
/// and what to check; then the processes each Procfile starts.
fn tracer_summary(t: &TracerStep) -> Vec<String> {
    let mut out = Vec::new();
    for (lang, entry) in [("python", &t.python), ("node", &t.node)] {
        let Some(e) = entry else {
            continue;
        };
        let place = match (&e.file, e.candidates.as_slice()) {
            (Some(f), _) => format!("start file {f}"),
            (None, []) => "no start file found".to_string(),
            (None, c) => format!("possible start files: {}", c.join(", ")),
        };
        out.push(format!("tracer ({lang}): {place}"));
        if !e.others.is_empty() {
            out.push(format!(
                "  other starts that use an AI library: {}",
                e.others.join(", ")
            ));
        }
        if !e.built.is_empty() {
            out.push(format!(
                "  build output, ignored by git or not built yet: {}",
                e.built.join(", ")
            ));
        }
        out.push(format!("  {}", e.line));
        if !e.not_covered.is_empty() {
            let places: Vec<String> = e
                .not_covered
                .iter()
                .map(|g| format!("{} ({})", gap_text(g.what), g.path))
                .collect();
            out.push(format!("  not covered yet: {}", places.join(", ")));
        }
        for c in &e.checks {
            out.push(format!("  check: {}", check_text(*c)));
        }
    }
    let mut procfiles: Vec<(&str, Vec<String>)> = Vec::new();
    for s in &t.starts {
        let named = match &s.file {
            Some(f) => format!("{} ({f})", s.name),
            None => s.name.clone(),
        };
        match procfiles.iter_mut().find(|(p, _)| *p == s.path) {
            Some((_, names)) => names.push(named),
            None => procfiles.push((&s.path, vec![named])),
        }
    }
    for (path, names) in procfiles {
        out.push(format!("processes started by {path}: {}", names.join(", ")));
    }
    out
}

/// One block per process, then the totals.
pub fn summary(file: &ScanFile) -> Vec<String> {
    let mut out = Vec::new();
    for p in &file.processes {
        let sites: Vec<_> = p
            .call_sites
            .iter()
            .filter_map(|i| file.call_sites.get(*i as usize))
            .collect();
        let line = sites.first().map_or(0, |s| s.line);
        out.push(format!(
            "{}::{} (line {line}){}",
            p.path,
            p.function,
            if p.approximate {
                ", found through a wrapper"
            } else {
                ""
            }
        ));
        let purpose = match (&p.reading, p.read_status) {
            (Some(r), _) => r.purpose.clone(),
            // No model described the code; the process itself may well call one.
            (None, ReadStatus::NotReadByAModel) => {
                "not described: no model read the code (`scan --understand` describes it)"
                    .to_string()
            }
            (None, ReadStatus::AnswerInvalid) => {
                "the model's answer failed the schema twice".to_string()
            }
            (None, ReadStatus::CallFailed) => format!(
                "the model call failed ({})",
                p.read_error.as_deref().unwrap_or("unknown")
            ),
            (None, ReadStatus::OverTheCap) => "not read: past --max-processes".to_string(),
            (None, ReadStatus::Read) => String::new(),
        };
        out.push(format!("  what it does: {purpose}"));
        let models: Vec<String> = sites.iter().map(|s| model_text(&s.model)).collect();
        out.push(format!("  model: {}", models.join("; ")));
        let reasons: Vec<&str> = p.outcome.reasons.iter().map(|r| r.rule.as_str()).collect();
        out.push(format!(
            "  outcome: {} ({})",
            decision_text(p.outcome.decision),
            reasons.join(", ")
        ));
        if let Some(c) = &p.outcome.candidate {
            out.push(format!("  candidate: {c}"));
        }
        if !p.disagrees.is_empty() {
            out.push(format!(
                "  the model's reading disagrees with the code on: {}",
                p.disagrees.join(", ")
            ));
        }
        for problem in &p.problems {
            let kind = serde_json::to_value(problem.kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default();
            out.push(format!(
                "  problem: {kind}, {}:{}",
                problem.path, problem.line
            ));
        }
    }
    let count = |d: Decision| {
        file.processes
            .iter()
            .filter(|p| p.outcome.decision == d)
            .count()
    };
    out.push(format!(
        "{} processes: {} can move, {} test first, {} keep; {} call sites, {} wrappers",
        file.processes.len(),
        count(Decision::CanMove),
        count(Decision::TestFirst),
        count(Decision::Keep),
        file.call_sites.len(),
        file.wrappers.len()
    ));
    out.push(format!(
        "files scanned: {} ({})",
        file.counts.scanned,
        file.counts
            .files_by_language
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if !file.files_left_out.is_empty() {
        out.push(format!(
            "files left out by the scan's rules: {} (minified by name, too large, past their \
             steps or excluded)",
            file.files_left_out.len()
        ));
        for f in file.files_left_out.iter().take(MAX_UNEXPLAINED_LISTED) {
            out.push(format!("  {} ({})", f.path, f.reason));
        }
        if file.files_left_out.len() > MAX_UNEXPLAINED_LISTED {
            out.push(format!(
                "  and {} more",
                file.files_left_out.len() - MAX_UNEXPLAINED_LISTED
            ));
        }
    }
    out.extend(leads_summary(file));
    let added: Vec<_> = file
        .call_sites
        .iter()
        .filter(|s| s.found_by == FoundBy::Agent)
        .collect();
    if !added.is_empty() {
        out.push(format!("calls added from reading: {}", added.len()));
        for s in added {
            out.push(format!(
                "  {}:{} {} {}{}{}",
                s.path,
                s.line,
                s.library,
                s.method,
                if s.priced {
                    ""
                } else if s.without_lead {
                    " (not priced by this audit, added without a lead)"
                } else {
                    " (not priced by this audit)"
                },
                s.reason
                    .as_deref()
                    .map(|r| format!(": {r}"))
                    .unwrap_or_default()
            ));
        }
    }
    if !file.key_places.is_empty() {
        out.push(format!(
            "keys written in the code ({}), places only:",
            file.key_places.len()
        ));
        for k in &file.key_places {
            out.push(format!("  {}:{} ({})", k.path, k.line, k.kind));
        }
    }
    if !file.counts.not_scanned.is_empty() {
        out.push(format!(
            "not scanned: {}",
            file.counts
                .not_scanned
                .iter()
                .map(|(k, v)| format!("{k} {v}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out.extend(tracer_summary(&file.tracer));
    if let Some(u) = &file.understanding {
        // A 1.1.0 file does not count the processes sent.
        let read = if u.processes_sent >= u.processes_read {
            format!("{} of {}", u.processes_read, u.processes_sent)
        } else {
            u.processes_read.to_string()
        };
        out.push(format!(
            "read by {} {}: {read} processes, {} tokens in and {} out, {}",
            ProviderKind::named(&u.provider),
            u.model,
            u.input_tokens,
            u.output_tokens,
            usd(u.cost_usd)
        ));
        let failures = model::failures_explained(u, None);
        if !failures.is_empty() {
            out.push(format!("  not read: {failures}"));
        }
        // What ollama did not tell, so what was not checked of the readings kept.
        for w in &file.warnings {
            if matches!(
                w.code,
                WarningCode::ContextUnchecked | WarningCode::PromptUncounted
            ) {
                out.push(format!("  {}", w.message));
            }
        }
    }
    // Paths come from the repository: a control or format character in one is shown, never sent
    // to the terminal. The scan file keeps them as they are.
    out.into_iter().map(|l| shown(&l)).collect()
}

/// A summary or preview line with each character that does not print as itself written as an
/// escape (`\u{1b}`, `\u{202e}`): see [`hidden`].
pub(crate) fn shown(line: &str) -> String {
    line.chars()
        .map(|c| {
            if hidden(c) {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Whether `c` acts on the text around it instead of printing: a control character, a format
/// character (Unicode's Cf: the bidirectional controls, which can show a name reordered, the
/// zero-width ones, the soft hyphen, the tags), a line or paragraph separator, or a character
/// that shows as nothing though Unicode does not call it a format character (the combining
/// grapheme joiner, the Hangul fillers, the variation selectors).
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{034f}'
                | '\u{115f}'..='\u{1160}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{ffa0}'
                | '\u{e0100}'..='\u{e01ef}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061c}'
                | '\u{06dd}'
                | '\u{070f}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08e2}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0001}'
                | '\u{e0020}'..='\u{e007f}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_model_from_a_variable_says_its_value_is_not_known() {
        assert_eq!(
            model_text(&ModelRef::Variable("model".into())),
            "from the variable model (value not known)"
        );
        let unknown_constant = ModelRef::Constant {
            name: "MODEL".into(),
            literal: None,
        };
        assert_eq!(
            model_text(&unknown_constant),
            "from the variable MODEL (value not known)"
        );
    }

    #[test]
    fn names_are_safe_for_a_file() {
        assert_eq!(safe_name("my repo"), "my-repo");
        assert_eq!(safe_name("..x"), "x");
        assert_eq!(safe_name(""), "repository");
        assert_eq!(name_of_url("https://git.example.test/team/app.git"), "app");
        assert_eq!(name_of_url("git@git.example.test:team/app.git"), "app");
        assert_eq!(name_of_url("file:///tmp/x/bare.git/"), "bare");
    }

    /// A clones folder the tool cannot hold, or an earlier clone it cannot remove, refuses with
    /// `write_failed` and the system's error in `error.details`, as every `write_failed` does.
    #[cfg(unix)]
    #[test]
    fn a_clones_folder_that_cannot_be_held_or_cleared_gives_the_systems_error() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let audit = Audit::open(&crate::commands::review::tests::init(tmp.path())).unwrap();
        let repos = audit.folder.path(REPOS_DIR);

        // A file where the clones folder goes.
        std::fs::write(&repos, "").unwrap();
        let e = held_repos(&audit).err().unwrap();
        assert_eq!(e.code(), "write_failed", "{e}");
        let details = e.details().unwrap_or_else(|| panic!("no details: {e}"));
        assert!(details["kind"].is_string(), "{details}");
        std::fs::remove_file(&repos).unwrap();

        // An earlier clone in a folder that lets nothing in it be removed.
        let held = repos.join("old").join("app");
        std::fs::create_dir_all(&held).unwrap();
        std::fs::write(held.join("main.py"), "").unwrap();
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o500)).unwrap();
        let removed = remove_clone(&audit, "old");
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700)).unwrap();
        let Err(e) = removed else {
            // Run as root: a mode does not keep it out, so there is nothing to show.
            return;
        };
        assert_eq!(e.code(), "write_failed", "{e}");
        assert_eq!(
            e.details(),
            Some(serde_json::json!({"os_error": 13, "kind": "permission_denied"}))
        );
    }

    #[test]
    fn a_source_is_compared_as_written_and_a_windows_folder_in_any_case() {
        assert!(same_source("/srv/one/app", "/srv/one/app"));
        assert!(!same_source("/srv/one/app", "/srv/two/app"));
        // An address is compared as written, on every system.
        assert!(!same_source(
            "https://git.example.test/Team/App",
            "https://git.example.test/team/app"
        ));
        #[cfg(windows)]
        {
            assert!(same_source(r"C:\Work\App", r"c:\work\app"));
            assert!(!same_source(r"C:\Work\App", r"C:\Work\Other"));
        }
        #[cfg(not(windows))]
        assert!(!same_source("/srv/One/App", "/srv/one/app"));
    }

    #[test]
    fn a_url_with_a_password_or_an_option_is_refused() {
        assert!(checked_url("https://git.example.test/a.git").is_ok());
        assert!(checked_url("ssh://git@git.example.test/a.git").is_ok());
        assert!(checked_url("git@git.example.test:team/a.git").is_ok());
        assert!(checked_url("https://user@git.example.test/a.git").is_err());
        assert!(checked_url("https://user:pw@git.example.test/a.git").is_err());
        assert!(checked_url("ssh://git:pw@git.example.test/a.git").is_err());
        assert!(checked_url("--upload-pack=x").is_err());
        assert!(checked_url("ext::sh -c x").is_err());
        assert!(checked_url("ftp://git.example.test/a").is_err());
    }

    use cledion_llm::JsonRequest;

    fn request(user: &str) -> JsonRequest {
        JsonRequest {
            schema_name: "s".into(),
            system: "the system text".into(),
            user: user.into(),
            schema: serde_json::json!({"type": "object"}),
            max_tokens: 10,
            temperature: 0.0,
            context: None,
        }
    }

    /// The hash of a plan of one request per `users`, its key read from `key_var`.
    fn hash_of(config: &ProviderConfig, key_var: Option<&str>, users: &[&str]) -> String {
        let requests: Vec<JsonRequest> = users.iter().copied().map(request).collect();
        let requests: Vec<(String, &JsonRequest)> = requests
            .iter()
            .enumerate()
            .map(|(i, r)| (format!("process p{i}"), r))
            .collect();
        plan_hash(&plan_text(
            "scan --understand",
            config,
            key_var,
            &[],
            &requests,
        ))
    }

    #[test]
    fn the_plans_hash_binds_every_request_and_where_it_goes() {
        let config = ProviderConfig {
            kind: ProviderKind::OpenAiCompatible,
            model: "local".into(),
            base_url: Some("http://127.0.0.1:9".into()),
            api_key: None,
        };
        let hash = |c: &ProviderConfig, users: &[&str]| hash_of(c, None, users);
        let approved = hash(&config, &["a", "b"]);
        assert_eq!(approved.len(), 64);
        assert_eq!(approved, hash(&config, &["a", "b"]));
        for users in [
            &["a", "c"][..],
            &["b", "a"][..],
            &["a"][..],
            &["a", "b", "b"][..],
        ] {
            assert_ne!(approved, hash(&config, users), "{users:?}");
        }
        let others = [
            ProviderConfig {
                model: "local-2".into(),
                ..config.clone()
            },
            ProviderConfig {
                base_url: Some("http://127.0.0.1:10".into()),
                ..config.clone()
            },
            ProviderConfig {
                kind: ProviderKind::Ollama,
                ..config.clone()
            },
        ];
        for other in &others {
            assert_ne!(approved, hash(other, &["a", "b"]), "{other:?}");
        }
        // The key says who pays, not what is sent or where; the variable it is read from is
        // approved with the rest, so a key the preview did not name is not sent.
        let keyed = ProviderConfig {
            api_key: Some("not-a-real-key".into()),
            ..config.clone()
        };
        assert_eq!(approved, hash(&keyed, &["a", "b"]));
        let named = |var| hash_of(&keyed, Some(var), &["a", "b"]);
        assert_ne!(approved, named("OPENAI_API_KEY"));
        assert_ne!(named("OPENAI_API_KEY"), named("LOCAL_MODEL_KEY"));
        // A step's own options are approved with the rest: card draft's --replace.
        let one = request("a");
        let with = |option: &str| {
            plan_hash(&plan_text(
                "card draft",
                &config,
                None,
                &[option.to_string()],
                &[("process p0".to_string(), &one)],
            ))
        };
        assert_ne!(with("replace: no"), with("replace: yes"));
    }

    #[test]
    fn the_preview_escapes_control_characters_and_names_the_plan() {
        let sent =
            vec!["  code:app/\u{1b}[2Jx.py::f sends: app/\u{1b}[2Jx.py (10 bytes)".to_string()];
        let text = preview("", "1 processes for local to read", &"0".repeat(64), &sent);
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(text.contains("app/\\u{1b}[2Jx.py (10 bytes)"), "{text}");
        assert!(
            text.contains(&format!("--yes --plan {}", "0".repeat(64))),
            "{text}"
        );
        assert_eq!(text.lines().count(), 2, "{text}");
    }

    /// Characters that change how a line is laid out without printing: the bidirectional
    /// controls, the zero-width ones and the other format characters, and the line separators.
    const LAYOUT: &str = "\u{202e}\u{202a}\u{2066}\u{2069}\u{200e}\u{200f}\u{200b}\u{200d}\u{2060}\
                          \u{feff}\u{00ad}\u{061c}\u{2028}\u{e0001}";

    #[test]
    fn the_preview_escapes_bidirectional_and_other_format_characters() {
        let name: String = LAYOUT.chars().map(|c| format!("x{c}")).collect();
        let sent = vec![format!(
            "  code:app/{name}.py::f sends: app/{name}.py (10 bytes)"
        )];
        let text = preview("", "1 processes for local to read", &"0".repeat(64), &sent);
        for c in LAYOUT.chars() {
            assert!(!text.contains(c), "{:?} is raw in {text:?}", c);
            assert!(
                text.contains(&c.escape_default().to_string()),
                "{:?} is not escaped in {text:?}",
                c
            );
        }
        // A name that reads right to left from U+202E on reads as written once escaped.
        assert_eq!(shown("notes\u{202e}txt.py"), "notes\\u{202e}txt.py");
        assert_eq!(text.lines().count(), 2, "{text}");
    }

    /// Characters that print as nothing though Unicode does not call them format characters:
    /// the Hangul fillers, the variation selectors and the combining grapheme joiner.
    const BLANK: &str = "\u{034f}\u{115f}\u{1160}\u{3164}\u{ffa0}\u{fe00}\u{fe07}\u{fe0f}\
                         \u{e0100}\u{e0150}\u{e01ef}";

    #[test]
    fn the_preview_escapes_fillers_and_variation_selectors() {
        for c in BLANK.chars() {
            let name = format!("app/a{c}b.py");
            let line = shown(&name);
            assert!(!line.contains(c), "{:?} is raw in {line:?}", c);
            assert!(
                line.contains(&c.escape_default().to_string()),
                "{:?} is not escaped in {line:?}",
                c
            );
        }
        // A letter with an accent made of two characters is left as it is.
        assert_eq!(shown("cafe\u{301}.py"), "cafe\u{301}.py");
    }
}
