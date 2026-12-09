//! `scan`: reads a repository's code, never runs it, never writes inside it; writes
//! `scan/<name>.json.sealed` (the JSON file, sealed) under the audit's key. With `--understand`, the company's own model
//! reads each process, after the count, tokens and cost are printed and `--yes` confirms them.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use cledion_crypto::MasterKey;
use cledion_engine::held::{HeldDir, Kind as HeldKind};
use cledion_engine::Clock;
use cledion_llm::{ProviderConfig, ProviderKind};
use cledion_scan::model::{
    Addition, Additions, Decision, Lead, LeadState, ModelRef, ReadStatus, ScanFile,
};
use cledion_scan::rules::{self, Context};
use cledion_scan::{Options, Scanned};

use crate::cli::{ProviderArg, ScanArgs};
use crate::commands::{read_given, usd, Audit};
use crate::failure::{cannot_read, code_of, refused, usage, Failure, Outcome};
use crate::folder::{no_link_in_path, Write, KEY_ENV};
use crate::Done;

/// The purpose the scan file is sealed under.
pub const SEAL_PURPOSE: &str = "audit-scan";
pub const SCAN_DIR: &str = "scan";
pub const REPOS_DIR: &str = "repos";
/// The scan file's ending: it is JSON, sealed with the audit's key.
pub const SCAN_SUFFIX: &str = ".json.sealed";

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

/// `repos/`, held from the audit folder's root.
fn held_repos(audit: &Audit) -> Outcome<HeldDir> {
    audit
        .folder
        .held_root()?
        .child(REPOS_DIR)
        .map_err(|_| refused("write_failed", "the clones folder cannot be held"))
}

/// Removes `repos/<name>` through the held `repos/`, so a folder swapped for a link meanwhile is
/// never followed.
fn remove_clone(audit: &Audit, name: &str) -> Outcome<()> {
    held_repos(audit)?
        .remove_dir_all(name)
        .map_err(|_| refused("write_failed", "the earlier clone cannot be removed"))?;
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
fn clone(audit: &Audit, url: &str) -> Outcome<(PathBuf, String)> {
    checked_url(url)?;
    let name = name_of_url(url);
    let folder = &audit.folder;
    let repos = folder.path(REPOS_DIR);
    folder.make_dirs(&repos)?;
    let target = repos.join(&name);
    no_link_in_path(&target)?;
    match held_repos(audit)?
        .entry(&name)
        .map_err(cannot_read("the clones folder"))?
    {
        None => {}
        Some(e) if e.kind == HeldKind::Dir => remove_clone(audit, &name)?,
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
        let _ = remove_clone(audit, &name);
        return Err(refused(
            "git_clone_failed",
            format!(
                "git clone ended with code {}",
                status.code().map_or("none".to_string(), |c| c.to_string())
            ),
        ));
    }
    Ok((target, name))
}

fn provider_config(args: &ScanArgs, provider: ProviderArg) -> Outcome<ProviderConfig> {
    let (kind, default_env) = match provider {
        ProviderArg::Anthropic => (ProviderKind::Anthropic, Some("ANTHROPIC_API_KEY")),
        ProviderArg::Openai => (ProviderKind::OpenAi, Some("OPENAI_API_KEY")),
        ProviderArg::Ollama => (ProviderKind::Ollama, None),
        ProviderArg::OpenaiCompatible => (ProviderKind::OpenAiCompatible, None),
    };
    let env = args.key_env.clone().or(default_env.map(str::to_string));
    if env.as_deref() == Some(KEY_ENV) {
        return Err(usage(
            "key_env_invalid",
            "--key-env names the store key's variable: name the model's own",
        ));
    }
    let api_key = match &env {
        Some(name) => match std::env::var(name) {
            Ok(v) if !v.trim().is_empty() => Some(v),
            _ => {
                return Err(refused(
                    "model_key_missing",
                    format!(
                        "the environment variable {name} is not set: set it, or run scan \
                         without --understand for the code facts alone"
                    ),
                ))
            }
        },
        None => None,
    };
    let model = args
        .model
        .clone()
        .unwrap_or_else(|| cledion_llm::default_model(kind).to_string());
    Ok(ProviderConfig {
        kind,
        model,
        base_url: args.base_url.clone(),
        api_key,
    })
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

/// Whether a given file is an object, and every item of its `list` an object: serde would also
/// take a struct written as an array (`[[]]`).
fn objects_only(bytes: &[u8], list: &str) -> bool {
    let Ok(serde_json::Value::Object(top)) = serde_json::from_slice(bytes) else {
        return false;
    };
    match top.get(list) {
        Some(serde_json::Value::Array(items)) => items.iter().all(serde_json::Value::is_object),
        _ => true,
    }
}

/// The `--add` file, read and parsed strictly: a file that does not parse refuses the run.
fn additions(path: &Path) -> Outcome<Vec<Addition>> {
    let bytes = read_given(path, MAX_ADDITIONS_BYTES, "the additions file")?;
    let parsed: Additions = serde_json::from_slice(&bytes).map_err(|e| {
        refused(
            "additions_invalid",
            format!(
                "the additions file {}: it must be {{\"calls\": [...]}}, each call with path, \
                 line, text, call, library, method and explains, and nothing else",
                json_problem(&e)
            ),
        )
    })?;
    if !objects_only(&bytes, "calls") {
        return Err(refused(
            "additions_invalid",
            "the additions file must be {\"calls\": [...]}, an object whose calls are objects, \
             not arrays",
        ));
    }
    Ok(parsed.calls)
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

/// The folder to scan and its name: the folder given, or the `--git` repository cloned.
fn source(audit: &Audit, args: &ScanArgs) -> Outcome<(PathBuf, String)> {
    match (&args.folder, &args.git) {
        (_, Some(url)) => clone(audit, url),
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
            let name = abs
                .file_name()
                .map(|n| safe_name(&n.to_string_lossy()))
                .unwrap_or_else(|| "repository".to_string());
            Ok((abs, name))
        }
        (None, None) => Err(usage("scan_folder_missing", "give a folder or --git")),
    }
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
        None => Vec::new(),
    };

    // The files given are read before anything is cloned.
    let (root, name) = source(audit, args)?;
    let b = bundled()?;
    let cx = Context {
        rules: &b.rules,
        estimates: &b.estimates,
        money: &b.money,
    };
    let opts = Options {
        include_tests: args.include_tests,
        additions: added,
        ..Options::default()
    };
    let mut scanned = cledion_scan::scan(&root, &name, Clock::System.iso(), &opts, &cx)
        .map_err(|e| refused(e.code(), e.to_string()))?;

    let mut lines = Vec::new();
    if args.understand {
        understand(audit, args, &root, &mut scanned, &cx, &mut lines).await?;
    }

    let path = audit
        .folder
        .path(SCAN_DIR)
        .join(format!("{name}{SCAN_SUFFIX}"));
    audit.folder.make_dirs(&audit.folder.path(SCAN_DIR))?;
    let plain = crate::records::pretty(&scanned.file)?;
    let sealed = master.seal(SEAL_PURPOSE, &plain);
    drop(plain);
    audit
        .folder
        .write(&path, &sealed, Write::Replace, "the scan file")?;
    let rel = audit.folder.rel(&path);

    lines.extend(summary(&scanned.file));
    lines.push(format!("written {rel}, sealed under the audit's key"));
    let result =
        serde_json::to_value(&scanned.file).map_err(|_| Failure::Unexpected { kind: "json" })?;
    Ok(Done { result, lines })
}

async fn understand(
    audit: &Audit,
    args: &ScanArgs,
    root: &Path,
    scanned: &mut Scanned,
    cx: &Context<'_>,
    lines: &mut Vec<String>,
) -> Outcome<()> {
    let Some(provider_arg) = args.provider else {
        return Err(usage("provider_missing", "--understand needs --provider"));
    };
    let config = provider_config(args, provider_arg)?;
    let model = config.model.clone();
    let level = audit.config.privacy.level();
    let plan = cledion_scan::plan(scanned, root, level, &model, args.max_processes.max(1));
    let count = plan.requests.len();
    let over = plan.over_the_cap.len();
    let ask = format!(
        "{count} processes for {model} to read: about {} tokens in and {} out, {} at its list price{}",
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
    if !args.yes {
        return Err(usage(
            "yes_required",
            format!(
                "{ask}: run it again with --yes to send them\n{}",
                sent.join("\n")
            ),
        ));
    }
    lines.push(ask);
    lines.extend(sent);
    let provider = cledion_llm::build(config, cledion_engine::http_client()?).map_err(|e| {
        refused(
            &code_of(e.code()),
            "the model provider is not allowed or not valid",
        )
    })?;
    cledion_scan::understand(scanned, plan, provider.as_ref(), cx).await;
    Ok(())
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
        } => format!("from the constant {name}"),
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
        if l.kind == cledion_scan::model::LeadKind::ProviderUrl {
            " (provider address)"
        } else {
            ""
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
    if file.leads.is_empty() && file.additions_rejected.is_empty() {
        return out;
    }
    let count = |s: LeadState| file.leads.iter().filter(|l| l.state == s).count();
    let unexplained: Vec<&Lead> = file
        .leads
        .iter()
        .filter(|l| l.state == LeadState::NotExplained)
        .collect();
    out.push(format!(
        "AI libraries imported: {} places ({} explained by a call the scan found, {} by calls \
         added from reading, {} not explained)",
        file.leads.len(),
        count(LeadState::ExplainedByScan),
        count(LeadState::ExplainedByAgent),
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
    for r in &file.additions_rejected {
        out.push(format!(
            "  addition {} rejected: {} ({}:{})",
            r.index,
            r.code.as_str(),
            r.path,
            r.line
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
            (None, ReadStatus::NotReadByAModel) => "not read by a model".to_string(),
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
    out.extend(leads_summary(file));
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
    for (lang, entry) in [("python", &file.tracer.python), ("node", &file.tracer.node)] {
        if let Some(e) = entry {
            let place = match (&e.file, e.candidates.as_slice()) {
                (Some(f), _) => f.clone(),
                (None, []) => "no entry file found".to_string(),
                (None, c) => format!("one of {}", c.join(", ")),
            };
            out.push(format!("tracer ({lang}): {place}: {}", e.line));
        }
    }
    if let Some(u) = &file.understanding {
        out.push(format!(
            "read by {} {}: {} processes, {} tokens in and {} out, {}",
            u.provider,
            u.model,
            u.processes_read,
            u.input_tokens,
            u.output_tokens,
            usd(u.cost_usd)
        ));
    }
    // Paths come from the repository: a control character in one is shown, never sent to the
    // terminal. The scan file keeps them as they are.
    out.into_iter().map(|l| shown(&l)).collect()
}

/// A summary line with each control character written as an escape (`\u{1b}`).
fn shown(line: &str) -> String {
    line.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_safe_for_a_file() {
        assert_eq!(safe_name("my repo"), "my-repo");
        assert_eq!(safe_name("..x"), "x");
        assert_eq!(safe_name(""), "repository");
        assert_eq!(name_of_url("https://git.example.test/team/app.git"), "app");
        assert_eq!(name_of_url("git@git.example.test:team/app.git"), "app");
        assert_eq!(name_of_url("file:///tmp/x/bare.git/"), "bare");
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
}
