//! `verdict`: runs `cledion verdict` on a process's exchange folder and imports the verdict.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cledion_engine::{Engine, VerdictView, MAX_VERDICT_BYTES};
use serde::Deserialize;
use serde_json::error::Category;
use serde_json::{json, Value};

use crate::cli::VerdictArgs;
use crate::commands::{
    export_test_set, newest_answers, process, quoted, read_given, read_json_given, Audit, Process,
};
use crate::failure::{cannot_write, refused, Failure, Outcome};
use crate::folder::{AuditDir, Write, KEY_ENV, PREDICTIONS_FILES};
use crate::Done;

/// A test set, predictions or labels file copied into the exchange folder.
const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// What `cledion` is given of this environment: never the store key or a source's key.
const PASSED: [&str; 14] = [
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TZ",
    "SYSTEMROOT",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
];

fn executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// The `cledion` the kit runs, found in the PATH's absolute folders.
// A relative or empty PATH entry is refused: it would run whatever the current folder holds.
fn find_cledion(path: Option<OsString>) -> Outcome<Option<PathBuf>> {
    let names: &[&str] = if cfg!(windows) {
        &["cledion.exe", "cledion.cmd", "cledion.bat"]
    } else {
        &["cledion"]
    };
    let Some(path) = path else {
        return Ok(None);
    };
    let dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
    if dirs.iter().any(|d| !d.is_absolute()) {
        return Err(refused(
            "path_entry_relative",
            "the PATH holds a relative or empty entry: remove it, or import a verdict with --file",
        ));
    }
    Ok(dirs
        .iter()
        .flat_map(|dir| names.iter().map(move |n| dir.join(n)))
        .find(|p| executable(p)))
}

/// Copies `names` into the exchange folder; the SHA-256 of each file's bytes as written.
fn copy_into(
    folder: &AuditDir,
    from: &Path,
    names: &[&str],
    to: &Path,
    what: &str,
) -> Outcome<Vec<String>> {
    use sha2::{Digest as _, Sha256};
    let mut hashes = Vec::new();
    for name in names {
        let bytes = read_given(&from.join(name), MAX_FILE_BYTES, what)?;
        folder.write(
            &to.join(name),
            &bytes,
            Write::Replace,
            "the exchange folder",
        )?;
        hashes.push(hex::encode(Sha256::digest(&bytes)));
    }
    Ok(hashes)
}

/// What this run gave `cledion`, hashed before it runs: the predictions and the labels.
struct Supplied {
    predictions_sha256: String,
    labels_sha256: String,
}

/// The newest answers' exchange folder, made from the kept files.
fn exchange(folder: &AuditDir, engine: &Engine, p: &Process) -> Outcome<(PathBuf, Supplied)> {
    let view = newest_answers(engine, p)?;
    let labels = folder.labels(&p.slug, &view.id);
    if !labels.join("labels.json").is_file() {
        return Err(refused(
            "labels_missing",
            "the cases are not all settled: settle import both people's answers first",
        ));
    }
    let set = export_test_set(folder, engine, p, &view.test_set_id)?;
    let answers = folder.answers(&p.slug, &view.id);
    let dest = folder.exchange(&p.slug, &view.id);
    copy_into(
        folder,
        &set,
        &["cases.jsonl", "manifest.json"],
        &dest,
        "the test set",
    )?;
    let predictions = copy_into(folder, &answers, &PREDICTIONS_FILES, &dest, "the answers")?;
    let labels = copy_into(
        folder,
        &labels,
        &["labels.json", "labels.jsonl"],
        &dest,
        "the labels",
    )?;
    // A verdict an earlier run left must never pass for this run's. It is removed by name in the
    // exchange folder held open, so a folder swapped for a link after the last copy is refused.
    if let Some(held) = folder.held_at(&dest)? {
        held.remove_file("verdict.json")
            .map_err(cannot_write("the exchange folder"))?;
    }
    let supplied = Supplied {
        predictions_sha256: predictions[0].clone(),
        labels_sha256: labels[0].clone(),
    };
    Ok((dest, supplied))
}

/// The members of a verdict the kit checks. serde refuses a member given twice, which a `Value`
/// would read as the last of the two.
#[derive(Deserialize)]
struct Checked {
    predictions_sha256: Option<Value>,
    labels_sha256: Option<Value>,
    run: Option<CheckedRun>,
}

#[derive(Deserialize)]
struct CheckedRun {
    margin: Option<Value>,
    bar: Option<Value>,
}

/// Refuses a result that does not name this run's exchange: the predictions and labels it was
/// given, by their hashes, and the margin and gate 2's bar, each given once.
// The numbers compare exactly: serde_json's `float_roundtrip` reads each as the f64 it names.
fn names_this_exchange(bytes: &[u8], supplied: &Supplied, margin: f64, bar: f64) -> Outcome<()> {
    let result: Checked = serde_json::from_slice(bytes).map_err(|e| match e.classify() {
        Category::Data => refused(
            "verdict_invalid",
            "the verdict file gives a checked member twice or is not shaped as a verdict",
        ),
        _ => refused("verdict_invalid", "the verdict file is not valid JSON"),
    })?;
    let run = result.run.as_ref();
    let named = result.predictions_sha256.as_ref().and_then(Value::as_str)
        == Some(supplied.predictions_sha256.as_str())
        && result.labels_sha256.as_ref().and_then(Value::as_str)
            == Some(supplied.labels_sha256.as_str())
        && run.and_then(|r| r.margin.as_ref()).and_then(Value::as_f64) == Some(margin)
        && run.and_then(|r| r.bar.as_ref()).and_then(Value::as_f64) == Some(bar);
    if !named {
        return Err(refused(
            "verdict_exchange_mismatch",
            "the verdict cledion wrote does not name this run's predictions, labels, margin and \
             bar, so nothing is stored",
        ));
    }
    Ok(())
}

/// Stores the checked bytes, then keeps that same copy as `verdict-<id>.json`.
fn store_and_keep(
    folder: &AuditDir,
    engine: &Engine,
    p: &Process,
    bytes: Vec<u8>,
) -> Outcome<Done> {
    // Stored first, so every copy close keeps is one the store accepted.
    let v = engine.import_verdict_bytes(&p.key, bytes.clone())?;
    let kept = folder
        .verdicts(&p.slug)
        .join(format!("verdict-{}.json", v.id));
    if folder
        .write(&kept, &bytes, Write::New, "the verdict")
        .is_ok()
    {
        return Ok(done(folder, p, &v, Some(&kept)));
    }
    // The verdict is stored already, so the command ends done and says what is missing.
    let warning = format!(
        "the verdict is stored, but its copy could not be written to {}: import the verdict \
         file again before close to keep a copy",
        folder.rel(&kept)
    );
    let mut ended = done(folder, p, &v, None);
    ended.lines.push(format!("warning: {warning}"));
    ended.result["warnings"] = json!([warning]);
    Ok(ended)
}

fn done(folder: &AuditDir, p: &Process, v: &VerdictView, file: Option<&Path>) -> Done {
    let rel = file.map(|f| folder.rel(f));
    Done {
        result: json!({
            "process_key": p.key,
            "verdict_id": v.id,
            "decision": v.decision,
            "test_set_version": v.test_set_version,
            "file": rel,
            "file_sha256": v.file_sha256,
            "warnings": [],
        }),
        lines: vec![format!(
            "verdict for test set v{} of {}: {} ({})",
            v.test_set_version,
            p.key,
            v.decision,
            rel.as_deref().unwrap_or("no copy kept")
        )],
    }
}

/// The environment `cledion` runs in: the allowed variables, less any `audit.toml` names.
fn passed_env(audit: &Audit) -> Vec<(String, OsString)> {
    let named: Vec<String> = audit
        .config
        .sources(audit.folder.root())
        .unwrap_or_default()
        .iter()
        .filter_map(|s| match s {
            crate::config::Source::Api { keys, .. } => Some(keys.iter().map(|k| k.env.clone())),
            crate::config::Source::Files { .. } => None,
        })
        .flatten()
        .collect();
    std::env::vars_os()
        .filter_map(|(k, v)| {
            let name = k.to_string_lossy().into_owned();
            let allowed =
                PASSED.iter().any(|p| name.eq_ignore_ascii_case(p)) || name.starts_with("LC_");
            (allowed && name != KEY_ENV && !named.contains(&name)).then_some((name, v))
        })
        .collect()
}

pub fn run(audit: &Audit, engine: &Engine, args: &VerdictArgs) -> Outcome<Done> {
    let folder = &audit.folder;
    let p = process(engine, &args.process.process)?;

    if let Some(file) = &args.file {
        let bytes = read_json_given(file, MAX_VERDICT_BYTES, "the verdict file")?;
        return store_and_keep(folder, engine, &p, bytes);
    }

    let (Some(margin), Some(bar)) = (args.margin, args.bar) else {
        return Err(Failure::Unexpected { kind: "arguments" });
    };
    let (ex, supplied) = exchange(folder, engine, &p)?;
    let Some(cledion) = find_cledion(std::env::var_os("PATH"))? else {
        let shown = ex.display().to_string();
        return Err(refused(
            "cledion_not_on_path",
            format!(
                "cledion is not on the PATH. The cledion package, which makes the measured \
                 verdict, is not published yet; map, money and report do not need it. With \
                 cledion, run: cledion verdict {} --margin {margin} --bar {bar}; and import it: \
                 cledion-audit verdict --dir {} --process {} --file {}",
                quoted(&shown),
                quoted(&folder.root().display().to_string()),
                quoted(&p.key),
                quoted(&ex.join("verdict.json").display().to_string()),
            ),
        ));
    };
    eprintln!("verdict: running {}", cledion.display());
    // cledion's own lines go to stderr, so stdout keeps the one JSON object.
    let status = Command::new(&cledion)
        .arg("verdict")
        .arg(&ex)
        .arg("--margin")
        .arg(margin.to_string())
        .arg("--bar")
        .arg(bar.to_string())
        .env_clear()
        .envs(passed_env(audit))
        .stdin(Stdio::null())
        .stdout(Stdio::from(std::io::stderr()))
        .status()
        .map_err(|_| refused("cledion_failed", "cledion verdict could not be started"))?;
    if !status.success() {
        return Err(refused(
            "cledion_verdict_refused",
            format!(
                "cledion verdict ({}) ended with exit {}: see its lines above",
                cledion.display(),
                status.code().unwrap_or(-1)
            ),
        ));
    }
    let file = ex.join("verdict.json");
    let bytes = read_json_given(&file, MAX_VERDICT_BYTES, "the verdict file").map_err(|e| {
        if e.code() == "file_too_large" {
            refused(
                "verdict_invalid",
                "the verdict file cledion wrote is too large",
            )
        } else {
            e
        }
    })?;
    names_this_exchange(&bytes, &supplied, margin, bar)?;
    let mut ended = store_and_keep(folder, engine, &p, bytes)?;
    ended.result["cledion"] = json!(cledion.display().to_string());
    ended.lines.insert(0, format!("ran {}", cledion.display()));
    Ok(ended)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relative_path_entry_is_refused() {
        let path = std::env::join_paths(["bin", "/usr/bin"]).unwrap();
        assert_eq!(
            find_cledion(Some(path)).unwrap_err().code(),
            "path_entry_relative"
        );
        let empty = std::env::join_paths(["", "/usr/bin"]).unwrap();
        assert!(find_cledion(Some(empty)).is_err());
    }
}

#[cfg(all(test, unix))]
mod race_tests {
    use super::*;
    use crate::commands::review::tests::{audit, INVOICES};
    use crate::race::{run_for, Race, Swapping, RACE};
    use std::os::unix::fs::MetadataExt as _;
    use std::time::Duration;

    #[test]
    fn an_exchange_folder_swapped_for_a_link_after_the_last_copy_leaves_the_outside_verdict_alone()
    {
        let tmp = tempfile::tempdir().unwrap();
        let audit = Audit::open(&audit(tmp.path())).unwrap();
        let folder = &audit.folder;
        let engine = audit.engine().unwrap();
        let p = process(&engine, INVOICES).unwrap();
        let view = newest_answers(&engine, &p).unwrap();
        let labels = folder.labels(&p.slug, &view.id);
        for name in ["labels.json", "labels.jsonl"] {
            folder
                .write(&labels.join(name), b"{}", Write::New, "the labels")
                .unwrap();
        }
        let dest = folder.exchange(&p.slug, &view.id);
        folder.make_dirs(&dest).unwrap();
        // Swapped once `labels.jsonl`, the last file copied, lands, just before the old verdict
        // is removed.
        let last = dest.join("labels.jsonl");
        let mut seen = None;
        let landed = move |_: &Path| {
            let now = std::fs::symlink_metadata(&last).ok().map(|m| m.ino());
            let new = now.is_some() && now != seen;
            seen = now.or(seen);
            new
        };
        let swapping = Swapping::after(landed, Duration::ZERO, Duration::from_millis(2));
        let race = Race::with(&dest, &tmp.path().join("outside"), None, swapping);
        race.plant("verdict.json");
        let mut gone = 0;
        let calls = run_for(RACE * 3, || {
            let _ = exchange(folder, &engine, &p);
            gone += race.gone();
        });
        let (swaps, lost) = race.end();
        assert!(swaps > 0 && calls > 0);
        assert_eq!(
            gone, 0,
            "a verdict outside the audit removed ({calls} exchanges, {swaps} swaps): {lost:?}"
        );
    }
}
