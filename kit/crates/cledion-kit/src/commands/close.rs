//! `close --yes`: records and hashes first, then deletes, then seals the deletion record.

use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use cledion_engine::held::{HeldDir, Kind as HeldKind, Refused};
use cledion_engine::Clock;
use serde_json::json;

use crate::cli::CloseArgs;
use crate::config::CONFIG_FILE;
use crate::failure::{cannot_read, cannot_write, refused, usage, Failure, Outcome};
use crate::folder::{
    self, file_id, hard_link_refused, is_temporary_name, leftover, link_refused, path_id, present,
    size_and_sha256, walk, AuditDir, FileId, Kind, Write, CLOSING_FILE, KEPT, KEY_ENV, KEY_FILE,
    LOCK_FILE, PREDICTIONS_FILES, RECORD_FILE, STORE_FILE, STORE_FILES, TEMPORARY,
};
use crate::records::{
    pretty, Deleted, DeletionRecord, Kept, KeySource, Left, Method, Planned, DELETION_KIND, VERSION,
};
use crate::retry::retried;
use crate::Done;

// The overwrite is best effort on flash storage and copy-on-write file systems, which may keep
// the old blocks; the store stays encrypted with a key that is removed here too, unless the key
// came from CLEDION_AUDIT_KEY (the record's key_source says so).
// The file is opened, overwritten and removed by name in `held`, its folder held open, so a
// folder swapped for a link meanwhile (the audit folder itself included) is never followed.
fn overwrite_and_remove(held: &HeldDir, name: &str, rel: &str) -> Outcome<()> {
    let failed = || cannot_write("the store or the key");
    let mut file = held.open_write(name).map_err(failed())?;
    let meta = file.metadata().map_err(failed())?;
    if !meta.is_file() {
        return Err(failed()(std::io::ErrorKind::InvalidInput.into()));
    }
    // Checked on the file opened, the one the zeros would reach.
    if file_id(&file).map_err(failed())?.links > 1 {
        return Err(hard_link_refused(rel));
    }
    let zeros = vec![0u8; 64 * 1024];
    let mut left = meta.len();
    while left > 0 {
        let n = left.min(zeros.len() as u64) as usize;
        file.write_all(&zeros[..n]).map_err(failed())?;
        left -= n as u64;
    }
    file.sync_all().map_err(failed())?;
    drop(file);
    retried(|| held.remove_file(name)).map_err(failed())?;
    Ok(())
}

/// A temporary file a write at the folder's root left when it stopped before removing that
/// name (`.key.<id>.tmp`): a copy of the key, or a second name for it.
fn own_leftover(name: &str) -> bool {
    [KEY_FILE, CONFIG_FILE, RECORD_FILE, CLOSING_FILE]
        .iter()
        .any(|f| is_temporary_name(name, f))
}

/// The files every record close finishes must name: the store, and the key unless it came from
/// the environment.
fn required(key_source: KeySource) -> &'static [&'static str] {
    match key_source {
        KeySource::File => &[STORE_FILE, KEY_FILE],
        KeySource::Environment => &[STORE_FILE],
    }
}

/// Whether `record` names, as planned or deleted, every file [`required`] and each store file or
/// key still in the folder.
fn accounts_for_secrets(folder: &AuditDir, record: &DeletionRecord) -> Outcome<bool> {
    let named = |name: &str| {
        record.planned.iter().any(|p| p.path == name)
            || record.deleted.iter().any(|d| d.path == name)
    };
    if !required(record.key_source).iter().all(|name| named(name)) {
        return Ok(false);
    }
    for name in STORE_FILES.iter().chain([KEY_FILE].iter()) {
        if !named(name) && present(&folder.path(name))?.is_some() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The tool's own leftovers at the folder's root, each with what it is.
fn own_leftovers(folder: &AuditDir) -> Outcome<Vec<(PathBuf, FileId)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(folder.root()).map_err(cannot_read("the audit folder"))? {
        let entry = entry.map_err(cannot_read("the audit folder"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !own_leftover(&name) {
            continue;
        }
        let kind = entry.file_type().map_err(cannot_read("the audit folder"))?;
        if kind.is_symlink() {
            return Err(link_refused(&name));
        }
        if kind.is_file() {
            let id = path_id(&entry.path()).map_err(cannot_read("a file close deletes"))?;
            out.push((entry.path(), id));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Whether the tool wrote `rel` in one of its temporary folders.
fn tool_written(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    match parts.as_slice() {
        ["map", name] => matches!(*name, "map.json" | "map.html" | "money.json"),
        ["drafts", name] => name.ends_with(".card.json") || name.ends_with(".plan.txt"),
        ["settle", name] => name.ends_with(".json"),
        ["scan", name] => name.ends_with(".json.sealed") || name.ends_with(".plan.txt"),
        _ => false,
    }
}

/// The measuring job's answers in clear: the predictions files `answers import` keeps in
/// `answers/<process>/<labelling id>/`, and the copies `verdict` makes in
/// `verdicts/<process>/exchange-<labelling id>/`. An answer may echo a secret of the company's
/// process, so close removes them; the verdict keeps their hash as the record.
fn answers_in_clear(rel: &str) -> bool {
    match rel.split('/').collect::<Vec<_>>().as_slice() {
        ["answers", _, _, name] => PREDICTIONS_FILES.contains(name),
        ["verdicts", _, exchange, name] => {
            exchange.starts_with("exchange-") && PREDICTIONS_FILES.contains(name)
        }
        _ => false,
    }
}

/// The folder `scan --git` clones into.
const REPOS: &str = "repos";

/// `repos/<name>`: a clone `scan --git` made.
fn is_clone(rel: &str) -> bool {
    matches!(rel.split('/').collect::<Vec<_>>().as_slice(), [REPOS, name] if !name.is_empty() && *name != "..")
}

/// The clones under `repos/`, each with the bytes of its files (links not followed).
fn clones(folder: &AuditDir) -> Outcome<Vec<(PathBuf, u64)>> {
    let dir = folder.path(REPOS);
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(cannot_read("the clones folder")(e)),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(cannot_read("the clones folder"))?;
        let kind = entry
            .file_type()
            .map_err(cannot_read("the clones folder"))?;
        let path = entry.path();
        if kind.is_symlink() {
            return Err(link_refused(&folder.rel(&path)));
        }
        if !kind.is_dir() {
            continue;
        }
        let bytes = walk(&path)
            .map_err(cannot_read("a clone"))?
            .iter()
            .filter(|(_, k)| *k == Kind::File)
            .map(|(p, _)| size(p))
            .sum();
        out.push((path, bytes));
    }
    out.sort();
    Ok(out)
}

fn size(path: &Path) -> u64 {
    std::fs::symlink_metadata(path)
        .map(|m| m.len())
        .unwrap_or(0)
}

/// What close will do, checked for links and hashed before anything is deleted.
fn plan(folder: &AuditDir, audit: String) -> Outcome<DeletionRecord> {
    let mut seen = Vec::new();
    for name in KEPT.iter().chain(TEMPORARY.iter()) {
        // A clone may hold links of its own: it is removed whole, its links with it.
        if *name == REPOS {
            continue;
        }
        seen.extend(walk(&folder.path(name)).map_err(cannot_read("a folder to close"))?);
    }
    folder.no_link(REPOS)?;
    let clones = clones(folder)?;
    for name in STORE_FILES.iter().chain([KEY_FILE, CONFIG_FILE].iter()) {
        folder.no_link(name)?;
    }
    if let Some((path, _)) = seen.iter().find(|(_, kind)| *kind == Kind::Link) {
        return Err(link_refused(&folder.rel(path)));
    }

    let planned = |path: &Path, method: Method| Planned {
        path: folder.rel(path),
        bytes: size(path),
        method,
    };
    let key_source = if std::env::var_os(KEY_ENV).is_some() {
        KeySource::Environment
    } else {
        KeySource::File
    };
    // Named even when absent, so the record this run publishes meets the rule a restart checks.
    let mut gone = Vec::new();
    for name in required(key_source) {
        if present(&folder.path(name))?.is_none() {
            gone.push(Deleted {
                path: (*name).into(),
                bytes: 0,
                method: Method::AlreadyGone,
                verified: false,
            });
        }
    }
    let mut secret = Vec::new();
    for name in STORE_FILES.iter().chain([KEY_FILE].iter()) {
        let path = folder.path(name);
        if present(&path)?.is_some_and(|m| m.is_file()) {
            let id = path_id(&path).map_err(cannot_read("a file close deletes"))?;
            secret.push((*name, path, id));
        }
    }
    let leftovers = own_leftovers(folder)?;
    let mut todo: Vec<Planned> = Vec::new();
    for (path, id) in &leftovers {
        if secret.iter().any(|(_, _, s)| s.same_file(id)) {
            // A second name of the store or the key: removed first, so their own name is the
            // last and the overwrite under it reaches these bytes.
            todo.push(planned(path, Method::Removed));
        } else if id.links > 1 {
            return Err(hard_link_refused(&folder.rel(path)));
        } else {
            todo.push(planned(path, Method::OverwrittenThenRemoved));
        }
    }
    for (name, path, id) in &secret {
        let ours = leftovers.iter().filter(|(_, l)| l.same_file(id)).count() as u64;
        if id.links > 1 + ours {
            return Err(hard_link_refused(name));
        }
        todo.push(planned(path, Method::OverwrittenThenRemoved));
    }
    let mut kept = Vec::new();
    for (path, kind) in &seen {
        if *kind != Kind::File {
            continue;
        }
        let rel = folder.rel(path);
        let in_leftover = rel.split('/').any(leftover);
        let is_kept = KEPT.iter().any(|k| rel.starts_with(&format!("{k}/")));
        if in_leftover || tool_written(&rel) {
            todo.push(planned(path, Method::Removed));
        } else if answers_in_clear(&rel) {
            let id = path_id(path).map_err(cannot_read("a file close deletes"))?;
            if id.links > 1 {
                return Err(hard_link_refused(&rel));
            }
            todo.push(planned(path, Method::OverwrittenThenRemoved));
        } else if is_kept {
            let (bytes, sha256) = size_and_sha256(path).map_err(cannot_read("a kept file"))?;
            kept.push(Kept {
                path: rel,
                bytes,
                sha256,
            });
        }
    }
    for (path, bytes) in &clones {
        todo.push(Planned {
            path: folder.rel(path),
            bytes: *bytes,
            method: Method::Removed,
        });
    }
    todo.push(planned(&folder.path(CONFIG_FILE), Method::Removed));

    let ours: Vec<&str> = todo
        .iter()
        .map(|t| t.path.as_str())
        .chain(kept.iter().map(|k| k.path.as_str()))
        .chain([RECORD_FILE, CLOSING_FILE, LOCK_FILE])
        .collect();
    let left_in_place = walk(folder.root())
        .map_err(cannot_read("the audit folder"))?
        .into_iter()
        .filter(|(_, kind)| *kind == Kind::File)
        .map(|(path, _)| (folder.rel(&path), path))
        .filter(|(rel, _)| !ours.contains(&rel.as_str()))
        .filter(|(rel, _)| {
            !clones
                .iter()
                .any(|(c, _)| rel.starts_with(&format!("{}/", folder.rel(c))))
        })
        .map(|(rel, path)| Left {
            path: rel,
            bytes: size(&path),
        })
        .collect();

    Ok(DeletionRecord {
        schema_version: VERSION.into(),
        kind: DELETION_KIND.into(),
        audit,
        key_source,
        started_at: Clock::System.iso(),
        finished_at: None,
        deleted: gone,
        planned: todo,
        kept,
        left_in_place,
        all_verified: false,
    })
}

/// Refuses a planned path that is not relative or leaves the audit folder.
fn confined(rel: &str) -> Outcome<()> {
    if !folder::confined(rel) {
        return Err(refused(
            "outside_folder",
            "close's unfinished record plans a path outside the audit folder",
        ));
    }
    Ok(())
}

fn save(folder: &AuditDir, record: &DeletionRecord, file: &str, how: Write) -> Outcome<()> {
    folder.write(
        &folder.path(file),
        &pretty(record)?,
        how,
        "the deletion record",
    )
}

/// Removes the temporary and leftover folders close emptied; a folder still holding a file stays.
fn remove_empty_folders(folder: &AuditDir) {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for name in KEPT.iter().chain(TEMPORARY.iter()) {
        let Ok(found) = walk(&folder.path(name)) else {
            continue;
        };
        for (path, kind) in found {
            let rel = folder.rel(&path);
            let temporary = TEMPORARY.contains(&rel.split('/').next().unwrap_or(""));
            if kind == Kind::Dir && (temporary || rel.split('/').any(leftover)) {
                dirs.push(path);
            }
        }
    }
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    for dir in dirs {
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name().and_then(|n| n.to_str()))
        else {
            continue;
        };
        if let Ok(Some(held)) = folder.held_at(parent) {
            let _ = retried(|| held.remove_dir(name));
        }
    }
}

/// `close --yes`. A file it cannot write or delete stops it with `write_failed`, saying that a
/// second `close --yes` is safe: what it planned and what it did are in its unfinished record,
/// and the next one finishes from there.
pub fn run(dir: &Path, args: &CloseArgs) -> Outcome<Done> {
    closing(dir, args).map_err(|failure| match failure {
        Failure::Refused {
            code,
            message,
            details,
        } if code == "write_failed" => Failure::Refused {
            message: format!(
                "{message}: close stopped before it finished and nothing is lost; running \
                 cledion-audit close --yes again is safe and finishes it"
            ),
            code,
            details,
        },
        other => other,
    })
}

fn closing(dir: &Path, args: &CloseArgs) -> Outcome<Done> {
    if !args.yes {
        return Err(usage(
            "yes_required",
            "close deletes the store and the key for good: run it with --yes",
        ));
    }
    let mut folder = AuditDir::open_closing(dir)?;
    // What close removes at the folder's root goes through the folder held once, so an audit
    // folder swapped for a link meanwhile is never followed.
    let root = folder.held_root()?;
    if present(&folder.path(RECORD_FILE))?.is_some() {
        if present(&folder.path(CONFIG_FILE))?.is_some() {
            return Err(refused(
                "closed_already",
                "this folder holds a deletion record already",
            ));
        }
        // A close that published its record and stopped before its cleanup: finish that only.
        folder.no_link(RECORD_FILE)?;
        let record = DeletionRecord::parse(
            &std::fs::read(folder.path(RECORD_FILE)).map_err(cannot_read("the deletion record"))?,
        )?;
        if record.finished_at.is_none() || !record.planned.is_empty() {
            return Err(refused(
                "record_invalid",
                "the deletion record is not a finished one",
            ));
        }
        record_matches_folder(&folder, &record)?;
        let sha256 = clean_up_after_record(&mut folder, &root)?;
        return finished(&record, &sha256, true);
    }
    let closing = folder.path(CLOSING_FILE);
    let resumed = present(&closing)?.is_some();
    let mut record = if resumed {
        let mut record = DeletionRecord::parse(
            &std::fs::read(&closing).map_err(cannot_read("close's unfinished record"))?,
        )?;
        // The lock is held until the record is out and only `clean_up_after_record` removes
        // it, so an unfinished record's entry for it would be checked while it is still there.
        record.planned.retain(|p| p.path != LOCK_FILE);
        record.deleted.retain(|d| d.path != LOCK_FILE);
        record
    } else {
        plan(&folder, folder.config()?.name)?
    };
    for next in &record.planned {
        confined(&next.path)?;
        folder.no_link_on_the_way(&next.path)?;
    }
    // A resumed record names what it deleted too: the final record must not vouch for a path
    // outside the folder.
    for done in &record.deleted {
        confined(&done.path)?;
    }
    if !accounts_for_secrets(&folder, &record)? {
        return Err(refused(
            "record_invalid",
            "close's record does not name the store and the key, or a store file still in the \
             folder: nothing is deleted",
        ));
    }
    if !resumed {
        save(&folder, &record, CLOSING_FILE, Write::New)?;
    }
    while let Some(next) = record.planned.first().cloned() {
        let path = folder.path(&next.path);
        let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
        else {
            return Err(link_refused(&next.path));
        };
        // The file is looked at and removed by name in its folder, held open from the root down
        // after the link check (a file at the root, in the root held once), so a folder swapped
        // for a link meanwhile is never followed.
        let below;
        let held = if parent == folder.root() {
            Some(&root)
        } else {
            below = folder.held_at(parent)?;
            below.as_ref()
        };
        let (method, verified) = match held {
            // A folder missing now proves nothing about its file: not verified.
            None => (Method::AlreadyGone, false),
            Some(held) => {
                let method = match held
                    .entry(name)
                    .map_err(cannot_read("a file close deletes"))?
                {
                    None => Method::AlreadyGone,
                    Some(e) if e.kind == HeldKind::Link => return Err(link_refused(&next.path)),
                    Some(e) if e.kind == HeldKind::Dir && is_clone(&next.path) => {
                        retried(|| held.remove_dir_all(name))
                            .map_err(cannot_write("a clone close deletes"))?;
                        next.method
                    }
                    Some(_) if next.method == Method::OverwrittenThenRemoved => {
                        overwrite_and_remove(held, name, &next.path)?;
                        next.method
                    }
                    Some(_) => {
                        retried(|| held.remove_file(name))
                            .map_err(cannot_write("a file close deletes"))?;
                        next.method
                    }
                };
                // Verified gone in the folder it was removed from, through the same handle.
                let gone = held
                    .entry(name)
                    .map_err(cannot_read("a file close deleted"))?
                    .is_none();
                (method, gone)
            }
        };
        record.planned.remove(0);
        record.deleted.push(Deleted {
            path: next.path,
            bytes: next.bytes,
            method,
            verified,
        });
        save(&folder, &record, CLOSING_FILE, Write::Replace)?;
    }
    remove_empty_folders(&folder);

    for d in record.deleted.iter_mut().filter(|d| !d.verified) {
        d.verified = gone_from_held_folder(&folder, &root, &d.path)?;
    }
    record.all_verified = record.deleted.iter().all(|d| d.verified);
    record.finished_at = Some(Clock::System.iso());
    // The rule a restart applies to a published record holds before this one is published.
    record_matches_folder(&folder, &record)?;
    save(&folder, &record, RECORD_FILE, Write::New)?;
    let sha256 = clean_up_after_record(&mut folder, &root)?;
    finished(&record, &sha256, resumed)
}

/// Whether `rel`, an entry not verified as it was deleted (one an earlier close deleted, or one
/// whose folder was missing), is now absent from its folder held open. A folder that is
/// missing, a link or not a folder proves nothing: `false`; one that cannot be read refuses.
fn gone_from_held_folder(folder: &AuditDir, root: &HeldDir, rel: &str) -> Outcome<bool> {
    let path = folder.path(rel);
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return Ok(false);
    };
    let below;
    let held = if parent == folder.root() {
        root
    } else {
        match HeldDir::open(parent) {
            Ok(held) => {
                below = held;
                &below
            }
            Err(Refused::Link(_)) => return Ok(false),
            Err(Refused::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::NotADirectory
                        | std::io::ErrorKind::InvalidInput
                ) =>
            {
                return Ok(false)
            }
            Err(Refused::Io(e)) => return Err(cannot_read("a file close deleted")(e)),
        }
    };
    Ok(held
        .entry(name)
        .map_err(cannot_read("a file close deleted"))?
        .is_none())
}

/// Refuses a final record the folder contradicts, before it is published and when a restart
/// finishes it: one planted, or copied from another folder. It must meet
/// [`accounts_for_secrets`]; a file it names as deleted may still be there only under an entry
/// saying `verified: false`, and close then ends refused; no unfinished record may still plan
/// deletions.
fn record_matches_folder(folder: &AuditDir, record: &DeletionRecord) -> Outcome<()> {
    let contradicted = || {
        refused(
            "record_invalid",
            "the deletion record does not match the folder: it says files are deleted that the \
             folder still holds, or it does not name the store and the key",
        )
    };
    let closing = folder.path(CLOSING_FILE);
    if present(&closing)?.is_some() {
        folder.no_link(CLOSING_FILE)?;
        let partial = DeletionRecord::parse(
            &std::fs::read(&closing).map_err(cannot_read("close's unfinished record"))?,
        )?;
        if !partial.planned.is_empty() {
            return Err(contradicted());
        }
    }
    if !accounts_for_secrets(folder, record)? {
        return Err(contradicted());
    }
    for done in &record.deleted {
        confined(&done.path)?;
        if done.verified && present(&folder.path(&done.path))?.is_some() {
            return Err(contradicted());
        }
    }
    if record.all_verified != record.deleted.iter().all(|d| d.verified) {
        return Err(contradicted());
    }
    Ok(())
}

/// After the final record is published: its hash, then the partial record and the lock removed
/// by name in the audit folder held open (`root`).
fn clean_up_after_record(folder: &mut AuditDir, root: &HeldDir) -> Outcome<String> {
    let (_, sha256) =
        size_and_sha256(&folder.path(RECORD_FILE)).map_err(cannot_read("the deletion record"))?;
    retried(|| root.remove_file(CLOSING_FILE))
        .map_err(cannot_write("close's unfinished record"))?;
    // The lock goes last, so no second close starts before the record is out and the partial
    // record gone.
    folder.release();
    retried(|| root.remove_file(LOCK_FILE)).map_err(cannot_write("the folder's lock file"))?;
    Ok(sha256)
}

/// The command's end once the record is published: done, or refused when the record could not
/// verify every deletion (the record says which).
fn finished(record: &DeletionRecord, sha256: &str, resumed: bool) -> Outcome<Done> {
    if !record.all_verified {
        let unverified = record.deleted.iter().filter(|d| !d.verified).count();
        return Err(refused(
            "deletion_not_verified",
            format!(
                "{RECORD_FILE} is written (sha256 {sha256}), but {unverified} of the files close \
                 deleted are still there or could not be checked: see its entries with verified \
                 false"
            ),
        ));
    }
    Ok(done(record, sha256, resumed))
}

fn done(record: &DeletionRecord, sha256: &str, resumed: bool) -> Done {
    let mut lines = vec![
        format!(
            "deleted {} files (the store and the key overwritten first); kept {} files; all \
             verified: {}",
            record.deleted.len(),
            record.kept.len(),
            record.all_verified
        ),
        format!("written {RECORD_FILE}, sha256 {sha256}"),
    ];
    if resumed {
        lines.insert(0, "finished a close that had stopped part way".to_string());
    }
    if record.key_source == KeySource::Environment {
        lines.push(
            "the store key came from CLEDION_AUDIT_KEY: it is not in the folder, so close could \
             not delete it"
                .to_string(),
        );
    }
    if !record.left_in_place.is_empty() {
        lines.push(format!(
            "{} files the tool did not write are left in place (named in the record)",
            record.left_in_place.len()
        ));
    }
    Done {
        result: json!({
            "record": RECORD_FILE,
            "record_sha256": sha256,
            "deleted": record.deleted.len(),
            "kept": record.kept.len(),
            "left_in_place": record.left_in_place.len(),
            "all_verified": record.all_verified,
            "key_source": record.key_source,
            "resumed": resumed,
        }),
        lines,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_tools_own_names_in_its_temporary_folders_are_deleted() {
        assert!(tool_written("map/map.html"));
        assert!(tool_written(
            "drafts/doc-type-classify-1a2b3c4d5e6f708192a3b4c5d6e7f809.card.json"
        ));
        assert!(tool_written(
            "drafts/doc-type-classify-1a2b3c4d5e6f708192a3b4c5d6e7f809.plan.txt"
        ));
        assert!(tool_written(
            "settle/invoice-extract-1a2b3c4d5e6f708192a3b4c5d6e7f809-first.json"
        ));
        assert!(!tool_written("map/my-notes.txt"));
        assert!(!tool_written("drafts/sub/x.card.json"));
        assert!(leftover(".p-test-set-v1.01J.staging"));
        assert!(leftover(".map.json.01J.tmp"));
        let id = "01JF3QW5Z8K2M4N6P8R0T2V4X6";
        assert!(own_leftover(&format!(".key.{id}.tmp")));
        assert!(own_leftover(&format!(".audit.toml.{id}.tmp")));
        for theirs in [
            format!(".notes.{id}.tmp"),
            ".key.backup.tmp".to_string(),
            ".key.01J.tmp".to_string(),
            format!(".key.{}.tmp", id.to_lowercase()),
            format!(".deletion-record.json.{id}.partial.tmp"),
        ] {
            assert!(
                !own_leftover(&theirs),
                "{theirs}: the company's own files are left"
            );
        }
        assert!(!own_leftover("key"));
        assert!(
            !leftover(".p-test-set-v1.old"),
            "an export put aside is kept"
        );
    }
}

#[cfg(all(test, unix))]
mod race_tests {
    use super::*;
    use crate::commands::review::tests::init;
    use crate::race::{run_for, Race, Swapping, RACE};
    use std::time::Duration;

    const DRAFTS: usize = 20;

    fn draft(i: usize) -> String {
        format!("p{i}.card.json")
    }

    #[test]
    fn a_folder_swapped_for_a_link_while_close_deletes_leaves_the_outside_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let config = std::fs::read_to_string(init(tmp.path()).join(CONFIG_FILE)).unwrap();
        let root = tmp.path().join("closing");
        let drafts = root.join("drafts");
        std::fs::create_dir_all(&drafts).unwrap();
        let race = Race::start(&drafts, &tmp.path().join("outside"), None);
        for i in 0..DRAFTS {
            race.plant(&draft(i));
        }
        let mut gone = 0;
        let calls = run_for(RACE, || {
            race.paused(|| {
                let _ = std::fs::remove_dir_all(&root);
                std::fs::create_dir_all(&drafts).unwrap();
                std::fs::write(root.join(CONFIG_FILE), &config).unwrap();
                for i in 0..DRAFTS {
                    std::fs::write(drafts.join(draft(i)), "{}").unwrap();
                }
            });
            let _ = run(&root, &CloseArgs { yes: true });
            gone += race.gone();
        });
        let (swaps, lost) = race.end();
        assert!(swaps > 0 && calls > 0);
        assert_eq!(
            gone, 0,
            "files outside the audit removed ({calls} closes, {swaps} swaps): {lost:?}"
        );
    }

    #[test]
    fn a_folder_swapped_for_a_link_while_close_removes_empty_folders_leaves_the_outside_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("closing");
        let drafts = root.join("drafts");
        std::fs::create_dir_all(&drafts).unwrap();
        std::fs::write(root.join(CONFIG_FILE), "").unwrap();
        let folder = AuditDir::open(&root).unwrap();
        let race = Race::start(&drafts, &tmp.path().join("outside"), None);
        race.plant_empty_dir("sub");
        let mut gone = 0;
        let calls = run_for(RACE, || {
            race.paused(|| {
                let _ = std::fs::create_dir_all(drafts.join("sub"));
            });
            remove_empty_folders(&folder);
            gone += race.gone();
        });
        let (swaps, lost) = race.end();
        assert!(swaps > 0 && calls > 0);
        assert_eq!(
            gone, 0,
            "empty folders outside the audit removed ({calls} calls, {swaps} swaps): {lost:?}"
        );
    }

    #[test]
    fn the_audit_folder_swapped_for_a_link_before_the_key_is_overwritten_leaves_the_outside_alone()
    {
        let tmp = tempfile::tempdir().unwrap();
        let config = std::fs::read_to_string(init(tmp.path()).join(CONFIG_FILE)).unwrap();
        let root = tmp.path().join("closing");
        std::fs::create_dir_all(&root).unwrap();
        // Swapped once the store is gone and the key is next.
        let (store, key) = (root.join(STORE_FILE), root.join(KEY_FILE));
        let key_next = move |_: &Path| {
            std::fs::symlink_metadata(&store).is_err() && std::fs::symlink_metadata(&key).is_ok()
        };
        let swapping = Swapping::after(
            key_next,
            Duration::from_millis(4),
            Duration::from_micros(1500),
        );
        let race = Race::with(&root, &tmp.path().join("outside"), None, swapping);
        race.plant(KEY_FILE);
        let mut gone = 0;
        let calls = run_for(RACE * 3, || {
            race.paused(|| {
                let _ = std::fs::remove_dir_all(&root);
                std::fs::create_dir_all(&root).unwrap();
                std::fs::write(root.join(CONFIG_FILE), &config).unwrap();
                std::fs::write(root.join(STORE_FILE), [7u8; 4096]).unwrap();
                std::fs::write(root.join(KEY_FILE), "ab".repeat(32)).unwrap();
            });
            let _ = run(&root, &CloseArgs { yes: true });
            gone += race.gone();
        });
        let (swaps, lost) = race.end();
        assert!(swaps > 0 && calls > 0);
        assert_eq!(
            gone, 0,
            "files outside the audit changed or removed ({calls} closes, {swaps} swaps): {lost:?}"
        );
    }
}

/// The deletion-verification race, on every system: a Windows build runs it too, with the folder
/// moved aside and back (a link to a folder takes a privilege there).
#[cfg(test)]
mod verification_race_tests {
    use super::*;
    use crate::commands::review::tests::init;
    use crate::race::{Race, Swapping};
    use std::time::{Duration, Instant};

    /// The records the race reads, and the time it may take for them. A Windows rename and close
    /// take far longer, and a folder held open cannot be moved aside there, so it reads fewer.
    const RECORDS: usize = if cfg!(windows) { 100 } else { 500 };
    const LIMIT: Duration = Duration::from_secs(if cfg!(windows) { 300 } else { 120 });

    fn draft(i: usize) -> String {
        format!("p{i}.card.json")
    }

    #[test]
    fn a_folder_moved_aside_and_back_while_close_runs_is_never_verified_as_deleted() {
        let tmp = tempfile::tempdir().unwrap();
        let config = std::fs::read_to_string(init(tmp.path()).join(CONFIG_FILE)).unwrap();
        let root = tmp.path().join("closing");
        let drafts = root.join("drafts");
        std::fs::create_dir_all(&drafts).unwrap();
        let swapping = Swapping::aside(Duration::from_micros(800));
        let race = Race::with(&drafts, &tmp.path().join("outside"), None, swapping);
        let (mut records, mut false_claims) = (0, 0);
        let start = Instant::now();
        while records < RECORDS && start.elapsed() < LIMIT {
            let fresh = race.paused(|| {
                let _ = std::fs::remove_dir_all(&root);
                // A file a scanner holds (Windows) can keep the last close's folder: a record
                // left from it would be read as this close's, so this round is tried again.
                if std::fs::symlink_metadata(&root).is_ok() {
                    return false;
                }
                std::fs::create_dir_all(&drafts).unwrap();
                std::fs::write(root.join(CONFIG_FILE), &config).unwrap();
                for i in 0..5 {
                    std::fs::write(drafts.join(draft(i)), "{}").unwrap();
                }
                true
            });
            if !fresh {
                continue;
            }
            let _ = run(&root, &CloseArgs { yes: true });
            // Read with the folder in place: a file the record vouches for must be gone.
            race.paused(|| {
                let Ok(bytes) = std::fs::read(root.join(RECORD_FILE)) else {
                    return;
                };
                let Ok(record) = DeletionRecord::parse(&bytes) else {
                    return;
                };
                records += 1;
                false_claims += record
                    .deleted
                    .iter()
                    .filter(|d| d.verified && std::fs::symlink_metadata(root.join(&d.path)).is_ok())
                    .count();
            });
        }
        let (swaps, _) = race.end();
        assert!(
            swaps > 0 && records >= RECORDS,
            "{records} records, {swaps} swaps"
        );
        assert_eq!(
            false_claims, 0,
            "files still in the folder recorded as verified deleted ({records} records, {swaps} \
             swaps)"
        );
    }
}
