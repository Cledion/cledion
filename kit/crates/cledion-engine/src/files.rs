//! Reading the files that come back from outside the machine (predictions and verdicts), and
//! writing the exports so that none is ever seen half written.

use std::io::{Read, Write as _};
use std::path::Path;

use crate::held::{HeldDir, Kind};
use crate::{EngineError, Result};

/// Reads `path` whole under `cap` bytes, counted while reading. A link, a FIFO, a device or a
/// folder is refused before it is opened: the folders these files sit in come from elsewhere.
/// `what` names the file in messages; `unreadable` and `invalid` are the caller's codes.
pub(crate) fn read_capped(
    path: &Path,
    cap: u64,
    what: &str,
    unreadable: &'static str,
    invalid: &'static str,
) -> Result<Vec<u8>> {
    let cannot = || EngineError::refused(unreadable, format!("{what} cannot be read"));
    let not_a_file = || EngineError::refused(unreadable, format!("{what} is not a regular file"));
    if !std::fs::symlink_metadata(path)
        .map_err(|_| cannot())?
        .file_type()
        .is_file()
    {
        return Err(not_a_file());
    }
    let file = std::fs::File::open(path).map_err(|_| cannot())?;
    if !file.metadata().map_err(|_| cannot())?.is_file() {
        return Err(not_a_file());
    }
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| cannot())?;
    if bytes.len() as u64 > cap {
        return Err(EngineError::refused(
            invalid,
            format!("{what} is too large"),
        ));
    }
    Ok(bytes)
}

/// Writes `bytes` to a file created as `name` in `dir`, refusing anything already there, a link
/// included, so the write never follows a path someone else placed.
fn write_new(dir: &HeldDir, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    dir.create_new(name)?.write_all(bytes)
}

/// `dir` held from the root down; a link on the way refuses the export.
fn held(dir: &Path) -> Result<HeldDir> {
    HeldDir::open(dir).map_err(|_| cannot_write())
}

/// Writes `files` into `dir` as one bundle, beside whatever else is there: all of them or none.
/// Each is written under a temporary name unique to this export, created afresh; then each file
/// it replaces is moved aside and the new one renamed in. A failure at any step puts back every
/// file already replaced and removes the temporary ones, so a caller told the export failed
/// finds the files as they were. A name taken by a folder or a link is refused before anything
/// moves. Every failure is `EXPORT_WRITE`; when putting the files back or removing the temporary
/// ones fails too, the message names what was left, by its name in `dir`. A backup an earlier
/// export left is never removed here: each is named, and the new files are not written.
pub(crate) fn publish<N: AsRef<str>, B: AsRef<[u8]>>(dir: &Path, files: &[(N, B)]) -> Result<()> {
    publish_with(dir, files, |held, from, to| held.rename(from, to))
}

fn cannot_write() -> EngineError {
    EngineError::refused("EXPORT_WRITE", "the folder cannot be written")
}

/// `EXPORT_WRITE` for a failed export, naming what it could not put back (`left`) and the
/// temporary files it could not remove (`temps`).
fn export_failed(left: Vec<String>, temps: Vec<String>) -> EngineError {
    let message = match (left.is_empty(), temps.is_empty()) {
        (true, true) => return cannot_write(),
        (true, false) => format!(
            "the folder cannot be written; its files are as they were, and these temporary \
             files are left: {}",
            temps.join(", ")
        ),
        (false, _) => format!(
            "the folder cannot be written, and the export could not be undone; left: {}",
            left.into_iter()
                .chain(temps.iter().map(|t| format!("{t} (a temporary file)")))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    EngineError::refused("EXPORT_WRITE", message)
}

/// The backups earlier exports left in `dir` (`.{name}.{tag}.replaced`), each named with the
/// file it is a previous copy of. None is removed: from the folder alone, the backup of an
/// export that finished cannot be told from the only copy a failed export left. Refused
/// `EXPORT_WRITE` when the folder cannot be read in full, as a backup could then be missed.
fn leftover_backups(dir: &HeldDir) -> Result<Vec<String>> {
    let not_read = || {
        EngineError::refused(
            "EXPORT_WRITE",
            "the folder could not be read in full, so nothing was written",
        )
    };
    let mut backups = Vec::new();
    for (file, kind) in dir.names().map_err(|_| not_read())? {
        if kind != Kind::File {
            continue;
        }
        let Some((name, tag)) = file
            .strip_prefix('.')
            .and_then(|f| f.strip_suffix(".replaced"))
            .and_then(|f| f.rsplit_once('.'))
        else {
            continue;
        };
        // An export's id, so a file of the user's is not normally taken for one.
        if !matches!(name, "" | "." | "..") && cledion_db::is_id(tag) {
            backups.push(format!("{file} (a previous {name})"));
        }
    }
    backups.sort_unstable();
    Ok(backups)
}

/// [`publish`] with the rename that commits each file and puts it back, so a test can make one
/// fail. Every step is a name in the folder held once, so a folder swapped for a link meanwhile
/// is never followed.
fn publish_with<N: AsRef<str>, B: AsRef<[u8]>>(
    dir: &Path,
    files: &[(N, B)],
    rename: impl Fn(&HeldDir, &str, &str) -> std::io::Result<()>,
) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|_| cannot_write())?;
    let dir = held(dir)?;
    let backups = leftover_backups(&dir)?;
    if !backups.is_empty() {
        return Err(EngineError::refused(
            "EXPORT_WRITE",
            format!(
                "the folder holds backups an earlier export left, so nothing was written: {}; \
                 compare each with the file of that name, keep the one wanted, remove the \
                 other, then export again",
                backups.join(", ")
            ),
        ));
    }
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_ref()).collect();
    for name in &names {
        if dir
            .entry(name)
            .is_ok_and(|e| e.is_some_and(|e| e.kind != Kind::File))
        {
            return Err(cannot_write());
        }
    }
    let tag = cledion_db::new_id();
    let temp = |name: &str| format!(".{name}.{tag}.partial");
    let backup = |name: &str| format!(".{name}.{tag}.replaced");
    // The temporary files it could not remove, named for the message.
    let remove_temps = || -> Vec<String> {
        names
            .iter()
            .filter(|name| dir.remove_file(&temp(name)).is_err())
            .map(|name| temp(name))
            .collect()
    };
    for (name, bytes) in files {
        if write_new(&dir, &temp(name.as_ref()), bytes.as_ref()).is_err() {
            return Err(export_failed(Vec::new(), remove_temps()));
        }
    }
    let aside = |name: &str| format!(".{name}.{tag}.replaced (the previous {name})");
    // name, and whether a file it replaced is kept aside under `backup(name)`
    let mut committed: Vec<(&str, bool)> = Vec::with_capacity(names.len());
    for name in &names {
        let had = dir.entry(name).is_ok_and(|e| e.is_some());
        let moved_aside = !had || rename(&dir, name, &backup(name)).is_ok();
        if !(moved_aside && rename(&dir, &temp(name), name).is_ok()) {
            let mut left = Vec::new();
            if had && moved_aside && rename(&dir, &backup(name), name).is_err() {
                left.push(aside(name));
            }
            for (done, kept) in committed.iter().rev() {
                let removed = dir.remove_file(done).is_ok_and(|r| r);
                let restored = *kept && rename(&dir, &backup(done), done).is_ok();
                if !removed && !restored {
                    left.push(format!("{done} (new)"));
                }
                if *kept && !restored {
                    left.push(aside(done));
                }
            }
            return Err(export_failed(left, remove_temps()));
        }
        committed.push((name, had));
    }
    for (name, kept) in &committed {
        if *kept {
            let _ = dir.remove_file(&backup(name));
        }
    }
    Ok(())
}

/// Writes `files` as the folder `folder`, replacing a folder of that name whole: they are
/// written into a staging folder beside it, the old folder is moved aside, the staging folder
/// is renamed into place and the old one removed. A failure puts the old folder back, so the
/// folder is the old export or the new one, never a mix or a part. An export that stopped after
/// moving the old folder aside is recovered first: the old folder goes back into place, and a
/// folder aside is removed only beside a folder in place. Every failure is `EXPORT_WRITE`; when
/// the old folder cannot be put back, the message names it (`.{name}.old`).
pub(crate) fn publish_folder<N: AsRef<str>, B: AsRef<[u8]>>(
    folder: &Path,
    files: &[(N, B)],
) -> Result<()> {
    publish_folder_with(folder, files, |held, from, to| held.rename(from, to))
}

/// [`publish_folder`] with the rename that moves the folders, so a test can make one fail. Every
/// step is a name in the parent folder held once.
fn publish_folder_with<N: AsRef<str>, B: AsRef<[u8]>>(
    folder: &Path,
    files: &[(N, B)],
    rename: impl Fn(&HeldDir, &str, &str) -> std::io::Result<()>,
) -> Result<()> {
    let (Some(parent), Some(name)) = (folder.parent(), folder.file_name()) else {
        return Err(cannot_write());
    };
    let name = name.to_string_lossy();
    let staging = format!(".{name}.{}.staging", cledion_db::new_id());
    let old = format!(".{name}.old");
    let io = |_: std::io::Error| cannot_write();
    std::fs::create_dir_all(parent).map_err(io)?;
    let parent = held(parent)?;
    remove_leftover_staging(&parent, &name).map_err(io)?;
    let present = |n: &str| parent.entry(n).is_ok_and(|e| e.is_some());
    if !present(&name)
        && parent
            .entry(&old)
            .is_ok_and(|e| e.is_some_and(|e| e.kind == Kind::Dir))
    {
        rename(&parent, &old, &name).map_err(io)?;
    }
    if present(&old) {
        parent.remove_dir_all(&old).map_err(io)?;
    }
    let mut not_put_back = false;
    let mut swap = || -> std::io::Result<()> {
        parent.create_dir(&staging)?;
        {
            // Dropped before either rename: on Windows its handle, opened without share-delete,
            // would refuse the staging folder's own rename.
            let into = parent.child(&staging)?;
            for (n, bytes) in files {
                write_new(&into, n.as_ref(), bytes.as_ref())?;
            }
        }
        let had_old = present(&name);
        if had_old {
            rename(&parent, &name, &old)?;
        }
        if let Err(e) = rename(&parent, &staging, &name) {
            not_put_back = had_old && rename(&parent, &old, &name).is_err();
            return Err(e);
        }
        if had_old {
            let _ = parent.remove_dir_all(&old);
        }
        Ok(())
    };
    let done = swap();
    if done.is_err() {
        let _ = parent.remove_dir_all(&staging);
    }
    if not_put_back {
        return Err(export_failed(
            vec![format!(".{name}.old (the previous {name})")],
            Vec::new(),
        ));
    }
    done.map_err(io)
}

/// Removes the staging folders an export of `name` left when it stopped part way. A link of
/// that name is removed itself, never followed.
fn remove_leftover_staging(parent: &HeldDir, name: &str) -> std::io::Result<()> {
    let prefix = format!(".{name}.");
    for (file_name, _) in parent.names()? {
        if file_name.starts_with(&prefix) && file_name.ends_with(".staging") {
            parent.remove_dir_all(&file_name)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(dir: &Path) -> Vec<String> {
        let mut n: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        n.sort();
        n
    }

    #[cfg(unix)]
    #[test]
    fn an_export_never_writes_through_a_link_placed_where_it_writes() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"keep me").unwrap();
        let planted = dir.path().join("planted");
        std::os::unix::fs::symlink(&victim, &planted).unwrap();
        let held = HeldDir::open(dir.path()).unwrap();
        let e = write_new(&held, "planted", b"overwritten").unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);

        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::os::unix::fs::symlink(&victim, out.join(".a.json.partial")).unwrap();
        publish(&out, &[("a.json", b"new".as_slice())]).unwrap();

        let victim_dir = dir.path().join("victim-dir");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::write(victim_dir.join("kept.txt"), b"keep me").unwrap();
        std::os::unix::fs::symlink(&victim_dir, out.join(".set-v1.staging")).unwrap();
        std::os::unix::fs::symlink(&victim_dir, out.join(".set-v1.x.staging")).unwrap();
        publish_folder(&out.join("set-v1"), &[("a.json", b"new".as_slice())]).unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
        assert_eq!(names(&victim_dir), ["kept.txt"]);
        assert_eq!(std::fs::read(out.join("a.json")).unwrap(), b"new");
        assert_eq!(
            names(&out),
            [".a.json.partial", "a.json", "set-v1"],
            "planted links removed, not followed"
        );
    }

    #[test]
    fn a_bundle_that_fails_part_way_puts_back_every_file_it_replaced() {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in [
            ("a.html", "old a"),
            ("b.pdf", "old b"),
            ("mine.txt", "kept"),
        ] {
            std::fs::write(dir.path().join(name), text).unwrap();
        }
        let fail_on_b = |held: &HeldDir, from: &str, to: &str| {
            if to == "b.pdf" && from.ends_with(".partial") {
                Err(std::io::Error::other("injected"))
            } else {
                held.rename(from, to)
            }
        };
        let bundle = [("a.html", b"new a".as_slice()), ("b.pdf", b"new b")];
        assert!(publish_with(dir.path(), &bundle, fail_on_b).is_err());
        assert_eq!(
            names(dir.path()),
            ["a.html", "b.pdf", "mine.txt"],
            "nothing left aside"
        );
        assert_eq!(std::fs::read(dir.path().join("a.html")).unwrap(), b"old a");
        assert_eq!(std::fs::read(dir.path().join("b.pdf")).unwrap(), b"old b");

        let fresh = dir.path().join("fresh");
        std::fs::create_dir_all(&fresh).unwrap();
        assert!(publish_with(&fresh, &bundle, fail_on_b).is_err());
        assert!(
            names(&fresh).is_empty(),
            "the first file of a failed bundle is not left published"
        );

        publish(dir.path(), &bundle).unwrap();
        assert_eq!(std::fs::read(dir.path().join("b.pdf")).unwrap(), b"new b");
        assert_eq!(names(dir.path()), ["a.html", "b.pdf", "fresh", "mine.txt"]);
    }

    #[test]
    fn a_bundle_that_cannot_be_undone_names_what_it_left() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.html"), "old a").unwrap();
        std::fs::write(dir.path().join("b.pdf"), "old b").unwrap();
        let fail_on_b_and_restoring_a = |held: &HeldDir, from: &str, to: &str| {
            let commits_b = to == "b.pdf" && from.ends_with(".partial");
            let restores_a = from.starts_with(".a.html.") && from.ends_with(".replaced");
            if commits_b || restores_a {
                Err(std::io::Error::other("injected"))
            } else {
                held.rename(from, to)
            }
        };
        let bundle = [("a.html", b"new a".as_slice()), ("b.pdf", b"new b")];
        let e = publish_with(dir.path(), &bundle, fail_on_b_and_restoring_a).unwrap_err();
        assert_eq!(e.code(), "EXPORT_WRITE");

        let left = names(dir.path());
        assert_eq!(left.len(), 2, "{left:?}");
        assert_eq!(left[1], "b.pdf");
        assert_eq!(std::fs::read(dir.path().join("b.pdf")).unwrap(), b"old b");
        let aside = &left[0];
        assert!(aside.starts_with(".a.html.") && aside.ends_with(".replaced"));
        assert_eq!(std::fs::read(dir.path().join(aside)).unwrap(), b"old a");
        assert_eq!(
            e.to_string(),
            format!(
                "the folder cannot be written, and the export could not be undone; \
                 left: {aside} (the previous a.html)"
            )
        );
        let shown = e.to_string();
        let full = dir.path().to_string_lossy();
        assert!(!shown.contains(full.as_ref()) && !shown.contains("old a"));
    }

    #[test]
    fn a_bundle_whose_name_is_taken_by_a_folder_moves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.html"), "old a").unwrap();
        std::fs::create_dir_all(dir.path().join("b.pdf")).unwrap();
        let bundle = [("a.html", b"new a".as_slice()), ("b.pdf", b"new b")];
        assert!(publish(dir.path(), &bundle).is_err());
        assert_eq!(std::fs::read(dir.path().join("a.html")).unwrap(), b"old a");
        assert!(dir.path().join("b.pdf").is_dir());
        assert_eq!(names(dir.path()), ["a.html", "b.pdf"]);
    }

    #[test]
    fn an_export_left_only_aside_is_put_back_before_another_replaces_it() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("set-v1");
        let aside = dir.path().join(".set-v1.old");
        std::fs::create_dir_all(&aside).unwrap();
        std::fs::write(aside.join("a.json"), b"previous").unwrap();

        let bad = [("a.json", b"new".as_slice()), ("missing/b.json", b"2")];
        assert!(publish_folder(&folder, &bad).is_err());
        assert_eq!(std::fs::read(folder.join("a.json")).unwrap(), b"previous");
        assert_eq!(
            names(dir.path()),
            ["set-v1"],
            "the backup went back into place"
        );

        publish_folder(&folder, &[("a.json", b"new".as_slice())]).unwrap();
        assert_eq!(std::fs::read(folder.join("a.json")).unwrap(), b"new");
        assert_eq!(names(dir.path()), ["set-v1"]);
    }

    #[test]
    fn a_published_folder_replaces_the_old_one_whole_and_leaves_nothing_aside() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("set-v1");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("stale.txt"), b"old").unwrap();
        std::fs::write(folder.join("a.json"), b"old").unwrap();
        std::fs::create_dir_all(dir.path().join(".set-v1.01J.staging")).unwrap();
        publish_folder(&folder, &[("a.json", b"new".as_slice()), ("b.json", b"2")]).unwrap();
        assert_eq!(names(&folder), ["a.json", "b.json"], "the old file is gone");
        assert_eq!(std::fs::read(folder.join("a.json")).unwrap(), b"new");
        assert_eq!(
            names(dir.path()),
            ["set-v1"],
            "no staging or old folder is left"
        );
    }

    #[test]
    fn published_files_land_whole_beside_the_others_and_a_failure_leaves_no_temporary() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("mine.txt"), b"kept").unwrap();
        publish(dir.path(), &[("a.json", b"1".as_slice()), ("b.json", b"2")]).unwrap();
        assert_eq!(names(dir.path()), ["a.json", "b.json", "mine.txt"]);

        std::fs::create_dir_all(dir.path().join("c.json")).unwrap();
        std::fs::write(dir.path().join("c.json").join("x"), b"").unwrap();
        assert!(publish(dir.path(), &[("c.json", b"3".as_slice())]).is_err());
        assert_eq!(
            names(dir.path()),
            ["a.json", "b.json", "c.json", "mine.txt"],
            "no temporary file is left"
        );
    }

    #[test]
    fn a_temporary_file_that_cannot_be_removed_is_named() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.html"), "old a").unwrap();
        // A folder where the temporary was stands in for a folder that became unwritable.
        let fail_and_hold = |held: &HeldDir, from: &str, to: &str| {
            if from.ends_with(".partial") {
                held.remove_file(from).unwrap();
                std::fs::create_dir_all(held.path().join(from).join("held")).unwrap();
                Err(std::io::Error::other("injected"))
            } else {
                held.rename(from, to)
            }
        };
        let bundle = [("a.html", b"new a".as_slice())];
        let e = publish_with(dir.path(), &bundle, fail_and_hold).unwrap_err();
        assert_eq!(e.code(), "EXPORT_WRITE");
        assert_eq!(std::fs::read(dir.path().join("a.html")).unwrap(), b"old a");
        let left = names(dir.path());
        let partial = left.iter().find(|n| n.ends_with(".partial")).unwrap();
        assert_eq!(
            e.to_string(),
            format!(
                "the folder cannot be written; its files are as they were, and these temporary \
                 files are left: {partial}"
            )
        );
        assert!(!e
            .to_string()
            .contains(dir.path().to_string_lossy().as_ref()));
    }

    #[test]
    fn a_publish_names_and_keeps_the_backup_a_finished_export_left_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let old = cledion_db::new_id();
        let backup = format!(".a.html.{old}.replaced");
        std::fs::write(dir.path().join("a.html"), "a").unwrap();
        std::fs::write(dir.path().join(&backup), "older a").unwrap();
        std::fs::write(dir.path().join("notes"), "mine").unwrap();
        let mine = [
            ".a.html.notes.replaced".to_string(),
            format!(".notes.{}.replaced", "I".repeat(26)),
            format!(".notes.{}.replaced", old.to_lowercase()),
            format!(".notes.8{}.replaced", &old[1..]),
            format!("...{old}.replaced"),
        ];
        for file in &mine {
            std::fs::write(dir.path().join(file), "mine").unwrap();
        }
        let before = names(dir.path());
        let e = publish(dir.path(), &[("c.json", b"c".as_slice())]).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "the folder holds backups an earlier export left, so nothing was written: \
                 {backup} (a previous a.html); compare each with the file of that name, keep \
                 the one wanted, remove the other, then export again"
            ),
            "only the backup named by an export's id"
        );
        assert_eq!(
            names(dir.path()),
            before,
            "nothing removed, nothing written"
        );

        std::fs::remove_file(dir.path().join(&backup)).unwrap();
        publish(dir.path(), &[("c.json", b"c".as_slice())]).unwrap();
        let mut kept = mine.to_vec();
        kept.extend(["a.html", "c.json", "notes"].map(String::from));
        kept.sort();
        assert_eq!(
            names(dir.path()),
            kept,
            "the user's own files are left alone"
        );
        assert_eq!(std::fs::read(dir.path().join("a.html")).unwrap(), b"a");
    }

    #[cfg(unix)]
    #[test]
    fn a_backup_a_failed_export_left_is_named_and_kept_by_the_next_publish() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("a.html"), "old a").unwrap();
        std::fs::write(out.join("b.pdf"), "old b").unwrap();
        let mode = |m: u32| std::fs::set_permissions(&out, std::fs::Permissions::from_mode(m));
        // The folder becomes unwritable as b.pdf is committed, so the undo fails too.
        let lock_on_b = |held: &HeldDir, from: &str, to: &str| {
            if to == "b.pdf" && from.ends_with(".partial") {
                mode(0o555).unwrap();
                return Err(std::io::Error::other("injected"));
            }
            held.rename(from, to)
        };
        let bundle = [("a.html", b"new a".as_slice()), ("b.pdf", b"new b")];
        let failed = publish_with(&out, &bundle, lock_on_b).unwrap_err();
        let still_writable = std::fs::write(out.join("probe"), "").is_ok();
        mode(0o755).unwrap();
        if still_writable {
            eprintln!("skipped: run as root, so the folder cannot be made unwritable");
            return;
        }
        let before = names(&out);
        let backup = |name: &str| {
            before
                .iter()
                .find(|n| n.starts_with(&format!(".{name}.")) && n.ends_with(".replaced"))
                .unwrap()
                .clone()
        };
        let (backup_a, backup_b) = (backup("a.html"), backup("b.pdf"));
        assert!(failed.to_string().contains(&backup_a), "{failed}");

        let e = publish(&out, &[("notes.json", b"{}".as_slice())]).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "the folder holds backups an earlier export left, so nothing was written: \
                 {backup_a} (a previous a.html), {backup_b} (a previous b.pdf); compare each \
                 with the file of that name, keep the one wanted, remove the other, then \
                 export again"
            )
        );
        assert_eq!(names(&out), before, "nothing cleared, nothing written");
        assert_eq!(std::fs::read(out.join(&backup_a)).unwrap(), b"old a");

        std::fs::rename(out.join(&backup_b), out.join("b.pdf")).unwrap();
        let e = publish(&out, &[("notes.json", b"{}".as_slice())]).unwrap_err();
        let shown = e.to_string();
        assert!(
            shown.contains(&backup_a) && !shown.contains(&backup_b),
            "{shown}"
        );
        assert_eq!(std::fs::read(out.join(&backup_a)).unwrap(), b"old a");
    }

    #[test]
    fn a_backup_a_failed_export_left_with_no_temporary_file_is_named_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        // An undo that could neither remove the new a.html nor put the old one back, while
        // its temporary files were removed.
        let backup = format!(".a.html.{}.replaced", cledion_db::new_id());
        std::fs::write(dir.path().join("a.html"), "new a").unwrap();
        std::fs::write(dir.path().join(&backup), "old a").unwrap();
        let e = publish(dir.path(), &[("notes.json", b"{}".as_slice())]).unwrap_err();
        assert_eq!(e.code(), "EXPORT_WRITE");
        assert!(e.to_string().contains(&backup), "{e}");
        assert_eq!(names(dir.path()), [backup.as_str(), "a.html"]);
        assert_eq!(std::fs::read(dir.path().join("a.html")).unwrap(), b"new a");
        assert_eq!(std::fs::read(dir.path().join(&backup)).unwrap(), b"old a");
    }

    #[test]
    fn a_backup_whose_file_is_missing_is_named_not_put_back() {
        let dir = tempfile::tempdir().unwrap();
        let backup = format!(".report.html.{}.replaced", cledion_db::new_id());
        std::fs::write(dir.path().join(&backup), "older report").unwrap();
        let e = publish(dir.path(), &[("labels.json", b"{}".as_slice())]).unwrap_err();
        assert_eq!(e.code(), "EXPORT_WRITE");
        assert!(
            e.to_string()
                .contains(&format!("{backup} (a previous report.html)")),
            "{e}"
        );
        assert_eq!(
            names(dir.path()),
            [backup],
            "a file removed by hand does not come back"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_backup_an_earlier_export_left_that_cannot_be_removed_is_named() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let old = cledion_db::new_id();
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("a.html"), "a").unwrap();
        std::fs::write(out.join(format!(".a.html.{old}.replaced")), "older a").unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o555)).unwrap();
        let probe = std::fs::write(out.join("probe"), "");
        let result = publish(&out, &[("a.html", b"new a".as_slice())]);
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755)).unwrap();
        if probe.is_ok() {
            eprintln!("skipped: run as root, so the folder cannot be made unwritable");
            return;
        }
        let e = result.unwrap_err();
        assert_eq!(e.code(), "EXPORT_WRITE");
        let shown = e.to_string();
        assert!(
            shown.contains(&format!(".a.html.{old}.replaced")),
            "{shown}"
        );
        assert!(!shown.contains(dir.path().to_string_lossy().as_ref()));
        assert_eq!(std::fs::read(out.join("a.html")).unwrap(), b"a");
    }

    #[test]
    fn a_folder_that_cannot_be_put_back_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("set-v1");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("a.json"), b"old").unwrap();
        let fail_into_place = |held: &HeldDir, from: &str, to: &str| {
            if to == "set-v1" {
                Err(std::io::Error::other("injected"))
            } else {
                held.rename(from, to)
            }
        };
        let bundle = [("a.json", b"new".as_slice())];
        let e = publish_folder_with(&folder, &bundle, fail_into_place).unwrap_err();
        let shown = e.to_string();
        assert!(shown.contains(".set-v1.old"), "{shown}");
        assert!(!shown.contains(dir.path().to_string_lossy().as_ref()));
        assert_eq!(
            std::fs::read(dir.path().join(".set-v1.old").join("a.json")).unwrap(),
            b"old"
        );

        publish_folder(&folder, &bundle).unwrap();
        assert_eq!(std::fs::read(folder.join("a.json")).unwrap(), b"new");
        assert_eq!(names(dir.path()), ["set-v1"]);
    }

    /// Windows refuses to rename or remove a folder while a handle without share-delete is open
    /// on it, the publisher's own included.
    #[cfg(windows)]
    #[test]
    fn on_windows_a_folder_is_published_then_published_again_over_itself() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("set-v1");
        publish_folder(&folder, &[("a.json", b"first".as_slice())]).unwrap();
        assert_eq!(std::fs::read(folder.join("a.json")).unwrap(), b"first");
        publish_folder(&folder, &[("a.json", b"second".as_slice())]).unwrap();
        assert_eq!(std::fs::read(folder.join("a.json")).unwrap(), b"second");
        assert_eq!(
            names(dir.path()),
            ["set-v1"],
            "no staging or old folder is left"
        );
    }

    fn read(path: &Path, cap: u64) -> Result<Vec<u8>> {
        read_capped(path, cap, "the file", "UNREADABLE", "INVALID")
    }

    #[test]
    fn a_regular_file_is_read_up_to_its_cap() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f.json");
        std::fs::write(&file, b"0123456789").unwrap();
        assert_eq!(read(&file, 10).unwrap(), b"0123456789");
        let e = read(&file, 9).unwrap_err();
        assert_eq!(
            (e.code(), e.to_string()),
            ("INVALID", "the file is too large".into())
        );
        assert_eq!(read(dir.path(), 10).unwrap_err().code(), "UNREADABLE");
        assert_eq!(
            read(&dir.path().join("gone"), 10).unwrap_err().code(),
            "UNREADABLE"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_or_a_fifo_is_refused_unopened() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside.json");
        std::fs::write(&outside, b"{}").unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let e = read(&link, 10).unwrap_err();
        assert_eq!(e.code(), "UNREADABLE");
        assert_eq!(e.to_string(), "the file is not a regular file");

        let fifo = dir.path().join("fifo.json");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        assert_eq!(read(&fifo, 10).unwrap_err().code(), "UNREADABLE");
    }

    #[cfg(unix)]
    #[test]
    fn both_imports_refuse_a_linked_file() {
        let dir = tempfile::tempdir().unwrap();
        let engine = crate::Engine::open(
            &dir.path().join("store.db"),
            &"ef".repeat(32),
            crate::http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap();
        let outside = dir.path().join("outside.json");
        std::fs::write(&outside, b"{}").unwrap();
        let answers = dir.path().join("answers");
        std::fs::create_dir_all(&answers).unwrap();
        std::os::unix::fs::symlink(&outside, answers.join("predictions.json")).unwrap();
        let e = engine
            .import_predictions("prompt:invoice-extract", &answers)
            .unwrap_err();
        assert_eq!(e.code(), "PREDICTIONS_UNREADABLE");
        let verdict = dir.path().join("verdict.json");
        std::os::unix::fs::symlink(&outside, &verdict).unwrap();
        let e = engine
            .import_verdict("prompt:invoice-extract", &verdict)
            .unwrap_err();
        assert_eq!(e.code(), "VERDICT_UNREADABLE");
    }
}

#[cfg(all(test, unix))]
mod race_tests {
    use super::*;
    use crate::race::{exchange_works, run_racing, Race, RACE};

    fn any(_: &str) -> bool {
        true
    }

    /// The harness itself: while it swaps, the folder's path always holds the folder or the
    /// link. A path left missing for a moment lets a publish make a folder of its own there,
    /// which stops the swap from placing its link: under load, a race could then end with no
    /// swap at all, and prove nothing. That holds only where the file system exchanges two names
    /// in one step; elsewhere the harness swaps in two steps, the path is missing between them,
    /// and only the swaps and the folder's file are checked. The tests that the outside is left
    /// alone run either way.
    #[test]
    fn the_swapped_folder_is_never_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let exchanges = exchange_works(tmp.path());
        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("a.json"), b"old a").unwrap();
        let race = Race::start(&out, &tmp.path().join("outside"), None);
        let mut missing = 0u64;
        let looks = run_racing(&race, RACE, || {
            if std::fs::symlink_metadata(&out).is_err() {
                missing += 1;
            }
        });
        let (swaps, _) = race.end();
        assert!(swaps > 0 && looks > 0);
        if exchanges {
            assert_eq!(
                missing, 0,
                "the folder was missing {missing} times in {looks} looks ({swaps} swaps)"
            );
        }
        assert_eq!(std::fs::read(out.join("a.json")).unwrap(), b"old a");
    }

    #[test]
    fn a_folder_swapped_for_a_link_while_files_are_published_leaves_the_outside_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        let race = Race::start(&out, &tmp.path().join("outside"), Some(any));
        let bundle = [("a.json", b"new a".as_slice()), ("b.json", b"new b")];
        let mut gone = 0;
        let calls = run_racing(&race, RACE, || {
            let _ = publish(&out, &bundle);
            gone += race.gone();
        });
        let (swaps, lost) = race.end();
        assert!(swaps > 0 && calls > 0);
        assert_eq!(
            gone, 0,
            "files outside the audit removed or replaced ({calls} publishes, {swaps} swaps): \
             {lost:?}"
        );
    }

    #[test]
    fn a_folder_swapped_for_a_link_while_a_folder_is_published_leaves_the_outside_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        let race = Race::start(&out, &tmp.path().join("outside"), Some(any));
        race.plant_empty_dir(".set-v1.old");
        let bundle = [("a.json", b"new a".as_slice())];
        let mut gone = 0;
        let calls = run_racing(&race, RACE, || {
            let _ = publish_folder(&out.join("set-v1"), &bundle);
            gone += race.gone();
        });
        let (swaps, lost) = race.end();
        assert!(swaps > 0 && calls > 0);
        assert_eq!(
            gone, 0,
            "folders outside the audit removed or replaced ({calls} publishes, {swaps} swaps): \
             {lost:?}"
        );
    }
}
