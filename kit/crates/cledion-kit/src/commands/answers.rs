//! `answers import`: a predictions folder back from the measuring job, kept as checked.

use std::path::{Path, PathBuf};

use cledion_engine::{Engine, LabellingView};
use serde_json::{json, Value};

use crate::cli::AnswersImportArgs;
use crate::commands::{process, read_json_given, Audit, Process};
use crate::failure::{cannot_read, cannot_write, refused, Outcome};
use crate::folder::{size_and_sha256, AuditDir, Write, JOB_RECORD, PREDICTIONS_FILES};
use crate::records::major_1;
use crate::Done;

const MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const FILES: [(&str, u64); 2] = [
    (PREDICTIONS_FILES[0], 2 * 1024 * 1024),
    (PREDICTIONS_FILES[1], 512 * 1024 * 1024),
];

/// The measuring job's deletion record (1.x), checked before anything is imported.
fn job_record(folder: &AuditDir, from: &Path) -> Outcome<Vec<u8>> {
    let bytes = read_json_given(from, MAX_RECORD_BYTES, "the deletion record")?;
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let shaped = v["schema_version"].as_str().is_some_and(major_1)
        && v["job_id"].is_string()
        && v["deleted"].is_array()
        && v["all_verified"].is_boolean();
    if !shaped {
        return Err(refused(
            "deletion_record_invalid",
            "the deletion record is not a measuring job's deletion record of version 1",
        ));
    }
    let kept = folder.path(JOB_RECORD);
    if std::fs::symlink_metadata(&kept).is_ok()
        && std::fs::read(&kept).map_err(cannot_read("the kept deletion record"))? != bytes
    {
        return Err(refused(
            "deletion_record_differs",
            "the audit folder keeps a different deletion record already",
        ));
    }
    Ok(bytes)
}

/// Imports a staged copy of the predictions and keeps it, so the kept bytes are the checked ones.
fn import_copy(
    folder: &AuditDir,
    engine: &Engine,
    p: &Process,
    from: &Path,
) -> Outcome<(LabellingView, PathBuf)> {
    // The files are read before any folder is made, so a refusal for a missing or unreadable
    // file writes nothing.
    let mut given = Vec::new();
    for (name, cap) in FILES {
        given.push((name, read_json_given(&from.join(name), cap, name)?));
    }
    let answers = folder.path("answers");
    let base = answers.join(&p.slug);
    // What this import makes, it removes again when refused: nothing is left behind.
    let made_answers = std::fs::symlink_metadata(&answers).is_err();
    let made_base = std::fs::symlink_metadata(&base).is_err();
    let staging_name = format!(".{}.staging", cledion_db::new_id());
    let staging = base.join(&staging_name);
    folder.make_dirs(&staging)?;
    // The staging folder is moved and removed through the folder it was made in, never by its
    // path again.
    let held = folder
        .held_at(&base)?
        .ok_or_else(|| cannot_write("the answers")(std::io::ErrorKind::NotFound.into()))?;
    let imported = (|| {
        for (name, bytes) in &given {
            folder.write(&staging.join(name), bytes, Write::New, "the answers")?;
        }
        let view = engine.import_predictions(&p.key, &staging)?;
        let dest = folder.answers(&p.slug, &view.id);
        if held.entry(&view.id).is_ok_and(|e| e.is_some()) {
            for (name, _) in FILES {
                let same =
                    std::fs::read(dest.join(name)).ok() == std::fs::read(staging.join(name)).ok();
                if !same {
                    return Err(refused(
                        "answers_differ",
                        format!("{} holds other answers already", folder.rel(&dest)),
                    ));
                }
            }
            let _ = held.remove_dir_all(&staging_name);
        } else {
            held.rename(&staging_name, &view.id)
                .map_err(cannot_write("the answers"))?;
        }
        Ok((view, dest))
    })();
    if imported.is_err() {
        let _ = held.remove_dir_all(&staging_name);
        drop(held);
        if made_base {
            if let Ok(Some(parent)) = folder.held_at(&answers) {
                let _ = parent.remove_dir(&p.slug);
            }
        }
        if made_answers {
            if let Ok(root) = folder.held_root() {
                let _ = root.remove_dir("answers");
            }
        }
    }
    imported
}

pub fn import(audit: &Audit, engine: &Engine, args: &AnswersImportArgs) -> Outcome<Done> {
    let folder = &audit.folder;
    let p = process(engine, &args.process.process)?;
    let record = match &args.deletion_record {
        Some(path) => Some(job_record(folder, path)?),
        None => None,
    };
    let (view, dest) = import_copy(folder, engine, &p, &args.from)?;
    let kept = folder.path(JOB_RECORD);
    if let Some(bytes) = record {
        if std::fs::symlink_metadata(&kept).is_err() {
            folder.write(&kept, &bytes, Write::New, "the deletion record")?;
        }
    }
    let record = if std::fs::symlink_metadata(&kept).is_ok_and(|m| m.is_file()) {
        let (bytes, sha256) = size_and_sha256(&kept).map_err(cannot_read("the deletion record"))?;
        json!({"path": JOB_RECORD, "bytes": bytes, "sha256": sha256})
    } else {
        Value::Null
    };
    let rel = folder.rel(&dest);
    let mut lines = vec![
        format!(
            "answers for test set v{} of {} imported: {} cases to settle, {} by two people",
            view.test_set_version,
            p.key,
            view.cases.len(),
            view.two_person_cases
        ),
        format!("kept in {rel}"),
    ];
    if record.is_null() {
        lines.push(format!(
            "no deletion record of the measuring job in {JOB_RECORD} yet"
        ));
    }
    Ok(Done {
        result: json!({
            "process_key": p.key,
            "labelling_id": view.id,
            "test_set_version": view.test_set_version,
            "cases": view.cases.len(),
            "two_person_cases": view.two_person_cases,
            "folder": rel,
            "deletion_record": record,
        }),
        lines,
    })
}

#[cfg(all(test, unix))]
mod race_tests {
    use super::*;
    use crate::commands::review::tests::{audit, GOLDEN, INVOICES};
    use crate::race::{run_for, Race, RACE};
    use std::collections::BTreeMap;

    fn staging(name: &str) -> bool {
        name.ends_with(".staging")
    }

    /// Imports from `from` over and over while `answers/<process>` is swapped for a link; gives
    /// how many things outside the audit went.
    fn race_imports(full: bool) -> (u64, u64, u64, BTreeMap<String, u64>) {
        let tmp = tempfile::tempdir().unwrap();
        let audit = Audit::open(&audit(tmp.path())).unwrap();
        let engine = audit.engine().unwrap();
        let p = process(&engine, INVOICES).unwrap();
        let from = tmp.path().join("again");
        std::fs::create_dir_all(&from).unwrap();
        let names: &[&str] = if full {
            &PREDICTIONS_FILES
        } else {
            &PREDICTIONS_FILES[..1]
        };
        for name in names {
            std::fs::copy(Path::new(GOLDEN).join(name), from.join(name)).unwrap();
        }
        let base = audit.folder.path(&format!("answers/{}", p.slug));
        let race = Race::start(&base, &tmp.path().join("outside"), Some(staging));
        let mut gone = 0;
        let calls = run_for(RACE, || {
            let _ = import_copy(&audit.folder, &engine, &p, &from);
            gone += race.gone();
        });
        let (swaps, lost) = race.end();
        (gone, calls, swaps, lost)
    }

    #[test]
    fn an_answers_folder_swapped_for_a_link_while_a_kept_import_is_cleared_leaves_the_outside_alone(
    ) {
        let (gone, calls, swaps, lost) = race_imports(true);
        assert!(swaps > 0 && calls > 0);
        assert_eq!(
            gone, 0,
            "staging folders outside the audit removed ({calls} imports, {swaps} swaps): {lost:?}"
        );
    }

    #[test]
    fn an_answers_folder_swapped_for_a_link_while_a_failed_import_is_cleared_leaves_the_outside_alone(
    ) {
        let (gone, calls, swaps, lost) = race_imports(false);
        assert!(swaps > 0 && calls > 0);
        assert_eq!(
            gone, 0,
            "staging folders outside the audit removed ({calls} imports, {swaps} swaps): {lost:?}"
        );
    }
}
