//! Langfuse's blob storage export, read from files: what its integration writes to a bucket,
//! synced to this machine. Each table is a folder of files, one per export window
//! (`<project>/<table>/<window end>.<ext>`), beside `manifests/`. JSON Lines and JSON files are
//! read through [`crate::files`]; an export that holds Parquet files is refused
//! ([`TraceError::ParquetNotRead`]) until a Parquet reader that cannot abort is back.
//!
//! Model calls are the `GENERATION` rows of `observations_v2` (the events table, which carries
//! the user, session and trace name on each row) and of the legacy `observations` table, joined
//! to `traces` by trace id for the user, session and trace name. Langfuse writes both tables
//! only from the window it was switched over, and adjacent windows share their boundary, so a
//! call is kept once per project and observation id: its readable events row, else its latest
//! readable window's.
//! Both tables name their columns in snake case (`start_time`, `provided_model_name`,
//! `usage_details`, `total_cost`); each row is mapped to the API's [`Observation`] and read by
//! [`crate::langfuse::to_row`], so the export and the API give the same rows. Scores are not
//! read.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use cledion_redact::PrivacyLevel;
use serde_json::Value;

use crate::langfuse::{to_row, Observation};
use crate::{files, ExportRows, Pseudonymiser, TraceError, TraceRow};

/// The tables this reader uses, by folder name.
const EVENTS: &str = "observations_v2";
const OBSERVATIONS: &str = "observations";
const TRACES: &str = "traces";

/// The model calls in a Langfuse blob export under `root` (a project's folder, or a folder of
/// them), redacted.
pub fn read_export(
    root: &Path,
    pseudo: &Pseudonymiser,
    level: PrivacyLevel,
) -> Result<ExportRows, TraceError> {
    let mut tables: HashMap<&'static str, Vec<PathBuf>> = HashMap::new();
    for path in table_files(root)? {
        let Some(table) = path
            .parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
        else {
            continue;
        };
        let known = [EVENTS, OBSERVATIONS, TRACES]
            .into_iter()
            .find(|t| *t == table);
        if let Some(t) = known {
            tables.entry(t).or_default().push(path);
        }
    }
    let legacy = tables.remove(OBSERVATIONS).unwrap_or_default();
    let events = tables.remove(EVENTS).unwrap_or_default();
    if legacy.is_empty() && events.is_empty() {
        return Err(TraceError::NoCalls);
    }
    let mut out = ExportRows::default();
    // Trace ids are unique only within a project, so the index is by both.
    let mut by_trace = HashMap::new();
    if !legacy.is_empty() {
        for path in tables.get(TRACES).into_iter().flatten() {
            out.files += 1;
            for t in records(path) {
                if let Some(id) = text(&t, "id") {
                    by_trace.insert((project_of(path), id), t);
                }
            }
        }
    }
    // Legacy windows first, then the events table, each in window order: a later readable row
    // replaces an earlier one with the same project and id; an unreadable one never does.
    let mut calls: BTreeMap<(PathBuf, String), Option<TraceRow>> = BTreeMap::new();
    let mut without_id = 0usize;
    let sources = legacy.iter().map(|p| (p, true));
    for (path, joined) in sources.chain(events.iter().map(|p| (p, false))) {
        out.files += 1;
        let project = project_of(path);
        for record in records(path) {
            if text(&record, "type").as_deref() != Some("GENERATION") {
                continue;
            }
            let trace = text(&record, "trace_id")
                .filter(|_| joined)
                .and_then(|id| by_trace.get(&(project.clone(), id)));
            let Some(id) = text(&record, "id") else {
                without_id += 1;
                continue;
            };
            let row = to_row(&observation(&record, id.clone(), trace), pseudo, level);
            let stored = calls.entry((project.clone(), id)).or_default();
            if row.is_some() {
                *stored = row;
            }
        }
    }
    out.records = calls.len() + without_id;
    out.rows = calls.into_values().flatten().collect();
    Ok(out)
}

/// The data files of an export, every table's, sorted by path; manifests are left out.
fn table_files(root: &Path) -> Result<Vec<PathBuf>, TraceError> {
    Ok(files::list(root)?
        .into_iter()
        .filter(|p| !p.components().any(|c| c.as_os_str() == "manifests"))
        .collect())
}

/// The project folder a table file sits in (`<project>/<table>/<window>`).
fn project_of(path: &Path) -> PathBuf {
    path.parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

fn records(path: &Path) -> Vec<Value> {
    let mut read = files::Read::default();
    files::documents(path, &mut read)
}

/// A text column, `None` when null or empty (the events table writes "" for nothing).
fn text(row: &Value, key: &str) -> Option<String> {
    row.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// An export row as the API's observation: the same fields under the API's names, the user,
/// session and trace name from the joined trace when the row has none.
fn observation(row: &Value, id: String, trace: Option<&Value>) -> Observation {
    let col = |k: &str| text(row, k);
    let from_trace =
        |k: &str, trace_key: &str| text(row, k).or_else(|| trace.and_then(|t| text(t, trace_key)));
    let number = |k: &str| row.get(k).and_then(Value::as_f64);
    let map = |k: &str| {
        row.get(k)
            .and_then(Value::as_object)
            .filter(|m| !m.is_empty())
            .cloned()
    };
    Observation {
        id,
        trace_id: col("trace_id"),
        start_time: col("start_time").unwrap_or_default(),
        end_time: col("end_time"),
        kind: col("type"),
        name: col("name"),
        level: col("level"),
        user_id: from_trace("user_id", "user_id"),
        session_id: from_trace("session_id", "session_id"),
        input: col("input").map(Value::String),
        output: col("output").map(Value::String),
        model: col("provided_model_name"),
        input_usage: None,
        output_usage: None,
        usage_details: map("usage_details"),
        cost_details: map("cost_details"),
        total_cost: number("total_cost"),
        latency: number("latency"),
        prompt_name: col("prompt_name"),
        prompt_version: row.get("prompt_version").filter(|v| v.is_number()).cloned(),
        trace_name: from_trace("trace_name", "name"),
        metadata: row.get("metadata").filter(|v| !v.is_null()).cloned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn write(root: &Path, table: &str, window: &str, rows: &[Value]) {
        let dir = root.join("p1").join(table);
        std::fs::create_dir_all(&dir).unwrap();
        let text: String = rows.iter().map(|r| format!("{r}\n")).collect();
        std::fs::write(dir.join(format!("{window}.jsonl")), text).unwrap();
    }

    fn generation(id: &str, trace: &str, start: &str) -> Value {
        json!({"id": id, "trace_id": trace, "type": "GENERATION", "start_time": start,
            "name": "triage", "provided_model_name": "gpt-4o-mini"})
    }

    fn ids(out: &ExportRows) -> Vec<&str> {
        let mut ids: Vec<&str> = out
            .rows
            .iter()
            .map(|r| r.external_span_id.as_str())
            .collect();
        ids.sort_unstable();
        ids
    }

    #[test]
    fn a_generation_two_windows_share_is_one_call() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b, c) = (
            generation("g1", "t1", "2026-11-20T09:00:00Z"),
            generation("g2", "t2", "2026-11-20T23:59:59Z"),
            generation("g3", "t3", "2026-11-21T08:00:00Z"),
        );
        write(dir.path(), EVENTS, "2026-11-21T00-00-00", &[a, b.clone()]);
        write(dir.path(), EVENTS, "2026-11-22T00-00-00", &[b, c]);
        let out = read_export(
            dir.path(),
            &Pseudonymiser::new([3; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!(ids(&out), ["g1", "g2", "g3"]);
        assert_eq!((out.files, out.records), (2, 3));
    }

    #[test]
    fn an_unreadable_duplicate_in_a_later_window_does_not_replace_a_readable_call() {
        let dir = tempfile::tempdir().unwrap();
        let mut broken = generation("g1", "t1", "2026-11-20T09:00:00Z");
        broken.as_object_mut().unwrap().remove("start_time");
        let mut later = generation("g2", "t2", "2026-11-20T09:00:00Z");
        later["name"] = json!("first");
        write(
            dir.path(),
            EVENTS,
            "2026-11-21T00-00-00",
            &[generation("g1", "t1", "2026-11-20T09:00:00Z"), later],
        );
        let mut renamed = generation("g2", "t2", "2026-11-20T09:00:00Z");
        renamed["name"] = json!("second");
        write(
            dir.path(),
            EVENTS,
            "2026-11-22T00-00-00",
            &[broken, renamed],
        );
        let out = read_export(
            dir.path(),
            &Pseudonymiser::new([3; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!(ids(&out), ["g1", "g2"]);
        assert_eq!(out.records, 2);
        let g2 = out
            .rows
            .iter()
            .find(|r| r.external_span_id == "g2")
            .unwrap();
        assert_eq!(
            g2.span_name.as_deref(),
            Some("second"),
            "the later readable row wins"
        );
    }

    #[test]
    fn legacy_windows_before_the_events_table_began_are_read_too() {
        let dir = tempfile::tempdir().unwrap();
        let trace = |id: &str| json!({"id": id, "name": "triage", "user_id": "u-1"});
        write(
            dir.path(),
            OBSERVATIONS,
            "2026-11-20T00-00-00",
            &[generation("g0", "t0", "2026-11-19T09:00:00Z")],
        );
        write(dir.path(), TRACES, "2026-11-20T00-00-00", &[trace("t0")]);
        write(
            dir.path(),
            OBSERVATIONS,
            "2026-11-21T00-00-00",
            &[generation("g1", "t1", "2026-11-20T09:00:00Z")],
        );
        write(dir.path(), TRACES, "2026-11-21T00-00-00", &[trace("t1")]);
        let mut enriched = generation("g1", "t1", "2026-11-20T09:00:00Z");
        enriched["user_id"] = json!("u-1");
        write(dir.path(), EVENTS, "2026-11-21T00-00-00", &[enriched]);
        let out = read_export(
            dir.path(),
            &Pseudonymiser::new([3; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!(ids(&out), ["g0", "g1"]);
        assert_eq!(out.records, 2);
        assert!(out.rows.iter().all(|r| r.user_group.is_some()));
    }

    #[test]
    fn a_trace_of_another_project_with_the_same_id_lends_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let traces = dir.path().join("p1").join(TRACES);
        std::fs::create_dir_all(&traces).unwrap();
        std::fs::write(
            traces.join("2026-11-21T00-00-00.jsonl"),
            format!(
                "{}\n",
                json!({"id": "t1", "name": "intake", "user_id": "u-1", "session_id": "s-1"})
            ),
        )
        .unwrap();
        let legacy = dir.path().join("p2").join(OBSERVATIONS);
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(
            legacy.join("2026-11-21T00-00-00.jsonl"),
            format!("{}\n", generation("g1", "t1", "2026-11-20T09:00:00Z")),
        )
        .unwrap();
        let out = read_export(
            dir.path(),
            &Pseudonymiser::new([3; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        let r = &out.rows[0];
        assert_eq!(
            (r.user_group.as_deref(), r.session_group.as_deref()),
            (None, None)
        );
        assert_eq!(r.process_key.as_deref(), Some("name:triage"));
    }
}
