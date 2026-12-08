//! Test sets: frozen sets of real cases of one process. The cutting, grouping and
//! rendering live in `cledion-datasets::testset`; this module reads the traces it needs and
//! stores what it produced. A stored set never changes.

use cledion_schemas::SCHEMA_VERSION;
use rusqlite::{params, OptionalExtension as _};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::traces::PROCESS;
use crate::{new_id, now_iso, Db, DbError};

/// What the builder reads of one trace. `split_group` is the keyed hash of the user (else the
/// session); it is used only to keep related cases on one side of the cutoff.
#[derive(Debug, Clone, PartialEq)]
pub struct CaseTrace {
    pub id: String,
    pub external_trace_id: String,
    pub started_at: String,
    pub split_group: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub prompt_version: Option<String>,
    /// ok · error
    pub status: String,
    pub input_json: Option<String>,
    pub tools_json: Option<String>,
    pub output_json: Option<String>,
    pub external_span_id: String,
    /// The source's kind (`langfuse`, `otel`, ...).
    pub source_kind: String,
    /// The keyed hashes of the user alone and of the session alone (none on rows read before
    /// migration 0011).
    pub user_group: Option<String>,
    pub session_group: Option<String>,
    pub tokens_in: Option<i64>,
    pub tokens_out: Option<i64>,
    pub latency_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct TestSetRow {
    pub id: String,
    pub process_key: String,
    pub version: i64,
    pub cutoff_at: String,
    pub window_weeks: i64,
    pub case_count: i64,
    pub cases_sha256: String,
    pub manifest: String,
    pub export_path: Option<String>,
    pub created_at: String,
}

/// A set to store: the manifest and the case lines in file order.
pub struct NewTestSet<'a> {
    pub id: &'a str,
    pub process_key: &'a str,
    pub version: i64,
    pub cutoff_at: &'a str,
    pub window_weeks: i64,
    pub cases_sha256: &'a str,
    pub manifest: &'a str,
    pub created_at: &'a str,
    /// (trace id, line) per case.
    pub cases: Vec<(String, String)>,
}

const COLUMNS: &str = "id, process_key, version, cutoff_at, window_weeks, case_count, \
    cases_sha256, manifest, export_path, created_at";

fn read_set(r: &rusqlite::Row<'_>) -> rusqlite::Result<TestSetRow> {
    Ok(TestSetRow {
        id: r.get(0)?,
        process_key: r.get(1)?,
        version: r.get(2)?,
        cutoff_at: r.get(3)?,
        window_weeks: r.get(4)?,
        case_count: r.get(5)?,
        cases_sha256: r.get(6)?,
        manifest: r.get(7)?,
        export_path: r.get(8)?,
        created_at: r.get(9)?,
    })
}

impl Db {
    /// Every trace of a process in the active workspace, oldest first.
    pub fn process_traces(&self, process_key: &str) -> Result<Vec<CaseTrace>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT t.id, t.external_trace_id, t.started_at, t.split_group, t.provider, t.model, \
             t.prompt_version, t.status, t.input_json, t.tools_json, t.output_json, \
             t.external_span_id, s.kind, t.user_group, t.session_group, t.tokens_in, \
             t.tokens_out, t.latency_ms FROM trace t JOIN trace_source s ON s.id = t.source_id \
             WHERE t.workspace_id IS ?1 AND {PROCESS} = ?2 ORDER BY t.started_at, t.id"
        ))?;
        let rows = stmt.query_map(params![ws, process_key], |r| {
            Ok(CaseTrace {
                id: r.get(0)?,
                external_trace_id: r.get(1)?,
                started_at: r.get(2)?,
                split_group: r.get(3)?,
                provider: r.get(4)?,
                model: r.get(5)?,
                prompt_version: r.get(6)?,
                status: r.get(7)?,
                input_json: r.get(8)?,
                tools_json: r.get(9)?,
                output_json: r.get(10)?,
                external_span_id: r.get(11)?,
                source_kind: r.get(12)?,
                user_group: r.get(13)?,
                session_group: r.get(14)?,
                tokens_in: r.get(15)?,
                tokens_out: r.get(16)?,
                latency_ms: r.get(17)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The process's sets in the active workspace, newest version first.
    pub fn test_sets(&self, process_key: &str) -> Result<Vec<TestSetRow>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM test_set WHERE workspace_id IS ?1 AND process_key = ?2 \
             ORDER BY version DESC"
        ))?;
        let rows = stmt.query_map(params![ws, process_key], read_set)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// One set of the active workspace.
    pub fn test_set(&self, id: &str) -> Result<Option<TestSetRow>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        Ok(self
            .conn()
            .query_row(
                &format!("SELECT {COLUMNS} FROM test_set WHERE id = ?1 AND workspace_id IS ?2"),
                params![id, ws],
                read_set,
            )
            .optional()?)
    }

    /// The next version number for a process's set.
    pub fn next_test_set_version(&self, process_key: &str) -> Result<i64, DbError> {
        let ws = self.settings()?.active_workspace_id;
        Ok(self.conn().query_row(
            "SELECT coalesce(max(version), 0) + 1 FROM test_set \
             WHERE workspace_id IS ?1 AND process_key = ?2",
            params![ws, process_key],
            |r| r.get(0),
        )?)
    }

    /// Stores a set and its cases in one transaction.
    pub fn insert_test_set(&self, s: &NewTestSet<'_>) -> Result<TestSetRow, DbError> {
        let ws = self.settings()?.active_workspace_id;
        {
            let mut conn = self.conn();
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO test_set (id, schema_version, workspace_id, process_key, version, \
                 cutoff_at, window_weeks, case_count, cases_sha256, manifest, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    s.id,
                    SCHEMA_VERSION,
                    ws,
                    s.process_key,
                    s.version,
                    s.cutoff_at,
                    s.window_weeks,
                    s.cases.len() as i64,
                    s.cases_sha256,
                    s.manifest,
                    s.created_at
                ],
            )?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO test_case (test_set_id, ordinal, trace_id, line) \
                     VALUES (?1, ?2, ?3, ?4)",
                )?;
                for (i, (trace_id, line)) in s.cases.iter().enumerate() {
                    stmt.execute(params![s.id, i as i64, trace_id, line])?;
                }
            }
            tx.commit()?;
        }
        self.test_set(s.id)?.ok_or(DbError::NotFound("test set"))
    }

    /// The case lines of a set, in file order.
    pub fn test_case_lines(&self, test_set_id: &str) -> Result<Vec<String>, DbError> {
        let conn = self.conn();
        let mut stmt =
            conn.prepare("SELECT line FROM test_case WHERE test_set_id = ?1 ORDER BY ordinal")?;
        let rows = stmt.query_map([test_set_id], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn set_test_set_export_path(&self, id: &str, path: &str) -> Result<(), DbError> {
        self.conn().execute(
            "UPDATE test_set SET export_path = ?2 WHERE id = ?1",
            params![id, path],
        )?;
        Ok(())
    }
}

/// A fresh id and timestamp for a new set.
pub fn new_test_set_id() -> (String, String) {
    (new_id(), now_iso())
}
