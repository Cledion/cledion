//! Verdicts: the training platform's verdict files, stored as they came. Reading
//! and checking a file lives in `cledion-audit::verdict`; this module stores and lists them.

use cledion_schemas::SCHEMA_VERSION;
use rusqlite::{params, OptionalExtension as _};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::testsets::TestSetRow;
use crate::{new_id, now_iso, Db, DbError};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct VerdictRow {
    pub id: String,
    pub process_key: String,
    pub test_set_id: String,
    pub test_set_version: i64,
    /// now · close · not_yet
    pub decision: String,
    pub run_id: String,
    pub finished_at: String,
    pub file_sha256: String,
    /// The file as imported.
    pub body: String,
    pub imported_at: String,
}

pub struct NewVerdict<'a> {
    pub process_key: &'a str,
    pub test_set_id: &'a str,
    pub decision: &'a str,
    pub run_id: &'a str,
    pub finished_at: &'a str,
    pub file_sha256: &'a str,
    pub body: &'a str,
}

const SELECT: &str = "SELECT v.id, v.process_key, v.test_set_id, s.version, v.decision, v.run_id, \
    v.finished_at, v.file_sha256, v.body, v.imported_at \
    FROM verdict v JOIN test_set s ON s.id = v.test_set_id";

fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<VerdictRow> {
    Ok(VerdictRow {
        id: r.get(0)?,
        process_key: r.get(1)?,
        test_set_id: r.get(2)?,
        test_set_version: r.get(3)?,
        decision: r.get(4)?,
        run_id: r.get(5)?,
        finished_at: r.get(6)?,
        file_sha256: r.get(7)?,
        body: r.get(8)?,
        imported_at: r.get(9)?,
    })
}

impl Db {
    /// The frozen set of a process whose `cases.jsonl` has this hash, in the active workspace.
    pub fn test_set_by_sha(
        &self,
        process_key: &str,
        cases_sha256: &str,
    ) -> Result<Option<TestSetRow>, DbError> {
        let id: Option<String> = {
            let ws = self.settings()?.active_workspace_id;
            self.conn()
                .query_row(
                    "SELECT id FROM test_set WHERE workspace_id IS ?1 AND process_key = ?2 \
                     AND cases_sha256 = ?3 ORDER BY version DESC LIMIT 1",
                    params![ws, process_key, cases_sha256],
                    |r| r.get(0),
                )
                .optional()?
        };
        match id {
            Some(id) => self.test_set(&id),
            None => Ok(None),
        }
    }

    /// Stores a verdict. The same file imported again returns the stored row.
    pub fn insert_verdict(&self, v: &NewVerdict<'_>) -> Result<VerdictRow, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let existing: Option<String> = self
            .conn()
            .query_row(
                "SELECT id FROM verdict WHERE workspace_id IS ?1 AND file_sha256 = ?2",
                params![ws, v.file_sha256],
                |r| r.get(0),
            )
            .optional()?;
        let id = match existing {
            Some(id) => id,
            None => {
                let id = new_id();
                self.conn().execute(
                    "INSERT INTO verdict (id, schema_version, workspace_id, process_key, \
                     test_set_id, decision, run_id, finished_at, file_sha256, body, imported_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        id,
                        SCHEMA_VERSION,
                        ws,
                        v.process_key,
                        v.test_set_id,
                        v.decision,
                        v.run_id,
                        v.finished_at,
                        v.file_sha256,
                        v.body,
                        now_iso()
                    ],
                )?;
                id
            }
        };
        self.conn()
            .query_row(&format!("{SELECT} WHERE v.id = ?1"), [&id], read)
            .map_err(Into::into)
    }

    /// A process's verdicts in the active workspace, newest import first.
    pub fn verdicts(&self, process_key: &str) -> Result<Vec<VerdictRow>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "{SELECT} WHERE v.workspace_id IS ?1 AND v.process_key = ?2 \
             ORDER BY v.imported_at DESC, v.id DESC"
        ))?;
        let rows = stmt.query_map(params![ws, process_key], read)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The newest verdict of each process in the active workspace.
    pub fn current_verdicts(&self) -> Result<Vec<VerdictRow>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "{SELECT} WHERE v.workspace_id IS ?1 ORDER BY v.process_key, v.imported_at DESC, v.id DESC"
        ))?;
        let mut out: Vec<VerdictRow> = Vec::new();
        for row in stmt.query_map(params![ws], read)? {
            let row = row?;
            if out.last().is_none_or(|l| l.process_key != row.process_key) {
                out.push(row);
            }
        }
        Ok(out)
    }

    /// The newest frozen set of each process in the active workspace.
    pub fn newest_test_sets(&self) -> Result<Vec<TestSetRow>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let ids: Vec<String> = {
            let conn = self.conn();
            let mut stmt = conn.prepare(
                "SELECT id FROM test_set t WHERE workspace_id IS ?1 AND version = \
                 (SELECT max(version) FROM test_set u WHERE u.workspace_id IS t.workspace_id \
                  AND u.process_key = t.process_key) ORDER BY process_key",
            )?;
            let rows = stmt.query_map(params![ws], |r| r.get(0))?;
            rows.collect::<Result<_, _>>()?
        };
        let mut out = Vec::new();
        for id in ids {
            if let Some(s) = self.test_set(&id)? {
                out.push(s);
            }
        }
        Ok(out)
    }
}
