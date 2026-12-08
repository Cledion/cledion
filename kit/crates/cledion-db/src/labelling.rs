//! Labelling: stores the predictions a set was labelled from, the blind list of
//! cases, and people's answers. Building the list and writing the labels files lives in
//! `cledion-audit::labels`; this module stores and lists.

use cledion_schemas::SCHEMA_VERSION;
use rusqlite::{params, OptionalExtension as _};
use serde::{Deserialize, Serialize};

use crate::{new_id, now_iso, Db, DbError};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LabellingRow {
    pub id: String,
    pub process_key: String,
    pub test_set_id: String,
    pub predictions_sha256: String,
    /// The predictions' members labelling needs, as JSON.
    pub predictions: String,
    /// The list, as JSON.
    pub queue: String,
    pub first_role: Option<String>,
    pub second_role: Option<String>,
    pub imported_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LabelRow {
    pub case_id: String,
    /// first · second
    pub pass: String,
    /// The answer, as JSON.
    pub answer: String,
    pub neither: bool,
    pub created_at: String,
}

pub struct NewLabelling<'a> {
    pub process_key: &'a str,
    pub test_set_id: &'a str,
    pub predictions_sha256: &'a str,
    pub predictions: &'a str,
    pub queue: &'a str,
}

const SELECT: &str =
    "SELECT id, process_key, test_set_id, predictions_sha256, predictions, queue, \
    first_role, second_role, imported_at FROM labelling";

fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<LabellingRow> {
    Ok(LabellingRow {
        id: r.get(0)?,
        process_key: r.get(1)?,
        test_set_id: r.get(2)?,
        predictions_sha256: r.get(3)?,
        predictions: r.get(4)?,
        queue: r.get(5)?,
        first_role: r.get(6)?,
        second_role: r.get(7)?,
        imported_at: r.get(8)?,
    })
}

impl Db {
    /// Stores a predictions file's list. The same file imported again returns the stored row and
    /// keeps its answers.
    pub fn insert_labelling(&self, l: &NewLabelling<'_>) -> Result<LabellingRow, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let existing: Option<String> = self
            .conn()
            .query_row(
                "SELECT id FROM labelling WHERE workspace_id IS ?1 AND predictions_sha256 = ?2",
                params![ws, l.predictions_sha256],
                |r| r.get(0),
            )
            .optional()?;
        let id = match existing {
            Some(id) => id,
            None => {
                let id = new_id();
                self.conn().execute(
                    "INSERT INTO labelling (id, schema_version, workspace_id, process_key, \
                     test_set_id, predictions_sha256, predictions, queue, imported_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        id,
                        SCHEMA_VERSION,
                        ws,
                        l.process_key,
                        l.test_set_id,
                        l.predictions_sha256,
                        l.predictions,
                        l.queue,
                        now_iso()
                    ],
                )?;
                id
            }
        };
        self.labelling(&id)?.ok_or(DbError::NotFound("labelling"))
    }

    pub fn labelling(&self, id: &str) -> Result<Option<LabellingRow>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        Ok(self
            .conn()
            .query_row(
                &format!("{SELECT} WHERE id = ?1 AND workspace_id IS ?2"),
                params![id, ws],
                read,
            )
            .optional()?)
    }

    /// A process's labelling lists in the active workspace, newest import first.
    pub fn labellings(&self, process_key: &str) -> Result<Vec<LabellingRow>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "{SELECT} WHERE workspace_id IS ?1 AND process_key = ?2 \
             ORDER BY imported_at DESC, id DESC"
        ))?;
        let rows = stmt.query_map(params![ws, process_key], read)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The SHA-256 of every predictions file imported in the active workspace, each once. Reads
    /// that column alone: no list, prediction or case.
    pub fn predictions_sha256s(&self) -> Result<Vec<String>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT DISTINCT predictions_sha256 FROM labelling WHERE workspace_id IS ?1 \
             ORDER BY predictions_sha256",
        )?;
        let rows = stmt.query_map(params![ws], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// In the active workspace: the imported lists that hold a case, and the people's answers
    /// stored. Counted in SQL, so no list, answer or case leaves the store.
    pub fn held_lists_and_answers(&self) -> Result<(u64, u64), DbError> {
        let ws = self.settings()?.active_workspace_id;
        let (lists, answers): (i64, i64) = self.conn().query_row(
            "SELECT \
             (SELECT count(*) FROM labelling WHERE workspace_id IS ?1 \
              AND json_array_length(queue) > 0), \
             (SELECT count(*) FROM label l JOIN labelling g ON g.id = l.labelling_id \
              WHERE g.workspace_id IS ?1)",
            params![ws],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let count = |n: i64| u64::try_from(n).unwrap_or(0);
        Ok((count(lists), count(answers)))
    }

    /// Sets the two people's roles. A role is a job, never a name.
    pub fn set_labelling_roles(
        &self,
        id: &str,
        first_role: Option<&str>,
        second_role: Option<&str>,
    ) -> Result<(), DbError> {
        self.labelling(id)?.ok_or(DbError::NotFound("labelling"))?;
        self.conn().execute(
            "UPDATE labelling SET first_role = ?2, second_role = ?3 WHERE id = ?1",
            params![id, first_role, second_role],
        )?;
        Ok(())
    }

    /// Records or replaces one person's answer to one case.
    pub fn put_label(
        &self,
        labelling_id: &str,
        case_id: &str,
        pass: &str,
        answer: &str,
        neither: bool,
    ) -> Result<(), DbError> {
        self.labelling(labelling_id)?
            .ok_or(DbError::NotFound("labelling"))?;
        self.conn().execute(
            "INSERT INTO label (labelling_id, case_id, pass, answer, neither, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (labelling_id, case_id, pass) DO UPDATE SET \
             answer = excluded.answer, neither = excluded.neither, created_at = excluded.created_at",
            params![labelling_id, case_id, pass, answer, neither, now_iso()],
        )?;
        Ok(())
    }

    pub fn clear_label(
        &self,
        labelling_id: &str,
        case_id: &str,
        pass: &str,
    ) -> Result<(), DbError> {
        self.labelling(labelling_id)?
            .ok_or(DbError::NotFound("labelling"))?;
        self.conn().execute(
            "DELETE FROM label WHERE labelling_id = ?1 AND case_id = ?2 AND pass = ?3",
            params![labelling_id, case_id, pass],
        )?;
        Ok(())
    }

    pub fn labels(&self, labelling_id: &str) -> Result<Vec<LabelRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT case_id, pass, answer, neither, created_at FROM label \
             WHERE labelling_id = ?1 ORDER BY case_id, pass",
        )?;
        let rows = stmt.query_map([labelling_id], |r| {
            Ok(LabelRow {
                case_id: r.get(0)?,
                pass: r.get(1)?,
                answer: r.get(2)?,
                neither: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use crate::Db;

    #[test]
    fn a_list_keeps_its_answers_when_imported_again() {
        let db = Db::open_in_memory(&"ab".repeat(32)).unwrap();
        let set = db
            .insert_test_set(&crate::NewTestSet {
                id: "ts1",
                process_key: "prompt:po-matching",
                version: 1,
                cutoff_at: "2026-11-17T00:00:00Z",
                window_weeks: 2,
                cases_sha256: "ff",
                manifest: "{}\n",
                created_at: "2026-11-30T12:00:00Z",
                cases: vec![],
            })
            .unwrap()
            .id;
        let new = super::NewLabelling {
            process_key: "prompt:po-matching",
            test_set_id: &set,
            predictions_sha256: &"cd".repeat(32),
            predictions: "{}",
            queue: "[]",
        };
        let a = db.insert_labelling(&new).unwrap();
        db.set_labelling_roles(&a.id, Some("accounts payable"), Some("controlling"))
            .unwrap();
        db.put_label(&a.id, "c1", "first", r#"{"po":null}"#, false)
            .unwrap();
        db.put_label(&a.id, "c1", "first", r#"{"po":"PO-1"}"#, true)
            .unwrap();
        db.put_label(&a.id, "c1", "second", r#"{"po":"PO-1"}"#, false)
            .unwrap();
        let b = db.insert_labelling(&new).unwrap();
        assert_eq!(a.id, b.id);
        assert_eq!(b.first_role.as_deref(), Some("accounts payable"));
        let labels = db.labels(&a.id).unwrap();
        assert_eq!(labels.len(), 2);
        assert!(labels[0].neither && labels[0].answer.contains("PO-1"));
        db.clear_label(&a.id, "c1", "second").unwrap();
        assert_eq!(db.labels(&a.id).unwrap().len(), 1);
        assert_eq!(db.labellings("prompt:po-matching").unwrap().len(), 1);
    }
}
