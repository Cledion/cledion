//! Datasets: one dataset per task, its split rule, the per-example split and exclusion
//! flags, frozen versions, and the evidence lookup the task inspector shows.

use cledion_schemas::SCHEMA_VERSION;
use rusqlite::{params, OptionalExtension as _};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::types::{DatasetRow, DatasetVersionRow, Evidence, Split, SplitRule};
use crate::{new_id, now_iso, Db, DbError};

/// What a step was read from, with the content the inspector shows. Redacted text only.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StepEvidence {
    pub segments: Vec<EvidenceSegment>,
    pub frames: Vec<EvidenceFrame>,
    pub documents: Vec<EvidenceDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSegment {
    pub id: String,
    pub session_id: String,
    /// Milliseconds from the start of the capture.
    pub started_ms: i64,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvidenceFrame {
    pub id: String,
    pub session_id: String,
    /// ISO-8601 UTC.
    pub captured_at: String,
    pub app_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvidenceDocument {
    pub id: String,
    pub session_id: String,
    pub title: Option<String>,
}

fn no_rows() -> DbError {
    DbError::Sqlite(rusqlite::Error::QueryReturnedNoRows)
}

fn read_dataset(r: &rusqlite::Row<'_>) -> rusqlite::Result<DatasetRow> {
    Ok(DatasetRow {
        id: r.get(0)?,
        task_id: r.get(1)?,
        name: r.get(2)?,
        split_rule: SplitRule::from_db(&r.get::<_, String>(3)?),
        created_at: r.get(4)?,
    })
}

fn read_version(r: &rusqlite::Row<'_>) -> rusqlite::Result<(DatasetVersionRow, String)> {
    let ids: String = r.get(3)?;
    Ok((
        DatasetVersionRow {
            id: r.get(0)?,
            dataset_id: r.get(1)?,
            version: r.get(2)?,
            example_ids: Vec::new(),
            manifest: r.get(4)?,
            export_path: r.get(5)?,
            created_at: r.get(6)?,
        },
        ids,
    ))
}

const VERSION_COLUMNS: &str =
    "id, dataset_id, version, example_ids, manifest, export_path, created_at";

impl Db {
    /// The task's dataset, created on first use (named after the task).
    pub fn dataset_for_task(&self, task_id: &str) -> Result<DatasetRow, DbError> {
        let conn = self.conn();
        let found = conn
            .query_row(
                "SELECT id, task_id, name, split_rule, created_at FROM dataset WHERE task_id = ?1",
                [task_id],
                read_dataset,
            )
            .optional()?;
        if let Some(d) = found {
            return Ok(d);
        }
        let title: String = conn
            .query_row("SELECT title FROM task WHERE id = ?1", [task_id], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or_else(no_rows)?;
        let row = DatasetRow {
            id: new_id(),
            task_id: task_id.to_string(),
            name: title,
            split_rule: SplitRule::default(),
            created_at: now_iso(),
        };
        conn.execute(
            "INSERT INTO dataset (id, schema_version, task_id, name, created_at, split_rule) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.id,
                SCHEMA_VERSION,
                row.task_id,
                row.name,
                row.created_at,
                row.split_rule.as_db()
            ],
        )?;
        Ok(row)
    }

    pub fn set_split_rule(&self, task_id: &str, rule: SplitRule) -> Result<DatasetRow, DbError> {
        let d = self.dataset_for_task(task_id)?;
        self.conn().execute(
            "UPDATE dataset SET split_rule = ?1 WHERE id = ?2",
            params![rule.as_db(), d.id],
        )?;
        Ok(DatasetRow {
            split_rule: rule,
            ..d
        })
    }

    /// Pins an example to a split, or (`None`) lets the dataset's rule decide again.
    pub fn set_example_split(&self, id: &str, split: Option<Split>) -> Result<(), DbError> {
        let changed = self.conn().execute(
            "UPDATE example SET split = ?1 WHERE id = ?2",
            params![split.map(Split::as_db), id],
        )?;
        if changed == 0 {
            return Err(no_rows());
        }
        Ok(())
    }

    pub fn set_example_excluded(&self, id: &str, excluded: bool) -> Result<(), DbError> {
        let changed = self.conn().execute(
            "UPDATE example SET excluded = ?1 WHERE id = ?2",
            params![excluded as i64, id],
        )?;
        if changed == 0 {
            return Err(no_rows());
        }
        Ok(())
    }

    /// Freezes a new version: the next number, the example ids and the manifest text.
    pub fn insert_dataset_version(
        &self,
        dataset_id: &str,
        example_ids: &[String],
        manifest_for: impl FnOnce(u32, &str, &str) -> Result<String, DbError>,
    ) -> Result<DatasetVersionRow, DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let version: u32 = tx.query_row(
            "SELECT coalesce(max(version), 0) + 1 FROM dataset_version WHERE dataset_id = ?1",
            [dataset_id],
            |r| r.get(0),
        )?;
        let id = new_id();
        let created_at = now_iso();
        let manifest = manifest_for(version, &id, &created_at)?;
        tx.execute(
            "INSERT INTO dataset_version (id, schema_version, dataset_id, version, example_ids, \
             manifest, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                SCHEMA_VERSION,
                dataset_id,
                version,
                serde_json::to_string(example_ids)?,
                manifest,
                created_at
            ],
        )?;
        tx.commit()?;
        Ok(DatasetVersionRow {
            id,
            dataset_id: dataset_id.to_string(),
            version,
            example_ids: example_ids.to_vec(),
            manifest,
            export_path: None,
            created_at,
        })
    }

    /// Versions of a dataset, newest first.
    pub fn dataset_versions(&self, dataset_id: &str) -> Result<Vec<DatasetVersionRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {VERSION_COLUMNS} FROM dataset_version WHERE dataset_id = ?1 \
             ORDER BY version DESC"
        ))?;
        let rows = stmt.query_map([dataset_id], read_version)?;
        let mut out = Vec::new();
        for row in rows {
            let (mut v, ids) = row?;
            v.example_ids = serde_json::from_str(&ids)?;
            out.push(v);
        }
        Ok(out)
    }

    pub fn dataset_version(&self, id: &str) -> Result<Option<DatasetVersionRow>, DbError> {
        let conn = self.conn();
        let found = conn
            .query_row(
                &format!("SELECT {VERSION_COLUMNS} FROM dataset_version WHERE id = ?1"),
                [id],
                read_version,
            )
            .optional()?;
        match found {
            Some((mut v, ids)) => {
                v.example_ids = serde_json::from_str(&ids)?;
                Ok(Some(v))
            }
            None => Ok(None),
        }
    }

    pub fn set_export_path(&self, version_id: &str, path: &str) -> Result<(), DbError> {
        self.conn().execute(
            "UPDATE dataset_version SET export_path = ?1 WHERE id = ?2",
            params![path, version_id],
        )?;
        Ok(())
    }

    /// The task a dataset version belongs to.
    pub fn task_of_version(&self, version_id: &str) -> Result<Option<String>, DbError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT d.task_id FROM dataset_version v JOIN dataset d ON d.id = v.dataset_id \
                 WHERE v.id = ?1",
                [version_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The narration lines, keyframes and documents behind a step, in capture order. Ids that
    /// no longer exist (a deleted capture) are skipped.
    pub fn step_evidence(&self, evidence: &Evidence) -> Result<StepEvidence, DbError> {
        let conn = self.conn();
        let mut out = StepEvidence::default();
        for id in &evidence.segment_ids {
            if let Some(s) = conn
                .query_row(
                    "SELECT id, session_id, started_ms, text FROM transcript_segment \
                     WHERE id = ?1",
                    [id],
                    |r| {
                        Ok(EvidenceSegment {
                            id: r.get(0)?,
                            session_id: r.get(1)?,
                            started_ms: r.get(2)?,
                            text: r.get(3)?,
                        })
                    },
                )
                .optional()?
            {
                out.segments.push(s);
            }
        }
        for id in &evidence.frame_ids {
            if let Some(f) = conn
                .query_row(
                    "SELECT id, session_id, captured_at, app_name FROM frame WHERE id = ?1",
                    [id],
                    |r| {
                        Ok(EvidenceFrame {
                            id: r.get(0)?,
                            session_id: r.get(1)?,
                            captured_at: r.get(2)?,
                            app_name: r.get(3)?,
                        })
                    },
                )
                .optional()?
            {
                out.frames.push(f);
            }
        }
        for id in &evidence.document_ids {
            if let Some(d) = conn
                .query_row(
                    "SELECT id, session_id, title FROM document WHERE id = ?1",
                    [id],
                    |r| {
                        Ok(EvidenceDocument {
                            id: r.get(0)?,
                            session_id: r.get(1)?,
                            title: r.get(2)?,
                        })
                    },
                )
                .optional()?
            {
                out.documents.push(d);
            }
        }
        out.segments
            .sort_by(|a, b| (&a.session_id, a.started_ms).cmp(&(&b.session_id, b.started_ms)));
        out.frames.sort_by(|a, b| a.captured_at.cmp(&b.captured_at));
        Ok(out)
    }

    /// One step by id.
    pub fn step(&self, id: &str) -> Result<Option<crate::types::StepRow>, DbError> {
        let conn = self.conn();
        let task_id: Option<String> = conn
            .query_row("SELECT task_id FROM step WHERE id = ?1", [id], |r| r.get(0))
            .optional()?;
        drop(conn);
        let Some(task_id) = task_id else {
            return Ok(None);
        };
        Ok(self
            .task_detail(&task_id)?
            .and_then(|d| d.steps.into_iter().find(|s| s.id == id)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ExampleRow, SplitRule};

    const KEY: &str = "0f0e0d0c0b0a09080706050403020100ffeeddccbbaa99887766554433221100";

    fn example(task_id: &str, n: u32) -> ExampleRow {
        ExampleRow {
            id: format!("ex_{n}"),
            task_id: task_id.into(),
            session_id: None,
            step_id: None,
            input: format!("in {n}"),
            expected_output: format!("out {n}"),
            origin: "manual".into(),
            reviewed: true,
            split: None,
            excluded: false,
            sha256: format!("sha{n}"),
            created_at: now_iso(),
        }
    }

    #[test]
    fn one_dataset_per_task_with_rule_flags_and_versions() {
        let db = Db::open_in_memory(KEY).unwrap();
        let task = db.create_task("Invoice intake", None).unwrap();
        db.insert_examples((0..3).map(|n| example(&task, n)).collect())
            .unwrap();

        let d = db.dataset_for_task(&task).unwrap();
        assert_eq!(d.name, "Invoice intake");
        assert_eq!(d.split_rule, SplitRule::P80);
        assert_eq!(db.dataset_for_task(&task).unwrap().id, d.id, "created once");
        assert_eq!(
            db.set_split_rule(&task, SplitRule::Manual)
                .unwrap()
                .split_rule,
            SplitRule::Manual
        );

        db.set_example_split("ex_1", Some(Split::HeldOut)).unwrap();
        db.set_example_excluded("ex_2", true).unwrap();
        let ex = db.examples_of(&task).unwrap();
        assert_eq!(ex[1].split, Some(Split::HeldOut));
        assert!(ex[2].excluded);
        db.set_example_split("ex_1", None).unwrap();
        assert_eq!(db.examples_of(&task).unwrap()[1].split, None);
        assert!(db.set_example_excluded("nope", true).is_err());

        let ids = vec!["ex_0".to_string(), "ex_1".to_string()];
        let v1 = db
            .insert_dataset_version(&d.id, &ids, |n, _, _| Ok(format!("{{\"v\":{n}}}")))
            .unwrap();
        let v2 = db
            .insert_dataset_version(&d.id, &ids, |n, _, _| Ok(format!("{{\"v\":{n}}}")))
            .unwrap();
        assert_eq!((v1.version, v2.version), (1, 2));
        db.set_export_path(&v1.id, "/tmp/invoice-intake-v1")
            .unwrap();
        let all = db.dataset_versions(&d.id).unwrap();
        assert_eq!(all.iter().map(|v| v.version).collect::<Vec<_>>(), [2, 1]);
        assert_eq!(all[1].example_ids, ids);
        assert_eq!(
            all[1].export_path.as_deref(),
            Some("/tmp/invoice-intake-v1")
        );
        assert_eq!(
            db.task_of_version(&v2.id).unwrap().as_deref(),
            Some(task.as_str())
        );
    }

    #[test]
    fn evidence_skips_ids_that_are_gone() {
        let db = Db::open_in_memory(KEY).unwrap();
        let ev = db
            .step_evidence(&Evidence {
                frame_ids: vec!["gone".into()],
                segment_ids: vec!["gone".into()],
                document_ids: vec![],
            })
            .unwrap();
        assert_eq!(ev, StepEvidence::default());
    }
}
