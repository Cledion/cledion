//! Rows the structuring pipeline and the task editor write: tasks, steps, process maps,
//! examples and jobs. Task counts are derived from the child tables by
//! [`Db::refresh_task_counts`], so `tasks()` and `workspace_summary()` keep showing records.

use std::collections::HashMap;

use cledion_schemas::{CaptureSummary, ModelFit, SCHEMA_VERSION};
use rusqlite::{params, Connection, OptionalExtension as _, Row};

use crate::types::{
    DbText as _, EdgeKind, Evidence, ExampleRow, JobRow, NodeKind, ProcessEdgeRow, ProcessNodeRow,
    StepRow, TaskDetail, TaskPatch,
};
use crate::{collect, new_id, now_iso, read_capture, read_task, text_enum, Db, DbError};

const STEP_COLUMNS: &str = "id, task_id, ordinal, title, instruction, app_name, is_decision, \
    evidence_ids, inputs, outputs, open_questions";

const EXAMPLE_COLUMNS: &str = "id, task_id, session_id, step_id, input, expected_output, origin, \
    reviewed, sha256, created_at, split, excluded";

const JOB_COLUMNS: &str = "id, kind, status, target_id, payload, attempts, error_code, \
    created_at, updated_at";

const JOB_STATUSES: [&str; 5] = ["queued", "running", "done", "failed", "cancelled"];

fn no_rows() -> DbError {
    DbError::Sqlite(rusqlite::Error::QueryReturnedNoRows)
}

impl Db {
    // ---- tasks ----------------------------------------------------------------------------

    /// A new draft task with no steps; returns its id.
    pub fn create_task(&self, title: &str, workspace_id: Option<&str>) -> Result<String, DbError> {
        let conn = self.conn();
        let id = new_id();
        let now = now_iso();
        conn.execute(
            "INSERT INTO task (id, schema_version, workspace_id, title, status, created_at, \
             updated_at) VALUES (?1, ?2, ?3, ?4, 'draft', ?5, ?5)",
            params![id, SCHEMA_VERSION, workspace_id, title, now],
        )?;
        Ok(id)
    }

    /// The task with its steps, latest process map, linked sessions and examples.
    pub fn task_detail(&self, id: &str) -> Result<Option<TaskDetail>, DbError> {
        let conn = self.conn();
        let Some(mut task) = conn
            .query_row(
                "SELECT schema_version, id, title, status, step_count, decision_count, \
                 capture_count, example_count FROM task WHERE id = ?1",
                [id],
                read_task,
            )
            .optional()?
            .transpose()?
        else {
            return Ok(None);
        };
        task.best_fit = best_fit(&conn, id)?;
        let (summary, provider, model): (Option<String>, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT summary, provider, model FROM task WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
        let steps = steps_of(&conn, id)?;
        let map_id: Option<String> = conn
            .query_row(
                "SELECT id FROM process_map WHERE task_id = ?1 \
                 ORDER BY version DESC, created_at DESC LIMIT 1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        let (nodes, edges) = match map_id {
            Some(map_id) => {
                let mut stmt = conn.prepare(
                    "SELECT id, kind, step_id, label, ordinal, x, y FROM process_node \
                     WHERE map_id = ?1 ORDER BY ordinal, rowid",
                )?;
                let nodes = collect(stmt.query_map([&map_id], read_node)?)?;
                let mut stmt = conn.prepare(
                    "SELECT id, from_node_id, to_node_id, condition, kind FROM process_edge \
                     WHERE map_id = ?1 ORDER BY rowid",
                )?;
                let edges = stmt
                    .query_map([&map_id], |r| {
                        Ok(ProcessEdgeRow {
                            id: r.get(0)?,
                            from_node_id: r.get(1)?,
                            to_node_id: r.get(2)?,
                            condition: r.get(3)?,
                            kind: EdgeKind::from_db(&r.get::<_, String>(4)?),
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                (nodes, edges)
            }
            None => (Vec::new(), Vec::new()),
        };
        let sessions: Vec<CaptureSummary> = {
            let mut stmt = conn.prepare(
                "SELECT schema_version, id, task_title, started_at, duration_seconds, \
                 step_count, apps, redaction_status, redaction_count FROM capture_session \
                 WHERE task_id = ?1 AND status != 'discarded' ORDER BY started_at DESC, id DESC",
            )?;
            let rows = stmt.query_map([id], read_capture)?;
            collect(rows)?
        };
        let examples = examples_of(&conn, id)?;
        Ok(Some(TaskDetail {
            task,
            summary,
            provider,
            model,
            steps,
            nodes,
            edges,
            sessions,
            examples,
        }))
    }

    /// Applies a partial update; the task must exist.
    pub fn update_task(&self, id: &str, patch: TaskPatch) -> Result<(), DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let now = now_iso();
        let changed = tx.execute(
            "UPDATE task SET updated_at = ?1, schema_version = ?2 WHERE id = ?3",
            params![now, SCHEMA_VERSION, id],
        )?;
        if changed == 0 {
            return Err(no_rows());
        }
        if let Some(title) = patch.title {
            tx.execute(
                "UPDATE task SET title = ?1 WHERE id = ?2",
                params![title, id],
            )?;
        }
        if let Some(summary) = patch.summary {
            tx.execute(
                "UPDATE task SET summary = ?1 WHERE id = ?2",
                params![summary, id],
            )?;
        }
        if let Some(status) = patch.status {
            tx.execute(
                "UPDATE task SET status = ?1 WHERE id = ?2",
                params![status.as_db(), id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Which provider, model and prompt set structured the task.
    pub fn set_task_provenance(
        &self,
        id: &str,
        provider: &str,
        model: &str,
        prompt_sha: &str,
    ) -> Result<(), DbError> {
        let conn = self.conn();
        let changed = conn.execute(
            "UPDATE task SET provider = ?1, model = ?2, prompt_sha = ?3, updated_at = ?4 \
             WHERE id = ?5",
            params![provider, model, prompt_sha, now_iso(), id],
        )?;
        if changed == 0 {
            return Err(no_rows());
        }
        Ok(())
    }

    /// Recomputes step, decision, capture and example counts from the child tables.
    pub fn refresh_task_counts(&self, task_id: &str) -> Result<(), DbError> {
        let conn = self.conn();
        refresh_counts(&conn, task_id)
    }

    // ---- steps ----------------------------------------------------------------------------

    /// Replaces every step of the task with `steps`, numbered in the order given (their
    /// `task_id` is set to `task_id`). Process nodes and examples pointing at removed steps
    /// keep their rows with `step_id` cleared.
    pub fn replace_steps(&self, task_id: &str, steps: Vec<StepRow>) -> Result<(), DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        ensure_task(&tx, task_id)?;
        tx.execute("DELETE FROM step WHERE task_id = ?1", [task_id])?;
        for (i, mut step) in steps.into_iter().enumerate() {
            step.task_id = task_id.to_string();
            step.ordinal = i as u32;
            insert_step(&tx, &step, false)?;
        }
        refresh_counts(&tx, task_id)?;
        tx.commit()?;
        Ok(())
    }

    /// Inserts the step or updates the one with its id.
    pub fn upsert_step(&self, step: StepRow) -> Result<(), DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        ensure_task(&tx, &step.task_id)?;
        let previous: Option<String> = tx
            .query_row("SELECT task_id FROM step WHERE id = ?1", [&step.id], |r| {
                r.get(0)
            })
            .optional()?;
        insert_step(&tx, &step, true)?;
        refresh_counts(&tx, &step.task_id)?;
        if let Some(prev) = previous.filter(|p| *p != step.task_id) {
            refresh_counts(&tx, &prev)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Removes the step; false when there was none.
    pub fn delete_step(&self, id: &str) -> Result<bool, DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let Some(task_id): Option<String> = tx
            .query_row("SELECT task_id FROM step WHERE id = ?1", [id], |r| r.get(0))
            .optional()?
        else {
            return Ok(false);
        };
        tx.execute("DELETE FROM step WHERE id = ?1", [id])?;
        renumber(&tx, &task_id)?;
        refresh_counts(&tx, &task_id)?;
        tx.commit()?;
        Ok(true)
    }

    /// Puts the task's steps in the order of `ids`, which must name each of them once.
    pub fn reorder_steps(&self, task_id: &str, ids: &[String]) -> Result<(), DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let current: Vec<String> = {
            let mut stmt = tx.prepare("SELECT id FROM step WHERE task_id = ?1")?;
            let rows = stmt.query_map([task_id], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<_, _>>()?
        };
        let mut wanted = ids.to_vec();
        wanted.sort_unstable();
        wanted.dedup();
        let mut have = current.clone();
        have.sort_unstable();
        if wanted.len() != ids.len() || wanted != have {
            return Err(DbError::Sqlite(rusqlite::Error::InvalidParameterCount(
                ids.len(),
                current.len(),
            )));
        }
        for (i, id) in ids.iter().enumerate() {
            tx.execute(
                "UPDATE step SET ordinal = ?1 WHERE id = ?2",
                params![i as i64, id],
            )?;
        }
        touch(&tx, task_id)?;
        tx.commit()?;
        Ok(())
    }

    // ---- process maps ---------------------------------------------------------------------

    /// Stores a new version of the task's process map and returns its version number. Nodes
    /// and edges get fresh ids (edges are re-pointed), so a map read from `task_detail` can be
    /// edited and saved back as is.
    pub fn save_process_map(
        &self,
        task_id: &str,
        nodes: Vec<ProcessNodeRow>,
        edges: Vec<ProcessEdgeRow>,
    ) -> Result<u32, DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        ensure_task(&tx, task_id)?;
        let version: i64 = tx.query_row(
            "SELECT coalesce(max(version), 0) + 1 FROM process_map WHERE task_id = ?1",
            [task_id],
            |r| r.get(0),
        )?;
        let map_id = new_id();
        let now = now_iso();
        tx.execute(
            "INSERT INTO process_map (id, schema_version, task_id, version, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![map_id, SCHEMA_VERSION, task_id, version, now],
        )?;
        let mut ids: HashMap<String, String> = HashMap::new();
        for node in &nodes {
            let id = new_id();
            if ids.insert(node.id.clone(), id.clone()).is_some() {
                return Err(DbError::Corrupt("process map: duplicate node id".into()));
            }
            tx.execute(
                "INSERT INTO process_node (id, schema_version, map_id, kind, step_id, label, \
                 ordinal, x, y) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    id,
                    SCHEMA_VERSION,
                    map_id,
                    node.kind.as_db(),
                    node.step_id,
                    node.label,
                    node.ordinal,
                    node.x,
                    node.y,
                ],
            )?;
        }
        for edge in &edges {
            let (Some(from), Some(to)) = (ids.get(&edge.from_node_id), ids.get(&edge.to_node_id))
            else {
                return Err(DbError::Corrupt(
                    "process map: edge to an unknown node".into(),
                ));
            };
            tx.execute(
                "INSERT INTO process_edge (id, schema_version, map_id, from_node_id, \
                 to_node_id, condition, kind) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    new_id(),
                    SCHEMA_VERSION,
                    map_id,
                    from,
                    to,
                    edge.condition,
                    edge.kind.as_db()
                ],
            )?;
        }
        touch(&tx, task_id)?;
        tx.commit()?;
        Ok(version.max(0) as u32)
    }

    // ---- examples -------------------------------------------------------------------------

    /// Inserts examples; one whose task already holds an example with the same `sha256` is
    /// skipped. Returns how many were inserted.
    pub fn insert_examples(&self, examples: Vec<ExampleRow>) -> Result<u32, DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let mut inserted = 0u32;
        let mut tasks: Vec<String> = Vec::new();
        for e in &examples {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM example WHERE task_id = ?1 AND sha256 = ?2",
                    params![e.task_id, e.sha256],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_some() {
                continue;
            }
            tx.execute(
                "INSERT INTO example (id, schema_version, task_id, session_id, step_id, input, \
                 expected_output, origin, reviewed, sha256, created_at, split, excluded) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    e.id,
                    SCHEMA_VERSION,
                    e.task_id,
                    e.session_id,
                    e.step_id,
                    e.input,
                    e.expected_output,
                    e.origin,
                    e.reviewed as i64,
                    e.sha256,
                    e.created_at,
                    e.split.map(|x| x.as_db()),
                    e.excluded as i64,
                ],
            )?;
            inserted += 1;
            if !tasks.contains(&e.task_id) {
                tasks.push(e.task_id.clone());
            }
        }
        for task_id in &tasks {
            refresh_counts(&tx, task_id)?;
        }
        tx.commit()?;
        Ok(inserted)
    }

    pub fn examples_of(&self, task_id: &str) -> Result<Vec<ExampleRow>, DbError> {
        let conn = self.conn();
        examples_of(&conn, task_id)
    }

    pub fn set_example_reviewed(&self, id: &str, reviewed: bool) -> Result<(), DbError> {
        let conn = self.conn();
        let changed = conn.execute(
            "UPDATE example SET reviewed = ?1 WHERE id = ?2",
            params![reviewed as i64, id],
        )?;
        if changed == 0 {
            return Err(no_rows());
        }
        Ok(())
    }

    // ---- sessions -------------------------------------------------------------------------

    /// Links a capture session to a task and refreshes the counts of both the task and the
    /// task it was linked to before.
    pub fn link_session_to_task(&self, session_id: &str, task_id: &str) -> Result<(), DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        ensure_task(&tx, task_id)?;
        let Some(previous): Option<Option<String>> = tx
            .query_row(
                "SELECT task_id FROM capture_session WHERE id = ?1",
                [session_id],
                |r| r.get(0),
            )
            .optional()?
        else {
            return Err(no_rows());
        };
        tx.execute(
            "UPDATE capture_session SET task_id = ?1, updated_at = ?2 WHERE id = ?3",
            params![task_id, now_iso(), session_id],
        )?;
        refresh_counts(&tx, task_id)?;
        if let Some(prev) = previous.filter(|p| p != task_id) {
            refresh_counts(&tx, &prev)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The number of steps structured out of a session (shown on the captures list).
    pub fn set_session_step_count(&self, session_id: &str, step_count: u32) -> Result<(), DbError> {
        let conn = self.conn();
        let changed = conn.execute(
            "UPDATE capture_session SET step_count = ?1, updated_at = ?2 WHERE id = ?3",
            params![step_count, now_iso(), session_id],
        )?;
        if changed == 0 {
            return Err(no_rows());
        }
        Ok(())
    }

    // ---- jobs -----------------------------------------------------------------------------

    pub fn insert_job(&self, job: JobRow) -> Result<(), DbError> {
        if !JOB_STATUSES.contains(&job.status.as_str()) {
            return Err(DbError::Corrupt(format!("job.status = {:?}", job.status)));
        }
        let conn = self.conn();
        conn.execute(
            "INSERT INTO job (id, schema_version, kind, status, target_id, payload, attempts, \
             error_code, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                job.id,
                SCHEMA_VERSION,
                job.kind,
                job.status,
                job.target_id,
                serde_json::to_string(&job.payload)?,
                job.attempts,
                job.error_code,
                job.created_at,
                job.updated_at,
            ],
        )?;
        Ok(())
    }

    /// Sets status, error code and payload. Moving to `running` counts an attempt and stamps
    /// `started_at`; `done`, `failed` and `cancelled` stamp `finished_at`.
    pub fn update_job(
        &self,
        id: &str,
        status: &str,
        error_code: Option<&str>,
        payload: &serde_json::Value,
    ) -> Result<(), DbError> {
        if !JOB_STATUSES.contains(&status) {
            return Err(DbError::Corrupt(format!("job.status = {status:?}")));
        }
        let conn = self.conn();
        let now = now_iso();
        let running = status == "running";
        let finished = matches!(status, "done" | "failed" | "cancelled");
        let changed = conn.execute(
            "UPDATE job SET \
               attempts = attempts + CASE WHEN ?1 = 'running' AND status != 'running' THEN 1 ELSE 0 END, \
               status = ?1, error_code = ?2, payload = ?3, updated_at = ?4, \
               started_at = CASE WHEN ?5 THEN coalesce(started_at, ?4) ELSE started_at END, \
               finished_at = CASE WHEN ?6 THEN ?4 ELSE NULL END \
             WHERE id = ?7",
            params![
                status,
                error_code,
                serde_json::to_string(payload)?,
                now,
                running,
                finished,
                id,
            ],
        )?;
        if changed == 0 {
            return Err(no_rows());
        }
        Ok(())
    }

    pub fn job(&self, id: &str) -> Result<Option<JobRow>, DbError> {
        let conn = self.conn();
        conn.query_row(
            &format!("SELECT {JOB_COLUMNS} FROM job WHERE id = ?1"),
            [id],
            read_job,
        )
        .optional()?
        .transpose()
    }

    /// Jobs about one target (a session, a task), newest first.
    pub fn jobs_for_target(&self, target_id: &str) -> Result<Vec<JobRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {JOB_COLUMNS} FROM job WHERE target_id = ?1 \
             ORDER BY created_at DESC, rowid DESC"
        ))?;
        let rows = stmt.query_map([target_id], read_job)?;
        collect(rows)
    }
}

// ---- helpers ----------------------------------------------------------------------------------

fn ensure_task(conn: &Connection, task_id: &str) -> Result<(), DbError> {
    let exists: Option<i64> = conn
        .query_row("SELECT 1 FROM task WHERE id = ?1", [task_id], |r| r.get(0))
        .optional()?;
    exists.map(|_| ()).ok_or_else(no_rows)
}

fn touch(conn: &Connection, task_id: &str) -> Result<(), DbError> {
    conn.execute(
        "UPDATE task SET updated_at = ?1 WHERE id = ?2",
        params![now_iso(), task_id],
    )?;
    Ok(())
}

fn refresh_counts(conn: &Connection, task_id: &str) -> Result<(), DbError> {
    let count = |sql: &str| -> Result<i64, DbError> {
        Ok(conn.query_row(sql, [task_id], |r| r.get::<_, i64>(0))?)
    };
    let steps = count("SELECT count(*) FROM step WHERE task_id = ?1")?;
    let decisions = count("SELECT count(*) FROM step WHERE task_id = ?1 AND is_decision = 1")?;
    let captures =
        count("SELECT count(*) FROM capture_session WHERE task_id = ?1 AND status != 'discarded'")?;
    let examples = count("SELECT count(*) FROM example WHERE task_id = ?1")?;
    conn.execute(
        "UPDATE task SET step_count = ?1, decision_count = ?2, capture_count = ?3, \
         example_count = ?4, updated_at = ?5 WHERE id = ?6",
        params![steps, decisions, captures, examples, now_iso(), task_id],
    )?;
    Ok(())
}

fn renumber(conn: &Connection, task_id: &str) -> Result<(), DbError> {
    let ids: Vec<String> = {
        let mut stmt =
            conn.prepare("SELECT id FROM step WHERE task_id = ?1 ORDER BY ordinal, rowid")?;
        let rows = stmt.query_map([task_id], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    for (i, id) in ids.iter().enumerate() {
        conn.execute(
            "UPDATE step SET ordinal = ?1 WHERE id = ?2",
            params![i as i64, id],
        )?;
    }
    Ok(())
}

fn insert_step(conn: &Connection, s: &StepRow, upsert: bool) -> Result<(), DbError> {
    let conflict = if upsert {
        " ON CONFLICT(id) DO UPDATE SET schema_version = excluded.schema_version, \
          task_id = excluded.task_id, ordinal = excluded.ordinal, title = excluded.title, \
          instruction = excluded.instruction, app_name = excluded.app_name, \
          is_decision = excluded.is_decision, evidence_ids = excluded.evidence_ids, \
          inputs = excluded.inputs, outputs = excluded.outputs, \
          open_questions = excluded.open_questions"
    } else {
        ""
    };
    conn.execute(
        &format!(
            "INSERT INTO step (id, schema_version, task_id, ordinal, title, instruction, \
             app_name, is_decision, evidence_ids, inputs, outputs, open_questions) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12){conflict}"
        ),
        params![
            s.id,
            SCHEMA_VERSION,
            s.task_id,
            s.ordinal,
            s.title,
            s.instruction,
            s.app_name,
            s.is_decision as i64,
            serde_json::to_string(&s.evidence)?,
            serde_json::to_string(&s.inputs)?,
            serde_json::to_string(&s.outputs)?,
            serde_json::to_string(&s.open_questions)?,
        ],
    )?;
    touch(conn, &s.task_id)?;
    Ok(())
}

fn steps_of(conn: &Connection, task_id: &str) -> Result<Vec<StepRow>, DbError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {STEP_COLUMNS} FROM step WHERE task_id = ?1 ORDER BY ordinal, rowid"
    ))?;
    let rows = stmt.query_map([task_id], read_step)?;
    collect(rows)
}

pub(crate) fn examples_of(conn: &Connection, task_id: &str) -> Result<Vec<ExampleRow>, DbError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {EXAMPLE_COLUMNS} FROM example WHERE task_id = ?1 ORDER BY created_at, rowid"
    ))?;
    let rows = stmt.query_map([task_id], |r| {
        Ok(ExampleRow {
            id: r.get(0)?,
            task_id: r.get(1)?,
            session_id: r.get(2)?,
            step_id: r.get(3)?,
            input: r.get(4)?,
            expected_output: r.get(5)?,
            origin: r.get(6)?,
            reviewed: r.get::<_, i64>(7)? != 0,
            sha256: r.get(8)?,
            created_at: r.get(9)?,
            split: r
                .get::<_, Option<String>>(10)?
                .and_then(|x| crate::types::Split::from_db(&x)),
            excluded: r.get::<_, i64>(11)? != 0,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn best_fit(conn: &Connection, task_id: &str) -> Result<Option<ModelFit>, DbError> {
    Ok(conn
        .query_row(
            "SELECT r.candidate_id, r.score, r.n FROM model_fit_result r \
             JOIN model_fit_run run ON run.id = r.run_id \
             LEFT JOIN model_candidate c ON c.id = r.candidate_id \
             WHERE run.task_id = ?1 AND r.feasible = 1 AND COALESCE(c.is_reference, 0) = 0 \
             ORDER BY r.score DESC, r.n DESC LIMIT 1",
            [task_id],
            |r| {
                Ok(ModelFit {
                    model_id: r.get(0)?,
                    score: r.get::<_, f64>(1)? as f32,
                    n: r.get(2)?,
                })
            },
        )
        .optional()?)
}

type Read<T> = rusqlite::Result<Result<T, DbError>>;

fn read_step(r: &Row<'_>) -> Read<StepRow> {
    let evidence: String = r.get(7)?;
    let inputs: String = r.get(8)?;
    let outputs: String = r.get(9)?;
    let open_questions: String = r.get(10)?;
    let (id, task_id, ordinal, title, instruction, app_name, is_decision) = (
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get::<_, i64>(6)?,
    );
    Ok((|| {
        Ok(StepRow {
            id,
            task_id,
            ordinal,
            title,
            instruction,
            app_name,
            is_decision: is_decision != 0,
            // Rows written before 0003 hold `[]` here: no evidence.
            evidence: serde_json::from_str::<Evidence>(&evidence).unwrap_or_default(),
            inputs: serde_json::from_str(&inputs)?,
            outputs: serde_json::from_str(&outputs)?,
            open_questions: serde_json::from_str(&open_questions).unwrap_or_default(),
        })
    })())
}

fn read_node(r: &Row<'_>) -> Read<ProcessNodeRow> {
    let kind: String = r.get(1)?;
    let (id, step_id, label, ordinal, x, y) = (
        r.get(0)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    );
    Ok(
        text_enum::<NodeKind>("process_node.kind", kind).map(|kind| ProcessNodeRow {
            id,
            kind,
            step_id,
            label,
            ordinal,
            x,
            y,
        }),
    )
}

fn read_job(r: &Row<'_>) -> Read<JobRow> {
    let payload: String = r.get(4)?;
    let (id, kind, status, target_id, attempts, error_code, created_at, updated_at) = (
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
    );
    Ok(serde_json::from_str(&payload)
        .map_err(DbError::from)
        .map(|payload| JobRow {
            id,
            kind,
            status,
            target_id,
            payload,
            attempts,
            error_code,
            created_at,
            updated_at,
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CaptureScope, CaptureSessionRow, SessionStatus};
    use cledion_schemas::{RedactionStatus, TaskStatus};

    const KEY: &str = "0f0e0d0c0b0a09080706050403020100ffeeddccbbaa99887766554433221100";

    fn db() -> Db {
        Db::open_in_memory(KEY).unwrap()
    }

    fn step(task_id: &str, title: &str, decision: bool) -> StepRow {
        StepRow {
            id: new_id(),
            task_id: task_id.into(),
            ordinal: 99,
            title: title.into(),
            instruction: format!("{title}."),
            app_name: Some("Numbers".into()),
            is_decision: decision,
            evidence: Evidence {
                frame_ids: vec!["f1".into()],
                segment_ids: vec![],
                document_ids: vec![],
            },
            inputs: vec!["invoice".into()],
            outputs: vec![],
            open_questions: vec!["Who approves above 5,000 EUR?".into()],
        }
    }

    fn session(id: &str) -> CaptureSessionRow {
        CaptureSessionRow {
            schema_version: SCHEMA_VERSION.into(),
            id: id.into(),
            workspace_id: None,
            task_id: None,
            task_title: "Invoice intake".into(),
            scope: CaptureScope::Window,
            mic_enabled: false,
            documents_enabled: false,
            status: SessionStatus::Kept,
            redaction_status: RedactionStatus::Approved,
            started_at: "2026-11-28T09:12:00Z".into(),
            ended_at: None,
            duration_seconds: 0,
            step_count: 0,
            frame_count: 0,
            event_count: 0,
            segment_count: 0,
            document_count: 0,
            redaction_count: 0,
            apps: vec![],
            paused_reason_codes: vec![],
        }
    }

    fn example(task_id: &str, step_id: Option<&str>, n: u32) -> ExampleRow {
        ExampleRow {
            id: new_id(),
            task_id: task_id.into(),
            session_id: None,
            step_id: step_id.map(str::to_string),
            input: format!("in {n}"),
            expected_output: format!("out {n}"),
            origin: "capture".into(),
            reviewed: false,
            split: None,
            excluded: false,
            sha256: format!("sha{n}"),
            created_at: now_iso(),
        }
    }

    #[test]
    fn task_create_patch_and_provenance() {
        let db = db();
        assert!(db.task_detail("nope").unwrap().is_none());
        let id = db.create_task("Invoice intake", None).unwrap();
        let d = db.task_detail(&id).unwrap().unwrap();
        assert_eq!(d.task.title, "Invoice intake");
        assert_eq!(d.task.status, TaskStatus::Draft);
        assert!(d.steps.is_empty() && d.nodes.is_empty() && d.summary.is_none());
        db.update_task(
            &id,
            TaskPatch {
                title: Some("Supplier invoice intake".into()),
                summary: Some(Some("Check and book invoices.".into())),
                status: Some(TaskStatus::Reviewed),
            },
        )
        .unwrap();
        db.set_task_provenance(&id, "anthropic", "claude-x", "abc")
            .unwrap();
        let d = db.task_detail(&id).unwrap().unwrap();
        assert_eq!(d.task.title, "Supplier invoice intake");
        assert_eq!(d.task.status, TaskStatus::Reviewed);
        assert_eq!(d.summary.as_deref(), Some("Check and book invoices."));
        assert_eq!(d.provider.as_deref(), Some("anthropic"));
        assert_eq!(d.model.as_deref(), Some("claude-x"));
        db.update_task(
            &id,
            TaskPatch {
                summary: Some(None),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(db.task_detail(&id).unwrap().unwrap().summary.is_none());
        assert!(db.update_task("nope", TaskPatch::default()).is_err());
        assert!(db.set_task_provenance("nope", "a", "b", "c").is_err());
        // The list shows structured tasks.
        assert_eq!(db.tasks().unwrap()[0].id, id);
        assert_eq!(db.workspace_summary().unwrap().tasks_taught, 1);
    }

    #[test]
    fn steps_replace_upsert_delete_reorder() {
        let db = db();
        let id = db.create_task("Invoice intake", None).unwrap();
        let steps = vec![
            step(&id, "Open the invoice", false),
            step(&id, "Check the IBAN", true),
            step("ignored", "Book the invoice", false),
        ];
        let ids: Vec<String> = steps.iter().map(|s| s.id.clone()).collect();
        db.replace_steps(&id, steps).unwrap();
        let d = db.task_detail(&id).unwrap().unwrap();
        assert_eq!(d.steps.len(), 3);
        assert_eq!(
            d.steps.iter().map(|s| s.ordinal).collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert!(d.steps.iter().all(|s| s.task_id == id));
        assert_eq!(d.steps[0].evidence.frame_ids, ["f1"]);
        assert_eq!(d.task.step_count, 3);
        assert_eq!(d.task.decision_count, 1);

        let mut edited = d.steps[2].clone();
        edited.title = "Post the invoice".into();
        edited.is_decision = true;
        db.upsert_step(edited).unwrap();
        let mut added = step(&id, "Archive the invoice", false);
        added.ordinal = 3;
        db.upsert_step(added.clone()).unwrap();
        let d = db.task_detail(&id).unwrap().unwrap();
        assert_eq!(d.steps.len(), 4);
        assert_eq!(d.steps[2].title, "Post the invoice");
        assert_eq!(d.task.decision_count, 2);

        let order = vec![
            added.id.clone(),
            ids[2].clone(),
            ids[1].clone(),
            ids[0].clone(),
        ];
        db.reorder_steps(&id, &order).unwrap();
        let d = db.task_detail(&id).unwrap().unwrap();
        assert_eq!(
            d.steps.iter().map(|s| s.id.clone()).collect::<Vec<_>>(),
            order
        );
        assert!(db.reorder_steps(&id, &order[..2]).is_err());
        let dup = vec![order[0].clone(); 4];
        assert!(db.reorder_steps(&id, &dup).is_err());

        assert!(db.delete_step(&ids[2]).unwrap());
        assert!(!db.delete_step(&ids[2]).unwrap());
        let d = db.task_detail(&id).unwrap().unwrap();
        assert_eq!(
            d.steps.iter().map(|s| s.ordinal).collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!(d.task.step_count, 3);
        assert_eq!(d.task.decision_count, 1);
        assert!(db.replace_steps("nope", vec![]).is_err());
    }

    #[test]
    fn process_map_versions_and_latest() {
        let db = db();
        let id = db.create_task("Invoice intake", None).unwrap();
        let s = step(&id, "Check the IBAN", true);
        db.replace_steps(&id, vec![s.clone()]).unwrap();
        let node = |key: &str, kind, step_id: Option<&str>, ordinal| ProcessNodeRow {
            id: key.into(),
            kind,
            step_id: step_id.map(str::to_string),
            label: key.into(),
            ordinal,
            x: None,
            y: None,
        };
        let edge = |from: &str, to: &str, c: Option<&str>| ProcessEdgeRow {
            id: format!("{from}-{to}"),
            from_node_id: from.into(),
            to_node_id: to.into(),
            condition: c.map(str::to_string),
            kind: if to == "start" {
                EdgeKind::Loop
            } else {
                EdgeKind::Flow
            },
        };
        let nodes = vec![
            node("start", NodeKind::Start, None, 0),
            node("d", NodeKind::Decision, Some(&s.id), 1),
            node("end", NodeKind::End, None, 2),
        ];
        let edges = vec![
            edge("start", "d", None),
            edge("d", "end", Some("matches")),
            edge("d", "end", Some("differs")),
        ];
        assert_eq!(db.save_process_map(&id, nodes, edges).unwrap(), 1);
        let d = db.task_detail(&id).unwrap().unwrap();
        assert_eq!(d.nodes.len(), 3);
        assert_eq!(d.edges.len(), 3);
        assert_eq!(d.nodes[1].kind, NodeKind::Decision);
        assert_eq!(d.nodes[1].step_id.as_deref(), Some(s.id.as_str()));
        assert!(d
            .edges
            .iter()
            .all(|e| d.nodes.iter().any(|n| n.id == e.from_node_id)));

        // Saving the read map back (with a moved node) makes version 2, the one returned.
        let mut nodes = d.nodes.clone();
        nodes[1].x = Some(120.5);
        nodes[1].y = Some(40.0);
        assert_eq!(
            db.save_process_map(&id, nodes, d.edges[..2].to_vec())
                .unwrap(),
            2
        );
        let d2 = db.task_detail(&id).unwrap().unwrap();
        assert_eq!(d2.edges.len(), 2);
        assert_eq!(d2.nodes[1].x, Some(120.5));
        assert_ne!(d2.nodes[0].id, d.nodes[0].id);
        let bad = vec![edge("x", "y", None)];
        assert!(db.save_process_map(&id, vec![], bad).is_err());
        // The step's removal keeps the node with its step cleared.
        db.replace_steps(&id, vec![]).unwrap();
        let d3 = db.task_detail(&id).unwrap().unwrap();
        assert!(d3.nodes[1].step_id.is_none());
    }

    #[test]
    fn examples_sessions_and_counts() {
        let db = db();
        let id = db.create_task("Invoice intake", None).unwrap();
        let s = step(&id, "Read the invoice", false);
        db.replace_steps(&id, vec![s.clone()]).unwrap();
        db.insert_capture_session(&session("s1")).unwrap();
        db.insert_capture_session(&session("s2")).unwrap();
        db.link_session_to_task("s1", &id).unwrap();
        db.link_session_to_task("s2", &id).unwrap();
        assert!(db.link_session_to_task("nope", &id).is_err());
        assert!(db.link_session_to_task("s1", "nope").is_err());
        let mut e1 = example(&id, Some(&s.id), 1);
        e1.session_id = Some("s1".into());
        let inserted = db
            .insert_examples(vec![e1.clone(), example(&id, None, 2), e1.clone()])
            .unwrap();
        assert_eq!(inserted, 2);
        // Same sha256 again: skipped.
        assert_eq!(db.insert_examples(vec![example(&id, None, 2)]).unwrap(), 0);
        db.set_example_reviewed(&e1.id, true).unwrap();
        assert!(db.set_example_reviewed("nope", true).is_err());
        db.set_session_step_count("s1", 1).unwrap();
        let d = db.task_detail(&id).unwrap().unwrap();
        assert_eq!(d.task.capture_count, 2);
        assert_eq!(d.task.example_count, 2);
        assert_eq!(d.sessions.len(), 2);
        assert_eq!(d.examples.len(), 2);
        assert_eq!(d.examples[0].step_id.as_deref(), Some(s.id.as_str()));
        assert!(d.examples[0].reviewed);
        assert_eq!(db.examples_of(&id).unwrap(), d.examples);
        let summary = db.workspace_summary().unwrap();
        assert_eq!(summary.examples_ready, 1);
        assert_eq!(summary.examples_needed, crate::EXAMPLES_PER_TASK - 2);
        assert_eq!(db.tasks().unwrap()[0].example_count, 2);
        // Moving a session to another task refreshes both.
        let other = db.create_task("Other", None).unwrap();
        db.link_session_to_task("s2", &other).unwrap();
        assert_eq!(db.task_detail(&id).unwrap().unwrap().task.capture_count, 1);
        assert_eq!(
            db.task_detail(&other).unwrap().unwrap().task.capture_count,
            1
        );
        let caps = db.captures().unwrap();
        assert_eq!(caps.iter().find(|c| c.id == "s1").unwrap().step_count, 1);
        // Deleting the step keeps the example.
        db.replace_steps(&id, vec![]).unwrap();
        assert!(db.examples_of(&id).unwrap()[0].step_id.is_none());
    }

    #[test]
    fn jobs_round_trip() {
        let db = db();
        let job = JobRow {
            id: new_id(),
            kind: "structure".into(),
            status: "queued".into(),
            target_id: Some("s1".into()),
            payload: serde_json::json!({"stage": "assemble"}),
            attempts: 0,
            error_code: None,
            created_at: now_iso(),
            updated_at: now_iso(),
        };
        db.insert_job(job.clone()).unwrap();
        assert_eq!(db.job(&job.id).unwrap().unwrap(), job);
        db.update_job(
            &job.id,
            "running",
            None,
            &serde_json::json!({"stage": "steps"}),
        )
        .unwrap();
        db.update_job(
            &job.id,
            "running",
            None,
            &serde_json::json!({"stage": "map"}),
        )
        .unwrap();
        let got = db.job(&job.id).unwrap().unwrap();
        assert_eq!(got.attempts, 1);
        assert_eq!(got.payload["stage"], "map");
        db.update_job(&job.id, "failed", Some("LLM_TIMEOUT"), &got.payload)
            .unwrap();
        db.update_job(&job.id, "running", None, &got.payload)
            .unwrap();
        let got = db.job(&job.id).unwrap().unwrap();
        assert_eq!(got.attempts, 2);
        assert!(got.error_code.is_none());
        assert!(db
            .update_job(&job.id, "bogus", None, &serde_json::json!({}))
            .is_err());
        assert!(db
            .update_job("nope", "done", None, &serde_json::json!({}))
            .is_err());
        assert!(db.job("nope").unwrap().is_none());
        assert_eq!(db.jobs_for_target("s1").unwrap().len(), 1);
        assert!(db.jobs_for_target("s2").unwrap().is_empty());
    }

    #[test]
    fn structure_rows_are_strict_and_person_free() {
        for schema in [
            schemars::schema_for!(Evidence),
            schemars::schema_for!(StepRow),
            schemars::schema_for!(ProcessNodeRow),
            schemars::schema_for!(ProcessEdgeRow),
            schemars::schema_for!(ExampleRow),
            schemars::schema_for!(TaskDetail),
            schemars::schema_for!(TaskPatch),
            schemars::schema_for!(JobRow),
        ] {
            let text = serde_json::to_string(&schema).unwrap();
            assert!(text.contains("\"additionalProperties\":false"));
            for forbidden in ["user_id", "employee", "person", "seat_id", "email"] {
                assert!(!text.contains(forbidden), "{forbidden} in {text}");
            }
        }
        let p: TaskPatch = serde_json::from_str(r#"{"summary": null}"#).unwrap();
        assert_eq!(p.summary, Some(None));
        assert!(serde_json::from_str::<TaskPatch>(r#"{"speed": 1}"#).is_err());
    }
}
