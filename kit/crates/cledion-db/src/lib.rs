//! The local SQLCipher database: migrations and the repositories the host calls.
//!
//! Everything here is synchronous and takes `&self`; the connection sits behind a mutex. Ids are
//! ULIDs as text, timestamps ISO-8601 UTC text, and every row carries the `cledion-schemas`
//! version that wrote it. The key never enters this crate's errors or logs.

mod capture;
mod cards;
mod datasets;
mod labelling;
mod modelfit;
mod structure;
mod testsets;
mod traces;
mod verdicts;
pub use cards::{
    missing_for_confirm, CardDraftRow, CardField, CardPatch, CardRule, ProcessCard, TraceSample,
};
pub use datasets::{EvidenceDocument, EvidenceFrame, EvidenceSegment, StepEvidence};
pub use labelling::{LabelRow, LabellingRow, NewLabelling};
pub use modelfit::{FitAnswerRow, FitCandidateRow, FitResultRow, FitRunRow};
pub use testsets::{new_test_set_id, CaseTrace, NewTestSet, TestSetRow};
pub use traces::{
    newest_start, FileStamp, Inventory, ModelShare, NewRead, NewTraceSource, ProcessRow,
    ReadRecord, StoredCount, TraceSourceRow, Writer, Written, FINGERPRINT_BACKFILL_BATCH,
};
pub use types::{ReadStatus, StoredContent};
pub use verdicts::{NewVerdict, VerdictRow};
pub mod types;

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use cledion_schemas::{
    CaptureSummary, ModelFit, Plan, RedactionStatus, SetupProgress, TaskStatus, TaskSummary,
    WorkspaceSummary, SCHEMA_VERSION,
};
use rusqlite::{params, Connection, OptionalExtension as _, Row};
use rusqlite_migration::{Migrations, M};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use types::{
    ApiKeyRow, AppSettings, CaptureScope, DbText as _, PrivacyLevel, Provider, SettingsPatch,
    Theme, WorkspaceRow,
};

/// Examples a task needs before a model fit is worth running; `examples_needed` counts up to it.
pub const EXAMPLES_PER_TASK: u32 = 40;

const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/0001_init.sql"),
    include_str!("../migrations/0002_capture_columns.sql"),
    include_str!("../migrations/0003_structure.sql"),
    include_str!("../migrations/0004_datasets.sql"),
    include_str!("../migrations/0005_model_fit.sql"),
    include_str!("../migrations/0006_plan_limits.sql"),
    include_str!("../migrations/0007_traces.sql"),
    include_str!("../migrations/0008_process_card.sql"),
    include_str!("../migrations/0009_test_set.sql"),
    include_str!("../migrations/0010_verdict.sql"),
    include_str!("../migrations/0011_grouping.sql"),
    include_str!("../migrations/0012_labelling.sql"),
    include_str!("../migrations/0013_pull_owner.sql"),
    include_str!("../migrations/0014_resume_reset.sql"),
    include_str!("../migrations/0015_resume_reset_from.sql"),
    include_str!("../migrations/0016_read_record.sql"),
    include_str!("../migrations/0017_backfill_index_abandoned_reads.sql"),
    include_str!("../migrations/0018_trace_key.sql"),
    include_str!("../migrations/0019_read_file.sql"),
];

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// The database exists but does not open with this key.
    #[error("the database does not open with this key")]
    WrongKey,
    /// The key is not 64 hex characters.
    #[error("the database key must be 64 hex characters")]
    BadKey,
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("migration: {0}")]
    Migration(#[from] rusqlite_migration::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// A stored value is outside what the schema allows (a CHECK constraint the code does not know).
    #[error("corrupt row: {0}")]
    Corrupt(String),
    /// The row asked for does not exist (in the active workspace).
    #[error("not found: {0}")]
    NotFound(&'static str),
    /// A value the caller passed is not one the schema allows.
    #[error("invalid: {0}")]
    Invalid(&'static str),
}

/// An open, migrated database.
pub struct Db {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Db")
    }
}

impl Db {
    /// Opens (creating when absent) the database at `path` with the SQLCipher key `key_hex`
    /// (64 hex characters, see `cledion_crypto::MasterKey::db_key_hex`), then migrates it.
    pub fn open(path: &Path, key_hex: &str) -> Result<Db, DbError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        Self::prepare(conn, key_hex)
    }

    /// An in-memory database for tests; the key is applied the same way.
    pub fn open_in_memory(key_hex: &str) -> Result<Db, DbError> {
        let conn = Connection::open_in_memory()?;
        Self::prepare(conn, key_hex)
    }

    fn prepare(mut conn: Connection, key_hex: &str) -> Result<Db, DbError> {
        if key_hex.len() != 64 || !key_hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(DbError::BadKey);
        }
        // Raw-key form: the hex never goes through a bound parameter, and it was validated above.
        conn.execute_batch(&format!("PRAGMA key = \"x'{key_hex}'\";"))?;
        conn.execute_batch("PRAGMA cipher_memory_security = ON;")?;
        match conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
            r.get::<_, i64>(0)
        }) {
            Ok(_) => {}
            Err(e) if is_not_a_database(&e) => return Err(DbError::WrongKey),
            Err(e) => return Err(e.into()),
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        // A read stores calls in batches into indexes keyed by random trace ids and start times.
        // With SQLite's 2 MB page cache and a checkpoint every 1,000 pages, each batch read and
        // wrote back most index pages again once the store passed some 10,000 calls: a 64 MiB
        // cache and a checkpoint every 16,384 pages (64 MiB of log) made a read of 100,000
        // synthetic calls of about 1 KB three times faster.
        conn.pragma_update(None, "cache_size", -65_536)?;
        conn.pragma_update(None, "wal_autocheckpoint", 16_384)?;
        let migrations = Migrations::new(MIGRATIONS.iter().map(|sql| M::up(sql)).collect());
        migrations.to_latest(&mut conn)?;
        ensure_settings_row(&conn)?;
        Ok(Db {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // ---- settings -------------------------------------------------------------------------

    /// The plan limits cached from the cloud (JSON), if fetched yet.
    pub fn plan_limits_cache(&self) -> Result<Option<String>, DbError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT plan_limits FROM app_settings WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .flatten())
    }

    pub fn set_plan_limits_cache(&self, json: &str) -> Result<(), DbError> {
        self.conn().execute(
            "UPDATE app_settings SET plan_limits = ?1 WHERE id = 1",
            [json],
        )?;
        Ok(())
    }

    pub fn settings(&self) -> Result<AppSettings, DbError> {
        let conn = self.conn();
        Ok(conn.query_row(
            "SELECT schema_version, device_id, account_id, active_workspace_id, \
             consent_version_seen, privacy_level, capture_scope_default, documents_enabled, \
             clicks_enabled, launch_at_login, show_menu_bar, record_shortcut, locale, theme \
             FROM app_settings WHERE id = 1",
            [],
            read_settings,
        )?)
    }

    pub fn update_settings(&self, patch: SettingsPatch) -> Result<AppSettings, DbError> {
        {
            let conn = self.conn();
            let now = now_iso();
            if let Some(v) = patch.account_id {
                conn.execute("UPDATE app_settings SET account_id = ?1 WHERE id = 1", [v])?;
            }
            if let Some(v) = patch.active_workspace_id {
                conn.execute(
                    "UPDATE app_settings SET active_workspace_id = ?1 WHERE id = 1",
                    [v],
                )?;
            }
            if let Some(v) = patch.consent_version_seen {
                conn.execute(
                    "UPDATE app_settings SET consent_version_seen = ?1 WHERE id = 1",
                    [v],
                )?;
            }
            if let Some(v) = patch.privacy_level {
                conn.execute(
                    "UPDATE app_settings SET privacy_level = ?1 WHERE id = 1",
                    [v.as_db()],
                )?;
            }
            if let Some(v) = patch.capture_scope_default {
                conn.execute(
                    "UPDATE app_settings SET capture_scope_default = ?1 WHERE id = 1",
                    [v.as_db()],
                )?;
            }
            for (column, value) in [
                ("documents_enabled", patch.documents_enabled),
                ("clicks_enabled", patch.clicks_enabled),
                ("launch_at_login", patch.launch_at_login),
                ("show_menu_bar", patch.show_menu_bar),
            ] {
                if let Some(v) = value {
                    conn.execute(
                        &format!("UPDATE app_settings SET {column} = ?1 WHERE id = 1"),
                        [v as i64],
                    )?;
                }
            }
            if let Some(v) = patch.record_shortcut {
                conn.execute(
                    "UPDATE app_settings SET record_shortcut = ?1 WHERE id = 1",
                    [v],
                )?;
            }
            if let Some(v) = patch.locale {
                conn.execute("UPDATE app_settings SET locale = ?1 WHERE id = 1", [v])?;
            }
            if let Some(v) = patch.theme {
                conn.execute(
                    "UPDATE app_settings SET theme = ?1 WHERE id = 1",
                    [v.as_db()],
                )?;
            }
            conn.execute(
                "UPDATE app_settings SET updated_at = ?1, schema_version = ?2 WHERE id = 1",
                params![now, SCHEMA_VERSION],
            )?;
        }
        self.settings()
    }

    // ---- workspaces -----------------------------------------------------------------------

    pub fn workspaces(&self) -> Result<Vec<WorkspaceRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT schema_version, id, name, plan, plan_fetched_at, role, sync_task_metadata, \
             member_count FROM workspace ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map([], read_workspace)?;
        collect(rows)
    }

    /// Gives a local workspace the id of its new cloud copy: the row, everything that points
    /// at it (consents, tasks, captures) and the active choice move to `new_id` in one
    /// transaction. Plan and role come from the cloud afterwards.
    pub fn adopt_workspace(&self, old_id: &str, new_id: &str) -> Result<(), DbError> {
        let mut conn = self.conn();
        let now = now_iso();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO workspace (id, schema_version, name, plan, plan_fetched_at, role, \
             sync_task_metadata, member_count, created_at, updated_at) \
             SELECT ?2, schema_version, name, plan, plan_fetched_at, role, sync_task_metadata, \
             member_count, created_at, ?3 FROM workspace WHERE id = ?1",
            params![old_id, new_id, now],
        )?;
        for table in ["consent_record", "task", "capture_session"] {
            tx.execute(
                &format!("UPDATE {table} SET workspace_id = ?2 WHERE workspace_id = ?1"),
                params![old_id, new_id],
            )?;
        }
        tx.execute(
            "UPDATE app_settings SET active_workspace_id = ?2 WHERE active_workspace_id = ?1",
            params![old_id, new_id],
        )?;
        tx.execute("DELETE FROM workspace WHERE id = ?1", [old_id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_workspace(&self, w: WorkspaceRow) -> Result<(), DbError> {
        let conn = self.conn();
        let now = now_iso();
        conn.execute(
            "INSERT INTO workspace (id, schema_version, name, plan, plan_fetched_at, role, \
             sync_task_metadata, member_count, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9) \
             ON CONFLICT(id) DO UPDATE SET schema_version = excluded.schema_version, \
             name = excluded.name, plan = excluded.plan, plan_fetched_at = excluded.plan_fetched_at, \
             role = excluded.role, sync_task_metadata = excluded.sync_task_metadata, \
             member_count = excluded.member_count, updated_at = excluded.updated_at",
            params![
                w.id,
                w.schema_version,
                w.name,
                w.plan.as_db(),
                w.plan_fetched_at,
                w.role,
                w.sync_task_metadata as i64,
                w.member_count,
                now,
            ],
        )?;
        Ok(())
    }

    /// Makes `id` the active workspace; it must exist.
    pub fn set_active_workspace(&self, id: &str) -> Result<(), DbError> {
        let conn = self.conn();
        let exists: Option<i64> = conn
            .query_row("SELECT 1 FROM workspace WHERE id = ?1", [id], |r| r.get(0))
            .optional()?;
        if exists.is_none() {
            return Err(DbError::Sqlite(rusqlite::Error::QueryReturnedNoRows));
        }
        conn.execute(
            "UPDATE app_settings SET active_workspace_id = ?1, updated_at = ?2 WHERE id = 1",
            params![id, now_iso()],
        )?;
        Ok(())
    }

    // ---- api keys -------------------------------------------------------------------------

    /// Every configured provider credential. Rows name the Keychain entry, never the secret.
    pub fn api_keys(&self) -> Result<Vec<ApiKeyRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT schema_version, id, provider, label, keychain_ref, base_url, created_at \
             FROM api_key ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map([], read_api_key)?;
        collect(rows)
    }

    pub fn insert_api_key(&self, k: ApiKeyRow) -> Result<(), DbError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO api_key (id, schema_version, provider, label, keychain_ref, base_url, \
             created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                k.id,
                k.schema_version,
                k.provider.as_db(),
                k.label,
                k.keychain_ref,
                k.base_url,
                k.created_at,
            ],
        )?;
        Ok(())
    }

    /// Removes the row; the caller deletes the Keychain entry under its `keychain_ref`.
    pub fn delete_api_key(&self, id: &str) -> Result<bool, DbError> {
        let conn = self.conn();
        Ok(conn.execute("DELETE FROM api_key WHERE id = ?1", [id])? > 0)
    }

    // ---- captures and tasks ---------------------------------------------------------------

    /// The active workspace; every list and count reads only its rows.
    fn active_workspace(&self) -> Result<Option<String>, DbError> {
        Ok(self.settings()?.active_workspace_id)
    }

    /// The active workspace's captures that were not discarded, newest first.
    pub fn captures(&self) -> Result<Vec<CaptureSummary>, DbError> {
        let ws = self.active_workspace()?;
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT schema_version, id, task_title, started_at, duration_seconds, step_count, \
             apps, redaction_status, redaction_count FROM capture_session \
             WHERE status != 'discarded' AND workspace_id IS ?1 \
             ORDER BY started_at DESC, id DESC",
        )?;
        let rows = stmt.query_map([&ws], read_capture)?;
        collect(rows)
    }

    /// The active workspace's tasks with their best measured fit, most recently updated first.
    pub fn tasks(&self) -> Result<Vec<TaskSummary>, DbError> {
        let ws = self.active_workspace()?;
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT schema_version, id, title, status, step_count, decision_count, \
             capture_count, example_count FROM task WHERE workspace_id IS ?1 \
             ORDER BY updated_at DESC, rowid",
        )?;
        let rows = stmt.query_map([&ws], read_task)?;
        let mut tasks = collect(rows)?;
        let mut best = conn.prepare(
            "SELECT r.candidate_id, r.score, r.n FROM model_fit_result r \
             JOIN model_fit_run run ON run.id = r.run_id \
             LEFT JOIN model_candidate c ON c.id = r.candidate_id \
             WHERE run.task_id = ?1 AND r.feasible = 1 AND COALESCE(c.is_reference, 0) = 0 \
             ORDER BY r.score DESC, r.n DESC LIMIT 1",
        )?;
        for task in &mut tasks {
            task.best_fit = best
                .query_row([&task.id], |r| {
                    Ok(ModelFit {
                        model_id: r.get(0)?,
                        score: r.get::<_, f64>(1)? as f32,
                        n: r.get(2)?,
                    })
                })
                .optional()?;
        }
        Ok(tasks)
    }

    // ---- summary --------------------------------------------------------------------------

    /// What the Home screen shows. Counts of tasks, captures, examples and bytes; never of
    /// people's work. `permissions_granted` is false here: the host reads it from the OS.
    pub fn workspace_summary(&self) -> Result<WorkspaceSummary, DbError> {
        let settings = self.settings()?;
        let workspaces = self.workspaces()?;
        let active = settings
            .active_workspace_id
            .as_deref()
            .and_then(|id| workspaces.iter().find(|w| w.id == id))
            .or_else(|| workspaces.first());
        let (workspace_name, plan, member_count) = match active {
            Some(w) => (w.name.clone(), w.plan, w.member_count),
            None => ("This computer".to_string(), Plan::Basic, 1),
        };
        let ws = settings.active_workspace_id.clone();
        let conn = self.conn();
        let count = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Result<u32, DbError> {
            Ok(conn.query_row(sql, p, |r| r.get::<_, i64>(0))?.max(0) as u32)
        };
        let tasks_taught = count(
            "SELECT count(*) FROM task WHERE status != 'archived' AND workspace_id IS ?1",
            &[&ws],
        )?;
        let month_start = month_start_iso();
        let captures_this_month = count(
            "SELECT count(*) FROM capture_session WHERE status != 'discarded' AND started_at >= ?1 \
             AND workspace_id IS ?2",
            &[&month_start, &ws],
        )?;
        let examples_ready = count(
            "SELECT count(*) FROM example e JOIN task t ON t.id = e.task_id \
             WHERE e.reviewed = 1 AND t.workspace_id IS ?1",
            &[&ws],
        )?;
        let examples_needed = count(
            "SELECT coalesce(sum(max(0, ?1 - example_count)), 0) FROM task \
             WHERE status != 'archived' AND workspace_id IS ?2",
            &[&(EXAMPLES_PER_TASK as i64), &ws],
        )?;
        let local_storage_bytes: i64 = conn.query_row(
            "SELECT coalesce(sum(f.file_bytes), 0) FROM frame f \
                 JOIN capture_session s ON s.id = f.session_id WHERE s.workspace_id IS ?1",
            [&ws],
            |r| r.get(0),
        )?;
        let model_available = count("SELECT count(*) FROM api_key", &[])? > 0;
        let first_task_recorded = count(
            "SELECT count(*) FROM capture_session WHERE status = 'kept' AND workspace_id IS ?1",
            &[&ws],
        )? > 0;
        Ok(WorkspaceSummary {
            schema_version: SCHEMA_VERSION.to_string(),
            workspace_name,
            plan,
            member_count,
            tasks_taught,
            captures_this_month,
            examples_ready,
            examples_needed,
            local_storage_bytes: local_storage_bytes.max(0) as u64,
            setup: SetupProgress {
                signed_in: settings.account_id.is_some(),
                permissions_granted: false,
                model_available,
                first_task_recorded,
                team_invited: member_count > 1,
            },
        })
    }

    // ---- demo and wipe --------------------------------------------------------------------

    /// Inserts the fictional rows from `cledion_schemas::fixtures` (workspace "Exampla GmbH",
    /// its tasks, captures, examples and one model fit) so the UI shows data. Idempotent.
    pub fn seed_demo(&self) -> Result<(), DbError> {
        let mut conn = self.conn();
        let now = now_iso();
        let tx = conn.transaction()?;
        let ws_id = "ws_demo_exampla";
        tx.execute(
            "INSERT OR IGNORE INTO workspace (id, schema_version, name, plan, role, \
             sync_task_metadata, member_count, created_at, updated_at) \
             VALUES (?1, ?2, 'Exampla GmbH', 'basic', 'owner', 0, 3, ?3, ?3)",
            params![ws_id, SCHEMA_VERSION, now],
        )?;
        tx.execute(
            "UPDATE app_settings SET active_workspace_id = ?1 \
             WHERE id = 1 AND active_workspace_id IS NULL",
            [ws_id],
        )?;
        for t in cledion_schemas::fixtures::tasks() {
            tx.execute(
                "INSERT OR IGNORE INTO task (id, schema_version, workspace_id, title, status, \
                 step_count, decision_count, capture_count, example_count, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                params![
                    t.id,
                    t.schema_version,
                    ws_id,
                    t.title,
                    t.status.as_db(),
                    t.step_count,
                    t.decision_count,
                    t.capture_count,
                    t.example_count,
                    now,
                ],
            )?;
            for n in 0..t.example_count {
                tx.execute(
                    "INSERT OR IGNORE INTO example (id, schema_version, task_id, input, \
                     expected_output, origin, reviewed, sha256, created_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, 'demo', 1, ?6, ?7)",
                    params![
                        format!("{}_ex_{n:04}", t.id),
                        SCHEMA_VERSION,
                        t.id,
                        format!("demo input {n}"),
                        format!("demo output {n}"),
                        format!("demo-{}-{n}", t.id),
                        now,
                    ],
                )?;
            }
            if let Some(fit) = t.best_fit {
                tx.execute(
                    "INSERT OR IGNORE INTO model_candidate (id, schema_version, name, provider, \
                     enabled) VALUES (?1, ?2, ?1, 'ollama', 1)",
                    params![fit.model_id, SCHEMA_VERSION],
                )?;
                let run_id = format!("{}_fit_demo", t.id);
                tx.execute(
                    "INSERT OR IGNORE INTO model_fit_run (id, schema_version, task_id, \
                     candidate_ids, status, started_at, finished_at, created_at) \
                     VALUES (?1, ?2, ?3, ?4, 'done', ?5, ?5, ?5)",
                    params![
                        run_id,
                        SCHEMA_VERSION,
                        t.id,
                        serde_json::to_string(&[&fit.model_id])?,
                        now,
                    ],
                )?;
                tx.execute(
                    "INSERT OR IGNORE INTO model_fit_result (id, schema_version, run_id, \
                     candidate_id, n, score, scorer, feasible) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'judge', 1)",
                    params![
                        format!("{run_id}_result"),
                        SCHEMA_VERSION,
                        run_id,
                        fit.model_id,
                        fit.n,
                        fit.score as f64,
                    ],
                )?;
            }
        }
        for c in cledion_schemas::fixtures::captures() {
            let task_id: Option<String> = tx
                .query_row(
                    "SELECT id FROM task WHERE title = ?1 ORDER BY id LIMIT 1",
                    [&c.task_title],
                    |r| r.get(0),
                )
                .optional()?;
            tx.execute(
                "INSERT OR IGNORE INTO capture_session (id, schema_version, workspace_id, \
                 task_id, task_title, scope, status, redaction_status, started_at, \
                 duration_seconds, step_count, redaction_count, apps, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'window', 'kept', ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
                params![
                    c.id,
                    c.schema_version,
                    ws_id,
                    task_id,
                    c.task_title,
                    c.status.as_db(),
                    c.started_at,
                    c.duration_seconds,
                    c.step_count,
                    c.redaction_count,
                    serde_json::to_string(&c.apps)?,
                    now,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Empties every table except the settings row, which keeps its `device_id` and returns to
    /// defaults. Sealed files on disk are the caller's to remove.
    pub fn delete_all_local_data(&self) -> Result<(), DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute_batch("PRAGMA defer_foreign_keys = ON;")?;
        for table in [
            "job",
            "model_fit_answer",
            "model_fit_result",
            "model_fit_run",
            "model_candidate",
            "dataset_version",
            "dataset",
            "example",
            "label",
            "labelling",
            "verdict",
            "test_case",
            "test_set",
            "process_card",
            "trace",
            "trace_source",
            "process_edge",
            "process_node",
            "process_map",
            "step",
            "redaction_record",
            "document",
            "transcript_segment",
            "event",
            "frame",
            "capture_session",
            "task",
            "consent_record",
            "api_key",
            "workspace",
        ] {
            tx.execute_batch(&format!("DELETE FROM {table};"))?;
        }
        tx.execute(
            "UPDATE app_settings SET account_id = NULL, active_workspace_id = NULL, \
             consent_version_seen = NULL, privacy_level = 'standard', \
             capture_scope_default = 'window', documents_enabled = 1, clicks_enabled = 1, \
             launch_at_login = 0, show_menu_bar = 1, record_shortcut = 'cmd+shift+r', \
             locale = 'en', theme = 'system', updated_at = ?1 WHERE id = 1",
            [now_iso()],
        )?;
        tx.commit()?;
        Ok(())
    }
}

// ---- helpers ----------------------------------------------------------------------------------

fn ensure_settings_row(conn: &Connection) -> Result<(), DbError> {
    let now = now_iso();
    conn.execute(
        "INSERT OR IGNORE INTO app_settings (id, schema_version, device_id, created_at, \
         updated_at) VALUES (1, ?1, ?2, ?3, ?3)",
        params![SCHEMA_VERSION, new_id(), now],
    )?;
    Ok(())
}

fn is_not_a_database(e: &rusqlite::Error) -> bool {
    match e {
        rusqlite::Error::SqliteFailure(ffi, msg) => {
            ffi.code == rusqlite::ErrorCode::NotADatabase
                || msg
                    .as_deref()
                    .is_some_and(|m| m.contains("file is not a database"))
        }
        _ => false,
    }
}

/// A fresh ULID as text.
pub fn new_id() -> String {
    ulid::Ulid::new().to_string()
}

/// Whether `text` is an id as [`new_id`] writes it.
pub fn is_id(text: &str) -> bool {
    // The round trip refuses lower case and a first character over 7, which decoding accepts.
    ulid::Ulid::from_string(text).is_ok_and(|id| id.to_string() == text)
}

/// Now, as ISO-8601 UTC with second precision (`2026-11-28T09:12:00Z`).
pub fn now_iso() -> String {
    let now = OffsetDateTime::now_utc();
    let now = now.replace_nanosecond(0).unwrap_or(now);
    now.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn month_start_iso() -> String {
    let now = OffsetDateTime::now_utc();
    format!("{:04}-{:02}-01T00:00:00Z", now.year(), now.month() as u8)
}

fn collect<T>(
    rows: impl Iterator<Item = rusqlite::Result<Result<T, DbError>>>,
) -> Result<Vec<T>, DbError> {
    rows.map(|r| r?).collect()
}

fn text_enum<T: types::DbText>(column: &str, s: String) -> Result<T, DbError> {
    T::from_db(&s).ok_or_else(|| DbError::Corrupt(format!("{column} = {s:?}")))
}

fn read_settings(r: &Row<'_>) -> rusqlite::Result<AppSettings> {
    Ok(AppSettings {
        schema_version: r.get(0)?,
        device_id: r.get(1)?,
        account_id: r.get(2)?,
        active_workspace_id: r.get(3)?,
        consent_version_seen: r.get(4)?,
        privacy_level: PrivacyLevel::from_db(&r.get::<_, String>(5)?)
            .unwrap_or(PrivacyLevel::Standard),
        capture_scope_default: CaptureScope::from_db(&r.get::<_, String>(6)?)
            .unwrap_or(CaptureScope::Window),
        documents_enabled: r.get::<_, i64>(7)? != 0,
        clicks_enabled: r.get::<_, i64>(8)? != 0,
        launch_at_login: r.get::<_, i64>(9)? != 0,
        show_menu_bar: r.get::<_, i64>(10)? != 0,
        record_shortcut: r.get(11)?,
        locale: r.get(12)?,
        theme: Theme::from_db(&r.get::<_, String>(13)?).unwrap_or(Theme::System),
    })
}

fn read_workspace(r: &Row<'_>) -> rusqlite::Result<Result<WorkspaceRow, DbError>> {
    let plan: String = r.get(3)?;
    Ok(text_enum("workspace.plan", plan).map(|plan| WorkspaceRow {
        schema_version: r.get(0).unwrap_or_default(),
        id: r.get(1).unwrap_or_default(),
        name: r.get(2).unwrap_or_default(),
        plan,
        plan_fetched_at: r.get(4).unwrap_or_default(),
        role: r.get(5).unwrap_or_default(),
        sync_task_metadata: r.get::<_, i64>(6).unwrap_or_default() != 0,
        member_count: r.get(7).unwrap_or_default(),
    }))
}

fn read_api_key(r: &Row<'_>) -> rusqlite::Result<Result<ApiKeyRow, DbError>> {
    let provider: String = r.get(2)?;
    let (schema_version, id, label, keychain_ref, base_url, created_at) = (
        r.get(0)?,
        r.get(1)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
    );
    Ok(
        text_enum::<Provider>("api_key.provider", provider).map(|provider| ApiKeyRow {
            schema_version,
            id,
            provider,
            label,
            keychain_ref,
            base_url,
            created_at,
        }),
    )
}

fn read_capture(r: &Row<'_>) -> rusqlite::Result<Result<CaptureSummary, DbError>> {
    let apps: String = r.get(6)?;
    let status: String = r.get(7)?;
    let (schema_version, id, task_title, started_at, duration_seconds, step_count, redaction_count) = (
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(8)?,
    );
    Ok((|| {
        Ok(CaptureSummary {
            schema_version,
            id,
            task_title,
            started_at,
            duration_seconds,
            step_count,
            apps: serde_json::from_str(&apps)?,
            status: text_enum::<RedactionStatus>("capture_session.redaction_status", status)?,
            redaction_count,
        })
    })())
}

fn read_task(r: &Row<'_>) -> rusqlite::Result<Result<TaskSummary, DbError>> {
    let status: String = r.get(3)?;
    let (schema_version, id, title, step_count, decision_count, capture_count, example_count) = (
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
    );
    Ok(
        text_enum::<TaskStatus>("task.status", status).map(|status| TaskSummary {
            schema_version,
            id,
            title,
            status,
            step_count,
            decision_count,
            capture_count,
            example_count,
            best_fit: None,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str = "0f0e0d0c0b0a09080706050403020100ffeeddccbbaa99887766554433221100";
    const KEY_B: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn db() -> Db {
        Db::open_in_memory(KEY_A).unwrap()
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("cledion-db-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn opens_and_migrates_in_memory() {
        let db = db();
        let conn = db.conn();
        let n: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(n >= 22, "expected every table, got {n}");
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, MIGRATIONS.len() as i64);
    }

    #[test]
    fn bad_key_shape_is_refused() {
        assert!(matches!(Db::open_in_memory("abc"), Err(DbError::BadKey)));
        assert!(matches!(
            Db::open_in_memory(&"zz".repeat(32)),
            Err(DbError::BadKey)
        ));
    }

    #[test]
    fn wrong_key_fails_and_right_key_reopens() {
        let dir = temp_dir("wrong-key");
        let path = dir.join("nested").join("local.db");
        {
            let db = Db::open(&path, KEY_A).unwrap();
            db.update_settings(SettingsPatch {
                locale: Some("de".into()),
                ..Default::default()
            })
            .unwrap();
        }
        assert!(matches!(Db::open(&path, KEY_B), Err(DbError::WrongKey)));
        let db = Db::open(&path, KEY_A).unwrap();
        assert_eq!(db.settings().unwrap().locale, "de");
        drop(db);
        // The file is ciphertext: no SQLite header in the clear.
        let bytes = std::fs::read(&path).unwrap();
        assert!(!bytes.starts_with(b"SQLite format 3"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn settings_round_trip() {
        let db = db();
        let s = db.settings().unwrap();
        assert_eq!(s.schema_version, SCHEMA_VERSION);
        assert_eq!(s.device_id.len(), 26);
        assert_eq!(s.privacy_level, PrivacyLevel::Standard);
        assert_eq!(s.theme, Theme::System);
        assert!(s.documents_enabled && s.clicks_enabled && s.show_menu_bar);
        assert!(!s.launch_at_login);
        let updated = db
            .update_settings(SettingsPatch {
                account_id: Some(Some("acc_1".into())),
                consent_version_seen: Some(Some("2026-11".into())),
                privacy_level: Some(PrivacyLevel::Strict),
                capture_scope_default: Some(CaptureScope::Apps),
                documents_enabled: Some(false),
                launch_at_login: Some(true),
                theme: Some(Theme::Dark),
                record_shortcut: Some("cmd+shift+1".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(updated.account_id.as_deref(), Some("acc_1"));
        assert_eq!(updated.consent_version_seen.as_deref(), Some("2026-11"));
        assert_eq!(updated.privacy_level, PrivacyLevel::Strict);
        assert_eq!(updated.capture_scope_default, CaptureScope::Apps);
        assert!(!updated.documents_enabled);
        assert!(updated.launch_at_login);
        assert_eq!(updated.theme, Theme::Dark);
        assert_eq!(updated.record_shortcut, "cmd+shift+1");
        assert_eq!(updated.device_id, s.device_id);
        assert_eq!(db.settings().unwrap(), updated);
        // An explicit null clears.
        let cleared = db
            .update_settings(SettingsPatch {
                account_id: Some(None),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(cleared.account_id, None);
        assert_eq!(cleared.theme, Theme::Dark);
        // Settings cross IPC strictly.
        let json = serde_json::to_string(&cleared).unwrap();
        assert_eq!(serde_json::from_str::<AppSettings>(&json).unwrap(), cleared);
    }

    #[test]
    fn lists_and_counts_read_only_the_active_workspace() {
        let db = db();
        for (id, name) in [("ws_a", "Exampla GmbH"), ("ws_b", "Corvasse AG")] {
            db.upsert_workspace(WorkspaceRow {
                schema_version: SCHEMA_VERSION.into(),
                id: id.into(),
                name: name.into(),
                plan: Plan::Basic,
                plan_fetched_at: None,
                role: "owner".into(),
                sync_task_metadata: false,
                member_count: 1,
            })
            .unwrap();
        }
        db.create_task("Rechnungseingang", Some("ws_a")).unwrap();
        db.create_task("Bestellprüfung", Some("ws_a")).unwrap();
        db.create_task("Lieferschein", Some("ws_b")).unwrap();

        db.set_active_workspace("ws_a").unwrap();
        assert_eq!(db.tasks().unwrap().len(), 2);
        assert_eq!(db.workspace_summary().unwrap().tasks_taught, 2);

        db.set_active_workspace("ws_b").unwrap();
        let titles: Vec<String> = db.tasks().unwrap().into_iter().map(|t| t.title).collect();
        assert_eq!(titles, vec!["Lieferschein".to_string()]);
        assert_eq!(db.workspace_summary().unwrap().tasks_taught, 1);
    }

    #[test]
    fn workspaces_upsert_and_activate() {
        let db = db();
        assert!(db.workspaces().unwrap().is_empty());
        let w = WorkspaceRow {
            schema_version: SCHEMA_VERSION.into(),
            id: "ws_1".into(),
            name: "Exampla GmbH".into(),
            plan: Plan::Group,
            plan_fetched_at: Some("2026-11-28T10:00:00Z".into()),
            role: "owner".into(),
            sync_task_metadata: true,
            member_count: 3,
        };
        db.upsert_workspace(w.clone()).unwrap();
        db.upsert_workspace(WorkspaceRow {
            member_count: 4,
            ..w.clone()
        })
        .unwrap();
        let rows = db.workspaces().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].member_count, 4);
        assert_eq!(rows[0].plan, Plan::Group);
        assert!(db.set_active_workspace("nope").is_err());
        db.set_active_workspace("ws_1").unwrap();
        assert_eq!(
            db.settings().unwrap().active_workspace_id.as_deref(),
            Some("ws_1")
        );
    }

    #[test]
    fn api_keys_insert_list_delete_never_expose_a_secret() {
        let db = db();
        let row = ApiKeyRow {
            schema_version: SCHEMA_VERSION.into(),
            id: new_id(),
            provider: Provider::Anthropic,
            label: "Work".into(),
            keychain_ref: "ai.cledion.platform/api-key/01".into(),
            base_url: None,
            created_at: now_iso(),
        };
        db.insert_api_key(row.clone()).unwrap();
        db.insert_api_key(ApiKeyRow {
            id: new_id(),
            provider: Provider::Ollama,
            label: "Local".into(),
            keychain_ref: "ai.cledion.platform/api-key/02".into(),
            base_url: Some("http://127.0.0.1:11434".into()),
            ..row.clone()
        })
        .unwrap();
        let keys = db.api_keys().unwrap();
        assert_eq!(keys.len(), 2);
        assert!(
            keys.contains(&row),
            "rows created in the same millisecond may list in either order"
        );
        let json: serde_json::Value = serde_json::to_value(&keys).unwrap();
        for k in json.as_array().unwrap() {
            let mut names: Vec<&str> = k.as_object().unwrap().keys().map(String::as_str).collect();
            names.sort_unstable();
            assert_eq!(
                names,
                [
                    "base_url",
                    "created_at",
                    "id",
                    "keychain_ref",
                    "label",
                    "provider",
                    "schema_version"
                ]
            );
            assert!(names
                .iter()
                .all(|n| !n.contains("secret") && !n.contains("token")));
        }
        assert!(db.delete_api_key(&row.id).unwrap());
        assert!(!db.delete_api_key(&row.id).unwrap());
        assert_eq!(db.api_keys().unwrap().len(), 1);
    }

    #[test]
    fn adopt_workspace_moves_rows_and_active_choice() {
        let db = db();
        db.seed_demo().unwrap();
        let tasks_before = db
            .conn()
            .query_row(
                "SELECT count(*) FROM task WHERE workspace_id = 'ws_demo_exampla'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .unwrap();
        db.adopt_workspace("ws_demo_exampla", "6f1c2c1e-0000-4000-8000-000000000001")
            .unwrap();
        let conn = db.conn();
        let moved: i64 = conn.query_row(
            "SELECT count(*) FROM task WHERE workspace_id = '6f1c2c1e-0000-4000-8000-000000000001'", [], |r| r.get(0)).unwrap();
        let old: i64 = conn
            .query_row(
                "SELECT count(*) FROM workspace WHERE id = 'ws_demo_exampla'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        drop(conn);
        assert_eq!(moved, tasks_before);
        assert_eq!(old, 0);
        assert_eq!(
            db.settings().unwrap().active_workspace_id.as_deref(),
            Some("6f1c2c1e-0000-4000-8000-000000000001")
        );
    }

    #[test]
    fn seed_demo_matches_fixtures_and_is_idempotent() {
        let db = db();
        db.seed_demo().unwrap();
        db.seed_demo().unwrap();
        assert_eq!(
            db.captures().unwrap(),
            cledion_schemas::fixtures::captures()
        );
        assert_eq!(db.tasks().unwrap(), cledion_schemas::fixtures::tasks());
        let ws = db.workspaces().unwrap();
        assert_eq!(ws.len(), 1);
        assert_eq!(ws[0].name, "Exampla GmbH");
        assert_eq!(
            db.settings().unwrap().active_workspace_id.as_deref(),
            Some(ws[0].id.as_str())
        );
    }

    #[test]
    fn workspace_summary_counts() {
        let db = db();
        let empty = db.workspace_summary().unwrap();
        assert_eq!(empty.workspace_name, "This computer");
        assert_eq!(empty.tasks_taught, 0);
        assert_eq!(empty.captures_this_month, 0);
        assert_eq!(empty.examples_ready, 0);
        assert_eq!(empty.examples_needed, 0);
        assert!(!empty.setup.signed_in && !empty.setup.model_available);
        assert!(!empty.setup.first_task_recorded && !empty.setup.team_invited);

        db.seed_demo().unwrap();
        db.insert_api_key(ApiKeyRow {
            schema_version: SCHEMA_VERSION.into(),
            id: new_id(),
            provider: Provider::Ollama,
            label: "Local".into(),
            keychain_ref: "ref".into(),
            base_url: None,
            created_at: now_iso(),
        })
        .unwrap();
        db.update_settings(SettingsPatch {
            account_id: Some(Some("acc_1".into())),
            ..Default::default()
        })
        .unwrap();
        {
            let conn = db.conn();
            conn.execute(
                "INSERT INTO frame (id, schema_version, session_id, ordinal, captured_at, kind, \
                 file_path, file_bytes) VALUES ('f1', ?1, 'cap_01jdq8', 0, ?2, 'keyframe', 'f1.cld', 1500)",
                params![SCHEMA_VERSION, now_iso()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO frame (id, schema_version, session_id, ordinal, captured_at, kind, \
                 file_path, file_bytes) VALUES ('f2', ?1, 'cap_01jdq8', 1, ?2, 'click', 'f2.cld', 500)",
                params![SCHEMA_VERSION, now_iso()],
            )
            .unwrap();
        }
        let s = db.workspace_summary().unwrap();
        let fixtures = cledion_schemas::fixtures::tasks();
        assert_eq!(s.schema_version, SCHEMA_VERSION);
        assert_eq!(s.workspace_name, "Exampla GmbH");
        assert_eq!(s.plan, Plan::Basic);
        assert_eq!(s.member_count, 3);
        assert_eq!(s.tasks_taught, fixtures.len() as u32);
        assert_eq!(
            s.examples_ready,
            fixtures.iter().map(|t| t.example_count).sum::<u32>()
        );
        assert_eq!(
            s.examples_needed,
            fixtures
                .iter()
                .map(|t| EXAMPLES_PER_TASK.saturating_sub(t.example_count))
                .sum::<u32>()
        );
        // Fixture captures are dated November 2026; only those in the current month count.
        let month = month_start_iso();
        let expected = cledion_schemas::fixtures::captures()
            .iter()
            .filter(|c| c.started_at.as_str() >= month.as_str())
            .count() as u32;
        assert_eq!(s.captures_this_month, expected);
        assert_eq!(s.local_storage_bytes, 2000);
        assert!(s.setup.signed_in && s.setup.model_available);
        assert!(s.setup.first_task_recorded && s.setup.team_invited);
        assert!(!s.setup.permissions_granted);
    }

    #[test]
    fn delete_all_local_data_keeps_device_id() {
        let db = db();
        let before = db.settings().unwrap();
        db.seed_demo().unwrap();
        db.update_settings(SettingsPatch {
            theme: Some(Theme::Light),
            account_id: Some(Some("acc_1".into())),
            ..Default::default()
        })
        .unwrap();
        db.delete_all_local_data().unwrap();
        assert!(db.captures().unwrap().is_empty());
        assert!(db.tasks().unwrap().is_empty());
        assert!(db.workspaces().unwrap().is_empty());
        let after = db.settings().unwrap();
        assert_eq!(after.device_id, before.device_id);
        assert_eq!(after.account_id, None);
        assert_eq!(after.active_workspace_id, None);
        assert_eq!(after.theme, Theme::System);
        let n: i64 = db
            .conn()
            .query_row("SELECT count(*) FROM example", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn only_an_id_as_new_id_writes_it_is_an_id() {
        let id = new_id();
        assert!(is_id(&id));
        for not_an_id in [
            id.to_lowercase(),
            format!("8{}", &id[1..]),
            format!("{}I", &id[..25]),
            id[..25].to_string(),
        ] {
            assert!(!is_id(&not_an_id), "{not_an_id}");
        }
    }

    #[test]
    fn schemas_are_strict_and_person_free() {
        for schema in [
            schemars::schema_for!(AppSettings),
            schemars::schema_for!(SettingsPatch),
            schemars::schema_for!(WorkspaceRow),
            schemars::schema_for!(ApiKeyRow),
        ] {
            let text = serde_json::to_string(&schema).unwrap();
            assert!(text.contains("\"additionalProperties\":false"));
            for forbidden in ["user_id", "employee", "person", "email", "seat_id"] {
                assert!(!text.contains(forbidden), "{forbidden} in {text}");
            }
        }
    }
}
