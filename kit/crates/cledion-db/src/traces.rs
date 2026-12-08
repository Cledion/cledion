//! Trace sources and traces. A source is a read-only connection to a store of
//! AI traces the customer keeps; a trace is one model call from it, already redacted, with no
//! raw user or session id (see `cledion-traces`).

use cledion_schemas::SCHEMA_VERSION;
use cledion_traces::TraceRow;
use rusqlite::{params, OptionalExtension as _, TransactionBehavior};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use std::collections::BTreeMap;

use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::types::{DbText as _, PrivacyLevel, ReadStatus, StoredContent};
use crate::{new_id, now_iso, text_enum, Db, DbError};

/// SQL for a trace's process: the prompt name (every version is one process), else the key
/// stored at intake. Rows from before prompt versions were folded together group the same.
pub(crate) const PROCESS: &str = "CASE WHEN prompt_name IS NOT NULL AND prompt_name != '' \
    THEN 'prompt:' || prompt_name ELSE coalesce(process_key, 'unkeyed') END";

/// One AI process in the inventory. Everything is about the process and its model calls,
/// never about the people who triggered them.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ProcessRow {
    pub key: String,
    pub label: String,
    pub requests: i64,
    pub requests_per_day: f64,
    pub tokens_in_avg: Option<f64>,
    pub tokens_out_avg: Option<f64>,
    /// Cost per 30 days at the observed rate; `None` when no call has a known cost.
    pub monthly_cost_usd: Option<f64>,
    /// Share of calls whose cost is known (from the source or the price table).
    pub cost_coverage: f64,
    pub models: Vec<ModelShare>,
    pub latency_p50_ms: Option<i64>,
    pub latency_p95_ms: Option<i64>,
    pub error_rate: f64,
    /// Share of calls whose input repeats another call's input exactly.
    pub duplicate_rate: f64,
    pub prompt_versions: Vec<String>,
    /// draft · confirmed, when the process has a card.
    pub card_status: Option<String>,
    /// The newest imported verdict: now · close · not_yet.
    pub verdict: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ModelShare {
    pub model: String,
    pub provider: Option<String>,
    pub share: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct Inventory {
    pub window_days: i64,
    /// The days the traces actually cover inside the window, which rates are divided by.
    pub covered_days: f64,
    pub traces: i64,
    pub requests_per_day: f64,
    pub monthly_cost_usd: Option<f64>,
    pub processes: Vec<ProcessRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct TraceSourceRow {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub base_url: Option<String>,
    /// The Keychain account holding the source's keys; never the keys.
    pub keychain_ref: Option<String>,
    pub consent_at: Option<String>,
    /// new · pulling · ok · error · paused
    pub status: String,
    pub error_code: Option<String>,
    /// The newest trace start time pulled so far; the next pull starts here.
    pub pulled_until: Option<String>,
    pub trace_count: i64,
    pub created_at: String,
    pub updated_at: String,
    /// When the resume point was last reset: traces from before that pull's window may be
    /// missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_reset_at: Option<String>,
    /// Where the next pull would have resumed when the resume point was reset: the missing
    /// traces, if any, lie between it and that reset's next pull start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_reset_from: Option<String>,
}

/// What a new source needs. `consent_sha256` is the hash of the text the user agreed to.
pub struct NewTraceSource<'a> {
    pub workspace_id: Option<&'a str>,
    pub kind: &'a str,
    pub name: &'a str,
    /// The one host an API source calls; `None` for files read from a folder.
    pub base_url: Option<&'a str>,
    /// The Keychain item with the source's keys; `None` for files.
    pub keychain_ref: Option<&'a str>,
    pub consent_sha256: &'a str,
}

/// What one read of a source used, and what came of it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ReadRecord {
    pub id: String,
    pub source_id: String,
    pub privacy_level: PrivacyLevel,
    pub content: StoredContent,
    pub status: ReadStatus,
    /// Stored rows whose content this read cleared.
    pub cleared: u64,
    /// The rows this read stored or cleared, and no later read has since.
    pub rows: u64,
    pub read_at: String,
}

/// Who writes a batch of rows: the read, and how it fingerprints an input.
#[derive(Clone, Copy)]
pub struct Writer<'a> {
    /// The read writing them (`read_record.id`), when one is recorded.
    pub read_id: Option<&'a str>,
    /// An input's keyed fingerprint, kept to count repeats.
    pub fingerprint: &'a dyn Fn(&str) -> String,
}

/// A read of a source: its id, the level it redacts at and whether it stores content.
#[derive(Clone, Copy)]
pub struct NewRead<'a> {
    pub id: &'a str,
    pub level: PrivacyLevel,
    pub content: StoredContent,
}

/// What a read's first write did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    /// Rows not stored before.
    pub inserted: usize,
    /// Stored rows whose content it cleared (content = none).
    pub cleared: usize,
}

/// Rows the input fingerprint backfill reads and writes in one transaction.
pub const FINGERPRINT_BACKFILL_BATCH: usize = 1_000;

/// The backfill's next batch: rows with an input and no fingerprint yet, read through the
/// partial index of exactly those rows (`trace_input_hmac_missing`).
const MISSING_FINGERPRINTS: &str = "SELECT id, input_json FROM trace \
    WHERE input_hmac IS NULL AND input_json IS NOT NULL LIMIT ?1";

const SOURCE_COLUMNS: &str = "id, kind, name, base_url, keychain_ref, consent_at, status, \
    error_code, pulled_until, trace_count, created_at, updated_at, resume_reset_at, \
    resume_reset_from";

fn read_source(r: &rusqlite::Row<'_>) -> rusqlite::Result<TraceSourceRow> {
    Ok(TraceSourceRow {
        id: r.get(0)?,
        kind: r.get(1)?,
        name: r.get(2)?,
        base_url: r.get(3)?,
        keychain_ref: r.get(4)?,
        consent_at: r.get(5)?,
        status: r.get(6)?,
        error_code: r.get(7)?,
        pulled_until: r.get(8)?,
        trace_count: r.get(9)?,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
        resume_reset_at: r.get(12)?,
        resume_reset_from: r.get(13)?,
    })
}

impl Db {
    pub fn insert_trace_source(&self, s: &NewTraceSource<'_>) -> Result<String, DbError> {
        let conn = self.conn();
        let id = new_id();
        let now = now_iso();
        conn.execute(
            "INSERT INTO trace_source (id, schema_version, workspace_id, kind, name, base_url, \
             keychain_ref, consent_at, consent_sha256, status, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'new', ?8, ?8)",
            params![
                id,
                SCHEMA_VERSION,
                s.workspace_id,
                s.kind,
                s.name,
                s.base_url,
                s.keychain_ref,
                now,
                s.consent_sha256
            ],
        )?;
        Ok(id)
    }

    /// The active workspace's sources, oldest first.
    pub fn trace_sources(&self) -> Result<Vec<TraceSourceRow>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {SOURCE_COLUMNS} FROM trace_source WHERE workspace_id IS ?1 \
             ORDER BY created_at, id"
        ))?;
        let rows = stmt.query_map([&ws], read_source)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn trace_source(&self, id: &str) -> Result<Option<TraceSourceRow>, DbError> {
        let conn = self.conn();
        Ok(conn
            .query_row(
                &format!("SELECT {SOURCE_COLUMNS} FROM trace_source WHERE id = ?1"),
                [id],
                read_source,
            )
            .optional()?)
    }

    pub fn set_trace_source_status(
        &self,
        id: &str,
        status: &str,
        error_code: Option<&str>,
    ) -> Result<(), DbError> {
        let conn = self.conn();
        conn.execute(
            "UPDATE trace_source SET status = ?2, error_code = ?3, updated_at = ?4 WHERE id = ?1",
            params![id, status, error_code, now_iso()],
        )?;
        Ok(())
    }

    /// Records the consent to read a source, with the hash of the text agreed to, or clears it
    /// with `None`. A consent already recorded for the same text keeps its time.
    pub fn set_trace_source_consent(
        &self,
        id: &str,
        consent_sha256: Option<&str>,
    ) -> Result<(), DbError> {
        let now = now_iso();
        self.conn().execute(
            "UPDATE trace_source SET \
             consent_at = CASE WHEN ?2 IS NULL THEN NULL \
                 WHEN consent_at IS NOT NULL AND consent_sha256 IS ?2 THEN consent_at \
                 ELSE ?3 END, \
             consent_sha256 = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, consent_sha256, now],
        )?;
        Ok(())
    }

    /// Marks a source as pulling for `owner`. False when `owner` is pulling it already; a pull
    /// another owner left under way is taken over, and its read still under way is marked
    /// abandoned in the same transaction.
    pub fn claim_pull(&self, id: &str, owner: &str) -> Result<bool, DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE trace_source SET status = 'pulling', error_code = NULL, pull_owner = ?2, \
             updated_at = ?3 WHERE id = ?1 AND NOT (status = 'pulling' AND pull_owner IS ?2)",
            params![id, owner, now_iso()],
        )?;
        if changed > 0 {
            abandon_reads_in(&tx, id)?;
        }
        tx.commit()?;
        Ok(changed > 0)
    }

    /// The owner of the source's pull under way, if one is.
    pub fn pull_owner(&self, id: &str) -> Result<Option<String>, DbError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT pull_owner FROM trace_source WHERE id = ?1 AND status = 'pulling'",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .flatten())
    }

    /// Ends `owner`'s pull with `ok` or `error`. False, with nothing written, when no pull is
    /// under way or another owner took it over.
    pub fn end_pull(
        &self,
        id: &str,
        owner: &str,
        status: &str,
        error_code: Option<&str>,
    ) -> Result<bool, DbError> {
        if !matches!(status, "ok" | "error") {
            return Err(DbError::Invalid("pull status"));
        }
        let changed = self.conn().execute(
            "UPDATE trace_source SET status = ?3, error_code = ?4, pull_owner = NULL, \
             updated_at = ?5 WHERE id = ?1 AND status = 'pulling' AND pull_owner = ?2",
            params![id, owner, status, error_code, now_iso()],
        )?;
        Ok(changed > 0)
    }

    /// Stores one page of traces for a source, with or without their content. Rows already
    /// stored (same span id) are skipped. Moves `pulled_until` to the newest start time seen and
    /// refreshes the count. Returns how many rows were new.
    pub fn insert_traces(
        &self,
        source_id: &str,
        rows: &[TraceRow],
        content: StoredContent,
        writer: &Writer<'_>,
    ) -> Result<usize, DbError> {
        Ok(self
            .insert_rows(source_id, rows, None, content, writer, None)?
            .ok_or(DbError::Invalid(
                "an import refused as another engine's pull",
            ))?
            .inserted)
    }

    /// [`Db::insert_traces`] for `owner`'s pull, without moving `pulled_until`: a pull that reads
    /// newest first moves it with [`Db::advance_and_end_read`] once its whole window is stored,
    /// so a pull cut short never resumes past traces it did not read. `None`, with nothing
    /// written, when `owner` no longer owns the pull.
    pub fn insert_pulled_traces(
        &self,
        source_id: &str,
        rows: &[TraceRow],
        content: StoredContent,
        writer: &Writer<'_>,
        owner: &str,
    ) -> Result<Option<usize>, DbError> {
        Ok(self
            .insert_rows(source_id, rows, Some(owner), content, writer, None)?
            .map(|w| w.inserted))
    }

    /// Records the read `read` of `source_id` with `status` and no rows: a read that stopped
    /// before its first write. False, with nothing written, when `pull_owner` no longer owns the
    /// pull: a pull that lost its source records no read.
    pub fn insert_read_record(
        &self,
        source_id: &str,
        read: &NewRead<'_>,
        status: ReadStatus,
        pull_owner: Option<&str>,
    ) -> Result<bool, DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(owner) = pull_owner {
            if !owns_pull(&tx, source_id, owner)? {
                return Ok(false);
            }
        }
        insert_read_record(&tx, source_id, read, status)?;
        tx.commit()?;
        Ok(true)
    }

    /// The first write of the read `read`, in one transaction: its record, under way; under none,
    /// the content earlier reads stored for `source_id` nulled, each row cleared marked with the
    /// read; then `rows`, as [`Db::insert_traces`] stores them (or, for `pull_owner`'s pull,
    /// [`Db::insert_pulled_traces`]). A read that fails before it writes leaves the store as it
    /// was. `None`, with nothing written, when `pull_owner` no longer owns the pull. A read with no
    /// pull takes its source over: the source's reads still under way are marked abandoned, as a
    /// pull's claim marks them.
    pub fn begin_read(
        &self,
        source_id: &str,
        read: &NewRead<'_>,
        rows: &[TraceRow],
        pull_owner: Option<&str>,
        fingerprint: &dyn Fn(&str) -> String,
    ) -> Result<Option<Written>, DbError> {
        let writer = Writer {
            read_id: Some(read.id),
            fingerprint,
        };
        self.insert_rows(
            source_id,
            rows,
            pull_owner,
            read.content,
            &writer,
            Some(read),
        )
    }

    /// Ends the read `id`: done, or failed part way. A read marked abandoned while it ran (another
    /// read of its source began) still ends so. The read of `pull_owner`'s pull ends only while
    /// that pull is still its owner's: otherwise it stays as it is. False when it wrote nothing.
    pub fn end_read_record(
        &self,
        id: &str,
        status: ReadStatus,
        pull_owner: Option<&str>,
    ) -> Result<bool, DbError> {
        Ok(end_read_in(&self.conn(), id, status, pull_owner)?)
    }

    /// Gives each row stored before the input fingerprint existed its fingerprint, at most
    /// [`FINGERPRINT_BACKFILL_BATCH`] rows to a transaction. A batch takes the write lock before
    /// it reads, so a write another connection commits cannot fail it; a store with nothing to
    /// fill is only read. Returns how many rows it filled.
    pub fn backfill_input_fingerprints(
        &self,
        fingerprint: &dyn Fn(&str) -> String,
    ) -> Result<usize, DbError> {
        let batch = i64::try_from(FINGERPRINT_BACKFILL_BATCH).unwrap_or(i64::MAX);
        let mut filled = 0;
        loop {
            let mut conn = self.conn();
            let pending = conn
                .query_row(MISSING_FINGERPRINTS, [1], |r| r.get::<_, String>(0))
                .optional()?;
            if pending.is_none() {
                return Ok(filled);
            }
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let missing: Vec<(String, String)> = {
                let mut stmt = tx.prepare(MISSING_FINGERPRINTS)?;
                let rows = stmt.query_map([batch], |r| Ok((r.get(0)?, r.get(1)?)))?;
                rows.collect::<Result<_, _>>()?
            };
            {
                let mut stmt = tx.prepare("UPDATE trace SET input_hmac = ?2 WHERE id = ?1")?;
                for (id, input) in &missing {
                    stmt.execute(params![id, fingerprint(input)])?;
                }
            }
            tx.commit()?;
            filled += missing.len();
            if missing.len() < FINGERPRINT_BACKFILL_BATCH {
                return Ok(filled);
            }
        }
    }

    /// The active workspace's read records, oldest first.
    pub fn read_records(&self) -> Result<Vec<ReadRecord>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT r.id, r.source_id, r.privacy_level, r.content, r.status, r.cleared, \
             (SELECT count(*) FROM trace t WHERE t.read_id = r.id), r.read_at \
             FROM read_record r WHERE r.workspace_id IS ?1 ORDER BY r.read_at, r.rowid",
        )?;
        let rows = stmt.query_map([ws], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        let count = |n: i64| u64::try_from(n).unwrap_or(0);
        rows.map(|row| {
            let (id, source_id, level, content, status, cleared, written, read_at) = row?;
            Ok(ReadRecord {
                id,
                source_id,
                privacy_level: text_enum("read_record.privacy_level", level)?,
                content: text_enum("read_record.content", content)?,
                status: text_enum("read_record.status", status)?,
                cleared: count(cleared),
                rows: count(written),
                read_at,
            })
        })
        .collect()
    }

    /// Rows written by a pull (`pull_owner`) leave `pulled_until` as it is, and are written only
    /// while the pull is its owner's, checked in the transaction that writes them.
    fn insert_rows(
        &self,
        source_id: &str,
        rows: &[TraceRow],
        pull_owner: Option<&str>,
        content: StoredContent,
        writer: &Writer<'_>,
        begins: Option<&NewRead<'_>>,
    ) -> Result<Option<Written>, DbError> {
        let kept = |text: &Option<String>| match content {
            StoredContent::Redacted => text.clone(),
            StoredContent::None => None,
        };
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(owner) = pull_owner {
            if !owns_pull(&tx, source_id, owner)? {
                return Ok(None);
            }
        }
        let mut cleared = 0;
        if let Some(read) = begins {
            if pull_owner.is_none() {
                abandon_reads_in(&tx, source_id)?;
            }
            insert_read_record(&tx, source_id, read, ReadStatus::Reading)?;
            if read.content == StoredContent::None {
                cleared = tx.execute(
                    "UPDATE trace SET system_text = NULL, input_json = NULL, tools_json = NULL, \
                     output_json = NULL, read_id = ?2 WHERE source_id = ?1 AND \
                     (system_text IS NOT NULL OR input_json IS NOT NULL \
                     OR tools_json IS NOT NULL OR output_json IS NOT NULL)",
                    params![source_id, read.id],
                )?;
                tx.execute(
                    "UPDATE read_record SET cleared = ?2 WHERE id = ?1",
                    params![read.id, i64::try_from(cleared).unwrap_or(i64::MAX)],
                )?;
            }
        }
        let ws: Option<String> = tx.query_row(
            "SELECT workspace_id FROM trace_source WHERE id = ?1",
            [source_id],
            |r| r.get(0),
        )?;
        let now = now_iso();
        let mut inserted = 0;
        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO trace (id, schema_version, source_id, workspace_id, \
                 external_trace_id, external_span_id, process_key, prompt_name, prompt_version, \
                 span_name, provider, model, system_text, input_json, tools_json, output_json, \
                 tokens_in, tokens_out, cost_usd, latency_ms, status, split_group, \
                 redaction_count, started_at, created_at, user_group, session_group, \
                 input_hmac, read_id) VALUES \
                 (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
                 ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29)",
            )?;
            for t in rows {
                inserted += stmt.execute(params![
                    new_id(),
                    SCHEMA_VERSION,
                    source_id,
                    ws,
                    t.external_trace_id,
                    t.external_span_id,
                    t.process_key,
                    t.prompt_name,
                    t.prompt_version,
                    t.span_name,
                    t.provider,
                    t.model,
                    kept(&t.system_text),
                    kept(&t.input_json),
                    kept(&t.tools_json),
                    kept(&t.output_json),
                    t.tokens_in,
                    t.tokens_out,
                    t.cost_usd,
                    t.latency_ms,
                    if t.is_error { "error" } else { "ok" },
                    t.split_group,
                    t.redaction_count,
                    t.started_at,
                    now,
                    t.user_group,
                    t.session_group,
                    t.input_json.as_deref().map(writer.fingerprint),
                    writer.read_id,
                ])?;
            }
        }
        tx.execute(
            if pull_owner.is_none() {
                "UPDATE trace_source SET \
                 trace_count = (SELECT count(*) FROM trace WHERE source_id = ?1), \
                 pulled_until = (SELECT max(started_at) FROM trace WHERE source_id = ?1), \
                 updated_at = ?2 WHERE id = ?1"
            } else {
                "UPDATE trace_source SET \
                 trace_count = (SELECT count(*) FROM trace WHERE source_id = ?1), \
                 updated_at = ?2 WHERE id = ?1"
            },
            params![source_id, now],
        )?;
        tx.commit()?;
        Ok(Some(Written { inserted, cleared }))
    }

    /// Where a pull of the source starts, kept in `pull_cursor` until the pull completes: the
    /// start of a pull already under way, else the newest trace of the last complete pull, else
    /// `window_start`. A pull cut short and run again later reads from the same point. A stored
    /// point later than `now` (written by an older version, or before the clock moved back) is
    /// passed over, so a pull never starts in the future and misses the traces up to now.
    /// The last complete pull's point wins over the window, however short the window is.
    /// `None`, with nothing written, when `owner` no longer owns the pull or the source is gone.
    pub fn pull_start(
        &self,
        source_id: &str,
        owner: &str,
        window_start: &str,
        now: OffsetDateTime,
    ) -> Result<Option<String>, DbError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let found: Option<(Option<String>, Option<String>, bool)> = tx
            .query_row(
                "SELECT pull_cursor, pulled_until, status = 'pulling' AND pull_owner IS ?2 \
                 FROM trace_source WHERE id = ?1",
                params![source_id, owner],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((cursor, until, true)) = found else {
            return Ok(None);
        };
        let not_after_now = |t: &String| OffsetDateTime::parse(t, &Rfc3339).is_ok_and(|t| t <= now);
        let from = [cursor, until]
            .into_iter()
            .flatten()
            .find(not_after_now)
            .unwrap_or_else(|| window_start.to_string());
        tx.execute(
            "UPDATE trace_source SET pull_cursor = ?2 WHERE id = ?1",
            params![source_id, from],
        )?;
        tx.commit()?;
        Ok(Some(from))
    }

    /// Moves `pulled_until` to `newest`, the newest start time the completed pull read (rows
    /// already stored included), never past `now`, and clears the start of that pull. A pull that
    /// read nothing leaves `pulled_until` as it was, unset after a reset, since traces stored
    /// before may be older than a backlog it skipped. A trace dated after `now` stays stored,
    /// and the next pull reads from `now` again, so a source's wrong clock skips nothing.
    /// The pull's read `read`, if given, ends done in the same transaction, so a take-over leaves
    /// both or neither. False, with nothing written, when `owner` no longer owns the pull.
    pub fn advance_and_end_read(
        &self,
        source_id: &str,
        owner: &str,
        newest: Option<&str>,
        now: OffsetDateTime,
        read: Option<&str>,
    ) -> Result<bool, DbError> {
        let now = now.to_offset(time::UtcOffset::UTC);
        let now = now.replace_nanosecond(0).unwrap_or(now);
        let bound = match newest {
            Some(t) if OffsetDateTime::parse(t, &Rfc3339).is_ok_and(|t| t <= now) => {
                Some(t.to_string())
            }
            Some(_) => Some(now.format(&Rfc3339).map_err(|_| DbError::Invalid("now"))?),
            None => None,
        };
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let advanced = tx.execute(
            "UPDATE trace_source SET pulled_until = coalesce(?2, pulled_until), \
             pull_cursor = NULL, updated_at = ?3 \
             WHERE id = ?1 AND status = 'pulling' AND pull_owner = ?4",
            params![source_id, bound, now_iso(), owner],
        )? > 0;
        let ended = match read {
            Some(id) => advanced && end_read_in(&tx, id, ReadStatus::Done, Some(owner))?,
            None => advanced,
        };
        if !ended {
            return Ok(false);
        }
        tx.commit()?;
        Ok(true)
    }

    /// Drops the start kept for `owner`'s pull, so the next pull starts where [`Db::pull_start`]
    /// would with no pull under way. False, with nothing written, when `owner` no longer owns
    /// the pull.
    pub fn drop_pull_start(&self, source_id: &str, owner: &str) -> Result<bool, DbError> {
        let changed = self.conn().execute(
            "UPDATE trace_source SET pull_cursor = NULL, updated_at = ?2 \
             WHERE id = ?1 AND status = 'pulling' AND pull_owner = ?3",
            params![source_id, now_iso(), owner],
        )?;
        Ok(changed > 0)
    }

    /// Clears the source's resume point (`pulled_until` and any kept start) and records `at`
    /// as the time it was reset, with the point it cleared (`resume_reset_from`; a reset that
    /// finds none keeps the one an earlier reset cleared). False, with nothing written, while a
    /// pull is under way.
    pub fn reset_resume_point(&self, source_id: &str, at: &str) -> Result<bool, DbError> {
        let changed = self.conn().execute(
            "UPDATE trace_source SET \
             resume_reset_from = coalesce(pull_cursor, pulled_until, resume_reset_from), \
             pulled_until = NULL, pull_cursor = NULL, \
             resume_reset_at = ?2, updated_at = ?3 WHERE id = ?1 AND status != 'pulling'",
            params![source_id, at, now_iso()],
        )?;
        Ok(changed > 0)
    }

    /// Removes a source and its traces. Returns its Keychain account so the caller can delete
    /// the keys too.
    pub fn delete_trace_source(&self, id: &str) -> Result<Option<String>, DbError> {
        let conn = self.conn();
        let keychain_ref: Option<Option<String>> = conn
            .query_row(
                "SELECT keychain_ref FROM trace_source WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        conn.execute("DELETE FROM trace_source WHERE id = ?1", [id])?;
        Ok(keychain_ref.flatten())
    }

    /// Every row stored for a source, oldest first, as it was stored: what `probe` counts an
    /// API source's fields over.
    pub fn source_traces(&self, source_id: &str) -> Result<Vec<TraceRow>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT external_trace_id, external_span_id, process_key, prompt_name, \
             prompt_version, span_name, provider, model, system_text, input_json, tools_json, \
             output_json, tokens_in, tokens_out, cost_usd, latency_ms, status, split_group, \
             user_group, session_group, redaction_count, started_at FROM trace \
             WHERE source_id = ?1 ORDER BY started_at, external_span_id",
        )?;
        let rows = stmt.query_map([source_id], |r| {
            Ok(TraceRow {
                external_trace_id: r.get(0)?,
                external_span_id: r.get(1)?,
                process_key: r.get(2)?,
                prompt_name: r.get(3)?,
                prompt_version: r.get(4)?,
                span_name: r.get(5)?,
                provider: r.get(6)?,
                model: r.get(7)?,
                system_text: r.get(8)?,
                input_json: r.get(9)?,
                tools_json: r.get(10)?,
                output_json: r.get(11)?,
                tokens_in: r.get(12)?,
                cache_read_tokens: None,
                cache_write_tokens: None,
                tokens_out: r.get(13)?,
                cost_usd: r.get(14)?,
                latency_ms: r.get(15)?,
                is_error: r.get::<_, String>(16)? == "error",
                split_group: r.get(17)?,
                user_group: r.get(18)?,
                session_group: r.get(19)?,
                redaction_count: r.get(20)?,
                started_at: r.get(21)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// The calls of one source, provider and model: how many are stored, how many of them hold any
/// prompt or answer content, and the items redacted from them. It holds no content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCount {
    pub source_id: String,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub calls: u64,
    pub with_content: u64,
    pub redactions: u64,
}

impl Db {
    /// [`StoredCount`] for every source, provider and model, counted in SQL: no content column is
    /// read into memory.
    pub fn stored_counts(&self) -> Result<Vec<StoredCount>, DbError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT source_id, provider, model, COUNT(*), \
             SUM(CASE WHEN system_text IS NOT NULL OR input_json IS NOT NULL \
             OR tools_json IS NOT NULL OR output_json IS NOT NULL THEN 1 ELSE 0 END), \
             COALESCE(SUM(redaction_count), 0) FROM trace \
             GROUP BY source_id, provider, model ORDER BY source_id, provider, model",
        )?;
        let count = |n: i64| u64::try_from(n).unwrap_or(0);
        let rows = stmt.query_map([], |r| {
            Ok(StoredCount {
                source_id: r.get(0)?,
                provider: r.get(1)?,
                model: r.get(2)?,
                calls: count(r.get(3)?),
                with_content: count(r.get(4)?),
                redactions: count(r.get(5)?),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// The inventory's rows: the active workspace's traces from `?2` to `?3`.
const IN_WINDOW: &str = "workspace_id IS ?1 AND started_at >= ?2 AND started_at <= ?3";

impl Db {
    /// The active workspace's AI processes over the last `window_days`, most expensive first
    /// (then busiest). Rates are per covered day, so a source pulled for a week is not read
    /// as a quiet month.
    pub fn process_inventory(&self, window_days: i64) -> Result<Inventory, DbError> {
        self.process_inventory_at(window_days, OffsetDateTime::now_utc())
    }

    /// [`Db::process_inventory`] as seen at `now`: the window ends there, and a trace that
    /// started after `now` is not counted.
    pub fn process_inventory_at(
        &self,
        window_days: i64,
        now: OffsetDateTime,
    ) -> Result<Inventory, DbError> {
        let ws = self.settings()?.active_workspace_id;
        // The store writes times in UTC and compares them as text, so the bounds must be UTC too.
        let now = now.to_offset(time::UtcOffset::UTC);
        let since = (now - Duration::days(window_days))
            .format(&Rfc3339)
            .unwrap_or_default();
        let until = now
            .replace_nanosecond(0)
            .unwrap_or(now)
            .format(&Rfc3339)
            .unwrap_or_default();
        let conn = self.conn();

        let (first, total): (Option<String>, i64) = conn.query_row(
            &format!("SELECT min(started_at), count(*) FROM trace WHERE {IN_WINDOW}"),
            params![ws, since, until],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let covered_days = first
            .as_deref()
            .and_then(|f| OffsetDateTime::parse(f, &Rfc3339).ok())
            .map(|f| ((now - f).as_seconds_f64() / 86_400.0).clamp(1.0, window_days as f64))
            .unwrap_or(1.0);
        let per_month = 30.0 / covered_days;

        // Repeats are counted by the input's keyed fingerprint, kept with or without content.
        let mut stmt = conn.prepare(&format!(
            "SELECT {PROCESS} AS k, count(*), avg(tokens_in), avg(tokens_out), sum(cost_usd), \
             count(cost_usd), sum(status = 'error'), \
             count(input_hmac) - count(DISTINCT input_hmac), min(started_at), max(started_at) \
             FROM trace WHERE {IN_WINDOW} GROUP BY k"
        ))?;
        let mut processes: Vec<ProcessRow> = stmt
            .query_map(params![ws, since, until], |r| {
                let key: String = r.get(0)?;
                let requests: i64 = r.get(1)?;
                let cost_sum: Option<f64> = r.get(4)?;
                let costed: i64 = r.get(5)?;
                let n = requests.max(1) as f64;
                // Calls without a cost are priced at the average of those with one.
                let monthly = cost_sum
                    .filter(|_| costed > 0)
                    .map(|c| c / costed as f64 * n * per_month);
                Ok(ProcessRow {
                    label: cledion_traces::process_label(&key),
                    key,
                    requests,
                    requests_per_day: requests as f64 / covered_days,
                    tokens_in_avg: r.get(2)?,
                    tokens_out_avg: r.get(3)?,
                    monthly_cost_usd: monthly,
                    cost_coverage: costed as f64 / n,
                    models: Vec::new(),
                    latency_p50_ms: None,
                    latency_p95_ms: None,
                    error_rate: r.get::<_, i64>(6)? as f64 / n,
                    duplicate_rate: r.get::<_, i64>(7)? as f64 / n,
                    prompt_versions: Vec::new(),
                    card_status: None,
                    verdict: None,
                    first_seen: r.get(8)?,
                    last_seen: r.get(9)?,
                })
            })?
            .collect::<Result<_, _>>()?;

        let mut models: BTreeMap<String, Vec<ModelShare>> = BTreeMap::new();
        let mut stmt = conn.prepare(&format!(
            "SELECT {PROCESS} AS k, coalesce(model, 'unknown'), max(provider), count(*) \
             FROM trace WHERE {IN_WINDOW} GROUP BY k, 2 \
             ORDER BY k, 4 DESC"
        ))?;
        for row in stmt.query_map(params![ws, since, until], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })? {
            let (k, model, provider, count) = row?;
            models.entry(k).or_default().push(ModelShare {
                model,
                provider,
                share: count as f64,
            });
        }

        let mut versions: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut stmt = conn.prepare(&format!(
            "SELECT DISTINCT {PROCESS} AS k, prompt_version FROM trace \
             WHERE {IN_WINDOW} AND prompt_version IS NOT NULL \
             ORDER BY k, CAST(prompt_version AS INTEGER), prompt_version"
        ))?;
        for row in stmt.query_map(params![ws, since, until], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })? {
            let (k, v) = row?;
            versions.entry(k).or_default().push(v);
        }

        let mut latencies: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        let mut stmt = conn.prepare(&format!(
            "SELECT {PROCESS} AS k, latency_ms FROM trace WHERE {IN_WINDOW} \
             AND latency_ms IS NOT NULL ORDER BY k, latency_ms"
        ))?;
        for row in stmt.query_map(params![ws, since, until], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })? {
            let (k, ms) = row?;
            latencies.entry(k).or_default().push(ms);
        }

        let mut cards: BTreeMap<String, String> = BTreeMap::new();
        let mut stmt =
            conn.prepare("SELECT process_key, status FROM process_card WHERE workspace_id IS ?1")?;
        for row in stmt.query_map(params![ws], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })? {
            let (k, status) = row?;
            cards.insert(k, status);
        }

        let mut decisions: BTreeMap<String, String> = BTreeMap::new();
        let mut stmt = conn.prepare(
            "SELECT process_key, decision FROM verdict WHERE workspace_id IS ?1 \
             ORDER BY imported_at, id",
        )?;
        for row in stmt.query_map(params![ws], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })? {
            let (k, d) = row?;
            decisions.insert(k, d);
        }

        for p in &mut processes {
            p.card_status = cards.remove(&p.key);
            p.verdict = decisions.remove(&p.key);
            if let Some(mut m) = models.remove(&p.key) {
                let n = m.iter().map(|s| s.share).sum::<f64>().max(1.0);
                m.iter_mut().for_each(|s| s.share /= n);
                p.models = m;
            }
            p.prompt_versions = versions.remove(&p.key).unwrap_or_default();
            if let Some(sorted) = latencies.get(&p.key) {
                p.latency_p50_ms = percentile(sorted, 0.50);
                p.latency_p95_ms = percentile(sorted, 0.95);
            }
        }
        processes.sort_by(|a, b| {
            b.monthly_cost_usd
                .unwrap_or(-1.0)
                .total_cmp(&a.monthly_cost_usd.unwrap_or(-1.0))
                .then(b.requests.cmp(&a.requests))
        });

        let costs: Vec<f64> = processes
            .iter()
            .filter_map(|p| p.monthly_cost_usd)
            .collect();
        Ok(Inventory {
            window_days,
            covered_days,
            traces: total,
            requests_per_day: total as f64 / covered_days,
            monthly_cost_usd: (!costs.is_empty()).then(|| costs.iter().sum()),
            processes,
        })
    }
}

/// Nearest-rank percentile of an ascending slice.
fn percentile(sorted: &[i64], q: f64) -> Option<i64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((q * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len());
    Some(sorted[rank - 1])
}

/// Whether `owner` still owns the source's pull under way; false for a source deleted since.
fn owns_pull(conn: &rusqlite::Connection, source_id: &str, owner: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM trace_source \
         WHERE id = ?1 AND status = 'pulling' AND pull_owner IS ?2)",
        params![source_id, owner],
        |r| r.get(0),
    )
}

/// Marks `source`'s reads still under way abandoned, at a take-over of the source: a pull's
/// claim, or a read with no pull beginning. Opening the store marks none, since a read with no
/// owner may still be running.
fn abandon_reads_in(conn: &rusqlite::Connection, source: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE read_record SET status = ?1 WHERE status = ?2 AND source_id = ?3",
        params![
            ReadStatus::Abandoned.as_db(),
            ReadStatus::Reading.as_db(),
            source
        ],
    )?;
    Ok(())
}

/// [`Db::end_read_record`] on `conn`.
fn end_read_in(
    conn: &rusqlite::Connection,
    id: &str,
    status: ReadStatus,
    pull_owner: Option<&str>,
) -> rusqlite::Result<bool> {
    let changed = conn.execute(
        "UPDATE read_record SET status = ?2 WHERE id = ?1 AND status IN (?3, ?4) \
         AND (?5 IS NULL OR EXISTS (SELECT 1 FROM trace_source s \
         WHERE s.id = read_record.source_id AND s.status = 'pulling' AND s.pull_owner IS ?5))",
        params![
            id,
            status.as_db(),
            ReadStatus::Reading.as_db(),
            ReadStatus::Abandoned.as_db(),
            pull_owner
        ],
    )?;
    Ok(changed > 0)
}

/// Records the read `read` of `source_id` with `status`.
fn insert_read_record(
    conn: &rusqlite::Connection,
    source_id: &str,
    read: &NewRead<'_>,
    status: ReadStatus,
) -> Result<(), DbError> {
    conn.execute(
        "INSERT INTO read_record (id, schema_version, workspace_id, source_id, \
         privacy_level, content, status, read_at) VALUES (?1, ?2, \
         (SELECT workspace_id FROM trace_source WHERE id = ?3), ?3, ?4, ?5, ?6, ?7)",
        params![
            read.id,
            SCHEMA_VERSION,
            source_id,
            read.level.as_db(),
            read.content.as_db(),
            status.as_db(),
            now_iso()
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::types::WorkspaceRow;
    use crate::Db;
    use cledion_schemas::{Plan, SCHEMA_VERSION};
    use cledion_traces::TraceRow;

    use super::{NewTraceSource, StoredContent, Writer};
    use time::format_description::well_known::Rfc3339;
    use time::OffsetDateTime;

    fn same(text: &str) -> String {
        text.to_string()
    }

    /// Rows written outside a read, each input its own fingerprint.
    fn plain() -> Writer<'static> {
        Writer {
            read_id: None,
            fingerprint: &same,
        }
    }

    fn row(span: &str, at: &str) -> TraceRow {
        TraceRow {
            external_trace_id: format!("tr-{span}"),
            external_span_id: span.into(),
            process_key: Some("prompt:invoice-extract@3".into()),
            prompt_name: Some("invoice-extract".into()),
            prompt_version: Some("3".into()),
            span_name: Some("invoice-extract".into()),
            provider: Some("anthropic".into()),
            model: Some("claude-sonnet-5-5".into()),
            system_text: Some("Extract the invoice fields.".into()),
            input_json: Some("{\"messages\":[]}".into()),
            tools_json: None,
            output_json: Some("{}".into()),
            tokens_in: Some(800),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(60),
            cost_usd: Some(0.003),
            latency_ms: Some(1200),
            is_error: false,
            split_group: Some("0f".repeat(16)),
            user_group: Some("0f".repeat(16)),
            session_group: Some("1e".repeat(16)),
            redaction_count: 1,
            started_at: at.into(),
        }
    }

    #[test]
    fn a_sources_rows_are_read_back_as_stored_and_no_other_sources() {
        let db = Db::open_in_memory(&"11".repeat(32)).unwrap();
        let source = |name: &str| {
            db.insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "langfuse",
                name,
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap()
        };
        let (a, b) = (source("A"), source("B"));
        let mut failed = row("o2", "2026-11-20T09:00:00Z");
        failed.is_error = true;
        failed.input_json = None;
        failed.cost_usd = None;
        failed.user_group = None;
        let stored = [failed, row("o1", "2026-11-21T09:00:00Z")];
        db.insert_traces(
            &a,
            &[stored[1].clone(), stored[0].clone()],
            StoredContent::Redacted,
            &plain(),
        )
        .unwrap();
        db.insert_traces(
            &b,
            &[row("o3", "2026-11-22T09:00:00Z")],
            StoredContent::Redacted,
            &plain(),
        )
        .unwrap();
        assert_eq!(db.source_traces(&a).unwrap(), stored, "oldest first");
        assert_eq!(db.source_traces(&b).unwrap().len(), 1);
        assert!(db.source_traces("no-such-source").unwrap().is_empty());
    }

    #[test]
    fn stored_counts_count_content_without_reading_it() {
        let db = Db::open_in_memory(&"11".repeat(32)).unwrap();
        let source = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "otel",
                name: "A",
                base_url: None,
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let mut bare = row("o2", "2026-11-20T09:00:00Z");
        bare.system_text = None;
        bare.input_json = None;
        bare.output_json = None;
        bare.redaction_count = 0;
        let mut tools_only = row("o3", "2026-11-20T10:00:00Z");
        tools_only.system_text = None;
        tools_only.input_json = None;
        tools_only.output_json = None;
        tools_only.tools_json = Some("[]".into());
        db.insert_traces(
            &source,
            &[row("o1", "2026-11-21T09:00:00Z"), bare, tools_only],
            StoredContent::Redacted,
            &plain(),
        )
        .unwrap();
        let counts = db.stored_counts().unwrap();
        // Every member named: the row type has no content field to read.
        let [super::StoredCount {
            source_id,
            provider,
            model,
            calls,
            with_content,
            redactions,
        }] = counts.as_slice()
        else {
            panic!("one group: {counts:?}");
        };
        assert_eq!(source_id, &source);
        assert_eq!(provider.as_deref(), Some("anthropic"));
        assert_eq!(model.as_deref(), Some("claude-sonnet-5-5"));
        assert_eq!((*calls, *with_content, *redactions), (3, 2, 2));
    }

    #[test]
    fn sources_store_traces_once_and_track_progress() {
        let db = Db::open_in_memory(&"11".repeat(32)).unwrap();
        db.upsert_workspace(WorkspaceRow {
            schema_version: SCHEMA_VERSION.into(),
            id: "ws_a".into(),
            name: "Exampla GmbH".into(),
            plan: Plan::Basic,
            plan_fetched_at: None,
            role: "owner".into(),
            sync_task_metadata: false,
            member_count: 1,
        })
        .unwrap();
        db.set_active_workspace("ws_a").unwrap();
        let id = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: Some("ws_a"),
                kind: "langfuse",
                name: "Langfuse EU",
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: Some("trace-source:x"),
                consent_sha256: "ab",
            })
            .unwrap();
        let first = [
            row("o1", "2026-11-20T09:00:00Z"),
            row("o2", "2026-11-21T09:00:00Z"),
        ];
        assert_eq!(
            db.insert_traces(&id, &first, StoredContent::Redacted, &plain())
                .unwrap(),
            2
        );
        assert_eq!(
            db.insert_traces(&id, &first, StoredContent::Redacted, &plain())
                .unwrap(),
            0,
            "same spans are skipped"
        );
        assert_eq!(
            db.insert_traces(
                &id,
                &[row("o3", "2026-11-22T09:00:00Z")],
                StoredContent::Redacted,
                &plain()
            )
            .unwrap(),
            1
        );

        let sources = db.trace_sources().unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].trace_count, 3);
        assert_eq!(
            sources[0].pulled_until.as_deref(),
            Some("2026-11-22T09:00:00Z")
        );
        assert!(sources[0].consent_at.is_some());

        assert_eq!(
            db.delete_trace_source(&id).unwrap().as_deref(),
            Some("trace-source:x")
        );
        assert!(db.trace_sources().unwrap().is_empty());
    }

    #[test]
    fn cards_draft_edit_confirm_and_show_in_the_inventory() {
        use crate::{CardDraftRow, CardField, CardPatch};
        let db = Db::open_in_memory(&"22".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "langfuse",
                name: "Langfuse",
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: Some("trace-source:y"),
                consent_sha256: "ab",
            })
            .unwrap();
        let mut rows: Vec<TraceRow> = (0..30)
            .map(|i| {
                let mut r = row(
                    &format!("s{i:02}"),
                    &format!("2026-11-{:02}T09:00:00Z", 1 + i % 28),
                );
                r.input_json = Some(format!("{{\"n\":{}}}", i % 25));
                r
            })
            .collect();
        rows[3].is_error = true;
        db.insert_traces(&src, &rows, StoredContent::Redacted, &plain())
            .unwrap();

        let key = "prompt:invoice-extract";
        let sample = db.process_sample(key, 12).unwrap();
        assert_eq!(sample.len(), 12);
        assert!(
            sample.iter().any(|s| s.status == "error"),
            "the one error is sampled"
        );
        let ok: Vec<_> = sample.iter().filter(|s| s.status == "ok").collect();
        let inputs: std::collections::HashSet<_> =
            ok.iter().map(|s| s.input_json.clone()).collect();
        assert_eq!(inputs.len(), ok.len(), "repeated inputs are left out");

        assert!(db.process_card(key).unwrap().is_none());
        let field = CardField {
            name: "supplier".into(),
            kind: "text".into(),
            required: true,
            description: "who sent the invoice".into(),
            path: None,
            item: None,
            key: false,
        };
        let draft = CardDraftRow {
            task: "Extract the supplier from an invoice".into(),
            input_kind: "text".into(),
            output_kind: "json".into(),
            input_fields: vec![],
            output_fields: vec![field],
            rules: vec![],
            error_cost: Some("high".into()),
            error_cost_note: "".into(),
            labelers: "".into(),
            open_questions: vec![],
            sample_trace_ids: sample.iter().map(|s| s.id.clone()).collect(),
            drafted_with: "anthropic:claude-sonnet-5-5".into(),
            prompt_sha: "x".into(),
            tokens_in: 9000,
            tokens_out: 700,
            cost_usd: Some(0.04),
        };
        let card = db.save_card_draft(key, &draft).unwrap();
        assert_eq!(card.status, "draft");
        assert_eq!(card.data_rights, "unknown");
        assert_eq!(
            db.process_inventory(36_500).unwrap().processes[0]
                .card_status
                .as_deref(),
            Some("draft")
        );

        let missing = db.confirm_card(key).unwrap().unwrap_err();
        assert_eq!(missing, vec!["labelers", "data_rights"]);

        let mut patch = CardPatch {
            task: card.task.clone(),
            input_kind: card.input_kind.clone(),
            output_kind: card.output_kind.clone(),
            input_fields: card.input_fields.clone(),
            output_fields: card.output_fields.clone(),
            rules: card.rules.clone(),
            error_cost: card.error_cost.clone(),
            error_cost_note: card.error_cost_note.clone(),
            labelers: "accounts payable".into(),
            data_rights: "allowed".into(),
            data_rights_note: "DPA section 4".into(),
            users_are_subjects: true,
            open_questions: vec![],
        };
        db.update_card(key, &patch).unwrap();
        let confirmed = db.confirm_card(key).unwrap().unwrap();
        assert_eq!(confirmed.status, "confirmed");
        assert!(confirmed.users_are_subjects);
        assert!(confirmed.confirmed_at.is_some());

        // A new draft keeps the person's data rights and returns the card to draft.
        let again = db.save_card_draft(key, &draft).unwrap();
        assert_eq!(again.status, "draft");
        assert_eq!(again.data_rights, "allowed");

        patch.data_rights = "maybe".into();
        assert!(db.update_card(key, &patch).is_err());
        assert!(db.update_card("prompt:nope", &patch).is_err());
    }

    #[test]
    fn test_sets_read_the_process_and_store_frozen_versions() {
        use crate::NewTestSet;
        let db = Db::open_in_memory(&"33".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "langfuse",
                name: "Langfuse",
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: Some("trace-source:z"),
                consent_sha256: "ab",
            })
            .unwrap();
        let mut rows = vec![
            row("b", "2026-11-20T09:00:00Z"),
            row("a", "2026-11-02T09:00:00Z"),
            row("c", "2026-11-21T09:00:00Z"),
        ];
        rows[2].prompt_name = Some("support-routing".into());
        db.insert_traces(&src, &rows, StoredContent::Redacted, &plain())
            .unwrap();
        let traces = db.process_traces("prompt:invoice-extract").unwrap();
        assert_eq!(traces.len(), 2);
        assert_eq!(traces[0].started_at, "2026-11-02T09:00:00Z", "oldest first");
        assert_eq!(traces[0].external_trace_id, "tr-a");

        let key = "prompt:invoice-extract";
        assert_eq!(db.next_test_set_version(key).unwrap(), 1);
        let set = db
            .insert_test_set(&NewTestSet {
                id: "ts1",
                process_key: key,
                version: 1,
                cutoff_at: "2026-11-17T00:00:00Z",
                window_weeks: 2,
                cases_sha256: "ff",
                manifest: "{}\n",
                created_at: "2026-11-30T12:00:00Z",
                cases: vec![
                    (traces[1].id.clone(), "{\"n\":2}".into()),
                    (traces[0].id.clone(), "{\"n\":1}".into()),
                ],
            })
            .unwrap();
        assert_eq!(set.case_count, 2);
        assert_eq!(
            db.test_case_lines("ts1").unwrap(),
            vec!["{\"n\":2}".to_string(), "{\"n\":1}".to_string()],
            "file order is kept"
        );
        assert_eq!(db.next_test_set_version(key).unwrap(), 2);
        db.set_test_set_export_path("ts1", "/tmp/x").unwrap();
        assert_eq!(
            db.test_sets(key).unwrap()[0].export_path.as_deref(),
            Some("/tmp/x")
        );
        assert!(db.test_sets("prompt:support-routing").unwrap().is_empty());

        // Verdicts: matched to the set by its hash; the same file twice is one row.
        assert_eq!(db.test_set_by_sha(key, "ff").unwrap().unwrap().id, "ts1");
        assert!(db.test_set_by_sha(key, "ee").unwrap().is_none());
        assert!(db
            .test_set_by_sha("prompt:support-routing", "ff")
            .unwrap()
            .is_none());
        let verdict = |sha: &'static str, decision: &'static str| crate::NewVerdict {
            process_key: key,
            test_set_id: "ts1",
            decision,
            run_id: "run-1",
            finished_at: "2026-12-03T10:00:00Z",
            file_sha256: sha,
            body: "{}",
        };
        let first = db.insert_verdict(&verdict("aa", "close")).unwrap();
        assert_eq!(first.test_set_version, 1);
        assert_eq!(
            db.insert_verdict(&verdict("aa", "close")).unwrap().id,
            first.id
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
        db.insert_verdict(&verdict("bb", "now")).unwrap();
        let all = db.verdicts(key).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].decision, "now", "newest first");
        let current = db.current_verdicts().unwrap();
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].decision, "now");
        assert_eq!(db.newest_test_sets().unwrap().len(), 1);

        db.delete_all_local_data().unwrap();
        assert!(db.test_case_lines("ts1").unwrap().is_empty());
        assert!(db.verdicts(key).unwrap().is_empty());
    }

    #[test]
    fn calls_without_content_are_not_counted_as_duplicates() {
        let db = Db::open_in_memory(&"44".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "otel",
                name: "OpenTelemetry export",
                base_url: None,
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let mut rows: Vec<TraceRow> = ["a", "b", "c", "d"]
            .iter()
            .enumerate()
            .map(|(i, span)| row(span, &format!("2026-11-2{i}T09:00:00Z")))
            .collect();
        rows[0].input_json = None;
        rows[1].input_json = None;
        rows[2].input_json = Some("{\"n\":1}".into());
        rows[3].input_json = Some("{\"n\":1}".into());
        db.insert_traces(&src, &rows, StoredContent::Redacted, &plain())
            .unwrap();
        let process = &db.process_inventory(36_500).unwrap().processes[0];
        assert_eq!(process.requests, 4);
        assert_eq!(process.duplicate_rate, 0.25, "one repeat of four calls");
    }

    #[test]
    fn rows_stored_without_content_keep_their_counts_and_their_repeats() {
        let db = Db::open_in_memory(&"45".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "otel",
                name: "OpenTelemetry export",
                base_url: None,
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let mut rows: Vec<TraceRow> = ["a", "b", "c", "d"]
            .iter()
            .enumerate()
            .map(|(i, span)| row(span, &format!("2026-11-2{i}T09:00:00Z")))
            .collect();
        rows[0].input_json = Some("{\"n\":0}".into());
        rows[1].input_json = None;
        rows[2].input_json = Some("{\"n\":1}".into());
        rows[3].input_json = Some("{\"n\":1}".into());
        rows[3].tools_json = Some("[]".into());
        db.insert_traces(&src, &rows, StoredContent::None, &plain())
            .unwrap();
        let stored = db.source_traces(&src).unwrap();
        assert_eq!(stored.len(), 4);
        for (s, r) in stored.iter().zip(&rows) {
            assert_eq!(
                (&s.system_text, &s.input_json, &s.tools_json, &s.output_json),
                (&None, &None, &None, &None)
            );
            assert_eq!((s.tokens_in, s.tokens_out), (r.tokens_in, r.tokens_out));
            assert_eq!((&s.model, &s.prompt_version), (&r.model, &r.prompt_version));
        }
        let process = &db.process_inventory(36_500).unwrap().processes[0];
        assert_eq!(
            process.duplicate_rate, 0.25,
            "the repeat is counted by its hash"
        );
    }

    #[test]
    fn a_read_record_keeps_the_level_and_the_content_it_was_written_with() {
        use crate::types::{PrivacyLevel, SettingsPatch};
        let db = Db::open_in_memory(&"46".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "otel",
                name: "OpenTelemetry export",
                base_url: None,
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let read = super::NewRead {
            id: "read-1",
            level: PrivacyLevel::Standard,
            content: StoredContent::None,
        };
        assert!(db
            .insert_read_record(&src, &read, crate::ReadStatus::Done, None)
            .unwrap());
        db.update_settings(SettingsPatch {
            privacy_level: Some(PrivacyLevel::Strict),
            ..Default::default()
        })
        .unwrap();
        let records = db.read_records().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            (
                records[0].source_id.as_str(),
                records[0].privacy_level,
                records[0].content
            ),
            (src.as_str(), PrivacyLevel::Standard, StoredContent::None)
        );
    }

    #[test]
    fn repeats_count_alike_across_rows_from_before_and_after_the_migration() {
        let db = Db::open_in_memory(&"47".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "otel",
                name: "OpenTelemetry export",
                base_url: None,
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let batch = |prefix: &str| -> Vec<TraceRow> {
            (0..9)
                .map(|i| {
                    let mut r = row(&format!("{prefix}{i}"), &format!("2026-11-2{i}T09:00:00Z"));
                    r.input_json = Some(format!("{{\"n\":{}}}", i % 6));
                    r
                })
                .collect()
        };
        db.insert_traces(&src, &batch("a"), StoredContent::Redacted, &plain())
            .unwrap();
        // As a row stored before migration 0016 is: no fingerprint.
        db.conn()
            .execute("UPDATE trace SET input_hmac = NULL", [])
            .unwrap();
        assert_eq!(db.backfill_input_fingerprints(&same).unwrap(), 9);
        db.insert_traces(&src, &batch("b"), StoredContent::None, &plain())
            .unwrap();
        let process = &db.process_inventory(36_500).unwrap().processes[0];
        assert!(
            (process.duplicate_rate - 12.0 / 18.0).abs() < 1e-9,
            "{}",
            process.duplicate_rate
        );
    }

    /// The migrations up to and including the `n`th.
    fn migrations_up_to(n: usize) -> rusqlite_migration::Migrations<'static> {
        rusqlite_migration::Migrations::new(
            crate::MIGRATIONS[..n]
                .iter()
                .map(|sql| rusqlite_migration::M::up(sql))
                .collect(),
        )
    }

    /// A store at migration 0016, as a kit before 0017 left it, with one source.
    fn store_at_16() -> rusqlite::Connection {
        let mut conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", "ON").unwrap();
        migrations_up_to(16).to_latest(&mut conn).unwrap();
        conn.execute(
            "INSERT INTO trace_source (id, schema_version, kind, name, created_at, updated_at) \
             VALUES ('s', '1', 'otel', 'otel export', 't', 't')",
            [],
        )
        .unwrap();
        conn
    }

    /// Every row `sql` returns, each as its values in order.
    fn dump(conn: &rusqlite::Connection, sql: &str) -> Vec<String> {
        let mut stmt = conn.prepare(sql).unwrap();
        let n = stmt.column_count();
        stmt.query_map([], |r| {
            (0..n)
                .map(|i| {
                    r.get::<_, rusqlite::types::Value>(i)
                        .map(|v| format!("{v:?}"))
                })
                .collect::<Result<Vec<_>, _>>()
                .map(|v| v.join("|"))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    }

    /// What migration 0017 must keep: every row of the tables it touches, with their rowids,
    /// and read_record's columns, foreign keys and index.
    fn kept_by_0017(conn: &rusqlite::Connection) -> Vec<Vec<String>> {
        [
            "SELECT rowid, * FROM read_record ORDER BY rowid",
            "SELECT rowid, * FROM trace ORDER BY rowid",
            "SELECT rowid, * FROM trace_source ORDER BY rowid",
            "SELECT rowid, * FROM workspace ORDER BY rowid",
            "SELECT * FROM pragma_table_xinfo('read_record')",
            "SELECT * FROM pragma_foreign_key_list('read_record')",
            "SELECT * FROM pragma_foreign_key_list('trace')",
            "SELECT name, \"unique\", origin, partial FROM pragma_index_list('read_record') \
             ORDER BY name",
            "SELECT * FROM pragma_index_xinfo('read_record_workspace')",
        ]
        .iter()
        .map(|sql| dump(conn, sql))
        .collect()
    }

    /// A store at 0016 with a read of each status, `cleared` counts, a source and a read with no
    /// workspace, rowids out of id order with a tie on `read_at`, and traces with and without a
    /// read.
    fn store_of_every_read_at_16() -> rusqlite::Connection {
        let conn = store_at_16();
        conn.execute_batch(
            "INSERT INTO workspace (id, schema_version, name, created_at, updated_at) \
             VALUES ('w', '1', 'Synthetic', 't', 't'); \
             UPDATE trace_source SET workspace_id = 'w'; \
             INSERT INTO trace_source (id, schema_version, kind, name, created_at, updated_at) \
             VALUES ('s2', '1', 'langfuse', 'langfuse', 't', 't'); \
             INSERT INTO read_record (id, schema_version, workspace_id, source_id, privacy_level, \
             content, status, cleared, read_at) VALUES \
             ('r2', '1', 'w', 's', 'strict', 'none', 'done', 4, '2026-11-02T00:00:00Z'), \
             ('r1', '1', 'w', 's', 'standard', 'redacted', 'done', 0, '2026-11-01T00:00:00Z'), \
             ('r4', '1', 'w', 's', 'standard', 'redacted', 'failed', 0, '2026-11-03T00:00:00Z'), \
             ('r3', '1', 'w', 's', 'standard', 'none', 'failed', 2, '2026-11-03T00:00:00Z'), \
             ('r6', '1', NULL, 's2', 'standard', 'redacted', 'done', 0, '2026-11-05T00:00:00Z'), \
             ('r5', '1', 'w', 's', 'standard', 'none', 'reading', 3, '2026-11-04T00:00:00Z'); \
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 14) \
             INSERT INTO trace (id, schema_version, source_id, external_trace_id, \
             external_span_id, started_at, created_at, input_json, read_id) \
             SELECT 't' || i, '1', CASE WHEN i > 12 THEN 's2' ELSE 's' END, 'tr', 'sp' || i, \
             't', 't', CASE WHEN i % 3 = 0 THEN NULL ELSE '{}' END, \
             CASE WHEN i > 12 THEN 'r6' WHEN i % 7 = 0 THEN NULL ELSE 'r' || (i % 5 + 1) END \
             FROM n;",
        )
        .unwrap();
        conn
    }

    /// The tables migration 0017 builds on the way and drops (by its first name too).
    const MIGRATION_0017_TABLES_SET_ASIDE: &str = "SELECT name FROM sqlite_master \
        WHERE name IN ('read_record_links', 'trace_read_links', 'read_record_new')";

    #[test]
    fn migration_0017_keeps_every_read_record_and_link_and_allows_abandoned() {
        let mut conn = store_of_every_read_at_16();
        let before = kept_by_0017(&conn);
        migrations_up_to(17).to_latest(&mut conn).unwrap();
        assert_eq!(kept_by_0017(&conn), before);
        assert_eq!(
            dump(
                &conn,
                "SELECT status, count(*) FROM read_record GROUP BY status"
            ),
            [
                "Text(\"done\")|Integer(3)",
                "Text(\"failed\")|Integer(2)",
                "Text(\"reading\")|Integer(1)"
            ]
        );
        assert!(dump(&conn, "PRAGMA foreign_key_check").is_empty());
        assert_eq!(dump(&conn, "PRAGMA integrity_check"), ["Text(\"ok\")"]);
        assert!(dump(&conn, MIGRATION_0017_TABLES_SET_ASIDE).is_empty());
        conn.execute(
            "UPDATE read_record SET status = 'abandoned' WHERE id = 'r5'",
            [],
        )
        .unwrap();
    }

    #[test]
    fn a_migration_0017_that_fails_part_way_leaves_the_store_at_0016() {
        let mut conn = store_of_every_read_at_16();
        // A view on read_record makes the rename fail after the old table is dropped.
        conn.execute_batch("CREATE VIEW planted AS SELECT id FROM read_record;")
            .unwrap();
        let before = kept_by_0017(&conn);
        assert!(migrations_up_to(17).to_latest(&mut conn).is_err());
        assert_eq!(kept_by_0017(&conn), before);
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 16);
        assert!(dump(&conn, MIGRATION_0017_TABLES_SET_ASIDE).is_empty());
        assert!(dump(
            &conn,
            "SELECT name FROM sqlite_master WHERE name = 'trace_input_hmac_missing'"
        )
        .is_empty());
        assert!(conn
            .execute("UPDATE read_record SET status = 'abandoned'", [])
            .is_err());
    }

    /// How long migration 0017 may take over 50,000 linked traces (in memory, a debug build).
    const LINKED_TRACES: usize = 50_000;
    const MIGRATION_0017_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

    #[test]
    fn migration_0017_restores_50_000_links_within_its_bound() {
        let mut conn = store_at_16();
        conn.execute(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < 5) \
             INSERT INTO read_record (id, schema_version, source_id, privacy_level, content, \
             status, read_at) SELECT 'r' || i, '1', 's', 'standard', 'redacted', 'done', 't' \
             FROM n",
            [],
        )
        .unwrap();
        conn.execute(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?1) \
             INSERT INTO trace (id, schema_version, source_id, external_trace_id, \
             external_span_id, started_at, created_at, read_id) \
             SELECT 't' || i, '1', 's', 'tr', 'sp' || i, 't', 't', 'r' || (i % 5) FROM n",
            [i64::try_from(LINKED_TRACES).unwrap()],
        )
        .unwrap();
        let started = std::time::Instant::now();
        migrations_up_to(17).to_latest(&mut conn).unwrap();
        let took = started.elapsed();
        let kept: i64 = conn
            .query_row(
                "SELECT count(*) FROM trace \
                 WHERE read_id = 'r' || (CAST(substr(id, 2) AS INTEGER) % 5)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            kept,
            i64::try_from(LINKED_TRACES).unwrap(),
            "every link kept"
        );
        assert!(
            took < MIGRATION_0017_BOUND,
            "{LINKED_TRACES} linked traces took {took:?}"
        );
    }

    #[test]
    fn the_fingerprint_backfill_reads_through_the_index_of_rows_missing_one() {
        let db = Db::open_in_memory(&"48".repeat(32)).unwrap();
        let conn = db.conn();
        let mut stmt = conn
            .prepare(&format!(
                "EXPLAIN QUERY PLAN {}",
                super::MISSING_FINGERPRINTS
            ))
            .unwrap();
        let plan: Vec<String> = stmt
            .query_map([1_000], |r| r.get(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            plan.iter()
                .any(|step| step.contains("USING INDEX trace_input_hmac_missing")),
            "{plan:?}"
        );
    }

    #[test]
    fn a_pulled_page_leaves_the_resume_point_until_it_is_advanced() {
        let db = Db::open_in_memory(&"66".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "langfuse",
                name: "Langfuse",
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let rows = [
            row("new", "2026-11-30T09:00:00Z"),
            row("old", "2026-11-10T09:00:00Z"),
        ];
        db.claim_pull(&src, "me").unwrap();
        assert_eq!(
            db.insert_pulled_traces(&src, &rows, StoredContent::Redacted, &plain(), "me")
                .unwrap(),
            Some(2)
        );
        let source = &db.trace_sources().unwrap()[0];
        assert_eq!(source.trace_count, 2);
        assert_eq!(source.pulled_until, None);
        assert!(db
            .advance_and_end_read(
                &src,
                "me",
                Some("2026-11-30T09:00:00Z"),
                at("2026-12-01T12:00:00Z"),
                None
            )
            .unwrap());
        assert_eq!(
            db.trace_sources().unwrap()[0].pulled_until.as_deref(),
            Some("2026-11-30T09:00:00Z")
        );
    }

    #[test]
    fn a_pull_keeps_its_start_until_it_completes() {
        let db = Db::open_in_memory(&"88".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "langfuse",
                name: "Langfuse",
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let first = "2026-11-01T12:00:00Z";
        let now = at("2026-12-01T12:00:00Z");
        db.claim_pull(&src, "me").unwrap();
        assert_eq!(
            db.pull_start(&src, "me", first, now).unwrap().as_deref(),
            Some(first)
        );
        db.insert_pulled_traces(
            &src,
            &[row("a", "2026-11-30T09:00:00Z")],
            StoredContent::Redacted,
            &plain(),
            "me",
        )
        .unwrap();
        assert_eq!(
            db.pull_start(&src, "me", "2026-11-06T12:00:00Z", now)
                .unwrap()
                .as_deref(),
            Some(first),
            "a retry days later keeps the first start"
        );
        assert!(db
            .advance_and_end_read(&src, "me", Some("2026-11-30T09:00:00Z"), now, None)
            .unwrap());
        assert_eq!(
            db.pull_start(&src, "me", "2026-11-06T12:00:00Z", now)
                .unwrap()
                .as_deref(),
            Some("2026-11-30T09:00:00Z"),
            "the next pull starts at the newest trace"
        );
    }

    #[test]
    fn a_pull_start_of_a_deleted_source_is_none() {
        let db = Db::open_in_memory(&"8a".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "langfuse",
                name: "Langfuse",
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        assert!(db.claim_pull(&src, "me").unwrap());
        db.delete_trace_source(&src).unwrap();
        let now = at("2026-12-01T12:00:00Z");
        assert_eq!(
            db.pull_start(&src, "me", "2026-11-01T12:00:00Z", now)
                .map_err(|e| e.to_string()),
            Ok(None)
        );
    }

    fn at(t: &str) -> OffsetDateTime {
        OffsetDateTime::parse(t, &Rfc3339).unwrap()
    }

    #[test]
    fn the_resume_point_never_passes_the_clock() {
        let db = Db::open_in_memory(&"99".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "langfuse",
                name: "Langfuse",
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        db.claim_pull(&src, "me").unwrap();
        assert!(db
            .advance_and_end_read(&src, "me", None, at("2026-12-01T12:00:00Z"), None)
            .unwrap());
        assert_eq!(
            db.trace_sources().unwrap()[0].pulled_until,
            None,
            "nothing stored yet"
        );
        db.insert_pulled_traces(
            &src,
            &[
                row("past", "2026-11-30T09:00:00Z"),
                row("future", "2026-12-03T09:00:00Z"),
            ],
            StoredContent::Redacted,
            &plain(),
            "me",
        )
        .unwrap();
        db.claim_pull(&src, "me").unwrap();
        assert!(db
            .advance_and_end_read(
                &src,
                "me",
                Some("2026-12-03T09:00:00Z"),
                at("2026-12-01T13:00:00.5+01:00"),
                None
            )
            .unwrap());
        let source = &db.trace_sources().unwrap()[0];
        assert_eq!(source.pulled_until.as_deref(), Some("2026-12-01T12:00:00Z"));
        assert_eq!(source.trace_count, 2, "the trace dated later stays stored");
    }

    #[test]
    fn a_pull_taken_over_writes_neither_its_resume_point_nor_its_status() {
        let db = Db::open_in_memory(&"aa".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "langfuse",
                name: "Langfuse",
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        assert!(db.claim_pull(&src, "old").unwrap());
        assert!(!db.claim_pull(&src, "old").unwrap(), "already pulling");
        assert!(db.claim_pull(&src, "new").unwrap(), "taken over");
        db.insert_pulled_traces(
            &src,
            &[row("a", "2026-11-30T09:00:00Z")],
            StoredContent::Redacted,
            &plain(),
            "new",
        )
        .unwrap();
        let now = at("2026-12-01T12:00:00Z");
        assert!(!db
            .advance_and_end_read(&src, "old", Some("2026-11-30T09:00:00Z"), now, None)
            .unwrap());
        assert!(!db.end_pull(&src, "old", "error", Some("X")).unwrap());
        let source = &db.trace_sources().unwrap()[0];
        assert_eq!(
            (source.status.as_str(), source.pulled_until.as_deref()),
            ("pulling", None)
        );
        assert_eq!(db.pull_owner(&src).unwrap().as_deref(), Some("new"));
        assert!(db
            .advance_and_end_read(&src, "new", Some("2026-11-30T09:00:00Z"), now, None)
            .unwrap());
        assert!(db.end_pull(&src, "new", "ok", None).unwrap());
        let source = &db.trace_sources().unwrap()[0];
        assert_eq!(source.status, "ok");
        assert_eq!(source.pulled_until.as_deref(), Some("2026-11-30T09:00:00Z"));
        assert_eq!(db.pull_owner(&src).unwrap(), None);
        assert!(
            !db.end_pull(&src, "new", "ok", None).unwrap(),
            "no pull under way"
        );
    }

    #[test]
    fn a_dropped_start_gives_way_to_the_window_and_only_its_owner_drops_it() {
        let db = Db::open_in_memory(&"cc".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "langfuse",
                name: "Langfuse",
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let now = at("2026-12-01T12:00:00Z");
        let first = "2026-11-01T12:00:00Z";
        let shorter = "2026-11-24T12:00:00Z";
        assert!(db.claim_pull(&src, "old").unwrap());
        assert_eq!(
            db.pull_start(&src, "old", first, now).unwrap().as_deref(),
            Some(first)
        );
        assert!(db.claim_pull(&src, "new").unwrap(), "taken over");
        assert!(!db.drop_pull_start(&src, "old").unwrap());
        assert_eq!(
            db.pull_start(&src, "new", shorter, now).unwrap().as_deref(),
            Some(first),
            "a pull taken over drops nothing"
        );
        assert!(db.drop_pull_start(&src, "new").unwrap());
        assert_eq!(
            db.pull_start(&src, "old", first, now).unwrap(),
            None,
            "a pull taken over writes no start"
        );
        assert_eq!(
            db.pull_start(&src, "new", shorter, now).unwrap().as_deref(),
            Some(shorter)
        );
    }

    #[test]
    fn a_reset_clears_a_kept_start_but_never_a_pull_under_way() {
        let db = Db::open_in_memory(&"dd".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "langfuse",
                name: "Langfuse",
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let now = at("2026-12-01T12:00:00Z");
        let first = "2026-11-01T12:00:00Z";
        let shorter = "2026-11-24T12:00:00Z";
        let reset_at = "2026-12-01T12:00:00Z";
        assert!(db.claim_pull(&src, "me").unwrap());
        assert_eq!(
            db.pull_start(&src, "me", first, now).unwrap().as_deref(),
            Some(first)
        );
        assert!(
            !db.reset_resume_point(&src, reset_at).unwrap(),
            "refused while pulling"
        );
        assert_eq!(db.trace_sources().unwrap()[0].resume_reset_at, None);
        assert!(db
            .end_pull(&src, "me", "error", Some("SOURCE_STATUS"))
            .unwrap());

        assert!(db.claim_pull(&src, "me").unwrap());
        assert_eq!(
            db.pull_start(&src, "me", shorter, now).unwrap().as_deref(),
            Some(first),
            "a pull cut short keeps its start"
        );
        assert!(db
            .end_pull(&src, "me", "error", Some("SOURCE_STATUS"))
            .unwrap());
        assert!(db.reset_resume_point(&src, reset_at).unwrap());
        assert_eq!(
            db.trace_sources().unwrap()[0].resume_reset_at.as_deref(),
            Some(reset_at)
        );
        assert_eq!(
            db.trace_sources().unwrap()[0].resume_reset_from.as_deref(),
            Some(first),
            "the reset keeps the point it cleared"
        );
        assert!(db.reset_resume_point(&src, reset_at).unwrap());
        assert_eq!(
            db.trace_sources().unwrap()[0].resume_reset_from.as_deref(),
            Some(first),
            "a second reset with nothing to clear does not hide the first"
        );
        assert!(db.claim_pull(&src, "me").unwrap());
        assert_eq!(
            db.pull_start(&src, "me", shorter, now).unwrap().as_deref(),
            Some(shorter),
            "the kept start is gone"
        );
    }

    #[test]
    fn a_stored_start_after_the_clock_is_passed_over() {
        let db = Db::open_in_memory(&"bb".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "langfuse",
                name: "Langfuse",
                base_url: Some("https://cloud.langfuse.com"),
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let store = |cursor: Option<&str>, until: Option<&str>| {
            db.conn()
                .execute(
                    "UPDATE trace_source SET pull_cursor = ?2, pulled_until = ?3 WHERE id = ?1",
                    rusqlite::params![src, cursor, until],
                )
                .unwrap();
        };
        let now = at("2026-12-01T12:00:00Z");
        let window = "2026-11-01T12:00:00Z";
        let future = "2026-12-09T09:00:00Z";
        db.claim_pull(&src, "me").unwrap();
        let start = || db.pull_start(&src, "me", window, now).unwrap().unwrap();

        store(None, Some(future));
        assert_eq!(start(), window, "pulled_until");
        store(Some(future), None);
        assert_eq!(start(), window, "pull_cursor");
        store(Some(future), Some("2026-11-30T09:00:00Z"));
        assert_eq!(
            start(),
            "2026-11-30T09:00:00Z",
            "the last complete pull's point, when it is not after the clock"
        );
        store(Some("2026-11-20T09:00:00Z"), Some(future));
        assert_eq!(
            start(),
            "2026-11-20T09:00:00Z",
            "a pull under way keeps its start"
        );
    }

    #[test]
    fn a_clock_with_an_offset_gives_the_same_window_as_utc() {
        let db = Db::open_in_memory(&"77".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "otel",
                name: "OpenTelemetry export",
                base_url: None,
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        db.insert_traces(
            &src,
            &[
                row("a", "2026-11-20T09:00:00Z"),
                row("b", "2026-12-01T12:30:00Z"),
            ],
            StoredContent::Redacted,
            &plain(),
        )
        .unwrap();
        let at = |t: &str| {
            time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).unwrap()
        };
        let utc = db
            .process_inventory_at(30, at("2026-12-01T12:00:00Z"))
            .unwrap();
        let paris = db
            .process_inventory_at(30, at("2026-12-01T13:00:00+01:00"))
            .unwrap();
        assert_eq!(utc.traces, 1, "12:30Z is after the clock");
        assert_eq!(paris, utc);
    }

    #[test]
    fn the_inventory_at_a_time_counts_no_trace_after_it() {
        let db = Db::open_in_memory(&"55".repeat(32)).unwrap();
        let src = db
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "otel",
                name: "OpenTelemetry export",
                base_url: None,
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let mut late = row("late", "2026-12-02T09:00:00Z");
        late.model = Some("later-model".into());
        late.prompt_version = Some("9".into());
        late.latency_ms = Some(99_000);
        db.insert_traces(
            &src,
            &[
                row("a", "2026-11-20T09:00:00Z"),
                row("b", "2026-12-01T12:00:00Z"),
                late,
            ],
            StoredContent::Redacted,
            &plain(),
        )
        .unwrap();
        let now = time::OffsetDateTime::parse(
            "2026-12-01T12:00:00.500Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let inventory = db.process_inventory_at(30, now).unwrap();
        assert_eq!(
            inventory.traces, 2,
            "the trace at the clock counts, the later one not"
        );
        let process = &inventory.processes[0];
        assert_eq!(process.requests, 2);
        assert_eq!(process.last_seen, "2026-12-01T12:00:00Z");
        assert_eq!(process.models.len(), 1);
        assert_eq!(process.prompt_versions, vec!["3".to_string()]);
        assert_eq!(process.latency_p95_ms, Some(1200));
    }
}
