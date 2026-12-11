//! The audit path as a library: trace sources, the inventory, process cards, frozen test sets,
//! labelling, verdicts and the report. The `cledion-audit` command-line tool and its review page
//! are thin faces over it. Secrets arrive as parameters; the engine never reads the environment,
//! a key store or a file for one.

mod cards;
mod error;
mod files;
pub mod held;
mod http;
mod labelling;
#[cfg(all(test, unix))]
mod race;
mod sources;
mod testsets;
mod verdicts;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use cledion_crypto::MasterKey;
use cledion_db::types::WorkspaceRow;
use cledion_db::{Db, NewRead, ReadRecord, ReadStatus, Writer};
use cledion_redact::PrivacyLevel;
use cledion_traces::Pseudonymiser;
use cledion_traces::TraceRow;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

pub use cards::CardPlan;
pub use cledion_db::StoredContent;
pub use error::{db_code, EngineError};
pub use http::http_client;
pub use labelling::{
    GivenAnswer, LabelCase, LabellingSummary, LabellingView, NewLabel, Pass, MAX_ROLE_CHARS,
};
pub use sources::{
    estimable, source_name, ApiSource, CheckedSource, FileImport, ImportSummary, Pull,
    PullProgress, CACHE_EXCEEDS_INPUT, CONSENT_TEXT, FILE_CONSENT_TEXT,
};
pub use testsets::{TestSetPlan, TestSetSummary};
pub use verdicts::{slug, ExportedReport, VerdictView, MAX_VERDICT_BYTES};

pub type Result<T> = std::result::Result<T, EngineError>;

/// The audit window when the caller names none (`audit.toml`'s default).
pub const DEFAULT_WINDOW_DAYS: i64 = 30;
const MAX_WINDOW_DAYS: i64 = 365;

/// Where the engine reads the time: the system clock, or a fixed instant (tests, a window
/// anchored at the moment an audit read its traces).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Clock {
    #[default]
    System,
    Fixed(OffsetDateTime),
}

impl Clock {
    pub fn now(&self) -> OffsetDateTime {
        match self {
            Clock::System => OffsetDateTime::now_utc(),
            Clock::Fixed(t) => *t,
        }
    }

    /// Now as ISO-8601 UTC with second precision, as the store writes it.
    pub fn iso(&self) -> String {
        let now = self.now().to_offset(time::UtcOffset::UTC);
        let now = now.replace_nanosecond(0).unwrap_or(now);
        now.format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
    }
}

/// An open store and what the audit path needs beside it. Cheap to clone.
#[derive(Clone)]
pub struct Engine {
    db: Arc<Db>,
    split_key: Zeroizing<[u8; 32]>,
    /// Keys the fakes a frozen test set's personal data becomes.
    fake_key: Zeroizing<[u8; 32]>,
    /// Keys each input's fingerprint, kept to count repeats; gone with the key at `close`.
    input_key: Zeroizing<[u8; 32]>,
    http: reqwest::Client,
    clock: Clock,
    window_days: i64,
    /// The pages one pull reads before it is refused `PULL_TOO_LONG`.
    max_pages: usize,
    /// The claim this engine and its clones last took on each source's pull, by source id
    /// (`trace_source.pull_owner`): a start while it is still the pull under way gets `None`. A
    /// pull fences on the claim its own handle carries ([`Pull`]), and acts only on an engine
    /// whose map holds that claim, so another engine handed the handle is refused.
    claims: Arc<Mutex<HashMap<String, String>>>,
    /// Whether a read stores the calls' prompt and answer content (`audit.toml`'s `content`).
    content: StoredContent,
    /// The memory free for a read of files, in bytes, when the caller knows it: a read that
    /// needs more is refused before it reads (`NOT_ENOUGH_MEMORY`).
    available_memory: Option<u64>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Engine")
    }
}

const SPLIT_GROUP_PURPOSE: &str = "trace-split-group";
const TEST_SET_FAKES_PURPOSE: &str = "test-set-fakes";
const INPUT_FINGERPRINT_PURPOSE: &str = "trace-input-fingerprint";

impl Engine {
    /// Over a store the caller already opened with `key`'s SQLCipher subkey; reads store
    /// `content`. Rows stored before the input fingerprint get theirs here. A read the store
    /// still shows under way is left as it is, since it may still be running: it is marked
    /// abandoned when another read takes its source over.
    pub fn new(
        db: Arc<Db>,
        key: &MasterKey,
        http: reqwest::Client,
        content: StoredContent,
    ) -> Result<Engine> {
        let engine = Engine {
            db,
            split_key: key.subkey(SPLIT_GROUP_PURPOSE),
            fake_key: key.subkey(TEST_SET_FAKES_PURPOSE),
            input_key: key.subkey(INPUT_FINGERPRINT_PURPOSE),
            http,
            clock: Clock::System,
            window_days: DEFAULT_WINDOW_DAYS,
            max_pages: sources::MAX_PAGES_PER_PULL,
            claims: Arc::default(),
            content,
            available_memory: None,
        };
        engine
            .db
            .backfill_input_fingerprints(&|text| engine.fingerprint(text))?;
        Ok(engine)
    }

    /// Opens the store at `path`, creating it when absent, for reads that store `content`, as
    /// [`Engine::new`] does. `key_hex` is the 32-byte store key as 64 hex characters; the
    /// SQLCipher key and the other keys are derived from it.
    pub fn open(
        path: &Path,
        key_hex: &str,
        http: reqwest::Client,
        content: StoredContent,
    ) -> Result<Engine> {
        let key = master_key(key_hex)?;
        let db = Db::open(path, &key.db_key_hex())?;
        Engine::new(Arc::new(db), &key, http, content)
    }

    pub fn with_clock(mut self, clock: Clock) -> Engine {
        self.clock = clock;
        self
    }

    /// The memory free for a read of files, in bytes (`None`: unknown, nothing refused). A read
    /// whose files need more, by [`cledion_traces::files::memory_needed`], is refused before it
    /// reads with `NOT_ENOUGH_MEMORY`.
    pub fn with_available_memory(mut self, bytes: Option<u64>) -> Engine {
        self.available_memory = bytes;
        self
    }

    /// The audit window in days (`audit.toml`'s window), from 1 to 365: the inventory, the
    /// verdict views and the report all read it.
    pub fn with_window(mut self, days: i64) -> Engine {
        self.window_days = days.clamp(1, MAX_WINDOW_DAYS);
        self
    }

    /// An input's keyed fingerprint (HMAC-SHA256 under the store key's fingerprint subkey).
    pub fn fingerprint(&self, text: &str) -> String {
        cledion_crypto::hmac_sha256_hex(&self.input_key, text.as_bytes())
    }

    /// What each read used, oldest first: the privacy level, the content setting and the outcome.
    pub fn read_records(&self) -> Result<Vec<ReadRecord>> {
        Ok(self.db.read_records()?)
    }

    /// A read at `level` with this engine's content. Its record is written with its first rows.
    fn new_read(&self, level: PrivacyLevel) -> Read {
        Read {
            id: cledion_db::new_id(),
            level,
            begun: false,
        }
    }

    /// The claims this engine holds, by source id.
    fn claims(&self) -> MutexGuard<'_, HashMap<String, String>> {
        self.claims.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stores `rows` for `read` of `source_id` (moving the source's `pulled_until` unless it is
    /// the pull of `claim`). The read's first write also writes its record and, under none,
    /// clears the content earlier reads stored there, all in one transaction. A pull writes only
    /// while its claim holds, checked in that transaction, and is refused `PULL_TAKEN_OVER`
    /// otherwise. Returns the rows new and the rows cleared.
    fn write_read(
        &self,
        source_id: &str,
        read: &mut Read,
        rows: &[TraceRow],
        claim: Option<&str>,
    ) -> Result<(usize, usize)> {
        let fingerprint = |text: &str| self.fingerprint(text);
        if !read.begun {
            let new = self.new_read_record(read);
            let written = self
                .db
                .begin_read(source_id, &new, rows, claim, &fingerprint)?
                .ok_or_else(sources::taken_over)?;
            read.begun = true;
            return Ok((written.inserted, written.cleared));
        }
        let writer = Writer {
            read_id: Some(&read.id),
            fingerprint: &fingerprint,
        };
        let inserted = match claim {
            Some(claim) => self
                .db
                .insert_pulled_traces(source_id, rows, self.content, &writer, claim)?
                .ok_or_else(sources::taken_over)?,
            None => self
                .db
                .insert_traces(source_id, rows, self.content, &writer)?,
        };
        Ok((inserted, 0))
    }

    /// Ends `read` of `source_id` (the pull of `claim`, if any): done, or failed part way. A read
    /// that never wrote is recorded now, with nothing cleared, unless it is a pull whose claim
    /// was taken over: that records no read. False when nothing was written: for a pull, its
    /// claim was gone before its read ended (taken over, or finished), and its read is left as
    /// it is.
    fn end_read(
        &self,
        source_id: &str,
        read: &Read,
        done: bool,
        claim: Option<&str>,
    ) -> Result<bool> {
        let status = if done {
            ReadStatus::Done
        } else {
            ReadStatus::Failed
        };
        Ok(if read.begun {
            self.db.end_read_record(&read.id, status, claim)?
        } else {
            self.db
                .insert_read_record(source_id, &self.new_read_record(read), status, claim)?
        })
    }

    fn new_read_record<'a>(&self, read: &'a Read) -> NewRead<'a> {
        NewRead {
            id: &read.id,
            level: db_level(read.level),
            content: self.content,
        }
    }

    pub fn db(&self) -> &Arc<Db> {
        &self.db
    }

    /// Makes sure the store has its one workspace, named `name`, and that it is the active one.
    pub fn ensure_workspace(&self, name: &str) -> Result<()> {
        let active = self.db.settings()?.active_workspace_id;
        let workspaces = self.db.workspaces()?;
        let current = active
            .as_deref()
            .and_then(|id| workspaces.iter().find(|w| w.id == id))
            .or_else(|| workspaces.first());
        let row = match current {
            Some(w) if w.name == name && active.as_deref() == Some(w.id.as_str()) => return Ok(()),
            Some(w) => WorkspaceRow {
                name: name.to_string(),
                ..w.clone()
            },
            None => WorkspaceRow {
                schema_version: cledion_schemas::SCHEMA_VERSION.to_string(),
                id: cledion_db::new_id(),
                name: name.to_string(),
                plan: cledion_schemas::Plan::Basic,
                plan_fetched_at: None,
                role: "owner".into(),
                sync_task_metadata: false,
                member_count: 1,
            },
        };
        self.db.upsert_workspace(row.clone())?;
        self.db.set_active_workspace(&row.id)?;
        Ok(())
    }

    /// The store's privacy level: standard keeps personal data, strict redacts it. A store that
    /// cannot be read gives an error, never the weaker level.
    pub fn privacy(&self) -> Result<PrivacyLevel> {
        Ok(match self.db.settings()?.privacy_level {
            cledion_db::types::PrivacyLevel::Strict => PrivacyLevel::Strict,
            cledion_db::types::PrivacyLevel::Standard => PrivacyLevel::Standard,
        })
    }

    /// Sets the store's privacy level (`audit.toml`'s privacy level). Rows already stored keep
    /// the level they were read at.
    pub fn set_privacy(&self, level: PrivacyLevel) -> Result<()> {
        self.db.update_settings(cledion_db::types::SettingsPatch {
            privacy_level: Some(db_level(level)),
            ..Default::default()
        })?;
        Ok(())
    }

    fn pseudonymiser(&self) -> Pseudonymiser {
        Pseudonymiser::new(*self.split_key)
    }
}

/// A read of one source under way.
struct Read {
    id: String,
    level: PrivacyLevel,
    /// Whether its first rows, and so its record, are stored.
    begun: bool,
}

fn db_level(level: PrivacyLevel) -> cledion_db::types::PrivacyLevel {
    match level {
        PrivacyLevel::Strict => cledion_db::types::PrivacyLevel::Strict,
        PrivacyLevel::Standard => cledion_db::types::PrivacyLevel::Standard,
    }
}

fn master_key(key_hex: &str) -> Result<MasterKey> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(key_hex, &mut *bytes).map_err(|_| cledion_db::DbError::BadKey)?;
    Ok(MasterKey::from_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[test]
    fn a_store_opens_again_with_its_key_and_refuses_another() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let http = http_client().unwrap();
        let engine =
            Engine::open(&path, KEY, http.clone(), crate::StoredContent::Redacted).unwrap();
        engine.ensure_workspace("Audit one").unwrap();
        drop(engine);
        let engine =
            Engine::open(&path, KEY, http.clone(), crate::StoredContent::Redacted).unwrap();
        assert_eq!(
            engine.db().workspace_summary().unwrap().workspace_name,
            "Audit one"
        );
        drop(engine);
        let other = KEY.replace("00", "11");
        assert_eq!(
            Engine::open(&path, &other, http.clone(), crate::StoredContent::Redacted)
                .unwrap_err()
                .code(),
            "DB_WRONG_KEY"
        );
        for bad in [
            "".to_string(),
            "zz".into(),
            KEY[..62].into(),
            format!("{}zz", &KEY[..62]),
        ] {
            assert_eq!(
                Engine::open(&path, &bad, http.clone(), crate::StoredContent::Redacted)
                    .unwrap_err()
                    .code(),
                "DB_BAD_KEY"
            );
        }
    }

    #[test]
    fn the_one_workspace_is_created_once_and_renamed_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::open(
            &dir.path().join("store.db"),
            KEY,
            http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap();
        engine.ensure_workspace("First").unwrap();
        engine.ensure_workspace("First").unwrap();
        engine.ensure_workspace("Second").unwrap();
        let all = engine.db().workspaces().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "Second");
        assert_eq!(
            engine
                .db()
                .settings()
                .unwrap()
                .active_workspace_id
                .as_deref(),
            Some(all[0].id.as_str())
        );
    }

    #[test]
    fn the_privacy_level_is_set_and_an_unreadable_store_refuses_instead_of_lowering_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let engine = Engine::open(
            &path,
            KEY,
            http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap();
        assert_eq!(engine.privacy().unwrap(), PrivacyLevel::Standard);
        engine.set_privacy(PrivacyLevel::Strict).unwrap();
        assert_eq!(engine.privacy().unwrap(), PrivacyLevel::Strict);

        let other = rusqlite::Connection::open(&path).unwrap();
        let db_key = master_key(KEY).unwrap().db_key_hex();
        other
            .execute_batch(&format!("PRAGMA key = \"x'{}'\";", db_key.as_str()))
            .unwrap();
        other
            .execute_batch("ALTER TABLE app_settings RENAME TO app_settings_gone;")
            .unwrap();
        assert_eq!(engine.privacy().unwrap_err().code(), "DB_SQLITE");
        let files = dir.path().join("traces");
        std::fs::create_dir_all(&files).unwrap();
        std::fs::write(files.join("export.jsonl"), "{}\n").unwrap();
        let import = crate::FileImport {
            kind: "otel".into(),
            source_id: None,
            name: String::new(),
            path: files,
            consent: true,
        };
        assert_eq!(
            engine.import_trace_files(&import).unwrap_err().code(),
            "DB_SQLITE",
            "nothing is read at a level the store did not give"
        );
    }

    #[test]
    fn a_fixed_clock_writes_seconds() {
        let t = OffsetDateTime::parse("2026-12-01T12:00:00.750Z", &Rfc3339).unwrap();
        assert_eq!(Clock::Fixed(t).iso(), "2026-12-01T12:00:00Z");
        let paris = OffsetDateTime::parse("2026-12-01T13:00:00+01:00", &Rfc3339).unwrap();
        assert_eq!(Clock::Fixed(paris).iso(), "2026-12-01T12:00:00Z");
    }
}
