//! Trace sources: read-only connections to the AI traces a company keeps. Langfuse, LangSmith and
//! Datadog are read through their APIs with keys the caller passes in; OpenTelemetry, Bedrock and
//! Vertex logs are read from exported files. Rows are redacted and pseudonymised before they are
//! stored, and a call reported without a cost is priced from `config/models/prices.json`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use cledion_db::{Inventory, NewTraceSource, TraceSourceRow};
use cledion_traces::datadog::DatadogClient;
use cledion_traces::langfuse::{to_row, LangfuseClient, MAX_PAGE};
use cledion_traces::langsmith::LangSmithClient;
use cledion_traces::{
    read_files, sha256_hex, FileSource, Pseudonymiser, SourceKind, TraceError, TraceRow,
};
use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Engine, EngineError, Read, Result};

/// What the user confirms before an API source is added; its hash is stored with the source.
pub const CONSENT_TEXT: &str = "I'm allowed to read these traces for this company. Cledion reads \
    them with read-only keys, redacts secrets before anything is stored, keeps no user ids, and \
    keeps everything encrypted on this computer.";

/// The same promise for files: nothing is called, the files are only read.
pub const FILE_CONSENT_TEXT: &str = "I'm allowed to read these logs for this company. Cledion \
    reads the files on this computer, redacts secrets before anything is stored, keeps no user \
    ids, and keeps everything encrypted on this computer.";

/// A pull reads its whole window; this only bounds a source whose pages never end (5,000,000
/// calls at 1,000 a page).
pub(crate) const MAX_PAGES_PER_PULL: usize = 5_000;
/// Rows written to the store at a time while files are read.
const IMPORT_BATCH: usize = 2_000;

/// An API source to add, with its keys (`public_key`/`secret_key`, `api_key`/`tenant_id` or
/// `api_key`/`app_key`).
#[derive(Clone)]
pub struct ApiSource {
    pub kind: String,
    pub name: String,
    pub base_url: String,
    pub keys: HashMap<String, String>,
    pub consent: bool,
}

/// An API source whose keys the source accepted, ready to store. Only
/// [`Engine::check_api_source`] makes one, so a consent is never recorded for an unchecked source.
#[derive(Clone)]
pub struct CheckedSource {
    kind: SourceKind,
    name: String,
    base_url: String,
    keys: HashMap<String, String>,
}

impl CheckedSource {
    pub fn kind(&self) -> SourceKind {
        self.kind
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The keys, trimmed, without empty ones: what the caller keeps in its secret store.
    pub fn keys(&self) -> &HashMap<String, String> {
        &self.keys
    }
}

/// Wipes every key's value in memory; the names are not secret.
fn wipe(keys: &mut HashMap<String, String>) {
    keys.values_mut().for_each(Zeroize::zeroize);
}

impl Drop for ApiSource {
    fn drop(&mut self) {
        wipe(&mut self.keys);
    }
}

impl ZeroizeOnDrop for ApiSource {}

impl Drop for CheckedSource {
    fn drop(&mut self) {
        wipe(&mut self.keys);
    }
}

impl ZeroizeOnDrop for CheckedSource {}

/// The key names, sorted; never their values.
fn key_names(keys: &HashMap<String, String>) -> Vec<&str> {
    let mut names: Vec<&str> = keys.keys().map(String::as_str).collect();
    names.sort_unstable();
    names
}

impl std::fmt::Debug for ApiSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiSource")
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("base_url", &self.base_url)
            .field("keys", &key_names(&self.keys))
            .field("consent", &self.consent)
            .finish()
    }
}

impl std::fmt::Debug for CheckedSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedSource")
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("base_url", &self.base_url)
            .field("keys", &key_names(&self.keys))
            .finish()
    }
}

/// Exported log files to read into a file source: a new one, or more files for `source_id`.
#[derive(Debug, Clone)]
pub struct FileImport {
    pub kind: String,
    pub source_id: Option<String>,
    pub name: String,
    /// A folder, or one file.
    pub path: PathBuf,
    pub consent: bool,
}

/// What one import of files found.
#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    pub source: TraceSourceRow,
    pub files: usize,
    pub skipped_files: usize,
    pub bad_lines: usize,
    /// Model calls found in the files.
    pub calls: usize,
    /// Of those, the ones not stored before.
    pub inserted: usize,
    /// Calls stored without a cost under [`CACHE_EXCEEDS_INPUT`].
    pub cache_exceeds_input: usize,
    /// Stored calls whose content this read cleared (content = none).
    pub cleared: usize,
}

/// A call whose cache counts exceed its input count: stored, so the probe and the store agree
/// on calls, but left without an estimated cost, which would be negative.
pub const CACHE_EXCEEDS_INPUT: &str = "CACHE_EXCEEDS_INPUT";

/// Calls stored without an estimated cost because a token count, named beside the code, is
/// below 0 or above what the price table prices (`u32::MAX`).
const TOKEN_COUNT_OUT_OF_RANGE: &str = "token_count_out_of_range";

/// A pull under way, bound to the claim its start took and to the engine that took it:
/// [`Engine::pull_api_source`] and [`Engine::finish_pull`] act under that claim alone.
#[derive(Debug)]
pub struct Pull {
    source_id: String,
    claim: String,
}

/// Rows fetched and stored so far by a pull.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PullProgress {
    pub fetched: usize,
    pub inserted: usize,
    /// Stored calls whose content this pull cleared (content = none).
    pub cleared: usize,
    /// Rows dated after the engine's clock: stored, and left out of the window until their time.
    pub future_dated: usize,
}

enum Api {
    Langfuse(LangfuseClient),
    LangSmith(LangSmithClient),
    Datadog(DatadogClient),
}

impl Api {
    async fn check(&self) -> std::result::Result<(), TraceError> {
        match self {
            Api::Langfuse(c) => c.check().await,
            Api::LangSmith(c) => c.check().await,
            Api::Datadog(c) => c.check().await,
        }
    }

    /// One page: how many records it held, its rows, the next cursor.
    async fn page(
        &self,
        projects: &[String],
        from: &str,
        cursor: Option<&str>,
        pseudo: &Pseudonymiser,
        level: cledion_redact::PrivacyLevel,
    ) -> std::result::Result<(usize, Vec<TraceRow>, Option<String>), TraceError> {
        match self {
            Api::Langfuse(c) => {
                let page = c.page(Some(from), cursor, MAX_PAGE).await?;
                let rows = page
                    .observations
                    .iter()
                    .filter_map(|o| to_row(o, pseudo, level))
                    .collect();
                Ok((page.observations.len(), rows, page.cursor))
            }
            Api::LangSmith(c) => {
                let p = c.page(projects, from, cursor, pseudo, level).await?;
                Ok((p.fetched, p.rows, p.cursor))
            }
            Api::Datadog(c) => {
                let p = c.page(from, cursor, pseudo, level).await?;
                Ok((p.fetched, p.rows, p.cursor))
            }
        }
    }
}

/// A source is read only while the company's consent to read it is recorded.
fn require_consent(source: &TraceSourceRow) -> Result<()> {
    match source.consent_at {
        Some(_) => Ok(()),
        None => Err(EngineError::refused(
            "CONSENT_REQUIRED",
            "the company's consent to read this source is not recorded",
        )),
    }
}

pub(crate) fn taken_over() -> EngineError {
    EngineError::refused(
        "PULL_TAKEN_OVER",
        "another process took this pull over; it writes the source's status",
    )
}

/// Whether a handle still owns its pull, as the store or the engine answers it. A `Pull` exists
/// only once started, so every way of losing it (its claim taken over or finished, its source
/// deleted, another engine acting) is `PULL_TAKEN_OVER`.
fn owned(holds: bool) -> Result<()> {
    if holds {
        Ok(())
    } else {
        Err(taken_over())
    }
}

fn kind_of(raw: &str) -> Result<SourceKind> {
    SourceKind::from_db(raw).ok_or_else(|| {
        EngineError::refused("UNKNOWN_SOURCE", "that kind of source is not supported")
    })
}

fn key<'a>(keys: &'a HashMap<String, String>, name: &str) -> Result<&'a str> {
    keys.get(name)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| EngineError::refused("EMPTY_KEY", "every key is needed"))
}

/// The name a source is stored under: `name` trimmed, or the kind's label when it is blank.
pub fn source_name(name: &str, kind: SourceKind) -> String {
    if name.trim().is_empty() {
        kind.label().to_string()
    } else {
        name.trim().to_string()
    }
}

/// Whether the engine prices `row` from the price table when the source reports no cost.
pub fn estimable(row: &TraceRow) -> bool {
    estimated_cost(row).is_some()
}

/// The input tokens neither read from nor written to a cache; `None` when the input count is
/// missing or the cache counts exceed it.
fn uncached_input(row: &TraceRow) -> Option<i64> {
    let cache = row
        .cache_read_tokens
        .unwrap_or(0)
        .checked_add(row.cache_write_tokens.unwrap_or(0))?;
    row.tokens_in?.checked_sub(cache).filter(|n| *n >= 0)
}

fn cache_exceeds_input(row: &TraceRow) -> bool {
    row.tokens_in.is_some() && uncached_input(row).is_none()
}

/// The counts the price table takes, `uncached` as the input; `Err` naming the first count
/// below 0 or above `u32::MAX`, since a clamped count is never priced.
fn fitted_counts(
    uncached: i64,
    row: &TraceRow,
    tokens_out: i64,
) -> std::result::Result<(cledion_llm::Usage, cledion_llm::CacheUsage), &'static str> {
    let count = |n: i64, name: &'static str| u32::try_from(n).map_err(|_| name);
    Ok((
        cledion_llm::Usage {
            input_tokens: count(uncached, "tokens_in")?,
            output_tokens: count(tokens_out, "tokens_out")?,
        },
        cledion_llm::CacheUsage {
            read_tokens: count(row.cache_read_tokens.unwrap_or(0), "cache_read_tokens")?,
            write_tokens: count(row.cache_write_tokens.unwrap_or(0), "cache_write_tokens")?,
        },
    ))
}

/// The name of the count that leaves a call with a model unpriced because it does not fit.
fn count_out_of_range(row: &TraceRow) -> Option<&'static str> {
    row.model.as_ref()?;
    fitted_counts(uncached_input(row)?, row, row.tokens_out?).err()
}

/// [`cledion_llm::estimate_cached_cost_usd`]'s cost of `row`, when its counts are known and fit.
fn estimated_cost(row: &TraceRow) -> Option<f64> {
    let (usage, cache) = fitted_counts(uncached_input(row)?, row, row.tokens_out?).ok()?;
    cledion_llm::estimate_cached_cost_usd(row.model.as_ref()?, usage, cache)
}

/// A call the source reported without a cost gets one from the price table, when its model and
/// token counts are known. Models without a list price stay without a cost.
fn with_estimated_cost(mut row: TraceRow) -> TraceRow {
    if row.cost_usd.is_none() {
        row.cost_usd = estimated_cost(&row);
    }
    row
}

impl Engine {
    fn api(&self, kind: SourceKind, base_url: &str, keys: &HashMap<String, String>) -> Result<Api> {
        let http = self.http.clone();
        Ok(match kind {
            SourceKind::Langfuse => Api::Langfuse(LangfuseClient::new(
                http,
                base_url,
                key(keys, "public_key")?,
                key(keys, "secret_key")?,
            )?),
            SourceKind::Langsmith => Api::LangSmith(LangSmithClient::new(
                http,
                base_url,
                key(keys, "api_key")?,
                keys.get("tenant_id").map(String::as_str),
            )?),
            SourceKind::Datadog => Api::Datadog(DatadogClient::new(
                http,
                base_url,
                key(keys, "api_key")?,
                key(keys, "app_key")?,
            )?),
            _ => {
                return Err(EngineError::refused(
                    "FILE_SOURCE",
                    "this source is read from files, not an API",
                ))
            }
        })
    }

    /// The active workspace's sources, oldest first.
    pub fn trace_sources(&self) -> Result<Vec<TraceSourceRow>> {
        Ok(self.db.trace_sources()?)
    }

    pub fn trace_source(&self, id: &str) -> Result<TraceSourceRow> {
        self.db
            .trace_source(id)?
            .ok_or_else(|| EngineError::refused("NOT_FOUND", "no such source"))
    }

    /// Every row the store holds for a source, oldest first: what `probe` counts an API
    /// source's fields over.
    pub fn source_traces(&self, source_id: &str) -> Result<Vec<TraceRow>> {
        self.trace_source(source_id)?;
        Ok(self.db.source_traces(source_id)?)
    }

    /// Checks an API source's keys against the source. Nothing is stored; fails with the
    /// source's error code when the keys or the host are refused.
    pub async fn check_api_source(&self, source: &ApiSource) -> Result<CheckedSource> {
        if !source.consent {
            return Err(EngineError::refused(
                "CONSENT_REQUIRED",
                "confirm you may read these traces",
            ));
        }
        let kind = kind_of(&source.kind)?;
        let client = self.api(kind, &source.base_url, &source.keys)?;
        client.check().await?;
        Ok(CheckedSource {
            kind,
            name: source_name(&source.name, kind),
            base_url: cledion_traces::source_base(&source.base_url)?,
            keys: source
                .keys
                .iter()
                .map(|(k, v)| (k.clone(), v.trim().to_string()))
                .filter(|(_, v)| !v.is_empty())
                .collect(),
        })
    }

    /// Stores a checked API source. `secret_ref` names where the caller keeps its keys; the
    /// keys themselves never enter the store.
    pub fn insert_api_source(
        &self,
        source: &CheckedSource,
        secret_ref: Option<&str>,
    ) -> Result<TraceSourceRow> {
        let workspace = self.db.settings()?.active_workspace_id;
        let id = self.db.insert_trace_source(&NewTraceSource {
            workspace_id: workspace.as_deref(),
            kind: source.kind.as_db(),
            name: &source.name,
            base_url: Some(&source.base_url),
            keychain_ref: secret_ref,
            consent_sha256: &sha256_hex(CONSENT_TEXT),
        })?;
        tracing::info!(target: "cledion::traces", kind = source.kind.as_db(), "source added");
        self.trace_source(&id)
    }

    /// Records the company's consent to read a source (`audit.toml`'s per-source `consent`),
    /// with the hash of the text it covers, or withdraws it. A source without one is refused
    /// by every pull and every import.
    pub fn set_consent(&self, id: &str, consent: bool) -> Result<TraceSourceRow> {
        let source = self.trace_source(id)?;
        let text = if kind_of(&source.kind)?.is_file() {
            FILE_CONSENT_TEXT
        } else {
            CONSENT_TEXT
        };
        let hash = consent.then(|| sha256_hex(text));
        self.db.set_trace_source_consent(id, hash.as_deref())?;
        tracing::info!(target: "cledion::traces", consent, "source consent set");
        self.trace_source(id)
    }

    /// Marks an API source as pulling and returns the pull, bound to its claim, or `None` when
    /// this engine is pulling it already. A source the store shows as pulling by another engine
    /// was left so by a process that stopped mid-pull, and is taken over: one process holds an
    /// audit folder. The engine it was taken from can no longer write the source's rows, clear
    /// its content, or write its resume point or status (`PULL_TAKEN_OVER`). Each start is a new
    /// claim, so a pull taken over stays so even when this engine starts the source's pull again.
    pub fn start_pull(&self, id: &str) -> Result<Option<Pull>> {
        let source = self.trace_source(id)?;
        if kind_of(&source.kind)?.is_file() {
            return Err(EngineError::refused(
                "FILE_SOURCE",
                "import more files instead of pulling",
            ));
        }
        require_consent(&source)?;
        let window_start = self.window_start()?;
        let claim = {
            let mut claims = self.claims();
            let live = self.db.pull_owner(id)?;
            if live.is_some() && live.as_ref() == claims.get(id) {
                return Ok(None);
            }
            let claim = cledion_db::new_id();
            if !self.db.claim_pull(id, &claim)? {
                return Ok(None);
            }
            claims.insert(id.to_string(), claim.clone());
            claim
        };
        match self
            .db
            .pull_start(id, &claim, &window_start, self.clock.now())
        {
            Ok(started) => owned(started.is_some())?,
            Err(e) => {
                // No handle is returned, so the claim is released here or never.
                let e = EngineError::from(e);
                if let Err(release) = self.db.end_pull(id, &claim, "error", Some(e.code())) {
                    tracing::warn!(
                        target: "cledion::traces",
                        code = EngineError::from(release).code(),
                        "a failed start could not release its claim"
                    );
                }
                return Err(e);
            }
        }
        Ok(Some(Pull {
            source_id: source.id,
            claim,
        }))
    }

    /// Refused `PULL_TAKEN_OVER` unless this engine holds `pull`'s claim and the store shows it
    /// as the source's pull under way.
    fn own_pull(&self, pull: &Pull) -> Result<()> {
        owned(self.holds(pull))?;
        let owner = self.db.pull_owner(&pull.source_id)?;
        owned(owner.as_deref() == Some(pull.claim.as_str()))
    }

    /// Whether `pull`'s claim is this engine's (or a clone's) latest for its source.
    fn holds(&self, pull: &Pull) -> bool {
        self.claims().get(&pull.source_id) == Some(&pull.claim)
    }

    /// The start of the engine's window, as the store writes times.
    fn window_start(&self) -> Result<String> {
        let start =
            self.clock.now().to_offset(time::UtcOffset::UTC) - Duration::days(self.window_days);
        start
            .replace_nanosecond(0)
            .unwrap_or(start)
            .format(&Rfc3339)
            .map_err(|_| EngineError::refused("CLOCK", "could not format the start time"))
    }

    /// Pulls an API source's traces with `keys`, from the newest trace of its last complete pull
    /// (the first reaches back the engine's window). Sources page newest first, so the resume
    /// point moves only once every page is stored: a pull cut short is read again from the same
    /// point, and no older trace is skipped. A pull refused `PULL_TOO_LONG` drops its start, so
    /// the next pull reads from the window it is given. `on_page` hears after each stored page.
    ///
    /// The pull runs under `pull`'s claim alone, on the engine that started it: a pull whose
    /// claim is gone (even when this engine has started the source again), whose source was
    /// deleted, or that another engine is handed, is refused `PULL_TAKEN_OVER` and writes nothing.
    ///
    /// The host and the kind come from the source stored under the pull's source id, so the keys
    /// only ever go to the host the source was checked and stored with.
    pub async fn pull_api_source(
        &self,
        pull: &Pull,
        keys: &HashMap<String, String>,
        mut on_page: impl FnMut(PullProgress) + Send,
    ) -> Result<PullProgress> {
        self.own_pull(pull)?;
        let stored = self
            .db
            .trace_source(&pull.source_id)?
            .ok_or_else(taken_over)?;
        let source = &stored;
        require_consent(source)?;
        let claim = pull.claim.as_str();
        let kind = kind_of(&source.kind)?;
        let base = source.base_url.as_deref().unwrap_or_default();
        let client = self.api(kind, base, keys)?;
        let projects = match &client {
            Api::LangSmith(c) => c.projects().await?,
            _ => Vec::new(),
        };
        let pseudo = self.pseudonymiser();
        let from = self
            .db
            .pull_start(&source.id, claim, &self.window_start()?, self.clock.now())?
            .ok_or_else(taken_over)?;

        let now = self.clock.now();
        let mut progress = PullProgress {
            fetched: 0,
            inserted: 0,
            cleared: 0,
            future_dated: 0,
        };
        let mut cursor: Option<String> = None;
        let mut seen: HashSet<String> = HashSet::new();
        let mut newest: Option<String> = None;
        // The read under way; a new one starts when the level changes.
        let mut read: Option<Read> = None;
        let pulled = async {
            loop {
                // A consent withdrawn or a level changed while the pull runs holds from the next
                // request.
                require_consent(&self.db.trace_source(&source.id)?.ok_or_else(taken_over)?)?;
                let level = self.privacy()?;
                if read.as_ref().map(|r| r.level) != Some(level) {
                    if let Some(done) = read.take() {
                        owned(self.end_read(&source.id, &done, true, Some(claim))?)?;
                    }
                }
                let current = read.get_or_insert_with(|| self.new_read(level));
                let (n, rows, next) = client
                    .page(&projects, &from, cursor.as_deref(), &pseudo, level)
                    .await?;
                progress.fetched += n;
                let rows: Vec<_> = rows.into_iter().map(with_estimated_cost).collect();
                progress.future_dated += rows
                    .iter()
                    .filter(|r| {
                        time::OffsetDateTime::parse(&r.started_at, &Rfc3339).is_ok_and(|t| t > now)
                    })
                    .count();
                newest = rows
                    .iter()
                    .map(|r| &r.started_at)
                    .chain(&newest)
                    .max()
                    .cloned();
                let (inserted, cleared) =
                    self.write_read(&source.id, current, &rows, Some(claim))?;
                progress.inserted += inserted;
                progress.cleared += cleared;
                on_page(progress);
                let Some(next) = next else { break };
                if !seen.insert(next.clone()) {
                    return Err(EngineError::refused(
                        "SOURCE_CURSOR_LOOP",
                        "the source named a page it had already sent; the pull stopped",
                    ));
                }
                if seen.len() >= self.max_pages {
                    // Read again from the same start, the pull would meet the same cap.
                    owned(self.db.drop_pull_start(&source.id, claim)?)?;
                    return Err(EngineError::refused(
                        "PULL_TOO_LONG",
                        "the source has more pages than one pull reads",
                    ));
                }
                cursor = Some(next);
            }
            Ok::<_, EngineError>(progress)
        }
        .await;
        let Some(r) = &read else { return pulled };
        let completed = pulled.and_then(|progress| {
            // Every page is stored: the resume point moves and the read ends in one transaction.
            owned(self.db.advance_and_end_read(
                &source.id,
                claim,
                newest.as_deref(),
                now,
                Some(&r.id),
            )?)?;
            Ok(progress)
        });
        let e = match completed {
            Ok(progress) => return Ok(progress),
            Err(e) => e,
        };
        // Every other exit ends the read failed, under the claim; a take-over that end confirms
        // outranks the pull's own error.
        match self.end_read(&source.id, r, false, Some(claim)) {
            Ok(true) => Err(e),
            Ok(false) => Err(taken_over()),
            Err(end) => {
                tracing::warn!(
                    target: "cledion::traces",
                    code = end.code(),
                    "the read of a failed pull could not be ended"
                );
                Err(e)
            }
        }
    }

    /// Ends `pull`: `ok`, or `error` with the failure's code. Refused `PULL_TAKEN_OVER`, with
    /// nothing written, unless this engine holds its claim and the claim is still the source's
    /// pull under way: not when another claim took it over (this engine's own later start
    /// included), when it was finished already, or when its source was deleted.
    pub fn finish_pull(&self, pull: &Pull, error_code: Option<&str>) -> Result<()> {
        owned(self.holds(pull))?;
        let status = if error_code.is_some() { "error" } else { "ok" };
        owned(
            self.db
                .end_pull(&pull.source_id, &pull.claim, status, error_code)?,
        )
    }

    /// Forgets where an API source's next pull would resume, so it reads the window it is
    /// given: the way out for a source whose traces since its last complete pull are more than
    /// one pull reads (`PULL_TOO_LONG` on every pull). The time of the reset is kept on the
    /// source (`resume_reset_at`), since traces before that window may never be read. Refused
    /// `PULL_UNDER_WAY` while a pull is under way.
    pub fn reset_resume_point(&self, id: &str) -> Result<TraceSourceRow> {
        let source = self.trace_source(id)?;
        if kind_of(&source.kind)?.is_file() {
            return Err(EngineError::refused(
                "FILE_SOURCE",
                "a file source has no resume point",
            ));
        }
        if !self.db.reset_resume_point(id, &self.clock.iso())? {
            return Err(EngineError::refused(
                "PULL_UNDER_WAY",
                "finish the pull under way before resetting where the next one starts",
            ));
        }
        tracing::info!(target: "cledion::traces", "source resume point reset");
        self.trace_source(id)
    }

    /// Reads exported log files into a file source. Calls already stored are not stored twice.
    /// Blocks while the files are read; the files stay where they are.
    pub fn import_trace_files(&self, import: &FileImport) -> Result<ImportSummary> {
        let kind = kind_of(&import.kind)?;
        let Some(file_source) = FileSource::of_kind(kind, &import.path) else {
            return Err(EngineError::refused(
                "API_SOURCE",
                "this source is read through its API",
            ));
        };
        let existing = match &import.source_id {
            Some(id) => Some(
                self.db
                    .trace_source(id)?
                    .filter(|s| s.kind == kind.as_db())
                    .ok_or_else(|| EngineError::refused("NOT_FOUND", "no such source"))?,
            ),
            None => None,
        };
        if !import.consent {
            return Err(EngineError::refused(
                "CONSENT_REQUIRED",
                "confirm you may read these logs",
            ));
        }
        if let Some(source) = &existing {
            require_consent(source)?;
        }
        let pseudo = self.pseudonymiser();
        let level = self.privacy()?;

        // Read everything first, so a folder of the wrong kind adds no empty source. The probe
        // reads a source through the same reader.
        let read = read_files(&file_source, &pseudo, level)?;
        if read.files == 0 {
            return Err(EngineError::refused(
                "NO_FILES",
                "no .json, .jsonl or .gz files there",
            ));
        }
        let rows = read.rows;
        if rows.is_empty() {
            return Err(TraceError::NoCalls.into());
        }

        let source = match existing {
            Some(s) => s,
            None => {
                let workspace = self.db.settings()?.active_workspace_id;
                let id = self.db.insert_trace_source(&NewTraceSource {
                    workspace_id: workspace.as_deref(),
                    kind: kind.as_db(),
                    name: &source_name(&import.name, kind),
                    base_url: None,
                    keychain_ref: None,
                    consent_sha256: &sha256_hex(FILE_CONSENT_TEXT),
                })?;
                self.trace_source(&id)?
            }
        };
        let calls = rows.len();
        let rows: Vec<TraceRow> = rows.into_iter().map(with_estimated_cost).collect();
        let cache_exceeds = rows
            .iter()
            .filter(|r| r.cost_usd.is_none() && cache_exceeds_input(r))
            .count();
        if cache_exceeds > 0 {
            tracing::warn!(
                target: "cledion::traces",
                code = CACHE_EXCEEDS_INPUT,
                calls = cache_exceeds,
                "calls stored without a cost"
            );
        }
        let mut out_of_range: BTreeMap<&str, usize> = BTreeMap::new();
        for name in rows
            .iter()
            .filter(|r| r.cost_usd.is_none())
            .filter_map(count_out_of_range)
        {
            *out_of_range.entry(name).or_default() += 1;
        }
        for (count, calls) in out_of_range {
            tracing::warn!(
                target: "cledion::traces",
                code = TOKEN_COUNT_OUT_OF_RANGE,
                count,
                calls,
                "calls stored without a cost"
            );
        }
        let mut reading = self.new_read(level);
        let stored = rows.chunks(IMPORT_BATCH).try_fold((0, 0), |(n, c), chunk| {
            self.write_read(&source.id, &mut reading, chunk, None)
                .map(|(added, cleared)| (n + added, c + cleared))
        });
        let ended = self.end_read(&source.id, &reading, stored.is_ok(), None);
        let (inserted, cleared) = stored?;
        ended?;
        self.db.set_trace_source_status(&source.id, "ok", None)?;
        tracing::info!(
            target: "cledion::traces",
            kind = kind.as_db(),
            files = read.files,
            calls,
            inserted,
            cleared,
            "files imported"
        );
        let source = self.trace_source(&source.id)?;
        Ok(ImportSummary {
            source,
            files: read.files,
            skipped_files: read.skipped_files,
            bad_lines: read.bad_lines,
            calls,
            inserted,
            cache_exceeds_input: cache_exceeds,
            cleared,
        })
    }

    /// Removes a source and its traces. Returns where the caller kept its keys, to delete them.
    pub fn delete_trace_source(&self, id: &str) -> Result<Option<String>> {
        Ok(self.db.delete_trace_source(id)?)
    }

    /// The active workspace's AI processes over the last `window_days` (the engine's window
    /// when `None`, at most 365), ending at the engine's clock.
    pub fn inventory(&self, window_days: Option<i64>) -> Result<Inventory> {
        let days = window_days.map_or(self.window_days, |d| d.clamp(1, crate::MAX_WINDOW_DAYS));
        Ok(self.db.process_inventory_at(days, self.clock.now())?)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};
    use wiremock::matchers::{body_partial_json, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use cledion_db::Writer;

    fn row(model: Option<&str>, cost: Option<f64>) -> TraceRow {
        TraceRow {
            external_trace_id: "t".into(),
            external_span_id: "s".into(),
            process_key: None,
            prompt_name: None,
            prompt_version: None,
            span_name: None,
            provider: None,
            model: model.map(str::to_string),
            system_text: None,
            input_json: None,
            tools_json: None,
            output_json: None,
            tokens_in: Some(1_000_000),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(0),
            cost_usd: cost,
            latency_ms: None,
            is_error: false,
            split_group: None,
            user_group: None,
            session_group: None,
            redaction_count: 0,
            started_at: "2026-11-30T00:00:00Z".into(),
        }
    }

    #[test]
    fn a_call_without_a_cost_is_priced_from_the_table() {
        let priced = with_estimated_cost(row(Some("claude-sonnet-5-5"), None));
        assert!(priced.cost_usd.is_some_and(|c| c > 0.0));
        assert_eq!(
            with_estimated_cost(row(Some("claude-sonnet-5-5"), Some(0.5))).cost_usd,
            Some(0.5)
        );
        assert_eq!(
            with_estimated_cost(row(Some("local-model-x"), None)).cost_usd,
            None
        );
        assert_eq!(with_estimated_cost(row(None, None)).cost_usd, None);
    }

    #[test]
    fn a_call_is_estimable_when_its_model_has_a_price_and_its_tokens_are_known() {
        assert!(estimable(&row(Some("claude-sonnet-5-5"), None)));
        assert!(!estimable(&row(Some("local-model-x"), None)));
        assert!(!estimable(&row(None, None)));
        let mut no_tokens = row(Some("claude-sonnet-5-5"), None);
        no_tokens.tokens_out = None;
        assert!(!estimable(&no_tokens));
    }

    /// Imports `records` as one JSON Lines file of `kind`: the summary and the stored rows.
    fn import_records(kind: &str, records: &[Value]) -> (ImportSummary, Vec<TraceRow>) {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("logs");
        std::fs::create_dir_all(&files).unwrap();
        let lines: String = records.iter().map(|r| format!("{r}\n")).collect();
        std::fs::write(files.join("records.jsonl"), lines).unwrap();
        let engine = at_clock(&dir.path().join("store.db"));
        let summary = engine
            .import_trace_files(&FileImport {
                kind: kind.into(),
                source_id: None,
                name: String::new(),
                path: files,
                consent: true,
            })
            .unwrap();
        let rows = engine.source_traces(&summary.source.id).unwrap();
        (summary, rows)
    }

    fn assert_cost(row: &TraceRow, want: f64) {
        let got = row.cost_usd.unwrap();
        assert!((got - want).abs() < 1e-12, "cost {got}, want {want}");
    }

    fn bedrock(id: &str, input: Value, output: Value) -> Value {
        json!({"schemaType": "ModelInvocationLog", "timestamp": "2026-11-30T12:00:00Z",
            "requestId": id, "modelId": "eu.anthropic.claude-sonnet-5-5-v1:0",
            "input": input, "output": output})
    }

    #[test]
    fn a_cached_bedrock_call_is_priced_at_its_cache_rates() {
        let messages = json!({"messages": [{"role": "user", "content": "Route it"}]});
        let (summary, rows) = import_records(
            "bedrock",
            &[
                bedrock(
                    "req-1",
                    json!({"inputTokenCount": 100, "cacheReadInputTokenCount": 20000,
                        "inputBodyJson": messages}),
                    json!({"outputTokenCount": 50}),
                ),
                bedrock(
                    "req-2",
                    json!({"inputTokenCount": 100, "inputBodyJson": messages}),
                    json!({"outputTokenCount": 50, "outputBodyJson": {
                        "content": [{"type": "text", "text": "billing"}],
                        "usage": {"input_tokens": 100, "cache_read_input_tokens": 20000,
                            "output_tokens": 50}}}),
                ),
            ],
        );
        assert_eq!((summary.inserted, summary.cache_exceeds_input), (2, 0));
        for row in &rows {
            assert_eq!(row.tokens_in, Some(20_100), "the input counts every token");
            // 100 uncached input tokens at $2, 20,000 cache reads at $0.10 and 50 output tokens
            // at $10 per million.
            assert_cost(row, 0.002_700);
        }
    }

    /// A row built from a response body, as the readers build it.
    fn body_row(model: &str, body: &Value) -> TraceRow {
        let res = cledion_traces::bodies::response(body).unwrap();
        TraceRow {
            tokens_in: res.tokens_in,
            cache_read_tokens: res.cache_read_tokens,
            cache_write_tokens: res.cache_write_tokens,
            tokens_out: res.tokens_out,
            ..row(Some(model), None)
        }
    }

    #[test]
    fn openai_s_cached_tokens_are_reads_inside_its_input_priced_at_the_cached_rate() {
        let r = body_row(
            "gpt-5.6-terra",
            &json!({"choices": [{"message": {"role": "assistant", "content": "ok"}}],
                "usage": {"prompt_tokens": 30, "prompt_tokens_details": {"cached_tokens": 20},
                    "completion_tokens": 10}}),
        );
        assert_eq!((r.tokens_in, r.cache_read_tokens), (Some(30), Some(20)));
        // 10 uncached input tokens at $2, 20 cached at $0.20 and 10 output tokens at $12 per
        // million.
        assert_cost(&with_estimated_cost(r), 0.000_144);
    }

    #[test]
    fn gemini_s_cached_tokens_are_reads_inside_its_input_priced_at_the_cached_rate() {
        let r = body_row(
            "gemini-3.8-flash",
            &json!({"candidates": [{"content": {"parts": [{"text": "ok"}]}}],
                "usageMetadata": {"promptTokenCount": 30, "cachedContentTokenCount": 20,
                    "candidatesTokenCount": 10}}),
        );
        assert_eq!((r.tokens_in, r.cache_read_tokens), (Some(30), Some(20)));
        // 10 uncached input tokens at $0.75, 20 cached at $0.075 and 10 output tokens at $3.75
        // per million.
        assert_cost(&with_estimated_cost(r), 0.000_046_5);
    }

    #[test]
    fn an_anthropic_call_prices_its_cache_reads_and_5_minute_writes() {
        let r = body_row(
            "claude-sonnet-5-5",
            &json!({"content": [{"type": "text", "text": "ok"}],
                "usage": {"input_tokens": 100_000, "cache_read_input_tokens": 600_000,
                    "cache_creation_input_tokens": 300_000, "output_tokens": 100_000}}),
        );
        assert_eq!(
            (r.tokens_in, r.cache_read_tokens, r.cache_write_tokens),
            (Some(1_000_000), Some(600_000), Some(300_000))
        );
        // 100,000 uncached input tokens at $2, 600,000 cache reads at $0.10, 300,000 cache
        // writes at the 5-minute rate of $2.50 and 100,000 output tokens at $10 per million.
        assert_cost(&with_estimated_cost(r), 2.01);
    }

    #[test]
    fn a_model_without_cache_rates_keeps_the_floor() {
        let r = TraceRow {
            tokens_in: Some(1_000_000),
            cache_read_tokens: Some(600_000),
            cache_write_tokens: Some(300_000),
            ..row(Some("mistral-large-4"), None)
        };
        // Only the 100,000 uncached input tokens, at $0.70 per million.
        assert_cost(&with_estimated_cost(r), 0.07);
    }

    #[test]
    fn a_langfuse_call_with_cache_buckets_beside_input_usage_is_priced_on_its_uncached_input() {
        let priced = |read: Value| {
            let o: cledion_traces::langfuse::Observation = serde_json::from_value(json!({
                "id": "obs-1", "traceId": "tr-1", "type": "GENERATION",
                "startTime": "2026-11-30T12:00:00.000Z", "model": "claude-sonnet-5-5",
                "inputUsage": 15.0, "outputUsage": 4.0,
                "usageDetails": {"input": 10, "cache_read_input_tokens": read,
                    "cache_creation_input_tokens": 3, "output": 4}}))
            .unwrap();
            let p = Pseudonymiser::new([1; 32]);
            with_estimated_cost(to_row(&o, &p, cledion_redact::PrivacyLevel::Standard).unwrap())
        };
        // 10 uncached input tokens at $2, 2 cache reads at $0.10, 3 cache writes at $2.50 and
        // 4 output tokens at $10 per million.
        assert_cost(&priced(json!(2)), 0.000_067_7);
        assert_eq!(
            priced(json!(-2)).cost_usd,
            None,
            "a broken bucket is never read as no cache"
        );
    }

    #[test]
    fn a_count_that_does_not_fit_leaves_the_call_unpriced() {
        let sonnet = |tokens_in: i64, reads: Option<i64>, tokens_out: i64| TraceRow {
            tokens_in: Some(tokens_in),
            cache_read_tokens: reads,
            tokens_out: Some(tokens_out),
            ..row(Some("claude-sonnet-5-5"), None)
        };
        let negative_output = sonnet(1_000_000, None, -1_000_000);
        let reads_past_u32 = sonnet(10_000_000_000, Some(9_999_999_000), 0);
        let input_at_i64_max = sonnet(i64::MAX, None, 0);
        let cases = [negative_output, reads_past_u32, input_at_i64_max];
        assert_eq!(
            cases.clone().map(|r| with_estimated_cost(r).cost_usd),
            [None, None, None]
        );
        assert_eq!(
            cases.map(|r| count_out_of_range(&r)),
            [
                Some("tokens_out"),
                Some("cache_read_tokens"),
                Some("tokens_in")
            ],
            "each is named under {TOKEN_COUNT_OUT_OF_RANGE}"
        );
        // u32::MAX uncached input tokens at $2 per million: the largest count still priced.
        let in_range = sonnet(i64::from(u32::MAX), None, 0);
        assert_eq!(count_out_of_range(&in_range), None);
        assert_cost(
            &with_estimated_cost(in_range),
            f64::from(u32::MAX) * 2.0 / 1_000_000.0,
        );
    }

    #[test]
    fn a_call_with_more_cache_than_input_is_stored_unpriced_and_counted() {
        let gemini = |id: &str, prompt: i64| {
            json!({"logging_time": "2026-11-30 12:00:03.539 UTC", "request_id": id,
                "model": "projects/p/locations/europe-west4/publishers/google/models/gemini-3.8-flash",
                "full_request": {"contents": [{"role": "user", "parts": [{"text": "Invoice?"}]}]},
                "full_response": {"candidates": [{"content": {"parts": [{"text": "yes"}]}}],
                    "usageMetadata": {"promptTokenCount": prompt, "cachedContentTokenCount": 20,
                        "candidatesTokenCount": 10}}})
        };
        let (summary, rows) = import_records("vertex", &[gemini("1", 10), gemini("2", 30)]);
        assert_eq!(
            (summary.calls, summary.inserted),
            (2, 2),
            "both calls are stored"
        );
        assert_eq!(summary.cache_exceeds_input, 1);
        let by_tokens = |n: i64| rows.iter().find(|r| r.tokens_in == Some(n)).unwrap();
        assert_eq!(by_tokens(10).cost_usd, None, "never a negative input");
        assert_cost(by_tokens(30), 0.000_046_5);
        let over = TraceRow {
            cache_read_tokens: Some(20),
            tokens_in: Some(10),
            ..row(Some("gemini-3.8-flash"), None)
        };
        assert!(!estimable(&over), "the probe reports its cost missing too");
    }

    #[test]
    fn a_blank_source_name_takes_the_kind_s_label() {
        assert_eq!(
            source_name(" Synthetic export ", SourceKind::Otel),
            "Synthetic export"
        );
        assert_eq!(
            source_name("  ", SourceKind::Langfuse),
            SourceKind::Langfuse.label()
        );
    }

    #[tokio::test]
    async fn an_api_source_needs_consent_a_known_kind_and_every_key() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::open(
            &dir.path().join("store.db"),
            &"ab".repeat(32),
            crate::http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap();
        let mut source = ApiSource {
            kind: "langfuse".into(),
            name: String::new(),
            base_url: "https://langfuse.example.test".into(),
            keys: HashMap::from([("public_key".to_string(), "pk".to_string())]),
            consent: false,
        };
        let code = |r: Result<CheckedSource>| r.unwrap_err().code();
        assert_eq!(
            code(engine.check_api_source(&source).await),
            "CONSENT_REQUIRED"
        );
        source.consent = true;
        assert_eq!(code(engine.check_api_source(&source).await), "EMPTY_KEY");
        source.kind = "otel".into();
        assert_eq!(code(engine.check_api_source(&source).await), "FILE_SOURCE");
        source.kind = "elsewhere".into();
        assert_eq!(
            code(engine.check_api_source(&source).await),
            "UNKNOWN_SOURCE"
        );
    }

    #[test]
    fn the_consent_texts_are_pinned_by_the_hash_the_store_keeps() {
        assert_eq!(
            sha256_hex(CONSENT_TEXT),
            "ba8a3883fb551d34807997977fd52cf64b3a9b8dc905d8104d397c5d096ed33e"
        );
        assert_eq!(
            sha256_hex(FILE_CONSENT_TEXT),
            "e36ae52a058e0a04c53c626476c264d375e5d4aff09c8bd99cbf20c5ebb0011a"
        );
    }

    #[tokio::test]
    async fn debug_output_names_the_keys_and_never_shows_them() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/public/v2/observations"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::open(
            &dir.path().join("store.db"),
            &"ab".repeat(32),
            crate::http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap();
        let source = ApiSource {
            kind: "langfuse".into(),
            name: "Langfuse".into(),
            base_url: server.uri(),
            keys: HashMap::from([
                ("public_key".to_string(), "pk-lf-PUBLIC-VALUE".to_string()),
                ("secret_key".to_string(), " sk-lf-SECRET-VALUE ".to_string()),
            ]),
            consent: true,
        };
        let checked = engine.check_api_source(&source).await.unwrap();
        assert_eq!(checked.keys()["secret_key"], "sk-lf-SECRET-VALUE");
        for shown in [
            format!("{source:?}"),
            format!("{checked:?}"),
            format!("{checked:#?}"),
        ] {
            assert!(shown.contains("secret_key") && shown.contains("public_key"));
            assert!(!shown.contains("SECRET-VALUE") && !shown.contains("PUBLIC-VALUE"));
        }
    }

    #[test]
    fn the_keys_of_a_source_are_wiped_when_it_is_dropped() {
        fn wiped_on_drop<T: ZeroizeOnDrop>() {}
        wiped_on_drop::<ApiSource>();
        wiped_on_drop::<CheckedSource>();
        let mut keys = HashMap::from([
            ("public_key".to_string(), "pk-lf-PUBLIC-VALUE".to_string()),
            ("secret_key".to_string(), "sk-lf-SECRET-VALUE".to_string()),
        ]);
        wipe(&mut keys);
        assert_eq!(key_names(&keys), ["public_key", "secret_key"]);
        assert!(keys.values().all(String::is_empty), "{keys:?}");
    }

    #[test]
    fn a_sources_stored_rows_are_read_and_an_unknown_source_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::open(
            &dir.path().join("store.db"),
            &"ab".repeat(32),
            crate::http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap();
        engine.ensure_workspace("Probe audit").unwrap();
        let workspace = engine.db().settings().unwrap().active_workspace_id;
        let id = engine
            .db()
            .insert_trace_source(&NewTraceSource {
                workspace_id: workspace.as_deref(),
                kind: "langfuse",
                name: "Langfuse",
                base_url: Some("https://langfuse.example.test"),
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let stored = row(Some("claude-sonnet-5-5"), None);
        engine
            .db()
            .insert_traces(
                &id,
                std::slice::from_ref(&stored),
                crate::StoredContent::Redacted,
                &Writer {
                    read_id: None,
                    fingerprint: &|t: &str| engine.fingerprint(t),
                },
            )
            .unwrap();
        assert_eq!(engine.source_traces(&id).unwrap(), [stored]);
        assert_eq!(
            engine.source_traces("no-such-source").unwrap_err().code(),
            "NOT_FOUND"
        );
    }

    const OBSERVATIONS: &str = "/api/public/v2/observations";

    fn observation(id: &str, at: &str, cost: Option<f64>) -> Value {
        json!({
            "id": id, "traceId": format!("tr-{id}"), "type": "GENERATION",
            "startTime": at, "name": "extract-invoice", "level": "DEFAULT",
            "input": {"messages": [{"role": "user", "content": "Invoice 118"}]},
            "output": {"invoice_number": "118"},
            "model": "claude-sonnet-5-5", "inputUsage": 800.0, "outputUsage": 60.0,
            "totalCost": cost, "promptName": "invoice-extract", "promptVersion": 3
        })
    }

    fn page(data: Vec<Value>, cursor: Option<&str>) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({"data": data, "meta": {"cursor": cursor}}))
    }

    fn langfuse_keys() -> HashMap<String, String> {
        HashMap::from([
            ("public_key".to_string(), "pk-lf-t".to_string()),
            ("secret_key".to_string(), "sk-lf-t".to_string()),
        ])
    }

    fn at_clock(path: &std::path::Path) -> Engine {
        at_time(path, "2026-12-01T12:00:00Z")
    }

    fn at_time(path: &std::path::Path, now: &str) -> Engine {
        let now = time::OffsetDateTime::parse(now, &Rfc3339).unwrap();
        Engine::open(
            path,
            &"ab".repeat(32),
            crate::http_client().unwrap(),
            crate::StoredContent::Redacted,
        )
        .unwrap()
        .with_clock(crate::Clock::Fixed(now))
    }

    async fn add_langfuse(engine: &Engine, server: &MockServer) -> TraceSourceRow {
        engine.ensure_workspace("Pull audit").unwrap();
        let checked = engine
            .check_api_source(&ApiSource {
                kind: "langfuse".into(),
                name: String::new(),
                base_url: server.uri(),
                keys: langfuse_keys(),
                consent: true,
            })
            .await
            .unwrap();
        engine
            .insert_api_source(&checked, Some("LANGFUSE_PUBLIC_KEY,LANGFUSE_SECRET_KEY"))
            .unwrap()
    }

    /// The `fromStartTime` of every first-page request of a pull (the check asks for one row).
    async fn pull_starts(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| {
                r.url
                    .query_pairs()
                    .any(|(k, v)| k == "limit" && v == "1000")
            })
            .filter(|r| !r.url.query_pairs().any(|(k, _)| k == "cursor"))
            .filter_map(|r| {
                r.url
                    .query_pairs()
                    .find(|(k, _)| k == "fromStartTime")
                    .map(|(_, v)| v.to_string())
            })
            .collect()
    }

    #[tokio::test]
    async fn a_pull_cut_short_resumes_from_where_it_began_and_skips_no_older_trace() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .and(query_param("cursor", "c2"))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .and(query_param("cursor", "c2"))
            .respond_with(page(
                vec![observation("o1", "2026-11-10T09:00:00.000Z", None)],
                None,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(
                vec![
                    observation("o3", "2026-11-30T09:00:00.000Z", Some(0.003)),
                    observation("o2", "2026-11-29T09:00:00.000Z", Some(0.003)),
                ],
                Some("c2"),
            ))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let engine = at_clock(&dir.path().join("store.db"));
        let source = add_langfuse(&engine, &server).await;

        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        assert!(
            engine.start_pull(&source.id).unwrap().is_none(),
            "one pull at a time"
        );
        let e = engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap_err();
        assert_eq!(e.code(), "SOURCE_STATUS");
        engine.finish_pull(&pulling, Some(e.code())).unwrap();
        let after = engine.trace_source(&source.id).unwrap();
        assert_eq!(after.trace_count, 2, "the first page was stored");
        assert_eq!(
            after.pulled_until, None,
            "but the resume point did not move"
        );

        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        let mut heard = Vec::new();
        let summary = engine
            .pull_api_source(&pulling, &langfuse_keys(), |p| heard.push(p))
            .await
            .unwrap();
        engine.finish_pull(&pulling, None).unwrap();
        assert_eq!(
            summary,
            PullProgress {
                fetched: 3,
                inserted: 1,
                cleared: 0,
                future_dated: 0
            }
        );
        assert_eq!(heard.len(), 2);
        let done = engine.trace_source(&source.id).unwrap();
        assert_eq!(done.status, "ok");
        assert_eq!(done.trace_count, 3, "the older trace is not skipped");
        assert_eq!(done.pulled_until.as_deref(), Some("2026-11-30T09:00:00Z"));
        assert_eq!(
            pull_starts(&server).await,
            vec!["2026-11-01T12:00:00Z", "2026-11-01T12:00:00Z"],
            "both pulls start at the window's start"
        );
        let process = &engine.inventory(None).unwrap().processes[0];
        assert_eq!(
            process.cost_coverage, 1.0,
            "the call without a cost was priced"
        );

        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap();
        assert_eq!(
            pull_starts(&server).await.last().map(String::as_str),
            Some("2026-11-30T09:00:00Z"),
            "a pull after a complete one starts at its newest trace"
        );
    }

    #[tokio::test]
    async fn a_first_pull_run_again_days_later_keeps_its_first_start() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .and(query_param("cursor", "c2"))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .and(query_param("cursor", "c2"))
            .respond_with(page(
                vec![observation("o1", "2026-11-03T09:00:00.000Z", None)],
                None,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(
                vec![observation("o2", "2026-11-30T09:00:00.000Z", Some(0.003))],
                Some("c2"),
            ))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let engine = at_clock(&path);
        let source = add_langfuse(&engine, &server).await;
        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        assert!(engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .is_err());
        drop(engine);

        let engine = at_time(&path, "2026-12-06T12:00:00Z");
        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap();
        engine.finish_pull(&pulling, None).unwrap();
        assert_eq!(
            pull_starts(&server).await,
            vec!["2026-11-01T12:00:00Z", "2026-11-01T12:00:00Z"],
            "the retry reads from the first pull's start, not the later window's"
        );
        assert_eq!(
            engine.trace_source(&source.id).unwrap().trace_count,
            2,
            "the trace of 3 November is stored"
        );
    }

    #[tokio::test]
    async fn a_pull_refused_too_long_lets_the_next_pull_start_at_its_shorter_window() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .and(query_param("fromStartTime", "2026-11-24T12:00:00Z"))
            .respond_with(page(
                vec![observation("o9", "2026-11-30T09:00:00.000Z", Some(0.003))],
                None,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .and(query_param("cursor", "c2"))
            .respond_with(page(
                vec![observation("o2", "2026-11-20T09:00:00.000Z", None)],
                Some("c3"),
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(
                vec![observation("o1", "2026-11-29T09:00:00.000Z", None)],
                Some("c2"),
            ))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let mut engine = at_clock(&dir.path().join("store.db"));
        engine.max_pages = 2;
        let source = add_langfuse(&engine, &server).await;

        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        let e = engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap_err();
        assert_eq!(e.code(), "PULL_TOO_LONG");
        engine.finish_pull(&pulling, Some(e.code())).unwrap();

        let shorter = engine.clone().with_window(7);
        let pulling = shorter.start_pull(&source.id).unwrap().unwrap();
        shorter
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap();
        shorter.finish_pull(&pulling, None).unwrap();
        assert_eq!(
            pull_starts(&server).await,
            vec!["2026-11-01T12:00:00Z", "2026-11-24T12:00:00Z"],
            "the second pull starts at the shorter window's start, not the capped pull's"
        );
        let done = shorter.trace_source(&source.id).unwrap();
        assert_eq!(done.status, "ok");
        assert_eq!(done.pulled_until.as_deref(), Some("2026-11-30T09:00:00Z"));
    }

    #[tokio::test]
    async fn a_trace_dated_after_the_clock_is_counted_and_holds_the_resume_point_at_the_clock() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(
                vec![
                    observation("o3", "2026-12-03T09:00:00.000Z", Some(0.003)),
                    observation("o2", "2026-11-30T09:00:00.000Z", Some(0.003)),
                ],
                None,
            ))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let engine = at_clock(&dir.path().join("store.db"));
        let source = add_langfuse(&engine, &server).await;
        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        let summary = engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap();
        engine.finish_pull(&pulling, None).unwrap();
        assert_eq!(
            summary,
            PullProgress {
                fetched: 2,
                inserted: 2,
                cleared: 0,
                future_dated: 1
            },
            "the trace dated later is stored and counted"
        );
        let done = engine.trace_source(&source.id).unwrap();
        assert_eq!(done.pulled_until.as_deref(), Some("2026-12-01T12:00:00Z"));
        assert_eq!(engine.inventory(None).unwrap().processes[0].requests, 1);

        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap();
        assert_eq!(
            pull_starts(&server).await.last().map(String::as_str),
            Some("2026-12-01T12:00:00Z"),
            "the next pull reads from the clock, not from the trace dated later"
        );
    }

    #[tokio::test]
    async fn a_source_left_pulling_by_a_stopped_process_is_taken_over() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(Vec::new(), None))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let engine = at_clock(&path);
        let source = add_langfuse(&engine, &server).await;
        assert!(engine.start_pull(&source.id).unwrap().is_some());
        drop(engine);

        let engine = at_clock(&path);
        assert_eq!(engine.trace_source(&source.id).unwrap().status, "pulling");
        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap();
        engine.finish_pull(&pulling, None).unwrap();
        assert_eq!(engine.trace_source(&source.id).unwrap().status, "ok");
    }

    #[tokio::test]
    async fn a_pull_taken_over_by_another_engine_cannot_overwrite_the_newer_pull() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(
                vec![observation("o1", "2026-11-30T09:00:00.000Z", Some(0.003))],
                None,
            ))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let stale = at_clock(&path);
        let source = add_langfuse(&stale, &server).await;
        let never = Pull {
            source_id: source.id.clone(),
            claim: "never started".into(),
        };
        let e = stale
            .pull_api_source(&never, &langfuse_keys(), |_| {})
            .await
            .unwrap_err();
        assert_eq!(e.code(), "PULL_TAKEN_OVER");
        assert_eq!(
            stale.finish_pull(&never, None).unwrap_err().code(),
            "PULL_TAKEN_OVER"
        );

        let old = stale.start_pull(&source.id).unwrap().unwrap();
        let newer = at_clock(&path);
        let pulling = newer.start_pull(&source.id).unwrap().unwrap();
        let e = stale
            .pull_api_source(&old, &langfuse_keys(), |_| {})
            .await
            .unwrap_err();
        assert_eq!(e.code(), "PULL_TAKEN_OVER");
        let e = stale.finish_pull(&old, Some("SOURCE_STATUS")).unwrap_err();
        assert_eq!(e.code(), "PULL_TAKEN_OVER");
        let row = newer.trace_source(&source.id).unwrap();
        assert_eq!(
            (row.status.as_str(), row.error_code),
            ("pulling", None),
            "the stale engine wrote nothing"
        );

        newer
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap();
        newer.finish_pull(&pulling, None).unwrap();
        let row = newer.trace_source(&source.id).unwrap();
        assert_eq!(row.status, "ok");
        assert_eq!(row.pulled_until.as_deref(), Some("2026-11-30T09:00:00Z"));
    }

    #[tokio::test]
    async fn a_source_whose_consent_is_withdrawn_is_never_pulled() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(Vec::new(), None))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let engine = at_clock(&dir.path().join("store.db"));
        let source = add_langfuse(&engine, &server).await;
        let given = source.consent_at.clone();
        assert!(given.is_some());

        let withdrawn = engine.set_consent(&source.id, false).unwrap();
        assert_eq!(withdrawn.consent_at, None);
        let e = engine.start_pull(&source.id).unwrap_err();
        assert_eq!(e.code(), "CONSENT_REQUIRED");

        assert!(engine
            .set_consent(&source.id, true)
            .unwrap()
            .consent_at
            .is_some());
        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        engine.set_consent(&source.id, false).unwrap();
        let e = engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap_err();
        assert_eq!(e.code(), "CONSENT_REQUIRED", "withdrawn during the pull");
        assert!(
            pull_starts(&server).await.is_empty(),
            "the source was never read"
        );
    }

    #[tokio::test]
    async fn a_consent_withdrawn_after_a_page_stops_the_pull_before_the_next_request() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .and(query_param("cursor", "c2"))
            .respond_with(page(
                vec![observation("o1", "2026-11-10T09:00:00.000Z", None)],
                None,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(
                vec![observation("o2", "2026-11-30T09:00:00.000Z", None)],
                Some("c2"),
            ))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let engine = at_clock(&dir.path().join("store.db"));
        let source = add_langfuse(&engine, &server).await;
        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        let e = engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {
                engine.set_consent(&source.id, false).unwrap();
            })
            .await
            .unwrap_err();
        assert_eq!(e.code(), "CONSENT_REQUIRED");
        let second_pages = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.query_pairs().any(|(k, _)| k == "cursor"))
            .count();
        assert_eq!(second_pages, 0, "the second page was never asked for");
        let after = engine.trace_source(&source.id).unwrap();
        assert_eq!((after.trace_count, after.pulled_until), (1, None));
    }

    #[tokio::test]
    async fn a_source_that_repeats_its_cursor_stops_with_a_code() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(Vec::new(), Some("again")))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let engine = at_clock(&dir.path().join("store.db"));
        let source = add_langfuse(&engine, &server).await;
        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        let e = engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap_err();
        assert_eq!(e.code(), "SOURCE_CURSOR_LOOP");
        assert_eq!(engine.trace_source(&source.id).unwrap().pulled_until, None);
    }

    async fn pull_once(engine: &Engine, id: &str) -> Result<PullProgress> {
        let pulling = engine.start_pull(id)?.unwrap();
        let pulled = engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await;
        engine.finish_pull(&pulling, pulled.as_ref().err().map(|e| e.code()))?;
        pulled
    }

    #[tokio::test]
    async fn a_backlog_over_the_cap_after_a_complete_pull_ends_with_a_recorded_reset() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .and(query_param("cursor", "c2"))
            .respond_with(page(
                vec![observation("o3", "2026-11-28T09:00:00.000Z", Some(0.003))],
                Some("c3"),
            ))
            .mount(&server)
            .await;
        for (from, id, at, next) in [
            (
                "2026-11-01T12:00:00Z",
                "o1",
                "2026-11-20T09:00:00.000Z",
                None,
            ),
            (
                "2026-11-20T09:00:00Z",
                "o2",
                "2026-11-29T09:00:00.000Z",
                Some("c2"),
            ),
            (
                "2026-11-24T12:00:00Z",
                "o9",
                "2026-11-30T09:00:00.000Z",
                None,
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(OBSERVATIONS))
                .and(query_param("fromStartTime", from))
                .respond_with(page(vec![observation(id, at, Some(0.003))], next))
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(Vec::new(), None))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let mut engine = at_clock(&dir.path().join("store.db"));
        engine.max_pages = 2;
        let source = add_langfuse(&engine, &server).await;
        let id = source.id.as_str();

        let pulling = engine.start_pull(id).unwrap().unwrap();
        let e = engine.reset_resume_point(id).unwrap_err();
        assert_eq!(e.code(), "PULL_UNDER_WAY");
        engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {})
            .await
            .unwrap();
        engine.finish_pull(&pulling, None).unwrap();
        let done = engine.trace_source(id).unwrap();
        assert_eq!(done.pulled_until.as_deref(), Some("2026-11-20T09:00:00Z"));

        let shorter = engine.clone().with_window(7);
        for e in [&engine, &shorter] {
            let refused = pull_once(e, id).await.unwrap_err();
            assert_eq!(
                refused.code(),
                "PULL_TOO_LONG",
                "the backlog is over the cap"
            );
        }

        let reset = engine.reset_resume_point(id).unwrap();
        assert_eq!(reset.pulled_until, None);
        assert_eq!(
            reset.resume_reset_at.as_deref(),
            Some("2026-12-01T12:00:00Z")
        );
        pull_once(&shorter, id).await.unwrap();
        assert_eq!(
            pull_starts(&server).await,
            vec![
                "2026-11-01T12:00:00Z",
                "2026-11-20T09:00:00Z",
                "2026-11-20T09:00:00Z",
                "2026-11-24T12:00:00Z"
            ],
            "after the reset the pull reads the window it is given"
        );
        let done = engine.trace_source(id).unwrap();
        assert_eq!(done.status, "ok");
        assert_eq!(done.pulled_until.as_deref(), Some("2026-11-30T09:00:00Z"));
        assert_eq!(
            done.resume_reset_at.as_deref(),
            Some("2026-12-01T12:00:00Z"),
            "the reset stays recorded"
        );
    }

    #[tokio::test]
    async fn an_empty_pull_after_a_reset_leaves_the_resume_point_unset() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .and(query_param("cursor", "c2"))
            .respond_with(page(
                vec![observation("o2", "2026-11-22T09:00:00.000Z", Some(0.003))],
                Some("c3"),
            ))
            .mount(&server)
            .await;
        for (from, data, next) in [
            (
                "2026-11-01T12:00:00Z",
                vec![observation("o1", "2026-11-20T09:00:00.000Z", Some(0.003))],
                None,
            ),
            (
                "2026-11-20T09:00:00Z",
                vec![observation("o3", "2026-11-23T09:00:00.000Z", Some(0.003))],
                Some("c2"),
            ),
            ("2026-11-24T12:00:00Z", Vec::new(), None),
        ] {
            Mock::given(method("GET"))
                .and(path(OBSERVATIONS))
                .and(query_param("fromStartTime", from))
                .respond_with(page(data, next))
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(Vec::new(), None))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let mut engine = at_clock(&dir.path().join("store.db"));
        engine.max_pages = 2;
        let source = add_langfuse(&engine, &server).await;
        let id = source.id.as_str();
        pull_once(&engine, id).await.unwrap();
        assert_eq!(
            engine.trace_source(id).unwrap().pulled_until.as_deref(),
            Some("2026-11-20T09:00:00Z")
        );

        engine.reset_resume_point(id).unwrap();
        let shorter = engine.clone().with_window(7);
        pull_once(&shorter, id).await.unwrap();
        assert_eq!(
            engine.trace_source(id).unwrap().pulled_until,
            None,
            "a pull that read nothing leaves the resume point unset"
        );
        pull_once(&shorter, id).await.unwrap();
        assert_eq!(
            pull_starts(&server).await,
            vec![
                "2026-11-01T12:00:00Z",
                "2026-11-24T12:00:00Z",
                "2026-11-24T12:00:00Z"
            ],
            "the backlog before the window is not read again"
        );
    }

    #[test]
    fn a_file_source_has_no_resume_point_to_reset() {
        let dir = tempfile::tempdir().unwrap();
        let engine = at_clock(&dir.path().join("store.db"));
        let id = engine
            .db()
            .insert_trace_source(&NewTraceSource {
                workspace_id: None,
                kind: "otel",
                name: "export",
                base_url: None,
                keychain_ref: None,
                consent_sha256: "ab",
            })
            .unwrap();
        let e = engine.reset_resume_point(&id).unwrap_err();
        assert_eq!(e.code(), "FILE_SOURCE");
        assert_eq!(engine.trace_source(&id).unwrap().resume_reset_at, None);
    }

    #[test]
    fn a_secret_in_tool_call_arguments_written_as_a_list_never_reaches_the_store() {
        let kv = |k: &str, v: Value| json!({"key": k, "value": v});
        let s = |v: &str| json!({"stringValue": v});
        let spans: Vec<Value> = [
            r#"[{"password":["hunter2"]}]"#,
            r#"[{"password":{"value":"hunter2"}}]"#,
        ]
        .iter()
        .enumerate()
        .map(|(i, args)| {
            let call = json!({"kvlistValue": {"values": [kv("id", s("c1")),
                kv("type", s("function")), kv("function", json!({"kvlistValue": {"values": [
                    kv("name", s("login")), kv("arguments", s(args))]}}))]}});
            let choice = json!({"kvlistValue": {"values": [kv("message", json!({"kvlistValue":
                {"values": [kv("tool_calls", json!({"arrayValue": {"values": [call]}}))]}}))]}});
            json!({"traceId": format!("aa0{i}"), "spanId": format!("bb0{i}"),
                "startTimeUnixNano": "1795165200000000000",
                "endTimeUnixNano": "1795165200840000000",
                "attributes": [kv("gen_ai.operation.name", s("chat"))],
                "events": [{"name": "gen_ai.choice", "body": choice}]})
        })
        .collect();
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("traces");
        std::fs::create_dir_all(&files).unwrap();
        std::fs::write(
            files.join("traces.jsonl"),
            json!({"resourceSpans": [{"scopeSpans": [{"spans": spans}]}]}).to_string(),
        )
        .unwrap();
        let path = dir.path().join("store.db");
        let engine = at_clock(&path);
        let summary = engine
            .import_trace_files(&FileImport {
                kind: "otel".into(),
                source_id: None,
                name: String::new(),
                path: files,
                consent: true,
            })
            .unwrap();
        assert_eq!(summary.inserted, 2);
        drop(engine);

        let store = rusqlite::Connection::open(&path).unwrap();
        let db_key = crate::master_key(&"ab".repeat(32)).unwrap().db_key_hex();
        store
            .execute_batch(&format!("PRAGMA key = \"x'{}'\";", db_key.as_str()))
            .unwrap();
        let mut stmt = store.prepare("SELECT * FROM trace").unwrap();
        let columns = stmt.column_count();
        let mut stored = String::new();
        let mut rows = stmt.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            for i in 0..columns {
                let v: rusqlite::types::Value = r.get(i).unwrap();
                stored.push_str(&format!("{v:?}\n"));
            }
        }
        assert!(stored.contains("tool_calls"), "{stored}");
        assert!(!stored.contains("hunter2"), "{stored}");
    }

    #[tokio::test]
    async fn a_pull_taken_over_while_it_waits_cannot_write_its_start_back() {
        let server = MockServer::start().await;
        let projects = json!([{"id": "p1"}]);
        Mock::given(method("GET"))
            .and(path("/api/v1/sessions"))
            .and(header("X-API-Key", "slow"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(projects.clone())
                    .set_delay(std::time::Duration::from_millis(500)),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v1/sessions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(projects))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v2/runs/query"))
            .and(body_partial_json(json!({"cursor": "c2"})))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"items": [], "next_cursor": null})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v2/runs/query"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"items": [], "next_cursor": "c2"})),
            )
            .mount(&server)
            .await;
        let keys = |k: &str| HashMap::from([("api_key".to_string(), k.to_string())]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let stale = at_clock(&path);
        stale.ensure_workspace("Pull audit").unwrap();
        let checked = stale
            .check_api_source(&ApiSource {
                kind: "langsmith".into(),
                name: String::new(),
                base_url: server.uri(),
                keys: keys("fast"),
                consent: true,
            })
            .await
            .unwrap();
        let source = stale.insert_api_source(&checked, None).unwrap();
        let old = stale.start_pull(&source.id).unwrap().unwrap();

        let mut newer = at_clock(&path);
        newer.max_pages = 1;
        let slow = keys("slow");
        let (stale_pull, newer_pull) =
            tokio::join!(stale.pull_api_source(&old, &slow, |_| {}), async {
                let pulling = newer.start_pull(&source.id).unwrap().unwrap();
                let e = newer
                    .pull_api_source(&pulling, &keys("fast"), |_| {})
                    .await
                    .unwrap_err();
                newer.finish_pull(&pulling, Some(e.code())).unwrap();
                e
            });
        assert_eq!(newer_pull.code(), "PULL_TOO_LONG");
        assert_eq!(stale_pull.unwrap_err().code(), "PULL_TAKEN_OVER");

        let shorter = at_clock(&path).with_window(7);
        let pulling = shorter.start_pull(&source.id).unwrap().unwrap();
        shorter
            .pull_api_source(&pulling, &keys("fast"), |_| {})
            .await
            .unwrap();
        let starts: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path() == "/api/v2/runs/query")
            .filter_map(|r| serde_json::from_slice::<Value>(&r.body).ok())
            .filter(|b| b.get("cursor").is_none())
            .filter_map(|b| b["min_start_time"].as_str().map(str::to_string))
            .collect();
        assert_eq!(
            starts.last().map(String::as_str),
            Some("2026-11-24T12:00:00Z"),
            "the stale engine wrote no start the shorter pull reads: {starts:?}"
        );
    }

    #[tokio::test]
    async fn a_switch_to_strict_during_a_pull_applies_to_the_pages_that_follow() {
        let server = MockServer::start().await;
        let mut with_email = observation("o1", "2026-11-10T09:00:00.000Z", Some(0.003));
        with_email["input"] = json!({"messages": [
            {"role": "user", "content": "Invoice 118, reply to jane.doe@example.test"}
        ]});
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .and(query_param("cursor", "c2"))
            .respond_with(page(vec![with_email], None))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(OBSERVATIONS))
            .respond_with(page(
                vec![observation("o2", "2026-11-30T09:00:00.000Z", Some(0.003))],
                Some("c2"),
            ))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let engine = at_clock(&path);
        let source = add_langfuse(&engine, &server).await;
        assert_eq!(
            engine.privacy().unwrap(),
            cledion_redact::PrivacyLevel::Standard
        );
        let pulling = engine.start_pull(&source.id).unwrap().unwrap();
        engine
            .pull_api_source(&pulling, &langfuse_keys(), |_| {
                engine
                    .set_privacy(cledion_redact::PrivacyLevel::Strict)
                    .unwrap();
            })
            .await
            .unwrap();

        let store = rusqlite::Connection::open(&path).unwrap();
        let db_key = crate::master_key(&"ab".repeat(32)).unwrap().db_key_hex();
        store
            .execute_batch(&format!("PRAGMA key = \"x'{}'\";", db_key.as_str()))
            .unwrap();
        let input: String = store
            .query_row(
                "SELECT input_json FROM trace WHERE external_span_id = 'o1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            !input.contains("jane.doe@example.test"),
            "the page read after the switch is redacted at strict"
        );
    }
}
