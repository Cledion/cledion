//! Read-only connectors to the AI traces a company already keeps.
//!
//! A connector reads one model call at a time from the customer's own store and maps it to
//! [`TraceRow`], our single trace format. Before a row leaves this crate its text is redacted
//! with `cledion-redact` (secrets always, personal data at the Strict level) and the raw user
//! and session ids are dropped: only [`Pseudonymiser::split_group`], a keyed hash, survives,
//! and only to keep one person's cases on one side of a test split.
//!
//! Token counts, one rule for every reader: `tokens_in` is every input token the model read,
//! cache reads and cache writes included. A source that counts its cache apart from its input
//! (Anthropic's `cache_read_input_tokens` and `cache_creation_input_tokens`, Converse's and
//! Bedrock's log records' `cacheRead…` and `cacheWrite…`, Langfuse's usage types) has them added;
//! a source that gives one input count (OpenAI's `prompt_tokens` and Gemini's
//! `promptTokenCount`, which hold their cache reads, LangSmith's `prompt_tokens`) is read as it
//! is. OpenTelemetry's `gen_ai.usage.input_tokens` and Datadog's `input_tokens` should hold their
//! cache reads and writes, but some OpenTelemetry instrumentations pass Anthropic's count on: an
//! input smaller than its cache reads and writes together has them added, any other is read as it
//! is ([`normal::input_holding_cache`]). A mapped CSV or JSON
//! Lines column is read as the total the company maps, except the identity mapping's
//! Anthropic-named column, which has its cache beside it added ([`mapped`]). `tokens_out` is
//! every output token, reasoning included. Every part of a sum is read strictly (a whole count of
//! zero or more): a sum with a part that cannot be read is missing, never partial.
//!
//! Cache tokens are also carried apart, as `cache_read_tokens` and `cache_write_tokens`, by every
//! reader that reports them: the Anthropic, Converse and Bedrock counts above, Langfuse's usage
//! types that name a cache (a write when they say `creation` or `write`, else a read), the
//! identity mapping's cache columns, OpenTelemetry's `gen_ai.usage.cache_read.input_tokens` and,
//! for writes, `gen_ai.usage.cache_write.input_tokens` (as Anthropic's SDK and the official
//! instrumentation of it write it) or `gen_ai.usage.cache_creation.input_tokens` (each also as
//! `..._input_tokens`), Datadog's
//! `cache_read_input_tokens` and `cache_write_input_tokens`, and as reads OpenAI's
//! `prompt_tokens_details.cached_tokens`
//! and Gemini's `cachedContentTokenCount`, which already sit inside their input count and are
//! never added to it again. The engine prices the uncached input (`tokens_in` less both), the
//! cache reads and writes at the price table's cache rates, and the output; where the table holds
//! no cache rate for the model, those cache tokens are not priced, and the estimate is a floor.
//!
//! Files: [`read_files`] is the one reader of a file source, for the probe and for the engine's
//! import alike.
//!
//! Hosts: a source's base URL is the one host it calls. It must be https, or http on
//! loopback (for a local Langfuse or the development fake). This allowlist is separate from
//! the model-provider allowlist in `cledion-llm`.

pub mod batch;
pub mod bedrock;
pub mod bodies;
pub mod datadog;
pub mod files;
pub mod langfuse;
pub mod langfuse_blob;
pub mod langsmith;
pub mod mapped;
pub mod normal;
pub mod otel;
pub mod probe;
pub mod vertex;

use std::path::Path;

use cledion_redact::{redact_json, redact_text, PrivacyLevel};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

/// Where traces come from: an API read with the customer's keys (Langfuse, LangSmith,
/// Datadog) or files the customer exported and the user picks (OpenTelemetry, Bedrock,
/// Vertex).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Langfuse,
    Langsmith,
    Datadog,
    Otel,
    Bedrock,
    Vertex,
}

impl SourceKind {
    pub fn as_db(self) -> &'static str {
        match self {
            SourceKind::Langfuse => "langfuse",
            SourceKind::Langsmith => "langsmith",
            SourceKind::Datadog => "datadog",
            SourceKind::Otel => "otel",
            SourceKind::Bedrock => "bedrock",
            SourceKind::Vertex => "vertex",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        Some(match s {
            "langfuse" => SourceKind::Langfuse,
            "langsmith" => SourceKind::Langsmith,
            "datadog" => SourceKind::Datadog,
            "otel" => SourceKind::Otel,
            "bedrock" => SourceKind::Bedrock,
            "vertex" => SourceKind::Vertex,
            _ => return None,
        })
    }

    /// Read from files on this computer rather than from an API.
    pub fn is_file(self) -> bool {
        matches!(
            self,
            SourceKind::Otel | SourceKind::Bedrock | SourceKind::Vertex
        )
    }

    /// The name a new source gets when the user gives none.
    pub fn label(self) -> &'static str {
        match self {
            SourceKind::Langfuse => "Langfuse",
            SourceKind::Langsmith => "LangSmith",
            SourceKind::Datadog => "Datadog",
            SourceKind::Otel => "OpenTelemetry",
            SourceKind::Bedrock => "Amazon Bedrock",
            SourceKind::Vertex => "Vertex AI",
        }
    }
}

/// The model calls in one document of a file source, redacted; an OpenTelemetry document's
/// spans alone, without the log records of other documents ([`read_files`] joins them).
/// Documents of another kind yield none.
pub fn file_rows(
    kind: SourceKind,
    doc: &serde_json::Value,
    pseudo: &Pseudonymiser,
    level: PrivacyLevel,
) -> Vec<TraceRow> {
    match kind {
        SourceKind::Otel => otel::rows(doc, pseudo, level),
        SourceKind::Bedrock => bedrock::row(doc, pseudo, level).into_iter().collect(),
        SourceKind::Vertex => vertex::row(doc, pseudo, level).into_iter().collect(),
        SourceKind::Langfuse | SourceKind::Langsmith | SourceKind::Datadog => Vec::new(),
    }
}

/// What an export folder held: the files read, the model-call records found in them, and the
/// rows those became (a record without a start time or an id yields none).
#[derive(Debug, Default)]
pub struct ExportRows {
    pub files: usize,
    /// Files too large or unreadable, and lines that are not JSON, where the reader counts them.
    pub skipped_files: usize,
    pub bad_lines: usize,
    pub records: usize,
    pub rows: Vec<TraceRow>,
    /// For an OpenTelemetry source, each row's instrumentation scope, in the rows' order (empty
    /// when the file names none); empty for the other sources.
    pub scopes: Vec<String>,
    /// Each file that could not be read, with why.
    pub skipped: Vec<files::SkippedFile>,
    /// Links under the source's folder: counted, never followed.
    pub links: usize,
    /// Folders past the depth limit, not entered.
    pub too_deep: usize,
    /// Model calls left out for want of a usable start time or id (OpenTelemetry spans).
    pub unusable_calls: usize,
    /// Model calls read whose start time is in another unit than the nanoseconds OTLP names.
    pub other_time_units: usize,
    /// Files passed over as unchanged since the source's last read ([`read_files_changed`]).
    pub unchanged_files: usize,
}

/// A file source to read, with what its files do not say.
#[derive(Clone, Debug)]
pub enum FileSource<'a> {
    Otel(&'a Path),
    Bedrock(&'a Path),
    Vertex(&'a Path),
    LangfuseBlob(&'a Path),
    LangsmithBulk(&'a Path),
    OpenaiBatch(batch::Batch<'a>),
    AnthropicBatch(batch::Batch<'a>),
    Csv(&'a Path, &'a mapped::ColumnMapping),
    Jsonl(&'a Path, &'a mapped::ColumnMapping),
}

impl<'a> FileSource<'a> {
    /// A store's file kind read from a path; `None` for an API kind.
    pub fn of_kind(kind: SourceKind, path: &'a Path) -> Option<Self> {
        match kind {
            SourceKind::Otel => Some(FileSource::Otel(path)),
            SourceKind::Bedrock => Some(FileSource::Bedrock(path)),
            SourceKind::Vertex => Some(FileSource::Vertex(path)),
            SourceKind::Langfuse | SourceKind::Langsmith | SourceKind::Datadog => None,
        }
    }

    /// The probe's name for it.
    pub fn source(&self) -> probe::Source {
        match self {
            FileSource::Otel(_) => probe::Source::Otel,
            FileSource::Bedrock(_) => probe::Source::Bedrock,
            FileSource::Vertex(_) => probe::Source::Vertex,
            FileSource::LangfuseBlob(_) => probe::Source::LangfuseBlob,
            FileSource::LangsmithBulk(_) => probe::Source::LangsmithBulk,
            FileSource::OpenaiBatch(_) => probe::Source::OpenaiBatch,
            FileSource::AnthropicBatch(_) => probe::Source::AnthropicBatch,
            FileSource::Csv(..) => probe::Source::Csv,
            FileSource::Jsonl(..) => probe::Source::Jsonl,
        }
    }
}

/// The model calls of a file source, redacted: every file under its path read once, an
/// OpenTelemetry folder's spans joined to the `gen_ai.*` log records of all its files. Bedrock
/// and Vertex files are converted one at a time, so only OpenTelemetry holds the whole folder.
pub fn read_files(
    source: &FileSource<'_>,
    pseudo: &Pseudonymiser,
    level: PrivacyLevel,
) -> Result<ExportRows, TraceError> {
    read_files_changed(source, pseudo, level, &mut |_| false)
}

/// [`read_files`], passing over each OpenTelemetry, Bedrock or Vertex file that `unchanged` says
/// is as the source's last read found it: it is counted in `unchanged_files`, not read.
/// Calls already stored are kept as they are, so a file read again would add nothing.
pub fn read_files_changed(
    source: &FileSource<'_>,
    pseudo: &Pseudonymiser,
    level: PrivacyLevel,
    unchanged: &mut dyn FnMut(&Path) -> bool,
) -> Result<ExportRows, TraceError> {
    let batch_of = |b: &batch::Batch<'_>, api: batch::Api| {
        if batch::api_of(b.dir) != Some(api) {
            return Err(TraceError::NoCalls);
        }
        batch::read(b, pseudo, level)
    };
    let (path, kind) = match source {
        FileSource::Otel(p) => (*p, SourceKind::Otel),
        FileSource::Bedrock(p) => (*p, SourceKind::Bedrock),
        FileSource::Vertex(p) => (*p, SourceKind::Vertex),
        FileSource::LangfuseBlob(p) => return langfuse_blob::read_export(p, pseudo, level),
        FileSource::LangsmithBulk(p) => return langsmith::read_bulk_export(p),
        FileSource::OpenaiBatch(b) => return batch_of(b, batch::Api::OpenAi),
        FileSource::AnthropicBatch(b) => return batch_of(b, batch::Api::Anthropic),
        FileSource::Csv(p, m) => return mapped::read_csv(p, m, pseudo, level),
        FileSource::Jsonl(p, m) => return mapped::read_jsonl(p, m, pseudo, level),
    };
    let mut read = files::Read::default();
    let list = files::list_counted(path, &mut read)?;
    let mut passed_over = 0;
    let list: Vec<_> = list
        .into_iter()
        .filter(|f| {
            let same = unchanged(f);
            passed_over += usize::from(same);
            !same
        })
        .collect();
    let mut stamps = otel::Stamps::default();
    let (records, rows, scopes) = if kind == SourceKind::Otel {
        let mut docs: Vec<serde_json::Value> = Vec::new();
        for f in &list {
            interrupt::check()?;
            docs.extend(files::documents(f, &mut read));
        }
        interrupt::check()?;
        stamps = otel::stamps(&docs);
        let (scopes, rows) = otel::scoped_rows_with_logs(&docs, pseudo, level)
            .into_iter()
            .unzip();
        (
            docs.iter()
                .map(|d| otel::operations(d).values().sum::<usize>())
                .sum(),
            rows,
            scopes,
        )
    } else {
        let mut records = 0;
        let mut rows = Vec::new();
        for f in &list {
            interrupt::check()?;
            for doc in files::documents(f, &mut read) {
                records += 1;
                rows.extend(file_rows(kind, &doc, pseudo, level));
            }
        }
        (records, rows, Vec::new())
    };
    Ok(ExportRows {
        files: read.files,
        skipped_files: read.skipped_files,
        bad_lines: read.bad_lines,
        records,
        rows,
        scopes,
        skipped: read.skipped,
        links: read.links,
        too_deep: read.too_deep,
        unusable_calls: stamps.unusable,
        other_time_units: stamps.other_units,
        unchanged_files: passed_over,
    })
}

/// One model call in our trace format, already redacted and pseudonymised.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraceRow {
    pub external_trace_id: String,
    pub external_span_id: String,
    /// The process this call belongs to, from keys the source already carries.
    pub process_key: Option<String>,
    pub prompt_name: Option<String>,
    pub prompt_version: Option<String>,
    pub span_name: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub system_text: Option<String>,
    pub input_json: Option<String>,
    pub tools_json: Option<String>,
    pub output_json: Option<String>,
    pub tokens_in: Option<i64>,
    /// Of `tokens_in`, the tokens read from a prompt cache and those written to it, when the
    /// source reports them. Left out of the JSON when missing, so other rows keep their form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<i64>,
    pub tokens_out: Option<i64>,
    pub cost_usd: Option<f64>,
    pub latency_ms: Option<i64>,
    pub is_error: bool,
    pub split_group: Option<String>,
    /// The keyed hash of the user alone, and of the session alone (a set groups by session, and
    /// by user only when the card says the users are the people the data is about).
    pub user_group: Option<String>,
    pub session_group: Option<String>,
    pub redaction_count: u32,
    /// RFC 3339.
    pub started_at: String,
}

#[derive(Debug, thiserror::Error)]
pub enum TraceError {
    #[error("the source host is not allowed")]
    HostNotAllowed,
    #[error("the source refused the keys")]
    Unauthorized,
    #[error("the source is rate limiting")]
    RateLimited,
    #[error("the source answered with status {0}")]
    Status(u16),
    #[error("network error")]
    Network,
    #[error("the source's answer could not be read")]
    Decode,
    #[error("the files cannot be read")]
    Unreadable,
    /// A source's path that does not exist or cannot be read, named with why (`UNREADABLE`).
    #[error("{0}")]
    PathUnreadable(String),
    #[error("the folder holds too many files")]
    TooManyFiles,
    #[error("the files hold no model calls this source writes")]
    NoCalls,
    #[error("Parquet files are not read yet")]
    ParquetNotRead,
    #[error("the source answered with part of a page, again after asking again")]
    Partial,
    #[error("the workspace lists more projects than a read lists (100,000)")]
    TooManyProjects,
    #[error("the host is the site's web address, not its API's: use {0}")]
    WebAddress(&'static str),
    #[error("stopped (Ctrl-C)")]
    Interrupted,
    /// The files to read need more memory than is free (`NOT_ENOUGH_MEMORY`), by
    /// [`files::memory_needed`]: nothing is read.
    #[error(
        "reading these files needs about {} of memory, and {} is free: read them in parts, \
         moving the files into subfolders by time, each period's trace and log files \
         together, each subfolder a source of its own in audit.toml",
        files::amount(.needed),
        files::amount(.available)
    )]
    NotEnoughMemory { needed: u64, available: u64 },
}

/// Ctrl-C: a request that the work under way stop at its next safe point (between files,
/// batches of rows or pages), so that the store is closed before the process ends. Set once,
/// never cleared: a stopped run ends.
pub mod interrupt {
    use std::sync::atomic::{AtomicBool, Ordering};

    static ASKED: AtomicBool = AtomicBool::new(false);

    /// Asks the work to stop.
    pub fn ask() {
        ASKED.store(true, Ordering::SeqCst);
    }

    /// Whether the work was asked to stop.
    pub fn asked() -> bool {
        ASKED.load(Ordering::SeqCst)
    }

    /// `Err(Interrupted)` once the work was asked to stop.
    pub fn check() -> Result<(), super::TraceError> {
        if asked() {
            Err(super::TraceError::Interrupted)
        } else {
            Ok(())
        }
    }
}

impl TraceError {
    /// A short code for logs and the UI; never content.
    pub fn code(&self) -> &'static str {
        match self {
            TraceError::HostNotAllowed => "HOST_NOT_ALLOWED",
            TraceError::Unauthorized => "UNAUTHORIZED",
            TraceError::RateLimited => "RATE_LIMITED",
            TraceError::Status(_) => "SOURCE_STATUS",
            TraceError::Network => "NETWORK",
            TraceError::Decode => "DECODE",
            TraceError::Unreadable | TraceError::PathUnreadable(_) => "UNREADABLE",
            TraceError::TooManyFiles => "TOO_MANY_FILES",
            TraceError::NoCalls => "NO_CALLS",
            TraceError::ParquetNotRead => "PARQUET_NOT_READ",
            TraceError::Partial => "SOURCE_PARTIAL",
            TraceError::TooManyProjects => "TOO_MANY_PROJECTS",
            TraceError::WebAddress(_) => "DATADOG_WEB_ADDRESS",
            TraceError::Interrupted => "INTERRUPTED",
            TraceError::NotEnoughMemory { .. } => "NOT_ENOUGH_MEMORY",
        }
    }
}

/// The base URL a source may call: https anywhere, or http on loopback. No path beyond the
/// root, no credentials, query or fragment. Returns it without a trailing slash.
pub fn source_base(raw: &str) -> Result<String, TraceError> {
    let url = Url::parse(raw.trim()).map_err(|_| TraceError::HostNotAllowed)?;
    let host = url.host_str().ok_or(TraceError::HostNotAllowed)?;
    let loopback = matches!(host, "127.0.0.1" | "localhost" | "[::1]");
    let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    let clean = url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && (url.path() == "/" || url.path().is_empty());
    if !(scheme_ok && clean) {
        return Err(TraceError::HostNotAllowed);
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// What starts a stored id that is a keyed hash ([`Pseudonymiser::link_id`]).
const LINK_PREFIX: &str = "h:";

/// Turns raw user and session ids into a keyed hash, so the same person lands in the same
/// split group without their id ever being stored. The key is a subkey of the app's master
/// key; without it the hash cannot be linked back to an id.
pub struct Pseudonymiser {
    key: [u8; 32],
}

impl Pseudonymiser {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    /// The user if the source names one, else the session; `None` when it names neither.
    pub fn split_group(&self, user: Option<&str>, session: Option<&str>) -> Option<String> {
        match (nonempty(user), nonempty(session)) {
            (Some(u), _) => Some(self.keyed("user", u)),
            (None, Some(s)) => Some(self.keyed("session", s)),
            (None, None) => None,
        }
    }

    /// The user alone, hashed as in [`Self::split_group`].
    pub fn user_group(&self, user: Option<&str>) -> Option<String> {
        nonempty(user).map(|u| self.keyed("user", u))
    }

    /// The session alone, hashed as in [`Self::split_group`].
    pub fn session_group(&self, session: Option<&str>) -> Option<String> {
        nonempty(session).map(|s| self.keyed("session", s))
    }

    /// The id a row stores and joins on: the source's own id when the redactor leaves it as it
    /// is, else `h:` and its keyed hash, so no secret reaches the store and two ids the redactor
    /// would mask alike stay two calls. The redactor decides at Strict whatever the source's level,
    /// so one id is stored alike from every page, and an id already shaped `h:…` is hashed too.
    pub fn link_id(&self, id: &str) -> String {
        if !id.starts_with(LINK_PREFIX) && redact_text(id, PrivacyLevel::Strict).text == id {
            id.to_string()
        } else {
            format!("{LINK_PREFIX}{}", self.keyed("link", id))
        }
    }

    fn keyed(&self, tag: &str, id: &str) -> String {
        let mut h = Sha256::new();
        h.update(self.key);
        h.update(tag.as_bytes());
        h.update([0]);
        h.update(id.as_bytes());
        hex::encode(&h.finalize()[..16])
    }
}

/// The process a model call belongs to, from what the source already carries: the managed
/// prompt's name (all its versions are one process), else the trace or span name, else the
/// system prompt with its numbers blanked, hashed (calls that share a template). `None` when
/// none of these exist.
pub fn process_key(
    prompt_name: Option<&str>,
    name: Option<&str>,
    system: Option<&str>,
) -> Option<String> {
    if let Some(p) = nonempty(prompt_name) {
        return Some(format!("prompt:{p}"));
    }
    if let Some(n) = nonempty(name) {
        return Some(format!("name:{n}"));
    }
    let system = nonempty(system)?;
    let mut template = String::with_capacity(system.len());
    let mut in_number = false;
    for c in system.chars() {
        if c.is_ascii_digit() {
            if !in_number {
                template.push('0');
            }
            in_number = true;
        } else {
            in_number = false;
            template.push(c);
        }
    }
    let template = template.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(format!("template:{}", &sha256_hex(&template)[..12]))
}

/// What a person reads for a process key: the prompt or trace name, or "Unnamed prompt" and
/// the start of the template hash.
pub fn process_label(key: &str) -> String {
    match key.split_once(':') {
        Some(("prompt", n)) | Some(("name", n)) => n.to_string(),
        Some(("template", h)) => format!("Unnamed prompt {}", &h[..h.len().min(6)]),
        _ => key.to_string(),
    }
}

/// Hex SHA-256 of a text, for recording which consent wording a user agreed to.
pub fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn nonempty(s: Option<&str>) -> Option<&str> {
    s.map(str::trim).filter(|s| !s.is_empty())
}

/// Redacts a piece of text from a trace and adds what it replaced to `count`.
pub(crate) fn scrub(text: &str, level: PrivacyLevel, count: &mut u32) -> String {
    let r = redact_text(text, level);
    *count += r.counts.values().sum::<u32>();
    r.text
}

/// Redacts a JSON value from a trace leaf by leaf, adds what it replaced to `count`, and
/// serializes it: the stored text always parses back.
pub(crate) fn scrub_json(
    mut value: serde_json::Value,
    level: PrivacyLevel,
    count: &mut u32,
) -> String {
    *count += redact_json(&mut value, level).values().sum::<u32>();
    value.to_string()
}

/// Which company serves a model, from its name. `None` when the name says nothing.
pub fn provider_of(model: &str) -> Option<&'static str> {
    let m = model.to_ascii_lowercase();
    let m = m.rsplit('/').next().unwrap_or(&m);
    if m.starts_with("claude") || m.contains("anthropic") {
        Some("anthropic")
    } else if m.starts_with("gpt")
        || m.starts_with("o1")
        || m.starts_with("o3")
        || m.starts_with("o4")
    {
        Some("openai")
    } else if m.starts_with("gemini") {
        Some("google")
    } else if m.starts_with("mistral") || m.starts_with("magistral") || m.starts_with("codestral") {
        Some("mistral")
    } else if m.starts_with("qwen") || m.starts_with("llama") || m.starts_with("deepseek") {
        Some("open-weight")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_hosts_are_https_or_loopback() {
        assert_eq!(
            source_base("https://cloud.langfuse.com/").unwrap(),
            "https://cloud.langfuse.com"
        );
        assert_eq!(
            source_base("http://127.0.0.1:3900").unwrap(),
            "http://127.0.0.1:3900"
        );
        for bad in [
            "http://cloud.langfuse.com",
            "https://user:pw@cloud.langfuse.com",
            "https://cloud.langfuse.com/api/public",
            "https://cloud.langfuse.com/?x=1",
            "ftp://example.com",
            "not a url",
        ] {
            assert!(source_base(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn split_groups_are_stable_keyed_and_never_the_id() {
        let p = Pseudonymiser::new([7; 32]);
        let a = p.split_group(Some("anna@example.com"), Some("s1")).unwrap();
        assert_eq!(
            a,
            p.split_group(Some("anna@example.com"), Some("s2")).unwrap()
        );
        assert!(!a.contains("anna"));
        assert_eq!(a.len(), 32);
        assert_ne!(
            a,
            Pseudonymiser::new([8; 32])
                .split_group(Some("anna@example.com"), None)
                .unwrap()
        );
        assert_ne!(a, p.split_group(None, Some("anna@example.com")).unwrap());
        assert!(p.split_group(Some(" "), None).is_none());
    }

    #[test]
    fn process_keys_prefer_prompt_then_name_then_template() {
        assert_eq!(
            process_key(Some("invoice-extract"), Some("x"), None).as_deref(),
            Some("prompt:invoice-extract")
        );
        assert_eq!(
            process_key(None, Some("ticket-triage"), None).as_deref(),
            Some("name:ticket-triage")
        );
        let a = process_key(None, None, Some("Route ticket 4711 to a team")).unwrap();
        let b = process_key(None, None, Some("Route  ticket 8 to a team")).unwrap();
        assert_eq!(a, b, "numbers and spacing do not split a template");
        assert!(a.starts_with("template:"));
        assert!(process_key(None, Some(" "), None).is_none());
        assert_eq!(process_label("prompt:invoice-extract"), "invoice-extract");
        assert!(process_label(&a).starts_with("Unnamed prompt "));
    }

    #[test]
    fn providers_from_model_names() {
        assert_eq!(provider_of("claude-sonnet-5-5"), Some("anthropic"));
        assert_eq!(provider_of("GPT-5.6-Terra"), Some("openai"));
        assert_eq!(provider_of("gemini-3.8-flash"), Some("google"));
        assert_eq!(provider_of("my-finetune"), None);
    }
}
