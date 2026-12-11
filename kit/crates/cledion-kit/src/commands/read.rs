//! `read`: each source of `audit.toml` into the store, its consent mirrored there first.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use cledion_db::TraceSourceRow;
use cledion_engine::{ApiSource, Engine, EngineError, FileImport, ImportSummary, PullProgress};
use cledion_traces::files::SkippedFile;
use cledion_traces::SourceKind;
use serde::Serialize;
use serde_json::json;
use time::format_description::well_known::Rfc3339;
use zeroize::Zeroize;

use crate::cli::ReadArgs;
use crate::commands::Audit;
use crate::config::{content_line, Content, Source, SourceKey};
use crate::failure::{code_of, refused, usage, Failure, Outcome};
use crate::folder::no_link_in_path;
use crate::Done;

/// A source's keys, wiped from memory when dropped.
struct Keys(HashMap<String, String>);

impl Drop for Keys {
    fn drop(&mut self) {
        self.0.values_mut().for_each(Zeroize::zeroize);
    }
}

/// The keys an API source names, read from the environment; a required one unset is refused.
fn keys_from_env(keys: &[SourceKey]) -> Outcome<Keys> {
    let mut out = Keys(HashMap::new());
    for k in keys {
        match std::env::var(&k.env) {
            Ok(v) if !v.trim().is_empty() => {
                out.0.insert(k.name.to_string(), v);
            }
            _ if k.required => {
                return Err(refused(
                    "source_key_missing",
                    format!("the environment variable {} is not set", k.env),
                ))
            }
            _ => {}
        }
    }
    Ok(out)
}

#[derive(Debug, Serialize)]
struct FileCounts {
    files: usize,
    skipped_files: usize,
    bad_lines: usize,
    calls: usize,
    inserted: usize,
    cleared: usize,
    /// Each file that could not be read, with why.
    skipped: Vec<SkippedFile>,
    /// Links under the source's folder, not followed.
    links: usize,
    /// Folders past the depth limit, not entered.
    too_deep: usize,
    /// Calls left out for want of a usable start time or span id.
    unusable_calls: usize,
    /// Calls read whose start time is in seconds, milliseconds or microseconds.
    other_time_units: usize,
    /// Calls dated after the clock: stored, and kept out of the window until their time.
    future_dated: usize,
    /// Files passed over as unchanged since the source's last complete read.
    unchanged_files: usize,
}

impl From<ImportSummary> for FileCounts {
    fn from(s: ImportSummary) -> Self {
        FileCounts {
            files: s.files,
            skipped_files: s.skipped_files,
            bad_lines: s.bad_lines,
            calls: s.calls,
            inserted: s.inserted,
            cleared: s.cleared,
            skipped: s.skipped,
            links: s.links,
            too_deep: s.too_deep,
            unusable_calls: s.unusable_calls,
            other_time_units: s.other_time_units,
            future_dated: s.future_dated,
            unchanged_files: s.unchanged_files,
        }
    }
}

/// The files a read skipped, the first few named with why.
fn skipped_named(skipped: &[SkippedFile]) -> String {
    const NAMED: usize = 5;
    let mut named: Vec<String> = skipped
        .iter()
        .take(NAMED)
        .map(|s| format!("{}: {}", s.path.display(), s.reason))
        .collect();
    if skipped.len() > NAMED {
        named.push(format!("{} more", skipped.len() - NAMED));
    }
    named.join("; ")
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Counts {
    Files(FileCounts),
    Pulled(PullProgress),
}

impl Counts {
    /// Stored calls whose content the read cleared.
    fn cleared(&self) -> usize {
        match self {
            Counts::Files(c) => c.cleared,
            Counts::Pulled(p) => p.cleared,
        }
    }

    /// One line: calls and new rows, and what could not be read or is dated later.
    fn said(&self) -> String {
        match self {
            Counts::Files(c) => {
                let mut line =
                    format!("{} calls in {} files, {} new", c.calls, c.files, c.inserted);
                if c.unchanged_files > 0 {
                    line.push_str(&format!(
                        "; {} files unchanged since the last read, passed over",
                        c.unchanged_files
                    ));
                }
                // The files and folders that could not be read, each named with why.
                if !c.skipped.is_empty() {
                    line.push_str(&format!(
                        "; {} skipped ({})",
                        c.skipped.len(),
                        skipped_named(&c.skipped)
                    ));
                }
                if c.bad_lines > 0 {
                    line.push_str(&format!("; {} lines unreadable", c.bad_lines));
                }
                if c.unusable_calls > 0 {
                    line.push_str(&format!(
                        "; {} calls without a usable start time or span id, left out",
                        c.unusable_calls
                    ));
                }
                if c.other_time_units > 0 {
                    line.push_str(&format!(
                        "; {} calls stamped in seconds, milliseconds or microseconds, read as such",
                        c.other_time_units
                    ));
                }
                if c.links > 0 {
                    line.push_str(&format!("; {} links not followed", c.links));
                }
                if c.too_deep > 0 {
                    line.push_str(&format!(
                        "; {} folders past the depth limit not entered",
                        c.too_deep
                    ));
                }
                if c.future_dated > 0 {
                    line.push_str(&format!(
                        "; {} dated after the window's end, kept out of it",
                        c.future_dated
                    ));
                }
                line
            }
            Counts::Pulled(p) => {
                let mut line = format!("{} fetched, {} new", p.fetched, p.inserted);
                if p.experiments_left_out > 0 {
                    line.push_str(&format!(
                        "; {} experiment projects (a dataset's evaluation runs) left out",
                        p.experiments_left_out
                    ));
                }
                if p.future_dated > 0 {
                    line.push_str(&format!(
                        "; {} dated after the window's end, kept out of it",
                        p.future_dated
                    ));
                }
                line
            }
        }
    }
}

#[derive(Debug, Serialize)]
struct SourceRead {
    source: usize,
    kind: &'static str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    counts: Option<Counts>,
    /// When the source's resume point was last reset, and the point it cleared: traces between
    /// that point and the next pull's start may never have been read.
    #[serde(flatten)]
    reset: Reset,
}

#[derive(Debug, Default, Serialize)]
struct Reset {
    resume_reset_at: Option<String>,
    resume_reset_from: Option<String>,
}

impl Reset {
    fn of(row: Option<&TraceSourceRow>) -> Reset {
        Reset {
            resume_reset_at: row.and_then(|r| r.resume_reset_at.clone()),
            resume_reset_from: row.and_then(|r| r.resume_reset_from.clone()),
        }
    }

    /// What the reset means for the pull after it, which reads the window from `window_start`:
    /// the traces between the point it cleared and that start are not read when the point is
    /// before it; otherwise nothing is missed.
    fn said(&self, window_start: &str) -> Option<String> {
        let at = self.resume_reset_at.as_deref()?;
        let parse = |t: &str| time::OffsetDateTime::parse(t, &Rfc3339).ok();
        let missed = self.resume_reset_from.as_deref().filter(|from| {
            parse(from)
                .zip(parse(window_start))
                .is_some_and(|(f, w)| f < w)
        });
        Some(match missed {
            Some(from) => format!(
                "its resume point was reset at {at}: traces that started between {from} and \
                 {window_start}, the window's start, are not read"
            ),
            None => format!(
                "its resume point was reset at {at}: the next pull reads the window from its \
                 start, {window_start}"
            ),
        })
    }
}

/// Resets the resume point of source `number` (from 1, as audit.toml lists them), and says so.
fn reset_resume(engine: &Engine, sources: &[Source], number: usize) -> Outcome<Option<String>> {
    let source = number
        .checked_sub(1)
        .and_then(|i| sources.get(i))
        .ok_or_else(|| {
            usage(
                "source_unknown",
                "--reset-resume names no source: give its number in audit.toml, from 1",
            )
        })?;
    let row = stored(engine, source)?.ok_or_else(|| {
        refused(
            "source_not_read",
            "that source has no resume point: it has never been read",
        )
    })?;
    let row = engine.reset_resume_point(&row.id)?;
    let reset = Reset::of(Some(&row));
    let window_start = engine.window_start()?;
    Ok(reset
        .said(&window_start)
        .map(|said| format!("source {number} ({}): {said}", source.kind().as_db())))
}

/// `failure` with `note`, something this run did, named in its reason, so a read that then
/// fails still says it.
fn with_note(failure: Failure, note: Option<&str>) -> Failure {
    let Some(note) = note else {
        return failure;
    };
    match failure {
        Failure::Refused {
            code,
            message,
            details,
        } => Failure::Refused {
            code,
            message: format!("{message}; {note}"),
            details,
        },
        Failure::Usage { code, message } => Failure::Usage {
            code,
            message: format!("{message}; {note}"),
        },
        other => other,
    }
}

/// Stored calls whose content the sources read cleared.
fn cleared_by(results: &[SourceRead]) -> usize {
    results
        .iter()
        .filter_map(|r| r.counts.as_ref())
        .map(Counts::cleared)
        .sum()
}

/// What the store holds, counted in SQL with no content read: the calls that hold content, and a
/// line that, under none, says no content is stored only when no call holds any, and otherwise
/// how many calls still do and in which sources.
fn content_held(engine: &Engine, content: Content, sources: &[Source]) -> Outcome<(u64, String)> {
    let mut held: BTreeMap<String, u64> = BTreeMap::new();
    for count in engine.db().stored_counts().map_err(EngineError::from)? {
        if count.with_content > 0 {
            *held.entry(count.source_id).or_default() += count.with_content;
        }
    }
    let total: u64 = held.values().sum();
    if total == 0 || content == Content::Redacted {
        return Ok((total, content_line(content)));
    }
    let mut named = Vec::new();
    for (i, source) in sources.iter().enumerate() {
        // A trace service whose address the tool may not call has no row: it was never read.
        let row = match stored(engine, source) {
            Ok(row) => row,
            Err(e) if e.code() == "host_not_allowed" => None,
            Err(e) => return Err(e),
        };
        if let Some(calls) = row.and_then(|row| held.remove(&row.id)) {
            named.push(format!(
                "{calls} from source {} ({})",
                i + 1,
                source.kind().as_db()
            ));
        }
    }
    for (id, calls) in held {
        let kind = engine.trace_source(&id)?.kind;
        named.push(format!("{calls} from a {kind} source not in audit.toml"));
    }
    let line = format!(
        "content: none (no new content is stored, but {total} calls still hold content earlier \
         reads stored: {})",
        named.join(", ")
    );
    Ok((total, line))
}

/// The store's row for `source`, if it has one.
fn stored(engine: &Engine, source: &Source) -> Outcome<Option<TraceSourceRow>> {
    let rows = engine.trace_sources()?;
    Ok(match source {
        Source::Files { kind, name, .. } => rows
            .into_iter()
            .find(|s| s.kind == kind.as_db() && s.name == *name),
        Source::Api { kind, host, .. } => {
            // The address is not quoted back: one that breaks the rule may hold a password.
            let base = cledion_traces::source_base(host).map_err(|_| {
                refused(
                    "host_not_allowed",
                    "its host in audit.toml is not one the tool may call: a trace service's \
                     address starts with https:// (http:// only for 127.0.0.1 or localhost) and \
                     holds no user name, password, path, query or fragment",
                )
            })?;
            let secret_ref = source.secret_ref();
            rows.into_iter().find(|s| {
                s.kind == kind.as_db()
                    && s.base_url.as_deref() == Some(base.as_str())
                    && s.keychain_ref == secret_ref
            })
        }
    })
}

/// A file source's path as a refusal names it, with the Windows form of a path Git Bash wrote
/// (`/c/Users/...` is `c:/Users/...`), which a Windows program cannot read as given.
pub(crate) fn path_words(given: &str) -> String {
    let mut said = format!("the path in audit.toml is {given}");
    let bytes = given.as_bytes();
    let git_bash =
        bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b'/';
    if git_bash {
        said.push_str(&format!(
            "; if that is Git Bash's way of writing a Windows path, write it as {}:{} instead",
            given[1..2].to_ascii_lowercase(),
            &given[2..]
        ));
    }
    said
}

fn read_files(
    engine: &Engine,
    kind: SourceKind,
    name: &str,
    (path, given): (&Path, &str),
    id: Option<String>,
) -> Outcome<Counts> {
    let summary = engine
        .import_trace_files(&FileImport {
            kind: kind.as_db().to_string(),
            source_id: id,
            name: name.to_string(),
            path: path.to_path_buf(),
            consent: true,
        })
        .map_err(Failure::from)
        .map_err(|e| match e {
            // A path that cannot be read, or holds no trace file, is named.
            Failure::Refused {
                code,
                message,
                details,
            } if code == "unreadable" || code == "no_files" => Failure::Refused {
                message: format!("{message}: {}", path_words(given)),
                code,
                details,
            },
            other => other,
        })?;
    Ok(Counts::Files(summary.into()))
}

async fn pull(
    engine: &Engine,
    source: &Source,
    row: Option<TraceSourceRow>,
    index: usize,
) -> Outcome<Counts> {
    let Source::Api {
        kind,
        name,
        host,
        keys,
        ..
    } = source
    else {
        return Err(Failure::Unexpected { kind: "source" });
    };
    let keys = keys_from_env(keys)?;
    let row = match row {
        Some(row) => row,
        None => {
            let checked = engine
                .check_api_source(&ApiSource {
                    kind: kind.as_db().to_string(),
                    name: name.clone(),
                    base_url: host.clone(),
                    keys: keys.0.clone(),
                    consent: true,
                })
                .await?;
            engine.insert_api_source(&checked, source.secret_ref().as_deref())?
        }
    };
    let Some(pull) = engine.start_pull(&row.id)? else {
        return Err(refused(
            "pull_running",
            "this source is being pulled already",
        ));
    };
    let kind_name = kind.as_db();
    let pulled = engine
        .pull_api_source(&pull, &keys.0, |p| {
            eprintln!(
                "read: source {index} ({kind_name}): {} fetched, {} stored",
                p.fetched, p.inserted
            );
        })
        .await;
    let finished = engine.finish_pull(&pull, pulled.as_ref().err().map(|e| e.code()));
    let progress = pulled?;
    finished?;
    // A service that holds no call is "no traces yet", as a folder of files with none is: an
    // empty project, or keys that reach another project.
    if engine.trace_source(&row.id)?.trace_count == 0 {
        return Err(refused(
            "no_calls",
            "the service holds no model call since the window's start: check that the keys \
             reach the project that records the calls, or, if nothing is recorded yet, see \
             Traces in the README",
        ));
    }
    Ok(Counts::Pulled(progress))
}

/// The refusal of `read` and `probe` when `audit.toml` names no source.
pub fn no_sources() -> Failure {
    refused(
        "no_sources",
        "audit.toml names no source: add a [[source]] (see its header)",
    )
}

pub async fn run(audit: &Audit, engine: &Engine, offline: bool, args: &ReadArgs) -> Outcome<Done> {
    let sources = audit.config.sources(audit.folder.root())?;
    if sources.is_empty() {
        return Err(no_sources());
    }
    let reset_now = match args.reset_resume {
        Some(number) => reset_resume(engine, &sources, number)?,
        None => None,
    };
    let mut results = Vec::new();
    let mut lines = Vec::new();
    // Said once, on the read that resets; the result keeps recording it on every read.
    if let Some(line) = &reset_now {
        eprintln!("read: {line}");
        lines.push(line.clone());
    }
    let mut first_failure: Option<Failure> = None;
    // A refusal names its source.
    let named = |index: usize, kind: &str, e: Failure| match e {
        Failure::Refused {
            code,
            message,
            details,
        } => Failure::Refused {
            code: code_of(&code),
            message: format!("source {index} ({kind}): {message}"),
            details,
        },
        other => other,
    };
    for (i, source) in sources.iter().enumerate() {
        let index = i + 1;
        let kind = source.kind().as_db();
        let row = match stored(engine, source) {
            Ok(row) => row,
            // Under --offline a trace service is skipped below, its address never used: the
            // check is for a run that calls it. Any other refusal (the store's) still stops it.
            Err(e)
                if offline
                    && matches!(source, Source::Api { .. })
                    && e.code() == "host_not_allowed" =>
            {
                None
            }
            Err(e) => {
                eprintln!("read: source {index} ({kind}): refused: {}", e.code());
                first_failure.get_or_insert(named(index, kind, e));
                continue;
            }
        };
        let reset = Reset::of(row.as_ref());
        // The store holds the consent audit.toml gives now, withdrawn as well as given.
        if let Some(row) = &row {
            if let Err(e) = engine.set_consent(&row.id, source.consent()) {
                first_failure.get_or_insert(e.into());
                continue;
            }
        }
        let outcome = if !source.consent() {
            Err(refused(
                "consent_required",
                "audit.toml does not give this source's consent (consent = true); the calls \
                 read from it before are deleted from the store",
            ))
        } else {
            match source {
                Source::Files {
                    kind,
                    name,
                    path,
                    given,
                    ..
                } => no_link_in_path(path).and_then(|()| {
                    read_files(
                        engine,
                        *kind,
                        name,
                        (path.as_path(), given.as_str()),
                        row.map(|r| r.id),
                    )
                }),
                Source::Api { .. } if offline => {
                    results.push(SourceRead {
                        source: index,
                        kind,
                        status: "skipped",
                        code: Some("offline".into()),
                        counts: None,
                        reset,
                    });
                    lines.push(format!("source {index} ({kind}): skipped, --offline"));
                    eprintln!("read: source {index} ({kind}): skipped (offline)");
                    continue;
                }
                Source::Api { .. } => pull(engine, source, row, index).await,
            }
        };
        match outcome {
            Ok(counts) => {
                let said = counts.said();
                eprintln!("read: source {index} ({kind}): {said}");
                lines.push(format!("source {index} ({kind}): {said}"));
                results.push(SourceRead {
                    source: index,
                    kind,
                    status: "read",
                    code: None,
                    counts: Some(counts),
                    reset,
                });
            }
            Err(e) => {
                eprintln!("read: source {index} ({kind}): refused: {}", e.code());
                first_failure.get_or_insert(named(index, kind, e));
            }
        }
    }
    let cleared = cleared_by(&results);
    if let Some(failure) = first_failure {
        let note = (cleared > 0).then(|| {
            format!(
                "the sources that were read cleared the content an earlier read stored from \
                 {cleared} calls"
            )
        });
        let failure = with_note(failure, reset_now.as_deref());
        return Err(with_note(failure, note.as_deref()));
    }
    let inventory = engine.inventory(None)?;
    lines.push(format!(
        "store: {} calls of {} processes in the {}-day window",
        inventory.traces,
        inventory.processes.len(),
        inventory.window_days
    ));
    let (with_content, held) = content_held(engine, audit.config.content, &sources)?;
    lines.push(held);
    if cleared > 0 {
        lines.push(format!(
            "content: none (cleared the content an earlier read stored from {cleared} calls)"
        ));
    }
    Ok(Done {
        result: json!({
            "content": audit.config.content,
            "calls_with_content": with_content,
            "cleared": cleared,
            "sources": results,
            "window_days": inventory.window_days,
            "traces_in_window": inventory.traces,
            "processes": inventory.processes.len(),
        }),
        lines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cledion_traces::files::SkippedFile;

    /// A file source's line names what the read could not read, and what it read in another
    /// unit or keeps out of the window.
    #[test]
    fn a_file_read_names_what_it_could_not_read() {
        let counts = Counts::Files(FileCounts {
            files: 3,
            skipped_files: 1,
            bad_lines: 2,
            calls: 20,
            inserted: 20,
            cleared: 0,
            skipped: vec![SkippedFile {
                path: "traces/broken.json.gz".into(),
                reason: "a broken gzip stream".into(),
            }],
            links: 1,
            too_deep: 0,
            unusable_calls: 2,
            other_time_units: 3,
            future_dated: 1,
            unchanged_files: 4,
        });
        assert_eq!(
            counts.said(),
            "20 calls in 3 files, 20 new; 4 files unchanged since the last read, passed over; \
             1 skipped (traces/broken.json.gz: a broken gzip \
             stream); 2 lines unreadable; 2 calls without a usable start time or span id, left \
             out; 3 calls stamped in seconds, milliseconds or microseconds, read as such; 1 links \
             not followed; 1 dated after the window's end, kept out of it"
        );
    }
}
