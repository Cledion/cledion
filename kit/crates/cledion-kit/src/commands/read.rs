//! `read`: each source of `audit.toml` into the store, its consent mirrored there first.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use cledion_db::TraceSourceRow;
use cledion_engine::{ApiSource, Engine, EngineError, FileImport, ImportSummary, PullProgress};
use cledion_traces::SourceKind;
use serde::Serialize;
use serde_json::json;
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
        }
    }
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
                if c.skipped_files > 0 || c.bad_lines > 0 {
                    line.push_str(&format!(
                        "; {} files skipped, {} lines unreadable",
                        c.skipped_files, c.bad_lines
                    ));
                }
                line
            }
            Counts::Pulled(p) => {
                let mut line = format!("{} fetched, {} new", p.fetched, p.inserted);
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

    fn said(&self) -> Option<String> {
        let at = self.resume_reset_at.as_deref()?;
        let from = self
            .resume_reset_from
            .as_deref()
            .unwrap_or("no earlier pull");
        Some(format!(
            "its resume point was reset at {at}: traces from {from} to that pull's window start \
             may not be read"
        ))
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
    Ok(reset
        .said()
        .map(|said| format!("source {number} ({}): {said}", source.kind().as_db())))
}

/// `failure` with `note`, something this run did, named in its reason, so a read that then
/// fails still says it.
fn with_note(failure: Failure, note: Option<&str>) -> Failure {
    let Some(note) = note else {
        return failure;
    };
    match failure {
        Failure::Refused { code, message } => Failure::Refused {
            code,
            message: format!("{message}; {note}"),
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
        if let Some(calls) = stored(engine, source)?.and_then(|row| held.remove(&row.id)) {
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
            let base =
                cledion_traces::source_base(host).map_err(cledion_engine::EngineError::from)?;
            let secret_ref = source.secret_ref();
            rows.into_iter().find(|s| {
                s.kind == kind.as_db()
                    && s.base_url.as_deref() == Some(base.as_str())
                    && s.keychain_ref == secret_ref
            })
        }
    })
}

fn read_files(
    engine: &Engine,
    kind: SourceKind,
    name: &str,
    path: &Path,
    id: Option<String>,
) -> Outcome<Counts> {
    let summary = engine.import_trace_files(&FileImport {
        kind: kind.as_db().to_string(),
        source_id: id,
        name: name.to_string(),
        path: path.to_path_buf(),
        consent: true,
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
    Ok(Counts::Pulled(progress))
}

pub async fn run(audit: &Audit, engine: &Engine, offline: bool, args: &ReadArgs) -> Outcome<Done> {
    let sources = audit.config.sources(audit.folder.root())?;
    if sources.is_empty() {
        return Err(refused(
            "no_sources",
            "audit.toml names no source: add a [[source]] (see its header)",
        ));
    }
    let reset_now = match args.reset_resume {
        Some(number) => reset_resume(engine, &sources, number)?,
        None => None,
    };
    if let Some(line) = &reset_now {
        eprintln!("read: {line}");
    }
    let mut results = Vec::new();
    let mut lines = Vec::new();
    let mut first_failure: Option<Failure> = None;
    for (i, source) in sources.iter().enumerate() {
        let index = i + 1;
        let kind = source.kind().as_db();
        let row = match stored(engine, source) {
            Ok(row) => row,
            Err(e) => {
                first_failure.get_or_insert(e);
                continue;
            }
        };
        let reset = Reset::of(row.as_ref());
        if let Some(said) = reset.said() {
            lines.push(format!("source {index} ({kind}): {said}"));
        }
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
                "audit.toml does not give this source's consent (consent = true)",
            ))
        } else {
            match source {
                Source::Files {
                    kind, name, path, ..
                } => no_link_in_path(path)
                    .and_then(|()| read_files(engine, *kind, name, path, row.map(|r| r.id))),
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
                first_failure.get_or_insert(match e {
                    Failure::Refused { code, message } => Failure::Refused {
                        code: code_of(&code),
                        message: format!("source {index} ({kind}): {message}"),
                    },
                    other => other,
                });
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
