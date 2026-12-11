//! `report`: the audit's report as `report/report.json` (at `standalone::SCHEMA_VERSION`),
//! `report/report.html` and `report/report.pdf`. It reads the store's counts, the map's file, the
//! money defaults, the outbox's file list, the kept predictions files' sizes and both deletion
//! records; never a case, a prompt or an answer.

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead as _;
use std::path::Path;

use cledion_audit::map::rank::RankedProcess;
use cledion_audit::map::{
    self, CallsLeftOut, EstimatedVerdict, Flag, FlagKind, MapJudgement, Ranking,
};
use cledion_audit::money::{self, MoneyDefaults, ProcessChoice};
use cledion_audit::standalone::{
    self, ContentSetting, DeletedItem, DeletionPrinted, FileHeld, Input, KeptItem, LeftItem,
    MeasuredVerdict, ModelSeen, PrivacySetting, ProcessSeen, ProviderCalls, ReadSettings,
    RecordNotPrinted, RecordOf, SetLeft, SourceRead, Window,
};
use cledion_db::types::PrivacyLevel;
use cledion_db::{Inventory, ReadRecord, StoredContent};
use cledion_engine::{Engine, EngineError};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::commands::{
    money as money_file, money_defaults, optional, optional_map_file, outbox, scanned,
};
use crate::config::AuditConfig;
use crate::failure::{cannot_read, refused, Failure, Outcome};
use crate::folder::{
    confined, kept_predictions, open_as_checked, path_id, present, size_and_sha256_of, swapped,
    walk, AuditDir, FileId, Kind, Write, JOB_RECORD, KEY_ENV, RECORD_FILE,
};
use crate::records::{
    major_1, DeletionRecord, KeySource, MapFile, Method, MoneyFile, MAP_KIND, MONEY_KIND,
};
use crate::Done;

pub const FILES: [&str; 3] = [
    "report/report.json",
    "report/report.html",
    "report/report.pdf",
];

/// The days the traces cover may differ by this much between two reads of one clock time: the
/// map's clock is written to the second.
const COVERED_SLACK_DAYS: f64 = 5.0 / 86_400.0;

/// Whether the map describes the store this report reads: its window, and its inventory's
/// window, traces and processes, one row each with its count of requests. `read_at` is the clock
/// the store was read at. A rolling window's map was made earlier, so the days covered may have
/// grown by the time between, and by no more.
fn describes_the_store(
    file: &MapFile,
    config: &AuditConfig,
    store: &Inventory,
    read_at: &str,
) -> bool {
    let at = |t: &str| OffsetDateTime::parse(t, &Rfc3339).ok();
    let (Some(made), Some(read)) = (at(&file.window_end), at(read_at)) else {
        return false;
    };
    let since_map = (read - made).as_seconds_f64() / 86_400.0;
    let window = match &config.window_end {
        Some(end) => *end == file.window_end,
        None => (-COVERED_SLACK_DAYS..=config.window_days as f64).contains(&since_map),
    };
    let map = &file.inventory;
    let requests = |i: &Inventory| -> BTreeMap<String, i64> {
        i.processes
            .iter()
            .map(|p| (p.key.clone(), p.requests))
            .collect()
    };
    let in_map = requests(map);
    window
        && in_map.len() == map.processes.len()
        && map.window_days == config.window_days
        && map.window_days == store.window_days
        && map.traces == store.traces
        && store.covered_days >= map.covered_days - COVERED_SLACK_DAYS
        && store.covered_days <= map.covered_days + since_map.max(0.0) + COVERED_SLACK_DAYS
        && in_map == requests(store)
}

/// `map/map.json`, checked against the audit, the store and the money defaults.
pub(super) struct CheckedMap {
    /// The SHA-256 of the file as read, which `money` records.
    pub sha256: String,
    /// The map's flags and ranking, when it holds both.
    pub judgement: Option<MapJudgement>,
    pub calls_left_out: Vec<CallsLeftOut>,
}

/// Whether an estimate is one the map makes: estimated, if quality holds, never a measured
/// outcome, its verdict the money's outcome.
fn estimate_as_made(r: &RankedProcess) -> bool {
    let e = &r.estimate;
    let Some(choice) = &e.money else {
        return e.verdict.is_none();
    };
    let outcome = matches!(
        (e.verdict, choice.outcome),
        (
            Some(EstimatedVerdict::WorthMeasuring),
            Some(money::Outcome::WorthMeasuring)
        ) | (
            Some(EstimatedVerdict::UnlikelyToPay),
            Some(money::Outcome::UnlikelyToPay)
        ) | (Some(EstimatedVerdict::MeasureToKnow), None)
    );
    let estimated = choice.candidates.iter().all(|c| {
        c.basis == money::Basis::Estimated
            && c.premise.as_deref() == Some(map::rank::PREMISE)
            && !matches!(
                c.outcome,
                Some(money::Outcome::Move | money::Outcome::CloseCall | money::Outcome::Keep)
            )
    });
    let chosen = choice.chosen.is_none_or(|i| {
        choice
            .candidates
            .get(i)
            .is_some_and(|c| c.throughput.estimated)
    });
    outcome && estimated && chosen && choice.process_key == r.process_key
}

/// `map/map.json`, when the map made it for this audit, the store as it is since its last read
/// and the money defaults as they are; its flags and ranking about processes the store holds,
/// and every estimate in it one the map makes.
pub(super) fn checked_map(
    folder: &AuditDir,
    config: &AuditConfig,
    engine: &Engine,
    store: &Inventory,
    read_at: &str,
    defaults: &MoneyDefaults,
) -> Outcome<Option<CheckedMap>> {
    let Some(bytes) = optional_map_file(folder, "map/map.json")? else {
        return Ok(None);
    };
    let invalid = || {
        refused(
            "map_file_invalid",
            "map/map.json is not the map's file: run map again, then money",
        )
    };
    let mismatch = || {
        refused(
            "map_file_mismatch",
            "map/map.json was made for another audit, window, read of the store or money \
             defaults: run map again, then money",
        )
    };
    let file: MapFile = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if file.kind != MAP_KIND || !major_1(&file.schema_version) {
        return Err(invalid());
    }
    if file.audit != config.name || !describes_the_store(&file, config, store, read_at) {
        return Err(mismatch());
    }
    let reads = engine.read_records()?;
    let made_now = file.money_defaults_sha256.as_deref() == Some(defaults.file().sha256.as_str())
        && file.reads == Some(reads.len() as u64)
        && file.last_read.as_deref() == reads.last().map(|r| r.id.as_str());
    if (file.flags.is_some() || file.ranking.is_some()) && !made_now {
        return Err(mismatch());
    }
    // A half-made judgement is checked too, not passed over.
    let flags: Option<Vec<Flag>> = file
        .flags
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| invalid())?;
    let ranking: Option<Ranking> = file
        .ranking
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| invalid())?;
    let held: BTreeSet<&str> = store.processes.iter().map(|p| p.key.as_str()).collect();
    let all_held = flags
        .iter()
        .flatten()
        .map(|f| f.process_key.as_str())
        .chain(ranking.iter().flat_map(|r| {
            r.measurable
                .iter()
                .map(|m| m.process_key.as_str())
                .chain(r.mapped_only.iter().map(|m| m.process_key.as_str()))
                .chain(r.proposed.iter().map(String::as_str))
        }))
        .chain(file.calls_left_out.iter().map(|l| l.process_key.as_str()))
        .all(|key| held.contains(key));
    if !all_held {
        return Err(mismatch());
    }
    for f in flags.iter().flatten() {
        if f.kind == FlagKind::SourceDeletesSoon && standalone::deadline(&f.effect).is_err() {
            return Err(refused(
                "flag_date_invalid",
                "a flag in map/map.json names a date the report cannot read: run map again",
            ));
        }
    }
    if ranking
        .iter()
        .flat_map(|r| &r.measurable)
        .any(|r| !estimate_as_made(r))
    {
        return Err(refused(
            "map_file_invalid",
            "map/map.json holds an estimate the map does not make (a measured basis or outcome, \
             or a verdict its money does not give): run map again, then money",
        ));
    }
    let judgement = match (flags, ranking) {
        (Some(flags), Some(ranking)) => Some(MapJudgement {
            kind: map::KIND.to_owned(),
            schema_version: map::SCHEMA_VERSION.to_owned(),
            flags,
            ranking,
        }),
        _ => None,
    };
    Ok(Some(CheckedMap {
        sha256: hex::encode(Sha256::digest(&bytes)),
        judgement,
        calls_left_out: file.calls_left_out,
    }))
}

/// The money model's figures from `map/money.json`, when `money` took them from the checked
/// `map` as it is, for this audit, the store it reads and the money defaults it prints: each
/// choice priced, once, and the very one the map's estimate holds, so its outcome and basis are
/// the map's.
fn priced(
    folder: &AuditDir,
    config: &AuditConfig,
    store: &Inventory,
    defaults: &MoneyDefaults,
    checked: Option<&CheckedMap>,
) -> Outcome<Vec<ProcessChoice>> {
    let Some(bytes) = optional_map_file(folder, money_file::FILE)? else {
        return Ok(Vec::new());
    };
    let invalid = || {
        refused(
            "money_file_invalid",
            "map/money.json is not the money model's file: run map again, then money",
        )
    };
    let file: MoneyFile = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if file.kind != MONEY_KIND || !major_1(&file.schema_version) {
        return Err(invalid());
    }
    let estimates: BTreeMap<&str, &ProcessChoice> = checked
        .and_then(|m| m.judgement.as_ref())
        .into_iter()
        .flat_map(|j| &j.ranking.measurable)
        .filter_map(|r| Some((r.process_key.as_str(), r.estimate.money.as_ref()?)))
        .collect();
    let mut keys = BTreeSet::new();
    let as_the_map_holds = file.processes.iter().all(|c| {
        keys.insert(c.process_key.as_str())
            && c.chosen.is_some()
            && estimates.get(c.process_key.as_str()) == Some(&c)
    });
    let same_window = config
        .window_end
        .as_ref()
        .is_none_or(|end| *end == file.window_end);
    if file.audit != config.name
        || !same_window
        || file.traces != store.traces
        || file.defaults_sha256 != defaults.file().sha256
        || checked.is_none_or(|m| m.sha256 != file.map_sha256)
        || !as_the_map_holds
    {
        return Err(refused(
            "money_file_mismatch",
            "map/money.json was not made from this audit's map/map.json, store and money \
             defaults as they are: run map again, then money",
        ));
    }
    Ok(file.processes)
}

/// A source's reads, finished or not, oldest first, as the store records them: reads in a row
/// with the same privacy level and content setting are taken together.
fn settings_runs(records: &[ReadRecord], source_id: &str) -> Vec<ReadSettings> {
    let mut runs: Vec<ReadSettings> = Vec::new();
    for r in records.iter().filter(|r| r.source_id == source_id) {
        let privacy = match r.privacy_level {
            PrivacyLevel::Strict => PrivacySetting::Strict,
            PrivacyLevel::Standard => PrivacySetting::Standard,
        };
        let content = match r.content {
            StoredContent::Redacted => ContentSetting::Redacted,
            StoredContent::None => ContentSetting::None,
        };
        match runs.last_mut() {
            Some(last) if last.privacy == privacy && last.content == content => {
                last.reads += 1;
                last.cleared += r.cleared;
            }
            _ => runs.push(ReadSettings {
                privacy,
                content,
                reads: 1,
                cleared: r.cleared,
            }),
        }
    }
    runs
}

/// Every source with its calls, content, redactions and the settings each read used, and the
/// calls each provider served, counted in the store without reading any content.
fn sources(engine: &Engine) -> Outcome<(Vec<SourceRead>, Vec<ProviderCalls>)> {
    let counts = engine.db().stored_counts().map_err(EngineError::from)?;
    let records = engine.read_records()?;
    let mut read = Vec::new();
    let mut by_provider: BTreeMap<Option<String>, (u64, BTreeSet<String>)> = BTreeMap::new();
    for s in engine.trace_sources()? {
        let mut source = SourceRead {
            kind: s.kind,
            name: s.name,
            host: s.base_url,
            calls: 0,
            with_content: 0,
            redacted: 0,
            read_with: Some(settings_runs(&records, &s.id)),
        };
        for c in counts.iter().filter(|c| c.source_id == s.id) {
            source.calls += c.calls;
            source.with_content += c.with_content;
            source.redacted += c.redactions;
            let entry = by_provider.entry(c.provider.clone()).or_default();
            entry.0 += c.calls;
            if let Some(m) = &c.model {
                entry.1.insert(m.clone());
            }
        }
        read.push(source);
    }
    let providers = by_provider
        .into_iter()
        .map(|(provider, (calls, models))| ProviderCalls {
            provider,
            calls,
            models: models.into_iter().collect(),
        })
        .collect();
    Ok((read, providers))
}

fn seen(inventory: &Inventory) -> Vec<ProcessSeen> {
    inventory
        .processes
        .iter()
        .map(|p| ProcessSeen {
            process_key: p.key.clone(),
            label: p.label.clone(),
            calls: p.requests.max(0) as u64,
            requests_per_day: p.requests_per_day,
            monthly_cost_usd: p.monthly_cost_usd,
            cost_coverage: p.cost_coverage,
            models: p
                .models
                .iter()
                .map(|m| ModelSeen {
                    model: m.model.clone(),
                    provider: m.provider.clone(),
                    share: m.share,
                })
                .collect(),
            latency_p50_ms: p.latency_p50_ms,
            latency_p95_ms: p.latency_p95_ms,
            error_rate: p.error_rate,
        })
        .collect()
}

/// The newest verdict of each process that has one.
fn verdicts(engine: &Engine, inventory: &Inventory) -> Outcome<Vec<MeasuredVerdict>> {
    let mut out = Vec::new();
    for p in inventory.processes.iter().filter(|p| p.verdict.is_some()) {
        let Some(v) = engine.verdicts(&p.key)?.into_iter().next() else {
            continue;
        };
        out.push(MeasuredVerdict {
            process_key: p.key.clone(),
            label: p.label.clone(),
            decision: v.file.verdict,
            finished_at: v.file.run.finished_at.clone(),
            throughput_measured_at: money::measured_throughput(&v.file)
                .map(|t| t.measured_at.clone()),
            facts: v.view.facts,
            gate_four: standalone::gate_four(&v.file),
        });
    }
    Ok(out)
}

/// The cases of an open cases file, each line checked as JSON and none kept.
fn cases_in(file: std::fs::File, rel: &str) -> Outcome<u64> {
    let invalid = || {
        refused(
            "outbox_file_invalid",
            format!("{rel} holds a line that is not JSON: freeze the set again"),
        )
    };
    let mut cases = 0;
    for line in std::io::BufReader::new(file).lines() {
        let line = line.map_err(|_| invalid())?;
        if line.trim().is_empty() {
            continue;
        }
        serde_json::from_str::<serde::de::IgnoredAny>(&line).map_err(|_| invalid())?;
        cases += 1;
    }
    Ok(cases)
}

/// The cases frozen into the store's test sets, every version, counted from each set's record.
fn frozen_cases(engine: &Engine) -> Outcome<u64> {
    let mut cases = 0;
    for newest in engine.db().newest_test_sets().map_err(EngineError::from)? {
        for set in engine.test_sets(&newest.process_key)? {
            cases += u64::try_from(set.case_count).unwrap_or(0);
        }
    }
    Ok(cases)
}

/// The files under `testsets/` that would leave, as `outbox` lists them: links, leftovers of a
/// stopped export and anything not a regular file are not part of a set.
fn outbox_sets(folder: &AuditDir) -> Outcome<Vec<SetLeft>> {
    let root = folder.path("testsets");
    let mut out = Vec::new();
    for (path, kind) in walk(&root).map_err(cannot_read("a test set folder"))? {
        let inner = path.strip_prefix(&root).unwrap_or(&path);
        if kind != Kind::File || outbox::flag(inner, kind).is_some() {
            continue;
        }
        let checked = path_id(&path).map_err(cannot_read("a test set file"))?;
        out.push(set_left(folder, &path, checked)?);
    }
    Ok(out)
}

/// A file of the outbox, read only as the file the walk found: a link swapped in since is
/// refused, never followed.
fn set_left(folder: &AuditDir, path: &Path, checked: FileId) -> Outcome<SetLeft> {
    let rel = folder.rel(path);
    let mut read = std::fs::OpenOptions::new();
    read.read(true);
    let open = || -> Outcome<std::fs::File> {
        match open_as_checked(path, checked, &read).map_err(cannot_read("a test set file"))? {
            Some((file, _)) => Ok(file),
            None => Err(swapped(&rel)),
        }
    };
    let (bytes, sha256) = size_and_sha256_of(open()?).map_err(cannot_read("a test set file"))?;
    let cases = if path.file_name().is_some_and(|n| n == "cases.jsonl") {
        Some(cases_in(open()?, &rel)?)
    } else {
        None
    };
    Ok(SetLeft {
        path: rel,
        bytes,
        sha256,
        cases,
    })
}

/// The predictions files in the folders where imports keep theirs, by path and size: only their
/// metadata is read, never their answers.
fn predictions_kept(folder: &AuditDir) -> Outcome<Vec<FileHeld>> {
    let found =
        kept_predictions(&folder.path("answers")).map_err(cannot_read("an answers folder"))?;
    Ok(found
        .into_iter()
        .map(|(path, bytes)| FileHeld {
            path: folder.rel(&path),
            bytes,
        })
        .collect())
}

fn method_words(m: Method) -> &'static str {
    match m {
        Method::OverwrittenThenRemoved => "overwritten then removed",
        Method::Removed => "removed",
        Method::AlreadyGone => "already gone",
    }
}

/// Why close's record is no evidence of a deletion in this folder, if it is not: a path it prints
/// is outside the folder, or a file it says was deleted and verified gone is still there. The
/// report runs on a live folder, so a record copied into it is checked as close checks its own.
fn contradicted(folder: &AuditDir, r: &DeletionRecord) -> Outcome<Option<&'static str>> {
    let printed = r
        .deleted
        .iter()
        .map(|d| d.path.as_str())
        .chain(r.kept.iter().map(|k| k.path.as_str()))
        .chain(r.left_in_place.iter().map(|l| l.path.as_str()));
    for path in printed {
        if !confined(path) {
            return Ok(Some(standalone::RECORD_INCONSISTENT));
        }
    }
    for d in r.deleted.iter().filter(|d| d.verified) {
        folder.no_link_on_the_way(&d.path)?;
        if present(&folder.path(&d.path))?.is_some() {
            return Ok(Some(standalone::DELETED_FILE_PRESENT));
        }
    }
    Ok(None)
}

fn close_record(
    folder: &AuditDir,
    not_printed: &mut Vec<RecordNotPrinted>,
) -> Outcome<Option<DeletionPrinted>> {
    let Some(bytes) = optional(folder, RECORD_FILE, RECORD_FILE)? else {
        return Ok(None);
    };
    let r = DeletionRecord::parse(&bytes)?;
    if let Some(code) = contradicted(folder, &r)? {
        not_printed.push(RecordNotPrinted {
            record: RecordOf::Close,
            path: RECORD_FILE.to_owned(),
            code: code.to_owned(),
        });
        return Ok(None);
    }
    Ok(Some(DeletionPrinted {
        record: RecordOf::Close,
        path: RECORD_FILE.to_owned(),
        job_id: None,
        mode: None,
        region: None,
        started_at: r.started_at,
        finished_at: r.finished_at,
        deleted: r
            .deleted
            .into_iter()
            .map(|d| DeletedItem {
                what: d.path,
                bytes: Some(d.bytes),
                how: method_words(d.method).to_owned(),
                verified: d.verified,
                evidence: None,
            })
            .collect(),
        kept: r
            .kept
            .into_iter()
            .map(|k| KeptItem {
                path: k.path,
                bytes: k.bytes,
                sha256: k.sha256,
            })
            .collect(),
        all_verified: r.all_verified,
        key_source: Some(
            match r.key_source {
                KeySource::File => "file",
                KeySource::Environment => "environment",
            }
            .to_owned(),
        ),
        left_in_place: r
            .left_in_place
            .into_iter()
            .map(|l| LeftItem {
                path: l.path,
                bytes: l.bytes,
            })
            .collect(),
    }))
}

// The measuring job's record is the Python side's `DeletionRecord`, whose minor versions add
// members: the report reads the members it prints and lets later ones pass.
#[derive(Deserialize)]
struct JobRecord {
    schema_version: String,
    job_id: String,
    mode: String,
    #[serde(default)]
    region: Option<String>,
    started_at: String,
    finished_at: String,
    deleted: Vec<JobDeleted>,
    kept: Vec<JobKept>,
    all_verified: bool,
}

#[derive(Deserialize)]
struct JobDeleted {
    kind: String,
    #[serde(rename = "ref")]
    reference: String,
    action: String,
    verified: bool,
    evidence: String,
    #[serde(default)]
    bytes: Option<u64>,
    #[serde(default)]
    count: Option<u64>,
}

#[derive(Deserialize)]
struct JobKept {
    path: String,
    bytes: u64,
    sha256: String,
}

/// The measuring job's record. One that names a kept file outside the audit folder is not
/// printed, as close's is not.
fn job_record(
    folder: &AuditDir,
    not_printed: &mut Vec<RecordNotPrinted>,
) -> Outcome<Option<DeletionPrinted>> {
    let what = "the measuring job's deletion record";
    let Some(bytes) = optional(folder, JOB_RECORD, what)? else {
        return Ok(None);
    };
    let invalid = || {
        refused(
            "deletion_record_invalid",
            "the measuring job's deletion record is not one of version 1",
        )
    };
    let r: JobRecord = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if !major_1(&r.schema_version) {
        return Err(invalid());
    }
    if !r.kept.iter().all(|k| confined(&k.path)) {
        not_printed.push(RecordNotPrinted {
            record: RecordOf::MeasuringJob,
            path: JOB_RECORD.to_owned(),
            code: standalone::RECORD_INCONSISTENT.to_owned(),
        });
        return Ok(None);
    }
    Ok(Some(DeletionPrinted {
        record: RecordOf::MeasuringJob,
        path: JOB_RECORD.to_owned(),
        job_id: Some(r.job_id),
        mode: Some(r.mode),
        region: r.region,
        started_at: r.started_at,
        finished_at: Some(r.finished_at),
        deleted: r
            .deleted
            .into_iter()
            .map(|d| {
                let kind = d.kind.replace('_', " ");
                DeletedItem {
                    what: match d.count {
                        Some(n) => format!("{kind} {} ({n})", d.reference),
                        None => format!("{kind} {}", d.reference),
                    },
                    bytes: d.bytes,
                    how: d.action.replace('_', " "),
                    verified: d.verified,
                    evidence: Some(d.evidence),
                }
            })
            .collect(),
        kept: r
            .kept
            .into_iter()
            .map(|k| KeptItem {
                path: k.path,
                bytes: k.bytes,
                sha256: k.sha256,
            })
            .collect(),
        all_verified: r.all_verified,
        key_source: None,
        left_in_place: Vec::new(),
    }))
}

/// The refusal `failure`, naming each report file in the held `folder` that this run did not
/// write (not in `written`): it stays at the usual path from an earlier run. Only a file of the
/// audit folder itself is named, never a link or a path through one.
fn not_current(folder: &AuditDir, written: &[&str], failure: Failure) -> Failure {
    let Failure::Refused {
        code,
        message,
        details,
    } = failure
    else {
        return failure;
    };
    let left: Vec<&str> = FILES
        .into_iter()
        .filter(|rel| !written.contains(rel) && folder.no_link_on_the_way(rel).is_ok())
        .filter(|rel| matches!(present(&folder.path(rel)), Ok(Some(m)) if m.is_file()))
        .collect();
    let message = match left.as_slice() {
        [] => message,
        [one] => format!("{message}; {one} is left from an earlier run, not from this one"),
        many => format!(
            "{message}; {} are left from an earlier run, not from this one",
            many.join(", ")
        ),
    };
    Failure::Refused {
        code,
        message,
        details,
    }
}

/// `report` in the audit folder `dir`. A refusal once the folder is held names the report files
/// this run did not write; one for a folder another process holds names none, since that process
/// may be writing them.
pub fn run(dir: &Path) -> Outcome<Done> {
    let folder = AuditDir::held(dir)?;
    let mut written = Vec::new();
    make(&folder, &mut written).map_err(|f| not_current(&folder, &written, f))
}

/// `report` in a folder this process holds; `written` gathers each report file it replaces.
fn make(folder: &AuditDir, written: &mut Vec<&'static str>) -> Outcome<Done> {
    folder.checked()?;
    let config = folder.config()?;
    let engine = folder.engine(&config)?;
    let input = input(folder, &config, &engine)?;
    let report = standalone::build(&input);
    let json = crate::records::pretty(&report)?;
    let html = standalone::render_html(&report);
    let pdf = standalone::render_pdf(&report);
    for (rel, bytes) in FILES
        .into_iter()
        .zip([json.as_slice(), html.as_bytes(), pdf.as_slice()])
    {
        folder.write(&folder.path(rel), bytes, Write::Replace, rel)?;
        written.push(rel);
    }

    let mut lines = report.summary.lines.clone();
    lines.push(format!("written {}", FILES.join(", ")));
    Ok(Done {
        result: json!({
            "files": FILES,
            "kind": standalone::KIND,
            "schema_version": standalone::SCHEMA_VERSION,
            "processes": report.summary.processes.iter().map(|p| json!({
                "key": p.process_key,
                "outcome": p.outcome,
                "basis": p.basis,
            })).collect::<Vec<Value>>(),
            "quality_measured": report.not_measured.quality_measured,
            "items_redacted": report.data_handling.items_redacted,
            "found_by_scan": scanned::found_json(&input.found_by_scan),
        }),
        lines,
    })
}

/// Everything the report reads, from the store and the folder.
fn input(folder: &AuditDir, config: &AuditConfig, engine: &Engine) -> Outcome<Input> {
    let inventory = engine.inventory(None)?;
    let now = cledion_engine::Clock::System.iso();
    let read_at = config.window_end.clone().unwrap_or_else(|| now.clone());
    let (defaults, defaults_file) = money_defaults(folder)?;
    let checked = checked_map(folder, config, engine, &inventory, &read_at, &defaults)?;
    let priced = priced(folder, config, &inventory, &defaults, checked.as_ref())?;
    let (judgement, calls_left_out) = match checked {
        Some(m) => (m.judgement, m.calls_left_out),
        None => (None, Vec::new()),
    };
    let estimates = map::estimates::bundled().map_err(|e| refused(e.code(), e.to_string()))?;
    let (sources, providers) = sources(engine)?;
    let mut not_printed = Vec::new();
    let close_record = close_record(folder, &mut not_printed)?;
    let job_record = job_record(folder, &mut not_printed)?;
    let (imports_holding_cases, settled_answers) = engine
        .db()
        .held_lists_and_answers()
        .map_err(EngineError::from)?;
    let observed = crate::commands::map::observed(&inventory);
    let scan = scanned::scan_found(folder)?;
    // While no call is read from any source, the summary also names the scan's processes as not
    // measured yet: the summary's own test. Calls read but outside the window are not "none read".
    let none_read = inventory.traces == 0 && sources.iter().all(|s| s.calls == 0);
    let found_by_scan = match &scan {
        Some(found) if none_read => found.processes.clone(),
        _ => Vec::new(),
    };
    Ok(Input {
        audit: config.name.clone(),
        generated_at: now.clone(),
        window: Window {
            end: config.window_end.clone().unwrap_or(now),
            days: config.window_days,
            covered_days: inventory.covered_days,
            first_call_at: observed.as_ref().map(|o| o.first.clone()),
            last_call_at: observed.map(|o| o.last),
        },
        region: config.region.clone(),
        processes: seen(&inventory),
        judgement,
        calls_left_out,
        bill: None,
        priced,
        defaults,
        defaults_file,
        estimates,
        verdicts: verdicts(engine, &inventory)?,
        sources,
        providers,
        frozen_cases: frozen_cases(engine)?,
        outbox: outbox_sets(folder)?,
        imported_predictions: engine
            .db()
            .predictions_sha256s()
            .map_err(EngineError::from)?,
        imports_holding_cases,
        settled_answers,
        predictions_kept: predictions_kept(folder)?,
        close_record,
        job_record,
        not_printed,
        key_from_environment: std::env::var_os(KEY_ENV).is_some(),
        found_by_scan,
        scan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // It swaps a file for a Unix symbolic link.
    #[cfg(unix)]
    #[test]
    fn a_file_swapped_for_a_link_after_the_walk_is_not_followed() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(crate::config::CONFIG_FILE), "").unwrap();
        let folder = AuditDir::open(tmp.path()).unwrap();
        let set = tmp.path().join("testsets/a");
        std::fs::create_dir_all(&set).unwrap();
        let path = set.join("cases.jsonl");
        std::fs::write(&path, "{\"id\": \"c1\"}\n").unwrap();
        let checked = path_id(&path).unwrap();
        let elsewhere = tmp.path().join("elsewhere.jsonl");
        std::fs::write(&elsewhere, "{\"id\": \"x1\"}\n{\"id\": \"x2\"}\n").unwrap();
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        let read = set_left(&folder, &path, checked);
        assert!(
            read.is_err(),
            "the link's target was read: {:?}",
            read.ok().and_then(|s| s.cases)
        );
    }

    /// Shown under `ulimit -n 256` (macOS's default): the inventory must not hold every
    /// labelling folder open at once.
    #[test]
    fn an_inventory_of_300_labelling_folders_holds_one_open_at_a_time() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(crate::config::CONFIG_FILE), "").unwrap();
        let folder = AuditDir::open(tmp.path()).unwrap();
        for _ in 0..300 {
            let labelling = folder.path(&format!("answers/p/{}", cledion_db::new_id()));
            std::fs::create_dir_all(&labelling).unwrap();
            std::fs::write(labelling.join("predictions.json"), "{}").unwrap();
        }
        let found = predictions_kept(&folder).map_err(|e| e.code().to_string());
        assert_eq!(found.map(|f| f.len()), Ok(300));
    }
}

#[cfg(all(test, unix))]
mod race_tests {
    use super::*;
    use crate::commands::review::tests::{audit, INVOICES};
    use crate::commands::{newest_answers, process, Audit};
    use crate::race::{run_for, Race, RACE};

    #[test]
    fn an_answers_folder_swapped_for_a_link_during_the_inventory_reports_no_outside_size() {
        let tmp = tempfile::tempdir().unwrap();
        let audit = Audit::open(&audit(tmp.path())).unwrap();
        let engine = audit.engine().unwrap();
        let p = process(&engine, INVOICES).unwrap();
        let view = newest_answers(&engine, &p).unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(outside.join(&view.id)).unwrap();
        let sizes = [7777, 7778];
        for (name, size) in crate::folder::PREDICTIONS_FILES.iter().zip(sizes) {
            std::fs::write(outside.join(&view.id).join(name), vec![b'x'; size]).unwrap();
        }
        let base = audit.folder.path(&format!("answers/{}", p.slug));
        let race = Race::start(&base, &outside, None);
        let mut reported = 0;
        let mut listed = 0;
        let calls = run_for(RACE, || {
            if let Ok(found) = predictions_kept(&audit.folder) {
                listed += found.len();
                reported += found
                    .iter()
                    .filter(|f| sizes.contains(&(f.bytes as usize)))
                    .count();
            }
        });
        let (swaps, _) = race.end();
        assert!(swaps > 0 && calls > 0 && listed > 0);
        assert_eq!(
            reported, 0,
            "outside sizes reported as kept predictions ({calls} inventories, {swaps} swaps)"
        );
    }
}
