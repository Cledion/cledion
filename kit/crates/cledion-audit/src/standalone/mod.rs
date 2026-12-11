//! The report for a standalone audit: eight sections in one
//! record, `report/report.json` ([`KIND`] at [`SCHEMA_VERSION`]), written as HTML and PDF through
//! the page writer the map shares ([`page`]). It reads the map's judgement and the money
//! model's output as they give them. It holds numbers, model names and process names; never
//! a case, a prompt or anything about a person.
//!
//! Each section's sentences are made in one function of [`sections`], so a later line joins its
//! section there.

mod sections;
mod view;

#[cfg(test)]
mod synthetic;
#[cfg(test)]
mod tests;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::map::bill::BillCheck;
use crate::map::{
    CallsLeftOut, EstimatedVerdict, Estimates, Flag, MapJudgement, OutOfScope, TaskShape,
};
use crate::money::{Assumption, Basis, GpuPrice, MoneyDefaults, ProcessChoice};
use crate::page;
use crate::report::Fact;
use crate::verdict::{Candidate, Decision, VerdictFile};

pub use sections::{deadline, DeadlineError};

pub const KIND: &str = "cledion.audit_report";
/// Minor versions only add optional members; SKILL.md says what an older reader sees.
pub const SCHEMA_VERSION: &str = "1.2.0";
/// What the schema allows in `schema_version`: a whole version of major 1.
pub const VERSION_PATTERN: &str = r"^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$";
/// How the map marks every verdict it estimates.
pub const ESTIMATED_MARK: &str = "estimated, not measured";
/// What a deletion record that breaks its writer's rules is named in the report.
pub const RECORD_INCONSISTENT: &str = "deletion_record_inconsistent";
/// What a deletion record is named when a file it says was deleted, and verified gone, is there.
pub const DELETED_FILE_PRESENT: &str = "deleted_file_present";
/// The most characters of a name a page shows; a longer one is cut, ending in `…`.
pub const NAME_CHARS: usize = 64;

/// The audit's window.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Window {
    /// RFC 3339.
    pub end: String,
    pub days: i64,
    /// The observed days every rate is taken over: from the window's first call to its last, at
    /// least one. Before 0.1.3, from the first call to the window's end.
    pub covered_days: f64,
    /// The window's first call (RFC 3339), when it holds one. Since 1.2.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_call_at: Option<String>,
    /// The window's last call (RFC 3339), when it holds one. Since 1.2.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_call_at: Option<String>,
}

/// One model of a process, with its share of the process's calls.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ModelSeen {
    pub model: String,
    pub provider: Option<String>,
    pub share: f64,
}

/// One process of the window, as the store's inventory counts it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessSeen {
    pub process_key: String,
    pub label: String,
    pub calls: u64,
    pub requests_per_day: f64,
    /// Per 30 days at the observed rate, as the store's inventory gives it: the calls with a known
    /// price only. `None` when no call has a known cost.
    pub monthly_cost_usd: Option<f64>,
    /// The share of calls whose cost is known.
    pub cost_coverage: f64,
    pub models: Vec<ModelSeen>,
    pub latency_p50_ms: Option<i64>,
    pub latency_p95_ms: Option<i64>,
    pub error_rate: f64,
}

/// One source the kit read.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SourceRead {
    /// As `audit.toml` names its kind: `langfuse`, `otel`, `bedrock`, …
    pub kind: String,
    pub name: String,
    /// The host an API source was read from; `None` for files.
    pub host: Option<String>,
    pub calls: u64,
    /// Of them, the calls stored with any prompt or answer content.
    pub with_content: u64,
    /// Items redacted from its calls before they were stored.
    pub redacted: u64,
    /// The settings its reads used, by the store's record of each read, oldest first; reads in a
    /// row with the same settings are one entry. Empty when the store records no read of it;
    /// absent in a report read from 1.0.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_with: Option<Vec<ReadSettings>>,
}

impl SourceRead {
    /// Its reads' settings; none for a report read from 1.0.0.
    pub fn reads(&self) -> &[ReadSettings] {
        self.read_with.as_deref().unwrap_or_default()
    }
}

/// Reads in a row of one source with the same settings, as `audit.toml` named them then.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReadSettings {
    pub privacy: PrivacySetting,
    pub content: ContentSetting,
    pub reads: u64,
    /// Calls whose stored content these reads cleared, under `none`.
    pub cleared: u64,
}

/// `audit.toml`'s `privacy`, as a read used it.
#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum PrivacySetting {
    Strict,
    Standard,
}

/// `audit.toml`'s `content`, as a read used it.
#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum ContentSetting {
    Redacted,
    None,
}

impl PrivacySetting {
    pub fn word(self) -> &'static str {
        match self {
            PrivacySetting::Strict => "strict",
            PrivacySetting::Standard => "standard",
        }
    }
}

impl ContentSetting {
    pub fn word(self) -> &'static str {
        match self {
            ContentSetting::Redacted => "redacted",
            ContentSetting::None => "none",
        }
    }
}

/// The calls one provider served, by the traces.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProviderCalls {
    /// `None` for calls whose provider the traces do not record.
    pub provider: Option<String>,
    pub calls: u64,
    pub models: Vec<String>,
}

/// A file of the outbox, for the measuring job once the outbox review is done.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SetLeft {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    /// For a cases file, its cases.
    pub cases: Option<u64>,
}

/// Which deletion record is printed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecordOf {
    /// `close`'s, `<dir>/deletion-record.json`.
    Close,
    /// The measuring job's, `<dir>/measuring-job/deletion-record.json`.
    MeasuringJob,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DeletedItem {
    /// A path in the audit folder, or the job's kind of thing and its id.
    pub what: String,
    pub bytes: Option<u64>,
    /// How it was deleted, as the record words it.
    pub how: String,
    pub verified: bool,
    /// The check's answer, as a code.
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct KeptItem {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// A file close left where it was: one it did not write.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LeftItem {
    pub path: String,
    pub bytes: u64,
}

/// A deletion record as the report prints it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DeletionPrinted {
    pub record: RecordOf,
    /// Where it is in the audit folder.
    pub path: String,
    /// The job's id, for the measuring job's record.
    pub job_id: Option<String>,
    /// `aws` or `local`, for the measuring job's record.
    pub mode: Option<String>,
    pub region: Option<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub deleted: Vec<DeletedItem>,
    pub kept: Vec<KeptItem>,
    pub all_verified: bool,
    /// For close's record: `file` or `environment`, where the store key came from.
    pub key_source: Option<String>,
    /// For close's record: the files it did not write, so left in place.
    pub left_in_place: Vec<LeftItem>,
}

/// A deletion record the report does not print, because it breaks its writer's rules.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RecordNotPrinted {
    pub record: RecordOf,
    pub path: String,
    pub code: String,
}

/// A verdict measured on the company's own cases.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MeasuredVerdict {
    pub process_key: String,
    pub label: String,
    pub decision: Decision,
    /// When the run that scored it finished, RFC 3339.
    pub finished_at: String,
    /// When the chosen candidate's throughput was measured, if it was.
    pub throughput_measured_at: Option<String>,
    /// The verdict's facts, as the platform's verdict writer gives them.
    pub facts: Vec<Fact>,
    /// Why gate 4 decided a close or not-yet verdict, when it did.
    #[serde(default)]
    pub gate_four: Option<GateFour>,
}

/// Why gate 4, untuned open models against the margin, decided a close or not-yet verdict.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum GateFour {
    /// The first candidate in the testing order passed the margin on one repeat and failed it on
    /// the other.
    Unstable,
    /// The first untuned candidate in the testing order that failed the margin.
    Gap(GateFourGap),
}

/// The figures of the first untuned candidate that failed gate 4, as fractions (0.03 is 3 points).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GateFourGap {
    pub margin: f64,
    /// The intervals' level, 0.95 when the run does not say.
    pub level: f64,
    pub candidate: String,
    /// The cases of the whole set.
    pub cases: u32,
    /// The lower bound of its difference with the current model on the whole set.
    pub lower: f64,
    pub worst_slice: Option<SliceBound>,
}

/// A slice's name, its cases and the lower bound of the difference on it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SliceBound {
    pub name: String,
    pub cases: u32,
    pub lower: f64,
}

/// Why gate 4 decided a verdict, from the verdict's own figures: `None` for a verdict it did not
/// decide, for a now, and when no untuned candidate in the testing order fails the margin.
pub fn gate_four(v: &VerdictFile) -> Option<GateFour> {
    if !matches!(v.verdict, Decision::Close | Decision::NotYet) {
        return None;
    }
    let by = v.decided_by.as_ref().filter(|d| d.gate == 4)?;
    if by.reason == "unstable_between_repeats" {
        return Some(GateFour::Unstable);
    }
    let floor = -v.run.margin;
    let fails = |c: &&Candidate| {
        c.difference.ci[0] < floor
            || c.worst_slice
                .as_ref()
                .is_some_and(|s| s.difference.ci[0] < floor)
    };
    let in_order: Vec<&Candidate> = match &v.testing {
        Some(t) => t
            .order
            .iter()
            .filter_map(|id| {
                v.candidates
                    .iter()
                    .find(|c| c.system.as_deref() == Some(id.as_str()))
            })
            .collect(),
        None => v.candidates.iter().collect(),
    };
    let c = in_order.into_iter().filter(|c| !c.tuned).find(fails)?;
    Some(GateFour::Gap(GateFourGap {
        margin: v.run.margin,
        level: v.run.intervals.as_ref().map_or(0.95, |i| i.level),
        candidate: c.model.clone(),
        cases: v.test_set.cases,
        lower: c.difference.ci[0],
        worst_slice: c.worst_slice.as_ref().map(|s| SliceBound {
            name: s.name.clone(),
            cases: s.cases,
            lower: s.difference.ci[0],
        }),
    }))
}

/// A file of the audit folder, named by its path and size; its content is not read.
#[derive(Debug, Clone, PartialEq)]
pub struct FileHeld {
    pub path: String,
    pub bytes: u64,
}

/// Everything the report reads.
#[derive(Debug, Clone)]
pub struct Input {
    pub audit: String,
    /// RFC 3339.
    pub generated_at: String,
    pub window: Window,
    /// The region `audit.toml` configures for the measuring job.
    pub region: String,
    pub processes: Vec<ProcessSeen>,
    /// The map's flags and ranking, when the map made them.
    pub judgement: Option<MapJudgement>,
    /// The calls the map left out of its counts, by process.
    pub calls_left_out: Vec<CallsLeftOut>,
    pub bill: Option<BillCheck>,
    /// The money model's output: for a process a verdict measured, or the map's estimate as the
    /// money step wrote it. An estimate never stands in for a verdict.
    pub priced: Vec<ProcessChoice>,
    pub defaults: MoneyDefaults,
    /// The defaults file read: `bundled` or its path in the audit folder.
    pub defaults_file: String,
    pub estimates: Estimates,
    pub verdicts: Vec<MeasuredVerdict>,
    pub sources: Vec<SourceRead>,
    pub providers: Vec<ProviderCalls>,
    /// The cases frozen into test sets the store still holds, counted from each set version's
    /// record without reading them: a case two versions hold counts twice.
    pub frozen_cases: u64,
    pub outbox: Vec<SetLeft>,
    /// The SHA-256 of each predictions file `answers import` checked and stored in this audit's
    /// store, each once: one for each import.
    pub imported_predictions: Vec<String>,
    /// The imports whose list holds a case to settle, so keeps model answers and case inputs.
    pub imports_holding_cases: u64,
    /// The answers people gave in `settle import`: one for each case each person settled.
    pub settled_answers: u64,
    /// The predictions files in the folders where `answers import` keeps its checked copies, by
    /// path and size; a file there is not proof that the import wrote it.
    pub predictions_kept: Vec<FileHeld>,
    pub close_record: Option<DeletionPrinted>,
    pub job_record: Option<DeletionPrinted>,
    /// Records the folder's reader found and did not pass on, with the code why.
    pub not_printed: Vec<RecordNotPrinted>,
    /// The store key comes from `CLEDION_AUDIT_KEY`, not from the folder's key file.
    pub key_from_environment: bool,
    /// While the store holds no trace: the processes the folder's code scans found, each by its
    /// repository and key, which the summary names as found by the scan, not measured yet.
    pub found_by_scan: Vec<ScanProcess>,
    /// What the folder's code scans found, when it holds one.
    pub scan: Option<ScanFound>,
}

/// What the code scans of an audit folder found, as the report reads them.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct ScanFound {
    /// Each process the scans found, by its repository and key.
    pub processes: Vec<ScanProcess>,
    /// The calls to a model the scans found.
    pub call_sites: u64,
    /// The places that import an AI library or name a provider's address and that no call the
    /// scans found explains.
    pub leads_not_explained: u64,
    /// Libraries the scans saw that the kit cannot price.
    pub unpriced_libraries: Vec<String>,
    /// The scans' own warnings, by code (`zero_not_trustworthy`, ...).
    pub warnings: Vec<String>,
}

/// One process a code scan found, decided by the code alone. It is named by its repository and
/// its key together: two repositories may each hold a process of the same key.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScanProcess {
    /// `code:<path>::<function>`, with `path` from its repository's root.
    pub process_key: String,
    /// The repository the scan read, by the name its scan file gives it. Empty in a report
    /// written before it was added.
    #[serde(default)]
    pub repository: String,
    /// `can_move`, `test_first` or `keep`, by the move rules.
    pub decision: String,
    /// The rules that decided it.
    pub reasons: Vec<String>,
    /// The candidate model the rules name, when they name one.
    pub candidate: Option<String>,
    /// The problems the scan names, by kind.
    pub problems: Vec<String>,
}

impl ScanProcess {
    /// The process as a line names it: `<key> in <repository>`, or its key alone when the
    /// repository is not known.
    pub fn named(&self) -> String {
        if self.repository.is_empty() {
            self.process_key.clone()
        } else {
            format!("{} in {}", self.process_key, self.repository)
        }
    }
}

/// Section 9: what the code scans found, beside what the traces show; not joined to them. Its
/// members are [`ScanFound`]'s, with the section's title and lines.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScanSection {
    pub title: String,
    /// Each process the scans found, by its repository and key.
    pub processes: Vec<ScanProcess>,
    /// The calls to a model the scans found.
    pub call_sites: u64,
    /// The places that import an AI library or name a provider's address and that no call the
    /// scans found explains.
    pub leads_not_explained: u64,
    /// Libraries the scans saw that the kit cannot price.
    pub unpriced_libraries: Vec<String>,
    /// The scans' own warnings, by code (`zero_not_trustworthy`, ...).
    pub warnings: Vec<String>,
    pub lines: Vec<String>,
}

/// Low, expected and high, dollars a month.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Range {
    pub low: f64,
    pub expected: f64,
    pub high: f64,
}

/// A process's outcome: measured (move, close call, keep, or measured but not priced yet) or the
/// map's estimate.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportOutcome {
    Move,
    CloseCall,
    Keep,
    MeasuredNotPriced,
    WorthMeasuring,
    UnlikelyToPay,
    MeasureToKnow,
    OutOfScope,
}

impl ReportOutcome {
    pub const ALL: [ReportOutcome; 8] = [
        ReportOutcome::Move,
        ReportOutcome::CloseCall,
        ReportOutcome::Keep,
        ReportOutcome::MeasuredNotPriced,
        ReportOutcome::WorthMeasuring,
        ReportOutcome::UnlikelyToPay,
        ReportOutcome::MeasureToKnow,
        ReportOutcome::OutOfScope,
    ];
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessOutcome {
    pub process_key: String,
    pub label: String,
    /// `None` when nothing judged the process.
    pub outcome: Option<ReportOutcome>,
    /// Measured when a verdict measured the process, else as the money model marks it; `None`
    /// when neither gives one.
    pub basis: Option<Basis>,
    /// The decision of the verdict measured on the company's own cases, if one was.
    pub verdict: Option<Decision>,
    /// The saving a month, when the money model priced the process.
    pub saving_usd_month: Option<Range>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub title: String,
    pub processes_found: usize,
    /// The cost a month of the calls with a known price, at the window's rate. Every cost a month
    /// in the report is a month of `money.defaults.hours_a_month` hours, the money model's month.
    pub monthly_cost_usd: Option<f64>,
    /// Some calls have no known price, so the cost is partial.
    pub monthly_cost_partial: bool,
    /// Always null since 0.1.3, and kept so a report of 0.1.2 still reads. Why: the cost counts
    /// only the calls with a known price, and a call without one (no token counts, a local model,
    /// a failed call, a model the price list lacks) adds nothing. Pricing such calls at the
    /// average of the others guessed a price no source gave, so the summary says how many there
    /// are instead. Reports of 0.1.2 and before held that extrapolation here.
    pub monthly_cost_extrapolated_usd: Option<f64>,
    pub bill: Option<BillCheck>,
    pub processes: Vec<ProcessOutcome>,
    pub lines: Vec<String>,
}

/// A process's estimated verdict, marked as the map gives it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EstimatedRow {
    #[schemars(extend("const" = "estimated, not measured"))]
    pub marked: String,
    pub verdict: Option<EstimatedVerdict>,
    pub shape: TaskShape,
    pub candidates: Vec<String>,
    pub reason: String,
    pub reason_code: Option<String>,
}

/// A process the map does not measure, so nothing was estimated for it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MappedOnlyRow {
    pub reasons: Vec<OutOfScope>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MapRow {
    pub process_key: String,
    pub label: String,
    pub calls: u64,
    pub requests_per_day: f64,
    /// A month of `money.defaults.hours_a_month` hours at the window's rate, the calls with a
    /// known price only.
    pub monthly_cost_usd: Option<f64>,
    /// The share of calls whose cost is known; below 1 the cost is partial.
    pub cost_coverage: f64,
    /// Always null since 0.1.3, and kept so a report of 0.1.2 still reads. Why: the cost counts
    /// only the calls with a known price, and a call without one adds nothing; pricing it at the
    /// average of the others guessed a price no source gave, so the row says how many calls are
    /// unpriced instead. Reports of 0.1.2 and before held that extrapolation here.
    pub extrapolated_cost_usd: Option<f64>,
    pub models: Vec<ModelSeen>,
    pub latency_p50_ms: Option<i64>,
    pub latency_p95_ms: Option<i64>,
    pub error_rate: f64,
    pub flags: Vec<Flag>,
    pub estimate: Option<EstimatedRow>,
    pub mapped_only: Option<MappedOnlyRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MapSection {
    pub title: String,
    pub processes: Vec<MapRow>,
    /// The processes the ranking proposes to measure, in its order.
    pub proposed: Vec<String>,
    pub lines: Vec<String>,
}

/// The defaults file the money was read with.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DefaultsUsed {
    /// `bundled`, or its path in the audit folder.
    pub file: String,
    pub written_on: String,
    pub sha256: String,
    /// The settings differ from the file the kit ships.
    pub edited: bool,
    pub region: String,
    pub hours_a_month: f64,
    pub gpus: Vec<GpuPrice>,
    pub throughput_estimates_source: String,
}

/// One process the money model priced.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PricedProcess {
    pub process_key: String,
    pub label: String,
    pub basis: Basis,
    pub premise: Option<String>,
    /// The candidate it is priced with.
    pub model: Option<String>,
    /// Whether that candidate's throughput is the defaults' estimate; `None` when none is priced.
    pub throughput_estimated: Option<bool>,
    pub today_usd_month: Option<f64>,
    pub saving_usd_month: Option<Range>,
    /// The same outcome the summary gives the process.
    pub outcome: Option<ReportOutcome>,
    pub reason: String,
    pub reason_code: Option<String>,
    pub checks: Vec<String>,
    pub assumptions: Vec<Assumption>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MoneySection {
    pub title: String,
    pub defaults: DefaultsUsed,
    pub processes: Vec<PricedProcess>,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DataFlows {
    pub title: String,
    pub providers: Vec<ProviderCalls>,
    pub sources: Vec<SourceRead>,
    /// The region `audit.toml` configures for the measuring job.
    pub region: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NotMeasured {
    pub title: String,
    /// Whether any verdict measured quality on the company's own cases.
    pub quality_measured: bool,
    /// The sources the quality side of the estimates rests on.
    pub quality_sources: Vec<String>,
    /// The source the speed side of the estimates rests on.
    pub speed_source: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Method {
    pub title: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WhenItem {
    pub figure: String,
    pub when: String,
    pub would_change: String,
    /// The candidate gate 4's gap names in `would_change`, for a verdict gate 4 decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MeasuredWhen {
    pub title: String,
    pub items: Vec<WhenItem>,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DataHandling {
    pub title: String,
    pub calls_read: u64,
    /// Every item redacted before anything was stored: secrets, and personal data at the strict
    /// level.
    pub items_redacted: u64,
    /// The calls stored with any prompt or answer content (redacted, in the encrypted store).
    pub calls_with_content: u64,
    /// The imports `answers import` stored whose list holds a case to settle, each with the
    /// candidates' answers and the input of each listed case (in the encrypted store). Absent in a
    /// report read from 1.0.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predictions_imported: Option<u64>,
    /// The answers people gave in `settle import` (in the encrypted store). Absent in a report
    /// read from 1.0.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_answers: Option<u64>,
    /// The outbox's files, for the measuring job once the outbox review is done.
    pub left: Vec<SetLeft>,
    pub close_record: Option<DeletionPrinted>,
    pub job_record: Option<DeletionPrinted>,
    /// Records found but not printed, because they break their writer's rules.
    pub not_printed: Vec<RecordNotPrinted>,
    pub lines: Vec<String>,
}

/// `report/report.json`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AuditReport {
    #[schemars(extend("const" = "cledion.audit_report"))]
    pub kind: String,
    #[schemars(pattern(VERSION_PATTERN))]
    pub schema_version: String,
    pub audit: String,
    pub generated_at: String,
    pub window: Window,
    pub summary: Summary,
    pub map: MapSection,
    pub money: MoneySection,
    pub data_flows: DataFlows,
    pub not_measured: NotMeasured,
    pub method: Method,
    pub measured_when: MeasuredWhen,
    pub data_handling: DataHandling,
    /// What the folder's code scans found; present only when it holds a scan, and absent in a
    /// report read from 1.0.0 or 1.1.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<ScanSection>,
}

/// `name` as a page shows it: at most [`NAME_CHARS`] characters, a longer one cut and marked.
pub fn shown_name(name: &str) -> String {
    if name.chars().count() <= NAME_CHARS {
        return name.to_owned();
    }
    let mut cut: String = name.chars().take(NAME_CHARS - 1).collect();
    cut.push('…');
    cut
}

/// Whether a deletion record breaks a rule its writer keeps: `close`, or the measuring job's
/// `DeletionRecord` (`cledion.records.job`). A broken record is no evidence of a deletion.
fn breaks_its_rules(r: &DeletionPrinted) -> bool {
    let at = |t: &str| {
        time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
    };
    let place = match r.record {
        RecordOf::MeasuringJob => matches!(
            (r.mode.as_deref(), &r.region),
            (Some("aws"), Some(_)) | (Some("local"), None)
        ),
        RecordOf::Close => r.mode.is_none() && r.region.is_none(),
    };
    let times = match (at(&r.started_at), r.finished_at.as_deref().map(at)) {
        (Some(start), Some(Some(end))) => end >= start,
        _ => false,
    };
    let verified = r.all_verified == r.deleted.iter().all(|d| d.verified);
    !(place && times && verified && !r.deleted.is_empty())
}

/// The record when it keeps its writer's rules; otherwise a note that it is not printed.
fn checked(
    r: Option<&DeletionPrinted>,
    not_printed: &mut Vec<RecordNotPrinted>,
) -> Option<DeletionPrinted> {
    let r = r?;
    if breaks_its_rules(r) {
        not_printed.push(RecordNotPrinted {
            record: r.record,
            path: r.path.clone(),
            code: RECORD_INCONSISTENT.to_owned(),
        });
        return None;
    }
    Some(r.clone())
}

pub fn build(input: &Input) -> AuditReport {
    let mut input = input.clone();
    let mut not_printed = std::mem::take(&mut input.not_printed);
    input.job_record = checked(input.job_record.as_ref(), &mut not_printed);
    input.close_record = checked(input.close_record.as_ref(), &mut not_printed);
    let input = &input;
    AuditReport {
        kind: KIND.to_owned(),
        schema_version: SCHEMA_VERSION.to_owned(),
        audit: input.audit.clone(),
        generated_at: input.generated_at.clone(),
        window: input.window.clone(),
        summary: sections::summary(input),
        map: sections::map(input),
        money: sections::money(input),
        data_flows: sections::data_flows(input, &not_printed),
        not_measured: sections::not_measured(input),
        method: sections::method(input),
        measured_when: sections::measured_when(input),
        data_handling: sections::data_handling(input, not_printed),
        scan: sections::scan(input),
    }
}

/// The HTML, with every name over [`NAME_CHARS`] cut; `report.json` holds them in full.
pub fn render_html(r: &AuditReport) -> String {
    page::render_html(&view::page(r))
}

/// The PDF, its names cut as the HTML's. A name its fonts cannot show is printed as a marked
/// stand-in, and the page says once that `report.json` holds the full names.
pub fn render_pdf(r: &AuditReport) -> Vec<u8> {
    crate::pdf::render_page(&view::pdf_page(r))
}
