//! The platform's verdict file: what it scored on one frozen test set, and its verdict for the
//! process (now, close, not yet).
//!
//! Four versions are read: the app's provisional `cledion.verdict.v0`, and the contracts'
//! verdict 1.0 and 1.1 (`cledion.verdict.v1`), and
//! 1.2, which adds each candidate's measured `throughput` and the run's gate 2
//! `bar`. How strictly:
//!
//! - v0 and 1.0 to 1.2 files are read strictly: an unknown member is refused, and so is a member
//!   newer than the version the file states (a 1.0 file holding `audit`).
//! - A newer minor version of v1 (1.3 on) is read leniently: members this reader does not know
//!   are dropped first, by the schema pinned in `contracts/Verdict.schema.json`, at any depth.
//! - A newer major (2.0) is refused.
//!
//! The platform computes every statistic and the verdict; this reader only checks that the
//! file's numbers are in range and consistent, and the app shows them as written.
//!
//! Rates are fractions (0.91 is 91%); a difference is candidate minus the current model, so a
//! negative difference means the open model is worse. The margin is set before the run from
//! the card's cost of an error.

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

pub const KIND: &str = "cledion.verdict";
pub const FORMAT: &str = "cledion.verdict.v0";
pub const FORMAT_V1: &str = "cledion.verdict.v1";
/// The newest minor version of v1 this reader knows.
pub const READ_MINOR: u64 = 2;
/// The package's generated verdict schema, copied unchanged; a test holds it byte-equal to the
/// package's file in the same tree.
const SCHEMA_V1: &str = include_str!("../contracts/Verdict.schema.json");

/// Top-level members v0 never had.
const V1_ONLY: [&str; 11] = [
    "schema_version",
    "decided_by",
    "gates",
    "settled",
    "predictions_sha256",
    "labels_sha256",
    "agreement",
    "audit",
    "power",
    "testing",
    "usage",
];
/// Members added after 1.0, as (minor, object, member): `""` is the file, `run` the run,
/// `baseline` the baseline, `candidate` each candidate, `sweep` each point of a candidate's sweep.
const ADDED: [(u64, &str, &str); 9] = [
    (1, "", "audit"),
    (1, "", "power"),
    (1, "", "testing"),
    (1, "", "usage"),
    (1, "baseline", "absolute_accuracy"),
    (1, "candidate", "absolute_accuracy"),
    (2, "candidate", "throughput"),
    (2, "run", "bar"),
    (2, "sweep", "not_sent"),
];

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum VerdictError {
    #[error("the file is not a verdict: {0}")]
    Invalid(String),
    #[error("the verdict is for a different process")]
    OtherProcess,
}

impl VerdictError {
    pub fn code(&self) -> &'static str {
        match self {
            VerdictError::Invalid(_) => "verdict_invalid",
            VerdictError::OtherProcess => "verdict_other_process",
        }
    }
}

/// A serde error in words that carry no value from the file: a member's name only when it is a
/// plain identifier, and the line and column when serde knows them.
pub(crate) fn serde_reason(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let text = e.to_string();
    let member = |prefix: &str| {
        let rest = text.strip_prefix(prefix)?;
        let name = rest.get(..rest.find('`')?)?;
        let plain = !name.is_empty()
            && name.len() <= 64
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        plain.then(|| name.to_owned())
    };
    let what = if let Some(name) = member("unknown field `") {
        format!("unknown member `{name}`")
    } else if let Some(name) = member("missing field `") {
        format!("missing member `{name}`")
    } else {
        match e.classify() {
            Category::Syntax | Category::Eof => "not JSON".to_owned(),
            Category::Io => "unreadable".to_owned(),
            Category::Data => "a member is unknown, missing, or of the wrong type".to_owned(),
        }
    };
    if e.line() > 0 {
        format!("{what} at line {} column {}", e.line(), e.column())
    } else {
        what
    }
}

/// now · close · not_yet
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// An untuned open model is within the margin, on the whole set and the worst slice, and
    /// cheaper.
    Now,
    /// Outside the margin, but the trainability checks say post-training should close it.
    Close,
    /// Neither; rescored on each new open release.
    NotYet,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Now => "now",
            Decision::Close => "close",
            Decision::NotYet => "not_yet",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Decision::Now => "Now",
            Decision::Close => "Close",
            Decision::NotYet => "Not yet",
        }
    }

    pub fn meaning(self) -> &'static str {
        match self {
            Decision::Now => "An open model can take this process over as it is.",
            Decision::Close => "An open model can take it over after post-training.",
            Decision::NotYet => "No open model is good enough yet; rescored on each new release.",
        }
    }
}

/// A mean with its 95% interval, and (from 1.0) how the platform computed it: `wilson`,
/// `bootstrap_by_group`, `paired_bootstrap_by_group` or `inverse_probability_weighted`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Estimate {
    pub mean: f64,
    pub ci: [f64; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TestSetRef {
    pub version: u32,
    pub cases_sha256: String,
    pub cases: u32,
    #[serde(default)]
    pub manifest_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Intervals {
    pub level: f64,
    pub resamples: u32,
    pub seed: u64,
}

/// A slice's score on the current model (1.0).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BaselineSlice {
    pub name: String,
    pub label: String,
    pub value: String,
    pub cases: u32,
    pub score: Estimate,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RepeatCheck {
    pub compared: u32,
    pub differed: u32,
}

/// The gate that decided (1 rights, 2 the live system's own bar, 3 two people agree, 4 untuned
/// open models against the margin, 5 pilot SFT, 6 RL) and why, as a code.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DecidedBy {
    pub gate: u8,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GateOutcome {
    pub gate: u8,
    /// passed · failed · not_run
    pub status: String,
    pub reason: String,
}

/// How many expected answers a rule, a person, or nobody settled.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Settled {
    /// rule · person · unsettled
    pub how: String,
    pub cases: u32,
    pub share: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AgreementCase {
    pub case_id: String,
    pub agree: bool,
}

/// The two-person agreement, as the platform computed it from the labels.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Agreement {
    pub cases: Vec<AgreementCase>,
    pub agreed: u32,
}

/// The audit of the cases where the live system and the candidate agreed (1.1).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    pub drawn: u32,
    pub rate: f64,
    pub seed: u64,
    /// Of the drawn cases settled, how many both systems got wrong together.
    pub agreed_wrong: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Power {
    pub cases_needed: u32,
    pub margin: f64,
    pub planned_power: f64,
}

/// The order the candidates were tested in, largest first, and the first that failed (1.1).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Testing {
    pub order: Vec<String>,
    pub stopped_at: Option<String>,
}

/// One system's measured usage on the test set (1.1). Never a cost.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub system: String,
    pub requests: u64,
    pub tokens_in: Option<u64>,
    pub tokens_out: Option<u64>,
    pub latency_p50_ms: Option<u64>,
    pub latency_p95_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub id: String,
    /// ISO-8601 UTC.
    pub finished_at: String,
    /// The scorer and its version, for example `cledion.score.kit 0.3`.
    pub scorer: String,
    /// What the score measures, for example `field accuracy`.
    pub measure: String,
    /// How much worse than the current model still counts as as good (0.03 is 3 points).
    pub margin: f64,
    #[serde(default)]
    pub intervals: Option<Intervals>,
    /// 1.2: gate 2's bar for the live system, as the run was given it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bar: Option<f64>,
}

/// The model the process runs on today, scored on the same cases.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub model: String,
    #[serde(default)]
    pub provider: Option<String>,
    pub score: Estimate,
    #[serde(default)]
    pub score_by_group: Option<Estimate>,
    #[serde(default)]
    pub slices: Vec<BaselineSlice>,
    #[serde(default)]
    pub absolute_accuracy: Option<Estimate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Slice {
    /// For example `language: fr` or `document type: credit note`.
    pub name: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
    pub cases: u32,
    #[serde(default)]
    pub score: Option<Estimate>,
    pub difference: Estimate,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub model: String,
    /// Whether this arm was post-trained for the process.
    #[serde(default)]
    pub tuned: bool,
    pub score: Estimate,
    /// Candidate minus the current model, paired over the same cases.
    pub difference: Estimate,
    #[serde(default)]
    pub worst_slice: Option<Slice>,
    #[serde(default)]
    pub latency_p50_ms: Option<u64>,
    #[serde(default)]
    pub latency_p95_ms: Option<u64>,
    /// Its id in the predictions (1.0).
    #[serde(default)]
    pub system: Option<String>,
    #[serde(default)]
    pub score_by_group: Option<Estimate>,
    #[serde(default)]
    pub slices: Vec<Slice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_check: Option<RepeatCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub absolute_accuracy: Option<Estimate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throughput: Option<Throughput>,
}

/// The fewest requests a sweep point sends: with fewer, the nearest-rank p95 is the
/// slowest reply.
pub const MIN_SWEEP_REQUESTS: u32 = 20;
/// More than one cut reply in this many fails a point: 5%, so exactly 5% passes.
pub const CUT_LIMIT_ONE_IN: u32 = 20;
/// The most points a sweep may hold: the ladder's levels run from 1 to its cap of 256 in flight,
/// each once (`MAX_CONCURRENCY`).
pub const MAX_SWEEP_POINTS: usize = 256;
/// The schema's bounds on a GPU's name, the hosting's and the throughput's alike, in characters.
pub const MIN_GPU_NAME: usize = 1;
pub const MAX_GPU_NAME: usize = 200;

/// A GPU's name within the schema's bounds, on one line.
fn gpu_name_ok(name: &str) -> bool {
    (MIN_GPU_NAME..=MAX_GPU_NAME).contains(&name.chars().count()) && !name.contains(['\r', '\n'])
}

/// Why a sweep point fails a p95 goal, in the order the sweep's rules check.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SweepFailure {
    RequestErrors,
    CutRateOverLimit,
    GoalMissed,
}

/// One point of the concurrency sweep (1.2). Its counts cover the calls it sent; a point an error
/// stopped holds its unsent calls in `not_sent`. Absent counts mean 0.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SweepPoint {
    pub concurrency: u32,
    pub p95_ms: f64,
    pub output_tokens_per_s_total: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requests: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_requests: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut_requests: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_sent: Option<u32>,
}

impl SweepPoint {
    /// The rule this point fails a p95 goal by, from its own fields; `None` when it passes.
    pub fn failure(&self, goal_p95_ms: f64) -> Option<SweepFailure> {
        let cut = u64::from(self.cut_requests.unwrap_or(0));
        let requests = u64::from(self.requests.unwrap_or(0));
        if self.error_requests.unwrap_or(0) > 0 {
            Some(SweepFailure::RequestErrors)
        } else if cut * u64::from(CUT_LIMIT_ONE_IN) > requests {
            Some(SweepFailure::CutRateOverLimit)
        } else if self.p95_ms > goal_p95_ms {
            Some(SweepFailure::GoalMissed)
        } else {
            None
        }
    }

    /// The share of its requests cut at the token limit; 0 when the counts are absent.
    pub fn cut_rate(&self) -> f64 {
        match (self.cut_requests, self.requests) {
            (Some(cut), Some(requests)) if requests > 0 => f64::from(cut) / f64::from(requests),
            _ => 0.0,
        }
    }
}

/// How a sweep reads against one p95 goal: the points before the first that fails it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SweepReading {
    /// c*: the last point before the first failing one; 0 when the first point fails.
    pub max_concurrency: u32,
    /// The cut rate at c*'s point; 0 when c* is 0.
    pub cut_rate: f64,
    /// No point failed this goal, so c* is a lower bound.
    pub lower_bound: bool,
}

/// Reads a sweep, in the order it ran, against `goal_p95_ms`.
pub fn read_sweep(sweep: &[SweepPoint], goal_p95_ms: f64) -> SweepReading {
    let mut reading = SweepReading {
        max_concurrency: 0,
        cut_rate: 0.0,
        lower_bound: true,
    };
    for point in sweep {
        if point.failure(goal_p95_ms).is_some() {
            reading.lower_bound = false;
            break;
        }
        reading.max_concurrency = point.concurrency;
        reading.cut_rate = point.cut_rate();
    }
    reading
}

/// A member the schema requires that may be null: absent is refused, unlike a plain `Option`.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}

/// What one GPU (or one group of `gpus`) served for this candidate at the process's real token
/// lengths, as the ladder measured it (1.2). Every member is required, as in the schema; the
/// measured figures are null when nothing was streamed, `goal_p95_ms` and c* when no sweep ran.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Throughput {
    /// As `nvidia-smi` names it, for example `NVIDIA L4`.
    pub gpu: String,
    pub gpus: u32,
    /// RFC 3339.
    pub measured_at: String,
    #[serde(deserialize_with = "nullable")]
    pub input_tokens_p50: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pub output_tokens_p50: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    pub ttft_ms_p50: Option<f64>,
    #[serde(deserialize_with = "nullable")]
    pub ttft_ms_p95: Option<f64>,
    #[serde(deserialize_with = "nullable")]
    pub decode_tokens_per_s_p50: Option<f64>,
    #[serde(deserialize_with = "nullable")]
    pub goal_p95_ms: Option<u64>,
    /// c*: the most requests in flight one GPU holds without failing the goal; 0 when the first
    /// point fails; null when no sweep ran.
    #[serde(deserialize_with = "nullable")]
    pub max_concurrency_meeting_goal: Option<u32>,
    /// By concurrency rising, up to and with the first point that fails the goal.
    pub sweep: Vec<SweepPoint>,
}

impl Throughput {
    /// The sweep's own goal, for reading it.
    pub fn goal_ms(&self) -> Option<f64> {
        self.goal_p95_ms.map(|g| g as f64)
    }
}

/// Where the chosen model would run, for the cost formulas.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Hosting {
    /// For example `L4`.
    pub gpu: String,
    pub gpus: u32,
    /// Dollars per GPU-hour.
    pub hourly_usd: f64,
    /// A second copy on standby doubles the GPU cost.
    #[serde(default)]
    pub standby: bool,
    /// How many processes share these GPUs, each as its own adapter.
    #[serde(default = "one")]
    pub processes_sharing: u32,
    /// Operations, dollars a month, this process's share.
    #[serde(default)]
    pub operations_usd_month: f64,
    #[serde(default)]
    pub region: Option<String>,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VerdictFile {
    /// `1.0.0` to `1.2.0`, or a newer 1.x read leniently; none in v0.
    #[serde(default)]
    pub schema_version: Option<String>,
    pub kind: String,
    pub format: String,
    pub process_key: String,
    pub test_set: TestSetRef,
    pub run: Run,
    pub baseline: Baseline,
    pub candidates: Vec<Candidate>,
    pub verdict: Decision,
    /// The candidate the verdict is about. Required for now and close.
    #[serde(default)]
    pub chosen: Option<String>,
    #[serde(default)]
    pub hosting: Option<Hosting>,
    /// Evaluation, training and engineering, dollars, once.
    #[serde(default)]
    pub one_time_usd: f64,
    /// The advisor's notes, for example when a cheaper frontier tier is the better move.
    #[serde(default)]
    pub notes: Vec<String>,
    #[serde(default)]
    pub decided_by: Option<DecidedBy>,
    #[serde(default)]
    pub gates: Vec<GateOutcome>,
    #[serde(default)]
    pub settled: Vec<Settled>,
    #[serde(default)]
    pub predictions_sha256: Option<String>,
    #[serde(default)]
    pub labels_sha256: Option<String>,
    #[serde(default)]
    pub agreement: Option<Agreement>,
    #[serde(default)]
    pub audit: Option<Audit>,
    #[serde(default)]
    pub power: Option<Power>,
    #[serde(default)]
    pub testing: Option<Testing>,
    #[serde(default)]
    pub usage: Option<Vec<Usage>>,
}

impl VerdictFile {
    pub fn chosen_candidate(&self) -> Option<&Candidate> {
        let name = self.chosen.as_deref()?;
        self.candidates.iter().find(|c| c.model == name)
    }
}

fn bad(what: impl Into<String>) -> VerdictError {
    VerdictError::Invalid(what.into())
}

fn rate(e: &Estimate, what: &str, signed: bool) -> Result<(), VerdictError> {
    let lo = if signed { -1.0 } else { 0.0 };
    let ok = |x: f64| x.is_finite() && (lo..=1.0).contains(&x);
    if !(ok(e.mean) && ok(e.ci[0]) && ok(e.ci[1])) {
        return Err(bad(format!("{what} is out of range")));
    }
    if e.ci[0] > e.ci[1] {
        return Err(bad(format!("{what}: the interval is reversed")));
    }
    Ok(())
}

fn sha256_like(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `major.minor.patch` of a `schema_version`.
fn version(s: &str) -> Option<(u64, u64, u64)> {
    let mut it = s.split('.').map(|p| p.parse::<u64>().ok());
    let v = (it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(v)
}

fn resolve<'a>(schema: &'a Value, root: &'a Value) -> &'a Value {
    let mut node = schema;
    for _ in 0..8 {
        if let Some(r) = node.get("$ref").and_then(Value::as_str) {
            match r.strip_prefix("#/").map(|p| root.pointer(&format!("/{p}"))) {
                Some(Some(n)) => node = n,
                _ => return node,
            }
        } else if let Some(any) = node.get("anyOf").and_then(Value::as_array) {
            // The restricted dialect: anyOf is only "this, or null".
            match any
                .iter()
                .find(|s| s.get("type").and_then(Value::as_str) != Some("null"))
            {
                Some(n) => node = n,
                None => return node,
            }
        } else {
            return node;
        }
    }
    node
}

/// Drops, at any depth, the members the schema does not name (a newer minor version's).
fn prune(v: &mut Value, schema: &Value, root: &Value) {
    let s = resolve(schema, root);
    match v {
        Value::Object(o) => {
            if let Some(props) = s.get("properties").and_then(Value::as_object) {
                o.retain(|k, _| props.contains_key(k));
                for (k, child) in o.iter_mut() {
                    if let Some(cs) = props.get(k) {
                        prune(child, cs, root);
                    }
                }
            }
        }
        Value::Array(items) => {
            if let Some(is) = s.get("items") {
                for it in items {
                    prune(it, is, root);
                }
            }
        }
        _ => {}
    }
}

fn holds(v: &Value, member: &str) -> bool {
    v.as_object().is_some_and(|o| o.contains_key(member))
}

/// The first member the file holds that a minor version after `minor` added (v0 counts as 0).
fn added_after(raw: &Value, minor: u64) -> Option<&'static str> {
    ADDED
        .iter()
        .filter(|(added, _, _)| *added > minor)
        .find(|(_, at, member)| match *at {
            "" => holds(raw, member),
            at @ ("run" | "baseline") => raw.get(at).is_some_and(|o| holds(o, member)),
            "sweep" => raw
                .get("candidates")
                .and_then(Value::as_array)
                .is_some_and(|cs| {
                    cs.iter().any(|c| {
                        c.pointer("/throughput/sweep")
                            .and_then(Value::as_array)
                            .is_some_and(|ps| ps.iter().any(|p| holds(p, member)))
                    })
                }),
            _ => raw
                .get("candidates")
                .and_then(Value::as_array)
                .is_some_and(|cs| cs.iter().any(|c| holds(c, member))),
        })
        .map(|(_, _, member)| *member)
}

/// Reads and checks a verdict file of any version this app knows. It does not check that the
/// test set exists here; the caller matches `test_set.cases_sha256` against its frozen sets.
pub fn parse(bytes: &[u8]) -> Result<VerdictFile, VerdictError> {
    let mut raw: Value = serde_json::from_slice(bytes).map_err(|_| bad("the file is not JSON"))?;
    if !raw.is_object() {
        return Err(bad("the file is not a JSON object"));
    }
    let format = raw.get("format").and_then(Value::as_str).unwrap_or("");
    let v1 = match format {
        FORMAT => {
            let v1_member = V1_ONLY
                .iter()
                .copied()
                .find(|m| holds(&raw, m))
                .or_else(|| added_after(&raw, 0));
            if let Some(m) = v1_member {
                return Err(bad(format!("{m} is not a member of {FORMAT}")));
            }
            false
        }
        FORMAT_V1 => {
            let (major, minor, _) = raw
                .get("schema_version")
                .and_then(Value::as_str)
                .and_then(version)
                .ok_or_else(|| bad("schema_version is missing or not major.minor.patch"))?;
            if major != 1 {
                return Err(bad(format!(
                    "schema_version {major}.x is a newer major than this app reads"
                )));
            }
            if minor > READ_MINOR {
                let schema: Value = serde_json::from_str(SCHEMA_V1)
                    .map_err(|_| bad("the app's verdict schema is unreadable"))?;
                prune(&mut raw, &schema, &schema);
            } else if let Some(member) = added_after(&raw, minor) {
                return Err(bad(format!("{member} is newer than the file's version")));
            }
            true
        }
        _ => return Err(bad(format!("format is not {FORMAT} or {FORMAT_V1}"))),
    };
    let v: VerdictFile = serde_json::from_value(raw).map_err(|e| bad(serde_reason(&e)))?;
    if v.kind != KIND {
        return Err(bad(format!("kind is not {KIND}")));
    }
    if v1 {
        check_v1(&v)?;
    }
    if v.test_set.cases_sha256.len() != 64
        || !v
            .test_set
            .cases_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(bad("test_set.cases_sha256 is not a sha256"));
    }
    if !(v.run.margin.is_finite() && v.run.margin > 0.0 && v.run.margin <= 0.5) {
        return Err(bad("run.margin must be above 0 and at most 0.5"));
    }
    rate(&v.baseline.score, "baseline.score", false)?;
    if v.candidates.is_empty() {
        return Err(bad("there are no candidates"));
    }
    for c in &v.candidates {
        rate(&c.score, &format!("{}: score", c.model), false)?;
        rate(&c.difference, &format!("{}: difference", c.model), true)?;
        if let Some(s) = &c.worst_slice {
            rate(&s.difference, &format!("{}: worst slice", c.model), true)?;
        }
    }
    match (v.verdict, &v.chosen) {
        (Decision::Now | Decision::Close, None) => {
            return Err(bad("a now or close verdict names its chosen candidate"))
        }
        (_, Some(_)) if v.chosen_candidate().is_none() => {
            return Err(bad("chosen is not one of the candidates"))
        }
        _ => {}
    }
    if let Some(h) = &v.hosting {
        if !gpu_name_ok(&h.gpu) {
            return Err(bad(
                "hosting needs a GPU name of 1 to 200 characters on one line",
            ));
        }
        if h.gpus == 0 || h.processes_sharing == 0 {
            return Err(bad("hosting needs at least one GPU and one process"));
        }
        if !(h.hourly_usd.is_finite() && h.hourly_usd > 0.0)
            || !(h.operations_usd_month.is_finite() && h.operations_usd_month >= 0.0)
        {
            return Err(bad("hosting prices must be positive"));
        }
    }
    if !(v.one_time_usd.is_finite() && v.one_time_usd >= 0.0) {
        return Err(bad("one_time_usd must not be negative"));
    }
    Ok(v)
}

/// What v1 requires beyond v0, and its numbers' ranges.
fn check_v1(v: &VerdictFile) -> Result<(), VerdictError> {
    let Some(d) = &v.decided_by else {
        return Err(bad("decided_by is missing"));
    };
    if !(1..=6).contains(&d.gate) || v.gates.iter().any(|g| !(1..=6).contains(&g.gate)) {
        return Err(bad("a gate is not 1 to 6"));
    }
    if v.gates.is_empty() || v.settled.is_empty() {
        return Err(bad("gates and settled are required"));
    }
    if v.gates
        .iter()
        .any(|g| !matches!(g.status.as_str(), "passed" | "failed" | "not_run"))
    {
        return Err(bad("a gate's status is not passed, failed or not_run"));
    }
    let settled = v
        .settled
        .iter()
        .try_fold(0u32, |sum, s| sum.checked_add(s.cases));
    if settled != Some(v.test_set.cases) {
        return Err(bad("settled does not add up to the test set's cases"));
    }
    if v.test_set
        .manifest_sha256
        .as_deref()
        .is_some_and(|s| !sha256_like(s))
    {
        return Err(bad("test_set.manifest_sha256 is not a sha256"));
    }
    for e in [&v.baseline.absolute_accuracy, &v.baseline.score_by_group]
        .into_iter()
        .flatten()
    {
        rate(e, "baseline", false)?;
    }
    for (i, c) in v.candidates.iter().enumerate() {
        for e in [&c.absolute_accuracy, &c.score_by_group]
            .into_iter()
            .flatten()
        {
            rate(e, &format!("{}: score", c.model), false)?;
        }
        if c.repeat_check
            .as_ref()
            .is_some_and(|r| r.differed > r.compared)
        {
            return Err(bad("a repeat check differs on more cases than it compared"));
        }
        if let Some(t) = &c.throughput {
            check_throughput(t)
                .map_err(|what| bad(format!("candidates[{i}]: throughput {what}")))?;
        }
    }
    if let Some(a) = &v.agreement {
        if a.agreed as usize > a.cases.len() {
            return Err(bad("agreement.agreed is more than its cases"));
        }
    }
    if let Some(a) = &v.audit {
        if a.agreed_wrong > a.drawn || !(a.rate > 0.0 && a.rate <= 1.0) {
            return Err(bad("the audit's numbers are out of range"));
        }
    }
    if let Some(t) = &v.testing {
        let systems: Vec<&str> = v
            .candidates
            .iter()
            .filter_map(|c| c.system.as_deref())
            .collect();
        if t.order.iter().any(|s| !systems.contains(&s.as_str()))
            || t.stopped_at.as_ref().is_some_and(|s| !t.order.contains(s))
        {
            return Err(bad("testing names a system that is not a candidate"));
        }
    }
    Ok(())
}

/// `YYYY-MM-DDTHH:MM:SS`, optional fraction, then `Z` or `±HH:MM`: the schema's pattern, and a
/// real time (no 30 February, no hour 24).
fn rfc3339(s: &str) -> bool {
    use time::format_description::well_known::Rfc3339;
    rfc3339_shape(s) && time::OffsetDateTime::parse(s, &Rfc3339).is_ok()
}

fn rfc3339_shape(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |from: usize, to: usize| {
        b.get(from..to)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
    };
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    let date_time = digits(0, 4)
        && at(4, b'-')
        && digits(5, 7)
        && at(7, b'-')
        && digits(8, 10)
        && at(10, b'T')
        && digits(11, 13)
        && at(13, b':')
        && digits(14, 16)
        && at(16, b':')
        && digits(17, 19);
    if !date_time {
        return false;
    }
    let mut rest = b.get(19..).unwrap_or_default();
    if let Some(fraction) = rest.strip_prefix(b".") {
        let n = fraction.iter().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 {
            return false;
        }
        rest = fraction.get(n..).unwrap_or_default();
    }
    match rest {
        [b'Z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => {
            let two = |a: u8, b: u8| {
                (a.is_ascii_digit() && b.is_ascii_digit()).then(|| (a - b'0') * 10 + (b - b'0'))
            };
            two(*h1, *h2).is_some_and(|h| h <= 23) && two(*m1, *m2).is_some_and(|m| m <= 59)
        }
        _ => false,
    }
}

/// The rules for a throughput block, as the schema and its own reader have them, and a
/// cap on the sweep's length the ladder cannot pass. The money model refuses more than 64 GPUs a
/// copy itself: only it multiplies by them.
pub(crate) fn check_throughput(t: &Throughput) -> Result<(), &'static str> {
    let non_negative = |x: f64| x.is_finite() && x >= 0.0;
    if !gpu_name_ok(&t.gpu) {
        return Err("needs a GPU name of 1 to 200 characters on one line");
    }
    if t.gpus == 0 {
        return Err("needs at least one GPU");
    }
    if !rfc3339(&t.measured_at) {
        return Err("has a measured_at that is not RFC 3339");
    }
    if t.sweep.len() > MAX_SWEEP_POINTS {
        return Err("has more than 256 sweep points");
    }
    let measures = [t.ttft_ms_p50, t.ttft_ms_p95, t.decode_tokens_per_s_p50];
    if !measures.iter().flatten().all(|x| non_negative(*x)) {
        return Err("has a number out of range");
    }
    if let (Some(p50), Some(p95)) = (t.ttft_ms_p50, t.ttft_ms_p95) {
        if p50 > p95 {
            return Err("has a p50 above its p95");
        }
    }
    for p in &t.sweep {
        if p.concurrency == 0
            || !non_negative(p.p95_ms)
            || !non_negative(p.output_tokens_per_s_total)
        {
            return Err("has a sweep point out of range");
        }
        match p.requests {
            None if p.error_requests.is_some()
                || p.cut_requests.is_some()
                || p.not_sent.is_some() =>
            {
                return Err("has a sweep point that counts errors or cuts without its requests");
            }
            Some(_) if p.not_sent.unwrap_or(0) > 0 && p.error_requests.unwrap_or(0) == 0 => {
                return Err("has a sweep point with unsent calls and no request error");
            }
            Some(n)
                if u64::from(n) + u64::from(p.not_sent.unwrap_or(0))
                    < u64::from(MIN_SWEEP_REQUESTS.max(p.concurrency)) =>
            {
                return Err("has a sweep point with fewer requests than max(20, its concurrency)");
            }
            Some(n)
                if u64::from(p.error_requests.unwrap_or(0))
                    + u64::from(p.cut_requests.unwrap_or(0))
                    > u64::from(n) =>
            {
                return Err("has a sweep point with more errors and cuts than requests");
            }
            _ => {}
        }
    }
    if t.sweep
        .windows(2)
        .any(|w| w[0].concurrency >= w[1].concurrency)
    {
        return Err("has a sweep that does not rise");
    }
    let swept = !t.sweep.is_empty();
    if t.goal_p95_ms.is_some() != swept || t.max_concurrency_meeting_goal.is_some() != swept {
        return Err("needs its goal and c* exactly when a sweep ran");
    }
    let (Some(goal), Some(c_star)) = (t.goal_ms(), t.max_concurrency_meeting_goal) else {
        return Ok(());
    };
    let first_failing = t.sweep.iter().position(|p| p.failure(goal).is_some());
    if first_failing.is_some_and(|at| at + 1 != t.sweep.len()) {
        return Err("has a sweep that goes on past its first failing point");
    }
    if read_sweep(&t.sweep, goal).max_concurrency != c_star {
        return Err("has a c* that is not its sweep's");
    }
    Ok(())
}

/// Where the numbers in the file do not support a "now" verdict. The platform decides; the app
/// shows these next to its verdict instead of hiding them.
pub fn now_checks(v: &VerdictFile, saving_usd_month: Option<f64>) -> Vec<&'static str> {
    let mut out = Vec::new();
    if v.verdict != Decision::Now {
        return out;
    }
    let Some(c) = v.chosen_candidate() else {
        return out;
    };
    let floor = -v.run.margin;
    if c.difference.ci[0] < floor {
        out.push("NOW_BELOW_MARGIN");
    }
    if c.worst_slice
        .as_ref()
        .is_some_and(|s| s.difference.ci[0] < floor)
    {
        out.push("NOW_WORST_SLICE_BELOW_MARGIN");
    }
    if saving_usd_month.is_some_and(|s| s <= 0.0) {
        out.push("NOW_NOT_CHEAPER");
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub fn sample(verdict: &str) -> String {
        format!(
            r#"{{
  "kind": "cledion.verdict", "format": "cledion.verdict.v0",
  "process_key": "prompt:invoice-extract",
  "test_set": {{"version": 1, "cases_sha256": "{sha}", "cases": 623}},
  "run": {{"id": "run-1", "finished_at": "2026-12-03T10:00:00Z", "scorer": "cledion.score.kit 0.3",
          "measure": "field accuracy", "margin": 0.03}},
  "baseline": {{"model": "claude-sonnet-5-5", "provider": "anthropic",
               "score": {{"mean": 0.91, "ci": [0.89, 0.93]}}}},
  "candidates": [
    {{"model": "qwen3.5-4b", "score": {{"mean": 0.9, "ci": [0.88, 0.92]}},
      "difference": {{"mean": -0.01, "ci": [-0.02, 0.0]}},
      "worst_slice": {{"name": "language: fr", "cases": 41,
                      "difference": {{"mean": -0.02, "ci": [-0.05, 0.01]}}}}}},
    {{"model": "qwen3.5-2b", "score": {{"mean": 0.7, "ci": [0.66, 0.74]}},
      "difference": {{"mean": -0.21, "ci": [-0.25, -0.17]}}}}
  ],
  "verdict": "{verdict}", "chosen": "qwen3.5-4b",
  "hosting": {{"gpu": "L4", "gpus": 1, "hourly_usd": 0.85, "region": "AWS Stockholm"}},
  "one_time_usd": 0
}}"#,
            sha = "ab".repeat(32)
        )
    }

    #[test]
    fn a_good_file_parses() {
        let v = parse(sample("now").as_bytes()).unwrap();
        assert_eq!(v.verdict, Decision::Now);
        assert_eq!(v.chosen_candidate().unwrap().model, "qwen3.5-4b");
        assert_eq!(v.hosting.as_ref().unwrap().processes_sharing, 1);
    }

    #[test]
    fn unknown_fields_and_bad_numbers_are_refused() {
        let extra =
            sample("now").replacen("\"one_time_usd\"", "\"surprise\": 1, \"one_time_usd\"", 1);
        assert_eq!(
            parse(extra.as_bytes()).unwrap_err().code(),
            "verdict_invalid"
        );
        let reversed = sample("now").replace("[0.88, 0.92]", "[0.92, 0.88]");
        assert!(parse(reversed.as_bytes()).is_err());
        let no_choice = sample("close").replace("\"chosen\": \"qwen3.5-4b\",", "");
        assert!(parse(no_choice.as_bytes()).is_err());
        let not_yet = sample("not_yet").replace("\"chosen\": \"qwen3.5-4b\",", "");
        assert!(parse(not_yet.as_bytes()).is_ok());
        assert!(parse(b"[1,2]").is_err());
    }

    const GOLDEN_1_0: &[u8] = include_bytes!("../../../fixtures/golden/1.0/verdict.json");
    const GOLDEN_1_1: &[u8] = include_bytes!("../../../fixtures/golden/1.1/verdict.json");
    const GOLDEN_1_2: &[u8] = include_bytes!("../../../fixtures/golden/1.2/verdict.json");

    fn edit(bytes: &[u8], f: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut v: Value = serde_json::from_slice(bytes).unwrap();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn golden_verdicts_read() {
        let a = parse(GOLDEN_1_0).unwrap();
        assert_eq!(a.schema_version.as_deref(), Some("1.0.0"));
        assert_eq!(a.decided_by.as_ref().unwrap().gate, 4);
        assert!(a.audit.is_none());
        let b = parse(GOLDEN_1_1).unwrap();
        assert_eq!(b.verdict, Decision::Close);
        assert_eq!(b.audit.as_ref().unwrap().agreed_wrong, 0);
        let t = b.testing.as_ref().unwrap();
        assert_eq!(t.order, ["open-4b", "open-2b"]);
        assert_eq!(t.stopped_at.as_deref(), Some("open-4b"));
        assert_eq!(b.usage.as_ref().unwrap().len(), 3);
        assert_eq!(b.candidates[0].repeat_check.as_ref().unwrap().differed, 1);
        assert!(b.candidates.iter().all(|c| c.throughput.is_none()));
    }

    // Holds the pin byte-equal to the package's generated schema, so a PR that changes that schema
    // copies it here too. It reaches outside `kit/` on purpose, at run time so the crate still
    // compiles without the package: here the package sits at `packages/cledion/`, in the release
    // export at `src/cledion/`, and the export must keep one of the two. It fails, never skips,
    // when neither is there. `assert!` keeps the whole schema out of a failure.
    #[test]
    fn the_pinned_schema_is_the_packages_generated_one() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let places = ["packages/cledion/src/cledion", "src/cledion"]
            .map(|p| root.join(p).join("records/schemas/Verdict.schema.json"));
        let Some(found) = places.iter().find(|p| p.is_file()) else {
            panic!("the package's Verdict.schema.json is in neither layout: {places:?}");
        };
        let package = std::fs::read_to_string(found).unwrap();
        assert!(
            SCHEMA_V1 == package,
            "contracts/Verdict.schema.json differs from the package's"
        );
    }

    #[test]
    fn golden_1_2_verdict_reads_its_c_star_and_cut_rate() {
        let v = parse(GOLDEN_1_2).unwrap();
        assert_eq!(v.schema_version.as_deref(), Some("1.2.0"));
        assert_eq!(v.run.bar, None, "frozen before the bar was added");
        let t = v.candidates[0].throughput.as_ref().unwrap();
        assert_eq!(t.max_concurrency_meeting_goal, Some(16));
        let reading = read_sweep(&t.sweep, t.goal_ms().unwrap());
        assert_eq!(reading.max_concurrency, 16);
        assert_eq!(reading.cut_rate, 1.0 / 64.0);
        assert!(!reading.lower_bound);
        assert_eq!(
            t.sweep.last().unwrap().failure(4000.0),
            Some(SweepFailure::CutRateOverLimit)
        );
        assert!(v.candidates[1]
            .throughput
            .as_ref()
            .unwrap()
            .sweep
            .is_empty());
    }

    #[test]
    fn a_newer_minor_is_read_and_its_new_members_ignored() {
        let newer = edit(GOLDEN_1_1, |v| {
            v["schema_version"] = json!("1.3.0");
            v["new_top"] = json!({"x": 1});
            v["baseline"]["new_inner"] = json!(true);
            v["candidates"][0]["slices"][0]["score"]["new_deep"] = json!(2);
            v["gates"][0]["new_in_a_list"] = json!("y");
        });
        let read = parse(&newer).unwrap();
        assert_eq!(
            read,
            parse(GOLDEN_1_1)
                .map(|mut f| {
                    f.schema_version = Some("1.3.0".into());
                    f
                })
                .unwrap()
        );
    }

    #[test]
    fn own_and_older_versions_are_strict_and_a_newer_major_is_refused() {
        let unknown = edit(GOLDEN_1_1, |v| v["baseline"]["new_inner"] = json!(true));
        assert!(parse(&unknown).is_err(), "unknown member in 1.1");
        let newer_member = edit(GOLDEN_1_0, |v| v["audit"] = Value::Null);
        assert!(
            parse(&newer_member).is_err(),
            "a 1.1 member in a 1.0 file, even null"
        );
        let deep = edit(GOLDEN_1_0, |v| {
            v["candidates"][0]["absolute_accuracy"] = Value::Null
        });
        assert!(parse(&deep).is_err());
        let major = edit(GOLDEN_1_1, |v| v["schema_version"] = json!("2.0.0"));
        assert!(parse(&major).is_err());
        let no_version = edit(GOLDEN_1_1, |v| {
            v.as_object_mut().unwrap().remove("schema_version");
        });
        assert!(parse(&no_version).is_err());
        let v0_with_gates =
            sample("now").replacen("\"one_time_usd\"", "\"gates\": [], \"one_time_usd\"", 1);
        assert!(parse(v0_with_gates.as_bytes()).is_err());
        let too_wrong = edit(GOLDEN_1_1, |v| v["audit"]["agreed_wrong"] = json!(3));
        assert!(parse(&too_wrong).is_err());
    }

    #[test]
    fn settled_counts_that_overflow_do_not_add_up() {
        let wraps = edit(GOLDEN_1_1, |v| {
            v["settled"][0]["cases"] = json!(u32::MAX);
            v["settled"][1]["cases"] = json!(23);
        });
        assert_eq!(
            parse(&wraps).unwrap_err(),
            bad("settled does not add up to the test set's cases")
        );
    }

    pub const VERDICT_1_2: &[u8] = include_bytes!("../fixtures/verdict-1.2.json");

    #[test]
    fn a_1_2_verdict_reads_its_throughput() {
        let v = parse(VERDICT_1_2).unwrap();
        let t = v.candidates[0].throughput.as_ref().unwrap();
        assert_eq!(t.gpu, "NVIDIA L4");
        assert_eq!(t.max_concurrency_meeting_goal, Some(24));
        assert_eq!(t.goal_p95_ms, Some(4000));
        assert_eq!(t.decode_tokens_per_s_p50, Some(38.2));
        assert_eq!(t.sweep.len(), 5);
        assert_eq!(t.sweep[3].requests, Some(48));
        assert_eq!(t.sweep[3].cut_requests, Some(2));
        assert_eq!(t.sweep[3].error_requests, None);
        // 2 of 32 cut is 6%, over 5%: the last point fails, and c* is the point before it.
        assert_eq!(
            t.sweep[4].failure(4000.0),
            Some(SweepFailure::CutRateOverLimit)
        );
        let reading = read_sweep(&t.sweep, 4000.0);
        assert_eq!(reading.max_concurrency, 24);
        assert_eq!(reading.cut_rate, 2.0 / 48.0);
        assert!(!reading.lower_bound);
        // No request streamed and no sweep: every measured figure null.
        let n = v.candidates[1].throughput.as_ref().unwrap();
        assert_eq!(n.decode_tokens_per_s_p50, None);
        assert_eq!(n.max_concurrency_meeting_goal, None);
        assert!(n.sweep.is_empty());
    }

    #[test]
    fn a_1_2_throughput_is_read_as_strictly_as_its_schema() {
        let block = |v: &mut Value| v["candidates"][0]["throughput"].take();
        let put = |v: &mut Value, t: Value| v["candidates"][0]["throughput"] = t;
        let refused = |f: &dyn Fn(&mut Value)| {
            let mut v: Value = serde_json::from_slice(VERDICT_1_2).unwrap();
            let mut t = block(&mut v);
            f(&mut t);
            put(&mut v, t);
            match parse(&serde_json::to_vec(&v).unwrap()) {
                Err(VerdictError::Invalid(m)) => m,
                other => panic!("expected a refusal, got {other:?}"),
            }
        };
        assert!(refused(&|t| t["new_inner"] = json!(1)).contains("unknown member `new_inner`"));
        assert!(refused(&|t| t["sweep"][0]["failed_requests"] = json!(0)).contains("unknown"));
        for member in ["sweep", "ttft_ms_p50", "goal_p95_ms", "input_tokens_p50"] {
            let m = refused(&|t| {
                t.as_object_mut().unwrap().remove(member);
            });
            assert!(m.contains(&format!("missing member `{member}`")), "{m}");
        }
        assert!(refused(&|t| t["sweep"] = Value::Null).contains("wrong type"));
        assert!(refused(&|t| t["goal_p95_ms"] = json!(4000.5)).contains("wrong type"));
        assert!(refused(&|t| t["gpus"] = json!(0)).ends_with("needs at least one GPU"));
        assert!(refused(&|t| t["decode_tokens_per_s_p50"] = json!(-1.0)).ends_with("out of range"));
        for bad in [
            "2026-12-05 12:00:00Z",
            "2026-12-05T12:00:00",
            "5 Dec",
            "2026-12-05T12:00:00.Z",
            "2026-02-30T12:00:00Z",
            "2026-02-29T12:00:00Z",
            "2026-13-05T12:00:00Z",
            "2026-12-05T24:00:00Z",
            "2026-12-05T12:60:00Z",
            "2026-12-05T12:00:00+24:00",
            "2026-12-05t12:00:00z",
        ] {
            assert!(
                refused(&|t| t["measured_at"] = json!(bad)).ends_with("not RFC 3339"),
                "{bad}"
            );
        }
        for good in [
            "2026-12-05T12:00:00.123Z",
            "2026-12-05T13:00:00+01:00",
            "2028-02-29T12:00:00-05:30",
        ] {
            let ok = edit(VERDICT_1_2, |v| {
                v["candidates"][0]["throughput"]["measured_at"] = json!(good)
            });
            assert!(parse(&ok).is_ok(), "{good}");
        }
    }

    #[test]
    fn a_throughput_blocks_name_and_sizes_are_bounded() {
        let refused = |f: fn(&mut Value)| match parse(&edit(VERDICT_1_2, f)) {
            Err(VerdictError::Invalid(m)) => m,
            other => panic!("expected a refusal, got {other:?}"),
        };
        let one_line = "needs a GPU name of 1 to 200 characters on one line";
        assert!(refused(|v| {
            v["candidates"][0]["throughput"]["gpu"] = json!("L4\n\u{1b}[31mFORGED LINE")
        })
        .ends_with(one_line));
        assert!(
            refused(|v| v["candidates"][0]["throughput"]["gpu"] = json!("x".repeat(201)))
                .ends_with(one_line)
        );
        let at_200 = edit(VERDICT_1_2, |v| {
            v["candidates"][0]["throughput"]["gpu"] = json!("é".repeat(200))
        });
        assert!(parse(&at_200).is_ok(), "200 characters, not bytes");
        assert!(
            refused(|v| v["candidates"][0]["throughput"]["gpu"] = json!("")).ends_with(one_line)
        );
        let one_space = edit(VERDICT_1_2, |v| {
            v["candidates"][0]["throughput"]["gpu"] = json!(" ")
        });
        assert!(
            parse(&one_space).is_ok(),
            "the schema's minLength 1 counts a space"
        );
        // The schema sets no bound on the GPUs; the money model refuses more than 64 itself.
        let many_gpus = edit(VERDICT_1_2, |v| {
            v["candidates"][0]["throughput"]["gpus"] = json!(65)
        });
        assert_eq!(
            parse(&many_gpus).unwrap().candidates[0]
                .throughput
                .as_ref()
                .unwrap()
                .gpus,
            65
        );
        // The ladder's cap of 256 in flight, a level each: 256 points read, 257 are refused.
        let sweep_of = |n: u32| {
            move |v: &mut Value| {
                let t = &mut v["candidates"][0]["throughput"];
                let points: Vec<Value> = (1..=n)
                    .map(|c| {
                        json!({"concurrency": c, "p95_ms": 1.0, "output_tokens_per_s_total": 1.0,
                               "requests": c.max(20)})
                    })
                    .collect();
                t["sweep"] = json!(points);
                t["max_concurrency_meeting_goal"] = json!(n);
            }
        };
        assert!(parse(&edit(VERDICT_1_2, sweep_of(256))).is_ok());
        assert!(refused_with(sweep_of(257)).ends_with("more than 256 sweep points"));
    }

    #[test]
    fn the_hostings_gpu_name_is_bounded_as_the_schema_bounds_it() {
        let rule = "hosting needs a GPU name of 1 to 200 characters on one line";
        for name in [String::new(), "x".repeat(201), "L4\nFORGED LINE".into()] {
            assert_eq!(refused_with(|v| v["hosting"]["gpu"] = json!(name)), rule);
        }
        for name in ["x".to_string(), "é".repeat(200)] {
            assert!(parse(&edit(VERDICT_1_2, |v| v["hosting"]["gpu"] = json!(name))).is_ok());
        }
    }

    #[test]
    fn the_gpu_names_bounds_are_the_schemas() {
        let schema: Value = serde_json::from_str(SCHEMA_V1).unwrap();
        for def in ["Hosting", "Throughput"] {
            let gpu = &schema["$defs"][def]["properties"]["gpu"];
            assert_eq!(
                gpu["minLength"].as_u64(),
                Some(MIN_GPU_NAME as u64),
                "{def}"
            );
            assert_eq!(
                gpu["maxLength"].as_u64(),
                Some(MAX_GPU_NAME as u64),
                "{def}"
            );
        }
        let rule = format!("{MIN_GPU_NAME} to {MAX_GPU_NAME} characters on one line");
        assert!(refused_with(|v| v["hosting"]["gpu"] = json!("")).ends_with(&rule));
        assert!(
            refused_with(|v| v["candidates"][0]["throughput"]["gpu"] = json!("")).ends_with(&rule)
        );
    }

    #[test]
    fn a_refusal_carries_no_value_from_the_file() {
        let m = match parse(&edit(VERDICT_1_2, |v| {
            v["candidates"][0]["throughput"]["gpus"] = json!("ECHOED-VALUE-2")
        })) {
            Err(VerdictError::Invalid(m)) => m,
            other => panic!("expected a refusal, got {other:?}"),
        };
        assert!(!m.contains("ECHOED"), "{m}");
        // A throughput refusal names the candidate by its place, never by the file's model name.
        let m = match parse(&edit(VERDICT_1_2, |v| {
            v["candidates"][0]["model"] = json!("ECHOED-MODEL");
            v["chosen"] = json!("ECHOED-MODEL");
            v["candidates"][0]["throughput"]["gpus"] = json!(0);
        })) {
            Err(VerdictError::Invalid(m)) => m,
            other => panic!("expected a refusal, got {other:?}"),
        };
        assert_eq!(m, "candidates[0]: throughput needs at least one GPU");
        let m = match parse(&edit(VERDICT_1_2, |v| v["\u{1b}[31m"] = json!(1))) {
            Err(VerdictError::Invalid(m)) => m,
            other => panic!("expected a refusal, got {other:?}"),
        };
        assert!(!m.contains('\u{1b}'), "{m}");
    }

    #[test]
    fn a_v0_file_refuses_every_member_v1_added() {
        let with = |member: &str| {
            edit(sample("now").as_bytes(), |v| {
                v["candidates"][0][member] = json!(null)
            })
        };
        for member in ["throughput", "absolute_accuracy"] {
            let err = parse(&with(member)).unwrap_err();
            assert_eq!(
                err,
                VerdictError::Invalid(format!("{member} is not a member of {FORMAT}"))
            );
        }
        let block = serde_json::from_slice::<Value>(VERDICT_1_2).unwrap()["candidates"][0]
            ["throughput"]
            .clone();
        let v0 = edit(sample("now").as_bytes(), |v| {
            v["candidates"][0]["throughput"] = block
        });
        assert!(
            parse(&v0).is_err(),
            "a v0 file's throughput is never read unchecked"
        );
        assert!(parse(sample("now").as_bytes()).is_ok());
    }

    #[test]
    fn a_1_1_verdict_writes_back_as_it_was_read() {
        let v = parse(GOLDEN_1_1).unwrap();
        let written = serde_json::to_value(&v).unwrap();
        assert!(written["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| !holds(c, "throughput")));
        assert_eq!(parse(&serde_json::to_vec(&written).unwrap()).unwrap(), v);
        let v = parse(VERDICT_1_2).unwrap();
        let again = parse(&serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!(again, v);
    }

    fn refused_with(f: impl FnOnce(&mut Value)) -> String {
        match parse(&edit(VERDICT_1_2, f)) {
            Err(VerdictError::Invalid(m)) => m,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_sweep_follows_section_6() {
        let at = |v: &mut Value| v["candidates"][0]["throughput"].take();
        let put = |v: &mut Value, t: Value| v["candidates"][0]["throughput"] = t;
        assert!(refused_with(|v| {
            let mut t = at(v);
            t["sweep"][0]["requests"] = json!(19);
            put(v, t);
        })
        .ends_with("fewer requests than max(20, its concurrency)"));
        assert!(refused_with(|v| {
            let mut t = at(v);
            t["sweep"][4]["requests"] = json!(31);
            put(v, t);
        })
        .ends_with("fewer requests than max(20, its concurrency)"));
        assert!(refused_with(|v| {
            let mut t = at(v);
            t["sweep"][0].as_object_mut().unwrap().remove("requests");
            t["sweep"][0]["error_requests"] = json!(0);
            put(v, t);
        })
        .ends_with("without its requests"));
        assert!(refused_with(|v| {
            let mut t = at(v);
            t["sweep"][3]["error_requests"] = json!(47);
            put(v, t);
        })
        .ends_with("more errors and cuts than requests"));
        assert!(refused_with(|v| {
            let mut t = at(v);
            t["sweep"].as_array_mut().unwrap().swap(1, 2);
            put(v, t);
        })
        .ends_with("does not rise"));
        assert!(refused_with(|v| {
            let mut t = at(v);
            t["max_concurrency_meeting_goal"] = json!(32);
            put(v, t);
        })
        .ends_with("a c* that is not its sweep's"));
        // One error fails a point whatever its p95: a sweep that goes on after it is refused.
        assert!(refused_with(|v| {
            let mut t = at(v);
            t["sweep"][2]["error_requests"] = json!(1);
            put(v, t);
        })
        .ends_with("goes on past its first failing point"));
        assert!(refused_with(|v| {
            let mut t = at(v);
            t["goal_p95_ms"] = Value::Null;
            put(v, t);
        })
        .ends_with("exactly when a sweep ran"));
        assert!(refused_with(|v| {
            v["candidates"][1]["throughput"]["max_concurrency_meeting_goal"] = json!(4);
        })
        .ends_with("exactly when a sweep ran"));
    }

    #[test]
    fn c_star_is_0_when_the_first_point_fails_and_the_last_point_at_the_cap() {
        let first_fails = edit(VERDICT_1_2, |v| {
            let t = &mut v["candidates"][0]["throughput"];
            t["sweep"] = json!([{"concurrency": 1, "p95_ms": 4100.0,
                                 "output_tokens_per_s_total": 30.0, "requests": 20}]);
            t["max_concurrency_meeting_goal"] = json!(0);
        });
        let t = parse(&first_fails).unwrap().candidates[0]
            .throughput
            .clone()
            .unwrap();
        assert_eq!(t.max_concurrency_meeting_goal, Some(0));
        let reading = read_sweep(&t.sweep, 4000.0);
        assert_eq!((reading.max_concurrency, reading.lower_bound), (0, false));
        // Exactly 5% cut passes (1 of 20); no point fails, so the sweep reached its cap.
        let capped = edit(VERDICT_1_2, |v| {
            let t = &mut v["candidates"][0]["throughput"];
            t["sweep"].as_array_mut().unwrap().truncate(4);
            t["sweep"][0]["cut_requests"] = json!(1);
        });
        let t = parse(&capped).unwrap().candidates[0]
            .throughput
            .clone()
            .unwrap();
        let reading = read_sweep(&t.sweep, 4000.0);
        assert_eq!((reading.max_concurrency, reading.lower_bound), (24, true));
    }

    #[test]
    fn a_1_2_verdict_reads_its_bar_and_an_older_one_refuses_it() {
        let barred = edit(VERDICT_1_2, |v| v["run"]["bar"] = json!(0.9));
        let v = parse(&barred).unwrap();
        assert_eq!(v.run.bar, Some(0.9));
        assert_eq!(parse(&serde_json::to_vec(&v).unwrap()).unwrap(), v);
        assert_eq!(parse(VERDICT_1_2).unwrap().run.bar, None);
        let in_1_1 = edit(GOLDEN_1_1, |v| v["run"]["bar"] = json!(0.9));
        assert_eq!(
            parse(&in_1_1).unwrap_err(),
            bad("bar is newer than the file's version")
        );
        let newer = edit(&barred, |v| v["schema_version"] = json!("1.3.0"));
        assert_eq!(
            parse(&newer).unwrap().run.bar,
            Some(0.9),
            "the pinned schema names it"
        );
    }

    #[test]
    fn a_long_typed_bar_reads_as_the_number_it_names() {
        // Every crate reads numbers as the binary does, `cargo test -p cledion-audit` included.
        let text = std::str::from_utf8(VERDICT_1_2).unwrap().replacen(
            "\"margin\": 0.03,",
            "\"margin\": 0.03, \"bar\": 0.013000000000000001,",
            1,
        );
        assert_eq!(
            parse(text.as_bytes()).unwrap().run.bar,
            Some("0.013000000000000001".parse::<f64>().unwrap())
        );
    }

    #[test]
    fn a_point_stopped_by_an_error_counts_its_unsent_calls_apart() {
        // One call sent, then its error stopped the point; 19 left unsent.
        let stop = |v: &mut Value, not_sent: u32| {
            let t = &mut v["candidates"][0]["throughput"];
            t["sweep"] = json!([{"concurrency": 1, "p95_ms": 100.0,
                                 "output_tokens_per_s_total": 0.5, "requests": 1,
                                 "error_requests": 1, "not_sent": not_sent}]);
            t["max_concurrency_meeting_goal"] = json!(0);
        };
        let t = parse(&edit(VERDICT_1_2, |v| stop(v, 19)))
            .unwrap()
            .candidates[0]
            .throughput
            .clone()
            .unwrap();
        assert_eq!(
            (t.sweep[0].requests, t.sweep[0].not_sent),
            (Some(1), Some(19))
        );
        assert_eq!(
            t.sweep[0].failure(4000.0),
            Some(SweepFailure::RequestErrors)
        );
        assert_eq!(read_sweep(&t.sweep, 4000.0).max_concurrency, 0);
        assert!(
            refused_with(|v| stop(v, 18)).ends_with("fewer requests than max(20, its concurrency)")
        );
        // Unsent calls exist only behind a request error: 1 sent, 19 unsent and no error is
        // refused, whether its errors are 0 or absent.
        let unsent_without_an_error = |v: &mut Value, errors: Option<u32>| {
            stop(v, 19);
            let t = &mut v["candidates"][0]["throughput"];
            t["sweep"][0]["p95_ms"] = json!(1.0);
            match errors {
                Some(n) => t["sweep"][0]["error_requests"] = json!(n),
                None => {
                    t["sweep"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("error_requests");
                }
            }
            t["max_concurrency_meeting_goal"] = json!(1);
        };
        for errors in [Some(0), None] {
            assert!(refused_with(|v| unsent_without_an_error(v, errors))
                .ends_with("a sweep point with unsent calls and no request error"));
        }
        assert!(refused_with(|v| {
            let p = &mut v["candidates"][0]["throughput"]["sweep"][0];
            p.as_object_mut().unwrap().remove("requests");
            p["not_sent"] = json!(0);
        })
        .ends_with("without its requests"));
        assert!(refused_with(|v| {
            stop(v, 19);
            v["schema_version"] = json!("1.1.0");
        })
        .ends_with("is newer than the file's version"));
    }

    #[test]
    fn throughput_in_an_older_file_is_refused_and_kept_in_a_newer_one() {
        let in_1_1 = edit(VERDICT_1_2, |v| v["schema_version"] = json!("1.1.0"));
        assert!(parse(&in_1_1).is_err());
        let null_in_1_1 = edit(GOLDEN_1_1, |v| {
            v["candidates"][0]["throughput"] = Value::Null
        });
        assert!(parse(&null_in_1_1).is_err(), "even as null");
        let newer = edit(VERDICT_1_2, |v| {
            v["schema_version"] = json!("1.3.0");
            v["candidates"][0]["throughput"]["new_inner"] = json!(1);
            v["candidates"][0]["throughput"]["sweep"][0]["new_deep"] = json!(2);
        });
        let read = parse(&newer).unwrap();
        assert_eq!(
            read.candidates[0].throughput,
            parse(VERDICT_1_2).unwrap().candidates[0].throughput
        );
    }

    #[test]
    fn now_is_checked_against_the_margin_and_the_cost() {
        let v = parse(sample("now").as_bytes()).unwrap();
        // The worst slice's lower bound, -0.05, is below -0.03.
        assert_eq!(
            now_checks(&v, Some(100.0)),
            vec!["NOW_WORST_SLICE_BELOW_MARGIN"]
        );
        assert!(now_checks(&v, Some(-1.0)).contains(&"NOW_NOT_CHEAPER"));
        let close = parse(sample("close").as_bytes()).unwrap();
        assert!(now_checks(&close, Some(-1.0)).is_empty());
    }
}
