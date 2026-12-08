//! The money model (defaults of 5 Dec): GPUs sized from each
//! process's goals, every cost line with upkeep, a low, expected and high case, and the move,
//! close-call or keep rule, with every assumption it used and where that came from.
//!
//! Net saving a month = today − (GPUs + running + operations + upkeep + fallback). The older
//! formulas in `economics` stay as they are for `report`, which calls them.
//!
//! A candidate that cannot be sized at a process's goal is a result, not an error: c* = 0
//! (`money_goal_not_met`), an estimate asked for a goal tighter than the estimates' reference
//! (`money_not_estimated_at_goal`), or no throughput, measured or estimated
//! (`money_no_throughput`). That process leaves the shared deployment, and the others are sized
//! on their own combined peak.

pub mod defaults;
pub mod sizing;

#[cfg(test)]
mod examples;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::verdict::{read_sweep, SweepFailure, SweepReading, Throughput, VerdictFile};
pub use defaults::{CaseFactors, DefaultsError, DefaultsFile, GpuPrice, MoneyDefaults};
use defaults::{Periodic, PEOPLE_SHARED};
use sizing::{BatchSizing, OnlineSizing, Rate, Traffic};

/// Codes as they leave the money model: lower snake case.
pub mod code {
    pub const INPUT_INVALID: &str = "money_input_invalid";
    pub const UNKNOWN_GPU: &str = "money_unknown_gpu";
    pub const GPU_MISMATCH: &str = "money_gpu_mismatch";
    /// No throughput for the candidate, measured or estimated: measure it.
    pub const NO_THROUGHPUT: &str = "money_no_throughput";
    pub const TOO_LARGE: &str = "money_input_too_large";
    pub const NOT_FINITE: &str = "money_figure_not_finite";
    /// c* = 0: the candidate does not fit one GPU at the process's goal.
    pub const GOAL_NOT_MET: &str = "money_goal_not_met";
    /// Only an estimate, for a goal tighter than its reference: measure it.
    pub const NOT_ESTIMATED_AT_GOAL: &str = "money_not_estimated_at_goal";
    pub const TTFT_ABOVE_GOAL: &str = "ttft_above_goal";
    /// The sweep has no point at the c* the shared deployment is sized on: no cut rate floors the
    /// fallback.
    pub const CUT_RATE_NOT_MEASURED_AT_CAPACITY: &str = "cut_rate_not_measured_at_capacity";
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum MoneyError {
    #[error("the money model's input is invalid: {0}")]
    Invalid(String),
    #[error("the GPU is not one of the money defaults")]
    UnknownGpu,
    #[error("a measured throughput is for another GPU than the deployment's")]
    GpuMismatch,
    #[error("no throughput for {model} on {gpu}, measured or estimated")]
    NoThroughput { model: String, gpu: String },
    #[error("the sizing needs more than 100000 model copies, or a count overflows")]
    TooLarge,
    #[error("a figure of the money model is not finite")]
    NotFinite,
}

impl MoneyError {
    pub fn code(&self) -> &'static str {
        match self {
            MoneyError::Invalid(_) => code::INPUT_INVALID,
            MoneyError::UnknownGpu => code::UNKNOWN_GPU,
            MoneyError::GpuMismatch => code::GPU_MISMATCH,
            MoneyError::NoThroughput { .. } => code::NO_THROUGHPUT,
            MoneyError::TooLarge => code::TOO_LARGE,
            MoneyError::NotFinite => code::NOT_FINITE,
        }
    }
}

/// The estimates' table is for one GPU a copy.
const ESTIMATE_GPUS_PER_COPY: u32 = 1;

/// Where an assumption's value came from.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// The measuring job (the verdict's throughput).
    Measurement,
    /// The company's traces.
    Traces,
    /// The money defaults file; a throughput from it is an estimate.
    Defaults,
    /// Set in the audit's inputs: a goal the company named, its own quote.
    Given,
}

/// Whether a measurement on the company's own cases stands behind a process.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    /// A verdict measured the candidate's quality and speed: move, close call or keep.
    Measured,
    /// The map's estimate, nothing measured: only worth measuring or unlikely to pay, if quality
    /// holds.
    Estimated,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Load {
    PeakRps(f64),
    /// Requests in each minute from `start_minute` (minutes since the Unix epoch), so that
    /// processes sharing a deployment line up minute by minute.
    PerMinute {
        start_minute: i64,
        requests: Vec<u32>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Workload {
    /// Served as requests come, on GPUs that stay on all month.
    Online(Load),
    /// Run `runs_per_month` times, each due within `deadline_hours`, on GPUs started per run.
    Batch {
        runs_per_month: f64,
        deadline_hours: f64,
    },
}

/// Goals the company set; each one left out defaults to today's measured value or the defaults
/// file.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Goals {
    #[serde(default)]
    pub p95_ms: Option<f64>,
    #[serde(default)]
    pub ttft_ms: Option<f64>,
    #[serde(default)]
    pub peak_rps: Option<f64>,
    #[serde(default)]
    pub uptime: Option<f64>,
}

/// One process, as the traces and the verdict describe it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessInput {
    pub process_key: String,
    pub basis: Basis,
    pub today_usd_month: f64,
    pub requests_month: f64,
    /// Median input tokens a request.
    pub input_tokens: f64,
    /// Median output tokens a request.
    pub output_tokens: f64,
    #[serde(default)]
    pub today_p95_ms: Option<f64>,
    #[serde(default)]
    pub today_ttft_ms: Option<f64>,
    pub workload: Workload,
    #[serde(default)]
    pub goals: Goals,
    /// The candidate's measured throughput, from a verdict 1.2.
    #[serde(default)]
    pub throughput: Option<Throughput>,
    /// The company's quote for moving it; the defaults file's when absent.
    #[serde(default)]
    pub one_time_usd: Option<f64>,
}

/// Processes sharing one base model on one pool of GPUs, each as its own adapter.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Deployment {
    pub model: String,
    /// Post-trained for its processes; adds the retraining upkeep.
    #[serde(default)]
    pub tuned: bool,
    /// A GPU of the defaults file; else the measured throughput's GPU, else `default_gpu`.
    #[serde(default)]
    pub gpu: Option<String>,
    pub processes: Vec<ProcessInput>,
}

/// One candidate model for a process, as [`evaluate_candidates`] weighs it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CandidateInput {
    pub model: String,
    #[serde(default)]
    pub tuned: bool,
    #[serde(default)]
    pub gpu: Option<String>,
    #[serde(default)]
    pub throughput: Option<Throughput>,
}

/// The chosen candidate's measured throughput in a verdict 1.2, if any.
pub fn measured_throughput(verdict: &VerdictFile) -> Option<&Throughput> {
    verdict.chosen_candidate()?.throughput.as_ref()
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Move,
    CloseCall,
    Keep,
    /// An estimated process whose expected saving, if quality holds, meets the move bar.
    WorthMeasuring,
    /// An estimated process that does not.
    UnlikelyToPay,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(untagged)]
pub enum AssumptionValue {
    Number(f64),
    Text(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Assumption {
    pub key: String,
    pub label: String,
    pub value: AssumptionValue,
    pub unit: String,
    pub source: Source,
}

/// One process's cost lines, dollars a month.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CostLines {
    pub today: f64,
    pub gpus: f64,
    pub running: f64,
    pub operations: f64,
    pub labelling: f64,
    pub evaluation: f64,
    pub rescoring: f64,
    pub retraining: f64,
    pub new_base_model: f64,
    pub triage: f64,
    pub fallback: f64,
}

impl CostLines {
    pub fn upkeep(&self) -> f64 {
        self.labelling
            + self.evaluation
            + self.rescoring
            + self.retraining
            + self.new_base_model
            + self.triage
    }

    pub fn self_hosted(&self) -> f64 {
        self.gpus + self.running + self.operations + self.upkeep() + self.fallback
    }

    pub fn all(&self) -> [f64; 11] {
        [
            self.today,
            self.gpus,
            self.running,
            self.operations,
            self.labelling,
            self.evaluation,
            self.rescoring,
            self.retraining,
            self.new_base_model,
            self.triage,
            self.fallback,
        ]
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CaseSizing {
    Online(OnlineSizing),
    Batch(BatchSizing),
}

/// Which share set a case's fallback line.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FallbackFrom {
    Defaults,
    /// The replies cut at the token limit at the sweep point the candidate is sized on (the
    /// deployment's c* online, the batch point for batch) fall back to the hosted model.
    CutRate,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub factors: CaseFactors,
    pub sizing: CaseSizing,
    /// The larger of the case's `factors.fallback_share` and the cut rate measured at the
    /// deployment's c* online, or at the batch point for batch; the factor alone when the sweep
    /// has no point at the deployment's c* (`cut_rate_not_measured_at_capacity`).
    pub fallback_share: f64,
    pub fallback_from: FallbackFrom,
    pub lines: CostLines,
    pub self_hosted_usd_month: f64,
    /// Today minus self-hosted; negative when self-hosting costs more.
    pub saving_usd_month: f64,
    /// Requests a month at which the saving is zero, with the GPUs this case sized; `None` when
    /// today's cost is zero, or above the 1e12 requests a month a process may claim.
    pub break_even_requests_month: Option<f64>,
    /// `None` when there is nothing to earn back or no saving to earn it with.
    pub payback_months: Option<f64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Cases {
    pub low: Case,
    pub expected: Case,
    pub high: Case,
}

/// What the model used for speed, and whether it was measured or estimated.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UsedThroughput {
    pub estimated: bool,
    /// The GPUs a copy this process is priced with: the shared online copies', or its own batch
    /// rate's.
    pub gpus_per_copy: u32,
    pub ttft_ms: Option<f64>,
    pub decode_tokens_per_s: Option<f64>,
    /// c* of one copy at the process's speed goal.
    pub max_concurrency: Option<f64>,
    /// No sweep point failed the process's goal: c* is at least this, the GPUs at most.
    pub max_concurrency_lower_bound: bool,
    /// No sweep point failed even the sweep's own goal: the sweep reached its cap.
    pub sweep_reached_cap: bool,
    /// The share of replies cut at the token limit at the sweep point of the deployment's c*, the
    /// c* its copies are sized on: the fallback's floor. `None` when c* is not measured or the
    /// sweep has no point there (`cut_rate_not_measured_at_capacity`): then no cut rate floors it.
    pub cut_rate_at_deployment_max_concurrency: Option<f64>,
    pub batch_tokens_per_s: Option<f64>,
    /// The share of replies cut at the sweep point the batch rate came from (a measured one).
    pub cut_rate_at_batch_point: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessMoney {
    pub process_key: String,
    pub basis: Basis,
    /// What the figures assume and nothing measured: `if quality holds` for an estimated process.
    pub premise: Option<String>,
    pub throughput: UsedThroughput,
    /// W, seconds one request holds a slot (online only; left out when not finite).
    pub hold_seconds: Option<f64>,
    /// This process's own requests in flight at its peak (online only).
    pub in_flight_peak: Option<f64>,
    /// `None` when the candidate is not priced at this goal (`reason_code` says why).
    pub cases: Option<Cases>,
    pub one_time_usd: f64,
    /// `None` when the candidate is not priced: [`evaluate_candidates`] decides the process.
    pub outcome: Option<Outcome>,
    pub reason: String,
    /// `money_goal_not_met`, `money_not_estimated_at_goal` or `money_no_throughput` when the
    /// candidate is not priced.
    pub reason_code: Option<String>,
    /// Codes where the candidate misses a goal the sizing does not cover (`ttft_above_goal`), or
    /// where its cut rate is not measured at the deployment's c*
    /// (`cut_rate_not_measured_at_capacity`).
    pub checks: Vec<String>,
    pub assumptions: Vec<Assumption>,
}

/// A process that left the shared deployment, and why.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LeftOut {
    pub process_key: String,
    pub reason_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DeploymentMoney {
    pub model: String,
    pub tuned: bool,
    /// The GPU's `id` in the defaults file.
    pub gpu: String,
    /// The always-on GPUs' price: the list price less the commitment discount.
    pub always_on_usd_per_gpu_hour: f64,
    /// Batch and upkeep GPU-hours are started per run and pay this, the list price.
    pub list_usd_per_gpu_hour: f64,
    pub commitment_discount: f64,
    pub defaults: DefaultsFile,
    /// Processes not priced on this deployment; the others are sized without them.
    pub left_out: Vec<LeftOut>,
    pub processes: Vec<ProcessMoney>,
}

/// One process across its candidates: the first, in the order given, that is priced.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessChoice {
    pub process_key: String,
    /// The index in `candidates` of the one the process is priced with.
    pub chosen: Option<usize>,
    /// Keep (unlikely to pay when estimated) when no candidate fits; `None` when one is still to
    /// be measured.
    pub outcome: Option<Outcome>,
    pub reason: String,
    pub reason_code: Option<String>,
    pub candidates: Vec<ProcessMoney>,
}

fn bad(what: impl Into<String>) -> MoneyError {
    MoneyError::Invalid(what.into())
}

/// The kit's plausibility caps on what a process may claim.
mod caps {
    pub const PROCESSES: usize = 1_000;
    pub const USD_MONTH: f64 = 1e9;
    pub const REQUESTS_MONTH: f64 = 1e12;
    /// One request in 100 months: a process seen once in the kit's longest window, 365 days, has
    /// 30 ÷ 365 ≈ 0.08.
    pub const MIN_REQUESTS_MONTH: f64 = 0.01;
    pub const TOKENS: f64 = 1e7;
    pub const RPS: f64 = 1e6;
    /// An hour, in milliseconds.
    pub const GOAL_MS: f64 = 3_600_000.0;
    /// The minutes of a 31-day month.
    pub const MINUTES: usize = 44_640;
    pub const DEADLINE_HOURS: f64 = 744.0;
    /// GPUs one model copy may span; the verdict's schema sets no bound, the audit's jobs use one.
    pub const GPUS_PER_COPY: u32 = 64;
}

/// A process key or model name, which refusals quote: one line, no control characters.
fn plain_name(s: &str) -> bool {
    !s.trim().is_empty()
        && s.chars().count() <= defaults::MAX_NAME
        && !s.chars().any(char::is_control)
}

fn check_inputs(dep: &Deployment) -> Result<(), MoneyError> {
    if dep.processes.is_empty() || dep.processes.len() > caps::PROCESSES {
        return Err(bad("a deployment needs 1 to 1000 processes"));
    }
    if !plain_name(&dep.model) || dep.processes.iter().any(|p| !plain_name(&p.process_key)) {
        return Err(bad(
            "a model or process key must be 1 to 200 characters with no control characters",
        ));
    }
    let within = |x: f64, min: f64, max: f64| x.is_finite() && x >= min && x <= max;
    let positive_within = |x: f64, max: f64| x.is_finite() && x > 0.0 && x <= max;
    for p in &dep.processes {
        let at = &p.process_key;
        if !within(p.today_usd_month, 0.0, caps::USD_MONTH)
            || !within(
                p.requests_month,
                caps::MIN_REQUESTS_MONTH,
                caps::REQUESTS_MONTH,
            )
            || !within(p.input_tokens, 0.0, caps::TOKENS)
            || !within(p.output_tokens, 0.0, caps::TOKENS)
        {
            return Err(bad(format!(
                "{at}: today's cost, the requests or the token lengths are out of range"
            )));
        }
        let goals_ms = [
            p.today_p95_ms,
            p.today_ttft_ms,
            p.goals.p95_ms,
            p.goals.ttft_ms,
        ];
        if goals_ms
            .iter()
            .flatten()
            .any(|x| !positive_within(*x, caps::GOAL_MS))
            || p.goals.peak_rps.is_some_and(|x| !within(x, 0.0, caps::RPS))
            || p.goals.uptime.is_some_and(|x| !positive_within(x, 1.0))
            || p.one_time_usd
                .is_some_and(|x| !within(x, 0.0, caps::USD_MONTH))
        {
            return Err(bad(format!(
                "{at}: a goal or the one-time cost is out of range"
            )));
        }
        match &p.workload {
            Workload::Online(Load::PeakRps(r)) if !within(*r, 0.0, caps::RPS) => {
                return Err(bad(format!("{at}: the peak rate is out of range")));
            }
            Workload::Online(Load::PerMinute {
                start_minute,
                requests,
            }) => {
                let last = requests
                    .len()
                    .checked_sub(1)
                    .and_then(|n| i64::try_from(n).ok())
                    .and_then(|n| start_minute.checked_add(n));
                if requests.len() > caps::MINUTES || last.is_none() {
                    return Err(bad(format!(
                        "{at}: the per-minute series must hold 1 to 44640 minutes that end \
                         before the clock's last minute"
                    )));
                }
            }
            Workload::Batch {
                runs_per_month,
                deadline_hours,
            } if !(positive_within(*runs_per_month, caps::MINUTES as f64)
                && positive_within(*deadline_hours, caps::DEADLINE_HOURS)) =>
            {
                return Err(bad(format!(
                    "{at}: the runs or the deadline are out of range"
                )));
            }
            Workload::Batch { .. } if p.output_tokens + p.input_tokens <= 0.0 => {
                return Err(bad(format!(
                    "{at}: a batch process needs its token lengths"
                )));
            }
            _ => {}
        }
        if let Some(t) = &p.throughput {
            crate::verdict::check_throughput(t)
                .map_err(|what| bad(format!("{at}: the throughput {what}")))?;
            let tokens = [t.input_tokens_p50, t.output_tokens_p50];
            if tokens.iter().flatten().any(|n| *n as f64 > caps::TOKENS) {
                return Err(bad(format!(
                    "{at}: the throughput's token lengths are out of range"
                )));
            }
            // 0 is dealt with where the speed is read: refused if the candidate fits, else unpriced.
            let min = defaults::MIN_DECODE_TOKENS_PER_S;
            if t.decode_tokens_per_s_p50
                .is_some_and(|x| x > 0.0 && x < min)
            {
                return Err(bad(format!(
                    "{at}: the throughput's decode speed is above 0 but below {min} tokens a second"
                )));
            }
            let max = defaults::MAX_TTFT_MS;
            if [t.ttft_ms_p50, t.ttft_ms_p95]
                .iter()
                .flatten()
                .any(|x| *x > max)
            {
                return Err(bad(format!(
                    "{at}: the throughput's time to first token is above {max} ms"
                )));
            }
            if !(1..=caps::GPUS_PER_COPY).contains(&t.gpus) {
                return Err(bad(format!(
                    "{at}: the throughput needs 1 to 64 GPUs a copy"
                )));
            }
        }
    }
    Ok(())
}

/// Whether a candidate can be sized at the process's goal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fit {
    Fits,
    GoalNotMet,
    NotEstimatedAtGoal,
    NoThroughput,
}

impl Fit {
    fn code(self) -> Option<&'static str> {
        match self {
            Fit::Fits => None,
            Fit::GoalNotMet => Some(code::GOAL_NOT_MET),
            Fit::NotEstimatedAtGoal => Some(code::NOT_ESTIMATED_AT_GOAL),
            Fit::NoThroughput => Some(code::NO_THROUGHPUT),
        }
    }
}

/// A batch rate with where it came from and the cut rate at its sweep point.
#[derive(Clone, Copy)]
struct BatchSpeed {
    tokens_per_s: f64,
    source: Source,
    cut_rate: Option<f64>,
}

/// Speed figures with their sources, before a case's factor.
struct Speed {
    fit: Fit,
    estimated: bool,
    /// Some figure came from the estimates, or one was asked of them at a goal they do not hold.
    asked_the_estimates: bool,
    gpus_per_copy: u32,
    copy_measured: bool,
    ttft_ms: Option<(f64, Source)>,
    decode: Option<(f64, Source)>,
    hold_seconds: Option<f64>,
    concurrency: Option<(f64, Source)>,
    /// How the measured sweep read against the process's goal.
    reading: Option<SweepReading>,
    /// The concurrency and cut rate of each sweep point up to c*.
    cut_rates: Vec<(u32, f64)>,
    /// Why the sweep's first point fails the goal when c* is 0, and the GPUs it ran on.
    first_failure: Option<(SweepFailure, u32)>,
    sweep_reached_cap: bool,
    batch: Option<BatchSpeed>,
    ttft_p95_measured: Option<f64>,
    goal_p95_ms: Option<(f64, Source)>,
}

impl Speed {
    /// The cut rate that floors the fallback: at the sweep point of `capacity`, the c* the shared
    /// deployment is sized on, online; at the batch point for batch. `None` when the sweep has no
    /// point at that c*.
    fn cut_rate_at(&self, capacity: Option<f64>) -> Option<f64> {
        match (self.reading, self.batch) {
            (Some(r), _) if self.fit == Fit::Fits => capacity.map_or(Some(r.cut_rate), |c| {
                self.cut_rates
                    .iter()
                    .find(|(n, _)| f64::from(*n) == c)
                    .map(|(_, rate)| *rate)
            }),
            (_, Some(b)) => Some(b.cut_rate.unwrap_or(0.0)),
            _ => Some(0.0),
        }
    }

    fn lower_bound(&self) -> bool {
        self.fit == Fit::Fits && self.reading.is_some_and(|r| r.lower_bound)
    }
}

fn goal_p95(p: &ProcessInput) -> Option<(f64, Source)> {
    match (p.goals.p95_ms, p.today_p95_ms) {
        (Some(g), _) => Some((g, Source::Given)),
        (None, Some(t)) => Some((t, Source::Traces)),
        (None, None) => None,
    }
}

/// Batch tokens a second of one copy from the sweep: the best output rate among the points not
/// failed by errors or cut replies (the p95 goal does not apply to batch), scaled by
/// (input + output) ÷ output, since the sweep ran at the process's token lengths.
fn measured_batch(t: &Throughput) -> Option<(f64, f64)> {
    let (input, output) = (t.input_tokens_p50?, t.output_tokens_p50?);
    if output == 0 {
        return None;
    }
    let best = t
        .sweep
        .iter()
        .filter(|s| s.failure(f64::INFINITY).is_none())
        .max_by(|a, b| {
            a.output_tokens_per_s_total
                .total_cmp(&b.output_tokens_per_s_total)
        })?;
    let out = best.output_tokens_per_s_total;
    (out > 0.0).then(|| {
        (
            out * (input as f64 + output as f64) / output as f64,
            best.cut_rate(),
        )
    })
}

/// The speed figures one process needs: W and c* when online, batch throughput when batch. A
/// measured figure wins over the defaults' estimate, figure by figure; online, the estimates hold
/// only from their reference goal, for every figure taken from them.
fn speed(
    p: &ProcessInput,
    model: &str,
    gpu: &GpuPrice,
    d: &MoneyDefaults,
) -> Result<Speed, MoneyError> {
    use Source::{Defaults, Measurement};
    let online = matches!(p.workload, Workload::Online(_));
    let measured = p.throughput.as_ref();
    if let Some(t) = measured {
        if d.gpu(&t.gpu).ok_or(MoneyError::UnknownGpu)?.id != gpu.id {
            return Err(MoneyError::GpuMismatch);
        }
    }
    let estimate = d.estimate(model, &gpu.id);
    let swept = measured.filter(|t| !t.sweep.is_empty());
    let goal = goal_p95(p).or_else(|| {
        swept
            .and_then(Throughput::goal_ms)
            .map(|g| (g, Measurement))
    });
    let mut fit = Fit::Fits;
    let mut reading = None;
    let mut cut_rates = Vec::new();
    let mut first_failure = None;
    let mut sweep_reached_cap = false;
    let concurrency = if !online {
        None
    } else if let Some((t, (g, _))) = swept.zip(goal) {
        let r = read_sweep(&t.sweep, g);
        reading = Some(r);
        cut_rates = t
            .sweep
            .iter()
            .take_while(|point| point.failure(g).is_none())
            .map(|point| (point.concurrency, point.cut_rate()))
            .collect();
        sweep_reached_cap = t
            .goal_ms()
            .is_some_and(|own| read_sweep(&t.sweep, own).lower_bound);
        if r.max_concurrency == 0 {
            fit = Fit::GoalNotMet;
            first_failure = t
                .sweep
                .first()
                .and_then(|point| point.failure(g))
                .map(|f| (f, t.gpus));
            None
        } else {
            Some((f64::from(r.max_concurrency), Measurement))
        }
    } else {
        estimate.map(|e| (f64::from(e.max_concurrency), Defaults))
    };
    let batch = match measured.and_then(measured_batch) {
        _ if online => None,
        Some((tokens_per_s, cut)) => Some(BatchSpeed {
            tokens_per_s,
            source: Measurement,
            cut_rate: Some(cut),
        }),
        None => estimate.map(|e| BatchSpeed {
            tokens_per_s: e.batch_tokens_per_s,
            source: Defaults,
            cut_rate: None,
        }),
    };
    let (ttft_ms, decode) = if online {
        (
            measured
                .and_then(|t| t.ttft_ms_p50)
                .map(|x| (x, Measurement))
                .or_else(|| estimate.map(|e| (e.ttft_ms, Defaults))),
            measured
                .and_then(|t| t.decode_tokens_per_s_p50)
                .map(|x| (x, Measurement))
                .or_else(|| estimate.map(|e| (e.decode_tokens_per_s, Defaults))),
        )
    } else {
        (None, None)
    };
    let from_estimates = |x: &Option<(f64, Source)>| x.is_some_and(|(_, s)| s == Defaults);
    let tighter = goal.is_some_and(|(g, _)| g < d.throughput_estimates.reference.goal_p95_ms);
    if fit == Fit::Fits
        && tighter
        && [&ttft_ms, &decode, &concurrency]
            .into_iter()
            .any(from_estimates)
    {
        fit = Fit::NotEstimatedAtGoal;
    }
    let complete = if online {
        ttft_ms.is_some() && decode.is_some() && concurrency.is_some()
    } else {
        batch.is_some()
    };
    if fit == Fit::Fits && !complete {
        fit = Fit::NoThroughput;
    }
    if fit == Fit::Fits && decode.is_some_and(|(x, _)| x <= 0.0) {
        return Err(bad(format!(
            "{}: the measured decode speed is 0",
            p.process_key
        )));
    }
    let sizing_source = if online {
        concurrency.map(|(_, s)| s)
    } else {
        batch.map(|b| b.source)
    };
    let copy_measured = sizing_source == Some(Measurement);
    let gpus_per_copy = match measured {
        Some(t) if copy_measured => t.gpus,
        _ => ESTIMATE_GPUS_PER_COPY,
    };
    let mut sources = [ttft_ms, decode, concurrency]
        .into_iter()
        .flatten()
        .map(|(_, s)| s)
        .chain(batch.map(|b| b.source));
    let estimated = sources.any(|s| s == Defaults);
    Ok(Speed {
        fit,
        estimated,
        asked_the_estimates: estimated || fit == Fit::NotEstimatedAtGoal,
        gpus_per_copy,
        copy_measured,
        hold_seconds: ttft_ms
            .zip(decode.filter(|(r, _)| *r > 0.0))
            .map(|((t, _), (r, _))| sizing::hold_seconds(t, p.output_tokens, r)),
        ttft_ms,
        decode,
        concurrency,
        reading,
        cut_rates,
        sweep_reached_cap,
        batch,
        ttft_p95_measured: measured.and_then(|t| t.ttft_ms_p95),
        goal_p95_ms: goal,
        first_failure,
    })
}

/// The peak a process is sized on, worked out once: its goal, else its load.
struct Peak<'a> {
    rate: Rate<'a>,
    rps: f64,
    label: &'static str,
    source: Source,
}

fn peak(p: &ProcessInput) -> Option<Peak<'_>> {
    let Workload::Online(load) = &p.workload else {
        return None;
    };
    Some(match (p.goals.peak_rps, load) {
        (Some(r), _) => Peak {
            rate: Rate::Peak(r),
            rps: r,
            label: "Peak requests a second (goal)",
            source: Source::Given,
        },
        (None, Load::PeakRps(r)) => Peak {
            rate: Rate::Peak(*r),
            rps: *r,
            label: "Peak requests a second",
            source: Source::Traces,
        },
        (
            None,
            Load::PerMinute {
                start_minute,
                requests,
            },
        ) => Peak {
            rate: Rate::PerMinute {
                start_minute: *start_minute,
                requests,
            },
            rps: requests.iter().max().map_or(0.0, |m| f64::from(*m) / 60.0),
            label: "Peak requests a second (busiest minute; sized minute by minute)",
            source: Source::Traces,
        },
    })
}

/// What every process on the deployment shares, worked out once.
struct Facts<'a> {
    d: &'a MoneyDefaults,
    gpu: &'a GpuPrice,
    model: &'a str,
    tuned: bool,
    /// `check` holds it at 0 or above, so taking its magnitude only reads -0.0 as 0.
    commitment_discount: f64,
    always_on_price: f64,
    /// The GPUs a copy of the priced online processes, which share one pool of copies.
    gpus_per_copy: u32,
    copy_source: Source,
    /// The highest uptime goal of the priced online processes, with its source.
    uptime: Option<(f64, Source)>,
    spare: bool,
    /// The processes priced on the deployment.
    sharing: usize,
    /// The defaults file read, marked when its settings were changed since.
    file: DefaultsFile,
}

fn own_uptime(p: &ProcessInput, d: &MoneyDefaults) -> (f64, Source) {
    match p.goals.uptime {
        Some(u) => (u, Source::Given),
        None => (d.uptime_goal, Source::Defaults),
    }
}

impl<'a> Facts<'a> {
    fn new(
        dep: &'a Deployment,
        d: &'a MoneyDefaults,
        gpu: &'a GpuPrice,
        speeds: &[Speed],
    ) -> Result<Self, MoneyError> {
        let priced = || {
            dep.processes
                .iter()
                .zip(speeds)
                .filter(|(_, s)| s.fit == Fit::Fits)
        };
        let online = || priced().filter(|(p, _)| matches!(p.workload, Workload::Online(_)));
        let mut layouts = online().map(|(_, s)| s.gpus_per_copy);
        let gpus_per_copy = layouts.next().unwrap_or(ESTIMATE_GPUS_PER_COPY);
        if layouts.any(|g| g != gpus_per_copy) {
            return Err(bad(
                "the online processes' c* figures were measured or estimated on different GPUs a \
                 copy, which one pool of copies cannot combine",
            ));
        }
        let copy_source = if online().any(|(_, s)| s.copy_measured) {
            Source::Measurement
        } else {
            Source::Defaults
        };
        let uptime = online().map(|(p, _)| own_uptime(p, d)).reduce(|a, b| {
            if b.0 > a.0 || (b.0 == a.0 && b.1 == Source::Given) {
                b
            } else {
                a
            }
        });
        let commitment_discount = d.commitment_discount.abs();
        Ok(Facts {
            d,
            gpu,
            model: &dep.model,
            tuned: dep.tuned,
            commitment_discount,
            always_on_price: gpu.usd_per_gpu_hour * (1.0 - commitment_discount),
            gpus_per_copy,
            copy_source,
            uptime,
            spare: uptime.is_some_and(|(u, _)| u >= d.spare_gpu_from_uptime),
            sharing: priced().count(),
            file: d.file(),
        })
    }

    /// The GPUs a copy a process is priced with, and their source: a batch process's own rate's,
    /// else the shared online copies'.
    fn copy_layout(&self, p: &ProcessInput, s: &Speed) -> (u32, Source) {
        match p.workload {
            Workload::Batch { .. } if s.fit == Fit::Fits => {
                let source = if s.copy_measured {
                    Source::Measurement
                } else {
                    Source::Defaults
                };
                (s.gpus_per_copy, source)
            }
            _ => (self.gpus_per_copy, self.copy_source),
        }
    }
}

/// The always-on GPUs the priced online processes share, in each case.
struct OnlineCases {
    cases: [OnlineSizing; 3],
    requests_month: f64,
    /// The c* one copy is sized on, before a case's factor: the lowest of the priced processes'.
    c_star: f64,
}

fn size_online(
    dep: &Deployment,
    speeds: &[Speed],
    peaks: &[Option<Peak<'_>>],
    facts: &Facts<'_>,
) -> Result<Option<OnlineCases>, MoneyError> {
    let d = facts.d;
    let mut traffic = Vec::new();
    let mut c_star = f64::INFINITY;
    // The GPUs are an upper bound when the c* they are sized on is only a lower bound.
    let mut upper_bound = false;
    let mut requests_month = 0.0;
    for ((p, s), peak) in dep.processes.iter().zip(speeds).zip(peaks) {
        let (Some(peak), Some(w), Some((c, _)), Fit::Fits) =
            (peak, s.hold_seconds, s.concurrency, s.fit)
        else {
            continue;
        };
        if !w.is_finite() {
            return Err(MoneyError::NotFinite);
        }
        if c < c_star {
            (c_star, upper_bound) = (c, s.lower_bound());
        } else if c == c_star {
            upper_bound &= s.lower_bound();
        }
        requests_month += p.requests_month;
        traffic.push(Traffic {
            hold_seconds: w,
            rate: peak.rate,
        });
    }
    if traffic.is_empty() {
        return Ok(None);
    }
    let in_flight = sizing::in_flight_peak(&traffic).ok_or(MoneyError::TooLarge)?;
    let size = |f: &CaseFactors| {
        sizing::online(
            in_flight,
            c_star * f.throughput,
            d.headroom,
            facts.spare,
            facts.gpus_per_copy,
            d.hours_a_month,
            upper_bound,
        )
        .ok_or(MoneyError::TooLarge)
    };
    let r = &d.ranges;
    Ok(Some(OnlineCases {
        cases: [size(&r.low)?, size(&r.expected)?, size(&r.high)?],
        requests_month,
        c_star,
    }))
}

/// One process's share of an upkeep item a month, before the case's factor: the people-hours of
/// [`PEOPLE_SHARED`]'s items are split among the processes priced on the deployment, never
/// among none.
fn upkeep_share(name: &str, item: &Periodic, list: f64, sharing: usize) -> f64 {
    if PEOPLE_SHARED.contains(&name) {
        item.gpu_usd_month(list) + item.people_usd_month() / sharing.max(1) as f64
    } else {
        item.usd_month(list)
    }
}

/// One case's lines. The always-on GPUs take the commitment discount; batch GPU-hours, upkeep
/// and operations are started per run or are people, and pay the list price.
fn case(
    p: &ProcessInput,
    cut_rate: f64,
    f: &CaseFactors,
    sizing: CaseSizing,
    gpu_line: f64,
    one_time: f64,
    facts: &Facts<'_>,
) -> Result<Case, MoneyError> {
    let d = facts.d;
    let list = facts.gpu.usd_per_gpu_hour;
    let u = &d.upkeep;
    let upkeep =
        |name: &str, item: &Periodic| upkeep_share(name, item, list, facts.sharing) * f.upkeep;
    let (fallback_share, fallback_from) = if cut_rate > f.fallback_share {
        (cut_rate, FallbackFrom::CutRate)
    } else {
        (f.fallback_share, FallbackFrom::Defaults)
    };
    let lines = CostLines {
        today: p.today_usd_month,
        gpus: gpu_line,
        running: gpu_line * d.running_share,
        operations: d.operations.usd_month(list) / facts.sharing.max(1) as f64,
        labelling: if facts.tuned {
            upkeep("labelling_post_trained", &u.labelling_post_trained)
        } else {
            upkeep("labelling", &u.labelling)
        },
        evaluation: upkeep("evaluation", &u.evaluation),
        rescoring: upkeep("rescoring", &u.rescoring),
        retraining: if facts.tuned {
            upkeep("retraining", &u.retraining)
        } else {
            0.0
        },
        new_base_model: upkeep("new_base_model", &u.new_base_model),
        triage: upkeep("triage", &u.triage),
        fallback: p.today_usd_month * fallback_share,
    };
    let hosted = lines.self_hosted();
    let saving = p.today_usd_month - hosted;
    // Today's cost and the fallback scale with volume; the rest is held at this sizing:
    // saving(v) = v × cost a request × (1 − fallback share) − (hosted − fallback).
    let per_request = p.today_usd_month / p.requests_month;
    let break_even = (per_request > 0.0)
        .then(|| (hosted - lines.fallback) / (per_request * (1.0 - fallback_share)));
    let payback = (one_time > 0.0 && saving > 0.0).then(|| one_time / saving);
    let figures = lines.all().into_iter().chain([hosted, saving]);
    if !figures.chain(break_even).chain(payback).all(f64::is_finite) {
        return Err(MoneyError::NotFinite);
    }
    let break_even = break_even.filter(|n| *n <= caps::REQUESTS_MONTH);
    Ok(Case {
        factors: *f,
        sizing,
        fallback_share,
        fallback_from,
        lines,
        self_hosted_usd_month: hosted,
        saving_usd_month: saving,
        break_even_requests_month: break_even,
        payback_months: payback,
    })
}

fn cases(
    p: &ProcessInput,
    s: &Speed,
    cut_rate: f64,
    online: Option<&OnlineCases>,
    one_time: f64,
    facts: &Facts<'_>,
) -> Result<Cases, MoneyError> {
    let d = facts.d;
    let at = |i: usize, f: &CaseFactors| -> Result<Case, MoneyError> {
        let (sizing, gpu_line) = match (&p.workload, online, s.batch) {
            (Workload::Online(_), Some(o), _) => {
                let sized = o.cases[i];
                let share = p.requests_month / o.requests_month;
                let line = sized.gpu_hours_month * facts.always_on_price * share;
                (CaseSizing::Online(sized), line)
            }
            (
                Workload::Batch {
                    runs_per_month,
                    deadline_hours,
                },
                _,
                Some(b),
            ) => {
                let tokens_per_s = b.tokens_per_s * f.throughput;
                if !tokens_per_s.is_finite() {
                    return Err(MoneyError::NotFinite);
                }
                let sized = sizing::batch(
                    p.requests_month * (p.input_tokens + p.output_tokens),
                    *runs_per_month,
                    *deadline_hours,
                    tokens_per_s,
                    d.headroom,
                    facts.copy_layout(p, s).0,
                )
                .ok_or(MoneyError::TooLarge)?;
                let line = sized.gpu_hours_month * facts.gpu.usd_per_gpu_hour;
                (CaseSizing::Batch(sized), line)
            }
            _ => {
                return Err(MoneyError::NoThroughput {
                    model: facts.model.to_owned(),
                    gpu: facts.gpu.id.clone(),
                })
            }
        };
        case(p, cut_rate, f, sizing, gpu_line, one_time, facts)
    };
    let r = &d.ranges;
    Ok(Cases {
        low: at(0, &r.low)?,
        expected: at(1, &r.expected)?,
        high: at(2, &r.high)?,
    })
}

/// The share as a percentage with one decimal: 0.999 is 99.9.
fn percent(share: f64) -> f64 {
    (share * 1000.0).round() / 10.0
}

/// The move bar: the larger of `move_min_usd_month` and its share of today's cost.
fn move_bar(today_usd_month: f64, rule: &defaults::OutcomeRule) -> f64 {
    rule.move_min_usd_month
        .max(rule.move_min_share_of_today * today_usd_month)
}

/// How a rule prints the saving and the bar: with cents when whole dollars would print two
/// different figures as one, so a reason never reads "saves $500, below the $500".
fn near_bar(saving: f64, bar: f64) -> fn(f64) -> String {
    if saving != bar && usd(saving) == usd(bar) {
        usd_cents
    } else {
        usd
    }
}

/// The outcome rule, with its reason in words.
pub fn outcome(
    today_usd_month: f64,
    low_saving: f64,
    expected_saving: f64,
    rule: &defaults::OutcomeRule,
) -> (Outcome, String) {
    let bar = move_bar(today_usd_month, rule);
    let near = near_bar(expected_saving, bar);
    let bar_words = format!(
        "{} (the larger of {} and {}% of today's cost)",
        near(bar),
        usd(rule.move_min_usd_month),
        percent(rule.move_min_share_of_today)
    );
    if expected_saving <= 0.0 {
        let words = if expected_saving == 0.0 {
            "The expected case saves nothing a month.".to_owned()
        } else {
            format!(
                "The expected case costs {} a month more than today.",
                usd(-expected_saving)
            )
        };
        return (Outcome::Keep, words);
    }
    if low_saving > 0.0 && expected_saving >= bar {
        return (
            Outcome::Move,
            format!(
                "Even the low case saves {} a month, and the expected saving of {} a month is at \
                 least {bar_words}.",
                usd(low_saving),
                near(expected_saving)
            ),
        );
    }
    let mut words = format!("The expected case saves {} a month", near(expected_saving));
    if expected_saving < bar {
        words.push_str(&format!(", below the {bar_words} a move needs"));
    }
    if low_saving <= 0.0 {
        words.push_str(&format!(
            ", and the low case does not save: it costs {} a month more than today",
            usd(-low_saving)
        ));
    }
    words.push('.');
    (Outcome::CloseCall, words)
}

/// The rule for an estimated process: worth measuring when the expected saving, if
/// quality holds, meets the move bar; never move, close call or keep.
pub fn estimated_outcome(
    today_usd_month: f64,
    expected_saving: f64,
    rule: &defaults::OutcomeRule,
) -> (Outcome, String) {
    let bar = move_bar(today_usd_month, rule);
    let near = near_bar(expected_saving, bar);
    let saving = if expected_saving < 0.0 {
        format!(
            "the expected case costs {} a month more than today",
            near(-expected_saving)
        )
    } else {
        format!("the expected case saves {} a month", near(expected_saving))
    };
    if expected_saving >= bar && expected_saving > 0.0 {
        (
            Outcome::WorthMeasuring,
            format!(
                "If quality holds, {saving}, at least the {} saving the bar needs: \
                 worth measuring.",
                near(bar)
            ),
        )
    } else if expected_saving < bar {
        (
            Outcome::UnlikelyToPay,
            format!(
                "If quality holds, {saving}, below the {} saving the bar needs: \
                 unlikely to pay.",
                near(bar)
            ),
        )
    } else {
        // A saving of $0 against a bar of $0: not below it, and nothing to earn.
        (
            Outcome::UnlikelyToPay,
            format!("If quality holds, {saving}: unlikely to pay."),
        )
    }
}

/// Dollars, whole, with thousands separators: `$1,729`.
pub fn usd(x: f64) -> String {
    let n = crate::report::thousands(x.round() as i64);
    match n.strip_prefix('-') {
        Some(digits) => format!("-${digits}"),
        None => format!("${n}"),
    }
}

/// Dollars and cents, with thousands separators: `$1,729.05`.
fn usd_cents(x: f64) -> String {
    let cents = (x * 100.0).round() as i64;
    let sign = if cents < 0 { "-" } else { "" };
    let abs = cents.unsigned_abs();
    format!(
        "{sign}${}.{:02}",
        crate::report::thousands((abs / 100) as i64),
        abs % 100
    )
}

/// Why a candidate is not priced, in words.
fn not_priced_reason(s: &Speed, d: &MoneyDefaults) -> String {
    let goal = s.goal_p95_ms.map_or(0.0, |(g, _)| g);
    match s.fit {
        Fit::GoalNotMet => {
            let copy = match s.first_failure.map_or(1, |(_, gpus)| gpus) {
                1 => "one GPU".to_owned(),
                n => format!("one copy on {n} GPUs"),
            };
            let why = match s.first_failure.map(|(f, _)| f) {
                Some(SweepFailure::RequestErrors) => {
                    "requests errored at the first point of the sweep".to_owned()
                }
                Some(SweepFailure::CutRateOverLimit) => format!(
                    "the first point of the sweep cut more than 1 request in {} at the token limit",
                    crate::verdict::CUT_LIMIT_ONE_IN
                ),
                _ => format!("the first point of the sweep already fails a p95 of {goal:.0} ms"),
            };
            format!("Does not fit {copy} at this goal: {why}.")
        }
        Fit::NoThroughput => {
            "No throughput for this model on this GPU, measured or estimated: measure it."
                .to_owned()
        }
        Fit::NotEstimatedAtGoal | Fit::Fits => format!(
            "Not estimated at this goal: a p95 of {goal:.0} ms is tighter than the {:.0} ms the \
             estimates hold for; measure it.",
            d.throughput_estimates.reference.goal_p95_ms
        ),
    }
}

fn process_money(
    p: &ProcessInput,
    s: &Speed,
    peak: Option<&Peak<'_>>,
    online: Option<&OnlineCases>,
    facts: &Facts<'_>,
) -> Result<ProcessMoney, MoneyError> {
    let d = facts.d;
    let one_time = p.one_time_usd.unwrap_or_else(|| d.one_time.usd());
    let capacity = online.map(|o| o.c_star);
    let cut_rate = s.cut_rate_at(capacity);
    let priced = if s.fit == Fit::Fits {
        Some(cases(
            p,
            s,
            cut_rate.unwrap_or(0.0),
            online,
            one_time,
            facts,
        )?)
    } else {
        None
    };
    let (outcome, reason) = match (&priced, p.basis) {
        (Some(c), Basis::Measured) => {
            let (o, words) = outcome(
                p.today_usd_month,
                c.low.saving_usd_month,
                c.expected.saving_usd_month,
                &d.outcome,
            );
            (Some(o), words)
        }
        (Some(c), Basis::Estimated) => {
            let (o, words) =
                estimated_outcome(p.today_usd_month, c.expected.saving_usd_month, &d.outcome);
            (Some(o), words)
        }
        (None, _) => (None, not_priced_reason(s, d)),
    };
    let ttft_goal = p.goals.ttft_ms.or(p.today_ttft_ms);
    let mut checks = Vec::new();
    if let (Some(goal), Some(measured)) = (ttft_goal, s.ttft_p95_measured) {
        if measured > goal {
            checks.push(code::TTFT_ABOVE_GOAL.to_owned());
        }
    }
    let fits = s.fit == Fit::Fits;
    if fits && cut_rate.is_none() {
        checks.push(code::CUT_RATE_NOT_MEASURED_AT_CAPACITY.to_owned());
    }
    let floor = capacity
        .zip(cut_rate)
        .filter(|_| fits && s.reading.is_some());
    let hold_seconds = s.hold_seconds.filter(|w| w.is_finite());
    Ok(ProcessMoney {
        process_key: p.process_key.clone(),
        basis: p.basis,
        premise: (p.basis == Basis::Estimated).then(|| "if quality holds".to_owned()),
        throughput: UsedThroughput {
            estimated: s.estimated,
            gpus_per_copy: facts.copy_layout(p, s).0,
            ttft_ms: s.ttft_ms.map(|x| x.0),
            decode_tokens_per_s: s.decode.map(|x| x.0),
            max_concurrency: s.concurrency.map(|x| x.0),
            max_concurrency_lower_bound: s.lower_bound(),
            sweep_reached_cap: s.sweep_reached_cap,
            cut_rate_at_deployment_max_concurrency: floor.map(|(_, rate)| rate),
            batch_tokens_per_s: s.batch.map(|b| b.tokens_per_s),
            cut_rate_at_batch_point: s.batch.and_then(|b| b.cut_rate),
        },
        hold_seconds,
        in_flight_peak: hold_seconds
            .zip(peak)
            .map(|(w, pk)| pk.rps * w)
            .filter(|n| n.is_finite()),
        assumptions: assumptions(p, s, peak, facts, one_time, floor),
        cases: priced,
        one_time_usd: one_time,
        outcome,
        reason,
        reason_code: s.fit.code().map(str::to_owned),
        checks,
    })
}

fn deployment_gpu<'a>(dep: &Deployment, d: &'a MoneyDefaults) -> Result<&'a GpuPrice, MoneyError> {
    let named = dep
        .gpu
        .as_deref()
        .or_else(|| {
            dep.processes
                .iter()
                .find_map(|p| p.throughput.as_ref().map(|t| t.gpu.as_str()))
        })
        .unwrap_or(&d.default_gpu);
    d.gpu(named).ok_or(MoneyError::UnknownGpu)
}

/// Costs one deployment and each process on it, in the three cases. A process whose candidate
/// is not priced at its goal is left out, and the rest are sized without it. The defaults are
/// held to the file's bounds, changed in memory or not.
pub fn evaluate(dep: &Deployment, d: &MoneyDefaults) -> Result<DeploymentMoney, MoneyError> {
    check_inputs(dep)?;
    defaults::check(d).map_err(|e| match e {
        DefaultsError::Invalid(what) => bad(format!("an edited default is out of bounds: {what}")),
        other => bad(other.to_string()),
    })?;
    let gpu = deployment_gpu(dep, d)?;
    let speeds = dep
        .processes
        .iter()
        .map(|p| speed(p, &dep.model, gpu, d))
        .collect::<Result<Vec<_>, _>>()?;
    price(dep, d, gpu, &speeds)
}

/// Sizes and prices a deployment from its processes' speeds.
fn price(
    dep: &Deployment,
    d: &MoneyDefaults,
    gpu: &GpuPrice,
    speeds: &[Speed],
) -> Result<DeploymentMoney, MoneyError> {
    let peaks: Vec<Option<Peak<'_>>> = dep.processes.iter().map(peak).collect();
    let facts = Facts::new(dep, d, gpu, speeds)?;
    let online = size_online(dep, speeds, &peaks, &facts)?;
    let mut processes = Vec::new();
    for ((p, s), pk) in dep.processes.iter().zip(speeds).zip(&peaks) {
        processes.push(process_money(p, s, pk.as_ref(), online.as_ref(), &facts)?);
    }
    let left_out = processes
        .iter()
        .filter_map(|m| {
            m.reason_code.clone().map(|reason_code| LeftOut {
                process_key: m.process_key.clone(),
                reason_code,
            })
        })
        .collect();
    Ok(DeploymentMoney {
        model: dep.model.clone(),
        tuned: dep.tuned,
        gpu: gpu.id.clone(),
        always_on_usd_per_gpu_hour: facts.always_on_price,
        list_usd_per_gpu_hour: gpu.usd_per_gpu_hour,
        commitment_discount: facts.commitment_discount,
        defaults: facts.file.clone(),
        left_out,
        processes,
    })
}

/// One process alone on its own GPUs.
pub fn evaluate_process(
    process: ProcessInput,
    model: &str,
    tuned: bool,
    gpu: Option<&str>,
    d: &MoneyDefaults,
) -> Result<ProcessMoney, MoneyError> {
    let dep = Deployment {
        model: model.to_owned(),
        tuned,
        gpu: gpu.map(str::to_owned),
        processes: vec![process],
    };
    evaluate(&dep, d)?
        .processes
        .pop()
        .ok_or_else(|| bad("a deployment needs at least one process"))
}

/// One process across its candidates, each alone on its own GPUs: it is priced with the first,
/// in the order given, that is priced. A candidate that is not keeps its reason and the list goes
/// on, as the rules have it for c* = 0. Keep when no candidate passed its sweep, unlikely
/// to pay when estimated; no outcome while one is still to be measured.
pub fn evaluate_candidates(
    process: &ProcessInput,
    candidates: &[CandidateInput],
    d: &MoneyDefaults,
) -> Result<ProcessChoice, MoneyError> {
    if candidates.is_empty() {
        return Err(bad("a process needs at least one candidate"));
    }
    let mut each = Vec::with_capacity(candidates.len());
    for c in candidates {
        let mut p = process.clone();
        p.throughput = c.throughput.clone();
        each.push(evaluate_process(p, &c.model, c.tuned, c.gpu.as_deref(), d)?);
    }
    let chosen = each.iter().position(|m| m.cases.is_some());
    let to_measure = each
        .iter()
        .filter_map(|m| m.reason_code.as_deref())
        .find(|c| *c != code::GOAL_NOT_MET);
    let (outcome, reason, reason_code) = match (chosen.and_then(|i| each.get(i)), to_measure) {
        (Some(m), _) => (m.outcome, m.reason.clone(), None),
        (None, None) => (
            Some(match process.basis {
                Basis::Measured => Outcome::Keep,
                Basis::Estimated => Outcome::UnlikelyToPay,
            }),
            "No candidate passed its measured sweep at this process's goal.".to_owned(),
            Some(code::GOAL_NOT_MET),
        ),
        (None, Some(code::NO_THROUGHPUT)) => (
            None,
            "No candidate is priced at this process's goal, and one has no throughput, measured \
             or estimated: measure it."
                .to_owned(),
            Some(code::NO_THROUGHPUT),
        ),
        (None, Some(_)) => (
            None,
            "No candidate is priced at this process's goal, and one is not estimated at it: \
             measure it."
                .to_owned(),
            Some(code::NOT_ESTIMATED_AT_GOAL),
        ),
    };
    Ok(ProcessChoice {
        process_key: process.process_key.clone(),
        chosen,
        outcome,
        reason,
        reason_code: reason_code.map(str::to_owned),
        candidates: each,
    })
}

fn num(key: &str, label: impl Into<String>, value: f64, unit: &str, source: Source) -> Assumption {
    Assumption {
        key: key.to_owned(),
        label: label.into(),
        value: AssumptionValue::Number(value),
        unit: unit.to_owned(),
        source,
    }
}

fn text(key: &str, label: &str, value: String, source: Source) -> Assumption {
    Assumption {
        key: key.to_owned(),
        label: label.to_owned(),
        value: AssumptionValue::Text(value),
        unit: String::new(),
        source,
    }
}

fn speed_label(label: &str, source: Source) -> String {
    if source == Source::Defaults {
        format!("{label} (estimated)")
    } else {
        format!("{label} (measured)")
    }
}

fn assumptions(
    p: &ProcessInput,
    s: &Speed,
    peak: Option<&Peak<'_>>,
    facts: &Facts<'_>,
    one_time: f64,
    floor: Option<(f64, f64)>,
) -> Vec<Assumption> {
    use Source::{Defaults, Given, Measurement, Traces};
    let (d, gpu) = (facts.d, facts.gpu);
    let list = gpu.usd_per_gpu_hour;
    let mut a = vec![
        num(
            "today_usd_month",
            "Today's cost",
            p.today_usd_month,
            "USD a month",
            Traces,
        ),
        num(
            "requests_month",
            "Requests",
            p.requests_month,
            "a month",
            Traces,
        ),
        num(
            "input_tokens",
            "Input tokens a request (median)",
            p.input_tokens,
            "tokens",
            Traces,
        ),
        num(
            "output_tokens",
            "Output tokens a request (median)",
            p.output_tokens,
            "tokens",
            Traces,
        ),
    ];
    match &p.workload {
        Workload::Online(_) => {
            if let Some(pk) = peak {
                a.push(num(
                    "peak_rps",
                    pk.label,
                    pk.rps,
                    "requests a second",
                    pk.source,
                ));
            }
            if let Some((goal, source)) = s.goal_p95_ms {
                let label = if source == Measurement {
                    "Speed goal, p95 end to end (the measuring job's)"
                } else {
                    "Speed goal, p95 end to end"
                };
                a.push(num("goal_p95_ms", label, goal, "ms", source));
            }
            if let Some(g) = p.goals.ttft_ms {
                a.push(num(
                    "goal_ttft_ms",
                    "Time to first token goal",
                    g,
                    "ms",
                    Given,
                ));
            } else if let Some(t) = p.today_ttft_ms {
                a.push(num(
                    "goal_ttft_ms",
                    "Time to first token goal (today's)",
                    t,
                    "ms",
                    Traces,
                ));
            }
            let own = own_uptime(p, d);
            let (uptime, source) = facts.uptime.unwrap_or(own);
            let label = if source == Given && p.goals.uptime != Some(uptime) {
                "Uptime goal (set for another process on this deployment)"
            } else {
                "Uptime goal"
            };
            a.push(num(
                "uptime_goal",
                label,
                uptime,
                "share of the month",
                source,
            ));
            if uptime < d.spare_gpu_from_uptime {
                a.push(text(
                    "outages",
                    "Outages",
                    format!(
                        "Below {}% uptime there is no spare GPU: while the GPU is down, traffic \
                         falls back to the hosted model, and the fallback line pays for it.",
                        percent(d.spare_gpu_from_uptime)
                    ),
                    Defaults,
                ));
            }
        }
        Workload::Batch {
            runs_per_month,
            deadline_hours,
        } => {
            a.push(num(
                "runs_per_month",
                "Batch runs",
                *runs_per_month,
                "a month",
                Given,
            ));
            a.push(num(
                "deadline_hours",
                "Batch deadline",
                *deadline_hours,
                "hours",
                Given,
            ));
        }
    }
    a.push(text("model", "Model", facts.model.to_owned(), Given));
    a.push(text("region", "Region", gpu.region.clone(), Defaults));
    a.push(text(
        "gpu",
        "GPU",
        format!("{} ({})", gpu.name, gpu.instance),
        Defaults,
    ));
    let verified = if gpu.verified { "" } else { " (not verified)" };
    a.push(num(
        "usd_per_gpu_hour",
        format!(
            "GPU price, on-demand list, checked {}{verified}",
            gpu.checked_on
        ),
        list,
        "USD a GPU-hour",
        Defaults,
    ));
    a.push(num(
        "commitment_discount",
        "Commitment discount off the always-on GPUs' price (a Savings Plan; 0 is on-demand; \
         never on batch or upkeep GPU-hours)",
        facts.commitment_discount,
        "share of the price",
        Defaults,
    ));
    let (gpus_per_copy, copy_source) = facts.copy_layout(p, s);
    a.push(num(
        "gpus_per_copy",
        "GPUs a model copy",
        f64::from(gpus_per_copy),
        "GPUs",
        copy_source,
    ));
    for (key, label, unit, v) in [
        ("ttft_ms", "Time to first token (median)", "ms", s.ttft_ms),
        (
            "decode_tokens_per_s",
            "Decode speed a request",
            "tokens a second",
            s.decode,
        ),
        (
            "max_concurrency",
            "c*, requests in flight one copy holds within the goal",
            "requests",
            s.concurrency,
        ),
        (
            "batch_tokens_per_s",
            "Batch throughput of one copy",
            "tokens a second",
            s.batch.map(|b| (b.tokens_per_s, b.source)),
        ),
    ] {
        if let Some((value, source)) = v {
            let label = match s.reading {
                Some(r) if key == "max_concurrency" && s.lower_bound() => {
                    let why = if s.sweep_reached_cap {
                        "the sweep reached its cap"
                    } else {
                        "no point of the sweep failed this goal"
                    };
                    format!(
                        "{label} (measured; at least {} in flight: {why})",
                        r.max_concurrency
                    )
                }
                _ => speed_label(label, source),
            };
            a.push(num(key, label, value, unit, source));
        }
    }
    if let Some(r) = s.reading.filter(|_| s.fit == Fit::Fits) {
        a.push(num(
            "cut_rate_at_max_concurrency",
            "Replies cut at the token limit at this process's own c*",
            r.cut_rate,
            "share of requests",
            Measurement,
        ));
    }
    if let Some((capacity, rate)) = floor {
        a.push(num(
            "cut_rate_at_deployment_max_concurrency",
            format!(
                "Replies cut at the token limit at the deployment's c* of {capacity:.0}, the \
                 requests in flight a copy is sized on (the fallback share is at least this)"
            ),
            rate,
            "share of requests",
            Measurement,
        ));
    }
    if let Some(cut) = s.batch.and_then(|b| b.cut_rate) {
        a.push(num(
            "cut_rate_at_batch_point",
            "Replies cut at the token limit at the batch rate's sweep point (the fallback share \
             is at least this)",
            cut,
            "share of requests",
            Measurement,
        ));
    }
    if s.asked_the_estimates {
        let reference = &d.throughput_estimates.reference;
        let goal_label = match p.workload {
            Workload::Online(_) => {
                "Speed goal the estimates hold for, p95 end to end (a tighter goal is not \
                 estimated)"
            }
            Workload::Batch { .. } => {
                "Speed goal the estimates hold for, p95 end to end (online work only: batch work \
                 is sized on its run deadline)"
            }
        };
        a.extend([
            num(
                "estimate_reference_goal_p95_ms",
                goal_label,
                reference.goal_p95_ms,
                "ms",
                Defaults,
            ),
            num(
                "estimate_reference_input_tokens",
                "Input tokens a request the estimates assume",
                reference.input_tokens as f64,
                "tokens",
                Defaults,
            ),
            num(
                "estimate_reference_output_tokens",
                "Output tokens a request the estimates assume",
                reference.output_tokens as f64,
                "tokens",
                Defaults,
            ),
        ]);
    }
    a.extend([
        num(
            "hours_a_month",
            "Hours a month",
            d.hours_a_month,
            "hours",
            Defaults,
        ),
        num(
            "headroom",
            "Headroom over the peak",
            d.headroom,
            "×",
            Defaults,
        ),
        num(
            "spare_gpu_from_uptime",
            "One spare copy from an uptime goal of",
            d.spare_gpu_from_uptime,
            "share of the month",
            Defaults,
        ),
        num(
            "running_share",
            "Running (storage, network, monitoring)",
            d.running_share,
            "share of the GPU cost",
            Defaults,
        ),
        num(
            "operations_usd_month",
            "Operations, one deployment",
            d.operations.usd_month(list),
            "USD a month",
            Defaults,
        ),
        num(
            "processes_sharing",
            "Processes priced on this deployment",
            facts.sharing as f64,
            "processes",
            Given,
        ),
    ]);
    for (name, item) in d.upkeep.items() {
        let shared = PEOPLE_SHARED.contains(&name);
        if shared && facts.sharing == 0 {
            continue;
        }
        let label = if shared {
            format!(
                "Upkeep, {}: {} GPU-hours a process and {} h at ${}/h a deployment, shared by \
                 its processes, {} times a year (this process's share)",
                name.replace('_', " "),
                item.gpu_hours,
                item.hours,
                item.usd_an_hour,
                item.times_a_year
            )
        } else {
            format!(
                "Upkeep, {}: {} GPU-hours and {} h at ${}/h, {} times a year",
                name.replace('_', " "),
                item.gpu_hours,
                item.hours,
                item.usd_an_hour,
                item.times_a_year
            )
        };
        let label = match name {
            "retraining" | "labelling_post_trained" if !facts.tuned => {
                format!("{label} (not counted: the model is untuned)")
            }
            "labelling" if facts.tuned => {
                format!("{label} (not counted: the model is post-trained)")
            }
            _ => label,
        };
        a.push(num(
            &format!("upkeep_{name}_usd_month"),
            label,
            upkeep_share(name, item, list, facts.sharing),
            "USD a month",
            Defaults,
        ));
    }
    for (case, f) in d.ranges.cases() {
        a.push(num(
            &format!("{case}_throughput_factor"),
            format!("Throughput factor, {case} case"),
            f.throughput,
            "×",
            Defaults,
        ));
        a.push(num(
            &format!("{case}_upkeep_factor"),
            format!("Upkeep factor, {case} case"),
            f.upkeep,
            "×",
            Defaults,
        ));
        a.push(num(
            &format!("{case}_fallback_share"),
            format!("Fallback to the hosted model, {case} case"),
            f.fallback_share,
            "share of today's cost",
            Defaults,
        ));
    }
    let one_time_source = if p.one_time_usd.is_some() {
        Given
    } else {
        Defaults
    };
    a.push(num(
        "one_time_usd",
        "One-time migration",
        one_time,
        "USD",
        one_time_source,
    ));
    let bar = match p.basis {
        Basis::Measured => "A move saves at least",
        Basis::Estimated => "Worth measuring needs an expected saving of at least",
    };
    a.push(num(
        "move_min_usd_month",
        bar,
        d.outcome.move_min_usd_month,
        "USD a month",
        Defaults,
    ));
    a.push(num(
        "move_min_share_of_today",
        "and at least this share of today's cost",
        d.outcome.move_min_share_of_today,
        "share",
        Defaults,
    ));
    let file = &facts.file;
    let edited = if file.edited {
        "edited: it differs from the file this build ships"
    } else {
        "as shipped"
    };
    a.push(text(
        "defaults_file",
        "The money defaults file, by SHA-256",
        format!("{}, {edited}", file.sha256),
        Defaults,
    ));
    a
}
