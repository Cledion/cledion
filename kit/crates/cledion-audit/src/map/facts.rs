//! What the map reads: per-process aggregates over the audit's window, as the caller counts them
//! from the inventory and its traces. Counts and lengths about processes and models only: no user,
//! session or person appears in any of them.
//!
//! Every figure a month the facts hold is in the month `month_hours` names: the money model's
//! month (`hours_a_month` hours, 730 by default), as the kit counts them since 0.1.3. Facts that
//! name no month count it as 30 days, as the store's inventory does; `in_money_months` turns them
//! into the money model's month once, at the map's entry, so every figure the map states is that
//! month, and every page gives the inventory's 30-day costs in it through [`in_money_month`].

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{bad, plain_name, MapError};
use crate::money::defaults::MAX_NAME;

pub const KIND: &str = "cledion.map_facts";
pub const SCHEMA_VERSION: &str = "1.0.0";

/// The kit's plausibility caps on what the facts may claim.
pub mod caps {
    pub const PROCESSES: usize = 1_000;
    pub const COUNT: u64 = 1_000_000_000_000;
    pub const TOKENS: f64 = 1e7;
    pub const USD_MONTH: f64 = 1e9;
    pub const REQUESTS_MONTH: f64 = 1e12;
    pub const RPS: f64 = 1e6;
    pub const MS: f64 = 3_600_000.0;
    pub const DAYS: f64 = 3_660.0;
}

/// The window's aggregates, every process in it, and when the source was read.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MapFacts {
    pub kind: String,
    pub schema_version: String,
    /// When the sources were read, RFC 3339; the days a source keeps data count from here.
    pub read_at: String,
    /// The days the traces cover inside the window, which the per-week counts divide by.
    pub covered_days: f64,
    /// The hours of the month every figure a month here is in: the money model's month. Absent,
    /// a month is 30 days (720 hours), as the store's inventory counts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_hours: Option<f64>,
    pub processes: Vec<ProcessFacts>,
}

/// What a process's output is, as its replies show it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OutputKind {
    Json,
    /// One value out of a closed set.
    Label,
    FreeText,
    ToolCalls,
    /// No reply recorded.
    Unknown,
}

/// One model's part of a process.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ModelUse {
    pub model: String,
    pub calls: u64,
    /// Its cost a month at the observed rate, in the facts' month; `None` when no call has a
    /// known cost.
    #[serde(default)]
    pub monthly_cost_usd: Option<f64>,
}

/// One source a process's traces came from, with the oldest of them it holds.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SourceSpan {
    /// `langfuse`, `langsmith`, `datadog`, … as `audit.toml` names the source's kind.
    pub kind: String,
    /// The source's plan where its retention depends on it (Langfuse Cloud).
    #[serde(default)]
    pub plan: Option<String>,
    /// RFC 3339.
    pub oldest_trace_at: String,
}

/// One process over the window.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProcessFacts {
    pub process_key: String,
    pub requests: u64,
    pub calls: u64,
    /// Requests that made more than one model call, retries of a failed call apart (an agent's
    /// steps).
    pub requests_with_several_calls: u64,
    /// Calls whose input repeats an earlier call's input exactly; retries of a failed call are
    /// counted in `retried_calls`, not here.
    pub repeated_input_calls: u64,
    /// Calls that failed, a failed retry among them.
    pub error_calls: u64,
    /// Calls that repeat a failed call's input in the same trace and did not fail themselves: a
    /// call is in `error_calls` or here, never in both.
    pub retried_calls: u64,
    pub input_tokens_p50: f64,
    pub input_tokens_max: u64,
    pub output_tokens_p50: f64,
    /// The leading tokens at least half the calls share; `None` when not counted.
    #[serde(default)]
    pub shared_prefix_tokens: Option<u64>,
    pub output: OutputKind,
    /// The output can be scored by a rule written as code (a closed label set, typed fields).
    pub rule_checkable: bool,
    /// Some input holds an image or audio.
    pub media_input: bool,
    /// Calls with input and output both recorded, the cases a test set could hold.
    pub usable_cases: u64,
    /// Requests a month at the observed rate, in the facts' month.
    pub requests_month: f64,
    /// The busiest minute's requests, a second.
    pub peak_rps: f64,
    #[serde(default)]
    pub latency_p95_ms: Option<f64>,
    /// Cost a month at the observed rate, in the facts' month; `None` when no call has a known
    /// cost.
    #[serde(default)]
    pub monthly_cost_usd: Option<f64>,
    /// The input tokens' part of `monthly_cost_usd`, when the source tells it apart.
    #[serde(default)]
    pub monthly_input_cost_usd: Option<f64>,
    pub models: Vec<ModelUse>,
    pub sources: Vec<SourceSpan>,
}

/// Why a call is left out of the facts: it holds a value no fact may hold, so counting it would
/// refuse its process or put a figure that is not true into it.
#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum LeftOutWhy {
    /// The process's key is blank, longer than 200 characters or holds a control character.
    ProcessKeyNotPlain,
    /// The model's name is blank, longer than 200 characters or holds a control character.
    ModelNameNotPlain,
    /// A token count is below 0 or above 10,000,000.
    TokensOutOfRange,
    /// The cost is not a number, below 0 or above $1,000,000,000.
    CostOutOfRange,
    /// The latency is below 0 or above an hour.
    LatencyOutOfRange,
    /// The calls kept give counts that do not hold together, so none of them is counted.
    CountsOutOfRange,
}

impl LeftOutWhy {
    /// The reason as words a person reads.
    pub fn words(self) -> &'static str {
        match self {
            LeftOutWhy::ProcessKeyNotPlain => {
                "the process's name is blank, longer than 200 characters or holds a control \
                 character"
            }
            LeftOutWhy::ModelNameNotPlain => {
                "a model's name is blank, longer than 200 characters or holds a control character"
            }
            LeftOutWhy::TokensOutOfRange => "a token count is below 0 or above 10,000,000",
            LeftOutWhy::CostOutOfRange => "a cost is not a number, below 0 or above $1,000,000,000",
            LeftOutWhy::LatencyOutOfRange => "a latency is below 0 or above an hour",
            LeftOutWhy::CountsOutOfRange => "the process's counts do not hold together",
        }
    }
}

/// The calls of one process left out of the facts, and why; no figure of the map counts them.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CallsLeftOut {
    pub process_key: String,
    /// The calls left out.
    pub calls: u64,
    /// The process's calls in the window, those left out among them.
    pub of_calls: u64,
    /// Every reason one of them was left out for, in a fixed order.
    pub reasons: Vec<LeftOutWhy>,
}

/// A figure per 30 days at the window's rate (the store's month) in the money model's month of
/// `hours_a_month` hours, the one month every page shows.
pub fn in_money_month(per_30_days: f64, hours_a_month: f64) -> f64 {
    per_30_days * (hours_a_month / (30.0 * 24.0))
}

/// The month every page names beside a cost a month: `730 hours`.
pub fn month_words(hours_a_month: f64) -> String {
    format!("{hours_a_month} hours")
}

/// The facts with every figure a month (requests and costs) in the money model's month of
/// `hours_a_month` hours, from the month they name (30 days when they name none); facts in that
/// month already come back as they are.
pub fn in_money_months(f: &MapFacts, hours_a_month: f64) -> MapFacts {
    let from = f.month_hours.unwrap_or(30.0 * 24.0);
    let to = |x: f64| x * (hours_a_month / from);
    let scale = |x: Option<f64>| x.map(to);
    let mut out = f.clone();
    out.month_hours = Some(hours_a_month);
    for p in &mut out.processes {
        p.requests_month = to(p.requests_month);
        p.monthly_cost_usd = scale(p.monthly_cost_usd);
        p.monthly_input_cost_usd = scale(p.monthly_input_cost_usd);
        for m in &mut p.models {
            m.monthly_cost_usd = scale(m.monthly_cost_usd);
        }
    }
    out
}

pub(crate) fn rfc3339(s: &str) -> Option<time::OffsetDateTime> {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
}

/// Refuses facts that do not hold together, naming the process and never its content.
pub fn check(f: &MapFacts) -> Result<(), MapError> {
    if f.kind != KIND || f.schema_version != SCHEMA_VERSION {
        return Err(bad(format!("the facts must be {KIND} {SCHEMA_VERSION}")));
    }
    if f.month_hours
        .is_some_and(|h| !(h.is_finite() && h > 0.0 && h <= 744.0))
    {
        return Err(bad(
            "the facts' month must be above 0 and at most 744 hours",
        ));
    }
    if rfc3339(&f.read_at).is_none() {
        return Err(bad("read_at must be an RFC 3339 time"));
    }
    if !(f.covered_days.is_finite() && f.covered_days >= 1.0 && f.covered_days <= caps::DAYS) {
        return Err(bad("covered_days must be 1 to 3660"));
    }
    if f.processes.len() > caps::PROCESSES {
        return Err(bad("the facts hold more than 1000 processes"));
    }
    let mut keys = std::collections::HashSet::new();
    for p in &f.processes {
        check_process(p)?;
        if !keys.insert(p.process_key.as_str()) {
            return Err(bad(format!("{}: named twice", p.process_key)));
        }
    }
    Ok(())
}

/// Refuses one process's facts that do not hold together, naming the process and never its
/// content.
pub fn check_process(p: &ProcessFacts) -> Result<(), MapError> {
    if !plain_name(&p.process_key) {
        return Err(bad(format!(
            "a process key must be 1 to {MAX_NAME} characters with no control characters"
        )));
    }
    let at = &p.process_key;
    let within = |x: f64, max: f64| x.is_finite() && (0.0..=max).contains(&x);
    let counts = [
        p.requests,
        p.calls,
        p.requests_with_several_calls,
        p.repeated_input_calls,
        p.error_calls,
        p.retried_calls,
        p.input_tokens_max,
        p.usable_cases,
    ];
    if counts.iter().any(|n| *n > caps::COUNT) {
        return Err(bad(format!("{at}: a count is out of range")));
    }
    // A failed retry is counted in `error_calls` alone, so the facts cannot tell it from a first
    // try that failed: every failed call may be one, and each is an extra call.
    let extra = p.calls.saturating_sub(p.requests);
    if p.requests == 0
        || p.calls < p.requests
        || p.requests_with_several_calls > p.requests
        || p.repeated_input_calls.saturating_add(p.retried_calls) > p.calls
        || p.error_calls.saturating_add(p.retried_calls) > p.calls
        || p.usable_cases > p.calls
        || extra
            < p.retried_calls
                .saturating_add(p.requests_with_several_calls)
        || (p.requests_with_several_calls == 0
            && extra > p.retried_calls.saturating_add(p.error_calls))
    {
        return Err(bad(format!(
            "{at}: the counts do not hold together (requests 1 or more, calls at least the \
             requests, each part at most its whole, retried calls apart from failed and from \
             repeated ones, an extra call for each retry and each request of several calls, and \
             calls beyond the requests only from retries, failed calls or requests of several \
             calls)"
        )));
    }
    if !within(p.input_tokens_p50, caps::TOKENS)
        || !within(p.output_tokens_p50, caps::TOKENS)
        || p.input_tokens_max as f64 > caps::TOKENS
        || p.input_tokens_p50 > p.input_tokens_max as f64
        || p.shared_prefix_tokens
            .is_some_and(|n| n > p.input_tokens_max)
    {
        return Err(bad(format!(
            "{at}: a token length is out of range, or the median input or the shared prefix is \
             above the largest input"
        )));
    }
    if !(p.requests_month.is_finite()
        && p.requests_month > 0.0
        && p.requests_month <= caps::REQUESTS_MONTH)
        || !within(p.peak_rps, caps::RPS)
        || p.latency_p95_ms
            .is_some_and(|x| !(x.is_finite() && x > 0.0 && x <= caps::MS))
    {
        return Err(bad(format!(
            "{at}: the requests a month, the peak rate or the latency is out of range"
        )));
    }
    let costs = [p.monthly_cost_usd, p.monthly_input_cost_usd]
        .into_iter()
        .chain(p.models.iter().map(|m| m.monthly_cost_usd));
    if costs.flatten().any(|c| !within(c, caps::USD_MONTH)) {
        return Err(bad(format!("{at}: a cost is out of range")));
    }
    if let (Some(input), Some(all)) = (p.monthly_input_cost_usd, p.monthly_cost_usd) {
        if input > all {
            return Err(bad(format!(
                "{at}: the input cost is more than the whole cost"
            )));
        }
    }
    if let Some(all) = p.monthly_cost_usd {
        let known: f64 = p.models.iter().filter_map(|m| m.monthly_cost_usd).sum();
        // A billionth of the total absorbs the rounding of the caller's sums.
        if known > all * (1.0 + 1e-9) + 1e-9 {
            return Err(bad(format!(
                "{at}: the models' known costs are more than the whole cost"
            )));
        }
    }
    let model_calls = p
        .models
        .iter()
        .fold(0_u64, |n, m| n.saturating_add(m.calls));
    if p.models.iter().any(|m| !plain_name(&m.model)) || model_calls > p.calls {
        return Err(bad(format!(
            "{at}: a model is unnamed, or the models hold more calls than the process"
        )));
    }
    for s in &p.sources {
        if !plain_name(&s.kind)
            || s.plan.as_deref().is_some_and(|x| !plain_name(x))
            || rfc3339(&s.oldest_trace_at).is_none()
        {
            return Err(bad(format!(
                "{at}: a source needs a plain kind and plan and an RFC 3339 oldest trace"
            )));
        }
    }
    Ok(())
}
