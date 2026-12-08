//! The ranking: each process measurable or mapped only with its reasons; the
//! measurable ones by monthly cost, rule-checkable outputs first on ties, each with the cases
//! people are expected to settle and its estimated verdict: its task shape, the
//! candidate models for that shape and the money in its estimated mode, "if quality holds". It
//! never states a quality figure and never says move. A process the money gives no estimate (its
//! p95 under the estimate table's reference goal) is `measure to know`, ranked after every process
//! worth measuring.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::estimates::{Candidate, Estimates, TaskShape};
use super::facts::{MapFacts, OutputKind, ProcessFacts};
use super::thresholds::{MapThresholds, Settle, Shapes};
use crate::money::{
    self, Basis, CandidateInput, Goals, Load, MoneyDefaults, Outcome, ProcessChoice, ProcessInput,
    Workload,
};

pub const PREMISE: &str = "if quality holds";

/// Codes the ranking writes beside the money model's.
pub mod code {
    pub const COST_UNKNOWN: &str = "map_cost_unknown";
    /// The money gave an estimate a measured outcome (move, close call or keep), which it never
    /// should; the map shows no verdict rather than one.
    pub const MEASURED_OUTCOME: &str = "map_estimate_measured_outcome";
}

/// Why a process is mapped only.
#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum OutOfScope {
    FreeTextOutput,
    ToolCallOutput,
    OutputNotRecorded,
    /// A JSON or label output the thresholds file no longer counts as measurable.
    OutputKindNotMeasured,
    SeveralCallsARequest,
    ImageOrAudioInput,
    TooFewCases,
    InputOverLimit,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EstimatedVerdict {
    WorthMeasuring,
    UnlikelyToPay,
    /// The money gives no estimate at this process's goal: only a measurement tells.
    MeasureToKnow,
    OutOfScope,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Estimate {
    /// `None` when no outcome can be given (no known cost, or the money refused the process): its
    /// reason says why.
    pub verdict: Option<EstimatedVerdict>,
    pub premise: String,
    pub shape: TaskShape,
    pub candidates: Vec<Candidate>,
    /// The money over the candidates, in its estimated mode.
    pub money: Option<ProcessChoice>,
    pub reason: String,
    pub reason_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RankedProcess {
    /// From 1.
    pub rank: usize,
    pub process_key: String,
    /// Today's cost a month of the money model's.
    pub monthly_cost_usd: Option<f64>,
    pub output: OutputKind,
    pub rule_checkable: bool,
    /// The cases the test set is expected to hold.
    pub test_set_cases: u64,
    /// Of them, the cases people are expected to settle.
    pub people_settle_expected: u64,
    pub estimate: Estimate,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MappedOnly {
    pub process_key: String,
    pub monthly_cost_usd: Option<f64>,
    pub output: OutputKind,
    pub verdict: EstimatedVerdict,
    /// Every reason that holds, in a fixed order.
    pub reasons: Vec<OutOfScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Ranking {
    pub measurable: Vec<RankedProcess>,
    pub mapped_only: Vec<MappedOnly>,
    /// The top processes worth measuring, in the ranking's order, to measure.
    pub proposed: Vec<String>,
    pub proposal: String,
}

/// Why a process is not measurable; empty when it is.
pub fn out_of_scope(p: &ProcessFacts, t: &MapThresholds) -> Vec<OutOfScope> {
    let m = &t.measurable;
    let mut why = Vec::new();
    if !m.outputs.contains(&p.output) {
        why.push(match p.output {
            OutputKind::FreeText => OutOfScope::FreeTextOutput,
            OutputKind::ToolCalls => OutOfScope::ToolCallOutput,
            OutputKind::Unknown => OutOfScope::OutputNotRecorded,
            OutputKind::Json | OutputKind::Label => OutOfScope::OutputKindNotMeasured,
        });
    }
    if p.requests_with_several_calls > 0 {
        why.push(OutOfScope::SeveralCallsARequest);
    }
    if p.media_input {
        why.push(OutOfScope::ImageOrAudioInput);
    }
    if p.usable_cases < m.min_usable_cases {
        why.push(OutOfScope::TooFewCases);
    }
    if p.input_tokens_max > m.max_input_tokens {
        why.push(OutOfScope::InputOverLimit);
    }
    why
}

/// A label is a label; JSON whose output is a large share of its input rewrites it; else short
/// or long by the median output.
pub fn shape(p: &ProcessFacts, s: &Shapes) -> TaskShape {
    if p.output == OutputKind::Label {
        TaskShape::Label
    } else if p.input_tokens_p50 > 0.0
        && p.output_tokens_p50 >= s.normalisation_min_output_share * p.input_tokens_p50
    {
        TaskShape::Normalisation
    } else if p.output_tokens_p50 <= s.short_json_max_output_tokens {
        TaskShape::ShortJson
    } else {
        TaskShape::LongJson
    }
}

/// The test set's cases, cut by whole weeks (the fewest that hold the least number), and the
/// cases people are expected to settle among them.
pub fn settle(p: &ProcessFacts, covered_days: f64, s: &Settle) -> (u64, u64) {
    let usable = p.usable_cases as f64;
    let least = s.test_set_min_cases as f64;
    let cases = if usable > 0.0 {
        let mut weeks = (least * covered_days / (usable * 7.0)).ceil();
        // The quotient can land a hair above a whole number of weeks that already holds the
        // least number (68 cases over 98 days, 34 wanted: 7.000000000000001).
        if weeks > 1.0 && (weeks - 1.0) * usable * 7.0 >= least * covered_days {
            weeks -= 1.0;
        }
        let held = weeks * usable * 7.0;
        let mut cases = (held / covered_days).floor();
        // The same check for the cases: the quotient can land a hair below a whole number the
        // weeks already hold (510 cases over 35.7 days in 5 weeks: 499.99999999999994).
        if (cases + 1.0) * covered_days <= held {
            cases += 1.0;
        }
        cases.min(usable)
    } else {
        usable
    };
    let people_share = if p.rule_checkable {
        s.audit_rate
    } else {
        s.audit_rate * (1.0 - s.assumed_disagreement) + s.assumed_disagreement
    };
    (cases as u64, (cases * people_share).round() as u64)
}

fn money_input(p: &ProcessFacts, today_usd_month: f64) -> ProcessInput {
    ProcessInput {
        process_key: p.process_key.clone(),
        basis: Basis::Estimated,
        today_usd_month,
        requests_month: p.requests_month,
        input_tokens: p.input_tokens_p50,
        output_tokens: p.output_tokens_p50,
        today_p95_ms: p.latency_p95_ms,
        today_ttft_ms: None,
        workload: Workload::Online(Load::PeakRps(p.peak_rps)),
        goals: Goals::default(),
        throughput: None,
        one_time_usd: None,
    }
}

fn estimate(p: &ProcessFacts, e: &Estimates, t: &MapThresholds, d: &MoneyDefaults) -> Estimate {
    let shape = shape(p, &t.shapes);
    let candidates = e.candidates(shape).to_vec();
    let none = |candidates: Vec<Candidate>, reason: String, code: &str| Estimate {
        verdict: None,
        premise: PREMISE.to_owned(),
        shape,
        candidates,
        money: None,
        reason,
        reason_code: Some(code.to_owned()),
    };
    let Some(today) = p.monthly_cost_usd else {
        return none(
            candidates,
            "No call of the process has a known cost, so no saving can be estimated.".to_owned(),
            code::COST_UNKNOWN,
        );
    };
    let inputs: Vec<CandidateInput> = candidates
        .iter()
        .map(|c| CandidateInput {
            model: c.model.clone(),
            tuned: false,
            gpu: c.gpu.clone(),
            throughput: None,
        })
        .collect();
    let choice = match money::evaluate_candidates(&money_input(p, today), &inputs, d) {
        Ok(choice) => choice,
        Err(refused) => {
            return none(
                candidates,
                format!("The money model gives no estimate for this process: {refused}."),
                refused.code(),
            )
        }
    };
    let verdict = match choice.outcome {
        Some(Outcome::WorthMeasuring) => EstimatedVerdict::WorthMeasuring,
        Some(Outcome::UnlikelyToPay) => EstimatedVerdict::UnlikelyToPay,
        None => EstimatedVerdict::MeasureToKnow,
        Some(Outcome::Move | Outcome::CloseCall | Outcome::Keep) => {
            return none(
                candidates,
                "The money model gave this estimate a measured outcome; the map gives none."
                    .to_owned(),
                code::MEASURED_OUTCOME,
            )
        }
    };
    Estimate {
        verdict: Some(verdict),
        premise: PREMISE.to_owned(),
        shape,
        candidates,
        reason: choice.reason.clone(),
        reason_code: choice.reason_code.clone(),
        money: Some(choice),
    }
}

/// Moves every `measure to know` ranked above a process worth measuring to just after the last
/// one, in the order they had.
fn after_worth_measuring(ranked: Vec<RankedProcess>) -> Vec<RankedProcess> {
    let is = |r: &RankedProcess, v: EstimatedVerdict| r.estimate.verdict == Some(v);
    let Some(last) = ranked
        .iter()
        .rposition(|r| is(r, EstimatedVerdict::WorthMeasuring))
    else {
        return ranked;
    };
    let mut ranked = ranked;
    let tail = ranked.split_off(last + 1);
    let (later, now): (Vec<_>, Vec<_>) = ranked
        .into_iter()
        .partition(|r| is(r, EstimatedVerdict::MeasureToKnow));
    now.into_iter().chain(later).chain(tail).collect()
}

fn proposal(n: usize, t: &MapThresholds) -> String {
    let (least, most) = (t.propose.at_least, t.propose.at_most);
    match n {
        0 => "No process is worth measuring on this estimate.".to_owned(),
        n if n < least => {
            format!(
                "Only {n} {} worth measuring, fewer than the {least} to {most} a measured audit \
                 takes on; measure {}.",
                if n == 1 {
                    "process is"
                } else {
                    "processes are"
                },
                if n == 1 { "it" } else { "them" }
            )
        }
        n => format!(
            "The {n} processes worth measuring with the most money today: measure these, if \
             quality holds on the company's own cases."
        ),
    }
}

/// Ranks every process of the facts, their figures already in the money model's month (as
/// [`super::judge`] gives them).
pub fn rank(facts: &MapFacts, t: &MapThresholds, e: &Estimates, d: &MoneyDefaults) -> Ranking {
    let mut measurable = Vec::new();
    let mut mapped_only = Vec::new();
    for p in &facts.processes {
        let reasons = out_of_scope(p, t);
        if !reasons.is_empty() {
            mapped_only.push(MappedOnly {
                process_key: p.process_key.clone(),
                monthly_cost_usd: p.monthly_cost_usd,
                output: p.output,
                verdict: EstimatedVerdict::OutOfScope,
                reasons,
            });
            continue;
        }
        let (test_set_cases, people_settle_expected) = settle(p, facts.covered_days, &t.settle);
        measurable.push(RankedProcess {
            rank: 0,
            process_key: p.process_key.clone(),
            monthly_cost_usd: p.monthly_cost_usd,
            output: p.output,
            rule_checkable: p.rule_checkable,
            test_set_cases,
            people_settle_expected,
            estimate: estimate(p, e, t, d),
        });
    }
    measurable.sort_by(|a, b| {
        b.monthly_cost_usd
            .unwrap_or(-1.0)
            .total_cmp(&a.monthly_cost_usd.unwrap_or(-1.0))
            .then(b.rule_checkable.cmp(&a.rule_checkable))
            .then(a.process_key.cmp(&b.process_key))
    });
    let mut measurable = after_worth_measuring(measurable);
    for (i, r) in measurable.iter_mut().enumerate() {
        r.rank = i + 1;
    }
    mapped_only.sort_by(|a, b| {
        b.monthly_cost_usd
            .unwrap_or(-1.0)
            .total_cmp(&a.monthly_cost_usd.unwrap_or(-1.0))
            .then(a.process_key.cmp(&b.process_key))
    });
    let proposed: Vec<String> = measurable
        .iter()
        .filter(|r| r.estimate.verdict == Some(EstimatedVerdict::WorthMeasuring))
        .take(t.propose.at_most)
        .map(|r| r.process_key.clone())
        .collect();
    Ranking {
        proposal: proposal(proposed.len(), t),
        measurable,
        mapped_only,
        proposed,
    }
}
