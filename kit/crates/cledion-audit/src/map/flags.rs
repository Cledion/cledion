//! Flags per process, each with its evidence (counts), the thresholds it crossed and an estimated
//! monthly effect as a range: repeated identical requests a cache could answer, errors and
//! retries, very large prompts with a long shared prefix, a top-tier model on a short label or
//! JSON output, and a source that deletes the oldest traces soon. Every flag states its effect:
//! money where there is one, otherwise what is lost and by when.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::bill::model_key;
use super::facts::{rfc3339, MapFacts, OutputKind, ProcessFacts};
use super::thresholds::{EffectShare, MapThresholds, ShareFlag};

#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum FlagKind {
    RepeatedRequests,
    ErrorsAndRetries,
    LongSharedPrefix,
    TopTierOnShortOutput,
    SourceDeletesSoon,
}

/// A named number: a count, a share, a length or a number of days.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Figure {
    pub name: String,
    pub value: f64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UsdRange {
    pub low: f64,
    pub high: f64,
}

/// The source a retention flag is about.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FlagSource {
    pub kind: String,
    pub plan: Option<String>,
    /// The audit named no plan, or one the thresholds do not list: the default plan was read.
    pub plan_assumed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Flag {
    pub process_key: String,
    pub kind: FlagKind,
    pub evidence: Vec<Figure>,
    pub thresholds: Vec<Figure>,
    /// Dollars a month (the money model's) a fix could save, low and high; `None` when it cannot
    /// be reckoned.
    pub effect_usd_month: Option<UsdRange>,
    /// How the effect is reckoned, or what is lost and by when.
    pub effect: String,
    /// The models a top-tier flag is about.
    pub models: Vec<String>,
    pub source: Option<FlagSource>,
}

fn fig(name: &str, value: f64) -> Figure {
    Figure {
        name: name.to_owned(),
        value,
    }
}

fn range(at_stake: Option<f64>, e: &EffectShare) -> Option<UsdRange> {
    at_stake.map(|usd| UsdRange {
        low: usd * e.low,
        high: usd * e.high,
    })
}

fn share_of(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        part as f64 / whole as f64
    }
}

fn flag(p: &ProcessFacts, kind: FlagKind) -> Flag {
    Flag {
        process_key: p.process_key.clone(),
        kind,
        evidence: Vec::new(),
        thresholds: Vec::new(),
        effect_usd_month: None,
        effect: String::new(),
        models: Vec::new(),
        source: None,
    }
}

fn by_share(
    p: &ProcessFacts,
    kind: FlagKind,
    count_name: &str,
    count: u64,
    t: &ShareFlag,
    words: &str,
) -> Option<Flag> {
    let share = share_of(count, p.calls).min(1.0);
    if count < t.min_calls || share < t.min_share {
        return None;
    }
    let mut f = flag(p, kind);
    f.evidence = vec![
        fig(count_name, count as f64),
        fig("calls", p.calls as f64),
        fig("share", share),
    ];
    f.thresholds = vec![
        fig("min_share", t.min_share),
        fig("min_calls", t.min_calls as f64),
    ];
    f.effect_usd_month = range(p.monthly_cost_usd.map(|c| c * share), &t.effect_share);
    f.effect = match p.monthly_cost_usd {
        Some(_) => format!(
            "The process's cost a month times the share of its calls that {words}, times {} to {}.",
            t.effect_share.low, t.effect_share.high
        ),
        None => "Not reckoned: no call of the process has a known cost.".to_owned(),
    };
    Some(f)
}

fn long_shared_prefix(p: &ProcessFacts, t: &MapThresholds) -> Option<Flag> {
    let r = &t.flags.long_shared_prefix;
    let prefix = p.shared_prefix_tokens?;
    if p.input_tokens_p50 < r.min_input_tokens || prefix < r.min_prefix_tokens {
        return None;
    }
    let share = (prefix as f64 / p.input_tokens_p50).min(1.0);
    if share < r.min_prefix_share {
        return None;
    }
    let mut f = flag(p, FlagKind::LongSharedPrefix);
    f.evidence = vec![
        fig("input_tokens_p50", p.input_tokens_p50),
        fig("shared_prefix_tokens", prefix as f64),
        fig("prefix_share", share),
    ];
    f.thresholds = vec![
        fig("min_input_tokens", r.min_input_tokens),
        fig("min_prefix_tokens", r.min_prefix_tokens as f64),
        fig("min_prefix_share", r.min_prefix_share),
    ];
    f.effect_usd_month = range(p.monthly_input_cost_usd.map(|c| c * share), &r.effect_share);
    f.effect = match p.monthly_input_cost_usd {
        Some(_) => format!(
            "The input's cost a month times the prefix's share of the median input, times {} to \
             {}.",
            r.effect_share.low, r.effect_share.high
        ),
        None => "Not reckoned: the source does not tell the input's cost apart.".to_owned(),
    };
    Some(f)
}

fn top_tier(p: &ProcessFacts, t: &MapThresholds) -> Option<Flag> {
    let r = &t.flags.top_tier_on_short_output;
    if !matches!(p.output, OutputKind::Json | OutputKind::Label)
        || p.output_tokens_p50 > r.max_output_tokens
    {
        return None;
    }
    let top: Vec<_> = p
        .models
        .iter()
        .filter(|m| {
            let name = model_key(&m.model);
            r.models
                .iter()
                .any(|prefix| name.starts_with(&prefix.to_ascii_lowercase()))
        })
        .collect();
    let calls = top.iter().fold(0_u64, |n, m| n.saturating_add(m.calls));
    let share = share_of(calls, p.calls);
    if top.is_empty() || share < r.min_call_share {
        return None;
    }
    let known: Vec<f64> = top.iter().filter_map(|m| m.monthly_cost_usd).collect();
    let at_stake = (!known.is_empty()).then(|| known.iter().sum::<f64>());
    let mut f = flag(p, FlagKind::TopTierOnShortOutput);
    f.evidence = vec![
        fig("top_tier_calls", calls as f64),
        fig("calls", p.calls as f64),
        fig("share", share),
        fig("output_tokens_p50", p.output_tokens_p50),
    ];
    f.thresholds = vec![
        fig("max_output_tokens", r.max_output_tokens),
        fig("min_call_share", r.min_call_share),
    ];
    f.effect_usd_month = range(at_stake, &r.effect_share);
    f.effect = match at_stake {
        Some(_) => format!(
            "The cost a month on the top-tier models times {} to {}.",
            r.effect_share.low, r.effect_share.high
        ),
        None => "Not reckoned: no call on the top-tier models has a known cost.".to_owned(),
    };
    f.models = top.iter().map(|m| m.model.clone()).collect();
    Some(f)
}

fn source_deletes_soon(p: &ProcessFacts, facts: &MapFacts, t: &MapThresholds) -> Vec<Flag> {
    let r = &t.flags.source_deletes_soon;
    let Some(read_at) = rfc3339(&facts.read_at) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for s in &p.sources {
        let kind = s.kind.to_ascii_lowercase();
        let (retention, plan, assumed) = if let Some(d) = r.retention_days.get(&kind) {
            (*d, None, false)
        } else if let Some(plans) = r.retention_days_by_plan.get(&kind) {
            let named = s.plan.as_deref().map(str::to_ascii_lowercase);
            match named
                .as_deref()
                .and_then(|n| plans.plans.get(n).map(|d| (n, *d)))
            {
                Some((n, d)) => (d, Some(n.to_owned()), false),
                None => match plans.plans.get(&plans.default_plan) {
                    Some(d) => (*d, Some(plans.default_plan.clone()), true),
                    None => continue,
                },
            }
        } else {
            continue;
        };
        let Some(oldest) = rfc3339(&s.oldest_trace_at) else {
            continue;
        };
        let age = (read_at - oldest).as_seconds_f64() / 86_400.0;
        let left = retention - age;
        if left > r.max_days_left {
            continue;
        }
        let mut f = flag(p, FlagKind::SourceDeletesSoon);
        f.evidence = vec![
            fig("retention_days", retention),
            fig("oldest_trace_age_days", age),
            fig("days_left", left),
        ];
        f.thresholds = vec![fig("max_days_left", r.max_days_left)];
        f.effect = deleted_by(read_at, oldest, retention);
        f.source = Some(FlagSource {
            kind,
            plan,
            plan_assumed: assumed,
        });
        out.push(f);
    }
    out
}

/// What a retention flag loses and by when: the date the source starts deleting the oldest traces,
/// the oldest trace's time plus the retention (not the time left in fractional days, which can land
/// a nanosecond before a day's edge), and its day counted from the read's date (day 0), both dates
/// in the read's offset.
fn deleted_by(
    read_at: time::OffsetDateTime,
    oldest: time::OffsetDateTime,
    retention_days: f64,
) -> String {
    let at = time::Duration::checked_seconds_f64(retention_days * 86_400.0)
        .and_then(|d| oldest.checked_add(d))
        .and_then(|at| at.checked_to_offset(read_at.offset()));
    match at {
        Some(at) if at > read_at => format!(
            "No money: the source starts deleting the oldest cases on {}, day {} after the \
             read; export them before then.",
            at.date(),
            (at.date() - read_at.date()).whole_days()
        ),
        Some(at) => format!(
            "No money: the source has been deleting the oldest cases since {}; export the \
             rest now.",
            at.date()
        ),
        None => "No money: the source deletes the oldest cases soon; export them now.".to_owned(),
    }
}

/// Every flag the facts raise, by process key and then kind, their figures already in the money
/// model's month (as [`super::judge`] gives them).
pub fn flags(facts: &MapFacts, t: &MapThresholds) -> Vec<Flag> {
    let mut out = Vec::new();
    for p in &facts.processes {
        out.extend(by_share(
            p,
            FlagKind::RepeatedRequests,
            "repeated_input_calls",
            p.repeated_input_calls,
            &t.flags.repeated_requests,
            "repeat an earlier input exactly",
        ));
        out.extend(by_share(
            p,
            FlagKind::ErrorsAndRetries,
            "error_and_retried_calls",
            p.error_calls.saturating_add(p.retried_calls),
            &t.flags.errors_and_retries,
            "failed or retried a failed call",
        ));
        out.extend(long_shared_prefix(p, t));
        out.extend(top_tier(p, t));
        out.extend(source_deletes_soon(p, facts, t));
    }
    out.sort_by(|a, b| a.process_key.cmp(&b.process_key).then(a.kind.cmp(&b.kind)));
    out
}
