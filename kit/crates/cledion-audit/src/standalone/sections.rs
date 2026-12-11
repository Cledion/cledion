//! The report's eight sections, each made by one function here with its sentences: a later line
//! joins its section in that function.

use std::collections::BTreeSet;

use super::*;
use crate::map::bill::BillSource;
use crate::map::estimates::SourceKind;
use crate::map::facts::{in_money_month, month_words};
use crate::map::rank::{Estimate, MappedOnly, RankedProcess};
use crate::map::FlagKind;
use crate::money::{AssumptionValue, Outcome, ProcessMoney};
use crate::page::share;
use crate::report::{day, money as usd, thousands};

pub(super) fn plural(n: usize, one: &str, many: &str) -> String {
    format!(
        "{} {}",
        thousands(n as i64),
        if n == 1 { one } else { many }
    )
}

/// A price a GPU-hour with the decimals it has, at least two: `$1.0064`, `$8.60`.
pub(super) fn hourly(usd_an_hour: f64) -> String {
    let s = format!("{usd_an_hour:.4}");
    let s = s.trim_end_matches('0');
    let s = match s.split_once('.') {
        Some((whole, frac)) if frac.len() < 2 => format!("{whole}.{frac:0<2}"),
        _ => s.to_owned(),
    };
    format!("${s}")
}

pub(super) fn range_words(r: &Range) -> String {
    format!(
        "low {}, expected {}, high {}",
        usd(r.low),
        usd(r.expected),
        usd(r.high)
    )
}

pub(super) fn outcome_words(o: ReportOutcome) -> &'static str {
    match o {
        ReportOutcome::Move => "move",
        ReportOutcome::CloseCall => "close call",
        ReportOutcome::Keep => "keep",
        ReportOutcome::MeasuredNotPriced => "measured, not priced yet",
        ReportOutcome::WorthMeasuring => "worth measuring",
        ReportOutcome::UnlikelyToPay => "unlikely to pay",
        ReportOutcome::MeasureToKnow => "measure to know",
        ReportOutcome::OutOfScope => "out of scope",
    }
}

pub(super) fn basis_words(b: Basis) -> &'static str {
    match b {
        Basis::Measured => "measured",
        Basis::Estimated => "estimated",
    }
}

fn of_money(o: Outcome) -> ReportOutcome {
    match o {
        Outcome::Move => ReportOutcome::Move,
        Outcome::CloseCall => ReportOutcome::CloseCall,
        Outcome::Keep => ReportOutcome::Keep,
        Outcome::WorthMeasuring => ReportOutcome::WorthMeasuring,
        Outcome::UnlikelyToPay => ReportOutcome::UnlikelyToPay,
    }
}

pub(super) fn of_estimate(v: EstimatedVerdict) -> ReportOutcome {
    match v {
        EstimatedVerdict::WorthMeasuring => ReportOutcome::WorthMeasuring,
        EstimatedVerdict::UnlikelyToPay => ReportOutcome::UnlikelyToPay,
        EstimatedVerdict::MeasureToKnow => ReportOutcome::MeasureToKnow,
        EstimatedVerdict::OutOfScope => ReportOutcome::OutOfScope,
    }
}

pub(super) fn shape_words(s: TaskShape) -> &'static str {
    match s {
        TaskShape::Label => "a label",
        TaskShape::ShortJson => "short JSON",
        TaskShape::LongJson => "long JSON",
        TaskShape::Normalisation => "a normalisation",
    }
}

pub(super) fn out_of_scope_words(r: OutOfScope) -> &'static str {
    match r {
        OutOfScope::FreeTextOutput => "its output is free text",
        OutOfScope::ToolCallOutput => "its output is tool calls",
        OutOfScope::OutputNotRecorded => "its output is not recorded",
        OutOfScope::OutputKindNotMeasured => {
            "its output is of a kind the thresholds do not measure"
        }
        OutOfScope::SeveralCallsARequest => "it makes several model calls a request",
        OutOfScope::ImageOrAudioInput => "its input holds images or audio",
        OutOfScope::TooFewCases => "it has too few usable cases",
        OutOfScope::InputOverLimit => "an input is over the token limit",
    }
}

pub(super) fn flag_words(k: FlagKind) -> &'static str {
    match k {
        FlagKind::RepeatedRequests => "repeated identical requests",
        FlagKind::ErrorsAndRetries => "errors and retries",
        FlagKind::LongSharedPrefix => "a long shared prompt prefix",
        FlagKind::TopTierOnShortOutput => "a top-tier model on a short output",
        FlagKind::SourceDeletesSoon => "the source deletes its oldest traces",
    }
}

/// A code as plain words: `bucket_objects` → `bucket objects`.
pub(super) fn plain(code: &str) -> String {
    code.replace('_', " ")
}

fn label_of<'a>(input: &'a Input, key: &'a str) -> &'a str {
    input
        .processes
        .iter()
        .find(|p| p.process_key == key)
        .map_or(key, |p| p.label.as_str())
}

fn ranked<'a>(input: &'a Input, key: &str) -> Option<&'a RankedProcess> {
    input
        .judgement
        .as_ref()?
        .ranking
        .measurable
        .iter()
        .find(|r| r.process_key == key)
}

fn mapped_only<'a>(input: &'a Input, key: &str) -> Option<&'a MappedOnly> {
    input
        .judgement
        .as_ref()?
        .ranking
        .mapped_only
        .iter()
        .find(|m| m.process_key == key)
}

/// Whether a choice of the money model stands for its process: a measured one always; an
/// estimated one only while no verdict measured the process.
fn stands(input: &Input, c: &ProcessChoice) -> bool {
    verdict_of(input, &c.process_key).is_none()
        || shown(c).is_some_and(|m| m.basis == Basis::Measured)
}

/// The money model's choice for a process, priced or not.
fn choice<'a>(input: &'a Input, key: &str) -> Option<&'a ProcessChoice> {
    input
        .priced
        .iter()
        .find(|c| c.process_key == key)
        .filter(|c| stands(input, c))
}

/// The choice when it gives a price or an outcome; with neither, a measured process stays
/// measured, not priced yet.
fn priced<'a>(input: &'a Input, key: &str) -> Option<&'a ProcessChoice> {
    choice(input, key).filter(|c| c.chosen.is_some() || c.outcome.is_some())
}

/// The verdict measured for a process: the one fact every section reads for "measured".
fn verdict_of<'a>(input: &'a Input, key: &str) -> Option<&'a MeasuredVerdict> {
    input.verdicts.iter().find(|v| v.process_key == key)
}

/// The candidate a choice is priced with, else its first, whose reason says why none is.
fn shown(choice: &ProcessChoice) -> Option<&ProcessMoney> {
    choice
        .chosen
        .and_then(|i| choice.candidates.get(i))
        .or_else(|| choice.candidates.first())
}

fn saving(choice: &ProcessChoice) -> Option<Range> {
    let cases = choice
        .chosen
        .and_then(|i| choice.candidates.get(i))?
        .cases
        .as_ref()?;
    Some(Range {
        low: cases.low.saving_usd_month,
        expected: cases.expected.saving_usd_month,
        high: cases.high.saving_usd_month,
    })
}

fn reasons_words(reasons: &[OutOfScope]) -> String {
    reasons
        .iter()
        .map(|r| out_of_scope_words(*r))
        .collect::<Vec<_>>()
        .join("; ")
}

fn mapped_only_reason(m: &MappedOnly) -> String {
    format!(
        "Mapped only, nothing estimated: {}.",
        reasons_words(&m.reasons)
    )
}

fn outcome_of(input: &Input, key: &str, label: &str) -> ProcessOutcome {
    let verdict = verdict_of(input, key);
    let row = |outcome, basis, saving_usd_month, reason: String| ProcessOutcome {
        process_key: key.to_owned(),
        label: label.to_owned(),
        outcome,
        basis,
        verdict: verdict.map(|v| v.decision),
        saving_usd_month,
        reason,
    };
    if let Some(c) = priced(input, key) {
        return row(
            c.outcome.map(of_money),
            shown(c).map(|m| m.basis),
            saving(c),
            c.reason.clone(),
        );
    }
    if let Some(v) = verdict {
        return row(
            Some(ReportOutcome::MeasuredNotPriced),
            Some(Basis::Measured),
            None,
            format!(
                "Quality was measured on the company's own cases: {}. {} The money model has not \
                 priced it yet.{}",
                v.decision.title(),
                v.decision.meaning(),
                choice(input, key)
                    .map(|c| format!(" {}", c.reason))
                    .unwrap_or_default()
            ),
        );
    }
    if let Some(r) = ranked(input, key) {
        let e = &r.estimate;
        return row(
            e.verdict.map(of_estimate),
            e.money.as_ref().and_then(shown).map(|m| m.basis),
            e.money.as_ref().and_then(saving),
            e.reason.clone(),
        );
    }
    if let Some(m) = mapped_only(input, key) {
        return row(
            Some(ReportOutcome::OutOfScope),
            None,
            None,
            mapped_only_reason(m),
        );
    }
    row(
        None,
        None,
        None,
        "Not judged: the map holds no estimate for this process.".to_owned(),
    )
}

/// Whether a cost a month counts only part of the calls: some have no known price.
fn partial(p: &ProcessSeen) -> bool {
    p.monthly_cost_usd.is_some() && p.cost_coverage < 1.0
}

/// The inventory's cost per 30 days in the money model's month of `hours_a_month` hours, the one
/// month every cost a month in the report is given in.
fn a_month(input: &Input, per_30_days: f64) -> f64 {
    in_money_month(per_30_days, input.defaults.hours_a_month)
}

/// The cost a month of the calls with a known price: the inventory counts those alone.
fn known_cost(input: &Input, p: &ProcessSeen) -> Option<f64> {
    p.monthly_cost_usd.map(|c| a_month(input, c))
}

/// The calls of `calls` with no known price, at a share `coverage` priced: they add nothing to a
/// cost, and no figure prices them at the average of the others.
pub(super) fn unpriced_calls(calls: u64, coverage: f64) -> u64 {
    calls.saturating_sub((calls as f64 * coverage).round() as u64)
}

fn total_cost(input: &Input) -> Option<f64> {
    let known: Vec<f64> = input
        .processes
        .iter()
        .filter_map(|p| known_cost(input, p))
        .collect();
    (!known.is_empty()).then(|| known.iter().sum())
}

/// How the report names its month, once in each section that gives a cost a month.
fn month_basis(input: &Input) -> String {
    let hours = input.defaults.hours_a_month;
    format!(
        "a month of {} ({:.1} days), the money model's month",
        month_words(hours),
        hours / 24.0
    )
}

fn proposal(input: &Input) -> Option<String> {
    let ranking = &input.judgement.as_ref()?.ranking;
    let names: Vec<&str> = ranking
        .proposed
        .iter()
        .map(|k| label_of(input, k))
        .collect();
    Some(if names.is_empty() {
        ranking.proposal.clone()
    } else {
        format!("{} Proposed: {}.", ranking.proposal, names.join(", "))
    })
}

fn bill_provider(s: BillSource) -> Option<&'static str> {
    match s {
        BillSource::AnthropicCostReport => Some("anthropic"),
        BillSource::OpenaiCosts => Some("openai"),
        BillSource::CsvExport => None,
    }
}

/// Whose bill was checked, as a page names it.
fn bill_name(b: &BillCheck) -> String {
    bill_provider(b.source).map_or("the bill read from a CSV export".to_owned(), |p| {
        format!("{p}'s bill")
    })
}

fn bill_lines(input: &Input) -> Vec<String> {
    let Some(b) = &input.bill else {
        return vec![
            "No provider's bill was checked, so the share of the bill these processes \
                     explain is not known."
                .to_owned(),
        ];
    };
    let mut lines = vec![format!(
        "The traces explain {} of {} from {} to {} ({} of {}), {} its tolerance of {}.",
        b.explained_share.map_or("none".to_owned(), share),
        bill_name(b),
        day(&b.window_start),
        day(&b.window_end),
        usd(b.traced_usd),
        usd(b.bill_usd),
        if b.within_tolerance {
            "within"
        } else {
            "outside"
        },
        share(b.tolerance)
    )];
    let checked = bill_provider(b.source);
    let others: Vec<&str> = input
        .providers
        .iter()
        .filter_map(|p| p.provider.as_deref())
        .filter(|p| checked.is_some_and(|c| c != *p))
        .collect();
    if checked.is_none() {
        lines.push(
            "Calls to models the bill does not list were not checked against a bill.".to_owned(),
        );
    } else if !others.is_empty() {
        lines.push(format!(
            "The calls to {} were not checked against a bill.",
            others.join(" and ")
        ));
    }
    lines
}

/// Section 9, when the folder holds a code scan: what it found, beside the traces and not joined
/// to them, so the report never leaves out a process the scan found.
pub(super) fn scan(input: &Input) -> Option<ScanSection> {
    let found = input.scan.clone()?;
    let decided = |d: &str| found.processes.iter().filter(|p| p.decision == d).count();
    let mut lines =
        vec![
        format!(
            "The code scan found {} and {} in the company's code, each process decided by the \
             code alone by the move rules: {} can move, {} test first, {} keep.",
            plural(found.processes.len(), "process", "processes"),
            plural(found.call_sites as usize, "call to a model", "calls to a model"),
            decided("can_move"),
            decided("test_first"),
            decided("keep")
        ),
        "This section is not joined to the traces: a process here may also be in the map, under \
         the name its traces give it. A process with no trace has no cost and no measurement: put \
         a tracer in each."
            .to_owned(),
    ];
    if found.leads_not_explained > 0 {
        let n = found.leads_not_explained as usize;
        let (import, name, be) = if n == 1 {
            ("imports", "names", "is")
        } else {
            ("import", "name", "are")
        };
        lines.push(format!(
            "{} that {import} an AI library or {name} a provider's address {be} not explained by \
             a call the scan found, so it may have missed calls there (kit/AGENTS.md, Checking a \
             scan).",
            plural(n, "place", "places")
        ));
    }
    if !found.unpriced_libraries.is_empty() {
        lines.push(format!(
            "Libraries the kit cannot price yet: {}.",
            found.unpriced_libraries.join(", ")
        ));
    }
    if !found.warnings.is_empty() {
        lines.push(format!(
            "The scan's warnings: {}.",
            found.warnings.join(", ")
        ));
    }
    let ScanFound {
        processes,
        call_sites,
        leads_not_explained,
        unpriced_libraries,
        warnings,
    } = found;
    Some(ScanSection {
        title: "9. What the code scan found".to_owned(),
        processes,
        call_sites,
        leads_not_explained,
        unpriced_libraries,
        warnings,
        lines,
    })
}

/// The most processes the scan found that the summary names one by one.
const FOUND_LISTED: usize = 50;

/// The processes a code scan found while no trace has been read: each named with its repository,
/// as not measured yet.
fn found_by_scan_line(found: &[ScanProcess]) -> String {
    let named = found
        .iter()
        .take(FOUND_LISTED)
        .map(ScanProcess::named)
        .collect::<Vec<_>>()
        .join(", ");
    let more = found.len().saturating_sub(FOUND_LISTED);
    format!(
        "{} found by the scan, not measured yet: {named}{}. Put a tracer in each, read its traces, \
         then run map, money and report again.",
        plural(found.len(), "process", "processes"),
        if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        }
    )
}

pub(super) fn summary(input: &Input) -> Summary {
    let processes: Vec<ProcessOutcome> = input
        .processes
        .iter()
        .map(|p| outcome_of(input, &p.process_key, &p.label))
        .collect();
    let total = total_cost(input);
    let unpriced_processes = input
        .processes
        .iter()
        .filter(|p| p.monthly_cost_usd.is_none())
        .count();
    let partial_total =
        total.is_some() && (input.processes.iter().any(partial) || unpriced_processes > 0);
    // The calls without a known price are counted, never priced at the average of the others.
    let calls: u64 = input.processes.iter().map(|p| p.calls).sum();
    let unpriced: u64 = input
        .processes
        .iter()
        .map(|p| unpriced_calls(p.calls, p.cost_coverage))
        .sum();
    let n = input.processes.len();
    let month = month_words(input.defaults.hours_a_month);
    let mut lines = vec![format!(
        "{} found in the {} days to {}: {}.",
        plural(n, "AI process was", "AI processes were"),
        input.window.days,
        day(&input.window.end),
        match total {
            Some(t) if partial_total => format!(
                "{} a month ({month}) {}, a partial cost: it counts only the calls with a known \
                 price{}{}",
                usd(t),
                rate_words(&input.window),
                if unpriced > 0 {
                    format!(
                        "; {} of {} calls have no known price and add nothing",
                        thousands(unpriced as i64),
                        thousands(calls as i64)
                    )
                } else {
                    String::new()
                },
                if unpriced_processes > 0 {
                    format!(
                        "; {} no priced call",
                        plural(unpriced_processes, "process has", "processes have")
                    )
                } else {
                    String::new()
                }
            ),
            Some(t) => format!("{} a month ({month}) {}", usd(t), rate_words(&input.window)),
            None => "no call recorded a cost, so their cost a month is not known".to_owned(),
        }
    )];
    // No trace read at all: not "0 processes were found", which reads as an app with no AI.
    let no_traces = n == 0 && input.sources.iter().all(|s| s.calls == 0);
    if no_traces {
        lines[0] = format!(
            "No traces have been read yet, so no AI process was measured or priced in the {} days \
             to {}.",
            input.window.days,
            day(&input.window.end)
        );
        if !input.found_by_scan.is_empty() {
            lines.push(found_by_scan_line(&input.found_by_scan));
        }
    }
    // What the code scan found is said beside what the traces show, never left out.
    if let Some(scan) = &input.scan {
        let found = scan.processes.len();
        lines.push(format!(
            "The code scan found {} in the company's code: section 9 lists {}, decided by the code \
             alone.",
            plural(found, "process", "processes"),
            if found == 1 { "it" } else { "them" }
        ));
    }
    lines.extend(bill_lines(input));
    let measured = processes.iter().filter(|p| p.verdict.is_some()).count();
    let estimated = processes
        .iter()
        .filter(|p| p.verdict.is_none() && p.basis == Some(Basis::Estimated))
        .count();
    let counts: Vec<String> = ReportOutcome::ALL
        .into_iter()
        .filter_map(|o| {
            let k = processes.iter().filter(|p| p.outcome == Some(o)).count();
            (k > 0).then(|| format!("{k} {}", outcome_words(o)))
        })
        .collect();
    let not_judged = processes.iter().filter(|p| p.outcome.is_none()).count();
    let any_estimate = input
        .processes
        .iter()
        .any(|p| ranked(input, &p.process_key).is_some());
    lines.push(if !counts.is_empty() {
        format!(
            "Outcomes: {}{}; {}{}.",
            counts.join(", "),
            if not_judged > 0 {
                format!(", {not_judged} not judged")
            } else {
                String::new()
            },
            if measured == 0 {
                "none was measured on the company's own cases".to_owned()
            } else {
                format!(
                    "{} measured on the company's own cases",
                    plural(measured, "is", "are")
                )
            },
            if estimated == 0 {
                String::new()
            } else {
                format!(
                    ", {} the map's {}",
                    plural(estimated, "is", "are"),
                    if estimated == 1 {
                        "estimate"
                    } else {
                        "estimates"
                    }
                )
            }
        )
    } else if any_estimate {
        "No outcome could be assigned: the map's estimates hold no verdict, and nothing was \
         measured."
            .to_owned()
    } else {
        "No process has an outcome: the map made no estimate and nothing was measured.".to_owned()
    });
    // A proposal made from no trace would say that nothing is worth measuring.
    if let Some(p) = proposal(input).filter(|_| !no_traces) {
        lines.push(p);
    }
    if processes
        .iter()
        .any(|p| p.basis == Some(Basis::Estimated) && p.saving_usd_month.is_some())
    {
        lines.push(
            "An estimated saving holds only if the candidate model's quality holds on the \
             company's own cases."
                .to_owned(),
        );
    }
    Summary {
        title: "1. Summary".to_owned(),
        processes_found: n,
        monthly_cost_usd: total,
        monthly_cost_partial: partial_total,
        monthly_cost_extrapolated_usd: None,
        bill: input.bill.clone(),
        processes,
        lines,
    }
}

fn estimated_row(input: &Input, key: &str) -> Option<EstimatedRow> {
    let e: &Estimate = &ranked(input, key)?.estimate;
    Some(EstimatedRow {
        marked: ESTIMATED_MARK.to_owned(),
        verdict: e.verdict,
        shape: e.shape,
        candidates: e.candidates.iter().map(|c| c.model.clone()).collect(),
        reason: e.reason.clone(),
        reason_code: e.reason_code.clone(),
    })
}

fn mapped_only_row(input: &Input, key: &str) -> Option<MappedOnlyRow> {
    let m = mapped_only(input, key)?;
    Some(MappedOnlyRow {
        reasons: m.reasons.clone(),
        reason: mapped_only_reason(m),
    })
}

/// The date a source-deletes flag names (`YYYY-MM-DD`), as the map's text gives it: `None` when
/// the text names none.
pub fn deadline(effect: &str) -> Result<Option<&str>, DeadlineError> {
    let Some(at) = ["cases on ", "cases since "]
        .into_iter()
        .find_map(|m| effect.find(m).map(|i| i + m.len()))
    else {
        return Ok(None);
    };
    let date = effect.get(at..at + 10).ok_or(DeadlineError)?;
    if effect[at + 10..]
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric() || c == '-')
    {
        return Err(DeadlineError);
    }
    let parts: Vec<&str> = date.split('-').collect();
    let number = |s: &str, len: usize| s.len() == len && s.chars().all(|c| c.is_ascii_digit());
    let valid = matches!(parts.as_slice(), [y, m, d] if number(y, 4) && number(m, 2) && number(d, 2))
        && time::Month::try_from(date[5..7].parse::<u8>().unwrap_or(0))
            .ok()
            .and_then(|m| {
                time::Date::from_calendar_date(
                    date[..4].parse().unwrap_or(0),
                    m,
                    date[8..].parse().unwrap_or(0),
                )
                .ok()
            })
            .is_some();
    if valid {
        Ok(Some(date))
    } else {
        Err(DeadlineError)
    }
}

/// A source-deletes flag whose date the report cannot read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeadlineError;

/// A flag's effect as the report prints it: a deletion that started by the report's day is said
/// to have started, never as something to beat.
fn effect_words(input: &Input, f: &Flag) -> String {
    if f.kind != FlagKind::SourceDeletesSoon || !f.effect.contains("cases on ") {
        return f.effect.clone();
    }
    let today = input.generated_at.get(..10).unwrap_or("");
    match deadline(&f.effect) {
        Ok(Some(date)) if date <= today => format!(
            "No money: the source started deleting the oldest cases on {}, before this report was \
             made on {}; export what is left now.",
            day(date),
            day(&input.generated_at)
        ),
        _ => f.effect.clone(),
    }
}

pub(super) fn map(input: &Input) -> MapSection {
    let flags_of = |key: &str| -> Vec<Flag> {
        input.judgement.as_ref().map_or_else(Vec::new, |j| {
            j.flags
                .iter()
                .filter(|f| f.process_key == key)
                .cloned()
                .collect()
        })
    };
    let processes: Vec<MapRow> = input
        .processes
        .iter()
        .map(|p| MapRow {
            process_key: p.process_key.clone(),
            label: p.label.clone(),
            calls: p.calls,
            requests_per_day: p.requests_per_day,
            monthly_cost_usd: known_cost(input, p),
            cost_coverage: p.cost_coverage,
            extrapolated_cost_usd: None,
            models: p.models.clone(),
            latency_p50_ms: p.latency_p50_ms,
            latency_p95_ms: p.latency_p95_ms,
            error_rate: p.error_rate,
            flags: flags_of(&p.process_key),
            estimate: estimated_row(input, &p.process_key),
            mapped_only: mapped_only_row(input, &p.process_key),
        })
        .collect();
    let mut lines = vec![format!(
        "Every cost a month in this section, a flag's effect included, is {}, at the window's \
         rate.",
        month_basis(input)
    )];
    if input.judgement.is_none() {
        lines.push(
            "The map made no flags and no estimated verdicts for this audit: its file holds none."
                .to_owned(),
        );
    } else {
        lines.push(format!(
            "Every verdict in this section is {ESTIMATED_MARK}: it rests on the candidate models' \
             sources and the money model's speed table, never on the company's own cases, and \
             its saving holds only if the candidate's quality holds. A process mapped only has \
             no estimate."
        ));
        for row in &processes {
            if let Some(e) = &row.estimate {
                lines.push(format!("{}: {}", row.label, e.reason));
            }
            if let Some(m) = &row.mapped_only {
                lines.push(format!(
                    "{}: mapped only, nothing estimated: {}.",
                    row.label,
                    reasons_words(&m.reasons)
                ));
            }
        }
        for left in &input.calls_left_out {
            lines.push(format!(
                "{}: {} of its {} calls were left out of the map's counts, so its flags and \
                 its estimate count none of them: {}.",
                label_of(input, &left.process_key),
                left.calls,
                left.of_calls,
                left.reasons
                    .iter()
                    .map(|r| r.words())
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        let flags: Vec<(&MapRow, &Flag)> = processes
            .iter()
            .flat_map(|r| r.flags.iter().map(move |f| (r, f)))
            .collect();
        if flags.is_empty() {
            lines.push("No process crossed a flag's threshold.".to_owned());
        }
        for (row, f) in flags {
            let effect = f.effect_usd_month.map_or(String::new(), |e| {
                format!(" Effect: {} to {} a month.", usd(e.low), usd(e.high))
            });
            lines.push(format!(
                "Flag on {}: {}. {}{effect}",
                row.label,
                flag_words(f.kind),
                effect_words(input, f)
            ));
        }
    }
    MapSection {
        title: "2. The map".to_owned(),
        processes,
        proposed: input
            .judgement
            .as_ref()
            .map_or_else(Vec::new, |j| j.ranking.proposed.clone()),
        lines,
    }
}

fn number(a: &[Assumption], key: &str) -> Option<f64> {
    a.iter().find(|x| x.key == key).and_then(|x| match x.value {
        AssumptionValue::Number(n) => Some(n),
        AssumptionValue::Text(_) => None,
    })
}

fn text<'a>(a: &'a [Assumption], key: &str) -> Option<&'a str> {
    a.iter()
        .find(|x| x.key == key)
        .and_then(|x| match &x.value {
            AssumptionValue::Text(t) => Some(t.as_str()),
            AssumptionValue::Number(_) => None,
        })
}

fn priced_process(input: &Input, choice: &ProcessChoice) -> Option<PricedProcess> {
    let m = shown(choice)?;
    let label = label_of(input, &choice.process_key);
    Some(PricedProcess {
        process_key: choice.process_key.clone(),
        label: label.to_owned(),
        basis: m.basis,
        premise: m.premise.clone(),
        model: text(&m.assumptions, "model").map(str::to_owned),
        throughput_estimated: choice.chosen.map(|_| m.throughput.estimated),
        today_usd_month: number(&m.assumptions, "today_usd_month"),
        saving_usd_month: saving(choice),
        outcome: outcome_of(input, &choice.process_key, label).outcome,
        reason: choice.reason.clone(),
        reason_code: choice.reason_code.clone(),
        checks: m.checks.clone(),
        assumptions: m.assumptions.clone(),
    })
}

fn defaults_used(input: &Input) -> DefaultsUsed {
    let d = &input.defaults;
    let file = d.file();
    DefaultsUsed {
        file: input.defaults_file.clone(),
        written_on: d.written_on.clone(),
        sha256: file.sha256,
        edited: file.edited,
        region: d.region.clone(),
        hours_a_month: d.hours_a_month,
        gpus: d.gpus.clone(),
        throughput_estimates_source: d.throughput_estimates.source.clone(),
    }
}

pub(super) fn money(input: &Input) -> MoneySection {
    let defaults = defaults_used(input);
    let estimated = input
        .judgement
        .iter()
        .flat_map(|j| j.ranking.measurable.iter())
        .filter(|r| {
            priced(input, &r.process_key).is_none() && verdict_of(input, &r.process_key).is_none()
        })
        .filter_map(|r| r.estimate.money.as_ref());
    let processes: Vec<PricedProcess> = input
        .priced
        .iter()
        .filter(|c| stands(input, c))
        .chain(estimated)
        .filter_map(|c| priced_process(input, c))
        .collect();
    let mut lines = vec![
        format!(
            "Defaults: {}, written {}, sha256 {}; {}. Every GPU is priced on demand in {}. The \
             company may edit this file and run the money model again.",
            if defaults.file == "bundled" {
                "the file the kit ships".to_owned()
            } else {
                format!("{} in the audit folder", defaults.file)
            },
            day(&defaults.written_on),
            defaults.sha256.get(..12).unwrap_or(&defaults.sha256),
            if defaults.edited {
                "its settings differ from the file the kit ships"
            } else {
                "as the kit ships it"
            },
            defaults.region,
        ),
        format!(
            "Every cost and saving a month in this report, in the summary and the map as here, \
             is {}: the window's rate a day times {:.1}.",
            month_basis(input),
            defaults.hours_a_month / 24.0
        ),
        "GPU prices and their sources:".to_owned(),
    ];
    for g in &defaults.gpus {
        lines.push(format!(
            "{} ({}, {}): {} a GPU-hour, checked {}, from {}{}.",
            g.id,
            g.name,
            g.instance,
            hourly(g.usd_per_gpu_hour),
            day(&g.checked_on),
            page::without_scheme(&g.source),
            if g.verified { "" } else { " (not verified)" }
        ));
    }
    lines.push(format!(
        "Speed figures the measuring job did not report come from the file's table, marked \
         estimated: {}",
        defaults.throughput_estimates_source
    ));
    let unpriced: Vec<&MeasuredVerdict> = input
        .verdicts
        .iter()
        .filter(|v| choice(input, &v.process_key).is_none())
        .collect();
    if processes.is_empty() && unpriced.is_empty() {
        lines.push("The money model priced no process in this audit.".to_owned());
    }
    for v in unpriced {
        lines.push(format!(
            "{}: measured, not priced yet: quality was measured on the company's own cases ({}), \
             and the money model has not priced the measured verdict.",
            v.label,
            v.decision.title()
        ));
    }
    for p in &processes {
        let outcome = p.outcome.map_or("not judged", outcome_words);
        let basis = if p.outcome == Some(ReportOutcome::MeasuredNotPriced) {
            String::new()
        } else {
            format!(", {}", basis_words(p.basis))
        };
        let mut line = format!(
            "{}: {}{}{}.",
            p.label,
            outcome,
            basis,
            p.premise
                .as_deref()
                .map(|x| format!(", {x}"))
                .unwrap_or_default()
        );
        match (&p.model, p.throughput_estimated) {
            (Some(m), Some(_)) => line.push_str(&format!(" Priced with {m}.")),
            (Some(m), None) => line.push_str(&format!(" Not priced; its first candidate is {m}.")),
            (None, _) => {}
        }
        if let Some(t) = p.today_usd_month {
            line.push_str(&format!(" Today {} a month.", usd(t)));
        }
        if let Some(r) = &p.saving_usd_month {
            line.push_str(&format!(" Saving a month: {}.", range_words(r)));
        }
        line.push(' ');
        line.push_str(&p.reason);
        match p.throughput_estimated {
            Some(true) => line.push_str(
                " Its throughput is estimated, from the defaults file's table: not measured.",
            ),
            Some(false) => line.push_str(" Its throughput was measured."),
            None => {}
        }
        if !p.checks.is_empty() {
            line.push_str(&format!(" Checks: {}.", p.checks.join(", ")));
        }
        lines.push(line);
    }
    MoneySection {
        title: "3. The money".to_owned(),
        defaults,
        processes,
        lines,
    }
}

/// Where a printed job record says the job ran: the company's own machine, as the job runs only
/// there.
fn job_place(j: &DeletionPrinted) -> String {
    match (j.mode.as_deref(), &j.region) {
        (Some("aws"), Some(r)) => format!("in the company's own AWS account, in {r}"),
        _ => "on the company's own GPU".to_owned(),
    }
}

/// How the report words what a record says it did and cannot be checked.
const REPORTED: &str = "reported";

fn record_name(r: RecordOf) -> &'static str {
    match r {
        RecordOf::Close => "Close's deletion record",
        RecordOf::MeasuringJob => "The measuring job's deletion record",
    }
}

pub(super) fn data_flows(input: &Input, not_printed: &[RecordNotPrinted]) -> DataFlows {
    let mut lines = Vec::new();
    if input.providers.is_empty() {
        lines.push("The traces name no provider.".to_owned());
    } else {
        let each: Vec<String> = input
            .providers
            .iter()
            .map(|p| {
                format!(
                    "{} ({}{})",
                    p.provider.as_deref().unwrap_or("provider not recorded"),
                    plural(p.calls as usize, "call", "calls"),
                    if p.models.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", p.models.join(", "))
                    }
                )
            })
            .collect();
        lines.push(format!("The calls went to {}.", each.join("; ")));
    }
    lines.push(
        "The traces do not record the region a provider served each call from: the company's \
         agreement with each provider says where it runs."
            .to_owned(),
    );
    lines.push(format!(
        "The measuring job runs only on the company's own machine: its own GPU, or a cloud \
         account the company owns. The region configured for this audit, for a job in the \
         company's own AWS account, is {}.",
        input.region
    ));
    let rejected = not_printed
        .iter()
        .find(|n| n.record == RecordOf::MeasuringJob);
    lines.push(match (&input.job_record, rejected) {
        (Some(j), _) => format!("The measuring job's record says it ran {}.", job_place(j)),
        (None, Some(n)) => format!(
            "{} in {} breaks a rule its writer keeps ({}), so this report does not say where the \
             job ran.",
            record_name(n.record),
            n.path,
            n.code
        ),
        (None, None) => "No measuring job's record is in the folder.".to_owned(),
    });
    if input.sources.is_empty() {
        lines.push("No source was read.".to_owned());
    }
    DataFlows {
        title: "4. Where the data goes today".to_owned(),
        providers: input.providers.clone(),
        sources: input.sources.clone(),
        region: input.region.clone(),
        lines,
    }
}

/// Each source the estimates file names, once, in the file's order.
fn estimate_sources(e: &Estimates) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for shape in &e.shapes {
        for c in &shape.candidates {
            for s in &c.sources {
                let line = match s.kind {
                    // Our own runs: named as what they are, never by their internal path or gate.
                    SourceKind::GateB => format!(
                        "our own run on synthetic tasks of the same kind ({}): {}",
                        day(&s.date),
                        s.reference
                            .split_once(": ")
                            .map_or(s.reference.as_str(), |(_, what)| what)
                    ),
                    SourceKind::ModelCard => {
                        format!("model card, {} ({})", s.reference, day(&s.date))
                    }
                };
                if seen.insert(line.clone()) {
                    out.push(line);
                }
            }
        }
    }
    out
}

fn calls_with_content(input: &Input) -> u64 {
    input.sources.iter().map(|s| s.with_content).sum()
}

/// The cases the outbox's cases files hold.
fn exported_cases(input: &Input) -> u64 {
    input.outbox.iter().filter_map(|s| s.cases).sum()
}

/// Calls whose stored content a read under `none` cleared.
fn cleared(input: &Input) -> u64 {
    input
        .sources
        .iter()
        .flat_map(|s| s.reads())
        .map(|r| r.cleared)
        .sum()
}

/// Whether anything the audit keeps may hold prompt or answer content: a stored call, a frozen
/// case, a case in the outbox, an import whose list holds a case, or a person's answer. A source
/// deleted after its cases were frozen leaves the calls' count at zero while the cases remain.
fn content_held(input: &Input) -> bool {
    calls_with_content(input) > 0
        || input.frozen_cases > 0
        || exported_cases(input) > 0
        || input.imports_holding_cases > 0
        || input.settled_answers > 0
}

/// Whether the store holds no prompt or answer content now, and no read under `none` cleared any.
fn none_held(input: &Input) -> bool {
    !content_held(input) && cleared(input) == 0
}

/// `a`, `a and b`, `a, b and c`.
fn and_list(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

pub(super) fn not_measured(input: &Input) -> NotMeasured {
    let measured: Vec<&str> = input.verdicts.iter().map(|v| v.label.as_str()).collect();
    let estimate_of = |p: &&ProcessSeen| {
        verdict_of(input, &p.process_key)
            .is_none()
            .then(|| ranked(input, &p.process_key))
            .flatten()
            .map(|r| &r.estimate)
    };
    let estimated: Vec<&str> = input
        .processes
        .iter()
        .filter(|p| estimate_of(p).is_some_and(|e| e.verdict.is_some()))
        .map(|p| p.label.as_str())
        .collect();
    let no_verdict: Vec<&str> = input
        .processes
        .iter()
        .filter(|p| estimate_of(p).is_some_and(|e| e.verdict.is_none()))
        .map(|p| p.label.as_str())
        .collect();
    let mut lines = Vec::new();
    if measured.is_empty() {
        lines.push(if none_held(input) {
            "In this audit the quality of a cheaper model on the company's own cases was not \
             measured, because the store holds no prompt or answer."
                .to_owned()
        } else {
            "In this audit the quality of a cheaper model on the company's own cases was not \
             measured."
                .to_owned()
        });
        lines.push(
            "So no process here has a measured verdict (move, close call or keep).".to_owned(),
        );
    } else {
        lines.push(format!(
            "Quality was measured on the company's own cases for {} only.",
            and_list(&measured)
        ));
    }
    if estimated.is_empty() && no_verdict.is_empty() {
        lines.push(if measured.is_empty() {
            "The map supplied no estimate.".to_owned()
        } else {
            "The map supplied no estimate for any other process.".to_owned()
        });
    }
    if !estimated.is_empty() {
        lines.push(format!(
            "The map estimated a verdict for {}; an estimated saving holds only if the candidate \
             model's quality holds on the company's own cases.",
            and_list(&estimated)
        ));
    }
    if !no_verdict.is_empty() {
        lines.push(format!(
            "The map made an estimate for {} but could assign {} no verdict.",
            and_list(&no_verdict),
            if no_verdict.len() == 1 { "it" } else { "them" }
        ));
    }
    let quality_sources = if estimated.is_empty() {
        Vec::new()
    } else {
        estimate_sources(&input.estimates)
    };
    if !quality_sources.is_empty() {
        lines.push(format!(
            "The quality side of each estimated verdict rests on our own runs on synthetic tasks \
             of the same kinds, listed in the estimates written {}, not on the company's cases; \
             the task names below are those synthetic tasks, not this audit's processes:",
            day(&input.estimates.written_on)
        ));
        lines.extend(quality_sources.iter().map(|s| format!("Source: {s}.")));
    }
    let speed_source = format!(
        "money defaults (written {}), {}",
        day(&input.defaults.written_on),
        input.defaults.throughput_estimates.source
    );
    lines.push(format!("The speed side rests on the {speed_source}"));
    if let Some(j) = &input.judgement {
        for m in &j.ranking.mapped_only {
            lines.push(format!(
                "Not measurable, so mapped only: {}: {}.",
                label_of(input, &m.process_key),
                reasons_words(&m.reasons)
            ));
        }
    }
    NotMeasured {
        title: "5. What was not measured, and why".to_owned(),
        quality_measured: !measured.is_empty(),
        quality_sources,
        speed_source,
        lines,
    }
}

fn fact<'a>(v: &'a MeasuredVerdict, label: &str) -> Option<&'a str> {
    v.facts
        .iter()
        .find(|f| f.label == label)
        .map(|f| f.value.as_str())
}

pub(super) fn method(input: &Input) -> Method {
    let d = &input.defaults;
    let r = &d.ranges;
    let mut lines = vec![
        "The ladder: the measuring job runs the open Qwen3.5 models (0.8B, 2B, 4B and 9B) on vLLM \
         on one GPU, under the capped JSON grammar, each case answered twice. Its throughput \
         stage raises the requests in flight until a point fails the speed goal; c* is the most \
         requests one GPU held within the goal."
            .to_owned(),
        "vLLM's batch-invariant mode was off: vLLM refuses it for Qwen3.5 on the L4, so two \
         answers to one case can differ slightly between runs."
            .to_owned(),
        format!(
            "The money model: a request holds a slot for W = time to first token + output tokens \
             ÷ decode tokens a second; requests in flight N = peak rate × W; GPUs = N × {} \
             (headroom) ÷ c*, rounded up, at least 1, plus a spare GPU when the uptime goal is \
             {} or more.",
            d.headroom,
            share(d.spare_gpu_from_uptime)
        ),
        format!(
            "Net saving a month = today's cost − (GPUs + running at {} of the GPU cost + \
             operations + upkeep + fallback to the hosted model), a month being {} hours.",
            share(d.running_share),
            d.hours_a_month
        ),
        format!(
            "Three cases: the expected one, a low (pessimistic) one with throughput ×{}, upkeep \
             ×{} and {} fallback, and a high one with throughput ×{}, upkeep ×{} and {} \
             fallback; the expected case takes ×{}, ×{} and {}.",
            r.low.throughput,
            r.low.upkeep,
            share(r.low.fallback_share),
            r.high.throughput,
            r.high.upkeep,
            share(r.high.fallback_share),
            r.expected.throughput,
            r.expected.upkeep,
            share(r.expected.fallback_share)
        ),
        format!(
            "Measured outcome: move when even the low case saves and the expected saving is at \
             least the larger of {} and {} of today's cost; keep when the expected case saves \
             nothing or costs more; close call otherwise.",
            usd(d.outcome.move_min_usd_month),
            share(d.outcome.move_min_share_of_today)
        ),
        "Estimated outcome: worth measuring when the expected saving, if quality holds, meets the \
         same bar; unlikely to pay when it does not; measure to know when the speed table holds no \
         estimate at the process's speed goal. An estimate never says move."
            .to_owned(),
        "Today's cost prices only the uncached input and the output until the price table has \
         cache rates: a floor, the safe side for a saving."
            .to_owned(),
    ];
    if input.verdicts.is_empty() {
        lines.push(
            "No quality verdict was measured in this audit, so the gates, the bootstrap, settled \
             cases and two-person agreement did not apply."
                .to_owned(),
        );
    } else {
        lines.push(
            "Quality, where measured: gates 1 to 4 (data rights, the current model's own bar, two \
             people agree, untuned open models against the margin), each difference with a \
             paired bootstrap by group, the cases people settled, and two people's agreement."
                .to_owned(),
        );
        for v in &input.verdicts {
            let parts: Vec<String> = ["Decided by", "Expected answers", "Two people"]
                .into_iter()
                .filter_map(|l| fact(v, l).map(|x| format!("{}: {x}", l.to_lowercase())))
                .collect();
            lines.push(format!(
                "{}: {}{}",
                v.label,
                v.decision.title(),
                if parts.is_empty() {
                    ".".to_owned()
                } else {
                    format!("; {}.", parts.join("; "))
                }
            ));
        }
    }
    Method {
        title: "6. The method".to_owned(),
        lines,
    }
}

/// The days a cost a month is taken over, as the summary says them: the window's first and last
/// call, which a report before 1.2.0 does not hold.
fn rate_words(w: &Window) -> String {
    match (&w.first_call_at, &w.last_call_at) {
        (Some(first), Some(last)) => format!(
            "at the rate of the calls observed from {} to {} ({:.1} days)",
            day(first),
            day(last),
            w.covered_days
        ),
        _ => "at the window's rate".to_owned(),
    }
}

const VOLUME_OR_PROMPT: &str =
    "a prompt change, a new model, or a doubling or halving of volume changes the costs and rates";

pub(super) fn measured_when(input: &Input) -> MeasuredWhen {
    let mut items = vec![WhenItem {
        figure: "Costs, volumes, speeds and errors from the traces".to_owned(),
        when: match (&input.window.first_call_at, &input.window.last_call_at) {
            // Every rate is over the days from the first call to the last: said with them.
            (Some(first), Some(last)) => format!(
                "the {} days to {}, calls observed from {} to {} ({:.1} days)",
                input.window.days,
                day(&input.window.end),
                day(first),
                day(last),
                input.window.covered_days
            ),
            _ => format!(
                "the {} days to {} ({} days covered)",
                input.window.days,
                day(&input.window.end),
                (input.window.covered_days * 10.0).round() / 10.0
            ),
        },
        would_change: VOLUME_OR_PROMPT.to_owned(),
        candidate: None,
    }];
    let mut checked: Vec<&str> = input
        .defaults
        .gpus
        .iter()
        .map(|g| g.checked_on.as_str())
        .collect();
    checked.sort_unstable();
    checked.dedup();
    let checked: Vec<String> = checked.iter().map(|c| day(c)).collect();
    items.push(WhenItem {
        figure: "GPU prices".to_owned(),
        when: format!("checked {}", checked.join(", ")),
        would_change: "a price change, or the company's own discount, entered in the defaults \
                       file"
            .to_owned(),
        candidate: None,
    });
    items.push(WhenItem {
        figure: "Estimated throughput".to_owned(),
        when: format!(
            "the defaults file's table, written {}",
            day(&input.defaults.written_on)
        ),
        would_change: "a measurement of the candidate on a GPU, which always wins over the table"
            .to_owned(),
        candidate: None,
    });
    items.push(WhenItem {
        figure: "Candidate models for each task shape".to_owned(),
        when: format!(
            "the estimates file, written {}",
            day(&input.estimates.written_on)
        ),
        would_change: "a new open model family".to_owned(),
        candidate: None,
    });
    if let Some(b) = &input.bill {
        let name = bill_name(b);
        items.push(WhenItem {
            figure: format!("{}{}", name[..1].to_uppercase(), &name[1..]),
            when: format!("{} to {}", day(&b.window_start), day(&b.window_end)),
            would_change: "a new bill period".to_owned(),
            candidate: None,
        });
    }
    for v in &input.verdicts {
        items.push(WhenItem {
            figure: format!("{}: measured verdict", v.label),
            when: format!(
                "scored {}{}",
                day(&v.finished_at),
                v.throughput_measured_at
                    .as_deref()
                    .map(|t| format!("; throughput measured {}", day(t)))
                    .unwrap_or_default()
            ),
            would_change: match v.gate_four.as_ref().map(gate_four_words) {
                Some(why) => format!("{VERDICT_CHANGES}. {why}"),
                None => VERDICT_CHANGES.to_owned(),
            },
            candidate: match &v.gate_four {
                Some(GateFour::Gap(g)) => Some(g.candidate.clone()),
                _ => None,
            },
        });
    }
    MeasuredWhen {
        title: "7. When each figure was measured, and what would change it".to_owned(),
        items,
        lines: vec![format!(
            "This report was made on {}.",
            day(&input.generated_at)
        )],
    }
}

/// What would change any measured verdict.
const VERDICT_CHANGES: &str =
    "a new open model family, a price change, a prompt change or a doubling of volume";

/// The decimals points are printed with.
const POINT_DECIMALS: usize = 1;

/// A fraction as points with [`POINT_DECIMALS`] decimals: `-0.072464` is `-7.2`.
fn points(fraction: f64) -> String {
    format!("{:.*}", POINT_DECIMALS, fraction * 100.0)
}

/// A lower bound against minus the margin: how far below it, or within the margin. A gap that
/// rounds to zero is said as under the rounding step, never as 0.0.
fn against_floor(lower: f64, margin: f64) -> String {
    if lower < -margin {
        let gap = points(-margin - lower);
        if gap == points(0.0) {
            let step = 10f64.powi(-(POINT_DECIMALS as i32));
            format!(
                "less than {:.*} points below minus the margin",
                POINT_DECIMALS, step
            )
        } else {
            format!("{gap} points below minus the margin")
        }
    } else {
        "within the margin".to_owned()
    }
}

/// Why gate 4 decided a verdict, in its own figures.
fn gate_four_words(g: &GateFour) -> String {
    let GateFour::Gap(g) = g else {
        return "Gate 4 decided this verdict: its result was unstable between repeats, the first \
                candidate in the testing order passing the margin on one repeat and failing it on \
                the other, so no gap is stated."
            .to_owned();
    };
    let slice = g
        .worst_slice
        .as_ref()
        .map(|s| {
            format!(
                ", and {} points on its worst slice, {} ({}), {}",
                points(s.lower),
                s.name,
                plural(s.cases as usize, "case", "cases"),
                against_floor(s.lower, g.margin)
            )
        })
        .unwrap_or_default();
    format!(
        "Gate 4 decided this verdict: the margin is {} points; the first untuned candidate in the \
         testing order that failed, {}, has a {}% interval for its difference with the current \
         model whose lower bound is {} points on the whole set ({}), {}{slice}.",
        points(g.margin),
        g.candidate,
        (g.level * 100.0).round(),
        points(g.lower),
        plural(g.cases as usize, "case", "cases"),
        against_floor(g.lower, g.margin)
    )
}

/// What ties the measuring job's record to this audit, beyond its own word: the distinct SHA-256
/// digests of the files it says the job kept, against those of the predictions `answers import`
/// checked and stored in this audit's store. Two kept files with one digest count once.
fn job_tie(r: &DeletionPrinted, predictions: &[String]) -> String {
    let kept: BTreeSet<&str> = r.kept.iter().map(|k| k.sha256.as_str()).collect();
    let matched = kept
        .iter()
        .filter(|k| predictions.iter().any(|p| p == *k))
        .count();
    const AGAINST: &str =
        "the predictions files that answers import checked and stored for this audit";
    const NOTHING: &str = "so nothing this report can check ties the record to this audit";
    let digests = format!(
        "The files the record says the job kept have {}",
        plural(
            kept.len(),
            "distinct SHA-256 digest",
            "distinct SHA-256 digests"
        )
    );
    match (kept.len(), matched) {
        (0, _) => format!("The record lists no file the job kept, {NOTHING}."),
        _ if predictions.is_empty() => format!(
            "{digests}, and answers import stored no predictions for this audit to compare with, \
             {NOTHING}."
        ),
        (1, 0) => format!("{digests}, which matches none of {AGAINST}, {NOTHING}."),
        (1, _) => format!("{digests}, which matches one of {AGAINST}."),
        (_, 0) => format!("{digests}, none of which matches any of {AGAINST}, {NOTHING}."),
        (_, m) => format!(
            "{digests}, {} of which {} one of {AGAINST}.",
            thousands(m as i64),
            if m == 1 { "matches" } else { "match" }
        ),
    }
}

/// When a record says it finished, or that it has not.
fn finished_words(r: &DeletionPrinted) -> String {
    r.finished_at
        .as_deref()
        .map_or("not finished".to_owned(), |f| {
            format!("finished {}", day(f))
        })
}

fn record_lines(r: &DeletionPrinted, predictions: &[String]) -> Vec<String> {
    let job = r.record == RecordOf::MeasuringJob;
    let verified = if r.all_verified { "yes" } else { "no" };
    let head = if job {
        format!(
            "The measuring job's deletion record is in {}: it says the job started {}, {}, and \
             ran {}; every deletion {REPORTED} verified: {verified}.",
            r.path,
            day(&r.started_at),
            finished_words(r),
            job_place(r)
        )
    } else {
        format!(
            "Close's deletion record is in {}: started {}, {}; every deletion verified: \
             {verified}.",
            r.path,
            day(&r.started_at),
            finished_words(r)
        )
    };
    let mut lines = vec![head];
    if job {
        lines.push(
            "This report cannot check who wrote this record, where, or what it says was deleted: \
             its deletions and their checks are printed as the record's own claim."
                .to_owned(),
        );
        if let Some(id) = &r.job_id {
            lines.push(format!(
                "The record names job {id}, which nothing else in this folder records."
            ));
        }
        lines.push(job_tie(r, predictions));
    }
    if r.key_source.as_deref() == Some("environment") {
        lines.push(
            "The store's key came from CLEDION_AUDIT_KEY, not from a file in the folder, so close \
             did not delete it: the company deletes it where it keeps it."
                .to_owned(),
        );
    }
    for d in &r.deleted {
        lines.push(format!(
            "{}: {}{}, {}, {}{}.",
            if job {
                "The record lists as deleted"
            } else {
                "Deleted"
            },
            d.what,
            d.bytes
                .map(|b| format!(" ({} bytes)", thousands(b as i64)))
                .unwrap_or_default(),
            d.how,
            match (job, d.verified) {
                (true, true) => format!("{REPORTED} verified gone"),
                (true, false) => format!("{REPORTED} not verified"),
                (false, true) => "verified gone".to_owned(),
                (false, false) => "not verified".to_owned(),
            },
            d.evidence
                .as_deref()
                .map(|e| format!(" (check: {})", plain(e)))
                .unwrap_or_default()
        ));
    }
    let files = plural(r.kept.len(), "file", "files");
    let bytes = thousands(r.kept.iter().map(|k| k.bytes).sum::<u64>() as i64);
    let each = if r.kept.len() == 1 { "" } else { "each " };
    lines.push(match (job, r.kept.is_empty()) {
        (true, true) => "Kept: the record lists no file the job brought back.".to_owned(),
        (false, true) => "Kept: no file.".to_owned(),
        (true, false) => format!(
            "Kept: the record says the job brought {files} ({bytes} bytes) back to the audit \
             folder, {each}named with its SHA-256 in report.json."
        ),
        (false, false) => format!(
            "Kept: {files} ({bytes} bytes) close keeps for the company (cards, test sets, \
             answers, labels, verdicts and the report), {each}named with its SHA-256 in \
             report.json."
        ),
    });
    if !r.left_in_place.is_empty() {
        let paths: Vec<&str> = r.left_in_place.iter().map(|l| l.path.as_str()).collect();
        lines.push(format!(
            "Left in place: {} close did not write, so did not delete: {}.",
            plural(r.left_in_place.len(), "file", "files"),
            paths.join(", ")
        ));
    }
    lines
}

fn not_printed_line(n: &RecordNotPrinted) -> String {
    format!(
        "{} in {} {} ({}), so it is not printed: it is no evidence of a deletion.",
        record_name(n.record),
        n.path,
        if n.code == DELETED_FILE_PRESENT {
            "says a file was deleted and verified gone that the folder still holds"
        } else {
            "breaks a rule its writer keeps"
        },
        n.code
    )
}

/// `privacy = "strict" and content = "none"`, as `audit.toml` names them.
fn settings_words(s: &ReadSettings) -> String {
    format!(
        "privacy = \"{}\" and content = \"{}\"",
        s.privacy.word(),
        s.content.word()
    )
}

/// The settings each source was read with, by the store's record of each read, finished or not.
fn read_settings_lines(input: &Input) -> Vec<String> {
    let (recorded, unrecorded): (Vec<&SourceRead>, Vec<&SourceRead>) =
        input.sources.iter().partition(|s| !s.reads().is_empty());
    let runs: Vec<&ReadSettings> = recorded.iter().flat_map(|s| s.reads()).collect();
    let settings: BTreeSet<(PrivacySetting, ContentSetting)> =
        runs.iter().map(|r| (r.privacy, r.content)).collect();
    let mut lines = Vec::new();
    match settings.len() {
        0 => {}
        1 => {
            let reads: u64 = runs.iter().map(|r| r.reads).sum();
            lines.push(format!(
                "Every read the store records, finished or not, used audit.toml's {}: {}.",
                settings_words(runs[0]),
                plural(reads as usize, "read", "reads")
            ));
        }
        _ => {
            let each: Vec<String> = recorded
                .iter()
                .map(|s| {
                    let said: Vec<String> = s
                        .reads()
                        .iter()
                        .map(|r| {
                            format!(
                                "{} ({})",
                                settings_words(r),
                                plural(r.reads as usize, "read", "reads")
                            )
                        })
                        .collect();
                    format!("{}: {}", s.name, said.join(", then "))
                })
                .collect();
            lines.push(format!(
                "The reads used different settings of audit.toml, by the store's record of each \
                 read, finished or not: {}.",
                each.join("; ")
            ));
        }
    }
    let unrecorded: Vec<&str> = unrecorded.iter().map(|s| s.name.as_str()).collect();
    if !unrecorded.is_empty() {
        lines.push(format!(
            "The store records no read of {}, so the settings {} read with are not known.",
            and_list(&unrecorded),
            if unrecorded.len() == 1 {
                "it was"
            } else {
                "they were"
            }
        ));
    }
    lines
}

/// A folder's path with each control, bidi or other invisible character written as its code
/// point (`[U+202E]`), so a hand-made name cannot read as another on either page.
fn visible(path: &str) -> String {
    path.chars()
        .map(|c| {
            if crate::pdf::invisible(c) {
                format!("[U+{:04X}]", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// What reached the audit beside the job's record when no verdict was made: the imports whose
/// list holds a case, whose predictions may carry the speed the job measured. The store keeps no
/// speed, so it is said only where they carry one.
fn without_a_verdict(input: &Input) -> String {
    match input.imports_holding_cases {
        0 if input.imported_predictions.is_empty() => {
            "No verdict has been made and answers import stored no predictions, so no measured \
             speed reached this audit: the record shows only what it says the job made and \
             deleted."
                .to_owned()
        }
        0 => "No verdict has been made yet, and no predictions answers import stored list a case \
              to settle, so the store holds none of a measuring job's answers."
            .to_owned(),
        1 => "No verdict has been made yet, but answers import stored 1 import of a measuring \
              job's predictions whose list holds cases to settle: the job's answers, and the \
              speed it measured where its predictions carry one, reached this audit that way."
            .to_owned(),
        n => format!(
            "No verdict has been made yet, but answers import stored {} imports of measuring \
             jobs' predictions whose lists hold cases to settle: their answers, and the speed \
             each job measured where its predictions carry one, reached this audit that way.",
            thousands(n as i64)
        ),
    }
}

pub(super) fn data_handling(input: &Input, not_printed: Vec<RecordNotPrinted>) -> DataHandling {
    let calls_read: u64 = input.sources.iter().map(|s| s.calls).sum();
    let items_redacted: u64 = input.sources.iter().map(|s| s.redacted).sum();
    let with_content = calls_with_content(input);
    let mut lines = Vec::new();
    let read: Vec<String> = input
        .sources
        .iter()
        .map(|s| {
            format!(
                "{}, of kind {}, {}",
                s.name,
                s.kind,
                plural(s.calls as usize, "call", "calls")
            )
        })
        .collect();
    lines.push(if read.is_empty() {
        "Read: no source.".to_owned()
    } else {
        format!(
            "Read: {}; {} in all.",
            read.join("; "),
            plural(calls_read as usize, "call", "calls")
        )
    });
    lines.push(format!(
        "Redacted before anything was stored: {} (secrets at every level; email addresses and \
         phone numbers too where a read ran at the strict level).",
        plural(items_redacted as usize, "item", "items")
    ));
    lines.extend(read_settings_lines(input));
    let cleared_calls = cleared(input);
    lines.push(if with_content > 0 {
        format!(
            "Redacted prompt and answer content was stored for {} of {}, in the encrypted store; \
             close deletes it with the store.",
            thousands(with_content as i64),
            plural(calls_read as usize, "call", "calls")
        )
    } else if none_held(input) {
        "The store holds no prompt or answer content.".to_owned()
    } else {
        "No call the store still holds keeps prompt or answer content.".to_owned()
    });
    if cleared_calls > 0 {
        lines.push(format!(
            "Reads with content = \"none\" cleared the content earlier reads stored from {}.",
            plural(cleared_calls as usize, "call", "calls")
        ));
    }
    let holding = input.imports_holding_cases;
    if holding > 0 {
        lines.push(format!(
            "Of the measuring job's answers, the encrypted store keeps only those in the \
             settlement {} of {} cases to settle, with the input of each listed case; close \
             deletes them with the store.",
            if holding == 1 { "queue" } else { "queues" },
            plural(
                holding as usize,
                "answers import whose list holds",
                "answers imports whose lists hold"
            )
        ));
    }
    if input.settled_answers > 0 {
        lines.push(format!(
            "People's answers remain in the encrypted store: {} that settle import stored, one \
             for each case each person settled; close deletes them with the store.",
            plural(input.settled_answers as usize, "answer", "answers")
        ));
    }
    if !input.predictions_kept.is_empty() {
        let files: Vec<String> = input
            .predictions_kept
            .iter()
            .map(|f| format!("{}, {} bytes", visible(&f.path), thousands(f.bytes as i64)))
            .collect();
        lines.push(format!(
            "These predictions files are in the folders where answers import keeps the measuring \
             job's answers it checked, answers/<process>/<labelling id>/, and close removes them \
             and the copies verdict makes, as an answer may echo a secret (a verdict keeps their \
             hash); this report names them by path and size and does not read them, so it does \
             not show that answers import wrote each one: {}.",
            files.join("; ")
        ));
    }
    if input.frozen_cases > 0 {
        lines.push(format!(
            "Cases frozen into test sets remain in the encrypted store: {}, each counted once for \
             every set version that holds it; close deletes them with the store.",
            thousands(input.frozen_cases as i64)
        ));
    }
    if input.outbox.is_empty() {
        lines.push("The outbox is empty.".into());
    } else {
        let total: u64 = input.outbox.iter().map(|s| s.bytes).sum();
        lines.push(format!(
            "In the outbox, for the measuring job, once the outbox review is done: {}, {} bytes.",
            plural(input.outbox.len(), "file", "files"),
            thousands(total as i64)
        ));
        for s in &input.outbox {
            lines.push(format!(
                "Outbox: {}{}, {} bytes, sha256 {}.",
                s.path,
                s.cases
                    .map(|c| format!(", {}", plural(c as usize, "case", "cases")))
                    .unwrap_or_default(),
                thousands(s.bytes as i64),
                s.sha256.get(..12).unwrap_or(&s.sha256)
            ));
        }
        if input.job_record.is_some() {
            lines.push(
                "The measuring job's record names no set by path or digest, so this report does \
                 not say which of these files went to a job."
                    .to_owned(),
            );
        }
    }
    lines.push(
        "Two deletion records belong to an audit: the measuring job's \
         (measuring-job/deletion-record.json) covers what the job made for its run, in the \
         company's own AWS account or on its own GPU; close's (deletion-record.json) covers the \
         store and the files on this machine."
            .to_owned(),
    );
    let job_unreadable = not_printed
        .iter()
        .find(|n| n.record == RecordOf::MeasuringJob);
    match (&input.job_record, job_unreadable) {
        (Some(r), _) => {
            lines.extend(record_lines(r, &input.imported_predictions));
            if input.verdicts.is_empty() {
                lines.push(without_a_verdict(input));
            }
        }
        (None, Some(n)) => lines.push(not_printed_line(n)),
        (None, None) => lines.push(
            "The measuring job's deletion record (measuring-job/deletion-record.json) is not in \
             the folder: no measuring job's record was imported, so none shows where a set went."
                .to_owned(),
        ),
    }
    let close_unreadable = not_printed.iter().find(|n| n.record == RecordOf::Close);
    match (&input.close_record, close_unreadable) {
        (Some(r), _) => lines.extend(record_lines(r, &input.imported_predictions)),
        (None, Some(n)) => lines.push(not_printed_line(n)),
        (None, None) if input.key_from_environment => lines.push(
            "Close has not run yet: it deletes the store and writes deletion-record.json, handed \
             over with this report. The store's key comes from CLEDION_AUDIT_KEY, not from a file \
             in the folder, so close does not delete it: the company deletes it where it keeps \
             it."
            .to_owned(),
        ),
        (None, None) => lines.push(
            "Close has not run yet: it deletes the store and its key, and writes \
             deletion-record.json, handed over with this report."
                .to_owned(),
        ),
    }
    DataHandling {
        title: "8. The data-handling record".to_owned(),
        calls_read,
        items_redacted,
        calls_with_content: with_content,
        predictions_imported: Some(holding),
        settled_answers: Some(input.settled_answers),
        left: input.outbox.clone(),
        close_record: input.close_record.clone(),
        job_record: input.job_record.clone(),
        not_printed,
        lines,
    }
}
