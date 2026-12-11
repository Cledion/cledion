//! The map's facts (`cledion.map_facts`), counted from the store over the audit's window: what
//! `cledion_audit::map` judges. Counts and lengths per process and model only, never per person.
//!
//! Counted as `map::facts` defines them, from the calls each source holds:
//! - a call holding a value no fact may hold (a name that is not plain, a token count, cost or
//!   latency out of range) is left out of every count, and so is every call of a process whose
//!   counts still do not hold together; [`CallsLeftOut`] says how many and why;
//! - a request is one trace; a retry is a call that repeats, in its trace, the input of an
//!   earlier call that failed (in `retried_calls` when it did not fail itself, in `error_calls`
//!   when it did); a request has several calls when it holds more than one call besides retries;
//! - repeated inputs are the inventory's (counted by each input's keyed fingerprint, with or
//!   without content), less the retries; when a call of the process is left out, they are the
//!   repeats among the stored inputs of the calls kept;
//! - the output is the kind every recorded reply of a call that did not fail shares: a label when
//!   each is one value within the thresholds' `labels` limits, spaces allowed; free text when
//!   they are of several kinds; `unknown` only when none is recorded; it is rule-checkable when
//!   it is a label or JSON;
//! - an input holds media when a message holds an image, audio, video or file block, in the
//!   shapes the readers keep: a typed block, a Gemini part with inline or file data, or a
//!   Converse block named by its kind;
//! - usable cases are the calls with both input and reply recorded;
//! - the cost, the latency, the requests a month and the window's days are the inventory's; when
//!   a call is left out, the cost and the latency are counted again from the calls kept, as the
//!   inventory counts them; a cost counts only the calls with a known cost, a process's and a
//!   model's alike;
//! - the shared prefix and the input's share of the cost are not counted (`None`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use cledion_audit::map::facts::{self as map_facts, caps, check_process};
use cledion_audit::map::thresholds::Labels;
use cledion_audit::map::{
    plain_name, CallsLeftOut, LeftOutWhy, MapFacts, ModelUse, OutputKind, ProcessFacts, SourceSpan,
};
use cledion_db::{Inventory, ProcessRow};
use cledion_engine::Engine;
use cledion_traces::TraceRow;
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::failure::Outcome;

/// The process a call belongs to, as the inventory groups it.
fn key_of(row: &TraceRow) -> String {
    match row.prompt_name.as_deref().filter(|n| !n.is_empty()) {
        Some(name) => format!("prompt:{name}"),
        None => row
            .process_key
            .clone()
            .unwrap_or_else(|| "unkeyed".to_owned()),
    }
}

fn at(t: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(t, &Rfc3339).ok()
}

/// A call's model as the facts name it: `unknown` when the source gives none, or a blank one.
fn model_of(row: &TraceRow) -> &str {
    row.model
        .as_deref()
        .filter(|m| !m.trim().is_empty())
        .unwrap_or("unknown")
}

/// Why a call cannot be counted, if it cannot: it holds a value no fact may hold.
fn left_out(key: &str, row: &TraceRow) -> Option<LeftOutWhy> {
    let tokens = |t: Option<i64>| t.is_some_and(|t| t < 0 || t as f64 > caps::TOKENS);
    if !plain_name(key) {
        Some(LeftOutWhy::ProcessKeyNotPlain)
    } else if !plain_name(model_of(row)) {
        Some(LeftOutWhy::ModelNameNotPlain)
    } else if tokens(row.tokens_in) || tokens(row.tokens_out) {
        Some(LeftOutWhy::TokensOutOfRange)
    } else if row
        .cost_usd
        .is_some_and(|c| !(c.is_finite() && (0.0..=caps::USD_MONTH).contains(&c)))
    {
        Some(LeftOutWhy::CostOutOfRange)
    } else if row
        .latency_ms
        .is_some_and(|ms| ms < 0 || ms as f64 > caps::MS)
    {
        Some(LeftOutWhy::LatencyOutOfRange)
    } else {
        None
    }
}

/// What one reply is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reply<'a> {
    Json,
    Label(&'a str),
    Text,
    ToolCalls,
}

fn reply<'a>(v: &'a Value, labels: &Labels) -> Reply<'a> {
    match v {
        Value::Object(o) if o.contains_key("tool_calls") => Reply::ToolCalls,
        Value::Object(_) | Value::Array(_) => Reply::Json,
        Value::String(s) => {
            let t = s.trim();
            if matches!(
                serde_json::from_str::<Value>(t),
                Ok(Value::Object(_) | Value::Array(_))
            ) {
                Reply::Json
            } else if !t.is_empty()
                && t.chars().count() <= labels.max_chars
                && !t.chars().any(char::is_control)
            {
                Reply::Label(t)
            } else {
                Reply::Text
            }
        }
        _ => Reply::Text,
    }
}

fn output_kind(replies: &[Value], labels: &Labels) -> OutputKind {
    let kinds: Vec<Reply> = replies.iter().map(|r| reply(r, labels)).collect();
    if kinds.is_empty() {
        return OutputKind::Unknown;
    }
    let values: Option<BTreeSet<&str>> = kinds
        .iter()
        .map(|r| match r {
            Reply::Label(v) => Some(*v),
            _ => None,
        })
        .collect();
    if let Some(values) = values {
        return if values.len() <= labels.max_values {
            OutputKind::Label
        } else {
            OutputKind::FreeText
        };
    }
    if kinds.iter().all(|r| *r == Reply::Json) {
        OutputKind::Json
    } else if kinds.iter().all(|r| *r == Reply::ToolCalls) {
        OutputKind::ToolCalls
    } else {
        // Free text, or replies of several kinds: recorded, and no rule checks them all.
        OutputKind::FreeText
    }
}

/// Whether one content block of a message is an image, audio, video or a file.
fn media_block(b: &Value) -> bool {
    // Anthropic's and OpenAI's blocks, typed.
    const TYPES: [&str; 6] = [
        "image",
        "image_url",
        "input_image",
        "audio",
        "input_audio",
        "input_file",
    ];
    // Gemini's parts with data in them or named by a URI, both spellings of its REST API.
    const GEMINI: [&str; 4] = ["inlineData", "inline_data", "fileData", "file_data"];
    // Bedrock Converse's blocks, keyed by what they hold.
    const CONVERSE: [&str; 4] = ["image", "video", "audio", "document"];
    let Some(o) = b.as_object() else {
        return false;
    };
    if o.get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| TYPES.contains(&t))
    {
        return true;
    }
    if let Some(data) = GEMINI
        .iter()
        .filter_map(|k| o.get(*k))
        .find(|d| d.is_object())
    {
        // A part of a text type is text; any other, or one that names no type, is not.
        let mime = data
            .get("mimeType")
            .or_else(|| data.get("mime_type"))
            .and_then(Value::as_str)
            .unwrap_or("");
        return !mime.trim().to_ascii_lowercase().starts_with("text/");
    }
    CONVERSE
        .iter()
        .any(|k| o.get(*k).is_some_and(Value::is_object))
}

fn media(input: &str) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(input) else {
        return false;
    };
    let messages = v.get("messages").and_then(Value::as_array);
    messages.into_iter().flatten().any(|m| {
        m.get("content")
            .and_then(Value::as_array)
            .is_some_and(|blocks| blocks.iter().any(media_block))
    })
}

/// Nearest-rank percentile `q`, as the inventory takes its percentiles; `None` when nothing is
/// known.
fn percentile(mut xs: Vec<i64>, q: f64) -> Option<i64> {
    if xs.is_empty() {
        return None;
    }
    xs.sort_unstable();
    let rank = ((q * xs.len() as f64).ceil() as usize).clamp(1, xs.len());
    Some(xs[rank - 1])
}

/// Nearest-rank median; 0 when nothing is known.
fn median(xs: Vec<i64>) -> f64 {
    percentile(xs, 0.5).map_or(0.0, |x| x.max(0) as f64)
}

struct Call<'a> {
    row: &'a TraceRow,
    source: usize,
    started: OffsetDateTime,
}

/// What a process's facts take from the inventory, or count again from the calls kept when one
/// of its calls is left out.
enum Whole<'a> {
    /// Every call is counted: the inventory's row for the process.
    Inventory(&'a ProcessRow),
    /// Some calls are left out: the figures come from the calls kept alone.
    Kept,
}

/// The facts of one process from the calls it counts, oldest first.
fn process(
    key: &str,
    calls: &[&Call],
    whole: Whole,
    covered_days: f64,
    sources: &[String],
    labels: &Labels,
) -> ProcessFacts {
    let n = calls.len() as u64;
    let per_month = 30.0 / covered_days;
    let mut traces: BTreeMap<&str, Vec<&Call>> = BTreeMap::new();
    for c in calls {
        traces
            .entry(c.row.external_trace_id.as_str())
            .or_default()
            .push(c);
    }
    let (mut retried, mut failed_retries, mut several) = (0_u64, 0_u64, 0_u64);
    let mut per_minute: HashMap<i64, u64> = HashMap::new();
    for in_trace in traces.values() {
        let mut failed_inputs: BTreeSet<&str> = BTreeSet::new();
        let mut retries = 0_u64;
        for c in in_trace {
            let input = c.row.input_json.as_deref();
            if input.is_some_and(|i| failed_inputs.contains(i)) {
                retries += 1;
                if c.row.is_error {
                    failed_retries += 1;
                } else {
                    retried += 1;
                }
            }
            if let (Some(i), true) = (input, c.row.is_error) {
                failed_inputs.insert(i);
            }
        }
        if in_trace.len() as u64 - retries > 1 {
            several += 1;
        }
        if let Some(first) = in_trace.first() {
            *per_minute
                .entry(first.started.unix_timestamp().div_euclid(60))
                .or_default() += 1;
        }
    }
    let (duplicates, latency_p95_ms, monthly_cost_usd) = match whole {
        Whole::Inventory(inv) => (
            (inv.duplicate_rate * inv.requests.max(0) as f64).round() as u64,
            inv.latency_p95_ms,
            inv.monthly_cost_usd,
        ),
        Whole::Kept => {
            let inputs: Vec<&str> = calls
                .iter()
                .filter_map(|c| c.row.input_json.as_deref())
                .collect();
            let distinct: BTreeSet<&str> = inputs.iter().copied().collect();
            let costs: Vec<f64> = calls.iter().filter_map(|c| c.row.cost_usd).collect();
            // Only the calls with a known cost count, as the inventory counts them.
            let cost = (!costs.is_empty()).then(|| costs.iter().sum::<f64>() * per_month);
            (
                (inputs.len() - distinct.len()) as u64,
                percentile(
                    calls.iter().filter_map(|c| c.row.latency_ms).collect(),
                    0.95,
                ),
                cost,
            )
        }
    };
    let requests = traces.len() as u64;
    let errors = calls.iter().filter(|c| c.row.is_error).count() as u64;
    let replies: Vec<Value> = calls
        .iter()
        .filter(|c| !c.row.is_error)
        .filter_map(|c| c.row.output_json.as_deref())
        .filter_map(|o| serde_json::from_str(o).ok())
        .collect();
    let output = output_kind(&replies, labels);
    let tokens_in: Vec<i64> = calls.iter().filter_map(|c| c.row.tokens_in).collect();
    let tokens_out: Vec<i64> = calls.iter().filter_map(|c| c.row.tokens_out).collect();
    let mut models: BTreeMap<&str, (u64, Option<f64>)> = BTreeMap::new();
    for c in calls {
        let m = models.entry(model_of(c.row)).or_default();
        m.0 += 1;
        if let Some(usd) = c.row.cost_usd {
            m.1 = Some(m.1.unwrap_or(0.0) + usd);
        }
    }
    let mut oldest: BTreeMap<usize, OffsetDateTime> = BTreeMap::new();
    for c in calls {
        oldest.entry(c.source).or_insert(c.started);
    }
    ProcessFacts {
        process_key: key.to_owned(),
        requests,
        calls: n,
        requests_with_several_calls: several,
        repeated_input_calls: duplicates.saturating_sub(retried + failed_retries),
        error_calls: errors,
        retried_calls: retried,
        input_tokens_p50: median(tokens_in.clone()),
        input_tokens_max: tokens_in.iter().copied().max().unwrap_or(0).max(0) as u64,
        output_tokens_p50: median(tokens_out),
        shared_prefix_tokens: None,
        output,
        rule_checkable: matches!(output, OutputKind::Json | OutputKind::Label),
        media_input: calls
            .iter()
            .filter_map(|c| c.row.input_json.as_deref())
            .any(media),
        usable_cases: calls
            .iter()
            .filter(|c| c.row.input_json.is_some() && c.row.output_json.is_some())
            .count() as u64,
        requests_month: requests as f64 * per_month,
        peak_rps: per_minute.values().copied().max().unwrap_or(0) as f64 / 60.0,
        latency_p95_ms: latency_p95_ms.filter(|ms| *ms > 0).map(|ms| ms as f64),
        monthly_cost_usd,
        monthly_input_cost_usd: None,
        models: models
            .into_iter()
            .map(|(model, (calls, usd))| ModelUse {
                model: model.to_owned(),
                calls,
                monthly_cost_usd: usd.map(|u| u * per_month),
            })
            .collect(),
        sources: oldest
            .into_iter()
            .filter_map(|(i, t)| {
                let kind = sources.get(i)?;
                Some(SourceSpan {
                    kind: kind.clone(),
                    plan: None,
                    oldest_trace_at: t.format(&Rfc3339).ok()?,
                })
            })
            .collect(),
    }
}

/// One process's facts from its calls, oldest first, and the calls left out of them: `None` for
/// the facts when no call can be counted.
fn counted(
    p: &ProcessRow,
    calls: &[Call],
    covered_days: f64,
    sources: &[String],
    labels: &Labels,
) -> (Option<ProcessFacts>, Option<CallsLeftOut>) {
    let mut why: BTreeSet<LeftOutWhy> = BTreeSet::new();
    let kept: Vec<&Call> = calls
        .iter()
        .filter(|c| match left_out(&p.key, c.row) {
            Some(w) => {
                why.insert(w);
                false
            }
            None => true,
        })
        .collect();
    let whole = if why.is_empty() {
        Whole::Inventory(p)
    } else {
        Whole::Kept
    };
    let facts = (!kept.is_empty())
        .then(|| process(&p.key, &kept, whole, covered_days, sources, labels))
        .filter(|f| {
            let holds = check_process(f).is_ok();
            if !holds {
                why.insert(LeftOutWhy::CountsOutOfRange);
            }
            holds
        });
    let left = match &facts {
        Some(f) => calls.len() as u64 - f.calls,
        None => calls.len() as u64,
    };
    let left_out = (left > 0).then(|| CallsLeftOut {
        process_key: p.key.clone(),
        calls: left,
        of_calls: calls.len() as u64,
        reasons: why.into_iter().collect(),
    });
    (facts, left_out)
}

/// The facts of every process of `inventory`, from the calls of the window ending at `end`, and
/// the calls left out of them, by process. Every figure a month is in the money model's month of
/// `hours_a_month` hours, the month every output gives.
pub fn facts(
    engine: &Engine,
    inventory: &Inventory,
    end: OffsetDateTime,
    labels: &Labels,
    hours_a_month: f64,
) -> Outcome<(MapFacts, Vec<CallsLeftOut>)> {
    let end = end.to_offset(time::UtcOffset::UTC);
    let since = end - Duration::days(inventory.window_days);
    let sources = engine.trace_sources()?;
    let kinds: Vec<String> = sources.iter().map(|s| s.kind.clone()).collect();
    let mut rows: Vec<(usize, TraceRow)> = Vec::new();
    for (i, s) in sources.iter().enumerate() {
        rows.extend(engine.source_traces(&s.id)?.into_iter().map(|r| (i, r)));
    }
    let mut by_process: BTreeMap<String, Vec<Call>> = BTreeMap::new();
    for (source, row) in &rows {
        let Some(started) = at(&row.started_at) else {
            continue;
        };
        if started < since || started > end {
            continue;
        }
        by_process.entry(key_of(row)).or_default().push(Call {
            row,
            source: *source,
            started,
        });
    }
    let mut processes = Vec::new();
    let mut calls_left_out = Vec::new();
    for p in &inventory.processes {
        let Some(calls) = by_process.get_mut(&p.key) else {
            continue;
        };
        calls.sort_by(|a, b| {
            a.started
                .cmp(&b.started)
                .then(a.row.external_span_id.cmp(&b.row.external_span_id))
        });
        let (facts, left) = counted(p, calls, inventory.covered_days, &kinds, labels);
        processes.extend(facts);
        calls_left_out.extend(left);
    }
    let read_at = engine
        .read_records()?
        .iter()
        .filter_map(|r| at(&r.read_at))
        .max()
        .unwrap_or(end);
    // Counted per 30 days, as the inventory counts, then put in the money model's month once.
    let counted = MapFacts {
        kind: map_facts::KIND.to_owned(),
        schema_version: map_facts::SCHEMA_VERSION.to_owned(),
        read_at: read_at
            .to_offset(time::UtcOffset::UTC)
            .format(&Rfc3339)
            .unwrap_or_default(),
        covered_days: inventory.covered_days,
        month_hours: None,
        processes,
    };
    Ok((
        map_facts::in_money_months(&counted, hours_a_month),
        calls_left_out,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn labels() -> Labels {
        Labels::default()
    }

    /// A call of `trace` at minute `minute` of 2026-11-29, a label reply, nothing failed.
    fn row(trace: &str, span: usize, minute: i64) -> TraceRow {
        TraceRow {
            external_trace_id: trace.to_owned(),
            external_span_id: format!("span-{span:05}"),
            process_key: Some("name:p".into()),
            prompt_name: None,
            prompt_version: None,
            span_name: None,
            provider: Some("anthropic".into()),
            model: Some("claude-haiku-5".into()),
            system_text: None,
            input_json: Some(
                json!({"messages": [{"role": "user", "content": format!("case {span}")}]})
                    .to_string(),
            ),
            tools_json: None,
            output_json: Some(json!("invoice").to_string()),
            tokens_in: Some(800),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(2),
            cost_usd: Some(0.01),
            latency_ms: Some(700),
            is_error: false,
            split_group: None,
            user_group: None,
            session_group: None,
            redaction_count: 0,
            started_at: format!("2026-11-29T{:02}:{:02}:00Z", minute / 60, minute % 60),
        }
    }

    fn inventory_row(calls: usize, duplicates: usize) -> ProcessRow {
        ProcessRow {
            key: "name:p".into(),
            label: "p".into(),
            requests: calls as i64,
            requests_per_day: 1.0,
            tokens_in_avg: None,
            tokens_out_avg: None,
            monthly_cost_usd: Some(3.0),
            cost_coverage: 1.0,
            models: vec![],
            latency_p50_ms: Some(700),
            latency_p95_ms: Some(700),
            error_rate: 0.0,
            duplicate_rate: duplicates as f64 / calls.max(1) as f64,
            prompt_versions: vec![],
            card_status: None,
            verdict: None,
            first_seen: "2026-11-29T00:00:00Z".into(),
            last_seen: "2026-11-29T23:00:00Z".into(),
        }
    }

    /// The facts of `rows`, one source, a 30-day window; the inventory's repeats `duplicates`.
    fn facts_of(
        rows: &[TraceRow],
        duplicates: usize,
    ) -> (Option<ProcessFacts>, Option<CallsLeftOut>) {
        let calls: Vec<Call> = rows
            .iter()
            .map(|r| Call {
                row: r,
                source: 0,
                started: at(&r.started_at).unwrap(),
            })
            .collect();
        counted(
            &inventory_row(rows.len(), duplicates),
            &calls,
            30.0,
            &["otel".to_owned()],
            &labels(),
        )
    }

    fn counted_facts(rows: &[TraceRow], duplicates: usize) -> ProcessFacts {
        let (facts, left) = facts_of(rows, duplicates);
        assert!(left.is_none(), "{left:?}");
        facts.unwrap()
    }

    #[test]
    fn a_request_is_a_trace_and_several_calls_in_one_are_counted() {
        let mut rows: Vec<TraceRow> = (0..4).map(|i| row(&format!("t{i}"), i, i as i64)).collect();
        rows.push(row("t0", 10, 0));
        let f = counted_facts(&rows, 0);
        assert_eq!(
            (f.requests, f.calls, f.requests_with_several_calls),
            (4, 5, 1)
        );
    }

    #[test]
    fn a_retry_of_a_failed_call_is_counted_apart_from_repeats_and_several_calls() {
        let mut failed = row("t0", 0, 0);
        failed.is_error = true;
        let mut retry = row("t0", 1, 0);
        retry.input_json = failed.input_json.clone();
        let mut failed_again = row("t1", 2, 1);
        failed_again.is_error = true;
        let mut failed_retry = row("t1", 3, 1);
        failed_retry.is_error = true;
        failed_retry.input_json = failed_again.input_json.clone();
        let rows = [failed, retry, failed_again, failed_retry, row("t2", 4, 2)];
        // The inventory counts both retries as repeated inputs, and one more repeat.
        let f = counted_facts(&rows, 3);
        assert_eq!(f.retried_calls, 1);
        assert_eq!(f.error_calls, 3);
        assert_eq!(
            f.repeated_input_calls, 1,
            "the inventory's repeats less the retries"
        );
        assert_eq!(
            f.requests_with_several_calls, 0,
            "a retry is not a second call"
        );
    }

    #[test]
    fn the_token_medians_are_nearest_rank_and_the_largest_input_is_kept() {
        let mut rows: Vec<TraceRow> = (0..4).map(|i| row(&format!("t{i}"), i, i as i64)).collect();
        for (r, (tokens_in, tokens_out)) in
            rows.iter_mut()
                .zip([(100, 2), (900, 4), (300, 100), (200, 8)])
        {
            r.tokens_in = Some(tokens_in);
            r.tokens_out = Some(tokens_out);
        }
        rows[3].tokens_out = None;
        let f = counted_facts(&rows, 0);
        // Inputs 100, 200, 300, 900: rank ceil(0.5 × 4) = 2. Outputs 2, 4, 100: rank 2.
        assert_eq!((f.input_tokens_p50, f.input_tokens_max), (200.0, 900));
        assert_eq!(f.output_tokens_p50, 4.0);
    }

    #[test]
    fn the_busiest_minute_gives_the_peak_rate() {
        let rows: Vec<TraceRow> = (0..7)
            .map(|i| row(&format!("t{i}"), i, if i < 6 { 5 } else { 9 }))
            .collect();
        let f = counted_facts(&rows, 0);
        assert_eq!(f.peak_rps, 6.0 / 60.0);
    }

    #[test]
    fn each_source_gives_its_oldest_call() {
        let rows: Vec<TraceRow> = (0..3)
            .map(|i| row(&format!("t{i}"), i, 60 * i as i64))
            .collect();
        let calls: Vec<Call> = rows
            .iter()
            .enumerate()
            .map(|(i, r)| Call {
                row: r,
                source: usize::from(i > 0),
                started: at(&r.started_at).unwrap(),
            })
            .collect();
        let (f, _) = counted(
            &inventory_row(3, 0),
            &calls,
            30.0,
            &["otel".to_owned(), "langsmith".to_owned()],
            &labels(),
        );
        let spans: Vec<(String, String)> = f
            .unwrap()
            .sources
            .into_iter()
            .map(|s| (s.kind, s.oldest_trace_at))
            .collect();
        assert_eq!(
            spans,
            [
                ("otel".to_owned(), "2026-11-29T00:00:00Z".to_owned()),
                ("langsmith".to_owned(), "2026-11-29T01:00:00Z".to_owned())
            ]
        );
    }

    #[test]
    fn the_models_and_their_costs_are_counted_per_model() {
        let mut rows: Vec<TraceRow> = (0..3).map(|i| row(&format!("t{i}"), i, i as i64)).collect();
        rows[2].model = Some("claude-opus-5".into());
        rows[2].cost_usd = None;
        let f = counted_facts(&rows, 0);
        let models: Vec<(&str, u64, Option<f64>)> = f
            .models
            .iter()
            .map(|m| (m.model.as_str(), m.calls, m.monthly_cost_usd))
            .collect();
        assert_eq!(
            models,
            [
                ("claude-haiku-5", 2, Some(0.02)),
                ("claude-opus-5", 1, None)
            ]
        );
    }

    #[test]
    fn labels_may_hold_spaces_and_a_mix_of_kinds_is_free_text() {
        let kind = |replies: &[Value]| output_kind(replies, &labels());
        assert_eq!(
            kind(&[json!("invoice"), json!("credit note"), json!("invoice")]),
            OutputKind::Label
        );
        assert_eq!(kind(&[json!({"a": 1}), json!([1])]), OutputKind::Json);
        assert_eq!(
            kind(&[json!("invoice"), json!({"a": 1})]),
            OutputKind::FreeText
        );
        assert_eq!(kind(&[json!("x".repeat(65))]), OutputKind::FreeText);
        let many: Vec<Value> = (0..21).map(|i| json!(format!("value {i}"))).collect();
        assert_eq!(kind(&many), OutputKind::FreeText);
        assert_eq!(kind(&many[..20]), OutputKind::Label);
        assert_eq!(kind(&[json!("two\nlines")]), OutputKind::FreeText);
        assert_eq!(kind(&[]), OutputKind::Unknown);
        let tight = Labels {
            max_chars: 5,
            max_values: 1,
        };
        assert_eq!(
            output_kind(&[json!("credit note")], &tight),
            OutputKind::FreeText
        );
        assert_eq!(
            output_kind(&[json!("a"), json!("b")], &tight),
            OutputKind::FreeText
        );
    }

    #[test]
    fn media_is_seen_in_every_shape_the_readers_keep() {
        let input = |block: Value| {
            json!({"messages": [{"role": "user", "content": [{"text": "Read it."}, block]}]})
                .to_string()
        };
        for block in [
            json!({"type": "image", "source": {"type": "base64", "data": "x"}}),
            json!({"type": "input_audio", "input_audio": {"data": "x"}}),
            json!({"inlineData": {"mimeType": "image/png", "data": "x"}}),
            json!({"inline_data": {"mime_type": "audio/wav", "data": "x"}}),
            json!({"fileData": {"mimeType": "video/mp4", "fileUri": "gs://b/v.mp4"}}),
            json!({"fileData": {"fileUri": "gs://b/scan"}}),
            json!({"image": {"format": "png", "source": {"bytes": "x"}}}),
            json!({"video": {"format": "mp4", "source": {"bytes": "x"}}}),
            json!({"document": {"format": "pdf", "name": "scan", "source": {"bytes": "x"}}}),
        ] {
            assert!(media(&input(block.clone())), "{block}");
        }
        for block in [
            json!({"text": "Only text."}),
            json!({"inlineData": {"mimeType": "text/plain", "data": "x"}}),
            json!({"type": "text", "text": "image"}),
        ] {
            assert!(!media(&input(block.clone())), "{block}");
        }
    }

    #[test]
    fn a_call_out_of_range_is_left_out_and_nothing_counts_it() {
        let mut rows: Vec<TraceRow> = (0..4).map(|i| row(&format!("t{i}"), i, i as i64)).collect();
        rows[1].model = Some("m".repeat(250));
        rows[1].cost_usd = Some(500.0);
        rows[2].tokens_in = Some(9_000_000_000);
        rows[3].latency_ms = Some(9_000_000);
        rows[3].cost_usd = Some(700.0);
        let (f, left) = facts_of(&rows, 2);
        let f = f.unwrap();
        assert_eq!((f.calls, f.requests), (1, 1));
        assert_eq!(f.models.len(), 1);
        assert_eq!(f.input_tokens_max, 800);
        // The cost and the latency are the kept call's, not the inventory's.
        assert_eq!(f.monthly_cost_usd, Some(0.01));
        assert_eq!(f.latency_p95_ms, Some(700.0));
        assert_eq!(
            f.repeated_input_calls, 0,
            "the inventory's repeats count left-out calls"
        );
        let left = left.unwrap();
        assert_eq!((left.calls, left.of_calls), (3, 4));
        assert_eq!(
            left.reasons,
            [
                LeftOutWhy::ModelNameNotPlain,
                LeftOutWhy::TokensOutOfRange,
                LeftOutWhy::LatencyOutOfRange
            ]
        );
    }

    #[test]
    fn a_process_whose_name_is_not_plain_counts_no_call() {
        let rows: Vec<TraceRow> = (0..2).map(|i| row(&format!("t{i}"), i, i as i64)).collect();
        let calls: Vec<Call> = rows
            .iter()
            .map(|r| Call {
                row: r,
                source: 0,
                started: at(&r.started_at).unwrap(),
            })
            .collect();
        let mut p = inventory_row(2, 0);
        p.key = "name:bell\u{7}".into();
        let (f, left) = counted(&p, &calls, 30.0, &["otel".to_owned()], &labels());
        assert!(f.is_none());
        let left = left.unwrap();
        assert_eq!((left.calls, left.of_calls), (2, 2));
        assert_eq!(left.reasons, [LeftOutWhy::ProcessKeyNotPlain]);
    }

    #[test]
    fn a_blank_model_is_an_unknown_one() {
        let mut rows: Vec<TraceRow> = (0..2).map(|i| row(&format!("t{i}"), i, i as i64)).collect();
        rows[0].model = Some(" ".into());
        rows[1].model = None;
        let f = counted_facts(&rows, 0);
        assert_eq!(f.models.len(), 1);
        assert_eq!(
            (f.models[0].model.as_str(), f.models[0].calls),
            ("unknown", 2)
        );
    }
}
