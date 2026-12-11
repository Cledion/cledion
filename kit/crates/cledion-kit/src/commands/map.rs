//! `map`: the window's AI processes as `map/map.json` and an offline `map/map.html`.

use cledion_audit::map::facts::{in_money_month, month_words};
use cledion_audit::map::rank::MappedOnly;
use cledion_audit::map::{
    self, CallsLeftOut, EstimatedVerdict, Flag, MapJudgement, OutOfScope, OutputKind, Ranking,
};
use cledion_audit::money::{MoneyDefaults, ProcessChoice};
use cledion_audit::page::{self, ms, share as percent, Block, Page, Section, Table, EMPTY};
use cledion_audit::report::{day, per_day};
use cledion_audit::standalone::ScanProcess;
use cledion_db::{Inventory, ProcessRow};
use cledion_engine::Engine;
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::commands::{facts, money as money_file, money_defaults, scanned, usd, Audit};
use crate::failure::{cannot_write, refused, Failure, Outcome};
use crate::folder::Write;
use crate::records::{pretty, MapFile, MAP_KIND, MAP_VERSION};
use crate::Done;

/// The window's first and last call (RFC 3339): every rate a day is over the days between them.
pub struct Observed {
    pub first: String,
    pub last: String,
}

/// The window's first and last call, from its processes' first and last calls, compared as
/// times; `None` while the window holds no call.
pub fn observed(inv: &Inventory) -> Option<Observed> {
    fn at(t: &str) -> Option<(OffsetDateTime, &str)> {
        OffsetDateTime::parse(t, &Rfc3339).ok().map(|at| (at, t))
    }
    let first = inv
        .processes
        .iter()
        .filter_map(|p| at(&p.first_seen))
        .min()?;
    let last = inv
        .processes
        .iter()
        .filter_map(|p| at(&p.last_seen))
        .max()?;
    Some(Observed {
        first: first.1.to_owned(),
        last: last.1.to_owned(),
    })
}

/// The days the rates are over, said as the map and the report say them: `observed from 8 Nov
/// 2026 to 10 Nov 2026 (2.0 days)`.
pub fn observed_words(o: &Observed, days: f64) -> String {
    format!(
        "observed from {} to {} ({days:.1} days)",
        day(&o.first),
        day(&o.last)
    )
}

/// A cost per 30 days at the window's rate, as the store's inventory counts it, in the money
/// model's month of `hours_a_month` hours: the one month every page and line shows.
pub fn a_month(per_30_days: Option<f64>, hours_a_month: f64) -> Option<f64> {
    per_30_days.map(|c| in_money_month(c, hours_a_month))
}

/// The calls of a process with no known cost (a call that records no token counts, a local model
/// the price list leaves out, a failed call with no tokens, a model it does not hold): they add
/// nothing to its cost, and are never priced at the average of the others.
pub fn unpriced_calls(p: &ProcessRow) -> i64 {
    let calls = p.requests.max(0);
    calls - (calls as f64 * p.cost_coverage).round() as i64
}

/// A column's head for a cost a month, with its month: `Cost a month (730 hours)`.
fn cost_head(what: &str, hours_a_month: f64) -> String {
    format!("{what} ({})", month_words(hours_a_month))
}

fn row(p: &ProcessRow, hours_a_month: f64) -> Vec<String> {
    let models = p
        .models
        .iter()
        .map(|m| format!("{} ({})", m.model, percent(m.share)))
        .collect::<Vec<_>>()
        .join(", ");
    vec![
        p.label.clone(),
        p.key.clone(),
        per_day(p.requests_per_day),
        usd(a_month(p.monthly_cost_usd, hours_a_month)),
        percent(p.cost_coverage),
        models,
        format!("{} / {}", ms(p.latency_p50_ms), ms(p.latency_p95_ms)),
        percent(p.error_rate),
        percent(p.duplicate_rate),
        p.card_status.as_deref().unwrap_or("none").to_string(),
    ]
}

/// A code as words: `worth_measuring` → `worth measuring`.
fn words(v: impl serde::Serialize) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.replace('_', " ")))
        .unwrap_or_default()
}

fn flags_table(flags: &[Flag], hours_a_month: f64) -> Table {
    let stake = cost_head("At stake a month", hours_a_month);
    let mut table = Table::new(
        &["Process", "Flag", &stake, "What it means"],
        &[false, false, true, false],
    );
    for f in flags {
        table.row(vec![
            f.process_key.clone(),
            words(f.kind),
            f.effect_usd_month.map_or_else(
                || EMPTY.to_owned(),
                |r| format!("{} to {}", usd(Some(r.low)), usd(Some(r.high))),
            ),
            f.effect.clone(),
        ]);
    }
    table
}

/// The ranking's tables; its costs are already the money model's month.
fn ranking_blocks(r: &Ranking, hours_a_month: f64) -> Vec<Block> {
    let cost = cost_head("Cost a month", hours_a_month);
    let mut measurable = Table::new(
        &[
            "Rank",
            "Process",
            &cost,
            "Output",
            "Task shape",
            "Estimated outcome",
            "Cases people settle",
            "Why",
        ],
        &[true, false, true, false, false, false, true, false],
    );
    for p in &r.measurable {
        let e = &p.estimate;
        measurable.row(vec![
            p.rank.to_string(),
            p.process_key.clone(),
            usd(p.monthly_cost_usd),
            words(p.output),
            words(e.shape),
            e.verdict.map_or_else(
                || "none".to_owned(),
                |v| format!("{}, {}", words(v), e.premise),
            ),
            p.people_settle_expected.to_string(),
            e.reason.clone(),
        ]);
    }
    let mut mapped = Table::new(
        &["Process", &cost, "Output", "Why it is mapped only"],
        &[false, true, false, false],
    );
    for m in &r.mapped_only {
        mapped.row(vec![
            m.process_key.clone(),
            usd(m.monthly_cost_usd),
            words(m.output),
            m.reasons.iter().map(words).collect::<Vec<_>>().join(", "),
        ]);
    }
    vec![
        Block::Para(r.proposal.clone()),
        Block::Sub("Measurable, by cost a month".into()),
        Block::Table(measurable),
        Block::Sub("Mapped only".into()),
        Block::Table(mapped),
    ]
}

fn left_out_table(left: &[CallsLeftOut]) -> Table {
    let mut table = Table::new(
        &["Process", "Calls left out", "Of its calls", "Why"],
        &[false, true, true, false],
    );
    for l in left {
        table.row(vec![
            l.process_key.clone(),
            l.calls.to_string(),
            l.of_calls.to_string(),
            l.reasons
                .iter()
                .map(|r| r.words())
                .collect::<Vec<_>>()
                .join("; "),
        ]);
    }
    table
}

/// What `map` and its page say while the store holds no call at all.
pub const NO_TRACES: &str = "No traces have been read yet, so nothing here is measured or \
                             estimated: read the traces first (cledion-audit read), then map \
                             again.";

/// What `map` says while the store holds `stored` calls and none in the window of `days` days
/// ending `end`: the window, not the reading, is what to check.
pub fn none_in_window(stored: u64, days: i64, end: &str) -> String {
    format!(
        "the store holds {stored} {}, none in the {days} days ending {}, so nothing is measured or \
         estimated: check the window (window_end in audit.toml), then map again",
        if stored == 1 { "call" } else { "calls" },
        day(end)
    )
}

/// Every call the store holds, in the window or not: none means no trace has been read, as the
/// report's summary decides it.
pub fn stored_calls(engine: &Engine) -> Outcome<u64> {
    Ok(engine
        .db()
        .stored_counts()
        .map_err(cledion_engine::EngineError::from)?
        .iter()
        .map(|c| c.calls)
        .sum())
}

/// The sentence that names the processes a code scan found while no trace has been read.
pub const FOUND_BY_SCAN: &str = "found by the scan, not measured yet";

/// The map's page, through the page writer the audit report uses, with the map's `judgement`
/// when it made one. Every cost a month on it is the money model's month of `hours_a_month`
/// hours, named in each column's head. While the store holds no call it says so, and lists the
/// processes `found_by_scan`, each in its repository, as found by the scan, not measured yet;
/// while it holds `stored` calls and none in the window, it says to check the window.
pub fn html(
    map: &MapFile,
    judgement: Option<&MapJudgement>,
    hours_a_month: f64,
    found_by_scan: &[ScanProcess],
    stored: u64,
) -> String {
    let inv: &Inventory = &map.inventory;
    let judgement = judgement.filter(|_| inv.traces > 0);
    let cost = cost_head("Cost a month", hours_a_month);
    let mut table = Table::new(
        &[
            "Process",
            "Key",
            "Calls a day",
            &cost,
            "Calls priced",
            "Models",
            "Latency p50 / p95",
            "Errors",
            "Repeated inputs",
            "Card",
        ],
        &[
            false, false, true, true, true, false, true, true, true, false,
        ],
    );
    for p in &inv.processes {
        table.row(row(p, hours_a_month));
    }
    let mut sections = vec![Section {
        title: "Processes".into(),
        blocks: vec![
            Block::Para(format!(
                "A month on this page is {} ({:.1} days), the money model's month: each cost a \
                 month is the rate a day times {:.1}, the rate a day being over the days from the \
                 window's first call to its last. A cost counts only the calls with a known \
                 price: a call without one (a call that records no token counts, a local model \
                 the price list leaves out, a failed call with no tokens) adds nothing, and Calls \
                 priced gives the share that have one.",
                month_words(hours_a_month),
                hours_a_month / 24.0,
                hours_a_month / 24.0
            )),
            Block::Table(table),
        ],
    }];
    if inv.traces == 0 && stored > 0 {
        let said = none_in_window(stored, inv.window_days, &map.window_end);
        let mut said_chars = said.chars();
        let said: String = said_chars
            .next()
            .map(|c| c.to_ascii_uppercase())
            .into_iter()
            .chain(said_chars)
            .collect();
        sections[0]
            .blocks
            .insert(0, Block::Para(format!("{said}.")));
    } else if inv.traces == 0 {
        sections[0].blocks.insert(0, Block::Para(NO_TRACES.into()));
        if !found_by_scan.is_empty() {
            let mut found = Table::new(&["Process", "Repository"], &[false, false]);
            for p in found_by_scan {
                found.row(vec![p.process_key.clone(), p.repository.clone()]);
            }
            sections.push(Section {
                title: "Found by the scan, not measured yet".into(),
                blocks: vec![
                    Block::Para(
                        "The code scan found these processes. No trace of them has been read, \
                         so they have no cost, flag or estimate yet: put a tracer in each, read \
                         its traces, then map again."
                            .into(),
                    ),
                    Block::Table(found),
                ],
            });
        }
    }
    if !map.calls_left_out.is_empty() {
        sections.push(Section {
            title: "Calls left out of the counts".into(),
            blocks: vec![
                Block::Para(
                    "These calls hold a value no count may hold, so the flags and the ranking \
                     below count none of them. A call left out for its process's or model's \
                     name, its tokens, its cost or its latency adds nothing to any cost: the \
                     table above counts it among its calls, as a call without a known price. A \
                     process left out whole because its counts do not hold together keeps its \
                     cost in the table above, and is named here."
                        .into(),
                ),
                Block::Table(left_out_table(&map.calls_left_out)),
            ],
        });
    }
    let footer = match judgement {
        Some(j) => {
            sections.push(Section {
                title: "Flags".into(),
                blocks: if j.flags.is_empty() {
                    vec![Block::Para("No process raised a flag.".into())]
                } else {
                    vec![Block::Table(flags_table(&j.flags, hours_a_month))]
                },
            });
            sections.push(Section {
                title: "What to measure".into(),
                blocks: ranking_blocks(&j.ranking, hours_a_month),
            });
            "Counts per process, never per person. Every outcome here is estimated, not \
             measured: it holds only if quality holds on the company's own cases."
        }
        None => {
            "Counts per process, never per person. This map holds no flags and no ranking of \
             what to measure."
        }
    };
    page::render_html(&Page {
        title: format!("AI process map: {}", map.audit),
        meta: format!(
            "{} days ending {}: {} calls, {:.1} calls a day, {} a month ({}) across {} \
             processes{}.",
            inv.window_days,
            map.window_end,
            inv.traces,
            inv.requests_per_day,
            usd(a_month(inv.monthly_cost_usd, hours_a_month)),
            month_words(hours_a_month),
            inv.processes.len(),
            observed(inv).map_or_else(String::new, |o| format!(
                "; calls {}",
                observed_words(&o, inv.covered_days)
            ))
        ),
        sections,
        footer: footer.into(),
    })
}

/// Keeps in a choice only the candidate it is priced with, else its first, which says why none
/// is: the one every page and the report show. The others' figures are not shown anywhere.
fn shown_only(choice: &mut ProcessChoice) {
    let shown = choice.chosen.unwrap_or(0);
    if shown < choice.candidates.len() {
        let kept = choice.candidates.swap_remove(shown);
        choice.candidates = vec![kept];
        choice.chosen = choice.chosen.map(|_| 0);
    }
}

/// The flags and the ranking of the store's processes, and the calls left out of the counts:
/// the map's judgement of the facts counted from the store, with the bundled thresholds and
/// estimates and the money `defaults` given.
pub fn judge(
    audit: &Audit,
    engine: &Engine,
    inventory: &Inventory,
    defaults: &MoneyDefaults,
) -> Outcome<(MapJudgement, Vec<CallsLeftOut>)> {
    let end = audit
        .config
        .window_end()?
        .unwrap_or_else(OffsetDateTime::now_utc);
    let thresholds = map::thresholds::bundled().map_err(|e| refused(e.code(), e.to_string()))?;
    let estimates = map::estimates::bundled().map_err(|e| refused(e.code(), e.to_string()))?;
    let (facts, left_out) = facts::facts(
        engine,
        inventory,
        end,
        &thresholds.labels,
        defaults.hours_a_month,
    )?;
    let mut judged = map::judge(&facts, &thresholds, &estimates, defaults)
        .map_err(|e| refused(e.code(), e.to_string()))?;
    let ranking = &mut judged.ranking;
    // A process none of whose calls can be counted has no usable case: mapped only.
    for left in left_out.iter().filter(|l| l.calls == l.of_calls) {
        ranking.mapped_only.push(MappedOnly {
            process_key: left.process_key.clone(),
            monthly_cost_usd: None,
            output: OutputKind::Unknown,
            verdict: EstimatedVerdict::OutOfScope,
            reasons: vec![OutOfScope::TooFewCases],
        });
    }
    ranking.mapped_only.sort_by(|a, b| {
        b.monthly_cost_usd
            .unwrap_or(-1.0)
            .total_cmp(&a.monthly_cost_usd.unwrap_or(-1.0))
            .then(a.process_key.cmp(&b.process_key))
    });
    for p in &mut ranking.measurable {
        if let Some(choice) = &mut p.estimate.money {
            shown_only(choice);
        }
    }
    Ok((judged, left_out))
}

/// The map of the window's processes, as `map` writes it to `map/map.json`, its judgement, and
/// the money model's hours a month every page shows its costs in. The money defaults are read
/// once, for the estimates, for the hash the file records and for that month.
pub fn build(audit: &Audit, engine: &Engine) -> Outcome<(MapFile, MapJudgement, f64)> {
    let config = &audit.config;
    let inventory = engine.inventory(None)?;
    let (defaults, defaults_file) = money_defaults(&audit.folder)?;
    let (judged, calls_left_out) = judge(audit, engine, &inventory, &defaults)?;
    let reads = engine.read_records()?;
    let now = cledion_engine::Clock::System.iso();
    let value = |v: Result<Value, _>| v.map_err(|_| Failure::Unexpected { kind: "json" });
    let file = MapFile {
        schema_version: MAP_VERSION.into(),
        kind: MAP_KIND.into(),
        audit: config.name.clone(),
        generated_at: now.clone(),
        window_end: config.window_end.clone().unwrap_or(now),
        inventory,
        flags: Some(value(serde_json::to_value(&judged.flags))?),
        ranking: Some(value(serde_json::to_value(&judged.ranking))?),
        money_defaults_file: Some(defaults_file),
        money_defaults_sha256: Some(defaults.file().sha256),
        reads: Some(reads.len() as u64),
        last_read: reads.last().map(|r| r.id.clone()),
        calls_left_out,
        month_hours: None,
    };
    Ok((file, judged, defaults.hours_a_month))
}

/// The map as `map/map.json` holds it: its inventory's costs a month are in the money model's
/// month of `hours_a_month` hours, the month `map` prints and every page shows, as its flags and
/// ranking are.
pub fn as_written(map: &MapFile, hours_a_month: f64) -> MapFile {
    let mut file = map.clone();
    file.month_hours = Some(hours_a_month);
    for p in &mut file.inventory.processes {
        p.monthly_cost_usd = a_month(p.monthly_cost_usd, hours_a_month);
    }
    file.inventory.monthly_cost_usd = a_month(file.inventory.monthly_cost_usd, hours_a_month);
    file
}

/// A process's outcome as the terminal line gives it.
fn outcome(r: &Ranking, key: &str) -> String {
    if let Some(p) = r.measurable.iter().find(|p| p.process_key == key) {
        return p.estimate.verdict.map_or_else(
            || "none".to_owned(),
            |v| format!("{} (estimated)", words(v)),
        );
    }
    r.mapped_only
        .iter()
        .find(|m| m.process_key == key)
        .map_or_else(
            || "none".to_owned(),
            |m| {
                let why: Vec<String> = m.reasons.iter().map(words).collect();
                format!("out of scope ({})", why.join(", "))
            },
        )
}

pub fn run(audit: &Audit, engine: &Engine) -> Outcome<Done> {
    let folder = &audit.folder;
    let (map, judged, hours) = build(audit, engine)?;
    // While no call is read from any source, the processes a code scan found are named, as not
    // measured yet. Calls read but none in the window are another case: the window is checked.
    let stored = stored_calls(engine)?;
    let no_traces = stored == 0;
    let none_in_the_window = map.inventory.traces == 0 && !no_traces;
    let found = if no_traces {
        scanned::found_by_scan(folder)?
    } else {
        Vec::new()
    };
    let json_path = folder.map_json();
    let html_path = folder.map_html();
    folder.write(
        &json_path,
        &pretty(&as_written(&map, hours))?,
        Write::Replace,
        "map.json",
    )?;
    folder.write(
        &html_path,
        html(&map, Some(&judged), hours, &found, stored).as_bytes(),
        Write::Replace,
        "map.html",
    )?;
    // The money file holds figures taken from the map this one replaces: removed, never left to
    // stand beside a map it was not made from.
    let money_path = folder.path(money_file::FILE);
    let money_removed = match std::fs::remove_file(&money_path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(cannot_write(money_file::FILE)(e)),
    };

    let inv = &map.inventory;
    let mut lines = vec![format!(
        "{} processes, {} calls in {} days; written map/map.json and map/map.html",
        inv.processes.len(),
        inv.traces,
        inv.window_days
    )];
    let seen = observed(inv);
    if let Some(o) = &seen {
        lines.push(format!(
            "calls {}: every rate a day and cost a month is over those days",
            observed_words(o, inv.covered_days)
        ));
    }
    if money_removed {
        lines.push(format!(
            "removed {}, made from the map this one replaces: run money again",
            money_file::FILE
        ));
    }
    for p in &inv.processes {
        let unpriced = unpriced_calls(p);
        lines.push(format!(
            "  {}  {:.1} calls a day  {} a month ({}{})  card: {}  outcome: {}",
            p.key,
            p.requests_per_day,
            usd(a_month(p.monthly_cost_usd, hours)),
            month_words(hours),
            if unpriced > 0 {
                format!("; {unpriced} of {} calls unpriced", p.requests)
            } else {
                String::new()
            },
            p.card_status.as_deref().unwrap_or("none"),
            outcome(&judged.ranking, &p.key)
        ));
    }
    for l in &map.calls_left_out {
        lines.push(format!(
            "  left out of the counts: {}  {} of {} calls ({})",
            l.process_key,
            l.calls,
            l.of_calls,
            l.reasons.iter().map(words).collect::<Vec<_>>().join(", ")
        ));
    }
    for f in &judged.flags {
        lines.push(format!("  flag: {}  {}", f.process_key, words(f.kind)));
    }
    if no_traces {
        // No estimate is made from nothing: no proposal, which would say none is worth measuring.
        lines.push(
            "no traces have been read yet, so nothing is measured or estimated: read the traces \
             first (cledion-audit read)"
                .to_owned(),
        );
        lines.extend(
            found
                .iter()
                .map(|p| format!("{FOUND_BY_SCAN}: {}", p.named())),
        );
    } else if none_in_the_window {
        // Nor from calls outside the window: the window is what to check.
        lines.push(none_in_window(stored, inv.window_days, &map.window_end));
    } else {
        lines.push(judged.ranking.proposal.clone());
    }
    Ok(Done {
        result: json!({
            "found_by_scan": scanned::found_json(&found),
            "stored_calls": stored,
            "files": [folder.rel(&json_path), folder.rel(&html_path)],
            "removed": if money_removed { vec![money_file::FILE] } else { Vec::new() },
            "processes": inv.processes.iter().map(|p| json!({
                "key": p.key, "label": p.label, "requests_per_day": p.requests_per_day,
                "calls_per_day": p.requests_per_day,
                "monthly_cost_usd": a_month(p.monthly_cost_usd, hours),
                "unpriced_calls": unpriced_calls(p),
                "card_status": p.card_status,
            })).collect::<Vec<_>>(),
            "month_hours": hours,
            "observed": seen.map(|o| json!({
                "first_call_at": o.first, "last_call_at": o.last, "days": inv.covered_days,
            })),
            "traces": inv.traces,
            "window_days": inv.window_days,
            "flags": &map.flags,
            "ranking": &map.ranking,
            "calls_left_out": &map.calls_left_out,
        }),
        lines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTILE: &str = "<script>alert(1)</script>";

    fn inventory() -> Inventory {
        Inventory {
            window_days: 30,
            covered_days: 30.0,
            traces: 1,
            requests_per_day: 1.0,
            monthly_cost_usd: None,
            processes: vec![ProcessRow {
                key: "prompt:a\"b".into(),
                label: "<b>x</b>".into(),
                requests: 1,
                requests_per_day: 1.0,
                tokens_in_avg: None,
                tokens_out_avg: None,
                monthly_cost_usd: Some(1.5),
                cost_coverage: 1.0,
                models: vec![],
                latency_p50_ms: None,
                latency_p95_ms: None,
                error_rate: 0.0,
                duplicate_rate: 0.0,
                prompt_versions: vec![],
                card_status: None,
                verdict: None,
                first_seen: "2026-11-01T00:00:00Z".into(),
                last_seen: "2026-11-02T00:00:00Z".into(),
            }],
        }
    }

    /// A judgement whose every string a page prints is `HOSTILE`, in both new tables.
    fn hostile_judgement() -> MapJudgement {
        serde_json::from_value(json!({
            "kind": map::KIND, "schema_version": map::SCHEMA_VERSION,
            "flags": [{
                "process_key": HOSTILE, "kind": "errors_and_retries", "evidence": [],
                "thresholds": [], "effect_usd_month": {"low": 1.0, "high": 2.0},
                "effect": HOSTILE, "models": [HOSTILE], "source": null
            }],
            "ranking": {
                "measurable": [{
                    "rank": 1, "process_key": HOSTILE, "monthly_cost_usd": 3.0,
                    "output": "label", "rule_checkable": true, "test_set_cases": 300,
                    "people_settle_expected": 30,
                    "estimate": {
                        "verdict": "worth_measuring", "premise": HOSTILE, "shape": "label",
                        "candidates": [], "money": null, "reason": HOSTILE, "reason_code": null
                    }
                }],
                "mapped_only": [{
                    "process_key": HOSTILE, "monthly_cost_usd": null, "output": "free_text",
                    "verdict": "out_of_scope", "reasons": ["free_text_output"]
                }],
                "proposed": [HOSTILE],
                "proposal": HOSTILE
            }
        }))
        .unwrap()
    }

    fn map_file() -> MapFile {
        MapFile {
            schema_version: MAP_VERSION.into(),
            kind: MAP_KIND.into(),
            audit: HOSTILE.into(),
            generated_at: "2026-12-05T12:00:00Z".into(),
            window_end: "2026-12-05T12:00:00Z".into(),
            inventory: inventory(),
            flags: None,
            ranking: None,
            money_defaults_file: None,
            money_defaults_sha256: None,
            reads: None,
            last_read: None,
            calls_left_out: Vec::new(),
            month_hours: None,
        }
    }

    #[test]
    fn the_page_escapes_every_value_and_loads_nothing() {
        let mut map = map_file();
        map.calls_left_out = vec![CallsLeftOut {
            process_key: HOSTILE.into(),
            calls: 3,
            of_calls: 333,
            reasons: vec![map::LeftOutWhy::ModelNameNotPlain],
        }];
        let judged = hostile_judgement();
        for page in [
            html(&map, None, 730.0, &[], 1),
            html(&map, Some(&judged), 730.0, &[], 1),
        ] {
            assert!(!page.contains("<script>") && !page.contains("<b>x</b>"));
            assert!(page.contains("&lt;script&gt;") && page.contains("prompt:a&quot;b"));
            assert!(
                !page.contains("http://") && !page.contains("https://") && !page.contains("src=")
            );
            // $1.50 per 30 days is $1.52 in the money model's month of 730 hours.
            assert!(page.contains("$1.52") && !page.contains("$1.50"));
            assert!(page.contains("Cost a month (730 hours)"));
            assert!(page.contains("Calls left out of the counts") && page.contains("333"));
        }
        let page = html(&map, Some(&judged), 730.0, &[], 1);
        assert!(page.contains("What to measure") && page.contains("errors and retries"));
        assert!(page.matches("&lt;script&gt;").count() >= 8, "{page}");
        assert!(!page.contains("arrive with the next version"));
    }
}
