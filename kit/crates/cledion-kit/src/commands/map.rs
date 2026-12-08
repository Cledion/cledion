//! `map`: the window's AI processes as `map/map.json` and an offline `map/map.html`.

use cledion_audit::map::rank::MappedOnly;
use cledion_audit::map::{
    self, CallsLeftOut, EstimatedVerdict, Flag, MapJudgement, OutOfScope, OutputKind, Ranking,
};
use cledion_audit::money::{MoneyDefaults, ProcessChoice};
use cledion_audit::page::{self, ms, share as percent, Block, Page, Section, Table, EMPTY};
use cledion_audit::report::per_day;
use cledion_db::{Inventory, ProcessRow};
use cledion_engine::Engine;
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::commands::{facts, money as money_file, money_defaults, usd, Audit};
use crate::failure::{cannot_write, refused, Failure, Outcome};
use crate::folder::Write;
use crate::records::{pretty, MapFile, MAP_KIND, MAP_VERSION};
use crate::Done;

fn row(p: &ProcessRow) -> Vec<String> {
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
        usd(p.monthly_cost_usd),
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

fn flags_table(flags: &[Flag]) -> Table {
    let mut table = Table::new(
        &["Process", "Flag", "At stake a month", "What it means"],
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

fn ranking_blocks(r: &Ranking) -> Vec<Block> {
    let mut measurable = Table::new(
        &[
            "Rank",
            "Process",
            "Cost a month",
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
        &["Process", "Cost a month", "Output", "Why it is mapped only"],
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

/// The map's page, through the page writer the audit report uses, with the map's `judgement`
/// when it made one.
pub fn html(map: &MapFile, judgement: Option<&MapJudgement>) -> String {
    let inv: &Inventory = &map.inventory;
    let mut table = Table::new(
        &[
            "Process",
            "Key",
            "Requests a day",
            "Cost a month",
            "Cost known",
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
        table.row(row(p));
    }
    let mut sections = vec![Section {
        title: "Processes".into(),
        blocks: vec![Block::Table(table)],
    }];
    if !map.calls_left_out.is_empty() {
        sections.push(Section {
            title: "Calls left out of the counts".into(),
            blocks: vec![
                Block::Para(
                    "These calls hold a value no count may hold, so the flags and the ranking \
                     below count none of them; the table above counts every call."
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
                    vec![Block::Table(flags_table(&j.flags))]
                },
            });
            sections.push(Section {
                title: "What to measure".into(),
                blocks: ranking_blocks(&j.ranking),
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
            "{} days ending {}: {} calls, {:.1} requests a day, {} a month across {} processes.",
            inv.window_days,
            map.window_end,
            inv.traces,
            inv.requests_per_day,
            usd(inv.monthly_cost_usd),
            inv.processes.len()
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
    let (facts, left_out) = facts::facts(engine, inventory, end, &thresholds.labels)?;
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

/// The map of the window's processes, as `map` writes it to `map/map.json`, and its judgement.
/// The money defaults are read once, for the estimates and for the hash the file records.
pub fn build(audit: &Audit, engine: &Engine) -> Outcome<(MapFile, MapJudgement)> {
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
    };
    Ok((file, judged))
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
    let (map, judged) = build(audit, engine)?;
    let json_path = folder.map_json();
    let html_path = folder.map_html();
    folder.write(&json_path, &pretty(&map)?, Write::Replace, "map.json")?;
    folder.write(
        &html_path,
        html(&map, Some(&judged)).as_bytes(),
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
    if money_removed {
        lines.push(format!(
            "removed {}, made from the map this one replaces: run money again",
            money_file::FILE
        ));
    }
    for p in &inv.processes {
        lines.push(format!(
            "  {}  {:.1} a day  {} a month  card: {}  outcome: {}",
            p.key,
            p.requests_per_day,
            usd(p.monthly_cost_usd),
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
    lines.push(judged.ranking.proposal.clone());
    Ok(Done {
        result: json!({
            "files": [folder.rel(&json_path), folder.rel(&html_path)],
            "removed": if money_removed { vec![money_file::FILE] } else { Vec::new() },
            "processes": inv.processes.iter().map(|p| json!({
                "key": p.key, "label": p.label, "requests_per_day": p.requests_per_day,
                "monthly_cost_usd": p.monthly_cost_usd, "card_status": p.card_status,
            })).collect::<Vec<_>>(),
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
        for page in [html(&map, None), html(&map, Some(&judged))] {
            assert!(!page.contains("<script>") && !page.contains("<b>x</b>"));
            assert!(page.contains("&lt;script&gt;") && page.contains("prompt:a&quot;b"));
            assert!(
                !page.contains("http://") && !page.contains("https://") && !page.contains("src=")
            );
            assert!(page.contains("$1.50"));
            assert!(page.contains("Calls left out of the counts") && page.contains("333"));
        }
        let page = html(&map, Some(&judged));
        assert!(page.contains("What to measure") && page.contains("errors and retries"));
        assert!(page.matches("&lt;script&gt;").count() >= 8, "{page}");
        assert!(!page.contains("arrive with the next version"));
    }
}
