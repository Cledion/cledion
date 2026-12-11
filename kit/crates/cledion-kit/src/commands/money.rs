//! `money`: the money model's figures for each process the map priced, taken from `map/map.json`
//! once it is checked against the store and the money defaults (`money-defaults.json` when the
//! folder holds one, else the bundled file), and written to `map/money.json` with the map's and
//! the defaults' hashes, which the report checks. Nothing is measured yet, so each process is
//! priced in the model's estimated mode, if quality holds. Every other process of the map is
//! named, with the map's reason.

use std::collections::BTreeMap;

use cledion_audit::map::facts::month_words;
use cledion_audit::map::rank::RankedProcess;
use cledion_audit::map::Ranking;
use cledion_audit::money::{self, ProcessChoice};
use cledion_audit::page::share;
use cledion_engine::Engine;
use serde_json::json;

use crate::commands::map::unpriced_calls;
use crate::commands::report::checked_map;
use crate::commands::scan::{SCAN_DIR, SCAN_SUFFIX};
use crate::commands::{money_defaults, usd, Audit};
use crate::failure::{refused, Failure, Outcome};
use crate::folder::Write;
use crate::records::{pretty, MoneyFile, NotPriced, MONEY_KIND, MONEY_VERSION};
use crate::Done;

pub const FILE: &str = "map/money.json";

/// What the figure leaves out: `money` prices the calls the store read from traces, never the
/// call sites `scan` finds. The scan is named only when the folder holds one.
const COVERS: &str =
    "the figure covers only the calls read from traces: a process that records none is not in it";
const COVERS_AFTER_A_SCAN: &str =
    "the figure covers only the calls read from traces: put a tracer in each process the scan \
     lists";

/// Whether the audit folder holds a scan file (`scan/<name>.json.sealed`); a link is not one.
fn holds_a_scan(audit: &Audit) -> bool {
    let dir = audit.folder.path(SCAN_DIR);
    let is_dir = std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir());
    is_dir
        && std::fs::read_dir(&dir).is_ok_and(|entries| {
            entries.flatten().any(|e| {
                e.file_type().is_ok_and(|t| t.is_file())
                    && e.file_name().to_string_lossy().ends_with(SCAN_SUFFIX)
            })
        })
}

/// The choice a measurable process is priced with, when a candidate is.
fn priced(p: &RankedProcess) -> Option<&ProcessChoice> {
    p.estimate.money.as_ref().filter(|c| c.chosen.is_some())
}

/// The map's code for why a measurable process has no price.
fn reason_code(p: &RankedProcess) -> &str {
    p.estimate.reason_code.as_deref().unwrap_or("no estimate")
}

/// A code as the map writes it: `too_few_cases`.
fn code(v: impl serde::Serialize) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Each process of the map not priced, in the ranking's order, with the map's reason: a
/// measurable one's code, then the verdict and reasons of each one mapped only.
fn not_priced(r: &Ranking) -> Vec<NotPriced> {
    let measurable = r
        .measurable
        .iter()
        .filter(|p| priced(p).is_none())
        .map(|p| NotPriced {
            process_key: p.process_key.clone(),
            reason: reason_code(p).to_owned(),
        });
    let mapped = r.mapped_only.iter().map(|m| NotPriced {
        process_key: m.process_key.clone(),
        reason: format!(
            "{} ({})",
            code(m.verdict),
            m.reasons.iter().map(code).collect::<Vec<_>>().join(", ")
        ),
    });
    measurable.chain(mapped).collect()
}

/// A saving in dollars, the sign before the dollar sign: `-$1971.70`.
fn saving(v: f64) -> String {
    if v < 0.0 {
        format!("-{}", usd(Some(-v)))
    } else {
        usd(Some(v))
    }
}

/// A priced process's line; its saving is a month of `hours_a_month` hours, as every page's. Its
/// `unpriced` calls of `calls`, those with no known price, are named: today's cost leaves them
/// out, and nothing prices them at the average of the others.
fn line(c: &ProcessChoice, hours_a_month: f64, (unpriced, calls): (i64, i64)) -> String {
    let left_out = if unpriced > 0 {
        format!("; {unpriced} of {calls} calls unpriced, not in today's cost")
    } else {
        String::new()
    };
    let outcome = c
        .outcome
        .and_then(|o| serde_json::to_value(o).ok())
        .and_then(|v| v.as_str().map(|s| s.replace('_', " ")))
        .unwrap_or_else(|| "not priced".to_owned());
    let chosen = c.chosen.and_then(|i| c.candidates.get(i));
    match chosen.and_then(|m| m.cases.as_ref().map(|cases| (m, cases))) {
        Some((m, cases)) => format!(
            "  {}  {}  saving a month ({}) {} / {} / {} (low / expected / high), {} GPU(s) \
             expected; {}{left_out}",
            c.process_key,
            outcome,
            month_words(hours_a_month),
            saving(cases.low.saving_usd_month),
            saving(cases.expected.saving_usd_month),
            saving(cases.high.saving_usd_month),
            match cases.expected.sizing {
                money::CaseSizing::Online(s) => s.gpus.to_string(),
                money::CaseSizing::Batch(_) => "batch".to_owned(),
            },
            m.premise.as_deref().unwrap_or("measured")
        ),
        None => format!(
            "  {}  {}  {}{left_out}",
            c.process_key,
            outcome,
            c.reason_code.as_deref().unwrap_or("")
        ),
    }
}

pub fn run(audit: &Audit, engine: &Engine) -> Outcome<Done> {
    let folder = &audit.folder;
    let inventory = engine.inventory(None)?;
    if inventory.processes.is_empty() {
        return Err(refused(
            "money_no_calls",
            "the store holds no call in the window: run read first",
        ));
    }
    // Read once: the map's figures must have been made with these defaults, and their hash is
    // the one written beside the figures.
    let (defaults, defaults_file) = money_defaults(folder)?;
    let now = cledion_engine::Clock::System.iso();
    let read_at = audit
        .config
        .window_end
        .clone()
        .unwrap_or_else(|| now.clone());
    let map = checked_map(
        folder,
        &audit.config,
        engine,
        &inventory,
        &read_at,
        &defaults,
    )?
    .ok_or_else(|| {
        refused(
            "money_map_missing",
            "map/map.json is missing: run map first, then money",
        )
    })?;
    let Some(judged) = &map.judgement else {
        return Err(refused(
            "map_file_mismatch",
            "map/map.json holds no estimate to price: run map again, then money",
        ));
    };
    // What a process needs before it is measured, and the bar a saving must meet: the map's
    // bundled thresholds and the money defaults' outcome rule, said with the figures.
    let least_cases = cledion_audit::map::thresholds::bundled()
        .map_err(|e| refused(e.code(), e.to_string()))?
        .measurable
        .min_usable_cases;
    let cases = format!(
        "a process is measured from at least {least_cases} usable cases in the window, calls \
         whose input and answer are both recorded"
    );
    let bar = format!(
        "a process is worth measuring when its expected saving a month is at least the larger of \
         {} and {} of today's cost a month, if quality holds",
        usd(Some(defaults.outcome.move_min_usd_month)),
        share(defaults.outcome.move_min_share_of_today)
    );
    let processes: Vec<ProcessChoice> = judged
        .ranking
        .measurable
        .iter()
        .filter_map(priced)
        .cloned()
        .collect();
    if processes.is_empty() {
        let why: Vec<String> = judged
            .ranking
            .measurable
            .iter()
            .map(|p| format!("{}: {}", p.process_key, reason_code(p)))
            .collect();
        return Err(refused(
            "money_nothing_to_price",
            if why.is_empty() {
                format!(
                    "no process is measurable, so the money model has nothing to price: see map \
                     ({cases})"
                )
            } else {
                format!(
                    "the money model priced no process ({}): see map ({cases})",
                    why.join("; ")
                )
            },
        ));
    }
    let file = MoneyFile {
        schema_version: MONEY_VERSION.into(),
        kind: MONEY_KIND.into(),
        audit: audit.config.name.clone(),
        generated_at: now.clone(),
        window_end: audit.config.window_end.clone().unwrap_or(now),
        traces: inventory.traces,
        map_sha256: map.sha256.clone(),
        defaults_sha256: defaults.file().sha256,
        defaults_file,
        processes,
        not_priced: not_priced(&judged.ranking),
    };
    let path = folder.path(FILE);
    folder.write(&path, &pretty(&file)?, Write::Replace, "money.json")?;

    let mut lines = vec![
        format!(
            "{} {} priced with the defaults {} (sha256 {}); written {FILE}",
            file.processes.len(),
            if file.processes.len() == 1 {
                "process"
            } else {
                "processes"
            },
            file.defaults_file,
            file.defaults_sha256.get(..12).unwrap_or_default()
        ),
        if holds_a_scan(audit) {
            COVERS_AFTER_A_SCAN
        } else {
            COVERS
        }
        .to_owned(),
    ];
    // Each priced process's calls with no known price, as the map counts them.
    let unpriced: BTreeMap<&str, (i64, i64)> = inventory
        .processes
        .iter()
        .map(|p| (p.key.as_str(), (unpriced_calls(p), p.requests)))
        .collect();
    let unpriced_of = |key: &str| unpriced.get(key).copied().unwrap_or((0, 0));
    lines.extend(
        file.processes
            .iter()
            .map(|c| line(c, defaults.hours_a_month, unpriced_of(&c.process_key))),
    );
    lines.extend(
        file.not_priced
            .iter()
            .map(|n| format!("  {}  not priced: {}", n.process_key, n.reason)),
    );
    lines.push(format!("the bar: {bar}"));
    if file
        .not_priced
        .iter()
        .any(|n| n.reason.contains("too_few_cases"))
    {
        lines.push(format!("too few cases: {cases}"));
    }
    let processes =
        serde_json::to_value(&file.processes).map_err(|_| Failure::Unexpected { kind: "json" })?;
    let unpriced =
        serde_json::to_value(&file.not_priced).map_err(|_| Failure::Unexpected { kind: "json" })?;
    Ok(Done {
        result: json!({
            "files": [FILE],
            "defaults_file": file.defaults_file,
            "defaults_sha256": file.defaults_sha256,
            "map_sha256": file.map_sha256,
            "processes": processes,
            "not_priced": unpriced,
            "worth_measuring_bar": {
                "usd_month": defaults.outcome.move_min_usd_month,
                "share_of_today": defaults.outcome.move_min_share_of_today,
            },
            "least_usable_cases": least_cases,
            "unpriced_calls": file
                .processes
                .iter()
                .map(|c| (c.process_key.clone(), json!(unpriced_of(&c.process_key).0)))
                .collect::<serde_json::Map<String, serde_json::Value>>(),
        }),
        lines,
    })
}
