//! The report as one page: each section's sentences, with tables where a table reads better.

use std::collections::BTreeSet;

use super::sections::{
    basis_words, flag_words, hourly, of_estimate, outcome_words, range_words, shape_words,
    unpriced_calls,
};
use super::*;
use crate::map::facts::month_words;
use crate::money::{AssumptionValue, Source};
use crate::page::{ms, share, Block, Page, Section, Table, EMPTY};
use crate::report::{day, money as usd, per_day, thousands};

fn paras(lines: &[String]) -> Vec<Block> {
    lines.iter().cloned().map(Block::Para).collect()
}

fn dash<T>(v: Option<T>, f: impl Fn(T) -> String) -> String {
    v.map_or_else(|| EMPTY.to_owned(), f)
}

fn summary(s: &Summary) -> Section {
    let mut t = Table::new(
        &["Process", "Outcome", "Basis", "Saving a month"],
        &[false, false, false, true],
    );
    for p in &s.processes {
        t.row(vec![
            p.label.clone(),
            dash(p.outcome, |o| outcome_words(o).to_owned()),
            dash(p.basis, |b| basis_words(b).to_owned()),
            dash(p.saving_usd_month.as_ref(), range_words),
        ]);
    }
    let mut blocks = paras(&s.lines);
    blocks.push(Block::Table(t));
    Section {
        title: s.title.clone(),
        blocks,
    }
}

/// A cost a month, marked partial when only some calls have a known price, with how many have
/// none: they add nothing, and are never priced at the average of the others.
fn cost(p: &MapRow) -> String {
    dash(p.monthly_cost_usd, |c| {
        match unpriced_calls(p.calls, p.cost_coverage) {
            0 => usd(c),
            unpriced => format!(
                "{} (partial: {} of {} calls unpriced)",
                usd(c),
                thousands(unpriced as i64),
                thousands(p.calls as i64)
            ),
        }
    })
}

/// The map's table; its costs are a month of `hours_a_month` hours, as its head says.
fn map(m: &MapSection, hours_a_month: f64) -> Section {
    let cost_head = format!("Cost a month ({})", month_words(hours_a_month));
    let mut t = Table::new(
        &[
            "Process",
            "Calls a day",
            &cost_head,
            "Models",
            "Latency p50 / p95",
            "Errors",
            "Flags",
            "Estimated verdict (estimated, not measured)",
        ],
        &[false, true, true, false, true, true, false, false],
    );
    for p in &m.processes {
        let models: Vec<String> = p
            .models
            .iter()
            .map(|x| format!("{} ({})", x.model, share(x.share)))
            .collect();
        let flags: Vec<&str> = p.flags.iter().map(|f| flag_words(f.kind)).collect();
        let estimate = match (&p.estimate, &p.mapped_only) {
            (Some(e), _) => {
                let verdict = e
                    .verdict
                    .map_or("no verdict", |v| outcome_words(of_estimate(v)));
                if e.candidates.is_empty() {
                    verdict.to_owned()
                } else {
                    format!(
                        "{verdict}; {}; try {}",
                        shape_words(e.shape),
                        e.candidates.join(", ")
                    )
                }
            }
            (None, Some(_)) => "out of scope: mapped only, nothing estimated".to_owned(),
            (None, None) => EMPTY.to_owned(),
        };
        t.row(vec![
            p.label.clone(),
            per_day(p.requests_per_day),
            cost(p),
            if models.is_empty() {
                EMPTY.to_owned()
            } else {
                models.join(", ")
            },
            format!("{} / {}", ms(p.latency_p50_ms), ms(p.latency_p95_ms)),
            share(p.error_rate),
            if flags.is_empty() {
                EMPTY.to_owned()
            } else {
                flags.join("; ")
            },
            estimate,
        ]);
    }
    let mut blocks = vec![Block::Table(t)];
    blocks.extend(paras(&m.lines));
    Section {
        title: m.title.clone(),
        blocks,
    }
}

/// A number rounded for a reader: whole above 100, else at most two decimals.
fn rounded(n: f64) -> String {
    if n.abs() >= 100.0 || n.fract() == 0.0 {
        thousands(n.round() as i64)
    } else {
        let s = format!("{n:.2}");
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

/// An assumption's value with its unit: dollars as dollars, shares as percents.
fn value(a: &Assumption) -> String {
    let n = match &a.value {
        AssumptionValue::Text(t) if a.unit.is_empty() => return t.clone(),
        AssumptionValue::Text(t) => return format!("{t} {}", a.unit),
        AssumptionValue::Number(n) => *n,
    };
    let unit = a.unit.as_str();
    if unit == "USD a GPU-hour" {
        return format!("{} a GPU-hour", hourly(n));
    }
    if let Some(rest) = unit.strip_prefix("USD") {
        return format!("{}{rest}", usd(n));
    }
    if let Some(rest) = unit.strip_prefix("share") {
        return format!("{}{rest}", share(n));
    }
    let shown = rounded(n);
    let unit = match (shown.as_str(), unit) {
        ("1", "GPUs") => "GPU",
        ("1", "processes") => "process",
        _ => unit,
    };
    if unit.is_empty() {
        shown
    } else {
        format!("{shown} {unit}")
    }
}

fn source_words(s: Source) -> &'static str {
    match s {
        Source::Measurement => "measured",
        Source::Traces => "traces",
        Source::Defaults => "defaults file",
        Source::Given => "given",
    }
}

fn money(m: &MoneySection) -> Section {
    let mut blocks = paras(&m.lines);
    for p in &m.processes {
        blocks.push(Block::Sub(format!(
            "{}: every assumption ({})",
            p.label,
            basis_words(p.basis)
        )));
        let mut t = Table::new(&["Assumption", "Value", "Source"], &[false, true, false]);
        for a in &p.assumptions {
            t.row(vec![
                a.label.clone(),
                value(a),
                source_words(a.source).to_owned(),
            ]);
        }
        blocks.push(Block::Table(t));
    }
    Section {
        title: m.title.clone(),
        blocks,
    }
}

fn data_flows(d: &DataFlows) -> Section {
    let mut blocks = paras(&d.lines);
    if !d.sources.is_empty() {
        let mut t = Table::new(
            &["Source read", "Kind", "Host", "Calls"],
            &[false, false, false, true],
        );
        for s in &d.sources {
            t.row(vec![
                s.name.clone(),
                s.kind.clone(),
                dash(s.host.as_deref(), |h| {
                    crate::page::without_scheme(h).to_owned()
                }),
                thousands(s.calls as i64),
            ]);
        }
        blocks.push(Block::Table(t));
    }
    Section {
        title: d.title.clone(),
        blocks,
    }
}

fn measured_when(m: &MeasuredWhen) -> Section {
    let mut t = Table::new(&["Figure", "When", "What would change it"], &[false; 3]);
    for i in &m.items {
        t.row(vec![
            i.figure.clone(),
            i.when.clone(),
            i.would_change.clone(),
        ]);
    }
    let mut blocks = vec![Block::Table(t)];
    blocks.extend(paras(&m.lines));
    Section {
        title: m.title.clone(),
        blocks,
    }
}

/// Section 9: each process the code scan found, in its repository, with its decision by the code
/// alone.
fn scan(s: &ScanSection) -> Section {
    let mut t = Table::new(
        &[
            "Process",
            "Repository",
            "Decision",
            "Reasons",
            "Candidate",
            "Problems",
        ],
        &[false; 6],
    );
    let listed = |items: &[String]| {
        if items.is_empty() {
            EMPTY.to_owned()
        } else {
            items.join(", ")
        }
    };
    for p in &s.processes {
        t.row(vec![
            p.process_key.clone(),
            if p.repository.is_empty() {
                EMPTY.to_owned()
            } else {
                p.repository.clone()
            },
            p.decision.replace('_', " "),
            listed(&p.reasons),
            p.candidate.clone().unwrap_or_else(|| EMPTY.to_owned()),
            listed(&p.problems),
        ]);
    }
    let mut blocks = paras(&s.lines);
    blocks.push(Block::Table(t));
    Section {
        title: s.title.clone(),
        blocks,
    }
}

fn lines_only(title: &str, lines: &[String]) -> Section {
    Section {
        title: title.to_owned(),
        blocks: paras(lines),
    }
}

/// Every model name the report holds: those traced, those the map's estimates try, those the
/// money model priced, and those gate 4's gaps name.
fn models(r: &AuditReport) -> BTreeSet<&str> {
    r.map
        .processes
        .iter()
        .flat_map(|m| {
            m.models.iter().map(|x| x.model.as_str()).chain(
                m.estimate
                    .iter()
                    .flat_map(|e| e.candidates.iter().map(String::as_str)),
            )
        })
        .chain(
            r.data_flows
                .providers
                .iter()
                .flat_map(|p| p.models.iter().map(String::as_str)),
        )
        .chain(r.money.processes.iter().filter_map(|p| p.model.as_deref()))
        .chain(
            r.measured_when
                .items
                .iter()
                .filter_map(|i| i.candidate.as_deref()),
        )
        .collect()
}

/// Every process, model and source name the report holds, each once.
fn names(r: &AuditReport) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    r.summary
        .processes
        .iter()
        .map(|p| p.label.as_str())
        .chain(models(r))
        .chain(r.data_flows.sources.iter().map(|s| s.name.as_str()))
        .filter(|n| seen.insert(*n))
        .collect()
}

/// Replaces the names in every text of the page in one pass from the left, the longest name
/// that starts at each place first, so a replacement is never read again as a name.
fn replace_names(p: &mut Page, mut pairs: Vec<(String, String)>) {
    pairs.retain(|(name, _)| !name.is_empty());
    pairs.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
    for t in texts(p) {
        if !pairs.iter().any(|(name, _)| t.contains(name.as_str())) {
            continue;
        }
        let mut out = String::with_capacity(t.len());
        let mut rest = t.as_str();
        while let Some(c) = rest.chars().next() {
            match pairs
                .iter()
                .find(|(name, _)| rest.starts_with(name.as_str()))
            {
                Some((name, by)) => {
                    out.push_str(by);
                    rest = &rest[name.len()..];
                }
                None => {
                    out.push(c);
                    rest = &rest[c.len_utf8()..];
                }
            }
        }
        *t = out;
    }
}

/// Puts a note at the head of the summary.
fn note(p: &mut Page, text: &str) {
    if let Some(s) = p.sections.first_mut() {
        s.blocks.insert(0, Block::Para(text.to_owned()));
    }
}

const CUT_NOTE: &str = "A name ending in … is cut on this page: report.json holds them in full.";
const STAND_IN_NOTE: &str = "Names in brackets: report.json holds the full names.";

/// Each name over [`NAME_CHARS`] with its cut form, but those in `kept`.
fn cut_names(r: &AuditReport, kept: &[(String, String)]) -> Vec<(String, String)> {
    names(r)
        .into_iter()
        .filter(|n| n.chars().count() > NAME_CHARS && !kept.iter().any(|(k, _)| k == n))
        .map(|n| (n.to_owned(), shown_name(n)))
        .collect()
}

/// The page with every name over [`NAME_CHARS`] cut; the JSON keeps them whole.
pub(super) fn page(r: &AuditReport) -> Page {
    let mut p = full_page(r);
    let cut = cut_names(r, &[]);
    if !cut.is_empty() {
        replace_names(&mut p, cut);
        note(&mut p, CUT_NOTE);
    }
    p
}

/// The PDF's page: each name its fonts cannot show is a stand-in, chosen from the whole name, and
/// the other names are cut as the HTML's; both are found in the full names and replaced at once.
pub(super) fn pdf_page(r: &AuditReport) -> Page {
    let mut p = full_page(r);
    let stand = stand_ins(r);
    let cut = cut_names(r, &stand);
    let (stood, was_cut) = (!stand.is_empty(), !cut.is_empty());
    replace_names(&mut p, stand.into_iter().chain(cut).collect());
    if stood {
        note(&mut p, STAND_IN_NOTE);
    }
    if was_cut {
        note(&mut p, CUT_NOTE);
    }
    p
}

/// What the report holds, for its footer: never a prompt, an answer, a case or a person.
fn footer(r: &AuditReport) -> String {
    let job = if r.data_handling.job_record.is_some() {
        ", the measuring job's id and the resources its record names"
    } else {
        ""
    };
    format!(
        "Made with Cledion on {} from traces read on the company's own machine. It holds counts, \
         costs, dates and the names of processes, models, providers, sources and their hosts, \
         and GPUs, the region set for the audit, the addresses GPU prices were read from, paths \
         in the audit folder{job}, and SHA-256 digests of files: no prompt, answer or case text, \
         and nothing about a person.",
        day(&r.generated_at)
    )
}

fn full_page(r: &AuditReport) -> Page {
    let mut sections = vec![
        summary(&r.summary),
        map(&r.map, r.money.defaults.hours_a_month),
        money(&r.money),
        data_flows(&r.data_flows),
        lines_only(&r.not_measured.title, &r.not_measured.lines),
        lines_only(&r.method.title, &r.method.lines),
        measured_when(&r.measured_when),
        lines_only(&r.data_handling.title, &r.data_handling.lines),
    ];
    sections.extend(r.scan.as_ref().map(scan));
    Page {
        title: format!("AI process audit: {}", r.audit),
        meta: format!(
            "Report made {} · the {} days to {} · {KIND} {SCHEMA_VERSION}",
            day(&r.generated_at),
            r.window.days,
            day(&r.window.end),
        ),
        sections,
        footer: footer(r),
    }
}

/// Every text of a page, to change in place.
fn texts(p: &mut Page) -> Vec<&mut String> {
    let mut out = vec![&mut p.title, &mut p.meta, &mut p.footer];
    for s in &mut p.sections {
        out.push(&mut s.title);
        for b in &mut s.blocks {
            match b {
                Block::Para(t) | Block::Sub(t) => out.push(t),
                Block::Table(t) => {
                    out.extend(t.head.iter_mut());
                    for row in &mut t.rows {
                        out.extend(row.iter_mut());
                    }
                }
            }
        }
    }
    out
}

/// For the PDF: each process, model or source name whose shown form its fonts cannot show, with
/// its marked stand-in (`[process 2]`).
fn stand_ins(r: &AuditReport) -> Vec<(String, String)> {
    let mut names: Vec<(String, String)> = Vec::new();
    let mut add = |name: &str, kind: &str, n: usize| {
        if !crate::pdf::shows(&shown_name(name)) && !names.iter().any(|(x, _)| x == name) {
            names.push((name.to_owned(), format!("[{kind} {n}]")));
        }
    };
    for (i, proc) in r.summary.processes.iter().enumerate() {
        add(&proc.label, "process", i + 1);
    }
    for (i, m) in models(r).into_iter().enumerate() {
        add(m, "model", i + 1);
    }
    for (i, s) in r.data_flows.sources.iter().enumerate() {
        add(&s.name, "source", i + 1);
    }
    names
}
