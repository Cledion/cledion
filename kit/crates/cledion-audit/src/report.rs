//! The audit report: every AI process with its volume and cost, and for those the platform
//! scored, the verdict, its interval, the worst slice, the monthly saving and the break-even.
//!
//! [`build`] turns what the host read from the database into an [`AuditReport`]; the HTML and
//! PDF renderers read only that, so both say the same thing. The report holds numbers, model
//! names and process names; never a case, a prompt or anything about a person.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::economics::{economics, Economics};
use crate::page::esc;
use crate::verdict::{now_checks, Decision, Estimate, VerdictFile};

/// One process as the host read it.
pub struct ProcessInput {
    pub key: String,
    pub label: String,
    pub requests_per_day: f64,
    pub monthly_cost_usd: Option<f64>,
    pub model: Option<String>,
    /// draft · confirmed
    pub card_status: Option<String>,
    pub test_set: Option<TestSetInput>,
    pub verdict: Option<VerdictInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct TestSetInput {
    pub version: u32,
    pub cases: u32,
    pub cases_sha256: String,
}

pub struct VerdictInput {
    pub file: VerdictFile,
    pub file_sha256: String,
}

pub struct ReportInput {
    pub workspace: String,
    /// ISO-8601 UTC.
    pub generated_at: String,
    pub covered_days: f64,
    pub traces: i64,
    /// For example `Langfuse (self-hosted)`.
    pub sources: Vec<String>,
    pub processes: Vec<ProcessInput>,
}

/// A labelled line of a process's verdict, the same in HTML and PDF.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct Fact {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ReportVerdict {
    pub decision: Decision,
    pub chosen: Option<String>,
    pub difference: Option<Estimate>,
    pub margin: f64,
    pub economics: Option<Economics>,
    /// Codes where the file's own numbers do not support "now".
    pub checks: Vec<String>,
    pub facts: Vec<Fact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ReportProcess {
    pub key: String,
    pub label: String,
    pub requests_per_day: f64,
    pub monthly_cost_usd: Option<f64>,
    pub model: Option<String>,
    pub card_status: Option<String>,
    pub test_set: Option<TestSetInput>,
    pub verdict: Option<ReportVerdict>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct AuditReport {
    pub workspace: String,
    pub generated_at: String,
    pub covered_days: f64,
    pub traces: i64,
    pub sources: Vec<String>,
    pub monthly_cost_usd: Option<f64>,
    pub now: usize,
    pub close: usize,
    pub not_yet: usize,
    /// What moving every "now" process that is cheaper would save, a month.
    pub saving_now_usd_month: f64,
    pub lead: String,
    pub processes: Vec<ReportProcess>,
}

// ---- formatting -------------------------------------------------------------------------------

pub fn money(usd: f64) -> String {
    let a = usd.abs();
    let s = if a < 10.0 {
        format!("{a:.2}")
    } else {
        thousands(a.round() as i64)
    };
    if usd < 0.0 {
        format!("-${s}")
    } else {
        format!("${s}")
    }
}

pub fn thousands(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 {
        format!("-{out}")
    } else {
        out
    }
}

pub fn per_day(n: f64) -> String {
    if n >= 100.0 {
        thousands(n.round() as i64)
    } else {
        format!("{n:.1}")
    }
}

fn pct(x: f64) -> String {
    format!("{}%", (x * 100.0).round() as i64)
}

/// A difference in points with its sign: "+1.2", "-0.7", "0.0".
pub fn points(x: f64) -> String {
    let p = (x * 1000.0).round() / 10.0;
    if p > 0.0 {
        format!("+{p:.1}")
    } else if p < 0.0 {
        format!("-{:.1}", -p)
    } else {
        "0.0".into()
    }
}

/// `2026-12-03T10:00:00Z` → `3 Dec 2026`; anything else as it is.
pub fn day(iso: &str) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let parts: Vec<&str> = iso.get(..10).unwrap_or("").split('-').collect();
    match parts.as_slice() {
        [y, m, d] => match (m.parse::<usize>(), d.parse::<u32>()) {
            (Ok(m @ 1..=12), Ok(d)) => format!("{d} {} {y}", MONTHS[m - 1]),
            _ => iso.to_string(),
        },
        _ => iso.to_string(),
    }
}

fn check_text(code: &str) -> &'static str {
    match code {
        "NOW_BELOW_MARGIN" => "the difference's lower bound is below the margin",
        "NOW_WORST_SLICE_BELOW_MARGIN" => "the worst slice's lower bound is below the margin",
        "NOW_NOT_CHEAPER" => "self-hosting does not cost less than the API today",
        _ => "a check failed",
    }
}

/// A gate's name, for the report.
pub fn gate_name(gate: u8) -> &'static str {
    match gate {
        1 => "data rights",
        2 => "the current model's own bar",
        3 => "two people agree",
        4 => "untuned open models against the margin",
        5 => "pilot post-training",
        6 => "reinforcement learning",
        _ => "an unknown gate",
    }
}

/// A reason code as words: `outside_margin` → `outside margin`.
fn words(code: &str) -> String {
    code.replace(['_', '-'], " ")
}

/// The facts verdict 1.0 and 1.1 add: the gate that decided, how far testing went, the audit
/// of agreed cases and how the answers were settled. Shown as the platform wrote them.
fn v1_facts(f: &VerdictFile) -> Vec<Fact> {
    let mut facts = Vec::new();
    if let Some(d) = &f.decided_by {
        let rest: Vec<String> = f
            .gates
            .iter()
            .filter(|g| g.gate != d.gate)
            .map(|g| format!("{} {}", g.gate, words(&g.status)))
            .collect();
        facts.push(Fact {
            label: "Decided by".into(),
            value: format!(
                "gate {}, {}: {}{}",
                d.gate,
                gate_name(d.gate),
                words(&d.reason),
                if rest.is_empty() {
                    String::new()
                } else {
                    format!(" (gates {})", rest.join(", "))
                }
            ),
        });
    }
    if let Some(t) = &f.testing {
        let model_of = |sys: &str| {
            f.candidates
                .iter()
                .find(|c| c.system.as_deref() == Some(sys))
                .map_or(sys.to_string(), |c| c.model.clone())
        };
        let order: Vec<String> = t.order.iter().map(|s| model_of(s)).collect();
        facts.push(Fact {
            label: "Testing".into(),
            value: match &t.stopped_at {
                Some(s) => {
                    let pos = t.order.iter().position(|o| o == s).unwrap_or(0);
                    let untested = order.len().saturating_sub(pos + 1);
                    format!(
                        "in the order {}; stopped at {}{}",
                        order.join(", "),
                        model_of(s),
                        if untested > 0 {
                            format!(", so {untested} after it were not tested against the gates")
                        } else {
                            String::new()
                        }
                    )
                }
                None => format!("in the order {}; none failed", order.join(", ")),
            },
        });
    }
    if let Some(a) = &f.audit {
        facts.push(Fact {
            label: "Audit".into(),
            value: format!(
                "{} of the cases where the models agreed were checked (rate {}); both were wrong \
                 together on {}",
                a.drawn, a.rate, a.agreed_wrong
            ),
        });
    }
    if let Some(acc) = &f.baseline.absolute_accuracy {
        facts.push(Fact {
            label: "Absolute accuracy".into(),
            value: format!(
                "current model {} ({} to {})",
                pct(acc.mean),
                pct(acc.ci[0]),
                pct(acc.ci[1])
            ),
        });
    }
    if !f.settled.is_empty() {
        let parts: Vec<String> = f
            .settled
            .iter()
            .filter(|s| s.cases > 0)
            .map(|s| format!("{} by {}", s.cases, words(&s.how)))
            .collect();
        facts.push(Fact {
            label: "Expected answers".into(),
            value: parts.join(", ").replace("by unsettled", "unsettled"),
        });
    }
    if let Some(a) = &f.agreement {
        facts.push(Fact {
            label: "Two people".into(),
            value: format!("agreed on {} of {} cases", a.agreed, a.cases.len()),
        });
    }
    facts
}

// ---- building -----------------------------------------------------------------------------

/// One process's verdict as the report and the app show it: the facts, the cost figures and the
/// checks of a "now" against its own numbers.
pub fn verdict_report(p: &ProcessInput, v: &VerdictInput) -> ReportVerdict {
    let f = &v.file;
    let chosen = f.chosen_candidate();
    let econ = f
        .hosting
        .as_ref()
        .and_then(|h| economics(p.requests_per_day, p.monthly_cost_usd, h, f.one_time_usd));
    let checks: Vec<String> = now_checks(f, econ.map(|e| e.saving_usd_month))
        .into_iter()
        .map(String::from)
        .collect();
    let margin_pts = format!("{:.1}", f.run.margin * 100.0);

    let mut facts = vec![Fact {
        label: "Verdict".into(),
        value: format!("{}. {}", f.verdict.title(), f.verdict.meaning()),
    }];
    facts.push(Fact {
        label: "Current model".into(),
        value: format!(
            "{}: {} {} ({} to {})",
            f.baseline.model,
            pct(f.baseline.score.mean),
            f.run.measure,
            pct(f.baseline.score.ci[0]),
            pct(f.baseline.score.ci[1])
        ),
    });
    let best = chosen.or_else(|| {
        f.candidates
            .iter()
            .max_by(|a, b| a.difference.mean.total_cmp(&b.difference.mean))
    });
    if let Some(c) = best {
        let label = if chosen.is_some() {
            "Open model"
        } else {
            "Best open model"
        };
        facts.push(Fact {
            label: label.into(),
            value: format!(
                "{}{}: {} ({} to {})",
                c.model,
                if c.tuned {
                    ", post-trained"
                } else {
                    ", untuned"
                },
                pct(c.score.mean),
                pct(c.score.ci[0]),
                pct(c.score.ci[1])
            ),
        });
        facts.push(Fact {
            label: "Difference".into(),
            value: format!(
                "{} points ({} to {}); the margin is {margin_pts} points",
                points(c.difference.mean),
                points(c.difference.ci[0]),
                points(c.difference.ci[1])
            ),
        });
        if let Some(s) = &c.worst_slice {
            facts.push(Fact {
                label: "Worst slice".into(),
                value: format!(
                    "{}, {} cases: {} points ({} to {})",
                    s.name,
                    s.cases,
                    points(s.difference.mean),
                    points(s.difference.ci[0]),
                    points(s.difference.ci[1])
                ),
            });
        }
    }
    facts.extend(v1_facts(f));
    match (&econ, &f.hosting) {
        (Some(e), Some(h)) => {
            facts.push(Fact {
                label: "Cost today".into(),
                value: format!(
                    "{} a month at {} calls a day ({} a call)",
                    money(e.api_usd_month),
                    per_day(e.requests_per_day),
                    money(e.api_usd_per_request).replace("$0.00", "under $0.01")
                ),
            });
            let share = if h.processes_sharing > 1 {
                format!(", shared by {} processes", h.processes_sharing)
            } else {
                String::new()
            };
            facts.push(Fact {
                label: "Self-hosted".into(),
                value: format!(
                    "{} a month on {} × {}{}{}{}",
                    money(e.self_hosted_usd_month),
                    h.gpus,
                    h.gpu,
                    h.region
                        .as_deref()
                        .map(|r| format!(" ({r})"))
                        .unwrap_or_default(),
                    if h.standby {
                        " with a standby copy"
                    } else {
                        ""
                    },
                    share
                ),
            });
            facts.push(Fact {
                label: "Saving".into(),
                value: if e.saving_usd_month > 0.0 {
                    format!("{} a month", money(e.saving_usd_month))
                } else {
                    format!(
                        "none: self-hosting costs {} a month more",
                        money(-e.saving_usd_month)
                    )
                },
            });
            facts.push(Fact {
                label: "Break-even".into(),
                value: format!("{} calls a day", per_day(e.break_even_requests_per_day)),
            });
            facts.push(Fact {
                label: "Payback".into(),
                value: match e.payback_months {
                    Some(m) if m < 1.0 => format!(
                        "{} one-time, earned back in about {} weeks",
                        money(e.one_time_usd),
                        ((m * 30.0 / 7.0).ceil() as i64).max(1)
                    ),
                    Some(m) => format!(
                        "{} one-time, earned back in about {:.1} months",
                        money(e.one_time_usd),
                        m
                    ),
                    None if e.one_time_usd == 0.0 => "nothing to earn back".into(),
                    None => format!("{} one-time, not earned back", money(e.one_time_usd)),
                },
            });
        }
        (None, Some(_)) => facts.push(Fact {
            label: "Cost".into(),
            value: "no recorded cost for this process, so no saving can be computed".into(),
        }),
        (_, None) => facts.push(Fact {
            label: "Cost".into(),
            value: "the verdict file names no hosting, so no saving is computed".into(),
        }),
    }
    facts.push(Fact {
        label: "Scored".into(),
        value: format!(
            "{} on test set version {} ({} cases, sha256 {}); run {}; file sha256 {}",
            day(&f.run.finished_at),
            f.test_set.version,
            thousands(i64::from(f.test_set.cases)),
            &f.test_set.cases_sha256[..12],
            f.run.id,
            v.file_sha256.get(..12).unwrap_or(&v.file_sha256)
        ),
    });
    for n in &f.notes {
        facts.push(Fact {
            label: "Note".into(),
            value: n.clone(),
        });
    }
    if !checks.is_empty() {
        facts.push(Fact {
            label: "Check".into(),
            value: format!(
                "the file's own numbers do not support now: {}",
                checks
                    .iter()
                    .map(|c| check_text(c))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        });
    }

    ReportVerdict {
        decision: f.verdict,
        chosen: chosen.map(|c| c.model.clone()),
        difference: best.map(|c| c.difference.clone()),
        margin: f.run.margin,
        economics: econ,
        checks,
        facts,
    }
}

pub fn build(input: ReportInput) -> AuditReport {
    let processes: Vec<ReportProcess> = input
        .processes
        .iter()
        .map(|p| ReportProcess {
            key: p.key.clone(),
            label: p.label.clone(),
            requests_per_day: p.requests_per_day,
            monthly_cost_usd: p.monthly_cost_usd,
            model: p.model.clone(),
            card_status: p.card_status.clone(),
            test_set: p.test_set.clone(),
            verdict: p.verdict.as_ref().map(|v| verdict_report(p, v)),
        })
        .collect();
    let count = |d: Decision| {
        processes
            .iter()
            .filter(|p| p.verdict.as_ref().is_some_and(|v| v.decision == d))
            .count()
    };
    let (now, close, not_yet) = (
        count(Decision::Now),
        count(Decision::Close),
        count(Decision::NotYet),
    );
    let saving_now: f64 = processes
        .iter()
        .filter_map(|p| p.verdict.as_ref())
        .filter(|v| v.decision == Decision::Now)
        .filter_map(|v| v.economics.map(|e| e.saving_usd_month))
        .filter(|s| *s > 0.0)
        .sum();
    let costs: Vec<f64> = processes
        .iter()
        .filter_map(|p| p.monthly_cost_usd)
        .collect();
    let total = (!costs.is_empty()).then(|| costs.iter().sum::<f64>());
    let days = input.covered_days.round().max(1.0) as i64;

    let mut lead = format!(
        "{} AI {} {} a month at the rate of the last {} {}.",
        processes.len(),
        if processes.len() == 1 {
            "process costs"
        } else {
            "processes cost"
        },
        total
            .map(money)
            .unwrap_or_else(|| "an unknown amount".into()),
        days,
        if days == 1 { "day" } else { "days" }
    );
    let scored = now + close + not_yet;
    if scored == 0 {
        lead.push_str(" None has a verdict yet.");
    } else {
        lead.push_str(&format!(
            " {scored} {} a verdict: {now} now, {close} close, {not_yet} not yet.",
            if scored == 1 { "has" } else { "have" }
        ));
        if saving_now > 0.0 {
            lead.push_str(&format!(
                " Moving the {} that can move now saves about {} a month.",
                if now == 1 { "process" } else { "processes" },
                money(saving_now)
            ));
        }
    }

    AuditReport {
        workspace: input.workspace,
        generated_at: input.generated_at,
        covered_days: input.covered_days,
        traces: input.traces,
        sources: input.sources,
        monthly_cost_usd: total,
        now,
        close,
        not_yet,
        saving_now_usd_month: saving_now,
        lead,
        processes,
    }
}

/// The method, as the report states it, paragraph by paragraph.
pub const METHOD: [&str; 4] = [
    "Each process is the set of model calls that share a prompt, a trace name or a system-prompt template. Volume and cost come from the traces of the period; where a call recorded no cost it is priced at the model's list price.",
    "A test set holds the newest weeks of a process's real cases, at least 300, frozen with a sha256. Cases sharing a user, session or document stay together, near-duplicates are removed, and nothing in the set is used for training.",
    "The platform scores the current model and open models on every case with the same strict scorer, and compares them with a paired bootstrap. Now: the open model's lower bound stays above minus the margin on the whole set and on the worst slice, and it costs less. Close: the gap is outside the margin but post-training should close it. Not yet: neither. The margin is set before the run from the cost of an error.",
    "Cost today = calls a day x 30 x cost per call. Self-hosted = GPUs x hourly price x 730, doubled with a standby copy, shared between the processes on the GPU, plus operations. Saving = cost today - self-hosted. Break-even = self-hosted / (30 x cost per call). Payback = one-time cost / saving.",
];

// ---- HTML ---------------------------------------------------------------------------------

fn verdict_cell(p: &ReportProcess) -> String {
    match &p.verdict {
        Some(v) => format!(
            "<span class=\"v v-{}\">{}</span>",
            v.decision.as_str(),
            v.decision.title()
        ),
        None if p.test_set.is_some() => "<span class=\"q\">Test set frozen</span>".into(),
        None if p.card_status.as_deref() == Some("confirmed") => {
            "<span class=\"q\">Card confirmed</span>".into()
        }
        None => "<span class=\"q\">Not scored</span>".into(),
    }
}

/// The engine report's rules on top of the page writer's shared style.
const OWN_CSS: &str = "
:root{--violet:#6b3fe4;--green:#2f8f5b;--gold:#b8891f;--rust:#b4443c}
.lead{font:400 20px/1.4 Newsreader,Georgia,serif;margin:0 0 24px}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:8px}
.stat{background:var(--paper);border-radius:12px;padding:14px 16px}.stat b{display:block;font:400 28px/1.1 Newsreader,Georgia,serif}.stat span{color:var(--sub);font-size:12px}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:12px}.q{color:var(--quiet)}
.v{font-weight:600}.v-now{color:var(--green)}.v-close{color:var(--gold)}.v-not_yet{color:var(--sub)}
.proc{border:1px solid var(--line);border-radius:16px;padding:20px 24px;margin:0 0 16px;break-inside:avoid}
.proc header{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:10px}.proc h3{font-size:15px;margin:0}
dl{display:grid;grid-template-columns:120px 1fr;gap:6px 16px;margin:0;font-size:13px}dt{color:var(--sub)}dd{margin:0}
.check{color:var(--rust)}.method p{color:var(--sub);font-size:13px;margin:0 0 10px}
";

pub fn render_html(r: &AuditReport) -> String {
    let mut h = String::new();
    h.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    h.push_str(&format!(
        "<title>AI process audit · {}</title><style>{}{OWN_CSS}</style></head><body><main>\n",
        esc(&r.workspace),
        crate::page::CSS
    ));
    h.push_str("<h1>AI process audit</h1>\n");
    h.push_str(&format!(
        "<p class=\"meta\">{} · {} · {} model calls from {}</p>\n",
        esc(&r.workspace),
        esc(&day(&r.generated_at)),
        thousands(r.traces),
        esc(&if r.sources.is_empty() {
            "no source".to_string()
        } else {
            r.sources.join(", ")
        })
    ));
    h.push_str(&format!("<p class=\"lead\">{}</p>\n", esc(&r.lead)));
    h.push_str("<div class=\"stats\">");
    for (value, caption) in [
        (r.processes.len().to_string(), "AI processes".to_string()),
        (
            r.monthly_cost_usd.map(money).unwrap_or_else(|| "–".into()),
            "a month today".to_string(),
        ),
        (
            format!("{} · {} · {}", r.now, r.close, r.not_yet),
            "now · close · not yet".to_string(),
        ),
        (
            money(r.saving_now_usd_month),
            "a month saved by moving now".to_string(),
        ),
    ] {
        h.push_str(&format!(
            "<div class=\"stat\"><b>{}</b><span>{}</span></div>",
            esc(&value),
            esc(&caption)
        ));
    }
    h.push_str("</div>\n<h2>Processes</h2>\n<table><thead><tr><th>Process</th><th class=\"n\">Calls a day</th><th>Model</th><th class=\"n\">A month</th><th>Verdict</th><th class=\"n\">Saving a month</th></tr></thead><tbody>\n");
    for p in &r.processes {
        let saving = p
            .verdict
            .as_ref()
            .and_then(|v| v.economics)
            .map(|e| money(e.saving_usd_month))
            .unwrap_or_else(|| "–".into());
        h.push_str(&format!(
            "<tr><td>{}</td><td class=\"n\">{}</td><td class=\"mono\">{}</td><td class=\"n\">{}</td><td>{}</td><td class=\"n\">{}</td></tr>\n",
            esc(&p.label),
            per_day(p.requests_per_day),
            esc(p.model.as_deref().unwrap_or("–")),
            p.monthly_cost_usd.map(money).unwrap_or_else(|| "–".into()),
            verdict_cell(p),
            esc(&saving)
        ));
    }
    h.push_str("</tbody></table>\n");

    let scored: Vec<&ReportProcess> = r.processes.iter().filter(|p| p.verdict.is_some()).collect();
    if !scored.is_empty() {
        h.push_str("<h2>Verdicts</h2>\n");
        for p in scored {
            let Some(v) = &p.verdict else { continue };
            h.push_str(&format!(
                "<section class=\"proc\"><header><h3>{}</h3><span class=\"v v-{}\">{}</span></header><dl>\n",
                esc(&p.label),
                v.decision.as_str(),
                v.decision.title()
            ));
            for f in &v.facts {
                let cls = if f.label == "Check" {
                    " class=\"check\""
                } else {
                    ""
                };
                h.push_str(&format!(
                    "<dt>{}</dt><dd{cls}>{}</dd>\n",
                    esc(&f.label),
                    esc(&f.value)
                ));
            }
            h.push_str("</dl></section>\n");
        }
    }
    h.push_str("<h2>How to read this</h2>\n<div class=\"method\">");
    for m in METHOD {
        h.push_str(&format!("<p>{}</p>", esc(m)));
    }
    h.push_str("</div>\n");
    h.push_str(&format!(
        "<footer>Made with Cledion on {} from traces read on this computer. It holds counts, costs and scores only: no case, prompt or person.</footer>\n",
        esc(&day(&r.generated_at))
    ));
    h.push_str("</main></body></html>\n");
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::{parse, tests::sample};

    fn input(verdict: &str) -> ReportInput {
        let file = parse(sample(verdict).as_bytes()).unwrap();
        ReportInput {
            workspace: "Exampla & Partner".into(),
            generated_at: "2026-12-03T12:00:00Z".into(),
            covered_days: 29.6,
            traces: 2_814,
            sources: vec!["Langfuse (self-hosted)".into()],
            processes: vec![
                ProcessInput {
                    key: "prompt:invoice-extract".into(),
                    label: "invoice-extract".into(),
                    requests_per_day: 10_000.0,
                    monthly_cost_usd: Some(2_700.0),
                    model: Some("claude-sonnet-5-5".into()),
                    card_status: Some("confirmed".into()),
                    test_set: Some(TestSetInput {
                        version: 1,
                        cases: 623,
                        cases_sha256: "ab".repeat(32),
                    }),
                    verdict: Some(VerdictInput {
                        file,
                        file_sha256: "cd".repeat(32),
                    }),
                },
                ProcessInput {
                    key: "name:ticket-triage".into(),
                    label: "ticket-triage".into(),
                    requests_per_day: 12.5,
                    monthly_cost_usd: None,
                    model: None,
                    card_status: None,
                    test_set: None,
                    verdict: None,
                },
            ],
        }
    }

    #[test]
    fn the_lead_counts_verdicts_and_the_saving() {
        let r = build(input("close"));
        assert_eq!((r.now, r.close, r.not_yet), (0, 1, 0));
        assert_eq!(r.saving_now_usd_month, 0.0);
        assert!(r
            .lead
            .starts_with("2 AI processes cost $2,700 a month at the rate of the last 30 days."));
        let r = build(input("now"));
        // $2,700 today against one L4 at $0.85 an hour ($620.50 a month).
        assert!((r.saving_now_usd_month - 2_079.5).abs() < 1e-6);
        assert!(
            r.lead.contains("can move now saves about $2,0"),
            "{}",
            r.lead
        );
        let v = r.processes[0].verdict.as_ref().unwrap();
        assert_eq!(v.checks, vec!["NOW_WORST_SLICE_BELOW_MARGIN"]);
        assert!(v.facts.iter().any(|f| f.label == "Break-even"));
    }

    #[test]
    fn html_is_escaped_and_holds_no_case_text() {
        let h = render_html(&build(input("now")));
        assert!(h.contains("Exampla &amp; Partner"));
        assert!(!h.contains("Exampla & Partner"));
        assert!(h.contains("-1.0 points (-2.0 to 0.0)"));
        assert!(h.contains("does not support now") || h.contains("do not support now"));
        assert_eq!(
            render_html(&build(input("now"))),
            h,
            "the same report renders the same"
        );
    }

    #[test]
    fn formats() {
        assert_eq!(money(2_077.4), "$2,077");
        assert_eq!(money(9.6), "$9.60");
        assert_eq!(money(-12.0), "-$12");
        assert_eq!(points(-0.007), "-0.7");
        assert_eq!(points(0.0), "0.0");
        assert_eq!(day("2026-12-03T10:00:00Z"), "3 Dec 2026");
        assert_eq!(thousands(1_234_567), "1,234,567");
    }

    #[test]
    fn a_1_1_verdict_shows_the_gate_the_testing_and_the_audit() {
        let mut r = input("close");
        let golden = include_bytes!("../../../fixtures/golden/1.1/verdict.json");
        let file = parse(golden).unwrap();
        r.processes[0].verdict = Some(VerdictInput {
            file,
            file_sha256: "cd".repeat(32),
        });
        let report = build(r);
        let facts = &report.processes[0].verdict.as_ref().unwrap().facts;
        let get = |l: &str| facts.iter().find(|f| f.label == l).map(|f| f.value.clone());
        assert_eq!(
            get("Decided by").unwrap(),
            "gate 4, untuned open models against the margin: outside margin \
             (gates 1 passed, 2 passed, 3 passed, 5 not run)"
        );
        assert_eq!(
            get("Testing").unwrap(),
            "in the order open-model-4b, open-model-2b; stopped at open-model-4b, so 1 after it \
             were not tested against the gates"
        );
        assert!(get("Audit")
            .unwrap()
            .contains("both were wrong together on 0"));
        assert_eq!(get("Expected answers").unwrap(), "17 by rule, 5 by person");
        assert!(render_html(&report).contains("Decided by"));
    }
}
