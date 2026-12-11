use std::path::{Path, PathBuf};

use super::synthetic::{first_audit, measured_audit, strict_read};
use super::*;
use crate::map::FlagKind;
use crate::pdf::shown_text;

fn has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

fn has_bytes(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn first() -> AuditReport {
    build(&first_audit())
}

fn measured() -> AuditReport {
    build(&measured_audit())
}

fn outcome(r: &AuditReport, label: &str) -> ProcessOutcome {
    r.summary
        .processes
        .iter()
        .find(|p| p.label == label)
        .cloned()
        .unwrap()
}

#[test]
fn the_summary_gives_the_processes_the_bill_explained_and_each_outcome_with_its_basis() {
    let r = first();
    let s = &r.summary;
    assert_eq!(s.processes_found, 5);
    // $9,750 per 30 days at the window's rate, in the money model's month of 730 hours.
    let cost = s.monthly_cost_usd.unwrap();
    assert!((cost - 9_750.0 * 730.0 / 720.0).abs() < 1e-6, "{cost}");
    let share = s.bill.as_ref().unwrap().explained_share.unwrap();
    assert!((share - 8_550.0 / 9_160.0).abs() < 1e-9, "{share}");
    assert!(has(
        &s.lines,
        "5 AI processes were found in the 30 days to 30 Nov 2026"
    ));
    assert!(has(
        &s.lines,
        "The traces explain 93.3% of anthropic's bill"
    ));
    assert!(has(
        &s.lines,
        "none was measured on the company's own cases, 4 are the map's estimates"
    ));
    let docs = outcome(&r, "doc-type-classify");
    assert_eq!(docs.outcome, Some(ReportOutcome::WorthMeasuring));
    assert_eq!(docs.basis, Some(Basis::Estimated));
    let saving = docs.saving_usd_month.unwrap();
    assert!(saving.low <= saving.expected && saving.expected <= saving.high);
    assert_eq!(
        outcome(&r, "order-change-agent").outcome,
        Some(ReportOutcome::OutOfScope)
    );
    assert_eq!(
        outcome(&r, "supplier-date-extract").outcome,
        Some(ReportOutcome::MeasureToKnow)
    );
    assert_eq!(
        outcome(&r, "ticket-fields").outcome,
        Some(ReportOutcome::UnlikelyToPay)
    );
    for p in &s.processes {
        if p.basis == Some(Basis::Estimated) {
            assert!(
                !matches!(
                    p.outcome,
                    Some(ReportOutcome::Move | ReportOutcome::CloseCall | ReportOutcome::Keep)
                ),
                "an estimate never says move, close call or keep: {p:?}"
            );
        }
    }
}

#[test]
fn a_measured_process_is_marked_measured_in_the_summary() {
    let r = measured();
    let inv = outcome(&r, "invoice-extract");
    assert_eq!(inv.basis, Some(Basis::Measured));
    assert!(has(
        &r.summary.lines,
        "1 is measured on the company's own cases"
    ));
}

#[test]
fn an_unchecked_bill_says_the_share_is_not_known() {
    let mut input = first_audit();
    input.bill = None;
    let r = build(&input);
    assert_eq!(r.summary.bill, None);
    assert!(has(
        &r.summary.lines,
        "the share of the bill these processes explain is not known"
    ));
}

#[test]
fn the_map_shows_every_process_with_its_flags_and_its_verdict_marked_estimated() {
    let r = first();
    let m = &r.map;
    assert_eq!(m.processes.len(), 5);
    for p in &m.processes {
        if p.label == "order-change-agent" {
            assert!(p.estimate.is_none() && p.mapped_only.is_some());
            continue;
        }
        let e = p.estimate.as_ref().unwrap();
        assert_eq!(e.marked, "estimated, not measured");
        assert!(p.latency_p95_ms.is_some() && p.monthly_cost_usd.is_some());
        assert!(!p.models.is_empty());
    }
    let docs = m
        .processes
        .iter()
        .find(|p| p.label == "doc-type-classify")
        .unwrap();
    let kinds: Vec<FlagKind> = docs.flags.iter().map(|f| f.kind).collect();
    assert!(kinds.contains(&FlagKind::TopTierOnShortOutput), "{kinds:?}");
    assert!(kinds.contains(&FlagKind::RepeatedRequests), "{kinds:?}");
    let tickets = m
        .processes
        .iter()
        .find(|p| p.label == "ticket-fields")
        .unwrap();
    assert!(tickets
        .flags
        .iter()
        .any(|f| f.kind == FlagKind::ErrorsAndRetries));
    let agent = m
        .processes
        .iter()
        .find(|p| p.label == "order-change-agent")
        .unwrap();
    assert!(!agent.mapped_only.as_ref().unwrap().reasons.is_empty());
    assert!(has(
        &m.lines,
        "Every verdict in this section is estimated, not measured"
    ));
    assert!(has(
        &m.lines,
        "Flag on doc-type-classify: a top-tier model on a short output"
    ));
    assert!(has(
        &r.summary.lines,
        "Proposed: doc-type-classify, invoice-extract"
    ));
    let html = render_html(&r);
    assert!(html.contains("Estimated verdict (estimated, not measured)"));
    assert!(html.contains("1,890 ms / 4,200 ms"));
}

#[test]
fn without_the_maps_judgement_the_map_says_so() {
    let mut input = first_audit();
    input.judgement = None;
    let r = build(&input);
    assert!(r
        .map
        .processes
        .iter()
        .all(|p| p.estimate.is_none() && p.mapped_only.is_none() && p.flags.is_empty()));
    assert!(has(
        &r.map.lines,
        "The map made no flags and no estimated verdicts"
    ));
    assert!(r.summary.processes.iter().all(|p| p.outcome.is_none()));
}

#[test]
fn the_money_gives_each_priced_process_its_cases_reason_assumptions_and_the_defaults() {
    let r = first();
    let m = &r.money;
    assert_eq!(m.defaults.written_on, "2026-12-05");
    assert_eq!(m.defaults.gpus.len(), 3);
    assert!(!m.defaults.edited);
    assert!(has(&m.lines, "written 5 Dec 2026"));
    assert!(has(
        &m.lines,
        "L4 (NVIDIA L4, g6.xlarge): $1.0064 a GPU-hour, checked 5 Dec 2026"
    ));
    assert!(has(&m.lines, "from b0.p.awsstatic.com/pricing/"));
    let docs = m
        .processes
        .iter()
        .find(|p| p.label == "doc-type-classify")
        .unwrap();
    assert_eq!(docs.basis, Basis::Estimated);
    assert_eq!(docs.throughput_estimated, Some(true));
    assert_eq!(docs.premise.as_deref(), Some("if quality holds"));
    assert!(docs.saving_usd_month.is_some());
    assert!(docs.assumptions.iter().any(|a| a.key == "usd_per_gpu_hour"));
    assert!(has(
        &m.lines,
        "Its throughput is estimated, from the defaults file's table: not measured."
    ));
    assert!(has(
        &m.lines,
        "supplier-date-extract: measure to know, estimated, if quality holds. Not priced; its \
         first candidate is qwen3.5-0.8b."
    ));
    assert!(has(&m.lines, "Today $4,867 a month."));
    assert!(m.processes.iter().all(|p| !p.reason.is_empty()));
    assert!(!m.processes.iter().any(|p| p.label == "order-change-agent"));
}

#[test]
fn a_measured_throughput_is_said_to_be_measured() {
    let r = measured();
    let inv = r
        .money
        .processes
        .iter()
        .find(|p| p.label == "invoice-extract")
        .unwrap();
    assert_eq!(inv.basis, Basis::Measured);
    assert_eq!(inv.throughput_estimated, Some(false));
    assert!(has(&r.money.lines, "Its throughput was measured."));
    assert_eq!(
        r.money
            .processes
            .iter()
            .filter(|p| p.process_key == "prompt:invoice-extract")
            .count(),
        1,
        "a measured process is priced once, not also as an estimate"
    );
}

#[test]
fn where_the_data_goes_names_the_providers_the_region_and_the_sources() {
    let r = first();
    let d = &r.data_flows;
    assert!(has(&d.lines, "anthropic (98,320 calls: claude-haiku-5"));
    assert!(has(&d.lines, "openai (12,000 calls: gpt-5.6-luna)"));
    assert!(has(&d.lines, "do not record the region"));
    assert!(has(
        &d.lines,
        "The region configured for this audit, for a job in the company's own AWS account, is \
         eu-central-1."
    ));
    assert!(has(
        &d.lines,
        "ran in the company's own AWS account, in eu-central-1"
    ));
    assert_eq!(d.sources.len(), 2);
    assert!(render_html(&r).contains("<td>cloud.langfuse.com</td>"));
}

#[test]
fn what_was_not_measured_says_why_and_names_the_sources() {
    let r = first();
    let n = &r.not_measured;
    assert!(!n.quality_measured);
    assert_eq!(
        n.lines[0],
        "In this audit the quality of a cheaper model on the company's own cases was not \
         measured, because the store holds no prompt or answer."
    );
    assert!(n
        .quality_sources
        .iter()
        .any(|s| s.starts_with("our own run on synthetic tasks of the same kind (4 Dec 2026)")));
    assert!(n.speed_source.contains("Claude's estimates for vLLM"));
    assert!(has(
        &n.lines,
        "Not measurable, so mapped only: order-change-agent"
    ));
    let m = measured();
    assert!(m.not_measured.quality_measured);
    assert!(has(
        &m.not_measured.lines,
        "Quality was measured on the company's own cases for invoice-extract"
    ));
}

#[test]
fn the_method_states_the_ladder_the_mode_the_money_rules_and_the_quality_line() {
    let r = first();
    let l = &r.method.lines;
    assert!(has(l, "Qwen3.5 models (0.8B, 2B, 4B and 9B) on vLLM"));
    assert!(has(l, "batch-invariant mode was off"));
    assert!(has(l, "N × 1.3 (headroom) ÷ c*"));
    assert!(has(l, "the larger of $250 and 10% of today's cost"));
    assert!(has(l, "An estimate never says move."));
    let quality: Vec<&String> = l.iter().filter(|x| x.contains("bootstrap")).collect();
    assert_eq!(
        quality.len(),
        1,
        "one line where nothing was measured: {quality:?}"
    );
    assert!(quality[0].starts_with("No quality verdict was measured in this audit"));
    let m = measured();
    assert!(has(&m.method.lines, "gates 1 to 4"));
    assert!(has(
        &m.method.lines,
        "invoice-extract: Close; decided by: gate 4"
    ));
}

#[test]
fn each_figure_says_when_it_was_measured_and_what_would_change_it() {
    let r = first();
    let w = &r.measured_when;
    let get = |figure: &str| w.items.iter().find(|i| i.figure == figure).unwrap();
    assert_eq!(get("GPU prices").when, "checked 5 Dec 2026");
    assert!(get("Candidate models for each task shape")
        .when
        .contains("6 Dec 2026"));
    assert_eq!(get("Anthropic's bill").when, "31 Oct 2026 to 30 Nov 2026");
    assert!(w.items.iter().all(|i| !i.would_change.is_empty()));
    assert!(has(&w.lines, "This report was made on 6 Dec 2026."));
    assert_eq!(
        verdict_item(&measured()).when,
        "scored 3 Dec 2026; throughput measured 1 Dec 2026"
    );
}

#[test]
fn the_data_handling_record_counts_what_was_read_redacted_and_left_and_prints_both_records() {
    let r = first();
    let h = &r.data_handling;
    assert_eq!((h.calls_read, h.items_redacted), (110_320, 42));
    assert!(has(
        &h.lines,
        "Read: Langfuse (cloud), of kind langfuse, 98,320 calls"
    ));
    assert!(has(
        &h.lines,
        "Redacted before anything was stored: 42 items"
    ));
    assert!(has(&h.lines, "The outbox is empty."));
    assert!(has(
        &h.lines,
        "The measuring job's deletion record is in measuring-job/deletion-record.json: it says \
         the job started"
    ));
    assert!(has(
        &h.lines,
        "The record lists as deleted: instance i-0abc123def4567890, terminated, reported \
         verified gone"
    ));
    assert!(has(&h.lines, "Close has not run yet"));
    let m = measured();
    let h = &m.data_handling;
    assert!(has(
        &h.lines,
        "In the outbox, for the measuring job, once the outbox review is done: 1 file, 51,200 \
         bytes."
    ));
    assert!(has(
        &h.lines,
        "623 cases, 51,200 bytes, sha256 efefefefefef"
    ));
    assert!(has(
        &h.lines,
        "Close's deletion record is in deletion-record.json"
    ));
    assert!(has(
        &h.lines,
        "Deleted: store.db (413,696 bytes), overwritten then removed"
    ));
    let mut none = first_audit();
    none.job_record = None;
    assert!(has(&build(&none).data_handling.lines, "not in the folder"));
}

#[test]
fn the_page_loads_nothing_and_holds_every_section() {
    for r in [first(), measured()] {
        let html = render_html(&r);
        for banned in ["http:", "https:", "//", "src=", "href=", "url(", "@import"] {
            assert!(!html.contains(banned), "{banned} in the page");
        }
        for title in [
            "1. Summary",
            "2. The map",
            "3. The money",
            "4. Where the data goes today",
            "5. What was not measured, and why",
            "6. The method",
            "7. When each figure was measured, and what would change it",
            "8. The data-handling record",
        ] {
            assert!(html.contains(&format!("<h2>{title}</h2>")), "{title}");
        }
        assert_eq!(render_html(&r), html, "the same report renders the same");
        assert_eq!(render_pdf(&r), render_pdf(&r));
    }
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../cledion-engine/tests/golden")
}

fn pinned(name: &str, bytes: &[u8]) {
    let path = golden_dir().join(name);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, bytes).unwrap();
    }
    let golden = std::fs::read(&path).unwrap_or_default();
    assert!(
        golden == bytes,
        "{name} differs from its golden file; run with UPDATE_GOLDEN=1 if the change is meant"
    );
}

#[test]
fn the_scan_section_counts_its_unexplained_places_in_good_english() {
    // The pinned audit's scan has one place no call explains.
    let one = first().scan.unwrap();
    assert!(
        has(
            &one.lines,
            "1 place that imports an AI library or names a provider's address is not explained"
        ),
        "{:?}",
        one.lines
    );
    let mut input = first_audit();
    input.scan.as_mut().unwrap().leads_not_explained = 3;
    let three = build(&input).scan.unwrap();
    assert!(
        has(
            &three.lines,
            "3 places that import an AI library or name a provider's address are not explained"
        ),
        "{:?}",
        three.lines
    );
}

#[test]
fn the_report_html_pdf_and_json_are_pinned() {
    let r = first();
    // The pinned report carries every member its version adds, so its pages show them.
    assert!(
        r.window.first_call_at.is_some() && r.window.last_call_at.is_some(),
        "{:?}",
        r.window
    );
    assert!(r.scan.is_some(), "the scan section");
    let html = render_html(&r);
    assert!(
        html.contains("calls observed from") && html.contains("What the code scan found"),
        "{html}"
    );
    let mut json = serde_json::to_vec_pretty(&r).unwrap();
    json.push(b'\n');
    pinned("audit_report.json", &json);
    pinned("audit_report.html", render_html(&r).as_bytes());
    pinned("audit_report.pdf", &render_pdf(&r));
    let back: AuditReport =
        serde_json::from_slice(&std::fs::read(golden_dir().join("audit_report.json")).unwrap())
            .unwrap();
    assert_eq!(back, r);
    assert_eq!(
        (back.kind.as_str(), back.schema_version.as_str()),
        (KIND, SCHEMA_VERSION)
    );
}

#[test]
fn a_verdict_without_money_reads_as_measured_in_every_section() {
    let mut input = measured_audit();
    input.priced.clear();
    let r = build(&input);
    let inv = outcome(&r, "invoice-extract");
    assert_eq!(inv.basis, Some(Basis::Measured), "{inv:?}");
    assert_eq!(inv.saving_usd_month, None);
    assert!(has(
        &first().summary.lines,
        "none was measured on the company"
    ));
    assert!(render_html(&first()).contains("none was measured on the company"));
    assert!(
        !has(&r.summary.lines, "none was measured on the company"),
        "{:?}",
        r.summary.lines
    );
    assert!(has(
        &r.summary.lines,
        "1 is measured on the company's own cases"
    ));
    assert!(has(
        &r.money.lines,
        "invoice-extract: measured, not priced yet"
    ));
    assert!(!r
        .money
        .processes
        .iter()
        .any(|p| p.label == "invoice-extract"));
    assert!(has(
        &r.not_measured.lines,
        "Quality was measured on the company's own cases for invoice-extract"
    ));
    let html = render_html(&r);
    assert!(!html.contains("none was measured on the company"));
    assert!(html.contains("invoice-extract: measured, not priced yet"));
    let json = serde_json::to_value(&r).unwrap();
    let row = json["summary"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["label"] == "invoice-extract")
        .unwrap()
        .clone();
    assert_eq!(row["basis"], "measured");
    assert_eq!(row["outcome"], "measured_not_priced");
}

#[test]
fn one_process_has_one_outcome_in_the_summary_and_the_money() {
    let r = first();
    for p in &r.summary.processes {
        let words = p.outcome.map_or("not judged", sections::outcome_words);
        if r.money.processes.iter().any(|m| m.label == p.label) {
            assert!(
                has(&r.money.lines, &format!("{}: {words},", p.label)),
                "{}: {words}",
                p.label
            );
        }
    }
    assert!(!has(&r.money.lines, "no outcome yet"));
}

#[test]
fn a_process_out_of_scope_is_not_called_estimated() {
    let r = first();
    assert!(has(
        &r.map.lines,
        "order-change-agent: mapped only, nothing estimated"
    ));
    assert!(!has(
        &r.map.lines,
        "order-change-agent: out of scope, estimated"
    ));
    assert_eq!(outcome(&r, "order-change-agent").basis, None);
}

#[test]
fn the_bill_names_its_provider_and_the_calls_it_did_not_check() {
    let r = first();
    assert!(has(&r.summary.lines, "of anthropic's bill from"));
    assert!(has(
        &r.summary.lines,
        "The calls to openai were not checked against a bill."
    ));
}

#[test]
fn one_monthly_basis_is_named_for_the_whole_report() {
    let r = first();
    assert!(has(
        &r.money.lines,
        "Every cost and saving a month in this report, in the summary and the map as here, is a \
         month of 730 hours (30.4 days), the money model's month"
    ));
    // The month, and the days its rate is over.
    assert!(has(
        &r.summary.lines,
        "a month (730 hours) at the rate of the calls observed from 31 Oct 2026 to 30 Nov 2026 \
         (30.0 days)"
    ));
    for lines in [&r.summary.lines, &r.map.lines, &r.money.lines] {
        assert!(!has(lines, "30 days at the window"), "{lines:?}");
    }
}

#[test]
fn a_deadline_already_passed_says_so() {
    let r = first();
    assert!(has(
        &r.map.lines,
        "started deleting the oldest cases on 1 Dec 2026, before this report was made on 6 Dec \
         2026"
    ));
    assert!(!has(&r.map.lines, "export them before then"));
}

#[test]
fn the_data_handling_record_explains_the_job_and_both_records() {
    let r = first();
    let h = &r.data_handling.lines;
    assert!(has(
        h,
        "No verdict has been made and answers import stored no predictions, so no measured speed \
         reached this audit: the record shows only what it says the job made and deleted."
    ));
    assert!(!has(h, "from a measuring job"));
    assert!(has(
        h,
        "Kept: the record says the job brought 1 file (2,048 bytes) back"
    ));
    assert!(has(h, "Two deletion records belong to an audit"));
    assert!(has(h, "started 30 Nov 2026"));
    assert!(!h.iter().any(|l| l.contains("2026-11-30T09:00:00Z")));
    assert!(!h.iter().any(|l| l.contains("bucket_objects")));
    assert!(has(h, "Close has not run yet"));
    assert!(!h.iter().any(|l| l.contains("(cloud) (")));
    let m = measured();
    assert!(has(
        &m.data_handling.lines,
        "In the outbox, for the measuring job, once the outbox review is done: 1 file, 51,200 \
         bytes."
    ));
    assert!(!has(&m.data_handling.lines, "Left for the measuring job"));
    let mut absent = measured_audit();
    absent.job_record = None;
    let lines = build(&absent).data_handling.lines;
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains("deletion record") && l.contains("not in the folder"))
            .count(),
        1,
        "{lines:?}"
    );
}

#[test]
fn the_redaction_line_claims_no_removal_at_a_level() {
    let r = first();
    let h = &r.data_handling.lines;
    assert!(!h.iter().any(|l| l.contains("at the strict privacy level")));
    assert!(has(
        h,
        "Every read the store records, finished or not, used audit.toml's privacy = \"strict\" \
         and content = \"none\": 2 reads."
    ));
}

#[test]
fn section_8_names_each_reads_settings_what_they_cleared_and_the_imports() {
    let mut input = first_audit();
    input.sources[1].read_with = Some(vec![
        strict_read(ContentSetting::Redacted),
        ReadSettings {
            reads: 2,
            cleared: 40,
            ..strict_read(ContentSetting::None)
        },
    ]);
    input.sources[0].read_with = Some(Vec::new());
    input.imported_predictions = vec!["cd".repeat(32)];
    input.imports_holding_cases = 1;
    input.settled_answers = 3;
    let r = build(&input);
    let h = &r.data_handling.lines;
    let settings = h
        .iter()
        .position(|l| {
            l == "The reads used different settings of audit.toml, by the store's record of \
                  each read, finished or not: otel export: privacy = \"strict\" and content = \
                  \"redacted\" (1 read), then privacy = \"strict\" and content = \"none\" (2 \
                  reads)."
        })
        .unwrap_or_else(|| panic!("{h:?}"));
    assert_eq!(
        h[settings + 1],
        "The store records no read of Langfuse (cloud), so the settings it was read with are \
         not known.",
        "{h:?}"
    );
    assert_eq!(
        h[settings + 2],
        "No call the store still holds keeps prompt or answer content."
    );
    assert_eq!(
        h[settings + 3],
        "Reads with content = \"none\" cleared the content earlier reads stored from 40 calls."
    );
    assert_eq!(h[settings + 4], HELD_ONE, "{h:?}");
    assert_eq!(
        h[settings + 5],
        "People's answers remain in the encrypted store: 3 answers that settle import stored, \
         one for each case each person settled; close deletes them with the store.",
        "{h:?}"
    );
    assert_eq!(
        (
            r.data_handling.predictions_imported,
            r.data_handling.settled_answers
        ),
        (Some(1), Some(3))
    );
    assert!(!has(
        &r.not_measured.lines,
        "because the store holds no prompt or answer"
    ));
    let none = first();
    assert_eq!(none.data_handling.predictions_imported, Some(0));
    assert!(!none.data_handling.lines.contains(&HELD_ONE.to_owned()));
    assert!(!has(&none.data_handling.lines, "People's answers"));
    assert!(has(
        &none.not_measured.lines,
        "because the store holds no prompt or answer"
    ));
    let mut empty = first_audit();
    empty.imported_predictions = vec!["cd".repeat(32)];
    let r = build(&empty);
    assert_eq!(r.data_handling.predictions_imported, Some(0));
    assert!(!r.data_handling.lines.contains(&HELD_ONE.to_owned()));
    assert!(has(
        &r.data_handling.lines,
        "The store holds no prompt or answer content."
    ));
}

/// Section 8's line for one import whose list holds cases to settle.
const HELD_ONE: &str = "Of the measuring job's answers, the encrypted store keeps only those in \
                        the settlement queue of 1 answers import whose list holds cases to \
                        settle, with the input of each listed case; close deletes them with the \
                        store.";

/// The two predictions files one completed import keeps, in the layout `answers import` writes.
fn kept_files() -> Vec<FileHeld> {
    let folder =
        "answers/invoice-extract-0f1e2d3c4b5a69788796a5b4c3d2e1f0/01JRVKEPT0000000000000000A";
    vec![
        FileHeld {
            path: format!("{folder}/predictions.json"),
            bytes: 1_712,
        },
        FileHeld {
            path: format!("{folder}/predictions.jsonl"),
            bytes: 20_480,
        },
    ]
}

#[test]
fn section_8_of_an_audit_with_a_completed_import_and_its_kept_files_reads_whole() {
    let mut input = first_audit();
    input.imported_predictions = vec!["cd".repeat(32)];
    input.imports_holding_cases = 1;
    input.predictions_kept = kept_files();
    let h = build(&input).data_handling.lines;
    let pinned = [
        "Read: Langfuse (cloud), of kind langfuse, 98,320 calls; otel export, of kind otel, \
         12,000 calls; 110,320 calls in all.",
        "Redacted before anything was stored: 42 items (secrets at every level; email addresses \
         and phone numbers too where a read ran at the strict level).",
        "Every read the store records, finished or not, used audit.toml's privacy = \"strict\" \
         and content = \"none\": 2 reads.",
        "No call the store still holds keeps prompt or answer content.",
        HELD_ONE,
        "These predictions files are in the folders where answers import keeps the measuring \
         job's answers it checked, answers/<process>/<labelling id>/, and close removes them and \
         the copies verdict makes, as an answer may echo a secret (a verdict keeps their hash); \
         this report names them by path and size and does not read them, so it does not show \
         that answers import wrote each one: \
         answers/invoice-extract-0f1e2d3c4b5a69788796a5b4c3d2e1f0/\
         01JRVKEPT0000000000000000A/predictions.json, 1,712 bytes; \
         answers/invoice-extract-0f1e2d3c4b5a69788796a5b4c3d2e1f0/01JRVKEPT0000000000000000A/\
         predictions.jsonl, 20,480 bytes.",
        "The outbox is empty.",
        "Two deletion records belong to an audit: the measuring job's \
         (measuring-job/deletion-record.json) covers what the job made for its run, in the \
         company's own AWS account or on its own GPU; close's (deletion-record.json) covers the \
         store and the files on this machine.",
        "The measuring job's deletion record is in measuring-job/deletion-record.json: it says \
         the job started 30 Nov 2026, finished 30 Nov 2026, and ran in the company's own AWS \
         account, in eu-central-1; every deletion reported verified: yes.",
        "This report cannot check who wrote this record, where, or what it says was deleted: its \
         deletions and their checks are printed as the record's own claim.",
        "The record names job job-01JSYNTHETIC0000000000000, which nothing else in this folder \
         records.",
        "The files the record says the job kept have 1 distinct SHA-256 digest, which matches \
         none of the predictions files that answers import checked and stored for this audit, so \
         nothing this report can check ties the record to this audit.",
        "The record lists as deleted: instance i-0abc123def4567890, terminated, reported verified \
         gone (check: instance state terminated).",
        "The record lists as deleted: bucket objects cledion-job-synthetic, deleted, reported \
         verified gone (check: head bucket http 404).",
        "The record lists as deleted: stack cledion-job-synthetic, deleted, reported verified \
         gone (check: describe stacks not found).",
        "Kept: the record says the job brought 1 file (2,048 bytes) back to the audit folder, \
         named with its SHA-256 in report.json.",
        "No verdict has been made yet, but answers import stored 1 import of a measuring job's \
         predictions whose list holds cases to settle: the job's answers, and the speed it \
         measured where its predictions carry one, reached this audit that way.",
        "Close has not run yet: it deletes the store and its key, and writes \
         deletion-record.json, handed over with this report.",
    ];
    assert_eq!(h, pinned);
}

#[test]
fn a_kept_paths_control_characters_reach_the_html_as_text() {
    let mut input = first_audit();
    input.predictions_kept = vec![FileHeld {
        path: "answers/<b>x</b>\u{202E}gpj.exe\nFAKE LINE\u{7}/01JRVCONTROLS00000000000000/\
               predictions.json"
            .into(),
        bytes: 2,
    }];
    let html = render_html(&build(&input));
    for raw in ["\u{202E}", "\u{7}", "\nFAKE LINE"] {
        assert!(!html.contains(raw), "{raw:?} reaches the HTML raw");
    }
    assert!(
        html.contains(
            "answers/&lt;b&gt;x&lt;/b&gt;[U+202E]gpj.exe[U+000A]FAKE LINE[U+0007]/\
             01JRVCONTROLS00000000000000/predictions.json, 2 bytes"
        ),
        "{html}"
    );
}

#[test]
fn a_job_record_that_breaks_its_writers_rules_is_not_printed() {
    let probes: [fn(&mut DeletionPrinted); 4] = [
        |r| r.mode = Some("gcp".into()),
        |r| r.deleted[0].verified = false,
        |r| r.deleted.clear(),
        |r| r.region = None,
    ];
    for probe in probes {
        let mut input = first_audit();
        probe(input.job_record.as_mut().unwrap());
        let r = build(&input);
        let h = &r.data_handling.lines;
        assert!(has(h, "deletion_record_inconsistent"), "{h:?}");
        assert!(!has(h, "every deletion verified"), "{h:?}");
        assert!(!has(&r.data_flows.lines, "ran in AWS"));
        assert!(r.data_handling.job_record.is_none());
    }
}

#[test]
fn section_4_does_not_contradict_itself_and_names_read_once() {
    let mut input = first_audit();
    let job = input.job_record.as_mut().unwrap();
    job.mode = Some("local".into());
    job.region = None;
    let r = build(&input);
    let d = &r.data_flows.lines;
    assert!(has(d, "on the company's own GPU"));
    assert!(!has(d, "runs there"), "{d:?}");
    assert!(!d.iter().any(|l| l.contains("(cloud) (")));
    assert!(!has(d, "Read from"), "the sources are in the table");
}

#[test]
fn each_fact_is_said_once_on_the_page() {
    let r = first();
    assert!(!has(&r.map.lines, "Proposed:"), "the summary proposes");
    assert!(!has(&r.measured_when.lines, "GPU prices: checked"));
    let html = render_html(&r);
    // The column counts calls, so it says calls.
    assert!(html.contains("Calls a day") && !html.contains("Requests a day"));
    assert!(!html.contains("4866.6667"), "rounded figures");
    assert!(html.contains("$4,867 a month"));
    assert!(!html.contains("0.995 share"));
    assert!(html.contains("99.5% of the month"));
}

#[test]
fn a_long_process_name_is_cut_and_the_pdf_holds_the_cut_form() {
    let mut input = first_audit();
    input.processes[0].label = "q".repeat(8_000);
    let r = build(&input);
    let cut = format!("{}…", "q".repeat(63));
    let html = render_html(&r);
    assert!(html.contains(&cut));
    assert!(!html.contains(&"q".repeat(64)));
    let pdf = render_pdf(&r);
    let mut shown = vec![b'q'; 63];
    shown.push(0x85);
    assert!(pdf.windows(64).any(|w| w == shown.as_slice()));
    assert!(!pdf.windows(64).any(|w| w == [b'q'; 64].as_slice()));
}

#[test]
fn an_estimate_without_a_verdict_is_not_called_no_estimate() {
    let mut input = first_audit();
    let ranking = &mut input.judgement.as_mut().unwrap().ranking;
    ranking.mapped_only.clear();
    for r in &mut ranking.measurable {
        r.estimate.verdict = None;
    }
    input
        .processes
        .retain(|p| p.process_key != "name:order-change-agent");
    let r = build(&input);
    assert!(
        !has(&r.summary.lines, "the map made no estimate"),
        "{:?}",
        r.summary.lines
    );
    assert!(has(&r.summary.lines, "No outcome could be assigned"));
}

#[test]
fn a_partial_monthly_cost_is_labelled_partial() {
    let mut input = first_audit();
    input.processes[0].cost_coverage = 0.25;
    let r = build(&input);
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["map"]["processes"][0]["cost_coverage"], 0.25);
    assert!(has(&r.summary.lines, "partial"), "{:?}", r.summary.lines);
    let html = render_html(&r);
    // The priced calls' $2,700 per 30 days is $2,738 in a month of 730 hours, the money section's
    // cost of today; the calls without a price are counted, never priced.
    assert!(
        html.contains("$2,738 (partial: 45,000 of 60,000 calls unpriced)"),
        "{html}"
    );
    let pdf = render_pdf(&r);
    assert!(pdf.windows(7).any(|w| w == b"partial"));
}

#[test]
fn a_name_the_pdf_font_cannot_show_gets_a_marked_stand_in() {
    let mut input = first_audit();
    input.processes[0].label = "請求書".into();
    let r = build(&input);
    let json = serde_json::to_string(&r).unwrap();
    assert!(json.contains("請求書"));
    assert!(render_html(&r).contains("請求書"));
    let pdf = render_pdf(&r);
    assert!(has_bytes(&pdf, b"[process 1]"));
    assert!(has_bytes(
        &pdf,
        b"Names in brackets: report.json holds the full names."
    ));
    assert!(!has_bytes(&pdf, b"???"));
}

#[test]
fn an_environment_key_changes_the_line_before_close() {
    let mut input = first_audit();
    input.key_from_environment = true;
    let h = build(&input).data_handling.lines;
    assert!(!has(&h, "deletes the store and its key"), "{h:?}");
    assert!(has(&h, "comes from CLEDION_AUDIT_KEY"));
    assert!(has(
        &first().data_handling.lines,
        "deletes the store and its key"
    ));
}

#[test]
fn closes_record_shows_where_the_key_came_from_and_what_it_left() {
    let mut input = measured_audit();
    let close = input.close_record.as_mut().unwrap();
    close.key_source = Some("environment".into());
    close.left_in_place.push(LeftItem {
        path: "notes/export.csv".into(),
        bytes: 10,
    });
    let h = build(&input).data_handling.lines;
    assert!(has(&h, "The store's key came from CLEDION_AUDIT_KEY"));
    assert!(has(
        &h,
        "Left in place: 1 file close did not write, so did not delete: notes/export.csv."
    ));
    let mut broken = measured_audit();
    broken.close_record.as_mut().unwrap().all_verified = false;
    let r = build(&broken);
    assert!(r.data_handling.close_record.is_none());
    assert!(has(&r.data_handling.lines, "Close's deletion record in"));
    assert_eq!(r.data_handling.not_printed[0].code, RECORD_INCONSISTENT);
}

#[test]
fn a_flags_date_is_read_or_refused() {
    let on = "No money: the source starts deleting the oldest cases on 2026-12-01, day 1 after \
              the read; export them before then.";
    assert_eq!(deadline(on), Ok(Some("2026-12-01")));
    assert_eq!(
        deadline("No money: the source deletes the oldest cases soon; export them now."),
        Ok(None)
    );
    assert_eq!(
        deadline("No money: the source starts deleting the oldest cases on 2026-13-01, day 1"),
        Err(DeadlineError)
    );
    assert_eq!(
        deadline("No money: the oldest cases on soon"),
        Err(DeadlineError)
    );
}

#[test]
fn section_5_names_our_synthetic_runs_and_no_internal_path() {
    for r in [first(), measured()] {
        let json = serde_json::to_string(&r).unwrap();
        let html = render_html(&r);
        let pdf = render_pdf(&r);
        assert!(!json.contains("results/"), "a results/ path in the JSON");
        assert!(!html.contains("results/"), "a results/ path in the HTML");
        assert!(
            !pdf.windows(8).any(|w| w == b"results/"),
            "a results/ path in the PDF"
        );
        let n = &r.not_measured;
        assert!(has(
            &n.lines,
            "rests on our own runs on synthetic tasks of the same kinds"
        ));
        assert!(has(
            &n.lines,
            "the task names below are those synthetic tasks, not this audit's processes"
        ));
        assert!(n.quality_sources.iter().all(|s| s
            .starts_with("our own run on synthetic tasks of the same kind")
            || s.starts_with("model card")));
    }
}

#[test]
fn no_outbox_set_is_said_to_have_left_for_a_job_its_record_does_not_name() {
    let r = measured();
    let h = &r.data_handling.lines;
    assert!(r.data_handling.job_record.is_some() && !r.data_handling.left.is_empty());
    assert!(!has(h, "left for it"), "{h:?}");
    assert!(has(
        h,
        "The measuring job's record names no set by path or digest, so this report does not say \
         which of these files went to a job."
    ));
}

#[test]
fn a_call_without_a_price_is_counted_and_never_priced_at_the_average() {
    let mut input = first_audit();
    input.processes.truncate(1);
    // The half of the calls with a known price cost $30 per 30 days: $30.42 in a month of 730
    // hours. The other half adds nothing: no figure spreads the known cost over them.
    input.processes[0].monthly_cost_usd = Some(30.0);
    input.processes[0].cost_coverage = 0.5;
    let r = build(&input);
    let json = serde_json::to_value(&r).unwrap();
    let row = &json["map"]["processes"][0];
    let known = 30.0 * (730.0 / 720.0);
    assert_eq!(row["monthly_cost_usd"], known, "{row}");
    assert_eq!(
        row["extrapolated_cost_usd"],
        serde_json::Value::Null,
        "{row}"
    );
    assert_eq!(json["summary"]["monthly_cost_usd"], known);
    assert_eq!(
        json["summary"]["monthly_cost_extrapolated_usd"],
        serde_json::Value::Null
    );
    assert!(
        has(
            &r.summary.lines,
            "$30 a month (730 hours) at the rate of the calls observed from 31 Oct 2026 to 30 Nov \
             2026 (30.0 days), a partial cost: it counts only the calls with a known price; \
             30,000 of 60,000 calls have no known price and add nothing"
        ),
        "{:?}",
        r.summary.lines
    );
    assert!(!has(&r.summary.lines, "extrapolated"));
    assert!(!has(&r.summary.lines, "average"));
    let html = render_html(&r);
    assert!(
        html.contains("$30 (partial: 30,000 of 60,000 calls unpriced)"),
        "{html}"
    );
    assert!(!html.contains("extrapolated"));
}

#[test]
fn the_json_keeps_full_names_and_the_pages_cut_them() {
    let mut input = first_audit();
    let long = format!("invoice-{}", "q".repeat(100));
    input.processes[0].label = long.clone();
    let r = build(&input);
    assert_eq!(r.summary.processes[0].label, long);
    assert_eq!(r.map.processes[0].label, long);
    let json = serde_json::to_string(&r).unwrap();
    assert!(json.contains(&long));
    let html = render_html(&r);
    assert!(!html.contains(&long));
    assert!(html.contains(&shown_name(&long)));
    assert!(html.contains("report.json holds them in full"));
    let pdf = render_pdf(&r);
    assert!(!pdf.windows(long.len()).any(|w| w == long.as_bytes()));
    assert!(pdf
        .windows(30)
        .any(|w| w == b"report.json holds them in full"));
}

#[test]
fn a_measured_process_with_no_priced_candidate_reads_measured_not_priced() {
    let mut input = measured_audit();
    input.priced[0].chosen = None;
    input.priced[0].outcome = None;
    let r = build(&input);
    let inv = outcome(&r, "invoice-extract");
    assert_eq!(
        inv.outcome,
        Some(ReportOutcome::MeasuredNotPriced),
        "{inv:?}"
    );
    assert_eq!(inv.basis, Some(Basis::Measured));
    assert!(has(
        &r.money.lines,
        "invoice-extract: measured, not priced yet"
    ));
    let mut keep = measured_audit();
    keep.priced[0].chosen = None;
    keep.priced[0].outcome = Some(crate::money::Outcome::Keep);
    assert_eq!(
        outcome(&build(&keep), "invoice-extract").outcome,
        Some(ReportOutcome::Keep)
    );
}

#[test]
fn the_report_s_month_is_the_configured_hours_everywhere() {
    for (hours, days) in [(730.0, "30.4"), (720.0, "30.0"), (600.0, "25.0")] {
        let mut input = first_audit();
        input.processes.truncate(1);
        input.processes[0].cost_coverage = 1.0;
        input.processes[0].monthly_cost_usd = Some(720.0);
        input.defaults.hours_a_month = hours;
        let r = build(&input);
        let month = format!("a month of {hours} hours ({days} days)");
        assert!(has(&r.money.lines, &month), "{hours}: {:?}", r.money.lines);
        assert!(has(&r.map.lines, &month), "{hours}: {:?}", r.map.lines);
        // $720 per 30 days is $1 an hour, so a month of these hours costs as many dollars.
        for cost in [
            r.map.processes[0].monthly_cost_usd,
            r.summary.monthly_cost_usd,
        ] {
            assert!((cost.unwrap() - hours).abs() < 1e-9, "{hours}: {cost:?}");
        }
        let html = render_html(&r);
        assert!(
            html.contains(&format!("Cost a month ({hours} hours)")),
            "{hours}"
        );
    }
}

#[test]
fn a_rejected_job_record_is_not_reported_missing() {
    let mut input = first_audit();
    input.job_record.as_mut().unwrap().finished_at = Some("2026-11-30T08:00:00Z".into());
    let r = build(&input);
    let d = &r.data_flows.lines;
    assert!(
        !has(d, "No measuring job's record is in the folder"),
        "{d:?}"
    );
    assert!(has(d, "deletion_record_inconsistent"), "{d:?}");
    assert!(!has(d, "The measuring job's record says it ran"));
    assert!(has(&r.data_handling.lines, "deletion_record_inconsistent"));
}

#[test]
fn no_process_is_called_estimated_unless_the_map_estimated_it() {
    let mut none = first_audit();
    none.judgement = None;
    let n = build(&none).not_measured.lines;
    assert!(!has(&n, "the map's estimate"), "{n:?}");
    assert!(has(&n, "The map supplied no estimate"), "{n:?}");
    let f = first().not_measured.lines;
    assert!(!has(&f, "each verdict is the map's estimate"), "{f:?}");
    assert!(has(
        &f,
        "The map estimated a verdict for invoice-extract, doc-type-classify, ticket-fields and \
         supplier-date-extract"
    ));
    let m = measured().not_measured.lines;
    assert!(!has(&m, "its verdict is the map's estimate"), "{m:?}");
    assert!(has(
        &m,
        "Quality was measured on the company's own cases for invoice-extract only."
    ));
    assert!(has(
        &m,
        "The map estimated a verdict for doc-type-classify, ticket-fields and \
         supplier-date-extract"
    ));
}

#[test]
fn the_map_section_names_its_month_once_for_its_costs_and_flags() {
    let r = first();
    let basis: Vec<&String> = r
        .map
        .lines
        .iter()
        .filter(|l| l.contains("730 hours"))
        .collect();
    assert_eq!(basis.len(), 1, "{:?}", r.map.lines);
    assert!(
        basis[0].contains("a flag's effect included"),
        "{}",
        basis[0]
    );
}

#[test]
fn the_redacted_count_is_named_for_every_item() {
    let json = serde_json::to_value(first()).unwrap();
    assert_eq!(json["data_handling"]["items_redacted"], 42);
    assert!(json["data_handling"].get("secrets_redacted").is_none());
}

#[test]
fn section_4_says_the_job_runs_on_the_companys_own_machine() {
    let r = first();
    assert!(has(
        &r.data_flows.lines,
        "The measuring job's record says it ran in the company's own AWS account, in \
         eu-central-1."
    ));
    let mut none = first_audit();
    none.job_record = None;
    let d = build(&none).data_flows.lines;
    assert!(!has(&d, "runs there"), "{d:?}");
    assert!(has(
        &d,
        "The measuring job runs only on the company's own machine: its own GPU, or a cloud \
         account the company owns."
    ));
}

#[test]
fn an_estimate_candidate_the_pdf_font_cannot_show_gets_a_stand_in() {
    let mut input = first_audit();
    let ranking = &mut input.judgement.as_mut().unwrap().ranking;
    let docs = ranking
        .measurable
        .iter_mut()
        .find(|r| r.process_key == "name:doc-type-classify")
        .unwrap();
    docs.estimate.candidates[0].model = "模型-4b".into();
    let r = build(&input);
    assert!(render_html(&r).contains("模型-4b"));
    let pdf = render_pdf(&r);
    assert!(!has_bytes(&pdf, b"??-4b"));
    assert!(has_bytes(&pdf, b"[model "));
}

#[test]
fn a_flags_date_token_ends_after_its_tenth_byte() {
    assert_eq!(
        deadline("No money: the source starts deleting the oldest cases on 2026-12-011"),
        Err(DeadlineError)
    );
    assert_eq!(
        deadline("No money: the source starts deleting the oldest cases on 2026-12-01"),
        Ok(Some("2026-12-01"))
    );
    assert_eq!(
        deadline("No money: the oldest cases on 2026-12-01, day 1 after the read"),
        Ok(Some("2026-12-01"))
    );
}

#[test]
fn no_internal_path_reaches_the_maps_file() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let map = std::fs::read_to_string(root.join("fixtures/map/planted/map.json")).unwrap();
    assert!(!map.contains("results/"), "a results/ path in map.json");
    let estimates = crate::map::estimates::bundled().unwrap();
    for c in estimates.shapes.iter().flat_map(|s| &s.candidates) {
        for s in &c.sources {
            assert!(!s.reference.contains("results/"), "{}", s.reference);
            if s.kind == crate::map::estimates::SourceKind::GateB {
                assert!(
                    s.reference.starts_with(
                        "our own run on synthetic tasks of the same kind (4 Dec 2026): "
                    ),
                    "{}",
                    s.reference
                );
            }
        }
    }
}

#[test]
fn the_outbox_is_an_inventory_awaiting_its_review() {
    let h = measured().data_handling.lines;
    assert!(!has(&h, "Ready to leave"), "{h:?}");
    assert!(has(
        &h,
        "In the outbox, for the measuring job, once the outbox review is done: 1 file, 51,200 \
         bytes."
    ));
    let f = first().data_handling.lines;
    assert!(!has(&f, "Ready to leave"), "{f:?}");
    assert!(has(&f, "The outbox is empty."));
}

#[test]
fn no_storage_reason_while_an_export_holds_cases() {
    let mut input = first_audit();
    input.outbox.push(SetLeft {
        path: "testsets/invoice-extract-0123/cases.jsonl".into(),
        bytes: 1_024,
        sha256: "ef".repeat(32),
        cases: Some(12),
    });
    let n = build(&input).not_measured.lines;
    assert!(
        !has(&n, "because the store holds no prompt or answer"),
        "{n:?}"
    );
    assert!(has(
        &first().not_measured.lines,
        "because the store holds no prompt or answer"
    ));
}

#[test]
fn section_5_tells_an_estimate_without_a_verdict_from_an_assigned_one() {
    let mut input = first_audit();
    let ranking = &mut input.judgement.as_mut().unwrap().ranking;
    let docs = ranking
        .measurable
        .iter_mut()
        .find(|r| r.process_key == "name:doc-type-classify")
        .unwrap();
    docs.estimate.verdict = None;
    let n = build(&input).not_measured.lines;
    assert!(
        has(
            &n,
            "The map estimated a verdict for invoice-extract, ticket-fields and \
             supplier-date-extract"
        ),
        "{n:?}"
    );
    assert!(
        has(
            &n,
            "The map made an estimate for doc-type-classify but could assign it no verdict"
        ),
        "{n:?}"
    );
}

#[test]
fn the_job_records_deletions_are_printed_as_its_own_claim() {
    let h = first().data_handling.lines;
    assert!(has(&h, "as the record's own claim"), "{h:?}");
    assert!(has(&h, "reported verified gone"), "{h:?}");
    assert!(
        has(
            &h,
            "The files the record says the job kept have 1 distinct SHA-256 digest, and answers \
             import stored no predictions for this audit to compare with"
        ),
        "{h:?}"
    );
    let m = measured().data_handling.lines;
    let close = m
        .iter()
        .find(|l| l.starts_with("Deleted: store.db"))
        .unwrap();
    assert!(close.contains("verified gone") && !close.contains("reported"));
}

#[test]
fn two_names_cut_alike_get_two_stand_ins() {
    let mut input = first_audit();
    input.processes[0].label = format!("{}A", "請".repeat(70));
    input.processes[1].label = format!("{}B", "請".repeat(70));
    let pdf = render_pdf(&build(&input));
    assert!(has_bytes(&pdf, b"[process 1]"));
    assert!(has_bytes(&pdf, b"[process 2]"));
}

#[test]
fn a_priced_candidates_name_is_cut_and_given_a_stand_in() {
    let named = |name: &str| {
        let mut input = measured_audit();
        for c in &mut input.priced[0].candidates {
            for a in &mut c.assumptions {
                if a.key == "model" {
                    a.value = crate::money::AssumptionValue::Text(name.to_owned());
                }
            }
        }
        build(&input)
    };
    let long = format!("qwen-{}", "m".repeat(100));
    let r = named(&long);
    assert!(serde_json::to_string(&r).unwrap().contains(&long));
    let html = render_html(&r);
    assert!(!html.contains(&long));
    assert!(html.contains(&shown_name(&long)));
    let pdf = render_pdf(&named("模型-4b"));
    assert!(!has_bytes(&pdf, b"??-4b"));
    assert!(has_bytes(&pdf, b"[model "));
}

#[test]
fn no_internal_path_is_left_in_the_notes() {
    let estimates = crate::map::estimates::bundled().unwrap();
    let thresholds = crate::map::thresholds::bundled().unwrap();
    for note in estimates.notes.iter().chain(&thresholds.notes) {
        assert!(!note.contains("results/"), "{note}");
    }
    for note in &estimates.notes {
        assert!(!note.contains("playbook"), "{note}");
    }
}

#[test]
fn section_8_never_says_no_set_was_frozen_while_cases_remain() {
    let mut input = first_audit();
    input.frozen_cases = 12;
    let h = build(&input).data_handling.lines;
    assert!(
        has(
            &h,
            "Cases frozen into test sets remain in the encrypted store: 12, each counted once \
             for every set version that holds it; close deletes them with the store."
        ),
        "{h:?}"
    );
    assert!(has(&h, "The outbox is empty."), "{h:?}");
    assert!(!has(&h, "no test set was frozen"), "{h:?}");
    assert!(
        !has(&h, "The store holds no prompt or answer content"),
        "{h:?}"
    );
    assert!(
        has(
            &h,
            "No call the store still holds keeps prompt or answer content."
        ),
        "{h:?}"
    );
    let mut input = measured_audit();
    input.outbox.clear();
    let h = build(&input).data_handling.lines;
    assert!(has(&h, "remain in the encrypted store: 623"), "{h:?}");
    assert!(!has(&h, "no test set was frozen"), "{h:?}");
}

#[test]
fn the_job_records_place_and_kept_files_are_worded_as_its_claims() {
    let h = first().data_handling.lines;
    assert!(
        has(
            &h,
            "it says the job started 30 Nov 2026, finished 30 Nov 2026, and ran in the company's \
             own AWS account, in eu-central-1; every deletion reported verified: yes."
        ),
        "{h:?}"
    );
    assert!(
        has(
            &h,
            "Kept: the record says the job brought 1 file (2,048 bytes) back to the audit \
             folder, named with its SHA-256 in report.json."
        ),
        "{h:?}"
    );
    assert!(!has(&h, "1 kept file"), "{h:?}");
    let named = h
        .iter()
        .filter(|l| l.contains("job-01JSYNTHETIC0000000000000"))
        .count();
    assert_eq!(named, 1, "{h:?}");
    let mut input = first_audit();
    let kept = |path: &str, sha: &str| KeptItem {
        path: path.into(),
        bytes: 10,
        sha256: sha.repeat(32),
    };
    input.job_record.as_mut().unwrap().kept = vec![
        kept("a/predictions.json", "cd"),
        kept("b/predictions.json", "cd"),
        kept("result.json", "ab"),
    ];
    input.imported_predictions = vec!["cd".repeat(32)];
    let h = build(&input).data_handling.lines;
    assert!(
        has(
            &h,
            "The files the record says the job kept have 2 distinct SHA-256 digests, 1 of which \
             matches one of the predictions files that answers import checked and stored for \
             this audit."
        ),
        "{h:?}"
    );
    assert!(!has(&h, "of the 2 files"), "{h:?}");
    assert!(
        has(
            &h,
            "Kept: the record says the job brought 3 files (30 bytes) back"
        ),
        "{h:?}"
    );
}

#[test]
fn no_line_from_the_job_record_states_its_claims_as_fact() {
    let h = first().data_handling.lines;
    assert!(!has(&h, "The job wrote this record"), "{h:?}");
    assert!(!has(&h, "where it ran"), "{h:?}");
    assert!(!has(&h, "The measuring job's run measured"), "{h:?}");
    assert!(
        has(
            &h,
            "This report cannot check who wrote this record, where, or what it says was deleted"
        ),
        "{h:?}"
    );
    for d in &first_audit().job_record.unwrap().deleted {
        let line = h.iter().find(|l| l.contains(&d.what)).unwrap();
        assert!(line.starts_with("The record lists as deleted: "), "{line}");
    }
    assert!(!h.iter().any(|l| l.starts_with("Deleted: ")), "{h:?}");
    assert!(
        has(
            &h,
            "the record shows only what it says the job made and deleted"
        ),
        "{h:?}"
    );
    let m = measured().data_handling.lines;
    assert!(
        m.iter().any(|l| l.starts_with("Deleted: store.db")),
        "{m:?}"
    );
}

#[test]
fn a_failing_gap_that_rounds_to_zero_is_not_shown_as_zero() {
    let would_change = |lower: f64, slice: f64| {
        let mut input = measured_audit();
        let Some(GateFour::Gap(g)) = input.verdicts[0].gate_four.as_mut() else {
            panic!("no gap");
        };
        g.margin = 0.03;
        g.lower = lower;
        g.worst_slice.as_mut().unwrap().lower = slice;
        verdict_item(&build(&input)).would_change.clone()
    };
    let near = would_change(-0.0301, -0.0304);
    assert!(
        near.contains("whose lower bound is -3.0 points on the whole set"),
        "{near}"
    );
    assert_eq!(
        near.matches("less than 0.1 points below minus the margin")
            .count(),
        2,
        "{near}"
    );
    assert!(!near.contains("0.0 points below"), "{near}");
    let clear = would_change(-0.0306, -0.1);
    assert!(
        clear.contains("0.1 points below minus the margin"),
        "{clear}"
    );
    assert!(
        clear.contains("7.0 points below minus the margin"),
        "{clear}"
    );
    assert!(!clear.contains("less than"), "{clear}");
}

#[test]
fn a_stand_in_inside_a_longer_name_does_not_stop_that_name_being_cut() {
    let mut input = first_audit();
    input.processes[0].label = "模型".into();
    input.processes[1].label = format!("{}模型", "a".repeat(70));
    let pdf = render_pdf(&build(&input));
    let text = crate::pdf::page_texts(&pdf).concat();
    assert!(has_bytes(&text, b"[process "));
    assert!(has_bytes(&text, "a".repeat(63).as_bytes()));
    assert!(
        !has_bytes(&text, "a".repeat(64).as_bytes()),
        "the long name is printed whole"
    );
    assert!(
        !has_bytes(&text, b"a[process"),
        "a stand-in inside the long name"
    );
}

#[test]
fn the_footer_lists_what_the_report_holds() {
    let footer = |r: &AuditReport| {
        let html = render_html(r);
        let at = html.find("Made with Cledion").unwrap();
        html[at..].to_owned()
    };
    let f = footer(&first());
    assert!(!f.contains("names only"), "{f}");
    assert!(
        f.contains("no prompt, answer or case text, and nothing about a person"),
        "{f}"
    );
    for held in [
        "counts",
        "costs",
        "processes",
        "models",
        "providers",
        "sources and their hosts",
        "GPUs",
        "the measuring job&#39;s id and the resources its record names",
        "SHA-256",
    ] {
        assert!(f.contains(held), "{held}: {f}");
    }
    let mut input = first_audit();
    input.job_record = None;
    assert!(!footer(&build(&input)).contains("measuring job"));
}

#[test]
fn section_5_names_no_internal_gate() {
    let n = first().not_measured;
    for l in n.lines.iter().chain(&n.quality_sources) {
        let lower = l.to_lowercase();
        let named = lower.match_indices("gate ").any(|(i, _)| {
            let rest = &lower[i + 5..];
            rest.starts_with(|c: char| c.is_ascii_lowercase())
                && !rest[1..].starts_with(|c: char| c.is_ascii_alphanumeric())
        });
        assert!(!named, "{l}");
    }
}

#[test]
fn one_gpu_and_one_process_read_in_the_singular() {
    let html = render_html(&first());
    assert!(!html.contains(">1 GPUs<"));
    assert!(!html.contains(">1 processes<"));
    assert!(html.contains("<td class=\"n\">1 GPU</td>"));
    assert!(html.contains("<td class=\"n\">1 process</td>"));
}

#[test]
fn the_quality_side_of_estimates_is_said_only_when_a_verdict_was_estimated() {
    assert!(has(
        &first().not_measured.lines,
        "The quality side of each estimated verdict"
    ));
    let mut input = first_audit();
    input.judgement = None;
    let n = build(&input).not_measured.lines;
    assert!(
        !has(&n, "The quality side of each estimated verdict"),
        "{n:?}"
    );
    let mut input = first_audit();
    for r in &mut input.judgement.as_mut().unwrap().ranking.measurable {
        r.estimate.verdict = None;
    }
    let n = build(&input).not_measured.lines;
    assert!(
        !has(&n, "The quality side of each estimated verdict"),
        "{n:?}"
    );
}

#[test]
fn gate_fours_gap_skips_a_tuned_candidate_in_the_testing_order() {
    let golden = include_bytes!("../../../../fixtures/golden/1.2/verdict.json");
    let mut file = crate::verdict::parse(golden).unwrap();
    assert_eq!(file.testing.as_ref().unwrap().order[0], "open-4b");
    let first = file
        .candidates
        .iter_mut()
        .find(|c| c.system.as_deref() == Some("open-4b"))
        .unwrap();
    first.tuned = true;
    let Some(GateFour::Gap(g)) = gate_four(&file) else {
        panic!("no gap");
    };
    assert_eq!(g.candidate, "open-model-2b");
}

#[test]
fn gate_fours_candidate_the_pdf_font_cannot_show_gets_a_stand_in() {
    let mut input = measured_audit();
    let Some(GateFour::Gap(g)) = input.verdicts[0].gate_four.as_mut() else {
        panic!("no gap");
    };
    g.candidate = "模型-9b".into();
    let r = build(&input);
    assert!(render_html(&r).contains("模型-9b"));
    let pdf = render_pdf(&r);
    assert!(!has_bytes(&pdf, b"??-9b"));
    assert!(has_bytes(&pdf, b"[model "));
}

/// Section 7's item for the measured verdict.
fn verdict_item(r: &AuditReport) -> &WhenItem {
    r.measured_when
        .items
        .iter()
        .find(|i| i.figure == "invoice-extract: measured verdict")
        .unwrap()
}

#[test]
fn a_named_gate_4_candidate_survives_the_json_round_trip() {
    let mut input = measured_audit();
    let Some(GateFour::Gap(g)) = input.verdicts[0].gate_four.as_mut() else {
        panic!("no gap");
    };
    g.candidate = "模型-9b".into();
    let r = build(&input);
    let json = serde_json::to_string(&r).unwrap();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let item = value["measured_when"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["figure"] == "invoice-extract: measured verdict")
        .unwrap();
    assert_eq!(item["candidate"], "模型-9b");
    let back: AuditReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back, r);
    assert_eq!(verdict_item(&back).candidate.as_deref(), Some("模型-9b"));
}

/// Whether `version` raises 1.0.0's minor version and resets its patch, as an added optional
/// member asks.
fn raises_the_minor_version(version: &str) -> bool {
    let parts: Vec<Option<u64>> = version.split('.').map(|p| p.parse().ok()).collect();
    matches!(parts.as_slice(), [Some(1), Some(minor), Some(0)] if *minor >= 1)
}

#[test]
fn an_added_optional_member_raises_the_minor_version() {
    for not_raised in ["1.0.0", "1.0.1", "1.1.1", "2.0.0", "1.1"] {
        assert!(!raises_the_minor_version(not_raised), "{not_raised}");
    }
    let r = measured();
    assert!(verdict_item(&r).candidate.is_some());
    assert!(
        raises_the_minor_version(&r.schema_version),
        "{}",
        r.schema_version
    );
}

#[test]
fn the_read_settings_are_closed_lists() {
    let schema = serde_json::to_value(schemars::schema_for!(AuditReport)).unwrap();
    let allowed = |member: &str| -> Vec<String> {
        let mut s = &schema["$defs"]["ReadSettings"]["properties"][member];
        if let Some(name) = s["$ref"].as_str().and_then(|r| r.strip_prefix("#/$defs/")) {
            s = &schema["$defs"][name];
        }
        s["enum"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    assert_eq!(allowed("privacy"), ["strict", "standard"]);
    assert_eq!(allowed("content"), ["redacted", "none"]);
    for (member, unknown) in [("privacy", "lenient"), ("content", "partial")] {
        let mut value = serde_json::to_value(first()).unwrap();
        value["data_flows"]["sources"][0]["read_with"][0][member] = unknown.into();
        assert!(
            serde_json::from_value::<AuditReport>(value).is_err(),
            "{member} = {unknown} was read"
        );
    }
}

#[test]
fn with_no_import_the_tie_says_none_was_imported_to_compare() {
    let golden = std::fs::read_to_string(golden_dir().join("audit_report.html")).unwrap();
    assert!(!golden.contains("matches none of the predictions files"));
    let h = first().data_handling.lines;
    assert!(
        has(
            &h,
            "The files the record says the job kept have 1 distinct SHA-256 digest, and answers \
             import stored no predictions for this audit to compare with, so nothing this report \
             can check ties the record to this audit."
        ),
        "{h:?}"
    );
    let mut input = first_audit();
    input.imported_predictions = vec!["cd".repeat(32)];
    let h = build(&input).data_handling.lines;
    assert!(
        has(
            &h,
            "The files the record says the job kept have 1 distinct SHA-256 digest, which matches \
             none of the predictions files that answers import checked and stored for this audit, \
             so nothing this report can check ties the record to this audit."
        ),
        "{h:?}"
    );
}

#[test]
fn an_import_without_a_verdict_is_named_where_the_job_line_was() {
    let mut input = first_audit();
    input.imported_predictions = vec!["cd".repeat(32), "ef".repeat(32)];
    input.imports_holding_cases = 2;
    let h = build(&input).data_handling.lines;
    assert!(!has(&h, "no measured speed"), "{h:?}");
    assert!(
        has(
            &h,
            "No verdict has been made yet, but answers import stored 2 imports of measuring \
             jobs' predictions whose lists hold cases to settle: their answers, and the speed \
             each job measured where its predictions carry one, reached this audit that way."
        ),
        "{h:?}"
    );
}

#[test]
fn imports_whose_lists_hold_no_case_are_not_said_to_bring_answers() {
    let mut input = first_audit();
    input.imported_predictions = vec!["cd".repeat(32)];
    let h = build(&input).data_handling.lines;
    assert!(!has(&h, "reached this audit that way"), "{h:?}");
    assert!(!has(&h, "stored no predictions, so"), "{h:?}");
    assert!(
        has(
            &h,
            "No verdict has been made yet, and no predictions answers import stored list a case \
             to settle, so the store holds none of a measuring job's answers."
        ),
        "{h:?}"
    );
}

#[test]
fn a_1_1_0_report_that_omits_a_count_reads_it_as_absent() {
    let mut value = serde_json::to_value(first()).unwrap();
    assert_eq!(value["schema_version"], SCHEMA_VERSION);
    let handling = value["data_handling"].as_object_mut().unwrap();
    handling.remove("predictions_imported");
    handling.remove("settled_answers");
    value["data_flows"]["sources"][0]
        .as_object_mut()
        .unwrap()
        .remove("read_with");
    let back: AuditReport = serde_json::from_value(value).unwrap();
    assert_eq!(back.data_handling.predictions_imported, None);
    assert_eq!(back.data_handling.settled_answers, None);
    assert_eq!(back.data_flows.sources[0].read_with, None);
    assert!(back.data_flows.sources[1].read_with.is_some());
    let first = first();
    assert_eq!(first.data_handling.predictions_imported, Some(0));
    assert_eq!(first.data_handling.settled_answers, Some(0));
}

/// A 1.2.0 report written before each process of its scan section named its repository still
/// reads: the repository is empty, and the process is named by its key alone.
#[test]
fn a_report_whose_scan_processes_name_no_repository_still_reads() {
    let mut value = serde_json::to_value(first()).unwrap();
    for p in value["scan"]["processes"].as_array_mut().unwrap() {
        assert!(p.as_object_mut().unwrap().remove("repository").is_some());
    }
    let back: AuditReport = serde_json::from_value(value).unwrap();
    let scan = back.scan.unwrap();
    let process = &scan.processes[0];
    assert_eq!(process.repository, "");
    assert_eq!(process.named(), process.process_key);
}

#[test]
fn a_1_0_0_report_without_the_later_members_still_reads() {
    let mut value = serde_json::to_value(first()).unwrap();
    value["schema_version"] = "1.0.0".into();
    for item in value["measured_when"]["items"].as_array_mut().unwrap() {
        item.as_object_mut().unwrap().remove("candidate");
    }
    for s in value["data_flows"]["sources"].as_array_mut().unwrap() {
        s.as_object_mut().unwrap().remove("read_with");
    }
    let handling = value["data_handling"].as_object_mut().unwrap();
    handling.remove("predictions_imported");
    handling.remove("settled_answers");
    let back: AuditReport = serde_json::from_value(value).unwrap();
    assert_eq!(back.schema_version, "1.0.0");
}

#[test]
fn names_in_latin_with_marks_greek_and_cyrillic_are_shown_in_their_own_letters() {
    let names = ["Łódź-faktury", "Dvořák-ő", "Τιμολόγια", "Счета-фактуры"];
    let mut input = measured_audit();
    let measured = input
        .processes
        .iter()
        .position(|p| p.process_key == "prompt:invoice-extract")
        .unwrap();
    let mut order: Vec<usize> = vec![measured];
    order.extend((0..input.processes.len()).filter(|i| *i != measured));
    for (i, name) in order.iter().zip(names) {
        input.processes[*i].label = name.into();
    }
    input.processes[0].models[0].model = "модель-β".into();
    input.sources[0].name = "Πηγή-источник".into();
    let r = build(&input);
    let pdf = render_pdf(&r);
    let (text, hex) = shown_text(&pdf);
    for name in names.into_iter().chain(["модель-β", "Πηγή-источник"]) {
        assert!(text.contains(name), "{name} is not in the PDF's text");
    }
    assert!(!text.contains("[model ") && !text.contains("[source "));
    assert!(
        text.contains(&format!("{}: every assumption", names[0])),
        "the bold sub-heading holding the name"
    );
    assert!(!text.contains("[process "));
    assert!(!has_bytes(
        &pdf,
        b"Names in brackets: report.json holds the full names."
    ));
    assert!(!hex.is_empty() && hex.iter().all(|run| !run.contains('?')));
    assert!(has_bytes(&pdf, b"/FontFile2 "));
    assert!(has_bytes(&pdf, b"/Length1 431364"));
}

#[test]
fn a_name_holding_a_control_or_invisible_character_keeps_its_stand_in() {
    for c in [
        '\u{0}', '\r', '\u{200B}', '\u{202E}', '\u{2066}', '\u{FEFF}',
    ] {
        let name = format!("Proc{c}abc");
        assert!(!crate::pdf::shows(&name), "{name:?}");
        let mut input = first_audit();
        input.processes[0].label = name.clone();
        input.processes[1].label = "Σύνοψη-Счета".into();
        let pdf = render_pdf(&build(&input));
        let (text, _) = shown_text(&pdf);
        assert!(!text.contains(&name), "{name:?} is drawn as written");
        assert!(text.contains("[process "), "{name:?} has no stand-in");
        assert!(text.contains("Names in brackets: report.json holds the full names."));
        assert!(text.contains("Σύνοψη-Счета"));
    }
}

#[test]
fn a_name_holding_a_default_ignorable_character_keeps_its_stand_in() {
    for c in ['\u{FE00}', '\u{E0100}', '\u{180B}', '\u{3164}'] {
        let name = format!("Proc{c}abc");
        assert!(!crate::pdf::shows(&name), "{name:?}");
        let mut input = first_audit();
        input.processes[0].label = name.clone();
        input.processes[1].label = "Σύνοψη-Счета".into();
        let pdf = render_pdf(&build(&input));
        let (text, _) = shown_text(&pdf);
        assert!(!text.contains(&name), "{name:?} is drawn as written");
        assert!(!text.contains("Procabc"), "{name:?} reads as another name");
        assert!(text.contains("[process "), "{name:?} has no stand-in");
        assert!(text.contains("Names in brackets: report.json holds the full names."));
        assert!(text.contains("Σύνοψη-Счета"));
    }
}

#[test]
fn a_report_with_only_winansi_names_embeds_no_font() {
    for r in [first(), measured()] {
        let pdf = render_pdf(&r);
        assert!(!has_bytes(&pdf, b"/F3"));
        assert!(!has_bytes(&pdf, b"FontFile2"));
    }
}

#[test]
fn a_name_in_a_script_noto_sans_lacks_keeps_its_stand_in() {
    let mut input = first_audit();
    input.processes[0].label = "فاتورة".into();
    input.processes[1].label = "Σ請".into();
    input.processes[2].label = "Σύνοψη".into();
    let pdf = render_pdf(&build(&input));
    let (text, _) = shown_text(&pdf);
    assert!(!text.contains("فاتورة") && !text.contains("Σ請"));
    assert!(text.contains("[process ") && text.contains("Σύνοψη"));
    assert!(text.contains("Names in brackets: report.json holds the full names."));
}

#[test]
fn a_hostile_name_reaches_the_maps_flags_ranking_and_left_out_calls_escaped() {
    const HOSTILE: &str = "<script>alert(1)</script>";
    let mut input = first_audit();
    for p in &mut input.processes {
        p.label = format!("{HOSTILE} {}", p.label);
        for m in &mut p.models {
            m.model = HOSTILE.to_owned();
        }
    }
    let judgement = input.judgement.as_mut().unwrap();
    assert!(!judgement.flags.is_empty());
    assert!(!judgement.ranking.measurable.is_empty());
    assert!(!judgement.ranking.mapped_only.is_empty());
    for r in &mut judgement.ranking.measurable {
        r.estimate.reason = HOSTILE.to_owned();
    }
    input.calls_left_out.push(crate::map::CallsLeftOut {
        process_key: input.processes[0].process_key.clone(),
        calls: 1,
        of_calls: 2,
        reasons: vec![crate::map::LeftOutWhy::ModelNameNotPlain],
    });
    let r = build(&input);
    for said in [
        format!("Flag on {HOSTILE}"),
        format!("{HOSTILE} doc-type-classify: {HOSTILE}"),
        "mapped only, nothing estimated".to_owned(),
        "1 of its 2 calls were left out of the map's counts".to_owned(),
    ] {
        assert!(has(&r.map.lines, &said), "{said}");
    }
    let html = render_html(&r);
    assert!(!html.contains("<script"), "a raw tag on the page");
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}
