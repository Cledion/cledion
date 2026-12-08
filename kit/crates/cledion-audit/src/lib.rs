//! The audit: what the platform said about each process, what moving it would
//! save, and the report a customer gets.
//!
//! - `verdict`: the platform's verdict file (`cledion.verdict.v0`, provisional), read strictly,
//!   and the checks of a "now" verdict against its own numbers;
//! - `economics`: the cost formulas (API cost, self-hosted cost, saving, break-even,
//!   payback);
//! - `money`: the money model: GPUs sized from goals, upkeep, low, expected and high, the move,
//!   close-call or keep rule, and its defaults file;
//! - `map`: the map's flags per process, the ranking of what to measure with each process's
//!   estimated verdict, and the bill check;
//! - `report`: the audit report as a record, and as a self-contained HTML page;
//! - `pdf`: the same report as a PDF, written without a dependency;
//! - `font`: the PDF's embedded Noto Sans, and the tables it reads from it;
//! - `page`: the page writer the map and the standalone audit's report share;
//! - `standalone`: the report for a standalone audit, `report/report.json` with its HTML and PDF.
//!
//! Pure logic, no I/O except the config files' loaders and `map::bill::api::fetch_bill`, the
//! one call to a provider's cost API. Subjects are processes and models, never people.

pub mod economics;
pub(crate) mod font;
pub mod labels;
pub mod map;
pub mod money;
pub mod page;
pub mod pdf;
pub mod report;
pub mod standalone;
pub mod verdict;

pub use economics::{economics, Economics};
pub use pdf::render_pdf;
pub use report::{
    build, render_html, verdict_report, AuditReport, ProcessInput, ReportInput, ReportVerdict,
    TestSetInput, VerdictInput,
};
pub use verdict::{parse, Decision, VerdictError, VerdictFile};

/// SHA-256 as lowercase hex.
pub fn sha_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{ProcessInput, ReportInput, TestSetInput, VerdictInput};

    /// A one-process report, scored "now", for `workspace` and a process named `label`.
    fn report(workspace: &str, label: &str) -> AuditReport {
        let file = parse(verdict::tests::sample("now").as_bytes()).unwrap();
        build(ReportInput {
            workspace: workspace.into(),
            generated_at: "2026-12-03T12:00:00Z".into(),
            covered_days: 30.0,
            traces: 1_234,
            sources: vec!["Langfuse".into()],
            processes: vec![ProcessInput {
                key: "prompt:invoice-extract".into(),
                label: label.into(),
                requests_per_day: 41.2,
                monthly_cost_usd: Some(9.6),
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
            }],
        })
    }

    #[test]
    fn the_report_renders_to_the_same_pdf_every_time() {
        let make = || report("Bäckerei Exampla GmbH", "invoice-extract");
        let a = render_pdf(&make());
        // Its names are all in WinAnsi.
        assert_eq!(
            sha_hex(&a),
            "13999a133b9e4b37c45d988785fe52fb6884635ab3f69b0bf032087591e85665"
        );
        assert_eq!(a, render_pdf(&make()));
        assert!(a.windows(16).any(|w| w == b"AI process audit"));
        // At $9.60 a month this process costs more to self-host than it saves.
        let r = make();
        let v = r.processes[0].verdict.as_ref().unwrap();
        assert!(v.checks.iter().any(|c| c == "NOW_NOT_CHEAPER"));
        assert_eq!(r.saving_now_usd_month, 0.0);
    }

    #[test]
    fn a_verdict_reports_names_outside_winansi_read_back_as_written() {
        let (workspace, label) = ("Εργαστήριο-Ωμέγα", "Τιμολόγια-счета");
        let pdf = render_pdf(&report(workspace, label));
        let (text, hex) = crate::pdf::shown_text(&pdf);
        // The process table's row and the bold heading of its verdict.
        assert!(text.matches(label).count() >= 2, "{text}");
        // The line under the title and every page's foot.
        assert!(text.matches(workspace).count() >= 2, "{text}");
        assert!(hex.iter().all(|run| !run.contains('?')));
        // The bytes it had before this round's changes to the writer.
        assert_eq!(
            sha_hex(&pdf),
            "cac97e7171540b96fad772d8fba57dce790ac49bbaba4444f022c4f1ad8c9811"
        );
    }
}
