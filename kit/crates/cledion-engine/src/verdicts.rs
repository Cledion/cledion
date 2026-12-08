//! Verdicts and the audit report: import the training platform's verdict file for a frozen
//! test set, show it with what moving the process would save, and write the report through
//! `cledion-audit`'s writers. The report holds counts, costs and scores; never a case or a person.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use cledion_audit::report::{ProcessInput, ReportInput, TestSetInput, VerdictInput};
use cledion_audit::{AuditReport, ReportVerdict, VerdictError, VerdictFile};
use cledion_db::{NewVerdict, ProcessRow, TestSetRow, VerdictRow};
use serde::Serialize;

use crate::{Engine, EngineError, Result};

/// A verdict file is a few kilobytes; anything far larger is not one.
pub const MAX_VERDICT_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct VerdictView {
    pub id: String,
    pub test_set_id: String,
    pub test_set_version: i64,
    /// now · close · not_yet
    pub decision: String,
    pub imported_at: String,
    pub file_sha256: String,
    pub file: VerdictFile,
    /// The facts, cost figures and checks, against the process's current traffic and cost.
    pub view: ReportVerdict,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportedReport {
    pub html_path: PathBuf,
    pub pdf_path: PathBuf,
}

fn test_set_input(s: &TestSetRow) -> TestSetInput {
    TestSetInput {
        version: s.version as u32,
        cases: s.case_count as u32,
        cases_sha256: s.cases_sha256.clone(),
    }
}

fn process_input(
    key: &str,
    process: Option<&ProcessRow>,
    test_set: Option<TestSetInput>,
    verdict: Option<VerdictInput>,
) -> ProcessInput {
    ProcessInput {
        key: key.to_string(),
        label: process
            .map(|p| p.label.clone())
            .unwrap_or_else(|| cledion_traces::process_label(key)),
        requests_per_day: process.map(|p| p.requests_per_day).unwrap_or(0.0),
        monthly_cost_usd: process.and_then(|p| p.monthly_cost_usd),
        model: process.and_then(|p| p.models.first().map(|m| m.model.clone())),
        card_status: process.and_then(|p| p.card_status.clone()),
        test_set,
        verdict,
    }
}

fn view_of(row: &VerdictRow, process: Option<&ProcessRow>) -> Option<VerdictView> {
    // A stored file passed the same checks when it was imported.
    let file = cledion_audit::parse(row.body.as_bytes()).ok()?;
    let input = process_input(
        &row.process_key,
        process,
        None,
        Some(VerdictInput {
            file: file.clone(),
            file_sha256: row.file_sha256.clone(),
        }),
    );
    let view = cledion_audit::verdict_report(&input, input.verdict.as_ref()?);
    Some(VerdictView {
        id: row.id.clone(),
        test_set_id: row.test_set_id.clone(),
        test_set_version: row.test_set_version,
        decision: row.decision.clone(),
        imported_at: row.imported_at.clone(),
        file_sha256: row.file_sha256.clone(),
        file,
        view,
    })
}

/// Lowercase ASCII letters and digits joined by single dashes, for a file name; `fallback` when
/// nothing is left.
pub fn slug(s: &str, fallback: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() {
        fallback.into()
    } else {
        out
    }
}

impl Engine {
    fn process_row(&self, key: &str) -> Result<Option<ProcessRow>> {
        Ok(self
            .inventory(None)?
            .processes
            .into_iter()
            .find(|p| p.key == key))
    }

    /// Reads a verdict file the platform returned and stores it with the frozen set it scored,
    /// found by the hash of its cases file: a verdict for a set not frozen here is refused.
    pub fn import_verdict(&self, process_key: &str, path: &Path) -> Result<VerdictView> {
        let bytes = crate::files::read_capped(
            path,
            MAX_VERDICT_BYTES,
            "the verdict file",
            "VERDICT_UNREADABLE",
            "VERDICT_INVALID",
        )?;
        self.import_verdict_bytes(process_key, bytes)
    }

    /// Stores a verdict file's bytes as `import_verdict` does, for a caller that has read and
    /// checked them itself.
    pub fn import_verdict_bytes(&self, process_key: &str, bytes: Vec<u8>) -> Result<VerdictView> {
        if bytes.len() as u64 > MAX_VERDICT_BYTES {
            return Err(EngineError::refused(
                "VERDICT_INVALID",
                "the verdict file is too large",
            ));
        }
        let file = cledion_audit::parse(&bytes)?;
        if file.process_key != process_key {
            return Err(VerdictError::OtherProcess.into());
        }
        let set = self.frozen_set(
            process_key,
            &file.test_set.cases_sha256,
            Some(i64::from(file.test_set.version)),
            Some(i64::from(file.test_set.cases)),
            ("VERDICT_NO_TEST_SET", "VERDICT_TEST_SET_MISMATCH"),
        )?;
        let body = String::from_utf8(bytes)
            .map_err(|_| EngineError::refused("VERDICT_INVALID", "the file is not UTF-8"))?;
        let sha = cledion_audit::sha_hex(body.as_bytes());
        let row = self.db.insert_verdict(&NewVerdict {
            process_key,
            test_set_id: &set.id,
            decision: file.verdict.as_str(),
            run_id: &file.run.id,
            finished_at: &file.run.finished_at,
            file_sha256: &sha,
            body: &body,
        })?;
        tracing::info!(
            target: "cledion::verdicts",
            decision = file.verdict.as_str(),
            version = set.version,
            "verdict imported"
        );
        let process = self.process_row(process_key)?;
        view_of(&row, process.as_ref()).ok_or_else(|| {
            EngineError::refused("VERDICT_INVALID", "the stored file cannot be read")
        })
    }

    /// A process's verdicts, newest import first. A stored verdict this reader cannot read (one
    /// a newer version stored) is refused, never left out.
    pub fn verdicts(&self, process_key: &str) -> Result<Vec<VerdictView>> {
        let process = self.process_row(process_key)?;
        self.db
            .verdicts(process_key)?
            .iter()
            .map(|r| {
                view_of(r, process.as_ref()).ok_or_else(|| {
                    EngineError::refused(
                        "VERDICT_STORED_INVALID",
                        "a stored verdict cannot be read by this version",
                    )
                })
            })
            .collect()
    }

    /// The audit report as the export writes it.
    pub fn audit_report(&self) -> Result<AuditReport> {
        let inventory = self.inventory(None)?;
        let verdicts: HashMap<String, VerdictRow> = self
            .db
            .current_verdicts()?
            .into_iter()
            .map(|v| (v.process_key.clone(), v))
            .collect();
        let newest: HashMap<String, TestSetRow> = self
            .db
            .newest_test_sets()?
            .into_iter()
            .map(|s| (s.process_key.clone(), s))
            .collect();

        let verdict_input = |key: &str| -> Result<(Option<TestSetInput>, Option<VerdictInput>)> {
            let Some(v) = verdicts.get(key) else {
                return Ok((newest.get(key).map(test_set_input), None));
            };
            let set = self.db.test_set(&v.test_set_id)?;
            let file = cledion_audit::parse(v.body.as_bytes()).ok();
            Ok((
                set.as_ref().map(test_set_input),
                file.map(|file| VerdictInput {
                    file,
                    file_sha256: v.file_sha256.clone(),
                }),
            ))
        };

        let mut processes = Vec::new();
        for p in &inventory.processes {
            let (set, verdict) = verdict_input(&p.key)?;
            processes.push(process_input(&p.key, Some(p), set, verdict));
        }
        // A process scored earlier whose traces fell out of the window still belongs in the
        // report.
        let mut missing: Vec<&String> = verdicts
            .keys()
            .filter(|k| !inventory.processes.iter().any(|p| &p.key == *k))
            .collect();
        missing.sort();
        for key in missing {
            let (set, verdict) = verdict_input(key)?;
            processes.push(process_input(key, None, set, verdict));
        }

        let sources = self
            .db
            .trace_sources()?
            .into_iter()
            .map(|s| s.name)
            .collect();
        Ok(cledion_audit::build(ReportInput {
            workspace: self.db.workspace_summary()?.workspace_name,
            generated_at: self.clock.iso(),
            covered_days: inventory.covered_days,
            traces: inventory.traces,
            sources,
            processes,
        }))
    }

    /// Writes `<workspace>-ai-process-audit-<date>.html` and `.pdf` into `dir`.
    pub fn export_audit_report(&self, dir: &Path) -> Result<ExportedReport> {
        let report = self.audit_report()?;
        let stem = format!(
            "{}-ai-process-audit-{}",
            slug(&report.workspace, "workspace"),
            report.generated_at.get(..10).unwrap_or("today")
        );
        let html = format!("{stem}.html");
        let pdf = format!("{stem}.pdf");
        crate::files::publish(
            dir,
            &[
                (
                    html.as_str(),
                    cledion_audit::render_html(&report).into_bytes(),
                ),
                (pdf.as_str(), cledion_audit::render_pdf(&report)),
            ],
        )?;
        let (html, pdf) = (dir.join(html), dir.join(pdf));
        tracing::info!(
            target: "cledion::verdicts",
            processes = report.processes.len(),
            scored = report.now + report.close + report.not_yet,
            "audit report exported"
        );
        Ok(ExportedReport {
            html_path: html,
            pdf_path: pdf,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::slug;
    use crate::testsets::tests::{engine_with_golden_set, INVOICES};

    #[test]
    fn a_stored_verdict_this_reader_cannot_read_is_refused_not_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_golden_set(dir.path());
        let set = engine.test_sets(INVOICES).unwrap().remove(0);
        engine
            .db()
            .insert_verdict(&cledion_db::NewVerdict {
                process_key: INVOICES,
                test_set_id: &set.id,
                decision: "now",
                run_id: "run-1",
                finished_at: "2026-12-01T00:00:00Z",
                file_sha256: &"0".repeat(64),
                body: r#"{"written_by": "a later version"}"#,
            })
            .unwrap();
        assert_eq!(
            engine.verdicts(INVOICES).unwrap_err().code(),
            "VERDICT_STORED_INVALID"
        );
    }

    #[test]
    fn slugs() {
        assert_eq!(
            slug("Bäckerei & Partner GmbH", "workspace"),
            "b-ckerei-partner-gmbh"
        );
        assert_eq!(slug("  ", "workspace"), "workspace");
        assert_eq!(slug("--", "process"), "process");
        assert_eq!(slug("Acme", "workspace"), "acme");
        assert_eq!(slug("invoice:extract v2", "process"), "invoice-extract-v2");
    }
}
