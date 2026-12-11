//! Labelling: import the platform's predictions for a frozen test set, let people
//! settle the cases it drew, blind, and export labels 1.1 beside the predictions.
//!
//! A view never says which system gave an answer or why a case is in the list: it carries the
//! case's input and its distinct answers in a blind order, nothing else. People are roles,
//! never names.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use cledion_audit::labels::{self, Drawn, PersonLabel, Predictions, QueueCase};
use cledion_db::{LabelRow, LabellingRow, NewLabelling};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Engine, EngineError, Result};

/// A predictions header is small; its lines file holds every case times every run.
const MAX_HEADER_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LINES_BYTES: u64 = 512 * 1024 * 1024;
/// A role is a job title, short, never a name the engine could check; this only bounds it.
pub const MAX_ROLE_CHARS: usize = 60;

/// One case as stored: the queue's members and the case's input.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredCase {
    case_id: String,
    drawn: Option<String>,
    sampled: bool,
    two_person: bool,
    input: Value,
    options: Vec<Value>,
}

impl StoredCase {
    fn queue_case(&self) -> QueueCase {
        QueueCase {
            case_id: self.case_id.clone(),
            drawn: self.drawn.as_deref().and_then(Drawn::parse),
            sampled: self.sampled,
            two_person: self.two_person,
            options: self.options.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GivenAnswer {
    pub answer: Value,
    pub neither: bool,
}

/// A case as a person sees it: no system, no reason it was drawn.
#[derive(Debug, Clone, Serialize)]
pub struct LabelCase {
    pub case_id: String,
    pub two_person: bool,
    pub input: Value,
    pub options: Vec<Value>,
    pub first: Option<GivenAnswer>,
    pub second: Option<GivenAnswer>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LabellingView {
    pub id: String,
    pub process_key: String,
    pub test_set_id: String,
    pub test_set_version: i64,
    pub imported_at: String,
    pub first_role: Option<String>,
    pub second_role: Option<String>,
    pub cases: Vec<LabelCase>,
    pub settled: usize,
    pub two_person_cases: usize,
    pub second_done: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LabellingSummary {
    pub id: String,
    pub test_set_version: i64,
    pub imported_at: String,
    pub cases: usize,
    pub settled: usize,
}

/// A run as the predictions header lists it; every run answers every case of the set.
#[derive(Deserialize)]
struct Run {
    system: String,
    repeat: u32,
}

/// One person's answer to one case: one of the shown answers, or one they typed (`neither`) in
/// the same shape.
#[derive(Debug, Clone)]
pub struct NewLabel {
    pub labelling_id: String,
    pub case_id: String,
    pub pass: Pass,
    pub answer: Value,
    pub neither: bool,
}

/// Who answers: the first person settles every case, the second the two-person cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pass {
    First,
    Second,
}

impl Pass {
    /// As the store writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Pass::First => "first",
            Pass::Second => "second",
        }
    }
}

impl std::str::FromStr for Pass {
    type Err = EngineError;

    fn from_str(s: &str) -> Result<Pass> {
        match s {
            "first" => Ok(Pass::First),
            "second" => Ok(Pass::Second),
            _ => Err(EngineError::refused(
                "LABEL_PASS",
                "pass is first or second",
            )),
        }
    }
}

fn read_capped(path: &Path, cap: u64, what: &str) -> Result<Vec<u8>> {
    crate::files::read_capped(
        path,
        cap,
        what,
        "PREDICTIONS_UNREADABLE",
        "PREDICTIONS_INVALID",
    )
}

fn stored_cases(row: &LabellingRow) -> Result<Vec<StoredCase>> {
    serde_json::from_str(&row.queue)
        .map_err(|_| EngineError::refused("LABELLING_INVALID", "the stored list cannot be read"))
}

fn stored_predictions(row: &LabellingRow) -> Result<Predictions> {
    serde_json::from_str(&row.predictions).map_err(|_| {
        EngineError::refused("LABELLING_INVALID", "the stored predictions cannot be read")
    })
}

fn given(labels: &[LabelRow], case_id: &str, pass: Pass) -> Option<GivenAnswer> {
    let l = labels
        .iter()
        .find(|l| l.case_id == case_id && l.pass == pass.as_str())?;
    Some(GivenAnswer {
        answer: serde_json::from_str(&l.answer).ok()?,
        neither: l.neither,
    })
}

fn role(r: Option<String>) -> Result<Option<String>> {
    let r = r.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if r.as_ref()
        .is_some_and(|s| s.chars().count() > MAX_ROLE_CHARS)
    {
        return Err(EngineError::refused(
            "ROLE_TOO_LONG",
            "a role is a short job title",
        ));
    }
    Ok(r)
}

impl Engine {
    fn labelling_row(&self, id: &str) -> Result<LabellingRow> {
        self.db
            .labelling(id)?
            .ok_or_else(|| EngineError::refused("NO_SUCH_LABELLING", "that labelling list is gone"))
    }

    fn labelling_view(&self, row: &LabellingRow) -> Result<LabellingView> {
        let cases = stored_cases(row)?;
        let labels = self.db.labels(&row.id)?;
        let version = self
            .db
            .test_set(&row.test_set_id)?
            .map(|s| s.version)
            .unwrap_or_default();
        let cases: Vec<LabelCase> = cases
            .into_iter()
            .map(|c| LabelCase {
                first: given(&labels, &c.case_id, Pass::First),
                second: given(&labels, &c.case_id, Pass::Second),
                case_id: c.case_id,
                two_person: c.two_person,
                input: c.input,
                options: c.options,
            })
            .collect();
        Ok(LabellingView {
            id: row.id.clone(),
            process_key: row.process_key.clone(),
            test_set_id: row.test_set_id.clone(),
            test_set_version: version,
            imported_at: row.imported_at.clone(),
            first_role: row.first_role.clone(),
            second_role: row.second_role.clone(),
            settled: cases.iter().filter(|c| c.first.is_some()).count(),
            two_person_cases: cases.iter().filter(|c| c.two_person).count(),
            second_done: cases
                .iter()
                .filter(|c| c.two_person && c.second.is_some())
                .count(),
            cases,
        })
    }

    /// Reads `predictions.json` and `predictions.jsonl` from a folder the platform returned and
    /// stores the list of cases people settle. The set is found by the hash of its cases file.
    pub fn import_predictions(&self, process_key: &str, dir: &Path) -> Result<LabellingView> {
        let head = read_capped(
            &dir.join("predictions.json"),
            MAX_HEADER_BYTES,
            "predictions.json",
        )?;
        let p = labels::parse_predictions(&head)?;
        if p.process_key != process_key {
            return Err(EngineError::refused(
                "PREDICTIONS_OTHER_PROCESS",
                "the predictions are for a different process",
            ));
        }
        let body = read_capped(
            &dir.join("predictions.jsonl"),
            MAX_LINES_BYTES,
            "predictions.jsonl",
        )?;
        let header: Value = serde_json::from_slice(&head).map_err(|_| {
            EngineError::refused("PREDICTIONS_INVALID", "the predictions file is not valid")
        })?;
        let listed = header["files"].as_array().and_then(|files| {
            files.iter().find(|f| f["name"] == "predictions.jsonl")?["sha256"]
                .as_str()
                .map(str::to_string)
        });
        if listed.as_deref() != Some(cledion_audit::sha_hex(&body).as_str()) {
            return Err(EngineError::refused(
                "PREDICTIONS_HASH_MISMATCH",
                "predictions.jsonl is not the file its header names",
            ));
        }
        let set = self.frozen_set(
            process_key,
            p.cases_sha256().unwrap_or_default(),
            p.test_set_version(),
            p.test_set_cases(),
            ("PREDICTIONS_NO_TEST_SET", "PREDICTIONS_TEST_SET_MISMATCH"),
        )?;
        let text = std::str::from_utf8(&body).map_err(|_| {
            EngineError::refused("PREDICTIONS_INVALID", "predictions.jsonl is not UTF-8")
        })?;
        let lines = text
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
            .map(|(i, l)| {
                labels::parse_line(l).map_err(|e| {
                    EngineError::refused(
                        e.code(),
                        format!("line {} of predictions.jsonl is not valid", i + 1),
                    )
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut lines = one_answer_per_run(lines)?;
        // The job ran the company's own process, whose instructions may hold a key an answer
        // echoes: each answer is redacted with the store's level before it is kept, as the
        // frozen references it is compared with were.
        let level = self.privacy()?;
        for line in &mut lines {
            if let Some(answer) = line.answer.as_mut() {
                cledion_redact::redact_json(answer, level);
            }
        }

        let mut inputs: HashMap<String, Value> = HashMap::new();
        for line in self.db.test_case_lines(&set.id)? {
            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                if let Some(id) = v["id"].as_str() {
                    inputs.insert(id.to_string(), v["input"].clone());
                }
            }
        }
        let runs: Vec<Run> = serde_json::from_value(header["runs"].clone()).map_err(|_| {
            EngineError::refused("PREDICTIONS_INVALID", "the header's runs cannot be read")
        })?;
        let declared: HashSet<(&str, u32)> =
            runs.iter().map(|r| (r.system.as_str(), r.repeat)).collect();
        if lines
            .iter()
            .any(|l| !declared.contains(&(l.system.as_str(), l.repeat)))
        {
            return Err(EngineError::refused(
                "PREDICTIONS_UNDECLARED_RUN",
                "predictions.jsonl answers for a run its header does not list",
            ));
        }
        let answered: HashSet<(&str, &str, u32)> = lines
            .iter()
            .map(|l| (l.case_id.as_str(), l.system.as_str(), l.repeat))
            .collect();
        let complete = runs.iter().all(|r| {
            inputs
                .keys()
                .all(|case| answered.contains(&(case.as_str(), r.system.as_str(), r.repeat)))
        });
        if runs.is_empty() || !complete {
            return Err(EngineError::refused(
                "PREDICTIONS_INCOMPLETE",
                "predictions.jsonl lacks a run's answer to a case of the set",
            ));
        }
        let queue = labels::queue(&p, &lines);
        let mut stored = Vec::with_capacity(queue.len());
        for c in queue {
            let input = inputs.remove(&c.case_id).ok_or_else(|| {
                EngineError::refused(
                    "PREDICTIONS_CASE_UNKNOWN",
                    "the predictions name a case the set does not hold",
                )
            })?;
            stored.push(StoredCase {
                drawn: c.drawn.map(|d| d.as_str().to_string()),
                case_id: c.case_id,
                sampled: c.sampled,
                two_person: c.two_person,
                input,
                options: c.options,
            });
        }
        let row = self.db.insert_labelling(&NewLabelling {
            process_key,
            test_set_id: &set.id,
            predictions_sha256: &cledion_audit::sha_hex(&head),
            predictions: &serde_json::to_string(&p).map_err(|_| {
                EngineError::refused("PREDICTIONS_INVALID", "the predictions cannot be stored")
            })?,
            queue: &serde_json::to_string(&stored).map_err(|_| {
                EngineError::refused("PREDICTIONS_INVALID", "the list cannot be stored")
            })?,
        })?;
        tracing::info!(target: "cledion::labelling", cases = stored.len(), "predictions imported");
        self.labelling_view(&row)
    }

    /// A process's labelling lists, newest import first.
    pub fn labellings(&self, process_key: &str) -> Result<Vec<LabellingSummary>> {
        let mut out = Vec::new();
        for r in self.db.labellings(process_key)? {
            let v = self.labelling_view(&r)?;
            out.push(LabellingSummary {
                id: v.id,
                test_set_version: v.test_set_version,
                imported_at: v.imported_at,
                cases: v.cases.len(),
                settled: v.settled,
            });
        }
        Ok(out)
    }

    pub fn labelling(&self, id: &str) -> Result<LabellingView> {
        let r = self.labelling_row(id)?;
        self.labelling_view(&r)
    }

    /// The two people's roles (a job, never a name).
    pub fn set_labelling_roles(
        &self,
        id: &str,
        first_role: Option<String>,
        second_role: Option<String>,
    ) -> Result<LabellingView> {
        let (first, second) = (role(first_role)?, role(second_role)?);
        if first.is_some() && first == second {
            return Err(EngineError::refused(
                "ROLES_SAME",
                "the two people need different roles",
            ));
        }
        self.db
            .set_labelling_roles(id, first.as_deref(), second.as_deref())?;
        self.labelling(id)
    }

    pub fn put_label(&self, label: &NewLabel) -> Result<()> {
        let r = self.labelling_row(&label.labelling_id)?;
        let case = stored_cases(&r)?
            .into_iter()
            .find(|c| c.case_id == label.case_id)
            .ok_or_else(|| {
                EngineError::refused("LABEL_CASE_UNKNOWN", "that case is not in the list")
            })?;
        if label.pass == Pass::Second && !case.two_person {
            return Err(EngineError::refused(
                "LABEL_NOT_TWO_PERSON",
                "the second person settles the two-person cases only",
            ));
        }
        if !label.neither && !case.options.contains(&label.answer) {
            return Err(EngineError::refused(
                "LABEL_NOT_AN_OPTION",
                "that answer is not one of the shown answers",
            ));
        }
        if label.neither && !labels::same_shape(&label.answer, &case.options) {
            return Err(EngineError::refused(
                "LABEL_SHAPE",
                "the answer does not have the shape of the systems' answers",
            ));
        }
        let text = serde_json::to_string(&label.answer)
            .map_err(|_| EngineError::refused("LABEL_SHAPE", "the answer is not JSON"))?;
        self.db.put_label(
            &label.labelling_id,
            &label.case_id,
            label.pass.as_str(),
            &text,
            label.neither,
        )?;
        Ok(())
    }

    pub fn clear_label(&self, id: &str, case_id: &str, pass: Pass) -> Result<()> {
        Ok(self.db.clear_label(id, case_id, pass.as_str())?)
    }

    /// Writes `labels.json` and `labels.jsonl` into `dir`, made when absent.
    pub fn export_labels(&self, id: &str, dir: &Path) -> Result<()> {
        let r = self.labelling_row(id)?;
        let first_role = r.first_role.as_deref().ok_or_else(|| {
            EngineError::refused(
                "LABELS_NO_ROLE",
                "name the first person's role before exporting",
            )
        })?;
        let p = stored_predictions(&r)?;
        let cases = stored_cases(&r)?;
        let queue: Vec<QueueCase> = cases.iter().map(StoredCase::queue_case).collect();
        let mut first = Vec::new();
        let mut second = Vec::new();
        for l in self.db.labels(id)? {
            let answer: Value = serde_json::from_str(&l.answer).map_err(|_| {
                EngineError::refused("LABELLING_INVALID", "a stored answer cannot be read")
            })?;
            let label = PersonLabel {
                case_id: l.case_id,
                answer,
            };
            match l.pass.parse::<Pass>() {
                Ok(Pass::First) => first.push(label),
                Ok(Pass::Second) => second.push(label),
                Err(_) => {
                    return Err(EngineError::refused(
                        "LABELLING_INVALID",
                        "a stored label's pass cannot be read",
                    ))
                }
            }
        }
        if first.is_empty() {
            return Err(EngineError::refused(
                "LABELS_EMPTY",
                "no case is settled yet",
            ));
        }
        let created_at = self.clock.iso();
        let files = labels::write(&labels::LabelsInput {
            predictions: &p,
            queue: &queue,
            first_role,
            second_role: r.second_role.as_deref(),
            first: &first,
            second: &second,
            created_at: &created_at,
        })?;
        crate::files::publish(dir, &files)?;
        tracing::info!(target: "cledion::labelling", lines = first.len(), "labels exported");
        Ok(())
    }
}

/// One answer per case, system and repeat: a line repeated as it is collapses, a second answer
/// for the same run is refused, since the list would otherwise show whichever came first.
fn one_answer_per_run(lines: Vec<labels::PredictionLine>) -> Result<Vec<labels::PredictionLine>> {
    let mut seen: HashMap<(String, String, u32), usize> = HashMap::new();
    let mut kept: Vec<labels::PredictionLine> = Vec::with_capacity(lines.len());
    for line in lines {
        let key = (line.case_id.clone(), line.system.clone(), line.repeat);
        match seen.get(&key) {
            Some(&i) if kept[i].answer == line.answer => {}
            Some(_) => {
                return Err(EngineError::refused(
                    "PREDICTIONS_CONFLICT",
                    "predictions.jsonl gives one run two answers to a case",
                ))
            }
            None => {
                seen.insert(key, kept.len());
                kept.push(line);
            }
        }
    }
    Ok(kept)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::{json, Value};

    use crate::testsets::tests::{answers, engine_with_golden_set, INVOICES};

    /// Rewrites a bundle's predictions.jsonl and the hash its header lists.
    fn rewrite_lines(folder: &Path, edit: impl FnOnce(&str) -> String) -> String {
        let lines = std::fs::read_to_string(folder.join("predictions.jsonl")).unwrap();
        let new = edit(&lines);
        std::fs::write(folder.join("predictions.jsonl"), &new).unwrap();
        let mut head: Value =
            serde_json::from_slice(&std::fs::read(folder.join("predictions.json")).unwrap())
                .unwrap();
        for f in head["files"].as_array_mut().unwrap() {
            if f["name"] == "predictions.jsonl" {
                f["sha256"] = cledion_audit::sha_hex(new.as_bytes()).into();
            }
        }
        std::fs::write(folder.join("predictions.json"), head.to_string()).unwrap();
        lines
    }

    #[test]
    fn a_line_of_a_run_the_header_does_not_list_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_golden_set(dir.path());
        for (name, system, repeat) in [
            ("ghost", json!("ghost-system"), None),
            ("repeat", Value::Null, Some(9)),
        ] {
            let folder = answers(dir.path(), name, |_| {});
            rewrite_lines(&folder, |lines| {
                let mut extra: Value = serde_json::from_str(lines.lines().next().unwrap()).unwrap();
                if !system.is_null() {
                    extra["system"] = system.clone();
                }
                if let Some(r) = repeat {
                    extra["repeat"] = json!(r);
                }
                format!("{lines}{extra}\n")
            });
            let e = engine.import_predictions(INVOICES, &folder).unwrap_err();
            assert_eq!(e.code(), "PREDICTIONS_UNDECLARED_RUN", "{name}");
        }
        assert!(
            engine.labellings(INVOICES).unwrap().is_empty(),
            "nothing was stored"
        );
    }

    #[test]
    fn a_run_with_two_answers_to_a_case_is_refused_and_a_repeated_line_collapses() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_golden_set(dir.path());
        let first_line = |lines: &str| lines.lines().next().unwrap().to_string();

        let conflict = answers(dir.path(), "conflict", |_| {});
        rewrite_lines(&conflict, |lines| {
            let mut other: Value = serde_json::from_str(&first_line(lines)).unwrap();
            other["answer"] = json!({"a different": "answer"});
            format!("{lines}{other}\n")
        });
        let e = engine.import_predictions(INVOICES, &conflict).unwrap_err();
        assert_eq!(e.code(), "PREDICTIONS_CONFLICT");
        assert!(engine.labellings(INVOICES).unwrap().is_empty());

        let repeated = answers(dir.path(), "repeated", |_| {});
        rewrite_lines(&repeated, |lines| format!("{lines}{}\n", first_line(lines)));
        let view = engine.import_predictions(INVOICES, &repeated).unwrap();
        let whole = answers(dir.path(), "whole", |_| {});
        let other = engine_with_golden_set(&dir.path().join("second"));
        assert_eq!(
            serde_json::to_value(&view.cases).unwrap(),
            serde_json::to_value(other.import_predictions(INVOICES, &whole).unwrap().cases)
                .unwrap(),
            "the repeated line changes nothing"
        );
    }

    #[test]
    fn a_bundle_missing_a_line_of_a_listed_run_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_golden_set(dir.path());
        let folder = answers(dir.path(), "partial", |_| {});
        let mut kept = String::new();
        let lines = rewrite_lines(&folder, |lines| {
            kept = lines
                .lines()
                .filter(|l| !(l.contains("\"case-0003\"") && l.contains("\"open-2b-2\"")))
                .map(|l| format!("{l}\n"))
                .collect();
            kept.clone()
        });
        assert_eq!(kept.lines().count() + 1, lines.lines().count());

        let e = engine.import_predictions(INVOICES, &folder).unwrap_err();
        assert_eq!(e.code(), "PREDICTIONS_INCOMPLETE");
        assert!(
            engine.labellings(INVOICES).unwrap().is_empty(),
            "nothing was stored"
        );
        let whole = answers(dir.path(), "whole", |_| {});
        engine.import_predictions(INVOICES, &whole).unwrap();
    }
}
