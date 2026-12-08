//! Labelling: read the platform's predictions 1.x, build the list of cases people
//! settle, and write the labels 1.1.
//!
//! - The list mixes the cases to settle (`to_settle`), the audit cases (`to_audit`) and the
//!   sampled cases (`to_sample`) and shows them the same way.
//! - It is blind: a case shows every distinct answer the systems gave, in an order drawn from the
//!   case id, and never which system gave which. A person may answer "neither".
//! - Two people first settle the same cases, apart: up to [`TWO_PERSON_CASES`], drawn from the
//!   cases to settle. The first person's answer is the line's; both go in `two_person_check`.
//!   Whether they agree is the platform's to compute, so nothing here compares them.
//!
//! Pure logic, no I/O. Lines carry roles, never names.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sha_hex;

pub const PREDICTIONS_KIND: &str = "cledion.predictions_manifest";
pub const PREDICTIONS_FORMAT: &str = "cledion.prediction.v1";
pub const LABELS_KIND: &str = "cledion.labels_manifest";
pub const LABELS_FORMAT: &str = "cledion.label.v1";
/// The labels this app writes.
pub const LABELS_VERSION: &str = "1.1.0";
/// The newest predictions minor this app reads strictly; newer minors are read leniently.
const READ_MINOR: u64 = 1;
/// How many cases both people settle apart.
pub const TWO_PERSON_CASES: usize = 20;

const MEMBERS_1_0: &[&str] = &[
    "schema_version",
    "kind",
    "format",
    "process_key",
    "test_set",
    "created_at",
    "systems",
    "runs",
    "to_settle",
    "to_settle_candidate",
    "files",
];
const ADDED_IN_1_1: &[&str] = &[
    "to_audit",
    "audit_rate",
    "audit_seed",
    "to_sample",
    "sample_seed",
];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LabelsError {
    #[error("the predictions file is not valid: {0}")]
    Invalid(String),
    #[error("a predictions line is not valid: {0}")]
    BadLine(String),
}

impl LabelsError {
    pub fn code(&self) -> &'static str {
        match self {
            LabelsError::Invalid(_) => "PREDICTIONS_INVALID",
            LabelsError::BadLine(_) => "PREDICTIONS_LINE_INVALID",
        }
    }
}

fn bad(m: impl Into<String>) -> LabelsError {
    LabelsError::Invalid(m.into())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct System {
    pub id: String,
    pub model: String,
}

/// The members of `predictions.json` labelling needs. `test_set` is kept as written, so the
/// labels can repeat it exactly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Predictions {
    pub schema_version: String,
    pub kind: String,
    pub format: String,
    pub process_key: String,
    pub test_set: Value,
    pub systems: Vec<System>,
    pub to_settle: Vec<String>,
    pub to_settle_candidate: Option<String>,
    #[serde(default)]
    pub to_audit: Option<Vec<String>>,
    #[serde(default)]
    pub to_sample: Option<Vec<String>>,
}

impl Predictions {
    pub fn cases_sha256(&self) -> Option<&str> {
        self.test_set.get("cases_sha256").and_then(Value::as_str)
    }
    pub fn test_set_version(&self) -> Option<i64> {
        self.test_set.get("version").and_then(Value::as_i64)
    }
    pub fn test_set_cases(&self) -> Option<i64> {
        self.test_set.get("cases").and_then(Value::as_i64)
    }
}

fn version(s: &str) -> Option<(u64, u64, u64)> {
    let mut it = s.split('.').map(|p| p.parse::<u64>().ok());
    let v = (it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(v)
}

/// Reads `predictions.json`. A 1.0 or 1.1 file is read strictly at its own version; a newer minor
/// of v1 is read after ignoring the members this app does not know; another major is
/// refused.
pub fn parse_predictions(bytes: &[u8]) -> Result<Predictions, LabelsError> {
    let raw: Value = serde_json::from_slice(bytes).map_err(|_| bad("the file is not JSON"))?;
    let obj = raw
        .as_object()
        .ok_or_else(|| bad("the file is not a JSON object"))?;
    let (major, minor, _) = obj
        .get("schema_version")
        .and_then(Value::as_str)
        .and_then(version)
        .ok_or_else(|| bad("schema_version is missing or not major.minor.patch"))?;
    if major != 1 {
        return Err(bad(format!(
            "schema_version {major}.x is not read by this app"
        )));
    }
    if minor <= READ_MINOR {
        for k in obj.keys() {
            let known = MEMBERS_1_0.contains(&k.as_str())
                || (minor >= 1 && ADDED_IN_1_1.contains(&k.as_str()));
            if !known {
                return Err(bad(format!("{k} is not a member at this version")));
            }
        }
    }
    let p: Predictions = serde_json::from_value(raw).map_err(|e| bad(e.to_string()))?;
    if p.kind != PREDICTIONS_KIND {
        return Err(bad(format!("kind is not {PREDICTIONS_KIND}")));
    }
    if p.format != PREDICTIONS_FORMAT {
        return Err(bad(format!("format is not {PREDICTIONS_FORMAT}")));
    }
    if !p.systems.iter().any(|s| s.id == "live") {
        return Err(bad("there is no live system"));
    }
    if let Some(c) = &p.to_settle_candidate {
        if !p.systems.iter().any(|s| &s.id == c) {
            return Err(bad("to_settle_candidate names no system"));
        }
    }
    let settle: BTreeSet<&String> = p.to_settle.iter().collect();
    if settle.len() != p.to_settle.len() {
        return Err(bad("a case is twice in to_settle"));
    }
    if let Some(a) = &p.to_audit {
        if a.iter().any(|c| settle.contains(c)) {
            return Err(bad("a case is in both to_settle and to_audit"));
        }
    }
    if p.cases_sha256().is_none_or(|s| s.len() != 64) {
        return Err(bad("test_set.cases_sha256 is missing"));
    }
    Ok(p)
}

/// One line of `predictions.jsonl`, the members labelling needs.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct PredictionLine {
    pub case_id: String,
    pub system: String,
    pub repeat: u32,
    pub answer: Option<Value>,
}

pub fn parse_line(line: &str) -> Result<PredictionLine, LabelsError> {
    serde_json::from_str(line).map_err(|e| LabelsError::BadLine(e.to_string()))
}

/// Why a case is in the list: the reasons the labels write on its line.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Drawn {
    ToSettle,
    ToAudit,
}

impl Drawn {
    pub fn as_str(self) -> &'static str {
        match self {
            Drawn::ToSettle => "to_settle",
            Drawn::ToAudit => "to_audit",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "to_settle" => Some(Drawn::ToSettle),
            "to_audit" => Some(Drawn::ToAudit),
            _ => None,
        }
    }
}

/// A case in the list. `options` are the systems' distinct answers in a blind order; the list
/// keeps no record of which system gave which.
#[derive(Debug, Clone, PartialEq)]
pub struct QueueCase {
    pub case_id: String,
    pub drawn: Option<Drawn>,
    pub sampled: bool,
    /// Settled by both people apart.
    pub two_person: bool,
    pub options: Vec<Value>,
}

fn draw_key(salt: &str, id: &str) -> String {
    sha_hex(format!("{salt}\u{0}{id}").as_bytes())
}

/// The list people settle, in its order: the two-person cases first, then every other case to
/// settle, to audit or sampled, mixed. Every system's first-run answer is offered once.
pub fn queue(p: &Predictions, lines: &[PredictionLine]) -> Vec<QueueCase> {
    let mut why: BTreeMap<&str, (Option<Drawn>, bool)> = BTreeMap::new();
    for c in &p.to_settle {
        why.entry(c).or_default().0 = Some(Drawn::ToSettle);
    }
    for c in p.to_audit.iter().flatten() {
        why.entry(c).or_default().0 = Some(Drawn::ToAudit);
    }
    for c in p.to_sample.iter().flatten() {
        why.entry(c).or_default().1 = true;
    }

    let mut answers: HashMap<&str, Vec<&Value>> = HashMap::new();
    for l in lines.iter().filter(|l| l.repeat == 1) {
        if let (true, Some(a)) = (why.contains_key(l.case_id.as_str()), &l.answer) {
            let v = answers.entry(l.case_id.as_str()).or_default();
            if !v.contains(&a) {
                v.push(a);
            }
        }
    }

    let salt = p.cases_sha256().unwrap_or_default();
    let mut settle: Vec<&str> = p.to_settle.iter().map(String::as_str).collect();
    settle.sort_by_key(|c| draw_key(&format!("{salt}/two-person"), c));
    let two: BTreeSet<&str> = settle.into_iter().take(TWO_PERSON_CASES).collect();

    let mut out: Vec<(bool, String, QueueCase)> = why
        .into_iter()
        .map(|(id, (drawn, sampled))| {
            let mut options: Vec<Value> = answers
                .remove(id)
                .unwrap_or_default()
                .into_iter()
                .cloned()
                .collect();
            options.sort_by_key(|a| draw_key(&format!("{salt}/{id}"), &a.to_string()));
            let two_person = two.contains(id);
            (
                !two_person,
                draw_key(&format!("{salt}/order"), id),
                QueueCase {
                    case_id: id.to_string(),
                    drawn,
                    sampled,
                    two_person,
                    options,
                },
            )
        })
        .collect();
    out.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    out.into_iter().map(|(_, _, c)| c).collect()
}

/// A person's answer to one case.
#[derive(Debug, Clone, PartialEq)]
pub struct PersonLabel {
    pub case_id: String,
    pub answer: Value,
}

/// What the labels are written from.
pub struct LabelsInput<'a> {
    pub predictions: &'a Predictions,
    pub queue: &'a [QueueCase],
    pub first_role: &'a str,
    pub second_role: Option<&'a str>,
    /// The first person's answers: these settle the cases.
    pub first: &'a [PersonLabel],
    /// The second person's answers, to the two-person cases only.
    pub second: &'a [PersonLabel],
    pub created_at: &'a str,
}

#[derive(Serialize)]
struct FileEntry {
    name: &'static str,
    sha256: String,
    lines: usize,
    bytes: usize,
}

#[derive(Serialize)]
struct TwoPersonCase<'a> {
    case_id: &'a str,
    first: &'a Value,
    second: &'a Value,
}

#[derive(Serialize)]
struct TwoPersonCheck<'a> {
    first_role: &'a str,
    second_role: &'a str,
    cases: Vec<TwoPersonCase<'a>>,
}

#[derive(Serialize)]
struct Header<'a> {
    schema_version: &'static str,
    kind: &'static str,
    format: &'static str,
    process_key: &'a str,
    test_set: &'a Value,
    created_at: &'a str,
    two_person_check: Option<TwoPersonCheck<'a>>,
    files: Vec<FileEntry>,
    shown_blind: bool,
}

#[derive(Serialize)]
struct Line<'a> {
    case_id: &'a str,
    answer: &'a Value,
    settled_by: &'static str,
    role: &'a str,
    rule: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drawn: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sampled: Option<bool>,
}

/// The two files, `labels.json` then `labels.jsonl`, as bytes. One line per case the first
/// person settled, in case-id order. The two-person check is written once both people have
/// settled every two-person case; until then it is null.
pub fn write(input: &LabelsInput<'_>) -> Result<[(&'static str, Vec<u8>); 2], LabelsError> {
    let in_list: HashMap<&str, &QueueCase> = input
        .queue
        .iter()
        .map(|c| (c.case_id.as_str(), c))
        .collect();
    let mut first: Vec<&PersonLabel> = input.first.iter().collect();
    first.sort_by(|a, b| a.case_id.cmp(&b.case_id));
    let mut body = Vec::new();
    let mut seen = BTreeSet::new();
    for l in &first {
        let Some(c) = in_list.get(l.case_id.as_str()) else {
            return Err(bad(format!("{} was not drawn for people", l.case_id)));
        };
        if !seen.insert(l.case_id.as_str()) {
            return Err(bad(format!("{} is settled twice", l.case_id)));
        }
        let line = Line {
            case_id: &l.case_id,
            answer: &l.answer,
            settled_by: "person",
            role: input.first_role,
            rule: None,
            drawn: c.drawn.map(Drawn::as_str),
            sampled: c.sampled.then_some(true),
        };
        serde_json::to_writer(&mut body, &line).map_err(|e| bad(e.to_string()))?;
        body.push(b'\n');
    }

    let two_ids: Vec<&str> = input
        .queue
        .iter()
        .filter(|c| c.two_person)
        .map(|c| c.case_id.as_str())
        .collect();
    fn find<'l>(ls: &'l [PersonLabel], id: &str) -> Option<&'l PersonLabel> {
        ls.iter().find(|l| l.case_id == id)
    }
    let two_person_check = match input.second_role {
        Some(second_role) if !two_ids.is_empty() => {
            let mut ids = two_ids.clone();
            ids.sort_unstable();
            let pairs: Option<Vec<TwoPersonCase<'_>>> = ids
                .iter()
                .map(|id| {
                    Some(TwoPersonCase {
                        case_id: id,
                        first: &find(input.first, id)?.answer,
                        second: &find(input.second, id)?.answer,
                    })
                })
                .collect();
            pairs.map(|cases| TwoPersonCheck {
                first_role: input.first_role,
                second_role,
                cases,
            })
        }
        _ => None,
    };

    let header = Header {
        schema_version: LABELS_VERSION,
        kind: LABELS_KIND,
        format: LABELS_FORMAT,
        process_key: &input.predictions.process_key,
        test_set: &input.predictions.test_set,
        created_at: input.created_at,
        two_person_check,
        files: vec![FileEntry {
            name: "labels.jsonl",
            sha256: sha_hex(&body),
            lines: first.len(),
            bytes: body.len(),
        }],
        // Every line is a person's, shown without the systems' names.
        shown_blind: true,
    };
    let mut head = serde_json::to_vec_pretty(&header).map_err(|e| bad(e.to_string()))?;
    head.push(b'\n');
    Ok([("labels.json", head), ("labels.jsonl", body)])
}

/// Whether an answer a person typed has the shape of the systems' answers: a text where they
/// are texts, an object with the same members where they are objects.
pub fn same_shape(answer: &Value, like: &[Value]) -> bool {
    let Some(first) = like.first() else {
        return true;
    };
    match (first, answer) {
        (Value::String(_), Value::String(_)) => true,
        (Value::Object(a), Value::Object(b)) => {
            let ka: BTreeSet<&String> = a.keys().collect();
            let kb: BTreeSet<&String> = b.keys().collect();
            ka == kb
        }
        (Value::Array(_), Value::Array(_)) => true,
        (Value::Number(_), Value::Number(_)) | (Value::Bool(_), Value::Bool(_)) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn header(extra: Value) -> Value {
        let mut h = json!({
            "schema_version": "1.1.0",
            "kind": PREDICTIONS_KIND,
            "format": PREDICTIONS_FORMAT,
            "process_key": "prompt:po-matching",
            "test_set": {"version": 1, "cases_sha256": "ab".repeat(32), "cases": 30},
            "created_at": "2026-12-03T17:46:22Z",
            "systems": [
                {"id": "live", "model": "m-live", "tuned": false, "provider": "p", "models": ["m-live"]},
                {"id": "open", "model": "m-open", "tuned": false, "provider": null, "models": null}
            ],
            "runs": [],
            "to_settle": (0..25).map(|i| format!("c{i:02}")).collect::<Vec<_>>(),
            "to_settle_candidate": "open",
            "files": [],
            "to_audit": ["c27", "c28"],
            "audit_rate": 0.1,
            "audit_seed": 7,
            "to_sample": ["c00", "c29"],
            "sample_seed": 13
        });
        for (k, v) in extra.as_object().unwrap() {
            h[k] = v.clone();
        }
        h
    }

    fn lines() -> Vec<PredictionLine> {
        (0..30)
            .flat_map(|i| {
                let id = format!("c{i:02}");
                [
                    PredictionLine {
                        case_id: id.clone(),
                        system: "live".into(),
                        repeat: 1,
                        answer: Some(json!({"po": format!("PO-{i}")})),
                    },
                    PredictionLine {
                        case_id: id.clone(),
                        system: "open".into(),
                        repeat: 1,
                        answer: Some(json!({"po": if i < 25 { Value::Null } else { json!(format!("PO-{i}")) }})),
                    },
                    PredictionLine {
                        case_id: id,
                        system: "open".into(),
                        repeat: 2,
                        answer: Some(json!({"po": "repeat"})),
                    },
                ]
            })
            .collect()
    }

    fn parsed() -> Predictions {
        parse_predictions(header(json!({})).to_string().as_bytes()).unwrap()
    }

    #[test]
    fn versions_are_read_as_the_format_says() {
        assert!(parsed().to_audit.is_some());
        let newer = header(json!({"schema_version": "1.2.0", "later": {"x": 1}}));
        assert!(parse_predictions(newer.to_string().as_bytes()).is_ok());
        let unknown = header(json!({"later": 1}));
        assert!(parse_predictions(unknown.to_string().as_bytes()).is_err());
        let mut old = header(json!({"schema_version": "1.0.0"}));
        assert!(parse_predictions(old.to_string().as_bytes()).is_err());
        for k in ADDED_IN_1_1 {
            old.as_object_mut().unwrap().remove(*k);
        }
        assert!(parse_predictions(old.to_string().as_bytes()).is_ok());
        let major = header(json!({"schema_version": "2.0.0"}));
        assert!(parse_predictions(major.to_string().as_bytes()).is_err());
        let both = header(json!({"to_audit": ["c01"]}));
        assert!(parse_predictions(both.to_string().as_bytes()).is_err());
    }

    #[test]
    fn the_list_mixes_every_reason_and_never_names_a_system() {
        let q = queue(&parsed(), &lines());
        assert_eq!(q.len(), 28, "25 to settle, 2 to audit, 1 sampled only");
        assert!(q[..20]
            .iter()
            .all(|c| c.two_person && c.drawn == Some(Drawn::ToSettle)));
        assert_eq!(q.iter().filter(|c| c.two_person).count(), TWO_PERSON_CASES);
        let c29 = q.iter().find(|c| c.case_id == "c29").unwrap();
        assert_eq!((c29.drawn, c29.sampled), (None, true));
        let c00 = q.iter().find(|c| c.case_id == "c00").unwrap();
        assert_eq!((c00.drawn, c00.sampled), (Some(Drawn::ToSettle), true));
        // Disagreements offer both answers, agreements one; repeats are never offered.
        assert_eq!(c00.options.len(), 2);
        assert_eq!(
            q.iter().find(|c| c.case_id == "c27").unwrap().options.len(),
            1
        );
        assert!(q
            .iter()
            .all(|c| c.options.iter().all(|o| o["po"] != "repeat")));
        // The order is the same every time.
        assert_eq!(q, queue(&parsed(), &lines()));
    }

    #[test]
    fn labels_are_written_as_labels_1_1() {
        let p = parsed();
        let q = queue(&p, &lines());
        let label = |id: &str| PersonLabel {
            case_id: id.into(),
            answer: json!({"po": null}),
        };
        let first: Vec<PersonLabel> = q.iter().map(|c| label(&c.case_id)).collect();
        let second: Vec<PersonLabel> = q
            .iter()
            .filter(|c| c.two_person)
            .map(|c| label(&c.case_id))
            .collect();
        let write_with = |second: &[PersonLabel]| {
            write(&LabelsInput {
                predictions: &p,
                queue: &q,
                first_role: "accounts payable",
                second_role: Some("controlling"),
                first: &first,
                second,
                created_at: "2026-12-04T12:00:00Z",
            })
            .unwrap()
        };
        let [(_, head), (_, body)] = write_with(&second);
        let h: Value = serde_json::from_slice(&head).unwrap();
        assert_eq!(h["schema_version"], "1.1.0");
        assert_eq!(h["shown_blind"], true);
        assert_eq!(h["test_set"], p.test_set);
        assert_eq!(h["files"][0]["sha256"], sha_hex(&body));
        assert_eq!(h["files"][0]["lines"], 28);
        assert_eq!(h["two_person_check"]["cases"].as_array().unwrap().len(), 20);
        assert!(h["two_person_check"].get("agreed").is_none());
        let text = String::from_utf8(body).unwrap();
        let c00: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(c00["drawn"], "to_settle");
        assert_eq!(c00["sampled"], true);
        assert_eq!(c00["rule"], Value::Null);
        let c29: Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        assert!(c29.get("drawn").is_none());
        let c27: Value = text
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .find(|l| l["case_id"] == "c27")
            .unwrap();
        assert_eq!(c27["drawn"], "to_audit");
        assert!(c27.get("sampled").is_none());

        // Until the second person is done, the check is null.
        let [(_, head), _] = write_with(&second[..5]);
        let h: Value = serde_json::from_slice(&head).unwrap();
        assert!(h["two_person_check"].is_null());
    }

    #[test]
    fn a_typed_answer_must_have_the_systems_shape() {
        let like = [json!({"po": "PO-1"})];
        assert!(same_shape(&json!({"po": null}), &like));
        assert!(!same_shape(&json!({"po_number": null}), &like));
        assert!(!same_shape(&json!("PO-1"), &like));
        assert!(same_shape(&json!("invoice"), &[json!("receipt")]));
    }
}
