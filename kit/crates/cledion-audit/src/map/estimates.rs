//! The candidate models for each task shape, `kit/config/audit/estimates.json`:
//! which open models to try first on a label, short JSON, long JSON or normalisation task, each
//! with its source and date. No quality figure is held here, and none leaves the map.

use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{plain_name, MapError};
use crate::money::defaults::{load_capped, read_capped, Capped};

pub const KIND: &str = "cledion.audit_estimates";
pub const SCHEMA_VERSION: &str = "1.0.0";
pub const MAX_BYTES: u64 = 1024 * 1024;
const BUNDLED: &str = include_str!("../../../../config/audit/estimates.json");

/// A measurable process's task, from its output and token lengths.
#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "snake_case")]
pub enum TaskShape {
    Label,
    ShortJson,
    LongJson,
    Normalisation,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// Our own runs' results: model names, task shapes, summary figures.
    GateB,
    ModelCard,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub kind: SourceKind,
    /// Where it is, and what was taken from it.
    pub reference: String,
    /// `YYYY-MM-DD`.
    pub date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    /// As the money defaults' throughput estimates name it.
    pub model: String,
    /// A GPU of the money defaults; their default GPU when absent.
    #[serde(default)]
    pub gpu: Option<String>,
    pub sources: Vec<Source>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ShapeCandidates {
    pub shape: TaskShape,
    /// In the order to try them; the money is priced with the first that fits.
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Estimates {
    pub kind: String,
    pub schema_version: String,
    pub written_on: String,
    #[serde(default)]
    pub notes: Vec<String>,
    pub shapes: Vec<ShapeCandidates>,
}

impl Estimates {
    pub fn candidates(&self, shape: TaskShape) -> &[Candidate] {
        self.shapes
            .iter()
            .find(|s| s.shape == shape)
            .map_or(&[], |s| s.candidates.as_slice())
    }
}

pub fn bundled() -> Result<Estimates, MapError> {
    parse(BUNDLED.as_bytes())
}

pub fn load(path: &Path) -> Result<Estimates, MapError> {
    parse(&load_capped(path, MAX_BYTES).ok_or(MapError::EstimatesUnreadable)?)
}

pub fn parse(bytes: &[u8]) -> Result<Estimates, MapError> {
    let e: Estimates = read_capped(bytes, MAX_BYTES).map_err(|e| match e {
        Capped::TooLarge => bad("larger than 1 MiB"),
        Capped::Invalid(what) => bad(what),
    })?;
    check(&e)?;
    Ok(e)
}

fn bad(what: impl Into<String>) -> MapError {
    MapError::EstimatesInvalid(what.into())
}

/// `YYYY-MM-DD`, a real day.
pub(super) fn date(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    let [y, m, d] = parts.as_slice() else {
        return false;
    };
    let digits = |p: &str, n: usize| p.len() == n && p.bytes().all(|b| b.is_ascii_digit());
    if !(digits(y, 4) && digits(m, 2) && digits(d, 2)) {
        return false;
    }
    match (y.parse::<i32>(), m.parse::<u8>(), d.parse::<u8>()) {
        (Ok(y), Ok(m), Ok(d)) => time::Month::try_from(m)
            .and_then(|m| time::Date::from_calendar_date(y, m, d))
            .is_ok(),
        _ => false,
    }
}

fn reference(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= 500 && !s.chars().any(char::is_control)
}

/// Every shape once, at least one candidate each, and every candidate with a dated source.
pub fn check(e: &Estimates) -> Result<(), MapError> {
    if e.kind != KIND || e.schema_version != SCHEMA_VERSION {
        return Err(bad(format!("it must be {KIND} {SCHEMA_VERSION}")));
    }
    if !date(&e.written_on) {
        return Err(bad("written_on must be a date, YYYY-MM-DD"));
    }
    for shape in [
        TaskShape::Label,
        TaskShape::ShortJson,
        TaskShape::LongJson,
        TaskShape::Normalisation,
    ] {
        let n = e.shapes.iter().filter(|s| s.shape == shape).count();
        if n != 1 || e.candidates(shape).is_empty() {
            return Err(bad(format!(
                "every task shape must be listed once with a candidate ({shape:?} is not)"
            )));
        }
    }
    for c in e.shapes.iter().flat_map(|s| &s.candidates) {
        if !plain_name(&c.model) || c.gpu.as_deref().is_some_and(|g| !plain_name(g)) {
            return Err(bad("a candidate's model and GPU must be plain names"));
        }
        if c.sources.is_empty()
            || c.sources
                .iter()
                .any(|s| !reference(&s.reference) || !date(&s.date))
        {
            return Err(bad(format!(
                "{}: every candidate needs a source with its reference and date (YYYY-MM-DD)",
                c.model
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_bundled_candidate_is_from_gate_b_with_an_estimate_and_each_shape_starts_as_listed() {
        let e = bundled().unwrap();
        let money = crate::money::defaults::bundled().unwrap();
        for s in &e.shapes {
            for c in &s.candidates {
                let gpu = c.gpu.as_deref().unwrap_or(&money.default_gpu);
                assert!(money.estimate(&c.model, gpu).is_some(), "{}", c.model);
                assert!(c.sources.iter().all(|s| s.kind == SourceKind::GateB));
            }
        }
        let firsts: Vec<&str> = [
            TaskShape::Label,
            TaskShape::ShortJson,
            TaskShape::LongJson,
            TaskShape::Normalisation,
        ]
        .iter()
        .map(|s| e.candidates(*s)[0].model.as_str())
        .collect();
        assert_eq!(
            firsts,
            ["qwen3.5-4b", "qwen3.5-0.8b", "qwen3.5-9b", "qwen3.5-4b"]
        );
    }

    #[test]
    fn a_shape_without_a_candidate_or_a_source_without_a_date_is_refused() {
        let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        v["shapes"].as_array_mut().unwrap().pop();
        let e = parse(v.to_string().as_bytes()).unwrap_err();
        assert_eq!(e.code(), "map_estimates_invalid");

        let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        v["shapes"][0]["candidates"][0]["sources"][0]["date"] = serde_json::json!("6 Dec");
        assert!(parse(v.to_string().as_bytes()).is_err());

        let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        v["shapes"][0]["candidates"][0]["sources"] = serde_json::json!([]);
        assert!(parse(v.to_string().as_bytes()).is_err());
    }

    #[test]
    fn the_files_date_must_be_yyyy_mm_dd() {
        for wrong in ["6 Dec 2026", "2026-02-30"] {
            let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
            v["written_on"] = serde_json::json!(wrong);
            let e = parse(v.to_string().as_bytes()).unwrap_err();
            assert!(e.to_string().contains("written_on"), "{e}");
        }
    }

    #[test]
    fn the_file_holds_no_quality_figure() {
        let v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        let text = v["shapes"].to_string().to_lowercase();
        assert!(!text.contains('%'));
        let words: Vec<&str> = text.split(|c: char| !c.is_alphanumeric()).collect();
        for word in [
            "score", "scored", "accuracy", "right", "now", "close", "move",
        ] {
            assert!(!words.contains(&word), "{word}");
        }
    }
}
