//! The bill check: the share of the provider's bill the traces explain, per model, the gap and
//! the stated tolerance. The bill comes from the provider's cost API ([`api`]: OpenAI's
//! organization costs, Anthropic's admin cost report) or, as a fallback, a bill export file
//! ([`csv`]). Only [`api::fetch_bill`] reaches the network, through a [`BillClient`], which
//! follows no redirect; everything else here is pure.

pub mod api;
pub mod csv;
mod net;

pub use net::BillClient;

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::facts::rfc3339;
use super::plain_name;

/// The largest amount one line of a bill may hold, either way.
const MAX_AMOUNT: f64 = 1e12;
/// A bill naming more models than this is refused: a provider bills a few hundred at most, and
/// each one is a row the check, the map and the report carry.
const MAX_MODELS: usize = 10_000;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum BillError {
    #[error("the environment variable {0} holding the admin key is not set")]
    KeyMissing(String),
    #[error("the admin key's environment variable must be named in A-Z, 0-9 and _")]
    KeyNameInvalid,
    #[error("the admin key's environment variable is one the kit keeps its own secret in")]
    KeyNameReserved,
    #[error("the provider refused the admin key (HTTP {0})")]
    KeyRefused(u16),
    #[error("the provider's cost API answered HTTP {0}")]
    Refused(u16),
    #[error("the provider's cost API could not be reached")]
    FetchFailed,
    #[error("the provider's answer is larger than 8 MiB")]
    AnswerTooLarge,
    #[error("the provider's answer is not a cost page: {0}")]
    AnswerInvalid(String),
    #[error("the provider's cost API gave more than 100 pages")]
    TooManyPages,
    #[error("the provider's cost API named a page it had already sent")]
    CursorLoop,
    #[error("the bill holds an amount in {0}, not USD")]
    NotUsd(String),
    #[error("the bill export is invalid: {0}")]
    CsvInvalid(String),
    #[error("the bill export's line {0} has more than 256 fields")]
    CsvTooManyFields(usize),
    #[error("the bill names more than 10,000 models")]
    TooManyModels,
    #[error("the bill check's input is invalid: {0}")]
    Invalid(String),
}

impl BillError {
    pub fn code(&self) -> &'static str {
        match self {
            BillError::KeyMissing(_) => "bill_key_missing",
            BillError::KeyNameInvalid => "bill_key_name_invalid",
            BillError::KeyNameReserved => "bill_key_name_reserved",
            BillError::KeyRefused(_) => "bill_key_refused",
            BillError::Refused(_) => "bill_api_refused",
            BillError::FetchFailed => "bill_fetch_failed",
            BillError::AnswerTooLarge => "bill_answer_too_large",
            BillError::AnswerInvalid(_) => "bill_answer_invalid",
            BillError::TooManyPages => "bill_too_many_pages",
            BillError::CursorLoop => "bill_cursor_loop",
            BillError::NotUsd(_) => "bill_currency_not_usd",
            BillError::CsvInvalid(_) => "bill_csv_invalid",
            BillError::CsvTooManyFields(_) => "bill_csv_too_many_fields",
            BillError::TooManyModels => "bill_too_many_models",
            BillError::Invalid(_) => "bill_input_invalid",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BillSource {
    OpenaiCosts,
    AnthropicCostReport,
    CsvExport,
}

/// The bill over a window, in dollars by model; lines the provider names no model for apart.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BillLines {
    pub source: BillSource,
    pub window_start: String,
    pub window_end: String,
    pub by_model: BTreeMap<String, f64>,
    pub unattributed_usd: f64,
}

impl BillLines {
    pub fn new(
        source: BillSource,
        window_start: &str,
        window_end: &str,
    ) -> Result<Self, BillError> {
        window(window_start, window_end)?;
        Ok(BillLines {
            source,
            window_start: window_start.to_owned(),
            window_end: window_end.to_owned(),
            by_model: BTreeMap::new(),
            unattributed_usd: 0.0,
        })
    }

    pub(crate) fn add(&mut self, model: Option<&str>, usd: f64) -> Result<(), BillError> {
        let usd = amount(usd)?;
        match model.map(str::trim).filter(|m| !m.is_empty()) {
            Some(m) => {
                let key = bill_model(m)?;
                if self.by_model.len() >= MAX_MODELS && !self.by_model.contains_key(&key) {
                    return Err(BillError::TooManyModels);
                }
                *self.by_model.entry(key).or_insert(0.0) += usd;
            }
            None => self.unattributed_usd += usd,
        }
        Ok(())
    }
}

fn amount(usd: f64) -> Result<f64, BillError> {
    if usd.is_finite() && usd.abs() <= MAX_AMOUNT {
        Ok(usd)
    } else {
        Err(BillError::Invalid("an amount is out of range".to_owned()))
    }
}

/// A billed model's key: a plain name, matched as [`model_key`] has it.
fn bill_model(model: &str) -> Result<String, BillError> {
    if plain_name(model) {
        Ok(model_key(model))
    } else {
        Err(BillError::Invalid("a model name is not plain".to_owned()))
    }
}

/// The window's bounds, RFC 3339, the end after the start and at most 366 days on.
pub(crate) fn window(
    start: &str,
    end: &str,
) -> Result<(time::OffsetDateTime, time::OffsetDateTime), BillError> {
    let (Some(s), Some(e)) = (rfc3339(start), rfc3339(end)) else {
        return Err(BillError::Invalid(
            "the window's bounds must be RFC 3339 times".to_owned(),
        ));
    };
    if e <= s || e - s > time::Duration::days(366) {
        return Err(BillError::Invalid(
            "the window must end after it starts, within 366 days".to_owned(),
        ));
    }
    Ok((s, e))
}

/// The traces' cost for one model over the bill's window.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TracedCost {
    pub model: String,
    pub usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ModelBill {
    pub model: String,
    pub bill_usd: f64,
    pub traced_usd: f64,
    /// Traced ÷ billed; `None` when the bill holds nothing for the model.
    pub explained_share: Option<f64>,
    /// Billed − traced.
    pub gap_usd: f64,
    pub within_tolerance: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BillCheck {
    pub source: BillSource,
    pub window_start: String,
    pub window_end: String,
    pub tolerance: f64,
    pub models: Vec<ModelBill>,
    /// Billed lines with no model (a tool's fee, a credit), counted in the whole bill only.
    pub unattributed_usd: f64,
    pub bill_usd: f64,
    pub traced_usd: f64,
    pub explained_share: Option<f64>,
    pub gap_usd: f64,
    pub within_tolerance: bool,
}

/// `openai/gpt-5.6-luna-2026-10-01` and `GPT-5.6-luna` are one model: a provider path, case and
/// every date suffix (`-YYYY-MM-DD` or `-YYYYMMDD`) dropped, so a key is its own key.
pub fn model_key(model: &str) -> String {
    let mut key = model
        .rsplit('/')
        .next()
        .unwrap_or(model)
        .trim()
        .to_ascii_lowercase();
    while let Some(head) = without_date(&key) {
        key = head;
    }
    key
}

fn without_date(bare: &str) -> Option<String> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    for (len, dashes) in [(11, true), (9, false)] {
        let Some(cut) = bare.len().checked_sub(len) else {
            continue;
        };
        let (Some(head), Some(tail)) = (bare.get(..cut), bare.get(cut..)) else {
            continue;
        };
        let Some(date) = tail.strip_prefix('-') else {
            continue;
        };
        let ok = if dashes {
            date.len() == 10
                && date.split('-').map(|p| p.len()).collect::<Vec<_>>() == [4, 2, 2]
                && date.split('-').all(digits)
        } else {
            date.len() == 8 && digits(date)
        };
        if ok && !head.is_empty() {
            return Some(head.to_owned());
        }
    }
    None
}

fn share(traced: f64, bill: f64) -> Option<f64> {
    (bill > 0.0).then(|| traced / bill)
}

/// The gap is within the tolerance, both edges included; a billionth of the bill absorbs the
/// rounding of its sums.
fn within(traced: f64, bill: f64, tolerance: f64) -> bool {
    bill > 0.0 && (bill - traced).abs() <= bill * (tolerance + 1e-9)
}

/// The share of the bill the traces explain, model by model and in all. A bill read from a file
/// is checked as one built here: its window, its amounts and its model names.
pub fn check(
    bill: &BillLines,
    traced: &[TracedCost],
    tolerance: f64,
) -> Result<BillCheck, BillError> {
    if !(tolerance.is_finite() && (0.0..=1.0).contains(&tolerance)) {
        return Err(BillError::Invalid(
            "the tolerance must be 0 to 1".to_owned(),
        ));
    }
    window(&bill.window_start, &bill.window_end)?;
    amount(bill.unattributed_usd)?;
    let mut by_model: BTreeMap<String, (f64, f64)> = BTreeMap::new();
    for (m, usd) in &bill.by_model {
        by_model.entry(bill_model(m)?).or_default().0 += amount(*usd)?;
    }
    for t in traced {
        if !plain_name(&t.model) || !(t.usd.is_finite() && (0.0..=MAX_AMOUNT).contains(&t.usd)) {
            return Err(BillError::Invalid(
                "a traced model needs a plain name and a cost of 0 or more".to_owned(),
            ));
        }
        by_model.entry(model_key(&t.model)).or_default().1 += t.usd;
    }
    let models: Vec<ModelBill> = by_model
        .into_iter()
        .map(|(model, (b, t))| ModelBill {
            model,
            bill_usd: b,
            traced_usd: t,
            explained_share: share(t, b),
            gap_usd: b - t,
            within_tolerance: within(t, b, tolerance),
        })
        .collect();
    let bill_usd = models.iter().map(|m| m.bill_usd).sum::<f64>() + bill.unattributed_usd;
    let traced_usd = models.iter().map(|m| m.traced_usd).sum::<f64>();
    Ok(BillCheck {
        source: bill.source,
        window_start: bill.window_start.clone(),
        window_end: bill.window_end.clone(),
        tolerance,
        unattributed_usd: bill.unattributed_usd,
        explained_share: share(traced_usd, bill_usd),
        gap_usd: bill_usd - traced_usd,
        within_tolerance: within(traced_usd, bill_usd, tolerance),
        bill_usd,
        traced_usd,
        models,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_model_is_matched_without_its_provider_path_case_or_date() {
        assert_eq!(model_key("openai/GPT-5.6-luna-2026-10-01"), "gpt-5.6-luna");
        assert_eq!(model_key("claude-sonnet-5-5-20261001"), "claude-sonnet-5-5");
        assert_eq!(model_key("claude-sonnet-5-5"), "claude-sonnet-5-5");
        assert_eq!(model_key("gpt-5.6-terra"), "gpt-5.6-terra");
        assert_eq!(model_key("-20261001"), "-20261001");
    }

    #[test]
    fn a_model_has_one_key_whichever_path_it_took() {
        for name in [
            "m-20261001-20261101",
            "openai/GPT-5.6-luna-2026-10-01",
            "m-20261001",
        ] {
            assert_eq!(model_key(&model_key(name)), model_key(name), "{name}");
        }
        let mut bill = BillLines::new(
            BillSource::CsvExport,
            "2026-11-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        bill.add(Some("m-20261001-20261101"), 100.0).unwrap();
        let traced = [TracedCost {
            model: "m-20261001-20261101".into(),
            usd: 100.0,
        }];
        let c = check(&bill, &traced, 0.1).unwrap();
        assert_eq!(c.models.len(), 1);
        assert!(c.models[0].within_tolerance);
    }

    #[test]
    fn the_check_gives_each_models_share_the_gap_and_the_tolerance() {
        let mut bill = BillLines::new(
            BillSource::CsvExport,
            "2026-11-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        bill.add(Some("gpt-5.6-luna-2026-10-01"), 400.0).unwrap();
        bill.add(Some("claude-sonnet-5-5"), 1_000.0).unwrap();
        bill.add(Some("claude-opus-5-5"), 50.0).unwrap();
        bill.add(None, 50.0).unwrap();
        let traced = [
            TracedCost {
                model: "gpt-5.6-luna".into(),
                usd: 380.0,
            },
            TracedCost {
                model: "anthropic/claude-sonnet-5-5".into(),
                usd: 700.0,
            },
            TracedCost {
                model: "gemini-3.8-flash".into(),
                usd: 20.0,
            },
        ];
        let c = check(&bill, &traced, 0.1).unwrap();
        let m = |name: &str| c.models.iter().find(|m| m.model == name).unwrap();
        assert_eq!(m("gpt-5.6-luna").explained_share, Some(0.95));
        assert!(m("gpt-5.6-luna").within_tolerance);
        assert_eq!(m("claude-sonnet-5-5").explained_share, Some(0.7));
        assert_eq!(m("claude-sonnet-5-5").gap_usd, 300.0);
        assert!(!m("claude-sonnet-5-5").within_tolerance);
        assert_eq!(m("claude-opus-5-5").explained_share, Some(0.0));
        assert_eq!(m("gemini-3.8-flash").explained_share, None);
        assert!(!m("gemini-3.8-flash").within_tolerance);
        assert_eq!(m("gemini-3.8-flash").gap_usd, -20.0);
        assert_eq!(c.bill_usd, 1_500.0);
        assert_eq!(c.traced_usd, 1_100.0);
        assert_eq!(c.gap_usd, 400.0);
        assert!(!c.within_tolerance);
        assert_eq!(c.tolerance, 0.1);
    }

    #[test]
    fn a_bad_window_tolerance_or_traced_cost_is_refused() {
        let e = BillLines::new(
            BillSource::CsvExport,
            "2026-12-01T00:00:00Z",
            "2026-11-01T00:00:00Z",
        )
        .unwrap_err();
        assert_eq!(e.code(), "bill_input_invalid");
        let bill = BillLines::new(
            BillSource::CsvExport,
            "2026-11-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        assert!(check(&bill, &[], 1.5).is_err());
        let traced = [TracedCost {
            model: "m".into(),
            usd: f64::NAN,
        }];
        assert!(check(&bill, &traced, 0.1).is_err());
    }

    #[test]
    fn the_366_day_limit_is_exact() {
        let at_most = BillLines::new(
            BillSource::CsvExport,
            "2026-01-01T00:00:00Z",
            "2027-01-02T00:00:00Z",
        );
        assert!(at_most.is_ok());
        let e = BillLines::new(
            BillSource::CsvExport,
            "2026-01-01T00:00:00Z",
            "2027-01-02T00:00:01Z",
        )
        .unwrap_err();
        assert_eq!(e.code(), "bill_input_invalid");
    }

    #[test]
    fn both_edges_of_the_tolerance_are_inside() {
        for traced in [110.0, 90.0] {
            let mut bill = BillLines::new(
                BillSource::CsvExport,
                "2026-11-01T00:00:00Z",
                "2026-12-01T00:00:00Z",
            )
            .unwrap();
            bill.add(Some("m"), 100.0).unwrap();
            let c = check(
                &bill,
                &[TracedCost {
                    model: "m".into(),
                    usd: traced,
                }],
                0.1,
            )
            .unwrap();
            assert!(
                c.models[0].within_tolerance && c.within_tolerance,
                "{traced}"
            );
        }
    }

    #[test]
    fn a_bill_read_from_json_is_checked_as_one_built_here() {
        let read = |v: serde_json::Value| -> BillLines { serde_json::from_value(v).unwrap() };
        let wild = read(serde_json::json!({
            "source": "csv_export",
            "window_start": "x",
            "window_end": "y",
            "by_model": {"a": 1e308, "b": 1e308},
            "unattributed_usd": 0.0
        }));
        assert_eq!(
            check(&wild, &[], 0.1).unwrap_err().code(),
            "bill_input_invalid"
        );
        let mut huge = wild.clone();
        huge.window_start = "2026-11-01T00:00:00Z".into();
        huge.window_end = "2026-12-01T00:00:00Z".into();
        assert_eq!(
            check(&huge, &[], 0.1).unwrap_err().code(),
            "bill_input_invalid"
        );
        let named = read(serde_json::json!({
            "source": "csv_export",
            "window_start": "2026-11-01T00:00:00Z",
            "window_end": "2026-12-01T00:00:00Z",
            "by_model": {"OPENAI/GPT-5.6-luna-2026-10-01": 100.0},
            "unattributed_usd": 0.0
        }));
        let traced = [TracedCost {
            model: "gpt-5.6-luna".into(),
            usd: 100.0,
        }];
        let c = check(&named, &traced, 0.1).unwrap();
        assert_eq!(c.models.len(), 1);
        assert_eq!(c.models[0].model, "gpt-5.6-luna");
        assert_eq!(c.models[0].explained_share, Some(1.0));
    }
}
