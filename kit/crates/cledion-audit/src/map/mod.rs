//! The map's judgements: flags per process with their
//! evidence, the ranking of what to measure with each process's estimated verdict,
//! and the bill check. Pure functions over per-process aggregates the caller counts
//! ([`facts::MapFacts`]), with thresholds in `kit/config/audit/map-thresholds.json` and candidate
//! models in `kit/config/audit/estimates.json`; only [`bill::api`]'s fetch reaches the network.
//! Every figure is about a process or a model, never about a person.

pub mod bill;
pub mod estimates;
pub mod facts;
pub mod flags;
pub mod rank;
pub mod thresholds;

#[cfg(test)]
mod planted;
#[cfg(test)]
mod tests;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use estimates::{Estimates, TaskShape};
pub use facts::{
    CallsLeftOut, LeftOutWhy, MapFacts, ModelUse, OutputKind, ProcessFacts, SourceSpan,
};
pub use flags::{Flag, FlagKind};
pub use rank::{EstimatedVerdict, OutOfScope, Ranking};
pub use thresholds::MapThresholds;

use crate::money::{DefaultsError, MoneyDefaults};

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum MapError {
    #[error("the map's facts are invalid: {0}")]
    Invalid(String),
    #[error("the map thresholds file cannot be read")]
    ThresholdsUnreadable,
    #[error("the map thresholds file is invalid: {0}")]
    ThresholdsInvalid(String),
    #[error("the estimates file cannot be read")]
    EstimatesUnreadable,
    #[error("the estimates file is invalid: {0}")]
    EstimatesInvalid(String),
    #[error("the money defaults are invalid: {0}")]
    MoneyDefaultsInvalid(String),
}

impl MapError {
    pub fn code(&self) -> &'static str {
        match self {
            MapError::Invalid(_) => "map_input_invalid",
            MapError::ThresholdsUnreadable => "map_thresholds_unreadable",
            MapError::ThresholdsInvalid(_) => "map_thresholds_invalid",
            MapError::EstimatesUnreadable => "map_estimates_unreadable",
            MapError::EstimatesInvalid(_) => "map_estimates_invalid",
            MapError::MoneyDefaultsInvalid(_) => "map_money_defaults_invalid",
        }
    }
}

pub(crate) fn bad(what: impl Into<String>) -> MapError {
    MapError::Invalid(what.into())
}

/// A key or name a refusal may quote: one line, no control characters.
pub fn plain_name(s: &str) -> bool {
    !s.trim().is_empty()
        && s.chars().count() <= crate::money::defaults::MAX_NAME
        && !s.chars().any(char::is_control)
}

pub const KIND: &str = "cledion.map";
pub const SCHEMA_VERSION: &str = "1.0.0";

/// The flags and the ranking, as `map.json` carries them; every amount a month of the money
/// model's `hours_a_month` hours.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MapJudgement {
    pub kind: String,
    pub schema_version: String,
    pub flags: Vec<Flag>,
    pub ranking: Ranking,
}

/// Checks the facts and the settings (the money defaults too, whose month scales the facts), turns
/// the facts' 30-day figures into the money model's month, then flags and ranks every process.
pub fn judge(
    facts: &MapFacts,
    t: &MapThresholds,
    e: &Estimates,
    d: &MoneyDefaults,
) -> Result<MapJudgement, MapError> {
    facts::check(facts)?;
    thresholds::check(t)?;
    estimates::check(e)?;
    crate::money::defaults::check(d).map_err(|e| {
        MapError::MoneyDefaultsInvalid(match e {
            DefaultsError::Invalid(what) => what,
            other => other.to_string(),
        })
    })?;
    let facts = facts::in_money_months(facts, d.hours_a_month);
    Ok(MapJudgement {
        kind: KIND.to_owned(),
        schema_version: SCHEMA_VERSION.to_owned(),
        flags: flags::flags(&facts, t),
        ranking: rank::rank(&facts, t, e, d),
    })
}
