//! The map's thresholds, `kit/config/audit/map-thresholds.json`: when each flag is raised and the
//! share of the cost it puts at stake, what makes a process measurable, the task shapes, the
//! cases people are expected to settle, how many processes to propose and the bill check's
//! tolerance. Read through [`parse`] or [`load`]; [`bundled`] is the copy this build carries.

use std::collections::BTreeMap;
use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::estimates::date;
use super::facts::OutputKind;
use super::{plain_name, MapError};
use crate::money::defaults::{load_capped, read_capped, Capped};

pub const KIND: &str = "cledion.map_thresholds";
pub const SCHEMA_VERSION: &str = "1.1.0";
/// The version before `labels`, still read: its labels are the kit's.
const BEFORE_LABELS: &str = "1.0.0";
pub const MAX_BYTES: u64 = 1024 * 1024;
const BUNDLED: &str = include_str!("../../../../config/audit/map-thresholds.json");

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MapThresholds {
    pub kind: String,
    pub schema_version: String,
    pub written_on: String,
    #[serde(default)]
    pub notes: Vec<String>,
    pub flags: FlagThresholds,
    pub measurable: Measurable,
    /// What the facts count as a label output; a file written before it carries the kit's.
    #[serde(default)]
    pub labels: Labels,
    pub shapes: Shapes,
    pub settle: Settle,
    pub propose: Propose,
    pub bill: Bill,
}

/// The share of a flag's exposed cost a fix could save: low and high.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EffectShare {
    pub low: f64,
    pub high: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FlagThresholds {
    pub repeated_requests: ShareFlag,
    pub errors_and_retries: ShareFlag,
    pub long_shared_prefix: PrefixFlag,
    pub top_tier_on_short_output: TopTierFlag,
    pub source_deletes_soon: RetentionFlag,
}

/// Raised when `min_share` of the calls or more, and at least `min_calls`, show it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ShareFlag {
    pub min_share: f64,
    pub min_calls: u64,
    pub effect_share: EffectShare,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PrefixFlag {
    /// The median input from which a prompt is very large.
    pub min_input_tokens: f64,
    /// The shortest prefix a provider caches.
    pub min_prefix_tokens: u64,
    /// The prefix's share of the median input.
    pub min_prefix_share: f64,
    pub effect_share: EffectShare,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TopTierFlag {
    /// A model is top tier when its name, without a provider path, starts with one of these.
    pub models: Vec<String>,
    pub max_output_tokens: f64,
    /// The top-tier models' share of the process's calls.
    pub min_call_share: f64,
    pub effect_share: EffectShare,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RetentionFlag {
    /// Raised when the oldest trace is deleted within this many days.
    pub max_days_left: f64,
    /// Days a source keeps data, by kind.
    pub retention_days: BTreeMap<String, f64>,
    /// Days by plan for a source whose retention depends on it, by kind.
    pub retention_days_by_plan: BTreeMap<String, Plans>,
    pub checked_on: String,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Plans {
    /// The plan assumed when the audit names none.
    pub default_plan: String,
    pub plans: BTreeMap<String, f64>,
}

/// What v1 measures; one call a request is always required.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Measurable {
    pub outputs: Vec<OutputKind>,
    pub min_usable_cases: u64,
    pub max_input_tokens: u64,
}

/// A label output: every reply one value of at most `max_chars` characters, spaces allowed, and
/// at most `max_values` different values across the process's replies.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Labels {
    pub max_chars: usize,
    pub max_values: usize,
}

impl Default for Labels {
    fn default() -> Labels {
        Labels {
            max_chars: 64,
            max_values: 20,
        }
    }
}

/// Task shapes from the output and token lengths.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Shapes {
    /// JSON whose median output is at least this share of its median input rewrites its input.
    pub normalisation_min_output_share: f64,
    pub short_json_max_output_tokens: f64,
}

/// The cases a test set holds and the share people settle.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Settle {
    /// A test set is cut by whole weeks, the fewest that hold this many cases.
    pub test_set_min_cases: u64,
    /// The share of agreed cases people check.
    pub audit_rate: f64,
    /// The share of cases assumed to disagree, which people settle when no rule can.
    pub assumed_disagreement: f64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Propose {
    pub at_least: usize,
    pub at_most: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Bill {
    /// The traces explain the bill when their share is within this of 1.
    pub tolerance: f64,
}

pub fn bundled() -> Result<MapThresholds, MapError> {
    parse(BUNDLED.as_bytes())
}

pub fn load(path: &Path) -> Result<MapThresholds, MapError> {
    parse(&load_capped(path, MAX_BYTES).ok_or(MapError::ThresholdsUnreadable)?)
}

/// Reads and checks a thresholds file strictly: an unknown member or a value out of range is
/// refused, naming the member.
pub fn parse(bytes: &[u8]) -> Result<MapThresholds, MapError> {
    let t: MapThresholds = read_capped(bytes, MAX_BYTES).map_err(|e| match e {
        Capped::TooLarge => bad("larger than 1 MiB"),
        Capped::Invalid(what) => bad(what),
    })?;
    check(&t)?;
    Ok(t)
}

fn bad(what: impl Into<String>) -> MapError {
    MapError::ThresholdsInvalid(what.into())
}

fn share(x: f64, what: &str) -> Result<(), MapError> {
    if x.is_finite() && (0.0..=1.0).contains(&x) {
        Ok(())
    } else {
        Err(bad(format!("{what} must be 0 to 1")))
    }
}

fn effect(e: &EffectShare, what: &str) -> Result<(), MapError> {
    share(e.low, what)?;
    share(e.high, what)?;
    if e.low > e.high {
        return Err(bad(format!("{what}: low must not exceed high")));
    }
    Ok(())
}

fn days(x: f64, what: &str) -> Result<(), MapError> {
    if x.is_finite() && x > 0.0 && x <= 36_600.0 {
        Ok(())
    } else {
        Err(bad(format!(
            "{what} must be more than 0 and at most 36600 days"
        )))
    }
}

/// The flags look a source's kind and plan up in lowercase, so a key in any other case would never
/// be found.
fn lowercase(key: &str, what: &str) -> Result<(), MapError> {
    if key == key.to_ascii_lowercase() {
        Ok(())
    } else {
        Err(bad(format!(
            "{what}: a source's kind or plan must be in lowercase"
        )))
    }
}

pub fn check(t: &MapThresholds) -> Result<(), MapError> {
    if t.kind != KIND || ![SCHEMA_VERSION, BEFORE_LABELS].contains(&t.schema_version.as_str()) {
        return Err(bad(format!("it must be {KIND} {SCHEMA_VERSION}")));
    }
    if !date(&t.written_on) {
        return Err(bad("written_on must be a date, YYYY-MM-DD"));
    }
    let f = &t.flags;
    for (name, s) in [
        ("repeated_requests", &f.repeated_requests),
        ("errors_and_retries", &f.errors_and_retries),
    ] {
        share(s.min_share, &format!("{name}.min_share"))?;
        effect(&s.effect_share, &format!("{name}.effect_share"))?;
    }
    let p = &f.long_shared_prefix;
    if !(p.min_input_tokens.is_finite() && p.min_input_tokens > 0.0) {
        return Err(bad(
            "long_shared_prefix.min_input_tokens must be more than 0",
        ));
    }
    share(p.min_prefix_share, "long_shared_prefix.min_prefix_share")?;
    effect(&p.effect_share, "long_shared_prefix.effect_share")?;
    let top = &f.top_tier_on_short_output;
    if top.models.is_empty() || top.models.iter().any(|m| !plain_name(m)) {
        return Err(bad(
            "top_tier_on_short_output.models must name at least one model, each plain",
        ));
    }
    if !(top.max_output_tokens.is_finite() && top.max_output_tokens > 0.0) {
        return Err(bad(
            "top_tier_on_short_output.max_output_tokens must be more than 0",
        ));
    }
    share(
        top.min_call_share,
        "top_tier_on_short_output.min_call_share",
    )?;
    effect(&top.effect_share, "top_tier_on_short_output.effect_share")?;
    let r = &f.source_deletes_soon;
    if !(r.max_days_left.is_finite() && r.max_days_left >= 0.0) {
        return Err(bad("source_deletes_soon.max_days_left must be 0 or more"));
    }
    if !date(&r.checked_on) {
        return Err(bad(
            "source_deletes_soon.checked_on must be a date, YYYY-MM-DD",
        ));
    }
    if let Some(kind) = r
        .retention_days
        .keys()
        .find(|k| r.retention_days_by_plan.contains_key(*k))
    {
        return Err(bad(format!(
            "source_deletes_soon: {kind} is in both retention_days and retention_days_by_plan"
        )));
    }
    for (kind, d) in &r.retention_days {
        let at = format!("source_deletes_soon.retention_days.{kind}");
        lowercase(kind, &at)?;
        days(*d, &at)?;
    }
    for (kind, plans) in &r.retention_days_by_plan {
        lowercase(
            kind,
            &format!("source_deletes_soon.retention_days_by_plan.{kind}"),
        )?;
        if !plans.plans.contains_key(&plans.default_plan) {
            return Err(bad(format!(
                "source_deletes_soon.retention_days_by_plan.{kind}: the default plan is not listed"
            )));
        }
        for (plan, d) in &plans.plans {
            let at = format!("source_deletes_soon.retention_days_by_plan.{kind}.{plan}");
            lowercase(plan, &at)?;
            days(*d, &at)?;
        }
    }
    let m = &t.measurable;
    if m.outputs.is_empty() || m.min_usable_cases == 0 || m.max_input_tokens == 0 {
        return Err(bad(
            "measurable needs an output kind, a least number of cases and an input limit",
        ));
    }
    if m.outputs
        .iter()
        .any(|o| !matches!(o, OutputKind::Json | OutputKind::Label))
    {
        return Err(bad("measurable.outputs may hold only json and label"));
    }
    if !(1..=1_000).contains(&t.labels.max_chars) || !(1..=1_000).contains(&t.labels.max_values) {
        return Err(bad(
            "labels.max_chars and labels.max_values must be 1 to 1000",
        ));
    }
    share(
        t.shapes.normalisation_min_output_share,
        "shapes.normalisation_min_output_share",
    )?;
    if !(t.shapes.short_json_max_output_tokens.is_finite()
        && t.shapes.short_json_max_output_tokens > 0.0)
    {
        return Err(bad(
            "shapes.short_json_max_output_tokens must be more than 0",
        ));
    }
    if t.settle.test_set_min_cases == 0 {
        return Err(bad("settle.test_set_min_cases must be 1 or more"));
    }
    share(t.settle.audit_rate, "settle.audit_rate")?;
    share(t.settle.assumed_disagreement, "settle.assumed_disagreement")?;
    if t.propose.at_least == 0 || t.propose.at_least > t.propose.at_most {
        return Err(bad("propose needs 1 <= at_least <= at_most"));
    }
    share(t.bill.tolerance, "bill.tolerance")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bundled_file_reads() {
        let t = bundled().unwrap();
        assert_eq!(t.measurable.min_usable_cases, 300);
        assert_eq!(t.measurable.max_input_tokens, 16_000);
        let r = &t.flags.source_deletes_soon;
        assert_eq!(r.retention_days["langsmith"], 14.0);
        assert_eq!(r.retention_days["datadog"], 15.0);
        assert!(r.retention_days_by_plan["langfuse"].plans.len() >= 3);
        assert_eq!((t.propose.at_least, t.propose.at_most), (3, 5));
        assert_eq!((t.labels.max_chars, t.labels.max_values), (64, 20));
    }

    #[test]
    fn the_label_limits_are_read_and_checked() {
        let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        v.as_object_mut().unwrap().remove("labels");
        v["schema_version"] = serde_json::json!(BEFORE_LABELS);
        assert_eq!(
            parse(v.to_string().as_bytes()).unwrap().labels,
            Labels::default()
        );
        for (member, value) in [("max_chars", 0), ("max_values", 0), ("max_values", 1001)] {
            let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
            v["labels"][member] = serde_json::json!(value);
            let e = parse(v.to_string().as_bytes()).unwrap_err();
            assert!(e.to_string().contains("labels.max_chars"), "{e}");
        }
    }

    #[test]
    fn an_unknown_member_or_a_value_out_of_range_is_refused_by_name() {
        let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        v["extra"] = serde_json::json!(1);
        let e = parse(v.to_string().as_bytes()).unwrap_err();
        assert_eq!(e.code(), "map_thresholds_invalid");
        assert!(e.to_string().contains("unknown member `extra`"), "{e}");

        let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        v["flags"]["repeated_requests"]["min_share"] = serde_json::json!(1.5);
        let e = parse(v.to_string().as_bytes()).unwrap_err();
        assert!(e.to_string().contains("repeated_requests.min_share"), "{e}");

        let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        v["flags"]["source_deletes_soon"]["retention_days_by_plan"]["langfuse"]["default_plan"] =
            serde_json::json!("none-such");
        let e = parse(v.to_string().as_bytes()).unwrap_err();
        assert!(e.to_string().contains("default plan"), "{e}");

        let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        v["propose"]["at_least"] = serde_json::json!(6);
        assert!(parse(v.to_string().as_bytes()).is_err());
    }

    #[test]
    fn a_missing_file_is_unreadable() {
        let e = load(Path::new("no/such/map-thresholds.json")).unwrap_err();
        assert_eq!(e.code(), "map_thresholds_unreadable");
    }

    #[test]
    fn only_json_and_label_outputs_can_be_measurable() {
        for kind in ["free_text", "tool_calls", "unknown"] {
            let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
            v["measurable"]["outputs"] = serde_json::json!(["json", kind]);
            let e = parse(v.to_string().as_bytes()).unwrap_err();
            assert!(e.to_string().contains("measurable.outputs"), "{e}");
        }
        let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        v["measurable"]["outputs"] = serde_json::json!(["label"]);
        assert!(parse(v.to_string().as_bytes()).is_ok());
    }

    #[test]
    fn a_retention_key_not_in_lowercase_is_refused_by_its_field() {
        let refused = |edit: &dyn Fn(&mut serde_json::Value), field: &str| {
            let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
            edit(&mut v["flags"]["source_deletes_soon"]);
            let e = parse(v.to_string().as_bytes()).unwrap_err();
            assert!(e.to_string().contains(field), "{e}");
            assert!(e.to_string().contains("lowercase"), "{e}");
        };
        refused(
            &|r| r["retention_days"]["Datadog"] = serde_json::json!(15),
            "retention_days.Datadog",
        );
        refused(
            &|r| {
                let plans = r["retention_days_by_plan"]["langfuse"].clone();
                r["retention_days_by_plan"]["Langfuse"] = plans;
            },
            "retention_days_by_plan.Langfuse",
        );
        refused(
            &|r| r["retention_days_by_plan"]["langfuse"]["plans"]["Pro"] = serde_json::json!(90),
            "retention_days_by_plan.langfuse.Pro",
        );
    }

    #[test]
    fn a_source_kind_in_both_retention_tables_is_refused() {
        let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
        v["flags"]["source_deletes_soon"]["retention_days"]["langfuse"] = serde_json::json!(30);
        let e = parse(v.to_string().as_bytes()).unwrap_err();
        assert!(e.to_string().contains("langfuse"), "{e}");
    }

    #[test]
    fn both_dates_must_be_yyyy_mm_dd() {
        for (at, field) in [
            (&["written_on"][..], "written_on"),
            (
                &["flags", "source_deletes_soon", "checked_on"][..],
                "checked_on",
            ),
        ] {
            for wrong in ["6 Dec 2026", "2026-02-30"] {
                let mut v: serde_json::Value = serde_json::from_str(BUNDLED).unwrap();
                let mut slot = &mut v;
                for key in at {
                    slot = &mut slot[*key];
                }
                *slot = serde_json::json!(wrong);
                let e = parse(v.to_string().as_bytes()).unwrap_err();
                assert!(e.to_string().contains(field), "{e}");
            }
        }
    }
}
