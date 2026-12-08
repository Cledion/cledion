//! The money model's defaults file, `kit/config/audit/money-defaults.json`:
//! GPU prices, headroom, the commitment discount, upkeep, ranges, the
//! outcome rule and the throughput estimates. Read through [`parse`] or [`load`]; [`bundled`] is
//! the copy this build carries.

use std::collections::HashSet;
use std::io::Read;
use std::path::Path;

use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::verdict::serde_reason;

pub const KIND: &str = "cledion.money_defaults";
pub const SCHEMA_VERSION: &str = "1.0.0";
/// A defaults file larger than this is refused unread.
pub const MAX_BYTES: u64 = 1024 * 1024;
/// The longest name, id or region the file may hold, in characters.
pub const MAX_NAME: usize = 200;
const BUNDLED: &str = include_str!("../../../../config/audit/money-defaults.json");

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum DefaultsError {
    #[error("the money defaults file cannot be read")]
    Unreadable,
    #[error("the money defaults file is larger than 1 MiB")]
    TooLarge,
    #[error("the money defaults file is invalid: {0}")]
    Invalid(String),
}

impl DefaultsError {
    pub fn code(&self) -> &'static str {
        match self {
            DefaultsError::Unreadable => "money_defaults_unreadable",
            DefaultsError::TooLarge => "money_defaults_too_large",
            DefaultsError::Invalid(_) => "money_defaults_invalid",
        }
    }
}

/// The defaults file a run read: its SHA-256, and whether the settings used differ from the file
/// this build ships.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DefaultsFile {
    pub sha256: String,
    pub edited: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MoneyDefaults {
    pub kind: String,
    pub schema_version: String,
    /// The day the file was written, `YYYY-MM-DD`.
    pub written_on: String,
    pub currency: String,
    #[serde(default)]
    pub notes: Vec<String>,
    /// Every GPU of `gpus` is priced in this region.
    pub region: String,
    pub hours_a_month: f64,
    /// The GPU a deployment uses when nothing names one: an `id` of `gpus`.
    pub default_gpu: String,
    pub gpus: Vec<GpuPrice>,
    /// Sized GPUs = in-flight requests × headroom ÷ c*.
    pub headroom: f64,
    pub uptime_goal: f64,
    /// One spare GPU when the uptime goal is at least this.
    pub spare_gpu_from_uptime: f64,
    /// Storage, network and monitoring, as a share of the GPU cost.
    pub running_share: f64,
    /// A Savings Plan's discount off the always-on GPUs only; 0 is on-demand, at most 0.8.
    pub commitment_discount: f64,
    /// People running one deployment, shared by the processes on it.
    pub operations: Periodic,
    pub upkeep: Upkeep,
    pub one_time: OneTime,
    pub ranges: Ranges,
    pub outcome: OutcomeRule,
    pub throughput_estimates: ThroughputEstimates,
    /// Set by [`parse`] from the bytes it read; read through [`MoneyDefaults::file`].
    #[serde(skip)]
    file: DefaultsFile,
    /// The SHA-256 of the settings as [`parse`] checked them, to tell a copy changed since.
    #[serde(skip)]
    checked: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GpuPrice {
    /// For example `L4`.
    pub id: String,
    /// For example `NVIDIA L4`; `nvidia-smi`'s longer names start with it.
    pub name: String,
    pub instance: String,
    pub gpus_per_instance: u32,
    pub usd_per_gpu_hour: f64,
    pub region: String,
    pub checked_on: String,
    pub source: String,
    /// False when the price could not be checked against its source.
    pub verified: bool,
}

/// Work that recurs: `times_a_year` × (GPU-hours at the GPU's price + hours × rate).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Periodic {
    pub times_a_year: f64,
    pub gpu_hours: f64,
    pub hours: f64,
    pub usd_an_hour: f64,
}

impl Periodic {
    pub fn usd_month(&self, usd_per_gpu_hour: f64) -> f64 {
        self.gpu_usd_month(usd_per_gpu_hour) + self.people_usd_month()
    }

    pub fn gpu_usd_month(&self, usd_per_gpu_hour: f64) -> f64 {
        self.times_a_year / 12.0 * self.gpu_hours * usd_per_gpu_hour
    }

    pub fn people_usd_month(&self) -> f64 {
        self.times_a_year / 12.0 * self.hours * self.usd_an_hour
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Upkeep {
    /// For an untuned model.
    pub labelling: Periodic,
    /// For a post-trained model, in place of `labelling`.
    pub labelling_post_trained: Periodic,
    pub evaluation: Periodic,
    /// GPU-hours per process; people-hours per deployment, shared by its processes.
    pub rescoring: Periodic,
    /// Counted only for a post-trained model, per post-trained process.
    pub retraining: Periodic,
    /// GPU-hours per process; people-hours per deployment, shared by its processes.
    pub new_base_model: Periodic,
    pub triage: Periodic,
}

/// The upkeep items whose people-hours are once per deployment, shared by its processes like
/// operations; their GPU-hours stay per process, since each process runs its own test set.
pub const PEOPLE_SHARED: [&str; 2] = ["rescoring", "new_base_model"];

impl Upkeep {
    pub fn items(&self) -> [(&'static str, &Periodic); 7] {
        [
            ("labelling", &self.labelling),
            ("labelling_post_trained", &self.labelling_post_trained),
            ("evaluation", &self.evaluation),
            ("rescoring", &self.rescoring),
            ("retraining", &self.retraining),
            ("new_base_model", &self.new_base_model),
            ("triage", &self.triage),
        ]
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OneTime {
    pub days: f64,
    pub usd_a_day: f64,
}

impl OneTime {
    pub fn usd(&self) -> f64 {
        self.days * self.usd_a_day
    }
}

/// The factors of one case.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CaseFactors {
    /// Multiplies c* and batch tokens a second.
    pub throughput: f64,
    /// Multiplies every upkeep item.
    pub upkeep: f64,
    /// Share of today's cost still spent on the hosted model.
    pub fallback_share: f64,
}

/// Low and high are the saving's: low is the pessimistic case.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Ranges {
    pub low: CaseFactors,
    pub expected: CaseFactors,
    pub high: CaseFactors,
}

impl Ranges {
    pub fn cases(&self) -> [(&'static str, &CaseFactors); 3] {
        [
            ("low", &self.low),
            ("expected", &self.expected),
            ("high", &self.high),
        ]
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OutcomeRule {
    pub move_min_usd_month: f64,
    pub move_min_share_of_today: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ThroughputEstimates {
    pub source: String,
    /// The token lengths and p95 goal the estimates assume; a tighter goal is not estimated.
    pub reference: EstimateReference,
    pub entries: Vec<ThroughputEstimate>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EstimateReference {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub goal_p95_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ThroughputEstimate {
    pub model: String,
    /// An `id` of `gpus`.
    pub gpu: String,
    pub ttft_ms: f64,
    /// One request in flight, as the measuring job measures `decode_tokens_per_s_p50`.
    pub decode_tokens_per_s: f64,
    pub max_concurrency: u32,
    /// Input and output tokens a second at full load, for batch work.
    pub batch_tokens_per_s: f64,
}

/// `name` followed by a space starts `s`, ignoring case: `NVIDIA H100 80GB HBM3` and `NVIDIA H100`.
fn starts_with_word(s: &str, name: &str) -> bool {
    s.get(..name.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(name))
        && s.get(name.len()..)
            .is_some_and(|rest| rest.starts_with(' '))
}

impl MoneyDefaults {
    /// The catalogue entry whose `id` or `name` is `gpu`, ignoring case; else the one whose name
    /// starts `gpu` at a word boundary, as `nvidia-smi` names it (the longest such name).
    pub fn gpu(&self, gpu: &str) -> Option<&GpuPrice> {
        let gpu = gpu.trim();
        self.gpus
            .iter()
            .find(|g| g.id.eq_ignore_ascii_case(gpu) || g.name.eq_ignore_ascii_case(gpu))
            .or_else(|| {
                self.gpus
                    .iter()
                    .filter(|g| starts_with_word(gpu, &g.name))
                    .max_by_key(|g| g.name.len())
            })
    }

    /// The file read, marked edited when these settings are no longer the ones [`parse`] checked:
    /// a copy changed in memory is never reported as shipped.
    pub fn file(&self) -> DefaultsFile {
        let changed = settings_sha256(self).is_none_or(|now| now != self.checked);
        DefaultsFile {
            sha256: self.file.sha256.clone(),
            edited: self.file.edited || changed,
        }
    }

    pub fn estimate(&self, model: &str, gpu_id: &str) -> Option<&ThroughputEstimate> {
        let model = model_key(model);
        self.throughput_estimates
            .entries
            .iter()
            .find(|e| model_key(&e.model) == model && e.gpu.eq_ignore_ascii_case(gpu_id))
    }
}

/// `Qwen/Qwen3.5-4B` and `qwen3.5-4b` name the same model.
fn model_key(model: &str) -> String {
    model
        .rsplit('/')
        .next()
        .unwrap_or(model)
        .trim()
        .to_ascii_lowercase()
}

/// The defaults this build carries.
pub fn bundled() -> Result<MoneyDefaults, DefaultsError> {
    parse(BUNDLED.as_bytes())
}

pub fn load(path: &Path) -> Result<MoneyDefaults, DefaultsError> {
    parse(&load_capped(path, MAX_BYTES).ok_or(DefaultsError::Unreadable)?)
}

/// Why a config file's JSON was not read.
pub(crate) enum Capped {
    TooLarge,
    Invalid(String),
}

/// A config file's bytes, read up to one byte past `max` so that [`read_capped`] refuses a larger
/// file; `None` when it cannot be read.
pub(crate) fn load_capped(path: &Path, max: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(max + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

/// A config file's JSON of at most `max` bytes, read strictly: the reason names the member.
pub(crate) fn read_capped<T: DeserializeOwned>(bytes: &[u8], max: u64) -> Result<T, Capped> {
    if bytes.len() as u64 > max {
        return Err(Capped::TooLarge);
    }
    serde_json::from_slice(bytes).map_err(|e| Capped::Invalid(serde_reason(&e)))
}

/// Reads and checks a defaults file strictly: an unknown member or a value out of range is
/// refused, naming the member, and the file's SHA-256 is kept with whether it was edited.
pub fn parse(bytes: &[u8]) -> Result<MoneyDefaults, DefaultsError> {
    let mut d: MoneyDefaults = read_capped(bytes, MAX_BYTES).map_err(|e| match e {
        Capped::TooLarge => DefaultsError::TooLarge,
        Capped::Invalid(what) => bad(what),
    })?;
    check(&d)?;
    let sha256 = crate::sha_hex(bytes);
    d.file = DefaultsFile {
        edited: sha256 != crate::sha_hex(BUNDLED.as_bytes()),
        sha256,
    };
    d.checked = settings_sha256(&d).ok_or_else(|| bad("the settings cannot be written back"))?;
    Ok(d)
}

/// The settings as JSON, hashed; `file` and `checked` are not part of them.
fn settings_sha256(d: &MoneyDefaults) -> Option<String> {
    serde_json::to_vec(d).ok().map(|json| crate::sha_hex(&json))
}

fn bad(what: impl Into<String>) -> DefaultsError {
    DefaultsError::Invalid(what.into())
}

fn positive(x: f64, max: f64, what: &str) -> Result<(), DefaultsError> {
    if x.is_finite() && x > 0.0 && x <= max {
        Ok(())
    } else {
        Err(bad(format!("{what} must be above 0 and at most {max}")))
    }
}

fn between(x: f64, min: f64, max: f64, what: &str) -> Result<(), DefaultsError> {
    if x.is_finite() && (min..=max).contains(&x) {
        Ok(())
    } else {
        Err(bad(format!("{what} must be from {min} to {max}")))
    }
}

fn not_negative(x: f64, max: f64, what: &str) -> Result<(), DefaultsError> {
    between(x, 0.0, max, what)
}

fn share(x: f64, what: &str) -> Result<(), DefaultsError> {
    if x.is_finite() && (0.0..1.0).contains(&x) {
        Ok(())
    } else {
        Err(bad(format!(
            "{what} must be from 0 up to (not including) 1"
        )))
    }
}

fn fraction(x: f64, what: &str) -> Result<(), DefaultsError> {
    if x.is_finite() && x > 0.0 && x <= 1.0 {
        Ok(())
    } else {
        Err(bad(format!("{what} must be above 0 and at most 1")))
    }
}

/// A name, id or region that may appear in a message: one line, no control characters.
fn plain_name(s: &str, what: &str) -> Result<(), DefaultsError> {
    let ok =
        !s.trim().is_empty() && s.chars().count() <= MAX_NAME && !s.chars().any(char::is_control);
    if ok {
        Ok(())
    } else {
        Err(bad(format!(
            "{what} must be 1 to 200 characters with no control characters"
        )))
    }
}

/// Hours of a month: the most any month has.
const MONTH_HOURS_MAX: f64 = 744.0;

/// The deepest commitment discount a file may hold: AWS's deepest three-year plans
/// advertise up to 72%, a private agreement adds a few points, and near 1 the GPUs cost about $0.
const COMMITMENT_DISCOUNT_MAX: f64 = 0.8;

/// The slowest decode a throughput figure may give, tokens a second for one request: one token
/// every ten seconds.
pub const MIN_DECODE_TOKENS_PER_S: f64 = 0.1;

/// The slowest time to first token a throughput figure may give, in milliseconds: ten minutes.
pub const MAX_TTFT_MS: f64 = 600_000.0;

/// The slowest batch rate an estimate may give, tokens a second for one copy: as for decode, one
/// token every ten seconds.
const MIN_BATCH_TOKENS_PER_S: f64 = 0.1;

fn periodic(p: &Periodic, what: &str) -> Result<(), DefaultsError> {
    not_negative(p.times_a_year, 366.0, &format!("{what}.times_a_year"))?;
    not_negative(p.gpu_hours, MONTH_HOURS_MAX, &format!("{what}.gpu_hours"))?;
    not_negative(p.hours, MONTH_HOURS_MAX, &format!("{what}.hours"))?;
    not_negative(p.usd_an_hour, 10_000.0, &format!("{what}.usd_an_hour"))
}

/// The bounds every defaults file is held to; the money model holds settings changed in memory
/// to them too.
pub(crate) fn check(d: &MoneyDefaults) -> Result<(), DefaultsError> {
    if d.kind != KIND {
        return Err(bad(format!("kind is not {KIND}")));
    }
    if d.schema_version != SCHEMA_VERSION {
        return Err(bad(format!("schema_version is not {SCHEMA_VERSION}")));
    }
    if d.currency != "USD" {
        return Err(bad("currency is not USD"));
    }
    plain_name(&d.region, "region")?;
    positive(d.hours_a_month, MONTH_HOURS_MAX, "hours_a_month")?;
    if d.gpus.is_empty() {
        return Err(bad("gpus is empty"));
    }
    let mut names = HashSet::new();
    for g in &d.gpus {
        plain_name(&g.id, "a GPU's id")?;
        let at = format!("gpus[{}]", g.id);
        plain_name(&g.name, &format!("{at}.name"))?;
        plain_name(&g.instance, &format!("{at}.instance"))?;
        // A GPU is looked up trimmed: `L4 ` beside `L4` would price as `L4`.
        if g.id.trim() != g.id || g.name.trim() != g.name {
            return Err(bad(format!("{at}: the id or name has surrounding spaces")));
        }
        let (id, name) = (g.id.to_ascii_lowercase(), g.name.to_ascii_lowercase());
        if !names.insert(id.clone()) || (name != id && !names.insert(name)) {
            return Err(bad(format!("{at}: the id or name is listed twice")));
        }
        if !(1..=64).contains(&g.gpus_per_instance) {
            return Err(bad(format!("{at}.gpus_per_instance must be from 1 to 64")));
        }
        positive(
            g.usd_per_gpu_hour,
            1_000.0,
            &format!("{at}.usd_per_gpu_hour"),
        )?;
        if g.region != d.region {
            return Err(bad(format!("{at}.region is not the file's region")));
        }
        if g.source.trim().is_empty() || g.checked_on.trim().is_empty() {
            return Err(bad(format!(
                "{at} needs its source and the day it was checked"
            )));
        }
    }
    if d.gpu(&d.default_gpu).is_none() {
        return Err(bad("default_gpu is not one of gpus"));
    }
    if !(d.headroom.is_finite() && (1.0..=10.0).contains(&d.headroom)) {
        return Err(bad("headroom must be from 1 to 10"));
    }
    fraction(d.uptime_goal, "uptime_goal")?;
    fraction(d.spare_gpu_from_uptime, "spare_gpu_from_uptime")?;
    share(d.running_share, "running_share")?;
    not_negative(
        d.commitment_discount,
        COMMITMENT_DISCOUNT_MAX,
        "commitment_discount",
    )?;
    periodic(&d.operations, "operations")?;
    for (name, p) in d.upkeep.items() {
        periodic(p, &format!("upkeep.{name}"))?;
    }
    not_negative(d.one_time.days, 3_650.0, "one_time.days")?;
    not_negative(d.one_time.usd_a_day, 1e6, "one_time.usd_a_day")?;
    let r = &d.ranges;
    for (name, c) in r.cases() {
        positive(c.throughput, 10.0, &format!("ranges.{name}.throughput"))?;
        not_negative(c.upkeep, 10.0, &format!("ranges.{name}.upkeep"))?;
        share(c.fallback_share, &format!("ranges.{name}.fallback_share"))?;
    }
    let ordered = r.low.throughput <= r.expected.throughput
        && r.expected.throughput <= r.high.throughput
        && r.low.upkeep >= r.expected.upkeep
        && r.expected.upkeep >= r.high.upkeep
        && r.low.fallback_share >= r.expected.fallback_share
        && r.expected.fallback_share >= r.high.fallback_share;
    if !ordered {
        return Err(bad(
            "ranges must run from low (pessimistic) through expected to high (optimistic)",
        ));
    }
    not_negative(
        d.outcome.move_min_usd_month,
        1e9,
        "outcome.move_min_usd_month",
    )?;
    share(
        d.outcome.move_min_share_of_today,
        "outcome.move_min_share_of_today",
    )?;
    let t = &d.throughput_estimates;
    positive(
        t.reference.goal_p95_ms,
        3_600_000.0,
        "throughput_estimates.reference.goal_p95_ms",
    )?;
    let mut pairs = HashSet::new();
    for e in &t.entries {
        plain_name(&e.model, "a throughput estimate's model")?;
        plain_name(&e.gpu, "a throughput estimate's GPU")?;
        let at = format!("throughput_estimates[{} on {}]", e.model, e.gpu);
        if d.gpus.iter().all(|g| !g.id.eq_ignore_ascii_case(&e.gpu)) {
            return Err(bad(format!("{at}: the GPU is not an id of gpus")));
        }
        if !pairs.insert((model_key(&e.model), e.gpu.to_ascii_lowercase())) {
            return Err(bad(format!("{at} is listed twice")));
        }
        not_negative(e.ttft_ms, MAX_TTFT_MS, &format!("{at}.ttft_ms"))?;
        between(
            e.decode_tokens_per_s,
            MIN_DECODE_TOKENS_PER_S,
            1e6,
            &format!("{at}.decode_tokens_per_s"),
        )?;
        between(
            e.batch_tokens_per_s,
            MIN_BATCH_TOKENS_PER_S,
            1e9,
            &format!("{at}.batch_tokens_per_s"),
        )?;
        if !(1..=100_000).contains(&e.max_concurrency) {
            return Err(bad(format!(
                "{at}.max_concurrency must be from 1 to 100000"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn edited(f: impl FnOnce(&mut Value)) -> Result<MoneyDefaults, DefaultsError> {
        let mut v: Value = serde_json::from_str(BUNDLED).unwrap();
        f(&mut v);
        parse(&serde_json::to_vec(&v).unwrap())
    }

    #[test]
    fn the_bundled_file_holds_the_default_values() {
        let d = bundled().unwrap();
        assert_eq!(d.region, "eu-central-1");
        assert_eq!(d.hours_a_month, 730.0);
        assert_eq!(d.headroom, 1.3);
        assert_eq!(d.uptime_goal, 0.995);
        assert_eq!(d.spare_gpu_from_uptime, 0.999);
        assert_eq!(d.running_share, 0.05);
        assert_eq!(d.commitment_discount, 0.0);
        // 8 h × $100 a month; labelling 2 h × $60 untuned, 6 h × $60 post-trained.
        assert_eq!(d.operations.usd_month(0.0), 800.0);
        assert_eq!(d.upkeep.labelling.usd_month(0.0), 120.0);
        assert_eq!(d.upkeep.labelling_post_trained.usd_month(0.0), 360.0);
        assert_eq!(d.upkeep.retraining.usd_month(0.0), 2.0 / 12.0 * 800.0);
        assert_eq!(d.upkeep.evaluation.usd_month(2.0), 2.0);
        assert_eq!(d.upkeep.triage.usd_month(0.0), 100.0);
        assert_eq!(d.one_time.usd(), 8_000.0);
        assert_eq!(d.ranges.low.throughput, 0.75);
        assert_eq!(d.ranges.high.fallback_share, 0.02);
        assert_eq!(d.outcome.move_min_usd_month, 250.0);
        assert_eq!(d.throughput_estimates.reference.goal_p95_ms, 4_000.0);
        for id in ["L4", "L40S", "H100"] {
            let g = d.gpu(id).unwrap();
            assert!(g.verified && g.source.starts_with("https://"));
        }
        for m in [
            "qwen3.5-0.8b",
            "qwen3.5-2b",
            "Qwen/Qwen3.5-4B",
            "qwen3.5-9b",
        ] {
            for g in ["L4", "L40S", "H100"] {
                assert!(d.estimate(m, g).is_some(), "{m} on {g}");
            }
        }
        assert_eq!(
            d.file,
            DefaultsFile {
                sha256: crate::sha_hex(BUNDLED.as_bytes()),
                edited: false
            }
        );
    }

    #[test]
    fn a_gpu_is_found_by_the_name_nvidia_smi_gives_it() {
        let d = bundled().unwrap();
        for (smi, id) in [
            ("NVIDIA L4", "L4"),
            ("nvidia l4", "L4"),
            ("NVIDIA L40S", "L40S"),
            ("NVIDIA H100 80GB HBM3", "H100"),
            ("NVIDIA H100", "H100"),
            ("H100", "H100"),
        ] {
            assert_eq!(d.gpu(smi).map(|g| g.id.as_str()), Some(id), "{smi}");
        }
        for unknown in [
            "NVIDIA L40",
            "NVIDIA H1000",
            "NVIDIA A100-SXM4-80GB",
            "NVIDIA",
        ] {
            assert!(d.gpu(unknown).is_none(), "{unknown}");
        }
    }

    #[test]
    fn a_file_on_disk_loads_and_a_missing_or_huge_one_is_refused() {
        let dir = std::env::temp_dir().join(format!("money-defaults-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("money-defaults.json");
        std::fs::write(&path, BUNDLED).unwrap();
        assert_eq!(load(&path).unwrap(), bundled().unwrap());
        let mut huge = BUNDLED.to_owned();
        huge.push_str(&" ".repeat(MAX_BYTES as usize));
        std::fs::write(&path, huge).unwrap();
        assert_eq!(load(&path).unwrap_err().code(), "money_defaults_too_large");
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(load(&path).unwrap_err().code(), "money_defaults_unreadable");
    }

    #[test]
    fn an_edited_file_is_marked_with_its_hash() {
        let d = edited(|v| v["commitment_discount"] = json!(0.3)).unwrap();
        assert!(d.file.edited);
        assert_ne!(d.file.sha256, bundled().unwrap().file.sha256);
        assert_eq!(d.file.sha256.len(), 64);
    }

    fn err(f: fn(&mut Value)) -> String {
        match edited(f) {
            Err(DefaultsError::Invalid(m)) => m,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_bad_file_is_refused_with_a_clear_error() {
        assert!(err(|v| v["surprise"] = json!(1)).contains("unknown member `surprise`"));
        assert!(err(|v| v["upkeep"]["triage"]["minutes"] = json!(1)).contains("minutes"));
        assert!(err(|v| {
            v.as_object_mut().unwrap().remove("headroom");
        })
        .contains("missing member `headroom`"));
        assert_eq!(
            err(|v| v["schema_version"] = json!("2.0.0")),
            "schema_version is not 1.0.0"
        );
        assert_eq!(
            err(|v| v["headroom"] = json!(0.9)),
            "headroom must be from 1 to 10"
        );
        assert_eq!(
            err(|v| v["commitment_discount"] = json!(1.0)),
            "commitment_discount must be from 0 to 0.8"
        );
        assert!(err(|v| {
            v.as_object_mut().unwrap().remove("commitment_discount");
        })
        .contains("commitment_discount"));
        assert!(err(|v| {
            v["upkeep"]
                .as_object_mut()
                .unwrap()
                .remove("labelling_post_trained");
        })
        .contains("labelling_post_trained"));
        assert_eq!(
            err(|v| v["gpus"][0]["usd_per_gpu_hour"] = json!(0)),
            "gpus[L4].usd_per_gpu_hour must be above 0 and at most 1000"
        );
        assert_eq!(
            err(|v| v["default_gpu"] = json!("A100")),
            "default_gpu is not one of gpus"
        );
        assert_eq!(
            err(|v| v["upkeep"]["labelling"]["hours"] = json!(-1)),
            "upkeep.labelling.hours must be from 0 to 744"
        );
        assert!(err(|v| v["ranges"]["low"]["throughput"] = json!(1.5)).starts_with("ranges must"));
        assert_eq!(
            err(|v| v["ranges"]["expected"]["fallback_share"] = json!(1.0)),
            "ranges.expected.fallback_share must be from 0 up to (not including) 1"
        );
        assert_eq!(
            err(|v| v["throughput_estimates"]["entries"][0]["gpu"] = json!("A100")),
            "throughput_estimates[qwen3.5-0.8b on A100]: the GPU is not an id of gpus"
        );
        assert!(err(|v| {
            let first = v["throughput_estimates"]["entries"][0].clone();
            v["throughput_estimates"]["entries"]
                .as_array_mut()
                .unwrap()
                .push(first);
        })
        .ends_with("is listed twice"));
        assert!(err(|v| v["gpus"][1]["id"] = json!("l4")).contains("listed twice"));
        assert!(matches!(parse(b"not json"), Err(DefaultsError::Invalid(_))));
    }

    #[test]
    fn values_past_their_plausible_bounds_are_refused() {
        assert_eq!(
            err(|v| v["hours_a_month"] = json!(1e10)),
            "hours_a_month must be above 0 and at most 744"
        );
        assert_eq!(
            err(|v| v["gpus"][0]["usd_per_gpu_hour"] = json!(1e300)),
            "gpus[L4].usd_per_gpu_hour must be above 0 and at most 1000"
        );
        assert_eq!(
            err(|v| v["headroom"] = json!(50)),
            "headroom must be from 1 to 10"
        );
        assert_eq!(
            err(|v| v["ranges"]["high"]["throughput"] = json!(50)),
            "ranges.high.throughput must be above 0 and at most 10"
        );
        assert_eq!(
            err(|v| v["gpus"][0]["region"] = json!("us-east-1")),
            "gpus[L4].region is not the file's region"
        );
        assert_eq!(
            err(|v| v["gpus"][0]["id"] = json!("L4\n\u{1b}[31mFORGED")),
            "a GPU's id must be 1 to 200 characters with no control characters"
        );
        assert_eq!(
            err(|v| v["throughput_estimates"]["entries"][0]["max_concurrency"] = json!(0)),
            "throughput_estimates[qwen3.5-0.8b on L4].max_concurrency must be from 1 to 100000"
        );
    }

    /// A discount just under 1 priced the always-on GPUs at about $0: a file may hold up to
    /// 0.80 and no more.
    #[test]
    fn a_commitment_discount_above_0_80_is_refused() {
        let d = edited(|v| v["commitment_discount"] = json!(0.80)).unwrap();
        assert_eq!(d.commitment_discount, 0.8);
        for above in [0.800001, 0.999999999] {
            let e = edited(|v| v["commitment_discount"] = json!(above)).unwrap_err();
            assert_eq!(e.code(), "money_defaults_invalid");
            assert_eq!(
                e,
                DefaultsError::Invalid("commitment_discount must be from 0 to 0.8".into())
            );
        }
    }

    /// An estimate's decode speed of 1e-308 passed as above 0; the floor is 0.1 tokens a second.
    #[test]
    fn an_estimated_decode_speed_below_0_1_is_refused() {
        let at = "throughput_estimates[qwen3.5-0.8b on L4].decode_tokens_per_s";
        let floor =
            edited(|v| v["throughput_estimates"]["entries"][0]["decode_tokens_per_s"] = json!(0.1));
        assert_eq!(
            floor.unwrap().throughput_estimates.entries[0].decode_tokens_per_s,
            0.1
        );
        let e = edited(|v| {
            v["throughput_estimates"]["entries"][0]["decode_tokens_per_s"] = json!(1e-308)
        })
        .unwrap_err();
        assert_eq!(e.code(), "money_defaults_invalid");
        assert_eq!(
            e,
            DefaultsError::Invalid(format!("{at} must be from 0.1 to 1000000"))
        );
    }

    /// An estimate's batch rate of 1e-300 passed as above 0 and was refused only when sized;
    /// the floor is 0.1 tokens a second, as for decode.
    #[test]
    fn an_estimated_batch_rate_below_0_1_is_refused() {
        let at = "throughput_estimates[qwen3.5-0.8b on L4].batch_tokens_per_s";
        let floor =
            edited(|v| v["throughput_estimates"]["entries"][0]["batch_tokens_per_s"] = json!(0.1));
        assert_eq!(
            floor.unwrap().throughput_estimates.entries[0].batch_tokens_per_s,
            0.1
        );
        let e = edited(|v| {
            v["throughput_estimates"]["entries"][0]["batch_tokens_per_s"] = json!(1e-300)
        })
        .unwrap_err();
        assert_eq!(
            e,
            DefaultsError::Invalid(format!("{at} must be from 0.1 to 1000000000"))
        );
    }

    /// `L4 ` beside `L4` would be found as `L4`, priced at the wrong entry.
    #[test]
    fn a_gpu_id_or_name_with_surrounding_spaces_is_refused() {
        assert_eq!(
            err(|v| {
                let mut spaced = v["gpus"][0].clone();
                spaced["id"] = json!("L4 ");
                spaced["name"] = json!("NVIDIA L4 spare");
                spaced["usd_per_gpu_hour"] = json!(0.01);
                v["gpus"].as_array_mut().unwrap().push(spaced);
            }),
            "gpus[L4 ]: the id or name has surrounding spaces"
        );
        assert_eq!(
            err(|v| v["gpus"][0]["name"] = json!(" NVIDIA L4")),
            "gpus[L4]: the id or name has surrounding spaces"
        );
    }

    #[test]
    fn a_refusal_carries_no_value_from_the_file() {
        let m = err(|v| v["headroom"] = json!("ECHOED-VALUE-1"));
        assert!(!m.contains("ECHOED"), "{m}");
        assert!(m.contains("line 1"), "{m}");
    }
}
