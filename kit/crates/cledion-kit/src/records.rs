//! The files the tool writes for another program or for the company: versioned and strict.

use cledion_db::{CardField, CardPatch, CardRule, ProcessCard};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cli::PassArg;
use crate::failure::{refused, Outcome};

pub const CARD_KIND: &str = "cledion.audit_card";
pub const CONFIRMED_CARD_KIND: &str = "cledion.audit_confirmed_card";
pub const MAP_KIND: &str = "cledion.audit_map";
pub const MONEY_KIND: &str = "cledion.audit_money";
pub const QUEUE_KIND: &str = "cledion.audit_settle_queue";
pub const DELETION_KIND: &str = "cledion.audit_deletion_record";
pub const VERSION: &str = "1.0.0";
/// `map/map.json`'s version: 1.1.0 added the money defaults and the reads the map was made from,
/// and the calls it left out of its counts.
pub const MAP_VERSION: &str = "1.2.0";
/// `map/money.json`'s version: 1.1.0 added the processes `money` did not price (`not_priced`).
pub const MONEY_VERSION: &str = "1.1.0";

/// What the schemas allow in `schema_version`: a whole version of major 1.
pub const VERSION_PATTERN: &str = r"^1\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$";

/// Whether `version` is `1.<minor>.<patch>`, each part a number written without leading zeros.
pub fn major_1(version: &str) -> bool {
    let number = |p: &str| {
        !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && (p == "0" || !p.starts_with('0'))
    };
    let parts: Vec<&str> = version.split('.').collect();
    matches!(parts.as_slice(), ["1", minor, patch] if number(minor) && number(patch))
}

/// A file of `kind` at a version this tool reads (major 1).
fn readable(kind: &str, want: &str, version: &str) -> Outcome<()> {
    if kind != want || !major_1(version) {
        return Err(refused(
            "file_kind",
            format!("the file is not a {want} of version 1"),
        ));
    }
    Ok(())
}

/// A process card as a person fills it: what `card draft` writes and `card confirm` reads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CardFile {
    #[schemars(pattern(VERSION_PATTERN))]
    pub schema_version: String,
    pub kind: String,
    pub process_key: String,
    pub task: String,
    /// text · json · label · other
    pub input_kind: String,
    pub output_kind: String,
    pub input_fields: Vec<CardField>,
    pub output_fields: Vec<CardField>,
    pub rules: Vec<CardRule>,
    /// low · medium · high
    pub error_cost: Option<String>,
    pub error_cost_note: String,
    /// Who can tell a right answer (a role, never a name).
    pub labelers: String,
    /// unknown · allowed · restricted
    pub data_rights: String,
    pub data_rights_note: String,
    pub users_are_subjects: bool,
    pub open_questions: Vec<String>,
}

impl CardFile {
    pub fn of(card: &ProcessCard) -> CardFile {
        CardFile {
            schema_version: VERSION.into(),
            kind: CARD_KIND.into(),
            process_key: card.process_key.clone(),
            task: card.task.clone(),
            input_kind: card.input_kind.clone(),
            output_kind: card.output_kind.clone(),
            input_fields: card.input_fields.clone(),
            output_fields: card.output_fields.clone(),
            rules: card.rules.clone(),
            error_cost: card.error_cost.clone(),
            error_cost_note: card.error_cost_note.clone(),
            labelers: card.labelers.clone(),
            data_rights: card.data_rights.clone(),
            data_rights_note: card.data_rights_note.clone(),
            users_are_subjects: card.users_are_subjects,
            open_questions: card.open_questions.clone(),
        }
    }

    pub fn parse(bytes: &[u8]) -> Outcome<CardFile> {
        let file: CardFile = serde_json::from_slice(bytes).map_err(|_| {
            refused(
                "card_file_invalid",
                "the card file is not valid: keep the fields card draft wrote",
            )
        })?;
        readable(&file.kind, CARD_KIND, &file.schema_version)?;
        Ok(file)
    }

    pub fn patch(&self) -> CardPatch {
        CardPatch {
            task: self.task.clone(),
            input_kind: self.input_kind.clone(),
            output_kind: self.output_kind.clone(),
            input_fields: self.input_fields.clone(),
            output_fields: self.output_fields.clone(),
            rules: self.rules.clone(),
            error_cost: self.error_cost.clone(),
            error_cost_note: self.error_cost_note.clone(),
            labelers: self.labelers.clone(),
            data_rights: self.data_rights.clone(),
            data_rights_note: self.data_rights_note.clone(),
            users_are_subjects: self.users_are_subjects,
            open_questions: self.open_questions.clone(),
        }
    }
}

/// `cards/<process>.json`: the card as confirmed, kept after `close`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfirmedCard {
    #[schemars(pattern(VERSION_PATTERN))]
    pub schema_version: String,
    pub kind: String,
    pub card: ProcessCard,
}

/// `map/map.json`: the inventory, and the map's flags and ranking (`cledion_audit::map`'s `Flag`
/// list and `Ranking`); a map written before they were made holds them as null. Each estimate's
/// money keeps only the candidate it is priced with, else its first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MapFile {
    #[schemars(pattern(VERSION_PATTERN))]
    pub schema_version: String,
    pub kind: String,
    pub audit: String,
    pub generated_at: String,
    /// The clock when the map was made, or `audit.toml`'s `window_end`.
    pub window_end: String,
    pub inventory: cledion_db::Inventory,
    pub flags: Option<Value>,
    pub ranking: Option<Value>,
    /// The money defaults the estimates were priced with: `money-defaults.json` when the folder
    /// held one, else `bundled`; null in a map of version 1.0.
    #[serde(default)]
    pub money_defaults_file: Option<String>,
    /// That file's SHA-256; null in a map of version 1.0.
    #[serde(default)]
    pub money_defaults_sha256: Option<String>,
    /// The reads the store recorded when the map was made; null in a map of version 1.0.
    #[serde(default)]
    pub reads: Option<u64>,
    /// The newest of them, by its id; null when the store recorded none.
    #[serde(default)]
    pub last_read: Option<String>,
    /// The calls left out of the flags' and the ranking's counts, by process
    /// (`cledion_audit::map`'s `CallsLeftOut`).
    #[serde(default)]
    pub calls_left_out: Vec<cledion_audit::map::CallsLeftOut>,
    /// The hours of the month every figure a month in this file is in, the inventory's, the
    /// flags' and the ranking's alike: the money model's month (730 unless the folder's
    /// `money-defaults.json` changes it). Since 1.2.0; absent in an older map, whose inventory
    /// counted 30 days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_hours: Option<f64>,
}

/// A process of the map that `money` did not price, with the map's reason: a measurable
/// process's code (`map_cost_unknown`, say, or the money model's when no candidate is priced), or
/// the verdict and reasons of one mapped only, as `out_of_scope (too_few_cases)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NotPriced {
    pub process_key: String,
    pub reason: String,
}

/// `map/money.json`: the money model's figures for each process it priced, as `map/map.json`
/// holds them, with the map and the defaults they were made from; the report prints them. Each
/// other process of the map is named in `not_priced`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MoneyFile {
    #[schemars(pattern(VERSION_PATTERN))]
    pub schema_version: String,
    pub kind: String,
    pub audit: String,
    pub generated_at: String,
    /// The clock when the figures were made, or `audit.toml`'s `window_end`.
    pub window_end: String,
    /// The calls the store held in the window.
    pub traces: i64,
    /// The SHA-256 of the `map/map.json` the figures were taken from.
    pub map_sha256: String,
    /// `money-defaults.json` when the folder holds one, else `bundled`.
    pub defaults_file: String,
    pub defaults_sha256: String,
    /// Each priced process's choice, as the map's estimate holds it.
    pub processes: Vec<cledion_audit::money::ProcessChoice>,
    /// Each process of the map not priced, in the ranking's order: the measurable ones, then
    /// those mapped only. Read as empty when absent, as in a file an earlier version wrote.
    #[serde(default)]
    pub not_priced: Vec<NotPriced>,
}

/// One case of a settle queue: the person sets `choice` or `own_answer`, never both.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QueueCase {
    pub case_id: String,
    pub input: Value,
    pub options: Vec<Value>,
    pub choice: Option<usize>,
    pub own_answer: Option<Value>,
}

/// The blind queue for one person: no system, no reason a case is in it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SettleQueue {
    #[schemars(pattern(VERSION_PATTERN))]
    pub schema_version: String,
    pub kind: String,
    pub labelling_id: String,
    pub process_key: String,
    pub pass: PassArg,
    /// The person's role (a job title, never a name): filled in by them.
    pub role: Option<String>,
    pub cases: Vec<QueueCase>,
}

impl SettleQueue {
    pub fn parse(bytes: &[u8]) -> Outcome<SettleQueue> {
        let q: SettleQueue = serde_json::from_slice(bytes).map_err(|_| {
            refused(
                "queue_file_invalid",
                "the queue file is not valid: keep the fields settle queue wrote",
            )
        })?;
        readable(&q.kind, QUEUE_KIND, &q.schema_version)?;
        Ok(q)
    }
}

/// How `close` deleted a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    OverwrittenThenRemoved,
    Removed,
    /// Gone before `close` reached it: absent when it planned, or removed by a run that stopped.
    AlreadyGone,
}

/// Where the store key came from: the folder's key file, or `CLEDION_AUDIT_KEY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeySource {
    File,
    Environment,
}

/// Something `close` deleted; `verified` when a check after the whole close found it gone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Deleted {
    pub path: String,
    pub bytes: u64,
    pub method: Method,
    pub verified: bool,
}

/// Something `close` has still to delete, in a record it has not finished.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Planned {
    pub path: String,
    pub bytes: u64,
    pub method: Method,
}

/// Something `close` kept, by its hash.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// A file in the folder the tool did not write; `close` leaves it where it is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Left {
    pub path: String,
    pub bytes: u64,
}

/// `deletion-record.json`; while `close` runs, `deletion-record.partial.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeletionRecord {
    #[schemars(pattern(VERSION_PATTERN))]
    pub schema_version: String,
    pub kind: String,
    pub audit: String,
    pub key_source: KeySource,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub deleted: Vec<Deleted>,
    pub planned: Vec<Planned>,
    pub kept: Vec<Kept>,
    pub left_in_place: Vec<Left>,
    pub all_verified: bool,
}

impl DeletionRecord {
    pub fn parse(bytes: &[u8]) -> Outcome<DeletionRecord> {
        let r: DeletionRecord = serde_json::from_slice(bytes)
            .map_err(|_| refused("record_invalid", "the deletion record is not valid"))?;
        readable(&r.kind, DELETION_KIND, &r.schema_version)?;
        Ok(r)
    }
}

/// Pretty JSON with a final newline: how every file of the tool is written.
pub fn pretty<T: Serialize>(value: &T) -> Outcome<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|_| crate::failure::Failure::Unexpected { kind: "json" })?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card() -> CardFile {
        CardFile {
            schema_version: VERSION.into(),
            kind: CARD_KIND.into(),
            process_key: "prompt:invoice-extract".into(),
            task: String::new(),
            input_kind: "text".into(),
            output_kind: "text".into(),
            input_fields: Vec::new(),
            output_fields: Vec::new(),
            rules: Vec::new(),
            error_cost: None,
            error_cost_note: String::new(),
            labelers: String::new(),
            data_rights: "unknown".into(),
            data_rights_note: String::new(),
            users_are_subjects: false,
            open_questions: Vec::new(),
        }
    }

    #[test]
    fn only_a_whole_version_of_major_1_is_read() {
        for good in ["1.0.0", "1.2.10"] {
            assert!(major_1(good), "{good}");
        }
        for bad in [
            "1.invalid",
            "1",
            "1.0",
            "1.0.0.0",
            "2.0.0",
            "01.0.0",
            "1.0.x",
            "1..0",
            "",
        ] {
            assert!(!major_1(bad), "{bad}");
        }
    }

    #[test]
    fn a_card_file_with_another_field_or_kind_is_refused_as_an_input() {
        let mut v = serde_json::to_value(card()).unwrap();
        v["extra"] = Value::Bool(true);
        let e = CardFile::parse(v.to_string().as_bytes()).unwrap_err();
        assert_eq!((e.code(), e.exit()), ("card_file_invalid", 1));

        for (field, value) in [
            ("kind", "cledion.audit_map"),
            ("schema_version", "2.0.0"),
            ("schema_version", "1.invalid"),
            ("schema_version", "1.0"),
            ("schema_version", "1.01.0"),
        ] {
            let mut v = serde_json::to_value(card()).unwrap();
            v[field] = value.into();
            let e = CardFile::parse(v.to_string().as_bytes()).unwrap_err();
            assert_eq!((e.code(), e.exit()), ("file_kind", 1));
        }
    }
}
