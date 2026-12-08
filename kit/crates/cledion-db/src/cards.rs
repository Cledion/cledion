//! Process cards: one per AI process, drafted by a model from a stratified sample
//! of the process's traces and confirmed by a person. A card describes the task and its data;
//! nothing on it is about the people whose calls the traces record.

use std::collections::BTreeMap;

use cledion_schemas::SCHEMA_VERSION;
use rusqlite::{params, OptionalExtension as _, TransactionBehavior};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::traces::PROCESS;
use crate::{new_id, now_iso, Db, DbError};

/// One field of a process's input or output.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CardField {
    pub name: String,
    /// text · name · number · date · boolean · choice · quote · list · object
    pub kind: String,
    pub required: bool,
    pub description: String,
    /// Where the field sits in an answer, as a JSON Pointer (`/tool_calls/0/arguments/sku`), or
    /// for a field of a list's items, the list. None: the member named `name` at the top.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// For a field of a list's items: where it sits in each item (`/quote`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    /// Whether this field of a list's items identifies an item (the score kit pairs items by it).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub key: bool,
}

/// A rule the output follows, with the traces that show it.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CardRule {
    pub text: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct ProcessCard {
    pub id: String,
    pub process_key: String,
    /// draft · confirmed
    pub status: String,
    pub task: String,
    pub input_kind: String,
    pub output_kind: String,
    pub input_fields: Vec<CardField>,
    pub output_fields: Vec<CardField>,
    pub rules: Vec<CardRule>,
    /// low · medium · high
    pub error_cost: Option<String>,
    pub error_cost_note: String,
    pub labelers: String,
    /// unknown · allowed · restricted
    pub data_rights: String,
    pub data_rights_note: String,
    /// The users in the traces are the people the data is about (a customer-facing chat, say):
    /// a test set then keeps one user's cases together. Set by a person; false by default.
    pub users_are_subjects: bool,
    pub open_questions: Vec<String>,
    pub sample_trace_ids: Vec<String>,
    pub drafted_with: Option<String>,
    pub prompt_sha: Option<String>,
    pub tokens_in: Option<i64>,
    pub tokens_out: Option<i64>,
    pub cost_usd: Option<f64>,
    pub drafted_at: Option<String>,
    pub confirmed_at: Option<String>,
    pub updated_at: String,
}

/// What a person edits on a card. Every field replaces the stored one.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct CardPatch {
    pub task: String,
    pub input_kind: String,
    pub output_kind: String,
    pub input_fields: Vec<CardField>,
    pub output_fields: Vec<CardField>,
    pub rules: Vec<CardRule>,
    pub error_cost: Option<String>,
    pub error_cost_note: String,
    pub labelers: String,
    pub data_rights: String,
    pub data_rights_note: String,
    #[serde(default)]
    pub users_are_subjects: bool,
    pub open_questions: Vec<String>,
}

/// What a model draft fills in. Data rights are never drafted: only a person sets them.
#[derive(Debug, Clone, PartialEq)]
pub struct CardDraftRow {
    pub task: String,
    pub input_kind: String,
    pub output_kind: String,
    pub input_fields: Vec<CardField>,
    pub output_fields: Vec<CardField>,
    pub rules: Vec<CardRule>,
    pub error_cost: Option<String>,
    pub error_cost_note: String,
    pub labelers: String,
    pub open_questions: Vec<String>,
    pub sample_trace_ids: Vec<String>,
    pub drafted_with: String,
    pub prompt_sha: String,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost_usd: Option<f64>,
}

/// One trace of a process, as the card's sample shows it. Content was redacted at intake.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
pub struct TraceSample {
    pub id: String,
    pub model: Option<String>,
    pub prompt_version: Option<String>,
    /// ok · error
    pub status: String,
    pub started_at: String,
    pub system_text: Option<String>,
    pub input_json: Option<String>,
    pub output_json: Option<String>,
}

const CARD_COLUMNS: &str = "id, process_key, status, task, input_kind, output_kind, \
    input_fields_json, output_fields_json, rules_json, error_cost, error_cost_note, labelers, \
    data_rights, data_rights_note, open_questions_json, sample_trace_ids_json, drafted_with, \
    prompt_sha, tokens_in, tokens_out, cost_usd, drafted_at, confirmed_at, updated_at, \
    users_are_subjects";

fn json_col<T: serde::de::DeserializeOwned + Default>(s: Option<String>) -> T {
    s.and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn to_json<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string())
}

fn read_card(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProcessCard> {
    Ok(ProcessCard {
        id: r.get(0)?,
        process_key: r.get(1)?,
        status: r.get(2)?,
        task: r.get(3)?,
        input_kind: r.get(4)?,
        output_kind: r.get(5)?,
        input_fields: json_col(r.get(6)?),
        output_fields: json_col(r.get(7)?),
        rules: json_col(r.get(8)?),
        error_cost: r.get(9)?,
        error_cost_note: r.get(10)?,
        labelers: r.get(11)?,
        data_rights: r.get(12)?,
        data_rights_note: r.get(13)?,
        open_questions: json_col(r.get(14)?),
        sample_trace_ids: json_col(r.get(15)?),
        drafted_with: r.get(16)?,
        prompt_sha: r.get(17)?,
        tokens_in: r.get(18)?,
        tokens_out: r.get(19)?,
        cost_usd: r.get(20)?,
        drafted_at: r.get(21)?,
        confirmed_at: r.get(22)?,
        updated_at: r.get(23)?,
        users_are_subjects: r.get(24)?,
    })
}

const KINDS: [&str; 4] = ["text", "json", "label", "other"];
const COSTS: [&str; 3] = ["low", "medium", "high"];
const RIGHTS: [&str; 3] = ["unknown", "allowed", "restricted"];

fn kind_or_text(k: &str) -> &str {
    if KINDS.contains(&k) {
        k
    } else {
        "text"
    }
}

impl Db {
    /// The active workspace's card for a process, if it has one.
    pub fn process_card(&self, process_key: &str) -> Result<Option<ProcessCard>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        Ok(self
            .conn()
            .query_row(
                &format!(
                    "SELECT {CARD_COLUMNS} FROM process_card \
                     WHERE workspace_id IS ?1 AND process_key = ?2"
                ),
                params![ws, process_key],
                read_card,
            )
            .optional()?)
    }

    /// Stores a model's draft. A new draft replaces what the model wrote before and returns the
    /// card to draft; what only a person sets (the data rights) is kept.
    pub fn save_card_draft(
        &self,
        process_key: &str,
        d: &CardDraftRow,
    ) -> Result<ProcessCard, DbError> {
        self.write_card_draft(process_key, d, true)?
            .ok_or(DbError::NotFound("process card"))
    }

    /// Stores `d` as the process's card only when it has none, in one write that holds the
    /// store's write lock from the check to the insert, so no other connection's card can land
    /// in between and be replaced. `None` when the process has a card already.
    pub fn insert_card_draft(
        &self,
        process_key: &str,
        d: &CardDraftRow,
    ) -> Result<Option<ProcessCard>, DbError> {
        self.write_card_draft(process_key, d, false)
    }

    fn write_card_draft(
        &self,
        process_key: &str,
        d: &CardDraftRow,
        replace: bool,
    ) -> Result<Option<ProcessCard>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let now = now_iso();
        let error_cost = d
            .error_cost
            .as_deref()
            .filter(|c| COSTS.contains(c))
            .map(str::to_string);
        {
            let mut conn = self.conn();
            let conn = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing: Option<String> = conn
                .query_row(
                    "SELECT id FROM process_card WHERE workspace_id IS ?1 AND process_key = ?2",
                    params![ws, process_key],
                    |r| r.get(0),
                )
                .optional()?;
            if existing.is_some() && !replace {
                return Ok(None);
            }
            let id = existing.clone().unwrap_or_else(new_id);
            if existing.is_none() {
                conn.execute(
                    "INSERT INTO process_card (id, schema_version, workspace_id, process_key, \
                     created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                    params![id, SCHEMA_VERSION, ws, process_key, now],
                )?;
            }
            conn.execute(
                "UPDATE process_card SET status = 'draft', task = ?2, input_kind = ?3, \
                 output_kind = ?4, input_fields_json = ?5, output_fields_json = ?6, \
                 rules_json = ?7, error_cost = ?8, error_cost_note = ?9, labelers = ?10, \
                 open_questions_json = ?11, sample_trace_ids_json = ?12, drafted_with = ?13, \
                 prompt_sha = ?14, tokens_in = ?15, tokens_out = ?16, cost_usd = ?17, \
                 drafted_at = ?18, confirmed_at = NULL, updated_at = ?18 WHERE id = ?1",
                params![
                    id,
                    d.task,
                    kind_or_text(&d.input_kind),
                    kind_or_text(&d.output_kind),
                    to_json(&d.input_fields),
                    to_json(&d.output_fields),
                    to_json(&d.rules),
                    error_cost,
                    d.error_cost_note,
                    d.labelers,
                    to_json(&d.open_questions),
                    to_json(&d.sample_trace_ids),
                    d.drafted_with,
                    d.prompt_sha,
                    d.tokens_in,
                    d.tokens_out,
                    d.cost_usd,
                    now,
                ],
            )?;
            conn.commit()?;
        }
        self.process_card(process_key)
    }

    /// Saves a person's edits. An edited card is a draft again until it is confirmed.
    pub fn update_card(&self, process_key: &str, p: &CardPatch) -> Result<ProcessCard, DbError> {
        let ws = self.settings()?.active_workspace_id;
        if !RIGHTS.contains(&p.data_rights.as_str()) {
            return Err(DbError::Invalid("data rights"));
        }
        let error_cost = match p.error_cost.as_deref() {
            None => None,
            Some(c) if COSTS.contains(&c) => Some(c.to_string()),
            Some(_) => return Err(DbError::Invalid("error cost")),
        };
        let changed = self.conn().execute(
            "UPDATE process_card SET status = 'draft', confirmed_at = NULL, task = ?3, \
             input_kind = ?4, output_kind = ?5, input_fields_json = ?6, output_fields_json = ?7, \
             rules_json = ?8, error_cost = ?9, error_cost_note = ?10, labelers = ?11, \
             data_rights = ?12, data_rights_note = ?13, open_questions_json = ?14, \
             updated_at = ?15, users_are_subjects = ?16 WHERE workspace_id IS ?1 AND process_key = ?2",
            params![
                ws,
                process_key,
                p.task.trim(),
                kind_or_text(&p.input_kind),
                kind_or_text(&p.output_kind),
                to_json(&p.input_fields),
                to_json(&p.output_fields),
                to_json(&p.rules),
                error_cost,
                p.error_cost_note.trim(),
                p.labelers.trim(),
                p.data_rights,
                p.data_rights_note.trim(),
                to_json(&p.open_questions),
                now_iso(),
                p.users_are_subjects,
            ],
        )?;
        if changed == 0 {
            return Err(DbError::NotFound("process card"));
        }
        self.process_card(process_key)?
            .ok_or(DbError::NotFound("process card"))
    }

    /// Marks a card confirmed. Returns what is still missing instead when the card is not ready:
    /// the task, an output field, the cost of an error, who can label, and the data rights.
    pub fn confirm_card(
        &self,
        process_key: &str,
    ) -> Result<Result<ProcessCard, Vec<&'static str>>, DbError> {
        let card = self
            .process_card(process_key)?
            .ok_or(DbError::NotFound("process card"))?;
        let missing = missing_for_confirm(&card);
        if !missing.is_empty() {
            return Ok(Err(missing));
        }
        let now = now_iso();
        self.conn().execute(
            "UPDATE process_card SET status = 'confirmed', confirmed_at = ?2, updated_at = ?2 \
             WHERE id = ?1",
            params![card.id, now],
        )?;
        Ok(Ok(self
            .process_card(process_key)?
            .ok_or(DbError::NotFound("process card"))?))
    }

    /// A stratified sample of a process's traces for drafting its card: each mix of model,
    /// prompt version and outcome gets a share of `n` by its size (at least one), spread evenly
    /// over time; calls whose input repeats another's in the same mix are left out, so a
    /// failed call is kept even when a successful one had the same input.
    pub fn process_sample(&self, process_key: &str, n: usize) -> Result<Vec<TraceSample>, DbError> {
        let ws = self.settings()?.active_workspace_id;
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT id, coalesce(model, ''), coalesce(prompt_version, ''), status FROM trace \
             WHERE id IN (SELECT min(id) FROM trace WHERE workspace_id IS ?1 AND {PROCESS} = ?2 \
             GROUP BY model, prompt_version, status, coalesce(input_json, id)) \
             ORDER BY started_at, id"
        ))?;
        let mut strata: BTreeMap<(String, String, String), Vec<String>> = BTreeMap::new();
        for row in stmt.query_map(params![ws, process_key], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })? {
            let (id, model, version, status) = row?;
            strata.entry((model, version, status)).or_default().push(id);
        }
        let chosen = stratified(strata.into_values().collect(), n);
        drop(stmt);

        let mut out = Vec::with_capacity(chosen.len());
        let mut stmt = conn.prepare(
            "SELECT id, model, prompt_version, status, started_at, system_text, input_json, \
             output_json FROM trace WHERE id = ?1",
        )?;
        for id in chosen {
            out.push(stmt.query_row(params![id], |r| {
                Ok(TraceSample {
                    id: r.get(0)?,
                    model: r.get(1)?,
                    prompt_version: r.get(2)?,
                    status: r.get(3)?,
                    started_at: r.get(4)?,
                    system_text: r.get(5)?,
                    input_json: r.get(6)?,
                    output_json: r.get(7)?,
                })
            })?);
        }
        out.sort_by(|a, b| a.started_at.cmp(&b.started_at));
        Ok(out)
    }
}

/// What a card still lacks before it can be confirmed, as codes the app words.
pub fn missing_for_confirm(card: &ProcessCard) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if card.task.trim().is_empty() {
        missing.push("task");
    }
    if card.output_fields.is_empty() && card.output_kind == "json" {
        missing.push("output_fields");
    }
    if card.error_cost.is_none() {
        missing.push("error_cost");
    }
    if card.labelers.trim().is_empty() {
        missing.push("labelers");
    }
    if card.data_rights == "unknown" {
        missing.push("data_rights");
    }
    missing
}

/// Picks up to `n` ids across strata: a share by size, at least one each (the largest strata
/// give way when there are more strata than `n`), evenly spaced inside each stratum.
fn stratified(strata: Vec<Vec<String>>, n: usize) -> Vec<String> {
    let total: usize = strata.iter().map(Vec::len).sum();
    if n == 0 || total == 0 {
        return Vec::new();
    }
    if total <= n {
        return strata.into_iter().flatten().collect();
    }
    let mut take: Vec<usize> = strata
        .iter()
        .map(|s| ((s.len() * n) as f64 / total as f64).round().max(1.0) as usize)
        .map(|t| t.max(1))
        .zip(strata.iter())
        .map(|(t, s)| t.min(s.len()))
        .collect();
    // Trim the largest shares until the sample fits, then top up the largest strata.
    while take.iter().sum::<usize>() > n {
        let i = (0..take.len()).max_by_key(|&i| take[i]).unwrap_or(0);
        if take[i] == 0 {
            break;
        }
        take[i] -= 1;
    }
    while take.iter().sum::<usize>() < n {
        let Some(i) = (0..take.len())
            .filter(|&i| take[i] < strata[i].len())
            .max_by_key(|&i| strata[i].len() - take[i])
        else {
            break;
        };
        take[i] += 1;
    }
    let mut out = Vec::with_capacity(n);
    for (ids, k) in strata.into_iter().zip(take) {
        if k == 0 {
            continue;
        }
        let step = ids.len() as f64 / k as f64;
        for j in 0..k {
            let at = ((j as f64 + 0.5) * step) as usize;
            out.push(ids[at.min(ids.len() - 1)].clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::stratified;

    fn ids(prefix: &str, n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{prefix}{i:03}")).collect()
    }

    #[test]
    fn stratified_keeps_every_stratum_and_the_size() {
        let picked = stratified(vec![ids("a", 900), ids("b", 90), ids("e", 10)], 12);
        assert_eq!(picked.len(), 12);
        assert!(picked.iter().any(|id| id.starts_with('b')));
        assert!(
            picked.iter().any(|id| id.starts_with('e')),
            "the rare errors are sampled"
        );
        let a = picked.iter().filter(|id| id.starts_with('a')).count();
        assert!(a >= 9, "the big stratum gets most of the sample: {a}");
        // Spread over time, not the first rows.
        assert!(picked.iter().any(|id| id.as_str() > "a500"));
    }

    #[test]
    fn stratified_small_inputs() {
        assert_eq!(stratified(vec![ids("a", 3)], 12).len(), 3);
        assert!(stratified(vec![], 12).is_empty());
        assert_eq!(
            stratified(vec![ids("a", 5), ids("b", 5), ids("c", 5)], 2).len(),
            2
        );
    }
}
