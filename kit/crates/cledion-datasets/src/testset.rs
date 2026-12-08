//! Test sets: the newest weeks of one process's real cases, frozen, for the
//! training platform to score models on.
//!
//! How a set is cut, in order:
//! 1. **Usable cases**: calls that succeeded and have both an input and an output. The output the
//!    process's current model gave is the reference answer.
//! 2. **Near-duplicates**: inputs whose character 5-grams overlap by [`NEAR_DUPLICATE`] or more
//!    (MinHash candidates, checked exactly). Only the part of an input that is new since the
//!    last answer in it is compared, without the process's own instructions, so an agent's
//!    later call, which repeats the conversation so far, is not taken for a copy of its earlier
//!    one.
//! 3. **Groups**: cases that share a session, a source trace or a near-duplicate document
//!    are one group, and cases of one user too when the card says the users are the people the
//!    data is about. Each is a keyed hash; no raw id is read.
//! 4. **Time cutoff**: whole weeks back from the newest case's day, the fewest that hold
//!    [`MIN_CASES`] cases once near-duplicates are removed (or the number the user picked).
//!    Inside the window only the earliest of each near-duplicate cluster is kept.
//! 5. **Leakage guard**: older cases from a group that has a case in the set are held back from
//!    training; the rest are free for training. Each case carries its group as an opaque
//!    per-set label (`g0001`), for resampling by group when the platform computes intervals.
//!
//! The files are trace test set 1.0, as the contracts write it (`cledion.test_case.v1`,
//! checked by `cledion contracts check`): every message of a case says where it came from
//! (`code`, `customer_input`, `provider_output`, `tool_result`) and carries its tool calls; the
//! reference is the parsed answer (see [`crate::answers`]) with the provider, model, tokens and
//! latency of the recorded call; the manifest says where each output field is read. Lines are
//! ordered by start time, so writing a set again gives the same bytes and the same hash.

use std::collections::{BTreeMap, HashMap, HashSet};

use cledion_db::CaseTrace;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime, Time};

use crate::answers::{self, CardOutputField, OutputField};
use crate::export::FileEntry;

/// Fewest cases a set needs before it is handed to the platform.
pub const MIN_CASES: usize = 300;
/// Character 5-gram overlap (Jaccard) at which two inputs count as the same document.
pub const NEAR_DUPLICATE: f64 = 0.9;
/// Longest window, in weeks.
pub const MAX_WEEKS: u32 = 52;
pub const CASES_FILE: &str = "cases.jsonl";
pub const MANIFEST_FILE: &str = "manifest.json";
pub const MANIFEST_KIND: &str = "cledion.test_set_manifest";
/// Trace test set 1.0.
pub const FORMAT: &str = "cledion.test_case.v1";
pub const SCHEMA_VERSION: &str = "1.0.0";

const SHINGLE: usize = 5;
const MAX_TEXT_CHARS: usize = 8000;
const HASHES: usize = 64;
const BANDS: usize = 16;
const ROWS: usize = HASHES / BANDS;

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    /// Every trace of the process.
    pub traces: u32,
    /// Failed calls, and calls without an input or an output.
    pub unusable: u32,
    /// Usable cases inside the window.
    pub in_window: u32,
    /// Inside the window, dropped as a near-duplicate of an earlier case.
    pub near_duplicates: u32,
    /// Cases in the set.
    pub cases: u32,
    /// Groups among the cases.
    pub groups: u32,
    /// Usable cases older than the cutoff.
    pub older: u32,
    /// Older cases sharing a user, session, trace or document with a case in the set.
    pub held_back: u32,
    /// Older cases that may be used for training without leaking into the set.
    pub free_for_training: u32,
}

/// Where a set would be cut, before anything is stored.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CutSummary {
    pub weeks: u32,
    /// The window starts here (midnight UTC).
    pub cutoff_at: String,
    pub newest_at: String,
    /// The most weeks the traces span (the longest useful window).
    pub max_weeks: u32,
    pub counts: Counts,
    pub min_cases: u32,
    pub enough: bool,
}

/// A cut: the summary and, per case, the index into the traces and its group number.
#[derive(Debug, Clone)]
pub struct Cut {
    pub summary: CutSummary,
    cases: Vec<(usize, u32)>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TestSetError {
    #[error("the process has no usable cases")]
    NoCases,
    #[error("the set has fewer cases than the platform needs")]
    TooSmall,
    #[error("the files no longer match the set's hash")]
    Changed,
    #[error("no output field of the card is held by the cases' answers")]
    NoOutputFields,
}

impl TestSetError {
    pub fn code(&self) -> &'static str {
        match self {
            TestSetError::NoCases => "TEST_SET_NO_CASES",
            TestSetError::TooSmall => "TEST_SET_TOO_SMALL",
            TestSetError::Changed => "TEST_SET_CHANGED",
            TestSetError::NoOutputFields => "TEST_SET_NO_OUTPUT_FIELDS",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Messages and their origin

/// Where a message of a case came from.
pub fn origin_of(role: &str) -> &'static str {
    match role {
        "system" | "developer" => "code",
        "user" | "human" => "customer_input",
        "assistant" | "ai" | "model" => "provider_output",
        "tool" | "function" | "ipython" => "tool_result",
        _ => "unknown",
    }
}

/// The messages and tool definitions of an input as stored: an object with `messages` (and
/// maybe `tools`), a bare message array, or anything else as one user message.
fn messages_of(input: &Value) -> (Vec<(String, Value)>, Option<Value>) {
    let msg = |m: &Value| -> (String, Value) {
        match m {
            Value::Object(o) => (
                o.get("role")
                    .and_then(Value::as_str)
                    .unwrap_or("user")
                    .to_string(),
                o.get("content").cloned().unwrap_or(Value::Null),
            ),
            other => ("user".to_string(), other.clone()),
        }
    };
    match input {
        Value::Object(o) if o.get("messages").is_some_and(Value::is_array) => (
            o["messages"]
                .as_array()
                .map(|a| a.iter().map(msg).collect())
                .unwrap_or_default(),
            o.get("tools").filter(|t| !t.is_null()).cloned(),
        ),
        Value::Array(a) => (a.iter().map(msg).collect(), None),
        Value::Null => (Vec::new(), None),
        other => (vec![("user".to_string(), other.clone())], None),
    }
}

fn parse(text: Option<&str>) -> Value {
    match text.map(str::trim) {
        None | Some("") => Value::Null,
        Some(t) => serde_json::from_str(t).unwrap_or_else(|_| Value::String(t.to_string())),
    }
}

fn is_blank(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

fn as_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// The text two cases are compared on: the messages after the last answer in the input (all of
/// them when it holds none), without the process's own instructions.
fn case_text(t: &CaseTrace) -> String {
    let (messages, _) = messages_of(&parse(t.input_json.as_deref()));
    let new_from = messages
        .iter()
        .rposition(|(role, _)| origin_of(role) == "provider_output")
        .map_or(0, |i| i + 1);
    let new_part = &messages[new_from..];
    let messages = if new_part
        .iter()
        .any(|(role, c)| origin_of(role) != "code" && !is_blank(c))
    {
        new_part
    } else {
        &messages[..]
    };
    let text = messages
        .iter()
        .filter(|(role, _)| origin_of(role) != "code")
        .map(|(_, c)| as_text(c))
        .collect::<Vec<_>>()
        .join("\n");
    let text = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    text.chars().take(MAX_TEXT_CHARS).collect()
}

fn usable(t: &CaseTrace) -> bool {
    if t.status != "ok" {
        return false;
    }
    let (messages, _) = messages_of(&parse(t.input_json.as_deref()));
    let has_input = messages
        .iter()
        .any(|(role, c)| origin_of(role) != "code" && !is_blank(c));
    has_input && !is_blank(&parse(t.output_json.as_deref()))
}

// ---------------------------------------------------------------------------------------------
// Near-duplicates: MinHash over character 5-grams, candidates checked exactly

fn fnv(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn shingles(text: &str) -> HashSet<u64> {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= SHINGLE {
        return HashSet::from([fnv(text.as_bytes())]);
    }
    chars
        .windows(SHINGLE)
        .map(|w| fnv(w.iter().collect::<String>().as_bytes()))
        .collect()
}

fn signature(set: &HashSet<u64>) -> [u64; HASHES] {
    let mut sig = [u64::MAX; HASHES];
    for s in set {
        for (i, slot) in sig.iter_mut().enumerate() {
            let h = mix(s ^ mix(i as u64 + 1));
            if h < *slot {
                *slot = h;
            }
        }
    }
    sig
}

fn jaccard(a: &HashSet<u64>, b: &HashSet<u64>) -> f64 {
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        1.0
    } else {
        inter as f64 / union as f64
    }
}

/// Pairs (by position in `texts`) whose 5-gram overlap reaches [`NEAR_DUPLICATE`].
pub fn near_duplicate_pairs(texts: &[String]) -> Vec<(usize, usize)> {
    let sets: Vec<HashSet<u64>> = texts.iter().map(|t| shingles(t)).collect();
    let sigs: Vec<[u64; HASHES]> = sets.iter().map(signature).collect();
    let mut candidates: HashSet<(usize, usize)> = HashSet::new();
    for band in 0..BANDS {
        let mut buckets: HashMap<u64, Vec<usize>> = HashMap::new();
        for (i, sig) in sigs.iter().enumerate() {
            let mut h = band as u64;
            for v in &sig[band * ROWS..(band + 1) * ROWS] {
                h = mix(h ^ v);
            }
            buckets.entry(h).or_default().push(i);
        }
        for members in buckets.values().filter(|m| m.len() > 1) {
            for (x, &a) in members.iter().enumerate() {
                for &b in &members[x + 1..] {
                    candidates.insert((a.min(b), a.max(b)));
                }
            }
        }
    }
    let mut pairs: Vec<(usize, usize)> = candidates
        .into_iter()
        .filter(|(a, b)| jaccard(&sets[*a], &sets[*b]) >= NEAR_DUPLICATE)
        .collect();
    pairs.sort_unstable();
    pairs
}

struct Groups(Vec<usize>);

impl Groups {
    fn new(n: usize) -> Self {
        Groups((0..n).collect())
    }
    fn root(&mut self, mut i: usize) -> usize {
        while self.0[i] != i {
            self.0[i] = self.0[self.0[i]];
            i = self.0[i];
        }
        i
    }
    fn join(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.root(a), self.root(b));
        if ra != rb {
            // The smaller index stays the root, so roots do not depend on join order.
            let (lo, hi) = (ra.min(rb), ra.max(rb));
            self.0[hi] = lo;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// The cut

fn time_of(s: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s, &Rfc3339).ok()
}

fn iso(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

/// Cuts a set from a process's traces. `weeks` picks the window; `None` takes the fewest whole
/// weeks that hold [`MIN_CASES`] cases (or every week the traces span when none does).
/// `by_user` keeps one user's cases in one group (the card says the users are the people the
/// data is about).
pub fn cut(traces: &[CaseTrace], weeks: Option<u32>, by_user: bool) -> Result<Cut, TestSetError> {
    // Usable cases with a readable start time, oldest first.
    let mut use_idx: Vec<(OffsetDateTime, usize)> = traces
        .iter()
        .enumerate()
        .filter(|(_, t)| usable(t))
        .filter_map(|(i, t)| time_of(&t.started_at).map(|at| (at, i)))
        .collect();
    use_idx.sort_by(|a, b| (a.0, &traces[a.1].id).cmp(&(b.0, &traces[b.1].id)));
    if use_idx.is_empty() {
        return Err(TestSetError::NoCases);
    }
    let n = use_idx.len();
    let texts: Vec<String> = use_idx
        .iter()
        .map(|(_, i)| case_text(&traces[*i]))
        .collect();
    let pairs = near_duplicate_pairs(&texts);

    let mut dups = Groups::new(n);
    let mut groups = Groups::new(n);
    for &(a, b) in &pairs {
        dups.join(a, b);
        groups.join(a, b);
    }
    let mut first_by_key: HashMap<(u8, &str), usize> = HashMap::new();
    for (pos, (_, i)) in use_idx.iter().enumerate() {
        let t = &traces[*i];
        let keys = [
            t.session_group.as_deref().map(|g| (0u8, g)),
            Some((1u8, t.external_trace_id.as_str())),
            t.user_group
                .as_deref()
                .filter(|_| by_user)
                .map(|g| (2u8, g)),
        ];
        for key in keys.into_iter().flatten() {
            match first_by_key.get(&key) {
                Some(&other) => groups.join(other, pos),
                None => {
                    first_by_key.insert(key, pos);
                }
            }
        }
    }

    let newest = use_idx[n - 1].0;
    let oldest = use_idx[0].0;
    let day_after_newest = newest.replace_time(Time::MIDNIGHT) + Duration::days(1);
    let span_days = (day_after_newest - oldest).whole_days().max(1);
    let max_weeks = (((span_days + 6) / 7) as u32).clamp(1, MAX_WEEKS);
    let cutoff_for = |w: u32| day_after_newest - Duration::weeks(i64::from(w));

    // Cases kept in a window: the earliest of each near-duplicate cluster.
    let kept = |w: u32, dups: &mut Groups| -> (Vec<usize>, usize) {
        let cutoff = cutoff_for(w);
        let mut seen: HashSet<usize> = HashSet::new();
        let mut kept = Vec::new();
        let mut in_window = 0;
        for (pos, (at, _)) in use_idx.iter().enumerate() {
            if *at < cutoff {
                continue;
            }
            in_window += 1;
            if seen.insert(dups.root(pos)) {
                kept.push(pos);
            }
        }
        (kept, in_window)
    };

    let weeks = match weeks {
        Some(w) => w.clamp(1, max_weeks),
        None => (1..=max_weeks)
            .find(|w| kept(*w, &mut dups).0.len() >= MIN_CASES)
            .unwrap_or(max_weeks),
    };
    let cutoff = cutoff_for(weeks);
    let (kept_pos, in_window) = kept(weeks, &mut dups);

    // Group labels in file order; older cases of those groups are held back.
    let mut label: BTreeMap<usize, u32> = BTreeMap::new();
    let mut next = 0u32;
    let mut cases = Vec::with_capacity(kept_pos.len());
    for &pos in &kept_pos {
        let root = groups.root(pos);
        let g = *label.entry(root).or_insert_with(|| {
            next += 1;
            next
        });
        cases.push((use_idx[pos].1, g));
    }
    let mut older = 0u32;
    let mut held_back = 0u32;
    for (pos, (at, _)) in use_idx.iter().enumerate() {
        if *at >= cutoff {
            continue;
        }
        older += 1;
        if label.contains_key(&groups.root(pos)) {
            held_back += 1;
        }
    }

    let counts = Counts {
        traces: traces.len() as u32,
        unusable: (traces.len() - n) as u32,
        in_window: in_window as u32,
        near_duplicates: (in_window - kept_pos.len()) as u32,
        cases: kept_pos.len() as u32,
        groups: next,
        older,
        held_back,
        free_for_training: older - held_back,
    };
    Ok(Cut {
        summary: CutSummary {
            weeks,
            cutoff_at: iso(cutoff),
            newest_at: iso(newest),
            max_weeks,
            enough: kept_pos.len() >= MIN_CASES,
            min_cases: MIN_CASES as u32,
            counts,
        },
        cases,
    })
}

// ---------------------------------------------------------------------------------------------
// The files

/// What the card says about the process, copied into the manifest.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CardSnapshot {
    pub task: String,
    pub output_kind: String,
    pub error_cost: Option<String>,
    pub labelers: String,
    pub data_rights: String,
    pub confirmed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: String,
    pub kind: String,
    pub format: String,
    pub format_note: String,
    pub test_set_id: String,
    pub process_key: String,
    pub process_label: String,
    pub version: u32,
    /// ISO-8601 UTC.
    pub created_at: String,
    pub cutoff_at: String,
    pub newest_at: String,
    pub window_weeks: u32,
    pub min_cases: u32,
    pub grouping: String,
    pub near_duplicate: String,
    pub card: CardSnapshot,
    pub counts: Counts,
    /// A unique string to search a model's training data or outputs for, to tell whether this
    /// set leaked into it.
    pub canary: String,
    pub files: Vec<FileEntry>,
    /// sha256 of `cases.jsonl`.
    pub cases_sha256: String,
    pub contents: String,
    /// Where the score kit reads each field of an answer (none in sets frozen before 1.0).
    #[serde(default)]
    pub output_fields: Vec<OutputField>,
    /// The labels every case carries a value for; empty, the set is not cut.
    #[serde(default)]
    pub slices: Vec<String>,
}

/// What a set is stored and written as.
pub struct Built {
    pub manifest: Manifest,
    pub manifest_text: String,
    /// (trace id, line without the newline) in file order.
    pub cases: Vec<(String, String)>,
}

pub struct SetMeta<'a> {
    pub test_set_id: &'a str,
    pub process_key: &'a str,
    pub process_label: &'a str,
    pub version: u32,
    pub created_at: &'a str,
    pub card: CardSnapshot,
    /// The card's output fields, read into the manifest's output fields.
    pub card_fields: Vec<CardOutputField>,
    /// The card says the users are the people the data is about.
    pub by_user: bool,
}

/// Whether an id looks generated by the source (a UUID, a long hex string or a long number)
/// rather than set by a customer, who may have put a person's or a customer's identifier in it.
fn generated_id(id: &str) -> bool {
    let hex: String = id.chars().filter(|c| *c != '-').collect();
    let is_uuid = id.len() == 36
        && id.chars().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    is_uuid
        || (hex.len() >= 16 && hex.len() <= 64 && hex.chars().all(|c| c.is_ascii_hexdigit()))
        || (id.len() >= 10 && id.len() <= 40 && id.chars().all(|c| c.is_ascii_digit()))
}

/// The source's own ids, when both are ones the source generated; otherwise null.
fn source_of(t: &CaseTrace) -> Value {
    if generated_id(&t.external_trace_id) && generated_id(&t.external_span_id) {
        json!({"kind": t.source_kind, "trace_id": t.external_trace_id,
            "span_id": t.external_span_id})
    } else {
        Value::Null
    }
}

/// The stored messages of an input, each with its stored object (for its tool links).
fn stored_messages(input: &Value) -> Vec<(String, Value, Value)> {
    let (messages, _) = messages_of(input);
    let raw: Vec<Value> = match input {
        Value::Object(o) => o
            .get("messages")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        Value::Array(a) => a.clone(),
        _ => Vec::new(),
    };
    messages
        .into_iter()
        .enumerate()
        .map(|(i, (role, content))| (role, content, raw.get(i).cloned().unwrap_or(Value::Null)))
        .collect()
}

/// One case's reference answer, as the set writes it.
pub fn reference_answer(t: &CaseTrace, output_kind: &str) -> Value {
    answers::answer(parse(t.output_json.as_deref()), output_kind)
}

/// One case as a JSON line.
pub fn case_line(t: &CaseTrace, process_key: &str, group: u32, output_kind: &str) -> String {
    let input = parse(t.input_json.as_deref());
    let (_, tools_in_input) = messages_of(&input);
    let tools = match parse(t.tools_json.as_deref()) {
        Value::Null => tools_in_input,
        v => Some(v),
    };
    let messages: Vec<Value> = stored_messages(&input)
        .into_iter()
        .flat_map(|(role, content, stored)| answers::case_messages(&role, content, &stored))
        .collect();
    let line = json!({
        "id": t.id,
        "process": process_key,
        "group": format!("g{group:04}"),
        "started_at": t.started_at,
        "input": {"messages": messages, "tools": tools},
        "reference": {
            "output": reference_answer(t, output_kind),
            "origin": "provider_output",
            "provider": t.provider,
            "model": t.model,
            "prompt_version": t.prompt_version,
            "tokens_in": t.tokens_in,
            "tokens_out": t.tokens_out,
            "latency_ms": t.latency_ms,
        },
        "slices": {},
        "source": source_of(t),
    });
    line.to_string()
}

/// The bytes of `cases.jsonl`.
pub fn cases_file<S: AsRef<str>>(lines: &[S]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in lines {
        out.extend_from_slice(l.as_ref().as_bytes());
        out.push(b'\n');
    }
    out
}

/// Renders a cut into its case lines and manifest. Fails below [`MIN_CASES`].
pub fn build(traces: &[CaseTrace], cut: &Cut, meta: SetMeta<'_>) -> Result<Built, TestSetError> {
    if cut.cases.is_empty() {
        return Err(TestSetError::NoCases);
    }
    if !cut.summary.enough {
        return Err(TestSetError::TooSmall);
    }
    let output_kind = meta.card.output_kind.as_str();
    let refs: Vec<Value> = cut
        .cases
        .iter()
        .map(|(i, _)| reference_answer(&traces[*i], output_kind))
        .collect();
    let ref_views: Vec<&Value> = refs.iter().collect();
    let output_fields = answers::output_fields(output_kind, &meta.card_fields, &ref_views);
    if output_fields.is_empty() {
        return Err(TestSetError::NoOutputFields);
    }
    let cases: Vec<(String, String)> = cut
        .cases
        .iter()
        .map(|(i, g)| {
            (
                traces[*i].id.clone(),
                case_line(&traces[*i], meta.process_key, *g, output_kind),
            )
        })
        .collect();
    let lines: Vec<&str> = cases.iter().map(|(_, l)| l.as_str()).collect();
    let bytes = cases_file(&lines);
    let sha = crate::sha_hex(&bytes);
    let canary = format!(
        "CLEDION-CANARY-{}",
        &crate::sha_hex(format!("{}:{}", meta.test_set_id, meta.version).as_bytes())[..24]
    );
    let s = &cut.summary;
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION.into(),
        kind: MANIFEST_KIND.into(),
        format: FORMAT.into(),
        format_note: "Trace test set 1.0, written by the Cledion app.".into(),
        test_set_id: meta.test_set_id.into(),
        process_key: meta.process_key.into(),
        process_label: meta.process_label.into(),
        version: meta.version,
        created_at: meta.created_at.into(),
        cutoff_at: s.cutoff_at.clone(),
        newest_at: s.newest_at.clone(),
        window_weeks: s.weeks,
        min_cases: s.min_cases,
        grouping: if meta.by_user {
            "session, user (the card says the users are the people the data is about), source \
             trace, near-duplicate document"
        } else {
            "session, source trace, near-duplicate document"
        }
        .into(),
        near_duplicate: format!(
            "character 5-gram Jaccard >= {NEAR_DUPLICATE}, on the input's part after its last \
             answer, without the process's instructions"
        ),
        card: meta.card,
        counts: s.counts.clone(),
        canary,
        files: vec![FileEntry {
            name: CASES_FILE.into(),
            sha256: sha.clone(),
            lines: lines.len() as u32,
            bytes: bytes.len() as u64,
        }],
        cases_sha256: sha,
        contents: "Redacted trace text only. References are the outputs of the process's current \
                   model; groups are labels within this set, not ids of people."
            .into(),
        output_fields,
        slices: Vec::new(),
    };
    let mut manifest_text = serde_json::to_string_pretty(&manifest).unwrap_or_default();
    manifest_text.push('\n');
    Ok(Built {
        manifest,
        manifest_text,
        cases,
    })
}

/// The files of a stored set, checked against its hash: `cases.jsonl`, then `manifest.json`.
pub fn files_for(
    lines: &[String],
    cases_sha256: &str,
    manifest_text: &str,
) -> Result<Vec<(String, Vec<u8>)>, TestSetError> {
    let bytes = cases_file(lines);
    if crate::sha_hex(&bytes) != cases_sha256 {
        return Err(TestSetError::Changed);
    }
    Ok(vec![
        (CASES_FILE.to_string(), bytes),
        (MANIFEST_FILE.to_string(), manifest_text.as_bytes().to_vec()),
    ])
}

/// `<process>-test-set-v<N>`.
pub fn folder_name(process_label: &str, version: u32) -> String {
    crate::export::folder_name(&format!("{process_label} test set"), version)
}

/// A case's prompt for a local preview: the process's instructions, the rest of the messages
/// as text, and the reference as text.
pub fn preview_parts(line: &str) -> Option<(String, String, String)> {
    let v: Value = serde_json::from_str(line).ok()?;
    let messages = v["input"]["messages"].as_array()?;
    let mut system = Vec::new();
    let mut user = Vec::new();
    for m in messages {
        let role = m["role"].as_str().unwrap_or("user");
        let content = as_text(&m["content"]);
        if origin_of(role) == "code" {
            system.push(content);
        } else if messages.len() > 1 && role != "user" {
            user.push(format!("[{role}] {content}"));
        } else {
            user.push(content);
        }
    }
    let reference = match &v["reference"]["output"] {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    Some((system.join("\n\n"), user.join("\n\n"), reference))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trace(id: &str, at: &str, group: &str, text: &str) -> CaseTrace {
        CaseTrace {
            id: id.into(),
            external_trace_id: format!("tr-{id}"),
            started_at: at.into(),
            split_group: Some(group.into()),
            provider: Some("anthropic".into()),
            model: Some("claude-sonnet-5-5".into()),
            prompt_version: Some("3".into()),
            status: "ok".into(),
            input_json: Some(
                json!({"messages": [
                    {"role": "system", "content": "Extract the invoice as JSON."},
                    {"role": "user", "content": text}
                ]})
                .to_string(),
            ),
            tools_json: None,
            output_json: Some(json!({"vendor": "Corvasse AG"}).to_string()),
            external_span_id: format!("sp-{id}"),
            source_kind: "langfuse".into(),
            user_group: Some(format!("user-{group}")),
            session_group: Some(group.into()),
            tokens_in: Some(900),
            tokens_out: Some(80),
            latency_ms: Some(1200),
        }
    }

    /// `n` distinct cases per day for `days` days ending 30 Nov 2026, one group per day.
    fn many(days: u32, n: u32) -> Vec<CaseTrace> {
        let mut out = Vec::new();
        for d in 0..days {
            for k in 0..n {
                let day = 30 - (d % 30);
                let month = if d < 30 { 11 } else { 10 };
                out.push(trace(
                    &format!("{d:03}{k:03}"),
                    &format!("2026-{month:02}-{day:02}T{:02}:00:00Z", k % 24),
                    &format!("u{d}"),
                    &format!(
                        "Rechnung {d}-{k} von Lieferant {} über {} EUR, fällig am {}.{}.",
                        k * 7 + d,
                        k * 131 + d * 17,
                        d % 28 + 1,
                        k % 12 + 1
                    ),
                ));
            }
        }
        out
    }

    #[test]
    fn near_duplicates_are_found_and_distinct_invoices_are_not() {
        let base = "rechnung 2026-118 von corvasse ag. leistungszeitraum oktober 2026. \
                    wartung der kälteanlage halle 3, anfahrt, material laut anlage."
            .to_string();
        let tweak = base.replace("halle 3", "halle 4");
        let other = "rechnung 2026-977 von qadrixhausen kg, betrag 812,00 eur".to_string();
        let other2 = "rechnung 2026-431 von qadrixhausen kg, betrag 4.120,00 eur".to_string();
        let pairs = near_duplicate_pairs(&[base, tweak, other, other2]);
        assert_eq!(pairs, vec![(0, 1)]);
    }

    #[test]
    fn cut_takes_the_fewest_weeks_that_hold_enough_cases() {
        let traces = many(30, 25); // 25 a day for 30 days
        let c = cut(&traces, None, false).unwrap();
        assert_eq!(c.summary.weeks, 2, "one week holds 175, two hold 350");
        assert!(c.summary.enough);
        assert_eq!(c.summary.cutoff_at, "2026-11-17T00:00:00Z");
        assert_eq!(c.summary.counts.cases, 14 * 25);
        assert_eq!(c.summary.counts.groups, 14, "one group a day");
        assert_eq!(c.summary.counts.older, 16 * 25);
        assert_eq!(
            c.summary.counts.held_back, 0,
            "no group straddles the cutoff"
        );
        assert_eq!(c.summary.counts.free_for_training, 16 * 25);
        let one = cut(&traces, Some(1), false).unwrap();
        assert_eq!(one.summary.counts.cases, 7 * 25);
        assert!(!one.summary.enough);
    }

    #[test]
    fn groups_straddling_the_cutoff_hold_back_their_older_cases() {
        let mut traces = many(30, 25);
        // The same person on 1 Nov and on 30 Nov.
        traces[29 * 25].session_group = Some("u0".into());
        let c = cut(&traces, Some(2), false).unwrap();
        assert_eq!(c.summary.counts.held_back, 1);
        assert_eq!(c.summary.counts.free_for_training, 16 * 25 - 1);
    }

    #[test]
    fn near_duplicates_in_the_window_keep_the_earliest_and_errors_are_unusable() {
        let mut traces = many(14, 25);
        let copy = {
            let mut t = traces[0].clone();
            t.id = "zzcopy".into();
            t.external_trace_id = "tr-copy".into();
            t.session_group = Some("someone-else".into());
            t.started_at = "2026-11-30T23:00:00Z".into();
            t
        };
        traces.push(copy);
        traces[1].status = "error".into();
        traces[2].output_json = None;
        let c = cut(&traces, Some(2), false).unwrap();
        assert_eq!(c.summary.counts.unusable, 2);
        assert_eq!(c.summary.counts.near_duplicates, 1);
        assert_eq!(c.summary.counts.cases, 14 * 25 - 2);
        assert!(!c.cases.iter().any(|(i, _)| traces[*i].id == "zzcopy"));
    }

    fn card() -> CardSnapshot {
        CardSnapshot {
            task: "Extract the invoice".into(),
            output_kind: "json".into(),
            error_cost: Some("high".into()),
            labelers: "accounts payable".into(),
            data_rights: "allowed".into(),
            confirmed_at: Some("2026-11-30T10:00:00Z".into()),
        }
    }

    #[test]
    fn build_tags_origins_and_hashes_the_same_every_time() {
        let traces = many(30, 25);
        let c = cut(&traces, None, false).unwrap();
        let meta = || SetMeta {
            test_set_id: "ts1",
            process_key: "prompt:invoice-extract",
            process_label: "invoice-extract",
            version: 1,
            created_at: "2026-11-30T12:00:00Z",
            card: card(),
            card_fields: vec![CardOutputField {
                name: "vendor".into(),
                kind: "text".into(),
                ..Default::default()
            }],
            by_user: false,
        };
        let a = build(&traces, &c, meta()).unwrap();
        let b = build(&traces, &c, meta()).unwrap();
        assert_eq!(a.manifest_text, b.manifest_text);
        assert_eq!(a.manifest.files[0].lines, 350);
        let line: Value = serde_json::from_str(&a.cases[0].1).unwrap();
        assert_eq!(line["input"]["messages"][0]["origin"], "code");
        assert_eq!(line["input"]["messages"][1]["origin"], "customer_input");
        assert_eq!(line["reference"]["origin"], "provider_output");
        assert_eq!(line["reference"]["model"], "claude-sonnet-5-5");
        assert!(line["group"].as_str().unwrap().starts_with('g'));
        assert!(line.get("split_group").is_none());
        let lines: Vec<String> = a.cases.iter().map(|(_, l)| l.clone()).collect();
        let files = files_for(&lines, &a.manifest.cases_sha256, &a.manifest_text).unwrap();
        assert_eq!(crate::sha_hex(&files[0].1), a.manifest.cases_sha256);
        let mut changed = lines.clone();
        changed[0].push(' ');
        assert_eq!(
            files_for(&changed, &a.manifest.cases_sha256, &a.manifest_text),
            Err(TestSetError::Changed)
        );
        let small = cut(&traces, Some(1), false).unwrap();
        assert_eq!(
            build(&traces, &small, meta()).err(),
            Some(TestSetError::TooSmall)
        );
    }

    #[test]
    fn preview_parts_split_instructions_from_the_case() {
        let line = case_line(
            &trace("a", "2026-11-30T10:00:00Z", "u", "Rechnung 7"),
            "p",
            1,
            "json",
        );
        let (system, user, reference) = preview_parts(&line).unwrap();
        assert_eq!(system, "Extract the invoice as JSON.");
        assert_eq!(user, "Rechnung 7");
        assert_eq!(reference, r#"{"vendor":"Corvasse AG"}"#);
    }

    #[test]
    fn users_group_only_when_the_card_says_so() {
        // Every case of one day is one session; one user spans every day.
        let mut traces = many(30, 25);
        for t in &mut traces {
            t.user_group = Some("same-user".into());
        }
        let by_session = cut(&traces, Some(2), false).unwrap();
        assert_eq!(by_session.summary.counts.groups, 14);
        assert_eq!(by_session.summary.counts.held_back, 0);
        let by_user = cut(&traces, Some(2), true).unwrap();
        assert_eq!(by_user.summary.counts.groups, 1);
        assert_eq!(by_user.summary.counts.held_back, 16 * 25);
    }

    #[test]
    fn an_agents_later_call_is_not_a_near_duplicate_of_its_earlier_one() {
        let history = "Order 4711: please change the delivery address to Example Street 1, \
                       10000 Example City, and move the date to Friday. The customer called twice.";
        let first = json!({"messages": [{"role": "system", "content": "Change orders."},
            {"role": "user", "content": history}]});
        let later = json!({"messages": [{"role": "system", "content": "Change orders."},
            {"role": "user", "content": history},
            {"role": "assistant", "content": "Looking up order 4711."},
            {"role": "tool", "content": "{\"order\":4711,\"status\":\"open\"}"}]});
        let mut a = trace("a", "2026-11-30T10:00:00Z", "s1", "x");
        a.input_json = Some(first.to_string());
        let mut b = trace("b", "2026-11-30T10:00:05Z", "s1", "x");
        b.input_json = Some(later.to_string());
        let texts = [case_text(&a), case_text(&b)];
        assert!(near_duplicate_pairs(&texts).is_empty());
        assert!(texts[1].contains("4711") && !texts[1].contains("example street"));
    }

    #[test]
    fn a_line_is_a_1_0_case() {
        let mut t = trace("a", "2026-11-30T10:00:00Z", "u", "Rechnung 7");
        t.output_json = Some(json!("{\"vendor\":\"Corvasse AG\"}").to_string());
        let line: Value = serde_json::from_str(&case_line(&t, "p", 1, "json")).unwrap();
        assert_eq!(
            line["reference"]["output"]["vendor"], "Corvasse AG",
            "JSON text parsed"
        );
        assert_eq!(line["reference"]["tokens_in"], 900);
        assert_eq!(line["slices"], json!({}));
        assert_eq!(
            line["source"],
            Value::Null,
            "customer-set ids are not written"
        );
        assert_eq!(line["input"]["messages"][1]["tool_calls"], Value::Null);
        t.external_trace_id = "6f1c2a9e-0b7d-4c3e-9a51-2d8e7f4b1c03".into();
        t.external_span_id = "9a51c2d8e7f4b1c0".into();
        let line: Value = serde_json::from_str(&case_line(&t, "p", 1, "json")).unwrap();
        assert_eq!(line["source"]["kind"], "langfuse");
        assert_eq!(line["source"]["span_id"], "9a51c2d8e7f4b1c0");
    }

    #[test]
    fn nothing_usable_is_an_error() {
        let mut t = trace("a", "2026-11-30T10:00:00Z", "u", "x");
        t.status = "error".into();
        assert_eq!(cut(&[t], None, false).err(), Some(TestSetError::NoCases));
    }
}
