//! What a file source's traces carry: per field, how many calls have it and what fills it.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use cledion_redact::PrivacyLevel;
use cledion_traces::files::SkippedFile;
use cledion_traces::{
    files, read_files, ExportRows, FileSource, Pseudonymiser, SourceKind, TraceRow,
};
use serde::Serialize;

use crate::config::{Content, CONTENT_NONE_SETTING};

/// A field the audit reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    Input,
    Output,
    Tokens,
    Cost,
    Latency,
    TraceIds,
    Sessions,
    Users,
}

/// The fields in the order they are reported.
pub const FIELDS: [Field; 8] = [
    Field::Input,
    Field::Output,
    Field::Tokens,
    Field::Cost,
    Field::Latency,
    Field::TraceIds,
    Field::Sessions,
    Field::Users,
];

impl Field {
    pub fn as_str(self) -> &'static str {
        match self {
            Field::Input => "input",
            Field::Output => "output",
            Field::Tokens => "tokens",
            Field::Cost => "cost",
            Field::Latency => "latency",
            Field::TraceIds => "trace_ids",
            Field::Sessions => "sessions",
            Field::Users => "users",
        }
    }

    fn of(self, row: &TraceRow) -> bool {
        match self {
            Field::Input => row.input_json.is_some(),
            Field::Output => row.output_json.is_some(),
            Field::Tokens => row.tokens_in.is_some() && row.tokens_out.is_some(),
            Field::Cost => row.cost_usd.is_some() || cledion_engine::estimable(row),
            Field::Latency => row.latency_ms.is_some(),
            Field::TraceIds => !row.external_trace_id.is_empty(),
            Field::Sessions => row.session_group.is_some(),
            Field::Users => row.user_group.is_some(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FieldCount {
    pub field: Field,
    pub present: usize,
    pub missing: usize,
    /// What turns it on at the source, when calls lack it.
    pub fix: Option<String>,
    /// Why the audit does not store it, in place of a fix.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_stored: Option<&'static str>,
}

/// Calls that two tracers seem to have recorded each, so each is counted twice.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RecordedTwice {
    /// The calls in such pairs, both records of each counted.
    pub calls: usize,
    /// The instrumentation scopes that recorded them.
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FileProbe {
    pub files: usize,
    pub skipped_files: usize,
    pub bad_lines: usize,
    pub calls: usize,
    pub fields: Vec<FieldCount>,
    /// Present when two instrumentations seem to record the same calls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_twice: Option<RecordedTwice>,
    /// Each file that could not be read, with why (a file past the size cap says its size, and
    /// refuses `read`).
    pub skipped: Vec<SkippedFile>,
}

/// A file source's first probe line: its calls and files, and each file it could not read, with
/// why, as `read` names them.
pub fn probe_line(index: usize, kind: &str, p: &FileProbe) -> String {
    let mut line = format!(
        "source {index} ({kind}): {} calls in {} files",
        p.calls, p.files
    );
    if !p.skipped.is_empty() {
        let named: Vec<String> = p
            .skipped
            .iter()
            .map(|s| format!("{}: {}", s.path.display(), s.reason))
            .collect();
        line.push_str(&format!(
            "; {} skipped ({})",
            p.skipped.len(),
            named.join("; ")
        ));
    }
    line
}

/// Calls two tracers recorded: two calls of one process from two instrumentation scopes, with the
/// same model and the same token counts, one within the other's time. That is one call seen by
/// two instrumentations, as when the anthropic SDK's own span sits inside the official
/// instrumentation's `chat` span, or litellm's span beside the openai instrumentation's.
fn recorded_twice(rows: &[TraceRow], scopes: &[String]) -> Option<RecordedTwice> {
    recorded_twice_counted(rows, scopes, &AtomicU64::new(0))
}

/// Of the values kept by scope, the highest and the highest of another scope: so the highest of
/// every scope but one is found in one step.
#[derive(Default)]
struct Highest<'a> {
    first: Option<(&'a str, i128)>,
    second: Option<(&'a str, i128)>,
}

impl<'a> Highest<'a> {
    /// Keeps `value` for `scope` when it is higher than what that scope had.
    fn keep(&mut self, scope: &'a str, value: i128) {
        match self.first {
            None => self.first = Some((scope, value)),
            Some((s, v)) if s == scope => self.first = Some((s, v.max(value))),
            Some((_, v)) if value > v => {
                self.second = self.first;
                self.first = Some((scope, value));
            }
            Some(_) => match self.second {
                Some((_, v)) if value <= v => {}
                _ => self.second = Some((scope, value)),
            },
        }
    }

    /// The highest value kept for a scope other than `scope`.
    fn of_another(&self, scope: &str) -> Option<i128> {
        match self.first {
            Some((s, v)) if s != scope => Some(v),
            _ => self.second.map(|(_, v)| v),
        }
    }
}

/// [`recorded_twice`], adding to `steps` one for each look at a call. A group of calls from
/// fewer than two named scopes holds no pair to count, and is passed over after one look at each
/// call. In the others, sorted by start, a call overlaps a call of another scope when a call of
/// another scope before it ends at or after its start, or one after it starts at or before its
/// end: two looks at each call, one forward and one backward, each against the highest end (or
/// the lowest start) of every other scope at once. So the check takes at most three looks a call
/// and the sort, whatever the scopes, and finds the calls comparing every overlapping pair finds.
fn recorded_twice_counted(
    rows: &[TraceRow],
    scopes: &[String],
    steps: &AtomicU64,
) -> Option<RecordedTwice> {
    use std::collections::{BTreeSet, HashMap};
    use time::format_description::well_known::Rfc3339;
    let span = |r: &TraceRow| -> Option<(i128, i128)> {
        let start = time::OffsetDateTime::parse(&r.started_at, &Rfc3339)
            .ok()?
            .unix_timestamp_nanos();
        Some((
            start,
            start + i128::from(r.latency_ms.unwrap_or(0)) * 1_000_000,
        ))
    };
    // A call by process, model and token counts; each with its row and its time.
    type Same<'a> = (&'a str, &'a str, i64, i64);
    type Timed = (usize, i128, i128);
    let mut groups: HashMap<Same, Vec<Timed>> = HashMap::new();
    for (i, r) in rows.iter().enumerate() {
        let (Some(input), Some(output), Some((start, end))) = (r.tokens_in, r.tokens_out, span(r))
        else {
            continue;
        };
        let key = (
            r.process_key.as_deref().unwrap_or(""),
            r.model.as_deref().unwrap_or(""),
            input,
            output,
        );
        groups.entry(key).or_default().push((i, start, end));
    }
    let scope = |i: usize| scopes.get(i).map_or("", String::as_str);
    let look = || {
        steps.fetch_add(1, Ordering::Relaxed);
    };
    let mut twice = BTreeSet::new();
    for calls in groups.values_mut().filter(|c| c.len() > 1) {
        // A pair counts only from two named scopes: a group from fewer holds none.
        let mut scoped = calls.iter().filter_map(|c| {
            look();
            Some(scope(c.0)).filter(|s| !s.is_empty())
        });
        let Some(one) = scoped.next() else {
            continue;
        };
        if scoped.all(|s| s == one) {
            continue;
        }
        calls.sort_by_key(|c| c.1);
        // Forward: a call before this one, of another scope, ends at or after its start.
        let mut ends = Highest::default();
        for &(i, start, end) in calls.iter() {
            look();
            let s = scope(i);
            if s.is_empty() {
                continue;
            }
            if ends.of_another(s).is_some_and(|e| e >= start) {
                twice.insert(i);
            }
            ends.keep(s, end);
        }
        // Backward: a call after this one, of another scope, starts at or before its end. The
        // lowest start is kept as the highest of the starts negated.
        let mut starts = Highest::default();
        for &(i, start, end) in calls.iter().rev() {
            look();
            let s = scope(i);
            if s.is_empty() {
                continue;
            }
            if starts.of_another(s).is_some_and(|negated| -negated <= end) {
                twice.insert(i);
            }
            starts.keep(s, -start);
        }
    }
    let named: BTreeSet<String> = twice.iter().map(|&i| scope(i).to_owned()).collect();
    (!twice.is_empty()).then(|| RecordedTwice {
        calls: twice.len(),
        scopes: named.into_iter().collect(),
    })
}

/// The cost's switch: what is missing from the calls without a cost. A call with its model and
/// both token counts is priced from the price list, so when it has none its model is not there.
fn cost_fix(kind: SourceKind, rows: &[TraceRow]) -> String {
    use std::collections::BTreeSet;
    let mut unlisted = BTreeSet::new();
    let mut unrecorded = 0usize;
    for r in rows.iter().filter(|r| !Field::Cost.of(r)) {
        match (&r.model, r.tokens_in, r.tokens_out) {
            (Some(model), Some(_), Some(_)) => {
                unlisted.insert(model.as_str());
            }
            _ => unrecorded += 1,
        }
    }
    let mut said = Vec::new();
    if !unlisted.is_empty() {
        let models: Vec<&str> = unlisted.into_iter().take(10).collect();
        said.push(format!(
            "the price list (kit/config/models/prices.json) does not hold {}, so calls that \
             record it with their token counts stay unpriced: record each call's cost at the \
             source to count them (a local model is left out of the list on purpose)",
            models.join(", ")
        ));
    }
    if unrecorded > 0 || said.is_empty() {
        said.push(fix(kind, Field::Cost).to_owned());
    }
    said.join("; for the others: ")
}

/// The switch at a file source that fills `field`.
pub fn fix(kind: SourceKind, field: Field) -> &'static str {
    use Field::*;
    use SourceKind::{Bedrock, Otel, Vertex};
    match (kind, field) {
        (Otel, Input | Output) => {
            "turn on message content capture as capture/guides/ in the kit's repository says: \
             OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=span_only for Python's GenAI \
             instrumentation, =true for Node's (with its logs exported), or \
             ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE=content for the anthropic SDK's own \
             tracing"
        }
        (Otel, Tokens) => {
            "use an instrumentation that records gen_ai.usage.input_tokens and output_tokens"
        }
        (Otel, Sessions) => {
            "set gen_ai.conversation.id on each span (it is stored only as a keyed hash)"
        }
        (Otel, Users) => "set user.id on each span (it is stored only as a keyed hash)",
        (Bedrock, Input | Output) => {
            "turn on text data delivery (textDataDeliveryEnabled) in Bedrock's model invocation \
             logging, as capture/guides/clouds.md in the kit's repository says"
        }
        (Bedrock, Tokens) => {
            "nothing to switch on: Bedrock's log records the token counts of each call that \
             returns, and a failed call has none"
        }
        (Bedrock, Latency) => {
            "only the Converse API logs a call's latency (metrics.latencyMs); InvokeModel's logs \
             carry none"
        }
        (Bedrock, Sessions | Users) => {
            "pass requestMetadata with session_id and user_id on each call; stored only as keyed \
             hashes"
        }
        (Vertex, Input | Output | Tokens) => {
            "turn on request-response logging for each model, as capture/guides/clouds.md in the \
             kit's repository says, and export the table's full_request and full_response"
        }
        (Vertex, Latency) => {
            "export each row with its metadata column: metadata.request_latency is the call's \
             latency"
        }
        (Vertex, Sessions | Users) => {
            "set labels session_id and user_id on each request (for Claude, metadata.user_id \
             also names the user); stored only as keyed hashes"
        }
        (_, Cost) => {
            "record the model and its token counts: a call without a cost is priced from \
             config/models/prices.json when both are known"
        }
        (_, Latency) => "export each call's start and end time",
        (_, TraceIds) => "export the trace id with each call",
        (_, Input | Output | Tokens | Sessions | Users) => "the source's export does not carry it",
    }
}

/// Whether a span's instrumentation scope is one of OpenLLMetry's (Traceloop's packages, named
/// like the official ones without `genai`): litellm's, its openai one (`.v0`, `.v1`), its
/// anthropic one, and its ollama, cohere and mistralai ones. They record content by default and
/// read `TRACELOOP_TRACE_CONTENT`, never the GenAI content switch.
fn openllmetry(scope: &str) -> bool {
    matches!(
        scope,
        "opentelemetry.instrumentation.litellm"
            | "opentelemetry.instrumentation.openai"
            | "opentelemetry.instrumentation.anthropic"
            | "opentelemetry.instrumentation.ollama"
            | "opentelemetry.instrumentation.cohere"
            | "opentelemetry.instrumentation.mistralai"
    ) || scope.starts_with("opentelemetry.instrumentation.openai.")
}

/// The content switch when every call lacking content came from OpenLLMetry.
const OPENLLMETRY_CONTENT: &str = "turn on OpenLLMetry's content recording as \
     capture/guides/litellm.md in the kit's repository says: TRACELOOP_TRACE_CONTENT=true, its \
     default (OpenLLMetry reads no other content switch)";

/// The content switch when the calls lacking content came from OpenLLMetry and from others.
const OTEL_AND_OPENLLMETRY_CONTENT: &str = "turn on message content capture as capture/guides/ \
     in the kit's repository says: OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=span_only for \
     Python's GenAI instrumentation, =true for Node's (with its logs exported), \
     ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE=content for the anthropic SDK's own tracing, \
     and TRACELOOP_TRACE_CONTENT=true for OpenLLMetry's (capture/guides/litellm.md)";

/// Reads a file source's files in place, stores nothing, and counts each field over the calls.
/// The calls are those `read` stores, read by the same reader: an OpenTelemetry folder's spans
/// joined to the `gen_ai.*` log records of all its files, where Node's instrumentation writes the
/// prompts and replies. Files that need more memory than `available` (in bytes, when known) are
/// not read: refused `NOT_ENOUGH_MEMORY`, as `read` refuses them.
pub fn files_probe(
    kind: SourceKind,
    path: &Path,
    content: Content,
    available: Option<u64>,
) -> Result<FileProbe, cledion_traces::TraceError> {
    use rand::RngCore as _;
    // The memory pre-check, on every file the reader below reads, as `read` makes it.
    let list = files::list_counted(path, &mut files::Read::default())?;
    files::memory_check(
        files::memory_needed(list.iter().map(|p| p.as_path())),
        available,
    )?;
    let mut key = [0u8; 32];
    rand::rng().fill_bytes(&mut key);
    let pseudo = Pseudonymiser::new(key);
    let read = match FileSource::of_kind(kind, path) {
        Some(source) => read_files(&source, &pseudo, PrivacyLevel::Strict)?,
        None => ExportRows::default(),
    };
    let mut present = [0usize; FIELDS.len()];
    let calls = read.rows.len();
    for row in &read.rows {
        for (i, field) in FIELDS.iter().enumerate() {
            if field.of(row) {
                present[i] += 1;
            }
        }
    }
    // The instrumentations that wrote the calls lacking each field: OpenLLMetry's read a content
    // switch of their own.
    let scope = |i: usize| read.scopes.get(i).map_or("", String::as_str);
    let lacking_from = |field: Field| -> (bool, bool) {
        let mut from = (false, false);
        for (i, _) in read.rows.iter().enumerate().filter(|(_, r)| !field.of(r)) {
            if openllmetry(scope(i)) {
                from.0 = true;
            } else {
                from.1 = true;
            }
        }
        from
    };
    // A file past the cap was not read: with no call read, the fields are unknown, not missing,
    // and the probe line names the file and its size instead of a switch to turn on.
    let unknown = calls == 0 && read.skipped.iter().any(SkippedFile::too_large);
    let fields = FIELDS
        .iter()
        .zip(present)
        .map(|(field, present)| {
            let missing = calls - present;
            let not_stored = (content == Content::None
                && matches!(field, Field::Input | Field::Output))
            .then_some(CONTENT_NONE_SETTING);
            let wanted = not_stored.is_none() && !unknown && (missing > 0 || calls == 0);
            let switch = || match (kind, *field) {
                (SourceKind::Otel, Field::Input | Field::Output) => match lacking_from(*field) {
                    (true, false) => OPENLLMETRY_CONTENT.to_owned(),
                    (true, true) => OTEL_AND_OPENLLMETRY_CONTENT.to_owned(),
                    _ => fix(kind, *field).to_owned(),
                },
                (_, Field::Cost) => cost_fix(kind, &read.rows),
                _ => fix(kind, *field).to_owned(),
            };
            FieldCount {
                field: *field,
                present,
                missing,
                fix: wanted.then(switch),
                not_stored,
            }
        })
        .collect();
    Ok(FileProbe {
        files: read.files,
        skipped_files: read.skipped_files,
        bad_lines: read.bad_lines,
        calls,
        fields,
        recorded_twice: recorded_twice(&read.rows, &read.scopes),
        skipped: read.skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> TraceRow {
        TraceRow {
            external_trace_id: "t".into(),
            external_span_id: "s".into(),
            process_key: None,
            prompt_name: None,
            prompt_version: None,
            span_name: None,
            provider: None,
            model: Some("claude-sonnet-5-5".into()),
            system_text: None,
            input_json: Some("{}".into()),
            tools_json: None,
            output_json: None,
            tokens_in: Some(10),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: Some(2),
            cost_usd: None,
            latency_ms: None,
            is_error: false,
            split_group: None,
            user_group: None,
            session_group: Some("g".into()),
            redaction_count: 0,
            started_at: "2026-11-20T09:00:00Z".into(),
        }
    }

    #[test]
    fn a_cost_the_price_table_gives_counts_as_present() {
        let r = row();
        assert!(Field::Cost.of(&r), "the model is in the price table");
        let unknown = TraceRow {
            model: Some("a-model-without-a-price".into()),
            ..row()
        };
        assert!(!Field::Cost.of(&unknown));
        assert!(Field::Input.of(&r) && !Field::Output.of(&r) && Field::Sessions.of(&r));
    }

    #[test]
    fn each_file_kind_names_its_own_switch_for_content() {
        let fixes: Vec<&str> = [SourceKind::Otel, SourceKind::Bedrock, SourceKind::Vertex]
            .into_iter()
            .map(|k| fix(k, Field::Input))
            .collect();
        // The values capture/guides/ gives: Python's instrumentation reads no `true`.
        assert!(fixes[0].contains("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=span_only"));
        assert!(fixes[0].contains("ANTHROPIC_OPEN_TELEMETRY_TRACES_CONTENT_MODE=content"));
        assert!(fixes[0].contains("capture/guides/"));
        assert!(!fixes[0].contains("CAPTURE_MESSAGE_CONTENT=true"));
        assert!(fixes[1].contains("Bedrock"));
        assert!(fixes[2].contains("request-response logging"));
    }

    /// Whether `text` names one of the kit's internal packages.
    fn internal(text: &str) -> bool {
        text.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| {
            w.len() >= 2 && w.starts_with('K') && w[1..].chars().all(|c| c.is_ascii_digit())
        })
    }

    #[test]
    fn every_switch_is_one_the_source_has_as_capture_guides_say() {
        for kind in [SourceKind::Otel, SourceKind::Bedrock, SourceKind::Vertex] {
            for field in FIELDS {
                let text = fix(kind, field);
                assert!(!internal(text), "{kind:?} {field:?}: {text}");
                assert!(!text.contains("not read yet"), "{kind:?} {field:?}: {text}");
            }
        }
        // Vertex's reader reads the log's latency; Bedrock logs one for Converse calls only.
        let vertex = fix(SourceKind::Vertex, Field::Latency);
        assert!(vertex.contains("metadata.request_latency"), "{vertex}");
        let bedrock = fix(SourceKind::Bedrock, Field::Latency);
        assert!(bedrock.contains("Converse"), "{bedrock}");
        // The ids each reader takes, by their names.
        let bedrock = fix(SourceKind::Bedrock, Field::Sessions);
        assert!(
            bedrock.contains("session_id") && bedrock.contains("user_id"),
            "{bedrock}"
        );
        let vertex = fix(SourceKind::Vertex, Field::Users);
        assert!(
            vertex.contains("session_id") && vertex.contains("user_id"),
            "{vertex}"
        );
    }

    /// The probe names a file it could not read and why, as `read` does: a file past the size
    /// one file may hold says its size.
    #[test]
    fn the_probe_names_a_file_it_could_not_read() {
        let dir = tempfile::tempdir().unwrap();
        // 600 MB, sparse: it takes no room on disk.
        let big = std::fs::File::create(dir.path().join("big.jsonl")).unwrap();
        big.set_len(600 * 1024 * 1024).unwrap();
        let p = files_probe(SourceKind::Otel, dir.path(), Content::Redacted, None).unwrap();
        assert_eq!(p.skipped.len(), 1);
        assert_eq!(p.skipped[0].path, dir.path().join("big.jsonl"));
        assert!(p.skipped[0].reason.contains("600 MB"), "{:?}", p.skipped);
        assert!(probe_line(1, "otel", &p).contains("big.jsonl"));
    }

    /// A folder whose only file is past the cap shows no call because none was read,
    /// not because the export lacks the fields: the probe says the file is too large, and gives
    /// no switch to turn on, content capture least of all.
    #[test]
    fn a_file_past_the_cap_is_named_and_no_switch_is_advised() {
        let dir = tempfile::tempdir().unwrap();
        let big = std::fs::File::create(dir.path().join("big.jsonl")).unwrap();
        big.set_len(600 * 1024 * 1024).unwrap();
        // With little memory free: a file past the cap is not read, so it needs none.
        let p = files_probe(SourceKind::Otel, dir.path(), Content::Redacted, Some(1)).unwrap();
        assert_eq!(p.calls, 0);
        assert!(
            probe_line(1, "otel", &p).contains("past the 512 MB one file may hold"),
            "{}",
            probe_line(1, "otel", &p)
        );
        let advised: Vec<&str> = p.fields.iter().filter_map(|f| f.fix.as_deref()).collect();
        assert!(advised.is_empty(), "{advised:?}");
    }

    /// The memory pre-check: probe reads a folder's files as read does, so a folder that needs
    /// more memory than is free is not probed: it says so, as read does.
    #[test]
    fn a_folder_needing_more_memory_than_is_free_is_not_probed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.jsonl"), "{\"resourceSpans\": []}\n").unwrap();
        let short = files_probe(SourceKind::Otel, dir.path(), Content::Redacted, Some(1));
        let e = short.unwrap_err();
        assert_eq!(e.code(), "NOT_ENOUGH_MEMORY");
        assert!(e.to_string().contains("in parts"), "{e}");
        let unknown = files_probe(SourceKind::Otel, dir.path(), Content::Redacted, None);
        assert!(unknown.is_ok(), "{unknown:?}");
    }

    /// The records of the check's large tests: as many as a large folder of one tracer holds.
    const CALLS: usize = 100_000;
    /// The most steps the check may take on them: three looks at each record (one to count its
    /// group's scopes, one forward and one backward), against about 5 billion pair checks when
    /// every overlapping pair is compared.
    const BOUND: u64 = 3 * CALLS as u64;

    /// `n` records of one call: one process, model and token counts, all at one time, so each
    /// overlaps every other; record `i` comes from the scope `scope(i)`.
    fn one_call_recorded(
        n: usize,
        scope: impl Fn(usize) -> &'static str,
    ) -> (Vec<TraceRow>, Vec<String>) {
        let rows = (0..n)
            .map(|i| TraceRow {
                external_span_id: format!("s{i}"),
                process_key: Some("name:triage".into()),
                latency_ms: Some(400),
                ..row()
            })
            .collect();
        let scopes = (0..n).map(|i| scope(i).to_owned()).collect();
        (rows, scopes)
    }

    /// The check on `rows`, run on a thread of its own and failed at the first look that finds it
    /// past `bound` steps: a check that grows with the square of the records fails at once, not
    /// after billions of steps. What it found, and the steps it took.
    fn within_steps(
        rows: Vec<TraceRow>,
        scopes: Vec<String>,
        bound: u64,
    ) -> (Option<RecordedTwice>, u64) {
        use std::sync::{mpsc, Arc};
        let steps = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&steps);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(recorded_twice_counted(&rows, &scopes, &counted));
        });
        loop {
            let done = rx.recv_timeout(std::time::Duration::from_millis(10));
            let taken = steps.load(Ordering::Relaxed);
            assert!(taken <= bound, "{taken} steps, past the bound of {bound}");
            match done {
                Ok(found) => return (found, taken),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!("the check stopped unfinished"),
            }
        }
    }

    /// A large folder from one tracer: its records of one call overlap, but no pair of them comes
    /// from two scopes, so the check passes them over instead of comparing every pair.
    #[test]
    fn a_hundred_thousand_records_from_one_scope_are_checked_in_three_steps_each() {
        let (rows, scopes) =
            one_call_recorded(CALLS, |_| "opentelemetry.instrumentation.openai.v1");
        let (found, steps) = within_steps(rows, scopes, BOUND);
        assert_eq!(found, None);
        eprintln!("{CALLS} records from one scope: {steps} steps");
    }

    /// Two tracers recording every call: half the records from each scope, all overlapping. Each
    /// is counted twice, and the check still takes steps in proportion to the records.
    #[test]
    fn a_hundred_thousand_records_from_two_scopes_are_checked_in_three_steps_each() {
        let (litellm, openai) = (
            "opentelemetry.instrumentation.litellm",
            "opentelemetry.instrumentation.openai.v1",
        );
        let (rows, scopes) =
            one_call_recorded(CALLS, |i| if i % 2 == 0 { litellm } else { openai });
        let (found, steps) = within_steps(rows, scopes, BOUND);
        assert_eq!(
            found,
            Some(RecordedTwice {
                calls: CALLS,
                scopes: vec![litellm.to_owned(), openai.to_owned()],
            })
        );
        eprintln!("{CALLS} records from two scopes: {steps} steps");
    }

    /// The check as it was, comparing every overlapping pair of a group: the reference the check
    /// is held to.
    fn every_pair(rows: &[TraceRow], scopes: &[String]) -> Option<RecordedTwice> {
        use std::collections::{BTreeSet, HashMap};
        use time::format_description::well_known::Rfc3339;
        type Same<'a> = (&'a str, &'a str, i64, i64);
        type Timed = (usize, i128, i128);
        let mut groups: HashMap<Same, Vec<Timed>> = HashMap::new();
        for (i, r) in rows.iter().enumerate() {
            let (Some(input), Some(output)) = (r.tokens_in, r.tokens_out) else {
                continue;
            };
            let Ok(at) = time::OffsetDateTime::parse(&r.started_at, &Rfc3339) else {
                continue;
            };
            let start = at.unix_timestamp_nanos();
            let end = start + i128::from(r.latency_ms.unwrap_or(0)) * 1_000_000;
            let key = (
                r.process_key.as_deref().unwrap_or(""),
                r.model.as_deref().unwrap_or(""),
                input,
                output,
            );
            groups.entry(key).or_default().push((i, start, end));
        }
        let scope = |i: usize| scopes.get(i).map_or("", String::as_str);
        let (mut twice, mut named) = (BTreeSet::new(), BTreeSet::new());
        for calls in groups.values_mut() {
            calls.sort_by_key(|c| c.1);
            for (n, a) in calls.iter().enumerate() {
                for b in calls[n + 1..].iter().take_while(|b| b.1 <= a.2) {
                    let (sa, sb) = (scope(a.0), scope(b.0));
                    if sa != sb && !sa.is_empty() && !sb.is_empty() {
                        twice.extend([a.0, b.0]);
                        named.extend([sa.to_owned(), sb.to_owned()]);
                    }
                }
            }
        }
        (!twice.is_empty()).then(|| RecordedTwice {
            calls: twice.len(),
            scopes: named.into_iter().collect(),
        })
    }

    /// Small groups of every shape: two processes, two token counts, starts a second apart,
    /// latencies from -0.5 s to 3.5 s (a negative one, as a bad export may hold), and scopes
    /// named, unnamed or missing. In each, the check finds what comparing every pair finds.
    #[test]
    fn the_check_finds_what_comparing_every_pair_finds() {
        let names = [
            "",
            "opentelemetry.instrumentation.litellm",
            "opentelemetry.instrumentation.openai.v1",
            "opentelemetry.instrumentation.anthropic",
        ];
        // A xorshift from a fixed seed, so every run checks the same cases.
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let mut with_pairs = 0;
        for case in 0..3_000 {
            let n = 1 + next(12) as usize;
            let rows: Vec<TraceRow> = (0..n)
                .map(|i| TraceRow {
                    external_span_id: format!("s{i}"),
                    process_key: Some(format!("name:p{}", next(2))),
                    tokens_in: Some(10 + next(2) as i64),
                    latency_ms: Some(next(4_000) as i64 - 500),
                    started_at: format!("2026-11-20T09:00:0{}Z", next(6)),
                    ..row()
                })
                .collect();
            let mut scopes: Vec<String> =
                (0..n).map(|_| names[next(4) as usize].to_owned()).collect();
            // Now and then a scope list one short, as a reader's may be.
            scopes.truncate(n - next(2) as usize);
            let want = every_pair(&rows, &scopes);
            with_pairs += usize::from(want.is_some());
            assert_eq!(
                recorded_twice(&rows, &scopes),
                want,
                "case {case}: {scopes:?}"
            );
        }
        // The cases hold calls recorded twice, not only calls recorded once.
        assert!(with_pairs > 100, "{with_pairs}");
    }
}
