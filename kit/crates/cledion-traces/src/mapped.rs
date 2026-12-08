//! A company's own call log, as CSV (RFC 4180, a header line) or JSON Lines, read through a
//! column mapping that says which column holds each part of a call. A CSV column is named by
//! its header; a JSON Lines field by its key or by a JSON Pointer (`/usage/input_tokens`).
//!
//! In CSV every cell is text: `input` (the messages after the system text, OpenAI's chat shape)
//! and `tools` are JSON text, and `output` is the answer's text or its tool calls as JSON. In
//! JSON Lines, `messages` may hold the whole chat with the answer as its last assistant message
//! (OpenAI's fine-tuning format), when the mapping says so.
//!
//! Input tokens: a column the company maps is read as the input total, as it is. Only a column
//! named as the identity mapping names it (`input_tokens`, or `/usage/input_tokens` in JSON Lines:
//! Anthropic's name) is read by the crate's token rule: the `cache_read_input_tokens` and
//! `cache_creation_input_tokens` beside it are added.

use std::path::Path;

use cledion_redact::PrivacyLevel;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::normal::{
    count, finish, input_with_cache, message_answer, millis, parse_time, recorded_answer, Call,
    Input,
};
use crate::{files, ExportRows, Pseudonymiser, TraceError};

/// The `format` a mapping file names.
pub const MAPPING_FORMAT: &str = "cledion.trace_mapping";
/// The mapping version this reader writes; any 1.x is read.
pub const MAPPING_VERSION: &str = "1.0.0";
/// A file larger than this is not read.
const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Which column holds each part of a call. Only `id` and `started_at` are required.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColumnMapping {
    pub format: String,
    pub version: String,
    pub id: String,
    pub started_at: String,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub ended_at: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<String>,
    /// The managed prompt's name: the process key.
    #[serde(default)]
    pub process: Option<String>,
    #[serde(default)]
    pub prompt_version: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    /// The values of `status` that mean the call failed.
    #[serde(default = "default_error_values")]
    pub error_values: Vec<String>,
    /// A column that is non-empty when the call failed.
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub system: Option<String>,
    #[serde(default)]
    pub input: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub messages: Option<String>,
    /// The last message of `messages` is the answer when it is the assistant's.
    #[serde(default)]
    pub answer_last_in_messages: bool,
    #[serde(default)]
    pub tools: Option<String>,
    #[serde(default)]
    pub input_tokens: Option<String>,
    #[serde(default)]
    pub output_tokens: Option<String>,
    #[serde(default)]
    pub cost_usd: Option<String>,
}

fn default_error_values() -> Vec<String> {
    vec!["error".to_string()]
}

/// Reads and checks a mapping file.
pub fn load_mapping(path: &Path) -> Result<ColumnMapping, TraceError> {
    let text = std::fs::read_to_string(path).map_err(|_| TraceError::Unreadable)?;
    let mapping: ColumnMapping = serde_json::from_str(&text).map_err(|_| TraceError::Decode)?;
    let major_one = mapping.version.split('.').next() == Some("1");
    if mapping.format != MAPPING_FORMAT || !major_one {
        return Err(TraceError::Decode);
    }
    Ok(mapping)
}

fn read_capped(path: &Path) -> Result<Vec<u8>, TraceError> {
    let meta = std::fs::metadata(path).map_err(|_| TraceError::Unreadable)?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(TraceError::Unreadable);
    }
    std::fs::read(path).map_err(|_| TraceError::Unreadable)
}

/// The calls in a CSV file, redacted.
pub fn read_csv(
    path: &Path,
    mapping: &ColumnMapping,
    pseudo: &Pseudonymiser,
    level: PrivacyLevel,
) -> Result<ExportRows, TraceError> {
    let bytes = read_capped(path)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| TraceError::Decode)?;
    let mut table = parse_csv(text.strip_prefix('\u{feff}').unwrap_or(text))?.into_iter();
    let header = table.next().unwrap_or_default();
    let mut out = ExportRows {
        files: 1,
        ..ExportRows::default()
    };
    for cells in table {
        if cells.len() == 1 && cells[0].is_empty() {
            continue;
        }
        let record: Map<String, Value> = header
            .iter()
            .cloned()
            .zip(cells.into_iter().map(Value::String))
            .collect();
        out.records += 1;
        out.rows
            .extend(call(&Value::Object(record), mapping).and_then(|c| finish(c, pseudo, level)));
    }
    Ok(out)
}

/// The calls in a JSON Lines file (or a JSON array), redacted.
pub fn read_jsonl(
    path: &Path,
    mapping: &ColumnMapping,
    pseudo: &Pseudonymiser,
    level: PrivacyLevel,
) -> Result<ExportRows, TraceError> {
    std::fs::metadata(path).map_err(|_| TraceError::Unreadable)?;
    let mut read = files::Read::default();
    let docs = files::documents(path, &mut read);
    if read.skipped_files > 0 {
        return Err(TraceError::Unreadable);
    }
    let mut out = ExportRows {
        files: read.files,
        ..ExportRows::default()
    };
    for doc in docs.iter().filter(|d| d.is_object()) {
        out.records += 1;
        out.rows
            .extend(call(doc, mapping).and_then(|c| finish(c, pseudo, level)));
    }
    Ok(out)
}

/// A field of a record: the key of that name (a CSV header may start with `/`), else, for a name
/// that starts with `/`, the JSON Pointer. An empty string is no value.
fn field<'a>(record: &'a Value, name: Option<&String>) -> Option<&'a Value> {
    let name = name?;
    let v = record.get(name).or_else(|| {
        name.starts_with('/')
            .then(|| record.pointer(name))
            .flatten()
    })?;
    match v {
        Value::Null => None,
        Value::String(s) if s.trim().is_empty() => None,
        other => Some(other),
    }
}

fn text(record: &Value, name: Option<&String>) -> Option<String> {
    match field(record, name)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// JSON a cell holds as text, or the value itself in JSON Lines.
fn json(record: &Value, name: Option<&String>) -> Option<Value> {
    match field(record, name)? {
        Value::String(s) => serde_json::from_str(s).ok(),
        other => Some(other.clone()),
    }
}

fn messages_in(v: Option<Value>) -> Vec<Value> {
    match v {
        Some(Value::Array(items)) => items,
        _ => Vec::new(),
    }
}

fn call(record: &Value, m: &ColumnMapping) -> Option<Call> {
    let id = text(record, Some(&m.id))?;
    let started = text(record, Some(&m.started_at)).and_then(|t| parse_time(&t));
    let ended = text(record, m.ended_at.as_ref()).and_then(|t| parse_time(&t));
    let failed_status = text(record, m.status.as_ref()).is_some_and(|s| {
        m.error_values
            .iter()
            .any(|e| e.eq_ignore_ascii_case(s.trim()))
    });
    let mut messages = messages_in(json(record, m.messages.as_ref()));
    let mut output = None;
    if m.answer_last_in_messages
        && messages
            .last()
            .is_some_and(|l| l.get("role").and_then(Value::as_str) == Some("assistant"))
    {
        output = messages.pop().as_ref().and_then(message_answer);
    }
    if messages.is_empty() {
        messages = messages_in(json(record, m.input.as_ref()));
    }
    let output = output.or_else(|| field(record, m.output.as_ref()).map(recorded_answer));
    let input = input_tokens(record, m.input_tokens.as_ref())?;
    Some(Call {
        trace_id: text(record, m.trace_id.as_ref()).unwrap_or_default(),
        span_id: id,
        prompt_name: text(record, m.process.as_ref()),
        prompt_version: text(record, m.prompt_version.as_ref()),
        name: None,
        provider: text(record, m.provider.as_ref()),
        model: text(record, m.model.as_ref()),
        system: text(record, m.system.as_ref()),
        messages,
        tools: json(record, m.tools.as_ref()),
        output,
        tokens_in: input.tokens,
        cache_read_tokens: input.cache_read,
        cache_write_tokens: input.cache_write,
        tokens_out: count(field(record, m.output_tokens.as_ref())),
        cost_usd: field(record, m.cost_usd.as_ref()).and_then(|v| match v {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        }),
        latency_ms: started
            .zip(ended)
            .and_then(|(s, e)| millis(s, e))
            .or_else(|| count(field(record, m.latency_ms.as_ref()))),
        is_error: failed_status || field(record, m.error.as_ref()).is_some(),
        user: text(record, m.user_id.as_ref()),
        session: text(record, m.session_id.as_ref()),
        started_at: started,
    })
}

/// The input count: the identity mapping's column with the cache counts beside it (and those
/// carried apart), any other column as it is. `None` when the parts overflow, which refuses the
/// row.
fn input_tokens(record: &Value, name: Option<&String>) -> Option<Input> {
    let prefix = name
        .and_then(|n| n.strip_suffix("input_tokens"))
        .filter(|p| p.is_empty() || *p == "/usage/");
    let Some(prefix) = prefix else {
        return Some(Input {
            tokens: count(field(record, name)),
            ..Input::default()
        });
    };
    let beside = |k: &str| Some(format!("{prefix}{k}"));
    input_with_cache(
        field(record, name),
        field(record, beside("cache_read_input_tokens").as_ref()),
        field(record, beside("cache_creation_input_tokens").as_ref()),
    )
}

/// RFC 4180: fields split by commas, records by CRLF or LF, a quoted field may hold commas,
/// line breaks and doubled quotes. An unclosed quote is an error.
pub fn parse_csv(text: &str) -> Result<Vec<Vec<String>>, TraceError> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut cell = String::new();
    let mut chars = text.chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    cell.push('"');
                    chars.next();
                }
                '"' => quoted = false,
                other => cell.push(other),
            }
            continue;
        }
        match c {
            '"' if cell.is_empty() => quoted = true,
            ',' => row.push(std::mem::take(&mut cell)),
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            other => cell.push(other),
        }
    }
    if quoted {
        return Err(TraceError::Decode);
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    Ok(rows)
}

/// The mapping for files whose columns are named as this mapping's fields are (the
/// identity mapping), for a CSV (`input`, `output`) or a JSON Lines chat (`messages`).
pub fn identity(chat: bool) -> ColumnMapping {
    let some = |s: &str| Some(s.to_string());
    let csv = |s: &str| (!chat).then(|| s.to_string());
    ColumnMapping {
        format: MAPPING_FORMAT.to_string(),
        version: MAPPING_VERSION.to_string(),
        id: "id".to_string(),
        started_at: "started_at".to_string(),
        trace_id: some("trace_id"),
        ended_at: some("ended_at"),
        latency_ms: some("latency_ms"),
        process: some("process"),
        prompt_version: some("prompt_version"),
        model: some("model"),
        provider: some("provider"),
        user_id: some("user_id"),
        session_id: some("session_id"),
        status: some("status"),
        error_values: default_error_values(),
        error: some("error"),
        system: csv("system"),
        input: csv("input"),
        output: csv("output"),
        messages: chat.then(|| "messages".to_string()),
        answer_last_in_messages: chat,
        tools: some("tools"),
        input_tokens: some(if chat {
            "/usage/input_tokens"
        } else {
            "input_tokens"
        }),
        output_tokens: some(if chat {
            "/usage/output_tokens"
        } else {
            "output_tokens"
        }),
        cost_usd: csv("cost_usd"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_quotes_commas_and_line_breaks() {
        let rows = parse_csv("a,b,c\r\n1,\"x, \"\"y\"\"\nz\",\r\n2,,last").unwrap();
        assert_eq!(
            rows,
            vec![
                vec!["a", "b", "c"],
                vec!["1", "x, \"y\"\nz", ""],
                vec!["2", "", "last"],
            ]
        );
        assert!(parse_csv("a,\"open").is_err());
    }

    #[test]
    fn a_mapping_file_is_strict_and_versioned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mapping.json");
        let good = serde_json::to_string(&identity(false)).unwrap();
        std::fs::write(&path, &good).unwrap();
        assert_eq!(load_mapping(&path).unwrap(), identity(false));
        let mut v: Value = serde_json::from_str(&good).unwrap();
        v["colour"] = Value::from("blue");
        std::fs::write(&path, v.to_string()).unwrap();
        assert!(load_mapping(&path).is_err(), "unknown fields are refused");
        let mut v: Value = serde_json::from_str(&good).unwrap();
        v["version"] = Value::from("2.0.0");
        std::fs::write(&path, v.to_string()).unwrap();
        assert!(load_mapping(&path).is_err());
        let mut v: Value = serde_json::from_str(&good).unwrap();
        v["version"] = Value::from("1.4.0");
        std::fs::write(&path, v.to_string()).unwrap();
        assert!(load_mapping(&path).is_ok(), "a later 1.x reads");
    }

    #[test]
    fn a_renamed_column_is_read_through_the_mapping() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.csv");
        std::fs::write(
            &path,
            "call,when,prompt,reply,tin,tout,state\r\n\
             k1,2026-11-20T09:00:00Z,triage,billing,12,1,ok\r\n\
             k2,2026-11-20T09:01:00Z,triage,,12,0,FAILED\r\n",
        )
        .unwrap();
        let mapping = ColumnMapping {
            id: "call".into(),
            started_at: "when".into(),
            process: Some("prompt".into()),
            output: Some("reply".into()),
            input_tokens: Some("tin".into()),
            output_tokens: Some("tout".into()),
            status: Some("state".into()),
            error_values: vec!["failed".into()],
            ..identity(false)
        };
        let mapping = ColumnMapping {
            trace_id: None,
            ended_at: None,
            model: None,
            provider: None,
            user_id: None,
            session_id: None,
            error: None,
            system: None,
            input: None,
            tools: None,
            cost_usd: None,
            prompt_version: None,
            ..mapping
        };
        let out = read_csv(
            &path,
            &mapping,
            &Pseudonymiser::new([8; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!((out.records, out.rows.len()), (2, 2));
        assert_eq!(out.rows[0].process_key.as_deref(), Some("prompt:triage"));
        assert_eq!(out.rows[0].output_json.as_deref(), Some("\"billing\""));
        assert_eq!(out.rows[0].tokens_in, Some(12));
        assert!(!out.rows[0].is_error && out.rows[1].is_error);
        assert!(out.rows[1].output_json.is_none());
    }

    #[test]
    fn a_byte_order_mark_is_dropped_and_a_latency_column_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.csv");
        std::fs::write(
            &path,
            "\u{feff}id,started_at,took\r\nk1,2026-11-20T09:00:00Z,840\r\n",
        )
        .unwrap();
        let mapping = ColumnMapping {
            latency_ms: Some("took".into()),
            ended_at: None,
            ..identity(false)
        };
        let out = read_csv(
            &path,
            &mapping,
            &Pseudonymiser::new([8; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!(
            out.rows.len(),
            1,
            "the first header is id, not a BOM and id"
        );
        assert_eq!(out.rows[0].external_span_id, "k1");
        assert_eq!(out.rows[0].latency_ms, Some(840));
    }

    fn csv_rows(text: &str, mapping: &ColumnMapping) -> ExportRows {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.csv");
        std::fs::write(&path, text).unwrap();
        read_csv(
            &path,
            mapping,
            &Pseudonymiser::new([8; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap()
    }

    #[test]
    fn the_identity_mapping_reads_a_latency_column() {
        let out = csv_rows(
            "id,started_at,latency_ms\nk1,2026-11-20T09:00:00Z,25\n",
            &identity(false),
        );
        assert_eq!(out.rows[0].latency_ms, Some(25));
    }

    #[test]
    fn a_csv_header_that_starts_with_a_slash_is_read_as_its_name() {
        let mapping = ColumnMapping {
            id: "/id".into(),
            ..identity(false)
        };
        let out = csv_rows("/id,started_at\nk1,2026-11-20T09:00:00Z\n", &mapping);
        assert_eq!(out.rows.len(), 1);
        assert_eq!(out.rows[0].external_span_id, "k1");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        std::fs::write(
            &path,
            "{\"id\":\"j1\",\"started_at\":\"2026-11-20T09:00:00Z\",\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}\n",
        )
        .unwrap();
        let out = read_jsonl(
            &path,
            &identity(true),
            &Pseudonymiser::new([8; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!(out.rows[0].tokens_in, Some(3), "JSON Lines keeps pointers");
    }

    #[test]
    fn the_identity_mapping_adds_the_cache_and_a_custom_column_is_the_total() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        std::fs::write(
            &path,
            concat!(
                r#"{"id":"j1","started_at":"2026-11-20T09:00:00Z","usage":{"input_tokens":10,"#,
                r#""cache_read_input_tokens":20,"cache_creation_input_tokens":5,"output_tokens":1}}"#,
                "\n"
            ),
        )
        .unwrap();
        let jsonl = |mapping: &ColumnMapping| {
            read_jsonl(
                &path,
                mapping,
                &Pseudonymiser::new([8; 32]),
                PrivacyLevel::Standard,
            )
            .unwrap()
            .rows[0]
                .tokens_in
        };
        assert_eq!(jsonl(&identity(true)), Some(35));
        let custom = ColumnMapping {
            input_tokens: Some("/usage/cache_read_input_tokens".into()),
            ..identity(true)
        };
        assert_eq!(jsonl(&custom), Some(20), "a custom column is read as it is");

        let csv = csv_rows(
            "id,started_at,input_tokens,cache_read_input_tokens,cache_creation_input_tokens\n\
             k1,2026-11-20T09:00:00Z,10,20,5\n\
             k2,2026-11-20T09:00:00Z,10,n/a,5\n",
            &identity(false),
        );
        assert_eq!(csv.rows[0].tokens_in, Some(35));
        assert_eq!(
            (
                csv.rows[0].cache_read_tokens,
                csv.rows[0].cache_write_tokens
            ),
            (Some(20), Some(5)),
            "and carries the cache apart"
        );
        assert_eq!(csv.rows[1].tokens_in, None, "an unreadable part is no sum");
    }
}
