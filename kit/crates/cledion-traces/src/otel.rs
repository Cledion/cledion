//! OpenTelemetry GenAI spans, read from OTLP JSON files: what a collector's `file` exporter
//! writes (one `ExportTraceServiceRequest` per line, `format: json`, uncompressed or gzipped)
//! or any file holding such requests.
//!
//! A span is a model call when `gen_ai.operation.name` is `chat`, `text_completion` or
//! `generate_content`. Content comes from the current attributes (`gen_ai.system_instructions`,
//! `gen_ai.input.messages`, `gen_ai.output.messages`, `gen_ai.tool.definitions`), as JSON
//! strings or as OTLP value trees, else from the events of semantic conventions up to 1.36
//! (`gen_ai.system.message`, `gen_ai.user.message`, `gen_ai.choice`, …), on the span or as OTLP
//! log records. Content attributes are opt-in in the instrumentation, so a span may carry counts
//! only; it is still a call.
//!
//! Log records: Node's official OpenAI instrumentation (`@opentelemetry/instrumentation-openai`
//! 0.24.1, conventions 1.36) writes prompts and replies as log records, not on the span, and a
//! collector writes them to a file of their own (`logs.jsonl`, one `ExportLogsServiceRequest` a
//! line). [`rows_with_logs`] reads the `gen_ai.*` records of every document and joins each to
//! its span by trace and span id; [`rows`] reads one document's spans alone.
//!
//! What the conventions do not carry, the reader cannot find: 1.37 names no prompt and no
//! prompt version (a span's `gen_ai.prompt.name` and `gen_ai.prompt.version`, or Langfuse's
//! `langfuse.observation.prompt.name` and `.version`, are read when an application sets them),
//! so a process is keyed by its service, `name:<service>`; tool definitions
//! (`gen_ai.tool.definitions`) arrive only in 1.38. [`crate::probe`] names the switch for each.
//!
//! The GenAI conventions are still marked "Development"; the names read here are those of
//! `semantic-conventions-genai` v0.1.0 and of semantic conventions 1.36 to 1.38.

use std::collections::HashMap;

use cledion_redact::PrivacyLevel;
use serde_json::{Map, Value};

use crate::normal::{
    any_tool_call, count, finish, flatten, from_unix_nanos, message, message_answer, millis,
    tool_calls_in, Call,
};
use crate::{Pseudonymiser, TraceRow};

/// The `gen_ai.*` log records of a set of documents, by (trace id, span id), in time order. A
/// span that takes a key's records removes them, so each record joins one span at most.
type LogIndex = HashMap<(String, String), Vec<Event>>;
type Timed = (i128, usize, Event);

const CALLS: [&str; 3] = ["chat", "text_completion", "generate_content"];

/// An OTLP `AnyValue` as plain JSON: strings, numbers, booleans, arrays and objects.
pub fn any_value(v: &Value) -> Value {
    let Some(o) = v.as_object() else {
        return v.clone();
    };
    if let Some(s) = o.get("stringValue") {
        return s.clone();
    }
    if let Some(b) = o.get("boolValue") {
        return b.clone();
    }
    if let Some(i) = o.get("intValue") {
        return count(Some(i)).map(Value::from).unwrap_or(Value::Null);
    }
    if let Some(d) = o.get("doubleValue") {
        return d.clone();
    }
    if let Some(a) = o.get("arrayValue") {
        let values = a.get("values").and_then(Value::as_array);
        return Value::Array(
            values
                .map(|v| v.iter().map(any_value).collect())
                .unwrap_or_default(),
        );
    }
    if let Some(kv) = o.get("kvlistValue") {
        return Value::Object(attributes(kv.get("values")));
    }
    if let Some(b) = o.get("bytesValue") {
        return b.clone();
    }
    Value::Null
}

/// OTLP attributes (`[{key, value}]`) as a JSON object.
pub fn attributes(list: Option<&Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for kv in list.and_then(Value::as_array).into_iter().flatten() {
        if let Some(k) = kv.get("key").and_then(Value::as_str) {
            out.insert(
                k.to_string(),
                any_value(kv.get("value").unwrap_or(&Value::Null)),
            );
        }
    }
    out
}

/// A structured attribute, whether it came as a value tree or as a JSON-encoded string.
fn structured(attrs: &Map<String, Value>, key: &str) -> Option<Value> {
    match attrs.get(key)? {
        Value::String(s) => serde_json::from_str(s)
            .ok()
            .or_else(|| Some(Value::String(s.clone()))),
        Value::Null => None,
        v => Some(v.clone()),
    }
}

fn text(attrs: &Map<String, Value>, key: &str) -> Option<String> {
    attrs
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.trim().is_empty())
}

/// GenAI message parts as content: text parts become `{type:"text", text}`, the rest stay.
fn parts_content(parts: &Value) -> Value {
    let Some(arr) = parts.as_array() else {
        return parts.clone();
    };
    let blocks: Vec<Value> = arr
        .iter()
        .map(|p| match p.get("type").and_then(Value::as_str) {
            Some("text") => serde_json::json!({
                "type": "text",
                "text": p.get("content").cloned().unwrap_or(Value::Null),
            }),
            _ => p.clone(),
        })
        .collect();
    flatten(&Value::Array(blocks))
}

/// `[{role, parts}]` as chat messages. An assistant's `tool_call` parts become its
/// `tool_calls`, and each `tool_call_response` part a tool message of its own, with its
/// content and `tool_call_id`, as every other source stores them; the message's other parts
/// stay around them, in their order.
fn genai_messages(v: &Value) -> Vec<Value> {
    v.as_array()
        .into_iter()
        .flatten()
        .flat_map(|m| {
            let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
            let parts = m.get("parts").and_then(Value::as_array);
            let of_type = |t: &str| -> Vec<&Value> {
                parts
                    .into_iter()
                    .flatten()
                    .filter(|p| p.get("type").and_then(Value::as_str) == Some(t))
                    .collect()
            };
            let calls: Vec<Value> = of_type("tool_call")
                .into_iter()
                .filter_map(any_tool_call)
                .collect();
            if calls.is_empty() && !of_type("tool_call_response").is_empty() {
                let mut out = Vec::new();
                let mut rest = Vec::new();
                for p in parts.into_iter().flatten() {
                    if p.get("type").and_then(Value::as_str) != Some("tool_call_response") {
                        rest.push(p.clone());
                        continue;
                    }
                    if !rest.is_empty() {
                        out.push(message(role, parts_content(&Value::Array(rest))));
                        rest = Vec::new();
                    }
                    let mut tool = message(role, p.get("response").cloned().unwrap_or(Value::Null));
                    if let Some(id) = p.get("id").filter(|v| !v.is_null()) {
                        tool["tool_call_id"] = id.clone();
                    }
                    out.push(tool);
                }
                if !rest.is_empty() {
                    out.push(message(role, parts_content(&Value::Array(rest))));
                }
                return out;
            }
            let rest: Vec<Value> = parts
                .into_iter()
                .flatten()
                .filter(|p| p.get("type").and_then(Value::as_str) != Some("tool_call"))
                .cloned()
                .collect();
            let content = match (m.get("parts"), m.get("content")) {
                (Some(_), _) if rest.is_empty() => Value::Null,
                (Some(_), _) => parts_content(&Value::Array(rest)),
                (None, Some(c)) => flatten(c),
                _ => Value::Null,
            };
            let mut out = message(role, content);
            if !calls.is_empty() {
                out["tool_calls"] = Value::Array(calls);
            }
            vec![out]
        })
        .collect()
}

/// One event of the conventions up to 1.36, from a span's events or from a log record joined
/// to the span: its name, attributes and body.
struct Event {
    name: String,
    attributes: Map<String, Value>,
    body: Option<Value>,
}

fn span_events(span: &Value) -> Vec<Event> {
    span.get("events")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|e| Event {
            name: e
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            attributes: attributes(e.get("attributes")),
            body: e.get("body").map(any_value).filter(|b| !b.is_null()),
        })
        .collect()
}

/// The legacy per-message events of a span: (system, messages, output).
fn legacy_events(events: &[Event]) -> (Option<String>, Vec<Value>, Option<Value>) {
    let mut system = None;
    let mut messages = Vec::new();
    let mut output = None;
    for e in events {
        let a = &e.attributes;
        let body = e.body.as_ref();
        let content = a
            .get("content")
            .cloned()
            .or_else(|| body.and_then(|b| b.get("content").cloned()))
            .unwrap_or(Value::Null);
        match e.name.as_str() {
            "gen_ai.system.message" => system = Some(crate::normal::text_of(&content)),
            "gen_ai.user.message" => messages.push(message("user", flatten(&content))),
            "gen_ai.assistant.message" => {
                let mut m = message("assistant", flatten(&content));
                let calls = tool_calls_in(body.and_then(|b| b.get("tool_calls")));
                if !calls.is_empty() {
                    m["tool_calls"] = Value::Array(calls);
                }
                messages.push(m);
            }
            "gen_ai.tool.message" => {
                let mut m = message("tool", flatten(&content));
                if let Some(id) = body.and_then(|b| b.get("id")).filter(|v| !v.is_null()) {
                    m["tool_call_id"] = id.clone();
                }
                messages.push(m);
            }
            "gen_ai.choice" => {
                let msg = a
                    .get("message")
                    .cloned()
                    .or_else(|| body.and_then(|b| b.get("message").cloned()));
                output = msg
                    .as_ref()
                    .and_then(message_answer)
                    .or_else(|| (!content.is_null()).then(|| flatten(&content)));
            }
            _ => {}
        }
    }
    (system, messages, output)
}

fn span_call(span: &Value, resource: &Map<String, Value>, logs: &mut LogIndex) -> Option<Call> {
    let attrs = attributes(span.get("attributes"));
    let op = attrs.get("gen_ai.operation.name").and_then(Value::as_str)?;
    if !CALLS.contains(&op) {
        return None;
    }
    // `finish` drops a call without a start time, so such a span stops here, before it takes
    // log records that a later span with the same ids needs.
    let started = span.get("startTimeUnixNano").and_then(from_unix_nanos)?;
    let ended = span.get("endTimeUnixNano").and_then(from_unix_nanos);

    let system = structured(&attrs, "gen_ai.system_instructions").map(|v| match &v {
        Value::Array(_) => crate::normal::text_of(&parts_content(&v)),
        other => crate::normal::text_of(other),
    });
    let mut messages = structured(&attrs, "gen_ai.input.messages")
        .map(|v| genai_messages(&v))
        .unwrap_or_default();
    let mut output =
        structured(&attrs, "gen_ai.output.messages").and_then(|v| {
            match genai_messages(&v).first() {
                Some(m) => message_answer(m),
                None => Some(v),
            }
        });
    let mut system = system;
    // Events fill what the attributes left out, the input and the output each on its own.
    if messages.is_empty() || output.is_none() {
        let own = span_events(span);
        let events = if own.iter().any(|e| e.name.starts_with("gen_ai.")) {
            own
        } else {
            logs.remove(&ids_of(span)).unwrap_or_default()
        };
        let (s, m, o) = legacy_events(&events);
        if messages.is_empty() {
            system = system.or(s);
            messages = m;
        }
        output = output.or(o);
    }

    let status_error = span
        .get("status")
        .and_then(|s| s.get("code"))
        .is_some_and(|c| c.as_i64() == Some(2) || c.as_str() == Some("STATUS_CODE_ERROR"));
    let user = text(&attrs, "user.id")
        .or_else(|| text(&attrs, "enduser.id"))
        .or_else(|| {
            resource
                .get("user.id")
                .and_then(Value::as_str)
                .map(str::to_string)
        });

    Some(Call {
        trace_id: span
            .get("traceId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        span_id: span
            .get("spanId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        prompt_name: text(&attrs, "gen_ai.prompt.name")
            .or_else(|| text(&attrs, "langfuse.observation.prompt.name")),
        prompt_version: [
            "gen_ai.prompt.version",
            "langfuse.observation.prompt.version",
        ]
        .iter()
        .find_map(|k| attrs.get(*k).filter(|v| !v.is_null()))
        .map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }),
        // The span name is "{operation} {model}"; the service names the process better.
        name: text(&attrs, "gen_ai.agent.name").or_else(|| {
            resource
                .get("service.name")
                .and_then(Value::as_str)
                .map(str::to_string)
        }),
        provider: text(&attrs, "gen_ai.provider.name").or_else(|| text(&attrs, "gen_ai.system")),
        model: text(&attrs, "gen_ai.response.model")
            .or_else(|| text(&attrs, "gen_ai.request.model")),
        system,
        messages,
        tools: structured(&attrs, "gen_ai.tool.definitions"),
        output,
        tokens_in: count(attrs.get("gen_ai.usage.input_tokens"))
            .or_else(|| count(attrs.get("gen_ai.usage.prompt_tokens"))),
        cache_read_tokens: None,
        cache_write_tokens: None,
        tokens_out: count(attrs.get("gen_ai.usage.output_tokens"))
            .or_else(|| count(attrs.get("gen_ai.usage.completion_tokens"))),
        cost_usd: None,
        latency_ms: ended.and_then(|e| millis(started, e)),
        is_error: status_error || attrs.contains_key("error.type"),
        user,
        session: text(&attrs, "gen_ai.conversation.id").or_else(|| text(&attrs, "session.id")),
        started_at: Some(started),
    })
}

/// The model calls in one `ExportTraceServiceRequest`, redacted. Other documents yield none.
pub fn rows(doc: &Value, pseudo: &Pseudonymiser, level: PrivacyLevel) -> Vec<TraceRow> {
    doc_rows(doc, &mut LogIndex::new(), pseudo, level)
}

/// The model calls in a set of documents (trace requests and log requests, as read from a
/// collector's files), redacted: a span without content of its own takes it from the
/// `gen_ai.*` log records that name its trace and span. When several such spans share one id,
/// the first in file order takes the records, so the join stays linear in what the files hold.
pub fn rows_with_logs(
    docs: &[Value],
    pseudo: &Pseudonymiser,
    level: PrivacyLevel,
) -> Vec<TraceRow> {
    let mut logs = log_index(docs);
    let mut out = Vec::new();
    for d in docs {
        out.extend(doc_rows(d, &mut logs, pseudo, level));
    }
    out
}

fn doc_rows(
    doc: &Value,
    logs: &mut LogIndex,
    pseudo: &Pseudonymiser,
    level: PrivacyLevel,
) -> Vec<TraceRow> {
    let mut out = Vec::new();
    for rs in list(doc, "resourceSpans") {
        let resource = attributes(rs.get("resource").and_then(|r| r.get("attributes")));
        for ss in list(rs, "scopeSpans") {
            for span in list(ss, "spans") {
                out.extend(span_call(span, &resource, logs).and_then(|c| finish(c, pseudo, level)));
            }
        }
    }
    out
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v.get(key).and_then(Value::as_array).into_iter().flatten()
}

/// A span's or a log record's (trace id, span id), lower case as OTLP JSON writes hex.
fn ids_of(v: &Value) -> (String, String) {
    let id = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    (id("traceId"), id("spanId"))
}

/// The `gen_ai.*` log records of every document, by the span they name, in time order. The
/// event's name is the record's `eventName`, else its `event.name` attribute (older SDKs).
fn log_index(docs: &[Value]) -> LogIndex {
    // (time, order read, event): records of one time keep the order they were read in.
    let mut found: HashMap<(String, String), Vec<Timed>> = HashMap::new();
    let mut seen = 0usize;
    for doc in docs {
        for rl in list(doc, "resourceLogs") {
            for sl in list(rl, "scopeLogs") {
                for record in list(sl, "logRecords") {
                    let attrs = attributes(record.get("attributes"));
                    let name = record
                        .get("eventName")
                        .and_then(Value::as_str)
                        .filter(|n| !n.is_empty())
                        .or_else(|| attrs.get("event.name").and_then(Value::as_str))
                        .unwrap_or("")
                        .to_string();
                    let key = ids_of(record);
                    if !name.starts_with("gen_ai.") || key.0.is_empty() || key.1.is_empty() {
                        continue;
                    }
                    let when = ["timeUnixNano", "observedTimeUnixNano"]
                        .iter()
                        .filter_map(|k| record.get(*k).and_then(from_unix_nanos))
                        .map(|t| t.unix_timestamp_nanos())
                        .next()
                        .unwrap_or(0);
                    seen += 1;
                    let event = Event {
                        name,
                        attributes: attrs,
                        body: record.get("body").map(any_value).filter(|b| !b.is_null()),
                    };
                    found.entry(key).or_default().push((when, seen, event));
                }
            }
        }
    }
    found
        .into_iter()
        .map(|(key, mut events)| {
            events.sort_by_key(|(when, order, _)| (*when, *order));
            (key, events.into_iter().map(|(_, _, e)| e).collect())
        })
        .collect()
}

/// How many spans of each operation a document holds, for the import summary.
pub fn operations(doc: &Value) -> HashMap<String, usize> {
    let mut out = HashMap::new();
    for rs in doc
        .get("resourceSpans")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for ss in rs
            .get("scopeSpans")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            for span in ss
                .get("spans")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let attrs = attributes(span.get("attributes"));
                if let Some(op) = attrs.get("gen_ai.operation.name").and_then(Value::as_str) {
                    *out.entry(op.to_string()).or_default() += 1;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn kv(k: &str, v: Value) -> Value {
        json!({"key": k, "value": v})
    }

    /// `[{role: assistant, parts: [{type: text, content: …}]}]` as an OTLP value tree.
    fn output_tree() -> Value {
        let part = json!({"kvlistValue": {"values": [
            kv("type", json!({"stringValue": "text"})),
            kv("content", json!({"stringValue": "{\"vendor\":\"Corvasse AG\"}"})),
        ]}});
        let parts = json!({"arrayValue": {"values": [part]}});
        let msg = json!({"kvlistValue": {"values": [
            kv("role", json!({"stringValue": "assistant"})),
            kv("parts", parts),
        ]}});
        json!({"arrayValue": {"values": [msg]}})
    }

    fn doc(spans: Vec<Value>) -> Value {
        json!({"resourceSpans": [{
            "resource": {"attributes": [kv("service.name", json!({"stringValue": "invoice-extract"}))]},
            "scopeSpans": [{"scope": {"name": "x"}, "spans": spans}]
        }]})
    }

    #[test]
    fn current_conventions_with_json_string_content() {
        let span = json!({
            "traceId": "5b8efff798038103d269b633813fc60c", "spanId": "eee19b7ec3c1b174",
            "name": "chat gpt-4o", "kind": 3,
            "startTimeUnixNano": "1764500000000000000", "endTimeUnixNano": "1764500001200000000",
            "attributes": [
                kv("gen_ai.operation.name", json!({"stringValue": "chat"})),
                kv("gen_ai.provider.name", json!({"stringValue": "openai"})),
                kv("gen_ai.request.model", json!({"stringValue": "gpt-4o"})),
                kv("gen_ai.usage.input_tokens", json!({"intValue": "100"})),
                kv("gen_ai.usage.output_tokens", json!({"intValue": 18})),
                kv("gen_ai.conversation.id", json!({"stringValue": "c-1"})),
                kv("gen_ai.system_instructions", json!({"stringValue": "[{\"type\":\"text\",\"content\":\"Read the invoice.\"}]"})),
                kv("gen_ai.input.messages", json!({"stringValue": "[{\"role\":\"user\",\"parts\":[{\"type\":\"text\",\"content\":\"IBAN DE89 3704 0044 0532 0130 00\"}]}]"})),
                kv("gen_ai.output.messages", output_tree()),
            ],
            "status": {"code": 1}
        });
        let embed = json!({"spanId": "e1", "startTimeUnixNano": "1764500000000000000",
            "attributes": [kv("gen_ai.operation.name", json!({"stringValue": "embeddings"}))]});
        let d = doc(vec![span, embed]);
        let rows = rows(&d, &Pseudonymiser::new([2; 32]), PrivacyLevel::Standard);
        assert_eq!(rows.len(), 1, "embeddings are not model calls here");
        let r = &rows[0];
        assert_eq!(r.model.as_deref(), Some("gpt-4o"));
        assert_eq!(r.provider.as_deref(), Some("openai"));
        assert_eq!(
            (r.tokens_in, r.tokens_out, r.latency_ms),
            (Some(100), Some(18), Some(1200))
        );
        assert_eq!(r.process_key.as_deref(), Some("name:invoice-extract"));
        assert_eq!(r.system_text.as_deref(), Some("Read the invoice."));
        assert!(r.input_json.as_deref().unwrap().contains("[IBAN]"));
        assert_eq!(
            r.output_json.as_deref(),
            Some("\"{\\\"vendor\\\":\\\"Corvasse AG\\\"}\"")
        );
        assert!(r.split_group.is_some());
        assert_eq!(operations(&d).get("embeddings"), Some(&1));
    }

    #[test]
    fn legacy_events_and_errors() {
        let span = json!({
            "traceId": "t", "spanId": "s", "startTimeUnixNano": "1764500000000000000",
            "attributes": [
                kv("gen_ai.operation.name", json!({"stringValue": "chat"})),
                kv("gen_ai.system", json!({"stringValue": "anthropic"})),
                kv("gen_ai.request.model", json!({"stringValue": "claude-sonnet-5-5"})),
                kv("gen_ai.usage.prompt_tokens", json!({"intValue": "7"})),
            ],
            "events": [
                {"name": "gen_ai.system.message", "attributes": [kv("content", json!({"stringValue": "Route the ticket."}))]},
                {"name": "gen_ai.user.message", "attributes": [kv("content", json!({"stringValue": "My parcel is late"}))]},
                {"name": "gen_ai.choice", "body": {"kvlistValue": {"values": [
                    kv("message", json!({"kvlistValue": {"values": [kv("content", json!({"stringValue": "delivery"}))]}}))
                ]}}}
            ],
            "status": {"code": 2}
        });
        let rows = rows(
            &doc(vec![span]),
            &Pseudonymiser::new([2; 32]),
            PrivacyLevel::Standard,
        );
        let r = &rows[0];
        assert_eq!(r.provider.as_deref(), Some("anthropic"));
        assert_eq!(r.tokens_in, Some(7));
        assert!(r.is_error);
        assert_eq!(r.output_json.as_deref(), Some("\"delivery\""));
        let input: Value = serde_json::from_str(r.input_json.as_deref().unwrap()).unwrap();
        assert_eq!(input["messages"][0]["content"], "Route the ticket.");
        assert_eq!(input["messages"][1]["content"], "My parcel is late");
    }

    fn counts_only_span(trace: &str, span: &str, extra: Vec<Value>) -> Value {
        let mut attrs = vec![
            kv("gen_ai.operation.name", json!({"stringValue": "chat"})),
            kv("gen_ai.provider.name", json!({"stringValue": "openai"})),
            kv(
                "gen_ai.request.model",
                json!({"stringValue": "gpt-4o-mini"}),
            ),
            kv("gen_ai.usage.input_tokens", json!({"intValue": "12"})),
            kv("gen_ai.usage.output_tokens", json!({"intValue": "3"})),
        ];
        attrs.extend(extra);
        json!({"traceId": trace, "spanId": span,
            "startTimeUnixNano": "1764500000000000000", "endTimeUnixNano": "1764500000500000000",
            "attributes": attrs})
    }

    #[test]
    fn log_records_are_joined_to_their_span_by_trace_and_span_id_in_time_order() {
        let traces = doc(vec![counts_only_span("AB12", "cd34", vec![])]);
        let record = |at: &str, name: &str, body: Value, as_field: bool| {
            let mut r = json!({"timeUnixNano": at, "traceId": "ab12", "spanId": "CD34",
                "body": body, "attributes": []});
            if as_field {
                r["eventName"] = Value::from(name);
            } else {
                r["attributes"] = json!([kv("event.name", json!({"stringValue": name}))]);
            }
            r
        };
        let content = |t: &str| json!({"kvlistValue": {"values": [kv("content", json!({"stringValue": t}))]}});
        let choice = json!({"kvlistValue": {"values": [kv("message", json!({"kvlistValue": {"values": [
            kv("content", json!({"stringValue": "billing"}))]}}))]}});
        let logs = json!({"resourceLogs": [{"scopeLogs": [{"logRecords": [
            record("1764500000400000000", "gen_ai.choice", choice, true),
            record("1764500000000000002", "gen_ai.user.message", content("Was I charged twice?"), false),
            record("1764500000000000001", "gen_ai.system.message", content("Route the ticket."), true),
            record("1764500000000000003", "http.request", content("not an event of ours"), true),
        ]}]}]});
        let p = Pseudonymiser::new([2; 32]);
        let alone = rows(&traces, &p, PrivacyLevel::Standard);
        assert!(
            alone[0].input_json.is_none(),
            "one document alone has no content"
        );
        let joined = rows_with_logs(&[traces, logs], &p, PrivacyLevel::Standard);
        assert_eq!(joined.len(), 1, "a log document holds no spans");
        let r = &joined[0];
        assert_eq!(r.system_text.as_deref(), Some("Route the ticket."));
        let input: Value = serde_json::from_str(r.input_json.as_deref().unwrap()).unwrap();
        assert_eq!(input["messages"].as_array().unwrap().len(), 2);
        assert_eq!(input["messages"][1]["content"], "Was I charged twice?");
        assert_eq!(r.output_json.as_deref(), Some("\"billing\""));
    }

    /// n content-less spans and n user-message records, all under one trace and span id.
    fn one_id_read(n: usize) -> Vec<TraceRow> {
        let traces = doc((0..n)
            .map(|_| counts_only_span("ab12", "cd34", vec![]))
            .collect());
        let records: Vec<Value> = (0..n)
            .map(|i| {
                json!({"timeUnixNano": "1764500000000000001", "traceId": "ab12",
                    "spanId": "cd34", "eventName": "gen_ai.user.message",
                    "body": {"kvlistValue": {"values": [kv("content",
                        json!({"stringValue": format!("Where is parcel {i}?")}))]}}})
            })
            .collect();
        let logs = json!({"resourceLogs": [{"scopeLogs": [{"logRecords": records}]}]});
        rows_with_logs(
            &[traces, logs],
            &Pseudonymiser::new([2; 32]),
            PrivacyLevel::Standard,
        )
    }

    #[test]
    fn a_log_record_joins_one_span_at_most_so_the_join_stays_linear() {
        let stored = |rows: &[TraceRow]| -> usize {
            rows.iter()
                .map(|r| r.input_json.as_deref().map_or(0, str::len))
                .sum()
        };
        let small = one_id_read(40);
        for i in 0..40 {
            let parcel = format!("Where is parcel {i}?");
            let holding = small
                .iter()
                .filter(|r| r.input_json.as_deref().is_some_and(|t| t.contains(&parcel)))
                .count();
            assert_eq!(holding, 1, "record {i} is stored once");
        }
        assert_eq!(small.len(), 40, "every span is still a call");
        let large = one_id_read(80);
        assert!(
            stored(&large) <= 3 * stored(&small),
            "twice the records store about twice as much: {} then {}",
            stored(&small),
            stored(&large)
        );
    }

    #[test]
    fn a_span_without_a_start_time_leaves_its_log_records_to_a_valid_duplicate() {
        let mut invalid = counts_only_span("ab12", "cd34", vec![]);
        invalid["startTimeUnixNano"] = json!("not a time");
        let traces = doc(vec![invalid, counts_only_span("ab12", "cd34", vec![])]);
        let record = |at: &str, name: &str, body: Value| {
            json!({"timeUnixNano": at, "traceId": "ab12", "spanId": "cd34",
                "eventName": name, "body": body})
        };
        let content = |t: &str| json!({"kvlistValue": {"values": [kv("content", json!({"stringValue": t}))]}});
        let logs = json!({"resourceLogs": [{"scopeLogs": [{"logRecords": [
            record("1764500000000000001", "gen_ai.user.message", content("Where is parcel 7?")),
            record("1764500000400000000", "gen_ai.choice", content("In transit.")),
        ]}]}]});
        let rows = rows_with_logs(
            &[traces, logs],
            &Pseudonymiser::new([2; 32]),
            PrivacyLevel::Standard,
        );
        assert_eq!(rows.len(), 1, "a span without a start time is no call");
        assert!(rows[0]
            .input_json
            .as_deref()
            .is_some_and(|t| t.contains("Where is parcel 7?")));
        assert_eq!(rows[0].output_json.as_deref(), Some("\"In transit.\""));
    }

    #[test]
    fn every_tool_response_of_a_message_becomes_its_own_tool_message() {
        let input = r#"[{"role":"tool","parts":[
            {"type":"tool_call_response","id":"c1","response":"open"},
            {"type":"tool_call_response","id":"c2","response":"shipped"}]}]"#;
        let output = r#"[{"role":"assistant","parts":[
            {"type":"tool_call","id":"c3","name":"cancel_order"}]}]"#;
        let span = counts_only_span(
            "t1",
            "s1",
            vec![
                kv("gen_ai.input.messages", json!({"stringValue": input})),
                kv("gen_ai.output.messages", json!({"stringValue": output})),
            ],
        );
        let r = &rows(
            &doc(vec![span]),
            &Pseudonymiser::new([2; 32]),
            PrivacyLevel::Standard,
        )[0];
        let input: Value = serde_json::from_str(r.input_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            input["messages"],
            json!([
                {"role": "tool", "content": "open", "tool_call_id": "c1"},
                {"role": "tool", "content": "shipped", "tool_call_id": "c2"},
            ])
        );
        let out: Value = serde_json::from_str(r.output_json.as_deref().unwrap_or("null")).unwrap();
        assert_eq!(
            out,
            json!({"tool_calls": [{"id": "c3", "name": "cancel_order", "arguments": {}}]}),
            "a typed tool_call part needs no arguments"
        );
    }

    #[test]
    fn a_message_with_text_and_a_tool_response_keeps_both_in_order() {
        let input = r#"[{"role":"user","parts":[
            {"type":"text","content":"Here is the lookup:"},
            {"type":"tool_call_response","id":"c1","response":"open"},
            {"type":"text","content":"What now?"}]}]"#;
        let span = counts_only_span(
            "t1",
            "s1",
            vec![kv("gen_ai.input.messages", json!({"stringValue": input}))],
        );
        let r = &rows(
            &doc(vec![span]),
            &Pseudonymiser::new([2; 32]),
            PrivacyLevel::Standard,
        )[0];
        let input: Value = serde_json::from_str(r.input_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            input["messages"],
            json!([
                {"role": "user", "content": "Here is the lookup:"},
                {"role": "user", "content": "open", "tool_call_id": "c1"},
                {"role": "user", "content": "What now?"},
            ])
        );
    }

    #[test]
    fn a_span_whose_ids_the_redactor_would_change_still_gets_its_log_records() {
        let (trace, span) = ("4012888888881881", "4111111111111111");
        for id in [trace, span] {
            assert_ne!(
                cledion_redact::redact_text(id, PrivacyLevel::Standard).text,
                id
            );
        }
        let logs = json!({"resourceLogs": [{"scopeLogs": [{"logRecords": [
            {"timeUnixNano": "1764500000000000001", "traceId": trace, "spanId": span,
             "eventName": "gen_ai.user.message",
             "body": {"kvlistValue": {"values": [kv("content", json!({"stringValue": "Where is my parcel?"}))]}}}
        ]}]}]});
        let joined = rows_with_logs(
            &[doc(vec![counts_only_span(trace, span, vec![])]), logs],
            &Pseudonymiser::new([2; 32]),
            PrivacyLevel::Standard,
        );
        let r = &joined[0];
        let input: Value = serde_json::from_str(r.input_json.as_deref().unwrap_or("null")).unwrap();
        assert_eq!(input["messages"][0]["content"], "Where is my parcel?");
        assert!(r.external_span_id.starts_with("h:"));
        assert!(r.external_trace_id.starts_with("h:"));
        assert_ne!(r.external_trace_id, r.external_span_id);
    }

    #[test]
    fn a_span_event_of_another_kind_does_not_hide_the_span_s_log_records() {
        let mut span = counts_only_span("t1", "s1", vec![]);
        span["events"] = json!([{"name": "exception", "attributes": [
            kv("exception.type", json!({"stringValue": "TimeoutError"}))]}]);
        let logs = json!({"resourceLogs": [{"scopeLogs": [{"logRecords": [
            {"timeUnixNano": "1764500000000000001", "traceId": "t1", "spanId": "s1",
             "eventName": "gen_ai.user.message",
             "body": {"kvlistValue": {"values": [kv("content", json!({"stringValue": "Where is my parcel?"}))]}}}
        ]}]}]});
        let joined = rows_with_logs(
            &[doc(vec![span]), logs],
            &Pseudonymiser::new([2; 32]),
            PrivacyLevel::Standard,
        );
        let input: Value =
            serde_json::from_str(joined[0].input_json.as_deref().unwrap_or("null")).unwrap();
        assert_eq!(input["messages"][0]["content"], "Where is my parcel?");
    }

    #[test]
    fn semantic_conventions_1_37_carry_no_prompt_and_no_tools() {
        let p = Pseudonymiser::new([2; 32]);
        let plain = rows(
            &doc(vec![counts_only_span("t1", "s1", vec![])]),
            &p,
            PrivacyLevel::Standard,
        );
        let r = &plain[0];
        assert_eq!(
            (r.prompt_name.as_deref(), r.prompt_version.as_deref()),
            (None, None)
        );
        assert!(r.tools_json.is_none());
        assert_eq!(
            r.process_key.as_deref(),
            Some("name:invoice-extract"),
            "the service"
        );
        assert!(r.cost_usd.is_none(), "OTel spans carry no cost");

        let named = rows(
            &doc(vec![counts_only_span(
                "t2",
                "s2",
                vec![
                    kv(
                        "gen_ai.prompt.name",
                        json!({"stringValue": "invoice-fields"}),
                    ),
                    kv("gen_ai.prompt.version", json!({"intValue": "4"})),
                    kv(
                        "gen_ai.tool.definitions",
                        json!({"stringValue": "[{\"type\":\"function\",\"name\":\"lookup\"}]"}),
                    ),
                ],
            )]),
            &p,
            PrivacyLevel::Standard,
        );
        let r = &named[0];
        assert_eq!(r.process_key.as_deref(), Some("prompt:invoice-fields"));
        assert_eq!(r.prompt_version.as_deref(), Some("4"));
        assert!(r.tools_json.as_deref().unwrap().contains("lookup"));

        let langfuse = rows(
            &doc(vec![counts_only_span(
                "t3",
                "s3",
                vec![
                    kv(
                        "langfuse.observation.prompt.name",
                        json!({"stringValue": "triage"}),
                    ),
                    kv(
                        "langfuse.observation.prompt.version",
                        json!({"intValue": 2}),
                    ),
                ],
            )]),
            &p,
            PrivacyLevel::Standard,
        );
        assert_eq!(langfuse[0].process_key.as_deref(), Some("prompt:triage"));
        assert_eq!(langfuse[0].prompt_version.as_deref(), Some("2"));
    }

    fn tree_text(s: &str) -> Value {
        json!({"stringValue": s})
    }

    /// A `gen_ai.choice` body whose message has this content and one OpenAI tool call.
    fn choice_with_call(content: &str) -> Value {
        let call = json!({"kvlistValue": {"values": [
            kv("id", tree_text("c1")),
            kv("type", tree_text("function")),
            kv("function", json!({"kvlistValue": {"values": [
                kv("name", tree_text("lookup_order")),
                kv("arguments", tree_text("{\"order_id\":\"B-1\"}")),
            ]}})),
        ]}});
        let message = json!({"kvlistValue": {"values": [
            kv("content", tree_text(content)),
            kv("tool_calls", json!({"arrayValue": {"values": [call]}})),
        ]}});
        json!({"kvlistValue": {"values": [kv("message", message)]}})
    }

    #[test]
    fn a_choice_with_empty_or_text_content_keeps_its_tool_calls_on_the_span_or_joined() {
        let p = Pseudonymiser::new([2; 32]);
        let want = json!({"tool_calls": [{"id": "c1", "name": "lookup_order",
            "arguments": {"order_id": "B-1"}}]});
        for content in ["", "Let me check the order."] {
            let mut span = counts_only_span("ab12", "cd34", vec![]);
            span["events"] = json!([{"name": "gen_ai.choice", "body": choice_with_call(content)}]);
            let own = &rows(&doc(vec![span]), &p, PrivacyLevel::Standard)[0];
            let logs = json!({"resourceLogs": [{"scopeLogs": [{"logRecords": [
                {"timeUnixNano": "1764500000400000000", "traceId": "ab12", "spanId": "cd34",
                    "eventName": "gen_ai.choice", "body": choice_with_call(content)},
            ]}]}]});
            let joined = &rows_with_logs(
                &[doc(vec![counts_only_span("ab12", "cd34", vec![])]), logs],
                &p,
                PrivacyLevel::Standard,
            )[0];
            for (how, r) in [("span", own), ("joined", joined)] {
                let out: Value =
                    serde_json::from_str(r.output_json.as_deref().unwrap_or("null")).unwrap();
                assert_eq!(out, want, "{how}, content {content:?}");
            }
        }
    }

    #[test]
    fn a_matching_choice_log_fills_the_output_the_span_s_attributes_left_out() {
        let input =
            r#"[{"role":"user","parts":[{"type":"text","content":"Was I charged twice?"}]}]"#;
        let span = counts_only_span(
            "ab12",
            "cd34",
            vec![kv("gen_ai.input.messages", tree_text(input))],
        );
        let content = |t: &str| json!({"kvlistValue": {"values": [kv("content", tree_text(t))]}});
        let choice = json!({"kvlistValue": {"values": [kv("message", content("billing"))]}});
        let logs = json!({"resourceLogs": [{"scopeLogs": [{"logRecords": [
            {"timeUnixNano": "1764500000400000000", "traceId": "ab12", "spanId": "cd34",
                "eventName": "gen_ai.choice", "body": choice},
            {"timeUnixNano": "1764500000000000001", "traceId": "ab12", "spanId": "cd34",
                "eventName": "gen_ai.user.message", "body": content("not read: the span has it")},
        ]}]}]});
        let r = &rows_with_logs(
            &[doc(vec![span]), logs],
            &Pseudonymiser::new([2; 32]),
            PrivacyLevel::Standard,
        )[0];
        assert_eq!(r.output_json.as_deref(), Some("\"billing\""));
        let input: Value = serde_json::from_str(r.input_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            input["messages"],
            json!([{"role": "user", "content": "Was I charged twice?"}])
        );
    }

    #[test]
    fn a_null_prompt_version_gives_way_to_langfuse_s() {
        let span = counts_only_span(
            "t1",
            "s1",
            vec![
                kv("gen_ai.prompt.version", json!({})),
                kv(
                    "langfuse.observation.prompt.version",
                    json!({"intValue": "2"}),
                ),
            ],
        );
        let r = &rows(
            &doc(vec![span]),
            &Pseudonymiser::new([2; 32]),
            PrivacyLevel::Standard,
        )[0];
        assert_eq!(r.prompt_version.as_deref(), Some("2"));
    }
}
