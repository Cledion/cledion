//! OpenTelemetry GenAI spans, read from OTLP JSON files: what a collector's `file` exporter
//! writes (one `ExportTraceServiceRequest` per line, `format: json`, uncompressed or gzipped)
//! or any file holding such requests.
//!
//! A span is a model call when `gen_ai.operation.name` is `chat`, `text_completion` or
//! `generate_content`, or one of litellm's call types (`completion`, `acompletion`,
//! `atext_completion`), which litellm's own `otel` callback writes there. A span that names no
//! operation is a call when OpenLLMetry's `llm.request.type` is `chat` or `completion` (its
//! ollama, cohere and mistralai instrumentations write only that); its content comes from the
//! flattened `gen_ai.prompt.N.*` and `gen_ai.completion.N.*` attributes, and its provider from
//! `gen_ai.system`, lower-cased. A call to an Azure OpenAI endpoint (`server.address` under
//! `openai.azure.com`) that names its provider `openai`, as the official openai instrumentation
//! does, has the provider `azure_openai`. Content comes from the
//! current attributes (`gen_ai.system_instructions`,
//! `gen_ai.input.messages`, `gen_ai.output.messages`, `gen_ai.tool.definitions`), as JSON
//! strings or as OTLP value trees, else from the events of semantic conventions up to 1.36
//! (`gen_ai.system.message`, `gen_ai.user.message`, `gen_ai.choice`, …), on the span or as OTLP
//! log records, or from the attributes of a `gen_ai.client.inference.operation.details` event of
//! later conventions. Content attributes are opt-in in the instrumentation, so a span may carry
//! counts only; it is still a call. A call two tracers recorded, one call span inside the other
//! in one trace (an SDK's own tracing inside an instrumentation's span, an SDK's span inside
//! LangChain's), counts once. So do two root spans of one call that two tracers each started
//! (litellm's instrumentation beside the openai SDK's), when they share a response id, a model and
//! both token counts, start within 5 seconds of each other, and come from one service and two
//! tracers.
//!
//! Log records: Node's official OpenAI instrumentation (`@opentelemetry/instrumentation-openai`
//! 0.24.1, conventions 1.36) writes prompts and replies as log records, not on the span, and a
//! collector writes them to a file of their own (`logs.jsonl`, one `ExportLogsServiceRequest` a
//! line): per-message records for a chat call, and `gen_ai.client.inference.operation.details`
//! records for a Responses API call. [`rows_with_logs`] reads the `gen_ai.*` records of every
//! document and joins each to its span by trace and span id; [`rows`] reads one document's spans
//! alone.
//!
//! What the conventions do not carry, the reader cannot find: 1.37 names no prompt and no
//! prompt version (a span's `gen_ai.prompt.name` and `gen_ai.prompt.version`, or Langfuse's
//! `langfuse.observation.prompt.name` and `.version`, are read when an application sets them),
//! so a process is keyed by its service, `name:<service>`; tool definitions
//! (`gen_ai.tool.definitions`) arrive only in 1.38. [`crate::probe`] names the switch for each.
//!
//! The GenAI conventions are still marked "Development"; the names read here are those of
//! `semantic-conventions-genai` v0.1.0 and of semantic conventions 1.36 to 1.38.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use cledion_redact::PrivacyLevel;
use serde_json::{Map, Value};

use crate::normal::{
    any_tool_call, count, finish, flatten, from_unix_any, from_unix_nanos, input_holding_cache,
    message, message_answer, millis, tool_call, tool_calls_in, tool_calls_output, Call,
};
use crate::{Pseudonymiser, TraceRow};

/// The `gen_ai.*` log records of a set of documents, by (trace id, span id), in time order. A
/// span that takes a key's records removes them, so each record joins one span at most.
type LogIndex = HashMap<(String, String), Vec<Event>>;
type Timed = (i128, usize, Event);

/// The operations that are a model call: the conventions' three, and litellm's call types, which
/// litellm's own `otel` callback writes as the operation (`acompletion`, or `completion` for a
/// sync call). Its child `raw_gen_ai_request` span names no operation, so it is no call.
const CALLS: [&str; 6] = [
    "chat",
    "text_completion",
    "generate_content",
    "completion",
    "acompletion",
    "atext_completion",
];

/// The provider of a call to an Azure OpenAI endpoint (`*.openai.azure.com`), named as the scan
/// names an Azure OpenAI client.
const AZURE_OPENAI: &str = "azure_openai";

/// OpenLLMetry's request types that are a model call. Its ollama, cohere and mistralai
/// instrumentations write `llm.request.type` and no `gen_ai.operation.name`; it is read only when
/// a span names no operation. An `embedding` or `rerank` is no call.
const REQUEST_TYPES: [&str; 2] = ["chat", "completion"];

/// A span's operation, from its attributes: `gen_ai.operation.name`, else OpenLLMetry's
/// `llm.request.type` when it is a model call's.
fn call_operation(attrs: &Map<String, Value>) -> Option<&str> {
    match attrs.get("gen_ai.operation.name").and_then(Value::as_str) {
        Some(op) => Some(op),
        None => attrs
            .get("llm.request.type")
            .and_then(Value::as_str)
            .filter(|t| REQUEST_TYPES.contains(t)),
    }
}

/// OpenLLMetry's flattened messages (`gen_ai.prompt.N.*` or `gen_ai.completion.N.*`: `role`,
/// `content`, `tool_call_id`, and an assistant's `tool_calls.M.id`, `.name` and `.arguments`) as
/// chat messages, in the order of N. Content written as JSON text of content blocks is read as
/// those blocks. A message with neither content nor tool calls is left out.
fn indexed_messages(attrs: &Map<String, Value>, prefix: &str, role: &str) -> Vec<Value> {
    let mut by_index: BTreeMap<usize, Map<String, Value>> = BTreeMap::new();
    for (key, value) in attrs {
        let Some(rest) = key.strip_prefix(prefix).and_then(|r| r.strip_prefix('.')) else {
            continue;
        };
        let Some((n, field)) = rest.split_once('.') else {
            continue;
        };
        if let Ok(n) = n.parse::<usize>() {
            by_index
                .entry(n)
                .or_default()
                .insert(field.to_string(), value.clone());
        }
    }
    by_index
        .into_values()
        .filter_map(|fields| {
            let mut calls: BTreeMap<usize, Map<String, Value>> = BTreeMap::new();
            for (field, value) in &fields {
                let Some((m, part)) = field
                    .strip_prefix("tool_calls.")
                    .and_then(|r| r.split_once('.'))
                else {
                    continue;
                };
                if let Ok(m) = m.parse::<usize>() {
                    calls
                        .entry(m)
                        .or_default()
                        .insert(part.to_string(), value.clone());
                }
            }
            let calls: Vec<Value> = calls
                .into_values()
                .filter_map(|c| {
                    let name = c.get("name").and_then(Value::as_str)?;
                    Some(tool_call(c.get("id"), name, c.get("arguments")))
                })
                .collect();
            let content = match fields.get("content") {
                Some(Value::String(s)) if s.trim().is_empty() => None,
                Some(Value::String(s)) if s.trim_start().starts_with('[') => {
                    match serde_json::from_str::<Value>(s) {
                        Ok(blocks @ Value::Array(_)) => Some(flatten(&blocks)),
                        _ => Some(Value::String(s.clone())),
                    }
                }
                Some(Value::Null) | None => None,
                Some(other) => Some(flatten(other)),
            };
            if content.is_none() && calls.is_empty() {
                return None;
            }
            let role = fields.get("role").and_then(Value::as_str).unwrap_or(role);
            let mut m = message(role, content.unwrap_or(Value::Null));
            if !calls.is_empty() {
                m["tool_calls"] = Value::Array(calls);
            }
            if let Some(id) = fields.get("tool_call_id").filter(|v| !v.is_null()) {
                m["tool_call_id"] = id.clone();
            }
            Some(m)
        })
        .collect()
}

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
                    // A Responses item's link is its `call_id`; its own `id` is the item's.
                    let link = ["call_id", "id"]
                        .iter()
                        .find_map(|k| p.get(*k).filter(|v| !v.is_null()));
                    if let Some(id) = link {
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

/// The event of the later conventions that holds a call's messages in its attributes.
const DETAILS: &str = "gen_ai.client.inference.operation.details";

/// `gen_ai.system_instructions` as text: a list of parts, or a plain value.
fn system_instructions(attrs: &Map<String, Value>) -> Option<String> {
    structured(attrs, "gen_ai.system_instructions").map(|v| match &v {
        Value::Array(_) => crate::normal::text_of(&parts_content(&v)),
        other => crate::normal::text_of(other),
    })
}

/// `gen_ai.output.messages` as the answer: the first message's, else the value as it is.
fn answer_of(v: Value) -> Option<Value> {
    match genai_messages(&v).first() {
        Some(m) => message_answer(m),
        None => Some(v),
    }
}

/// The events of a span that hold its content: (system, messages, output). They are the
/// per-message events of the conventions up to 1.36, or the later conventions'
/// `gen_ai.client.inference.operation.details`, whose attributes hold the messages.
fn legacy_events(events: &[Event]) -> (Option<String>, Vec<Value>, Option<Value>) {
    let mut system = None;
    let mut messages = Vec::new();
    let mut output = None;
    // The output messages of every details record, in order: a streamed Responses call writes
    // one record for each output item.
    let mut details_out: Vec<Value> = Vec::new();
    let mut details_raw: Option<Value> = None;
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
            // The later conventions' one event a call, read as a span's attributes are: Node's
            // OpenAI instrumentation writes a Responses API call's prompt and reply this way, in
            // two records, with an empty body.
            DETAILS => {
                if let Some(s) = system_instructions(a) {
                    system = system.or(Some(s));
                }
                if let Some(v) = structured(a, "gen_ai.input.messages") {
                    messages.extend(genai_messages(&v));
                }
                if let Some(v) = structured(a, "gen_ai.output.messages") {
                    let found = genai_messages(&v);
                    if found.is_empty() {
                        details_raw = details_raw.or(Some(v));
                    } else {
                        details_out.extend(found);
                    }
                }
            }
            _ => {}
        }
    }
    let details = details_answer(&details_out).or(details_raw);
    (system, messages, output.or(details))
}

/// The answer of a call's output messages, from every one of them: their tool calls, in order,
/// when they make any; else their text, one message after another.
fn details_answer(messages: &[Value]) -> Option<Value> {
    if let [one] = messages {
        return message_answer(one);
    }
    let calls: Vec<Value> = messages
        .iter()
        .flat_map(|m| tool_calls_in(m.get("tool_calls")))
        .collect();
    if let Some(calls) = tool_calls_output(calls) {
        return Some(calls);
    }
    let answers: Vec<Value> = messages.iter().filter_map(message_answer).collect();
    match answers.as_slice() {
        [] => None,
        [one] => Some(one.clone()),
        many if many.iter().all(Value::is_string) => Some(Value::String(
            many.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
        )),
        many => Some(Value::Array(many.to_vec())),
    }
}

fn span_call(span: &Value, resource: &Map<String, Value>, logs: &mut LogIndex) -> Option<Call> {
    let attrs = attributes(span.get("attributes"));
    let op = call_operation(&attrs)?;
    if !CALLS.contains(&op) {
        return None;
    }
    // `finish` drops a call without a start time, so such a span stops here, before it takes
    // log records that a later span with the same ids needs.
    // An exporter may write another unit than nanoseconds: the size tells it ([`stamps`]).
    let started = span
        .get("startTimeUnixNano")
        .and_then(from_unix_any)
        .map(|(t, _)| t)?;
    let ended = span
        .get("endTimeUnixNano")
        .and_then(from_unix_any)
        .map(|(t, _)| t);

    let system = system_instructions(&attrs);
    let mut messages = structured(&attrs, "gen_ai.input.messages")
        .map(|v| genai_messages(&v))
        .unwrap_or_default();
    let mut output = structured(&attrs, "gen_ai.output.messages").and_then(answer_of);
    // OpenLLMetry writes the messages flattened, one attribute a field.
    if messages.is_empty() {
        messages = indexed_messages(&attrs, "gen_ai.prompt", "user");
    }
    if output.is_none() {
        output = indexed_messages(&attrs, "gen_ai.completion", "assistant")
            .first()
            .and_then(message_answer);
    }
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
    // `gen_ai.system` comes in its writer's case (OpenLLMetry's `Ollama`, `MistralAI`). The
    // official openai instrumentation names an Azure OpenAI call's provider `openai`: its endpoint
    // tells Azure apart, as the scan tells an Azure client apart.
    let provider = text(&attrs, "gen_ai.provider.name")
        .or_else(|| text(&attrs, "gen_ai.system").map(|s| s.to_ascii_lowercase()));
    let azure = text(&attrs, "server.address").is_some_and(|h| {
        h.trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .ends_with(".openai.azure.com")
    });
    let provider = match provider {
        Some(p) if azure && p == "openai" => Some(AZURE_OPENAI.to_string()),
        None if azure => Some(AZURE_OPENAI.to_string()),
        other => other,
    };
    // The cache counts, under the conventions' names or OpenLLMetry's, inside the input. The
    // tokens written to a cache are `cache_write` as Anthropic's SDK, which traces itself, and the
    // official instrumentation of it write them, and `cache_creation` in the conventions' earlier
    // name; an exporter that flattens names writes either with `_input_tokens`.
    let first_count = |keys: &[&str]| keys.iter().find_map(|k| count(attrs.get(*k)));
    let input = input_holding_cache(
        first_count(&["gen_ai.usage.input_tokens", "gen_ai.usage.prompt_tokens"]),
        first_count(&[
            "gen_ai.usage.cache_read.input_tokens",
            "gen_ai.usage.cache_read_input_tokens",
        ]),
        first_count(&[
            "gen_ai.usage.cache_write.input_tokens",
            "gen_ai.usage.cache_write_input_tokens",
            "gen_ai.usage.cache_creation.input_tokens",
            "gen_ai.usage.cache_creation_input_tokens",
        ]),
    );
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
        provider,
        model: text(&attrs, "gen_ai.response.model")
            .or_else(|| text(&attrs, "gen_ai.request.model")),
        system,
        messages,
        tools: structured(&attrs, "gen_ai.tool.definitions"),
        output,
        tokens_in: input.tokens,
        cache_read_tokens: input.cache_read,
        cache_write_tokens: input.cache_write,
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
    docs_rows(
        std::slice::from_ref(doc),
        &mut LogIndex::new(),
        pseudo,
        level,
    )
    .into_iter()
    .map(|(_, row)| row)
    .collect()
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
    scoped_rows_with_logs(docs, pseudo, level)
        .into_iter()
        .map(|(_, row)| row)
        .collect()
}

/// [`rows_with_logs`], each call with the name of the instrumentation scope its span came from
/// (`scopeSpans[].scope.name`, empty when the file names none): the probe names the content
/// switch of the instrumentation that wrote a call without content.
pub fn scoped_rows_with_logs(
    docs: &[Value],
    pseudo: &Pseudonymiser,
    level: PrivacyLevel,
) -> Vec<(String, TraceRow)> {
    let mut logs = log_index(docs);
    docs_rows(docs, &mut logs, pseudo, level)
}

/// What the call spans of a set of documents say of their start times.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stamps {
    /// Call spans left out: no usable start time (zero, negative, not a number, past any date)
    /// or no span id.
    pub unusable: usize,
    /// Call spans read whose start time is in seconds, milliseconds or microseconds, not the
    /// nanoseconds OTLP names.
    pub other_units: usize,
}

/// The [`Stamps`] of every call span of the documents.
pub fn stamps(docs: &[Value]) -> Stamps {
    let mut out = Stamps::default();
    let spans = docs
        .iter()
        .flat_map(|d| list(d, "resourceSpans"))
        .flat_map(|rs| list(rs, "scopeSpans"))
        .flat_map(|ss| list(ss, "spans"));
    for span in spans.filter(|s| operation(s).is_some_and(|op| CALLS.contains(&op))) {
        let has_id = span
            .get("spanId")
            .and_then(Value::as_str)
            .is_some_and(|id| !id.trim().is_empty());
        match span.get("startTimeUnixNano").and_then(from_unix_any) {
            Some((_, nanos)) if has_id => out.other_units += usize::from(!nanos),
            _ => out.unusable += 1,
        }
    }
    out
}

/// A span's operation as [`call_operation`] reads it, without building its attributes.
fn operation(span: &Value) -> Option<&str> {
    fn value<'a>(span: &'a Value, key: &str) -> Option<&'a str> {
        list(span, "attributes")
            .find(|kv| kv.get("key").and_then(Value::as_str) == Some(key))?
            .get("value")?
            .get("stringValue")?
            .as_str()
    }
    value(span, "gen_ai.operation.name")
        .or_else(|| value(span, "llm.request.type").filter(|t| REQUEST_TYPES.contains(t)))
}

/// The calls of every span of the documents, a call recorded by two tracers counted once. Two
/// tracers of one call (an SDK's own tracing inside an instrumentation's span, an SDK's span
/// inside LangChain's) write one call span inside the other, in one trace and one process: a call
/// span joins the nearest call span above it, through any spans between, when both come from the
/// same service (`service.name`) and it is that span's only call child of that service, and so up
/// the chain ([`merged`]). A call span with two or more such call children is a wrapper of several
/// calls: each child's chain is a call of its own, and the wrapper, with the chain above it, is
/// not counted. Two tracers that each start a trace of their own (litellm's instrumentation beside
/// the openai SDK's) write two root spans: those join by the second key ([`join_twins`]). Call
/// spans side by side, in separate traces, or of two services stay separate.
fn docs_rows(
    docs: &[Value],
    logs: &mut LogIndex,
    pseudo: &Pseudonymiser,
    level: PrivacyLevel,
) -> Vec<(String, TraceRow)> {
    let mut resources: Vec<Map<String, Value>> = Vec::new();
    // Each span with its resource and the name of the tracer (instrumentation scope) that wrote it.
    let mut spans: Vec<(usize, &str, &Value)> = Vec::new();
    for doc in docs {
        for rs in list(doc, "resourceSpans") {
            resources.push(attributes(
                rs.get("resource").and_then(|r| r.get("attributes")),
            ));
            for ss in list(rs, "scopeSpans") {
                let scope = ss
                    .get("scope")
                    .and_then(|s| s.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                for span in list(ss, "spans") {
                    spans.push((resources.len() - 1, scope, span));
                }
            }
        }
    }
    // Every span's parent, and which spans are calls, by (trace id, span id).
    let parents: HashMap<(String, String), String> = spans
        .iter()
        .map(|(_, _, s)| {
            let parent = s
                .get("parentSpanId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            (ids_of(s), parent)
        })
        .collect();
    let calls: HashSet<(String, String)> = spans
        .iter()
        .filter(|(_, _, s)| operation(s).is_some_and(|op| CALLS.contains(&op)))
        .map(|(_, _, s)| ids_of(s))
        .collect();
    // The nearest call span above a span, through any spans between.
    let nearest = |key: &(String, String)| -> Option<(String, String)> {
        let mut at = key.clone();
        for _ in 0..256 {
            let parent = parents.get(&at).filter(|p| !p.is_empty())?;
            at = (at.0.clone(), parent.clone());
            if calls.contains(&at) {
                return Some(at);
            }
        }
        None
    };
    // The process of each call span: its resource's `service.name`. Two tracers of one call write
    // from one process; a call span under another service's is that service's own call.
    let service: HashMap<(String, String), Option<&str>> = spans
        .iter()
        .map(|(r, _, s)| {
            let name = resources[*r].get("service.name").and_then(Value::as_str);
            (ids_of(s), name)
        })
        .collect();
    let same_process =
        |a: &(String, String), b: &(String, String)| service.get(a) == service.get(b);
    // How many call spans of its process have each call span as the nearest call above them.
    let mut children: HashMap<(String, String), usize> = HashMap::new();
    for key in &calls {
        if let Some(above) = nearest(key).filter(|above| same_process(key, above)) {
            *children.entry(above).or_default() += 1;
        }
    }
    // The top of a span's chain, up through each call span of its process it is the only call
    // child of, and how many call spans of the chain are above it.
    let chain = |key: &(String, String)| -> ((String, String), usize) {
        let mut top = key.clone();
        let mut depth = 0;
        while depth < 256 {
            match nearest(&top) {
                Some(above) if children.get(&above) == Some(&1) && same_process(&top, &above) => {
                    top = above;
                    depth += 1;
                }
                _ => break,
            }
        }
        (top, depth)
    };
    // The chains that hold a wrapper of several calls: no call of their own.
    let wrappers: HashSet<(String, String)> = children
        .iter()
        .filter(|(_, n)| **n >= 2)
        .map(|(key, _)| chain(key).0)
        .collect();
    // Each group: the calls of one chain, with each one's depth; a group by its outermost span.
    let mut groups: Vec<Vec<(usize, Call, Twin)>> = Vec::new();
    let mut group_of: HashMap<(String, String), usize> = HashMap::new();
    for (r, scope, span) in &spans {
        let key = ids_of(span);
        if !calls.contains(&key) {
            continue;
        }
        let (root, depth) = chain(&key);
        if wrappers.contains(&root) {
            continue;
        }
        let Some(call) = span_call(span, &resources[*r], logs) else {
            continue;
        };
        let twin = Twin {
            response_id: text(&attributes(span.get("attributes")), "gen_ai.response.id"),
            scopes: BTreeSet::from([scope.to_string()]),
            service: text(&resources[*r], "service.name"),
            scope: scope.to_string(),
        };
        // An outermost span opens its own group, unless a nested one opened it first; a nested one
        // joins its outermost span's group. Two outermost spans of one id stay two calls.
        let joined = group_of
            .get(&root)
            .copied()
            .filter(|g| depth > 0 || groups[*g].iter().all(|(d, ..)| *d > 0));
        match joined {
            Some(g) => groups[g].push((depth, call, twin)),
            None => {
                groups.push(vec![(depth, call, twin)]);
                group_of.entry(root).or_insert(groups.len() - 1);
            }
        }
    }
    let chains: Vec<(Call, Twin)> = groups
        .into_iter()
        .map(|g| {
            // The chain's response id is any of its spans', its tracers all of theirs, its service
            // and the tracer the probe names it by the outermost span's.
            let mut twin = Twin::default();
            let outermost = g.iter().min_by_key(|(d, ..)| *d).map(|(_, _, t)| t);
            twin.service = outermost.and_then(|t| t.service.clone());
            twin.scope = outermost.map(|t| t.scope.clone()).unwrap_or_default();
            for (_, _, t) in &g {
                twin.response_id = twin.response_id.take().or_else(|| t.response_id.clone());
                twin.scopes.extend(t.scopes.iter().cloned());
            }
            let calls = g.into_iter().map(|(d, c, _)| (d, c)).collect();
            (merged(calls), twin)
        })
        .collect();
    join_twins(chains)
        .into_iter()
        .filter_map(|(scope, c)| finish(c, pseudo, level).map(|row| (scope, row)))
        .collect()
}

/// What the second key compares of a call: its response id, the tracers (instrumentation scopes)
/// that wrote its spans, and its service. With them, the tracer of its outermost span, which the
/// probe names the call's tracer by (not compared).
#[derive(Debug, Default)]
struct Twin {
    response_id: Option<String>,
    scopes: BTreeSet<String>,
    service: Option<String>,
    scope: String,
}

/// How far apart two records of one call may start: two tracers record the same request.
const TWIN_NANOS: i128 = 5_000_000_000;

/// A model name as the second key compares it: lower case, without a provider path.
fn model_key(model: &str) -> String {
    let m = model.to_ascii_lowercase();
    m.rsplit('/').next().unwrap_or(&m).to_string()
}

/// The second key: two calls that two tracers recorded side by side, as two root spans
/// (litellm's instrumentation beside the openai SDK's), are one call when they share a response id
/// (`gen_ai.response.id`), a model and both token counts, start within 5 seconds of each other,
/// come from one service, and were written by different tracers. Some OpenAI-compatible servers
/// answer every call with one id, so the id alone never joins two calls: the counts, the time and
/// the tracers keep real calls apart, and one tracer never records one call twice. Each call joins
/// the nearest twin in time first, and never a twin from a tracer it holds already. Joined as
/// [`merged`] joins a chain, the later-starting twin as the inner call: the earlier call's name
/// and times, the later one's ids (the call made inside the other ends, and is written, first, so
/// a read that saw it alone stored it under those ids and a read of both fills that row), the
/// numbers of the one that has them, the content of either. Each call comes with the tracer the
/// probe names it by: a joined call's is the earlier call's, as its name is.
fn join_twins(chains: Vec<(Call, Twin)>) -> Vec<(String, Call)> {
    /// Service, response id, model, input and output tokens.
    type Key = (Option<String>, String, String, i64, i64);
    /// Calls as (start, index), in start order.
    type Starts = Vec<(i128, usize)>;
    /// The calls of one key by the tracers that wrote them.
    type ByTracers = BTreeMap<Vec<String>, Starts>;
    let start = |i: usize| chains[i].0.started_at.map(|t| t.unix_timestamp_nanos());
    // The calls that could be twins, by key, then by the set of tracers that wrote them.
    let mut keyed: HashMap<Key, ByTracers> = HashMap::new();
    for (i, (call, twin)) in chains.iter().enumerate() {
        let (Some(id), Some(model), Some(tin), Some(tout), Some(at)) = (
            twin.response_id.clone(),
            call.model.as_deref().map(model_key),
            call.tokens_in,
            call.tokens_out,
            start(i),
        ) else {
            continue;
        };
        let by_tracers = keyed
            .entry((twin.service.clone(), id, model, tin, tout))
            .or_default();
        let tracers: Vec<String> = twin.scopes.iter().cloned().collect();
        by_tracers.entry(tracers).or_default().push((at, i));
    }
    // Each call's nearest earlier and later call of other tracers under its key: the pairs to try.
    let mut pairs: Vec<(i128, usize, usize)> = Vec::new();
    for by_tracers in keyed.values_mut().filter(|b| b.len() > 1) {
        by_tracers.values_mut().for_each(|v| v.sort_unstable());
        let sets: Vec<(&Vec<String>, &Starts)> = by_tracers.iter().collect();
        for (a, (tracers_a, calls_a)) in sets.iter().enumerate() {
            for (tracers_b, calls_b) in &sets[a + 1..] {
                if tracers_a.iter().any(|t| tracers_b.contains(t)) {
                    continue;
                }
                for &(at, i) in calls_a.iter() {
                    let k = calls_b.partition_point(|(bt, _)| *bt < at);
                    for &(bt, j) in calls_b[k.saturating_sub(1)..calls_b.len().min(k + 1)].iter() {
                        let gap = (bt - at).abs();
                        if gap <= TWIN_NANOS {
                            pairs.push((gap, i.min(j), i.max(j)));
                        }
                    }
                }
            }
        }
    }
    pairs.sort_unstable();
    pairs.dedup();
    // Join the nearest pairs first; a joined call holds its tracers and its first and last start.
    let mut root: Vec<usize> = (0..chains.len()).collect();
    let mut tracers: Vec<BTreeSet<String>> = chains.iter().map(|(_, t)| t.scopes.clone()).collect();
    let mut span: Vec<(i128, i128)> = (0..chains.len())
        .map(|i| start(i).map_or((0, 0), |t| (t, t)))
        .collect();
    fn find(root: &mut [usize], mut i: usize) -> usize {
        while root[i] != i {
            root[i] = root[root[i]];
            i = root[i];
        }
        i
    }
    for (_, i, j) in pairs {
        let (ri, rj) = (find(&mut root, i), find(&mut root, j));
        let (lo, hi) = (span[ri].0.min(span[rj].0), span[ri].1.max(span[rj].1));
        if ri == rj || !tracers[ri].is_disjoint(&tracers[rj]) || hi - lo > TWIN_NANOS {
            continue;
        }
        root[rj] = ri;
        let moved = std::mem::take(&mut tracers[rj]);
        tracers[ri].extend(moved);
        span[ri] = (lo, hi);
    }
    let mut joined: Vec<Vec<(usize, Call, String)>> = Vec::new();
    let mut slot: HashMap<usize, usize> = HashMap::new();
    for (i, (call, twin)) in chains.into_iter().enumerate() {
        let r = find(&mut root, i);
        let at = slot.entry(r).or_insert_with(|| {
            joined.push(Vec::new());
            joined.len() - 1
        });
        joined[*at].push((0, call, twin.scope));
    }
    joined
        .into_iter()
        .map(|mut twins| {
            if twins.len() > 1 {
                // The earlier call stands as the outermost (its name and times), the later as the
                // inner call, whose ids key the pair.
                twins.sort_by_key(|(_, c, _)| c.started_at);
                for (depth, ..) in twins.iter_mut().skip(1) {
                    *depth = 1;
                }
            }
            let scope = twins.first().map(|(.., s)| s.clone()).unwrap_or_default();
            let calls = twins.into_iter().map(|(d, c, _)| (d, c)).collect();
            (scope, merged(calls))
        })
        .collect()
}

/// One call from the spans two or more tracers wrote of it: the innermost call span's ids, the
/// outermost span's name, times and status, the model of the innermost span that has one, each
/// token count from the innermost span that has it, and the content of the innermost span that
/// has it. A call is an error when any of its spans is.
fn merged(mut members: Vec<(usize, Call)>) -> Call {
    members.sort_by_key(|(depth, _)| std::cmp::Reverse(*depth));
    let Some((_, mut out)) = members.pop() else {
        return Call::default();
    };
    if members.is_empty() {
        return out;
    }
    let inner: Vec<&Call> = members.iter().map(|(_, c)| c).chain([&out]).collect();
    let model = inner.iter().find_map(|c| c.model.clone());
    let provider = inner.iter().find_map(|c| c.provider.clone());
    // Each count from the innermost span that has it: an inner span with no output count leaves
    // the outer one's.
    let tokens_in = inner.iter().find_map(|c| c.tokens_in);
    let tokens_out = inner.iter().find_map(|c| c.tokens_out);
    let cache_read = inner.iter().find_map(|c| c.cache_read_tokens);
    let cache_write = inner.iter().find_map(|c| c.cache_write_tokens);
    // The innermost call span ends, and is written, first: keyed by its ids, the call reads the
    // same whether a read saw it alone or with the spans above it, and the store keeps one row.
    let (trace_id, span_id) = (inner[0].trace_id.clone(), inner[0].span_id.clone());
    let cost = inner.iter().find_map(|c| c.cost_usd);
    let system = inner.iter().find_map(|c| c.system.clone());
    let messages = inner
        .iter()
        .find(|c| !c.messages.is_empty())
        .map(|c| c.messages.clone())
        .unwrap_or_default();
    let tools = inner.iter().find_map(|c| c.tools.clone());
    let output = inner.iter().find_map(|c| c.output.clone());
    let prompt_name = inner.iter().find_map(|c| c.prompt_name.clone());
    let prompt_version = inner.iter().find_map(|c| c.prompt_version.clone());
    let user = inner.iter().find_map(|c| c.user.clone());
    let session = inner.iter().find_map(|c| c.session.clone());
    let is_error = inner.iter().any(|c| c.is_error);
    out.trace_id = trace_id;
    out.span_id = span_id;
    out.model = model;
    out.provider = provider;
    out.tokens_in = tokens_in;
    out.tokens_out = tokens_out;
    out.cache_read_tokens = cache_read;
    out.cache_write_tokens = cache_write;
    out.cost_usd = cost;
    out.system = system;
    out.messages = messages;
    out.tools = tools;
    out.output = output;
    out.prompt_name = prompt_name;
    out.prompt_version = prompt_version;
    out.user = user;
    out.session = session;
    out.is_error = is_error;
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

    /// The official openai instrumentation names an Azure OpenAI call's provider `openai`; the
    /// call's endpoint, `server.address`, tells Azure apart, as the scan tells an Azure client
    /// apart. Only a host under `openai.azure.com` does.
    #[test]
    fn an_azure_openai_endpoint_names_the_provider() {
        let at = |span: &str, host: &str| {
            counts_only_span(
                "t1",
                span,
                vec![kv("server.address", json!({"stringValue": host}))],
            )
        };
        let d = doc(vec![
            at("a1", "my-resource.openai.azure.com"),
            at("a2", "My-Resource.OpenAI.Azure.com"),
            at("a3", "api.openai.com"),
            at("a4", "my-resource.openai.azure.com.example.test"),
        ]);
        let rows = rows(&d, &Pseudonymiser::new([2; 32]), PrivacyLevel::Standard);
        let provider = |span: &str| {
            rows.iter()
                .find(|r| r.external_span_id == span)
                .and_then(|r| r.provider.as_deref())
        };
        assert_eq!(provider("a1"), Some("azure_openai"));
        assert_eq!(provider("a2"), Some("azure_openai"));
        assert_eq!(provider("a3"), Some("openai"));
        assert_eq!(provider("a4"), Some("openai"));
    }

    /// A span's start time is read by its size: seconds, milliseconds, microseconds or
    /// nanoseconds since 1970, a whole or a fractional number, or text. A call whose start time is
    /// zero, negative, not a number or past any date, or whose span id is missing, is left out;
    /// those are counted, and so are the calls stamped in another unit than nanoseconds.
    #[test]
    fn start_times_are_read_by_their_size_and_the_unusable_are_counted() {
        let at = |span: &str, start: Value| {
            let mut s = counts_only_span("t1", span, Vec::new());
            s["startTimeUnixNano"] = start;
            s.as_object_mut().unwrap().remove("endTimeUnixNano");
            s
        };
        let d = doc(vec![
            at("n1", json!("1764500000000000000")),
            at("n2", json!(1.7645e18)),
            at("u1", json!("1764500000000000")),
            at("m1", json!(1_764_500_000_000_i64)),
            at("s1", json!(1_764_500_000.5)),
            at("z1", json!("0")),
            at("z2", json!(-5)),
            at("z3", json!("yesterday")),
            at("z4", json!("9".repeat(30))),
            at("", json!("1764500000000000000")),
        ]);
        let rows = rows(&d, &Pseudonymiser::new([2; 32]), PrivacyLevel::Standard);
        let mut read: Vec<(&str, &str)> = rows
            .iter()
            .map(|r| (r.external_span_id.as_str(), r.started_at.as_str()))
            .collect();
        read.sort();
        let second = "2025-11-30T10:53:20Z";
        assert_eq!(
            read,
            [
                ("m1", second),
                ("n1", second),
                ("n2", second),
                ("s1", "2025-11-30T10:53:20.5Z"),
                ("u1", second)
            ]
        );
        assert_eq!(
            stamps(std::slice::from_ref(&d)),
            Stamps {
                unusable: 5,
                other_units: 3
            }
        );
    }
}
