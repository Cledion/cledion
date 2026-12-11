//! The one shape every connector maps a model call to before it becomes a [`TraceRow`]: chat
//! messages as `{role, content}`, tools, output, counts. [`finish`] does what every source
//! needs the same way: it redacts the text, replaces user and session ids with the split group,
//! finds the process key and the provider.
//!
//! Stored input is always `{"messages": [...]}` (plus `"tools"` when there are any), with the
//! system instructions as the first message, so the card, the test-set builder and the preview
//! read every source alike.

use cledion_redact::PrivacyLevel;
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::{process_key, provider_of, scrub, scrub_json, Pseudonymiser, TraceRow};

/// One model call as a connector read it, before redaction.
#[derive(Debug, Default, Clone)]
pub struct Call {
    pub trace_id: String,
    pub span_id: String,
    pub prompt_name: Option<String>,
    pub prompt_version: Option<String>,
    /// The trace's or span's name, used as the process key when there is no prompt name.
    pub name: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    /// System instructions the source keeps apart from the messages.
    pub system: Option<String>,
    /// `{role, content}` objects; `content` a string or the source's content blocks.
    pub messages: Vec<Value>,
    pub tools: Option<Value>,
    pub output: Option<Value>,
    pub tokens_in: Option<i64>,
    pub cache_read_tokens: Option<i64>,
    pub cache_write_tokens: Option<i64>,
    pub tokens_out: Option<i64>,
    pub cost_usd: Option<f64>,
    pub latency_ms: Option<i64>,
    pub is_error: bool,
    /// Raw ids, only ever hashed into the split group.
    pub user: Option<String>,
    pub session: Option<String>,
    pub started_at: Option<OffsetDateTime>,
}

/// A chat message with this role and content.
pub fn message(role: &str, content: Value) -> Value {
    json!({"role": role, "content": content})
}

/// Keeps a source message's `tool_calls` (an assistant's calls) and `tool_call_id` (the call a
/// tool's result answers) on the stored message, so an agent's history can be replayed.
pub fn with_tool_links(mut stored: Value, source: &Value) -> Value {
    for key in ["tool_calls", "tool_call_id"] {
        if let Some(v) = source.get(key).filter(|v| !v.is_null()) {
            stored[key] = v.clone();
        }
    }
    stored
}

/// One tool call in the shape the test sets read (`cledion-datasets`' answers): `{id, name,
/// arguments}`, the id a string or null, the arguments always an object: JSON text is parsed,
/// blank or missing arguments are `{}`, and any other value is kept under `raw`. JSON text that
/// is not an object stays JSON under `raw`, so the redactor still masks a secret-named key in it.
pub fn tool_call(id: Option<&Value>, name: &str, arguments: Option<&Value>) -> Value {
    let arguments = match arguments {
        Some(Value::Object(o)) => Value::Object(o.clone()),
        Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
            Ok(Value::Object(o)) => Value::Object(o),
            Ok(other) => json!({ "raw": other }),
            Err(_) if s.trim().is_empty() => json!({}),
            Err(_) => json!({ "raw": s }),
        },
        Some(Value::Null) | None => json!({}),
        Some(other) => json!({ "raw": other }),
    };
    let id = match id {
        Some(Value::String(s)) if !s.is_empty() => Value::String(s.clone()),
        Some(Value::Number(n)) => Value::String(n.to_string()),
        _ => Value::Null,
    };
    json!({"id": id, "name": name, "arguments": arguments})
}

/// An answer that calls tools: `{"tool_calls": [...]}`; `None` when there are none.
pub fn tool_calls_output(calls: Vec<Value>) -> Option<Value> {
    (!calls.is_empty()).then(|| json!({ "tool_calls": calls }))
}

/// The calls of a `tool_calls` list in the shape of [`tool_call`]; calls of no known shape are
/// left out.
pub fn tool_calls_in(calls: Option<&Value>) -> Vec<Value> {
    calls
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(any_tool_call)
        .collect()
}

/// One tool call in any source's shape: OpenAI's `function`, Anthropic's `tool_use` block,
/// Converse's `toolUse`, Gemini's `functionCall`, OpenTelemetry's `tool_call` part, Datadog's
/// `type: "function"` call (its id under `tool_id`), or ours.
pub fn any_tool_call(c: &Value) -> Option<Value> {
    if let Some(f) = c.get("function").filter(|f| f.is_object()) {
        return Some(tool_call(
            c.get("id"),
            f.get("name")?.as_str()?,
            f.get("arguments"),
        ));
    }
    if let Some(u) = c.get("toolUse") {
        return Some(tool_call(
            u.get("toolUseId"),
            u.get("name")?.as_str()?,
            u.get("input"),
        ));
    }
    if let Some(f) = c.get("functionCall") {
        return Some(tool_call(
            f.get("id"),
            f.get("name")?.as_str()?,
            f.get("args"),
        ));
    }
    match c.get("type").and_then(Value::as_str) {
        Some("tool_use") => Some(tool_call(
            c.get("id"),
            c.get("name")?.as_str()?,
            c.get("input"),
        )),
        // OpenTelemetry's part, as Node's OpenAI instrumentation writes a Responses item: the
        // item's `call_id`, which a tool's result names, before the item's own `id`.
        Some("tool_call") => Some(tool_call(
            c.get("call_id")
                .filter(|v| !v.is_null())
                .or_else(|| c.get("id")),
            c.get("name")?.as_str()?,
            c.get("arguments"),
        )),
        Some("function") => Some(tool_call(
            c.get("tool_id").or_else(|| c.get("id")),
            c.get("name")?.as_str()?,
            c.get("arguments"),
        )),
        None if c.get("arguments").is_some() => Some(tool_call(
            c.get("id"),
            c.get("name")?.as_str()?,
            c.get("arguments"),
        )),
        _ => None,
    }
}

fn is_call_block(b: &Value) -> bool {
    b.get("toolUse").is_some()
        || b.get("functionCall").is_some()
        || matches!(
            b.get("type").and_then(Value::as_str),
            Some("tool_use" | "tool_call")
        )
}

/// The members an assistant message may hold beside its calls: an object with any other member
/// is the application's own JSON, even when one of its members is named `tool_calls`.
const MESSAGE_MEMBERS: [&str; 8] = [
    "role",
    "content",
    "tool_calls",
    "function_call",
    "refusal",
    "name",
    "annotations",
    "audio",
];

/// The calls an answer makes, whatever shape the source wrote them in (an assistant message with
/// `tool_calls`, a list of OpenAI calls, content blocks or parts); none when it is not a tool-call
/// envelope.
fn answer_calls(output: &Value) -> Vec<Value> {
    match output {
        Value::Object(o) if o.keys().all(|k| MESSAGE_MEMBERS.contains(&k.as_str())) => {
            tool_calls_in(o.get("tool_calls"))
        }
        Value::Array(items) if items.iter().all(|c| c.get("function").is_some()) => {
            items.iter().filter_map(any_tool_call).collect()
        }
        Value::Array(items) if items.iter().any(is_call_block) => items
            .iter()
            .filter(|b| is_call_block(b))
            .filter_map(any_tool_call)
            .collect(),
        _ => Vec::new(),
    }
}

/// An answer that calls tools as `{"tool_calls": [{id, name, arguments}]}`, whatever shape the
/// source wrote it in; any other answer stays as it is.
pub fn normal_answer(output: Value) -> Value {
    tool_calls_output(answer_calls(&output)).unwrap_or(output)
}

/// What an assistant message answered: its tool calls when it made any, whatever its content
/// beside them, else its content; `None` when it holds neither.
pub fn message_answer(m: &Value) -> Option<Value> {
    tool_calls_output(tool_calls_in(m.get("tool_calls")))
        .or_else(|| m.get("content").filter(|c| !c.is_null()).map(flatten))
}

/// An answer the source recorded as text: its tool calls when the whole text is a tool-call
/// envelope that makes calls, else the text as written, even when it looks like JSON or has a
/// `tool_calls` member (only a JSON process's answer is parsed, when the test set is made). Any
/// other value stays as it is.
pub fn recorded_answer(v: &Value) -> Value {
    if let Value::String(s) = v {
        if let Ok(parsed @ (Value::Array(_) | Value::Object(_))) = serde_json::from_str(s) {
            if let Some(calls) = tool_calls_output(answer_calls(&parsed)) {
                return calls;
            }
        }
    }
    v.clone()
}

/// Content blocks that are all text become one string; anything else stays as it is.
pub fn flatten(content: &Value) -> Value {
    let Value::Array(blocks) = content else {
        return content.clone();
    };
    let texts: Option<Vec<&str>> = blocks
        .iter()
        .map(|b| match b {
            Value::String(s) => Some(s.as_str()),
            Value::Object(o) => {
                let kind = o.get("type").and_then(Value::as_str).unwrap_or("text");
                if kind == "text" {
                    o.get("text").and_then(Value::as_str)
                } else {
                    None
                }
            }
            _ => None,
        })
        .collect();
    match texts {
        Some(t) if !t.is_empty() => Value::String(t.join("\n")),
        _ => content.clone(),
    }
}

/// The text of a value: a string as it is, content blocks joined, anything else as JSON.
pub fn text_of(v: &Value) -> String {
    match flatten(v) {
        Value::String(s) => s,
        other => other.to_string(),
    }
}

/// Milliseconds between two instants, when the end is not before the start; the order is
/// checked before the duration is cut to whole milliseconds.
pub fn millis(start: OffsetDateTime, end: OffsetDateTime) -> Option<i64> {
    (end >= start).then(|| (end - start).whole_milliseconds() as i64)
}

/// An instant from Unix nanoseconds, which sources often send as a decimal string.
pub fn from_unix_nanos(v: &Value) -> Option<OffsetDateTime> {
    let n: i128 = match v {
        Value::String(s) => s.trim().parse().ok()?,
        Value::Number(n) => n.as_i64().map(i128::from)?,
        _ => return None,
    };
    if n <= 0 {
        return None;
    }
    OffsetDateTime::from_unix_timestamp_nanos(n).ok()
}

/// An instant from a Unix time whose unit its size tells: seconds, milliseconds, microseconds or
/// nanoseconds since 1970 (below 10^11, 10^14 and 10^17, as Datadog's reader reads one), a
/// number, whole or not, or the same as text; with whether it was in nanoseconds. A whole number
/// is read exactly. `None` at or before 1970, past any date, or for anything else. Nanoseconds
/// before March 1973 would be read as microseconds; no trace is that old.
pub fn from_unix_any(v: &Value) -> Option<(OffsetDateTime, bool)> {
    let per_unit = |magnitude: f64| -> i128 {
        if magnitude < 1e11 {
            1_000_000_000
        } else if magnitude < 1e14 {
            1_000_000
        } else if magnitude < 1e17 {
            1_000
        } else {
            1
        }
    };
    let whole = match v {
        Value::String(s) => s.trim().parse::<i128>().ok(),
        Value::Number(n) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from)),
        _ => return None,
    };
    let (nanos, unit) = match whole {
        Some(n) if n <= 0 => return None,
        Some(n) => {
            let unit = per_unit(n as f64);
            (n.checked_mul(unit)?, unit)
        }
        None => {
            let x = match v {
                Value::String(s) => s.trim().parse::<f64>().ok()?,
                Value::Number(n) => n.as_f64()?,
                _ => return None,
            };
            if !(x.is_finite() && x > 0.0) {
                return None;
            }
            let unit = per_unit(x);
            let nanos = (x * unit as f64).round();
            if nanos >= i128::MAX as f64 {
                return None;
            }
            (nanos as i128, unit)
        }
    };
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .map(|t| (t, unit == 1))
}

/// An instant from RFC 3339, or from an ISO time without an offset (read as UTC), as some
/// sources write it.
pub fn parse_time(s: &str) -> Option<OffsetDateTime> {
    let s = s.trim();
    OffsetDateTime::parse(s, &Rfc3339)
        .ok()
        .or_else(|| OffsetDateTime::parse(&format!("{s}Z"), &Rfc3339).ok())
        .or_else(|| OffsetDateTime::parse(&s.replacen(' ', "T", 1), &Rfc3339).ok())
        .or_else(|| OffsetDateTime::parse(&format!("{}Z", s.replacen(' ', "T", 1)), &Rfc3339).ok())
}

/// A count that may come as a number or a numeric string.
pub fn count(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// A non-negative whole count, as a number or a numeric string; `None` for anything else.
pub fn strict_count(v: &Value) -> Option<i64> {
    let n = match v {
        Value::Number(n) => n.as_i64()?,
        Value::String(s) => s.trim().parse().ok()?,
        _ => return None,
    };
    (n >= 0).then_some(n)
}

/// The sum of the counts a source gives for one direction (input with its cache reads and
/// writes), each read as a [`strict_count`]: an absent or null part is skipped, and any other
/// part that is not a count makes the sum missing, never partial. `Some(None)` when there is no
/// sum, and `None` when the parts overflow, which refuses the row.
pub fn count_sum(parts: &[Option<&Value>]) -> Option<Option<i64>> {
    let mut sum: Option<i64> = None;
    for part in parts.iter().flatten().filter(|v| !v.is_null()) {
        let Some(n) = strict_count(part) else {
            return Some(None);
        };
        sum = Some(sum.unwrap_or(0).checked_add(n)?);
    }
    Some(sum)
}

/// An input count and its cache counts.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct Input {
    pub tokens: Option<i64>,
    pub cache_read: Option<i64>,
    pub cache_write: Option<i64>,
}

/// The input of a source that counts cache reads and writes apart from it: `tokens` adds the
/// three ([`count_sum`]), and each cache count is kept as it is; all three are missing when the
/// sum is. `None` when the parts overflow, which refuses the row.
pub fn input_with_cache(
    input: Option<&Value>,
    read: Option<&Value>,
    write: Option<&Value>,
) -> Option<Input> {
    let tokens = count_sum(&[input, read, write])?;
    let part = |v: Option<&Value>| tokens.and(v.and_then(strict_count));
    Some(Input {
        tokens,
        cache_read: part(read),
        cache_write: part(write),
    })
}

/// The input of a source whose input count should hold its cache reads and writes: OpenTelemetry's
/// conventions ask it of `gen_ai.usage.input_tokens`, and OpenAI's counts and Datadog's
/// `input_tokens` do; Anthropic's API counts them apart, and some instrumentations pass that on.
/// An input smaller than its cache reads and writes together cannot hold them, so they are added
/// to it; any other input is taken to hold them. A cache count is kept only beside an input count,
/// and a negative count is no count. Known limit: an input counted apart that is still as large as
/// its cache is read as holding it, so the cache is not added.
pub fn input_holding_cache(input: Option<i64>, read: Option<i64>, write: Option<i64>) -> Input {
    let valid = |n: Option<i64>| n.filter(|n| *n >= 0);
    let (Some(input), read, write) = (valid(input), valid(read), valid(write)) else {
        return Input::default();
    };
    let Some(cache) = read.unwrap_or(0).checked_add(write.unwrap_or(0)) else {
        return Input::default();
    };
    let tokens = if input < cache {
        input.checked_add(cache)
    } else {
        Some(input)
    };
    match tokens {
        Some(_) => Input {
            tokens,
            cache_read: read,
            cache_write: write,
        },
        None => Input::default(),
    }
}

/// Redacts and pseudonymises a call into a row, its names too: they become the process key,
/// which reaches the card prompt, the test set's manifest and the report. `None` without a
/// start time or an id.
pub fn finish(call: Call, pseudo: &Pseudonymiser, level: PrivacyLevel) -> Option<TraceRow> {
    let started = call.started_at?;
    if call.span_id.trim().is_empty() {
        return None;
    }
    let mut redactions = 0u32;

    let mut messages: Vec<Value> = call
        .messages
        .iter()
        .map(|m| {
            let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
            with_tool_links(
                message(role, flatten(m.get("content").unwrap_or(&Value::Null))),
                m,
            )
        })
        .collect();
    let has_system = messages
        .iter()
        .any(|m| matches!(m["role"].as_str(), Some("system" | "developer")));
    if let Some(s) = call.system.as_deref().filter(|s| !s.trim().is_empty()) {
        if !has_system {
            messages.insert(0, message("system", Value::String(s.to_string())));
        }
    }
    let system_raw: Vec<String> = messages
        .iter()
        .filter(|m| matches!(m["role"].as_str(), Some("system" | "developer")))
        .map(|m| text_of(&m["content"]))
        .collect();
    let system_text =
        (!system_raw.is_empty()).then(|| scrub(&system_raw.join("\n"), level, &mut redactions));

    let tools = call
        .tools
        .filter(|t| !t.is_null() && t.as_array().is_none_or(|a| !a.is_empty()));
    let input = if messages.is_empty() {
        None
    } else {
        let mut o = json!({ "messages": messages });
        if let Some(t) = &tools {
            o["tools"] = t.clone();
        }
        Some(o)
    };
    let input_json = input.map(|v| scrub_json(v, level, &mut redactions));
    let tools_json = tools.map(|t| scrub_json(t, level, &mut redactions));
    let output_json = call
        .output
        .filter(|v| !v.is_null())
        .map(normal_answer)
        .map(|v| scrub_json(v, level, &mut redactions));

    let prompt_name = call.prompt_name.map(|s| scrub(&s, level, &mut redactions));
    let prompt_version = call
        .prompt_version
        .map(|s| scrub(&s, level, &mut redactions));
    let name = call.name.map(|s| scrub(&s, level, &mut redactions));
    let key = process_key(
        prompt_name.as_deref(),
        name.as_deref(),
        system_text.as_deref(),
    );
    // A mapped column or a batch request may put anything here, so both are redacted too.
    let provider = call
        .provider
        .filter(|p| !p.trim().is_empty())
        .map(|p| scrub(&p, level, &mut redactions))
        .or_else(|| {
            call.model
                .as_deref()
                .and_then(provider_of)
                .map(str::to_string)
        });
    let model = call.model.map(|m| scrub(&m, level, &mut redactions));

    let trace_id = if call.trace_id.is_empty() {
        &call.span_id
    } else {
        &call.trace_id
    };

    Some(TraceRow {
        external_trace_id: pseudo.link_id(trace_id),
        external_span_id: pseudo.link_id(&call.span_id),
        process_key: key,
        prompt_name,
        prompt_version,
        span_name: name,
        provider,
        model,
        system_text,
        input_json,
        tools_json,
        output_json,
        tokens_in: call.tokens_in,
        cache_read_tokens: call.cache_read_tokens,
        cache_write_tokens: call.cache_write_tokens,
        tokens_out: call.tokens_out,
        cost_usd: call.cost_usd,
        latency_ms: call.latency_ms,
        is_error: call.is_error,
        split_group: pseudo.split_group(call.user.as_deref(), call.session.as_deref()),
        user_group: pseudo.user_group(call.user.as_deref()),
        session_group: pseudo.session_group(call.session.as_deref()),
        redaction_count: redactions,
        started_at: started.format(&Rfc3339).ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_becomes_a_redacted_row_with_the_system_first() {
        let p = Pseudonymiser::new([1; 32]);
        let row = finish(
            Call {
                trace_id: "t1".into(),
                span_id: "s1".into(),
                model: Some("claude-sonnet-5-5".into()),
                system: Some("Read invoice 4711. Return JSON.".into()),
                messages: vec![message(
                    "user",
                    json!([{"type": "text", "text": "IBAN DE89 3704 0044 0532 0130 00"}]),
                )],
                output: Some(json!("{\"ok\":true}")),
                user: Some("anna@example.com".into()),
                started_at: parse_time("2026-11-20T09:00:00Z"),
                ..Call::default()
            },
            &p,
            PrivacyLevel::Standard,
        )
        .unwrap();
        let input: Value = serde_json::from_str(row.input_json.as_deref().unwrap()).unwrap();
        assert_eq!(input["messages"][0]["role"], "system");
        assert_eq!(input["messages"][1]["content"], "IBAN [IBAN]");
        assert!(row.redaction_count >= 1);
        assert_eq!(row.provider.as_deref(), Some("anthropic"));
        assert!(row.process_key.unwrap().starts_with("template:"));
        assert!(!row.split_group.unwrap().contains("anna"));
        assert!(row.tools_json.is_none());
    }

    #[test]
    fn times_and_counts() {
        assert!(parse_time("2026-11-20T09:00:00.123456").is_some());
        assert!(parse_time("2026-11-20 09:00:00 UTC").is_none());
        assert!(parse_time("2026-11-20 09:00:00").is_some());
        let t = from_unix_nanos(&json!("1764000000000000000")).unwrap();
        assert_eq!(t.unix_timestamp(), 1_764_000_000);
        assert_eq!(count(Some(&json!("12"))), Some(12));
        assert_eq!(count(Some(&json!(3.0))), Some(3));
        assert_eq!(flatten(&json!([{"text": "a"}, "b"])), json!("a\nb"));
        assert_eq!(
            flatten(&json!([{"type": "image"}])),
            json!([{"type": "image"}])
        );
    }

    #[test]
    fn stored_json_parses_back_after_each_kind_of_secret_is_redacted() {
        let p = Pseudonymiser::new([1; 32]);
        let secrets = [
            "my password: hunter2".to_string(),
            [
                "-----BEGIN ",
                "PRIVATE KEY-----\nMIIEvQIBADANBg and the rest",
            ]
            .concat(),
            r#"{"password":"hunter2"}"#.to_string(),
            "IBAN DE89 3704 0044 0532 0130 00".to_string(),
            "card 4111 1111 1111 1111".to_string(),
            format!("key sk-proj-{}", "Ab3dEf7hIj".repeat(4)),
            "write to anna@example.com".to_string(),
        ];
        for secret in secrets {
            for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
                let row = finish(
                    Call {
                        span_id: "s1".into(),
                        messages: vec![
                            message("user", json!(secret)),
                            message("assistant", json!("done")),
                        ],
                        tools: Some(json!([{"name": "lookup", "description": secret}])),
                        output: Some(json!({"reply": secret})),
                        started_at: parse_time("2026-11-20T09:00:00Z"),
                        ..Call::default()
                    },
                    &p,
                    level,
                )
                .unwrap();
                let input: Value = serde_json::from_str(row.input_json.as_deref().unwrap())
                    .unwrap_or_else(|e| panic!("{secret:?} at {level:?}: {e}"));
                assert_eq!(input["messages"][0]["role"], "user");
                assert_eq!(
                    input["messages"][1],
                    json!({"role": "assistant", "content": "done"})
                );
                assert_eq!(input["tools"][0]["name"], "lookup");
                let tools: Value =
                    serde_json::from_str(row.tools_json.as_deref().unwrap()).unwrap();
                let output: Value =
                    serde_json::from_str(row.output_json.as_deref().unwrap()).unwrap();
                if level == PrivacyLevel::Strict || !secret.contains('@') {
                    let stored = [
                        &input["messages"][0]["content"],
                        &tools[0]["description"],
                        &output["reply"],
                    ];
                    for value in stored {
                        assert_ne!(value, &json!(secret), "{secret:?} at {level:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn names_are_redacted_before_they_are_stored_or_keyed() {
        let p = Pseudonymiser::new([1; 32]);
        let call = || Call {
            span_id: "s1".into(),
            name: Some("reply-to anna@example.com".into()),
            prompt_version: Some("v2 IBAN DE89 3704 0044 0532 0130 00".into()),
            started_at: parse_time("2026-11-20T09:00:00Z"),
            ..Call::default()
        };
        let strict = finish(call(), &p, PrivacyLevel::Strict).unwrap();
        assert_eq!(strict.span_name.as_deref(), Some("reply-to [EMAIL]"));
        assert_eq!(strict.process_key.as_deref(), Some("name:reply-to [EMAIL]"));
        assert_eq!(strict.prompt_version.as_deref(), Some("v2 IBAN [IBAN]"));
        assert_eq!(strict.redaction_count, 2);

        let standard = finish(call(), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(
            standard.process_key.as_deref(),
            Some("name:reply-to anna@example.com")
        );
        assert_eq!(standard.prompt_version.as_deref(), Some("v2 IBAN [IBAN]"));

        let prompt = Call {
            prompt_name: Some("invoice for anna@example.com".into()),
            ..call()
        };
        let row = finish(prompt, &p, PrivacyLevel::Strict).unwrap();
        assert_eq!(row.prompt_name.as_deref(), Some("invoice for [EMAIL]"));
        assert_eq!(
            row.process_key.as_deref(),
            Some("prompt:invoice for [EMAIL]")
        );
    }

    #[test]
    fn a_secret_in_a_mapped_model_or_provider_column_is_masked() {
        let p = Pseudonymiser::new([1; 32]);
        let secret = format!("sk-proj-{}", "Ab3dEf7hIj".repeat(4));
        for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
            let row = finish(
                Call {
                    span_id: "s1".into(),
                    model: Some(secret.clone()),
                    provider: Some(format!("key {secret}")),
                    started_at: parse_time("2026-11-20T09:00:00Z"),
                    ..Call::default()
                },
                &p,
                level,
            )
            .unwrap();
            assert!(
                !row.model.as_deref().unwrap().contains("sk-proj"),
                "{level:?}"
            );
            assert!(!row.provider.as_deref().unwrap().contains("sk-proj"));
            assert_eq!(row.redaction_count, 2);
        }
        let plain = finish(
            Call {
                span_id: "s1".into(),
                model: Some("publishers/google/models/gemini-3.8-flash".into()),
                started_at: parse_time("2026-11-20T09:00:00Z"),
                ..Call::default()
            },
            &p,
            PrivacyLevel::Strict,
        )
        .unwrap();
        assert_eq!(
            plain.model.as_deref(),
            Some("publishers/google/models/gemini-3.8-flash")
        );
        assert_eq!(plain.provider.as_deref(), Some("google"));
        assert_eq!(plain.redaction_count, 0);
    }

    fn ids(trace: &str, span: &str) -> (String, String) {
        let row = finish(
            Call {
                trace_id: trace.into(),
                span_id: span.into(),
                started_at: parse_time("2026-11-20T09:00:00Z"),
                ..Call::default()
            },
            &Pseudonymiser::new([1; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        (row.external_trace_id, row.external_span_id)
    }

    #[test]
    fn two_spans_of_a_trace_the_redactor_would_change_share_one_stored_trace_id() {
        let trace = "4111111111111111";
        assert_ne!(
            cledion_redact::redact_text(trace, PrivacyLevel::Standard).text,
            trace
        );
        let (a, s1) = ids(trace, "s1");
        let (b, s2) = ids(trace, "s2");
        assert_eq!(a, b);
        assert!(a.starts_with("h:") && !a.contains(trace), "{a}");
        assert_eq!((s1.as_str(), s2.as_str()), ("s1", "s2"));
        let (other, _) = ids("4012888888881881", "s3");
        assert_ne!(a, other, "two ids the redactor masks alike stay apart");
    }

    #[test]
    fn an_id_the_redactor_leaves_alone_is_stored_unchanged_and_a_hashed_form_is_hashed_again() {
        let uuid = "6f1c2a9e-0b7d-4c3e-9a51-2d8e7f4b1c03";
        assert_eq!(
            ids(uuid, "9a51c2d8e7f4b1c0"),
            (uuid.into(), "9a51c2d8e7f4b1c0".into())
        );
        assert_eq!(ids("", "span-1"), ("span-1".into(), "span-1".into()));
        let (trace, span) = ids("h:00ff", "h:00ff");
        assert_eq!(trace, span);
        assert!(trace.starts_with("h:") && trace != "h:00ff");
        let (card, _) = ids("", "4111111111111111");
        assert_eq!(
            card,
            ids("4111111111111111", "x").0,
            "the fallback trace id is hashed alike"
        );
    }

    #[test]
    fn a_call_without_a_start_is_dropped() {
        let p = Pseudonymiser::new([1; 32]);
        assert!(finish(
            Call {
                span_id: "x".into(),
                ..Call::default()
            },
            &p,
            PrivacyLevel::Standard
        )
        .is_none());
    }

    #[test]
    fn tool_call_arguments_are_always_an_object_and_ids_a_string() {
        let call = |id: Value, args: Value| tool_call(Some(&id), "f", Some(&args));
        assert_eq!(
            call(json!(7), json!("[1,2]")),
            json!({"id": "7", "name": "f", "arguments": {"raw": [1, 2]}}),
            "JSON text that is not an object is kept as JSON, so its keys are still masked"
        );
        assert_eq!(
            call(json!("c1"), json!("not json")),
            json!({"id": "c1", "name": "f", "arguments": {"raw": "not json"}})
        );
        assert_eq!(
            call(json!("c1"), json!("")),
            json!({"id": "c1", "name": "f", "arguments": {}}),
            "a completed call with no arguments"
        );
        assert_eq!(
            call(json!(""), json!([1])),
            json!({"id": null, "name": "f", "arguments": {"raw": [1]}})
        );
        assert_eq!(
            call(json!("c2"), json!("{\"a\":1}")),
            json!({"id": "c2", "name": "f", "arguments": {"a": 1}})
        );
        assert_eq!(
            tool_call(None, "f", None),
            json!({"id": null, "name": "f", "arguments": {}})
        );
    }

    #[test]
    fn an_application_answer_with_a_tool_calls_member_is_kept_whole() {
        let app = json!({"status": "ok", "tool_calls": [{"name": "lookup", "arguments": {}}]});
        assert_eq!(normal_answer(app.clone()), app);
        let want = json!({"tool_calls": [{"id": "c1", "name": "lookup", "arguments": {}}]});
        let message = json!({"role": "assistant", "content": null, "tool_calls": [
            {"id": "c1", "type": "function", "function": {"name": "lookup", "arguments": "{}"}}]});
        assert_eq!(normal_answer(message), want);
        assert_eq!(normal_answer(want.clone()), want);
    }

    #[test]
    fn an_application_answer_recorded_as_text_stays_the_text() {
        for text in [
            r#"{"status":"ok","tool_calls":[]}"#,
            r#"{"status":"ok","tool_calls":[{"name":"lookup","arguments":{}}]}"#,
            r#"{"role":"assistant","content":null,"tool_calls":[]}"#,
        ] {
            assert_eq!(recorded_answer(&json!(text)), json!(text), "{text}");
        }
        let message = r#"{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"lookup","arguments":"{}"}}]}"#;
        assert_eq!(
            recorded_answer(&json!(message)),
            json!({"tool_calls": [{"id": "c1", "name": "lookup", "arguments": {}}]})
        );
    }

    #[test]
    fn a_duration_is_ordered_before_it_is_cut_to_milliseconds() {
        let t = parse_time("2026-11-20T09:00:00Z").unwrap();
        let us = time::Duration::microseconds(500);
        assert_eq!(millis(t, t - us), None, "an end before the start");
        assert_eq!(millis(t, t), Some(0));
        assert_eq!(millis(t, t + us), Some(0));
        assert_eq!(millis(t, t + time::Duration::milliseconds(25)), Some(25));
    }
}
