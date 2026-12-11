//! Google Vertex AI request-response logs, read from files: the BigQuery logging table
//! exported as newline-delimited JSON (`bq extract --destination_format
//! NEWLINE_DELIMITED_JSON`). The app does not call Google.
//!
//! A row holds the Gemini request and response (`full_request`, `full_response`, as objects or
//! JSON strings), or for partner models such as Claude the raw bodies (`request_payload`,
//! `response_payload`). Vertex records no cost, user or session, and no start time:
//! `logging_time` is when the answer returned. The start is the response's `createTime` when
//! Gemini wrote one, else `logging_time` less the latency in `metadata` (`request_latency`, a
//! duration such as `"2.539s"`), else `logging_time` itself. The caller's `labels` are read if
//! they name a prompt, a user or a session; a partner model's raw request has none, but an
//! Anthropic body's `metadata.user_id` is read. A failed call is logged without a response and
//! without an error code, so it reads as a call without output. Logging may be sampled,
//! so counts can be a share of the calls. A streamed call (`streamGenerateContent`,
//! `streamRawPredict`) is logged as the list of its chunks or events, read as one response.

use cledion_redact::PrivacyLevel;
use serde_json::Value;

use crate::bodies::{folded, parsed, request, response};
use crate::normal::{finish, parse_time, Call};
use crate::{Pseudonymiser, TraceRow};

/// `publishers/<vendor>/models/<name>` → (vendor, name); a bare name stays as it is.
pub fn model_parts(model: &str) -> (Option<String>, String) {
    let parts: Vec<&str> = model.split('/').collect();
    let vendor = parts
        .iter()
        .position(|p| *p == "publishers")
        .and_then(|i| parts.get(i + 1))
        .map(|v| match *v {
            "google" => "google".to_string(),
            other => other.to_string(),
        });
    (vendor, parts.last().copied().unwrap_or(model).to_string())
}

fn first_payload(v: Option<&Value>) -> Option<Value> {
    // Partner payloads may be one JSON string or a list of them.
    match parsed(v)? {
        Value::Array(a) => a.first().and_then(|x| parsed(Some(x))),
        other => Some(other),
    }
}

/// A response: one body, or a streamed call's list of chunks or events folded into one
/// ([`folded`]).
fn response_body(v: Option<&Value>) -> Option<Value> {
    match v? {
        Value::Array(items) => Some(folded(Value::Array(items.clone()))),
        other => parsed(Some(other)).map(folded),
    }
}

/// The model call in one exported row, redacted; `None` without a request id or time.
pub fn row(r: &Value, pseudo: &Pseudonymiser, level: PrivacyLevel) -> Option<TraceRow> {
    let id = match r.get("request_id")? {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return None,
    };
    let model_raw = r
        .get("model")
        .and_then(Value::as_str)
        .or_else(|| r.get("endpoint").and_then(Value::as_str))
        .unwrap_or("");
    let (provider, model_name) = model_parts(model_raw);
    let req_body =
        parsed(r.get("full_request")).or_else(|| first_payload(r.get("request_payload")));
    let res_body =
        response_body(r.get("full_response")).or_else(|| response_body(r.get("response_payload")));
    let req = req_body.as_ref().map(request).unwrap_or_default();
    let res = res_body
        .as_ref()
        .map_or(Some(Default::default()), response)?;
    let model = res_body
        .as_ref()
        .and_then(|b| b.get("modelVersion"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| (!model_name.is_empty()).then_some(model_name));
    let labels = req_body.as_ref().and_then(|b| b.get("labels"));
    let label = |k: &str| {
        labels
            .and_then(|l| l.get(k))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
    };
    let latency_ms = r
        .get("metadata")
        .and_then(|m| m.get("request_latency"))
        .and_then(duration_ms);
    let logged = r
        .get("logging_time")
        .and_then(Value::as_str)
        .and_then(|t| parse_time(t.trim_end_matches(" UTC")).or_else(|| parse_time(t)));
    let created = res_body
        .as_ref()
        .and_then(|b| b.get("createTime"))
        .and_then(Value::as_str)
        .and_then(parse_time);
    let before =
        |end: time::OffsetDateTime, ms: i64| end.checked_sub(time::Duration::milliseconds(ms));
    // A latency that puts the start before the first date a time can hold is no latency.
    let latency_ms = latency_ms.filter(|ms| logged.is_none_or(|end| before(end, *ms).is_some()));
    let started_at = created.or_else(|| match (logged, latency_ms) {
        (Some(end), Some(ms)) => before(end, ms),
        (end, _) => end,
    });
    let anthropic_user = req_body
        .as_ref()
        .and_then(|b| b.get("metadata"))
        .and_then(|m| m.get("user_id"))
        .and_then(Value::as_str)
        .map(str::to_string);

    finish(
        Call {
            trace_id: id.clone(),
            span_id: id,
            prompt_name: label("prompt_name").or_else(|| label("process")),
            prompt_version: label("prompt_version"),
            name: label("name"),
            provider,
            model,
            system: req.system,
            messages: req.messages,
            tools: req.tools,
            output: res.output,
            tokens_in: res.tokens_in,
            cache_read_tokens: res.cache_read_tokens,
            cache_write_tokens: res.cache_write_tokens,
            tokens_out: res.tokens_out,
            cost_usd: None,
            latency_ms,
            is_error: res.is_error,
            user: label("user_id").or(anthropic_user),
            session: label("session_id"),
            started_at,
        },
        pseudo,
        level,
    )
}

/// Milliseconds in a protobuf `Duration` as JSON writes it (`"2.539s"`), or in seconds as a
/// number; `None` when they do not fit an `i64`, which a cast would saturate.
fn duration_ms(v: &Value) -> Option<i64> {
    let seconds: f64 = match v {
        Value::String(s) => s.trim().strip_suffix('s')?.parse().ok()?,
        Value::Number(n) => n.as_f64()?,
        _ => return None,
    };
    let ms = (seconds * 1000.0).round();
    (ms.is_finite() && (0.0..i64::MAX as f64).contains(&ms)).then_some(ms as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_gemini_row_and_a_claude_row() {
        let p = Pseudonymiser::new([4; 32]);
        let gemini = json!({"logging_time": "2026-11-30 12:00:01.234 UTC", "request_id": "1234567890123",
            "model": "projects/p/locations/europe-west4/publishers/google/models/gemini-3.8-flash",
            "model_version": "default", "api_method": "generateContent",
            "full_request": {"systemInstruction": {"parts": [{"text": "Draft a reply."}]},
                "contents": [{"role": "user", "parts": [{"text": "Where is my order?"}]}],
                "labels": {"user_id": "u-77"}},
            "full_response": "{\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"It ships today.\"}]}}],\"usageMetadata\":{\"promptTokenCount\":7,\"candidatesTokenCount\":3},\"modelVersion\":\"gemini-3.8-flash\"}"});
        let r = row(&gemini, &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(r.provider.as_deref(), Some("google"));
        assert_eq!(r.model.as_deref(), Some("gemini-3.8-flash"));
        assert_eq!((r.tokens_in, r.tokens_out), (Some(7), Some(3)));
        assert_eq!(r.output_json.as_deref(), Some("\"It ships today.\""));
        assert!(r.split_group.is_some());
        assert_eq!(r.started_at, "2026-11-30T12:00:01.234Z");

        let claude = json!({"logging_time": "2026-11-30T12:00:01Z", "request_id": 99,
            "model": "projects/p/locations/europe-west1/publishers/anthropic/models/claude-sonnet-5-5",
            "request_payload": ["{\"system\":\"Route it.\",\"messages\":[{\"role\":\"user\",\"content\":\"Late parcel\"}]}"],
            "response_payload": ["{\"content\":[{\"type\":\"text\",\"text\":\"delivery\"}],\"usage\":{\"input_tokens\":9,\"output_tokens\":1}}"]});
        let r = row(&claude, &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(r.provider.as_deref(), Some("anthropic"));
        assert_eq!(r.output_json.as_deref(), Some("\"delivery\""));
        assert_eq!(r.system_text.as_deref(), Some("Route it."));
        assert!(row(&json!({"model": "x"}), &p, PrivacyLevel::Standard).is_none());
    }

    fn gemini(usage: Value) -> Value {
        json!({"logging_time": "2026-11-30 12:00:03.539 UTC", "request_id": "77",
            "model": "projects/p/locations/europe-west4/publishers/google/models/gemini-3.8-flash",
            "api_method": "generateContent",
            "full_request": {"contents": [{"role": "user", "parts": [{"text": "Invoice or offer?"}]}],
                "labels": {"prompt_name": "doc-type", "user_id": "u-1"}},
            "full_response": {"candidates": [{"content": {"role": "model", "parts": [{"text": "invoice"}]}}],
                "usageMetadata": usage, "createTime": "2026-11-30T12:00:01.000000Z"},
            "metadata": {"request_latency": "2.539s"}})
    }

    #[test]
    fn a_reasoning_gemini_bills_its_thoughts_as_output() {
        let p = Pseudonymiser::new([4; 32]);
        let usage = json!({"promptTokenCount": 100, "candidatesTokenCount": 2,
            "thoughtsTokenCount": 2936, "totalTokenCount": 3038});
        let r = row(&gemini(usage), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!((r.tokens_in, r.tokens_out), (Some(100), Some(2938)));
        let plain = json!({"promptTokenCount": 100, "candidatesTokenCount": 2});
        let r = row(&gemini(plain), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(r.tokens_out, Some(2));
    }

    #[test]
    fn the_start_is_the_create_time_or_the_logging_time_less_the_latency() {
        let p = Pseudonymiser::new([4; 32]);
        let usage = json!({"promptTokenCount": 1, "candidatesTokenCount": 1});
        let r = row(&gemini(usage.clone()), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(r.started_at, "2026-11-30T12:00:01Z");
        assert_eq!(r.latency_ms, Some(2539));
        assert_eq!(r.process_key.as_deref(), Some("prompt:doc-type"));

        let claude = json!({"logging_time": "2026-11-30 12:00:03.539 UTC", "request_id": "78",
            "model": "projects/p/locations/europe-west1/publishers/anthropic/models/claude-sonnet-5-5",
            "api_method": "rawPredict",
            "request_payload": ["{\"system\":\"Route it.\",\"metadata\":{\"user_id\":\"u-2\"},\"messages\":[{\"role\":\"user\",\"content\":\"Late parcel\"}]}"],
            "response_payload": ["{\"content\":[{\"type\":\"text\",\"text\":\"delivery\"}],\"usage\":{\"input_tokens\":9,\"output_tokens\":1}}"],
            "metadata": {"request_latency": "2.539s"}});
        let r = row(&claude, &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(r.started_at, "2026-11-30T12:00:01Z");
        assert_eq!(r.latency_ms, Some(2539));
        assert!(
            r.user_group.is_some(),
            "the Anthropic body's metadata.user_id"
        );
        assert!(
            r.process_key.unwrap().starts_with("template:"),
            "a raw partner request carries no labels"
        );
    }

    #[test]
    fn a_latency_past_the_calendar_reads_as_missing() {
        let r = json!({"logging_time": "2026-11-30 12:00:03.539 UTC", "request_id": "77",
            "model": "publishers/google/models/gemini-3.8-flash",
            "full_request": {"contents": [{"role": "user", "parts": [{"text": "x"}]}]},
            "metadata": {"request_latency": "1e12s"}});
        let r = row(&r, &Pseudonymiser::new([4; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!(r.latency_ms, None);
        assert_eq!(r.started_at, "2026-11-30T12:00:03.539Z");
    }

    #[test]
    fn a_latency_too_large_for_milliseconds_reads_as_missing_and_keeps_the_start() {
        let mut r = gemini(json!({"promptTokenCount": 1, "candidatesTokenCount": 1}));
        r.as_object_mut().unwrap().remove("logging_time");
        r["metadata"]["request_latency"] = json!("1e20s");
        let r = row(&r, &Pseudonymiser::new([4; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!(r.latency_ms, None);
        assert_eq!(r.started_at, "2026-11-30T12:00:01Z");
    }

    #[test]
    fn a_token_sum_overflow_refuses_the_vertex_row_and_returns_normally() {
        let p = Pseudonymiser::new([4; 32]);
        let usage = json!({"promptTokenCount": 1, "candidatesTokenCount": i64::MAX,
            "thoughtsTokenCount": i64::MAX});
        assert!(row(&gemini(usage), &p, PrivacyLevel::Standard).is_none());
        let fits = json!({"candidatesTokenCount": i64::MAX - 1, "thoughtsTokenCount": 1});
        let r = row(&gemini(fits), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(r.tokens_out, Some(i64::MAX));
    }

    #[test]
    fn a_failed_gemini_call_has_no_error_signal_and_reads_as_without_output() {
        let p = Pseudonymiser::new([4; 32]);
        let mut failed = gemini(json!({}));
        failed.as_object_mut().unwrap().remove("full_response");
        let r = row(&failed, &p, PrivacyLevel::Standard).unwrap();
        assert!(!r.is_error);
        assert!(r.output_json.is_none() && r.tokens_out.is_none());
        assert_eq!(r.started_at, "2026-11-30T12:00:01Z");
        let mut answered = gemini(json!({}));
        answered["full_response"] = json!({"error": {"code": 429, "message": "x"}});
        assert!(row(&answered, &p, PrivacyLevel::Standard).unwrap().is_error);
    }

    /// A streamed call (Gemini's `streamGenerateContent`, Claude's `streamRawPredict`) is logged
    /// as the list of its chunks or events: its answer is their text joined, its tokens the last
    /// usage given, and its model and start the first chunk's.
    #[test]
    fn a_streamed_call_is_read_from_all_its_chunks() {
        let p = Pseudonymiser::new([4; 32]);
        let gemini = json!({"logging_time": "2026-11-30 12:00:03.539 UTC", "request_id": "81",
            "model": "projects/p/locations/europe-west4/publishers/google/models/gemini-3.8-flash",
            "api_method": "streamGenerateContent",
            "full_request": {"contents": [{"role": "user", "parts": [{"text": "Invoice or offer?"}]}]},
            "full_response": [
                {"candidates": [{"content": {"role": "model", "parts": [{"text": "in"}]}}],
                    "modelVersion": "gemini-3.8-flash", "createTime": "2026-11-30T12:00:01.000000Z"},
                {"candidates": [{"content": {"role": "model", "parts": [{"text": "voice"}]}}]},
                {"candidates": [{"content": {"role": "model", "parts": [{"text": ""}]},
                    "finishReason": "STOP"}],
                    "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 2}}]});
        let r = row(&gemini, &p, PrivacyLevel::Standard).unwrap();
        assert_eq!((r.tokens_in, r.tokens_out), (Some(12), Some(2)));
        assert_eq!(r.output_json.as_deref(), Some("\"invoice\""));
        assert_eq!(r.model.as_deref(), Some("gemini-3.8-flash"));
        assert_eq!(r.started_at, "2026-11-30T12:00:01Z");

        let event = |e: Value| Value::String(e.to_string());
        let claude = json!({"logging_time": "2026-11-30T12:00:01Z", "request_id": "82",
            "model": "projects/p/locations/europe-west1/publishers/anthropic/models/claude-sonnet-5-5",
            "api_method": "streamRawPredict",
            "request_payload": ["{\"messages\":[{\"role\":\"user\",\"content\":\"Late parcel\"}]}"],
            "response_payload": [
                event(json!({"type": "message_start", "message": {"model": "claude-sonnet-5-5",
                    "usage": {"input_tokens": 9, "output_tokens": 1}}})),
                event(json!({"type": "content_block_start", "index": 0,
                    "content_block": {"type": "text", "text": ""}})),
                event(json!({"type": "content_block_delta", "index": 0,
                    "delta": {"type": "text_delta", "text": "deli"}})),
                Value::String(format!("event: content_block_delta\ndata: {}",
                    json!({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": "very"}}))),
                event(json!({"type": "content_block_stop", "index": 0})),
                event(json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                    "usage": {"output_tokens": 3}})),
                event(json!({"type": "message_stop"}))]});
        let r = row(&claude, &p, PrivacyLevel::Standard).unwrap();
        assert_eq!((r.tokens_in, r.tokens_out), (Some(9), Some(3)));
        assert_eq!(r.output_json.as_deref(), Some("\"delivery\""));
    }

    #[test]
    fn a_blank_user_label_gives_way_to_the_anthropic_body_s_user() {
        let p = Pseudonymiser::new([4; 32]);
        let claude = json!({"logging_time": "2026-11-30T12:00:01Z", "request_id": "r-1",
            "model": "projects/p/locations/europe-west1/publishers/anthropic/models/claude-sonnet-5-5",
            "request_payload": [json!({"labels": {"user_id": " "}, "metadata": {"user_id": "u-2"},
                "messages": [{"role": "user", "content": "Late parcel"}]}).to_string()]});
        let r = row(&claude, &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(r.user_group, p.user_group(Some("u-2")));
        assert!(r.user_group.is_some());
    }
}
