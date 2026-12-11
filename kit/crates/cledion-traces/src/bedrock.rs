//! Amazon Bedrock model invocation logs, read from files: what Bedrock writes to S3 under
//! `AWSLogs/<account>/BedrockModelInvocationLogs/…` (gzipped JSON, a batch of records per
//! file), synced to this computer with `aws s3 sync`. The app does not call AWS.
//!
//! A record (`schemaType` `ModelInvocationLog`) holds the request and response bodies as sent
//! (`input.inputBodyJson`, `output.outputBodyJson`) and the token counts. Converse bodies,
//! provider-native InvokeModel bodies (Anthropic, OpenAI Chat Completions and Responses) and a
//! streamed call's list of events (its latency in Bedrock's metrics on the last) are read; a body
//! Bedrock stored
//! apart because it was over 100 KB is not fetched, so that call has counts but no text.
//!
//! Bedrock keeps no trace hierarchy, prompt name or cost: the request id is the call, the
//! operation and model name it, and the caller's role (`identity.arn`) is hashed as the split
//! group, so calls from one application stay together. A role is no session: only
//! `requestMetadata.session_id` is one.

use cledion_redact::PrivacyLevel;
use serde_json::Value;

use crate::bodies::{folded, parsed, request, response, BEDROCK_METRICS};
use crate::normal::{count, finish, input_with_cache, parse_time, Call};
use crate::{Pseudonymiser, TraceRow};

/// The provider in a Bedrock model id: `anthropic.claude-…`, `eu.anthropic.claude-…` (an
/// inference profile) or an ARN ending in one.
pub fn provider_of_model_id(model_id: &str) -> Option<String> {
    let tail = model_id.rsplit('/').next().unwrap_or(model_id);
    let mut parts = tail.split('.');
    let first = parts.next()?;
    let vendor = if matches!(
        first,
        "us" | "eu" | "apac" | "global" | "jp" | "au" | "ca" | "us-gov"
    ) {
        parts.next()?
    } else {
        first
    };
    (!vendor.is_empty() && tail.contains('.')).then(|| match vendor {
        "meta" => "meta".to_string(),
        "amazon" => "amazon".to_string(),
        v => v.to_string(),
    })
}

/// The model call in one log record, redacted; `None` for anything else.
pub fn row(record: &Value, pseudo: &Pseudonymiser, level: PrivacyLevel) -> Option<TraceRow> {
    if record.get("schemaType").and_then(Value::as_str) != Some("ModelInvocationLog") {
        return None;
    }
    let request_id = record.get("requestId").and_then(Value::as_str)?.to_string();
    let model = record
        .get("modelId")
        .and_then(Value::as_str)
        .map(str::to_string);
    let input = record.get("input");
    let output = record.get("output");
    let req = parsed(input.and_then(|i| i.get("inputBodyJson")))
        .map(|b| request(&b))
        .unwrap_or_default();
    // A streamed call's output body is the list of its events, folded into one response.
    let out_body = parsed(output.and_then(|o| o.get("outputBodyJson"))).map(folded);
    let res = out_body
        .as_ref()
        .map_or(Some(Default::default()), response)?;
    let stream_latency = out_body
        .as_ref()
        .and_then(|b| b.get(BEDROCK_METRICS))
        .and_then(|m| count(m.get("invocationLatency")));
    let input_count = |k: &str| input.and_then(|i| i.get(k));
    // The record counts cache reads and writes apart from its input, as Converse does. AWS's log
    // entry format names only `inputTokenCount` and `outputTokenCount`; the cache names come
    // from a forum example and a third-party schema, unconfirmed. So the body's counts win when
    // it gives a readable input count, and a record without the names cannot hide the body's
    // cache. The record's counts are read only when the body gives none, so their overflow
    // cannot drop a readable body.
    // A negative or saturated (`i64::MAX`) body count is not readable.
    let (tokens_in, cache_read_tokens, cache_write_tokens) = match res.tokens_in {
        Some(n) if (0..i64::MAX).contains(&n) => {
            (res.tokens_in, res.cache_read_tokens, res.cache_write_tokens)
        }
        _ => {
            let record_in = input_with_cache(
                input_count("inputTokenCount"),
                input_count("cacheReadInputTokenCount"),
                input_count("cacheWriteInputTokenCount"),
            )?;
            (
                record_in.tokens,
                record_in.cache_read,
                record_in.cache_write,
            )
        }
    };
    let meta = record.get("requestMetadata");
    let meta_text = |k: &str| {
        meta.and_then(|m| m.get(k))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let role = record
        .get("identity")
        .and_then(|i| i.get("arn"))
        .and_then(Value::as_str);

    let mut row = finish(
        Call {
            trace_id: request_id.clone(),
            span_id: request_id,
            prompt_name: meta_text("prompt_name").or_else(|| meta_text("process")),
            prompt_version: meta_text("prompt_version"),
            name: meta_text("name"),
            provider: model.as_deref().and_then(provider_of_model_id),
            model,
            system: req.system,
            messages: req.messages,
            tools: req.tools,
            output: res.output,
            tokens_in,
            cache_read_tokens,
            cache_write_tokens,
            tokens_out: count(output.and_then(|o| o.get("outputTokenCount"))).or(res.tokens_out),
            cost_usd: None,
            latency_ms: res.latency_ms.or(stream_latency),
            is_error: res.is_error || record.get("errorCode").is_some(),
            user: meta_text("user_id"),
            session: meta_text("session_id"),
            started_at: record
                .get("timestamp")
                .and_then(Value::as_str)
                .and_then(parse_time),
        },
        pseudo,
        level,
    )?;
    // The caller's role keeps one application's calls on one side of a test split, but one role
    // is thousands of calls: no session.
    if row.split_group.is_none() {
        row.split_group = pseudo.split_group(None, role);
    }
    Some(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_converse_record() {
        let rec = json!({"schemaType": "ModelInvocationLog", "schemaVersion": "1.0",
            "timestamp": "2026-11-30T12:00:00Z", "accountId": "123456789012", "region": "eu-central-1",
            "requestId": "abcd-1", "operation": "Converse",
            "modelId": "eu.anthropic.claude-sonnet-5-5-v1:0",
            "identity": {"arn": "arn:aws:sts::123456789012:assumed-role/App/s1"},
            "input": {"inputContentType": "application/json", "inputTokenCount": 25,
                "inputBodyJson": {"system": [{"text": "Read the invoice."}],
                    "messages": [{"role": "user", "content": [{"text": "Rechnung R-1, IBAN DE89 3704 0044 0532 0130 00"}]}]}},
            "output": {"outputContentType": "application/json", "outputTokenCount": 5,
                "outputBodyJson": {"output": {"message": {"role": "assistant", "content": [{"text": "{\"no\":\"R-1\"}"}]}},
                    "usage": {"inputTokens": 25, "outputTokens": 5}, "metrics": {"latencyMs": 412}}}});
        let p = Pseudonymiser::new([3; 32]);
        let r = row(&rec, &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(r.provider.as_deref(), Some("anthropic"));
        assert_eq!(
            (r.tokens_in, r.tokens_out, r.latency_ms),
            (Some(25), Some(5), Some(412))
        );
        assert!(r.input_json.unwrap().contains("[IBAN]"));
        assert!(!r.split_group.as_deref().unwrap().contains("arn"));
        assert_eq!(r.system_text.as_deref(), Some("Read the invoice."));
        assert!(row(&json!({"schemaType": "Other"}), &p, PrivacyLevel::Standard).is_none());
    }

    /// The caller's role (`identity.arn`) keeps one application's calls on one side of a test
    /// split, but it is no session: one role is thousands of calls. Only
    /// `requestMetadata.session_id` counts as a session, so the probe asks for session ids where
    /// the calls carry none.
    #[test]
    fn a_role_keeps_calls_together_but_is_no_session() {
        let p = Pseudonymiser::new([3; 32]);
        let rec = |meta: Value| {
            json!({"schemaType": "ModelInvocationLog", "timestamp": "2026-11-30T12:00:00Z",
                "requestId": "abcd-9", "modelId": "eu.anthropic.claude-sonnet-5-5-v1:0",
                "identity": {"arn": "arn:aws:sts::123456789012:assumed-role/App/s1"},
                "requestMetadata": meta,
                "input": {"inputTokenCount": 4}, "output": {"outputTokenCount": 1}})
        };
        let role_only = row(&rec(Value::Null), &p, PrivacyLevel::Standard).unwrap();
        assert!(role_only.session_group.is_none(), "a role is no session");
        assert!(
            role_only.split_group.is_some(),
            "the role keeps the calls together"
        );
        let with_session = row(
            &rec(json!({"session_id": "session42"})),
            &p,
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert!(with_session.session_group.is_some());
        let probe = crate::probe::of_rows(
            crate::probe::Source::Bedrock,
            2,
            2,
            &[role_only, with_session],
        );
        let sessions = probe.field("sessions").unwrap();
        assert_eq!((sessions.present, sessions.missing), (1, 1));
    }

    #[test]
    fn bedrock_logs_carry_no_cost_and_the_probe_names_the_price_list() {
        let rec = json!({"schemaType": "ModelInvocationLog", "timestamp": "2026-11-30T12:00:00Z",
            "requestId": "abcd-2", "operation": "InvokeModel",
            "modelId": "eu.anthropic.claude-sonnet-5-5-v1:0",
            "input": {"inputTokenCount": 40, "inputBodyJson": {"messages": [{"role": "user", "content": "Route it"}]}},
            "output": {"outputTokenCount": 2, "outputBodyJson": {"content": [{"type": "text", "text": "billing"}],
                "usage": {"input_tokens": 40, "output_tokens": 2}}}});
        let r = row(&rec, &Pseudonymiser::new([3; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!((r.tokens_in, r.tokens_out), (Some(40), Some(2)));
        assert_eq!(r.cost_usd, None, "no field of the log holds a cost");
        assert_eq!(r.latency_ms, None, "InvokeModel logs no latency");
        let probe = crate::probe::of_rows(crate::probe::Source::Bedrock, 1, 1, &[r]);
        let cost = probe.field("cost").unwrap();
        assert_eq!((cost.present, cost.missing), (0, 1));
        assert_eq!(cost.fix.as_ref().unwrap().code, "price_list");
        assert_eq!(
            probe.field("latency").unwrap().fix.as_ref().unwrap().code,
            "converse_api"
        );
    }

    /// Two bodies Bedrock logs that the reader did not read: an OpenAI-compatible Responses API
    /// call (`instructions` and `input` in, `output[]` out), and an
    /// `InvokeModelWithResponseStream` call whose output body is the list of Anthropic stream
    /// events, its latency in the last event's `amazon-bedrock-invocationMetrics`.
    #[test]
    fn a_responses_body_and_a_streamed_body_are_read() {
        let p = Pseudonymiser::new([3; 32]);
        let responses = json!({"schemaType": "ModelInvocationLog",
            "timestamp": "2026-11-30T12:00:00Z", "requestId": "resp-1", "operation": "InvokeModel",
            "modelId": "openai.gpt-5.6-luna",
            "input": {"inputTokenCount": 55, "inputBodyJson": {"model": "openai.gpt-5.6-luna",
                "instructions": "Extract the shipment number.",
                "input": "Shipment SH-7 left Hamburg."}},
            "output": {"outputTokenCount": 4, "outputBodyJson": {"id": "resp_7",
                "object": "response", "status": "completed",
                "output": [{"type": "message", "role": "assistant",
                    "content": [{"type": "output_text", "text": "SH-7"}]}],
                "usage": {"input_tokens": 55, "output_tokens": 4, "total_tokens": 59}}}});
        let r = row(&responses, &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(
            r.system_text.as_deref(),
            Some("Extract the shipment number.")
        );
        let input: Value = serde_json::from_str(r.input_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            input["messages"][1]["content"],
            "Shipment SH-7 left Hamburg."
        );
        assert_eq!(r.output_json.as_deref(), Some("\"SH-7\""));
        assert_eq!((r.tokens_in, r.tokens_out), (Some(55), Some(4)));

        let streamed = json!({"schemaType": "ModelInvocationLog",
            "timestamp": "2026-11-30T12:00:00Z", "requestId": "stream-1",
            "operation": "InvokeModelWithResponseStream",
            "modelId": "anthropic.claude-haiku-5-5-v1:0",
            "input": {"inputTokenCount": 60, "inputBodyJson": {
                "system": "Summarise the call notes in one line.",
                "messages": [{"role": "user", "content": "Call 7: customer wants a refund."}]}},
            "output": {"outputTokenCount": 9, "outputBodyJson": [
                {"type": "message_start", "message": {"role": "assistant", "content": [],
                    "usage": {"input_tokens": 60, "output_tokens": 1}}},
                {"type": "content_block_start", "index": 0,
                    "content_block": {"type": "text", "text": ""}},
                {"type": "content_block_delta", "index": 0,
                    "delta": {"type": "text_delta", "text": "Refund "}},
                {"type": "content_block_delta", "index": 0,
                    "delta": {"type": "text_delta", "text": "requested."}},
                {"type": "content_block_stop", "index": 0},
                {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                    "usage": {"output_tokens": 9}},
                {"type": "message_stop", "amazon-bedrock-invocationMetrics": {
                    "inputTokenCount": 60, "outputTokenCount": 9, "invocationLatency": 700,
                    "firstByteLatency": 200}}]}});
        let r = row(&streamed, &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(r.output_json.as_deref(), Some("\"Refund requested.\""));
        assert_eq!((r.tokens_in, r.tokens_out), (Some(60), Some(9)));
        assert_eq!(r.latency_ms, Some(700));
    }

    #[test]
    fn a_token_sum_overflow_refuses_the_bedrock_row_and_returns_normally() {
        let rec = |usage: Value| {
            json!({"schemaType": "ModelInvocationLog", "timestamp": "2026-11-30T12:00:00Z",
                "requestId": "abcd-3", "modelId": "google.gemini-3.8-flash",
                "output": {"outputBodyJson": {"candidates": [{"content": {"parts": [{"text": "x"}]}}],
                    "usageMetadata": usage}}})
        };
        let p = Pseudonymiser::new([3; 32]);
        let over = json!({"candidatesTokenCount": i64::MAX, "thoughtsTokenCount": i64::MAX});
        assert!(row(&rec(over), &p, PrivacyLevel::Standard).is_none());
        let r = row(
            &rec(json!({"candidatesTokenCount": 2, "thoughtsTokenCount": 3})),
            &p,
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!(r.tokens_out, Some(5));
    }

    #[test]
    fn providers_from_model_ids() {
        assert_eq!(
            provider_of_model_id("anthropic.claude-3-haiku").as_deref(),
            Some("anthropic")
        );
        assert_eq!(
            provider_of_model_id("eu.meta.llama3").as_deref(),
            Some("meta")
        );
        assert_eq!(
            provider_of_model_id(
                "arn:aws:bedrock:eu-central-1::foundation-model/mistral.mistral-large"
            )
            .as_deref(),
            Some("mistral")
        );
        assert_eq!(provider_of_model_id("custom"), None);
    }

    #[test]
    fn an_unreadable_negative_or_fractional_part_leaves_the_input_count_missing() {
        let p = Pseudonymiser::new([3; 32]);
        for (input, cache) in [
            (json!("n/a"), json!(20)),
            (json!(10), json!(-20)),
            (json!(10.7), json!(2)),
        ] {
            let rec = json!({"schemaType": "ModelInvocationLog",
                "timestamp": "2026-11-30T12:00:00Z", "requestId": "abcd-5",
                "modelId": "eu.anthropic.claude-sonnet-5-5-v1:0",
                "input": {"inputTokenCount": input, "cacheReadInputTokenCount": cache,
                    "inputBodyJson": {"messages": [{"role": "user", "content": "Route it"}]}},
                "output": {"outputTokenCount": 2}});
            let r = row(&rec, &p, PrivacyLevel::Standard).unwrap();
            assert_eq!(r.tokens_in, None, "{input} and {cache}");
        }
    }

    #[test]
    fn a_record_s_cache_reads_and_writes_count_as_input_without_a_readable_body() {
        let rec = json!({"schemaType": "ModelInvocationLog", "timestamp": "2026-11-30T12:00:00Z",
            "requestId": "abcd-4", "modelId": "eu.anthropic.claude-sonnet-5-5-v1:0",
            "input": {"inputTokenCount": 10, "cacheReadInputTokenCount": 20,
                "cacheWriteInputTokenCount": 5,
                "inputBodyJson": {"messages": [{"role": "user", "content": "Route it"}]}},
            "output": {"outputTokenCount": 2}});
        let r = row(&rec, &Pseudonymiser::new([3; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!((r.tokens_in, r.tokens_out), (Some(35), Some(2)));
        assert_eq!(
            (r.cache_read_tokens, r.cache_write_tokens),
            (Some(20), Some(5))
        );
    }

    #[test]
    fn an_overflowing_record_keeps_a_readable_body_s_row() {
        let rec = |body: Option<Value>| {
            let mut output = json!({"outputTokenCount": 50});
            if let Some(b) = body {
                output["outputBodyJson"] = b;
            }
            json!({"schemaType": "ModelInvocationLog", "timestamp": "2026-11-30T12:00:00Z",
                "requestId": "abcd-7", "modelId": "eu.anthropic.claude-sonnet-5-5-v1:0",
                "input": {"inputTokenCount": i64::MAX, "cacheReadInputTokenCount": 1,
                    "inputBodyJson": {"messages": [{"role": "user", "content": "Route it"}]}},
                "output": output})
        };
        let p = Pseudonymiser::new([3; 32]);
        let body = json!({"content": [{"type": "text", "text": "billing"}],
            "usage": {"input_tokens": 100, "output_tokens": 50}});
        let r = row(&rec(Some(body)), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!((r.tokens_in, r.tokens_out), (Some(100), Some(50)));
        assert_eq!((r.cache_read_tokens, r.cache_write_tokens), (None, None));
        assert!(
            row(&rec(None), &p, PrivacyLevel::Standard).is_none(),
            "a record's own overflow still refuses a row without body counts"
        );
    }

    #[test]
    fn the_body_s_counts_win_over_a_record_without_the_cache_names() {
        let rec = json!({"schemaType": "ModelInvocationLog", "timestamp": "2026-11-30T12:00:00Z",
            "requestId": "abcd-6", "modelId": "eu.anthropic.claude-sonnet-5-5-v1:0",
            "input": {"inputTokenCount": 100,
                "inputBodyJson": {"messages": [{"role": "user", "content": "Route it"}]}},
            "output": {"outputTokenCount": 50, "outputBodyJson": {"content": [{"type": "text", "text": "billing"}],
                "usage": {"input_tokens": 100, "cache_read_input_tokens": 20000, "output_tokens": 50}}}});
        let r = row(&rec, &Pseudonymiser::new([3; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!((r.tokens_in, r.tokens_out), (Some(20_100), Some(50)));
        assert_eq!(
            (r.cache_read_tokens, r.cache_write_tokens),
            (Some(20_000), None)
        );
    }

    fn openai_body_beside_a_record_of_100(prompt_tokens: Value) -> TraceRow {
        let rec = json!({"schemaType": "ModelInvocationLog", "timestamp": "2026-11-30T12:00:00Z",
            "requestId": "abcd-8", "modelId": "openai.gpt-5.6-terra",
            "input": {"inputTokenCount": 100,
                "inputBodyJson": {"messages": [{"role": "user", "content": "Route it"}]}},
            "output": {"outputTokenCount": 5, "outputBodyJson": {
                "choices": [{"message": {"role": "assistant", "content": "billing"}}],
                "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": 5}}}});
        row(&rec, &Pseudonymiser::new([3; 32]), PrivacyLevel::Standard).unwrap()
    }

    #[test]
    fn a_negative_body_count_does_not_hide_the_record_s_count() {
        assert_eq!(
            openai_body_beside_a_record_of_100(json!(-5)).tokens_in,
            Some(100)
        );
    }

    #[test]
    fn a_saturated_body_count_does_not_hide_the_record_s_count() {
        assert_eq!(
            openai_body_beside_a_record_of_100(json!(1e300)).tokens_in,
            Some(100)
        );
    }
}
