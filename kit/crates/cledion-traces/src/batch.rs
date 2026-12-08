//! OpenAI and Anthropic batch files, read from a folder: the requests a company sent as a batch
//! and the results it downloaded, joined by `custom_id`.
//!
//! - **OpenAI Batch**: `input.jsonl` (`custom_id`, `method`, `url`, `body`), `output.jsonl` and
//!   `errors.jsonl` (`custom_id`, `response` with `status_code` and the chat completion as
//!   `body`, or `error`). A request's `metadata` may name the prompt, its version, the user and
//!   the session. The completion's `created` is the call's start.
//! - **Anthropic Message Batches**: `requests.jsonl` (`custom_id`, `params`) and
//!   `results.jsonl` (`custom_id`, `result` of type `succeeded` with the message, `errored`,
//!   `expired` or `canceled`). Nothing in either file says when a request ran.
//!
//! A batch has no latency and no recorded cost, and no trace unless an OpenAI request's
//! `metadata` names one (`trace_id`). Its files name no process, and an
//! Anthropic batch no time: the caller gives the process (the folder's) and the batch's
//! `created_at`, which every call without a time of its own takes as its start.

use std::collections::BTreeMap;
use std::path::Path;

use cledion_redact::PrivacyLevel;
use serde_json::Value;
use time::OffsetDateTime;

use crate::bodies::{request, response};
use crate::normal::{count, finish, message, Call};
use crate::{files, ExportRows, Pseudonymiser, TraceError};

/// Which batch API wrote a folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Api {
    OpenAi,
    Anthropic,
}

/// One batch folder and what its files do not say.
#[derive(Clone, Debug)]
pub struct Batch<'a> {
    pub dir: &'a Path,
    /// The process the batch belongs to, when the requests do not name a prompt.
    pub process: Option<&'a str>,
    /// When the batch was created: the start of every call without a time of its own.
    pub created_at: Option<OffsetDateTime>,
}

/// The API whose files a folder holds, if any.
pub fn api_of(dir: &Path) -> Option<Api> {
    if dir.join("input.jsonl").is_file() || dir.join("output.jsonl").is_file() {
        Some(Api::OpenAi)
    } else if dir.join("requests.jsonl").is_file() || dir.join("results.jsonl").is_file() {
        Some(Api::Anthropic)
    } else {
        None
    }
}

fn lines(dir: &Path, name: &str, read: &mut files::Read) -> Vec<Value> {
    let path = dir.join(name);
    if path.is_file() {
        files::documents(&path, read)
    } else {
        Vec::new()
    }
}

fn by_id(items: Vec<Value>) -> BTreeMap<String, Value> {
    items
        .into_iter()
        .filter_map(|v| {
            let id = v.get("custom_id")?.as_str()?.to_string();
            Some((id, v))
        })
        .collect()
}

fn text(v: Option<&Value>, key: &str) -> Option<String> {
    match v?.get(key)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The model calls in one batch folder, redacted.
pub fn read(
    batch: &Batch<'_>,
    pseudo: &Pseudonymiser,
    level: PrivacyLevel,
) -> Result<ExportRows, TraceError> {
    match api_of(batch.dir) {
        Some(Api::OpenAi) => Ok(openai(batch, pseudo, level)),
        Some(Api::Anthropic) => Ok(anthropic(batch, pseudo, level)),
        None => Err(TraceError::NoCalls),
    }
}

/// The request's messages with its system text first, as the stored input always is.
fn messages_of(system: Option<String>, mut messages: Vec<Value>) -> Vec<Value> {
    if let Some(s) = system {
        messages.insert(0, message("system", Value::String(s)));
    }
    messages
}

fn openai(batch: &Batch<'_>, pseudo: &Pseudonymiser, level: PrivacyLevel) -> ExportRows {
    let mut read = files::Read::default();
    let inputs = by_id(lines(batch.dir, "input.jsonl", &mut read));
    let mut results = by_id(lines(batch.dir, "output.jsonl", &mut read));
    results.extend(by_id(lines(batch.dir, "errors.jsonl", &mut read)));
    let ids: std::collections::BTreeSet<&String> = inputs.keys().chain(results.keys()).collect();
    let mut out = ExportRows {
        files: read.files,
        ..ExportRows::default()
    };
    for id in ids {
        out.records += 1;
        let body = inputs.get(id).and_then(|l| l.get("body"));
        let meta = body.and_then(|b| b.get("metadata"));
        let result = results.get(id);
        let status = result
            .and_then(|r| r.get("response"))
            .and_then(|r| r.get("status_code"))
            .and_then(Value::as_i64);
        let completion = result
            .and_then(|r| r.get("response"))
            .and_then(|r| r.get("body"))
            .filter(|_| status.is_some_and(|s| (200..300).contains(&s)));
        let failed = result.is_some_and(|r| {
            r.get("error").is_some_and(|e| !e.is_null()) || status.is_some_and(|s| s >= 400)
        });
        let req = body.map(request).unwrap_or_default();
        let Some(res) = completion.map_or(Some(Default::default()), response) else {
            continue;
        };
        let started = completion
            .and_then(|c| c.get("created"))
            .and_then(|c| count(Some(c)))
            .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok())
            .or(batch.created_at);
        let model = completion
            .and_then(|c| text(Some(c), "model"))
            .or_else(|| text(body, "model"));
        out.rows.extend(finish(
            Call {
                trace_id: text(meta, "trace_id").unwrap_or_default(),
                span_id: id.clone(),
                prompt_name: text(meta, "prompt_name").or(batch.process.map(str::to_string)),
                prompt_version: text(meta, "prompt_version"),
                name: None,
                provider: None,
                model,
                system: None,
                messages: req.messages,
                tools: req.tools,
                output: res.output,
                tokens_in: res.tokens_in,
                cache_read_tokens: res.cache_read_tokens,
                cache_write_tokens: res.cache_write_tokens,
                tokens_out: res.tokens_out,
                cost_usd: None,
                latency_ms: None,
                is_error: failed,
                user: text(meta, "user_id"),
                session: text(meta, "session_id"),
                started_at: started,
            },
            pseudo,
            level,
        ));
    }
    out
}

fn anthropic(batch: &Batch<'_>, pseudo: &Pseudonymiser, level: PrivacyLevel) -> ExportRows {
    let mut read = files::Read::default();
    let requests = by_id(lines(batch.dir, "requests.jsonl", &mut read));
    let results = by_id(lines(batch.dir, "results.jsonl", &mut read));
    let ids: std::collections::BTreeSet<&String> = requests.keys().chain(results.keys()).collect();
    let mut out = ExportRows {
        files: read.files,
        ..ExportRows::default()
    };
    for id in ids {
        out.records += 1;
        let params = requests.get(id).and_then(|l| l.get("params"));
        let result = results.get(id).and_then(|r| r.get("result"));
        let kind = result.and_then(|r| r.get("type")).and_then(Value::as_str);
        let msg = result
            .filter(|_| kind == Some("succeeded"))
            .and_then(|r| r.get("message"));
        let req = params.map(request).unwrap_or_default();
        let Some(res) = msg.map_or(Some(Default::default()), response) else {
            continue;
        };
        let model = msg
            .and_then(|m| text(Some(m), "model"))
            .or_else(|| text(params, "model"));
        out.rows.extend(finish(
            Call {
                trace_id: String::new(),
                span_id: id.clone(),
                prompt_name: batch.process.map(str::to_string),
                prompt_version: None,
                name: None,
                provider: None,
                model,
                system: None,
                messages: messages_of(req.system, req.messages),
                tools: req.tools,
                output: res.output,
                tokens_in: res.tokens_in,
                cache_read_tokens: res.cache_read_tokens,
                cache_write_tokens: res.cache_write_tokens,
                tokens_out: res.tokens_out,
                cost_usd: None,
                latency_ms: None,
                // A canceled request never ran, so it is no answer: it counts as failed.
                is_error: matches!(kind, Some("errored" | "expired" | "canceled")),
                user: text(params.and_then(|p| p.get("metadata")), "user_id"),
                session: None,
                started_at: batch.created_at,
            },
            pseudo,
            level,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, lines: &[Value]) {
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        std::fs::write(dir.join(name), text).unwrap();
    }

    #[test]
    fn an_openai_batch_joins_requests_to_outputs_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let body = serde_json::json!({"model": "gpt-5.6-luna",
            "messages": [{"role": "system", "content": "Label the mail."}, {"role": "user", "content": "Where is my parcel?"}],
            "metadata": {"prompt_name": "email-triage", "prompt_version": "3", "user_id": "u-1"}});
        write(
            dir.path(),
            "input.jsonl",
            &[
                serde_json::json!({"custom_id": "c1", "method": "POST", "url": "/v1/chat/completions", "body": body}),
                serde_json::json!({"custom_id": "c2", "method": "POST", "url": "/v1/chat/completions", "body": body}),
            ],
        );
        write(
            dir.path(),
            "output.jsonl",
            &[
                serde_json::json!({"id": "b1", "custom_id": "c1", "error": null, "response": {"status_code": 200,
                "body": {"created": 1764500000, "model": "gpt-5.6-luna",
                    "choices": [{"message": {"role": "assistant", "content": "delivery"}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 1}}}}),
            ],
        );
        write(
            dir.path(),
            "errors.jsonl",
            &[
                serde_json::json!({"id": "b2", "custom_id": "c2", "response": {"status_code": 429,
                "body": {"error": {"type": "requests", "code": "rate_limit_exceeded"}}}, "error": null}),
            ],
        );
        let batch = Batch {
            dir: dir.path(),
            process: None,
            created_at: crate::normal::parse_time("2026-11-30T00:00:00Z"),
        };
        let out = read(&batch, &Pseudonymiser::new([6; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!((out.records, out.rows.len()), (2, 2));
        let ok = &out.rows[0];
        assert_eq!(ok.process_key.as_deref(), Some("prompt:email-triage"));
        assert_eq!((ok.tokens_in, ok.tokens_out), (Some(20), Some(1)));
        assert_eq!(ok.started_at, "2025-11-30T10:53:20Z");
        assert_eq!(ok.output_json.as_deref(), Some("\"delivery\""));
        let failed = &out.rows[1];
        assert!(failed.is_error && failed.output_json.is_none());
        assert_eq!(
            failed.started_at, "2026-11-30T00:00:00Z",
            "the batch's time"
        );
        assert_eq!(api_of(Path::new("/nowhere")), None);
    }

    #[test]
    fn a_secret_in_a_custom_id_never_reaches_the_row() {
        let dir = tempfile::tempdir().unwrap();
        let secret = format!("sk-proj-{}", "Ab3dEf7hIj".repeat(4));
        let body = serde_json::json!({"model": "gpt-5.6-luna",
            "messages": [{"role": "user", "content": "Where is my parcel?"}]});
        write(
            dir.path(),
            "input.jsonl",
            &[
                serde_json::json!({"custom_id": secret, "method": "POST", "url": "/v1/chat/completions", "body": body}),
                serde_json::json!({"custom_id": "order-17", "method": "POST", "url": "/v1/chat/completions", "body": body}),
            ],
        );
        let batch = Batch {
            dir: dir.path(),
            process: None,
            created_at: crate::normal::parse_time("2026-11-30T00:00:00Z"),
        };
        let out = read(&batch, &Pseudonymiser::new([6; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!(out.rows.len(), 2);
        let stored = serde_json::to_string(&out.rows).unwrap();
        assert!(!stored.contains("sk-proj"), "{stored}");
        let ids: Vec<&str> = out
            .rows
            .iter()
            .map(|r| r.external_span_id.as_str())
            .collect();
        assert!(ids.contains(&"order-17"), "an ordinary id stays");
        assert!(ids.iter().any(|id| id.starts_with("h:")));
    }

    #[test]
    fn a_token_sum_overflow_refuses_the_batch_row_and_reads_on() {
        let dir = tempfile::tempdir().unwrap();
        let usage =
            serde_json::json!({"candidatesTokenCount": i64::MAX, "thoughtsTokenCount": i64::MAX});
        write(
            dir.path(),
            "input.jsonl",
            &[
                serde_json::json!({"custom_id": "c1", "method": "POST", "url": "/v1/chat/completions", "body": {}}),
                serde_json::json!({"custom_id": "c2", "method": "POST", "url": "/v1/chat/completions", "body": {}}),
            ],
        );
        write(
            dir.path(),
            "output.jsonl",
            &[
                serde_json::json!({"custom_id": "c1", "response": {"status_code": 200,
                "body": {"candidates": [{"content": {"parts": [{"text": "x"}]}}], "usageMetadata": usage}}}),
            ],
        );
        let batch = Batch {
            dir: dir.path(),
            process: None,
            created_at: crate::normal::parse_time("2026-11-30T00:00:00Z"),
        };
        let out = read(&batch, &Pseudonymiser::new([6; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!(out.records, 2);
        let ids: Vec<&str> = out
            .rows
            .iter()
            .map(|r| r.external_span_id.as_str())
            .collect();
        assert_eq!(ids, ["c2"]);
    }

    #[test]
    fn an_anthropic_batch_takes_its_process_and_time_from_the_caller() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "requests.jsonl",
            &[
                serde_json::json!({"custom_id": "a1", "params": {"model": "claude-sonnet-5-5", "max_tokens": 512,
                "system": "Read the invoice.", "messages": [{"role": "user", "content": "Invoice R-1"}],
                "metadata": {"user_id": "u-2"}}}),
            ],
        );
        write(
            dir.path(),
            "results.jsonl",
            &[
                serde_json::json!({"custom_id": "a1", "result": {"type": "succeeded", "message": {"model": "claude-sonnet-5-5",
                    "content": [{"type": "tool_use", "id": "toolu_1", "name": "lookup", "input": {"no": "R-1"}}],
                    "usage": {"input_tokens": 30, "output_tokens": 9}}}}),
                serde_json::json!({"custom_id": "a2", "result": {"type": "expired"}}),
            ],
        );
        let batch = Batch {
            dir: dir.path(),
            process: Some("invoice-extract"),
            created_at: crate::normal::parse_time("2026-11-16T00:00:00Z"),
        };
        let out = read(&batch, &Pseudonymiser::new([6; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!(out.rows.len(), 2);
        let r = &out.rows[0];
        assert_eq!(r.process_key.as_deref(), Some("prompt:invoice-extract"));
        assert_eq!(r.system_text.as_deref(), Some("Read the invoice."));
        let output: Value = serde_json::from_str(r.output_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            output,
            serde_json::json!({"tool_calls": [{"id": "toolu_1", "name": "lookup", "arguments": {"no": "R-1"}}]})
        );
        assert!(out.rows[1].is_error && out.rows[1].input_json.is_none());

        let no_time = Batch {
            created_at: None,
            ..batch
        };
        let none = read(
            &no_time,
            &Pseudonymiser::new([6; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!((none.records, none.rows.len()), (2, 0));
    }

    #[test]
    fn a_canceled_anthropic_request_is_a_failed_call() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "requests.jsonl",
            &[
                serde_json::json!({"custom_id": "a1", "params": {"model": "claude-sonnet-5-5",
                "messages": [{"role": "user", "content": "Route it"}]}}),
            ],
        );
        write(
            dir.path(),
            "results.jsonl",
            &[serde_json::json!({"custom_id": "a1", "result": {"type": "canceled"}})],
        );
        let batch = Batch {
            dir: dir.path(),
            process: Some("triage"),
            created_at: crate::normal::parse_time("2026-11-16T00:00:00Z"),
        };
        let out = read(&batch, &Pseudonymiser::new([6; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!(out.rows.len(), 1);
        assert!(out.rows[0].is_error && out.rows[0].output_json.is_none());
    }
}
