//! Datadog LLM Observability, read-only: `GET /api/v2/llm-obs/v1/spans/events` with
//! `filter[span_kind]=llm`, the API key in `DD-API-KEY` and an application key in
//! `DD-APPLICATION-KEY`, on the site's API host (`api.datadoghq.eu`, `api.datadoghq.com`,
//! `api.us3.datadoghq.com`, …). Without a time range the API returns only the last 15 minutes,
//! so every pull names its start. Pages hold up to 1,000 spans and continue while
//! `meta.page.after` is set.
//!
//! Two things the documentation leaves open, handled conservatively:
//! - `start_ns` is described as nanoseconds but shown in milliseconds in the example: its
//!   magnitude decides. `duration` is read as nanoseconds, as documented.
//! - `metrics.estimated_total_cost` has no stated unit, so it is not read; the call is priced
//!   from the list prices instead, as for any call without a recorded cost.
//!
//! Session and user ids exist only as tags (`session_id:…`, `user_id:…`) and are only hashed.

use cledion_redact::PrivacyLevel;
use serde_json::Value;
use time::OffsetDateTime;

use crate::langsmith::ApiPage;
use crate::normal::{count, finish, flatten, message, message_answer, Call};
use crate::{source_base, Pseudonymiser, TraceError, TraceRow};

pub const MAX_PAGE: u32 = 1_000;

/// The API hosts of Datadog's sites (the government site has no LLM Observability API).
pub const SITES: [(&str, &str); 6] = [
    ("datadoghq.eu", "https://api.datadoghq.eu"),
    ("datadoghq.com", "https://api.datadoghq.com"),
    ("us3.datadoghq.com", "https://api.us3.datadoghq.com"),
    ("us5.datadoghq.com", "https://api.us5.datadoghq.com"),
    ("ap1.datadoghq.com", "https://api.ap1.datadoghq.com"),
    ("ap2.datadoghq.com", "https://api.ap2.datadoghq.com"),
];

pub struct DatadogClient {
    http: reqwest::Client,
    base: String,
    api_key: String,
    app_key: String,
}

impl DatadogClient {
    pub fn new(
        http: reqwest::Client,
        base_url: &str,
        api_key: &str,
        app_key: &str,
    ) -> Result<Self, TraceError> {
        Ok(Self {
            http,
            base: source_base(base_url)?,
            api_key: api_key.trim().to_string(),
            app_key: app_key.trim().to_string(),
        })
    }

    async fn get(&self, query: &[(&str, String)]) -> Result<Value, TraceError> {
        let response = self
            .http
            .get(format!("{}/api/v2/llm-obs/v1/spans/events", self.base))
            .header("DD-API-KEY", &self.api_key)
            .header("DD-APPLICATION-KEY", &self.app_key)
            .query(query)
            .send()
            .await
            .map_err(|_| TraceError::Network)?;
        match response.status().as_u16() {
            200 => {}
            401 | 403 => return Err(TraceError::Unauthorized),
            429 => return Err(TraceError::RateLimited),
            s => return Err(TraceError::Status(s)),
        }
        response.json().await.map_err(|_| TraceError::Decode)
    }

    /// Checks the keys can read LLM spans, without keeping anything.
    pub async fn check(&self) -> Result<(), TraceError> {
        self.get(&[
            ("filter[span_kind]", "llm".to_string()),
            ("page[limit]", "1".to_string()),
        ])
        .await
        .map(|_| ())
    }

    /// One page of LLM spans that started at or after `from` (RFC 3339).
    pub async fn page(
        &self,
        from: &str,
        cursor: Option<&str>,
        pseudo: &Pseudonymiser,
        level: PrivacyLevel,
    ) -> Result<ApiPage, TraceError> {
        let mut query = vec![
            ("filter[span_kind]", "llm".to_string()),
            ("filter[from]", from.to_string()),
            ("filter[to]", "now".to_string()),
            ("page[limit]", MAX_PAGE.to_string()),
        ];
        if let Some(c) = cursor {
            query.push(("page[cursor]", c.to_string()));
        }
        let body = self.get(&query).await?;
        let data = body
            .get("data")
            .and_then(Value::as_array)
            .ok_or(TraceError::Decode)?;
        Ok(ApiPage {
            fetched: data.len(),
            rows: data.iter().filter_map(|d| row(d, pseudo, level)).collect(),
            cursor: body
                .get("meta")
                .and_then(|m| m.get("page"))
                .and_then(|p| p.get("after"))
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .map(str::to_string),
        })
    }
}

/// A start time whose unit is told by its size: seconds, milliseconds, microseconds or
/// nanoseconds since 1970.
fn start_of(v: &Value) -> Option<OffsetDateTime> {
    let n = count(Some(v))? as i128;
    let nanos = match n {
        n if n <= 0 => return None,
        n if n < 100_000_000_000 => n * 1_000_000_000,
        n if n < 100_000_000_000_000 => n * 1_000_000,
        n if n < 100_000_000_000_000_000 => n * 1_000,
        n => n,
    };
    OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()
}

fn tag(tags: &[Value], key: &str) -> Option<String> {
    tags.iter()
        .filter_map(Value::as_str)
        .find_map(|t| t.strip_prefix(key).and_then(|r| r.strip_prefix(':')))
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

fn messages(io: Option<&Value>) -> Vec<Value> {
    let Some(io) = io else { return Vec::new() };
    if let Some(list) = io.get("messages").and_then(Value::as_array) {
        return list
            .iter()
            .map(|m| {
                let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
                message(role, flatten(m.get("content").unwrap_or(&Value::Null)))
            })
            .collect();
    }
    match io.get("value") {
        Some(v) if !v.is_null() => vec![message("user", v.clone())],
        _ => Vec::new(),
    }
}

/// One LLM span (an item of `data`) as a row, redacted.
pub fn row(item: &Value, pseudo: &Pseudonymiser, level: PrivacyLevel) -> Option<TraceRow> {
    let a = item.get("attributes")?;
    if a.get("span_kind")
        .and_then(Value::as_str)
        .is_some_and(|k| k != "llm")
    {
        return None;
    }
    let text = |k: &str| {
        a.get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
    };
    let tags: Vec<Value> = a
        .get("tags")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let output = a.get("output").and_then(|o| {
        match o
            .get("messages")
            .and_then(Value::as_array)
            .and_then(|m| m.last())
        {
            Some(m) => message_answer(m),
            None => o.get("value").filter(|v| !v.is_null()).cloned(),
        }
    });
    let metrics = a.get("metrics");

    finish(
        Call {
            trace_id: text("trace_id").unwrap_or_default(),
            span_id: text("span_id")
                .or_else(|| item.get("id").and_then(Value::as_str).map(str::to_string))?,
            prompt_name: tag(&tags, "prompt_name"),
            prompt_version: tag(&tags, "prompt_version"),
            name: text("name").or_else(|| text("ml_app")),
            provider: text("model_provider"),
            model: text("model_name"),
            system: None,
            messages: messages(a.get("input")),
            tools: a.get("tool_definitions").cloned(),
            output,
            tokens_in: count(metrics.and_then(|m| m.get("input_tokens"))),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: count(metrics.and_then(|m| m.get("output_tokens"))),
            cost_usd: None,
            latency_ms: count(a.get("duration")).map(|ns| ns / 1_000_000),
            is_error: text("status").is_some_and(|s| s == "error")
                || tag(&tags, "error").as_deref() == Some("1"),
            user: tag(&tags, "user_id"),
            session: tag(&tags, "session_id"),
            started_at: a.get("start_ns").and_then(start_of),
        },
        pseudo,
        level,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn span() -> Value {
        json!({"id": "1462", "type": "span", "attributes": {
            "span_id": "1462", "trace_id": "6903738200000000af2d3775dfc70530", "name": "reply-draft",
            "span_kind": "llm", "ml_app": "support-bot", "model_name": "gemini-3.8-flash",
            "model_provider": "google", "start_ns": 1_764_500_000_000_000_000_i64, "duration": 1_250_000_000,
            "status": "ok",
            "input": {"messages": [{"role": "system", "content": "Draft a reply."}, {"role": "user", "content": "Where is my order?"}]},
            "output": {"messages": [{"role": "assistant", "content": "It ships today."}]},
            "metrics": {"input_tokens": 10, "output_tokens": 4, "estimated_total_cost": 7500},
            "tags": ["env:prod", "session_id:abc", "user_id:anna", "error:0"]}})
    }

    #[test]
    fn a_span_and_its_units() {
        let r = row(
            &span(),
            &Pseudonymiser::new([6; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!(r.process_key.as_deref(), Some("name:reply-draft"));
        assert_eq!(r.latency_ms, Some(1250));
        assert_eq!(r.cost_usd, None, "the cost's unit is undocumented");
        assert_eq!(r.started_at, "2025-11-30T10:53:20Z");
        assert_eq!(r.output_json.as_deref(), Some("\"It ships today.\""));
        assert!(!r.split_group.unwrap().contains("anna"));
        // The documentation's example writes start_ns in milliseconds.
        assert_eq!(
            start_of(&json!(1_761_833_858_897_i64))
                .unwrap()
                .unix_timestamp(),
            1_761_833_858
        );
    }

    #[test]
    fn a_message_with_calls_answers_with_its_calls_whatever_its_content() {
        for content in [json!("Let me check."), json!("")] {
            let mut item = span();
            item["attributes"]["output"] = json!({"messages": [{"role": "assistant",
                "content": content, "tool_calls": [{"name": "lookup_order",
                    "arguments": {"order_id": "B-1"}, "tool_id": "c1", "type": "function"}]}]});
            let r = row(&item, &Pseudonymiser::new([6; 32]), PrivacyLevel::Standard).unwrap();
            let out: Value = serde_json::from_str(r.output_json.as_deref().unwrap()).unwrap();
            assert_eq!(
                out,
                json!({"tool_calls": [{"id": "c1", "name": "lookup_order",
                    "arguments": {"order_id": "B-1"}}]}),
                "{content}"
            );
        }
    }

    #[tokio::test]
    async fn pages_with_both_keys_and_a_start() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v2/llm-obs/v1/spans/events"))
            .and(header("DD-API-KEY", "api"))
            .and(header("DD-APPLICATION-KEY", "app"))
            .and(query_param("filter[span_kind]", "llm"))
            .and(query_param("filter[from]", "2026-11-01T00:00:00Z"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"data": [span()], "meta": {"status": "done", "page": {"after": "n2"}}}),
            ))
            .mount(&server)
            .await;
        let c = DatadogClient::new(reqwest::Client::new(), &server.uri(), "api", "app").unwrap();
        let page = c
            .page(
                "2026-11-01T00:00:00Z",
                None,
                &Pseudonymiser::new([6; 32]),
                PrivacyLevel::Standard,
            )
            .await
            .unwrap();
        assert_eq!((page.fetched, page.rows.len()), (1, 1));
        assert_eq!(page.cursor.as_deref(), Some("n2"));
        let bad = DatadogClient::new(reqwest::Client::new(), &server.uri(), "x", "y").unwrap();
        Mock::given(method("GET"))
            .and(header("DD-API-KEY", "x"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        assert!(matches!(bad.check().await, Err(TraceError::Unauthorized)));
    }
}
