//! Datadog LLM Observability, read-only: `GET /api/v2/llm-obs/v1/spans/events` with
//! `filter[span_kind]=llm`, the API key in `DD-API-KEY` and an application key in
//! `DD-APPLICATION-KEY`, on the site's API host (`api.datadoghq.eu`, `api.datadoghq.com`,
//! `api.us3.datadoghq.com`, …). Without a time range the API returns only the last 15 minutes,
//! so every pull names its start. Pages hold up to 1,000 spans and continue while
//! `meta.page.after` is set. A page whose `meta.status` is not `done` (the API documents
//! `timeout`, with part of the page and no cursor) is asked for again, [`PAGE_TRIES`] times in
//! all, then refused as `SOURCE_PARTIAL`, so the pull fails and its resume point stays.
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
use crate::normal::{count, finish, flatten, input_holding_cache, message, message_answer, Call};
use crate::{source_base, Pseudonymiser, TraceError, TraceRow};

pub const MAX_PAGE: u32 = 1_000;

/// How many times a page is asked for while its answer is partial (`meta.status` not `done`).
pub const PAGE_TRIES: u32 = 3;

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
        let base = source_base(base_url)?;
        // The address in the browser (`app.<site>`, or the site itself) is not the API's.
        let host = base.split_once("://").map_or(base.as_str(), |(_, h)| h);
        let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
        for (site, api) in SITES {
            if host == site || host == format!("app.{site}") || host == format!("www.{site}") {
                return Err(TraceError::WebAddress(api));
            }
        }
        Ok(Self {
            http,
            base,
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
        // A page whose `meta.status` is not `done` (the API documents `timeout`) holds part of
        // what was asked and no cursor: it is asked for again, and refused if it stays partial.
        let mut tries = 0;
        let body = loop {
            let body = self.get(&query).await?;
            let status = body
                .get("meta")
                .and_then(|m| m.get("status"))
                .and_then(Value::as_str);
            if status.is_none_or(|s| s == "done") {
                break body;
            }
            tries += 1;
            if tries >= PAGE_TRIES {
                return Err(TraceError::Partial);
            }
        };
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
    // `input_tokens` holds the cache reads and writes, as `non_cached_input_tokens` shows.
    let metric = |k: &str| count(metrics.and_then(|m| m.get(k)));
    let input = input_holding_cache(
        metric("input_tokens"),
        metric("cache_read_input_tokens"),
        metric("cache_write_input_tokens"),
    );

    finish(
        Call {
            trace_id: text("trace_id").unwrap_or_default(),
            span_id: text("span_id")
                .or_else(|| item.get("id").and_then(Value::as_str).map(str::to_string))?,
            prompt_name: tag(&tags, "prompt_name"),
            prompt_version: tag(&tags, "prompt_version"),
            // The ML app first: an integration names every span of a kind alike.
            name: text("ml_app").or_else(|| text("name")),
            provider: text("model_provider"),
            model: text("model_name"),
            system: None,
            messages: messages(a.get("input")),
            tools: a.get("tool_definitions").cloned(),
            output,
            tokens_in: input.tokens,
            cache_read_tokens: input.cache_read,
            cache_write_tokens: input.cache_write,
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
        assert_eq!(r.process_key.as_deref(), Some("name:support-bot"));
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

    /// The address in the browser (`app.datadoghq.eu`, or `us3.datadoghq.com`) is not the API's:
    /// given as the host, it is refused with the site's API address named, not sent the keys.
    #[test]
    fn a_web_address_as_host_is_refused_naming_the_api_address() {
        for (web, api) in [
            ("https://app.datadoghq.eu", "https://api.datadoghq.eu"),
            ("https://app.datadoghq.com/", "https://api.datadoghq.com"),
            ("https://us3.datadoghq.com", "https://api.us3.datadoghq.com"),
        ] {
            let e = DatadogClient::new(reqwest::Client::new(), web, "a", "b")
                .err()
                .unwrap();
            assert_eq!(e.code(), "DATADOG_WEB_ADDRESS");
            assert!(e.to_string().contains(api), "{e}");
        }
        let api = DatadogClient::new(reqwest::Client::new(), "https://api.datadoghq.eu", "a", "b");
        assert!(api.is_ok());
    }

    /// Calls are keyed by their ML app first: an integration names every span of a kind alike
    /// (`openai.request`), so two apps that use one integration must stay two processes. A span
    /// without an app is keyed by its name.
    #[test]
    fn calls_are_keyed_by_their_ml_app_before_their_span_name() {
        let p = Pseudonymiser::new([6; 32]);
        let key = |app: Option<&str>| {
            let mut item = span();
            item["attributes"]["name"] = json!("openai.request");
            match app {
                Some(a) => item["attributes"]["ml_app"] = json!(a),
                None => {
                    item["attributes"].as_object_mut().unwrap().remove("ml_app");
                }
            }
            row(&item, &p, PrivacyLevel::Standard).unwrap().process_key
        };
        assert_eq!(
            key(Some("claims-assist")).as_deref(),
            Some("name:claims-assist")
        );
        assert_eq!(key(Some("hr-bot")).as_deref(), Some("name:hr-bot"));
        assert_eq!(key(None).as_deref(), Some("name:openai.request"));
    }

    /// Datadog's `input_tokens` holds the cache reads and writes, beside `non_cached_input_tokens`.
    #[test]
    fn cache_counts_are_read_inside_the_input() {
        let mut item = span();
        item["attributes"]["metrics"] = json!({"input_tokens": 9000, "output_tokens": 40,
            "non_cached_input_tokens": 708, "cache_read_input_tokens": 8192,
            "cache_write_input_tokens": 100});
        let r = row(&item, &Pseudonymiser::new([6; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!(
            (r.tokens_in, r.cache_read_tokens, r.cache_write_tokens),
            (Some(9000), Some(8192), Some(100))
        );
    }

    /// Datadog's export API answers `meta.status: "timeout"` with part of a page and no cursor.
    /// Such a page is asked for again; still partial after the tries, the pull is refused as
    /// `SOURCE_PARTIAL`, so the resume point never moves past calls it did not read.
    #[tokio::test]
    async fn a_partial_page_is_asked_again_then_refused() {
        let server = MockServer::start().await;
        let partial = json!({"data": [span()], "meta": {"status": "timeout"}});
        Mock::given(method("GET"))
            .and(query_param("filter[from]", "2026-11-01T00:00:00Z"))
            .respond_with(ResponseTemplate::new(200).set_body_json(partial.clone()))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(query_param("filter[from]", "2026-11-01T00:00:00Z"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"data": [span(), span()], "meta": {"status": "done"}})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(query_param("filter[from]", "2026-11-02T00:00:00Z"))
            .respond_with(ResponseTemplate::new(200).set_body_json(partial))
            .mount(&server)
            .await;
        let c = DatadogClient::new(reqwest::Client::new(), &server.uri(), "api", "app").unwrap();
        let p = Pseudonymiser::new([6; 32]);
        let page = c
            .page("2026-11-01T00:00:00Z", None, &p, PrivacyLevel::Standard)
            .await
            .unwrap();
        assert_eq!(page.fetched, 2, "the whole page, asked again");
        let e = c
            .page("2026-11-02T00:00:00Z", None, &p, PrivacyLevel::Standard)
            .await
            .unwrap_err();
        assert_eq!(e.code(), "SOURCE_PARTIAL");
        let asked = server.received_requests().await.unwrap().len();
        assert_eq!(asked, 2 + PAGE_TRIES as usize);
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
