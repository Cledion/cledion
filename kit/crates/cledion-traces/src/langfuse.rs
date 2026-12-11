//! Langfuse, read-only: `GET /api/public/v2/observations` with Basic auth (public key as user,
//! secret key as password). Pages hold up to 1,000 rows, newest first, and continue while
//! `meta.cursor` is present (a page may be empty and still carry one). Only GENERATION
//! observations are model calls; the rest (spans, events, tool steps) are not read.
//!
//! Read as Langfuse's API reference documents it (its OpenAPI `ObservationV2`, fetched 5 Dec
//! 2026): without `fields` the API returns only `core,basic`, so every group read here is asked
//! for; `input` and `output` come as raw strings: the input is parsed, and an output stays the
//! text it is unless it holds tool calls ([`crate::normal::recorded_answer`]). The counts are
//! `usageDetails` (by usage type: `input`, `output`, their parts such as `input_cached_tokens` or
//! `output_reasoning_tokens`, and the cache buckets `cache_read_input_tokens` and
//! `cache_creation_input_tokens`, which all add up) and the cost `totalCost`, else
//! `costDetails.total`. `inputUsage` and `outputUsage` are read as the totals when present, and
//! the cache buckets beside them are carried apart. A generation that recorded no usage, as a
//! failed call, comes with 0 in, 0 out and no usage details: its tokens are unknown, not 0, and
//! a cost of 0 beside them is no cost.
//!
//! A call is keyed by its trace's name, else its own. A call that OpenTelemetry sends has no
//! trace name and is named "{operation} {model}" (`chat mistral-large-4`), which names a model:
//! it is keyed as the OpenTelemetry file reader keys it, by `gen_ai.agent.name` from its span's
//! attributes, else `service.name` from its resource's, both in the `metadata` field group, else
//! by its system prompt's template.

use base64::Engine;
use cledion_redact::PrivacyLevel;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::normal::{count_sum, finish, message, millis, parse_time, recorded_answer, Call};
use crate::{scrub, source_base, Pseudonymiser, TraceError, TraceRow};

/// Every field group this reader uses (the API's default is `core,basic` alone).
pub const FIELDS: &str = "core,basic,io,metadata,model,usage,prompt,metrics,trace_context";
pub const MAX_PAGE: u32 = 1_000;

pub struct LangfuseClient {
    http: reqwest::Client,
    base: String,
    auth: String,
}

/// One observation as the API returns it, with only the fields this crate reads.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub id: String,
    pub trace_id: Option<String>,
    pub start_time: String,
    pub end_time: Option<String>,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub name: Option<String>,
    pub level: Option<String>,
    pub user_id: Option<String>,
    pub session_id: Option<String>,
    pub input: Option<Value>,
    pub output: Option<Value>,
    pub model: Option<String>,
    pub input_usage: Option<f64>,
    pub output_usage: Option<f64>,
    pub usage_details: Option<Map<String, Value>>,
    pub cost_details: Option<Map<String, Value>>,
    pub total_cost: Option<f64>,
    pub latency: Option<f64>,
    pub prompt_name: Option<String>,
    pub prompt_version: Option<Value>,
    pub trace_name: Option<String>,
    /// What else the observation carries: for a call sent by OpenTelemetry, its span's attributes
    /// (`attributes`) and its resource's (`resourceAttributes`); an object, or JSON text of one.
    #[serde(default)]
    pub metadata: Option<Value>,
}

/// The JSON a raw-string input holds, or the string itself when it is not JSON.
fn input_value(v: Option<&Value>) -> Option<Value> {
    match v? {
        Value::Null => None,
        Value::String(s) if s.is_empty() => None,
        Value::String(s) => {
            Some(serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.clone())))
        }
        other => Some(other.clone()),
    }
}

/// The units of every usage type of one direction (`input` or `output`): the type itself, its
/// parts (`input_cached_tokens`, …) and the buckets named `…_input_tokens` or `…_output_tokens`
/// (`cache_read_input_tokens`). `Some(None)` when there are none, or when one of them is not a
/// whole count, since a partial total would be wrong; `None` when they overflow: that row is
/// refused.
fn usage_sum(details: &Map<String, Value>, direction: &str) -> Option<Option<i64>> {
    let parts: Vec<Option<&Value>> = details
        .iter()
        .filter(|(k, _)| of_direction(k, direction))
        .map(|(_, v)| Some(v))
        .collect();
    count_sum(&parts)
}

fn of_direction(key: &str, direction: &str) -> bool {
    key == direction
        || key.starts_with(&format!("{direction}_"))
        || key.ends_with(&format!("_{direction}_tokens"))
}

/// The GenAI conventions' operations that are a model call. A call that OpenTelemetry sends to
/// Langfuse is named "{operation} {model}", as its span is.
const GENAI_CALLS: [&str; 3] = ["chat", "text_completion", "generate_content"];

/// Whether a name has the conventions' form "{operation} {model}", which names a model.
fn genai_call_name(name: &str) -> bool {
    name.trim().split_once(' ').is_some_and(|(op, model)| {
        GENAI_CALLS.contains(&op) && !model.is_empty() && !model.contains(char::is_whitespace)
    })
}

/// An object, or JSON text of one.
fn object(v: &Value) -> Option<Value> {
    match v {
        Value::String(s) => serde_json::from_str::<Value>(s)
            .ok()
            .filter(Value::is_object),
        Value::Object(_) => Some(v.clone()),
        _ => None,
    }
}

/// A text attribute of an observation's metadata, from its span's attributes (`group` is
/// `attributes`) or its resource's (`resourceAttributes`).
fn metadata_text(metadata: Option<&Value>, group: &str, key: &str) -> Option<String> {
    let group = object(object(metadata?)?.get(group)?)?;
    group
        .get(key)?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// An `inputUsage` or `outputUsage` below 0, which is left out.
const NEGATIVE_USAGE: &str = "negative_usage";
/// An `inputUsage` or `outputUsage` that is not a whole number, which is left out.
const FRACTIONAL_USAGE: &str = "fractional_usage";
/// An `inputUsage` or `outputUsage` of 2^63 or more, past any count, which is left out.
const USAGE_TOO_LARGE: &str = "usage_too_large";

/// `inputUsage` or `outputUsage` as a count, or the code it is left out under.
fn usage_count(n: f64) -> Result<i64, &'static str> {
    // 2^63, the first f64 past i64::MAX.
    const TOO_LARGE: f64 = 9_223_372_036_854_775_808.0;
    if n < 0.0 {
        Err(NEGATIVE_USAGE)
    } else if n >= TOO_LARGE {
        Err(USAGE_TOO_LARGE)
    } else if n.fract() != 0.0 {
        Err(FRACTIONAL_USAGE)
    } else {
        Ok(n as i64)
    }
}

/// A cache bucket beside `inputUsage` that is not a whole count, or cache buckets that
/// overflow: the call keeps no input count, so it is left unpriced rather than priced as
/// uncached input.
const BROKEN_CACHE_BUCKET: &str = "broken_cache_bucket";

/// Of the input's usage types, the units of those that name a cache: the writes (`creation` or
/// `write` in the name, as `cache_creation_input_tokens`) or the reads (any other, as
/// `input_cached_tokens` or `cache_read_input_tokens`); `Ok(None)` when there are none, and
/// [`BROKEN_CACHE_BUCKET`] when one is not a whole count or they overflow.
fn cache_sum(details: &Map<String, Value>, writes: bool) -> Result<Option<i64>, &'static str> {
    let parts: Vec<Option<&Value>> = details
        .iter()
        .filter(|(k, v)| {
            of_direction(k, "input")
                && k.contains("cache")
                && (k.contains("creation") || k.contains("write")) == writes
                && !v.is_null()
        })
        .map(|(_, v)| Some(v))
        .collect();
    match count_sum(&parts) {
        Some(sum) if sum.is_some() || parts.is_empty() => Ok(sum),
        _ => Err(BROKEN_CACHE_BUCKET),
    }
}

#[derive(Debug, Deserialize)]
struct PageBody {
    data: Vec<Observation>,
    #[serde(default)]
    meta: Option<PageMeta>,
}

#[derive(Debug, Deserialize)]
struct PageMeta {
    cursor: Option<String>,
}

/// One page of observations and the cursor for the next, if any.
pub struct Page {
    pub observations: Vec<Observation>,
    pub cursor: Option<String>,
}

impl LangfuseClient {
    pub fn new(
        http: reqwest::Client,
        base_url: &str,
        public_key: &str,
        secret_key: &str,
    ) -> Result<Self, TraceError> {
        let base = source_base(base_url)?;
        let token = base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            public_key.trim(),
            secret_key.trim()
        ));
        Ok(Self {
            http,
            base,
            auth: format!("Basic {token}"),
        })
    }

    /// Checks the keys can read observations, without keeping anything.
    pub async fn check(&self) -> Result<(), TraceError> {
        self.page(None, None, 1).await.map(|_| ())
    }

    /// One page of model calls that started at or after `from` (RFC 3339), newest first.
    pub async fn page(
        &self,
        from: Option<&str>,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<Page, TraceError> {
        let mut query: Vec<(&str, String)> = vec![
            ("fields", FIELDS.to_string()),
            ("type", "GENERATION".to_string()),
            ("limit", limit.clamp(1, MAX_PAGE).to_string()),
        ];
        if let Some(f) = from {
            query.push(("fromStartTime", f.to_string()));
        }
        if let Some(c) = cursor {
            query.push(("cursor", c.to_string()));
        }
        let response = self
            .http
            .get(format!("{}/api/public/v2/observations", self.base))
            .header(reqwest::header::AUTHORIZATION, &self.auth)
            .query(&query)
            .send()
            .await
            .map_err(|_| TraceError::Network)?;
        match response.status().as_u16() {
            200 => {}
            401 | 403 => return Err(TraceError::Unauthorized),
            429 => return Err(TraceError::RateLimited),
            s => return Err(TraceError::Status(s)),
        }
        let body: PageBody = response.json().await.map_err(|_| TraceError::Decode)?;
        Ok(Page {
            observations: body.data,
            cursor: body.meta.and_then(|m| m.cursor).filter(|c| !c.is_empty()),
        })
    }
}

/// Maps a GENERATION observation to our trace format, redacted and pseudonymised. Anything
/// else (a span, an event, a row without a start time) yields `None`.
pub fn to_row(o: &Observation, pseudo: &Pseudonymiser, level: PrivacyLevel) -> Option<TraceRow> {
    if o.kind.as_deref().is_some_and(|k| k != "GENERATION") {
        return None;
    }
    let started = parse_time(&o.start_time)?;
    let latency_ms = o
        .end_time
        .as_deref()
        .and_then(parse_time)
        .and_then(|end| millis(started, end))
        .or_else(|| {
            o.latency
                .filter(|s| s.is_finite() && *s >= 0.0)
                .map(|s| (s * 1000.0).round() as i64)
        });
    let tokens = |usage: Option<f64>, direction: &str| match (usage, o.usage_details.as_ref()) {
        (Some(n), _) => Some(usage_count(n).map_or_else(
            |code| {
                tracing::warn!(target: "cledion::traces", code, "a usage total left out");
                None
            },
            Some,
        )),
        (None, Some(d)) => usage_sum(d, direction),
        (None, None) => Some(None),
    };
    let tokens_in = tokens(o.input_usage, "input")?;
    // The cache buckets sit inside the input count, `inputUsage` included: kept apart beside it,
    // never added to it again.
    let cache = match (tokens_in, o.usage_details.as_ref()) {
        (Some(_), Some(d)) => cache_sum(d, false).and_then(|r| cache_sum(d, true).map(|w| (r, w))),
        _ => Ok((None, None)),
    };
    let (tokens_in, (cache_read_tokens, cache_write_tokens)) = match cache {
        Ok(cache) => (tokens_in, cache),
        Err(code) => {
            tracing::warn!(target: "cledion::traces", code, "a call left without an input count");
            (None, (None, None))
        }
    };
    let tokens_out = tokens(o.output_usage, "output")?;
    // A generation that recorded no usage, as a failed call, comes with 0 in, 0 out and no usage
    // details: no count, not 0, and a cost of 0 beside it is no cost.
    let zero = |n: Option<f64>| n.is_none_or(|n| n == 0.0);
    let no_usage = zero(o.input_usage)
        && zero(o.output_usage)
        && o.usage_details
            .as_ref()
            .is_none_or(|d| d.values().all(|v| v.is_null() || v.as_f64() == Some(0.0)));
    let (tokens_in, tokens_out, cache_read_tokens, cache_write_tokens) = if no_usage {
        (None, None, None, None)
    } else {
        (tokens_in, tokens_out, cache_read_tokens, cache_write_tokens)
    };
    let cost_usd = o
        .total_cost
        .or_else(|| {
            o.cost_details
                .as_ref()
                .and_then(|c| c.get("total"))
                .and_then(Value::as_f64)
        })
        .filter(|c| !(no_usage && *c == 0.0));
    let (messages, tools) = split_input(input_value(o.input.as_ref()));
    let output = match o.output.as_ref() {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(v) => Some(recorded_answer(v)),
    };
    let nonblank = |s: &Option<String>| s.clone().filter(|s| !s.trim().is_empty());
    let trace_name = nonblank(&o.trace_name);
    // A call sent by OpenTelemetry has no trace name and is named "{operation} {model}", which
    // names a model, not a process: it is keyed as the OpenTelemetry reader keys it, by its agent,
    // else its service, else (with no name) by its system prompt's template.
    let named_by_model =
        trace_name.is_none() && nonblank(&o.name).as_deref().is_some_and(genai_call_name);
    let name = if named_by_model {
        let md = o.metadata.as_ref();
        metadata_text(md, "attributes", "gen_ai.agent.name")
            .or_else(|| metadata_text(md, "resourceAttributes", "service.name"))
    } else {
        trace_name.or_else(|| o.name.clone())
    };
    let named_by_trace = nonblank(&o.trace_name).is_some() || named_by_model;

    let mut row = finish(
        Call {
            trace_id: o.trace_id.clone().unwrap_or_default(),
            span_id: o.id.clone(),
            prompt_name: o.prompt_name.clone(),
            prompt_version: o.prompt_version.as_ref().and_then(|v| match v {
                Value::Number(n) => Some(n.to_string()),
                Value::String(s) => Some(s.clone()),
                _ => None,
            }),
            name,
            provider: None,
            model: o.model.clone(),
            system: None,
            messages,
            tools,
            output,
            tokens_in,
            cache_read_tokens,
            cache_write_tokens,
            tokens_out,
            cost_usd,
            latency_ms,
            is_error: o.level.as_deref() == Some("ERROR"),
            user: o.user_id.clone(),
            session: o.session_id.clone(),
            started_at: Some(started),
        },
        pseudo,
        level,
    )?;
    // The trace's name (or the agent, service or template) keys the process; the row keeps the
    // observation's own name.
    if named_by_trace {
        row.span_name = o
            .name
            .as_deref()
            .map(|n| scrub(n, level, &mut row.redaction_count));
    }
    Some(row)
}

/// A chat message as an SDK records it: a role, with content or tool calls.
fn is_message(v: &Value) -> bool {
    v.get("role").is_some_and(Value::is_string)
        && (v.get("content").is_some() || v.get("tool_calls").is_some())
}

/// The chat messages and tool definitions in an input: a message array, an object with
/// `messages` and `tools`, or anything else as the one user message. Any item of an array that
/// is not a message, an application's own object included, is a user message holding it whole.
fn split_input(input: Option<Value>) -> (Vec<Value>, Option<Value>) {
    let as_message = |m: &Value| {
        if is_message(m) {
            m.clone()
        } else {
            message("user", m.clone())
        }
    };
    match input {
        None => (Vec::new(), None),
        Some(Value::Array(a)) => (a.iter().map(as_message).collect(), None),
        Some(Value::Object(o)) if o.get("messages").is_some_and(Value::is_array) => (
            o["messages"]
                .as_array()
                .into_iter()
                .flatten()
                .map(as_message)
                .collect(),
            o.get("tools").filter(|t| !t.is_null()).cloned(),
        ),
        Some(other) => (vec![message("user", other)], None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn obs(v: Value) -> Observation {
        serde_json::from_value(v).unwrap()
    }

    fn generation() -> Value {
        json!({
            "id": "obs-1", "traceId": "tr-1", "type": "GENERATION",
            "startTime": "2026-11-20T09:00:00.000Z", "endTime": "2026-11-20T09:00:01.250Z",
            "name": "extract-invoice", "level": "DEFAULT",
            "userId": "anna.weber@exampla.example", "sessionId": "sess-9",
            "input": {"messages": [
                {"role": "system", "content": "Extract the invoice fields as JSON."},
                {"role": "user", "content": "Rechnung 2024-118, IBAN DE89370400440532013000, Betrag 1.500,00 EUR"}
            ], "tools": [{"name": "lookup_vendor"}]},
            "output": {"invoice_number": "2024-118", "amount": "1500.00"},
            "model": "claude-sonnet-5-5", "inputUsage": 812.0, "outputUsage": 64.0,
            "totalCost": 0.0031, "promptName": "invoice-extract", "promptVersion": 3,
            "traceName": "invoice-intake"
        })
    }

    #[test]
    fn maps_a_generation_redacted_and_pseudonymised() {
        let p = Pseudonymiser::new([1; 32]);
        let row = to_row(&obs(generation()), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(row.process_key.as_deref(), Some("prompt:invoice-extract"));
        assert_eq!(row.prompt_version.as_deref(), Some("3"));
        assert_eq!(row.provider.as_deref(), Some("anthropic"));
        assert_eq!(row.latency_ms, Some(1250));
        assert_eq!(row.tokens_in, Some(812));
        assert_eq!(
            row.system_text.as_deref(),
            Some("Extract the invoice fields as JSON.")
        );
        let input = row.input_json.unwrap();
        assert!(
            !input.contains("DE89370400440532013000"),
            "IBAN must be redacted"
        );
        assert!(row.redaction_count >= 1);
        assert!(row.tools_json.unwrap().contains("lookup_vendor"));
        let group = row.split_group.unwrap();
        assert!(!group.contains("anna"));
        assert!(!row.is_error);
    }

    #[test]
    fn names_are_redacted_before_they_are_stored_or_keyed() {
        let p = Pseudonymiser::new([1; 32]);
        let mut g = generation();
        g["promptName"] = Value::Null;
        g["traceName"] = json!("intake for anna@example.com");
        g["name"] = json!("extract for anna@example.com");
        let row = to_row(&obs(g.clone()), &p, PrivacyLevel::Strict).unwrap();
        assert_eq!(row.process_key.as_deref(), Some("name:intake for [EMAIL]"));
        assert_eq!(row.span_name.as_deref(), Some("extract for [EMAIL]"));

        g["promptName"] = json!("invoice IBAN DE89 3704 0044 0532 0130 00");
        let row = to_row(&obs(g), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(row.prompt_name.as_deref(), Some("invoice IBAN [IBAN]"));
        assert_eq!(
            row.process_key.as_deref(),
            Some("prompt:invoice IBAN [IBAN]")
        );
    }

    #[test]
    fn stored_json_parses_back_after_a_password_is_redacted() {
        let p = Pseudonymiser::new([1; 32]);
        let mut g = generation();
        g["input"]["messages"][1]["content"] = json!("my password: hunter2");
        g["output"] = json!({"login": {"password": "hunter2"}});
        let row = to_row(&obs(g), &p, PrivacyLevel::Standard).unwrap();
        let input: Value = serde_json::from_str(row.input_json.as_deref().unwrap()).unwrap();
        assert_eq!(input["messages"][1]["content"], "my [PASSWORD]");
        assert_eq!(input["tools"][0]["name"], "lookup_vendor");
        let output: Value = serde_json::from_str(row.output_json.as_deref().unwrap()).unwrap();
        assert_eq!(output, json!({"login": {"password": "[PASSWORD]"}}));
    }

    #[test]
    fn a_secret_in_the_model_never_reaches_the_row_and_the_provider_still_reads_it() {
        let p = Pseudonymiser::new([1; 32]);
        let mut g = generation();
        g["model"] = json!(format!(
            "claude-sonnet-5-5 key sk-proj-{}",
            "Ab3dEf7hIj".repeat(4)
        ));
        let base = to_row(&obs(generation()), &p, PrivacyLevel::Standard).unwrap();
        let row = to_row(&obs(g), &p, PrivacyLevel::Standard).unwrap();
        let model = row.model.as_deref().unwrap();
        assert!(!model.contains("sk-proj"), "{model}");
        assert!(model.starts_with("claude-sonnet-5-5"));
        assert_eq!(row.provider.as_deref(), Some("anthropic"));
        assert_eq!(row.redaction_count, base.redaction_count + 1);
        assert_eq!(base.model.as_deref(), Some("claude-sonnet-5-5"));
    }

    #[test]
    fn a_token_sum_overflow_refuses_the_row_and_returns_normally() {
        let p = Pseudonymiser::new([1; 32]);
        let mut g = generation();
        g["inputUsage"] = Value::Null;
        g["usageDetails"] = json!({"input": i64::MAX, "input_cached_tokens": i64::MAX});
        assert!(to_row(&obs(g.clone()), &p, PrivacyLevel::Standard).is_none());
        g["usageDetails"] = json!({"input": 800, "input_cached_tokens": 12, "output": 64});
        let row = to_row(&obs(g), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(row.tokens_in, Some(812));
    }

    fn usage(details: Value) -> (Option<i64>, Option<i64>) {
        let mut g = generation();
        g["inputUsage"] = Value::Null;
        g["outputUsage"] = Value::Null;
        g["usageDetails"] = details;
        let row = to_row(
            &obs(g),
            &Pseudonymiser::new([1; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        (row.tokens_in, row.tokens_out)
    }

    #[test]
    fn cache_reads_and_writes_count_as_input() {
        assert_eq!(
            usage(json!({"input": 10, "cache_read_input_tokens": 2,
                "cache_creation_input_tokens": 3, "output": 4, "output_reasoning_tokens": 1,
                "total": 20})),
            (Some(15), Some(5))
        );
        let mut g = generation();
        g["inputUsage"] = Value::Null;
        g["usageDetails"] = json!({"input": 10, "input_cached_tokens": 4,
            "cache_read_input_tokens": 2, "cache_creation_input_tokens": 3, "output": 4});
        let row = to_row(
            &obs(g),
            &Pseudonymiser::new([1; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!(
            (row.tokens_in, row.cache_read_tokens, row.cache_write_tokens),
            (Some(19), Some(6), Some(3)),
            "the usage types that name a cache are carried apart"
        );
        let total = to_row(
            &obs(generation()),
            &Pseudonymiser::new([1; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!(
            (total.cache_read_tokens, total.cache_write_tokens),
            (None, None),
            "an input total without usage types has no cache count"
        );
    }

    #[test]
    fn cache_buckets_beside_input_usage_are_kept_and_never_added_again() {
        let p = Pseudonymiser::new([1; 32]);
        let mut g = generation();
        g["inputUsage"] = json!(15.0);
        g["usageDetails"] = json!({"input": 10, "cache_read_input_tokens": 2,
            "cache_creation_input_tokens": 3, "output": 4});
        let row = to_row(&obs(g.clone()), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(
            (row.tokens_in, row.cache_read_tokens, row.cache_write_tokens),
            (Some(15), Some(2), Some(3))
        );
        g["usageDetails"] = json!({"input": 15, "output": 4});
        let row = to_row(&obs(g), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(
            (row.tokens_in, row.cache_read_tokens, row.cache_write_tokens),
            (Some(15), None, None)
        );
    }

    fn beside_input_usage(details: Value) -> TraceRow {
        let mut g = generation();
        g["inputUsage"] = json!(15.0);
        g["usageDetails"] = details;
        to_row(
            &obs(g),
            &Pseudonymiser::new([1; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap()
    }

    fn input_counts(row: &TraceRow) -> (Option<i64>, Option<i64>, Option<i64>) {
        (row.tokens_in, row.cache_read_tokens, row.cache_write_tokens)
    }

    #[test]
    fn a_broken_cache_bucket_beside_input_usage_leaves_the_call_without_an_input_count() {
        for read in [json!(-2), json!(2.5), json!("two"), json!(1e300)] {
            let details = json!({"input": 10, "cache_read_input_tokens": read,
                "cache_creation_input_tokens": 3, "output": 4});
            let code = cache_sum(details.as_object().unwrap(), false);
            assert_eq!(code, Err(BROKEN_CACHE_BUCKET), "read bucket {read}");
            let row = beside_input_usage(details);
            assert_eq!(input_counts(&row), (None, None, None), "read bucket {read}");
        }
    }

    #[test]
    fn overflowing_cache_buckets_beside_input_usage_leave_the_call_without_an_input_count() {
        let details = json!({"input": 10, "cache_read_input_tokens": i64::MAX,
            "input_cached_tokens": 1, "output": 4});
        let code = cache_sum(details.as_object().unwrap(), false);
        assert_eq!(code, Err(BROKEN_CACHE_BUCKET));
        assert_eq!(
            input_counts(&beside_input_usage(details)),
            (None, None, None)
        );
    }

    fn usage_total(key: &str, n: f64) -> TraceRow {
        let mut g = generation();
        g[key] = json!(n);
        g["usageDetails"] = json!({"input": 10, "cache_read_input_tokens": 2,
            "cache_creation_input_tokens": 3, "output": 4});
        to_row(
            &obs(g),
            &Pseudonymiser::new([1; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap()
    }

    #[test]
    fn a_negative_input_usage_is_left_out_and_never_read_as_cache_exceeding_it() {
        assert_eq!(usage_count(-15.0), Err(NEGATIVE_USAGE));
        assert_eq!(
            input_counts(&usage_total("inputUsage", -15.0)),
            (None, None, None)
        );
    }

    #[test]
    fn a_fractional_input_usage_is_left_out() {
        assert_eq!(usage_count(15.7), Err(FRACTIONAL_USAGE));
        assert_eq!(usage_total("inputUsage", 15.7).tokens_in, None);
    }

    #[test]
    fn an_input_usage_too_large_for_a_count_is_left_out() {
        assert_eq!(usage_count(1e300), Err(USAGE_TOO_LARGE));
        assert_eq!(
            usage_count(9_223_372_036_854_775_808.0),
            Err(USAGE_TOO_LARGE)
        );
        assert_eq!(usage_total("inputUsage", 1e300).tokens_in, None);
        assert_eq!(usage_count(15.0), Ok(15), "a whole count is kept");
    }

    #[test]
    fn a_negative_output_usage_is_left_out() {
        assert_eq!(usage_count(-1_000_000.0), Err(NEGATIVE_USAGE));
        assert_eq!(usage_total("outputUsage", -1_000_000.0).tokens_out, None);
    }

    #[test]
    fn a_malformed_usage_bucket_gives_no_count_rather_than_a_partial_one() {
        assert_eq!(
            usage(json!({"input": 10, "input_cached_tokens": true, "output": 4.5})),
            (None, None)
        );
        assert_eq!(usage(json!({"input": -1, "output": 4})), (None, Some(4)));
        assert_eq!(
            usage(json!({"input": 10, "input_cached_tokens": 0, "output": "4"})),
            (Some(10), Some(4)),
            "a reported zero and a numeric string are counts"
        );
    }

    #[test]
    fn a_text_answer_that_looks_like_json_is_stored_as_the_text() {
        let p = Pseudonymiser::new([1; 32]);
        let mut g = generation();
        g["output"] = json!("{\"status\":\"ok\"}");
        let row = to_row(&obs(g.clone()), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(
            row.output_json.as_deref(),
            Some("\"{\\\"status\\\":\\\"ok\\\"}\"")
        );
        g["output"] = json!(
            "{\"role\":\"assistant\",\"content\":null,\"tool_calls\":[{\"id\":\"c1\",\
             \"type\":\"function\",\"function\":{\"name\":\"lookup\",\"arguments\":\"{}\"}}]}"
        );
        let row = to_row(&obs(g), &p, PrivacyLevel::Standard).unwrap();
        let out: Value = serde_json::from_str(row.output_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            out,
            json!({"tool_calls": [{"id": "c1", "name": "lookup", "arguments": {}}]})
        );
    }

    #[test]
    fn an_object_output_is_kept_as_given_and_its_calls_are_read_as_calls() {
        let p = Pseudonymiser::new([1; 32]);
        let output = |v: Value| {
            let mut g = generation();
            g["output"] = v;
            let row = to_row(&obs(g), &p, PrivacyLevel::Standard).unwrap();
            serde_json::from_str::<Value>(row.output_json.as_deref().unwrap()).unwrap()
        };
        let app = json!({"currency": "GBP", "invoice_number": "INV-1"});
        assert_eq!(output(app.clone()), app);
        assert_eq!(
            output(
                json!({"role": "assistant", "content": null, "tool_calls": [{"id": "c1",
                "type": "function", "function": {"name": "lookup", "arguments": "{}"}}]})
            ),
            json!({"tool_calls": [{"id": "c1", "name": "lookup", "arguments": {}}]})
        );
    }

    #[test]
    fn an_application_object_in_an_input_array_keeps_every_field() {
        let mut g = generation();
        g["input"] = json!(
            "[{\"sku\":\"A\",\"size\":\"M\"},{\"role\":\"user\",\"content\":\"In stock?\"},\
             {\"role\":\"assistant\",\"tool_calls\":[{\"id\":\"c1\",\"type\":\"function\",\
             \"function\":{\"name\":\"stock\",\"arguments\":\"{}\"}}]}]"
        );
        let row = to_row(
            &obs(g),
            &Pseudonymiser::new([1; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        let input: Value = serde_json::from_str(row.input_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            input["messages"],
            json!([
                {"role": "user", "content": {"sku": "A", "size": "M"}},
                {"role": "user", "content": "In stock?"},
                {"role": "assistant", "content": null, "tool_calls": [{"id": "c1",
                    "type": "function", "function": {"name": "stock", "arguments": "{}"}}]},
            ])
        );
    }

    #[test]
    fn an_end_before_the_start_gives_way_to_the_latency_field() {
        let mut g = generation();
        g["endTime"] = json!("2026-11-20T08:59:59.9995Z");
        g["latency"] = json!(0.025);
        let row = to_row(
            &obs(g),
            &Pseudonymiser::new([1; 32]),
            PrivacyLevel::Standard,
        )
        .unwrap();
        assert_eq!(row.latency_ms, Some(25));
    }

    #[test]
    fn a_secret_in_an_observation_id_never_reaches_the_row() {
        let p = Pseudonymiser::new([1; 32]);
        let mut g = generation();
        g["id"] = json!("4111111111111111");
        g["traceId"] = Value::Null;
        let row = to_row(&obs(g), &p, PrivacyLevel::Standard).unwrap();
        assert!(row.external_span_id.starts_with("h:"));
        assert_eq!(row.external_trace_id, row.external_span_id);
        let plain = to_row(&obs(generation()), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(
            (
                plain.external_trace_id.as_str(),
                plain.external_span_id.as_str()
            ),
            ("tr-1", "obs-1")
        );
    }

    #[test]
    fn skips_non_generations_and_falls_back_to_names() {
        let p = Pseudonymiser::new([1; 32]);
        let mut span = generation();
        span["type"] = json!("SPAN");
        assert!(to_row(&obs(span), &p, PrivacyLevel::Standard).is_none());

        let mut bare = generation();
        bare["promptName"] = Value::Null;
        bare["promptVersion"] = Value::Null;
        bare["level"] = json!("ERROR");
        let row = to_row(&obs(bare), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(row.process_key.as_deref(), Some("name:invoice-intake"));
        assert!(row.is_error);
    }

    /// Langfuse answers a generation that recorded no usage, as a failed call does, with
    /// `inputUsage` 0, `outputUsage` 0, empty `usageDetails`, and a cost of 0 or none: its tokens
    /// and its cost are unknown, not 0. A count or a cost the generation did record stays.
    #[test]
    fn zero_usage_without_details_is_unknown_not_zero() {
        let p = Pseudonymiser::new([1; 32]);
        for (total, details) in [
            (json!(0), json!({"input": 0, "output": 0, "total": 0})),
            (Value::Null, json!({})),
        ] {
            let mut g = generation();
            g["level"] = json!("ERROR");
            g["inputUsage"] = json!(0.0);
            g["outputUsage"] = json!(0.0);
            g["usageDetails"] = json!({});
            g["totalCost"] = total.clone();
            g["costDetails"] = details;
            let row = to_row(&obs(g), &p, PrivacyLevel::Standard).unwrap();
            assert_eq!(
                (row.tokens_in, row.tokens_out, row.cost_usd),
                (None, None, None),
                "{total}"
            );
        }
        let mut charged = generation();
        charged["inputUsage"] = json!(0.0);
        charged["outputUsage"] = json!(0.0);
        charged["usageDetails"] = json!({});
        charged["totalCost"] = json!(0.0004);
        let row = to_row(&obs(charged), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!((row.tokens_in, row.cost_usd), (None, Some(0.0004)));
        let mut counted = generation();
        counted["outputUsage"] = json!(0.0);
        counted["usageDetails"] = json!({"input": 812, "output": 0});
        let row = to_row(&obs(counted), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!((row.tokens_in, row.tokens_out), (Some(812), Some(0)));
    }

    /// A call sent to Langfuse by OpenTelemetry has no trace name, and its own name is the
    /// conventions' "{operation} {model}", which would make every model a process. Such a name
    /// never keys the process: the call is keyed as the OpenTelemetry reader keys it, by
    /// `gen_ai.agent.name`, else by the service, both kept in the observation's metadata, else by
    /// its system prompt's template. It stays the row's span name.
    #[test]
    fn an_otel_generation_named_by_operation_and_model_is_keyed_by_its_service() {
        let p = Pseudonymiser::new([1; 32]);
        let mut g = generation();
        g["promptName"] = Value::Null;
        g["traceName"] = Value::Null;
        g["name"] = json!("chat claude-sonnet-5-5");
        let row = to_row(&obs(g.clone()), &p, PrivacyLevel::Standard).unwrap();
        let key = row.process_key.as_deref().unwrap();
        assert!(key.starts_with("template:"), "{key}");
        assert_eq!(row.span_name.as_deref(), Some("chat claude-sonnet-5-5"));

        g["metadata"] = json!({"resourceAttributes": {"service.name": "summarize-doc"},
            "attributes": {"gen_ai.operation.name": "chat"}});
        let row = to_row(&obs(g.clone()), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(row.process_key.as_deref(), Some("name:summarize-doc"));
        assert_eq!(row.span_name.as_deref(), Some("chat claude-sonnet-5-5"));

        g["metadata"]["attributes"]["gen_ai.agent.name"] = json!("doc-summarizer");
        let row = to_row(&obs(g.clone()), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(row.process_key.as_deref(), Some("name:doc-summarizer"));

        // A trace name still wins, and a name of another form still keys.
        g["traceName"] = json!("summaries");
        let row = to_row(&obs(g.clone()), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(row.process_key.as_deref(), Some("name:summaries"));
        g["traceName"] = Value::Null;
        g["name"] = json!("summarize");
        let row = to_row(&obs(g), &p, PrivacyLevel::Standard).unwrap();
        assert_eq!(row.process_key.as_deref(), Some("name:summarize"));
    }

    #[tokio::test]
    async fn pages_with_basic_auth_and_cursor() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/public/v2/observations"))
            .and(header("authorization", "Basic cGstbGYtdDpzay1sZi10"))
            .and(query_param("type", "GENERATION"))
            .and(query_param("cursor", "c2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": [], "meta": {}})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/public/v2/observations"))
            .and(header("authorization", "Basic cGstbGYtdDpzay1sZi10"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"data": [generation()], "meta": {"cursor": "c2"}})),
            )
            .mount(&server)
            .await;
        let client =
            LangfuseClient::new(reqwest::Client::new(), &server.uri(), "pk-lf-t", "sk-lf-t")
                .unwrap();
        let first = client
            .page(Some("2026-11-01T00:00:00Z"), None, 500)
            .await
            .unwrap();
        assert_eq!(first.observations.len(), 1);
        assert_eq!(first.cursor.as_deref(), Some("c2"));
        let second = client.page(None, Some("c2"), 500).await.unwrap();
        assert!(second.observations.is_empty());
        assert!(second.cursor.is_none());
    }

    fn recorded(name: &str) -> Value {
        let path = format!(
            "{}/tests/fixtures/langfuse-v2/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// The documented v2 API, from recorded answers in the shape of its OpenAPI reference
    /// (raw-string input and output, `usageDetails`, `costDetails`, no `inputUsage`, an empty
    /// page that still carries a cursor).
    #[tokio::test]
    async fn reads_the_documented_v2_api_from_recorded_answers() {
        let server = MockServer::start().await;
        for (cursor, page) in [("c2", "page-2.json"), ("c3", "page-3.json")] {
            Mock::given(method("GET"))
                .and(path("/api/public/v2/observations"))
                .and(query_param("fields", FIELDS))
                .and(query_param("cursor", cursor))
                .respond_with(ResponseTemplate::new(200).set_body_json(recorded(page)))
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/api/public/v2/observations"))
            .and(query_param("fields", FIELDS))
            .and(query_param("type", "GENERATION"))
            .and(query_param("fromStartTime", "2026-11-01T00:00:00Z"))
            .respond_with(ResponseTemplate::new(200).set_body_json(recorded("page-1.json")))
            .mount(&server)
            .await;
        let client =
            LangfuseClient::new(reqwest::Client::new(), &server.uri(), "pk-lf-t", "sk-lf-t")
                .unwrap();
        let p = Pseudonymiser::new([1; 32]);
        let mut rows = Vec::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0;
        loop {
            let from = cursor.is_none().then_some("2026-11-01T00:00:00Z");
            let page = client
                .page(from, cursor.as_deref(), MAX_PAGE)
                .await
                .unwrap();
            pages += 1;
            rows.extend(
                page.observations
                    .iter()
                    .filter_map(|o| to_row(o, &p, PrivacyLevel::Standard)),
            );
            match page.cursor {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        assert_eq!(
            (pages, rows.len()),
            (3, 3),
            "the empty page did not stop the pull"
        );

        let tool = &rows[0];
        assert_eq!(
            tool.process_key.as_deref(),
            Some("prompt:order-change-agent")
        );
        assert_eq!((tool.tokens_in, tool.tokens_out), (Some(160), Some(14)));
        assert_eq!(tool.cost_usd, Some(0.000488));
        assert_eq!(tool.latency_ms, Some(1348), "no endTime: the latency field");
        assert_eq!(tool.prompt_version.as_deref(), Some("2"));
        let output: Value = serde_json::from_str(tool.output_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            output,
            json!({"tool_calls": [{"id": "call_01", "name": "lookup_order",
                "arguments": {"order_id": "B-1001"}}]})
        );
        let input: Value = serde_json::from_str(tool.input_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            input["messages"][1]["content"],
            "Please make it three of SKU-1."
        );
        assert_eq!(
            tool.system_text.as_deref(),
            Some("Change the order as the customer asks.")
        );
        assert!(tool.tools_json.as_deref().unwrap().contains("lookup_order"));

        let reasoning = &rows[1];
        assert_eq!(
            (reasoning.tokens_in, reasoning.tokens_out),
            (Some(100), Some(2939)),
            "reasoning tokens are output"
        );
        assert_eq!(reasoning.cost_usd, Some(0.035468), "costDetails.total");
        assert_eq!(reasoning.output_json.as_deref(), Some("\"delivery_note\""));
        assert_eq!(reasoning.latency_ms, Some(4120));

        let failed = &rows[2];
        assert!(failed.is_error);
        assert_eq!(failed.process_key.as_deref(), Some("name:invoice-intake"));
        assert!(failed.input_json.is_none() && failed.output_json.is_none());
        assert_eq!((failed.tokens_in, failed.tokens_out), (None, None));
        assert_eq!(failed.cost_usd, None, "no usage: the cost of 0 is no cost");
        assert!(failed.split_group.is_none());
    }

    #[tokio::test]
    async fn wrong_keys_are_unauthorized() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let client =
            LangfuseClient::new(reqwest::Client::new(), &server.uri(), "pk", "bad").unwrap();
        assert!(matches!(
            client.check().await,
            Err(TraceError::Unauthorized)
        ));
    }
}
