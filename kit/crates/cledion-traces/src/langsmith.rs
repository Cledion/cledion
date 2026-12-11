//! LangSmith, read-only in what it is asked: `GET /api/v1/sessions` lists the workspace's
//! projects, `POST /api/v2/runs/query` (a query, it changes nothing) reads their LLM runs,
//! newest first, 1,000 a page while `next_cursor` is set. The key goes in `X-API-Key`; a
//! service key scoped to an organisation also needs the workspace id in `X-Tenant-Id`.
//! LangSmith has no read-only key type: a key of a workspace Viewer role reads and cannot
//! write.
//!
//! LLM runs hold chat messages in LangChain's serialised form, as `{role, content}` or as
//! `{type: human|ai|system, content}`, sometimes in a batch (a list of lists); outputs as
//! `messages`, `generations` or a provider's own response. All are read.

use cledion_redact::PrivacyLevel;
use serde_json::{json, Value};

use crate::bodies::response;
use crate::normal::{
    any_tool_call, count, finish, flatten, message, message_answer, millis, parse_time, tool_call,
    tool_calls_in, Call,
};
use crate::{source_base, Pseudonymiser, TraceError, TraceRow};

pub const MAX_PAGE: u32 = 1_000;

const SELECTS: [&str; 18] = [
    "ID",
    "NAME",
    "RUN_TYPE",
    "STATUS",
    "START_TIME",
    "END_TIME",
    "LATENCY_SECONDS",
    "ERROR",
    "EXTRA",
    "METADATA",
    "INPUTS",
    "OUTPUTS",
    "TRACE_ID",
    "THREAD_ID",
    "PROMPT_TOKENS",
    "COMPLETION_TOKENS",
    "TOTAL_COST",
    "PROJECT_ID",
];

pub struct LangSmithClient {
    http: reqwest::Client,
    base: String,
    api_key: String,
    tenant: Option<String>,
}

/// Projects asked for a page of the project list, the most the API gives.
pub const PROJECT_PAGE: usize = 100;
/// Pages of projects read at most: 100,000 projects.
const MAX_PROJECT_PAGES: usize = 1_000;

/// A workspace's tracing projects: the ids read, and the experiment projects left out.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Projects {
    pub ids: Vec<String>,
    pub experiments: usize,
}

/// One page of runs as rows, how many runs it held, and the cursor for the next.
#[derive(Debug)]
pub struct ApiPage {
    pub fetched: usize,
    pub rows: Vec<TraceRow>,
    pub cursor: Option<String>,
}

fn status_error(status: u16) -> Result<(), TraceError> {
    match status {
        200 => Ok(()),
        401 | 403 => Err(TraceError::Unauthorized),
        429 => Err(TraceError::RateLimited),
        s => Err(TraceError::Status(s)),
    }
}

impl LangSmithClient {
    pub fn new(
        http: reqwest::Client,
        base_url: &str,
        api_key: &str,
        tenant: Option<&str>,
    ) -> Result<Self, TraceError> {
        Ok(Self {
            http,
            base: source_base(base_url)?,
            api_key: api_key.trim().to_string(),
            tenant: tenant
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_string),
        })
    }

    fn with_auth(&self, r: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let r = r.header("X-API-Key", &self.api_key);
        match &self.tenant {
            Some(t) => r.header("X-Tenant-Id", t),
            None => r,
        }
    }

    /// The ids of the workspace's tracing projects, experiments left out ([`Self::project_list`]).
    pub async fn projects(&self) -> Result<Vec<String>, TraceError> {
        self.project_list().await.map(|p| p.ids)
    }

    /// The workspace's tracing projects, read page by page (`offset`, [`PROJECT_PAGE`] a page,
    /// the most the API gives) up to a short page. A project with a `reference_dataset_id` holds
    /// a dataset's experiment (evaluation runs), not the company's traffic: it is left out and
    /// counted.
    pub async fn project_list(&self) -> Result<Projects, TraceError> {
        let mut out = Projects::default();
        for page in 0..MAX_PROJECT_PAGES {
            let offset = (page * PROJECT_PAGE).to_string();
            let limit = PROJECT_PAGE.to_string();
            let response = self
                .with_auth(self.http.get(format!("{}/api/v1/sessions", self.base)))
                .query(&[("limit", limit.as_str()), ("offset", offset.as_str())])
                .send()
                .await
                .map_err(|_| TraceError::Network)?;
            status_error(response.status().as_u16())?;
            let body: Value = response.json().await.map_err(|_| TraceError::Decode)?;
            let list = body.as_array().ok_or(TraceError::Decode)?;
            for p in list {
                let Some(id) = p.get("id").and_then(Value::as_str) else {
                    continue;
                };
                if p.get("reference_dataset_id").is_some_and(|d| !d.is_null()) {
                    out.experiments += 1;
                } else {
                    out.ids.push(id.to_string());
                }
            }
            if list.len() < PROJECT_PAGE {
                return Ok(out);
            }
        }
        Err(TraceError::TooManyProjects)
    }

    /// Checks the key can list projects, without keeping anything.
    pub async fn check(&self) -> Result<(), TraceError> {
        self.projects().await.map(|_| ())
    }

    /// One page of LLM runs of these projects that started at or after `from`.
    pub async fn page(
        &self,
        projects: &[String],
        from: &str,
        cursor: Option<&str>,
        pseudo: &Pseudonymiser,
        level: PrivacyLevel,
    ) -> Result<ApiPage, TraceError> {
        let mut body = json!({
            "project_ids": projects,
            "run_type": "LLM",
            "min_start_time": from,
            "page_size": MAX_PAGE,
            "selects": SELECTS,
        });
        if let Some(c) = cursor {
            body["cursor"] = Value::String(c.to_string());
        }
        let response = self
            .with_auth(self.http.post(format!("{}/api/v2/runs/query", self.base)))
            .json(&body)
            .send()
            .await
            .map_err(|_| TraceError::Network)?;
        status_error(response.status().as_u16())?;
        let body: Value = response.json().await.map_err(|_| TraceError::Decode)?;
        let items = body
            .get("items")
            .and_then(Value::as_array)
            .ok_or(TraceError::Decode)?;
        Ok(ApiPage {
            fetched: items.len(),
            rows: items.iter().filter_map(|r| row(r, pseudo, level)).collect(),
            cursor: body
                .get("next_cursor")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .map(str::to_string),
        })
    }
}

/// A LangChain message in any of its stored forms as `{role, content}`, with the tool calls an
/// assistant asked for (`tool_calls`, as `{id, name, arguments}`) and the call a tool's result
/// answers (`tool_call_id`).
fn lc_message(m: &Value) -> Value {
    let (role, fields) = if let Some(kwargs) = m.get("kwargs") {
        // Serialised: {lc: 1, type: "constructor", id: [..., "HumanMessage"], kwargs: {content}}.
        let class = m
            .get("id")
            .and_then(Value::as_array)
            .and_then(|a| a.last())
            .and_then(Value::as_str)
            .unwrap_or("");
        let role = match class {
            "SystemMessage" => "system",
            "AIMessage" | "AIMessageChunk" => "assistant",
            "ToolMessage" | "FunctionMessage" => "tool",
            _ => "user",
        };
        (role, kwargs)
    } else {
        let role = match m
            .get("role")
            .or_else(|| m.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("user")
        {
            "human" => "user",
            "ai" => "assistant",
            other => other,
        };
        (role, m)
    };
    let mut out = message(role, flatten(fields.get("content").unwrap_or(&Value::Null)));
    let calls = lc_tool_calls(fields);
    if !calls.is_empty() {
        out["tool_calls"] = Value::Array(calls);
    }
    if let Some(id) = fields.get("tool_call_id").filter(|v| !v.is_null()) {
        out["tool_call_id"] = id.clone();
    }
    out
}

/// A message's tool calls: LangChain's own (`tool_calls` of `{name, args, id}`), else the
/// provider's in `additional_kwargs.tool_calls` (OpenAI's `function` shape).
fn lc_tool_calls(fields: &Value) -> Vec<Value> {
    let own: Vec<Value> = fields
        .get("tool_calls")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| {
            let langchain = || {
                Some(tool_call(
                    c.get("id"),
                    c.get("name")?.as_str()?,
                    c.get("args"),
                ))
            };
            match c.get("args") {
                Some(_) => langchain(),
                None => any_tool_call(c).or_else(langchain),
            }
        })
        .collect();
    if !own.is_empty() {
        return own;
    }
    tool_calls_in(
        fields
            .get("additional_kwargs")
            .and_then(|a| a.get("tool_calls")),
    )
}

/// What an assistant message answered: its tool calls when it made any, else its content.
fn answer_of(m: &Value) -> Value {
    message_answer(&lc_message(m)).unwrap_or(Value::Null)
}

fn input_messages(inputs: &Value) -> Vec<Value> {
    let list = inputs.get("messages").or_else(|| inputs.get("prompts"));
    let Some(Value::Array(items)) = list else {
        return Vec::new();
    };
    // A batch of conversations is a list of lists; the run answered the first.
    let items = match items.first() {
        Some(Value::Array(first)) => first.clone(),
        _ => items.clone(),
    };
    items
        .iter()
        .map(|m| match m {
            Value::String(s) => message("user", Value::String(s.clone())),
            other => lc_message(other),
        })
        .collect()
}

fn output_of(outputs: &Value) -> Option<Value> {
    if let Some(m) = outputs
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|a| a.last())
    {
        return Some(answer_of(m));
    }
    if let Some(g) = outputs
        .get("generations")
        .and_then(|g| g.get(0))
        .and_then(|g| g.get(0).or(Some(g)))
    {
        if let Some(m) = g.get("message") {
            return Some(answer_of(m));
        }
        if let Some(t) = g.get("text") {
            return Some(t.clone());
        }
    }
    response(outputs)
        .and_then(|r| r.output)
        .or_else(|| outputs.get("output").cloned())
}

/// Class names of chat-model wrappers say nothing about the process.
fn generic_name(name: &str) -> bool {
    let n = name.trim();
    n.is_empty()
        || n.eq_ignore_ascii_case("llm")
        || n.eq_ignore_ascii_case("chat_model")
        || (n.starts_with("Chat") && !n.contains(' '))
        || n.ends_with("LLM")
}

fn text_field(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}

/// One LLM run as a row, redacted; `None` for other run types or a run without a start.
pub fn row(r: &Value, pseudo: &Pseudonymiser, level: PrivacyLevel) -> Option<TraceRow> {
    if r.get("run_type")
        .and_then(Value::as_str)
        .is_some_and(|t| !t.eq_ignore_ascii_case("llm"))
    {
        return None;
    }
    let meta = r
        .get("metadata")
        .filter(|m| m.is_object())
        .or_else(|| r.get("extra").and_then(|e| e.get("metadata")))
        .cloned()
        .unwrap_or(Value::Null);
    let inputs = r.get("inputs").cloned().unwrap_or(Value::Null);
    let outputs = r.get("outputs").cloned().unwrap_or(Value::Null);
    let started = text_field(r, "start_time").and_then(|t| parse_time(&t));
    let ended = text_field(r, "end_time").and_then(|t| parse_time(&t));
    let latency = r
        .get("latency_seconds")
        .and_then(Value::as_f64)
        .map(|s| (s * 1000.0).round() as i64)
        .or_else(|| started.zip(ended).and_then(|(s, e)| millis(s, e)));
    let status = text_field(r, "status").unwrap_or_default();
    let tools = inputs
        .get("tools")
        .or_else(|| {
            r.get("extra")
                .and_then(|e| e.get("invocation_params"))
                .and_then(|p| p.get("tools"))
        })
        .cloned();
    let cost = match r.get("total_cost") {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    };

    finish(
        Call {
            trace_id: text_field(r, "trace_id").unwrap_or_default(),
            span_id: text_field(r, "id")?,
            prompt_name: text_field(&meta, "prompt_name")
                .or_else(|| text_field(&meta, "ls_prompt_name")),
            prompt_version: text_field(&meta, "prompt_version").or_else(|| {
                meta.get("prompt_version")
                    .filter(|v| v.is_number())
                    .map(Value::to_string)
            }),
            name: text_field(r, "name").filter(|n| !generic_name(n)),
            provider: text_field(&meta, "ls_provider"),
            model: text_field(&meta, "ls_model_name"),
            system: inputs.get("system").map(crate::normal::text_of),
            messages: input_messages(&inputs),
            tools,
            output: output_of(&outputs),
            tokens_in: count(r.get("prompt_tokens")),
            cache_read_tokens: None,
            cache_write_tokens: None,
            tokens_out: count(r.get("completion_tokens")),
            cost_usd: cost,
            latency_ms: latency,
            is_error: status.eq_ignore_ascii_case("error")
                || r.get("error").is_some_and(|e| !e.is_null() && e != ""),
            user: text_field(&meta, "user_id"),
            // LangSmith groups a thread by any of these three metadata keys.
            session: text_field(r, "thread_id")
                .or_else(|| text_field(&meta, "session_id"))
                .or_else(|| text_field(&meta, "thread_id"))
                .or_else(|| text_field(&meta, "conversation_id")),
            started_at: started,
        },
        pseudo,
        level,
    )
}

/// The JSON fields a bulk export writes as JSON text.
const BULK_JSON_FIELDS: [&str; 5] = ["inputs", "outputs", "extra", "events", "feedback_stats"];

/// One run of a bulk export (a Parquet row read as JSON, its JSON fields still text) as a row,
/// redacted; `None` for other run types.
pub fn bulk_row(r: &Value, pseudo: &Pseudonymiser, level: PrivacyLevel) -> Option<TraceRow> {
    let mut run = r.clone();
    for key in BULK_JSON_FIELDS {
        if let Some(Value::String(s)) = run.get(key) {
            let parsed = serde_json::from_str(s).unwrap_or(Value::Null);
            run[key] = parsed;
        }
    }
    row(&run, pseudo, level)
}

/// The LLM runs of a LangSmith bulk export (Hive partitions of `.parquet` files,
/// `export_id=…/tenant_id=…/session_id=…/runs/year=…/month=…/day=…/`). Parquet is not read
/// until a reader that cannot abort is back, so a folder that holds any is refused
/// ([`TraceError::ParquetNotRead`]) and one that holds none has no calls.
pub fn read_bulk_export(root: &std::path::Path) -> Result<crate::ExportRows, TraceError> {
    crate::files::list(root)?;
    Err(TraceError::NoCalls)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn run() -> Value {
        json!({"id": "018e-1", "trace_id": "f47a", "name": "ChatOpenAI", "run_type": "llm",
            "status": "success", "start_time": "2026-11-30T10:30:00.000Z", "latency_seconds": 1.52,
            "metadata": {"ls_provider": "openai", "ls_model_name": "gpt-5.6-luna", "user_id": "u-9"},
            "inputs": {"messages": [[
                {"lc": 1, "type": "constructor", "id": ["langchain", "schema", "messages", "SystemMessage"], "kwargs": {"content": "Route ticket 4711."}},
                {"lc": 1, "type": "constructor", "id": ["langchain", "schema", "messages", "HumanMessage"], "kwargs": {"content": "Parcel late"}}
            ]]},
            "outputs": {"generations": [[{"text": "delivery", "message": {"lc": 1, "type": "constructor", "id": ["AIMessage"], "kwargs": {"content": "delivery"}}}]]},
            "prompt_tokens": 12, "completion_tokens": 3, "total_cost": "0.000021", "thread_id": "th-1"})
    }

    #[test]
    fn a_token_sum_overflow_in_a_run_s_output_body_returns_normally() {
        let mut r = run();
        r["outputs"] = json!({"candidates": [{"content": {"parts": [{"text": "x"}]}}],
            "usageMetadata": {"candidatesTokenCount": i64::MAX, "thoughtsTokenCount": i64::MAX}});
        let row = row(&r, &Pseudonymiser::new([5; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!(row.output_json, None, "an unreadable body has no answer");
        assert_eq!((row.tokens_in, row.tokens_out), (Some(12), Some(3)));
    }

    #[test]
    fn a_langchain_run() {
        let r = row(&run(), &Pseudonymiser::new([5; 32]), PrivacyLevel::Standard).unwrap();
        assert_eq!(r.model.as_deref(), Some("gpt-5.6-luna"));
        assert_eq!(r.latency_ms, Some(1520));
        assert_eq!(r.output_json.as_deref(), Some("\"delivery\""));
        assert_eq!(r.system_text.as_deref(), Some("Route ticket 4711."));
        assert!(
            r.process_key.unwrap().starts_with("template:"),
            "ChatOpenAI is not a process"
        );
        assert_eq!(r.cost_usd, Some(0.000021));
        let other = json!({"id": "x", "run_type": "chain", "start_time": "2026-11-30T10:30:00Z"});
        assert!(row(&other, &Pseudonymiser::new([5; 32]), PrivacyLevel::Standard).is_none());
    }

    #[test]
    fn a_tool_call_is_read_as_the_tool_call_not_as_a_blank() {
        let ai = |kwargs: Value| {
            json!({"lc": 1, "type": "constructor",
            "id": ["langchain", "schema", "messages", "AIMessage"], "kwargs": kwargs})
        };
        let mut r = run();
        r["metadata"]["prompt_name"] = json!("order-change");
        r["metadata"]["prompt_version"] = json!(2);
        r["metadata"]["thread_id"] = json!("th-2");
        r.as_object_mut().unwrap().remove("thread_id");
        r["inputs"]["messages"][0]
            .as_array_mut()
            .unwrap()
            .extend([
                ai(json!({"content": "", "tool_calls": [{"name": "lookup_order",
                    "args": {"order_id": "B-1"}, "id": "call_0", "type": "tool_call"}]})),
                json!({"lc": 1, "type": "constructor", "id": ["langchain", "schema", "messages", "ToolMessage"],
                    "kwargs": {"content": "{\"status\":\"open\"}", "tool_call_id": "call_0"}}),
            ]);
        r["outputs"] = json!({"generations": [[{"text": "", "message": ai(json!({"content": "",
            "tool_calls": [{"name": "update_order", "args": {"order_id": "B-1", "city": "Lyon"},
                "id": "call_1", "type": "tool_call"}]}))}]]});
        let p = Pseudonymiser::new([5; 32]);
        let row1 = row(&r, &p, PrivacyLevel::Standard).unwrap();
        let output: Value = serde_json::from_str(row1.output_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            output,
            json!({"tool_calls": [{"id": "call_1", "name": "update_order",
                "arguments": {"order_id": "B-1", "city": "Lyon"}}]})
        );
        let input: Value = serde_json::from_str(row1.input_json.as_deref().unwrap()).unwrap();
        let messages = input["messages"].as_array().unwrap();
        assert_eq!(messages[2]["tool_calls"][0]["name"], "lookup_order");
        assert_eq!(messages[3]["tool_call_id"], "call_0");
        assert_eq!(row1.process_key.as_deref(), Some("prompt:order-change"));
        assert_eq!(row1.prompt_version.as_deref(), Some("2"));
        assert!(
            row1.session_group.is_some(),
            "metadata.thread_id is the session"
        );

        // The provider's own shape, in additional_kwargs, as older LangChain wrote it.
        r["outputs"] = json!({"generations": [[{"text": "", "message": ai(json!({"content": "",
            "additional_kwargs": {"tool_calls": [{"id": "call_2", "type": "function",
                "function": {"name": "check_stock", "arguments": "{\"sku\":\"S-9\"}"}}]}}))}]]});
        let row2 = row(&r, &p, PrivacyLevel::Standard).unwrap();
        let output: Value = serde_json::from_str(row2.output_json.as_deref().unwrap()).unwrap();
        assert_eq!(
            output,
            json!({"tool_calls": [{"id": "call_2", "name": "check_stock", "arguments": {"sku": "S-9"}}]})
        );
    }

    #[tokio::test]
    async fn lists_projects_then_queries_llm_runs() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v1/sessions"))
            .and(header("X-API-Key", "lsv2_sk_test"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!([{"id": "p1", "name": "support"}])),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v2/runs/query"))
            .and(body_partial_json(
                json!({"project_ids": ["p1"], "run_type": "LLM"}),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"items": [run()], "next_cursor": "c2"})),
            )
            .mount(&server)
            .await;
        let c = LangSmithClient::new(reqwest::Client::new(), &server.uri(), "lsv2_sk_test", None)
            .unwrap();
        let projects = c.projects().await.unwrap();
        assert_eq!(projects, vec!["p1".to_string()]);
        let page = c
            .page(
                &projects,
                "2026-11-01T00:00:00Z",
                None,
                &Pseudonymiser::new([5; 32]),
                PrivacyLevel::Standard,
            )
            .await
            .unwrap();
        assert_eq!((page.fetched, page.rows.len()), (1, 1));
        assert_eq!(page.cursor.as_deref(), Some("c2"));

        let bad =
            LangSmithClient::new(reqwest::Client::new(), &server.uri(), "wrong", None).unwrap();
        Mock::given(method("GET"))
            .and(path("/api/v1/sessions"))
            .and(header("X-API-Key", "wrong"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        assert!(matches!(bad.check().await, Err(TraceError::Unauthorized)));
    }

    /// The workspace's projects are listed page by page (`offset`, 100 a page, as the API
    /// documents) up to a short page, and an experiment project (one with a
    /// `reference_dataset_id`: a dataset's evaluation runs, not the company's traffic) is left out
    /// and counted.
    #[tokio::test]
    async fn every_project_is_listed_and_experiments_are_left_out() {
        let server = MockServer::start().await;
        let project = |i: usize| {
            let dataset = (i == 7).then_some("ds-1");
            json!({"id": format!("p-{i}"), "name": format!("app-{i}"),
                "reference_dataset_id": dataset})
        };
        for (offset, range) in [("0", 0..100), ("100", 100..132)] {
            let page: Vec<Value> = range.map(project).collect();
            Mock::given(method("GET"))
                .and(path("/api/v1/sessions"))
                .and(wiremock::matchers::query_param("offset", offset))
                .respond_with(ResponseTemplate::new(200).set_body_json(page))
                .mount(&server)
                .await;
        }
        let c = LangSmithClient::new(reqwest::Client::new(), &server.uri(), "key", None).unwrap();
        let listed = c.project_list().await.unwrap();
        assert_eq!(listed.ids.len(), 131);
        assert!(listed.ids.contains(&"p-131".to_string()), "the second page");
        assert!(!listed.ids.contains(&"p-7".to_string()), "the experiment");
        assert_eq!(listed.experiments, 1);
    }
}
