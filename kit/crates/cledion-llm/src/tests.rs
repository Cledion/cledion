use std::sync::Arc;

use serde_json::{json, Value};
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "title": {"type": "string"},
            "steps": {"type": "array", "items": {"type": "string"}}
        },
        "required": ["title", "steps"],
        "additionalProperties": false
    })
}

fn req() -> JsonRequest {
    JsonRequest {
        schema_name: "task_outline".into(),
        system: "Outline the task.".into(),
        user: "Fictional demo task.".into(),
        schema: schema(),
        max_tokens: 2048,
        temperature: 0.2,
    }
}

fn answer() -> Value {
    json!({"title": "Demo", "steps": ["open", "save"]})
}

fn no_wait() -> RetryPolicy {
    RetryPolicy {
        attempts: 3,
        backoff_ms: vec![0, 0, 0],
    }
}

fn cfg(kind: ProviderKind, model: &str, key: Option<&str>) -> ProviderConfig {
    ProviderConfig {
        kind,
        model: model.into(),
        base_url: None,
        api_key: key.map(str::to_owned),
    }
}

/// Build against the mock server, bypassing the public allowlist.
fn at_mock(config: ProviderConfig, server: &MockServer) -> Arc<dyn Provider> {
    match build_at(config, reqwest::Client::new(), no_wait(), server.uri()) {
        Ok(p) => p,
        Err(e) => panic!("build failed: {e}"),
    }
}

fn anthropic_reply(text: &str) -> Value {
    json!({
        "id": "msg_1", "type": "message", "role": "assistant",
        "model": "claude-sonnet-5-5",
        "content": [
            {"type": "thinking", "thinking": "", "signature": "x"},
            {"type": "text", "text": text}
        ],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 120, "output_tokens": 40}
    })
}

fn openai_reply(text: &str) -> Value {
    json!({
        "id": "chatcmpl-1", "object": "chat.completion", "model": "gpt-6.2-sol",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text, "refusal": null}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 90, "completion_tokens": 30, "total_tokens": 120}
    })
}

#[tokio::test]
async fn anthropic_request_shape_and_parse() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .and(header("x-api-key", "test-key"))
        .and(header("anthropic-version", "2026-10-21"))
        .and(header("anthropic-beta", "server-side-fallback-2026-07-01"))
        .and(body_partial_json(json!({
            "model": "claude-sonnet-5-5",
            "max_tokens": 2048,
            "system": "Outline the task.",
            "messages": [{"role": "user", "content": "Fictional demo task."}],
            "output_config": {"format": {"type": "json_schema", "schema": schema()}},
            "fallbacks": "default"
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(anthropic_reply(&answer().to_string())),
        )
        .expect(1)
        .mount(&server)
        .await;

    let p = at_mock(cfg(ProviderKind::Anthropic, "", Some("test-key")), &server);
    assert_eq!(p.model(), "claude-sonnet-5-5");
    let r = p.complete_json(&req()).await.expect("ok");
    assert_eq!(r.value, answer());
    assert_eq!(
        r.usage,
        Usage {
            input_tokens: 120,
            output_tokens: 40
        }
    );
    assert_eq!(r.model, "claude-sonnet-5-5");

    let received = server.received_requests().await.expect("recorded");
    let body: Value = serde_json::from_slice(&received[0].body).expect("json");
    assert!(
        body.get("temperature").is_none(),
        "temperature must not be sent"
    );
    assert!(body.get("tool_choice").is_none());
}

#[tokio::test]
async fn anthropic_haiku_has_no_fallback_and_refusal_maps() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "claude-haiku-5-5", "content": [], "stop_reason": "refusal",
            "usage": {"input_tokens": 5, "output_tokens": 0}
        })))
        .mount(&server)
        .await;
    let p = at_mock(
        cfg(ProviderKind::Anthropic, "claude-haiku-5-5", Some("k")),
        &server,
    );
    assert_eq!(p.complete_json(&req()).await, Err(LlmError::Refused));
    let received = server.received_requests().await.expect("recorded");
    let body: Value = serde_json::from_slice(&received[0].body).expect("json");
    assert!(body.get("fallbacks").is_none());
    assert!(received[0].headers.get("anthropic-beta").is_none());
}

#[tokio::test]
async fn anthropic_uses_text_after_fallback_block() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "claude-opus-5",
            "content": [
                {"type": "text", "text": "{\"partial"},
                {"type": "fallback", "from": {"model": "claude-opus-5-5"}, "to": {"model": "claude-opus-5"}},
                {"type": "text", "text": answer().to_string()}
            ],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 10, "output_tokens": 20}
        })))
        .mount(&server)
        .await;
    let p = at_mock(
        cfg(ProviderKind::Anthropic, "claude-opus-5-5", Some("k")),
        &server,
    );
    let r = p.complete_json(&req()).await.expect("ok");
    assert_eq!(r.value, answer());
    assert_eq!(r.model, "claude-opus-5");
}

#[tokio::test]
async fn openai_json_schema_request_and_parse() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(header("authorization", "Bearer sk-test"))
        .and(body_partial_json(json!({
            "model": "gpt-6.2-sol",
            "messages": [
                {"role": "system", "content": "Outline the task."},
                {"role": "user", "content": "Fictional demo task."}
            ],
            "response_format": {"type": "json_schema", "json_schema": {"name": "task_outline", "schema": schema(), "strict": true}},
            "max_completion_tokens": 2048
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(openai_reply(&answer().to_string())))
        .expect(1)
        .mount(&server)
        .await;
    let p = at_mock(cfg(ProviderKind::OpenAi, "", Some("sk-test")), &server);
    let r = p.complete_json(&req()).await.expect("ok");
    assert_eq!(r.value, answer());
    assert_eq!(
        r.usage,
        Usage {
            input_tokens: 90,
            output_tokens: 30
        }
    );
    assert_eq!(r.model, "gpt-6.2-sol");
    let received = server.received_requests().await.expect("recorded");
    let body: Value = serde_json::from_slice(&received[0].body).expect("json");
    assert!(body.get("temperature").is_none());
}

#[tokio::test]
async fn openai_compatible_sends_temperature_and_no_auth_without_key() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(body_partial_json(
            json!({"max_tokens": 2048, "temperature": 0.2, "model": "local"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(openai_reply(&answer().to_string())))
        .expect(1)
        .mount(&server)
        .await;
    let p = at_mock(cfg(ProviderKind::OpenAiCompatible, "local", None), &server);
    p.complete_json(&req()).await.expect("ok");
    let received = server.received_requests().await.expect("recorded");
    assert!(received[0].headers.get("authorization").is_none());
}

#[tokio::test]
async fn ollama_request_and_usage() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(body_partial_json(json!({
            "model": "qwen3.5:4b",
            "format": schema(),
            "stream": false,
            "options": {"temperature": 0.2, "num_predict": 2048},
            "messages": [
                {"role": "system", "content": "Outline the task."},
                {"role": "user", "content": "Fictional demo task."}
            ]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model": "qwen3.5:4b",
            "message": {"role": "assistant", "content": answer().to_string()},
            "done": true, "done_reason": "stop",
            "prompt_eval_count": 77, "eval_count": 33
        })))
        .expect(1)
        .mount(&server)
        .await;
    let p = at_mock(cfg(ProviderKind::Ollama, "", None), &server);
    let r = p.complete_json(&req()).await.expect("ok");
    assert_eq!(r.value, answer());
    assert_eq!(
        r.usage,
        Usage {
            input_tokens: 77,
            output_tokens: 33
        }
    );
}

#[tokio::test]
async fn unauthorized_maps_to_auth_without_retry() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let p = at_mock(cfg(ProviderKind::Anthropic, "", Some("bad")), &server);
    let e = p.complete_json(&req()).await.expect_err("auth");
    assert_eq!(e, LlmError::Auth);
    assert!(!e.is_retryable());
}

#[tokio::test]
async fn rate_limit_then_success_is_retried() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(429))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(openai_reply(&answer().to_string())))
        .mount(&server)
        .await;
    let p = at_mock(cfg(ProviderKind::OpenAi, "", Some("k")), &server);
    let r = p.complete_json(&req()).await.expect("retried");
    assert_eq!(r.value, answer());
    assert_eq!(server.received_requests().await.map(|r| r.len()), Some(2));
}

#[tokio::test]
async fn server_error_gives_up_after_three_attempts() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "type": "error", "error": {"type": "api_error", "message": "secret prompt text"}
        })))
        .expect(3)
        .mount(&server)
        .await;
    let p = at_mock(cfg(ProviderKind::Anthropic, "", Some("k")), &server);
    let e = p.complete_json(&req()).await.expect_err("http");
    assert_eq!(
        e,
        LlmError::Http {
            status: 500,
            code: "api_error".into()
        }
    );
    assert!(!e.to_string().contains("secret"));
}

#[tokio::test]
async fn missing_required_key_is_schema_invalid_and_not_retried() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(openai_reply(r#"{"title":"Demo"}"#)))
        .expect(1)
        .mount(&server)
        .await;
    let p = at_mock(cfg(ProviderKind::OpenAi, "", Some("k")), &server);
    assert_eq!(
        p.complete_json(&req()).await,
        Err(LlmError::SchemaInvalid("/steps".into()))
    );
}

#[test]
fn schema_type_mismatch_reports_path() {
    let v = json!({"title": "x", "steps": ["a", 3]});
    assert_eq!(
        validate::validate(&schema(), &v),
        Err(LlmError::SchemaInvalid("/steps/1".into()))
    );
    assert_eq!(
        validate::validate(&schema(), &json!([])),
        Err(LlmError::SchemaInvalid("/".into()))
    );
}

#[test]
fn host_allowlist_is_strict() {
    let http = reqwest::Client::new;
    let with_base = |kind, base: &str| ProviderConfig {
        kind,
        model: String::new(),
        base_url: Some(base.into()),
        api_key: Some("k".into()),
    };
    let denied = [
        with_base(ProviderKind::Anthropic, "https://evil.example.com"),
        with_base(ProviderKind::Anthropic, "http://api.anthropic.com"),
        with_base(
            ProviderKind::Anthropic,
            "https://api.anthropic.com.evil.com",
        ),
        with_base(ProviderKind::OpenAi, "https://api.anthropic.com"),
        with_base(ProviderKind::Ollama, "http://10.0.0.5:11434"),
        with_base(ProviderKind::Ollama, "http://127.0.0.1:8080"),
        with_base(ProviderKind::Ollama, "https://127.0.0.1:11434"),
        with_base(ProviderKind::OpenAiCompatible, "http://models.corp.example"),
        with_base(ProviderKind::OpenAiCompatible, "http://192.168.1.4:8080"),
        with_base(
            ProviderKind::OpenAiCompatible,
            "https://user:pw@models.corp.example",
        ),
        with_base(ProviderKind::OpenAiCompatible, "ftp://localhost"),
    ];
    for c in denied {
        let shown = format!("{c:?}");
        assert_eq!(
            build(c, http()).err(),
            Some(LlmError::HostNotAllowed),
            "{shown}"
        );
    }
    let allowed = [
        with_base(ProviderKind::Anthropic, "https://api.anthropic.com/"),
        with_base(ProviderKind::OpenAi, "https://api.openai.com"),
        with_base(ProviderKind::Ollama, "http://localhost:11434"),
        with_base(ProviderKind::OpenAiCompatible, "http://127.0.0.1:8080"),
        with_base(
            ProviderKind::OpenAiCompatible,
            "https://models.corp.example/v1",
        ),
    ];
    for c in allowed {
        let shown = format!("{c:?}");
        assert!(build(c, http()).is_ok(), "{shown}");
    }
    let no_base = ProviderConfig {
        kind: ProviderKind::OpenAiCompatible,
        model: String::new(),
        base_url: None,
        api_key: None,
    };
    assert_eq!(build(no_base, http()).err(), Some(LlmError::NotConfigured));
}

#[test]
fn config_requirements() {
    let http = reqwest::Client::new;
    assert_eq!(
        build(cfg(ProviderKind::Anthropic, "", None), http()).err(),
        Some(LlmError::NotConfigured)
    );
    assert_eq!(
        build(cfg(ProviderKind::OpenAi, "", Some("  ")), http()).err(),
        Some(LlmError::NotConfigured)
    );
    assert_eq!(
        build(
            cfg(ProviderKind::Anthropic, "claude-unknown", Some("k")),
            http()
        )
        .err(),
        Some(LlmError::NotConfigured)
    );
    for m in ANTHROPIC_MODELS {
        assert!(build(cfg(ProviderKind::Anthropic, m, Some("k")), http()).is_ok());
    }
    assert!(build(cfg(ProviderKind::Ollama, "", None), http()).is_ok());
}

#[test]
fn debug_redacts_api_key() {
    let shown = format!(
        "{:?}",
        cfg(ProviderKind::OpenAi, "", Some("sk-very-secret"))
    );
    assert!(!shown.contains("sk-very-secret"));
    assert!(shown.contains("<redacted>"));
}

#[test]
fn defaults_and_serde() {
    assert_eq!(default_model(ProviderKind::Anthropic), "claude-sonnet-5-5");
    assert_eq!(default_model(ProviderKind::OpenAi), "gpt-6.2-sol");
    assert_eq!(default_model(ProviderKind::Ollama), "qwen3.5:4b");
    assert_eq!(
        serde_json::to_string(&ProviderKind::OpenAiCompatible)
            .ok()
            .as_deref(),
        Some("\"open_ai_compatible\"")
    );
    assert_eq!(RetryPolicy::default().backoff_ms, vec![1000, 4000, 15000]);
}

#[test]
fn cost_estimates() {
    let usage = Usage {
        input_tokens: 1_000_000,
        output_tokens: 100_000,
    };
    let c = estimate_cost_usd("claude-sonnet-5-5", usage).expect("known");
    assert!((c - 3.0).abs() < 1e-9, "{c}");
    let g = estimate_cost_usd("gpt-6.2-sol", usage).expect("known");
    assert!((g - 3.0).abs() < 1e-9);
    assert_eq!(estimate_cost_usd("qwen3.5:4b", usage), None);
    assert_eq!(estimate_cost_usd("unknown-model", usage), None);
}

#[test]
fn cache_counts_are_priced_at_their_rates_and_unpriced_without_one() {
    let usage = Usage {
        input_tokens: 0,
        output_tokens: 0,
    };
    let cache = CacheUsage {
        read_tokens: 1_000_000,
        write_tokens: 1_000_000,
    };
    let cost = |m: &str| estimate_cached_cost_usd(m, usage, cache).expect("known");
    // 1M reads at claude-sonnet-5-5's $0.10 and 1M writes at its $2.50.
    assert!((cost("claude-sonnet-5-5") - 2.60).abs() < 1e-12);
    // 1M reads at gpt-5.4-mini's $0.075; it has no write rate.
    assert!((cost("gpt-5.4-mini") - 0.075).abs() < 1e-12);
    assert_eq!(cost("mistral-large-4"), 0.0, "no cache rate");
}

#[test]
fn gpt_5_6_sol_is_priced_at_its_list_rates() {
    let cost = |input_tokens, output_tokens| {
        estimate_cost_usd(
            "gpt-5.6-sol",
            Usage {
                input_tokens,
                output_tokens,
            },
        )
        .expect("known")
    };
    // OpenAI's page, checked 6 Dec 2026: $5 input and $30 output per million tokens.
    assert!((cost(1_000_000, 0) - 5.0).abs() < 1e-9);
    assert!((cost(0, 1_000_000) - 30.0).abs() < 1e-9);
}

#[test]
fn usage_adds_and_tokens_approximate() {
    let mut u = Usage {
        input_tokens: 1,
        output_tokens: 2,
    };
    u += Usage {
        input_tokens: 3,
        output_tokens: 4,
    };
    assert_eq!(
        u,
        Usage {
            input_tokens: 4,
            output_tokens: 6
        }
    );
    assert_eq!(approx_tokens(""), 0);
    assert_eq!(approx_tokens("abcd"), 1);
    assert_eq!(approx_tokens("abcde"), 2);
}

#[tokio::test]
async fn stub_records_and_fails_then_succeeds() {
    let stub = StubProvider::new().with_response("task_outline", answer());
    stub.fail_times(2, LlmError::RateLimited);
    assert_eq!(stub.complete_json(&req()).await, Err(LlmError::RateLimited));
    assert_eq!(stub.complete_json(&req()).await, Err(LlmError::RateLimited));
    let r = stub.complete_json(&req()).await.expect("ok");
    assert_eq!(r.value, answer());
    assert_eq!(stub.requests().len(), 3);
    assert_eq!(stub.requests()[0], req());

    stub.invalid_json_once();
    assert_eq!(stub.complete_json(&req()).await, Err(LlmError::Decode));
    assert!(stub.complete_json(&req()).await.is_ok());

    let mut other = req();
    other.schema_name = "unknown".into();
    assert_eq!(
        stub.complete_json(&other).await,
        Err(LlmError::NotConfigured)
    );
}

#[tokio::test]
async fn stub_behind_retry_recovers() {
    let stub = Arc::new(StubProvider::new().with_response("task_outline", answer()));
    stub.fail_times(
        2,
        LlmError::Http {
            status: 503,
            code: "overloaded_error".into(),
        },
    );
    let p = retry::Retrying {
        inner: stub.clone(),
        policy: no_wait(),
    };
    assert!(p.complete_json(&req()).await.is_ok());
    assert_eq!(stub.requests().len(), 3);

    stub.fail_times(1, LlmError::Auth);
    assert_eq!(p.complete_json(&req()).await, Err(LlmError::Auth));
    assert_eq!(stub.requests().len(), 4);
}

#[tokio::test]
async fn transport_error_is_retryable() {
    // Nothing listens on this loopback port: connection refused.
    let p = match build_at(
        cfg(ProviderKind::Ollama, "", None),
        reqwest::Client::new(),
        no_wait(),
        "http://127.0.0.1:9".into(),
    ) {
        Ok(p) => p,
        Err(e) => panic!("{e}"),
    };
    let e = p.complete_json(&req()).await.expect_err("transport");
    assert_eq!(e, LlmError::Transport);
    assert!(e.is_retryable());
}
