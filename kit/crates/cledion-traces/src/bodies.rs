//! The request and response bodies that cloud logs keep as they were sent: Bedrock Converse,
//! Anthropic Messages, OpenAI Chat Completions and Gemini `generateContent`. Each reader takes
//! what a model call needs (system, messages, tools, the answer, token counts) and leaves the
//! rest. Content blocks that are all text become one string.

use serde_json::Value;

use crate::normal::{
    count, count_sum, flatten, input_with_cache, message, message_answer, strict_count, text_of,
    with_tool_links,
};

/// What a request body says.
#[derive(Debug, Default, PartialEq)]
pub struct Request {
    pub system: Option<String>,
    pub messages: Vec<Value>,
    pub tools: Option<Value>,
}

/// What a response body says.
#[derive(Debug, Default, PartialEq)]
pub struct Response {
    pub output: Option<Value>,
    pub tokens_in: Option<i64>,
    /// Of `tokens_in`, the cache reads and writes the body reports.
    pub cache_read_tokens: Option<i64>,
    pub cache_write_tokens: Option<i64>,
    pub tokens_out: Option<i64>,
    pub latency_ms: Option<i64>,
    pub is_error: bool,
}

fn system_text(v: Option<&Value>) -> Option<String> {
    let v = v.filter(|v| !v.is_null())?;
    let t = text_of(v);
    (!t.trim().is_empty()).then_some(t)
}

fn chat(messages: Option<&Value>) -> Vec<Value> {
    messages
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|m| {
            let role = m.get("role").and_then(Value::as_str).unwrap_or("user");
            with_tool_links(
                message(role, flatten(m.get("content").unwrap_or(&Value::Null))),
                m,
            )
        })
        .collect()
}

/// A request in any of the four formats, told apart by its keys.
pub fn request(body: &Value) -> Request {
    if let Some(contents) = body.get("contents") {
        // Gemini: contents[{role: user|model, parts[{text}|{functionCall}…]}].
        let messages = contents
            .as_array()
            .into_iter()
            .flatten()
            .map(|c| {
                let role = match c.get("role").and_then(Value::as_str) {
                    Some("model") => "assistant",
                    Some("function") => "tool",
                    _ => "user",
                };
                message(role, flatten(c.get("parts").unwrap_or(&Value::Null)))
            })
            .collect();
        let system = body
            .get("systemInstruction")
            .or_else(|| body.get("system_instruction"))
            .and_then(|s| s.get("parts"))
            .and_then(|p| system_text(Some(p)));
        let tools = body.get("tools").filter(|t| !t.is_null()).cloned();
        return Request {
            system,
            messages,
            tools,
        };
    }
    // Converse keeps tools in toolConfig.tools; Anthropic and OpenAI in tools.
    let tools = body
        .get("toolConfig")
        .and_then(|t| t.get("tools"))
        .or_else(|| body.get("tools"))
        .filter(|t| !t.is_null())
        .cloned();
    Request {
        system: system_text(body.get("system")),
        messages: chat(body.get("messages")),
        tools,
    }
}

/// A response in any of the four formats; `None` when its token counts overflow when added.
pub fn response(body: &Value) -> Option<Response> {
    // Converse: output.message, usage.inputTokens (cache reads and writes apart),
    // metrics.latencyMs.
    if let Some(m) = body.get("output").and_then(|o| o.get("message")) {
        let usage = body.get("usage");
        let usage_of = |k: &str| usage.and_then(|u| u.get(k));
        let input = input_with_cache(
            usage_of("inputTokens"),
            usage_of("cacheReadInputTokens"),
            usage_of("cacheWriteInputTokens"),
        )?;
        return Some(Response {
            output: m.get("content").map(flatten),
            tokens_in: input.tokens,
            cache_read_tokens: input.cache_read,
            cache_write_tokens: input.cache_write,
            tokens_out: count(usage.and_then(|u| u.get("outputTokens"))),
            latency_ms: count(body.get("metrics").and_then(|m| m.get("latencyMs"))),
            is_error: false,
        });
    }
    // Gemini: candidates[0].content.parts, usageMetadata. A model that reasons counts its
    // thinking apart (thoughtsTokenCount) and bills it as output.
    if let Some(c) = body.get("candidates").and_then(|c| c.get(0)) {
        let usage = body.get("usageMetadata");
        let usage_of = |k: &str| usage.and_then(|u| u.get(k));
        return Some(Response {
            output: c.get("content").and_then(|c| c.get("parts")).map(flatten),
            tokens_in: count(usage_of("promptTokenCount")),
            // Already inside promptTokenCount.
            cache_read_tokens: usage_of("cachedContentTokenCount").and_then(strict_count),
            cache_write_tokens: None,
            tokens_out: count_sum(&[
                usage_of("candidatesTokenCount"),
                usage_of("thoughtsTokenCount"),
            ])?,
            latency_ms: None,
            is_error: false,
        });
    }
    if body.get("error").is_some_and(Value::is_object) {
        return Some(Response {
            is_error: true,
            ..Response::default()
        });
    }
    // OpenAI: choices[0].message.content (or its tool calls), usage.prompt_tokens.
    if let Some(m) = body
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("message"))
    {
        let usage = body.get("usage");
        return Some(Response {
            output: message_answer(m),
            tokens_in: count(usage.and_then(|u| u.get("prompt_tokens"))),
            // Already inside prompt_tokens.
            cache_read_tokens: usage
                .and_then(|u| u.get("prompt_tokens_details"))
                .and_then(|d| d.get("cached_tokens"))
                .and_then(strict_count),
            cache_write_tokens: None,
            tokens_out: count(usage.and_then(|u| u.get("completion_tokens"))),
            latency_ms: None,
            is_error: false,
        });
    }
    // Anthropic: content[{type:text}], usage.input_tokens (cache reads and writes apart); type
    // "error" on failure.
    if body.get("type").and_then(Value::as_str) == Some("error") {
        return Some(Response {
            is_error: true,
            ..Response::default()
        });
    }
    let usage = body.get("usage");
    let usage_of = |k: &str| usage.and_then(|u| u.get(k));
    let input = input_with_cache(
        usage_of("input_tokens"),
        usage_of("cache_read_input_tokens"),
        usage_of("cache_creation_input_tokens"),
    )?;
    Some(Response {
        output: body.get("content").map(flatten),
        tokens_in: input.tokens,
        cache_read_tokens: input.cache_read,
        cache_write_tokens: input.cache_write,
        tokens_out: count(usage.and_then(|u| u.get("output_tokens"))),
        latency_ms: None,
        is_error: false,
    })
}

/// A JSON body that may already be parsed or still be a string.
pub fn parsed(v: Option<&Value>) -> Option<Value> {
    match v? {
        Value::String(s) => serde_json::from_str(s).ok(),
        Value::Null => None,
        other => Some(other.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn converse() {
        let req = request(&json!({
            "system": [{"text": "Be brief."}],
            "messages": [{"role": "user", "content": [{"text": "Hi"}]}],
            "toolConfig": {"tools": [{"toolSpec": {"name": "lookup"}}]}
        }));
        assert_eq!(req.system.as_deref(), Some("Be brief."));
        assert_eq!(req.messages[0]["content"], "Hi");
        assert!(req.tools.is_some());
        let res = response(&json!({
            "output": {"message": {"role": "assistant", "content": [{"text": "Hello!"}]}},
            "usage": {"inputTokens": 25, "outputTokens": 5}, "metrics": {"latencyMs": 412}
        }))
        .unwrap();
        assert_eq!(res.output, Some(json!("Hello!")));
        assert_eq!(
            (res.tokens_in, res.tokens_out, res.latency_ms),
            (Some(25), Some(5), Some(412))
        );
    }

    #[test]
    fn anthropic_openai_gemini() {
        let a = request(
            &json!({"system": "Route it.", "messages": [{"role": "user", "content": "x"}]}),
        );
        assert_eq!(a.system.as_deref(), Some("Route it."));
        let r = response(
            &json!({"content": [{"type": "text", "text": "billing"}], "usage": {"input_tokens": 9, "output_tokens": 1}}),
        ).unwrap();
        assert_eq!((r.output, r.tokens_in), (Some(json!("billing")), Some(9)));
        assert!(
            response(&json!({"type": "error", "error": {}}))
                .unwrap()
                .is_error
        );

        let o = response(
            &json!({"choices": [{"message": {"content": null, "tool_calls": [{"id": "c1", "function": {"name": "f", "arguments": "{}"}}]}}], "usage": {"prompt_tokens": 3, "completion_tokens": 4}}),
        ).unwrap();
        assert_eq!(
            o.output,
            Some(json!({"tool_calls": [{"id": "c1", "name": "f", "arguments": {}}]}))
        );

        let g = request(&json!({
            "systemInstruction": {"parts": [{"text": "Be brief."}]},
            "contents": [{"role": "user", "parts": [{"text": "Hi"}]}, {"role": "model", "parts": [{"text": "Yo"}]}]
        }));
        assert_eq!(g.system.as_deref(), Some("Be brief."));
        assert_eq!(g.messages[1]["role"], "assistant");
        let gr = response(
            &json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "Hello!"}]}}], "usageMetadata": {"promptTokenCount": 7, "candidatesTokenCount": 3}}),
        ).unwrap();
        assert_eq!((gr.output, gr.tokens_out), (Some(json!("Hello!")), Some(3)));
        assert_eq!(parsed(Some(&json!("{\"a\":1}"))), Some(json!({"a": 1})));
    }

    #[test]
    fn gemini_thoughts_are_output_and_an_error_body_is_an_error() {
        let thinking = response(
            &json!({"candidates": [{"content": {"parts": [{"text": "invoice"}]}}],
            "usageMetadata": {"promptTokenCount": 90, "candidatesTokenCount": 2, "thoughtsTokenCount": 410}}),
        ).unwrap();
        assert_eq!(
            (thinking.tokens_in, thinking.tokens_out),
            (Some(90), Some(412))
        );
        let thoughts_only = response(&json!({"candidates": [{"content": {"parts": []}}],
            "usageMetadata": {"promptTokenCount": 90, "thoughtsTokenCount": 410}}))
        .unwrap();
        assert_eq!(thoughts_only.tokens_out, Some(410));
        let failed =
            response(&json!({"error": {"code": 429, "status": "RESOURCE_EXHAUSTED"}})).unwrap();
        assert!(failed.is_error && failed.output.is_none());
    }

    #[test]
    fn a_token_sum_overflow_makes_the_response_unreadable() {
        let body = |a: i64, t: i64| {
            json!({"candidates": [{"content": {"parts": [{"text": "x"}]}}],
                "usageMetadata": {"candidatesTokenCount": a, "thoughtsTokenCount": t}})
        };
        assert_eq!(response(&body(i64::MAX, i64::MAX)), None);
        assert_eq!(
            response(&body(i64::MAX - 1, 1)).unwrap().tokens_out,
            Some(i64::MAX)
        );
    }

    #[test]
    fn cache_reads_and_writes_count_as_input_in_every_body() {
        let tokens_in = |body: Value| response(&body).unwrap().tokens_in;
        let cache = |body: Value| {
            let r = response(&body).unwrap();
            (r.cache_read_tokens, r.cache_write_tokens)
        };
        assert_eq!(
            tokens_in(json!({"content": [{"type": "text", "text": "ok"}],
                "usage": {"input_tokens": 10, "cache_read_input_tokens": 20,
                    "cache_creation_input_tokens": 5, "output_tokens": 2}})),
            Some(35),
            "Anthropic counts its cache apart"
        );
        assert_eq!(
            tokens_in(
                json!({"output": {"message": {"role": "assistant", "content": [{"text": "ok"}]}},
                "usage": {"inputTokens": 10, "cacheReadInputTokens": 20,
                    "cacheWriteInputTokens": 5, "outputTokens": 2}})
            ),
            Some(35),
            "so does Converse"
        );
        assert_eq!(
            tokens_in(
                json!({"choices": [{"message": {"role": "assistant", "content": "ok"}}],
                "usage": {"prompt_tokens": 30, "prompt_tokens_details": {"cached_tokens": 20},
                    "completion_tokens": 2}})
            ),
            Some(30),
            "OpenAI's count holds its cache"
        );
        assert_eq!(
            tokens_in(
                json!({"candidates": [{"content": {"parts": [{"text": "ok"}]}}],
                "usageMetadata": {"promptTokenCount": 30, "cachedContentTokenCount": 20,
                    "candidatesTokenCount": 2}})
            ),
            Some(30),
            "so does Gemini's"
        );
        assert_eq!(
            response(&json!({"content": [], "usage": {"input_tokens": i64::MAX,
                "cache_read_input_tokens": 1}})),
            None
        );
        assert_eq!(
            cache(json!({"content": [], "usage": {"input_tokens": 10,
                "cache_read_input_tokens": 20, "cache_creation_input_tokens": 5}})),
            (Some(20), Some(5)),
            "Anthropic's cache is carried apart"
        );
        assert_eq!(
            cache(
                json!({"output": {"message": {"content": []}}, "usage": {"inputTokens": 10,
                "cacheReadInputTokens": 20, "cacheWriteInputTokens": 5}})
            ),
            (Some(20), Some(5)),
            "so is Converse's"
        );
        assert_eq!(
            cache(
                json!({"choices": [{"message": {"content": "ok"}}], "usage": {
                "prompt_tokens": 30, "prompt_tokens_details": {"cached_tokens": 20}}})
            ),
            (Some(20), None),
            "OpenAI's cached count is a read"
        );
        assert_eq!(
            cache(
                json!({"candidates": [{"content": {"parts": []}}], "usageMetadata": {
                "promptTokenCount": 30, "cachedContentTokenCount": 20}})
            ),
            (Some(20), None),
            "so is Gemini's"
        );
        assert_eq!(
            cache(json!({"content": [], "usage": {"input_tokens": "x",
                "cache_read_input_tokens": 20}})),
            (None, None),
            "no cache count without an input count"
        );
    }

    #[test]
    fn an_unreadable_negative_or_fractional_part_leaves_the_input_count_missing() {
        let tokens_in = |body: Value| response(&body).unwrap().tokens_in;
        for (input, cache) in [
            (json!("n/a"), json!(20)),
            (json!(10), json!(-20)),
            (json!(10.7), json!(2)),
        ] {
            assert_eq!(
                tokens_in(json!({"content": [{"type": "text", "text": "ok"}],
                    "usage": {"input_tokens": input, "cache_read_input_tokens": cache,
                        "output_tokens": 2}})),
                None,
                "Anthropic, {input} and {cache}"
            );
            assert_eq!(
                tokens_in(json!({"output": {"message": {"content": [{"text": "ok"}]}},
                    "usage": {"inputTokens": input, "cacheReadInputTokens": cache,
                        "outputTokens": 2}})),
                None,
                "Converse, {input} and {cache}"
            );
        }
        assert_eq!(
            tokens_in(json!({"content": [], "usage": {"input_tokens": "10",
                "cache_read_input_tokens": null, "cache_creation_input_tokens": 0}})),
            Some(10),
            "a numeric string and a zero are counts, and a null part is absent"
        );
        let gemini = response(&json!({"candidates": [{"content": {"parts": []}}],
            "usageMetadata": {"promptTokenCount": 90, "candidatesTokenCount": "n/a",
                "thoughtsTokenCount": 410}}))
        .unwrap();
        assert_eq!(gemini.tokens_out, None, "Gemini's output is a sum too");
    }

    #[test]
    fn an_openai_choice_with_empty_or_text_content_keeps_its_tool_calls() {
        for content in [json!(""), json!("Let me check.")] {
            let body = json!({"choices": [{"message": {"role": "assistant", "content": content,
                "tool_calls": [{"id": "c1", "type": "function",
                    "function": {"name": "lookup", "arguments": "{}"}}]}}]});
            assert_eq!(
                response(&body).unwrap().output,
                Some(json!({"tool_calls": [{"id": "c1", "name": "lookup", "arguments": {}}]})),
                "{content}"
            );
        }
    }
}
