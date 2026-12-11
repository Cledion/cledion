//! Anthropic Messages API (`POST /v1/messages`, raw HTTP; there is no official
//! Rust SDK).
//!
//! Structured output uses `output_config.format` (`json_schema`) rather than a
//! forced tool: Claude Opus 5.5 and Claude Sonnet 5.5 reject forced
//! `tool_choice` (`any` / `tool`) with a 400. `temperature` is never sent: on
//! API version 2026-10-21 any sampling parameter is a 400 on every model.
//! Opus/Sonnet 5.5 requests opt into server-side refusal fallbacks
//! (`fallbacks: "default"`), so `JsonResponse::model` may name the fallback
//! model that actually answered.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http::post_json;
use crate::validate::{parse_output, validate};
use crate::{JsonRequest, JsonResponse, LlmError, Provider, ProviderKind, Usage};

pub const API_VERSION: &str = "2026-10-21";
pub const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
/// Models this crate will send to Anthropic. Default first.
pub const MODELS: [&str; 3] = ["claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5"];
/// Models with server-side fallback (Claude Haiku 5.5 has none).
const FALLBACK_MODELS: [&str; 2] = ["claude-sonnet-5-5", "claude-opus-5-5"];

pub(crate) struct Anthropic {
    pub(crate) http: reqwest::Client,
    pub(crate) url: String,
    pub(crate) timeout: std::time::Duration,
    pub(crate) api_key: String,
    pub(crate) model: String,
}

#[derive(Serialize)]
struct Body<'a> {
    model: &'a str,
    max_tokens: u32,
    system: &'a str,
    messages: [Message<'a>; 1],
    output_config: OutputConfig<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallbacks: Option<&'static str>,
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'static str,
    content: &'a str,
}

#[derive(Serialize)]
struct OutputConfig<'a> {
    format: Format<'a>,
}

#[derive(Serialize)]
struct Format<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    schema: &'a Value,
}

#[derive(Deserialize)]
struct Reply {
    model: String,
    #[serde(default)]
    content: Vec<Block>,
    stop_reason: Option<String>,
    #[serde(default)]
    usage: ReplyUsage,
}

#[derive(Deserialize)]
struct Block {
    #[serde(rename = "type")]
    kind: String,
    text: Option<String>,
}

#[derive(Deserialize, Default)]
struct ReplyUsage {
    #[serde(default)]
    input_tokens: u32,
    #[serde(default)]
    output_tokens: u32,
}

#[async_trait]
impl Provider for Anthropic {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Anthropic
    }

    fn model(&self) -> &str {
        &self.model
    }

    async fn complete_json(&self, req: &JsonRequest) -> Result<JsonResponse, LlmError> {
        let with_fallback = FALLBACK_MODELS.contains(&self.model.as_str());
        let body = Body {
            model: &self.model,
            max_tokens: req.max_tokens,
            system: &req.system,
            messages: [Message {
                role: "user",
                content: &req.user,
            }],
            output_config: OutputConfig {
                format: Format {
                    kind: "json_schema",
                    schema: &req.schema,
                },
            },
            fallbacks: with_fallback.then_some("default"),
        };
        let mut headers = vec![
            ("x-api-key", self.api_key.as_str()),
            ("anthropic-version", API_VERSION),
        ];
        if with_fallback {
            headers.push(("anthropic-beta", FALLBACK_BETA));
        }
        let reply: Reply = post_json(&self.http, &self.url, &headers, &body, self.timeout).await?;

        match reply.stop_reason.as_deref() {
            Some("refusal") => return Err(LlmError::Refused),
            Some("max_tokens") => return Err(LlmError::Decode),
            _ => {}
        }
        // Only the text after the last fallback switch point is the answer.
        let start = reply
            .content
            .iter()
            .rposition(|b| b.kind == "fallback")
            .map_or(0, |i| i + 1);
        let text: String = reply.content[start..]
            .iter()
            .filter(|b| b.kind == "text")
            .filter_map(|b| b.text.as_deref())
            .collect();
        if text.is_empty() {
            return Err(LlmError::Decode);
        }
        let value = parse_output(&text)?;
        validate(&req.schema, &value)?;
        Ok(JsonResponse {
            value,
            usage: Usage {
                input_tokens: reply.usage.input_tokens,
                output_tokens: reply.usage.output_tokens,
            },
            model: reply.model,
        })
    }
}
