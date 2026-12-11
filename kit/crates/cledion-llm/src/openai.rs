//! OpenAI Chat Completions (`POST /v1/chat/completions`) with
//! `response_format: { type: "json_schema", json_schema: { strict: true } }`.
//! Also serves OpenAI-compatible servers (llama.cpp server, company model
//! servers), which get `max_tokens` + `temperature` instead of the
//! reasoning-model `max_completion_tokens` and no temperature.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http::post_json;
use crate::validate::{parse_output, validate};
use crate::{JsonRequest, JsonResponse, LlmError, Provider, ProviderKind, Usage};

/// Default OpenAI model. Source: https://developers.openai.com/api/docs/models/gpt-6.2-sol
/// and https://developers.openai.com/api/docs/pricing (read 2026-11-28): GPT-6.2 Sol,
/// released 2026-11-17, Structured Outputs supported on v1/chat/completions,
/// $2 / $10 per 1M tokens (the same tier as Claude Sonnet 5.5).
pub const DEFAULT_MODEL: &str = "gpt-6.2-sol";

pub(crate) struct OpenAi {
    pub(crate) kind: ProviderKind,
    pub(crate) http: reqwest::Client,
    pub(crate) url: String,
    pub(crate) timeout: std::time::Duration,
    pub(crate) api_key: Option<String>,
    pub(crate) model: String,
}

/// Chat-completions endpoint under a base URL (`…/v1` or bare host).
pub(crate) fn endpoint(base: &str) -> String {
    if base.ends_with("/v1") {
        format!("{base}/chat/completions")
    } else {
        format!("{base}/v1/chat/completions")
    }
}

#[derive(Serialize)]
struct Body<'a> {
    model: &'a str,
    messages: [Message<'a>; 2],
    response_format: ResponseFormat<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_completion_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'static str,
    content: &'a str,
}

#[derive(Serialize)]
struct ResponseFormat<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    json_schema: JsonSchema<'a>,
}

#[derive(Serialize)]
struct JsonSchema<'a> {
    name: &'a str,
    schema: &'a Value,
    strict: bool,
}

#[derive(Deserialize)]
struct Reply {
    model: Option<String>,
    #[serde(default)]
    choices: Vec<Choice>,
    #[serde(default)]
    usage: ReplyUsage,
}

#[derive(Deserialize)]
struct Choice {
    message: ChoiceMessage,
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct ChoiceMessage {
    content: Option<String>,
    refusal: Option<String>,
}

#[derive(Deserialize, Default)]
struct ReplyUsage {
    #[serde(default)]
    prompt_tokens: u32,
    #[serde(default)]
    completion_tokens: u32,
}

#[async_trait]
impl Provider for OpenAi {
    fn kind(&self) -> ProviderKind {
        self.kind
    }

    fn model(&self) -> &str {
        &self.model
    }

    async fn complete_json(&self, req: &JsonRequest) -> Result<JsonResponse, LlmError> {
        let official = self.kind == ProviderKind::OpenAi;
        let body = Body {
            model: &self.model,
            messages: [
                Message {
                    role: "system",
                    content: &req.system,
                },
                Message {
                    role: "user",
                    content: &req.user,
                },
            ],
            response_format: ResponseFormat {
                kind: "json_schema",
                json_schema: JsonSchema {
                    name: &req.schema_name,
                    schema: &req.schema,
                    strict: true,
                },
            },
            max_completion_tokens: official.then_some(req.max_tokens),
            max_tokens: (!official).then_some(req.max_tokens),
            temperature: (!official).then_some(req.temperature),
        };
        let auth = self.api_key.as_ref().map(|k| format!("Bearer {k}"));
        let headers: Vec<(&str, &str)> = auth
            .as_deref()
            .map(|a| vec![("authorization", a)])
            .unwrap_or_default();
        let reply: Reply = post_json(&self.http, &self.url, &headers, &body, self.timeout).await?;

        let choice = reply.choices.into_iter().next().ok_or(LlmError::Decode)?;
        if choice.message.refusal.is_some_and(|r| !r.is_empty()) {
            return Err(LlmError::Refused);
        }
        if choice.finish_reason.as_deref() == Some("length") {
            return Err(LlmError::Decode);
        }
        let text = choice.message.content.ok_or(LlmError::Decode)?;
        let value = parse_output(&text)?;
        validate(&req.schema, &value)?;
        Ok(JsonResponse {
            value,
            usage: Usage {
                input_tokens: reply.usage.prompt_tokens,
                output_tokens: reply.usage.completion_tokens,
            },
            model: reply.model.unwrap_or_else(|| self.model.clone()),
        })
    }
}
