//! Ollama (`POST /api/chat`, loopback only) with `format` = the JSON schema.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http::post_json;
use crate::validate::{parse_output, validate};
use crate::{JsonRequest, JsonResponse, LlmError, Provider, ProviderKind, Usage};

pub const DEFAULT_MODEL: &str = "qwen3.5:4b";

pub(crate) struct Ollama {
    pub(crate) http: reqwest::Client,
    pub(crate) url: String,
    pub(crate) model: String,
}

#[derive(Serialize)]
struct Body<'a> {
    model: &'a str,
    messages: [Message<'a>; 2],
    format: &'a Value,
    stream: bool,
    options: Options,
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'static str,
    content: &'a str,
}

#[derive(Serialize)]
struct Options {
    temperature: f32,
    num_predict: u32,
}

#[derive(Deserialize)]
struct Reply {
    model: Option<String>,
    message: ReplyMessage,
    done_reason: Option<String>,
    #[serde(default)]
    prompt_eval_count: u32,
    #[serde(default)]
    eval_count: u32,
}

#[derive(Deserialize)]
struct ReplyMessage {
    #[serde(default)]
    content: String,
}

#[async_trait]
impl Provider for Ollama {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Ollama
    }

    fn model(&self) -> &str {
        &self.model
    }

    async fn complete_json(&self, req: &JsonRequest) -> Result<JsonResponse, LlmError> {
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
            format: &req.schema,
            stream: false,
            options: Options {
                temperature: req.temperature,
                num_predict: req.max_tokens,
            },
        };
        let reply: Reply = post_json(&self.http, &self.url, &[], &body).await?;
        if reply.done_reason.as_deref() == Some("length") {
            return Err(LlmError::Decode);
        }
        let value = parse_output(&reply.message.content)?;
        validate(&req.schema, &value)?;
        Ok(JsonResponse {
            value,
            usage: Usage {
                input_tokens: reply.prompt_eval_count,
                output_tokens: reply.eval_count,
            },
            model: reply.model.unwrap_or_else(|| self.model.clone()),
        })
    }
}
