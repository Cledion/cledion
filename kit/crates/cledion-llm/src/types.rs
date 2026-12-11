//! Public request, response and configuration types.

use std::fmt;
use std::ops::{Add, AddAssign};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::LlmError;

/// Which kind of model provider to talk to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// `https://api.anthropic.com` (Messages API).
    Anthropic,
    /// `https://api.openai.com` (Chat Completions).
    OpenAi,
    /// Ollama: on loopback port 11434 unless a `base_url` is given.
    Ollama,
    /// llama.cpp server or a company model server speaking the OpenAI Chat
    /// Completions dialect; `base_url` is required.
    OpenAiCompatible,
}

impl ProviderKind {
    /// Stable lowercase name for logs.
    pub fn as_str(self) -> &'static str {
        match self {
            ProviderKind::Anthropic => "anthropic",
            ProviderKind::OpenAi => "open_ai",
            ProviderKind::Ollama => "ollama",
            ProviderKind::OpenAiCompatible => "open_ai_compatible",
        }
    }

    /// The name a person gives and reads (`--provider`, a preview, the scan file).
    pub fn name(self) -> &'static str {
        match self {
            ProviderKind::Anthropic => "anthropic",
            ProviderKind::OpenAi => "openai",
            ProviderKind::Ollama => "ollama",
            ProviderKind::OpenAiCompatible => "openai-compatible",
        }
    }

    /// `name` of a provider as a file may spell it: `as_str`'s spelling, which earlier scan files
    /// keep, reads as the same provider. Any other spelling is returned as it is.
    pub fn named(spelled: &str) -> &str {
        match spelled {
            "open_ai" => "openai",
            "open_ai_compatible" => "openai-compatible",
            other => other,
        }
    }
}

/// How to reach one provider. `Debug` never prints the key.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    /// Model id; empty means [`crate::default_model`] for the kind.
    pub model: String,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderConfig")
            .field("kind", &self.kind)
            .field("model", &self.model)
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// One structured-output request: the model must answer with a JSON value
/// matching `schema`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRequest {
    /// Short identifier for the schema (`[a-zA-Z0-9_-]`), used as the OpenAI
    /// `json_schema.name` and as the stub's lookup key.
    pub schema_name: String,
    pub system: String,
    pub user: String,
    /// JSON Schema of the expected answer (top level should be an object).
    pub schema: serde_json::Value,
    pub max_tokens: u32,
    /// Sampling temperature. Sent to Ollama and OpenAI-compatible servers;
    /// not sent to Anthropic (API version 2026-10-21 rejects it) or OpenAI
    /// (reasoning models accept only the default).
    pub temperature: f32,
    /// The context Ollama is asked for, decided before the person's yes and stated in the plan
    /// they approve; `None` lets the provider decide (a request outside a plan). Not sent to the
    /// other providers.
    #[serde(default)]
    pub context: Option<Context>,
}

/// The context a request asks Ollama for, as its plan states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Context {
    /// `options.num_ctx`.
    pub num_ctx: u32,
    /// The one `num_ctx` the same request is sent again with when the answer shows Ollama cut it
    /// at half the context; `None`: never sent again.
    pub again: Option<u32>,
    /// The model's context length, as Ollama gave it before the preview; `None`: it did not.
    pub length: Option<u32>,
}

/// Token counts reported by the provider.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u32,
    pub output_tokens: u32,
}

impl Add for Usage {
    type Output = Usage;
    fn add(self, rhs: Usage) -> Usage {
        Usage {
            input_tokens: self.input_tokens.saturating_add(rhs.input_tokens),
            output_tokens: self.output_tokens.saturating_add(rhs.output_tokens),
        }
    }
}

impl AddAssign for Usage {
    fn add_assign(&mut self, rhs: Usage) {
        *self = *self + rhs;
    }
}

/// A schema-checked answer.
#[derive(Debug, Clone, PartialEq)]
pub struct JsonResponse {
    pub value: serde_json::Value,
    pub usage: Usage,
    /// The model that actually served the request (as the provider reports it).
    pub model: String,
}

/// A model provider that answers with schema-shaped JSON.
#[async_trait]
pub trait Provider: Send + Sync {
    fn kind(&self) -> ProviderKind;
    fn model(&self) -> &str;
    async fn complete_json(&self, req: &JsonRequest) -> Result<JsonResponse, LlmError>;
}
