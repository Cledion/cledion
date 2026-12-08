//! Structured-JSON clients for the model providers a user can choose:
//! Anthropic, OpenAI, local Ollama, and OpenAI-compatible servers (llama.cpp
//! or a company model server).
//!
//! Rules this crate keeps:
//! - outbound hosts are fixed by [`build`]'s allowlist (see `allowlist.rs`);
//! - logs carry provider kind, model, status/code and token counts only, never
//!   prompts, responses or keys; errors carry codes and schema paths only.

mod allowlist;
mod anthropic;
mod cost;
mod error;
mod http;
mod ollama;
mod openai;
mod retry;
mod stub;
mod types;
mod validate;

#[cfg(test)]
mod tests;

use std::sync::Arc;

pub use allowlist::{ANTHROPIC_BASE, OLLAMA_BASE, OPENAI_BASE};
pub use anthropic::API_VERSION as ANTHROPIC_API_VERSION;
pub use anthropic::MODELS as ANTHROPIC_MODELS;
pub use cost::{approx_tokens, estimate_cached_cost_usd, estimate_cost_usd, CacheUsage};
pub use error::LlmError;
pub use retry::RetryPolicy;
pub use stub::StubProvider;
pub use types::{JsonRequest, JsonResponse, Provider, ProviderConfig, ProviderKind, Usage};

/// Default model id for a provider kind.
pub fn default_model(kind: ProviderKind) -> &'static str {
    match kind {
        ProviderKind::Anthropic => anthropic::MODELS[0],
        ProviderKind::OpenAi => openai::DEFAULT_MODEL,
        ProviderKind::Ollama => ollama::DEFAULT_MODEL,
        // llama.cpp serves whatever it loaded and ignores the field; company
        // servers should be configured with an explicit model.
        ProviderKind::OpenAiCompatible => "default",
    }
}

/// Build a provider with the default [`RetryPolicy`].
pub fn build(config: ProviderConfig, http: reqwest::Client) -> Result<Arc<dyn Provider>, LlmError> {
    build_with_retry(config, http, RetryPolicy::default())
}

/// Build a provider that retries retryable errors per `retry`.
pub fn build_with_retry(
    config: ProviderConfig,
    http: reqwest::Client,
    retry: RetryPolicy,
) -> Result<Arc<dyn Provider>, LlmError> {
    let base = allowlist::resolve_base(config.kind, config.base_url.as_deref())?;
    build_at(config, http, retry, base)
}

/// Assemble a provider against an already-vetted base URL. Only `build_with_retry`
/// (after the allowlist) and the unit tests (pointing at a local mock) call this.
fn build_at(
    config: ProviderConfig,
    http: reqwest::Client,
    retry: RetryPolicy,
    base: String,
) -> Result<Arc<dyn Provider>, LlmError> {
    let model = match config.model.trim() {
        "" => default_model(config.kind).to_owned(),
        m => m.to_owned(),
    };
    let api_key = config.api_key.filter(|k| !k.trim().is_empty());
    let inner: Arc<dyn Provider> = match config.kind {
        ProviderKind::Anthropic => {
            if !anthropic::MODELS.contains(&model.as_str()) {
                return Err(LlmError::NotConfigured);
            }
            Arc::new(anthropic::Anthropic {
                http,
                url: format!("{base}/v1/messages"),
                api_key: api_key.ok_or(LlmError::NotConfigured)?,
                model,
            })
        }
        ProviderKind::OpenAi => Arc::new(openai::OpenAi {
            kind: ProviderKind::OpenAi,
            http,
            url: openai::endpoint(&base),
            api_key: Some(api_key.ok_or(LlmError::NotConfigured)?),
            model,
        }),
        ProviderKind::OpenAiCompatible => Arc::new(openai::OpenAi {
            kind: ProviderKind::OpenAiCompatible,
            http,
            url: openai::endpoint(&base),
            api_key,
            model,
        }),
        ProviderKind::Ollama => Arc::new(ollama::Ollama {
            http,
            url: format!("{base}/api/chat"),
            model,
        }),
    };
    Ok(Arc::new(retry::Retrying {
        inner,
        policy: retry,
    }))
}
