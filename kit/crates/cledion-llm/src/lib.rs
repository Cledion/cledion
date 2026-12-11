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
mod guard;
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
use std::time::Duration;

pub use allowlist::{ANTHROPIC_BASE, OLLAMA_BASE, OPENAI_BASE};
pub use anthropic::API_VERSION as ANTHROPIC_API_VERSION;
pub use anthropic::MODELS as ANTHROPIC_MODELS;
pub use cost::{
    approx_tokens, estimate_cached_cost_usd, estimate_cost_usd, listed_name, CacheUsage,
};
pub use error::LlmError;
pub use guard::stopping_at_auth;
pub use ollama::{
    context_length as ollama_context_length, context_needed, has as ollama_has,
    models as ollama_models, plan_context, CUT_SHARE, CUT_SHARE_UNCHECKED,
};
pub use retry::RetryPolicy;
pub use stub::StubProvider;
pub use types::{
    Context, JsonRequest, JsonResponse, Provider, ProviderConfig, ProviderKind, Usage,
};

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

/// The address a provider of `kind` sends to, as [`build`] resolves it: the kind's own host when
/// it has one, else `base_url` checked against the allowlist. For a preview of where calls go.
pub fn base_address(kind: ProviderKind, base_url: Option<&str>) -> Result<String, LlmError> {
    allowlist::resolve_base(kind, base_url)
}

/// How long a provider of `kind` may take to answer one request, unless the caller says: 120 s
/// for the hosted providers, 600 s for a local or company server, which may run on a CPU.
pub fn default_timeout(kind: ProviderKind) -> Duration {
    match kind {
        ProviderKind::Anthropic | ProviderKind::OpenAi => Duration::from_secs(120),
        ProviderKind::Ollama | ProviderKind::OpenAiCompatible => Duration::from_secs(600),
    }
}

/// Build a provider with the default [`RetryPolicy`] and time limit.
pub fn build(config: ProviderConfig, http: reqwest::Client) -> Result<Arc<dyn Provider>, LlmError> {
    build_with_retry(config, http, RetryPolicy::default())
}

/// Build a provider with the default [`RetryPolicy`] whose every request must be answered within
/// `timeout`. A request that is not is retried once, no more.
pub fn build_with_timeout(
    config: ProviderConfig,
    http: reqwest::Client,
    timeout: Duration,
) -> Result<Arc<dyn Provider>, LlmError> {
    let base = allowlist::resolve_base(config.kind, config.base_url.as_deref())?;
    build_at(config, http, RetryPolicy::default(), base, timeout)
}

/// Build a provider that retries retryable errors per `retry`.
pub fn build_with_retry(
    config: ProviderConfig,
    http: reqwest::Client,
    retry: RetryPolicy,
) -> Result<Arc<dyn Provider>, LlmError> {
    let base = allowlist::resolve_base(config.kind, config.base_url.as_deref())?;
    let timeout = default_timeout(config.kind);
    build_at(config, http, retry, base, timeout)
}

/// Assemble a provider against an already-vetted base URL. Only the `build` functions
/// (after the allowlist) and the unit tests (pointing at a local mock) call this.
fn build_at(
    config: ProviderConfig,
    http: reqwest::Client,
    retry: RetryPolicy,
    base: String,
    timeout: Duration,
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
                timeout,
                api_key: api_key.ok_or(LlmError::NotConfigured)?,
                model,
            })
        }
        ProviderKind::OpenAi => Arc::new(openai::OpenAi {
            kind: ProviderKind::OpenAi,
            http,
            url: openai::endpoint(&base),
            timeout,
            api_key: Some(api_key.ok_or(LlmError::NotConfigured)?),
            model,
        }),
        ProviderKind::OpenAiCompatible => Arc::new(openai::OpenAi {
            kind: ProviderKind::OpenAiCompatible,
            http,
            url: openai::endpoint(&base),
            timeout,
            api_key,
            model,
        }),
        ProviderKind::Ollama => Arc::new(ollama::Ollama {
            http,
            url: format!("{base}/api/chat"),
            timeout,
            api_key,
            model,
        }),
    };
    Ok(Arc::new(retry::Retrying {
        inner,
        policy: retry,
    }))
}
