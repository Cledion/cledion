//! Errors. Messages carry codes, statuses and schema paths only, never prompt
//! or response content and never keys.

use thiserror::Error;

/// Everything that can go wrong talking to a model provider.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LlmError {
    /// The provider is missing something it needs (API key, base URL, an
    /// allowed model id, or a canned stub response).
    #[error("model provider is not configured")]
    NotConfigured,
    /// The configured base URL is not on the outbound allowlist.
    #[error("model provider host is not allowed")]
    HostNotAllowed,
    /// The provider rejected the credentials (HTTP 401/403).
    #[error("model provider rejected the credentials")]
    Auth,
    /// The provider asked us to slow down (HTTP 429).
    #[error("model provider rate limited the request")]
    RateLimited,
    /// Any other non-success HTTP status. `code` is the provider's machine
    /// error code when it looks like an identifier, else `http_<status>`.
    #[error("model provider returned HTTP {status} ({code})")]
    Http { status: u16, code: String },
    /// Connection or TLS failure.
    #[error("could not reach the model provider")]
    Transport,
    /// The provider did not answer within the time limit.
    #[error("the model provider did not answer in time")]
    Timeout,
    /// The response body or the model output could not be decoded.
    #[error("could not decode the model provider response")]
    Decode,
    /// The model output did not match the schema; carries the JSON pointer of
    /// the first mismatch (schema-derived path only, no content).
    #[error("model output did not match the schema at {0}")]
    SchemaInvalid(String),
    /// The model declined the request.
    #[error("model declined the request")]
    Refused,
    /// The prompt and its answer need a longer context than the model has: nothing was sent.
    #[error("the request needs a context of {needed} tokens and the model has {allowed}")]
    ContextTooSmall { needed: u32, allowed: u32 },
    /// The server read less of the prompt than it holds: it cut the prompt to fit its context,
    /// so the answer is not to the request sent.
    #[error("the model server read {read} tokens of a prompt of about {expected}")]
    PromptCut { read: u32, expected: u32 },
}

impl LlmError {
    /// Stable machine code for logs and UI.
    pub fn code(&self) -> &'static str {
        match self {
            LlmError::NotConfigured => "not_configured",
            LlmError::HostNotAllowed => "host_not_allowed",
            LlmError::Auth => "auth",
            LlmError::RateLimited => "rate_limited",
            LlmError::Http { .. } => "http",
            LlmError::Transport => "transport",
            LlmError::Timeout => "timeout",
            LlmError::Decode => "decode",
            LlmError::SchemaInvalid(_) => "schema_invalid",
            LlmError::Refused => "refused",
            LlmError::ContextTooSmall { .. } => "context_too_small",
            LlmError::PromptCut { .. } => "prompt_cut",
        }
    }

    /// Whether a retry may succeed: rate limits, 5xx, transport failures and time-outs (a
    /// time-out is retried once only: see `retry.rs`).
    pub fn is_retryable(&self) -> bool {
        match self {
            LlmError::RateLimited | LlmError::Transport | LlmError::Timeout => true,
            LlmError::Http { status, .. } => *status >= 500,
            _ => false,
        }
    }

    /// HTTP status for logging, when there is one.
    pub(crate) fn status(&self) -> Option<u16> {
        match self {
            LlmError::Auth => Some(401),
            LlmError::RateLimited => Some(429),
            LlmError::Http { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// Map a non-success HTTP response to an error. Reads only an identifier-like
/// error code from the body (`error.type` / `error.code`), never the message.
pub(crate) fn from_status(status: u16, body: &[u8]) -> LlmError {
    match status {
        401 | 403 => LlmError::Auth,
        429 => LlmError::RateLimited,
        _ => LlmError::Http {
            status,
            code: error_code(body).unwrap_or_else(|| format!("http_{status}")),
        },
    }
}

fn error_code(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let err = v.get("error")?;
    let code = [err.get("type"), err.get("code")]
        .into_iter()
        .flatten()
        .filter_map(|c| c.as_str())
        .find(|c| is_identifier(c))
        .map(str::to_owned);
    code
}

fn is_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.' || b == b'-'
        })
}

pub(crate) fn from_reqwest(e: reqwest::Error) -> LlmError {
    // The reqwest error can contain the URL; we deliberately drop it.
    if e.is_timeout() {
        LlmError::Timeout
    } else {
        LlmError::Transport
    }
}
