//! Outbound host allowlist. The only hosts this crate
//! will ever send to are listed here.

use url::Url;

use crate::{LlmError, ProviderKind};

pub const ANTHROPIC_BASE: &str = "https://api.anthropic.com";
pub const OPENAI_BASE: &str = "https://api.openai.com";
pub const OLLAMA_BASE: &str = "http://127.0.0.1:11434";
const LOOPBACK_HOSTS: [&str; 2] = ["127.0.0.1", "localhost"];

/// Resolve the base URL for `kind` (no trailing slash), or refuse it.
pub(crate) fn resolve_base(kind: ProviderKind, base_url: Option<&str>) -> Result<String, LlmError> {
    let given = base_url.map(str::trim).filter(|s| !s.is_empty());
    match kind {
        ProviderKind::Anthropic => exact(given, ANTHROPIC_BASE),
        ProviderKind::OpenAi => exact(given, OPENAI_BASE),
        // Ollama and OpenAI-compatible servers are the company's own: one rule for both.
        ProviderKind::Ollama => given.map_or_else(|| Ok(OLLAMA_BASE.to_owned()), own_server),
        ProviderKind::OpenAiCompatible => own_server(given.ok_or(LlmError::NotConfigured)?),
    }
}

/// A server of the company's own: `https` on any host, or `http` on this computer only
/// (127.0.0.1 or localhost, any port), with no user name, password, query or fragment.
fn own_server(s: &str) -> Result<String, LlmError> {
    let url = parse_clean(s)?;
    let ok = match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => url.host_str().is_some_and(|h| LOOPBACK_HOSTS.contains(&h)),
        _ => false,
    };
    if ok {
        Ok(strip_slash(url.as_str()))
    } else {
        Err(LlmError::HostNotAllowed)
    }
}

fn exact(given: Option<&str>, allowed: &str) -> Result<String, LlmError> {
    match given {
        None => Ok(allowed.to_owned()),
        Some(s) if strip_slash(s) == allowed => Ok(allowed.to_owned()),
        Some(_) => Err(LlmError::HostNotAllowed),
    }
}

/// Parse and reject URLs carrying credentials, queries or fragments.
fn parse_clean(s: &str) -> Result<Url, LlmError> {
    let url = Url::parse(s).map_err(|_| LlmError::HostNotAllowed)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(LlmError::HostNotAllowed);
    }
    Ok(url)
}

fn strip_slash(s: &str) -> String {
    s.trim_end_matches('/').to_owned()
}
