//! Outbound host allowlist. The only hosts this crate
//! will ever send to are listed here.

use url::Url;

use crate::{LlmError, ProviderKind};

pub const ANTHROPIC_BASE: &str = "https://api.anthropic.com";
pub const OPENAI_BASE: &str = "https://api.openai.com";
pub const OLLAMA_BASE: &str = "http://127.0.0.1:11434";
const OLLAMA_PORT: u16 = 11434;
const LOOPBACK_HOSTS: [&str; 2] = ["127.0.0.1", "localhost"];

/// Resolve the base URL for `kind` (no trailing slash), or refuse it.
pub(crate) fn resolve_base(kind: ProviderKind, base_url: Option<&str>) -> Result<String, LlmError> {
    let given = base_url.map(str::trim).filter(|s| !s.is_empty());
    match kind {
        ProviderKind::Anthropic => exact(given, ANTHROPIC_BASE),
        ProviderKind::OpenAi => exact(given, OPENAI_BASE),
        ProviderKind::Ollama => match given {
            None => Ok(OLLAMA_BASE.to_owned()),
            Some(s) => {
                let url = parse_clean(s)?;
                let host_ok = url.host_str().is_some_and(|h| LOOPBACK_HOSTS.contains(&h));
                let path_ok = url.path() == "/" || url.path().is_empty();
                if url.scheme() == "http" && host_ok && url.port() == Some(OLLAMA_PORT) && path_ok {
                    Ok(strip_slash(url.as_str()))
                } else {
                    Err(LlmError::HostNotAllowed)
                }
            }
        },
        ProviderKind::OpenAiCompatible => {
            let s = given.ok_or(LlmError::NotConfigured)?;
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
