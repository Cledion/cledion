//! What the steps that call a model share (`scan --understand`, `card draft` with a model): the
//! provider's configuration and its key, a sentence for each way a call can fail, and the
//! refusals when no read came back.

use std::sync::Arc;
use std::time::Duration;

use cledion_engine::EngineError;
use cledion_llm::{LlmError, Provider, ProviderConfig, ProviderKind};
use cledion_scan::model::UnderstandingRun;

use crate::cli::ProviderArg;
use crate::commands::scan;
use crate::failure::{code_of, refused, usage, Failure, Outcome};
use crate::folder::KEY_ENV;

/// The model a step calls, as its command line gives it.
pub struct ModelArgs<'a> {
    pub provider: ProviderArg,
    pub model: Option<&'a str>,
    pub base_url: Option<&'a str>,
    pub key_env: Option<&'a str>,
}

/// A provider's configuration, and the variable its key was read from (`None`: no key is sent).
pub struct Configured {
    pub config: ProviderConfig,
    pub key_var: Option<String>,
}

pub fn kind_of(provider: ProviderArg) -> ProviderKind {
    match provider {
        ProviderArg::Anthropic => ProviderKind::Anthropic,
        ProviderArg::Openai => ProviderKind::OpenAi,
        ProviderArg::Ollama => ProviderKind::Ollama,
        ProviderArg::OpenaiCompatible => ProviderKind::OpenAiCompatible,
    }
}

/// The variable a provider's key is read from when `--key-env` names none, and whether it must be
/// set. `openai-compatible` reads `OPENAI_API_KEY` as the OpenAI clients do, and sends no key when
/// it is not set; ollama sends none.
fn usual_key(kind: ProviderKind) -> Option<(&'static str, bool)> {
    match kind {
        ProviderKind::Anthropic => Some(("ANTHROPIC_API_KEY", true)),
        ProviderKind::OpenAi => Some(("OPENAI_API_KEY", true)),
        ProviderKind::OpenAiCompatible => Some(("OPENAI_API_KEY", false)),
        ProviderKind::Ollama => None,
    }
}

/// The provider's configuration from the command line and the environment. A variable `--key-env`
/// names must be set. `otherwise` ends the refusal when a key is missing: what the person can do
/// without the model.
pub fn configured(given: &ModelArgs, otherwise: &str) -> Outcome<Configured> {
    let kind = kind_of(given.provider);
    if given.key_env == Some(KEY_ENV) {
        return Err(usage(
            "key_env_invalid",
            "--key-env names the store key's variable: name the model's own",
        ));
    }
    let set = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
    let (key_var, api_key) = match (given.key_env, usual_key(kind)) {
        (Some(name), _) | (None, Some((name, true))) => match set(name) {
            Some(key) => (Some(name.to_string()), Some(key)),
            None => {
                return Err(refused(
                    "model_key_missing",
                    format!("the environment variable {name} is not set: set it{otherwise}"),
                ))
            }
        },
        (None, Some((name, false))) => match set(name) {
            Some(key) => (Some(name.to_string()), Some(key)),
            None => (None, None),
        },
        (None, None) => (None, None),
    };
    let model = given.model.map_or_else(
        || cledion_llm::default_model(kind).to_string(),
        str::to_string,
    );
    Ok(Configured {
        config: ProviderConfig {
            kind,
            model,
            base_url: given.base_url.map(str::to_string),
            api_key,
        },
        key_var,
    })
}

/// Where the key comes from, for a preview: `with the key in X`, or `with no key`.
pub fn key_said(key_var: Option<&str>) -> String {
    match key_var {
        Some(name) => format!("with the key in {name}"),
        None => "with no key".to_string(),
    }
}

/// The refusal when the model server refused the key (HTTP 401 or 403). The provider stops at the
/// first refusal, so no more is sent, and nothing is written.
pub fn auth_refused(provider: &str, address: &str, key_var: Option<&str>) -> Failure {
    let what = match key_var {
        Some(name) => format!(
            "{provider} at {address} refused the key in {name} (HTTP 401 or 403): check that \
             {name} holds this server's key, or name the variable that does with --key-env"
        ),
        None => format!(
            "{provider} at {address} asked for a key (HTTP 401 or 403) and none was sent: put the \
             key in an environment variable and name it with --key-env"
        ),
    };
    refused(
        "llm_auth",
        format!("{what}. The run stopped at the first refusal; nothing was written"),
    )
}

/// How long the model may take to answer one request: `--model-timeout`, else the provider's
/// default.
pub fn time_limit(kind: ProviderKind, given: Option<u64>) -> Duration {
    given.map_or_else(|| cledion_llm::default_timeout(kind), Duration::from_secs)
}

/// What a failed call's code means, in a few words: the code is kept in `read_error`. `limit` is
/// the time limit the run kept, when known.
pub fn why(code: &str, limit: Option<Duration>) -> String {
    match code {
        "auth" => "the model server refused the key".to_string(),
        "rate_limited" => "the model server asked to slow down: wait, then run again".to_string(),
        "http" => "the model server answered with an HTTP error".to_string(),
        "transport" => "the model server could not be reached".to_string(),
        "timeout" => match limit {
            Some(limit) => format!(
                "the model did not answer within {} s, asked twice: raise --model-timeout",
                limit.as_secs()
            ),
            None => {
                "the model did not answer in time, asked twice: raise --model-timeout".to_string()
            }
        },
        "decode" => "the answer could not be read".to_string(),
        "schema_invalid" => "the answer did not match the schema".to_string(),
        "refused" => "the model declined the request".to_string(),
        // Neither is the model's fault: a larger model would not help, a longer context would.
        "context_too_small" => "the request and its answer need a longer context than the model \
                                has, so nothing was sent: give --model one with a longer context \
                                (ollama show <model> prints its context length)"
            .to_string(),
        "prompt_cut" => "the model server cut the request to fit its context, so the model read \
                         only part of it and its answer was not kept: check that nothing between \
                         the tool and ollama drops the context the tool asks for (num_ctx), or \
                         give --model one with a longer context"
            .to_string(),
        _ => "see kit/AGENTS.md, \"Every error code\"".to_string(),
    }
}

/// The reads that failed, each kind with what it means: `1 answer failed the schema twice (...),
/// 2 calls failed (http: ...)`. Empty when every process sent was read.
pub fn failures_explained(run: &UnderstandingRun, limit: Option<Duration>) -> String {
    let mut parts = Vec::new();
    let answers = match run.answers_invalid {
        0 => None,
        1 => Some("1 answer".to_string()),
        n => Some(format!("{n} answers")),
    };
    if let Some(answers) = answers {
        parts.push(format!(
            "{answers} failed the schema twice (the model's answer was not JSON of the reading's \
             shape: a larger model may do better)"
        ));
    }
    for (code, n) in &run.calls_failed {
        let calls = if *n == 1 { "call" } else { "calls" };
        parts.push(format!("{n} {calls} failed ({code}: {})", why(code, limit)));
    }
    parts.join(", ")
}

/// The refusal when the model read none of the processes sent: nothing is written, so an earlier
/// scan file stays as it was.
pub fn none_read(
    run: &UnderstandingRun,
    provider: &str,
    address: &str,
    limit: Duration,
) -> Failure {
    refused(
        "model_reads_failed",
        format!(
            "the model read none of the {} processes sent to {provider} at {address}: {}. \
             Nothing was written: fix the cause and run the scan again with the same --plan, or \
             run it without --understand for the code facts alone",
            run.processes_sent,
            failures_explained(run, Some(limit))
        ),
    )
}

/// A model step the engine refused: a failed call says what its code means; any other refusal
/// is passed on as it is.
pub fn engine_refused(e: EngineError, what: &str, limit: Duration) -> Failure {
    let code = code_of(e.code());
    match code.strip_prefix("llm_") {
        Some(call) => {
            let why = why(call, Some(limit));
            refused(&code, format!("{what}: {why}"))
        }
        None => Failure::from(e),
    }
}

/// The context a plan asks ollama for, for its preview: `num_ctx`, the one resend at twice it,
/// and the model's length, or that ollama did not give it.
pub fn context_said(c: &cledion_llm::Context) -> String {
    let again = match c.again {
        Some(again) => format!(
            ", and once more at num_ctx {again} for a request whose answer shows ollama cut it"
        ),
        None => String::new(),
    };
    let length = match c.length {
        Some(length) => format!("the model's context length is {length} tokens"),
        None => "ollama did not give the model's context length (it was asked without the key), \
                 so that the model holds this context is not checked"
            .to_string(),
    };
    format!(
        "  context asked of ollama: num_ctx {} for each request{again}; {length}",
        c.num_ctx
    )
}

/// The address a provider sends to, or the refusal that says what is allowed.
pub fn address(config: &ProviderConfig) -> Outcome<String> {
    cledion_llm::base_address(config.kind, config.base_url.as_deref())
        .map_err(|e| not_usable(config, &e))
}

/// The provider, built and so checked whole (its address, model and key) before any preview:
/// a setting that cannot work is refused before the person is asked. Nothing is sent here.
pub fn built(config: ProviderConfig, limit: Duration) -> Outcome<Arc<dyn Provider>> {
    let given = config.clone();
    cledion_llm::build_with_timeout(config, cledion_engine::http_client()?, limit)
        .map_err(|e| not_usable(&given, &e))
}

/// Why a provider's settings cannot work, and what is allowed instead.
fn not_usable(config: &ProviderConfig, e: &LlmError) -> Failure {
    let name = scan::provider_name(config.kind);
    let own = "https on any host, or http on 127.0.0.1 or localhost at any port, with no user \
               name, password, query or fragment";
    let message = match (e, config.kind) {
        (LlmError::HostNotAllowed, ProviderKind::Anthropic) => format!(
            "anthropic sends only to {}: leave out --base-url, or give --provider \
             openai-compatible for another server",
            cledion_llm::ANTHROPIC_BASE
        ),
        (LlmError::HostNotAllowed, ProviderKind::OpenAi) => format!(
            "openai sends only to {}: leave out --base-url, or give --provider \
             openai-compatible for another server",
            cledion_llm::OPENAI_BASE
        ),
        (LlmError::HostNotAllowed, _) => {
            format!("--base-url is not an address {name} may send to: give {own}")
        }
        (LlmError::NotConfigured, ProviderKind::OpenAiCompatible) => {
            format!("openai-compatible needs --base-url, the server's address: {own}")
        }
        (LlmError::NotConfigured, ProviderKind::Anthropic) => format!(
            "anthropic has no model {}: give --model one of {}",
            scan::shown(&config.model),
            cledion_llm::ANTHROPIC_MODELS.join(", ")
        ),
        _ => format!("{name} cannot be used as given: see kit/AGENTS.md, \"Every error code\""),
    };
    refused(e.code(), message)
}

/// For ollama, that the server has the model, and the model's context length, before the
/// preview: an ollama without the model would fail every process, and the plan states the
/// context each request asks for. The other providers are not asked: `None`.
///
/// Both are asked without the key, so no key leaves before the person's yes; only the model's
/// name goes with the second. A server that will not list without one (HTTP 401 or 403) is not
/// checked here: the run after the yes meets it with the key, and refuses with `llm_auth` if it
/// refuses that too. A length ollama does not give is `None`, and the plan says so.
pub async fn has_model(
    config: &ProviderConfig,
    address: &str,
    limit: Duration,
) -> Outcome<Option<u32>> {
    if config.kind != ProviderKind::Ollama {
        return Ok(None);
    }
    let http = cledion_engine::http_client()?;
    let models = match cledion_llm::ollama_models(&http, address, None, limit).await {
        Ok(models) => models,
        Err(LlmError::Auth) => return Ok(None),
        Err(e) => {
            return Err(refused(
                &format!("llm_{}", e.code()),
                format!(
                    "ollama at {address} could not list its models ({}): check that ollama runs \
                     there (ollama serve) and that --base-url is its address",
                    why(e.code(), Some(limit))
                ),
            ))
        }
    };
    if cledion_llm::ollama_has(&models, &config.model) {
        let length = cledion_llm::ollama_context_length(&http, address, &config.model, limit).await;
        return Ok(length);
    }
    let model = scan::shown(&config.model);
    let has = match models.len() {
        0 => "it has none".to_string(),
        n => {
            let named: Vec<String> = models
                .iter()
                .take(10)
                .map(|m| scan::shown(m.as_str()))
                .collect();
            let more = if n > 10 {
                format!(" and {} more", n - 10)
            } else {
                String::new()
            };
            format!("it has {}{more}", named.join(", "))
        }
    };
    Err(refused(
        "model_not_found",
        format!(
            "ollama at {address} has no model {model} ({has}): run ollama pull {model} on that \
             server, or give --model one it has. Nothing was sent"
        ),
    ))
}
