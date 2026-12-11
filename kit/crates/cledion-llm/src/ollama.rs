//! Ollama (`POST /api/chat`, on this computer or a company server) with `format` = the JSON
//! schema. A key, when one is given, goes as a bearer token, for a server behind a gateway.
//!
//! The context. Ollama keeps a context of 4,096 tokens unless a request asks for another
//! (`num_ctx`), keeps half of it for the prompt, and cuts a longer prompt from its start without
//! a word: a card prompt of 16,477 tokens was cut to its last 2,050. Before the person's yes, the
//! step asks Ollama, without the key, how long a context the model has ([`context_length`],
//! `POST /api/show`) and decides one context for its run ([`plan_context`]): one that holds the
//! largest of its prompts twice and at least that prompt and its answer, by the token estimate,
//! with a quarter more, in steps of 4,096, at most the model's length. The plan the person
//! approves states it, and the one resend at twice it; each request carries it ([`Context`]) and
//! is sent with exactly that. A request that needs more than its context is refused without being
//! sent ([`LlmError::ContextTooSmall`]). An answer whose prompt count reached the half of the
//! context kept for the prompt came from a prompt longer than its estimate, cut: the same request
//! is sent once more at the context the plan states for it, when it states one. An answer whose
//! count is well under the estimate came from a server that kept a shorter context than asked: a
//! gateway that drops `num_ctx`, or a model shorter than the context asked for, which the tool
//! cannot know when Ollama did not give the model's length ([`CUT_SHARE`],
//! [`CUT_SHARE_UNCHECKED`]). Either way an answer to a cut prompt is refused
//! ([`LlmError::PromptCut`]), never kept.

use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::http::{get_json, post_json};
use crate::validate::{parse_output, validate};
use crate::{
    approx_tokens, Context, JsonRequest, JsonResponse, LlmError, Provider, ProviderKind, Usage,
};

pub const DEFAULT_MODEL: &str = "qwen3.5:4b";

/// The context Ollama keeps when none is asked for: the least a request asks for, so a short
/// request does not load the model again for a smaller one.
const LEAST_CONTEXT: u32 = 4_096;
/// A context is asked for in steps of this many tokens.
const CONTEXT_STEP: u32 = 4_096;
/// The tokens a chat template adds around the two messages, at most.
const TEMPLATE_TOKENS: u32 = 16;
/// A prompt this short fits the context any Ollama keeps by default (2,048 in its older
/// releases): a low count for it is not taken for a cut.
const NEVER_CUT: u32 = 1_024;
/// A count under this share of the estimate, in percent, is a cut when Ollama gave the model's
/// context length: the server kept less than the context asked for, as a gateway that drops
/// `num_ctx` does. The estimate is within a tenth of Ollama's count for code; text in another
/// alphabet may be counted in fewer tokens than estimated, so the margin is wide.
pub const CUT_SHARE: u32 = 70;
/// The same when Ollama did not give the model's context length: the model may be shorter than
/// the context asked for and keep any part of the prompt, so the margin is narrower. A text that
/// the model counts in far fewer tokens than the estimate may then be taken for a cut.
pub const CUT_SHARE_UNCHECKED: u32 = 85;

pub(crate) struct Ollama {
    pub(crate) http: reqwest::Client,
    pub(crate) url: String,
    pub(crate) timeout: std::time::Duration,
    pub(crate) api_key: Option<String>,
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
    num_ctx: u32,
}

/// `POST /api/show`: what ollama knows of a model, its context length among it.
#[derive(Deserialize)]
struct Show {
    #[serde(default)]
    model_info: Map<String, Value>,
}

/// A request's prompt in tokens, by the estimate with the chat template, and the context it and
/// its answer need: twice the prompt, as Ollama keeps half of its context for the prompt, and at
/// least the prompt and the answer together.
pub fn context_needed(req: &JsonRequest) -> (u32, u32) {
    let prompt = approx_tokens(&req.system)
        .saturating_add(approx_tokens(&req.user))
        .saturating_add(TEMPLATE_TOKENS);
    let needed = prompt
        .saturating_mul(2)
        .max(prompt.saturating_add(req.max_tokens));
    (prompt, needed)
}

/// The context to ask for: `needed` with a quarter more, in steps of [`CONTEXT_STEP`], at least
/// [`LEAST_CONTEXT`], at most the model's `length` when known.
fn context_to_ask(needed: u32, length: Option<u32>) -> u32 {
    let ask = needed
        .saturating_add(needed / 4)
        .max(LEAST_CONTEXT)
        .div_ceil(CONTEXT_STEP)
        .saturating_mul(CONTEXT_STEP);
    length.map_or(ask, |length| ask.min(length))
}

/// One context for a run of `requests`, decided before the person's yes for its plan: enough for
/// the largest request the model's `length` holds (each a run asks once, so the model is loaded
/// once), and the one context the same request is sent again with when Ollama cuts it at half:
/// twice the first, at most the model's length. A request that needs more than `num_ctx` is not
/// sent ([`LlmError::ContextTooSmall`]).
pub fn plan_context(requests: &[&JsonRequest], length: Option<u32>) -> Context {
    let largest = requests
        .iter()
        .map(|r| context_needed(r).1)
        .filter(|needed| length.is_none_or(|length| *needed <= length))
        .max();
    let num_ctx = match (largest, length) {
        (Some(needed), length) => context_to_ask(needed, length),
        // No request fits: the context is the model's, and none is sent.
        (None, Some(length)) => length,
        (None, None) => LEAST_CONTEXT,
    };
    let twice = num_ctx.saturating_mul(2);
    let again = length.map_or(Some(twice), |length| {
        Some(twice.min(length)).filter(|n| *n > num_ctx)
    });
    Context {
        num_ctx,
        again,
        length,
    }
}

/// The context a request outside a plan is sent with: its own, as [`plan_context`] decides it for
/// one request whose model's length is not known.
fn own_context(req: &JsonRequest) -> Context {
    plan_context(&[req], None)
}

/// Whether ollama read less of the prompt than it holds: its count of `read` tokens reached the
/// half of the context `num_ctx` it keeps for the prompt, or is under `share` percent of the
/// estimate (`prompt`) of a prompt longer than any default context holds. No count (0) says
/// nothing.
fn was_cut(read: u32, prompt: u32, num_ctx: u32, share: u32) -> bool {
    read > 0
        && (read >= num_ctx / 2
            || (prompt > NEVER_CUT && u64::from(read) * 100 < u64::from(prompt) * u64::from(share)))
}

/// A model's context length in what `/api/show` gives: `<architecture>.context_length`, else any
/// `*.context_length`.
fn length_of(info: &Map<String, Value>) -> Option<u32> {
    let arch = info.get("general.architecture").and_then(Value::as_str);
    let named = arch.and_then(|a| info.get(&format!("{a}.context_length")));
    named
        .or_else(|| {
            info.iter()
                .find(|(k, _)| k.ends_with(".context_length"))
                .map(|(_, v)| v)
        })
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n > 0)
}

/// The context length of `model` on the ollama server at `base` (`POST /api/show`, the model's
/// name its only content), asked before the person's yes and so without the key, as the model
/// list is; `None` when ollama does not say or refuses (a gateway that wants a key).
pub async fn context_length(
    http: &reqwest::Client,
    base: &str,
    model: &str,
    timeout: Duration,
) -> Option<u32> {
    let body = serde_json::json!({ "model": model });
    post_json::<_, Show>(http, &format!("{base}/api/show"), &[], &body, timeout)
        .await
        .ok()
        .and_then(|show| length_of(&show.model_info))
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

/// `GET /api/tags`: the models the server has.
#[derive(Deserialize)]
struct Tags {
    #[serde(default)]
    models: Vec<Tag>,
}

#[derive(Deserialize)]
struct Tag {
    name: String,
}

/// The models the ollama server at `base` has, by name (`GET /api/tags`); with `api_key` as a
/// bearer token when one is given.
pub async fn models(
    http: &reqwest::Client,
    base: &str,
    api_key: Option<&str>,
    timeout: Duration,
) -> Result<Vec<String>, LlmError> {
    let auth = api_key.map(|k| format!("Bearer {k}"));
    let headers: Vec<(&str, &str)> = auth
        .as_deref()
        .map(|a| vec![("authorization", a)])
        .unwrap_or_default();
    let tags: Tags = get_json(http, &format!("{base}/api/tags"), &headers, timeout).await?;
    Ok(tags.models.into_iter().map(|t| t.name).collect())
}

/// Whether `model` is one of `models`: by its name, or as `<model>:latest` when it names no tag,
/// as ollama reads it.
pub fn has(models: &[String], model: &str) -> bool {
    models
        .iter()
        .any(|m| m == model || (!model.contains(':') && *m == format!("{model}:latest")))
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
        let (prompt, needed) = context_needed(req);
        // The context the plan states, or the request's own outside a plan.
        let context = req.context.unwrap_or_else(|| own_context(req));
        if needed > context.num_ctx {
            return Err(LlmError::ContextTooSmall {
                needed,
                allowed: context.length.unwrap_or(context.num_ctx),
            });
        }
        let mut num_ctx = context.num_ctx;
        let share = if context.length.is_some() {
            CUT_SHARE
        } else {
            CUT_SHARE_UNCHECKED
        };
        let auth = self.api_key.as_ref().map(|k| format!("Bearer {k}"));
        let headers: Vec<(&str, &str)> = auth
            .as_deref()
            .map(|a| vec![("authorization", a)])
            .unwrap_or_default();
        let mut asked_again = false;
        let mut used = Usage::default();
        let reply = loop {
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
                    num_ctx,
                },
            };
            let reply: Reply =
                post_json(&self.http, &self.url, &headers, &body, self.timeout).await?;
            used += Usage {
                input_tokens: reply.prompt_eval_count,
                output_tokens: reply.eval_count,
            };
            // A cut prompt comes first: the answer to it is not to the request sent.
            let read = reply.prompt_eval_count;
            if !was_cut(read, prompt, num_ctx, share) {
                break reply;
            }
            // A prompt longer than its estimate filled the half of the context kept for it: the
            // same request is sent once more at the context the plan states for that, if it
            // states one. Any other cut would only be cut again.
            match context
                .again
                .filter(|_| !asked_again && read >= num_ctx / 2)
            {
                Some(again) => {
                    asked_again = true;
                    num_ctx = again;
                }
                None => {
                    return Err(LlmError::PromptCut {
                        read,
                        expected: prompt,
                    })
                }
            }
        };
        if reply.done_reason.as_deref() == Some("length") {
            return Err(LlmError::Decode);
        }
        let value = parse_output(&reply.message.content)?;
        validate(&req.schema, &value)?;
        Ok(JsonResponse {
            value,
            usage: used,
            model: reply.model.unwrap_or_else(|| self.model.clone()),
        })
    }
}
