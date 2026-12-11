//! Retry wrapper and the only place that logs calls. Log lines carry provider
//! kind, model, attempt, status/code and token counts, never content.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::{JsonRequest, JsonResponse, LlmError, Provider, ProviderKind};

/// How often and how patiently to retry retryable errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts including the first (0 is treated as 1).
    pub attempts: u32,
    /// Sleep before retry `i` (0-based); the last entry repeats if short.
    pub backoff_ms: Vec<u64>,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            attempts: 3,
            backoff_ms: vec![1000, 4000, 15000],
        }
    }
}

impl RetryPolicy {
    fn delay(&self, retry_index: usize) -> Duration {
        let ms = self
            .backoff_ms
            .get(retry_index)
            .or_else(|| self.backoff_ms.last())
            .copied()
            .unwrap_or(0);
        Duration::from_millis(ms)
    }
}

pub(crate) struct Retrying {
    pub(crate) inner: Arc<dyn Provider>,
    pub(crate) policy: RetryPolicy,
}

#[async_trait]
impl Provider for Retrying {
    fn kind(&self) -> ProviderKind {
        self.inner.kind()
    }

    fn model(&self) -> &str {
        self.inner.model()
    }

    async fn complete_json(&self, req: &JsonRequest) -> Result<JsonResponse, LlmError> {
        let attempts = self.policy.attempts.max(1);
        let kind = self.inner.kind().as_str();
        let model = self.inner.model();
        let mut attempt = 1;
        // A model that did not answer in time is asked once more, not as often as the policy
        // allows: each wait is the whole time limit.
        let mut timed_out = 0;
        loop {
            match self.inner.complete_json(req).await {
                Ok(resp) => {
                    tracing::info!(
                        provider = kind,
                        model = %resp.model,
                        attempt,
                        input_tokens = resp.usage.input_tokens,
                        output_tokens = resp.usage.output_tokens,
                        "llm call ok"
                    );
                    return Ok(resp);
                }
                Err(err) => {
                    if err == LlmError::Timeout {
                        timed_out += 1;
                    }
                    let retry = err.is_retryable() && attempt < attempts && timed_out < 2;
                    tracing::warn!(
                        provider = kind,
                        model,
                        attempt,
                        code = err.code(),
                        status = err.status().unwrap_or(0),
                        will_retry = retry,
                        "llm call failed"
                    );
                    if !retry {
                        return Err(err);
                    }
                    let delay = self.policy.delay((attempt - 1) as usize);
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    attempt += 1;
                }
            }
        }
    }
}
