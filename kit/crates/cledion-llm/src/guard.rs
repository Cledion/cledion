//! A provider that stops sending once the server refused the key: every later call fails with
//! `Auth` at once, so no more of the caller's text goes to a server that will not read it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;

use crate::{JsonRequest, JsonResponse, LlmError, Provider, ProviderKind};

struct StopAtAuth {
    inner: Arc<dyn Provider>,
    refused: AtomicBool,
}

/// `inner`, made to send nothing more once a call has failed with [`LlmError::Auth`].
pub fn stopping_at_auth(inner: Arc<dyn Provider>) -> Arc<dyn Provider> {
    Arc::new(StopAtAuth {
        inner,
        refused: AtomicBool::new(false),
    })
}

#[async_trait]
impl Provider for StopAtAuth {
    fn kind(&self) -> ProviderKind {
        self.inner.kind()
    }

    fn model(&self) -> &str {
        self.inner.model()
    }

    async fn complete_json(&self, req: &JsonRequest) -> Result<JsonResponse, LlmError> {
        if self.refused.load(Ordering::SeqCst) {
            return Err(LlmError::Auth);
        }
        let answer = self.inner.complete_json(req).await;
        if matches!(answer, Err(LlmError::Auth)) {
            self.refused.store(true, Ordering::SeqCst);
        }
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StubProvider;

    #[tokio::test]
    async fn nothing_more_is_sent_once_the_key_is_refused() {
        let stub = Arc::new(StubProvider::new().with_response("s", serde_json::json!({})));
        stub.fail_times(1, LlmError::Auth);
        let guarded = stopping_at_auth(stub.clone());
        let req = JsonRequest {
            schema_name: "s".into(),
            system: String::new(),
            user: String::new(),
            schema: serde_json::json!({"type": "object"}),
            max_tokens: 10,
            temperature: 0.0,
            context: None,
        };
        assert_eq!(guarded.complete_json(&req).await, Err(LlmError::Auth));
        assert_eq!(guarded.complete_json(&req).await, Err(LlmError::Auth));
        assert_eq!(stub.requests().len(), 1, "a second request was sent");
    }
}
