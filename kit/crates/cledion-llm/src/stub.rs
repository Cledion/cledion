//! In-memory provider for tests and offline development.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
use serde_json::Value;

use crate::validate::{parse_output, validate};
use crate::{approx_tokens, JsonRequest, JsonResponse, LlmError, Provider, ProviderKind, Usage};

/// Returns canned JSON per `schema_name`, records every request, and can be
/// told to fail N times or to return invalid JSON once. Canned answers go
/// through the same parse + schema check as real providers.
pub struct StubProvider {
    kind: ProviderKind,
    model: String,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    responses: HashMap<String, Value>,
    requests: Vec<JsonRequest>,
    failures: Vec<LlmError>,
    invalid_json_once: bool,
}

impl Default for StubProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl StubProvider {
    /// A stub that reports kind `OpenAiCompatible` and model `stub`.
    pub fn new() -> Self {
        Self::with_identity(ProviderKind::OpenAiCompatible, "stub")
    }

    /// A stub that reports the given kind and model.
    pub fn with_identity(kind: ProviderKind, model: impl Into<String>) -> Self {
        StubProvider {
            kind,
            model: model.into(),
            state: Mutex::new(State::default()),
        }
    }

    /// Builder form of [`StubProvider::set_response`].
    pub fn with_response(self, schema_name: impl Into<String>, value: Value) -> Self {
        self.set_response(schema_name, value);
        self
    }

    /// Answer requests for `schema_name` with `value`.
    pub fn set_response(&self, schema_name: impl Into<String>, value: Value) {
        self.lock().responses.insert(schema_name.into(), value);
    }

    /// Fail the next `n` calls with `error`, then succeed.
    pub fn fail_times(&self, n: u32, error: LlmError) {
        let mut st = self.lock();
        for _ in 0..n {
            st.failures.push(error.clone());
        }
    }

    /// Make the next call return unparseable model output (`Decode`).
    pub fn invalid_json_once(&self) {
        self.lock().invalid_json_once = true;
    }

    /// Every request received so far, in order (including failed ones).
    pub fn requests(&self) -> Vec<JsonRequest> {
        self.lock().requests.clone()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[async_trait]
impl Provider for StubProvider {
    fn kind(&self) -> ProviderKind {
        self.kind
    }

    fn model(&self) -> &str {
        &self.model
    }

    async fn complete_json(&self, req: &JsonRequest) -> Result<JsonResponse, LlmError> {
        let text = {
            let mut st = self.lock();
            st.requests.push(req.clone());
            if !st.failures.is_empty() {
                return Err(st.failures.remove(0));
            }
            if std::mem::take(&mut st.invalid_json_once) {
                "{\"truncated\": ".to_owned()
            } else {
                st.responses
                    .get(&req.schema_name)
                    .ok_or(LlmError::NotConfigured)?
                    .to_string()
            }
        };
        let value = parse_output(&text)?;
        validate(&req.schema, &value)?;
        Ok(JsonResponse {
            value,
            usage: Usage {
                input_tokens: approx_tokens(&req.system) + approx_tokens(&req.user),
                output_tokens: approx_tokens(&text),
            },
            model: self.model.clone(),
        })
    }
}
