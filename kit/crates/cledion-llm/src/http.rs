//! Shared HTTP plumbing: POST JSON, map statuses, log codes and counts only.

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::error::{from_reqwest, from_status};
use crate::LlmError;

/// POST `body` to `url` with `headers`, decode a success body as `T`.
pub(crate) async fn post_json<B: Serialize, T: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    headers: &[(&str, &str)],
    body: &B,
) -> Result<T, LlmError> {
    let mut rb = http.post(url).json(body);
    for (k, v) in headers {
        rb = rb.header(*k, *v);
    }
    let resp = rb.send().await.map_err(from_reqwest)?;
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.map_err(from_reqwest)?;
    if !(200..300).contains(&status) {
        return Err(from_status(status, &bytes));
    }
    serde_json::from_slice(&bytes).map_err(|_| LlmError::Decode)
}
