//! Shared HTTP plumbing: POST or GET JSON, map statuses, log codes and counts only.

use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::error::{from_reqwest, from_status};
use crate::LlmError;

/// POST `body` to `url` with `headers`, decode a success body as `T`. The whole exchange, from
/// connecting to the last byte of the answer, must end within `timeout`, whatever the client's
/// own limit.
pub(crate) async fn post_json<B: Serialize, T: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    headers: &[(&str, &str)],
    body: &B,
    timeout: Duration,
) -> Result<T, LlmError> {
    answer(http.post(url).json(body), headers, timeout).await
}

/// GET `url` with `headers`, decode a success body as `T`, within `timeout` as [`post_json`].
pub(crate) async fn get_json<T: DeserializeOwned>(
    http: &reqwest::Client,
    url: &str,
    headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<T, LlmError> {
    answer(http.get(url), headers, timeout).await
}

async fn answer<T: DeserializeOwned>(
    mut rb: reqwest::RequestBuilder,
    headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<T, LlmError> {
    rb = rb.timeout(timeout);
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
