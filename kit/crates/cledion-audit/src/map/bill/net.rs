//! The bill check's only network code: a client of its own that follows no redirect, so the admin
//! key never travels to another host (reqwest keeps `x-api-key` on a redirect across hosts), and
//! reads an answer only up to [`MAX_BODY`]. Tests use recorded answers instead.

use std::future::Future;
use std::time::Duration;

use reqwest::header::HeaderValue;
use reqwest::redirect::Policy;
use reqwest::Url;

use super::api::{Answer, Fetch, MAX_BODY};
use super::BillError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A month of daily cost buckets is one small page; a stalled provider fails after this.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// The client [`super::api::fetch_bill`] reaches a provider's cost API with: built here only, with
/// redirects off (a 3xx comes back as the answer, refused) and connect and request timeouts.
#[derive(Debug, Clone)]
pub struct BillClient(reqwest::Client);

impl BillClient {
    pub fn new() -> Result<BillClient, BillError> {
        reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map(BillClient)
            .map_err(|_| BillError::FetchFailed)
    }

    /// The request as it is sent, every header marked sensitive (the key is one of them), so no
    /// `Debug` print of it shows a value.
    fn prepare(&self, url: &Url, headers: &[(&'static str, String)]) -> reqwest::RequestBuilder {
        let mut req = self.0.get(url.clone());
        for (name, value) in headers {
            req = match HeaderValue::from_str(value) {
                Ok(mut value) => {
                    value.set_sensitive(true);
                    req.header(*name, value)
                }
                // reqwest keeps the error, and sending it fails as the plain header did.
                Err(_) => req.header(*name, value.as_str()),
            };
        }
        req
    }
}

/// Adds a chunk of an answer to its body, refusing a body that grows past [`MAX_BODY`].
fn push_capped(body: &mut Vec<u8>, chunk: &[u8]) -> Result<(), BillError> {
    if (body.len() as u64).saturating_add(chunk.len() as u64) > MAX_BODY {
        return Err(BillError::AnswerTooLarge);
    }
    body.extend_from_slice(chunk);
    Ok(())
}

impl Fetch for BillClient {
    fn get(
        &self,
        url: &Url,
        headers: &[(&'static str, String)],
    ) -> impl Future<Output = Result<Answer, BillError>> + Send {
        let req = self.prepare(url, headers);
        async move {
            let mut answer = req.send().await.map_err(|_| BillError::FetchFailed)?;
            let status = answer.status().as_u16();
            if answer.content_length().is_some_and(|n| n > MAX_BODY) {
                return Err(BillError::AnswerTooLarge);
            }
            let mut body = Vec::new();
            while let Some(chunk) = answer.chunk().await.map_err(|_| BillError::FetchFailed)? {
                push_capped(&mut body, &chunk)?;
            }
            Ok(Answer { status, body })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_client_follows_no_redirect() {
        // reqwest shows a policy other than its default (ten redirects, any host) in the
        // client's Debug, and nowhere else without a request.
        let client = BillClient::new().unwrap();
        let shown = format!("{:?}", client.0);
        assert!(
            shown.contains("redirect_policy: \"Policy(None)\""),
            "{shown}"
        );
    }

    #[test]
    fn the_key_never_shows_in_a_debug_print_of_the_request() {
        let key = "test-admin-key-not-a-secret";
        let client = BillClient::new().unwrap();
        let url = Url::parse("https://api.anthropic.com/v1/organizations/cost_report").unwrap();
        for name in ["x-api-key", "authorization"] {
            let req = client.prepare(&url, &[(name, key.to_owned())]);
            let shown = format!("{req:?}");
            assert!(shown.contains(name) && !shown.contains(key), "{shown}");
        }
    }

    #[test]
    fn an_answer_stops_at_the_cap_whatever_its_chunks() {
        let mut body = Vec::new();
        let chunk = vec![b'x'; 1024 * 1024];
        for _ in 0..8 {
            push_capped(&mut body, &chunk).unwrap();
        }
        assert_eq!(body.len() as u64, MAX_BODY);
        assert_eq!(push_capped(&mut body, b"x"), Err(BillError::AnswerTooLarge));
        assert_eq!(body.len() as u64, MAX_BODY);
    }
}
