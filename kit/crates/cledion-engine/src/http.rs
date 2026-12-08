//! The HTTP client a caller builds for the engine's sources and for `cledion_llm`'s providers.

use std::time::Duration;

use reqwest::redirect::{Action, Attempt, Policy};

use crate::{EngineError, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A page of 1,000 traces or a drafted card is the slowest answer expected; a stalled source or
/// provider fails after this instead of holding a command that never waits for input.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_REDIRECTS: usize = 5;

/// A client with connect and request timeouts that follows a redirect only to the same scheme,
/// host and port. The keys travel in headers reqwest keeps on a redirect to another host
/// (`x-api-key`, `X-API-Key`, `DD-API-KEY`), so such a redirect is not followed: its 3xx comes
/// back as the answer.
pub fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .redirect(Policy::custom(same_origin_only))
        .build()
        .map_err(|_| EngineError::refused("HTTP_CLIENT", "the HTTP client cannot be built"))
}

fn same_origin_only(attempt: Attempt<'_>) -> Action {
    let same = attempt.previous().last().is_some_and(|from| {
        let to = attempt.url();
        from.scheme() == to.scheme()
            && from.host_str() == to.host_str()
            && from.port_or_known_default() == to.port_or_known_default()
    });
    if same && attempt.previous().len() <= MAX_REDIRECTS {
        attempt.follow()
    } else {
        attempt.stop()
    }
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[tokio::test]
    async fn a_redirect_to_another_host_is_not_followed_and_the_key_stays() {
        let elsewhere = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&elsewhere)
            .await;
        let source = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/start"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/landing", elsewhere.uri())),
            )
            .mount(&source)
            .await;

        let answer = http_client()
            .unwrap()
            .get(format!("{}/start", source.uri()))
            .header("x-api-key", "KEY-VALUE")
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status().as_u16(), 302);
        elsewhere.verify().await;
    }

    #[tokio::test]
    async fn a_redirect_on_the_same_host_is_followed_with_its_headers() {
        let source = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/old"))
            .respond_with(
                ResponseTemplate::new(307)
                    .insert_header("location", format!("{}/new", source.uri())),
            )
            .mount(&source)
            .await;
        Mock::given(method("POST"))
            .and(path("/new"))
            .and(header("x-api-key", "KEY-VALUE"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&source)
            .await;

        let answer = http_client()
            .unwrap()
            .post(format!("{}/old", source.uri()))
            .header("x-api-key", "KEY-VALUE")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status().as_u16(), 200);
    }

    #[tokio::test]
    async fn a_redirect_loop_stops() {
        let source = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/loop"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/loop", source.uri())),
            )
            .mount(&source)
            .await;
        let answer = http_client()
            .unwrap()
            .get(format!("{}/loop", source.uri()))
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status().as_u16(), 302);
    }
}
