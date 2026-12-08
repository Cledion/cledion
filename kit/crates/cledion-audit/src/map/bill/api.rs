//! The providers' cost APIs: OpenAI's organization costs (`GET /v1/organization/costs`) and
//! Anthropic's admin cost report (`GET /v1/organizations/cost_report`), on the hosts the model
//! providers' allowlist already holds. The admin key comes from an environment variable the caller
//! names, is sent in one header and is never stored, logged or put in an error. Requests group by
//! line item or description only, never by user or key.

use std::future::Future;

use reqwest::Url;
use serde::Deserialize;

use super::{window, BillError, BillLines, BillSource};

/// A page larger than this is refused.
pub const MAX_BODY: u64 = 8 * 1024 * 1024;
pub(crate) const MAX_PAGES: usize = 100;
/// Daily buckets a page asks for: a month's window in one page.
const LIMIT: &str = "31";
/// The variables holding the kit's own secrets: never read as a provider's key, which goes out in
/// a header.
const KIT_SECRETS: [&str; 1] = ["CLEDION_AUDIT_KEY"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    OpenAi,
    Anthropic,
}

impl Provider {
    pub(crate) fn source(self) -> BillSource {
        match self {
            Provider::OpenAi => BillSource::OpenaiCosts,
            Provider::Anthropic => BillSource::AnthropicCostReport,
        }
    }
}

/// The admin key, held only while the bill is fetched.
pub(crate) struct ApiKey(String);

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiKey(..)")
    }
}

impl ApiKey {
    /// Reads the key from the variable `name`; an error names the variable, never a value.
    pub(crate) fn from_env(name: &str) -> Result<ApiKey, BillError> {
        let plain = !name.is_empty()
            && name.len() <= 100
            && name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if !plain {
            return Err(BillError::KeyNameInvalid);
        }
        if KIT_SECRETS.contains(&name) {
            return Err(BillError::KeyNameReserved);
        }
        match std::env::var(name) {
            Ok(v) if !v.trim().is_empty() => Ok(ApiKey(v.trim().to_owned())),
            _ => Err(BillError::KeyMissing(name.to_owned())),
        }
    }
}

/// One page's request, the key's header apart.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ApiRequest {
    pub(crate) url: Url,
    key_header: &'static str,
    key_prefix: &'static str,
    headers: Vec<(&'static str, &'static str)>,
}

impl ApiRequest {
    /// The headers to send, the key among them.
    pub(crate) fn headers(&self, key: &ApiKey) -> Vec<(&'static str, String)> {
        let mut out: Vec<(&'static str, String)> = self
            .headers
            .iter()
            .map(|(k, v)| (*k, (*v).to_owned()))
            .collect();
        out.push((self.key_header, format!("{}{}", self.key_prefix, key.0)));
        out
    }
}

/// The window's bounds, which must be UTC midnights: the cost APIs count by UTC day, so any other
/// bound would label totals with a window they do not cover.
fn day_window(
    window_start: &str,
    window_end: &str,
) -> Result<(time::OffsetDateTime, time::OffsetDateTime), BillError> {
    let (start, end) = window(window_start, window_end)?;
    let midnight =
        |t: time::OffsetDateTime| t.offset().is_utc() && t.time() == time::Time::MIDNIGHT;
    if !(midnight(start) && midnight(end)) {
        return Err(BillError::Invalid(
            "the window's bounds must be UTC midnights, as the cost APIs count by UTC day"
                .to_owned(),
        ));
    }
    Ok((start, end))
}

/// The request for one page of the window's costs; `page` is the previous page's cursor.
pub(crate) fn request(
    provider: Provider,
    window_start: &str,
    window_end: &str,
    page: Option<&str>,
) -> Result<ApiRequest, BillError> {
    let (start, end) = day_window(window_start, window_end)?;
    let bad_base = |_| BillError::Invalid("the provider's host is not a URL".to_owned());
    let (mut url, key_header, key_prefix, headers) = match provider {
        Provider::OpenAi => (
            Url::parse(&format!(
                "{}/v1/organization/costs",
                cledion_llm::OPENAI_BASE
            ))
            .map_err(bad_base)?,
            "authorization",
            "Bearer ",
            vec![],
        ),
        Provider::Anthropic => (
            Url::parse(&format!(
                "{}/v1/organizations/cost_report",
                cledion_llm::ANTHROPIC_BASE
            ))
            .map_err(bad_base)?,
            "x-api-key",
            "",
            vec![("anthropic-version", cledion_llm::ANTHROPIC_API_VERSION)],
        ),
    };
    {
        let mut q = url.query_pairs_mut();
        match provider {
            Provider::OpenAi => {
                q.append_pair("start_time", &start.unix_timestamp().to_string())
                    .append_pair("end_time", &end.unix_timestamp().to_string())
                    .append_pair("bucket_width", "1d")
                    .append_pair("group_by", "line_item");
            }
            Provider::Anthropic => {
                q.append_pair("starting_at", window_start)
                    .append_pair("ending_at", window_end)
                    .append_pair("bucket_width", "1d")
                    .append_pair("group_by[]", "description");
            }
        }
        q.append_pair("limit", LIMIT);
        if let Some(p) = page {
            q.append_pair("page", p);
        }
    }
    Ok(ApiRequest {
        url,
        key_header,
        key_prefix,
        headers,
    })
}

#[derive(Deserialize)]
struct OpenAiPage {
    data: Vec<OpenAiBucket>,
    has_more: bool,
    #[serde(default)]
    next_page: Option<String>,
}

#[derive(Deserialize)]
struct OpenAiBucket {
    results: Vec<OpenAiResult>,
}

#[derive(Deserialize)]
struct OpenAiResult {
    amount: OpenAiAmount,
    #[serde(default)]
    line_item: Option<String>,
    #[serde(default)]
    model: Option<String>,
}

#[derive(Deserialize)]
struct OpenAiAmount {
    value: f64,
    currency: String,
}

#[derive(Deserialize)]
struct AnthropicPage {
    data: Vec<AnthropicBucket>,
    has_more: bool,
    #[serde(default)]
    next_page: Option<String>,
}

#[derive(Deserialize)]
struct AnthropicBucket {
    results: Vec<AnthropicResult>,
}

#[derive(Deserialize)]
struct AnthropicResult {
    /// Cents, as a decimal string.
    amount: String,
    currency: String,
    #[serde(default)]
    model: Option<String>,
}

fn invalid(e: &serde_json::Error) -> BillError {
    BillError::AnswerInvalid(crate::verdict::serde_reason(e))
}

/// The model an OpenAI line item names: `gpt-5.6-luna, input` is `gpt-5.6-luna`. A line item
/// with no part after a comma (a tool's fee) names no model.
fn openai_model(r: &OpenAiResult) -> Option<&str> {
    r.model
        .as_deref()
        .or_else(|| r.line_item.as_deref()?.split_once(',').map(|(m, _)| m))
}

fn next(has_more: bool, next_page: Option<String>) -> Result<Option<String>, BillError> {
    match (has_more, next_page) {
        (false, _) => Ok(None),
        (true, Some(p)) if !p.is_empty() && p.len() <= 1_000 => Ok(Some(p)),
        (true, _) => Err(BillError::AnswerInvalid(
            "more pages without a usable cursor".to_owned(),
        )),
    }
}

/// Adds one page of costs to `lines`; returns the next page's cursor, if any.
pub(crate) fn read_page(
    provider: Provider,
    body: &[u8],
    lines: &mut BillLines,
) -> Result<Option<String>, BillError> {
    match provider {
        Provider::OpenAi => {
            let page: OpenAiPage = serde_json::from_slice(body).map_err(|e| invalid(&e))?;
            for r in page.data.iter().flat_map(|b| &b.results) {
                if !r.amount.currency.eq_ignore_ascii_case("usd") {
                    return Err(BillError::NotUsd(
                        r.amount.currency.chars().take(8).collect(),
                    ));
                }
                lines.add(openai_model(r), r.amount.value)?;
            }
            next(page.has_more, page.next_page)
        }
        Provider::Anthropic => {
            let page: AnthropicPage = serde_json::from_slice(body).map_err(|e| invalid(&e))?;
            for r in page.data.iter().flat_map(|b| &b.results) {
                if !r.currency.eq_ignore_ascii_case("usd") {
                    return Err(BillError::NotUsd(r.currency.chars().take(8).collect()));
                }
                let cents: f64 = r.amount.trim().parse().map_err(|_| {
                    BillError::AnswerInvalid("an amount is not a decimal".to_owned())
                })?;
                lines.add(r.model.as_deref(), cents / 100.0)?;
            }
            next(page.has_more, page.next_page)
        }
    }
}

/// A provider's answer: its status and body.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
}

/// The one way the bill check reaches the network: [`super::BillClient`], which reads at most
/// [`MAX_BODY`] of an answer, or a test's recorded answers.
pub trait Fetch {
    fn get(
        &self,
        url: &Url,
        headers: &[(&'static str, String)],
    ) -> impl Future<Output = Result<Answer, BillError>> + Send;
}

/// The bill over the window from the provider's cost API, page by page, with the admin key read
/// from the variable `key_env`.
pub async fn fetch_bill<F: Fetch>(
    fetch: &F,
    provider: Provider,
    key_env: &str,
    window_start: &str,
    window_end: &str,
) -> Result<BillLines, BillError> {
    day_window(window_start, window_end)?;
    let mut lines = BillLines::new(provider.source(), window_start, window_end)?;
    let key = ApiKey::from_env(key_env)?;
    let mut asked = std::collections::BTreeSet::new();
    let mut page: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let req = request(provider, window_start, window_end, page.as_deref())?;
        let answer = fetch.get(&req.url, &req.headers(&key)).await?;
        if answer.body.len() as u64 > MAX_BODY {
            return Err(BillError::AnswerTooLarge);
        }
        match answer.status {
            200..=299 => {}
            401 | 403 => return Err(BillError::KeyRefused(answer.status)),
            s => return Err(BillError::Refused(s)),
        }
        page = read_page(provider, &answer.body, &mut lines)?;
        match &page {
            None => return Ok(lines),
            // Asked again, a page could be counted twice.
            Some(p) if !asked.insert(p.clone()) => return Err(BillError::CursorLoop),
            Some(_) => {}
        }
    }
    Err(BillError::TooManyPages)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::future::ready;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;

    const START: &str = "2026-11-01T00:00:00Z";
    const END: &str = "2026-12-01T00:00:00Z";
    const KEY: &str = "test-admin-key-not-a-secret";

    /// A request as sent: its URL and headers.
    type Sent = (Url, Vec<(&'static str, String)>);

    /// Answers recorded in the providers' documented shapes, by the page cursor asked for; every
    /// request it sees is kept, and no call leaves the process.
    struct Recorded {
        pages: BTreeMap<Option<String>, Answer>,
        seen: std::sync::Mutex<Vec<Sent>>,
    }

    impl Recorded {
        fn new(files: &[(Option<&str>, u16, &str)]) -> Self {
            let pages = files
                .iter()
                .map(|(cursor, status, file)| {
                    let path = format!("{}/fixtures/map/bill/{file}", env!("CARGO_MANIFEST_DIR"));
                    let body = std::fs::read(path).unwrap();
                    (
                        cursor.map(str::to_owned),
                        Answer {
                            status: *status,
                            body,
                        },
                    )
                })
                .collect();
            Recorded {
                pages,
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl Fetch for Recorded {
        fn get(
            &self,
            url: &Url,
            headers: &[(&'static str, String)],
        ) -> impl Future<Output = Result<Answer, BillError>> + Send {
            self.seen
                .lock()
                .unwrap()
                .push((url.clone(), headers.to_vec()));
            let cursor = url
                .query_pairs()
                .find(|(k, _)| k == "page")
                .map(|(_, v)| v.into_owned());
            ready(
                self.pages
                    .get(&cursor)
                    .cloned()
                    .ok_or(BillError::FetchFailed),
            )
        }
    }

    /// Runs a future that never waits, as the recorded answers' are.
    fn now<T>(f: impl Future<Output = T>) -> T {
        let mut f = pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("a recorded answer never waits"),
        }
    }

    fn with_key(name: &str) {
        // A name of its own in each test: tests run side by side and share the environment.
        std::env::set_var(name, KEY);
    }

    #[test]
    fn the_requests_go_to_the_allowlisted_hosts_and_group_by_no_person() {
        let o = request(Provider::OpenAi, START, END, None).unwrap();
        assert_eq!(
            o.url.origin().ascii_serialization(),
            cledion_llm::OPENAI_BASE
        );
        assert_eq!(
            o.url.as_str(),
            "https://api.openai.com/v1/organization/costs?start_time=1793491200&end_time=1796083200\
             &bucket_width=1d&group_by=line_item&limit=31"
        );
        let a = request(Provider::Anthropic, START, END, Some("page_2")).unwrap();
        assert_eq!(
            a.url.origin().ascii_serialization(),
            cledion_llm::ANTHROPIC_BASE
        );
        assert_eq!(
            a.url.as_str(),
            "https://api.anthropic.com/v1/organizations/cost_report?starting_at=2026-11-01T00%3A00\
             %3A00Z&ending_at=2026-12-01T00%3A00%3A00Z&bucket_width=1d&group_by%5B%5D=description\
             &limit=31&page=page_2"
        );
        for r in [&o, &a] {
            let q = r.url.query().unwrap_or_default();
            assert!(!q.contains("user") && !q.contains("api_key"), "{q}");
        }
    }

    #[test]
    fn openai_costs_are_read_page_by_page_by_model() {
        with_key("CLEDION_TEST_OPENAI_ADMIN_KEY");
        let fetch = Recorded::new(&[
            (None, 200, "openai-costs-1.json"),
            (Some("page_AAAB"), 200, "openai-costs-2.json"),
        ]);
        let lines = now(fetch_bill(
            &fetch,
            Provider::OpenAi,
            "CLEDION_TEST_OPENAI_ADMIN_KEY",
            START,
            END,
        ))
        .unwrap();
        assert_eq!(lines.source, BillSource::OpenaiCosts);
        assert_eq!(lines.by_model["gpt-5.6-luna"], 412.5);
        assert_eq!(lines.by_model["gpt-5.6-terra"], 980.25);
        assert_eq!(lines.unattributed_usd, 4.0);
        let seen = fetch.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        for (_, headers) in seen.iter() {
            assert!(headers.contains(&("authorization", format!("Bearer {KEY}"))));
        }
    }

    #[test]
    fn the_anthropic_report_is_read_in_cents_with_its_version() {
        with_key("CLEDION_TEST_ANTHROPIC_ADMIN_KEY");
        let fetch = Recorded::new(&[
            (None, 200, "anthropic-cost-report-1.json"),
            (
                Some("page_MjAyNi0xMS0xNg=="),
                200,
                "anthropic-cost-report-2.json",
            ),
        ]);
        let lines = now(fetch_bill(
            &fetch,
            Provider::Anthropic,
            "CLEDION_TEST_ANTHROPIC_ADMIN_KEY",
            START,
            END,
        ))
        .unwrap();
        assert_eq!(lines.source, BillSource::AnthropicCostReport);
        assert_eq!(lines.by_model["claude-sonnet-5-5"], 1_210.0);
        assert_eq!(lines.by_model["claude-opus-5-5"], 64.5);
        assert_eq!(lines.unattributed_usd, 3.25);
        for (_, headers) in fetch.seen.lock().unwrap().iter() {
            assert!(headers.contains(&("x-api-key", KEY.to_owned())));
            assert!(headers.contains(&(
                "anthropic-version",
                cledion_llm::ANTHROPIC_API_VERSION.to_owned()
            )));
        }
    }

    #[test]
    fn a_missing_or_refused_key_is_named_by_its_variable_and_never_shown() {
        let fetch = Recorded::new(&[(None, 200, "openai-costs-1.json")]);
        let e = now(fetch_bill(
            &fetch,
            Provider::OpenAi,
            "CLEDION_TEST_UNSET_KEY",
            START,
            END,
        ))
        .unwrap_err();
        assert_eq!(e.code(), "bill_key_missing");
        assert!(e.to_string().contains("CLEDION_TEST_UNSET_KEY"));
        assert!(fetch.seen.lock().unwrap().is_empty());
        let e = now(fetch_bill(
            &fetch,
            Provider::OpenAi,
            "lower-case",
            START,
            END,
        ))
        .unwrap_err();
        assert_eq!(e.code(), "bill_key_name_invalid");

        with_key("CLEDION_TEST_REFUSED_KEY");
        let fetch = Recorded::new(&[(None, 401, "anthropic-unauthorized.json")]);
        let e = now(fetch_bill(
            &fetch,
            Provider::Anthropic,
            "CLEDION_TEST_REFUSED_KEY",
            START,
            END,
        ))
        .unwrap_err();
        assert_eq!(e, BillError::KeyRefused(401));
        assert!(!e.to_string().contains(KEY) && !format!("{e:?}").contains(KEY));
        let key = ApiKey::from_env("CLEDION_TEST_REFUSED_KEY").unwrap();
        assert_eq!(format!("{key:?}"), "ApiKey(..)");
    }

    #[test]
    fn a_page_in_another_currency_or_of_another_shape_is_refused() {
        let mut lines = BillLines::new(BillSource::OpenaiCosts, START, END).unwrap();
        let eur = br#"{"object":"page","data":[{"results":[{"amount":{"value":1.0,"currency":"eur"}}]}],"has_more":false}"#;
        assert_eq!(
            read_page(Provider::OpenAi, eur, &mut lines)
                .unwrap_err()
                .code(),
            "bill_currency_not_usd"
        );
        let e = read_page(Provider::Anthropic, b"{\"data\":3}", &mut lines).unwrap_err();
        assert_eq!(e.code(), "bill_answer_invalid");
        let endless = br#"{"data":[],"has_more":true,"next_page":null}"#;
        assert!(read_page(Provider::Anthropic, endless, &mut lines).is_err());
    }

    #[test]
    fn the_kits_own_secret_is_never_read_as_a_providers_key() {
        let e = ApiKey::from_env("CLEDION_AUDIT_KEY").unwrap_err();
        assert_eq!(e.code(), "bill_key_name_reserved");
    }

    /// Answers every request with one body of `len` bytes.
    struct OfLength(usize);

    impl Fetch for OfLength {
        fn get(
            &self,
            _: &Url,
            _: &[(&'static str, String)],
        ) -> impl Future<Output = Result<Answer, BillError>> + Send {
            ready(Ok(Answer {
                status: 200,
                body: vec![b' '; self.0],
            }))
        }
    }

    #[test]
    fn an_answer_over_the_cap_is_refused_whatever_fetched_it() {
        with_key("CLEDION_TEST_SIZED_KEY");
        let e = now(fetch_bill(
            &OfLength(MAX_BODY as usize + 1),
            Provider::OpenAi,
            "CLEDION_TEST_SIZED_KEY",
            START,
            END,
        ))
        .unwrap_err();
        assert_eq!(e, BillError::AnswerTooLarge);
    }

    #[test]
    fn a_window_off_utc_midnight_is_refused_before_any_request() {
        with_key("CLEDION_TEST_MIDNIGHT_KEY");
        for (start, end) in [
            ("2026-11-01T12:00:00Z", END),
            (START, "2026-12-01T00:00:01Z"),
            ("2026-11-01T00:00:00+01:00", END),
        ] {
            let fetch = Recorded::new(&[
                (None, 200, "openai-costs-1.json"),
                (Some("page_AAAB"), 200, "openai-costs-2.json"),
            ]);
            let e = now(fetch_bill(
                &fetch,
                Provider::OpenAi,
                "CLEDION_TEST_MIDNIGHT_KEY",
                start,
                end,
            ))
            .unwrap_err();
            assert_eq!(e.code(), "bill_input_invalid", "{start} {end}");
            assert!(fetch.seen.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn a_named_fee_with_a_null_model_is_unattributed() {
        let mut lines = BillLines::new(BillSource::OpenaiCosts, START, END).unwrap();
        let page = br#"{"data":[{"results":[
            {"amount":{"value":2.0,"currency":"usd"},"line_item":"web search tool calls","model":null},
            {"amount":{"value":3.0,"currency":"usd"},"line_item":"gpt-5.6-luna, input","model":null}
        ]}],"has_more":false}"#;
        read_page(Provider::OpenAi, page, &mut lines).unwrap();
        assert_eq!(lines.unattributed_usd, 2.0);
        assert_eq!(lines.by_model.len(), 1);
        assert_eq!(lines.by_model["gpt-5.6-luna"], 3.0);
    }

    /// Answers each request with the next of its bodies, whatever was asked, and keeps the cursor
    /// of every request it sees.
    struct Scripted {
        bodies: std::sync::Mutex<std::collections::VecDeque<String>>,
        asked: std::sync::Mutex<Vec<Option<String>>>,
    }

    impl Scripted {
        fn new(bodies: impl IntoIterator<Item = String>) -> Self {
            Scripted {
                bodies: std::sync::Mutex::new(bodies.into_iter().collect()),
                asked: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl Fetch for Scripted {
        fn get(
            &self,
            url: &Url,
            _: &[(&'static str, String)],
        ) -> impl Future<Output = Result<Answer, BillError>> + Send {
            let cursor = url
                .query_pairs()
                .find(|(k, _)| k == "page")
                .map(|(_, v)| v.into_owned());
            self.asked.lock().unwrap().push(cursor);
            let body = self.bodies.lock().unwrap().pop_front();
            ready(body.ok_or(BillError::FetchFailed).map(|b| Answer {
                status: 200,
                body: b.into_bytes(),
            }))
        }
    }

    #[test]
    fn pages_that_never_end_stop_at_the_bound() {
        with_key("CLEDION_TEST_LOOP_KEY");
        let endless = Scripted::new(
            (0..=MAX_PAGES).map(|i| format!(r#"{{"data":[],"has_more":true,"next_page":"p{i}"}}"#)),
        );
        let e = now(fetch_bill(
            &endless,
            Provider::OpenAi,
            "CLEDION_TEST_LOOP_KEY",
            START,
            END,
        ))
        .unwrap_err();
        assert_eq!(e, BillError::TooManyPages);
        assert_eq!(endless.asked.lock().unwrap().len(), MAX_PAGES);
    }

    #[test]
    fn a_cursor_the_provider_repeats_is_refused_never_summed() {
        with_key("CLEDION_TEST_REPEAT_KEY");
        let page = |usd: f64, next: &str| {
            format!(
                r#"{{"data":[{{"results":[{{"amount":{{"value":{usd},"currency":"usd"}},"line_item":"gpt-5.6-luna, input"}}]}}],{next}}}"#
            )
        };
        let fetch = Scripted::new([
            page(10.0, r#""has_more":true,"next_page":"c1""#),
            page(5.0, r#""has_more":true,"next_page":"c1""#),
            page(5.0, r#""has_more":false"#),
        ]);
        let e = now(fetch_bill(
            &fetch,
            Provider::OpenAi,
            "CLEDION_TEST_REPEAT_KEY",
            START,
            END,
        ))
        .unwrap_err();
        assert_eq!(e.code(), "bill_cursor_loop");
        assert_eq!(*fetch.asked.lock().unwrap(), [None, Some("c1".to_owned())]);
    }
}
