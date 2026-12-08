//! What every request passes before a page sees it, and the headers every reply carries.
//!
//! In order: a loopback Host (against DNS rebinding), the page still running, a path under one
//! person's desk, that desk's one-time URL token or the session cookie it set, GET or POST only,
//! and for a POST a form sent from this page's own origin. A POST's CSRF token is checked once
//! its body is read ([`csrf`]).

use cledion_audit::page::esc;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::http::request::Parts;
use hyper::{Method, Response, StatusCode};

use super::{App, Desk};

pub type Reply = Response<Full<Bytes>>;

const COOKIE: &str = "cledion_review";

/// No inline script or style, nothing from elsewhere, never framed.
pub const POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
    img-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; \
    frame-ancestors 'none'";

/// Whether a request goes on to its page, or is answered here.
pub enum Gate<'a> {
    Open(Visit<'a>),
    Answer(Reply),
}

/// A request admitted through one person's desk: the page's own path, after the desk's prefix.
pub struct Visit<'a> {
    pub app: &'a App,
    pub desk: &'a Desk,
    pub path: String,
}

/// Equal bytes, compared in a time that does not depend on where they first differ.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y));
    std::hint::black_box(diff) == 0
}

pub fn reply(status: StatusCode, content_type: &'static str, body: impl Into<Bytes>) -> Reply {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    r
}

/// A refusal before any page: its code and a fixed sentence, nothing the request held.
pub fn refusal(status: StatusCode, code: &str, message: &str) -> Reply {
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Refused</title>\
         </head><body><h1>Refused: {}</h1><p>{}</p></body></html>\n",
        esc(code),
        esc(message)
    );
    reply(status, "text/html; charset=utf-8", body)
}

pub fn redirect(location: &str) -> Reply {
    let mut r = reply(StatusCode::SEE_OTHER, "text/plain; charset=utf-8", "");
    if let Ok(v) = HeaderValue::from_str(location) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

/// The loopback names this page answers to, with its port.
fn own_hosts(port: u16) -> [String; 2] {
    [format!("127.0.0.1:{port}"), format!("localhost:{port}")]
}

/// One Host header, naming this page on a loopback name; a request target with an authority
/// must name the same.
fn host_ok(parts: &Parts, port: u16) -> bool {
    let hosts: Vec<&HeaderValue> = parts.headers.get_all(header::HOST).iter().collect();
    let [host] = hosts.as_slice() else {
        return false;
    };
    let Ok(host) = host.to_str() else {
        return false;
    };
    let own = own_hosts(port);
    let is_own = |h: &str| own.iter().any(|o| o.eq_ignore_ascii_case(h));
    is_own(host) && parts.uri.authority().is_none_or(|a| is_own(a.as_str()))
}

/// A POST sent from this page: its Origin, when given, is this page's own, and the browser does
/// not call it cross-site.
fn same_origin(headers: &HeaderMap, port: u16) -> bool {
    let own = own_hosts(port).map(|h| format!("http://{h}"));
    let origins_ok = headers.get_all(header::ORIGIN).iter().all(|o| {
        o.to_str()
            .is_ok_and(|o| own.iter().any(|own| own.eq_ignore_ascii_case(o)))
    });
    let site_ok = headers
        .get_all("sec-fetch-site")
        .iter()
        .all(|s| s.as_bytes() == b"same-origin");
    origins_ok && site_ok
}

/// The desk whose prefix a path starts with, and the page's own path after it.
pub fn page_of<'a>(app: &'a App, path: &str) -> Option<(&'a Desk, String)> {
    let (prefix, page) = path.strip_prefix('/')?.split_once('/')?;
    let desk = app
        .desks
        .iter()
        .find(|d| same(d.prefix.as_bytes(), prefix.as_bytes()))?;
    Some((desk, format!("/{page}")))
}

/// Whether the desk's session cookie is among the request's cookies.
fn has_session(headers: &HeaderMap, session: &str) -> Option<bool> {
    let mut named = false;
    for value in headers.get_all(header::COOKIE) {
        let Ok(value) = value.to_str() else { continue };
        for pair in value.split(';') {
            if let Some((name, v)) = pair.trim().split_once('=') {
                if name == COOKIE {
                    named = true;
                    if same(v.as_bytes(), session.as_bytes()) {
                        return Some(true);
                    }
                }
            }
        }
    }
    named.then_some(false)
}

fn token_in(query: Option<&str>) -> Option<String> {
    url::form_urlencoded::parse(query?.as_bytes())
        .find(|(k, _)| k == "token")
        .map(|(_, v)| v.into_owned())
}

/// The URL's token for the session cookie, once: the cookie is set for the desk's path only,
/// and the token leaves the address by a redirect.
fn exchange(app: &App, desk: &Desk, token: &str) -> Reply {
    let mut slot = super::held(&desk.url_token);
    let fits = slot
        .as_ref()
        .is_some_and(|t| same(t.as_bytes(), token.as_bytes()));
    if !fits {
        return refusal(
            StatusCode::UNAUTHORIZED,
            "token_refused",
            "this address's token is not this run's, or was used already: start cledion-audit \
             review again",
        );
    }
    *slot = None;
    drop(slot);
    app.touch();
    let mut r = redirect(&desk.at("/"));
    let cookie = format!(
        "{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/{}",
        desk.session.as_str(),
        desk.prefix
    );
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

pub fn admit<'a>(app: &'a App, parts: &Parts) -> Gate<'a> {
    let refuse = |status, code, message| Gate::Answer(refusal(status, code, message));
    if !host_ok(parts, app.port) {
        return refuse(
            StatusCode::FORBIDDEN,
            "host_refused",
            "the page answers only to 127.0.0.1 or localhost with its own port",
        );
    }
    if app.idle_left().is_none() {
        return refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "review_stopped",
            "the page stopped after its idle timeout: start cledion-audit review again",
        );
    }
    let Some((desk, path)) = page_of(app, parts.uri.path()) else {
        return refuse(
            StatusCode::UNAUTHORIZED,
            "token_missing",
            "open the address cledion-audit review printed, with its token",
        );
    };
    let session = has_session(&parts.headers, &desk.session);
    if parts.method == Method::GET && path == "/" {
        if let Some(token) = token_in(parts.uri.query()) {
            if session == Some(true) {
                app.touch();
                return Gate::Answer(redirect(&desk.at("/")));
            }
            return Gate::Answer(exchange(app, desk, &token));
        }
    }
    match session {
        Some(true) => {}
        Some(false) => {
            return refuse(
                StatusCode::UNAUTHORIZED,
                "token_refused",
                "the session is not this run's: open the address cledion-audit review printed",
            )
        }
        None => {
            return refuse(
                StatusCode::UNAUTHORIZED,
                "token_missing",
                "open the address cledion-audit review printed, with its token",
            )
        }
    }
    app.touch();
    let open = Gate::Open(Visit { app, desk, path });
    match parts.method {
        Method::GET => open,
        Method::POST if !same_origin(&parts.headers, app.port) => refuse(
            StatusCode::FORBIDDEN,
            "cross_origin_refused",
            "a change is taken only from this page itself",
        ),
        Method::POST if !is_form(&parts.headers) => refuse(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "not_a_form",
            "a change is a form the page sent",
        ),
        Method::POST => open,
        _ => refuse(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_refused",
            "the page takes GET and POST only",
        ),
    }
}

/// One Content-Type, the one an HTML form sends.
fn is_form(headers: &HeaderMap) -> bool {
    let types: Vec<&HeaderValue> = headers.get_all(header::CONTENT_TYPE).iter().collect();
    let [given] = types.as_slice() else {
        return false;
    };
    given
        .to_str()
        .ok()
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| {
            v.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

/// The form's CSRF token, checked against the desk's in constant time: the refusal when it is
/// missing or another.
pub fn csrf(desk: &Desk, given: Option<&str>) -> Option<Reply> {
    if given.is_some_and(|g| same(g.as_bytes(), desk.csrf.as_bytes())) {
        return None;
    }
    Some(refusal(
        StatusCode::FORBIDDEN,
        "csrf_refused",
        "the form's CSRF token is missing or not this run's: reload the page and send it again",
    ))
}

/// The headers every reply carries; no CORS header is ever set.
pub fn finish(mut r: Reply) -> Reply {
    let h = r.headers_mut();
    for (name, value) in [
        ("content-security-policy", POLICY),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        ("cache-control", "no-store"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    r
}
