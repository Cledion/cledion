//! The listener on 127.0.0.1 and one HTTP/1.1 exchange per connection, until the idle timeout.

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Limited};
use hyper::body::{Body, Bytes};
use hyper::http::request::Parts;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use super::guard::{self, Gate, Reply};
use super::{pages, App};
use crate::failure::{refused, Outcome};

/// A slow client cannot hold a connection open by sending its head a byte at a time.
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// A card's fields with room to spare (`card confirm` reads a file of 1 MiB at most).
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// A random port on 127.0.0.1, the only address the page ever listens on.
pub async fn listen() -> Outcome<TcpListener> {
    TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .map_err(|_| refused("port_unavailable", "no port on 127.0.0.1 could be opened"))
}

/// Answers connections until the idle timeout, then waits up to the app's drain for open
/// connections and cuts those left, so the folder's lock is free on return.
pub async fn serve(listener: TcpListener, app: Arc<App>) {
    let mut connections = JoinSet::new();
    while let Some(left) = app.idle_left() {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    connections.spawn(connection(stream, Arc::clone(&app)));
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            () = tokio::time::sleep(left) => {}
        }
    }
    drop(listener);
    let drained = async { while connections.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(app.drain, drained).await;
    connections.shutdown().await;
}

async fn connection(stream: TcpStream, app: Arc<App>) {
    let service = service_fn(move |request| {
        let app = Arc::clone(&app);
        async move { Ok::<_, Infallible>(answer(&app, request).await) }
    });
    let mut http = http1::Builder::new();
    http.keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(HEAD_TIMEOUT)
        .max_buf_size(MAX_HEAD_BYTES);
    // A connection that ends badly is the client's to retry; nothing of it is logged.
    let _ = http.serve_connection(TokioIo::new(stream), service).await;
}

/// One request: the guard, the body when a POST is admitted, the page, the log line and the
/// headers every reply carries.
pub async fn answer<B>(app: &App, request: Request<B>) -> Reply
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (parts, body) = request.into_parts();
    let reply = match guard::admit(app, &parts) {
        Gate::Answer(reply) => reply,
        Gate::Open(visit) if parts.method == Method::POST => {
            match read(body, app.body_timeout).await {
                Read::Whole(body) => pages::respond(&visit, &parts, &body),
                Read::TooLarge => guard::refusal(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "body_too_large",
                    "the form is larger than the page takes",
                ),
                Read::TooSlow => guard::refusal(
                    StatusCode::REQUEST_TIMEOUT,
                    "body_timeout",
                    "the form did not arrive in time: send it again",
                ),
            }
        }
        Gate::Open(visit) => pages::respond(&visit, &parts, &[]),
    };
    eprintln!("{}", log_line(app, &parts, reply.status()));
    guard::finish(reply)
}

enum Read {
    Whole(Bytes),
    TooLarge,
    TooSlow,
}

async fn read<B>(body: B, within: Duration) -> Read
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    match tokio::time::timeout(within, Limited::new(body, MAX_BODY_BYTES).collect()).await {
        Ok(Ok(collected)) => Read::Whole(collected.to_bytes()),
        Ok(Err(_)) => Read::TooLarge,
        Err(_) => Read::TooSlow,
    }
}

/// The request's line in the log: its method, the page's own path when it is one of the page's
/// (never the desk's prefix, never the query), and the reply's status.
pub fn log_line(app: &App, parts: &Parts, status: StatusCode) -> String {
    let method = match parts.method {
        Method::GET => "GET",
        Method::POST => "POST",
        _ => "other",
    };
    let page = guard::page_of(app, parts.uri.path()).map(|(_, page)| page);
    let path = page
        .as_deref()
        .filter(|p| pages::ROUTES.contains(p))
        .unwrap_or("(other)");
    format!("review: {method} {path} {}", status.as_u16())
}
