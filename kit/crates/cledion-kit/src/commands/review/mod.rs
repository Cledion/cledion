//! `review`: the review page, served on 127.0.0.1 only, a face on the commands' own code.
//!
//! The page holds the audit folder's lock while it runs, as every command does. It stops on
//! Ctrl-C (the run's own handler, exit 130) or after [`IDLE_TIMEOUT`] without a request.
//!
//! Each person has a desk of their own: an address under a random path, a one-time token, a
//! session cookie scoped to that path and a CSRF token. A desk's session settles only its own
//! person's pass, so neither person can read or post the other's answers. The browser sends the
//! cookie only for paths under the desk's random prefix, but on any port of 127.0.0.1: cookies
//! are not kept to a port, so another local service that knows the prefix can receive it. The
//! prefix is a secret too, printed only in the terminal and checked with the cookie on every
//! request, and no reply sends a referrer.

mod guard;
mod pages;
mod server;
#[cfg(test)]
pub(super) mod tests;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use cledion_engine::Engine;
use serde_json::json;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::commands::Audit;
use crate::failure::{Failure, Outcome};
use crate::Done;

use pages::Person;

/// How long the page waits for a request with a session before it stops.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// How long a form's body may take to arrive once its head is read.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the idle stop waits for the connections still open; those left are then cut. The
/// head and body timeouts bound a request still arriving, not a reply its client stops reading.
/// It bounds connection I/O only: a page's own work already running is synchronous and is not
/// cut, so the app and the folder's lock are handed over when that work returns.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// One person's way into the page.
pub struct Desk {
    person: Person,
    /// The random first segment of every path this desk's pages live under.
    prefix: String,
    /// The URL's token until it is exchanged for the session cookie, then `None`: it works once.
    url_token: Mutex<Option<Zeroizing<String>>>,
    session: Zeroizing<String>,
    csrf: Zeroizing<String>,
}

impl Desk {
    fn new(person: Person) -> Desk {
        Desk {
            person,
            prefix: secret()[..32].to_string(),
            url_token: Mutex::new(Some(secret())),
            session: secret(),
            csrf: secret(),
        }
    }

    /// A path of this desk's pages.
    fn at(&self, path: &str) -> String {
        format!("/{}{path}", self.prefix)
    }
}

/// One run of the page: the folder it holds, the two desks, and when it was last asked.
pub struct App {
    audit: Audit,
    engine: Engine,
    port: u16,
    desks: [Desk; 2],
    idle: Duration,
    body_timeout: Duration,
    drain: Duration,
    last: Mutex<Instant>,
    /// One action at a time, so two tabs never interleave a card's save and its confirm.
    work: Mutex<()>,
}

/// A mutex's value; a poisoned one is still read, as nothing it guards is left half-made.
fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 32 random bytes as 64 hex characters.
fn secret() -> Zeroizing<String> {
    use rand::RngCore as _;
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(bytes.as_mut());
    Zeroizing::new(hex::encode(bytes.as_ref()))
}

impl App {
    fn new(audit: Audit, engine: Engine, port: u16, idle: Duration) -> App {
        App {
            audit,
            engine,
            port,
            desks: [Desk::new(Person::A), Desk::new(Person::B)],
            idle,
            body_timeout: BODY_TIMEOUT,
            drain: DRAIN_TIMEOUT,
            last: Mutex::new(Instant::now()),
            work: Mutex::new(()),
        }
    }

    /// A desk's address with its one-time token, while it has not been used.
    fn url(&self, desk: &Desk) -> Option<String> {
        held(&desk.url_token).as_ref().map(|token| {
            format!(
                "http://127.0.0.1:{}{}?token={}",
                self.port,
                desk.at("/"),
                token.as_str()
            )
        })
    }

    /// The time left before the page stops, or `None` once the idle timeout has passed.
    fn idle_left(&self) -> Option<Duration> {
        self.idle.checked_sub(held(&self.last).elapsed())
    }

    fn touch(&self) {
        *held(&self.last) = Instant::now();
    }
}

pub async fn run(audit: Audit, engine: Engine) -> Outcome<Done> {
    let listener = server::listen().await?;
    let port = listener
        .local_addr()
        .map_err(|_| Failure::Unexpected { kind: "listener" })?
        .port();
    run_for(listener, App::new(audit, engine, port, IDLE_TIMEOUT)).await
}

/// Serves `app` on `listener` until its idle stop; the folder's lock is free on return.
async fn run_for(listener: TcpListener, app: App) -> Outcome<Done> {
    let (port, minutes) = (app.port, app.idle.as_secs() / 60);
    let app = Arc::new(app);
    // Each person's address, on stderr while the page runs and in the result when it stops.
    let mut desks = Vec::new();
    for desk in &app.desks {
        if let Some(url) = app.url(desk) {
            eprintln!("the review page for {}: {url}", desk.person.name());
            desks.push(json!({"person": desk.person.name(), "address": url}));
        }
    }
    eprintln!(
        "give each person their own address, to open in a browser on this computer; it stops on \
         Ctrl-C or after {minutes} minutes without a request"
    );
    server::serve(listener, Arc::clone(&app)).await;
    Ok(Done {
        result: json!({
            "address": "127.0.0.1",
            "port": port,
            "desks": desks,
            "stopped": "idle_timeout",
            "idle_minutes": minutes,
        }),
        lines: vec![format!(
            "the review page stopped after {minutes} minutes without a request"
        )],
    })
}
