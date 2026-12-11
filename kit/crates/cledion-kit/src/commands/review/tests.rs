//! The page's handlers and its guard, on audits the commands themselves made. Each request goes
//! through the server's own steps (`server::answer`); only
//! `the_server_stops_after_its_idle_timeout_and_listens_on_loopback_only`,
//! `the_page_stops_after_its_idle_timeout_and_says_so`,
//! `the_page_reports_its_stop_only_once_every_connection_has_ended` and
//! `a_client_that_stops_reading_a_reply_is_cut_at_the_drain_deadline` open a port.

use std::convert::Infallible;
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use clap::Parser as _;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Frame};
use hyper::header::HeaderMap;
use hyper::{Method, Request, StatusCode};
use serde_json::{json, Value};

use super::guard::POLICY;
use super::pages::Person;
use super::{run_for, server, App, Desk, IDLE_TIMEOUT};
use crate::cli::Cli;
use crate::commands::{dispatch, process_slug, Audit};
use crate::failure::Outcome;
use crate::records::{pretty, CardFile, ConfirmedCard, CARD_KIND, VERSION};
use crate::Done;

pub(crate) const GOLDEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/golden/1.1");
const TRACES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/traces");
pub(crate) const INVOICES: &str = "prompt:invoice-extract";
const DOCS: &str = "name:doc-type-classify";
const PORT: u16 = 41234;
/// The golden predictions' systems and models: a blind page names none of them.
const SYSTEMS: [&str; 6] = [
    "frontier-model-a",
    "open-model-4b",
    "open-model-2b",
    "open-4b",
    "open-2b",
    "provider-a",
];
/// Company data that would run as script if a page wrote it unescaped.
const HOSTILE: &str = "x\"><script>alert(1)</script>'y";

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

pub(crate) fn cli(args: &[&str]) -> Outcome<Done> {
    let cli =
        Cli::try_parse_from(std::iter::once("cledion-audit").chain(args.iter().copied())).unwrap();
    runtime().block_on(dispatch(&cli))
}

pub(crate) fn init(tmp: &Path) -> PathBuf {
    let dir = tmp.join("audit");
    cli(&[
        "init",
        dir.to_str().unwrap(),
        "--name",
        "Review audit",
        "--window-end",
        "2026-11-30T00:00:00Z",
    ])
    .unwrap();
    dir
}

/// The golden 1.1 frozen set in the store, as if it had been frozen here, each case's line
/// passed through `edit`.
fn insert_golden_set(dir: &Path, edit: fn(&str) -> String) {
    let audit = Audit::open(dir).unwrap();
    let engine = audit.engine().unwrap();
    let golden = Path::new(GOLDEN);
    let manifest = std::fs::read_to_string(golden.join("manifest.json")).unwrap();
    let m: Value = serde_json::from_str(&manifest).unwrap();
    let cases = std::fs::read_to_string(golden.join("cases.jsonl"))
        .unwrap()
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            (v["id"].as_str().unwrap().to_string(), edit(l))
        })
        .collect();
    engine
        .db()
        .insert_test_set(&cledion_db::NewTestSet {
            id: m["test_set_id"].as_str().unwrap(),
            process_key: INVOICES,
            version: m["version"].as_i64().unwrap(),
            cutoff_at: m["cutoff_at"].as_str().unwrap(),
            window_weeks: m["window_weeks"].as_i64().unwrap(),
            cases_sha256: m["cases_sha256"].as_str().unwrap(),
            manifest: &manifest,
            created_at: m["created_at"].as_str().unwrap(),
            cases,
        })
        .unwrap();
}

fn add_source(dir: &Path, kind: &str, path: &Path, name: Option<&str>) {
    let string = |s: &str| toml::Value::String(s.to_string()).to_string();
    let mut config = std::fs::read_to_string(dir.join("audit.toml")).unwrap();
    let name = name
        .map(|n| format!("name = {}\n", string(n)))
        .unwrap_or_default();
    config.push_str(&format!(
        "\n[[source]]\nkind = \"{kind}\"\n{name}path = {}\nconsent = true\n",
        string(&path.display().to_string())
    ));
    std::fs::write(dir.join("audit.toml"), config).unwrap();
}

#[test]
fn a_fixture_path_holding_an_apostrophe_gives_an_audit_toml_the_command_line_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let copy = tmp.path().join("the team's checkout");
    std::fs::create_dir_all(&copy).unwrap();
    for entry in std::fs::read_dir(Path::new(TRACES).join("otel")).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), copy.join(entry.file_name())).unwrap();
    }
    add_source(&dir, "otel", &copy, Some("an \"otel\" export's copy"));
    let read = cli(&["read", "--dir", dir.to_str().unwrap(), "--offline"]).unwrap();
    assert_eq!(read.result["sources"].as_array().map(Vec::len), Some(1));
}

/// An audit with the synthetic exports read and the golden set's answers imported.
pub(crate) fn audit(tmp: &Path) -> PathBuf {
    audit_with(tmp, None, str::to_string)
}

/// As [`audit`], with one more export read and each golden case's line passed through `edit`.
fn audit_with(tmp: &Path, export: Option<&Path>, edit: fn(&str) -> String) -> PathBuf {
    let dir = init(tmp);
    let d = dir.to_str().unwrap();
    for kind in ["otel", "bedrock", "vertex"] {
        add_source(&dir, kind, &Path::new(TRACES).join(kind), None);
    }
    if let Some(export) = export {
        let name = export.file_stem().unwrap().to_string_lossy();
        add_source(&dir, "otel", export, Some(&name));
    }
    cli(&["read", "--dir", d, "--offline"]).unwrap();
    insert_golden_set(&dir, edit);
    let job = tmp.join("job");
    std::fs::create_dir_all(&job).unwrap();
    for file in ["predictions.json", "predictions.jsonl"] {
        std::fs::copy(Path::new(GOLDEN).join(file), job.join(file)).unwrap();
    }
    cli(&[
        "answers",
        "import",
        "--dir",
        d,
        "--offline",
        "--process",
        INVOICES,
        "--from",
        job.to_str().unwrap(),
    ])
    .unwrap();
    dir
}

/// Sets `audit.toml`'s content setting to `none`.
fn content_none(dir: &Path) {
    let path = dir.join("audit.toml");
    let text = std::fs::read_to_string(&path).unwrap();
    let changed = text.replace("content = \"redacted\"", "content = \"none\"");
    assert_ne!(text, changed, "init writes the content setting");
    std::fs::write(&path, changed).unwrap();
}

fn app(dir: &Path, idle: Duration) -> App {
    let audit = Audit::open(dir).unwrap();
    let engine = audit.engine().unwrap();
    App::new(audit, engine, PORT, idle)
}

fn desk(app: &App, person: Person) -> &Desk {
    app.desks.iter().find(|d| d.person == person).unwrap()
}

fn host() -> String {
    format!("127.0.0.1:{PORT}")
}

fn origin() -> String {
    format!("http://127.0.0.1:{PORT}")
}

struct Got {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Got {
    fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", |v| v.to_str().unwrap())
    }

    /// A refusal's code, as its page names it.
    fn refused(&self, status: StatusCode, code: &str) {
        assert_eq!(self.status, status, "{}", self.body);
        assert!(
            self.body.contains(code),
            "{code} in the refusal: {}",
            self.body
        );
    }
}

fn request<B>(method: Method, target: &str, headers: &[(&str, &str)], body: B) -> Request<B> {
    let mut request = Request::builder().method(method).uri(target);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.body(body).unwrap()
}

/// What the server answers a request with this body.
fn answer_body<B>(app: &App, request: Request<B>) -> Got
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let rt = runtime();
    let reply = rt
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(20), server::answer(app, request)).await
        })
        .expect("the server answers in time");
    let (head, body) = reply.into_parts();
    let bytes = rt.block_on(body.collect()).unwrap().to_bytes();
    Got {
        status: head.status,
        headers: head.headers,
        body: String::from_utf8(bytes.to_vec()).unwrap(),
    }
}

/// One request through the server's own steps: the guard, the body, the page and the headers.
fn ask(app: &App, method: Method, target: &str, headers: &[(&str, &str)], body: &str) -> Got {
    let body = Full::new(Bytes::from(body.to_string()));
    answer_body(app, request(method, target, headers, body))
}

fn form(fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}

fn token(desk: &Desk) -> String {
    desk.url_token
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .as_str()
        .to_string()
}

/// A browser that opened one person's printed address: it holds that desk's session cookie.
struct Browser<'a> {
    app: &'a App,
    desk: &'a Desk,
    cookie: String,
}

impl<'a> Browser<'a> {
    fn open(app: &'a App, person: Person) -> Browser<'a> {
        let desk = desk(app, person);
        let got = ask(
            app,
            Method::GET,
            &format!("{}?token={}", desk.at("/"), token(desk)),
            &[("host", &host())],
            "",
        );
        assert_eq!(got.status, StatusCode::SEE_OTHER, "{}", got.body);
        let cookie = got
            .header("set-cookie")
            .split(';')
            .next()
            .unwrap()
            .to_string();
        Browser { app, desk, cookie }
    }

    /// A page's path under this browser's desk.
    fn at(&self, target: &str) -> String {
        self.desk.at(target)
    }

    fn get(&self, target: &str) -> Got {
        ask(
            self.app,
            Method::GET,
            &self.at(target),
            &[("host", &host()), ("cookie", &self.cookie)],
            "",
        )
    }

    fn post_with(&self, path: &str, headers: &[(&str, &str)], body: &str) -> Got {
        let mut all = vec![
            ("host", host()),
            ("cookie", self.cookie.clone()),
            (
                "content-type",
                "application/x-www-form-urlencoded".to_string(),
            ),
        ];
        all.extend(headers.iter().map(|(k, v)| (*k, v.to_string())));
        let all: Vec<(&str, &str)> = all.iter().map(|(k, v)| (*k, v.as_str())).collect();
        ask(self.app, Method::POST, &self.at(path), &all, body)
    }

    /// A form the page sent: its own origin and the desk's CSRF token.
    fn post(&self, path: &str, fields: &[(&str, &str)]) -> Got {
        let mut all = vec![("csrf", self.desk.csrf.as_str())];
        all.extend_from_slice(fields);
        self.post_with(path, &[("origin", &origin())], &form(&all))
    }

    /// The version the card's page carries now, as a tab opened now holds it.
    fn card_version(&self, key: &str) -> String {
        let page = self.get(&card_url(key));
        let start = "name=\"card_version\" value=\"";
        let i = page
            .body
            .find(start)
            .expect("the card's form carries its version");
        let rest = &page.body[i + start.len()..];
        rest[..rest.find('"').unwrap()].to_string()
    }

    /// Confirms the card `fields` fill in, from a tab opened now.
    fn confirm(&self, fields: &[(&str, &str)]) -> Got {
        let process = fields.iter().find(|(k, _)| *k == "process").unwrap().1;
        let version = self.card_version(process);
        let mut all: Vec<(&str, &str)> = fields.to_vec();
        all.push(("card_version", &version));
        self.post("/card/confirm", &all)
    }

    fn name_role(&self, role: &str) {
        let named = self.post("/settle/role", &[("process", INVOICES), ("role", role)]);
        assert_eq!(named.status, StatusCode::SEE_OTHER, "{}", named.body);
    }

    fn settle(&self, case: &str, choice: &str) {
        let done = self.post(
            "/settle/answer",
            &[("process", INVOICES), ("case", case), ("choice", choice)],
        );
        assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    }
}

fn card_url(key: &str) -> String {
    format!("/card?{}", form(&[("process", key)]))
}

fn settle_url(page: &str, fields: &[(&str, &str)]) -> String {
    let mut all = vec![("process", INVOICES)];
    all.extend_from_slice(fields);
    format!("/settle{page}?{}", form(&all))
}

fn list(app: &App) -> cledion_engine::LabellingView {
    app.engine
        .labelling(&app.engine.labellings(INVOICES).unwrap()[0].id)
        .unwrap()
}

/// The card fields a person fills in, as the form sends them.
fn filled(task: &str) -> Vec<(&str, &str)> {
    vec![
        ("process", DOCS),
        ("task", task),
        ("input_kind", "text"),
        ("output_kind", "label"),
        ("input_fields", "[]"),
        ("output_fields", "[]"),
        ("rules", "[]"),
        ("error_cost", "medium"),
        ("error_cost_note", ""),
        ("labelers", "document intake staff"),
        ("data_rights", "allowed"),
        ("data_rights_note", "Synthetic data made for the test."),
        (
            "open_questions",
            "Is a fax a letter?\r\n\r\nWho reads the scans?",
        ),
    ]
}

/// `filled`'s card with one field changed.
fn filled_with<'a>(task: &'a str, name: &str, value: &'a str) -> Vec<(&'a str, &'a str)> {
    let mut fields = filled(task);
    fields.iter_mut().find(|(k, _)| *k == name).unwrap().1 = value;
    fields
}

#[test]
fn the_process_list_shows_the_maps_processes_and_loads_only_its_own_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit_with_invoices(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    let got = browser.get("/");
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.header("content-type"), "text/html; charset=utf-8");
    for want in ["doc-type-classify", "ticket-fields", "Review audit"] {
        assert!(got.body.contains(want), "{want}");
    }
    assert!(got.body.contains(&format!(
        "href=\"{}\"",
        browser.at("/card?process=name%3Adoc-type-classify")
    )));
    assert!(got.body.contains(&format!(
        "href=\"{}\">Settle</a>",
        browser.at("/settle?process=prompt%3Ainvoice-extract")
    )));
    assert_eq!(got.body.matches("<script").count(), 1);
    assert!(got.body.contains(&format!(
        "<script src=\"{}\" defer></script>",
        browser.at("/assets/review.js")
    )));
    assert!(!got.body.contains("http://") && !got.body.contains("https://"));
    assert!(
        !got.body.contains(" style=")
            && !got
                .body
                .split_whitespace()
                .any(|w| w.starts_with("on") && w.contains('=')),
        "no inline style or handler"
    );

    let css = browser.get("/assets/review.css");
    assert_eq!(css.status, StatusCode::OK);
    assert_eq!(css.header("content-type"), "text/css; charset=utf-8");
    assert_eq!(css.body, include_str!("assets/review.css"));
    let js = browser.get("/assets/review.js");
    assert_eq!(js.header("content-type"), "text/javascript; charset=utf-8");
    assert_eq!(js.body, include_str!("assets/review.js"));
    browser
        .get("/elsewhere")
        .refused(StatusCode::NOT_FOUND, "not_found");
}

#[test]
fn a_card_is_started_saved_and_confirmed_through_the_card_commands_code() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    let slug = process_slug(DOCS);

    let blank = browser.get(&card_url(DOCS));
    assert!(blank.body.contains("no card yet"), "{}", blank.body);
    let started = browser.post("/card/start", &[("process", DOCS)]);
    assert_eq!(started.status, StatusCode::SEE_OTHER);
    assert_eq!(started.header("location"), browser.at(&card_url(DOCS)));
    assert!(
        dir.join(format!("drafts/{slug}.card.json")).is_file(),
        "the file card draft --template writes"
    );
    let draft = browser.get(&card_url(DOCS));
    assert!(draft.body.contains("drafted with template") && draft.body.contains("name=\"task\""));

    browser
        .confirm(&filled(""))
        .refused(StatusCode::CONFLICT, "card_incomplete");
    assert!(!dir.join(format!("cards/{slug}.json")).exists());
    browser
        .post(
            "/card/save",
            &filled_with("Sort each document", "output_fields", "{not json"),
        )
        .refused(StatusCode::CONFLICT, "card_file_invalid");

    let saved = browser.post("/card/save", &filled("Sort each document"));
    assert_eq!(saved.status, StatusCode::SEE_OTHER);
    let stored = app.engine.card(DOCS).unwrap().unwrap();
    assert_eq!(
        (stored.status.as_str(), stored.task.as_str()),
        ("draft", "Sort each document")
    );
    assert_eq!(
        stored.open_questions,
        ["Is a fax a letter?", "Who reads the scans?"]
    );
    assert!(!dir.join(format!("cards/{slug}.json")).exists());

    let task = "Sort each incoming document into one of five types";
    let confirmed = browser.confirm(&filled(task));
    assert_eq!(
        confirmed.status,
        StatusCode::SEE_OTHER,
        "{}",
        confirmed.body
    );
    let kept: ConfirmedCard =
        serde_json::from_slice(&std::fs::read(dir.join(format!("cards/{slug}.json"))).unwrap())
            .unwrap();
    assert_eq!(kept.kind, "cledion.audit_confirmed_card");
    assert_eq!(
        (kept.card.status.as_str(), kept.card.task.as_str()),
        ("confirmed", task)
    );
    assert_eq!(kept.card.data_rights, "allowed");
    let shown = browser.get(&card_url(DOCS));
    assert!(
        shown.body.contains("Confirmed ") && shown.body.contains(&format!("cards/{slug}.json"))
    );

    drop(browser);
    drop(app);
    let show = cli(&[
        "card",
        "show",
        "--dir",
        dir.to_str().unwrap(),
        "--process",
        DOCS,
    ])
    .unwrap();
    assert_eq!(show.result["status"], "confirmed");
    assert_eq!(show.result["task"], task);
}

#[test]
fn the_pages_confirmed_card_is_the_file_card_confirm_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let d = dir.to_str().unwrap();
    let slug = process_slug(DOCS);
    let task = "Sort each incoming document into one of five types";
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    browser.post("/card/start", &[("process", DOCS)]);
    let confirmed = browser.confirm(&filled(task));
    assert_eq!(
        confirmed.status,
        StatusCode::SEE_OTHER,
        "{}",
        confirmed.body
    );
    let kept = dir.join(format!("cards/{slug}.json"));
    let paged = String::from_utf8(std::fs::read(&kept).unwrap()).unwrap();
    drop(browser);
    drop(app);

    let file = CardFile {
        schema_version: VERSION.into(),
        kind: CARD_KIND.into(),
        process_key: DOCS.into(),
        task: task.into(),
        input_kind: "text".into(),
        output_kind: "label".into(),
        input_fields: Vec::new(),
        output_fields: Vec::new(),
        rules: Vec::new(),
        error_cost: Some("medium".into()),
        error_cost_note: String::new(),
        labelers: "document intake staff".into(),
        data_rights: "allowed".into(),
        data_rights_note: "Synthetic data made for the test.".into(),
        users_are_subjects: false,
        open_questions: vec!["Is a fax a letter?".into(), "Who reads the scans?".into()],
    };
    let path = tmp.path().join("filled.card.json");
    std::fs::write(&path, pretty(&file).unwrap()).unwrap();
    cli(&[
        "card",
        "confirm",
        "--dir",
        d,
        "--process",
        DOCS,
        "--file",
        path.to_str().unwrap(),
    ])
    .unwrap();
    let by_hand = String::from_utf8(std::fs::read(&kept).unwrap()).unwrap();
    let time = |text: &str, field: &str| -> String {
        let v: Value = serde_json::from_str(text).unwrap();
        v["card"][field].as_str().unwrap().to_string()
    };
    let mut same_times = by_hand.clone();
    for field in ["confirmed_at", "updated_at"] {
        same_times = same_times.replace(&time(&by_hand, field), &time(&paged, field));
    }
    assert_eq!(
        same_times, paged,
        "cards/<process>.json: the page writes what card confirm writes, apart from the times \
         the confirm stamps"
    );
}

#[test]
fn saving_the_card_rewrites_its_draft_file_as_card_draft_does() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let draft = dir.join(format!("drafts/{}.card.json", process_slug(DOCS)));
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    browser.post("/card/start", &[("process", DOCS)]);
    let saved = browser.post("/card/save", &filled("Sort each document"));
    assert_eq!(saved.status, StatusCode::SEE_OTHER, "{}", saved.body);
    let paged = std::fs::read(&draft).unwrap();
    let file: Value = serde_json::from_slice(&paged).unwrap();
    assert_eq!(
        file["task"], "Sort each document",
        "the draft file follows the save"
    );
    drop(browser);
    drop(app);

    cli(&[
        "card",
        "draft",
        "--dir",
        dir.to_str().unwrap(),
        "--offline",
        "--process",
        DOCS,
        "--template",
        // The page's draft is there: only --replace writes it again.
        "--replace",
    ])
    .unwrap();
    assert_eq!(
        std::fs::read(&draft).unwrap(),
        paged,
        "the page's draft file is what card draft --template writes for the stored card"
    );
}

#[test]
fn a_refused_confirmation_leaves_the_draft_file_matching_the_stored_card() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let draft = dir.join(format!("drafts/{}.card.json", process_slug(DOCS)));
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    browser.post("/card/start", &[("process", DOCS)]);
    browser
        .confirm(&filled(""))
        .refused(StatusCode::CONFLICT, "card_incomplete");
    let stored = app.engine.card(DOCS).unwrap().unwrap();
    assert_eq!(
        stored.labelers, "document intake staff",
        "the refusal saved"
    );
    assert_eq!(
        std::fs::read(&draft).unwrap(),
        pretty(&CardFile::of(&stored)).unwrap(),
        "the draft file holds the stored card, not the one before the refused confirmation"
    );
}

#[test]
fn a_confirm_from_a_tab_opened_before_the_card_changed_is_refused_with_card_changed() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    browser.post("/card/start", &[("process", DOCS)]);
    let second_tab = browser.card_version(DOCS);
    let saved = browser.post("/card/save", &filled("Sort each document by its type"));
    assert_eq!(saved.status, StatusCode::SEE_OTHER, "{}", saved.body);
    let stored = app.engine.card(DOCS).unwrap().unwrap();

    let mut older = filled("Sort each document");
    older.push(("card_version", &second_tab));
    browser
        .post("/card/confirm", &older)
        .refused(StatusCode::CONFLICT, "card_changed");
    assert_eq!(
        app.engine.card(DOCS).unwrap().unwrap(),
        stored,
        "the stored card is unchanged"
    );
    assert!(!dir
        .join(format!("cards/{}.json", process_slug(DOCS)))
        .exists());

    let confirmed = browser.confirm(&filled("Sort each document by its type"));
    assert_eq!(
        confirmed.status,
        StatusCode::SEE_OTHER,
        "a tab opened now confirms: {}",
        confirmed.body
    );
}

#[test]
fn the_page_tells_people_to_stop_it_before_running_a_command() {
    let tmp = tempfile::tempdir().unwrap();
    let empty = init(&tmp.path().join("empty"));
    let app_empty = app(&empty, IDLE_TIMEOUT);
    let page = Browser::open(&app_empty, Person::A).get("/");
    assert!(
        page.body.contains("No AI process in the window yet"),
        "{}",
        page.body
    );
    drop(app_empty);

    let dir = audit(&tmp.path().join("full"));
    let app = app(&dir, IDLE_TIMEOUT);
    let card = Browser::open(&app, Person::A).get(&card_url(DOCS));
    for (body, command) in [
        (&page.body, "cledion-audit read"),
        (&card.body, "card draft"),
    ] {
        assert!(body.contains(command), "{body}");
        assert!(
            body.contains("stop this page (Ctrl-C where cledion-audit review runs)")
                && body.contains("then start cledion-audit review again"),
            "{body}"
        );
        assert!(!body.contains("reload this page"), "{body}");
    }
}

#[test]
fn a_content_none_audit_refuses_the_content_pages_with_content_not_stored() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit_with_invoices(tmp.path());
    content_none(&dir);
    let refused_by_cli = cli(&[
        "settle",
        "queue",
        "--dir",
        dir.to_str().unwrap(),
        "--process",
        INVOICES,
        "--pass",
        "first",
    ])
    .err()
    .unwrap();
    assert_eq!(refused_by_cli.code(), "content_not_stored");
    let said = refused_by_cli.to_string();
    let shared = &said[said.find("; content: none").unwrap()..];

    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    let case = list(&app).cases[0].case_id.clone();
    let replies = [
        browser.get(&settle_url("", &[])),
        browser.get(&settle_url("/person", &[])),
        browser.get(&settle_url("/case", &[("case", &case)])),
        browser.post("/settle/role", &[("process", INVOICES), ("role", "clerk")]),
        browser.post(
            "/settle/answer",
            &[("process", INVOICES), ("case", &case), ("choice", "0")],
        ),
        browser.post("/settle/export", &[("process", INVOICES)]),
    ];
    for got in &replies {
        got.refused(StatusCode::CONFLICT, "content_not_stored");
        assert!(
            got.body.contains(&cledion_audit::page::esc(shared)),
            "the command line's sentence: {}",
            got.body
        );
        assert!(
            !got.body.contains("Rechnung"),
            "no case input: {}",
            got.body
        );
    }
    let view = list(&app);
    assert_eq!(
        (view.first_role.as_deref(), view.settled),
        (None, 0),
        "nothing was stored"
    );
    assert!(
        !dir.join(format!("labels/{}", process_slug(INVOICES)))
            .exists(),
        "nothing was written"
    );

    let processes = browser.get("/");
    assert_eq!(processes.status, StatusCode::OK);
    assert!(
        processes.body.contains("doc-type-classify") && processes.body.contains("invoice-extract")
    );
    assert!(!processes.body.contains("Settle</a>"), "{}", processes.body);
    assert_eq!(browser.get("/assets/review.css").status, StatusCode::OK);
    assert!(browser.get(&card_url(DOCS)).body.contains("no card yet"));
    let started = browser.post("/card/start", &[("process", DOCS)]);
    assert_eq!(started.status, StatusCode::SEE_OTHER, "{}", started.body);
    let confirmed = browser.confirm(&filled("Sort each document"));
    assert_eq!(
        confirmed.status,
        StatusCode::SEE_OTHER,
        "{}",
        confirmed.body
    );
}

#[test]
fn settling_on_the_page_writes_the_labels_settle_import_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let paged = audit(&tmp.path().join("page"));
    let app = app(&paged, IDLE_TIMEOUT);
    let a = Browser::open(&app, Person::A);
    let overview = a.get(&settle_url("", &[]));
    assert_eq!(overview.status, StatusCode::OK);
    assert!(
        overview.body.contains("6 cases in one list"),
        "{}",
        overview.body
    );
    assert!(overview
        .body
        .contains("starting with the 2 that person B settles too"));

    let first_page = a.get(&settle_url("/person", &[]));
    assert!(first_page.body.contains("Name your role to start."));
    let view = list(&app);
    let first_case = view.cases[0].case_id.clone();
    a.post(
        "/settle/answer",
        &[
            ("process", INVOICES),
            ("case", &first_case),
            ("choice", "0"),
        ],
    )
    .refused(StatusCode::CONFLICT, "role_missing");
    let named = a.post("/settle/role", &[("process", INVOICES), ("role", "clerk")]);
    assert_eq!(named.status, StatusCode::SEE_OTHER);
    assert_eq!(named.header("location"), a.at(&settle_url("/person", &[])));

    for case in &view.cases {
        let page = a.get(&settle_url("/case", &[("case", &case.case_id)]));
        assert_eq!(page.status, StatusCode::OK);
        for name in SYSTEMS {
            assert!(!page.body.contains(name), "the case page is blind: {name}");
        }
        a.settle(&case.case_id, "0");
    }
    assert_eq!(
        a.get(&settle_url("", &[])).body,
        overview.body,
        "the list's page shows no figure about a person"
    );

    let b = Browser::open(&app, Person::B);
    b.name_role("lead");
    let second_page = b.get(&settle_url("/person", &[]));
    assert_eq!(
        second_page
            .body
            .matches(&format!("<li><a href=\"{}", b.at("/settle/case")))
            .count(),
        2
    );
    let not_shared = view.cases.iter().find(|c| !c.two_person).unwrap();
    b.get(&settle_url("/case", &[("case", &not_shared.case_id)]))
        .refused(StatusCode::CONFLICT, "label_case_unknown");
    b.post(
        "/settle/answer",
        &[
            ("process", INVOICES),
            ("case", &not_shared.case_id),
            ("choice", "0"),
        ],
    )
    .refused(StatusCode::CONFLICT, "label_case_unknown");
    for case in view.cases.iter().filter(|c| c.two_person) {
        let page = b.get(&settle_url("/case", &[("case", &case.case_id)]));
        assert!(
            !page.body.contains(" checked"),
            "person B never sees person A's answer"
        );
        b.settle(&case.case_id, "0");
    }
    let complete = a.get(&settle_url("", &[]));
    assert!(complete.body.contains("Every case is settled."));
    let exported = a.post("/settle/export", &[("process", INVOICES)]);
    assert_eq!(exported.status, StatusCode::SEE_OTHER, "{}", exported.body);
    let slug = process_slug(INVOICES);
    let page_labels = paged.join(format!("labels/{slug}/{}", view.id));
    assert!(a
        .get(&settle_url("", &[]))
        .body
        .contains(&format!("labels/{slug}/{}", view.id)));
    drop((a, b));
    drop(app);

    let by_hand = audit(&tmp.path().join("cli"));
    let d = by_hand.to_str().unwrap();
    for (pass, role) in [("first", "clerk"), ("second", "lead")] {
        cli(&[
            "settle",
            "queue",
            "--dir",
            d,
            "--process",
            INVOICES,
            "--pass",
            pass,
        ])
        .unwrap();
        let file = by_hand.join(format!("settle/{slug}-{pass}.json"));
        let mut queue: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        queue["role"] = role.into();
        for case in queue["cases"].as_array_mut().unwrap() {
            case["choice"] = 0.into();
        }
        std::fs::write(&file, serde_json::to_vec(&queue).unwrap()).unwrap();
        cli(&[
            "settle",
            "import",
            "--dir",
            d,
            "--file",
            file.to_str().unwrap(),
        ])
        .unwrap();
    }
    let cli_labels = std::fs::read_dir(by_hand.join(format!("labels/{slug}")))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    for file in ["labels.json", "labels.jsonl"] {
        assert_eq!(
            std::fs::read(page_labels.join(file)).unwrap(),
            std::fs::read(cli_labels.join(file)).unwrap(),
            "{file}: the page writes what the command line writes"
        );
    }
}

/// Each labels.jsonl line's answer, by case.
fn label_answers(dir: &Path, labelling: &str) -> Vec<(String, Value)> {
    let path = dir.join(format!(
        "labels/{}/{labelling}/labels.jsonl",
        process_slug(INVOICES)
    ));
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            (
                v["case_id"].as_str().unwrap().to_string(),
                v["answer"].clone(),
            )
        })
        .collect()
}

fn answer_of<'a>(written: &'a [(String, Value)], case: &str) -> &'a Value {
    &written.iter().find(|(id, _)| id == case).unwrap().1
}

#[test]
fn a_choice_writes_the_answer_it_names_into_the_labels() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    a.name_role("clerk");
    b.name_role("lead");
    let view = list(&app);
    let chosen = |c: &cledion_engine::LabelCase| usize::from(c.options.len() > 1);
    assert!(
        view.cases.iter().any(|c| chosen(c) == 1),
        "a case shows two answers or more"
    );
    for case in &view.cases {
        a.settle(&case.case_id, &chosen(case).to_string());
        if case.two_person {
            b.settle(&case.case_id, &chosen(case).to_string());
        }
    }
    let written = label_answers(&dir, &view.id);
    assert_eq!(written.len(), view.cases.len());
    for case in &view.cases {
        assert_eq!(
            answer_of(&written, &case.case_id),
            &case.options[chosen(case)],
            "{}: choice {} writes that answer",
            case.case_id,
            chosen(case)
        );
    }
}

#[test]
fn an_answer_or_a_role_changed_after_every_case_is_settled_rewrites_the_labels() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    a.name_role("clerk");
    b.name_role("lead");
    let view = list(&app);
    for case in &view.cases {
        a.settle(&case.case_id, "0");
        if case.two_person {
            b.settle(&case.case_id, "0");
        }
    }
    let labels = dir.join(format!("labels/{}/{}", process_slug(INVOICES), view.id));
    assert!(
        labels.join("labels.jsonl").is_file(),
        "the labels are written once every case is settled, as settle import writes them"
    );
    let changed = view.cases.iter().find(|c| c.options.len() > 1).unwrap();
    a.settle(&changed.case_id, "1");
    let written = label_answers(&dir, &view.id);
    assert_eq!(
        answer_of(&written, &changed.case_id),
        &changed.options[1],
        "the labels hold the changed answer"
    );
    assert!(a
        .get(&settle_url("", &[]))
        .body
        .contains("Labels 1.1 written to"));

    a.name_role("accounts clerk");
    let header: Value =
        serde_json::from_slice(&std::fs::read(labels.join("labels.json")).unwrap()).unwrap();
    assert_eq!(header["two_person_check"]["first_role"], "accounts clerk");
}

#[test]
fn a_label_write_that_fails_after_the_store_changed_leaves_no_old_labels() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    a.name_role("clerk");
    b.name_role("lead");
    let view = list(&app);
    for case in &view.cases {
        a.settle(&case.case_id, "0");
        if case.two_person {
            b.settle(&case.case_id, "0");
        }
    }
    let labels = dir.join(format!("labels/{}/{}", process_slug(INVOICES), view.id));
    assert!(labels.join("labels.json").is_file());
    // A backup an earlier export left makes the engine's writer refuse before it writes.
    std::fs::write(
        labels.join(format!(".labels.json.{}.replaced", cledion_db::new_id())),
        "{}",
    )
    .unwrap();

    let changed = view.cases.iter().find(|c| c.options.len() > 1).unwrap();
    let failed = a.post(
        "/settle/answer",
        &[
            ("process", INVOICES),
            ("case", &changed.case_id),
            ("choice", "1"),
        ],
    );
    failed.refused(StatusCode::CONFLICT, "export_write");
    assert_eq!(
        stored_answers(&app, &changed.case_id).0,
        changed.options[1],
        "the store holds the changed answer"
    );
    for file in ["labels.json", "labels.jsonl"] {
        assert!(
            !labels.join(file).exists(),
            "{file}: no labels holding the old answer are left for verdict"
        );
    }
    let page = a.get(&settle_url("", &[]));
    assert!(!page.body.contains("Labels 1.1 written"), "{}", page.body);
}

/// Person A and person B name their roles and settle every case with the first answer shown,
/// so the labels are written; the list as it was before.
fn settle_all(app: &App, a: &Browser, b: &Browser) -> cledion_engine::LabellingView {
    a.name_role("clerk");
    b.name_role("lead");
    let view = list(app);
    for case in &view.cases {
        a.settle(&case.case_id, "0");
        if case.two_person {
            b.settle(&case.case_id, "0");
        }
    }
    view
}

/// The two labels files in `dir`, as bytes.
fn labels_files(dir: &Path) -> [Vec<u8>; 2] {
    ["labels.json", "labels.jsonl"].map(|f| std::fs::read(dir.join(f)).unwrap())
}

/// Moves `way` of the audit folder to the same place under `outside`, and puts a link to it
/// where it was.
#[cfg(unix)]
fn link_out(dir: &Path, way: &str, outside: &Path) {
    let real = outside.join(way);
    std::fs::create_dir_all(real.parent().unwrap()).unwrap();
    std::fs::rename(dir.join(way), &real).unwrap();
    std::os::unix::fs::symlink(&real, dir.join(way)).unwrap();
}

/// Undoes [`link_out`], and takes away the folders it made under `outside`.
#[cfg(unix)]
fn link_back(dir: &Path, way: &str, outside: &Path) {
    std::fs::remove_file(dir.join(way)).unwrap();
    std::fs::rename(outside.join(way), dir.join(way)).unwrap();
    std::fs::remove_dir_all(outside).unwrap();
}

#[cfg(unix)]
#[test]
fn a_link_on_the_labels_path_is_refused_before_any_labels_file_is_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(&tmp.path().join("in"));
    let outside = tmp.path().join("outside");
    let slug = process_slug(INVOICES);
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    let view = settle_all(&app, &a, &b);
    let labels = format!("labels/{slug}/{}", view.id);
    let kept = labels_files(&dir.join(&labels));
    let changed = view.cases.iter().find(|c| c.options.len() > 1).unwrap();
    let ways = [
        "labels".to_string(),
        format!("labels/{slug}"),
        labels.clone(),
    ];
    for way in &ways {
        link_out(&dir, way, &outside);
        a.post(
            "/settle/answer",
            &[
                ("process", INVOICES),
                ("case", &changed.case_id),
                ("choice", "1"),
            ],
        )
        .refused(StatusCode::CONFLICT, "link_in_folder");
        assert_eq!(
            labels_files(&outside.join(&labels)),
            kept,
            "{way} is a link: nothing outside the audit is removed"
        );
        assert_eq!(
            stored_answers(&app, &changed.case_id).0,
            changed.options[0],
            "{way} is a link: nothing is stored"
        );
        link_back(&dir, way, &outside);
    }
    drop((a, b));
    drop(app);

    let d = dir.to_str().unwrap();
    cli(&[
        "settle",
        "queue",
        "--dir",
        d,
        "--process",
        INVOICES,
        "--pass",
        "first",
    ])
    .unwrap();
    let file = dir.join(format!("settle/{slug}-first.json"));
    let mut queue: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    queue["role"] = "clerk".into();
    for case in queue["cases"].as_array_mut().unwrap() {
        let to = usize::from(case["case_id"] == changed.case_id.as_str());
        case["choice"] = to.into();
    }
    std::fs::write(&file, serde_json::to_vec(&queue).unwrap()).unwrap();
    for way in &ways {
        link_out(&dir, way, &outside);
        let refused = cli(&[
            "settle",
            "import",
            "--dir",
            d,
            "--file",
            file.to_str().unwrap(),
        ])
        .err()
        .unwrap();
        assert_eq!(refused.code(), "link_in_folder", "{way}: {refused}");
        assert_eq!(
            labels_files(&outside.join(&labels)),
            kept,
            "{way} is a link: settle import removes nothing outside the audit"
        );
        link_back(&dir, way, &outside);
    }
    let audit = Audit::open(&dir).unwrap();
    let engine = audit.engine().unwrap();
    let stored = engine.labelling(&view.id).unwrap();
    let case = stored
        .cases
        .iter()
        .find(|c| c.case_id == changed.case_id)
        .unwrap();
    assert_eq!(
        case.first.as_ref().map(|g| &g.answer),
        Some(&changed.options[0]),
        "settle import stored nothing"
    );
}

#[test]
fn a_request_for_a_case_outside_the_persons_list_leaves_the_labels_in_place() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    let view = settle_all(&app, &a, &b);
    let labels = dir.join(format!("labels/{}/{}", process_slug(INVOICES), view.id));
    let kept = labels_files(&labels);
    let not_shared = view.cases.iter().find(|c| !c.two_person).unwrap();
    b.post(
        "/settle/answer",
        &[
            ("process", INVOICES),
            ("case", &not_shared.case_id),
            ("choice", "0"),
        ],
    )
    .refused(StatusCode::CONFLICT, "label_case_unknown");
    assert_eq!(
        labels_files(&labels),
        kept,
        "a refused request leaves both export files as they were"
    );
}

/// The two labels files in `dir`, as bytes, each `None` when it is not there.
fn labels_kept(dir: &Path) -> [Option<Vec<u8>>; 2] {
    ["labels.json", "labels.jsonl"].map(|f| std::fs::read(dir.join(f)).ok())
}

#[test]
fn an_own_answer_refused_for_its_shape_leaves_the_labels_and_the_store_as_they_were() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    let view = settle_all(&app, &a, &b);
    let labels = dir.join(format!("labels/{}/{}", process_slug(INVOICES), view.id));
    let kept = labels_kept(&labels);
    let case = &view.cases[0];
    let stored = stored_answers(&app, &case.case_id);
    a.post(
        "/settle/answer",
        &[
            ("process", INVOICES),
            ("case", &case.case_id),
            ("choice", "neither"),
            ("own", "{\"vendor\": \"x\"}"),
        ],
    )
    .refused(StatusCode::CONFLICT, "label_shape");
    assert_eq!(
        labels_kept(&labels),
        kept,
        "a refused answer leaves both labels files as they were"
    );
    assert_eq!(stored_answers(&app, &case.case_id), stored);
}

#[test]
fn settle_import_refuses_a_second_queue_naming_a_first_only_case_before_anything_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    let view = settle_all(&app, &a, &b);
    drop((a, b));
    drop(app);
    let slug = process_slug(INVOICES);
    let labels = dir.join(format!("labels/{slug}/{}", view.id));
    let kept = labels_kept(&labels);

    let d = dir.to_str().unwrap();
    cli(&[
        "settle",
        "queue",
        "--dir",
        d,
        "--process",
        INVOICES,
        "--pass",
        "second",
    ])
    .unwrap();
    let file = dir.join(format!("settle/{slug}-second.json"));
    let mut queue: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    queue["role"] = "reviewer".into();
    let first_only = view.cases.iter().find(|c| !c.two_person).unwrap();
    queue["cases"].as_array_mut().unwrap().push(json!({
        "case_id": first_only.case_id,
        "input": first_only.input,
        "options": first_only.options,
        "choice": 0,
        "own_answer": null,
    }));
    std::fs::write(&file, serde_json::to_vec(&queue).unwrap()).unwrap();
    let refused = cli(&[
        "settle",
        "import",
        "--dir",
        d,
        "--file",
        file.to_str().unwrap(),
    ])
    .err()
    .unwrap();
    assert_eq!(refused.code(), "label_not_two_person", "{refused}");
    assert_eq!(
        labels_kept(&labels),
        kept,
        "a refused import leaves both labels files as they were"
    );
    let audit = Audit::open(&dir).unwrap();
    let engine = audit.engine().unwrap();
    assert_eq!(
        engine.labelling(&view.id).unwrap().second_role.as_deref(),
        Some("lead"),
        "a refused import leaves the second role as it was"
    );
}

#[test]
fn settle_import_refuses_a_second_role_like_the_first_before_anything_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    let view = settle_all(&app, &a, &b);
    drop((a, b));
    drop(app);
    let slug = process_slug(INVOICES);
    let labels = dir.join(format!("labels/{slug}/{}", view.id));
    let kept = labels_kept(&labels);

    let d = dir.to_str().unwrap();
    cli(&[
        "settle",
        "queue",
        "--dir",
        d,
        "--process",
        INVOICES,
        "--pass",
        "second",
    ])
    .unwrap();
    let file = dir.join(format!("settle/{slug}-second.json"));
    let mut queue: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    queue["role"] = "clerk".into();
    for case in queue["cases"].as_array_mut().unwrap() {
        case["choice"] = 0.into();
    }
    std::fs::write(&file, serde_json::to_vec(&queue).unwrap()).unwrap();
    let refused = cli(&[
        "settle",
        "import",
        "--dir",
        d,
        "--file",
        file.to_str().unwrap(),
    ])
    .err()
    .unwrap();
    assert_eq!(refused.code(), "roles_same", "{refused}");
    assert_eq!(
        labels_kept(&labels),
        kept,
        "a refused import leaves both labels files as they were"
    );
    let audit = Audit::open(&dir).unwrap();
    let stored = audit.engine().unwrap().labelling(&view.id).unwrap();
    assert_eq!(
        (stored.first_role.as_deref(), stored.second_role.as_deref()),
        (Some("clerk"), Some("lead")),
        "a refused import leaves the roles as they were"
    );
}

/// Person B names `role` on the page once the labels are written; it is refused with `code`,
/// and both labels files and the stored roles are as they were.
fn page_role_refused(role: &str, code: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    let view = settle_all(&app, &a, &b);
    let labels = dir.join(format!("labels/{}/{}", process_slug(INVOICES), view.id));
    let kept = labels_kept(&labels);
    b.post("/settle/role", &[("process", INVOICES), ("role", role)])
        .refused(StatusCode::CONFLICT, code);
    assert_eq!(
        labels_kept(&labels),
        kept,
        "a refused role change leaves both labels files as they were"
    );
    let stored = list(&app);
    assert_eq!(
        (stored.first_role.as_deref(), stored.second_role.as_deref()),
        (Some("clerk"), Some("lead")),
        "a refused role change leaves the roles as they were"
    );
}

#[test]
fn a_role_change_on_the_page_refused_as_roles_same_leaves_the_labels_and_the_roles() {
    page_role_refused("clerk", "roles_same");
}

/// A role one character past the engine's bound.
fn role_too_long() -> String {
    "r".repeat(cledion_engine::MAX_ROLE_CHARS + 1)
}

#[test]
fn a_role_change_on_the_page_refused_as_too_long_leaves_the_labels_and_the_roles() {
    page_role_refused(&role_too_long(), "role_too_long");
}

#[test]
fn settle_import_refuses_a_role_too_long_before_anything_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    let view = settle_all(&app, &a, &b);
    drop((a, b));
    drop(app);
    let slug = process_slug(INVOICES);
    let labels = dir.join(format!("labels/{slug}/{}", view.id));
    let kept = labels_kept(&labels);

    let d = dir.to_str().unwrap();
    cli(&[
        "settle",
        "queue",
        "--dir",
        d,
        "--process",
        INVOICES,
        "--pass",
        "second",
    ])
    .unwrap();
    let file = dir.join(format!("settle/{slug}-second.json"));
    let mut queue: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    queue["role"] = role_too_long().into();
    for case in queue["cases"].as_array_mut().unwrap() {
        case["choice"] = 0.into();
    }
    std::fs::write(&file, serde_json::to_vec(&queue).unwrap()).unwrap();
    let refused = cli(&[
        "settle",
        "import",
        "--dir",
        d,
        "--file",
        file.to_str().unwrap(),
    ])
    .err()
    .unwrap();
    assert_eq!(refused.code(), "role_too_long", "{refused}");
    assert_eq!(
        labels_kept(&labels),
        kept,
        "a refused import leaves both labels files as they were"
    );
    let audit = Audit::open(&dir).unwrap();
    let stored = audit.engine().unwrap().labelling(&view.id).unwrap();
    assert_eq!(
        (stored.first_role.as_deref(), stored.second_role.as_deref()),
        (Some("clerk"), Some("lead")),
        "a refused import leaves the roles as they were"
    );
}

#[test]
fn the_second_desk_gets_one_refusal_for_a_first_only_case_and_an_absent_one() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let b = Browser::open(&app, Person::B);
    b.name_role("lead");
    let view = list(&app);
    let first_only = view.cases.iter().find(|c| !c.two_person).unwrap();
    let absent = "no-such-case";
    assert!(view.cases.iter().all(|c| c.case_id != absent));
    let seen = |case: &str| {
        let page = b.get(&settle_url("/case", &[("case", case)]));
        let answer = b.post(
            "/settle/answer",
            &[("process", INVOICES), ("case", case), ("choice", "0")],
        );
        [page, answer].map(|got| (got.status, got.body))
    };
    let (known, unknown) = (seen(&first_only.case_id), seen(absent));
    for (got, what) in known.iter().zip(["the case page", "an answer"]) {
        assert_eq!(got.0, StatusCode::CONFLICT, "{what}: {}", got.1);
        assert!(got.1.contains("label_case_unknown"), "{what}: {}", got.1);
    }
    assert_eq!(
        known, unknown,
        "the second desk cannot tell a first-only case from an absent one"
    );
}

#[test]
fn labels_whose_header_names_another_version_are_not_shown_as_written() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    let view = settle_all(&app, &a, &b);
    let says_written = || {
        a.get(&settle_url("", &[]))
            .body
            .contains("Labels 1.1 written")
    };
    assert!(says_written(), "both files, written from the store");
    let head = dir.join(format!(
        "labels/{}/{}/labels.json",
        process_slug(INVOICES),
        view.id
    ));
    let mut header: Value = serde_json::from_slice(&std::fs::read(&head).unwrap()).unwrap();
    header["schema_version"] = "0.0.0".into();
    std::fs::write(&head, serde_json::to_vec_pretty(&header).unwrap()).unwrap();
    assert!(
        !says_written(),
        "a header that is not Labels 1.1's is not the labels 1.1"
    );
}

#[test]
fn labels_that_repeat_a_case_with_another_answer_are_not_shown_as_written() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    let view = settle_all(&app, &a, &b);
    let says_written = || {
        a.get(&settle_url("", &[]))
            .body
            .contains("Labels 1.1 written")
    };
    assert!(says_written(), "both files, written from the store");
    let labels = dir.join(format!("labels/{}/{}", process_slug(INVOICES), view.id));
    let changed = view.cases.iter().find(|c| c.options.len() > 1).unwrap();
    let body = std::fs::read(labels.join("labels.jsonl")).unwrap();
    let mut repeated: Value = body
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice::<Value>(l).unwrap())
        .find(|l| l["case_id"] == changed.case_id.as_str())
        .unwrap();
    repeated["answer"] = changed.options[1].clone();
    // The other answer first: a check keeping one line per case would keep the stored one.
    let mut repeating = serde_json::to_vec(&repeated).unwrap();
    repeating.push(b'\n');
    repeating.extend_from_slice(&body);
    std::fs::write(labels.join("labels.jsonl"), &repeating).unwrap();
    let head = labels.join("labels.json");
    let mut header: Value = serde_json::from_slice(&std::fs::read(&head).unwrap()).unwrap();
    let named = &mut header["files"][0];
    named["sha256"] = cledion_audit::sha_hex(&repeating).into();
    named["lines"] = (named["lines"].as_u64().unwrap() + 1).into();
    named["bytes"] = repeating.len().into();
    std::fs::write(&head, serde_json::to_vec_pretty(&header).unwrap()).unwrap();
    assert!(
        !says_written(),
        "a file holding two answers to one case is not the store's labels"
    );
}

#[test]
fn the_list_says_the_labels_are_written_only_when_both_files_hold_the_store() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    let view = settle_all(&app, &a, &b);
    let says_written = || {
        a.get(&settle_url("", &[]))
            .body
            .contains("Labels 1.1 written")
    };
    assert!(says_written(), "both files, written from the store");

    // An answer stored past the page and settle import: the files no longer hold the store.
    let changed = view.cases.iter().find(|c| c.options.len() > 1).unwrap();
    let store = |answer: &Value| {
        app.engine
            .put_label(&cledion_engine::NewLabel {
                labelling_id: view.id.clone(),
                case_id: changed.case_id.clone(),
                pass: cledion_engine::Pass::First,
                answer: answer.clone(),
                neither: false,
            })
            .unwrap();
    };
    store(&changed.options[1]);
    assert!(
        !says_written(),
        "the labels hold an answer the store no longer holds"
    );
    store(&changed.options[0]);
    assert!(says_written(), "the store holds what the labels hold again");

    // An interruption between the writer's two renames leaves the new labels.json alone.
    let labels = dir.join(format!("labels/{}/{}", process_slug(INVOICES), view.id));
    std::fs::remove_file(labels.join("labels.jsonl")).unwrap();
    assert!(!says_written(), "labels.json alone is not the labels");
}

/// The first and second answers stored for a case.
fn stored_answers(app: &App, case: &str) -> (Value, Value) {
    let view = list(app);
    let c = view.cases.iter().find(|c| c.case_id == case).unwrap();
    let answer = |g: &Option<cledion_engine::GivenAnswer>| {
        g.as_ref().map_or(Value::Null, |g| g.answer.clone())
    };
    (answer(&c.first), answer(&c.second))
}

#[test]
fn each_person_has_their_own_address_and_settles_only_their_own_pass() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let (desk_a, desk_b) = (desk(&app, Person::A), desk(&app, Person::B));
    let (url_a, url_b) = (app.url(desk_a).unwrap(), app.url(desk_b).unwrap());
    assert_ne!(desk_a.prefix, desk_b.prefix);
    assert_ne!(token(desk_a), token(desk_b));
    assert!(url_a.contains(&desk_a.prefix) && url_b.contains(&desk_b.prefix));

    let (a, b) = (
        Browser::open(&app, Person::A),
        Browser::open(&app, Person::B),
    );
    assert_ne!(a.cookie, b.cookie);
    a.name_role("clerk");
    b.name_role("lead");
    let view = list(&app);
    let shared = view
        .cases
        .iter()
        .find(|c| c.two_person && c.options.len() > 1)
        .unwrap();
    let last = shared.options.len() - 1;
    let (first, second) = (shared.options[0].clone(), shared.options[last].clone());
    a.settle(&shared.case_id, "0");

    let seen_by_b = b.get(&settle_url("/case", &[("case", &shared.case_id)]));
    assert!(
        !seen_by_b.body.contains(" checked"),
        "B's page does not show A's answer"
    );
    let as_a = b.post(
        "/settle/answer",
        &[
            ("process", INVOICES),
            ("person", "a"),
            ("case", &shared.case_id),
            ("choice", &last.to_string()),
        ],
    );
    assert_eq!(as_a.status, StatusCode::SEE_OTHER, "{}", as_a.body);
    assert_eq!(
        stored_answers(&app, &shared.case_id),
        (first.clone(), second.clone()),
        "B's session stores B's answer and never changes A's"
    );

    let checked = |j: usize| format!("value=\"{j}\" checked");
    let seen_by_a = a.get(&settle_url(
        "/case",
        &[("case", &shared.case_id), ("person", "b")],
    ));
    assert!(
        seen_by_a.body.contains(&checked(0)) && !seen_by_a.body.contains(&checked(last)),
        "A's session shows A's answer only: {}",
        seen_by_a.body
    );
    let seen_by_b = b.get(&settle_url(
        "/case",
        &[("case", &shared.case_id), ("person", "a")],
    ));
    assert!(
        seen_by_b.body.contains(&checked(last)) && !seen_by_b.body.contains(&checked(0)),
        "B's session shows B's answer only: {}",
        seen_by_b.body
    );

    for (browser, other) in [(&a, desk_b), (&b, desk_a)] {
        for target in [
            settle_url("", &[]),
            settle_url("/person", &[]),
            settle_url("/case", &[("case", &shared.case_id)]),
        ] {
            let page = browser.get(&target);
            assert_eq!(page.status, StatusCode::OK);
            assert!(
                !page.body.contains(&other.prefix) && !page.body.contains(other.csrf.as_str()),
                "a desk's pages never lead to the other's"
            );
            ask(
                &app,
                Method::GET,
                &other.at(&target),
                &[("host", &host()), ("cookie", &browser.cookie)],
                "",
            )
            .refused(StatusCode::UNAUTHORIZED, "token_refused");
        }
        let mut fields = vec![
            ("csrf", other.csrf.as_str()),
            ("process", INVOICES),
            ("case", shared.case_id.as_str()),
            ("choice", "0"),
        ];
        browser
            .post_with("/settle/answer", &[("origin", &origin())], &form(&fields))
            .refused(StatusCode::FORBIDDEN, "csrf_refused");
        fields[0] = ("csrf", browser.desk.csrf.as_str());
        ask(
            &app,
            Method::POST,
            &other.at("/settle/answer"),
            &[
                ("host", &host()),
                ("cookie", &browser.cookie),
                ("origin", &origin()),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            &form(&fields),
        )
        .refused(StatusCode::UNAUTHORIZED, "token_refused");
    }
    assert_eq!(
        stored_answers(&app, &shared.case_id),
        (first, second),
        "neither session changed the other's answer"
    );
    let not_shared = view.cases.iter().find(|c| !c.two_person).unwrap();
    b.get(&settle_url("/case", &[("case", &not_shared.case_id)]))
        .refused(StatusCode::CONFLICT, "label_case_unknown");
}

#[test]
fn neither_takes_a_persons_own_answer_in_the_shape_of_the_answers_shown() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    browser.name_role("clerk");
    let view = list(&app);
    let case = &view.cases[0];
    let mut own = case.options[0].clone();
    own["vendor"] = "Example Supplier Z".into();
    let own_text = own.to_string();
    let answer = |choice: &str, text: &str| {
        browser.post(
            "/settle/answer",
            &[
                ("process", INVOICES),
                ("case", &case.case_id),
                ("choice", choice),
                ("own", text),
            ],
        )
    };
    answer("neither", "{not json").refused(StatusCode::CONFLICT, "own_answer_invalid");
    answer("neither", "{\"vendor\": \"x\"}").refused(StatusCode::CONFLICT, "label_shape");
    answer("9", "").refused(StatusCode::CONFLICT, "choice_out_of_range");
    answer("first", "").refused(StatusCode::CONFLICT, "choice_out_of_range");
    assert_eq!(answer("neither", &own_text).status, StatusCode::SEE_OTHER);

    let stored = app.engine.labelling(&view.id).unwrap();
    let given = stored.cases[0].first.as_ref().unwrap();
    assert!(given.neither);
    assert_eq!(given.answer, own);
    let page = browser.get(&settle_url("/case", &[("case", &case.case_id)]));
    assert!(page.body.contains("value=\"neither\" checked"));
    assert!(page.body.contains("Example Supplier Z"));
}

#[test]
fn a_textarea_keeps_a_leading_newline_and_the_own_answer_has_a_label() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    assert_eq!(
        super::pages::textarea("name=\"own\"", "\nfirst line"),
        "<textarea name=\"own\">\n\nfirst line</textarea>",
        "the newline the parser drops is the page's own, and the text keeps its own"
    );
    browser.post("/card/start", &[("process", DOCS)]);
    browser.post("/card/save", &filled("Sort each document"));
    let card = browser.get(&card_url(DOCS));
    assert!(
        card.body.contains(
            "<textarea name=\"task\" id=\"task\" rows=\"3\">\nSort each document</textarea>"
        ),
        "{}",
        card.body
    );

    browser.name_role("clerk");
    let case = list(&app).cases[0].case_id.clone();
    let page = browser.get(&settle_url("/case", &[("case", &case)]));
    assert!(page.body.contains("<label for=\"own\">"), "{}", page.body);
    assert!(page.body.contains(
        "<textarea name=\"own\" id=\"own\" rows=\"8\" class=\"code\" \
         aria-describedby=\"own-hint\">\n"
    ));
    assert!(page.body.contains("<p class=\"meta\" id=\"own-hint\">"));

    let css = browser.get("/assets/review.css").body;
    assert!(css.contains("--field: #6b7682;") && css.contains("border: 1px solid var(--field);"));
}

/// An OTel export `name` of one process: its service, its prompt's name when given, and inputs
/// holding `text`.
fn export(dir: &Path, name: &str, service: &str, prompt: Option<&str>, text: &str) -> PathBuf {
    let attr = |k: &str, v: Value| json!({"key": k, "value": v});
    let spans: Vec<Value> = (0..3)
        .map(|i| {
            let start = 1_795_420_800 + i * 3_600;
            let input = json!([{"role": "user", "parts": [{"type": "text",
                "content": format!("Sort {text} {i}")}]}]);
            let mut attributes = vec![
                attr("gen_ai.operation.name", json!({"stringValue": "chat"})),
                attr("gen_ai.provider.name", json!({"stringValue": "anthropic"})),
                attr(
                    "gen_ai.request.model",
                    json!({"stringValue": "claude-sonnet-5-5"}),
                ),
                attr("gen_ai.usage.input_tokens", json!({"intValue": "420"})),
                attr("gen_ai.usage.output_tokens", json!({"intValue": "12"})),
                attr(
                    "gen_ai.input.messages",
                    json!({"stringValue": input.to_string()}),
                ),
            ];
            if let Some(prompt) = prompt {
                attributes.push(attr("gen_ai.prompt.name", json!({"stringValue": prompt})));
            }
            json!({
                "traceId": format!("{:032x}", 0x7000 + i),
                "spanId": format!("{:016x}", 0x8000 + i),
                "name": "chat claude-sonnet-5-5",
                "kind": 3,
                "startTimeUnixNano": format!("{start}000000000"),
                "endTimeUnixNano": format!("{start}900000000"),
                "attributes": attributes,
                "status": {"code": 1}
            })
        })
        .collect();
    let doc = json!({"resourceSpans": [{
        "resource": {"attributes": [attr("service.name", json!({"stringValue": service}))]},
        "scopeSpans": [{"scope": {"name": "test"}, "spans": spans}]
    }]});
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, doc.to_string()).unwrap();
    path
}

/// An audit whose window holds calls of the golden set's process, so the processes page links
/// to its settling.
fn audit_with_invoices(tmp: &Path) -> PathBuf {
    let calls = export(
        &tmp.join("export"),
        "invoices",
        "billing",
        Some("invoice-extract"),
        "Invoice 7",
    );
    audit_with(tmp, Some(&calls), str::to_string)
}

/// Case 1's user message holds the hostile text.
fn hostile_case(line: &str) -> String {
    let mut case: Value = serde_json::from_str(line).unwrap();
    if case["id"] == "case-0001" {
        case["input"]["messages"][1]["content"] = format!("Invoice {HOSTILE}").into();
    }
    case.to_string()
}

#[test]
fn company_data_is_escaped_on_the_processes_card_and_case_pages() {
    let tmp = tempfile::tempdir().unwrap();
    let calls = export(
        &tmp.path().join("export"),
        "hostile",
        HOSTILE,
        None,
        HOSTILE,
    );
    let dir = audit_with(tmp.path(), Some(&calls), hostile_case);
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    browser.name_role("clerk");
    let key = format!("name:{HOSTILE}");
    let pages = [
        browser.get("/"),
        browser.get(&card_url(&key)),
        browser.get(&settle_url("/case", &[("case", "case-0001")])),
    ];
    for (got, shown) in pages
        .iter()
        .zip(["the process", "the process", "the case input"])
    {
        assert_eq!(got.status, StatusCode::OK, "{}", got.body);
        assert!(
            got.body
                .contains("&lt;script&gt;alert(1)&lt;/script&gt;&#39;y"),
            "{shown}, escaped: {}",
            got.body
        );
        assert_eq!(
            got.body.matches("<script").count(),
            1,
            "only the page's own script"
        );
        assert!(
            !got.body.contains("x\"><script") && !got.body.contains("</script>'y"),
            "{shown} never raw"
        );
    }
    assert!(pages[0].body.contains("x&quot;&gt;&lt;script&gt;"));
    assert!(pages[1].body.contains(
        "name=\"process\" value=\"name:x&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&#39;y\""
    ));
}

#[test]
fn a_request_naming_another_host_is_refused_even_with_the_session() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    let home = browser.at("/");
    assert_eq!(browser.get("/").status, StatusCode::OK);
    let other_port = format!("127.0.0.1:{}", PORT + 1);
    let rebound = format!("attacker.example:{PORT}");
    let lookalike = format!("localhost.attacker.example:{PORT}");
    for host in [
        rebound.as_str(),
        &other_port,
        &lookalike,
        "127.0.0.1",
        "[::1]",
    ] {
        ask(
            &app,
            Method::GET,
            &home,
            &[("host", host), ("cookie", &browser.cookie)],
            "",
        )
        .refused(StatusCode::FORBIDDEN, "host_refused");
    }
    ask(&app, Method::GET, &home, &[("cookie", &browser.cookie)], "")
        .refused(StatusCode::FORBIDDEN, "host_refused");
    ask(
        &app,
        Method::GET,
        &format!("http://{rebound}{home}"),
        &[("host", &host()), ("cookie", &browser.cookie)],
        "",
    )
    .refused(StatusCode::FORBIDDEN, "host_refused");
    let localhost = format!("localhost:{PORT}");
    let named = ask(
        &app,
        Method::GET,
        &home,
        &[("host", &localhost), ("cookie", &browser.cookie)],
        "",
    );
    assert_eq!(named.status, StatusCode::OK);
}

#[test]
fn the_token_works_once_and_sets_a_strict_http_only_cookie_then_leaves_the_address() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let desk = desk(&app, Person::A);
    let home = desk.at("/");
    let given = token(desk);
    let wrong = ask(
        &app,
        Method::GET,
        &format!("{home}?token={}", "0".repeat(64)),
        &[("host", &host())],
        "",
    );
    wrong.refused(StatusCode::UNAUTHORIZED, "token_refused");
    assert_eq!(wrong.header("set-cookie"), "");
    ask(
        &app,
        Method::GET,
        &format!("/?token={given}"),
        &[("host", &host())],
        "",
    )
    .refused(StatusCode::UNAUTHORIZED, "token_missing");

    let opened = ask(
        &app,
        Method::GET,
        &format!("{home}?token={given}"),
        &[("host", &host())],
        "",
    );
    assert_eq!(opened.status, StatusCode::SEE_OTHER);
    assert_eq!(
        opened.header("location"),
        home,
        "the token leaves the address"
    );
    let cookie = opened.header("set-cookie");
    let parts: Vec<&str> = cookie.split("; ").collect();
    assert_eq!(parts.len(), 4, "{cookie}");
    assert!(parts[0].starts_with("cledion_review=") && !parts[0].contains(&given));
    let path = format!("Path=/{}", desk.prefix);
    for want in ["HttpOnly", "SameSite=Strict", path.as_str()] {
        assert!(parts.contains(&want), "{want} in {cookie}");
    }
    let session = parts[0].to_string();

    ask(
        &app,
        Method::GET,
        &format!("{home}?token={given}"),
        &[("host", &host())],
        "",
    )
    .refused(StatusCode::UNAUTHORIZED, "token_refused");
    let again = ask(
        &app,
        Method::GET,
        &format!("{home}?token={given}"),
        &[("host", &host()), ("cookie", &session)],
        "",
    );
    assert_eq!(
        (again.status, again.header("location")),
        (StatusCode::SEE_OTHER, home.as_str())
    );
    assert_eq!(again.header("set-cookie"), "");
    assert_eq!(
        ask(
            &app,
            Method::GET,
            &home,
            &[("host", &host()), ("cookie", &session)],
            ""
        )
        .status,
        StatusCode::OK
    );
}

/// The cookie's `Path` as the token's exchange sets it.
fn cookie_path(app: &App, person: Person) -> String {
    let desk = desk(app, person);
    let opened = ask(
        app,
        Method::GET,
        &format!("{}?token={}", desk.at("/"), token(desk)),
        &[("host", &host())],
        "",
    );
    let path = opened
        .header("set-cookie")
        .split("; ")
        .find_map(|p| p.strip_prefix("Path="))
        .unwrap()
        .to_string();
    assert_eq!(path, format!("/{}", desk.prefix));
    path
}

#[test]
fn the_cookie_keeps_to_a_random_path_that_differs_per_run_and_per_person() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let first = app(&dir, IDLE_TIMEOUT);
    let (a, b) = (
        cookie_path(&first, Person::A),
        cookie_path(&first, Person::B),
    );
    drop(first);
    let second = app(&dir, IDLE_TIMEOUT);
    let again = cookie_path(&second, Person::A);
    for path in [&a, &b, &again] {
        assert_eq!(path.len(), 33, "{path}");
        assert!(path[1..].bytes().all(|c| c.is_ascii_hexdigit()), "{path}");
    }
    assert_ne!(a, b, "each person's cookie has its own path");
    assert_ne!(a, again, "each run's cookie has its own path");
}

#[test]
fn a_request_without_the_session_or_with_another_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    let targets = [
        browser.at("/"),
        browser.at(&card_url(DOCS)),
        browser.at("/assets/review.js"),
        browser.at("/settle"),
    ];
    for target in &targets {
        ask(&app, Method::GET, target, &[("host", &host())], "")
            .refused(StatusCode::UNAUTHORIZED, "token_missing");
        let forged = format!("cledion_review={}", "f".repeat(64));
        ask(
            &app,
            Method::GET,
            target,
            &[("host", &host()), ("cookie", &forged)],
            "",
        )
        .refused(StatusCode::UNAUTHORIZED, "token_refused");
    }
    let unknown = format!("/{}/", "0".repeat(32));
    for target in ["/", "/settle", unknown.as_str(), "/assets/review.js"] {
        ask(
            &app,
            Method::GET,
            target,
            &[("host", &host()), ("cookie", &browser.cookie)],
            "",
        )
        .refused(StatusCode::UNAUTHORIZED, "token_missing");
    }
    let posted = ask(
        &app,
        Method::POST,
        &browser.at("/card/start"),
        &[
            ("host", &host()),
            ("origin", &origin()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &form(&[("csrf", browser.desk.csrf.as_str()), ("process", DOCS)]),
    );
    posted.refused(StatusCode::UNAUTHORIZED, "token_missing");
    assert_eq!(browser.get("/").status, StatusCode::OK);
}

#[test]
fn a_change_without_the_csrf_token_or_with_another_is_refused_and_changes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    let own = [("origin", origin())];
    let own: Vec<(&str, &str)> = own.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let wrong = "0".repeat(64);
    let csrf = browser.desk.csrf.as_str();
    for body in [
        form(&[("process", DOCS)]),
        form(&[("csrf", ""), ("process", DOCS)]),
        form(&[("csrf", wrong.as_str()), ("process", DOCS)]),
        form(&[("csrf", &csrf[..63]), ("process", DOCS)]),
        form(&[
            ("csrf", desk(&app, Person::B).csrf.as_str()),
            ("process", DOCS),
        ]),
    ] {
        browser
            .post_with("/card/start", &own, &body)
            .refused(StatusCode::FORBIDDEN, "csrf_refused");
    }
    assert!(
        app.engine.card(DOCS).unwrap().is_none(),
        "nothing was stored"
    );
    assert_eq!(
        browser.post("/card/start", &[("process", DOCS)]).status,
        StatusCode::SEE_OTHER
    );
    assert!(app.engine.card(DOCS).unwrap().is_some());
}

#[test]
fn a_change_from_another_origin_is_refused_even_with_the_session_and_csrf_token() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    let body = form(&[("csrf", browser.desk.csrf.as_str()), ("process", DOCS)]);
    let other_port = format!("http://127.0.0.1:{}", PORT + 1);
    for headers in [
        vec![("origin", "http://attacker.example")],
        vec![("origin", "null")],
        vec![("origin", other_port.as_str())],
        vec![("sec-fetch-site", "cross-site")],
        vec![("sec-fetch-site", "same-site")],
    ] {
        browser
            .post_with("/card/start", &headers, &body)
            .refused(StatusCode::FORBIDDEN, "cross_origin_refused");
    }
    for content_type in ["text/plain", "multipart/form-data; boundary=x"] {
        ask(
            &app,
            Method::POST,
            &browser.at("/card/start"),
            &[
                ("host", &host()),
                ("cookie", &browser.cookie),
                ("origin", &origin()),
                ("content-type", content_type),
            ],
            &body,
        )
        .refused(StatusCode::UNSUPPORTED_MEDIA_TYPE, "not_a_form");
    }
    browser
        .post_with("/card/start", &[("content-type", "text/plain")], &body)
        .refused(StatusCode::UNSUPPORTED_MEDIA_TYPE, "not_a_form");
    assert!(
        app.engine.card(DOCS).unwrap().is_none(),
        "nothing was stored"
    );
    let same = browser.post_with(
        "/card/start",
        &[("origin", &origin()), ("sec-fetch-site", "same-origin")],
        &body,
    );
    assert_eq!(same.status, StatusCode::SEE_OTHER);
}

/// A body that never sends a byte.
struct Stalled;

impl hyper::body::Body for Stalled {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Pending
    }
}

#[test]
fn a_form_whose_body_stalls_or_runs_over_the_limit_is_refused_and_changes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let mut app = app(&dir, IDLE_TIMEOUT);
    app.body_timeout = Duration::from_millis(200);
    assert!(super::BODY_TIMEOUT <= Duration::from_secs(30));
    let browser = Browser::open(&app, Person::A);
    let headers = [
        ("host", host()),
        ("cookie", browser.cookie.clone()),
        ("origin", origin()),
        ("content-type", "application/x-www-form-urlencoded".into()),
    ];
    let headers: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let target = browser.at("/card/start");
    answer_body(&app, request(Method::POST, &target, &headers, Stalled))
        .refused(StatusCode::REQUEST_TIMEOUT, "body_timeout");

    let mut big = form(&[("csrf", browser.desk.csrf.as_str()), ("process", DOCS)]);
    big.push_str(&format!("&pad={}", "x".repeat(server::MAX_BODY_BYTES)));
    ask(&app, Method::POST, &target, &headers, &big)
        .refused(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large");
    assert!(
        app.engine.card(DOCS).unwrap().is_none(),
        "nothing was stored"
    );
}

#[test]
fn a_request_after_the_idle_timeout_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let mut app = app(&dir, IDLE_TIMEOUT);
    let cookie = {
        let browser = Browser::open(&app, Person::A);
        assert_eq!(browser.get("/").status, StatusCode::OK);
        browser.cookie
    };
    app.idle = Duration::from_millis(300);
    *app.last.get_mut().unwrap() = Instant::now()
        .checked_sub(Duration::from_millis(600))
        .unwrap();
    let browser = Browser {
        app: &app,
        desk: desk(&app, Person::A),
        cookie,
    };
    browser
        .get("/")
        .refused(StatusCode::SERVICE_UNAVAILABLE, "review_stopped");
    assert!(app.idle_left().is_none());
}

#[test]
fn the_server_stops_after_its_idle_timeout_and_listens_on_loopback_only() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let audit = Audit::open(&dir).unwrap();
    let engine = audit.engine().unwrap();
    runtime().block_on(async {
        let listener = server::listen().await.unwrap();
        let address = listener.local_addr().unwrap();
        assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(address.port(), 0);
        let app = Arc::new(App::new(
            audit,
            engine,
            address.port(),
            Duration::from_millis(300),
        ));
        let served =
            tokio::time::timeout(Duration::from_secs(20), server::serve(listener, app)).await;
        assert!(served.is_ok(), "the server stops by itself");
        assert!(
            tokio::net::TcpStream::connect(address).await.is_err(),
            "nothing listens once it stopped"
        );
    });
}

/// The page for `dir` on `listener`'s port, for [`run_for`].
fn served_app(dir: &Path, listener: &tokio::net::TcpListener, idle: Duration) -> App {
    let audit = Audit::open(dir).unwrap();
    let engine = audit.engine().unwrap();
    App::new(audit, engine, listener.local_addr().unwrap().port(), idle)
}

#[test]
fn the_page_stops_after_its_idle_timeout_and_says_so() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let done = runtime()
        .block_on(async {
            let listener = server::listen().await.unwrap();
            let app = served_app(&dir, &listener, Duration::from_millis(300));
            let stopped = run_for(listener, app);
            tokio::time::timeout(Duration::from_secs(20), stopped).await
        })
        .expect("the page stops by itself")
        .expect("an idle stop is done, exit 0");
    assert_eq!(done.result["stopped"], "idle_timeout");
    assert_eq!(done.result["address"], "127.0.0.1");
    assert!(done.result["port"].as_u64().is_some_and(|p| p != 0));
    assert_eq!(
        done.lines,
        ["the review page stopped after 0 minutes without a request"]
    );
}

#[test]
fn the_result_gives_each_persons_address_as_stderr_did() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let done = runtime()
        .block_on(async {
            let listener = server::listen().await.unwrap();
            let app = served_app(&dir, &listener, Duration::from_millis(300));
            tokio::time::timeout(Duration::from_secs(20), run_for(listener, app)).await
        })
        .expect("the page stops by itself")
        .expect("an idle stop is done, exit 0");
    let port = done.result["port"].as_u64().unwrap();
    let desks = done.result["desks"]
        .as_array()
        .expect("each person's address");
    let people: Vec<&str> = desks
        .iter()
        .map(|d| d["person"].as_str().unwrap())
        .collect();
    assert_eq!(people, ["Person A", "Person B"]);
    for d in desks {
        let address = d["address"].as_str().unwrap();
        assert!(
            address.starts_with(&format!("http://127.0.0.1:{port}/"))
                && address.contains("?token="),
            "{address}"
        );
    }
}

#[test]
fn the_page_reports_its_stop_only_once_every_connection_has_ended() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let rt = runtime();
    let (listener, address) = rt.block_on(async {
        let listener = server::listen().await.unwrap();
        let address = listener.local_addr().unwrap();
        (listener, address)
    });
    let mut held = std::net::TcpStream::connect(address).unwrap();
    held.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
        .unwrap();
    let done = rt
        .block_on(async {
            let app = served_app(&dir, &listener, Duration::from_millis(300));
            tokio::time::timeout(Duration::from_secs(30), run_for(listener, app)).await
        })
        .expect("the page stops once the held connection's head times out")
        .expect("an idle stop is done, exit 0");
    assert_eq!(done.result["stopped"], "idle_timeout");
    assert!(
        Audit::open(&dir).is_ok(),
        "the audit folder's lock is free once the stop is reported"
    );
    drop(held);
}

#[test]
fn a_client_that_stops_reading_a_reply_is_cut_at_the_drain_deadline() {
    use std::io::Read as _;
    assert!(
        super::DRAIN_TIMEOUT >= super::BODY_TIMEOUT,
        "a form still arriving within its body timeout at the stop is not cut by the drain"
    );
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let mut app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    browser.post("/card/start", &[("process", DOCS)]);
    // A card page far larger than both sockets' buffers (Linux sends 4 MiB at most).
    let mut file = CardFile::of(&app.engine.card(DOCS).unwrap().unwrap());
    file.task = "x".repeat(16 << 20);
    let p = crate::commands::process(&app.engine, DOCS).unwrap();
    crate::commands::card::save_file(&app.engine, &p, &file).unwrap();
    let head = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
        browser.at(&card_url(DOCS)),
        host(),
        browser.cookie
    );
    drop(browser);
    app.idle = Duration::from_millis(300);
    app.drain = Duration::from_millis(500);

    // Kept until the lock is checked: dropping it would drop a connection still holding the app.
    let rt = runtime();
    let (stopped, ended, client, begun) = rt.block_on(async {
        let listener = server::listen().await.unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let client = socket
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        // A client of its own, outside the runtime: it sends the request, reads the reply's first
        // bytes, then nothing more.
        let mut client = client.into_std().unwrap();
        client.set_nonblocking(false).unwrap();
        client.write_all(head.as_bytes()).unwrap();
        // The reply's first bytes come once the page is rendered, which takes a debug build
        // seconds under load: the window timed below starts there, so it holds the idle stop and
        // the drain, the part this test is about, and not the render.
        let mut reader = client.try_clone().unwrap();
        let begun = std::thread::spawn(move || {
            let mut status = [0u8; 12];
            reader
                .read_exact(&mut status)
                .map(|()| (Instant::now(), status))
        });
        // The idle budget starts here, so the setup above never spends it.
        *app.last.lock().unwrap() = Instant::now();
        let stopped = tokio::time::timeout(Duration::from_secs(20), run_for(listener, app)).await;
        (stopped, Instant::now(), client, begun)
    });
    stopped
        .expect("the page stops though a client holds a reply unread")
        .expect("an idle stop is done, exit 0");
    let (began, status) = begun
        .join()
        .unwrap()
        .expect("the reply's first bytes reached the client");
    assert_eq!(&status, b"HTTP/1.1 200", "the reply had begun");
    // From the reply's start to the stop: the idle stop (300 ms) and the drain (500 ms), never
    // a client that keeps the page open by not reading.
    let took = ended.saturating_duration_since(began);
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert!(
        Audit::open(&dir).is_ok(),
        "the audit folder's lock is free once the stop is reported"
    );
    drop(rt);
    drop(client);
}

#[test]
fn every_reply_carries_the_strict_policy_and_no_cors_header() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let browser = Browser::open(&app, Person::A);
    let replies = [
        browser.get("/"),
        browser.get("/assets/review.js"),
        browser.get("/elsewhere"),
        ask(&app, Method::GET, "/", &[("host", &host())], ""),
        ask(&app, Method::GET, "/", &[("host", "attacker.example")], ""),
        ask(
            &app,
            Method::OPTIONS,
            &browser.at("/card/start"),
            &[
                ("host", &host()),
                ("cookie", &browser.cookie),
                ("origin", "http://attacker.example"),
                ("access-control-request-method", "POST"),
            ],
            "",
        ),
        browser.post_with("/card/start", &[], "process=x"),
    ];
    assert_eq!(replies[5].status, StatusCode::METHOD_NOT_ALLOWED);
    for got in &replies {
        assert_eq!(got.header("content-security-policy"), POLICY);
        assert_eq!(got.header("x-content-type-options"), "nosniff");
        assert_eq!(got.header("referrer-policy"), "no-referrer");
        assert_eq!(got.header("cache-control"), "no-store");
        assert!(
            got.headers
                .keys()
                .all(|k| !k.as_str().starts_with("access-control-")),
            "no CORS header: {:?}",
            got.headers
        );
    }
    for want in [
        "default-src 'self'",
        "script-src 'self'",
        "frame-ancestors 'none'",
    ] {
        assert!(POLICY.contains(want), "{want}");
    }
    assert!(!POLICY.contains("unsafe") && !POLICY.contains('*'));
}

#[test]
fn the_log_line_names_the_method_the_page_and_the_status_never_the_query_or_the_desk() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = init(tmp.path());
    let app = app(&dir, IDLE_TIMEOUT);
    let at = |page: &str| desk(&app, Person::B).at(page);
    let line = |method: Method, target: &str, status: StatusCode| {
        let (parts, ()) = request(method, target, &[], ()).into_parts();
        server::log_line(&app, &parts, status)
    };
    assert_eq!(
        line(Method::GET, &at("/?token=abc"), StatusCode::SEE_OTHER),
        "review: GET / 303"
    );
    assert_eq!(
        line(
            Method::POST,
            &at("/settle/answer?own=secret"),
            StatusCode::CONFLICT
        ),
        "review: POST /settle/answer 409"
    );
    assert_eq!(
        line(Method::GET, &at("/a%20case%20text"), StatusCode::NOT_FOUND),
        "review: GET (other) 404"
    );
    assert_eq!(
        line(Method::GET, "/settle", StatusCode::UNAUTHORIZED),
        "review: GET (other) 401"
    );
    assert_eq!(
        line(Method::PUT, &at("/"), StatusCode::METHOD_NOT_ALLOWED),
        "review: other / 405"
    );
}

#[test]
fn settle_import_points_to_the_queue_file_when_it_names_no_role() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = audit(tmp.path());
    let d = dir.to_str().unwrap();
    cli(&[
        "settle",
        "queue",
        "--dir",
        d,
        "--process",
        INVOICES,
        "--pass",
        "first",
    ])
    .unwrap();
    let file = dir.join(format!("settle/{}-first.json", process_slug(INVOICES)));
    let refused = cli(&[
        "settle",
        "import",
        "--dir",
        d,
        "--file",
        file.to_str().unwrap(),
    ])
    .err()
    .unwrap();
    assert_eq!(refused.code(), "role_missing");
    assert!(
        refused.to_string().contains("in the queue file"),
        "{refused}"
    );
}

#[test]
fn tokens_are_compared_whole() {
    assert!(super::guard::same(b"abc", b"abc"));
    assert!(!super::guard::same(b"abc", b"abd"));
    assert!(!super::guard::same(b"abc", b"ab"));
    assert!(!super::guard::same(b"", b"a"));
}
