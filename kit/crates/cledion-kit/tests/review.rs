//! The review page over HTTP, as browsers on the company's machine use it: the binary serves it
//! on 127.0.0.1 with one address per person, a card is confirmed, two simulated people settle
//! the same 20 cases first, each at their own address, the labels are written, and Ctrl-C stops
//! it. With `CLEDION_BIN` naming the platform's
//! `cledion`, the labels' exchange folder then passes `cledion contracts check`.
// Unix only: the test stops the page with SIGINT, which it sends with `kill`.
#![cfg(unix)]

mod support;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;

use support::{file_source, insert_golden_set, open_engine, slug, Audit, GOLDEN_1_1, WINDOW_END};

const INVOICES: &str = "prompt:invoice-extract";
const DOCS: &str = "name:doc-type-classify";
const KEY: &str = "3e8a51c07b2d94f6a1c3e5b7d9f0a2c4e6b8d0f1a3c5e7b9d1f3a5c7e9b0d2f4";

/// Kills and reaps the page on any early way out of the test.
struct Reaped(Option<std::process::Child>);

impl Drop for Reaped {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Got {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Got {
    fn header(&self, name: &str) -> &str {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map_or("", |(_, v)| v.as_str())
    }
}

fn form(fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}

/// One HTTP/1.1 exchange on a connection of its own, as the page closes each one.
fn send(port: u16, head: &str, body: &str) -> Got {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to the page");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    stream
        .write_all(format!("{head}Connection: close\r\n\r\n{body}").as_bytes())
        .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8(raw).expect("utf-8");
    let (top, body) = text.split_once("\r\n\r\n").expect("a head and a body");
    let mut lines = top.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Got {
        status,
        headers,
        body: body.to_string(),
    }
}

/// A simulated browser at one person's address: the path its pages live under, the session
/// cookie once the token is spent, and the page's CSRF token.
struct Browser {
    port: u16,
    prefix: String,
    cookie: Option<String>,
    csrf: String,
}

impl Browser {
    /// A browser for an address the page printed, before its token is spent; and the token.
    fn at(address: &str) -> (Browser, String) {
        let rest = address
            .strip_prefix("http://127.0.0.1:")
            .unwrap_or_else(|| panic!("an address on 127.0.0.1: {address}"));
        let (port, rest) = rest.split_once('/').unwrap();
        let (prefix, token) = rest.split_once("/?token=").unwrap();
        assert_eq!((prefix.len(), token.len()), (32, 64), "{address}");
        let browser = Browser {
            port: port.parse().unwrap(),
            prefix: format!("/{prefix}"),
            cookie: None,
            csrf: String::new(),
        };
        (browser, token.to_string())
    }

    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// Spends the token: the cookie it sets, for this address's path only, is kept.
    fn open(&mut self, token: &str) {
        let host = self.host();
        let opened = self.get_as(&format!("/?token={token}"), &host, None);
        assert_eq!(
            (opened.status, opened.header("location")),
            (303, format!("{}/", self.prefix).as_str())
        );
        let cookie = opened.header("set-cookie");
        assert!(
            cookie.contains("HttpOnly")
                && cookie.contains("SameSite=Strict")
                && cookie.contains(&format!("Path={}", self.prefix)),
            "{cookie}"
        );
        self.cookie = Some(cookie.split(';').next().unwrap().to_string());
    }

    fn get_as(&self, target: &str, host: &str, cookie: Option<&str>) -> Got {
        let target = format!("{}{target}", self.prefix);
        let mut head = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n");
        if let Some(c) = cookie {
            head.push_str(&format!("Cookie: {c}\r\n"));
        }
        send(self.port, &head, "")
    }

    fn get(&mut self, target: &str) -> Got {
        let got = self.get_as(target, &self.host(), self.cookie.as_deref());
        assert_eq!(got.status, 200, "GET {target}: {}", got.body);
        if let Some(csrf) = between(&got.body, "name=\"csrf\" value=\"", "\"") {
            self.csrf = csrf.to_string();
        }
        got
    }

    fn post_raw(&self, path: &str, body: &str) -> Got {
        let head = format!(
            "POST {}{path} HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nOrigin: http://{}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
            self.prefix,
            self.host(),
            self.cookie.as_deref().unwrap_or_default(),
            self.host(),
            body.len()
        );
        send(self.port, &head, body)
    }

    /// A form the page sent, with its CSRF token; the page answers by sending the browser on.
    fn post(&self, path: &str, fields: &[(&str, &str)]) -> Got {
        let mut all = vec![("csrf", self.csrf.as_str())];
        all.extend_from_slice(fields);
        let got = self.post_raw(path, &form(&all));
        assert_eq!(got.status, 303, "POST {path}: {}", got.body);
        got
    }
}

fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let rest = &text[text.find(start)? + start.len()..];
    Some(&rest[..rest.find(end)?])
}

fn unescape(text: &str) -> String {
    text.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn settle_url(page: &str, fields: &[(&str, &str)]) -> String {
    let mut all = vec![("process", INVOICES)];
    all.extend_from_slice(fields);
    format!("/settle{page}?{}", form(&all))
}

/// The case ids a person's list page links to, in its order, each once.
fn listed(page: &str) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for rest in page.split("&amp;case=").skip(1) {
        let id = rest[..rest.find('"').unwrap()].to_string();
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

/// The golden frozen set in the store, and its predictions with 20 cases to settle: every case
/// that is not an audit case.
fn audit_with_twenty_to_settle(dir: &Path) -> (Audit, String) {
    let mut audit = Audit::new(&dir.join("audit"));
    audit.env.push(("CLEDION_AUDIT_KEY".into(), KEY.into()));
    audit.ok(&["init", "--name", "Review audit", "--window-end", WINDOW_END]);
    for kind in ["otel", "bedrock", "vertex"] {
        audit.append_config(&file_source(kind, kind));
    }
    audit.ok(&["read", "--offline"]);

    let engine = open_engine(&audit, KEY, "Review audit");
    let ids = insert_golden_set(&engine, INVOICES);
    drop(engine);
    let golden = Path::new(GOLDEN_1_1);

    let job = dir.join("job-out");
    std::fs::create_dir_all(&job).unwrap();
    let mut head: Value =
        serde_json::from_slice(&std::fs::read(golden.join("predictions.json")).unwrap()).unwrap();
    let audited: Vec<String> = serde_json::from_value(head["to_audit"].clone()).unwrap();
    let to_settle: Vec<&String> = ids.iter().filter(|id| !audited.contains(id)).collect();
    assert_eq!(to_settle.len(), 20);
    head["to_settle"] = serde_json::json!(to_settle);
    std::fs::write(
        job.join("predictions.json"),
        serde_json::to_vec_pretty(&head).unwrap(),
    )
    .unwrap();
    std::fs::copy(
        golden.join("predictions.jsonl"),
        job.join("predictions.jsonl"),
    )
    .unwrap();
    let imported = audit.ok(&[
        "answers",
        "import",
        "--process",
        INVOICES,
        "--from",
        job.to_str().unwrap(),
        "--offline",
    ]);
    assert_eq!(imported["two_person_cases"], 20, "{imported}");
    let id = imported["labelling_id"].as_str().unwrap().to_string();
    (audit, id)
}

#[cfg(unix)]
#[test]
fn a_card_is_confirmed_and_two_people_settle_20_cases_over_http() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut audit, labelling) = audit_with_twenty_to_settle(tmp.path());

    let mut child = Reaped(Some(
        audit
            .command(&["review", "--offline"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let stderr = child.0.as_mut().unwrap().stderr.take().unwrap();
    let (said, heard) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if said.send(line).is_err() {
                break;
            }
        }
    });
    let mut printed = Vec::new();
    for person in ["Person A", "Person B"] {
        let line = heard
            .recv_timeout(Duration::from_secs(60))
            .expect("the page prints an address for each person");
        let address = line
            .strip_prefix(&format!("the review page for {person}: "))
            .unwrap_or_else(|| panic!("{person}'s address: {line}"));
        printed.push(Browser::at(address));
    }
    let (mut second, second_token) = printed.pop().unwrap();
    let (mut browser, token) = printed.pop().unwrap();
    assert_ne!(browser.prefix, second.prefix);
    let port = browser.port;
    let host = browser.host();

    let refused = browser.get_as("/", &host, None);
    assert_eq!(refused.status, 401, "no token, no page");
    browser.open(&token);
    let again = browser.get_as(&format!("/?token={token}"), &host, None);
    assert_eq!(again.status, 401, "the token works once");
    let elsewhere = second.get_as("/", &host, browser.cookie.as_deref());
    assert_eq!(
        elsewhere.status, 401,
        "person A's cookie does not open person B's pages"
    );
    let rebound = browser.get_as(
        "/",
        &format!("attacker.example:{port}"),
        browser.cookie.as_deref(),
    );
    assert_eq!(rebound.status, 403, "a rebound name is refused");
    assert!(rebound
        .headers
        .iter()
        .all(|(k, _)| !k.to_ascii_lowercase().starts_with("access-control-")));
    assert!(rebound
        .header("content-security-policy")
        .contains("default-src 'self'"));
    audit.refused(&["map", "--offline"], 1, "audit_folder_busy");

    let processes = browser.get("/");
    assert!(processes.body.contains("doc-type-classify"));
    let docs = slug("doc-type-classify", DOCS);
    let card = format!("/card?{}", form(&[("process", DOCS)]));
    assert!(browser.get(&card).body.contains("no card yet"));
    let forged = browser.post_raw("/card/start", &form(&[("process", DOCS)]));
    assert_eq!(forged.status, 403, "a change without the CSRF token");
    browser.post("/card/start", &[("process", DOCS)]);
    let opened = browser.get(&card);
    let version = between(&opened.body, "name=\"card_version\" value=\"", "\"")
        .expect("the card's form carries its version")
        .to_string();
    browser.post(
        "/card/confirm",
        &[
            ("process", DOCS),
            ("card_version", &version),
            ("task", "Sort each incoming document into one of five types"),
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
            ("open_questions", ""),
        ],
    );
    let kept: Value =
        serde_json::from_slice(&std::fs::read(audit.path(&format!("cards/{docs}.json"))).unwrap())
            .unwrap();
    assert_eq!(kept["kind"], "cledion.audit_confirmed_card");
    assert_eq!(kept["card"]["status"], "confirmed");

    let overview = browser.get(&settle_url("", &[]));
    assert!(
        overview.body.contains("22 cases in one list"),
        "{}",
        overview.body
    );
    assert!(overview
        .body
        .contains("starting with the 20 that person B settles too"));

    browser.get(&settle_url("/person", &[]));
    browser.post(
        "/settle/role",
        &[("process", INVOICES), ("role", "accounts payable clerk")],
    );
    let first_list = listed(&browser.get(&settle_url("/person", &[])).body);
    assert_eq!(first_list.len(), 22);
    let mut own_answer = Value::Null;
    for (n, case) in first_list.iter().enumerate() {
        let page = browser.get(&settle_url("/case", &[("case", case)]));
        for name in [
            "frontier-model-a",
            "open-model-4b",
            "open-model-2b",
            "open-4b",
            "open-2b",
        ] {
            assert!(!page.body.contains(name), "the case page is blind: {name}");
        }
        let answer = if n == 2 {
            let shown =
                between(&page.body, "aria-describedby=\"own-hint\">", "</textarea>").unwrap();
            let mut own: Value = serde_json::from_str(&unescape(shown)).unwrap();
            own["vendor"] = "Example Supplier Z".into();
            own_answer = own.clone();
            vec![("choice", "neither".to_string()), ("own", own.to_string())]
        } else {
            vec![("choice", "0".to_string())]
        };
        let mut fields = vec![("process", INVOICES), ("case", case.as_str())];
        fields.extend(answer.iter().map(|(k, v)| (*k, v.as_str())));
        browser.post("/settle/answer", &fields);
    }
    let still_open = browser.get(&settle_url("", &[]));
    assert!(still_open.body.contains("Cases are still open"));

    second.open(&second_token);
    second.get(&settle_url("/person", &[]));
    second.post(
        "/settle/role",
        &[("process", INVOICES), ("role", "finance lead")],
    );
    let second_list = listed(&second.get(&settle_url("/person", &[])).body);
    assert_eq!(second_list.len(), 20);
    assert_eq!(second_list, first_list[..20], "the same 20 cases, first");
    for case in &second_list {
        let page = second.get(&settle_url("/case", &[("case", case)]));
        assert!(
            !page.body.contains(" checked"),
            "person B never sees person A's answer"
        );
        let options = page.body.matches("name=\"choice\" value=\"").count() - 1;
        let last = (options - 1).to_string();
        second.post(
            "/settle/answer",
            &[
                ("process", INVOICES),
                ("case", case.as_str()),
                ("choice", &last),
            ],
        );
    }
    let settled = browser.get(&settle_url("", &[]));
    assert!(settled.body.contains("Every case is settled."));
    browser.post("/settle/export", &[("process", INVOICES)]);

    let invoices = slug("invoice-extract", INVOICES);
    let labels = audit.path(&format!("labels/{invoices}/{labelling}"));
    let header: Value =
        serde_json::from_slice(&std::fs::read(labels.join("labels.json")).unwrap()).unwrap();
    assert_eq!(header["schema_version"], "1.1.0");
    assert_eq!(header["shown_blind"], true);
    let check = &header["two_person_check"];
    assert_eq!(
        (&check["first_role"], &check["second_role"]),
        (&"accounts payable clerk".into(), &"finance lead".into())
    );
    assert_eq!(check["cases"].as_array().unwrap().len(), 20);
    let lines = std::fs::read_to_string(labels.join("labels.jsonl")).unwrap();
    assert_eq!(lines.lines().count(), 22);
    assert!(lines
        .lines()
        .any(|l| { serde_json::from_str::<Value>(l).unwrap()["answer"] == own_answer }));

    let page = child.0.as_mut().unwrap();
    let sent = std::process::Command::new("kill")
        .args(["-INT", &page.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    // Still held by `Reaped`: if the page outlives its deadline, the panic kills and reaps it.
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = page.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "the page stops on Ctrl-C");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(status.code(), Some(130));
    let mut stdout = Vec::new();
    page.stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    let envelope: Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        (&envelope["command"], &envelope["error"]["code"]),
        (&"review".into(), &"interrupted".into())
    );
    reader.join().unwrap();
    let said: Vec<String> = heard.try_iter().collect();
    let logged: Vec<&String> = said.iter().filter(|l| l.starts_with("review: ")).collect();
    assert!(logged.len() > 100, "{} lines logged", logged.len());
    for line in &logged {
        let words: Vec<&str> = line.split(' ').collect();
        assert!(
            words.len() == 4
                && ["GET", "POST"].contains(&words[1])
                && words[2].starts_with('/')
                && !words[2].contains('?')
                && words[3].len() == 3
                && words[3].parse::<u16>().is_ok(),
            "a log line is the method, the path and the status: {line}"
        );
    }
    for line in &said {
        assert!(
            !line.contains(&token) && !line.contains(&second_token),
            "each token is printed once: {line}"
        );
        assert!(
            !line.contains("Supplier"),
            "no case text in the log: {line}"
        );
    }

    audit.ok(&["map", "--offline"]);
    let no_cledion = tmp.path().join("no-cledion");
    std::fs::create_dir_all(&no_cledion).unwrap();
    audit.path_env = Some(no_cledion.to_str().unwrap().to_string());
    audit.refused(
        &[
            "verdict",
            "--process",
            INVOICES,
            "--margin",
            "0.03",
            "--bar",
            "0.5",
            "--offline",
        ],
        1,
        "cledion_not_on_path",
    );
    let exchange: PathBuf = audit.path(&format!("verdicts/{invoices}/exchange-{labelling}"));
    for file in [
        "cases.jsonl",
        "manifest.json",
        "predictions.json",
        "labels.jsonl",
    ] {
        assert!(exchange.join(file).is_file(), "{file}");
    }
    match std::env::var_os("CLEDION_BIN") {
        Some(cledion) => {
            let checked = std::process::Command::new(cledion)
                .args(["contracts", "check"])
                .arg(&exchange)
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&checked.stdout);
            println!("cledion contracts check: {said}");
            assert!(
                checked.status.success(),
                "{said}\n{}",
                String::from_utf8_lossy(&checked.stderr)
            );
        }
        None => println!("CLEDION_BIN is not set: the contracts check of the labels is left out"),
    }
}
