//! The pages, each over the library code its command runs: the map's processes (`map`), the
//! card (`card draft --template`, `card confirm`), settling (`settle import`'s checks and
//! steps) and the labels 1.1 export (the engine's writer, as `settle import` calls it).
//!
//! Settling is blind: a case shows its input as the store holds it and the distinct answers in
//! the stored order, never a system's name or why the case is in the list. People are person A
//! (the first pass, every case) and person B (the second pass, the two-person cases), each at
//! their own desk: a desk's pages read and write its own person's pass only, so neither sees
//! the other's answers, and no page gives a figure about either. Under `content = "none"` the
//! settle pages refuse, as `settle queue` and `settle import` do.

use cledion_audit::map::facts::month_words;
use cledion_audit::page::esc;
use cledion_audit::report::per_day;
use cledion_db::ProcessCard;
use cledion_engine::{GivenAnswer, LabelCase, LabellingView, Pass};
use hyper::http::request::Parts;
use hyper::{Method, StatusCode};
use serde_json::Value;

use super::guard::{self, redirect, reply, Reply, Visit};
use super::held;
use crate::commands::settle::{self, Given};
use crate::commands::{card, content_needed, map, newest_answers, process, quoted, usd, Process};
use crate::failure::{refused, usage, Failure, Outcome};
use crate::records::{CardFile, CARD_KIND, VERSION};

const CSS: &str = include_str!("assets/review.css");
const JS: &str = include_str!("assets/review.js");

/// Every path the page answers; the log names no other.
pub const ROUTES: &[&str] = &[
    "/",
    "/assets/review.css",
    "/assets/review.js",
    "/card",
    "/card/start",
    "/card/save",
    "/card/confirm",
    "/settle",
    "/settle/person",
    "/settle/case",
    "/settle/role",
    "/settle/answer",
    "/settle/export",
];

/// What settling on the page does with the calls' content, for the refusal under
/// `content = "none"`.
const SETTLING: &str = "settling on the review page shows the cases' inputs and answers and \
                        stores people's answers";

const KINDS: &[(&str, &str)] = &[
    ("text", "text"),
    ("json", "JSON"),
    ("label", "a label"),
    ("other", "other"),
];
const ERROR_COSTS: &[(&str, &str)] = &[
    ("", "not set"),
    ("low", "low"),
    ("medium", "medium"),
    ("high", "high"),
];
const DATA_RIGHTS: &[(&str, &str)] = &[
    ("unknown", "unknown"),
    ("allowed", "allowed"),
    ("restricted", "restricted"),
];

/// A query or a form's fields; the first of a name given twice counts.
struct Form(Vec<(String, String)>);

impl Form {
    fn parse(bytes: &[u8]) -> Form {
        Form(url::form_urlencoded::parse(bytes).into_owned().collect())
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// A field's text with a browser's line ends made `\n`.
    fn text(&self, name: &str) -> String {
        self.get(name).unwrap_or_default().replace("\r\n", "\n")
    }
}

pub fn respond(v: &Visit, parts: &Parts, body: &[u8]) -> Reply {
    let _one = held(&v.app.work);
    let path = v.path.as_str();
    let done = if parts.method == Method::POST {
        let form = Form::parse(body);
        if let Some(refusal) = guard::csrf(v.desk, form.get("csrf")) {
            return refusal;
        }
        settling_allowed(v, path).and_then(|()| match path {
            "/card/start" => start_card(v, &form),
            "/card/save" => save_card(v, &form),
            "/card/confirm" => confirm_card(v, &form),
            "/settle/role" => set_role(v, &form),
            "/settle/answer" => answer(v, &form),
            "/settle/export" => export(v, &form),
            _ => Ok(not_found()),
        })
    } else {
        let query = Form::parse(parts.uri.query().unwrap_or_default().as_bytes());
        settling_allowed(v, path).and_then(|()| match path {
            "/" => processes(v),
            "/assets/review.css" => Ok(reply(StatusCode::OK, "text/css; charset=utf-8", CSS)),
            "/assets/review.js" => Ok(reply(StatusCode::OK, "text/javascript; charset=utf-8", JS)),
            "/card" => card_page(v, &query),
            "/settle" => settle_page(v, &query),
            "/settle/person" => person_page(v, &query),
            "/settle/case" => case_page(v, &query),
            _ => Ok(not_found()),
        })
    };
    done.unwrap_or_else(|failure| failed(v, &failure))
}

/// The settle pages refuse under `content = "none"`, with the command line's refusal.
fn settling_allowed(v: &Visit, path: &str) -> Outcome<()> {
    if path == "/settle" || path.starts_with("/settle/") {
        content_needed(&v.app.audit.config, SETTLING)?;
    }
    Ok(())
}

fn not_found() -> Reply {
    guard::refusal(
        StatusCode::NOT_FOUND,
        "not_found",
        "the page has no such address",
    )
}

fn page(v: &Visit, status: StatusCode, title: &str, body: &str) -> Reply {
    let html = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title} · {audit}</title><link rel=\"stylesheet\" href=\"{css}\">\
         <script src=\"{js}\" defer></script></head><body>\
         <header><a href=\"{home}\">{audit}</a> <span>review page, {person}</span></header>\
         <main>{body}</main><footer>Figures here are per process and per list, never per \
         person.</footer></body></html>\n",
        title = esc(title),
        audit = esc(&v.app.audit.config.name),
        css = esc(&v.desk.at("/assets/review.css")),
        js = esc(&v.desk.at("/assets/review.js")),
        home = esc(&v.desk.at("/")),
        person = v.desk.person.name(),
    );
    reply(status, "text/html; charset=utf-8", html)
}

fn ok(v: &Visit, title: &str, body: &str) -> Outcome<Reply> {
    Ok(page(v, StatusCode::OK, title, body))
}

/// A refusal of the library code, as the command line gives it: its code and its sentence.
fn failed(v: &Visit, failure: &Failure) -> Reply {
    let status = match failure {
        Failure::Refused { .. } => StatusCode::CONFLICT,
        Failure::Usage { .. } => StatusCode::BAD_REQUEST,
        Failure::Unexpected { .. } => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let body = format!(
        "<h1>Not done: <code>{}</code></h1><p>{}</p><p>Go back to keep what you typed, or to \
         <a href=\"{}\">the processes</a>.</p>",
        esc(failure.code()),
        esc(&failure.to_string()),
        esc(&v.desk.at("/")),
    );
    page(v, status, "Not done", &body)
}

/// A path of the desk's pages with its query, percent-encoded, as a Location header takes it.
fn address(v: &Visit, path: &str, params: &[(&str, &str)]) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    format!("{}?{query}", v.desk.at(path))
}

/// A link's `href`, escaped for the page.
fn href(v: &Visit, path: &str, params: &[(&str, &str)]) -> String {
    esc(&address(v, path, params))
}

/// A form's opening tag, posting to a path of the desk's pages.
fn form_to(v: &Visit, path: &str, class: &str) -> String {
    format!(
        "<form method=\"post\" action=\"{}\"{}>",
        esc(&v.desk.at(path)),
        if class.is_empty() {
            String::new()
        } else {
            format!(" class=\"{class}\"")
        }
    )
}

/// A textarea holding `text`. The parser drops one newline right after the opening tag, so one
/// is written there, and a text that starts with its own newline keeps it.
pub fn textarea(attributes: &str, text: &str) -> String {
    format!("<textarea {attributes}>\n{}</textarea>", esc(text))
}

/// The CSRF token and `fields` as a form's hidden inputs.
fn hidden(v: &Visit, fields: &[(&str, &str)]) -> String {
    let mut out = format!(
        "<input type=\"hidden\" name=\"csrf\" value=\"{}\">",
        v.desk.csrf.as_str()
    );
    for (name, value) in fields {
        out.push_str(&format!(
            "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
            esc(value)
        ));
    }
    out
}

/// A value as JSON, laid out for a person to read.
fn json_text<T: serde::Serialize + ?Sized>(value: &T) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

/// The page's advice when a command must run: the page holds the folder, so it stops first.
fn stop_and_run(command: &str) -> String {
    format!(
        "stop this page (Ctrl-C where cledion-audit review runs), run <code>{command}</code>, \
         then start cledion-audit review again"
    )
}

fn process_of(v: &Visit, form: &Form) -> Outcome<Process> {
    let given = form
        .get("process")
        .filter(|g| !g.is_empty())
        .ok_or_else(|| usage("process_missing", "name the process"))?;
    process(&v.app.engine, given)
}

fn processes(v: &Visit) -> Outcome<Reply> {
    let app = v.app;
    let (map, _, hours) = map::build(&app.audit, &app.engine)?;
    let inv = &map.inventory;
    if inv.processes.is_empty() {
        let body = format!(
            "<h1>Processes</h1><p>No AI process in the window yet: {}.</p>",
            stop_and_run("cledion-audit read")
        );
        return ok(v, "Processes", &body);
    }
    let settling = settling_allowed(v, "/settle").is_ok();
    let mut rows = String::new();
    for p in &inv.processes {
        let settle = if !settling || app.engine.labellings(&p.key)?.is_empty() {
            String::new()
        } else {
            format!(
                "<a href=\"{}\">Settle</a>",
                href(v, "/settle", &[("process", &p.key)])
            )
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td><code>{}</code></td><td class=\"n\">{}</td>\
             <td class=\"n\">{}</td><td>{}</td><td><a href=\"{}\">Card</a></td><td>{settle}</td>\
             </tr>",
            esc(&p.label),
            esc(&p.key),
            esc(&per_day(p.requests_per_day)),
            esc(&usd(map::a_month(p.monthly_cost_usd, hours))),
            esc(p.card_status.as_deref().unwrap_or("none")),
            href(v, "/card", &[("process", &p.key)]),
        ));
    }
    let body = format!(
        "<h1>Processes</h1><p class=\"meta\">{} days ending {}: {} calls across {} processes{}.\
         </p><table><thead><tr><th>Process</th><th>Key</th><th>Calls a day</th>\
         <th>Cost a month ({})</th><th>Card</th><th></th><th></th></tr></thead>\
         <tbody>{rows}</tbody></table>",
        inv.window_days,
        esc(&map.window_end),
        inv.traces,
        inv.processes.len(),
        map::observed(inv).map_or_else(String::new, |o| esc(&format!(
            "; calls {}",
            map::observed_words(&o, inv.covered_days)
        ))),
        esc(&month_words(hours))
    );
    ok(v, "Processes", &body)
}

fn select(name: &str, choices: &[(&str, &str)], current: &str) -> String {
    let mut out = format!("<select name=\"{name}\" id=\"{name}\">");
    let mut found = false;
    for (value, shown) in choices {
        let selected = if *value == current {
            found = true;
            " selected"
        } else {
            ""
        };
        out.push_str(&format!(
            "<option value=\"{}\"{selected}>{}</option>",
            esc(value),
            esc(shown)
        ));
    }
    if !found {
        out.push_str(&format!(
            "<option value=\"{0}\" selected>{0}</option>",
            esc(current)
        ));
    }
    out.push_str("</select>");
    out
}

fn card_page(v: &Visit, query: &Form) -> Outcome<Reply> {
    let app = v.app;
    let p = process_of(v, query)?;
    let label = cledion_traces::process_label(&p.key);
    let Some(card) = app.engine.card(&p.key)? else {
        let draft = format!(
            "cledion-audit card draft --process {} --provider &lt;provider&gt; --model \
             &lt;model&gt;",
            esc(&quoted(&p.key))
        );
        let body = format!(
            "<h1>Card: {}</h1><p><code>{}</code></p><p>This process has no card yet.</p>\
             {}{}<button type=\"submit\">Start a blank card</button></form><p class=\"meta\">To \
             have a model draft it instead, {}.</p>",
            esc(&label),
            esc(&p.key),
            form_to(v, "/card/start", ""),
            hidden(v, &[("process", &p.key)]),
            stop_and_run(&draft),
        );
        return ok(v, "Card", &body);
    };
    let kept = app.audit.folder.card(&p.slug);
    let status = if card.status == "confirmed" && kept.is_file() {
        format!(
            "<p>Confirmed {}; kept as <code>{}</code>. A change is saved as a draft until it is \
             confirmed again.</p>",
            esc(card.confirmed_at.as_deref().unwrap_or_default()),
            esc(&app.audit.folder.rel(&kept))
        )
    } else {
        format!(
            "<p>A {} card, drafted with {}. Fill it in, save it, and confirm it when it is \
             whole.</p>",
            esc(&card.status),
            esc(card.drafted_with.as_deref().unwrap_or("a template"))
        )
    };
    let body = format!(
        "<h1>Card: {}</h1><p><code>{}</code></p>{status}{}",
        esc(&label),
        esc(&p.key),
        card_form(v, &p, &card)
    );
    ok(v, "Card", &body)
}

fn card_form(v: &Visit, p: &Process, card: &ProcessCard) -> String {
    format!(
        "{form}{hidden}\
         <label for=\"task\">Task</label>{task}\
         <label for=\"input_kind\">Input</label>{input_kind}\
         <label for=\"output_kind\">Output</label>{output_kind}\
         <label for=\"input_fields\">Input fields (JSON)</label>{input_fields}\
         <label for=\"output_fields\">Output fields (JSON)</label>{output_fields}\
         <label for=\"rules\">Rules the output follows (JSON)</label>{rules}\
         <label for=\"error_cost\">What a wrong answer costs</label>{error_cost}\
         <label for=\"error_cost_note\">Why</label><input name=\"error_cost_note\" \
         id=\"error_cost_note\" value=\"{error_cost_note}\">\
         <label for=\"labelers\">Who can tell a right answer (a role, never a name)</label>\
         <input name=\"labelers\" id=\"labelers\" value=\"{labelers}\">\
         <label for=\"data_rights\">May the cases be used to measure and train</label>\
         {data_rights}\
         <label for=\"data_rights_note\">On what grounds</label><input \
         name=\"data_rights_note\" id=\"data_rights_note\" value=\"{data_rights_note}\">\
         <label class=\"check\"><input type=\"checkbox\" name=\"users_are_subjects\" \
         value=\"yes\"{subjects}> The users in the traces are the people the data is about\
         </label>\
         <label for=\"open_questions\">Open questions, one a line</label>{questions}\
         <div class=\"actions\"><button type=\"submit\">Save</button> <button type=\"submit\" \
         formaction=\"{confirm}\" data-ask=\"Confirm this card? It is written to cards/.\">\
         Confirm</button></div></form>",
        form = form_to(v, "/card/save", "card"),
        hidden = hidden(
            v,
            &[
                ("process", &p.key),
                ("card_version", &card_version(Some(card)))
            ]
        ),
        task = textarea("name=\"task\" id=\"task\" rows=\"3\"", &card.task),
        input_kind = select("input_kind", KINDS, &card.input_kind),
        output_kind = select("output_kind", KINDS, &card.output_kind),
        input_fields = textarea(
            "name=\"input_fields\" id=\"input_fields\" rows=\"6\" class=\"code\"",
            &json_text(&card.input_fields)
        ),
        output_fields = textarea(
            "name=\"output_fields\" id=\"output_fields\" rows=\"8\" class=\"code\"",
            &json_text(&card.output_fields)
        ),
        rules = textarea(
            "name=\"rules\" id=\"rules\" rows=\"6\" class=\"code\"",
            &json_text(&card.rules)
        ),
        confirm = esc(&v.desk.at("/card/confirm")),
        error_cost = select(
            "error_cost",
            ERROR_COSTS,
            card.error_cost.as_deref().unwrap_or_default()
        ),
        error_cost_note = esc(&card.error_cost_note),
        labelers = esc(&card.labelers),
        data_rights = select("data_rights", DATA_RIGHTS, &card.data_rights),
        data_rights_note = esc(&card.data_rights_note),
        subjects = if card.users_are_subjects {
            " checked"
        } else {
            ""
        },
        questions = textarea(
            "name=\"open_questions\" id=\"open_questions\" rows=\"4\"",
            &card.open_questions.join("\n")
        ),
    )
}

/// The card file the form makes: what `card confirm` reads, with the same members.
fn card_file(p: &Process, form: &Form) -> Outcome<CardFile> {
    fn list<T: serde::de::DeserializeOwned>(
        form: &Form,
        name: &str,
        what: &str,
    ) -> Outcome<Vec<T>> {
        let text = form.text(name);
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&text).map_err(|_| {
            refused(
                "card_file_invalid",
                format!("{what} are not a JSON list in the card's shape"),
            )
        })
    }
    Ok(CardFile {
        schema_version: VERSION.into(),
        kind: CARD_KIND.into(),
        process_key: p.key.clone(),
        task: form.text("task"),
        input_kind: form.text("input_kind"),
        output_kind: form.text("output_kind"),
        input_fields: list(form, "input_fields", "the input fields")?,
        output_fields: list(form, "output_fields", "the output fields")?,
        rules: list(form, "rules", "the rules")?,
        error_cost: Some(form.text("error_cost")).filter(|v| !v.is_empty()),
        error_cost_note: form.text("error_cost_note"),
        labelers: form.text("labelers"),
        data_rights: form.text("data_rights"),
        data_rights_note: form.text("data_rights_note"),
        users_are_subjects: form.get("users_are_subjects") == Some("yes"),
        open_questions: form
            .text("open_questions")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect(),
    })
}

fn card_address(v: &Visit, p: &Process) -> String {
    address(v, "/card", &[("process", &p.key)])
}

fn start_card(v: &Visit, form: &Form) -> Outcome<Reply> {
    let app = v.app;
    let p = process_of(v, form)?;
    let existing = app.engine.card(&p.key)?;
    let card = card::stored_or_blank(&app.engine, &p, existing)?;
    card::write_draft(&app.audit.folder, &p, &card)?;
    Ok(redirect(&card_address(v, &p)))
}

/// Stores the form's card and rewrites its file under `drafts/`, as `card draft --template`
/// writes it for a stored card, so the file never holds less than the store.
fn save_card(v: &Visit, form: &Form) -> Outcome<Reply> {
    let app = v.app;
    let p = process_of(v, form)?;
    let card = card::save_file(&app.engine, &p, &card_file(&p, form)?)?;
    card::write_draft(&app.audit.folder, &p, &card)?;
    Ok(redirect(&card_address(v, &p)))
}

/// The stored card's version, carried in its form: the digest of the card as stored.
fn card_version(card: Option<&ProcessCard>) -> String {
    card.map(|c| cledion_audit::sha_hex(&serde_json::to_vec(c).unwrap_or_default()))
        .unwrap_or_default()
}

/// Confirms the form's card, then rewrites its draft file from the store, a refused confirmation
/// included: the card is saved before its completeness is checked. A form made before the card
/// last changed is refused first, so a stale tab never confirms what that change replaced.
fn confirm_card(v: &Visit, form: &Form) -> Outcome<Reply> {
    let app = v.app;
    let p = process_of(v, form)?;
    let stored = app.engine.card(&p.key)?;
    if form.get("card_version").unwrap_or_default() != card_version(stored.as_ref()) {
        return Err(refused(
            "card_changed",
            "the card changed after this page was opened: open the card again, which shows it as \
             stored, then confirm",
        ));
    }
    let confirmed = card::confirm_file(&app.audit, &app.engine, &p, &card_file(&p, form)?);
    if let Some(card) = app.engine.card(&p.key)? {
        card::write_draft(&app.audit.folder, &p, &card)?;
    }
    confirmed?;
    Ok(redirect(&card_address(v, &p)))
}

/// One of the two people settling a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Person {
    A,
    B,
}

impl Person {
    fn pass(self) -> Pass {
        match self {
            Person::A => Pass::First,
            Person::B => Pass::Second,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Person::A => "Person A",
            Person::B => "Person B",
        }
    }

    fn role(self, view: &LabellingView) -> Option<&str> {
        match self {
            Person::A => view.first_role.as_deref(),
            Person::B => view.second_role.as_deref(),
        }
    }

    /// This person's own answer to a case; the other person's is never read here.
    fn given(self, case: &LabelCase) -> Option<&GivenAnswer> {
        match self {
            Person::A => case.first.as_ref(),
            Person::B => case.second.as_ref(),
        }
    }

    /// This person's list, in the stored order: the two-person cases come first.
    fn cases(self, view: &LabellingView) -> Vec<&LabelCase> {
        settle::pass_cases(view, self.pass())
    }

    /// A case of this person's list by its id, with its place in it. A case outside the list is
    /// refused alike whether the other list holds it or not: the page says nothing of that list.
    fn case<'a>(self, view: &'a LabellingView, id: &str) -> Outcome<(usize, &'a LabelCase)> {
        self.cases(view)
            .into_iter()
            .enumerate()
            .find(|(_, c)| c.case_id == id)
            .ok_or_else(|| refused("label_case_unknown", "that case is not in your list"))
    }
}

/// Where the page names a person's role, for its refusal when none is named.
const ON_THE_LIST: &str = "on your list's page";

fn case_address(v: &Visit, p: &Process, case_id: &str) -> String {
    address(v, "/settle/case", &[("process", &p.key), ("case", case_id)])
}

fn person_address(v: &Visit, p: &Process) -> String {
    address(v, "/settle/person", &[("process", &p.key)])
}

fn settle_address(v: &Visit, p: &Process) -> String {
    address(v, "/settle", &[("process", &p.key)])
}

fn case_id(form: &Form) -> Outcome<&str> {
    form.get("case")
        .ok_or_else(|| usage("case_missing", "name the case"))
}

fn settle_page(v: &Visit, query: &Form) -> Outcome<Reply> {
    let app = v.app;
    let p = process_of(v, query)?;
    let view = newest_answers(&app.engine, &p)?;
    let label = cledion_traces::process_label(&p.key);
    let labels = app.audit.folder.labels(&p.slug, &view.id);
    let written = if settle::labels_current(&app.audit.folder, &view) {
        format!(
            "<p>Labels 1.1 written to <code>{}</code>.</p>",
            esc(&app.audit.folder.rel(&labels))
        )
    } else {
        String::new()
    };
    let state = if settle::complete(&view) {
        format!(
            "<p>Every case is settled.</p>{written}{}{}<button type=\"submit\" data-ask=\"Write \
             the labels under labels/?\">Write the labels</button></form>",
            form_to(v, "/settle/export", ""),
            hidden(v, &[("process", &p.key)])
        )
    } else {
        format!("<p>Cases are still open: each person finishes their list.</p>{written}")
    };
    let body = format!(
        "<h1>Settle: {}</h1><p><code>{}</code></p><p>{} cases in one list: cases the answers \
         disagree on, audit cases and sampled cases, mixed. Each case shows its input and the \
         answers given, in a blind order: no system is named. Person A settles every case, \
         starting with the {} that person B settles too, apart, each at their own address; \
         neither sees the other's answers. When no answer shown is right, choose neither and \
         write the right one.</p><p class=\"people\">You are {}: <a href=\"{}\">your list</a>\
         </p>{state}",
        esc(&label),
        esc(&p.key),
        view.cases.len(),
        view.two_person_cases,
        v.desk.person.name(),
        esc(&person_address(v, &p)),
    );
    ok(v, "Settle", &body)
}

fn person_page(v: &Visit, query: &Form) -> Outcome<Reply> {
    let p = process_of(v, query)?;
    let who = v.desk.person;
    let view = newest_answers(&v.app.engine, &p)?;
    let role = who.role(&view);
    let role_form = format!(
        "{}{}<label for=\"role\">Your role (a job title, never a name)</label><input name=\"role\" \
         id=\"role\" maxlength=\"60\" required value=\"{}\"><button type=\"submit\">Save the role\
         </button></form>",
        form_to(v, "/settle/role", "role"),
        hidden(v, &[("process", &p.key)]),
        esc(role.unwrap_or_default())
    );
    let list = if role.is_none() {
        "<p>Name your role to start.</p>".to_string()
    } else {
        let cases = who.cases(&view);
        let mut items = String::new();
        for (i, case) in cases.iter().enumerate() {
            items.push_str(&format!(
                "<li><a href=\"{}\">Case {}</a> <span class=\"state\">{}</span></li>",
                esc(&case_address(v, &p, &case.case_id)),
                i + 1,
                if who.given(case).is_some() {
                    "answered"
                } else {
                    "open"
                }
            ));
        }
        let next = match cases.iter().find(|c| who.given(c).is_none()) {
            Some(c) => format!(
                "<p><a class=\"button\" href=\"{}\">Next open case</a></p>",
                esc(&case_address(v, &p, &c.case_id))
            ),
            None => format!(
                "<p>Your list is done. <a href=\"{}\">Back to the list's page</a></p>",
                esc(&settle_address(v, &p))
            ),
        };
        format!("{next}<ol class=\"cases\">{items}</ol>")
    };
    let body = format!(
        "<h1>{}</h1><p><a href=\"{}\">{}</a></p>{role_form}{list}",
        who.name(),
        esc(&settle_address(v, &p)),
        esc(&cledion_traces::process_label(&p.key)),
    );
    ok(v, who.name(), &body)
}

/// Whether a case's answers are texts: then an own answer is a text, else JSON.
fn texts(case: &LabelCase) -> bool {
    case.options.iter().all(Value::is_string)
}

/// An answer as the form shows it: a text as it is where the answers are texts, else JSON.
fn shown(v: &Value, texts: bool) -> String {
    match v {
        Value::String(s) if texts => s.clone(),
        _ => json_text(v),
    }
}

fn case_page(v: &Visit, query: &Form) -> Outcome<Reply> {
    let p = process_of(v, query)?;
    let who = v.desk.person;
    let view = newest_answers(&v.app.engine, &p)?;
    let cases = who.cases(&view);
    let (i, case) = who.case(&view, case_id(query)?)?;
    let given = who.given(case);
    let chosen = given
        .filter(|g| !g.neither)
        .and_then(|g| case.options.iter().position(|o| *o == g.answer));
    let neither = given.is_some_and(|g| g.neither);
    let texts = texts(case);
    let own = match given.filter(|g| g.neither) {
        Some(g) => shown(&g.answer, texts),
        None => case
            .options
            .first()
            .map(|o| shown(o, texts))
            .unwrap_or_default(),
    };
    let checked = |yes: bool| if yes { " checked" } else { "" };
    let mut options = String::new();
    for (j, option) in case.options.iter().enumerate() {
        options.push_str(&format!(
            "<label class=\"option\"><input type=\"radio\" name=\"choice\" value=\"{j}\"{}>\
             <pre>{}</pre></label>",
            checked(chosen == Some(j)),
            esc(&json_text(option))
        ));
    }
    let nav = |k: Option<&&LabelCase>, text: &str| {
        k.map(|c| {
            format!(
                "<a href=\"{}\">{text}</a>",
                esc(&case_address(v, &p, &c.case_id))
            )
        })
        .unwrap_or_default()
    };
    let body = format!(
        "<h1>{}: case {} of {}</h1><p><a href=\"{}\">Back to the list</a></p>\
         <h2>Input</h2><pre class=\"input\">{}</pre>\
         <h2>Which answer is right?</h2>{}{}{options}<label class=\"option\"><input type=\"radio\" \
         name=\"choice\" value=\"neither\"{}> Neither: the right answer is the one below</label>\
         <label for=\"own\">The right answer, when none shown is</label>{}\
         <p class=\"meta\" id=\"own-hint\">{}</p>\
         <div class=\"actions\"><button type=\"submit\">Save and go on</button></div></form>\
         <p class=\"nav\">{} {}</p>",
        who.name(),
        i + 1,
        cases.len(),
        esc(&person_address(v, &p)),
        esc(&json_text(&case.input)),
        form_to(v, "/settle/answer", "answer"),
        hidden(v, &[("process", &p.key), ("case", &case.case_id)]),
        checked(neither),
        textarea(
            "name=\"own\" id=\"own\" rows=\"8\" class=\"code\" aria-describedby=\"own-hint\"",
            &own
        ),
        if texts {
            "Write it as text."
        } else {
            "Write it as JSON with the same members as the answers shown."
        },
        nav(i.checked_sub(1).and_then(|k| cases.get(k)), "Previous case"),
        nav(cases.get(i + 1), "Next case"),
    );
    ok(v, who.name(), &body)
}

/// Names the desk's person's role, then rewrites the labels once every case is settled, as
/// `settle import` does; the old labels go first, so a failed rewrite leaves none.
fn set_role(v: &Visit, form: &Form) -> Outcome<Reply> {
    let app = v.app;
    let p = process_of(v, form)?;
    let view = newest_answers(&app.engine, &p)?;
    let role = settle::role_given(form.get("role"), ON_THE_LIST)?;
    settle::roles_differ(&view, [(v.desk.person.pass(), role.as_str())])?;
    settle::withdraw_labels(&app.audit.folder, &view)?;
    settle::set_role(&app.engine, &view.id, v.desk.person.pass(), &role)?;
    settle::export_when_complete(&app.audit.folder, &app.engine, &view.id)?;
    Ok(redirect(&person_address(v, &p)))
}

/// A person's own answer, in the shape of the answers shown: a text where they are texts.
fn own_answer(case: &LabelCase, text: &str) -> Outcome<Value> {
    if texts(case) {
        return Ok(Value::String(text.to_string()));
    }
    serde_json::from_str(text).map_err(|_| {
        refused(
            "own_answer_invalid",
            "the own answer is not JSON with the members of the answers shown",
        )
    })
}

/// Stores the desk's person's answer to a case, then rewrites the labels once every case is
/// settled, as `settle import` does. The old labels go first, so the labels never hold an answer
/// the store no longer holds, even when the rewrite fails.
fn answer(v: &Visit, form: &Form) -> Outcome<Reply> {
    let app = v.app;
    let p = process_of(v, form)?;
    let who = v.desk.person;
    let view = newest_answers(&app.engine, &p)?;
    if who.role(&view).is_none() {
        return Err(settle::role_missing(ON_THE_LIST));
    }
    // The person's own list and the answer's shape are checked before the labels are withdrawn.
    let (_, case) = who.case(&view, case_id(form)?)?;
    let given = match form.get("choice") {
        Some("neither") => Given::Own(own_answer(case, &form.text("own"))?),
        Some(i) => Given::Choice(i.parse().map_err(|_| settle::choice_out_of_range())?),
        None => {
            return Err(refused(
                "answer_missing",
                "choose one of the answers shown, or neither",
            ))
        }
    };
    let label = settle::label(&view.id, case, who.pass(), given)?;
    settle::withdraw_labels(&app.audit.folder, &view)?;
    app.engine.put_label(&label)?;
    let case_id = case.case_id.clone();
    let (view, _) = settle::export_when_complete(&app.audit.folder, &app.engine, &view.id)?;
    let cases = who.cases(&view);
    let at = cases.iter().position(|c| c.case_id == case_id).unwrap_or(0);
    let next = cases
        .iter()
        .skip(at + 1)
        .chain(cases.iter().take(at))
        .find(|c| who.given(c).is_none());
    Ok(redirect(&match next {
        Some(c) => case_address(v, &p, &c.case_id),
        None => person_address(v, &p),
    }))
}

fn export(v: &Visit, form: &Form) -> Outcome<Reply> {
    let app = v.app;
    let p = process_of(v, form)?;
    let view = newest_answers(&app.engine, &p)?;
    let (_, written) = settle::export_when_complete(&app.audit.folder, &app.engine, &view.id)?;
    written.ok_or_else(|| {
        refused(
            "cases_open",
            "cases are still open: each person finishes their list first",
        )
    })?;
    Ok(redirect(&settle_address(v, &p)))
}
