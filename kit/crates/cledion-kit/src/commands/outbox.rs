//! `outbox`: every file under `testsets/` that would leave, with its size and SHA-256, and short
//! previews of three cases of each set.

use std::path::Path;

use std::collections::BTreeMap;

use cledion_redact::{find_personal, find_secrets, Kind as Found, Span};
use serde_json::{json, Map, Value};

use crate::commands::Audit;
use crate::failure::{cannot_read, Outcome};
use crate::folder::{size_and_sha256, walk, Kind};
use crate::Done;

const SAMPLES_PER_SET: usize = 3;
const SAMPLE_CHARS: usize = 240;

fn cut_short(text: &str) -> String {
    let mut out: String = text.chars().take(SAMPLE_CHARS).collect();
    if text.chars().count() > SAMPLE_CHARS {
        out.push_str(" [...]");
    }
    out
}

/// A preview on one line, for the plain output: each line break and other control character
/// written as its escape (`\n`), so one preview never runs into the next. The JSON keeps the
/// text as it is.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// A sample's text as it is shown: a secret a set frozen before still holds is masked, so the
/// outbox never prints it; the warnings count it.
fn shown(text: &str) -> String {
    cledion_redact::redact_text(text, cledion_redact::PrivacyLevel::Standard).text
}

/// Previews of the first, middle and last case of a cases file: each case's id, and its input and
/// reference as they are in it but for a secret, cut at [`SAMPLE_CHARS`] characters and marked
/// ` [...]` when cut. The files listed hold the cases whole.
fn samples(file: &str, text: &str) -> Vec<Value> {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let mut picks = vec![0, lines.len() / 2, lines.len().saturating_sub(1)];
    picks.dedup();
    picks
        .into_iter()
        .take(SAMPLES_PER_SET)
        .filter_map(|i| {
            let line = lines.get(i)?;
            let id = serde_json::from_str::<Value>(line).ok()?["id"]
                .as_str()
                .map(str::to_string);
            let (_, input, reference) = cledion_datasets::testset::preview_parts(line)?;
            Some(json!({
                "file": file,
                "case_id": id,
                "input": cut_short(&shown(&input)),
                "reference": cut_short(&shown(&reference)),
            }))
        })
        .collect()
}

/// What a strict redaction pass still finds in `text`: secrets by kind, email addresses, phone
/// numbers. A number the phone rule reads as a phone number counts as one only, not also as the
/// card or IBAN its digits may pass for.
fn found_kinds(text: &str) -> (BTreeMap<Found, usize>, usize, usize) {
    let personal = find_personal(text);
    let count = |kind: Found| personal.iter().filter(|s| s.kind == kind).count();
    let phones: Vec<&Span> = personal.iter().filter(|s| s.kind == Found::Phone).collect();
    let mut secrets = BTreeMap::new();
    for s in find_secrets(text) {
        let number = text[s.start..s.end]
            .chars()
            .all(|c| c.is_ascii_digit() || !c.is_alphanumeric());
        if number && phones.iter().any(|p| p.start < s.end && s.start < p.end) {
            continue;
        }
        *secrets.entry(s.kind).or_insert(0) += 1;
    }
    (secrets, count(Found::Email), count(Found::Phone))
}

/// [`found_kinds`] with the secrets summed.
#[cfg(test)]
fn found(text: &str) -> (usize, usize, usize) {
    let (secrets, emails, phones) = found_kinds(text);
    (secrets.values().sum(), emails, phones)
}

/// A case's fields the tool writes itself, never from a call's text: the case's id, its group, its
/// time and the source's trace and span ids. Random-looking as they are, they are no keys.
const OWN_FIELDS: [&str; 4] = ["id", "group", "started_at", "source"];

/// The texts of one case a strict pass reads, as the store and `freeze` redact a value: each
/// member of its content alone (`"key": value`), a `{"name": …, "value": …}` pair and a list's
/// item after a short one as one, and never the tool's own fields.
fn case_texts(case: &Map<String, Value>) -> Vec<String> {
    let mut out = Vec::new();
    for (key, value) in case {
        if !OWN_FIELDS.contains(&key.as_str()) {
            texts(Some(key), value, &mut out);
        }
    }
    out
}

fn texts(key: Option<&str>, value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            let label = ["name", "key"]
                .iter()
                .find_map(|k| map.get(*k))
                .and_then(Value::as_str);
            for (k, v) in map {
                let k = match label {
                    Some(label) if k == "value" => label,
                    _ => k.as_str(),
                };
                texts(Some(k), v, out);
            }
        }
        Value::Array(items) => {
            // A list's short item labels the one after it, as `["--token", "<value>"]` does.
            let mut before: Option<&str> = None;
            for item in items {
                let label = before.filter(|b| b.len() <= 64 && !b.contains(char::is_whitespace));
                texts(label.or(key), item, out);
                before = item.as_str();
            }
        }
        Value::Null | Value::Bool(_) => {}
        scalar => out.push(match key {
            Some(k) => format!("{}: {scalar}", Value::String(k.to_string())),
            None => scalar.to_string(),
        }),
    }
}

/// What a strict pass still finds in a cases file: in each case's content, read as
/// [`case_texts`] gives it; a line that is no JSON object is read whole.
fn found_in_cases(text: &str) -> (BTreeMap<Found, usize>, usize, usize) {
    let mut secrets: BTreeMap<Found, usize> = BTreeMap::new();
    let (mut emails, mut phones) = (0, 0);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let texts = match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(case)) => case_texts(&case),
            _ => vec![line.to_string()],
        };
        for t in texts {
            let (kinds, e, p) = found_kinds(&t);
            for (kind, n) in kinds {
                *secrets.entry(kind).or_insert(0) += n;
            }
            emails += e;
            phones += p;
        }
    }
    (secrets, emails, phones)
}

/// A secret kind as `found.secret_kinds` names it.
fn kind_key(kind: Found) -> &'static str {
    match kind {
        Found::Card => "card",
        Found::Iban => "iban",
        Found::Token => "token",
        Found::ApiKey => "api_key",
        Found::ConnectionString => "connection_string",
        Found::PrivateKey => "private_key",
        Found::Password => "password",
        Found::Email => "email",
        Found::Phone => "phone",
        Found::Unsure => "unsure",
    }
}

/// A count and what it counts, in words: `1 API key`, `3 card numbers`.
fn counted(n: usize, kind: Found) -> String {
    let (one, many) = match kind {
        Found::Card => ("card number", "card numbers"),
        Found::Iban => ("IBAN", "IBANs"),
        Found::Token => ("token", "tokens"),
        Found::ApiKey => ("API key", "API keys"),
        Found::ConnectionString => ("connection string", "connection strings"),
        Found::PrivateKey => ("private key", "private keys"),
        Found::Password => ("password", "passwords"),
        Found::Email => ("email address", "email addresses"),
        Found::Phone => ("phone number", "phone numbers"),
        Found::Unsure => ("other secret", "other secrets"),
    };
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The warning for a cases file a strict pass still finds something in, each kind named.
fn warning(rel: &str, secrets: &BTreeMap<Found, usize>, emails: usize, phones: usize) -> String {
    let mut parts: Vec<String> = secrets.iter().map(|(k, n)| counted(*n, *k)).collect();
    if emails > 0 {
        parts.push(counted(emails, Found::Email));
    }
    if phones > 0 {
        parts.push(counted(phones, Found::Phone));
    }
    let listed = match parts.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    };
    format!("{rel}: a strict redaction pass still finds {listed} in it")
}

/// Why an entry under `testsets/` is not a file that leaves, if it is not.
pub(crate) fn flag(rel_in_testsets: &Path, kind: Kind) -> Option<&'static str> {
    let hidden = rel_in_testsets
        .components()
        .any(|c| c.as_os_str().to_string_lossy().starts_with('.'));
    match kind {
        Kind::Link => Some("link: never followed, and not part of a set"),
        _ if hidden => Some("left by an export that stopped part way: not part of a set"),
        Kind::Other => Some("not a regular file"),
        Kind::File | Kind::Dir => None,
    }
}

pub fn run(audit: &Audit) -> Outcome<Done> {
    let folder = &audit.folder;
    let root = folder.path("testsets");
    let mut files = Vec::new();
    let mut flagged = Vec::new();
    let mut all_samples = Vec::new();
    let mut total = 0u64;
    let mut lines = Vec::new();
    let mut warnings = Vec::new();
    for (path, kind) in walk(&root).map_err(cannot_read("a test set folder"))? {
        let rel = folder.rel(&path);
        let inner = path.strip_prefix(&root).unwrap_or(&path);
        if let Some(why) = flag(inner, kind) {
            if path == root || !flagged_under(&flagged, &rel) {
                lines.push(format!("{rel}: {why}"));
                flagged.push(json!({"path": rel, "why": why}));
            }
            continue;
        }
        if kind != Kind::File {
            continue;
        }
        let (bytes, sha256) = size_and_sha256(&path).map_err(cannot_read("a test set file"))?;
        total += bytes;
        let mut entry = json!({"path": rel, "bytes": bytes, "sha256": sha256});
        if path.file_name().is_some_and(|n| n == "cases.jsonl") {
            let text = std::fs::read_to_string(&path).map_err(cannot_read("a cases file"))?;
            let cases = text.lines().filter(|l| !l.trim().is_empty()).count();
            let (kinds, emails, phones) = found_in_cases(&text);
            let secrets: usize = kinds.values().sum();
            let secret_kinds: serde_json::Map<String, Value> = kinds
                .iter()
                .map(|(k, n)| (kind_key(*k).to_string(), json!(n)))
                .collect();
            entry["cases"] = json!(cases);
            entry["found"] = json!({"secrets": secrets, "emails": emails, "phones": phones,
                "secret_kinds": secret_kinds});
            lines.push(format!(
                "{rel}  {bytes} bytes  {cases} cases  sha256 {sha256}"
            ));
            if secrets + emails + phones > 0 {
                warnings.push(warning(&rel, &kinds, emails, phones));
            }
            all_samples.extend(samples(&rel, &text));
        } else {
            lines.push(format!("{rel}  {bytes} bytes  sha256 {sha256}"));
        }
        files.push(entry);
    }
    if files.is_empty() {
        lines.push("nothing would leave: no test set is frozen yet".to_string());
    } else {
        lines.push(format!("{} files, {total} bytes would leave", files.len()));
        for s in &all_samples {
            lines.push(format!(
                "sample {} ({}): {}",
                s["case_id"].as_str().unwrap_or("-"),
                s["file"].as_str().unwrap_or("-"),
                one_line(s["input"].as_str().unwrap_or(""))
            ));
        }
    }
    lines.extend(warnings.iter().map(|w| format!("warning: {w}")));
    Ok(Done {
        result: json!({
            "files": files,
            "total_bytes": total,
            "samples": all_samples,
            "flagged": flagged,
            "warnings": warnings,
        }),
        lines,
    })
}

/// Whether `rel` sits under an entry already flagged (a leftover folder is named once).
fn flagged_under(flagged: &[Value], rel: &str) -> bool {
    flagged.iter().any(|f| {
        f["path"]
            .as_str()
            .is_some_and(|p| rel.starts_with(&format!("{p}/")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sample_is_shown_as_it_leaves_and_cut_short() {
        let long = format!("mail jane@example.com {}", "word ".repeat(100));
        let s = cut_short(&long);
        assert!(s.contains("jane@example.com"));
        assert!(s.ends_with("[...]"));
    }

    #[test]
    fn a_preview_is_one_line_with_its_breaks_shown() {
        assert_eq!(
            one_line("Kelderin Handel KG\nLieferschein\r\n\tNr. 7"),
            "Kelderin Handel KG\\nLieferschein\\r\\n\\tNr. 7"
        );
        assert_eq!(one_line("Straße 115"), "Straße 115");
    }

    #[test]
    fn a_strict_pass_counts_what_would_leave_in_clear() {
        let (secrets, emails, phones) = found("write to jane@example.com or call +49 151 23456789");
        assert_eq!((secrets, emails, phones), (0, 1, 1));
    }

    /// Phone numbers as a set frozen under `standard` holds them, its fakes written as the
    /// originals were: each is a phone number, none a secret.
    #[test]
    fn phone_numbers_count_as_phone_numbers_and_never_as_secrets() {
        let mut x: u64 = 0x5eed_0015;
        let mut digits = |n: usize| -> String {
            (0..n)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    char::from(b'0' + (x % 10) as u8)
                })
                .collect()
        };
        let text: String = (0..300)
            .map(|i| {
                format!(
                    "{{\"id\":\"c{i}\",\"input\":\"Ruf an: +49 151 {} {}, Rechnung {i}\"}}\n",
                    digits(4),
                    digits(4)
                )
            })
            .collect();
        let (secrets, emails, phones) = found(&text);
        assert_eq!((secrets, emails, phones), (0, 0, 300), "{text}");
    }

    #[test]
    fn a_case_is_read_without_its_own_ids_and_a_line_that_is_no_case_whole() {
        let id = "01M9GNA7K2QX4ZP8R3T6V9WB5C";
        let trace = "9a51c2d8e7f4b1c06f1c2a9e0b7d4c3e";
        let case = json!({"id": id, "group": "g0001", "started_at": "2026-11-21T10:00:00Z",
            "process": "name:token-usage", "source": {"kind": "otel", "trace_id": trace,
            "span_id": "9a51c2d8e7f4b1c0"},
            "input": {"messages": [{"role": "user", "content": "api_key: [API_KEY]"}]}});
        assert_eq!(found_in_cases(&case.to_string()).0, BTreeMap::new());
        // the same ids, written by no tool on a line that is no case, are read as they are
        let line = format!("api_key: [API_KEY] trace {trace} case {id}");
        assert!(!found_in_cases(&line).0.is_empty());
        let texts = case_texts(case.as_object().unwrap());
        assert!(texts.iter().all(|t| !t.contains(id) && !t.contains(trace)));
        assert!(texts.contains(&r#""content": "api_key: [API_KEY]""#.to_string()));
    }

    #[test]
    fn the_warning_names_each_kind_it_counts() {
        let kinds = BTreeMap::from([(Found::ApiKey, 1), (Found::Card, 2)]);
        assert_eq!(
            warning("testsets/a/cases.jsonl", &kinds, 0, 3),
            "testsets/a/cases.jsonl: a strict redaction pass still finds 2 card numbers, 1 API \
             key and 3 phone numbers in it"
        );
        assert_eq!(
            warning("f", &BTreeMap::new(), 1, 0),
            "f: a strict redaction pass still finds 1 email address in it"
        );
    }

    #[test]
    fn links_and_leftovers_are_flagged_not_listed() {
        assert!(flag(
            Path::new("p/.p-test-set-v1.01J.staging/cases.jsonl"),
            Kind::File
        )
        .is_some());
        assert!(flag(Path::new("p/p-test-set-v1"), Kind::Link).is_some());
        assert!(flag(Path::new("p/p-test-set-v1/cases.jsonl"), Kind::File).is_none());
    }
}
