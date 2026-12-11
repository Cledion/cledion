//! The secrets no single shape names, found by where they stand: the user information of a URL,
//! a URL's key-like query parameters, a random-looking value after a key-like word, a password in
//! a sentence or under a password-like name ([`crate::named`]), and every rule of gitleaks
//! ([`crate::gitleaks`]).

use std::sync::LazyLock;

use regex::Regex;

use crate::gitleaks;
use crate::patterns::{compile, Assigned};
use crate::{is_placeholder, Kind};

/// One secret found here: its bytes, its kind, its rule's name, and how code may name a value
/// instead of holding it (`None` when it never does).
pub(crate) struct Extra {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) kind: Kind,
    pub(crate) rule: &'static str,
    pub(crate) assigned: Option<Assigned>,
}

/// Words that say the value after them is a secret, as parts of a name (`aws_secret`,
/// `X-Hub-Signature`, `apiKey`) or alone in prose ("Passwort", "clave"). Words too common to
/// say so alone (`api`, `access`, `pin`, `tokens`, `session`, `aws`: "the API returned id ...",
/// an ARN) are none: with a label beside them (`api_key`, `access_token`) the label counts.
pub(crate) const LABELS: &[&str] = &[
    "key",
    "keys",
    "apikey",
    "accesskey",
    "accesstoken",
    "secretkey",
    "privatekey",
    "sessiontoken",
    "secret",
    "secrets",
    "token",
    "tok",
    "bearer",
    "sig",
    "signature",
    "signatur",
    "signing",
    "auth",
    "authorization",
    "cred",
    "creds",
    "credential",
    "credentials",
    "password",
    "passwd",
    "passwort",
    "pwd",
    "pass",
    "passphrase",
    "private",
    "cookie",
    "salt",
    "hmac",
    "jwt",
    "clave",
    "contraseña",
    "contrasena",
    "senha",
    "wachtwoord",
    "kennwort",
    "schluessel",
    "schlüssel",
    "clé",
    "cle",
    "chiave",
    "dsn",
    "webhook",
    "otp",
    "mdp",
    "geheimnis",
];

/// The parts of a name: split at `_`, `-`, `.`, spaces, brackets and a lower-to-upper case
/// change, lowercased.
pub(crate) fn parts(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut part = String::new();
    let mut last_lower = false;
    for c in name.chars() {
        if !c.is_alphanumeric() {
            if !part.is_empty() {
                out.push(std::mem::take(&mut part));
            }
            last_lower = false;
            continue;
        }
        if c.is_uppercase() && last_lower && !part.is_empty() {
            out.push(std::mem::take(&mut part));
        }
        last_lower = c.is_lowercase() || c.is_ascii_digit();
        part.extend(c.to_lowercase());
    }
    if !part.is_empty() {
        out.push(part);
    }
    out
}

/// Whether a name (a JSON key, a variable, a header, a word) says its value is a secret: a part
/// of it is a label, read with its case changes as breaks (`apiKey`) or not (`SeCrEt_KeY`).
pub(crate) fn is_label(name: &str) -> bool {
    let whole_words = name
        .split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase);
    parts(name)
        .into_iter()
        .chain(whole_words)
        .any(|p| LABELS.contains(&p.as_str()))
}

/// Whether a value reads as random rather than as a word, a name, a number, a date or a
/// version: at least 16 letters and digits, both kinds, their classes (lower, upper, digit)
/// changing often, and enough entropy.
pub(crate) fn looks_random(value: &str) -> bool {
    let alnum: Vec<char> = value.chars().filter(char::is_ascii_alphanumeric).collect();
    if alnum.len() < 16
        || !alnum.iter().any(char::is_ascii_digit)
        || !alnum.iter().any(char::is_ascii_alphabetic)
    {
        return false;
    }
    let class = |c: &char| {
        if c.is_ascii_digit() {
            0
        } else if c.is_ascii_uppercase() {
            1
        } else {
            2
        }
    };
    let changes = alnum
        .windows(2)
        .filter(|w| class(&w[0]) != class(&w[1]))
        .count();
    let text: String = alnum.iter().collect();
    changes >= (alnum.len() / 4).max(5) && gitleaks::entropy(&text) >= 3.0
}

/// A run that may be a secret: letters, digits and the marks base64 and keys use.
static RUN: LazyLock<Regex> = LazyLock::new(|| compile(r"[A-Za-z0-9+/_\-]+={0,2}"));

/// A word that may be a label.
static WORD: LazyLock<Regex> = LazyLock::new(|| compile(r"[\p{L}\p{N}_.\-]+"));

/// The ends of the lines of `text`: at a line break, and at an escaped one (`\n` written as two
/// characters, as JSON inside a string holds it).
fn line_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = 0;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            out.push((start, i));
            start = i + 1;
        } else if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'n') {
            out.push((start, i));
            start = i + 2;
            i += 1;
        }
        i += 1;
    }
    out.push((start, text.len()));
    out
}

/// The random-looking runs of `text[from..to]`.
pub(crate) fn random_runs(text: &str, from: usize, to: usize) -> Vec<(usize, usize)> {
    RUN.find_iter(&text[from..to])
        .filter(|m| looks_random(m.as_str()) && !is_placeholder(m.as_str()))
        .map(|m| (from + m.start(), from + m.end()))
        .collect()
}

/// Every random-looking value after a key-like word on its line ("aws keys then the value
/// …", "Signatur …", `sig = "…"`).
fn labelled(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (start, end) in line_ranges(text) {
        let label = WORD
            .find_iter(&text[start..end])
            .find(|w| is_label(w.as_str()));
        if let Some(word) = label {
            out.extend(random_runs(text, start + word.end(), end));
        }
    }
    out
}

/// The user information of a URL (`https://user:password@host`, `https://token@host`): a
/// password whenever it holds one, a token alone when it reads as random.
static USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    compile(r#"(?i)\b[a-z][a-z0-9+.\-]{1,30}://([^\s/?#"'<>\\\[\]]+)@[\p{L}\p{N}\[]"#)
});

fn userinfo(text: &str) -> Vec<(usize, usize, Kind)> {
    USERINFO
        .captures_iter(text)
        .filter_map(|caps| caps.get(1))
        .filter_map(|m| {
            let info = m.as_str();
            if info.contains(':') {
                Some((m.start(), m.end(), Kind::Password))
            } else if looks_random(info) {
                Some((m.start(), m.end(), Kind::Token))
            } else {
                None
            }
        })
        .collect()
}

/// A query parameter (or a `;`-parted setting) and its value.
static QUERY: LazyLock<Regex> =
    LazyLock::new(|| compile(r#"[?&;]([A-Za-z0-9_.\-\[\]]{1,64})=([^&#\s"'<>\\;]+)"#));

/// Names whose value in a query is a secret, as parts of the name.
pub(crate) const QUERY_NAMES: &[&str] = &[
    "token",
    "tok",
    "key",
    "apikey",
    "secret",
    "sig",
    "signature",
    "signatur",
    "password",
    "passwd",
    "passwort",
    "pwd",
    "pass",
    "passphrase",
    "auth",
    "credential",
    "credentials",
    "cred",
    "creds",
    "session",
    "sessionid",
    "sid",
    "jwt",
    "bearer",
    "hmac",
    "clave",
    "private",
];

fn query(text: &str) -> Vec<(usize, usize, Kind)> {
    QUERY
        .captures_iter(text)
        .filter_map(|caps| Some((caps.get(1)?, caps.get(2)?)))
        .filter(|(name, value)| {
            let v = value.as_str();
            let template = v.starts_with(['{', '$', '%', '<']) || is_placeholder(v);
            !template
                && parts(name.as_str())
                    .iter()
                    .any(|p| QUERY_NAMES.contains(&p.as_str()))
        })
        .map(|(name, value)| {
            let named = parts(name.as_str());
            let kind = if named
                .iter()
                .any(|p| p.starts_with("pass") || p == "pwd" || p == "clave")
            {
                Kind::Password
            } else {
                Kind::Token
            };
            (value.start(), value.end(), kind)
        })
        .collect()
}

/// `text` with its JSON string escapes of a quote, a backslash and a slash read (`\"` as `"`),
/// and for each byte of the result and its end, where in `text` the bytes it came from start: an
/// escaped character maps to its backslash, so a span mapped back holds an escape whole or not
/// at all.
fn unescaped(text: &str) -> (String, Vec<usize>) {
    let mut out = String::with_capacity(text.len());
    let mut from = Vec::with_capacity(text.len() + 1);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < text.len() {
        if bytes[i] == b'\\' && matches!(bytes.get(i + 1), Some(b'"' | b'\\' | b'/')) {
            out.push(char::from(bytes[i + 1]));
            from.push(i);
            i += 2;
            continue;
        }
        let Some(c) = text[i..].chars().next() else {
            break;
        };
        from.extend(i..i + c.len_utf8());
        out.push(c);
        i += c.len_utf8();
    }
    from.push(text.len());
    (out, from)
}

/// Every secret gitleaks' rules find in `text`, and, in text that holds JSON written inside a
/// string (`{\"key\": \"…\"}`), every one they find in it read once more.
fn gitleaks_spans(text: &str) -> Vec<gitleaks::Found> {
    let mut found = gitleaks::find(text);
    if text.contains("\\\"") {
        let (plain, from) = unescaped(text);
        found.extend(gitleaks::find(&plain).into_iter().map(|f| gitleaks::Found {
            start: from[f.start],
            end: from[f.end],
            rule: f.rule,
        }));
    }
    found
}

/// `text` with its percent-encoded ASCII (`%3A`, `%40`) read, and for each byte of the result and
/// its end, where in `text` the bytes it came from start; `None` when it holds none.
fn percent_decoded(text: &str) -> Option<(String, Vec<usize>)> {
    let bytes = text.as_bytes();
    let hex = |b: u8| char::from(b).to_digit(16);
    let at = |i: usize| -> Option<u8> {
        if bytes.get(i) != Some(&b'%') {
            return None;
        }
        let v = hex(*bytes.get(i + 1)?)? * 16 + hex(*bytes.get(i + 2)?)?;
        u8::try_from(v).ok().filter(|v| v.is_ascii() && *v >= 0x20)
    };
    if !(0..bytes.len()).any(|i| at(i).is_some()) {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut from = Vec::with_capacity(text.len() + 1);
    let mut i = 0;
    while i < text.len() {
        if let Some(v) = at(i) {
            out.push(char::from(v));
            from.push(i);
            i += 3;
            continue;
        }
        let Some(c) = text[i..].chars().next() else {
            break;
        };
        from.extend(i..i + c.len_utf8());
        out.push(c);
        i += c.len_utf8();
    }
    from.push(text.len());
    Some((out, from))
}

/// A password on a command line: `curl -u user:password`, `mysql -p<password>`,
/// `--password <password>` (with `=`, an assignment rule finds it).
static COMMAND_LINE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r#"(?i)\bcurl\b[^\n|;&]*?\s(?:-u|--user)(?:\s+|=)['"]?([^\s'"]+:[^\s'"]+)"#,
        r#"(?i)\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n|;&]*?\s-p([^\s'"]+)"#,
        r#"(?i)(?:^|\s)--password\s+['"]?([^\s'"\-][^\s'"]*)"#,
    ]
    .iter()
    .map(|p| compile(p))
    .collect()
});

fn command_line(text: &str) -> Vec<(usize, usize)> {
    COMMAND_LINE
        .iter()
        .flat_map(|re| re.captures_iter(text).filter_map(|c| c.get(1)))
        .filter(|m| !is_placeholder(m.as_str()) && !m.as_str().starts_with('$'))
        .map(|m| (m.start(), m.end()))
        .collect()
}

/// The default of an environment lookup whose variable names a secret:
/// `os.getenv("DB_PASSWORD", "<value>")`, `process.env.API_TOKEN || "<value>"`.
static ENV_DEFAULT: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r#"(?i)\b(?:getenv|environ\.get|env\.get|get_env)\s*\(\s*["']([A-Za-z0-9_.\-]+)["']\s*,\s*(?:"([^"\n]*)"|'([^'\n]*)')"#,
        r#"\bprocess\.env\.([A-Za-z0-9_]+)\s*(?:\|\||\?\?)\s*(?:"([^"\n]*)"|'([^'\n]*)'|`([^`\n]*)`)"#,
    ]
    .iter()
    .map(|p| compile(p))
    .collect()
});

fn env_default(text: &str) -> Vec<(usize, usize, Kind)> {
    let mut out = Vec::new();
    for re in ENV_DEFAULT.iter() {
        for caps in re.captures_iter(text) {
            let (Some(name), Some(value)) =
                (caps.get(1), (2..caps.len()).find_map(|i| caps.get(i)))
            else {
                continue;
            };
            let named = name.as_str();
            let secret = crate::patterns::secret_key(named).is_some() || is_label(named);
            if secret && !value.as_str().is_empty() && !is_placeholder(value.as_str()) {
                let kind = crate::patterns::secret_key(named).unwrap_or(Kind::ApiKey);
                out.push((value.start(), value.end(), kind));
            }
        }
    }
    out
}

/// The names of the rules [`extra_secrets`] reports besides gitleaks'.
pub(crate) const URL_USER: &str = "cledion:url-user-information";
pub(crate) const URL_QUERY: &str = "cledion:url-query-secret";
pub(crate) const LABELLED: &str = "cledion:random-value-after-a-label";
pub(crate) const COMMAND_LINE_RULE: &str = "cledion:command-line-password";
pub(crate) const ENV_DEFAULT_RULE: &str = "cledion:environment-default";
pub(crate) const SENTENCE: &str = "cledion:password-in-a-sentence";
pub(crate) const NAME_ASSIGNMENT: &str = "cledion:secret-name-assignment";

/// Every rule [`extra_secrets`] reports besides gitleaks', by name.
pub(crate) const EXTRA_RULES: [&str; 7] = [
    URL_USER,
    URL_QUERY,
    LABELLED,
    COMMAND_LINE_RULE,
    ENV_DEFAULT_RULE,
    SENTENCE,
    NAME_ASSIGNMENT,
];

/// Every secret found here in `text`, gitleaks' first.
pub(crate) fn extra_secrets(text: &str) -> Vec<Extra> {
    let mut out: Vec<Extra> = gitleaks_spans(text)
        .into_iter()
        .map(|f| Extra {
            start: f.start,
            end: f.end,
            kind: f.rule.kind,
            rule: f.rule.id.as_str(),
            assigned: f.rule.generic().then_some(Assigned::Value),
        })
        .collect();
    for (start, end, kind) in userinfo(text) {
        out.push(Extra {
            start,
            end,
            kind,
            rule: URL_USER,
            assigned: None,
        });
    }
    for (start, end, kind) in query(text) {
        out.push(Extra {
            start,
            end,
            kind,
            rule: URL_QUERY,
            assigned: None,
        });
    }
    for (start, end) in labelled(text) {
        out.push(Extra {
            start,
            end,
            kind: Kind::ApiKey,
            rule: LABELLED,
            assigned: None,
        });
    }
    for (start, end) in command_line(text) {
        out.push(Extra {
            start,
            end,
            kind: Kind::Password,
            rule: COMMAND_LINE_RULE,
            assigned: None,
        });
    }
    for (start, end, kind) in env_default(text) {
        out.push(Extra {
            start,
            end,
            kind,
            rule: ENV_DEFAULT_RULE,
            assigned: None,
        });
    }
    for (start, end, kind) in crate::named::sentences(text) {
        out.push(Extra {
            start,
            end,
            kind,
            rule: SENTENCE,
            assigned: Some(Assigned::Value),
        });
    }
    for (start, end, kind) in crate::named::assignments(text) {
        out.push(Extra {
            start,
            end,
            kind,
            rule: NAME_ASSIGNMENT,
            assigned: Some(Assigned::Value),
        });
    }
    // a URL written percent-encoded (`next=https%3A%2F%2Fuser%3Apw%40host`) is read once more
    if let Some((plain, from)) = percent_decoded(text) {
        let mapped = |start: usize, end: usize| (from[start], from[end]);
        for (start, end, kind) in userinfo(&plain) {
            let (start, end) = mapped(start, end);
            out.push(Extra {
                start,
                end,
                kind,
                rule: URL_USER,
                assigned: None,
            });
        }
        for (start, end, kind) in query(&plain) {
            let (start, end) = mapped(start, end);
            out.push(Extra {
                start,
                end,
                kind,
                rule: URL_QUERY,
                assigned: None,
            });
        }
        for f in gitleaks::find(&plain) {
            let (start, end) = mapped(f.start, f.end);
            out.push(Extra {
                start,
                end,
                kind: f.rule.kind,
                rule: f.rule.id.as_str(),
                assigned: f.rule.generic().then_some(Assigned::Value),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_a_label_by_its_parts() {
        for name in [
            "aws_secret",
            "X-Hub-Signature",
            "apiKey",
            "Passwort",
            "clave",
            "sig",
        ] {
            assert!(is_label(name), "{name}");
        }
        for name in [
            "author",
            "monkey",
            "compass",
            "tokenizer",
            "description",
            "id",
        ] {
            assert!(!is_label(name), "{name}");
        }
    }

    #[test]
    fn random_values_are_told_from_words_versions_and_ids() {
        assert!(looks_random("Xq7Lm2Pz9Rt4Vb8Nc3Kd"));
        assert!(looks_random("a8f3e1c9b7d5a2f4e6c8"));
        for plain in [
            "claude-3-5-sonnet-20241022",
            "gpt-4o-mini-2024-07-18",
            "ThisIsAVeryLongCamelCaseName",
            "settings.openai_api_key",
            "2026-11-30T10:15:30Z",
            "1234567890123456",
        ] {
            assert!(!looks_random(plain), "{plain}");
        }
    }

    #[test]
    fn every_pattern_compiles() {
        LazyLock::force(&RUN);
        LazyLock::force(&WORD);
        LazyLock::force(&USERINFO);
        LazyLock::force(&QUERY);
    }

    #[test]
    fn a_span_read_in_json_inside_a_string_maps_back_to_whole_escapes() {
        let text = r#"{\"a\":\"xy\"}"#;
        let (plain, from) = unescaped(text);
        assert_eq!(plain, r#"{"a":"xy"}"#);
        let (start, end) = (plain.find("xy").unwrap(), plain.find("xy").unwrap() + 2);
        assert_eq!(&text[from[start]..from[end]], "xy");
        let quoted = (plain.find("\"xy").unwrap(), end + 1);
        assert_eq!(&text[from[quoted.0]..from[quoted.1]], r#"\"xy\""#);
    }
}
