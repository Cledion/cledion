//! Names of people, found by stated rules, offline, with no model and no list of real names.
//! The rules, as the audit report's method quotes them:
//!
//! 1. **By key:** the value of a JSON member whose key names a person ([`NAME_KEYS`]). In
//!    English: `name`, `first_name`, `last_name`, `full_name`, `given_name`, `family_name`,
//!    `surname`, `middle_name`, `display_name`, `customer`, `customer_name`, `contact`,
//!    `contact_name`, `contact_person`, `client`, `client_name`, `sender`, `sender_name`,
//!    `recipient`, `recipient_name`, `signer`, `signatory`, `signed_by`, `author`, `patient`,
//!    `employee`. In German: `vorname`, `nachname`, `kunde`, `kundin`, `kundenname`, `kontakt`,
//!    `ansprechpartner`, `absender`, `empfaenger`, `empfänger`, `mitarbeiter`, `unterzeichner`,
//!    `unterschrift`. Keys are compared without case, `_`, `-` or spaces, so `firstName` counts.
//!    Under every key but the bare `name`, the whole value is replaced whatever its shape ("Roe,
//!    Jane", "jane roe", "Jane Roe (Accounts)"), its punctuation and its words' case kept. The
//!    bare `name` also names tools and products, so its value counts only when it is shaped like
//!    a name, and never in a tool's definition or a tool call (an element of `tools` or
//!    `tool_calls`, the value of `function`, or an object whose `type` is `function` or
//!    `tool_use`), also when the definition is JSON held as text. A member written as JSON
//!    inside a text (`"name": "Jane Roe"`) counts too, and a text that holds a whole JSON object
//!    or array is read by every rule. A role word (`user`, `assistant`, `system`, `tool`, `bot`,
//!    `model`, in any case) under a person key is a role, not a name, and stays. Keys that often
//!    hold something else are left out: `from`, `to`, `user`, `username`, `owner`, `assignee`,
//!    `person`.
//! 2. **By salutation or title:** one or two capitalised words after a salutation ("Dear", "Hi",
//!    "Hello", "hi", "hello", "Liebe", "Lieber", "Sehr geehrte", "Sehr geehrter") or a title
//!    ("Mr", "Mrs", "Ms", "Dr", "Herr", "Frau"); titles in a row are passed over ("Herr Dr.
//!    Müller"). A comma, a line break or any space may stand between the salutation or title and
//!    the name, and a line break or any space between the name's two words. A word reached across
//!    a line break counts only when no lowercase word follows it on its line, so "Hi,\nPlease
//!    see" finds no name.
//! 3. **By signature:** one or two capitalised words standing alone on the rest of a closing's
//!    line, or else on the first of the two lines after it that is not blank. The closings: "Best
//!    regards", "Kind regards", "Thanks", "Mit freundlichen Grüßen", "Viele Grüße", "Beste Grüße",
//!    "Gruß".
//! 4. **By repetition:** once a name is found in a case, it is replaced everywhere in that case's
//!    input, tools and reference answer, in any case and across a line break, and each of its
//!    words of two letters or more alone when it is capitalised or in capitals, a possessive
//!    `'s` kept ([`crate::pseudonymise_case`]).
//!
//! **Case:** salutations and titles count only as listed, capitals included; closings count in
//! any case. A name is one to four words, each a capital followed by letters ("O'Brien",
//! "Anna-Lena") or an initial ("J."), with lowercase particles ("van", "von") between. After a
//! salutation, a title or a closing, generic addressees such as "Team" or "Damen" are not names
//! ([`NOT_NAMES`]). **A name outside these rules stays:** a bare name in running text, with no
//! key, salutation, title or signature and not repeated from a found one, is not replaced.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::patterns::compile;

/// Keys whose value names a person, English then German, as the rules list them.
pub const NAME_KEYS: &[&str] = &[
    "name",
    "first_name",
    "last_name",
    "full_name",
    "given_name",
    "family_name",
    "surname",
    "middle_name",
    "display_name",
    "customer",
    "customer_name",
    "contact",
    "contact_name",
    "contact_person",
    "client",
    "client_name",
    "sender",
    "sender_name",
    "recipient",
    "recipient_name",
    "signer",
    "signatory",
    "signed_by",
    "author",
    "patient",
    "employee",
    "vorname",
    "nachname",
    "kunde",
    "kundin",
    "kundenname",
    "kontakt",
    "ansprechpartner",
    "absender",
    "empfaenger",
    "empfänger",
    "mitarbeiter",
    "unterzeichner",
    "unterschrift",
];

/// The words a salutation starts with, matched as written.
pub const SALUTATIONS: &[&str] = &[
    "Dear",
    "Hi",
    "Hello",
    "hi",
    "hello",
    "Liebe",
    "Lieber",
    "Sehr geehrte",
    "Sehr geehrter",
];

/// Titles before a name, matched as written, so that units such as "ms" are not titles.
pub const TITLES: &[&str] = &["Mr", "Mrs", "Ms", "Dr", "Herr", "Frau"];

/// The closings a signature follows, matched in any case.
pub const CLOSINGS: &[&str] = &[
    "Best regards",
    "Kind regards",
    "Thanks",
    "Mit freundlichen Grüßen",
    "Viele Grüße",
    "Beste Grüße",
    "Gruß",
];

/// Words that address no one in particular, so a salutation, a title or a closing before them
/// finds no name ("Sehr geehrte Damen und Herren", "Dear Team", "Viele Grüße, Ihr Team").
pub const NOT_NAMES: [&str; 30] = [
    "Sir",
    "Madam",
    "All",
    "Team",
    "Everyone",
    "There",
    "Customer",
    "Customers",
    "Colleague",
    "Colleagues",
    "Friend",
    "Friends",
    "The",
    "Your",
    "And",
    "Damen",
    "Herren",
    "Kunde",
    "Kundin",
    "Kunden",
    "Kollege",
    "Kollegin",
    "Kollegen",
    "Alle",
    "Zusammen",
    "Grüße",
    "Ihr",
    "Ihre",
    "Und",
    "Mit",
];

/// Roles of a conversation, which a person key may hold instead of a name
/// (`{"sender": "assistant"}`): compared without case, and never replaced.
pub const ROLE_WORDS: [&str; 6] = ["user", "assistant", "system", "tool", "bot", "model"];

/// True when a person key's value is a role word ([`ROLE_WORDS`]).
pub(crate) fn is_role_word(value: &str) -> bool {
    let value = value.trim();
    ROLE_WORDS.iter().any(|r| r.eq_ignore_ascii_case(value))
}

/// Lowercase words that may stand between the words of a name.
pub(crate) const PARTICLES: [&str; 14] = [
    "van", "von", "de", "der", "den", "da", "di", "du", "la", "le", "zu", "ten", "ter", "del",
];

/// A capitalised word ("Jane", "O'Brien", "Anna-Lena", "JANE") or an initial ("J.").
const WORD: &str = r"\p{Lu}['’]?[\p{L}\p{M}]+(?:[-'’][\p{L}\p{M}]+)*|\p{Lu}\.";

/// Spaces and tabs, any number, then at most one line break and more of them.
const GAP: &str = r"[\p{Zs}\t]*(?:\r?\n[\p{Zs}\t]*)?";

/// `\b(?:a|b|…)\b` over `words`, longest first so a longer form is not cut short.
fn alternation(words: &[&str]) -> String {
    let mut words: Vec<&str> = words.to_vec();
    words.sort_by_key(|w| std::cmp::Reverse(w.len()));
    let escaped: Vec<String> = words.into_iter().map(regex::escape).collect();
    format!(r"\b(?:{})\b", escaped.join("|"))
}

static WHOLE_WORD: LazyLock<Regex> = LazyLock::new(|| compile(&format!("^(?:{WORD})$")));

/// The gap after a salutation or a title (a comma allowed), then a word.
static AFTER_TRIGGER: LazyLock<Regex> = LazyLock::new(|| compile(&format!("^(,?{GAP})({WORD})")));

/// The gap between a name's two words, then the second.
static BETWEEN: LazyLock<Regex> = LazyLock::new(|| compile(&format!("^({GAP})({WORD})")));

static TRIGGER: LazyLock<Regex> = LazyLock::new(|| {
    let words: Vec<&str> = SALUTATIONS.iter().chain(TITLES).copied().collect();
    compile(&format!(r"{}\.?", alternation(&words)))
});

static CLOSING: LazyLock<Regex> =
    LazyLock::new(|| compile(&format!("(?i){}[,.!:;]*", alternation(CLOSINGS))));

/// A member as JSON writes it inside a text, plain or escaped: `"key": "value"`,
/// `\"key\":\"value\"`.
static MEMBER: LazyLock<Regex> =
    LazyLock::new(|| compile(r#"\\?"([^"\\\n]{1,64})\\?"[ \t]*:[ \t]*\\?"([^"\\\n]{1,128})\\?""#));

fn normalised_key(key: &str) -> String {
    key.chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect()
}

/// True when a JSON member's key names a person ([`NAME_KEYS`]).
pub fn is_name_key(key: &str) -> bool {
    let key = normalised_key(key);
    NAME_KEYS.iter().any(|k| normalised_key(k) == key)
}

/// True for the bare key `name`, whose value counts only when it is shaped like a name.
pub(crate) fn is_bare_name_key(key: &str) -> bool {
    normalised_key(key) == "name"
}

/// A key under which a tool's definition or a tool call stands.
pub(crate) fn is_tool_key(key: &str) -> bool {
    matches!(
        normalised_key(key).as_str(),
        "tools" | "toolcalls" | "function"
    )
}

/// An object that defines or calls a tool by its `type`.
pub(crate) fn is_tool_object(map: &Map<String, Value>) -> bool {
    matches!(
        map.get("type").and_then(Value::as_str),
        Some("function" | "tool_use")
    )
}

fn is_word(w: &str) -> bool {
    WHOLE_WORD.is_match(w)
}

/// One to four words separated by single spaces, capitalised words or initials with particles
/// between them.
pub fn is_name_shaped(value: &str) -> bool {
    let words: Vec<&str> = value.split(' ').collect();
    let inner_ok = words.iter().all(|w| is_word(w) || PARTICLES.contains(w));
    (1..=4).contains(&words.len())
        && inner_ok
        && words.first().is_some_and(|w| is_word(w))
        && words.last().is_some_and(|w| is_word(w))
}

/// The word `re` finds after `pos`, as `(start, end, across a line break)`; none when nothing
/// stands between it and `pos`.
fn word_after(re: &Regex, text: &str, pos: usize) -> Option<(usize, usize, bool)> {
    let caps = re.captures(&text[pos..])?;
    let (gap, word) = (caps.get(1)?, caps.get(2)?);
    if gap.is_empty() {
        return None;
    }
    Some((
        pos + word.start(),
        pos + word.end(),
        gap.as_str().contains('\n'),
    ))
}

/// False when a space and a lowercase word follow on the same line: the word before is the
/// start of a sentence, not a name.
fn stands_alone(rest: &str) -> bool {
    let trimmed = rest.trim_start_matches(|c: char| c == '\t' || c.is_whitespace() && c != '\n');
    trimmed.len() == rest.len() || !trimmed.chars().next().is_some_and(char::is_lowercase)
}

/// The name after a salutation or title that ends at `pos`: titles passed over, then one or
/// two words that are not [`NOT_NAMES`].
fn name_after(text: &str, mut pos: usize) -> Option<&str> {
    let (start, mut end, across) = loop {
        let (start, end, across) = word_after(&AFTER_TRIGGER, text, pos)?;
        if !TITLES.contains(&&text[start..end]) {
            break (start, end, across);
        }
        pos = end;
        if text[pos..].starts_with('.') {
            pos += 1;
        }
    };
    if NOT_NAMES.contains(&&text[start..end]) {
        return None;
    }
    let second = word_after(&BETWEEN, text, end).filter(|&(s, e, across)| {
        !NOT_NAMES.contains(&&text[s..e]) && (!across || stands_alone(&text[e..]))
    });
    if let Some((_, second_end, _)) = second {
        end = second_end;
    }
    if across && !stands_alone(&text[end..]) {
        return None;
    }
    Some(&text[start..end])
}

/// One or two words that fill `line`, trailing punctuation aside.
fn signature_in(line: &str) -> Option<&str> {
    let mut name = line.trim().trim_end_matches([',', '!']);
    if name.ends_with('.') && !name.rsplit(' ').next().is_some_and(is_word) {
        name = &name[..name.len() - 1];
    }
    let words: Vec<&str> = name.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
    let fits = (1..=2).contains(&words.len())
        && words.iter().all(|w| is_word(w))
        && !NOT_NAMES.contains(&words[0]);
    fits.then_some(name)
}

/// The name signed after a closing that ends at `pos`: on the rest of its line, else on the
/// first of the next two lines that is not blank.
fn name_signed(text: &str, pos: usize) -> Option<&str> {
    let mut lines = text[pos..].split('\n');
    let rest = lines.next().unwrap_or_default();
    signature_in(rest).or_else(|| {
        lines
            .take(2)
            .find(|l| !l.trim().is_empty())
            .and_then(signature_in)
    })
}

/// The value a person key holds, when it counts: shaped like a name under the bare `name`,
/// any text with a letter under every other key.
fn person_value<'v>(key: &str, value: &'v str) -> Option<&'v str> {
    let value = value.trim();
    let counts = if is_role_word(value) {
        false
    } else if is_bare_name_key(key) {
        is_name_shaped(value)
    } else {
        value.chars().any(char::is_alphabetic)
    };
    counts.then_some(value)
}

/// The names `text` holds by the salutation, title, signature and in-text key rules, each
/// once, in the order the rules find them.
pub(crate) fn find_names(text: &str) -> Vec<&str> {
    let by_salutation = TRIGGER
        .find_iter(text)
        .filter_map(|m| name_after(text, m.end()));
    let by_signature = CLOSING
        .find_iter(text)
        .filter_map(|m| name_signed(text, m.end()));
    let by_key = MEMBER.captures_iter(text).filter_map(|caps| {
        let (key, value) = (caps.get(1)?.as_str(), caps.get(2)?.as_str());
        if is_name_key(key) {
            person_value(key, value)
        } else {
            None
        }
    });
    let mut found: Vec<&str> = Vec::new();
    for name in by_salutation.chain(by_signature).chain(by_key) {
        if !found.contains(&name) {
            found.push(name);
        }
    }
    found
}

/// The byte ranges of the values of members written inside `text` under a person key other
/// than the bare `name`: replaced whole, whatever their shape.
pub(crate) fn person_values_in(text: &str) -> Vec<(usize, usize)> {
    MEMBER
        .captures_iter(text)
        .filter_map(|caps| {
            let (key, value) = (caps.get(1)?, caps.get(2)?);
            let whole = is_name_key(key.as_str())
                && !is_bare_name_key(key.as_str())
                && !is_role_word(value.as_str());
            whole.then_some((value.start(), value.end()))
        })
        .collect()
}

/// The JSON object or array a text holds whole, if it does.
pub(crate) fn json_in(text: &str) -> Option<Value> {
    let text = text.trim();
    if !(text.starts_with('{') || text.starts_with('[')) {
        return None;
    }
    serde_json::from_str::<Value>(text)
        .ok()
        .filter(|v| v.is_object() || v.is_array())
}

/// Every name in `value` by the rules: by key on its members, and by [`find_names`] in its
/// texts and keys. `tool` marks `value` as a tool's definition or a tool call, or a list of
/// them, where the bare `name` names the tool.
pub(crate) fn names_in(value: &Value, tool: bool, out: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            let inner = json_in(s);
            let mut tools = Vec::new();
            if let Some(inner) = &inner {
                tool_names(inner, tool, &mut tools);
            }
            out.extend(
                find_names(s)
                    .into_iter()
                    .filter(|name| !tools.contains(name))
                    .map(str::to_string),
            );
            if let Some(inner) = inner {
                names_in(&inner, tool, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| names_in(v, tool, out)),
        Value::Object(map) => {
            let tool = tool || is_tool_object(map);
            for (key, item) in map {
                out.extend(find_names(key).into_iter().map(str::to_string));
                if is_name_key(key) && !(tool && is_bare_name_key(key)) {
                    let strings: Vec<&str> = match item {
                        Value::String(s) => vec![s.as_str()],
                        Value::Array(items) => items.iter().filter_map(Value::as_str).collect(),
                        _ => Vec::new(),
                    };
                    out.extend(
                        strings
                            .into_iter()
                            .filter_map(|s| person_value(key, s))
                            .map(str::to_string),
                    );
                }
                names_in(item, is_tool_key(key), out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// The bare `name` values that name a tool in `value` ([`names_in`]'s tool context), so the
/// scan of a JSON text's raw members passes them over as [`names_in`] does once it is parsed.
fn tool_names<'v>(value: &'v Value, tool: bool, out: &mut Vec<&'v str>) {
    match value {
        Value::Array(items) => items.iter().for_each(|v| tool_names(v, tool, out)),
        Value::Object(map) => {
            let tool = tool || is_tool_object(map);
            for (key, item) in map {
                if let (true, Some(name)) = (tool && is_bare_name_key(key), item.as_str()) {
                    out.push(name.trim());
                }
                tool_names(item, is_tool_key(key), out);
            }
        }
        Value::String(_) | Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_pattern_compiles() {
        for re in [
            &WHOLE_WORD,
            &AFTER_TRIGGER,
            &BETWEEN,
            &TRIGGER,
            &CLOSING,
            &MEMBER,
        ] {
            LazyLock::force(re);
        }
    }

    #[test]
    fn the_module_doc_lists_every_key_salutation_title_and_closing_as_built() {
        let doc: String = include_str!("names.rs")
            .lines()
            .take_while(|l| l.starts_with("//!"))
            .map(|l| l.trim_start_matches("//!").trim())
            .collect::<Vec<_>>()
            .join(" ");
        for key in NAME_KEYS {
            assert!(doc.contains(&format!("`{key}`")), "key {key}");
        }
        for word in SALUTATIONS.iter().chain(TITLES).chain(CLOSINGS) {
            assert!(doc.contains(&format!("\"{word}\"")), "{word}");
        }
    }

    #[test]
    fn keys_are_compared_without_case_or_separators() {
        for key in [
            "name",
            "firstName",
            "Last-Name",
            "customer_name",
            "Vorname",
            "Empfänger",
            "empfaenger",
            "UNTERZEICHNER",
        ] {
            assert!(is_name_key(key), "{key}");
        }
        for key in [
            "filename",
            "tool_name",
            "company",
            "supplier",
            "invoice_number",
        ] {
            assert!(!is_name_key(key), "{key}");
        }
    }

    #[test]
    fn the_english_counterparts_and_the_other_listed_keys_name_a_person() {
        for key in [
            "customer",
            "contact",
            "contact_person",
            "client",
            "client_name",
            "signer",
            "signatory",
            "signed_by",
            "author",
            "patient",
            "employee",
            "kontakt",
            "kundin",
            "mitarbeiter",
            "unterschrift",
        ] {
            assert!(is_name_key(key), "{key}");
        }
        for key in [
            "from", "to", "user", "username", "owner", "assignee", "person",
        ] {
            assert!(!is_name_key(key), "{key} often holds something else");
        }
    }

    #[test]
    fn a_name_is_capitalised_words_initials_and_particles() {
        for name in [
            "Jane",
            "Jane Roe",
            "J. Roe",
            "Anna-Lena Beispiel",
            "O'Brien",
            "JANE ROE",
        ] {
            assert!(is_name_shaped(name), "{name}");
        }
        assert!(is_name_shaped("Lena von Beispiel"));
        for not in [
            "get_invoice",
            "lookup",
            "Jane  Roe",
            "von Beispiel",
            "A B C D E",
            "x@y.z",
        ] {
            assert!(!is_name_shaped(not), "{not}");
        }
    }

    #[test]
    fn salutations_and_titles_find_one_or_two_words_and_pass_titles_over() {
        assert_eq!(find_names("Dear Jane Roe, thank you"), ["Jane Roe"]);
        assert_eq!(find_names("Hi Jane, the invoice"), ["Jane"]);
        assert_eq!(find_names("Mr. Roe called"), ["Roe"]);
        assert_eq!(find_names("Liebe Erika, danke"), ["Erika"]);
        assert_eq!(
            find_names("Sehr geehrter Herr Dr. Mustermann,"),
            ["Mustermann"]
        );
        assert!(find_names("Sehr geehrte Damen und Herren,").is_empty());
        assert!(find_names("Dear Team, hi there").is_empty());
        assert!(
            find_names("latency 300 ms Total").is_empty(),
            "titles are capitalised"
        );
    }

    #[test]
    fn a_comma_a_line_break_or_a_no_break_space_may_follow_the_salutation_or_title() {
        assert_eq!(
            find_names("Hello, Vera Fiktiva, your order shipped."),
            ["Vera Fiktiva"]
        );
        assert_eq!(find_names("Hi, Wim!"), ["Wim"]);
        assert_eq!(
            find_names("Dear\nXena Probandin,\nyour order shipped."),
            ["Xena Probandin"]
        );
        assert_eq!(
            find_names("Dear\u{A0}Yara Testfall, your order shipped."),
            ["Yara Testfall"]
        );
        assert_eq!(find_names("Mr.\u{A0}Probemann called"), ["Probemann"]);
        assert_eq!(
            find_names("Dear Jane\nRoe, the parcel left."),
            ["Jane\nRoe"]
        );
        assert!(find_names("Hi,\nPlease see the invoice.").is_empty());
        assert!(find_names("Hello,\nThank you for the order.").is_empty());
        assert_eq!(find_names("Hi Jane\nPlease find it."), ["Jane"]);
    }

    #[test]
    fn a_signature_stands_alone_after_a_closing() {
        assert_eq!(find_names("Best regards,\nJane Roe"), ["Jane Roe"]);
        assert_eq!(find_names("Thanks, Jane."), ["Jane"]);
        assert_eq!(find_names("Thanks, J."), ["J."]);
        assert_eq!(
            find_names("Viele Grüße\n\nErika Mustermann\n"),
            ["Erika Mustermann"]
        );
        assert!(find_names("Thanks for the invoice, Jane Roe will pay").is_empty());
        assert!(find_names("Thanks!\nPlease send the invoice again").is_empty());
        assert!(find_names("Viele Grüße\nIhr Team").is_empty());
    }

    #[test]
    fn a_signature_on_the_line_after_a_closing_with_words_after_it_is_found() {
        assert_eq!(
            find_names("Please send it.\n\nThanks in advance,\nFrida Probe"),
            ["Frida Probe"]
        );
        assert_eq!(
            find_names("Bitte schicken.\n\nViele Grüße aus Berlin\nGustav Probe"),
            ["Gustav Probe"]
        );
    }

    #[test]
    fn a_member_written_inside_a_text_counts_by_its_key() {
        assert_eq!(
            find_names(r#"{"customer_name": "Jane Roe", "supplier": "Supplier 007"}"#),
            ["Jane Roe"]
        );
        assert_eq!(find_names(r#"{\"vorname\":\"Erika\"}"#), ["Erika"]);
        assert!(find_names(r#"{"name": "lookup_invoice"}"#).is_empty());
        assert_eq!(
            find_names(r#"{"customer_name": "Roe, Jane"}"#),
            ["Roe, Jane"]
        );
    }

    fn all_names(value: &Value) -> Vec<String> {
        let mut out = Vec::new();
        names_in(value, false, &mut out);
        out
    }

    #[test]
    fn a_text_that_holds_json_is_read_by_every_rule() {
        let text = json!(
            r#"{"total": 1, "reply": "Your order has shipped.\n\nKind regards,\nPaul Platzhalter"}"#
        );
        assert_eq!(all_names(&text), ["Paul Platzhalter"]);
        let german = json!(
            r#"{"antwort": "Das Paket ist unterwegs.\n\nMit freundlichen Grüßen\nKlara Fiktiv"}"#
        );
        assert_eq!(all_names(&german), ["Klara Fiktiv"]);
        assert_eq!(
            all_names(&json!(r#"{"recipient": ["Jane Roe"]}"#)),
            ["Jane Roe"]
        );
    }

    #[test]
    fn a_name_in_a_key_is_found() {
        assert_eq!(all_names(&json!({"Dear Jane Roe,": 1})), ["Jane Roe"]);
    }

    #[test]
    fn a_value_under_a_person_key_counts_whatever_its_shape_but_the_bare_name_must_look_like_one() {
        let value = json!({
            "customer_name": "Roe, Jane",
            "contact_name": "Quirin Testmann (Accounts)",
            "sender": "Rosa  Demo",
            "kunde": "piet probst",
            "name": "lookup_invoice",
        });
        let mut found = all_names(&value);
        found.sort();
        assert_eq!(
            found,
            [
                "Quirin Testmann (Accounts)",
                "Roe, Jane",
                "Rosa  Demo",
                "piet probst"
            ]
        );
    }

    #[test]
    fn the_bare_name_of_a_tool_is_not_a_person() {
        let value = json!({
            "tools": [{"name": "Search", "description": "Search the web"}],
            "messages": [{"role": "assistant", "tool_calls": [
                {"type": "function", "function": {"name": "Hunter", "arguments": "{}"}}]},
                {"type": "tool_use", "name": "Parker", "input": {"name": "Jane Roe"}}],
            "contact": {"name": "Nora Fictus"},
        });
        let mut found = all_names(&value);
        found.sort();
        assert_eq!(found, ["Jane Roe", "Nora Fictus"]);
        let mut tools = Vec::new();
        names_in(&json!([{"name": "Search"}]), true, &mut tools);
        assert!(tools.is_empty());
    }

    #[test]
    fn the_bare_name_of_a_tool_in_json_text_is_not_a_person_but_a_repeated_name_key_is_read() {
        let mut found = Vec::new();
        for text in [
            r#"{"tools": [{"name": "Search", "description": "Search the web"}]}"#,
            r#"{"type": "function", "function": {"name": "Lookup", "arguments": "{}"}}"#,
        ] {
            names_in(&json!(text), false, &mut found);
        }
        assert!(found.is_empty(), "{found:?}");
        names_in(
            &json!(r#"{"name": "Nora Fictus", "name": "Data Export"}"#),
            false,
            &mut found,
        );
        assert!(found.contains(&"Nora Fictus".to_string()), "{found:?}");
    }
}
