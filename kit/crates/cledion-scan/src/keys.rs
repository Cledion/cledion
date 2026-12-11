//! The detectors' matches that the scan does not list as key places. The detectors are built to
//! redact, so they catch anything shaped like a secret; a key place must be one. Not listed: a
//! password, card, IBAN or connection string in a locale or translation file (its keys and tokens
//! are); a card number without a card's prefix and length, or
//! not standing alone (in an address, a list of numbers, an SVG path); an IBAN not in capitals,
//! not of its country's length or not standing alone; a password in prose, a route path, a
//! placeholder or a phrase of words (a service's one-word default, `POSTGRES_PASSWORD=postgres`,
//! stays a password); a connection string whose password is a placeholder; a key whose only
//! key-like run is a constant's name or a placeholder of words.

use cledion_redact::patterns::{iban_of_its_country_length, iban_valid, luhn_valid};
use cledion_redact::{Kind, Span};

/// The rules the key check runs: the detectors that find what may be a secret. Today the
/// redaction crate's own patterns; when its shared rule set is merged, this is the one place to
/// switch to it.
pub struct Rules {
    detect: fn(&str) -> Vec<Span>,
}

impl Rules {
    /// The redaction crate's patterns, as they stand.
    pub fn today() -> Self {
        Rules {
            detect: cledion_redact::find_secrets,
        }
    }

    /// Rules that detect with `detect`.
    pub fn with(detect: fn(&str) -> Vec<Span>) -> Self {
        Rules { detect }
    }
}

/// The matches in `probe` (`name="value"` for a value given to `context`, else the string's text)
/// that may be keys: the rules' matches, and a key-shaped value given to a provider-named key
/// variable (`GROQ_KEY`, `AZURE_OPENAI_KEY`) or to `api_key`, which the rules may miss. The
/// caller then leaves out what `not_a_key` says is none.
pub fn find(probe: &str, context: Option<&str>, rules: &Rules) -> Vec<Span> {
    let mut spans = (rules.detect)(probe);
    let Some(name) = context else {
        return spans;
    };
    let (start, end) = (name.len() + 2, probe.len().saturating_sub(1));
    let Some(value) = probe.get(start..end) else {
        return spans;
    };
    let covered = spans.iter().any(|s| s.start < end && s.end > start);
    if !covered && key_name(name) && key_shaped(value) {
        spans.push(Span {
            start,
            end,
            kind: Kind::ApiKey,
        });
    }
    spans
}

/// The providers whose name in a variable's name marks the key of their API.
const KEY_PROVIDERS: &[&str] = &[
    "openai",
    "azure",
    "anthropic",
    "claude",
    "groq",
    "mistral",
    "cohere",
    "together",
    "replicate",
    "hf",
    "huggingface",
    "huggingfacehub",
    "xai",
    "grok",
    "gemini",
    "google",
    "deepseek",
    "perplexity",
    "fireworks",
    "openrouter",
    "voyage",
    "sarvam",
];

/// A key variable's name: `api_key`, or a name ending in `key` or `token` that holds a
/// provider's name (`GROQ_KEY`, `AZURE_OPENAI_KEY`, `hfToken`).
fn key_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "api_key" || lower == "apikey" {
        return true;
    }
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let ends = lower.ends_with("key") || lower.ends_with("token");
    let names_one = match words.as_slice() {
        [one] => KEY_PROVIDERS.iter().any(|p| one.starts_with(p)),
        _ => words.iter().any(|w| KEY_PROVIDERS.contains(w)),
    };
    ends && names_one
}

/// A value shaped like a key: no spaces, and a run of key characters with letters and digits,
/// or 32 hex characters or more (an Azure key).
fn key_shaped(value: &str) -> bool {
    !value.contains(char::is_whitespace) && (secret_run(value) || hex_key(value))
}

/// 32 hex characters or more: an Azure key, or a hash.
fn hex_key(value: &str) -> bool {
    value.len() >= 32 && value.chars().all(|c| c.is_ascii_hexdigit())
}

/// A key's placeholder: `REPLACE_ME`, `your-key` (or `your_api_key`), or a run of four `0`s or
/// `x`s (`sk-xxxx…`, `…_0000`), in any case.
fn key_placeholder(value: &str) -> bool {
    const WORDS: [&str; 7] = [
        "replace_me",
        "replace-me",
        "replaceme",
        "your-key",
        "your_key",
        "your-api-key",
        "your_api_key",
    ];
    let lower = value.to_ascii_lowercase();
    WORDS.iter().any(|w| lower.contains(w)) || lower.contains("0000") || lower.contains("xxxx")
}

/// A name for a hash of a key, not the key: `hashed_api_key`, `key_hash`, `token_sha256`.
fn hash_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("hashed_")
        || lower.starts_with("hash_")
        || lower.ends_with("_hash")
        || lower.ends_with("_sha256")
        || lower.ends_with("_digest")
}

/// The folders that hold translations: their human text is no key.
const LOCALE_FOLDERS: [&str; 6] = ["locales", "locale", "i18n", "l10n", "translations", "lang"];

/// A locale or translation file, by a folder on its path (`web/src/locales/fr.ts`).
pub fn locale_file(rel: &str) -> bool {
    let mut folders: Vec<&str> = rel.split('/').collect();
    folders.pop();
    folders
        .iter()
        .any(|d| LOCALE_FOLDERS.iter().any(|f| d.eq_ignore_ascii_case(f)))
}

/// A match in a locale or translation file that is its human text: a password, a card, an IBAN
/// or a connection string there is a translation's words. A key, a token or a private key is
/// kept: such a folder may hold code too (`src/lang/chains.py`), and no translation is shaped
/// like `sk-proj-...`.
pub fn locale_text(rel: &str, kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Password | Kind::Card | Kind::Iban | Kind::ConnectionString
    ) && locale_file(rel)
}

/// A detector's match in `probe` (`name="value"` for a value given to a name, else the string's
/// text) that is no key, by the rules above. `kind` is the kind the scan reads it as.
pub fn not_a_key(probe: &str, start: usize, end: usize, kind: Kind, context: Option<&str>) -> bool {
    let found = probe.get(start..end).unwrap_or("");
    match kind {
        Kind::Card => !card(probe, start, end, body_of(probe, context)),
        Kind::Iban => !iban(probe, start, end),
        Kind::Password => not_a_password(probe, start, end),
        Kind::ConnectionString => placeholder(connection_password(found)),
        Kind::ApiKey | Kind::Token => {
            let (key, _, value) = assignment(probe, start, end);
            let hashed = key.or(context).is_some_and(hash_name)
                && value.chars().all(|c| c.is_ascii_hexdigit());
            placeholder(value)
                || key_placeholder(value)
                || hashed
                || !(secret_run(value) || hex_key(value))
        }
        _ => false,
    }
}

/// The string's own text: the probe without its `name="` and closing quote.
fn body_of<'a>(probe: &'a str, context: Option<&str>) -> &'a str {
    match context {
        Some(name) => probe
            .get(name.len() + 2..probe.len().saturating_sub(1))
            .unwrap_or(probe),
        None => probe,
    }
}

// ----- cards -----

/// A card number: digits with single spaces or dashes between card-sized groups, a card's
/// prefix for its length, Luhn, and standing alone (nothing glued to it, not in an address, a
/// list of numbers or an SVG path).
fn card(probe: &str, start: usize, end: usize, body: &str) -> bool {
    let found = &probe[start..end];
    if !found
        .chars()
        .all(|c| c.is_ascii_digit() || c == ' ' || c == '-')
    {
        return false;
    }
    let digits: String = found.chars().filter(char::is_ascii_digit).collect();
    let groups: Vec<usize> = found.split([' ', '-']).map(str::len).collect();
    card_prefix(&digits)
        && luhn_valid(&digits)
        && (groups.len() == 1 || card_groups(&groups))
        && standalone(probe, start, end)
        && !numeric_list(probe, start, end)
        && !svg_path(body)
}

/// The card networks' prefixes, each with its lengths (ISO/IEC 7812 issuer ranges).
fn card_prefix(d: &str) -> bool {
    let n = d.len();
    let p = |k: usize| d.get(..k).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let visa = d.starts_with('4') && matches!(n, 13 | 16 | 19);
    let mastercard = ((51..=55).contains(&p(2)) || (2221..=2720).contains(&p(4))) && n == 16;
    let amex = matches!(p(2), 34 | 37) && n == 15;
    let long = (16..=19).contains(&n);
    let diners = ((300..=305).contains(&p(3)) || matches!(p(2), 36 | 38 | 39) || p(4) == 3095)
        && (14..=19).contains(&n);
    let jcb = (3528..=3589).contains(&p(4)) && long;
    let discover = (p(4) == 6011 || (644..=649).contains(&p(3)) || p(2) == 65) && long;
    let unionpay = p(2) == 62 && long;
    let mir = (2200..=2204).contains(&p(4)) && long;
    let maestro = matches!(
        p(4),
        5018 | 5020 | 5038 | 5893 | 6304 | 6759 | 6761 | 6762 | 6763
    ) && (13..=19).contains(&n);
    visa || mastercard || amex || diners || jcb || discover || unionpay || mir || maestro
}

/// Groups as cards are printed: fours with a shorter last one, or Amex's and Diners' 4-6-5, 4-6-4.
fn card_groups(groups: &[usize]) -> bool {
    let Some((last, head)) = groups.split_last() else {
        return false;
    };
    (head.iter().all(|g| *g == 4) && (1..=4).contains(last))
        || groups == [4, 6, 5]
        || groups == [4, 6, 4]
}

/// Nothing glued to either end (a letter, a digit, a decimal point, a path's or a number's
/// sign), and not part of an address (a word holding `/` or `@`).
fn standalone(probe: &str, start: usize, end: usize) -> bool {
    let before = probe[..start].chars().next_back();
    let after = probe[end..].chars().next();
    let glued =
        |c: Option<char>, signs: &str| c.is_some_and(|c| c.is_alphanumeric() || signs.contains(c));
    !glued(before, "._-/+#%*@$\\") && !glued(after, "._-/%@+*") && !in_address(probe, start, end)
}

/// Whether the word around `start..end` (up to a space, a quote or a bracket) holds `/` or `@`.
fn in_address(probe: &str, start: usize, end: usize) -> bool {
    let stop = |c: char| c.is_whitespace() || "\"'`<>()[]{}".contains(c);
    let from = probe[..start]
        .char_indices()
        .rev()
        .find(|(_, c)| stop(*c))
        .map_or(0, |(i, c)| i + c.len_utf8());
    let to = probe[end..]
        .char_indices()
        .find(|(_, c)| stop(*c))
        .map_or(probe.len(), |(i, _)| end + i);
    probe[from..to].contains(['/', '@'])
}

/// One number of a list of numbers: a shorter number next to it, across a comma.
fn numeric_list(probe: &str, start: usize, end: usize) -> bool {
    let short = |run: &str| {
        let digits = run.chars().filter(char::is_ascii_digit).count();
        digits > 0 && digits < 13
    };
    let next: String = probe[end..]
        .trim_start_matches([' ', '\t'])
        .strip_prefix(',')
        .map(|r| {
            r.trim_start()
                .chars()
                .take_while(|c| c.is_ascii_digit() || matches!(c, '.' | '-'))
                .collect()
        })
        .unwrap_or_default();
    let previous: String = probe[..start]
        .trim_end_matches([' ', '\t'])
        .strip_suffix(',')
        .map(|l| {
            l.trim_end()
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit() || matches!(c, '.' | '-'))
                .collect()
        })
        .unwrap_or_default();
    short(&next) || short(&previous)
}

/// SVG path data: a moveto first, then only commands and numbers.
fn svg_path(body: &str) -> bool {
    let t = body.trim();
    let mut commands = 0;
    for c in t.chars() {
        if "MmLlHhVvCcSsQqTtAaZz".contains(c) {
            commands += 1;
        } else if !(c.is_ascii_digit() || c.is_whitespace() || ",.-+eE".contains(c)) {
            return false;
        }
    }
    commands >= 2 && t.starts_with(['M', 'm'])
}

// ----- IBANs -----

/// An IBAN: capitals and digits, its country's length, mod 97, groups of four when spaced, and
/// standing alone.
fn iban(probe: &str, start: usize, end: usize) -> bool {
    let found = &probe[start..end];
    let compact: String = found.chars().filter(|c| !c.is_whitespace()).collect();
    let groups: Vec<usize> = found.split_whitespace().map(str::len).collect();
    compact
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && iban_valid(&compact)
        && iban_of_its_country_length(&compact)
        && (groups.len() == 1 || card_groups(&groups))
        && standalone(probe, start, end)
}

// ----- passwords and keys -----

/// The key, its separator and the value of a match: from the match itself when it holds its key
/// (`Password: x`, `password=x`), else from the text just before it (`name="` for a value given
/// to a name, `POSTGRES_PASSWORD=` in a command). The value without its quotes or a closing `;`.
/// A base64 value's closing `=` padding is the value's, never the separator.
fn assignment(probe: &str, start: usize, end: usize) -> (Option<&str>, Option<char>, &str) {
    let found = &probe[start..end];
    let keyed = found.trim_end_matches('=').find(['=', ':']).filter(|&i| {
        let k = found[..i].trim_matches(['"', '\'', ' ', '\t']);
        !k.is_empty()
            && k.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' '))
    });
    let (key, sep, value) = match keyed {
        Some(i) => (
            Some(found[..i].trim_matches(['"', '\'', ' ', '\t'])),
            found[i..].chars().next(),
            &found[i + 1..],
        ),
        None => {
            let head = probe[..start].trim_end_matches(['"', '\'', ' ', '\t']);
            let sep = head.chars().next_back().filter(|c| matches!(c, '=' | ':'));
            let key = sep.map(|s| {
                let before = head[..head.len() - s.len_utf8()].trim_end_matches(['"', '\'', ' ']);
                let from = before
                    .char_indices()
                    .rev()
                    .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
                    .map_or(0, |(i, c)| i + c.len_utf8());
                &before[from..]
            });
            (key.filter(|k| !k.is_empty()), sep, found)
        }
    };
    let value = value.trim().trim_end_matches(';').trim();
    let value = ['"', '\'']
        .iter()
        .find_map(|q| value.strip_prefix(*q).and_then(|v| v.strip_suffix(*q)))
        .unwrap_or(value);
    (key, sep, value)
}

/// A password match that is no password: a placeholder, a route path, a phrase of words, or a
/// word after `password:` that a sentence goes on from ("PASS: 12 of 12 checks green", "Password:
/// (leave blank to make one)"). A one-word default named after its service
/// (`POSTGRES_PASSWORD=postgres`) stays a password, and so does a key-shaped value that a comment
/// follows (`password: <a key>  # prod`).
fn not_a_password(probe: &str, start: usize, end: usize) -> bool {
    let (_, sep, value) = assignment(probe, start, end);
    placeholder(value)
        || route(value)
        || phrase(value)
        || (sep == Some(':') && !secret_run(value) && prose_goes_on(&probe[end..]))
}

/// The rest of the line after a value starts with a space, then a word.
fn prose_goes_on(after: &str) -> bool {
    let line = after.split('\n').next().unwrap_or("");
    let rest = line.trim_start_matches([' ', '\t']);
    rest.len() < line.len()
        && rest
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || matches!(c, '(' | '[' | '#'))
}

/// A path of a web route: `/auth/change-password`.
fn route(v: &str) -> bool {
    v.len() > 1
        && v.starts_with('/')
        && !v.starts_with("//")
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/-_.:?=&%".contains(c))
}

/// Two words or more of letters, the first capitalised: a label or a sentence ("Mot de passe").
fn phrase(v: &str) -> bool {
    let words: Vec<&str> = v.split_whitespace().collect();
    words.len() >= 2
        && v.chars().next().is_some_and(char::is_uppercase)
        && words.iter().all(|w| {
            let w = w.trim_end_matches(['.', ',', '!', '?', ':', ';']);
            !w.is_empty()
                && w.chars()
                    .all(|c| c.is_alphabetic() || matches!(c, '\'' | '-' | '\u{2019}'))
        })
}

/// A value that stands for one: a word that names the secret (`password`, `secret`), a name in
/// marks (`__NAME__`, `${NAME}`, `{{name}}`, `<name>`, `[name]`, `%NAME%`, `$NAME`), or one
/// character repeated (`****`).
fn placeholder(v: &str) -> bool {
    const WORDS: [&str; 13] = [
        "password",
        "pass",
        "passwd",
        "pwd",
        "pw",
        "secret",
        "changeme",
        "change_me",
        "mypassword",
        "yourpassword",
        "your_password",
        "your-password",
        "mysecretpassword",
    ];
    let v = v.trim();
    let Some(first) = v.chars().next() else {
        return false;
    };
    let wrapped = |open: &str, close: &str| {
        v.len() > open.len() + close.len() && v.starts_with(open) && v.ends_with(close)
    };
    let name = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    };
    WORDS.iter().any(|w| v.eq_ignore_ascii_case(w))
        || (wrapped("__", "__") && name(&v[2..v.len() - 2]))
        || wrapped("${", "}")
        || wrapped("$(", ")")
        || wrapped("{{", "}}")
        || wrapped("<", ">")
        || wrapped("[", "]")
        || (wrapped("%", "%") && name(&v[1..v.len() - 1]))
        || (first == '$'
            && v.len() > 1
            && v[1..]
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
        || (v.chars().count() >= 3 && v.chars().all(|c| c == first))
}

/// A connection string's password: between `user:` and `@` in an address, or after
/// `Password=` (or `Pwd=`) up to `;`.
fn connection_password(found: &str) -> &str {
    if let Some(i) = found.find("://") {
        let rest = &found[i + 3..];
        let user_info = rest.split('@').next().unwrap_or("");
        return user_info.split_once(':').map_or("", |(_, p)| p);
    }
    let lower = found.to_ascii_lowercase();
    let at = ["password", "pwd"]
        .iter()
        .filter_map(|k| lower.rfind(k).map(|i| i + k.len()))
        .max();
    let Some(at) = at else {
        return "";
    };
    let rest = found[at..].trim_start();
    let Some(rest) = rest.strip_prefix('=') else {
        return "";
    };
    let value = rest.split(';').next().unwrap_or("").trim();
    ['"', '\'']
        .iter()
        .find_map(|q| value.strip_prefix(*q).and_then(|v| v.strip_suffix(*q)))
        .unwrap_or(value)
}

/// A run of twelve key characters or more with letters and digits in it that is neither a
/// constant's name (`MEM0_API_KEY`) nor words joined by dashes or underscores, each short
/// (`sk-my-openai-1st-key`).
fn secret_run(value: &str) -> bool {
    value
        .split(|c: char| !(c.is_ascii_alphanumeric() || "-_+/=".contains(c)))
        .any(|w| {
            let constant = w.contains('_')
                && w.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
            let words = w.contains(['-', '_']) && w.split(['-', '_']).all(|p| p.len() <= 7);
            w.len() >= 12
                && w.chars().any(|c| c.is_ascii_digit())
                && w.chars().any(|c| c.is_ascii_alphabetic())
                && !constant
                && !words
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_files_are_known_by_a_folder() {
        assert!(locale_file("web/src/locales/fr.ts"));
        assert!(locale_file("i18n/en.py"));
        assert!(locale_file("app/Lang/de.ts"));
        assert!(!locale_file("app/locales.ts"));
        assert!(!locale_file("app/language/parse.py"));
    }

    #[test]
    fn card_prefixes_go_with_their_lengths() {
        assert!(card_prefix("4000000000000"));
        assert!(card_prefix("4000000000000000"));
        assert!(!card_prefix("40000000000000"));
        assert!(card_prefix("5500000000000000"));
        assert!(card_prefix("2221000000000000"));
        assert!(card_prefix("340000000000000"));
        assert!(!card_prefix("3400000000000000"));
        assert!(!card_prefix("1725629836652"));
        assert!(!card_prefix("3141592653589793"));
        assert!(card_groups(&[4, 4, 4, 4]));
        assert!(card_groups(&[4, 6, 5]));
        assert!(!card_groups(&[2, 6, 4, 4]));
    }

    #[test]
    fn assignments_are_split_into_key_separator_and_value() {
        let probe = "HINT=\"run -e POSTGRES_PASSWORD=postgres -p 1\"";
        let at = probe.find("postgres ").unwrap();
        assert_eq!(
            assignment(probe, at, at + 8),
            (Some("POSTGRES_PASSWORD"), Some('='), "postgres")
        );
        assert_eq!(
            assignment("Password: x9", 0, 12),
            (Some("Password"), Some(':'), "x9")
        );
        let probe = "api_key=\"abc\"";
        assert_eq!(
            assignment(probe, 9, 12),
            (Some("api_key"), Some('='), "abc")
        );
    }

    #[test]
    fn placeholders_and_secret_runs() {
        for p in [
            "__APP_PASSWORD__",
            "${E2E_KEY}",
            "{{ password }}",
            "<password>",
            "%DB_PASS%",
            "$DB_PASSWORD",
            "*****",
            "password",
        ] {
            assert!(placeholder(p), "{p}");
        }
        assert!(!placeholder("Xk9mQ2vLp7wR"));
        assert!(!secret_run("Override API key (env: MEM0_API_KEY)."));
        assert!(!secret_run("sk-my-openai-1st-key"));
        assert!(secret_run("sk-proj-Xk9mQ2vLp7wR"));
        assert_eq!(
            connection_password("postgresql://username:password@localhost/db"),
            "password"
        );
        assert_eq!(connection_password("Server=x;Pwd=abc;"), "abc");
    }
}
