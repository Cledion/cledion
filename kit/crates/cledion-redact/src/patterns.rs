//! The detectors: one regex per secret or personal-data shape, with an optional validator
//! (Luhn for cards, ISO 7064 mod 97 for IBANs, a digit count for phone numbers, a decoded
//! `user:password` for Basic credentials).
//!
//! Ported from an earlier redaction, written in Python. Python's `re` has look-around
//! assertions and the `regex` crate has none, so every look-behind is a predicate on the
//! character before a match (`Detector::before`, checked after the fact) and every
//! look-ahead became a consuming alternative after the real span, which is capture group 1.
//! Both engines are leftmost-first, so the spans are the ones Python finds.

use std::sync::LazyLock;

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use regex::{Match, Regex};

use crate::{is_placeholder, Kind};

/// The longest window of a match's tokens its validator accepts, as byte offsets.
pub(crate) type WindowSearch = fn(&str, &[(usize, usize)]) -> Option<(usize, usize)>;

/// Every valid span, as byte offsets, that a number touching it hides from a detector's regex.
pub(crate) type AdjacentSearch = fn(&str) -> Vec<(usize, usize)>;

/// One detector, highest priority first in [`SECRETS`] and [`PERSONAL`].
pub(crate) struct Detector {
    pub(crate) kind: Kind,
    /// The regex; the redacted span is its first capture group that took part, else the whole
    /// match.
    regex: Regex,
    /// The emulated look-behind: true when the character before the span (`None` at the
    /// start of the text) lets the match stand.
    before: fn(Option<char>) -> bool,
    /// Accepts the span's text; a rejected span is trimmed to a token-aligned sub-span.
    pub(crate) validator: Option<fn(&str) -> bool>,
    /// A faster search for that sub-span than trying every token window, for a validator whose
    /// match has no length bound.
    pub(crate) longest_window: Option<WindowSearch>,
    /// More valid spans of this kind, which a number touching them hides from the regex.
    pub(crate) adjacent: Option<AdjacentSearch>,
    /// The rule's name, as [`crate::secret_rule`] gives it.
    pub(crate) rule: &'static str,
    /// How code may name a value instead of holding it, for a detector of a value assigned to a
    /// key (`api_key=key`); `None` when its match is a secret wherever it stands.
    pub(crate) assigned: Option<Assigned>,
}

/// Where a detector's value is in its span, for code that may name a value instead of holding it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Assigned {
    /// The span is the value.
    Value,
    /// The span holds its key: the value follows the first `:` or `=`.
    AfterSign,
}

impl Detector {
    fn named(self, rule: &'static str) -> Self {
        Detector { rule, ..self }
    }

    fn assigned(self, how: Assigned) -> Self {
        Detector {
            assigned: Some(how),
            ..self
        }
    }

    /// The next span at or after byte `pos`, as `(start, end, match_end)`: the span's bytes
    /// and the end of the whole match (the consumed look-ahead character included). A span
    /// that is exactly a placeholder is already redacted and is passed over.
    pub(crate) fn find_at(&self, text: &str, mut pos: usize) -> Option<(usize, usize, usize)> {
        while pos <= text.len() {
            let caps = self.regex.captures_at(text, pos)?;
            let whole = caps.get(0)?;
            let span = caps.iter().skip(1).flatten().next().unwrap_or(whole);
            if (self.before)(text[..span.start()].chars().next_back())
                && !is_placeholder(span.as_str())
            {
                return Some((span.start(), span.end(), whole.end()));
            }
            pos = next_char(text, span.start());
        }
        None
    }

    /// The span that starts exactly at `pos`, if any (Python's `regex.match(text, pos)`).
    pub(crate) fn match_at(&self, text: &str, pos: usize) -> Option<(usize, usize)> {
        let (start, end, _) = self.find_at(text, pos)?;
        (start == pos).then_some((start, end))
    }
}

/// The byte offset of the character after the one starting at `pos`.
pub(crate) fn next_char(text: &str, pos: usize) -> usize {
    text[pos..]
        .chars()
        .next()
        .map_or(text.len() + 1, |c| pos + c.len_utf8())
}

fn any_before(_: Option<char>) -> bool {
    true
}

/// `(?<![\d-])`
fn not_digit_or_dash(c: Option<char>) -> bool {
    !c.is_some_and(|c| c.is_ascii_digit() || c == '-')
}

/// `(?<![\w.+-])`
fn not_word_dot_plus_dash(c: Option<char>) -> bool {
    !c.is_some_and(|c| is_word(c) || matches!(c, '.' | '+' | '-'))
}

/// `(?<![\w+])`
fn not_word_or_plus(c: Option<char>) -> bool {
    !c.is_some_and(|c| is_word(c) || c == '+')
}

/// Python's `\w` for `str` patterns: letters, digits, the underscore (Unicode).
pub(crate) fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Every pattern is a literal (or built from literals) in this crate, and each module's
/// `every_pattern_compiles` test covers its own.
pub(crate) fn compile(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap_or_else(|e| panic!("redaction pattern does not compile: {e}"))
}

fn detector(
    kind: Kind,
    pattern: &str,
    before: fn(Option<char>) -> bool,
    validator: Option<fn(&str) -> bool>,
) -> Detector {
    Detector {
        kind,
        regex: compile(pattern),
        before,
        validator,
        longest_window: None,
        adjacent: None,
        rule: "",
        assigned: None,
    }
}

/// Luhn checksum over the digits of `number` (separators ignored).
pub fn luhn_valid(number: &str) -> bool {
    let digits: Vec<u32> = number.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() < 2 {
        return false;
    }
    let total: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            if i % 2 == 1 {
                let doubled = d * 2;
                if doubled > 9 {
                    doubled - 9
                } else {
                    doubled
                }
            } else {
                d
            }
        })
        .sum();
    total.is_multiple_of(10)
}

/// 13-19 digits, Luhn-valid, not a run of one repeated digit.
pub fn is_card_number(candidate: &str) -> bool {
    let digits: String = candidate.chars().filter(char::is_ascii_digit).collect();
    let distinct = digits
        .chars()
        .next()
        .is_some_and(|first| digits.chars().any(|c| c != first));
    (13..=19).contains(&digits.len()) && distinct && luhn_valid(&digits)
}

/// ISO 13616 IBAN check: length 15-34 and mod-97 remainder 1.
pub fn iban_valid(candidate: &str) -> bool {
    let iban: String = candidate
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if !(15..=34).contains(&iban.len()) {
        return false;
    }
    let bytes = iban.as_bytes();
    let shape = bytes[..2].iter().all(u8::is_ascii_uppercase)
        && bytes[2..4].iter().all(u8::is_ascii_digit)
        && bytes[4..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    if !shape {
        return false;
    }
    let rearranged = bytes[4..].iter().chain(&bytes[..4]);
    let mut remainder: u32 = 0;
    for &b in rearranged {
        let value = if b.is_ascii_digit() {
            u32::from(b - b'0')
        } else {
            u32::from(b - b'A') + 10
        };
        let base = if value >= 10 { 100 } else { 10 };
        remainder = (remainder * base + value) % 97;
    }
    remainder == 1
}

/// Whether `candidate` has its country's IBAN length, by ISO 13616's registry; separators aside.
pub fn iban_of_its_country_length(candidate: &str) -> bool {
    crate::adjacent::iban_of_its_length(candidate)
}

/// Standard base64, its padding optional (a credential pasted without its `=` still counts).
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// A credential after "Bearer", not a word: 20 characters or more before its padding, or 10 or
/// more with a digit among them.
pub fn is_bearer_credential(candidate: &str) -> bool {
    let body = candidate.trim_end_matches('=');
    body.len() >= 20 || (body.len() >= 10 && body.bytes().any(|b| b.is_ascii_digit()))
}

/// An HTTP Basic credential: base64 of bytes holding a colon (`user:password`), so "Basic
/// understanding" is not one. RFC 7617 leaves the charset to the client: bytes that are not
/// UTF-8 are read as ISO-8859-1, whose C0 and C1 ranges are its control characters.
pub fn is_basic_credential(candidate: &str) -> bool {
    let Ok(bytes) = BASE64.decode(candidate) else {
        return false;
    };
    let control = match std::str::from_utf8(&bytes) {
        Ok(text) => text.chars().any(char::is_control),
        Err(_) => bytes.iter().any(|b| *b < 0x20 || (0x7f..=0x9f).contains(b)),
    };
    bytes.contains(&b':') && !control
}

/// A bare `pass:` value that is not a count, a score or a fraction ("Test pass: 5 of 6"), a
/// grader's verdict ("pass: true", "Pass: yes") or an article ("First pass: the model …").
pub fn is_pass_value(candidate: &str) -> bool {
    static NUMBER: LazyLock<Regex> =
        LazyLock::new(|| compile(r"^[+-]?\d+(?:[.,]\d+)?(?:/\d+(?:[.,]\d+)?)?%?$"));
    const NOT_SECRETS: [&str; 10] = [
        "true", "false", "yes", "no", "pass", "fail", "ok", "the", "a", "an",
    ];
    let value = candidate.trim_matches(|c| c == '"' || c == '\'');
    !value.is_empty()
        && !NUMBER.is_match(value)
        && !NOT_SECRETS.iter().any(|w| value.eq_ignore_ascii_case(w))
}

static DATE_LIKE: LazyLock<Regex> = LazyLock::new(|| compile(r"^\d{1,4}[./-]\d{1,2}[./-]\d{1,4}$"));

/// A phone number's extension: `x45`, `ext. 45`.
pub(crate) const EXTENSION: &str = r" ?(?:(?i:x)|(?i:ext)\.? ?)\d{1,6}";

/// The extension at the end of a phone number, if it has one.
pub(crate) static EXTENSION_AT_END: LazyLock<Regex> =
    LazyLock::new(|| compile(&format!("(?:{EXTENSION})$")));

/// 8-15 digits (E.164 bounds, minus short service numbers), an extension aside; dates are not
/// phones.
pub fn is_phone_number(candidate: &str) -> bool {
    let number = EXTENSION_AT_END
        .find(candidate)
        .map_or(candidate, |m| &candidate[..m.start()]);
    let visible: String = number.chars().filter(|&c| !is_format(c)).collect();
    if DATE_LIKE.is_match(visible.trim()) {
        return false;
    }
    let digits = number.chars().filter(char::is_ascii_digit).count();
    (8..=15).contains(&digits)
}

/// The words a password is labelled with before a colon, in the languages a trace is likely written
/// in ("Passwort: …", "mot de passe : …").
pub(crate) const PASSWORD_LABELS: &str = r"password|passwd|passphrase|passwort|kennwort|contrase(?:\x{f1}|n)a|wachtwoord|senha|mot de passe|motdepasse|l\x{f6}senord|losenord|salasana|has\x{142}o|haslo";

/// Key names whose value is a password. `pass` alone is matched only as a quoted key with a
/// string value ([`PASS_KEY`], [`is_pass_key`]): its value is a grader's verdict or score
/// (`{"pass": true}`, "Test pass: 5 of 6") far more often than a secret.
const PASSWORD_KEYS: &str =
    "password|passwd|passphrase|pwd|passwort|kennwort|contrase(?:\u{f1}|n)a|wachtwoord|senha|motdepasse";
/// Key names whose value is an API key or a client secret (`x-api-key`, `DD-APPLICATION-KEY`).
const API_KEY_KEYS: &str =
    "(?:api|application)[_-]?key|client[_-]?secret|secret[_-]?key|private[_-]?key";
/// Key names whose value is a bearer credential.
const TOKEN_KEYS: &str = "(?:access|refresh|auth|id|session)[_-]?token|authorization";

/// The value after a secret-named key, as JSON writes it (`"key": "value"`), as JSON inside a
/// JSON string writes it (`\"key\":\"value\"`, the form of tool-call arguments), as Python
/// writes it (`'key': 'value'`), or bare (`key=value`; `Authorization: Bearer value` with its
/// scheme). Each form is a capture group that holds the value alone, so the quotes and the
/// JSON around it stay intact. A value that is exactly a placeholder is left as it is
/// ([`Detector::find_at`]), which keeps redaction idempotent.
const ASSIGNED_VALUE: &str = concat!(
    r#"(?:\\?["'])?[ \t]*[:=][ \t]*(?:"#,
    r#""((?:[^"\\\n]|\\.)+)""#,
    r#"|\\"((?:[^"\\\n]|\\\\(?:\\"|\\\\|[^"\\\n])|\\[^"\\\n])+)\\""#,
    r#"|'((?:[^'\\\n]|\\.)+)'"#,
    r#"|((?:(?:bearer|basic|token|digest)[ \t]+)?[^\s"'\\(){},;\&<>]+))"#,
);

/// A non-empty string after a quoted `pass` key: `"pass": "x"`, `'pass': 'x'`,
/// `\"pass\":\"x\"`. A boolean, a number or a bare value after it stays.
const PASS_KEY: &str = concat!(
    r#"(?i)(?:"pass"|\\"pass\\"|'pass')[ \t]*:[ \t]*(?:"#,
    r#""((?:[^"\\\n]|\\.)+)""#,
    r#"|\\"((?:[^"\\\n]|\\\\(?:\\"|\\\\|[^"\\\n])|\\[^"\\\n])+)\\""#,
    r#"|'((?:[^'\\\n]|\\.)+)')"#,
);

/// True for a JSON key named `pass`, whose strings are passwords and whose numbers and
/// booleans are a grader's verdict.
pub(crate) fn is_pass_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("pass")
}

/// A detector for a value assigned to a key whose name ends in one of `keys` (so
/// `db_password` counts), with the value alone as the span.
fn assignment(kind: Kind, keys: &str) -> Detector {
    detector(
        kind,
        &format!("(?i)(?:{keys}){ASSIGNED_VALUE}"),
        any_before,
        None,
    )
    .assigned(Assigned::Value)
}

/// Secret-named keys, by the kind of secret their value is.
static SECRET_KEYS: LazyLock<Vec<(Kind, Regex)>> = LazyLock::new(|| {
    [
        (Kind::Password, PASSWORD_KEYS),
        (Kind::ApiKey, API_KEY_KEYS),
        (Kind::Token, TOKEN_KEYS),
    ]
    .into_iter()
    .map(|(kind, keys)| (kind, compile(&format!("(?i)(?:{keys})$"))))
    .collect()
});

/// The kind of secret a JSON key's value is, when the key's name ends in a secret's name.
pub(crate) fn secret_key(key: &str) -> Option<Kind> {
    SECRET_KEYS
        .iter()
        .find(|(_, names)| names.is_match(key))
        .map(|(kind, _)| *kind)
}

/// The secret detectors, highest priority first (an overlap keeps the earlier kind).
pub(crate) static SECRETS: LazyLock<Vec<Detector>> = LazyLock::new(|| {
    vec![
        detector(
            Kind::PrivateKey,
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\z)",
            any_before,
            None,
        )
        .named("cledion:private-key"),
        detector(
            Kind::Token,
            // `{"` encodes as eyJ or eyI; `{ ` as eyA; `{` and a newline, a return or a tab
            // as ewo, ew0 or ewk (RFC 7519 allows whitespace in the JSON).
            r"\be(?:y[AIJ]|w[0ko])[\w-]{5,}\.e(?:y[AIJ]|w[0ko])[\w-]{5,}\.[\w-]{10,}",
            any_before,
            None,
        )
        .named("cledion:jwt"),
        // A URL with a password, its user name empty or not (`redis://:password@host`).
        detector(
            Kind::ConnectionString,
            r#"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|oracle|jdbc:[a-z]+|ftp|sftp|smtp|ldaps?)://[^\s:/@'"<>]*:[^\s@'"<>]+@[^\s'"<>]+"#,
            any_before,
            None,
        )
        .named("cledion:connection-url"),
        detector(
            Kind::ConnectionString,
            r#"(?i)(?:\b(?:Server|Data Source|Host|AccountName)\s*=(?:[^;\n\\]|\\[^n\s])*;(?:[^\n\\]|\\[^n\s])*?)?\b(?:Password|Pwd|AccountKey|SharedAccessKey)\s*=\s*(?:"[^"\n]*"|'[^'\n]*'|(?:[^;\s'"\\()]|\\[^n\s])+);?"#,
            any_before,
            None,
        )
        .named("cledion:connection-string")
        .assigned(Assigned::AfterSign),
        // New here: "password: hunter2" in notes, chats and config files (a quoted or a
        // bare value; a placeholder in brackets is already redacted text), in the languages
        // a trace is likely written in.
        detector(
            Kind::Password,
            &format!(
                r#"(?i)\b(?:{PASSWORD_LABELS})\s*:\s*(?:"[^"\n]+"|'[^'\n]+'|(?:[^\s\[\\]|\\[^n\s])(?:[^\s\\]|\\[^n\s])*)"#
            ),
            any_before,
            None,
        )
        .named("cledion:password-colon")
        .assigned(Assigned::AfterSign),
        assignment(Kind::Password, PASSWORD_KEYS).named("cledion:password-assignment"),
        detector(Kind::Password, PASS_KEY, any_before, None).named("cledion:pass-key"),
        // "pass: hunter2" in prose; a number or a fraction after it is a count or a score. A
        // quoted value runs to its closing quote, past escaped ones.
        detector(
            Kind::Password,
            r#"(?i)\bpass[ \t]*:[ \t]*("(?:[^"\\\n]|\\.)+"|'(?:[^'\\\n]|\\.)+'|(?:[^\s\[\\]|\\[^n\s])(?:[^\s\\]|\\[^n\s])*)"#,
            any_before,
            Some(is_pass_value),
        )
        .named("cledion:pass-colon")
        .assigned(Assigned::Value),
        assignment(Kind::ApiKey, API_KEY_KEYS).named("cledion:api-key-assignment"),
        assignment(Kind::Token, TOKEN_KEYS).named("cledion:token-assignment"),
        // New here: an opaque credential after "Bearer" ([`is_bearer_credential`]).
        detector(
            Kind::Token,
            r"(?i)\bbearer[ \t]+([A-Za-z0-9._~+/-]{10,}=*)",
            any_before,
            Some(is_bearer_credential),
        )
        .named("cledion:bearer"),
        // New here: a bare HTTP Basic credential, base64 of "user:password".
        Detector {
            longest_window: Some(crate::basic::longest_window),
            ..detector(
                Kind::Token,
                r"(?i)\bbasic[ \t]+([A-Za-z0-9+/]{4,}={0,2})",
                any_before,
                Some(is_basic_credential),
            )
        }
        .named("cledion:basic"),
        detector(
            Kind::ApiKey,
            r"\b(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16}\b",
            any_before,
            None,
        )
        .named("cledion:aws-access-key-id"),
        detector(
            Kind::ApiKey,
            r#"(?i)aws.{0,20}?(?:secret|private)?.{0,20}?key.{0,5}?['"]?\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})(?:[^A-Za-z0-9/+=]|$)"#,
            any_before,
            None,
        )
        .named("cledion:aws-secret-key"),
        detector(
            Kind::ApiKey,
            r"\b(AIza[0-9A-Za-z_-]{35})(?:[^0-9A-Za-z_-]|$)",
            any_before,
            None,
        )
        .named("cledion:google-api-key"),
        detector(Kind::Token, r"\bya29\.[0-9A-Za-z_-]{20,}", any_before, None)
            .named("cledion:google-oauth-token"),
        detector(
            Kind::ApiKey,
            r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b",
            any_before,
            None,
        )
        .named("cledion:github-token"),
        detector(
            Kind::Token,
            r"https://hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9/_-]{20,}",
            any_before,
            None,
        )
        .named("cledion:slack-webhook"),
        detector(
            Kind::ApiKey,
            r"\bxox[abposr]-[A-Za-z0-9-]{10,}",
            any_before,
            None,
        )
        .named("cledion:slack-token"),
        // New here: OpenAI ("sk-", "sk-proj-") and Anthropic ("sk-ant-") keys.
        detector(
            Kind::ApiKey,
            r"\b(sk-(?:ant-)?[A-Za-z0-9_-]{20,})(?:[^A-Za-z0-9_-]|$)",
            any_before,
            None,
        )
        .named("cledion:openai-anthropic-key"),
        // Also: the keys of the AI and developer services an audit of AI traces meets,
        // by their prefixes: Hugging Face, Stripe, LangSmith, Langfuse, Groq, xAI, Replicate,
        // Perplexity, Pinecone, Tavily, GitLab, npm, SendGrid, Google OAuth client secrets.
        detector(
            Kind::ApiKey,
            r"\b(?:hf_[A-Za-z0-9]{30,}|api_org_[A-Za-z0-9]{30,}|(?:sk|rk)_(?:live|test|prod)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9+/=]{20,}|lsv2_[a-z]{2}_[A-Za-z0-9_]{20,}|(?:pk|sk)-lf-[A-Za-z0-9-]{8,}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|r8_[A-Za-z0-9]{30,}|pplx-[A-Za-z0-9]{40,}|pcsk_[A-Za-z0-9_]{40,}|tvly-[A-Za-z0-9-]{20,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{16,64}|GOCSPX-[A-Za-z0-9_-]{20,})",
            any_before,
            None,
        )
        .named("cledion:service-key"),
        Detector {
            adjacent: Some(crate::adjacent::ibans),
            ..detector(
                Kind::Iban,
                r"(?i)\b[A-Z]{2}\d{2}(?:[ \u00a0\u202f]?[A-Z0-9]){11,30}\b",
                any_before,
                Some(iban_valid),
            )
        }
        .named("cledion:iban"),
        Detector {
            adjacent: Some(crate::adjacent::cards),
            ..detector(
                Kind::Card,
                r"(\d(?:[ .\u00a0\u202f-]?\d){12,18})(?:[^\d-]|$)",
                not_digit_or_dash,
                Some(is_card_number),
            )
        }
        .named("cledion:card"),
    ]
});
/// The pattern of the keys of AI and developer services the crate finds by their prefixes
/// (`cledion:service-key`), as written: it is also RE2, so the capture collector's patterns are made
/// from it.
pub(crate) fn service_key_pattern() -> &'static str {
    SECRETS
        .iter()
        .find(|d| d.rule == "cledion:service-key")
        .map_or("", |d| d.regex.as_str())
}

/// Soft hyphens and zero-width characters, which can split an address or a number unseen.
const INVISIBLE: &str = r"\u{AD}\u{200B}\u{200C}\u{200D}\u{2060}\u{FEFF}";

/// The zero-width joiners: invisible, yet word characters to the `regex` crate (Join_Control).
const JOINERS: &str = r"\u{200C}\u{200D}";

/// Whether `c` is one of [`INVISIBLE`].
pub(crate) fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{AD}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}'
    )
}

/// The personal-data detectors: email addresses, phone numbers.
pub(crate) static PERSONAL: LazyLock<Vec<Detector>> = LazyLock::new(|| {
    let hidden = format!("[{INVISIBLE}]*");
    // after a word character: the end, or a character of no word (the joiners count as none)
    let end = format!(r"(?:$|[\W{JOINERS}])");
    let label =
        format!(r"[\p{{L}}\d](?:[\p{{L}}\p{{M}}\d{INVISIBLE}-]{{0,61}}[\p{{L}}\p{{M}}\d])?");
    let top = format!(r"\p{{L}}(?:{hidden}[\p{{L}}\p{{M}}]){{1,23}}");
    // `n` to `m` more digits of a group, invisible characters allowed before each
    let more = |n: u32, m: u32| format!(r"(?:{hidden}\d){{{n},{m}}}");
    let group = |n: u32, m: u32| format!(r"\d{}", more(n - 1, m - 1));
    // between digit groups: one of `marks`, invisible characters allowed beside it, or
    // invisible characters alone; every phone pattern parts its groups with this
    let between = |marks: &str| format!("(?:{hidden}[{marks}]{hidden}|[{INVISIBLE}]+)");
    let sep = between(" .-");
    let slash = between(" ./-");
    let (code, area, last, part) = (more(0, 2), group(1, 5), group(2, 6), group(2, 5));
    let (trunk, rest, unparted) = (more(1, 5), group(2, 8), more(9, 11));
    let (two, three, four) = (more(2, 2), group(3, 3), group(4, 4));
    let national = [between("-"), between("."), between(" ")]
        .map(|mark| format!(r"{mark}{three}{mark}{four}"))
        .join("|");
    vec![
        detector(
            Kind::Email,
            // the name part and the domain may hold letters outside ASCII ("josé.garcia@",
            // "@bücher.example"; RFC 6531, IDNA as written); the `@` may be written `%40`, as in
            // a URL; invisible characters may split either part. Not an address: an `@` with no
            // dotted domain after it, or no top-level label of letters ("meet @ noon", "user@")
            &format!(
                r"([\w.%+{INVISIBLE}-]+(?:@|%40){hidden}{label}(?:{hidden}\.{hidden}{label})*{hidden}\.{hidden}{top}){end}"
            ),
            not_word_dot_plus_dash,
            None,
        ),
        // A group that starts with 0 reads as a trunk prefix, so in "202-555-0147 202-555-0147"
        // this matches "0147 202-555-0147": the first number gives "202-555", and its "0147" stays
        // with the match. No duplicates; one span per number would change the redacted output.
        detector(
            Kind::Phone,
            &format!(
                r"((?:(?:\+|00){hidden}[1-9]{code}{sep}?(?:\({hidden}0{hidden}\){sep}?)?(?:\(?{hidden}{area}{hidden}\)?{sep}?){{1,5}}{last}|\({hidden}{part}{hidden}\){sep}?{part}(?:{sep}?{part}){{0,3}}|0{trunk}(?:{slash}{rest}){{1,4}}|0{unparted})(?:{EXTENSION})?){end}"
            ),
            not_word_or_plus,
            Some(is_phone_number),
        ),
        // New here: a North American number written without `+1` or brackets, its three
        // groups parted alike ("202-555-0147"); not after or before a word, a dot or a dash, so
        // "INV-202-555-0147" and "202-555-0147-12" are no phones.
        detector(
            Kind::Phone,
            &format!(
                r"([2-9]{two}(?:{national})(?:{EXTENSION})?)(?:$|[^\w.-]|[{JOINERS}]|[.-]{end})"
            ),
            not_word_dot_plus_dash,
            Some(is_phone_number),
        ),
    ]
});

/// The shape of an IBAN, valid or not (the old Python's `_IBAN_SHAPE`): the country code in
/// capitals, then 11 to 30 characters in groups parted by a space, a no-break space or a
/// narrow no-break space. [`iban_shape_body`] gives the body after the check digits.
pub(crate) static IBAN_SHAPE: LazyLock<Detector> = LazyLock::new(|| {
    detector(
        Kind::Unsure,
        r"\b[A-Z]{2}\d{2}(?:[ \u00a0\u202f]?[A-Za-z0-9]){11,30}\b",
        any_before,
        None,
    )
});

/// A whole-string match of [`IBAN_SHAPE`], returning the body (group 1).
pub(crate) fn iban_shape_body(text: &str) -> Option<&str> {
    static FULL: LazyLock<Regex> =
        LazyLock::new(|| compile(r"^\b[A-Z]{2}\d{2}((?:[ \u00a0\u202f]?[A-Za-z0-9]){11,30})\b$"));
    FULL.captures(text)
        .and_then(|caps| caps.get(1))
        .map(|m: Match| m.as_str())
}

/// How a card number is printed (the old Python's `_CARD_SHAPE`): one run of digits, groups of 4
/// (the last of 1-4), or 4-6-5 (Amex; 4-6-4, Diners), split by a space or a dash.
pub(crate) static CARD_SHAPE: LazyLock<Detector> = LazyLock::new(|| {
    detector(
        Kind::Unsure,
        r"((?:\d{13,30}|\d{4}(?:[ -]\d{4})*[ -]\d{1,4}|\d{4}[ -]\d{6}[ -]\d{4,5}))(?:[^\d-]|$)",
        not_digit_or_dash,
        None,
    )
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pattern_compiles() {
        assert!(!SECRETS.is_empty());
        assert!(!PERSONAL.is_empty());
        LazyLock::force(&IBAN_SHAPE);
        LazyLock::force(&CARD_SHAPE);
        assert!(iban_shape_body("DE89 3704 0044 0532 0130 00").is_some());
    }
}
