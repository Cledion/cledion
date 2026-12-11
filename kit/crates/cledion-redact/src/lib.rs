//! On-device redaction of secrets and personal data, in text and in OCR words.
//!
//! Secrets (card numbers, IBANs, tokens, API keys, connection strings, private keys,
//! passwords) are found at every privacy level; email addresses and phone numbers only at
//! [`PrivacyLevel::Strict`]. A JSON value is redacted leaf by leaf
//! ([`redact_json`]), so it stays valid JSON. Every function here is pure: no I/O, no logging,
//! and nothing returned carries a value, only kinds and offsets.
//!
//! For a frozen test set, [`pseudonymise_case`] replaces email addresses, phone numbers and
//! names (found by the rules of [`names`]) with consistent, format-preserving fakes drawn from
//! the caller's keyed hash. Two originals of one set get different fakes as far as the pools
//! allow ([`Fakes`]): best effort, so a fake is no unique identifier.
//!
//! A port to Rust of an earlier redaction, written in Python:
//!
//! * its detectors and validators
//!   ([`patterns`]), with `sk-` / `sk-ant-` keys, `Bearer` and `Basic` credentials and the
//!   values of password-, key- and token-named assignments added;
//! * its spans, validator trimming, overlap
//!   fusing and placeholder replacement ([`find_secrets`], [`find_personal`], [`redact_text`]);
//! * its OCR words joined into lines (and
//!   into two and three lines, for a secret wrapped or cut by a line's end) and run through the
//!   detectors, with the `UNSURE_IBAN` / `UNSURE_CARD` fail-closed shapes ([`find_in_words`]);
//! * its tests, ported to `tests/`.
//!
//! Beyond that port, one set of rules finds every secret wherever text is stored, frozen, shown
//! or sent to a model: every default rule of gitleaks (`rules/gitleaks.toml`, MIT, see NOTICE),
//! the keys of the AI and developer services a trace audit meets, the user information and the
//! key-like query parameters of a URL, a random-looking value after a key-like word, on its line
//! or under a key-like JSON key, a password after a password word and a joining word in a sentence
//! ("the password is …", "das Passwort lautet …"), and a value assigned to a name with a password
//! or token word in it (`db_pass = "…"`, `pw = "…"`), whatever their length. A word, a number, a
//! boolean or a call is no such value. [`redact_code`] reads source code: there a key-like name
//! followed by a name the code refers to is no secret. [`secret_rule`] names the rule that finds
//! one value a secret.
//!
//! The Python writes `<PII:TYPE>`; this crate writes `[KIND]` ([`Kind::placeholder`]). One
//! deliberate difference: the Python runs every detector in one priority list where email addresses
//! rank above IBANs and cards, so an address glued to an IBAN ("DE89…00-jane@example.com")
//! becomes one `<PII:EMAIL>`; here secrets are found first and personal data fuses into the
//! secret it overlaps (the leftmost, when it bridges two), so the same span becomes `[IBAN]`
//! and is counted as a secret and as an address. The spans are identical either way (checked
//! against the Python on a 3,222-text corpus; the Standard level matches exactly).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

mod adjacent;
mod basic;
mod code;
mod finders;
mod gitleaks;
mod json;
mod named;
pub mod names;
pub mod patterns;
mod pseudonym;
#[cfg(test)]
mod seeded;
mod text;
mod words;

pub use json::redact_json;
pub use pseudonym::{pseudonymise_case, Fakes, KeyedHash};
pub use text::{find_personal, find_secrets, redact_code, redact_text, secret_rule};
pub use words::find_in_words;

/// The words and shapes the rules key on, for the capture collector's patterns, which the
/// collector's check (`tests/collector.rs`) makes from them, so the two never drift apart.
#[doc(hidden)]
pub mod vocabulary {
    /// Words that say a random-looking value after them on their line is a secret.
    pub fn labels() -> &'static [&'static str] {
        crate::finders::LABELS
    }

    /// Parts of a query parameter's name that say its value is a secret.
    pub fn query_names() -> &'static [&'static str] {
        crate::finders::QUERY_NAMES
    }

    /// Parts of a name that say its value is a password.
    pub fn password_parts() -> &'static [&'static str] {
        crate::named::PASSWORD_PARTS
    }

    /// The words a password is labelled with before a colon, as a pattern.
    pub fn password_labels() -> &'static str {
        crate::patterns::PASSWORD_LABELS
    }

    /// The words a sentence names a password or a token by, as a pattern.
    pub fn sentence_words() -> &'static str {
        crate::named::WORDS
    }

    /// The joining words of a sentence that gives a password ("is", "lautet"), as a pattern.
    pub fn joining_words() -> &'static str {
        crate::named::JOINS
    }

    /// The pattern of the keys of AI and developer services, by their prefixes.
    pub fn service_keys() -> &'static str {
        crate::patterns::service_key_pattern()
    }

    /// Every rule of the kit's own (`cledion:…`) that finds a secret, by name, sorted.
    pub fn rule_names() -> Vec<&'static str> {
        let mut out: Vec<&'static str> = crate::patterns::SECRETS.iter().map(|d| d.rule).collect();
        out.extend(crate::finders::EXTRA_RULES);
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Every span a rule of the kit's own or of gitleaks' takes in `text`, with the rule's name,
    /// before overlapping spans are resolved.
    pub fn rule_spans(text: &str) -> Vec<(usize, usize, &'static str)> {
        crate::text::rule_spans(text)
    }

    /// The ids of gitleaks' default rules that read a secret in `text`, as the kit runs them (the
    /// release check runs gitleaks itself over the exported tree).
    pub fn gitleaks_rules_in(text: &str) -> Vec<&'static str> {
        crate::gitleaks::find(text)
            .into_iter()
            .map(|f| f.rule.id.as_str())
            .collect()
    }
}

/// A workspace's privacy level: what personal data may stay in clear on the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PrivacyLevel {
    /// Secrets redacted; email addresses and phone numbers kept (encrypted, on the device).
    Standard,
    /// Secrets and personal data redacted.
    Strict,
}

/// What a detected span is.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Kind {
    /// A payment card number (13-19 digits, Luhn-valid).
    Card,
    /// An IBAN (ISO 13616, mod-97 valid).
    Iban,
    /// A bearer-style token: a JWT, a Google OAuth token, a Slack webhook URL, a `Bearer` or
    /// `Basic` credential, or the value of a token-named key (`authorization`, `access_token`).
    Token,
    /// A provider key (AWS, GCP, GitHub, Slack, OpenAI, Anthropic), or the value of a key-named
    /// assignment (`api_key`, `client_secret`).
    ApiKey,
    /// A connection string or ADO.NET-style `Password=` assignment.
    ConnectionString,
    /// A PEM private key block.
    PrivateKey,
    /// A password assignment: `password: x`, `"password": "x"`, `db_password=x`.
    Password,
    /// An email address (personal data).
    Email,
    /// A phone number (personal data).
    Phone,
    /// In OCR words: text shaped like a secret that fails its check, or a low-confidence
    /// fragment of one. Blurred, fail closed.
    Unsure,
}

impl Kind {
    /// Everything except email addresses and phone numbers is a secret: redacted at every level.
    pub fn is_secret(self) -> bool {
        !matches!(self, Kind::Email | Kind::Phone)
    }

    /// The text that replaces a span of this kind.
    pub fn placeholder(self) -> &'static str {
        match self {
            Kind::Card => "[CARD]",
            Kind::Iban => "[IBAN]",
            Kind::Token => "[TOKEN]",
            Kind::ApiKey => "[API_KEY]",
            Kind::ConnectionString => "[CONNECTION]",
            Kind::PrivateKey => "[PRIVATE_KEY]",
            Kind::Password => "[PASSWORD]",
            Kind::Email => "[EMAIL]",
            Kind::Phone => "[PHONE]",
            Kind::Unsure => "[REDACTED]",
        }
    }
}

/// Every kind, in declaration order.
const KINDS: [Kind; 10] = [
    Kind::Card,
    Kind::Iban,
    Kind::Token,
    Kind::ApiKey,
    Kind::ConnectionString,
    Kind::PrivateKey,
    Kind::Password,
    Kind::Email,
    Kind::Phone,
    Kind::Unsure,
];

/// True when `text` is exactly one kind's placeholder: already redacted, so left as it is.
pub(crate) fn is_placeholder(text: &str) -> bool {
    KINDS.iter().any(|kind| kind.placeholder() == text)
}

/// A detected span: byte offsets into the original text, never the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: Kind,
}

/// Redacted text and how many spans of each kind were replaced; a span that stands for two kinds
/// (an IBAN with a card glued on, under one `[IBAN]`) counts for each.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Redacted {
    pub text: String,
    pub counts: BTreeMap<Kind, u32>,
}

/// One OCR word with its pixel box and the engine's confidence (0 to 1).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Word {
    pub text: String,
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub confidence: f32,
}

/// Words to blur (indices into the slice given to [`find_in_words`]) and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WordHit {
    pub indices: Vec<usize>,
    pub kind: Kind,
}
