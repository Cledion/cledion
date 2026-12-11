//! Two rules for a password or a token that no shape names and no `password:` label holds:
//!
//! * a value after a password word and a joining word in a sentence ("The admin password is …",
//!   "Das Passwort lautet …", "le mot de passe est …", "la contraseña es …"), or right after the
//!   word when it reads as a password ("… Benutzer ops, Passwort …");
//! * a value assigned to a name with a password or token word among its parts (`db_pass = "…"`,
//!   `pw = "…"`, `mot_de_passe = "…"`, `passwort_de: …`, `api_token = "…"`).
//!
//! After a joining word, a value is masked whatever it looks like, unless it is one of the
//! [`STATE_WORDS`] that say how a password is rather than what it is ("the password is
//! incorrect", "das Passwort ist falsch"), the words before the joining word say the sentence is
//! about a password's limit, type or count rather than the password ("the token limit is 4096"),
//! or it only stands for a value (`None`, a template). Under a name, a value is masked whatever it
//! looks like too: a number written bare, a boolean, `None`, a call, a template or a lookup is no
//! value given (`token_count = 12`, `pwd = os.getcwd()`), a name whose parts say it only
//! describes one (`password_min_length`, `token_type`, `secret_name`, `eos_token`) holds none,
//! and nor does a `token` beside a model's log-probability (`{"token": "Hello", "logprob": …}`).

use std::sync::LazyLock;

use regex::{Captures, Regex};

use crate::code::names_a_value;
use crate::finders::parts;
use crate::patterns::{compile, is_pass_value};
use crate::{is_placeholder, Kind};

/// The parts of a name that say its value is a password. `passe` counts after `mot` and `de`.
pub(crate) const PASSWORD_PARTS: &[&str] = &[
    "pass",
    "passwd",
    "password",
    "passwort",
    "passphrase",
    "pwd",
    "pw",
    "pswd",
    "kennwort",
    "contrasena",
    "contraseña",
    "senha",
    "wachtwoord",
    "motdepasse",
    "mdp",
    "losenord",
    "lösenord",
    "salasana",
    "haslo",
    "hasło",
];

/// Parts after the password or token word that say the value only describes one: its length, its
/// kind, where it is kept or sent, a rule about it, a text shown beside it.
const DESCRIBING_PARTS: &str = "name names id ids type types kind kinds count counts len length \
    size limit limits max min budget usage used total url uri urls endpoint endpoints host path \
    paths file files filename dir field fields header headers label labels hint hints prompt \
    policy policies rule rules regex pattern version format mode env var ttl expiry expires \
    expiration lifetime timeout age at time date ref arn provider store manager service scope \
    scopes audience issuer prefix suffix required enabled strength help placeholder error errors \
    message msg title description desc example estimate encoder encoding location source criteria \
    rate threshold score chars characters digits form button reset changed updated created valid \
    validation validator check selector style class icon mask masked visible hidden toggle show \
    strategy method algorithm rounds iterations param params option options setting settings index \
    idx position offset start end unit units per ratio price cost remaining left window context \
    logprob logprobs probability bytes bits";

/// Parts before the word that make the name a count of them (`max_token`, `num_token`).
const COUNTING_PARTS: &str = "max min num total count";

/// Parts before `token` that make it a piece of text a tokenizer or a model marks (`eos_token`,
/// `pad_token`, `stop_token`, `next_token`), not a credential.
const TEXT_UNIT_PARTS: &str =
    "eos bos pad unk sep cls mask stop start end special next prev first last";

/// The words after a password or token word and a joining word that say how a password or a
/// token is, not what it is ("the password is required", "das Passwort ist falsch", "le mot de
/// passe est incorrect", "la contraseña es incorrecta", "the token is valid"). Such a value is
/// kept; any other is masked. A password that is itself one of them is kept too.
pub(crate) const STATE_WORDS: &str = "required wrong invalid incorrect expired missing empty \
    correct valid set reset changed too not the a an your case-sensitive at now then only still \
    also being used sent stored saved hashed encrypted generated shown hidden kept needed optional \
    mandatory refreshed rotated revoked decoded counted usually roughly about always never in of \
    for from by to this that on with predicted sampled returned added removed \
    erforderlich falsch ungültig abgelaufen leer korrekt gültig richtig nicht zu wie noch jetzt \
    notwendig gespeichert \
    requis incorrect invalide valide correct expiré expirée vide trop obligatoire pas déjà \
    requerida requerido incorrecta incorrecto inválida inválido válida válido caducada caducado \
    vacía vacío obligatoria obligatorio demasiado no muy";

/// Words between a password or token word and its joining word that make the sentence about the
/// password's or token's limit, type or count rather than about the password ("the token limit is
/// 4096", "the password policy is strict").
const DESCRIBING_FILL: &str = "limit limits length count size type kind policy rule rules \
    format hint field strength usage budget requirement requirements expiry lifetime cost price \
    window rate";

/// Whether `part` is one of the space-parted `words`.
fn one_of(words: &str, part: &str) -> bool {
    words.split_ascii_whitespace().any(|w| w == part)
}

/// What a name's or a sentence's value is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Named {
    pub(crate) kind: Kind,
    /// The word is `pass`, whose value is a grader's verdict ("pass: true") as often as a password.
    pub(crate) pass: bool,
}

/// The kind of secret a name's value is, when one of its parts is a password, token or secret
/// word (digits after it aside: `password2`) and no part after it says the value only describes
/// one, nor a part before it makes the name a count.
pub(crate) fn secret_name(name: &str) -> Option<Named> {
    let parts = parts(name);
    let mut found: Option<(usize, Named)> = None;
    for (i, part) in parts.iter().enumerate() {
        let p = part.trim_end_matches(|c: char| c.is_ascii_digit());
        let french = p == "passe" && i >= 2 && parts[i - 2] == "mot" && parts[i - 1] == "de";
        let kind = if PASSWORD_PARTS.contains(&p) || french {
            Kind::Password
        } else if p == "token" {
            Kind::Token
        } else if p == "secret" {
            Kind::ApiKey
        } else {
            continue;
        };
        found = Some((
            i,
            Named {
                kind,
                pass: p == "pass",
            },
        ));
    }
    let (i, named) = found?;
    let describing = parts[i + 1..].iter().any(|p| one_of(DESCRIBING_PARTS, p));
    let counting = parts[..i].iter().any(|p| one_of(COUNTING_PARTS, p));
    let unit = named.kind == Kind::Token && parts[..i].iter().any(|p| one_of(TEXT_UNIT_PARTS, p));
    (!describing && !counting && !unit).then_some(named)
}

/// Whether a value stands for one rather than being one: a template, a placeholder, a variable,
/// an environment lookup, or a word for nothing or a boolean (`None`, `null`, `true`).
fn stands_for_a_value(value: &str) -> bool {
    const NOTHING: [&str; 7] = ["none", "null", "nil", "undefined", "true", "false", "nan"];
    let v = value.trim();
    let variable = v.len() > 1
        && v.starts_with('$')
        && v[1..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_');
    v.is_empty()
        || variable
        || v.starts_with(['[', '{', '<'])
        || v.starts_with("os.environ")
        || v.starts_with("process.env")
        || v.contains("getenv(")
        || NOTHING.iter().any(|w| v.eq_ignore_ascii_case(w))
        || is_placeholder(v)
}

/// The value without the marks a sentence ends it with, for reading its shape.
fn core(value: &str) -> &str {
    value.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}'])
}

/// The signs a typed-in password holds and a word does not.
fn is_sign(c: char) -> bool {
    matches!(
        c,
        '!' | '@' | '#' | '$' | '%' | '^' | '&' | '*' | '+' | '=' | '?' | '~' | '|'
    )
}

/// How often a value's letters change case.
fn case_changes(value: &str) -> usize {
    let upper: Vec<bool> = value
        .chars()
        .filter(|c| c.is_alphabetic())
        .map(char::is_uppercase)
        .collect();
    upper.windows(2).filter(|w| w[0] != w[1]).count()
}

/// Whether a value reads as typed in rather than as a word: it has a letter and a digit
/// (`hunter2`), a sign inside it beside a letter (`P@ss`), or letters whose case changes often
/// (`XYgIrtREjgIv`). A word ("incorrect", "Required", "McDonald") or a number passes for none.
pub(crate) fn reads_as_typed(value: &str) -> bool {
    let v = core(value);
    let letters = v.chars().any(char::is_alphabetic);
    let digits = v.chars().any(|c| c.is_ascii_digit());
    let sign = v.chars().any(is_sign);
    letters && (digits || sign || case_changes(v) >= 4)
}

/// Whether a value right after a password word, with no joining word, reads as a password: eight
/// characters or more, letters and digits, and both cases or a sign. A model's name in small
/// letters (`gpt-4o-mini`) is none.
fn reads_as_a_password(value: &str) -> bool {
    let v = core(value);
    let upper = v.chars().any(char::is_uppercase);
    let lower = v.chars().any(char::is_lowercase);
    v.chars().count() >= 8
        && v.chars().any(|c| c.is_ascii_digit())
        && v.chars().any(char::is_alphabetic)
        && ((upper && lower) || v.chars().any(is_sign))
}

/// Whether a value is a number (`512`, `0.92`, `-3`, `1,240`), which a name only counts.
fn is_number(value: &str) -> bool {
    let digits = value.trim_start_matches(['+', '-']);
    digits.starts_with(|c: char| c.is_ascii_digit())
        && digits
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | ','))
}

/// Whether `value`, written with quotes or without, is a value given to a password, token or
/// secret name: whatever it looks like, unless it only stands for one (a template, a variable, an
/// environment lookup, `None`, a boolean), is a number written bare, or, under `pass`, is a
/// verdict, a score or an article ("pass: true", "Test pass: 5", "First pass: the …").
fn is_secret_value(named: Named, value: &str, quoted: bool) -> bool {
    let core = core(value);
    let nothing = core.is_empty() || stands_for_a_value(value) || stands_for_a_value(core);
    let number = !quoted && is_number(core);
    !(nothing || number || (named.pass && !is_pass_value(value)))
}

/// Whether a JSON string under `key` is a secret by the key's name: what [`is_secret_value`] says
/// of a quoted value under it.
pub(crate) fn json_secret(key: &str, value: &str) -> Option<Kind> {
    let named = secret_name(key)?;
    is_secret_value(named, value, true).then_some(named.kind)
}

/// Whether every string under `key`, at any depth, is a password, as under `password`: a password
/// word among its parts, not `pass`, and nothing after it that only describes one.
pub(crate) fn password_name(key: &str) -> bool {
    secret_name(key).is_some_and(|n| n.kind == Kind::Password && !n.pass)
}

/// The value forms after a joining word or a sign: double-quoted, escaped double-quoted (JSON
/// inside a string), single-quoted, or bare (up to a space, a quote, a bracket or a backslash that
/// is no escape; it does not start with a comma or a semicolon).
const VALUE: &str = concat!(
    r#"(?:"(?P<dq>(?:[^"\\\n]|\\[^n])+)""#,
    r#"|\\"(?P<edq>(?:[^"\\\n]|\\\\(?:\\"|\\\\|[^"\\\n])|\\[^"\\\n])+)\\""#,
    r#"|'(?P<sq>(?:[^'\\\n]|\\[^n])+)'"#,
    r#"|(?P<bare>(?:[^\s"'`\\<>(){}\[\],;]|\\[^nrt\s"'\\])(?:[^\s"'`\\<>(){}\[\]]|\\[^nrt\s"'\\])*))"#,
);

/// The words a sentence names a password or a token by.
pub(crate) const WORDS: &str = r"password|passwort|kennwort|passwd|passphrase|wachtwoord|senha|contrase(?:\x{f1}|n)a|mot de passe|motdepasse|token|secret";

/// The joining words: "is", "lautet", "est", "es" and their kin.
pub(crate) const JOINS: &str = r"is|was|ist|lautet|lautete|est|\x{e9}tait|es|era|\x{e9}|luidt";

/// A password word, up to four words, a joining word (a colon may follow it), or a colon after the
/// words, then the value.
static SENTENCE: LazyLock<Regex> = LazyLock::new(|| {
    compile(&format!(
        r"(?i)\b(?P<word>{WORDS})\b(?P<fill>(?:[ \t]+\p{{L}}+){{0,4}}?)(?:[ \t]+(?:{JOINS})\b[ \t]*:?|(?P<colon>[ \t]*:))[ \t]*{VALUE}"
    ))
});

/// A password word right before its value.
static DIRECT: LazyLock<Regex> =
    LazyLock::new(|| compile(&format!(r"(?i)\b(?P<word>{WORDS})\b[ \t]+{VALUE}")));

/// A cheap test that a text may hold a sentence's word at all.
static SENTENCE_HINT: LazyLock<Regex> =
    LazyLock::new(|| compile(r"(?i)pass|kennwort|wachtwoord|senha|contrase|token|secret"));

/// The kind a sentence's word names.
fn word_kind(word: &str) -> Named {
    let kind = match word.to_lowercase().as_str() {
        "token" => Kind::Token,
        "secret" => Kind::ApiKey,
        _ => Kind::Password,
    };
    Named { kind, pass: false }
}

/// The value a match of [`VALUE`] holds: its bytes, and whether it was quoted.
fn value_of(caps: &Captures<'_>) -> Option<(usize, usize, bool)> {
    [("dq", true), ("edq", true), ("sq", true), ("bare", false)]
        .into_iter()
        .find_map(|(group, quoted)| caps.name(group).map(|m| (m.start(), m.end(), quoted)))
}

/// Whether a value, lowercased and without the marks a sentence ends it with, is one of the
/// [`STATE_WORDS`].
fn is_state_word(value: &str) -> bool {
    let v = core(value).to_lowercase();
    STATE_WORDS.split_ascii_whitespace().any(|w| w == v)
}

/// What a value after a password or token word and a joining word (or a colon after the words)
/// is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Joined {
    /// A value given: masked, whatever it looks like.
    Secret,
    /// One of the [`STATE_WORDS`]: kept, and the words after it read on.
    State,
    /// No value: a template, a variable, a lookup, `None`, or marks alone.
    Nothing,
}

/// What a value after a joining word is: a quoted one is a value given, a bare one unless it is a
/// state word; neither when it only stands for a value.
fn joined(value: &str, quoted: bool) -> Joined {
    let core = core(value);
    if core.is_empty() || stands_for_a_value(value) || stands_for_a_value(core) {
        Joined::Nothing
    } else if !quoted && is_state_word(value) {
        Joined::State
    } else {
        Joined::Secret
    }
}

/// One more word after a value.
static NEXT_VALUE: LazyLock<Regex> = LazyLock::new(|| compile(&format!(r"^[ \t]+{VALUE}")));

/// A value typed in among the three words after a state word ("the password is now …", "was
/// changed to …"): past other state words, the first value that is quoted or reads as typed in.
fn typed_after_state(text: &str, mut from: usize) -> Option<(usize, usize)> {
    for _ in 0..3 {
        let caps = NEXT_VALUE.captures(&text[from..])?;
        let (start, end, quoted) = value_of(&caps)?;
        let (start, end) = (from + start, from + end);
        let value = &text[start..end];
        if !quoted && is_state_word(value) {
            from = end;
            continue;
        }
        let given = !stands_for_a_value(value) && (quoted || reads_as_typed(value));
        return given.then_some((start, end));
    }
    None
}

/// Whether the words between a password or token word and its joining word make the sentence
/// about its limit, type or count ([`DESCRIBING_FILL`]).
fn fill_describes(fill: &str) -> bool {
    fill.split_whitespace()
        .any(|w| one_of(DESCRIBING_FILL, &w.to_lowercase()))
}

/// Every password or token in a sentence: after a password word and a joining word (or a colon
/// after up to four words), whatever it looks like unless it is a state word; past a state word,
/// a value typed in; or right after the word when it reads as a password. A kept value is passed
/// over from its word, so a later word in it still counts.
pub(crate) fn sentences(text: &str) -> Vec<(usize, usize, Kind)> {
    let mut out = Vec::new();
    if !SENTENCE_HINT.is_match(text) {
        return out;
    }
    let mut pos = 0;
    while let Some(caps) = SENTENCE.captures_at(text, pos) {
        let (Some(word), Some((start, end, quoted))) = (caps.name("word"), value_of(&caps)) else {
            break;
        };
        let kind = word_kind(word.as_str()).kind;
        let fill = caps.name("fill").map_or("", |f| f.as_str());
        // a colon right after the word is a name's sign: the name rule and the labels read it
        let label = caps.name("colon").is_some() && fill.is_empty();
        let found = match (
            label || fill_describes(fill),
            joined(&text[start..end], quoted),
        ) {
            (false, Joined::Secret) => Some((start, end)),
            (false, Joined::State) => typed_after_state(text, end),
            _ => None,
        };
        match found {
            Some((start, end)) => {
                out.push((start, end, kind));
                pos = end;
            }
            None => pos = word.end(),
        }
    }
    for caps in DIRECT.captures_iter(text) {
        let (Some(word), Some((start, end, _))) = (caps.name("word"), value_of(&caps)) else {
            continue;
        };
        let value = &text[start..end];
        if !stands_for_a_value(value) && reads_as_a_password(value) {
            out.push((start, end, word_kind(word.as_str()).kind));
        }
    }
    out
}

/// Where a password, token or secret word may sit, inside a longer name.
static NAME_PART: LazyLock<Regex> = LazyLock::new(|| {
    compile(
        r"(?i)pass|pw|pswd|secret|token|kennwort|contrase|senha|wachtwoord|mdp|l(?:\x{f6}|o)senord|salasana|has(?:\x{142}|l)o",
    )
});

/// After a name: its closing quote, a sign, then the value.
static ASSIGNED: LazyLock<Regex> =
    LazyLock::new(|| compile(&format!(r#"^(?:\\?["'])?[ \t]*(?::=|=|:)[ \t]*{VALUE}"#)));

/// The longest name the rule reads, in characters: a longer run is data, not a name.
const MAX_NAME: usize = 64;

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | '-')
}

/// The name around byte `at`: its bytes, `None` when the run is longer than a name; and where the
/// run ends either way. A name starts with a letter, `_` or `$`, and ends with no dot or dash.
fn name_around(text: &str, at: usize) -> (Option<(usize, usize)>, usize) {
    let mut start = at;
    let mut chars = 0;
    for (i, c) in text[..at].char_indices().rev() {
        if !is_name_char(c) || chars > MAX_NAME {
            break;
        }
        start = i;
        chars += 1;
    }
    let mut end = at;
    for (i, c) in text[at..].char_indices() {
        if !is_name_char(c) {
            break;
        }
        end = at + i + c.len_utf8();
        chars += 1;
    }
    if chars > MAX_NAME {
        return (None, end);
    }
    let name = &text[start..end];
    let lead = name.len()
        - name
            .trim_start_matches(|c: char| matches!(c, '.' | '-') || c.is_ascii_digit())
            .len();
    let trail = name.len() - name.trim_end_matches(['.', '-', '$']).len();
    let (s, e) = (start + lead, end - trail);
    ((s < e).then_some((s, e)), end)
}

/// How far around a `token` key [`in_logprobs`] reads, in bytes, each way.
const LOGPROBS_REACH: usize = 400;

/// Whether a `token` key at `start`, its value ending at `end`, sits in an object that holds a
/// model's log-probability (`{"token": "Hello", "logprob": -0.31}`, `top_logprobs`,
/// `logProbability`): its token is a piece of the model's answer, not a credential. The object is
/// read from the last `{` before the key to the first `}` after its value, within
/// [`LOGPROBS_REACH`].
fn in_logprobs(text: &str, start: usize, end: usize) -> bool {
    let mut from = start.saturating_sub(LOGPROBS_REACH);
    while !text.is_char_boundary(from) {
        from -= 1;
    }
    let mut to = (end + LOGPROBS_REACH).min(text.len());
    while !text.is_char_boundary(to) {
        to += 1;
    }
    let open = text[from..start].rfind('{').map_or(from, |i| from + i);
    let close = text[end..to].find('}').map_or(to, |i| end + i);
    text[open..close].to_ascii_lowercase().contains("logprob")
}

/// Every value assigned to a name holding a password, token or secret word: `db_pass = "…"`,
/// `"pw": "…"`, `mot_de_passe = '…'`, `passwort_de: …`, `X-Auth-Token: …`. A bare name right
/// before `(` is a call, which holds no secret.
pub(crate) fn assignments(text: &str) -> Vec<(usize, usize, Kind)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(m) = NAME_PART.find_at(text, pos) {
        let (name, run_end) = name_around(text, m.start());
        pos = run_end.max(m.end());
        let Some((start, end)) = name else {
            continue;
        };
        let Some(named) = secret_name(&text[start..end]) else {
            continue;
        };
        let Some(caps) = ASSIGNED.captures(&text[end..]) else {
            continue;
        };
        let Some((vs, ve, quoted)) = value_of(&caps) else {
            continue;
        };
        let (vs, ve) = (end + vs, end + ve);
        let value = &text[vs..ve];
        let call = !quoted && text[ve..].starts_with('(') && names_a_value(value);
        let answer = text[start..end].eq_ignore_ascii_case("token") && in_logprobs(text, start, ve);
        if !call && !answer && is_secret_value(named, value, quoted) {
            out.push((vs, ve, named.kind));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pattern_compiles() {
        LazyLock::force(&SENTENCE);
        LazyLock::force(&DIRECT);
        LazyLock::force(&NEXT_VALUE);
        LazyLock::force(&SENTENCE_HINT);
        LazyLock::force(&NAME_PART);
        LazyLock::force(&ASSIGNED);
    }

    #[test]
    fn a_name_is_secret_by_its_word_and_not_when_a_later_part_describes_it() {
        for (name, kind) in [
            ("db_pass", Kind::Password),
            ("pw", Kind::Password),
            ("newPw", Kind::Password),
            ("password2", Kind::Password),
            ("mot_de_passe", Kind::Password),
            ("motDePasse", Kind::Password),
            ("passwort_de", Kind::Password),
            ("kennwort_db", Kind::Password),
            ("contrasena_admin", Kind::Password),
            ("api_token", Kind::Token),
            ("X-Auth-Token", Kind::Token),
            ("app_secret", Kind::ApiKey),
            ("secret_value", Kind::ApiKey),
        ] {
            assert_eq!(secret_name(name).map(|n| n.kind), Some(kind), "{name}");
        }
        for name in [
            "token_count",
            "max_tokens",
            "max_token",
            "password_min_length",
            "secret_name",
            "secretName",
            "token_type",
            "eos_token",
            "next_token",
            "passwordHint",
            "bypass",
            "passport",
            "compass",
            "tokenizer",
            "pass_rate",
        ] {
            assert_eq!(secret_name(name), None, "{name}");
        }
    }

    #[test]
    fn a_typed_in_value_is_told_from_a_word_and_a_number() {
        for typed in [
            "Summer2024!",
            "Nq8O1DiWyeqZH4",
            "P@ssw0rd",
            "XYgIrtREjgIv",
            "hunter2",
        ] {
            assert!(reads_as_typed(typed), "{typed}");
        }
        for word in ["incorrect.", "Required", "valid", "4096", "92%", "McDonald"] {
            assert!(!reads_as_typed(word), "{word}");
        }
        assert!(!reads_as_a_password("gpt-4o-mini"));
        assert!(reads_as_a_password("ZY0JRAlogNU%Z#"));
    }

    #[test]
    fn a_long_run_of_name_characters_is_read_once_and_is_no_name() {
        let run = format!(
            "x = {}pw{} = \"Pq2Lx8Wz4Nm7Rv\"",
            "a".repeat(5_000),
            "b".repeat(5_000)
        );
        assert!(assignments(&run).is_empty());
    }
}
