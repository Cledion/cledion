//! Source code a model reads ([`crate::redact_code`]): a key-like name followed by a name the
//! code refers to (`api_key=key`, `password=get_password()`, `token: str`) holds no secret, and
//! masking it would show the model a key that is not there. A literal is masked whatever its
//! shape, and a comment or a string is read as text.

use std::sync::LazyLock;

use regex::Regex;

use crate::finders::looks_random;
use crate::patterns::{compile, Assigned};

/// How a text is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Prose and data: every value after a key-like name is masked.
    Text,
    /// Source code: a value that is a name the code refers to stays.
    Code,
}

/// A name in code: a variable, an attribute path, an index or the start of a call.
static NAME: LazyLock<Regex> = LazyLock::new(|| compile(r"^[A-Za-z_$][A-Za-z0-9_$.\[\]]*$"));

/// Where `before` (the code from its start up to a value) leaves the value.
#[derive(PartialEq, Eq)]
enum Place {
    Code,
    String,
    Comment,
}

/// What the scan of [`place`] is in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Code,
    /// A string closed by this delimiter; `multi` when it may span lines (`"""`, `'''`, a
    /// backtick).
    Str {
        close: &'static str,
        multi: bool,
    },
    LineComment,
    BlockComment,
}

/// Where the code before a value leaves it, read from the start of the code: in a string of any
/// kind (one that spans lines too: a Python `"""` or `'''` string, a JS template literal), in a
/// comment (`#`, `//`, `/* */`), or in code. A string or a comment is text.
fn place(before: &str) -> Place {
    let b = before.as_bytes();
    let at = |i: usize, s: &str| b[i..].starts_with(s.as_bytes());
    let mut state = State::Code;
    let mut i = 0;
    while i < b.len() {
        match state {
            State::Code => {
                let next = if at(i, "\"\"\"") {
                    Some((
                        State::Str {
                            close: "\"\"\"",
                            multi: true,
                        },
                        3,
                    ))
                } else if at(i, "'''") {
                    Some((
                        State::Str {
                            close: "'''",
                            multi: true,
                        },
                        3,
                    ))
                } else if b[i] == b'`' {
                    Some((
                        State::Str {
                            close: "`",
                            multi: true,
                        },
                        1,
                    ))
                } else if b[i] == b'"' {
                    Some((
                        State::Str {
                            close: "\"",
                            multi: false,
                        },
                        1,
                    ))
                } else if b[i] == b'\'' {
                    Some((
                        State::Str {
                            close: "'",
                            multi: false,
                        },
                        1,
                    ))
                } else if b[i] == b'#' || at(i, "//") {
                    Some((State::LineComment, 1))
                } else if at(i, "/*") {
                    Some((State::BlockComment, 2))
                } else {
                    None
                };
                match next {
                    Some((s, n)) => {
                        state = s;
                        i += n;
                    }
                    None => i += 1,
                }
            }
            State::Str { close, multi } => {
                if b[i] == b'\\' {
                    i += 2;
                } else if at(i, close) {
                    state = State::Code;
                    i += close.len();
                } else if b[i] == b'\n' && !multi {
                    state = State::Code;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            State::LineComment => {
                if b[i] == b'\n' {
                    state = State::Code;
                }
                i += 1;
            }
            State::BlockComment => {
                if at(i, "*/") {
                    state = State::Code;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        }
    }
    match state {
        State::Code => Place::Code,
        State::Str { .. } => Place::String,
        State::LineComment | State::BlockComment => Place::Comment,
    }
}
/// The value a key-like detector found at `start..end` of `text`, with where it starts: the span,
/// or what follows the span's first `:` or `=`.
fn assigned_value(text: &str, start: usize, end: usize, how: Assigned) -> Option<(usize, &str)> {
    match how {
        Assigned::Value => Some((start, &text[start..end])),
        Assigned::AfterSign => {
            let span = &text[start..end];
            let sign = span.find([':', '='])?;
            let rest = &span[sign + 1..];
            let value = rest.trim_start();
            Some((start + sign + 1 + (rest.len() - value.len()), value))
        }
    }
}

/// Whether the value a key-like detector found at `start..end` of `text` is a call, in code or in
/// text (`pwd = os.getcwd()`, `password=get_password()`): a name that reads as words, written
/// bare, right before `(`. A call returns a value; it holds none.
pub(crate) fn names_a_call(text: &str, start: usize, end: usize, how: Assigned) -> bool {
    let Some((from, value)) = assigned_value(text, start, end, how) else {
        return false;
    };
    let quoted = text[..from].ends_with(['"', '\'', '`']);
    !quoted && text[from + value.len()..].starts_with('(') && names_a_value(value)
}

/// Whether the value a key-like detector found at `start..end` of `text` is a name the code
/// refers to: not quoted, not in a string or a comment, shaped like a name, and not random.
pub(crate) fn names_code(text: &str, start: usize, end: usize, how: Assigned) -> bool {
    let Some((from, value)) = assigned_value(text, start, end, how) else {
        return false;
    };
    let value = value.trim_end_matches([')', ',', ';', ':', ']', '}']);
    if value.is_empty() || text[..from].ends_with(['"', '\'', '`']) {
        return false;
    }
    place(&text[..from]) == Place::Code && names_a_value(value)
}

/// Whether a value in code reads as a name the code refers to (`key`, `settings.openai_api_key`,
/// `get_key`, `Optional[str]`, `SecretStr`), not as a word-like literal (`Summer2024`): shaped like
/// a name, not random, reading as words, and either a path or a snake-case name, or letters
/// alone. When in doubt, it is a value, and masked.
pub(crate) fn names_a_value(value: &str) -> bool {
    let path_or_snake = value.contains(['_', '.', '[']);
    let letters_alone = value.chars().all(|c| c.is_ascii_alphabetic() || c == '$');
    NAME.is_match(value)
        && !looks_random(value)
        && reads_as_words(value)
        && (path_or_snake || letters_alone)
}

/// Whether a name reads as words (`settings.openai_api_key`, `getApiKey`, `s3_client`) rather
/// than as a value typed at random: its characters change class (lower, upper, digit) at most
/// once in three.
fn reads_as_words(value: &str) -> bool {
    let class = |c: char| {
        if c.is_ascii_digit() {
            0
        } else if c.is_ascii_uppercase() {
            1
        } else {
            2
        }
    };
    let alnum: Vec<u8> = value
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(class)
        .collect();
    let changes = alnum.windows(2).filter(|w| w[0] != w[1]).count();
    changes * 3 <= alnum.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_code_and_a_literal_a_string_or_a_comment_is_not() {
        let at = |text: &str, value: &str| {
            let start = text.rfind(value).unwrap();
            names_code(text, start, start + value.len(), Assigned::Value)
        };
        assert!(at("x = f(api_key=key)", "key"));
        assert!(at(
            "x = f(api_key=settings.openai_api_key)",
            "settings.openai_api_key"
        ));
        assert!(!at("x = f(api_key=\"key\")", "key"));
        assert!(!at("print(\"use api_key=abc to log in\")", "abc"));
        assert!(!at("# api_key=abc", "abc"));
        assert!(!at(
            "x = f(api_key=Xq7Lm2Pz9Rt4Vb8Nc3Kd)",
            "Xq7Lm2Pz9Rt4Vb8Nc3Kd"
        ));
        assert!(!at("x = f(password=Summer2024)", "Summer2024"));
        assert!(!at("P = \"\"\"\nuse api_key=abc_def\n\"\"\"", "abc_def"));
        assert!(!at("/* api_key=abc_def\n */", "abc_def"));
        assert!(at("P = \"\"\"x\"\"\"\nf(api_key=abc_def)", "abc_def"));
        let text = "def f(password: str):";
        let start = text.find("password").unwrap();
        assert!(names_code(
            text,
            start,
            start + "password: str".len(),
            Assigned::AfterSign
        ));
    }
}
