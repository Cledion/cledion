//! Tree-sitter, used read-only: one parser per language and thread, a time limit per file, and
//! small helpers over its nodes.

use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use tree_sitter::{Language, Node, ParseOptions, ParseState, Parser, Point, Tree};

use crate::walk::Lang;

/// One parser per language, reused for every file a thread reads.
pub struct Parsers {
    python: Parser,
    javascript: Parser,
    typescript: Parser,
    tsx: Parser,
}

/// Why a file has no tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseFail {
    /// The parse ran past its time limit: counted as `parse_timeout`.
    Timeout,
    /// The grammar could not be loaded (a build problem, not the file's).
    Language,
}

fn parser(language: Language) -> Result<Parser, ParseFail> {
    let mut p = Parser::new();
    p.set_language(&language).map_err(|_| ParseFail::Language)?;
    Ok(p)
}

impl Parsers {
    pub fn new() -> Result<Parsers, ParseFail> {
        Ok(Parsers {
            python: parser(tree_sitter_python::LANGUAGE.into())?,
            javascript: parser(tree_sitter_javascript::LANGUAGE.into())?,
            typescript: parser(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())?,
            tsx: parser(tree_sitter_typescript::LANGUAGE_TSX.into())?,
        })
    }

    /// Parses `src` as `lang`, stopping once `limit` has passed.
    pub fn parse(&mut self, lang: Lang, src: &str, limit: Duration) -> Result<Tree, ParseFail> {
        let p = match lang {
            Lang::Python => &mut self.python,
            Lang::JavaScript => &mut self.javascript,
            Lang::TypeScript => &mut self.typescript,
            Lang::Tsx => &mut self.tsx,
        };
        let start = Instant::now();
        let mut progress = |_: &ParseState| {
            if start.elapsed() > limit {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        let bytes = src.as_bytes();
        let mut read = |i: usize, _: Point| -> &[u8] { bytes.get(i..).unwrap_or(&[]) };
        let options = ParseOptions::new().progress_callback(&mut progress);
        match p.parse_with_options(&mut read, None, Some(options)) {
            Some(t) => Ok(t),
            None => {
                // Cancelled by the time limit: the parser must start afresh for the next file.
                p.reset();
                Err(ParseFail::Timeout)
            }
        }
    }
}

/// The text of `n`.
pub fn text<'a>(n: Node<'_>, src: &'a str) -> &'a str {
    src.get(n.start_byte()..n.end_byte()).unwrap_or("")
}

/// Its 1-based line.
pub fn line(n: Node<'_>) -> u32 {
    u32::try_from(n.start_position().row + 1).unwrap_or(u32::MAX)
}

pub fn end_line(n: Node<'_>) -> u32 {
    u32::try_from(n.end_position().row + 1).unwrap_or(u32::MAX)
}

pub fn field<'t>(n: Node<'t>, name: &str) -> Option<Node<'t>> {
    n.child_by_field_name(name)
}

/// Its named children, in order.
pub fn kids<'t>(n: Node<'t>) -> Vec<Node<'t>> {
    let mut cursor = n.walk();
    n.named_children(&mut cursor).collect()
}

/// Every child with field `name`.
pub fn fields<'t>(n: Node<'t>, name: &str) -> Vec<Node<'t>> {
    let mut cursor = n.walk();
    n.children_by_field_name(name, &mut cursor).collect()
}

/// A number literal's value (`1_000`, `0.2`, `30`).
pub fn number(n: Node<'_>, src: &str) -> Option<f64> {
    match n.kind() {
        "integer" | "float" | "number" => {
            let t: String = text(n, src).chars().filter(|c| *c != '_').collect();
            let t = t.trim_end_matches(['n', 'j', 'J', 'l', 'L']);
            t.parse::<f64>().ok().filter(|v| v.is_finite())
        }
        "parenthesized_expression" => kids(n).first().and_then(|k| number(*k, src)),
        _ => None,
    }
}

/// Unwraps `await x`, `(x)`, `x as T`, `x!` and `x satisfies T`.
pub fn unwrap<'t>(mut n: Node<'t>) -> Node<'t> {
    for _ in 0..16 {
        match n.kind() {
            "await"
            | "await_expression"
            | "parenthesized_expression"
            | "as_expression"
            | "non_null_expression"
            | "satisfies_expression" => match kids(n).first() {
                Some(k) => n = *k,
                None => return n,
            },
            _ => return n,
        }
    }
    n
}

/// A string literal with no interpolation, decoded: Python `string` (not an f-string with a
/// placeholder), `concatenated_string` of such, JavaScript `string`, or a template string
/// with no `${}`.
pub fn plain_string(n: Node<'_>, src: &str) -> Option<String> {
    match n.kind() {
        "string" => {
            let ks = kids(n);
            if ks.iter().any(|k| k.kind() == "interpolation") {
                return None;
            }
            let start = ks.iter().find(|k| k.kind() == "string_start");
            let end = ks.iter().rev().find(|k| k.kind() == "string_end");
            match (start, end) {
                (Some(s), Some(e)) => {
                    let prefix = text(*s, src).to_ascii_lowercase();
                    let body = src.get(s.end_byte()..e.start_byte()).unwrap_or("");
                    if prefix.contains('b') {
                        return None;
                    }
                    Some(if prefix.contains('r') {
                        body.to_string()
                    } else {
                        unescape(body)
                    })
                }
                // JavaScript: the quotes are part of the node.
                _ => {
                    let t = text(n, src);
                    if t.len() < 2 {
                        return None;
                    }
                    Some(unescape(&t[1..t.len() - 1]))
                }
            }
        }
        "concatenated_string" => {
            let mut out = String::new();
            for k in kids(n) {
                out.push_str(&plain_string(k, src)?);
            }
            Some(out)
        }
        "template_string" => {
            if kids(n).iter().any(|k| k.kind() == "template_substitution") {
                return None;
            }
            let t = text(n, src);
            if t.len() < 2 {
                return None;
            }
            Some(unescape(&t[1..t.len() - 1]))
        }
        "parenthesized_expression" => kids(n).first().and_then(|k| plain_string(*k, src)),
        _ => None,
    }
}

/// Whether `n` is a string literal of any kind, interpolated or not.
pub fn is_string(n: Node<'_>) -> bool {
    matches!(
        n.kind(),
        "string" | "concatenated_string" | "template_string"
    )
}

/// The common escapes of Python and JavaScript string literals.
pub fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some('\\') => out.push('\\'),
            Some('\'') => out.push('\''),
            Some('"') => out.push('"'),
            Some('`') => out.push('`'),
            Some('\n') => {}
            Some('\r') => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
            }
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(ch) => out.push(ch),
                    None => out.push_str(&hex),
                }
            }
            Some('u') => {
                let hex: String = if chars.peek() == Some(&'{') {
                    chars.next();
                    let h: String = chars.by_ref().take_while(|c| *c != '}').collect();
                    h
                } else {
                    chars.by_ref().take(4).collect()
                };
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(ch) => out.push(ch),
                    None => out.push_str(&hex),
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_are_decoded() {
        assert_eq!(unescape(r"a\nb\t\\c\'"), "a\nb\t\\c'");
        assert_eq!(unescape(r"\x41\u0042\u{43}"), "ABC");
        assert_eq!(unescape("line\\\nnext"), "linenext");
    }

    #[test]
    fn a_python_f_string_with_a_placeholder_is_not_plain() {
        let mut p = Parsers::new().unwrap();
        let src = "a = f\"x {y}\"\nb = 'it\\'s'\nc = r'\\d'\nd = 'a' 'b'\n";
        let t = p.parse(Lang::Python, src, Duration::from_secs(5)).unwrap();
        let mut found = Vec::new();
        let mut stack = vec![t.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "assignment" {
                let right = field(n, "right").unwrap();
                found.push((line(n), plain_string(right, src)));
            }
            stack.extend(kids(n));
        }
        found.sort();
        assert_eq!(
            found,
            [
                (1, None),
                (2, Some("it's".to_string())),
                (3, Some("\\d".to_string())),
                (4, Some("ab".to_string()))
            ]
        );
    }

    #[test]
    fn a_parse_past_its_time_is_stopped_and_the_next_file_parses() {
        let mut p = Parsers::new().unwrap();
        let long: String = (0..20_000)
            .map(|i| format!("def f{i}(x):\n    return [x + {i} for _ in range(3)]\n"))
            .collect();
        assert_eq!(
            p.parse(Lang::Python, &long, Duration::ZERO).err(),
            Some(ParseFail::Timeout)
        );
        let t = p
            .parse(Lang::Python, "x = 1\n", Duration::from_secs(5))
            .unwrap();
        assert!(!t.root_node().has_error());
    }

    #[test]
    fn a_template_string_with_a_substitution_is_not_plain() {
        let mut p = Parsers::new().unwrap();
        let src = "const a = `x ${y}`;\nconst b = `plain`;\nconst c = \"q\\\"\";\n";
        let t = p
            .parse(Lang::TypeScript, src, Duration::from_secs(5))
            .unwrap();
        let mut found = Vec::new();
        let mut stack = vec![t.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "variable_declarator" {
                let v = field(n, "value").unwrap();
                found.push((line(n), plain_string(v, src)));
            }
            stack.extend(kids(n));
        }
        found.sort();
        assert_eq!(
            found,
            [
                (1, None),
                (2, Some("plain".to_string())),
                (3, Some("q\"".to_string()))
            ]
        );
    }
}
