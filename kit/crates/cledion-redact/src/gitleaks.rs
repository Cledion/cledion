//! gitleaks' default rules as secret finders: every rule's regex, entropy, keywords and secret
//! group, and the allowlists' regexes, read from `rules/gitleaks.toml` (gitleaks v8.30.1, MIT;
//! the licence is in the file's header and in the kit's NOTICE).
//!
//! As gitleaks reads them, with three differences that suit text that has no file name: the
//! stopwords are not used (a secret holding a common word is still a secret), an allowlist that
//! needs a path never applies, and the rules gitleaks limits to some file names apply to all
//! text. A rule's span is its secret group, else its first unnamed group that took part, else the
//! whole match.

use std::collections::HashMap;
use std::sync::{LazyLock, OnceLock};

use aho_corasick::AhoCorasick;
use regex::{Captures, Match, Regex, RegexBuilder};

use crate::{is_placeholder, Kind};

const RULES_FILE: &str = include_str!("../rules/gitleaks.toml");

/// What an allowlist regex is matched against.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Secret,
    Match,
    Line,
}

/// One rule as the file gives it; its regexes are compiled the first time a text wakes it, so a
/// text no keyword of a rule is in never pays for that rule.
pub(crate) struct Rule {
    pub(crate) id: String,
    pub(crate) kind: Kind,
    /// Whether gitleaks reads it only in some files (`path`): here it reads all text, so it is
    /// less specific than its shape says.
    pub(crate) path_limited: bool,
    pattern: String,
    entropy: Option<f64>,
    secret_group: Option<usize>,
    /// Its allowlists' regexes, the global list's first, with their targets.
    allow_patterns: Vec<(Target, String)>,
    compiled: OnceLock<Option<Compiled>>,
}

/// A rule's regexes, compiled.
struct Compiled {
    regex: Regex,
    /// The indices of the regex's groups without a name and not repeated, in order.
    unnamed: Vec<usize>,
    allow: Vec<(Target, Regex)>,
}

/// One secret a rule found: its bytes, and the rule.
pub(crate) struct Found {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) rule: &'static Rule,
}

impl Rule {
    /// gitleaks' generic rules: a value after a key-like word, whatever its shape.
    pub(crate) fn generic(&self) -> bool {
        self.id.starts_with("generic")
    }

    /// The rule's regexes, compiled on first use; `None` when its regex does not compile.
    fn compiled(&self) -> Option<&Compiled> {
        self.compiled
            .get_or_init(|| {
                let regex = compile(&self.pattern)?;
                let repeated = repeated_groups(regex.as_str());
                let unnamed = regex
                    .capture_names()
                    .enumerate()
                    .skip(1)
                    .filter(|(i, name)| name.is_none() && !repeated.contains(i))
                    .map(|(i, _)| i)
                    .collect();
                let allow = self
                    .allow_patterns
                    .iter()
                    .filter_map(|(target, p)| compile(p).map(|re| (*target, re)))
                    .collect();
                Some(Compiled {
                    regex,
                    unnamed,
                    allow,
                })
            })
            .as_ref()
    }

    fn secret<'t>(&self, compiled: &Compiled, caps: &Captures<'t>) -> Option<Match<'t>> {
        if let Some(g) = self.secret_group {
            return caps.get(g);
        }
        compiled
            .unnamed
            .iter()
            .find_map(|&i| caps.get(i))
            .or_else(|| caps.get(0))
    }

    /// Whether the rule keeps `secret`, found in `whole` on `line`: enough entropy (and a
    /// digit, for a generic rule) and no allowlist regex matching.
    fn takes(&self, compiled: &Compiled, line: &str, whole: &str, secret: &str) -> bool {
        if let Some(min) = self.entropy {
            if entropy(secret) <= min {
                return false;
            }
            if self.generic() && !secret.bytes().any(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        !compiled.allow.iter().any(|(target, re)| match target {
            Target::Secret => re.is_match(secret),
            Target::Match => re.is_match(whole),
            Target::Line => re.is_match(line),
        })
    }
}

pub(crate) struct Rules {
    pub(crate) rules: Vec<Rule>,
    /// The keyword prefilter; `None` only if the automaton could not be built, when no keyword
    /// wakes a rule.
    keywords: Option<AhoCorasick>,
    /// The rules each keyword wakes, by the keyword's index.
    wakes: Vec<Vec<usize>>,
    /// The rules without a keyword, run on every text.
    always: Vec<usize>,
}

/// Shannon entropy in bits per character, as gitleaks computes it.
pub(crate) fn entropy(text: &str) -> f64 {
    let mut counts: HashMap<char, f64> = HashMap::new();
    let mut n = 0f64;
    for c in text.chars() {
        *counts.entry(c).or_insert(0.0) += 1.0;
        n += 1.0;
    }
    counts
        .values()
        .map(|&k| {
            let p = k / n;
            -p * p.log2()
        })
        .sum()
}

/// A Go (RE2) pattern as the `regex` crate reads it: Go reads a brace that starts no repetition,
/// and a bracket inside a class, as itself; the `regex` crate wants them escaped, and reads a
/// doubled `&`, `~` or `-` in a class as a set operation.
pub(crate) fn go_regex(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut i = 0;
    let mut in_class = false;
    let mut in_repetition = false;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '\\' {
            out.push(c);
            if let Some(n) = next {
                out.push(n);
            }
            i += 2;
            continue;
        }
        if in_class {
            if c == '[' && next == Some(':') {
                let rest: String = chars[i..].iter().collect();
                if let Some(end) = rest.find(":]") {
                    out.push_str(&rest[..end + 2]);
                    i += rest[..end + 2].chars().count();
                    continue;
                }
            }
            match c {
                ']' => in_class = false,
                '[' => out.push('\\'),
                '&' | '~' | '-' if next == Some(c) => out.push('\\'),
                _ => {}
            }
            out.push(c);
            i += 1;
            continue;
        }
        match c {
            '[' => {
                in_class = true;
                out.push(c);
                i += 1;
                if chars.get(i) == Some(&'^') {
                    out.push('^');
                    i += 1;
                }
                if chars.get(i) == Some(&']') {
                    out.push_str("\\]");
                    i += 1;
                }
                continue;
            }
            '{' => {
                let mut j = i + 1;
                let digits = |j: &mut usize| {
                    let from = *j;
                    while chars.get(*j).is_some_and(char::is_ascii_digit) {
                        *j += 1;
                    }
                    *j > from
                };
                let mut repetition = digits(&mut j);
                if repetition && chars.get(j) == Some(&',') {
                    j += 1;
                    digits(&mut j);
                }
                repetition &= chars.get(j) == Some(&'}');
                if repetition {
                    in_repetition = true;
                } else {
                    out.push('\\');
                }
            }
            '}' => {
                if in_repetition {
                    in_repetition = false;
                } else {
                    out.push('\\');
                }
            }
            _ => {}
        }
        out.push(c);
        i += 1;
    }
    out
}

/// The capture groups of `pattern` (a `regex` crate pattern) that a quantifier repeats, itself or
/// a group around it (`([a-z0-9]{4}-){3}`): one repetition of them is no secret.
fn repeated_groups(pattern: &str) -> Vec<usize> {
    let chars: Vec<char> = pattern.chars().collect();
    // each open group: its capture index, if it captures, and the captures opened before it
    let mut open: Vec<(Option<usize>, usize)> = Vec::new();
    let mut count = 0;
    let mut out = Vec::new();
    let mut in_class = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '\\' {
            i += 2;
            continue;
        }
        if in_class {
            if c == '[' && next == Some(':') {
                while i + 1 < chars.len() && !(chars[i] == ':' && chars[i + 1] == ']') {
                    i += 1;
                }
                i += 2;
                continue;
            }
            if c == ']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match c {
            '[' => in_class = true,
            '(' => {
                let before = count;
                let captures = next != Some('?')
                    || (chars.get(i + 2) == Some(&'P') && chars.get(i + 3) == Some(&'<'))
                    || (chars.get(i + 2) == Some(&'<')
                        && !matches!(chars.get(i + 3), Some('=') | Some('!')));
                if captures {
                    count += 1;
                    open.push((Some(count), before));
                } else {
                    open.push((None, before));
                }
            }
            ')' => {
                if let Some((_, before)) = open.pop() {
                    if matches!(next, Some('*' | '+' | '{')) {
                        out.extend(before + 1..=count);
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn compile(pattern: &str) -> Option<Regex> {
    RegexBuilder::new(&go_regex(pattern))
        .size_limit(64 << 20)
        .build()
        .ok()
}

/// The kind of secret a rule finds, by its id.
fn kind_of(id: &str) -> Kind {
    if id.contains("private-key") {
        Kind::PrivateKey
    } else if id.contains("password") {
        Kind::Password
    } else if id.contains("jwt") || id.contains("token") {
        Kind::Token
    } else {
        Kind::ApiKey
    }
}

/// An allowlist's regexes with their target; none for one that also needs a path (with the
/// condition `AND`) or that holds only paths or stopwords.
fn allowlist(list: &toml::Value) -> Vec<(Target, String)> {
    let and = list.get("condition").and_then(|c| c.as_str()) == Some("AND");
    if and && list.get("paths").is_some() {
        return Vec::new();
    }
    let target = match list.get("regexTarget").and_then(|t| t.as_str()) {
        Some("match") => Target::Match,
        Some("line") => Target::Line,
        _ => Target::Secret,
    };
    list.get("regexes")
        .and_then(|r| r.as_array())
        .into_iter()
        .flatten()
        .filter_map(|r| r.as_str())
        .map(|re| (target, re.to_string()))
        .collect()
}

fn load() -> Rules {
    let doc: toml::Table = RULES_FILE.parse().unwrap_or_default();
    debug_assert!(!doc.is_empty(), "the vendored rules file parses");
    let global = doc.get("allowlist").map(allowlist).unwrap_or_default();
    let mut rules = Vec::new();
    let mut keyword_index: HashMap<String, usize> = HashMap::new();
    let mut wakes: Vec<Vec<usize>> = Vec::new();
    let mut always = Vec::new();
    for rule in doc
        .get("rules")
        .and_then(|r| r.as_array())
        .into_iter()
        .flatten()
    {
        let (Some(id), Some(pattern)) = (
            rule.get("id").and_then(|i| i.as_str()),
            rule.get("regex").and_then(|r| r.as_str()),
        ) else {
            continue;
        };
        let mut allow = global.clone();
        for list in rule
            .get("allowlists")
            .and_then(|a| a.as_array())
            .into_iter()
            .flatten()
        {
            allow.extend(allowlist(list));
        }
        let index = rules.len();
        let keywords: Vec<String> = rule
            .get("keywords")
            .and_then(|k| k.as_array())
            .into_iter()
            .flatten()
            .filter_map(|k| k.as_str())
            .map(str::to_lowercase)
            .collect();
        if keywords.is_empty() {
            always.push(index);
        }
        for keyword in keywords {
            let at = *keyword_index.entry(keyword).or_insert_with(|| {
                wakes.push(Vec::new());
                wakes.len() - 1
            });
            wakes[at].push(index);
        }
        rules.push(Rule {
            id: id.to_string(),
            kind: kind_of(id),
            path_limited: rule.get("path").is_some(),
            pattern: pattern.to_string(),
            entropy: rule
                .get("entropy")
                .and_then(|e| e.as_float().or_else(|| e.as_integer().map(|i| i as f64))),
            secret_group: rule
                .get("secretGroup")
                .and_then(|g| g.as_integer())
                .and_then(|g| usize::try_from(g).ok())
                .filter(|&g| g > 0),
            allow_patterns: allow,
            compiled: OnceLock::new(),
        });
    }
    let mut patterns = vec![String::new(); wakes.len()];
    for (keyword, at) in keyword_index {
        patterns[at] = keyword;
    }
    let keywords = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(&patterns)
        .ok();
    Rules {
        rules,
        keywords,
        wakes,
        always,
    }
}

pub(crate) static RULES: LazyLock<Rules> = LazyLock::new(load);

/// The line of `text` around `start..end`.
fn line_of(text: &str, start: usize, end: usize) -> &str {
    let from = text[..start].rfind('\n').map_or(0, |i| i + 1);
    let to = text[end..].find('\n').map_or(text.len(), |i| end + i);
    &text[from..to]
}

/// Every secret gitleaks' rules find in `text`, rule by rule; spans of different rules may
/// overlap.
pub(crate) fn find(text: &str) -> Vec<Found> {
    let rules: &'static Rules = &RULES;
    let mut woken = vec![false; rules.rules.len()];
    for &i in &rules.always {
        woken[i] = true;
    }
    for m in rules
        .keywords
        .iter()
        .flat_map(|k| k.find_overlapping_iter(text))
    {
        for &i in &rules.wakes[m.pattern().as_usize()] {
            woken[i] = true;
        }
    }
    let mut out = Vec::new();
    for (rule, _) in rules.rules.iter().zip(woken).filter(|(_, w)| *w) {
        let Some(compiled) = rule.compiled() else {
            continue;
        };
        for caps in compiled.regex.captures_iter(text) {
            let Some(whole) = caps.get(0) else {
                continue;
            };
            let Some(secret) = rule.secret(compiled, &caps) else {
                continue;
            };
            let value = secret.as_str();
            if value.trim().is_empty() || is_placeholder(value) {
                continue;
            }
            let line = line_of(text, whole.start(), whole.end());
            if rule.takes(compiled, line, whole.as_str(), value) {
                out.push(Found {
                    start: secret.start(),
                    end: secret.end(),
                    rule,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_with_a_regex_compiles() {
        let doc: toml::Table = RULES_FILE.parse().unwrap();
        let with_regex = doc["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r.get("regex").is_some())
            .count();
        assert!(with_regex > 200, "{with_regex}");
        assert_eq!(RULES.rules.len(), with_regex);
        for rule in &RULES.rules {
            let compiled = rule.compiled().unwrap_or_else(|| panic!("{}", rule.id));
            assert_eq!(
                compiled.allow.len(),
                rule.allow_patterns.len(),
                "{}",
                rule.id
            );
        }
    }

    #[test]
    fn a_go_brace_that_starts_no_repetition_is_escaped() {
        assert_eq!(go_regex(r"^\$(?:\d+|{\d+})$"), r"^\$(?:\d+|\{\d+\})$");
        assert_eq!(go_regex(r"a{2,3}b{4}c{5,}"), r"a{2,3}b{4}c{5,}");
        assert_eq!(go_regex(r"[[:alnum:]_-]{3}"), r"[[:alnum:]_-]{3}");
        assert_eq!(go_regex(r"[a[b]"), r"[a\[b]");
        assert_eq!(go_regex(r"[]a]"), r"[\]a]");
    }

    #[test]
    fn a_repeated_group_is_no_secret_group() {
        assert_eq!(repeated_groups(r"a([0-9]{4}-){3}(x)"), [1]);
        assert_eq!(repeated_groups(r"(?:(a)(b))+(c)(?P<n>d)*"), [1, 2, 4]);
        assert!(repeated_groups(r"([[:alnum:])]{3})(x)?").is_empty());
    }
}
