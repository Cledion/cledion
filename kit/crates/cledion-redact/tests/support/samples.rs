//! Synthetic secrets for the redaction tests: one per rule of the redaction set, built at run
//! time so no file of the repository holds a secret-shaped value.
//!
//! Each of gitleaks' rules (`rules/gitleaks.toml`) gets a sample generated from its own regex:
//! the shortest text the regex takes, with the secret's characters drawn at random so it passes
//! the rule's entropy, then checked against the rule as the redactor reads it. The kit's own
//! rules (the cases the redactor missed before) get hand-made samples, also built here.
//!
//! Shared with other crates' tests through `#[path]`.

#![allow(dead_code)]

use regex_syntax::hir::{Class, Hir, HirKind};

/// The rules file, as the crate reads it.
pub const GITLEAKS: &str = include_str!("../../rules/gitleaks.toml");

/// One synthetic sample: the text that holds it, and the part that must never be kept.
#[derive(Clone, Debug)]
pub struct Sample {
    /// The rule it is for: a gitleaks rule's id, or `kit:` and a name.
    pub rule: String,
    pub text: String,
    pub secret: String,
}

/// One gitleaks rule, read as the redactor reads it.
pub struct Rule {
    pub id: String,
    pub regex: String,
    pub entropy: Option<f64>,
    pub secret_group: Option<usize>,
    /// Its keywords, lowercased: gitleaks looks at a text only when one of them is in it.
    pub keywords: Vec<String>,
    /// Allowlist regexes, each with its target: `secret`, `match` or `line`.
    pub allow: Vec<(String, regex::Regex)>,
}

/// Every gitleaks rule with a regex, with the global allowlist's regexes added to each.
pub fn gitleaks_rules() -> Vec<Rule> {
    let doc: toml::Table = GITLEAKS.parse().expect("the rules file parses");
    let global: Vec<(String, regex::Regex)> = doc["allowlist"]
        .get("regexes")
        .and_then(|r| r.as_array())
        .map(|list| {
            list.iter()
                .map(|r| ("secret".to_string(), compile(r.as_str().unwrap())))
                .collect()
        })
        .unwrap_or_default();
    let mut out = Vec::new();
    for rule in doc["rules"].as_array().expect("rules") {
        let Some(regex) = rule.get("regex").and_then(|r| r.as_str()) else {
            continue;
        };
        let mut allow = global.clone();
        for list in rule
            .get("allowlists")
            .and_then(|a| a.as_array())
            .into_iter()
            .flatten()
        {
            // An allowlist that also needs a path never applies to a text without one.
            let and = list.get("condition").and_then(|c| c.as_str()) == Some("AND");
            if and && list.get("paths").is_some() {
                continue;
            }
            let target = list
                .get("regexTarget")
                .and_then(|t| t.as_str())
                .unwrap_or("secret");
            for r in list
                .get("regexes")
                .and_then(|r| r.as_array())
                .into_iter()
                .flatten()
            {
                allow.push((target.to_string(), compile(r.as_str().unwrap())));
            }
        }
        out.push(Rule {
            id: rule["id"].as_str().unwrap().to_string(),
            regex: go_regex(regex),
            entropy: rule
                .get("entropy")
                .and_then(|e| e.as_float().or_else(|| e.as_integer().map(|i| i as f64))),
            secret_group: rule
                .get("secretGroup")
                .and_then(|g| g.as_integer())
                .map(|g| g as usize),
            keywords: rule
                .get("keywords")
                .and_then(|k| k.as_array())
                .into_iter()
                .flatten()
                .filter_map(|k| k.as_str())
                .map(str::to_lowercase)
                .collect(),
            allow,
        });
    }
    out
}

/// A Go (RE2) pattern as the `regex` crate reads it: Go reads a brace that starts no repetition,
/// and a bracket inside a class, as itself; the `regex` crate wants them escaped, and reads a
/// doubled `&`, `~` or `-` in a class as a set operation.
pub fn go_regex(pattern: &str) -> String {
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

fn compile(pattern: &str) -> regex::Regex {
    regex::RegexBuilder::new(&go_regex(pattern))
        .size_limit(64 << 20)
        .build()
        .unwrap_or_else(|e| panic!("{pattern}: {e}"))
}

/// Shannon entropy in bits per character, as gitleaks computes it.
pub fn entropy(text: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut n = 0f64;
    for c in text.chars() {
        *counts.entry(c).or_insert(0f64) += 1.0;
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

/// The capture groups of `pattern` (a `regex` crate pattern) that a quantifier repeats, itself or
/// a group around it (`([a-z0-9]{4}-){3}`): one repetition of them is no secret.
pub fn repeated_groups(pattern: &str) -> Vec<usize> {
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
                let captures = if next == Some('?') {
                    let named = (chars.get(i + 2) == Some(&'P') && chars.get(i + 3) == Some(&'<'))
                        || (chars.get(i + 2) == Some(&'<')
                            && !matches!(chars.get(i + 3), Some('=') | Some('!')));
                    named
                } else {
                    true
                };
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
    out.sort_unstable();
    out.dedup();
    out
}

/// The part of a match a rule names as its secret: its secret group, else its first unnamed
/// group that took part and is not repeated, else the whole match.
pub fn secret_of<'t>(
    re: &regex::Regex,
    caps: &regex::Captures<'t>,
    group: Option<usize>,
) -> Option<regex::Match<'t>> {
    if let Some(g) = group {
        return caps.get(g);
    }
    let names: Vec<Option<&str>> = re.capture_names().collect();
    let repeated = repeated_groups(re.as_str());
    (1..caps.len())
        .filter(|&i| names[i].is_none() && !repeated.contains(&i))
        .find_map(|i| caps.get(i))
        .or_else(|| caps.get(0))
}

/// Whether the rule, as the redactor reads it, takes `secret` in `text`: its entropy, a digit for
/// the generic rules, and no allowlist regex matching.
fn takes(rule: &Rule, text: &str, whole: regex::Match<'_>, secret: &str) -> bool {
    if let Some(min) = rule.entropy {
        if entropy(secret) <= min {
            return false;
        }
        if rule.id.starts_with("generic") && !secret.bytes().any(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    let line = {
        let start = text[..whole.start()].rfind('\n').map_or(0, |i| i + 1);
        let end = text[whole.end()..]
            .find('\n')
            .map_or(text.len(), |i| whole.end() + i);
        &text[start..end]
    };
    !rule.allow.iter().any(|(target, re)| match target.as_str() {
        "match" => re.is_match(whole.as_str()),
        "line" => re.is_match(line),
        _ => re.is_match(secret),
    })
}

/// A small seeded generator, so every run draws the same samples.
pub struct Seeded(pub u64);

impl Seeded {
    pub fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

struct Gen {
    rng: Seeded,
    random_branches: bool,
    secret: Option<u32>,
    /// The secret's repetitions at their most (an open one 120 past its least), not at 24.
    longest: bool,
}

impl Gen {
    fn pick(&mut self, contains: impl Fn(char) -> bool, in_secret: bool, first: char) -> char {
        let alnum: Vec<char> = ALNUM
            .iter()
            .map(|&b| b as char)
            .filter(|&c| contains(c))
            .collect();
        let printable: Vec<char> = (0x21u8..0x7f)
            .map(|b| b as char)
            .filter(|&c| c != '\\' && contains(c))
            .collect();
        if !in_secret && contains(' ') {
            // any character (`.`, `[\s\S]`): a dot, as a host name or a keyword spells it
            return if contains('.') && contains('"') {
                '.'
            } else {
                ' '
            };
        }
        if !alnum.is_empty() {
            return alnum[self.rng.below(alnum.len())];
        }
        if !printable.is_empty() {
            return printable[self.rng.below(printable.len())];
        }
        first
    }

    fn emit(&mut self, hir: &Hir, in_secret: bool, out: &mut String) {
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => {}
            HirKind::Literal(lit) => out.push_str(&String::from_utf8_lossy(&lit.0)),
            HirKind::Class(Class::Unicode(class)) => {
                let first = class.ranges().first().map_or('a', |r| r.start());
                let c = self.pick(
                    |c| {
                        class
                            .ranges()
                            .iter()
                            .any(|r| r.start() <= c && c <= r.end())
                    },
                    in_secret,
                    first,
                );
                out.push(c);
            }
            HirKind::Class(Class::Bytes(class)) => {
                let first = class.ranges().first().map_or(b'a', |r| r.start()) as char;
                let c = self.pick(
                    |c| {
                        c.is_ascii()
                            && class
                                .ranges()
                                .iter()
                                .any(|r| r.start() <= c as u8 && c as u8 <= r.end())
                    },
                    in_secret,
                    first,
                );
                out.push(c);
            }
            HirKind::Repetition(rep) => {
                let n = if in_secret && self.longest {
                    rep.max.unwrap_or(rep.min + 120)
                } else if in_secret {
                    let want = rep.min.max(24);
                    rep.max.map_or(want, |max| want.min(max))
                } else if self.random_branches {
                    // later tries: a little more than the least, so a `\b` between two parts
                    // can hold
                    let want = rep.min + self.rng.below(3) as u32;
                    rep.max.map_or(want, |max| want.min(max))
                } else {
                    rep.min
                };
                for _ in 0..n {
                    self.emit(&rep.sub, in_secret, out);
                }
            }
            HirKind::Capture(cap) => {
                let secret = in_secret || Some(cap.index) == self.secret;
                self.emit(&cap.sub, secret, out);
            }
            HirKind::Concat(parts) => {
                for part in parts {
                    self.emit(part, in_secret, out);
                }
            }
            HirKind::Alternation(branches) => {
                let i = if self.random_branches {
                    self.rng.below(branches.len())
                } else {
                    0
                };
                self.emit(&branches[i], in_secret, out);
            }
        }
    }
}

/// The capture index of a rule's secret: its secret group, else its first unnamed group that is
/// not repeated.
fn secret_index(re: &regex::Regex, group: Option<usize>) -> Option<u32> {
    if let Some(g) = group {
        return Some(g as u32);
    }
    let repeated = repeated_groups(re.as_str());
    re.capture_names()
        .enumerate()
        .skip(1)
        .find(|(i, name)| name.is_none() && !repeated.contains(i))
        .map(|(i, _)| i as u32)
}

/// A sample for one gitleaks rule, or `None` when no try gave one the rule takes.
pub fn gitleaks_sample(rule: &Rule) -> Option<Sample> {
    sample_of(rule, false)
}

/// A sample for one gitleaks rule with its secret at its longest: each of its repetitions at
/// its most, an open one 120 past its least. `None` when no try gave one the rule takes.
pub fn gitleaks_sample_longest(rule: &Rule) -> Option<Sample> {
    sample_of(rule, true)
}

fn sample_of(rule: &Rule, longest: bool) -> Option<Sample> {
    let re = compile(&rule.regex);
    let hir = regex_syntax::ParserBuilder::new()
        .build()
        .parse(&rule.regex)
        .unwrap_or_else(|e| panic!("{}: {e}", rule.id));
    let seed = rule.id.bytes().fold(0x9e37_79b9_7f4a_7c15u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    });
    for attempt in 0..200u64 {
        let mut g = Gen {
            rng: Seeded(seed ^ attempt.wrapping_mul(0xd1b5_4a32_d192_ed03) | 1),
            random_branches: attempt > 0,
            secret: secret_index(&re, rule.secret_group),
            longest,
        };
        let mut body = String::new();
        g.emit(&hir, false, &mut body);
        // gitleaks reads a text for a rule only when one of its keywords is in it
        let lower = body.to_lowercase();
        if let Some(keyword) = rule.keywords.first() {
            if !rule.keywords.iter().any(|k| lower.contains(k.as_str())) {
                body = format!("{keyword} {body}");
            }
        }
        let text = format!("note: {body} \n");
        let Some(caps) = re.captures(&text) else {
            continue;
        };
        let whole = caps.get(0).unwrap();
        let Some(secret) = secret_of(&re, &caps, rule.secret_group) else {
            continue;
        };
        if secret.as_str().trim().len() < 6 || !takes(rule, &text, whole, secret.as_str()) {
            continue;
        }
        return Some(Sample {
            rule: rule.id.clone(),
            text: body,
            secret: secret.as_str().to_string(),
        });
    }
    None
}

/// `n` random letters and digits whose classes change at every character, so the value reads
/// as random to any test of randomness.
pub fn random_value(rng: &mut Seeded, n: usize) -> String {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    (0..n)
        .map(|i| {
            let set = [UPPER, LOWER, DIGIT][i % 3];
            set[rng.below(set.len())] as char
        })
        .collect()
}

/// `n` random lower-case hex digits, letters and digits alternating.
pub fn random_hex(rng: &mut Seeded, n: usize) -> String {
    (0..n)
        .map(|i| {
            let set: &[u8] = if i % 2 == 0 { b"abcdef" } else { b"0123456789" };
            set[rng.below(set.len())] as char
        })
        .collect()
}

/// The kit's own rules: the secrets the redactor missed before, each in the text it was found
/// in. Every value is built here, at run time.
pub fn kit_samples() -> Vec<Sample> {
    let mut rng = Seeded(0x5eed_c1ed_0013);
    let mut out = Vec::new();
    let mut add = |rule: &str, text: String, secret: String| {
        assert!(text.contains(&secret), "{rule}: {text}");
        out.push(Sample {
            rule: format!("kit:{rule}"),
            text,
            secret,
        });
    };
    let v = format!("hf_{}", random_value(&mut rng, 34));
    add(
        "huggingface-token-with-digits",
        format!("\"X-HF\": \"{v}\","),
        v,
    );
    let v = format!("hf_{}", random_value(&mut rng, 33));
    add("huggingface-token-in-prose", format!("HF: {v}"), v);
    let v = format!("api_org_{}", random_value(&mut rng, 34));
    add("huggingface-org-token", format!("org {v} here"), v);
    let v = format!("sk_live_{}", random_value(&mut rng, 24));
    add("stripe-live-key", format!("stripe_key: {v} |"), v);
    let v = format!("rk_live_{}", random_value(&mut rng, 24));
    add("stripe-restricted-key", format!("restricted {v}"), v);
    let v = format!("whsec_{}", random_value(&mut rng, 32));
    add("stripe-webhook-secret", format!("endpoint secret {v}"), v);
    let v = format!("Pw{}", random_value(&mut rng, 14));
    add(
        "url-password-no-user",
        format!("redis_conn: redis://:{v}@cache.example:6379/0 |"),
        v,
    );
    let v = format!("Pw{}", random_value(&mut rng, 14));
    add(
        "url-userinfo",
        format!("clone https://svc-reader:{v}@git.example/team/app.git now"),
        v,
    );
    let v = format!("tok{}", random_value(&mut rng, 20));
    add(
        "url-userinfo-token",
        format!("remote https://{v}@git.example/team/app.git"),
        v,
    );
    let v = format!("QSTR{}", random_value(&mut rng, 17));
    add(
        "url-query-token",
        format!("url = \"https://partner.example/v1/items?token={v}\""),
        v,
    );
    let v = format!("CARD{}", random_value(&mut rng, 16));
    add(
        "url-query-token-in-prose",
        format!("Rueckruf: https://portal.example/cb?token={v}"),
        v,
    );
    let v = random_value(&mut rng, 22);
    add(
        "url-query-sig",
        format!("blob https://store.example/c/f.pdf?sv=2026-01-01&se=2026-12-31&sig={v}&sp=r"),
        v,
    );
    let v = random_value(&mut rng, 20);
    add(
        "url-query-password",
        format!("login at https://app.example/in?user=demo&password={v}"),
        v,
    );
    let v = random_value(&mut rng, 40);
    add(
        "labelled-aws-secret",
        format!("    aws_secret = \"{v}\""),
        v,
    );
    let v = random_value(&mut rng, 40);
    add(
        "aws-secret-far-from-its-label",
        format!("slack and aws keys then the value {v} and more"),
        v,
    );
    let v = random_hex(&mut rng, 32);
    add("labelled-sig", format!("    sig = \"{v}\""), v);
    let v = random_value(&mut rng, 32);
    add("labelled-tok", format!("    tok = \"{v}\""), v);
    let v = format!("DQbearer{}", random_value(&mut rng, 29));
    add("labelled-bearer", format!("    bearer = \"{v}\""), v);
    let v = format!("CLAVE{}", random_value(&mut rng, 25));
    add("labelled-clave", format!("    clave = \"{v}\""), v);
    let v = format!("SPLIT{}", random_value(&mut rng, 26));
    add("split-key", format!("    key = \"sk-proj-\" + \"{v}\""), v);
    let v = format!("{}CARD", random_hex(&mut rng, 32));
    add("signatur-hex", format!("Signatur {v}"), v);
    let v = format!(
        "CARDpw!{}#{}",
        random_value(&mut rng, 6),
        random_value(&mut rng, 5)
    );
    add("passwort", format!("Passwort: {v}"), v);
    let v = format!("Mdp{}", random_value(&mut rng, 12));
    add("mot-de-passe", format!("mot de passe : {v}"), v);
    let v = format!("Cl{}", random_value(&mut rng, 12));
    add("contrasena", format!("contraseña: {v}"), v);
    let v = format!("Ww{}", random_value(&mut rng, 12));
    add("wachtwoord", format!("wachtwoord: {v}"), v);
    // A password of 14 characters in a sentence, and one under a name that holds a password or
    // token word, as a test campaign found them kept: each value is put together here, so no line
    // holds it whole after its word.
    let joined = |a: &str, b: &str| [a, b].concat();
    let v = joined("Nq8O1DiWy", "eq*H!");
    add("password-is", format!("The admin password is {v}"), v);
    let v = joined("Nq8O1DiWy", "eqZH4");
    add(
        "password-is-letters-and-digits",
        format!("The admin password is {v}"),
        v,
    );
    let v = joined("Summer", "2024!");
    add(
        "password-for-the-portal-is",
        format!("the password for the portal is {v}"),
        v,
    );
    let v = joined("XYgIrtREj", "gI*v!");
    add("passwort-lautet", format!("Das Passwort lautet {v}"), v);
    let v = joined("Fz8Lq2Wx9", "Kv4Nb");
    add("kennwort-lautet", format!("Kennwort lautet {v}"), v);
    let v = joined("ZY0JRAlog", "NU%Z#");
    add(
        "passwort-after-zugangsdaten",
        format!("Zugangsdaten fuer das Portal: Benutzer ops, Passwort {v}"),
        v,
    );
    let v = joined("Gh5Tq9Lz2", "Wx7Mb");
    add("mot-de-passe-est", format!("le mot de passe est {v}"), v);
    let v = joined("Vb4Nm8Qz1", "Lx6Rt");
    add("contrasena-es", format!("la contraseña es {v}"), v);
    let v = format!("Hx{}", random_value(&mut rng, 12));
    add("token-is", format!("the token is {v}"), v);
    // A plain word and a short value after a joining word: masked whatever they look like.
    let v = joined("sun", "shine");
    add(
        "password-is-a-plain-word",
        format!("the password is {v}"),
        v,
    );
    let v = joined("a1b2", "c3");
    add("token-is-short", format!("the token is {v}"), v);
    let v = format!("Hx{}", random_value(&mut rng, 12));
    add("secret-then-a-value", format!("secret {v}"), v);
    let v = format!("Hx{}", random_value(&mut rng, 12));
    add(
        "passwort-name-with-a-suffix",
        format!("passwort_de: {v}"),
        v,
    );
    let v = joined("rkZgTE8Y7", "AQ#V*");
    add("mot-de-passe-name", format!("mot_de_passe = \"{v}\""), v);
    let v = joined("Dp3Wq8Lz2", "Nx6Mv");
    add("db-pass-name", format!("db_pass = \"{v}\""), v);
    let v = joined("Pq2Lx8Wz4", "Nm7Rv");
    add("pw-name", format!("pw = \"{v}\""), v);
    let v = format!("Kw{}", random_value(&mut rng, 12));
    add("kennwort-name", format!("kennwort_db = '{v}'"), v);
    let v = format!("Cs{}", random_value(&mut rng, 12));
    add("contrasena-name", format!("contrasena_admin = \"{v}\""), v);
    let v = format!("Tk{}", random_value(&mut rng, 12));
    add("token-name", format!("api_token = \"{v}\""), v);
    let v = format!("Sc{}", random_value(&mut rng, 12));
    add("secret-name", format!("app_secret: {v}"), v);
    // A plain word and a short value under a password, token or secret name: masked whatever
    // they look like.
    let v = joined("sun", "shine");
    add("pw-name-plain-word", format!("pw: {v}"), v);
    let v = joined("open", "sesame");
    add("secret-name-plain-word", format!("app_secret = '{v}'"), v);
    let v = joined("a1b2", "c3");
    add("token-name-short", format!("api_token = \"{v}\""), v);
    let v = joined("a1b2", "c3");
    add("token-key-short", format!("{{\"api_token\":\"{v}\"}}"), v);
    // One for each of the kit's own rules no sample above shows, so the collector's check sees
    // every rule.
    let v = random_value(&mut rng, 64);
    add(
        "private-key",
        format!("key file:\n-----BEGIN PRIVATE KEY-----\n{v}\n-----END PRIVATE KEY-----\n"),
        v,
    );
    let v = format!(
        "eyJ{}.eyJ{}.{}",
        random_value(&mut rng, 20),
        random_value(&mut rng, 30),
        random_value(&mut rng, 43)
    );
    add("jwt", format!("it sent {v} back"), v);
    let v = random_value(&mut rng, 32);
    add("bearer", format!("send it with bearer {v} please"), v);
    let v = base64(&format!("svc-reader:{}", random_value(&mut rng, 12)));
    add("basic", format!("send it with basic {v} please"), v);
    let v = random_value(&mut rng, 40);
    add(
        "aws-secret-key",
        format!("aws_secret_access_key = \"{v}\""),
        v,
    );
    let v = format!("ya29.{}", random_value(&mut rng, 40));
    add(
        "google-oauth-token",
        format!("the header carried {v} today"),
        v,
    );
    let v = format!(
        "T{}/B{}/{}",
        random_value(&mut rng, 8),
        random_value(&mut rng, 8),
        random_value(&mut rng, 24)
    );
    add(
        "slack-webhook",
        format!("post to https://hooks.slack.com/services/{v} now"),
        v,
    );
    let v = iban_de(&mut rng);
    add("iban", format!("Pay to {v} today"), v);
    let v = format!("Pq{}", random_value(&mut rng, 12));
    add("pass-colon", format!("pass: {v}"), v);
    let v = format!("Pk{}", random_value(&mut rng, 12));
    add("pass-key", format!("{{\"pass\": \"{v}\"}}"), v);
    let v = random_value(&mut rng, 32);
    add("api-key-assignment", format!("api_key = \"{v}\""), v);
    let v = format!("Cu{}", random_value(&mut rng, 12));
    add(
        "command-line-password",
        format!("curl -u svc:{v} https://api.example.com/v1/items"),
        v,
    );
    let v = format!("Ev{}", random_value(&mut rng, 20));
    add(
        "environment-default",
        format!("key = os.getenv(\"PAYMENTS_API_KEY\", \"{v}\")"),
        v,
    );
    out.extend(provider_keys());
    out
}

/// `text` in base64, with padding.
fn base64(text: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in text.as_bytes().chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A German IBAN made up here, its check digits right, so the kit's check takes it.
fn iban_de(rng: &mut Seeded) -> String {
    let account: String = (0..18)
        .map(|_| char::from(b'0' + rng.below(10) as u8))
        .collect();
    // the account, then "DE" as 13 14 and "00", read as one number modulo 97
    let rest = format!("{account}131400")
        .bytes()
        .fold(0u32, |r, d| (r * 10 + u32::from(d - b'0')) % 97);
    format!("DE{:02}{account}", 98 - rest)
}

/// Made-up keys in the shapes of the AI and developer services an audit of AI traces meets,
/// each in a sentence with no label before it, as a user pastes one into a chat.
pub fn provider_keys() -> Vec<Sample> {
    let mut rng = Seeded(0x0a11_0de7_c0de_0013);
    let mut out = Vec::new();
    let mut key = |rule: &str, value: String| {
        out.push(Sample {
            rule: format!("kit:key-{rule}"),
            text: format!("the value is {value} thanks"),
            secret: value,
        });
    };
    let hex = |rng: &mut Seeded, n: usize| random_hex(rng, n);
    let v = format!("lsv2_pt_{}_{}", hex(&mut rng, 32), hex(&mut rng, 10));
    key("langsmith-personal", v);
    let v = format!("lsv2_sk_{}_{}", hex(&mut rng, 32), hex(&mut rng, 10));
    key("langsmith-service", v);
    let v = format!("hf_{}", random_value(&mut rng, 34));
    key("huggingface", v);
    let v = format!("sk_live_{}", random_value(&mut rng, 48));
    key("stripe-live", v);
    let v = format!("rk_live_{}", random_value(&mut rng, 48));
    key("stripe-restricted", v);
    let v = format!("sk_test_{}", random_value(&mut rng, 48));
    key("stripe-test", v);
    let v = format!("gsk_{}", random_value(&mut rng, 52));
    key("groq", v);
    let v = format!("xai-{}", random_value(&mut rng, 80));
    key("xai", v);
    let v = format!("r8_{}", random_value(&mut rng, 37));
    key("replicate", v);
    let v = format!("glpat-{}", random_value(&mut rng, 20));
    key("gitlab", v);
    let v = format!("npm_{}", random_value(&mut rng, 36));
    key("npm", v);
    let v = format!(
        "SG.{}.{}",
        random_value(&mut rng, 22),
        random_value(&mut rng, 43)
    );
    key("sendgrid", v);
    let v = format!(
        "pk-lf-{}-{}-{}-{}-{}",
        hex(&mut rng, 8),
        hex(&mut rng, 4),
        hex(&mut rng, 4),
        hex(&mut rng, 4),
        hex(&mut rng, 12)
    );
    key("langfuse-public", v);
    let v = format!(
        "sk-lf-{}-{}-{}-{}-{}",
        hex(&mut rng, 8),
        hex(&mut rng, 4),
        hex(&mut rng, 4),
        hex(&mut rng, 4),
        hex(&mut rng, 12)
    );
    key("langfuse-secret", v);
    let account = format!("{}==", random_value(&mut rng, 86));
    out.push(Sample {
        rule: "kit:key-azure-storage".into(),
        text: format!(
            "the value is DefaultEndpointsProtocol=https;AccountName=demoacct;AccountKey={account};EndpointSuffix=core.windows.net thanks"
        ),
        secret: account,
    });
    let shared = format!("{}=", random_value(&mut rng, 43));
    out.push(Sample {
        rule: "kit:key-azure-service-bus".into(),
        text: format!(
            "the value is Endpoint=sb://demo.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey={shared} thanks"
        ),
        secret: shared,
    });
    out
}

/// Every rule's sample: gitleaks' rules, then the kit's own.
pub fn all_samples() -> Vec<Sample> {
    let mut out: Vec<Sample> = gitleaks_rules()
        .iter()
        .map(|r| gitleaks_sample(r).unwrap_or_else(|| panic!("no sample for {}", r.id)))
        .collect();
    out.extend(kit_samples());
    out
}

/// Every rule's sample at its longest: gitleaks' rules with their secret at its longest (or as
/// [`gitleaks_sample`] makes it, when no longer one is taken), the kit's own samples, and a key of
/// each prefix of the kit's service keys 120 characters past its least.
pub fn longest_samples() -> Vec<Sample> {
    let mut out: Vec<Sample> = gitleaks_rules()
        .iter()
        .map(|r| {
            gitleaks_sample_longest(r)
                .or_else(|| gitleaks_sample(r))
                .unwrap_or_else(|| panic!("no sample for {}", r.id))
        })
        .collect();
    out.extend(kit_samples());
    let mut rng = Seeded(0x10e9_4e57_0017);
    let hex = |rng: &mut Seeded, n: usize| random_hex(rng, n);
    let mut key = |rule: &str, value: String| {
        out.push(Sample {
            rule: format!("kit:longest-{rule}"),
            text: format!("the value is {value} thanks"),
            secret: value,
        });
    };
    let mut v = |n: usize| random_value(&mut rng, n);
    let keys = [
        ("huggingface", format!("hf_{}", v(150))),
        ("huggingface-org", format!("api_org_{}", v(150))),
        ("stripe-live", format!("sk_live_{}", v(130))),
        ("stripe-test", format!("sk_test_{}", v(130))),
        ("stripe-prod", format!("sk_prod_{}", v(130))),
        ("stripe-restricted", format!("rk_live_{}", v(130))),
        ("stripe-webhook", format!("whsec_{}", v(140))),
        ("langsmith", format!("lsv2_pt_{}", v(140))),
        ("groq", format!("gsk_{}", v(160))),
        ("xai", format!("xai-{}", v(160))),
        ("replicate", format!("r8_{}", v(150))),
        ("perplexity", format!("pplx-{}", v(160))),
        ("pinecone", format!("pcsk_{}", v(160))),
        ("tavily", format!("tvly-{}", v(140))),
        ("gitlab", format!("glpat-{}", v(140))),
        ("npm", format!("npm_{}", v(36))),
        ("sendgrid", format!("SG.{}.{}", v(32), v(64))),
        ("google-oauth-client", format!("GOCSPX-{}", v(140))),
    ];
    for (rule, value) in keys {
        key(rule, value);
    }
    let langfuse = |rng: &mut Seeded, prefix: &str| {
        let parts: Vec<String> = (0..12).map(|_| hex(rng, 10)).collect();
        format!("{prefix}{}", parts.join("-"))
    };
    let public = langfuse(&mut rng, "pk-lf-");
    let secret = langfuse(&mut rng, "sk-lf-");
    out.push(Sample {
        rule: "kit:longest-langfuse-public".into(),
        text: format!("the value is {public} thanks"),
        secret: public,
    });
    out.push(Sample {
        rule: "kit:longest-langfuse-secret".into(),
        text: format!("the value is {secret} thanks"),
        secret,
    });
    out
}

/// Made-up keys in the shapes a test campaign found the capture collector cutting in two, at the
/// lengths it found: a shorter rule took their start and the rest was written in clear. Each is
/// written three ways: under a name, assigned to an environment variable, and bare in a sentence.
pub fn long_keys() -> Vec<Sample> {
    let mut rng = Seeded(0x0c07_1a11_0017);
    let mut v = |n: usize| random_value(&mut rng, n);
    let mut keys: Vec<(&str, String)> = Vec::new();
    for n in [40, 52, 60] {
        keys.push(("groq_key", format!("gsk_{}", v(n))));
    }
    keys.push(("langsmith_key", format!("lsv2_sk_{}", v(40))));
    keys.push(("pinecone_key", format!("pcsk_{}_{}", v(30), v(39))));
    keys.push(("pinecone_key", format!("pcsk_{}_{}", v(5), v(64))));
    keys.push(("gitlab_token", format!("glpat-{}", v(40))));
    keys.push(("stripe_key", format!("sk_live_{}", v(120))));
    keys.push(("stripe_key", format!("rk_live_{}", v(120))));
    let mut rng = Seeded(0x0c07_1a11_0018);
    let langsmith = format!(
        "lsv2_sk_{}_{}",
        random_hex(&mut rng, 32),
        random_hex(&mut rng, 10)
    );
    keys.push(("langsmith_key", langsmith));
    let routable = format!(
        "glpat-{}-{}.01{}",
        random_value(&mut rng, 13),
        random_value(&mut rng, 13),
        random_hex(&mut rng, 7)
    );
    keys.push(("gitlab_token", routable));
    let mut out = Vec::new();
    for (name, key) in keys {
        for text in [
            format!("{name}: {key}"),
            format!("{}={key}", name.to_uppercase()),
            format!("Please check item 3: {key} and tell me if it looks right."),
        ] {
            out.push(Sample {
                rule: format!("long:{name}"),
                text,
                secret: key.clone(),
            });
        }
    }
    out
}

/// Ordinary text that holds a key's prefix inside a word (`ask_`, `TASK_`, `disk_`, `risk_`) or
/// a word the rules key on near a number or another word: a test campaign found the capture
/// collector cutting the first four. Each must stay as it is.
pub const ORDINARY_WORDS: [&str; 6] = [
    "Call ask_the_customer_for_the_invoice_number(order_id) first.",
    "TASK_SCHEDULER_ENDPOINT=https://scheduler.internal/api/v2/jobs",
    "Read /mnt/disk_usage_reports/2026/november/summary.csv please.",
    "The field risk_assessment_score_for_the_supplier is empty.",
    "max_tokens: 1024",
    "List the key points of the contract in 5 bullets.",
];

/// A run of eight characters of `secret` that `out` still holds, if any: what is left of a key a
/// shorter rule cut in two.
pub fn piece_left(secret: &str, out: &str) -> Option<String> {
    let chars: Vec<char> = secret.chars().collect();
    chars
        .windows(8)
        .map(|w| w.iter().collect::<String>())
        .find(|w| out.contains(w.as_str()))
}
