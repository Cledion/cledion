//! The capture collector's redaction against the kit's one set of rules: every rule's synthetic
//! secret, sent through the collector's redaction processors as the collector runs them, comes out
//! masked, and a JSON value stays JSON. No Docker: the processors are read from
//! `capture/collector/config.yaml` in their pipeline's order, and their RE2 patterns run with the
//! `regex` crate, Go's ASCII `\b`, `\w`, `\s` and `\d` read as Go reads them.
//!
//! Most of the collector's patterns are made here, from the kit's rules: gitleaks' default rules
//! (`rules/gitleaks.toml`), each read for what the collector can mask without gitleaks' keyword,
//! entropy and allow-list checks, and the kit's own rules, written for RE2 from the words they key
//! on (`cledion_redact::vocabulary`). `the_patterns_made_from_the_kits_rules_are_current` fails
//! when the configuration holds others; `CLEDION_WRITE_COLLECTOR_RULES=1` writes them.
//!
//! Every secret is built at run time (`support/samples.rs`).

#[path = "support/samples.rs"]
mod samples;

use regex::{NoExpand, Regex, RegexBuilder};
use serde_json::{json, Value};

/// The collector's configuration, as the capture recipe runs it.
const CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../capture/collector/config.yaml"
);

/// One processor of the pipeline, as it changes a value: a redaction processor's patterns, the
/// text a match becomes, and the patterns of values it leaves alone; or a transform's
/// replacements of every match of a pattern in an attribute's value (`replace_all_patterns`).
struct Processor {
    name: String,
    masking: String,
    blocked: Vec<Regex>,
    allowed: Vec<Regex>,
    replaces: Vec<(Regex, String)>,
}

/// The string literals of an OTTL statement, read as OTTL reads them: `\\`, `\"`, `\n`, `\t`
/// and `\uXXXX` stand for one character.
fn ottl_strings(statement: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = statement.chars();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut s = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).collect();
                        let code = u32::from_str_radix(&hex, 16).expect("four hex digits");
                        s.push(char::from_u32(code).expect("a character"));
                    }
                    Some('n') => s.push('\n'),
                    Some('t') => s.push('\t'),
                    Some(other) => s.push(other),
                    None => break,
                },
                c => s.push(c),
            }
        }
        out.push(s);
    }
    out
}

/// A YAML scalar as the configuration writes one: single-quoted (`''` is a quote), double-quoted
/// (with `\\` and `\"`), or plain.
fn scalar(raw: &str) -> String {
    let raw = raw.trim();
    if let Some(inner) = raw.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        return inner.replace("''", "'");
    }
    if let Some(inner) = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                other => panic!("an escape this check does not read: \\{other:?} in {raw}"),
            }
        }
        return out;
    }
    raw.to_string()
}

/// A value as the collector reads it once it has parsed the YAML: it reads `${…}` as a variable
/// and `$$` as one `$` before any pattern reaches Go
/// ([`every_dollar_of_the_configuration_is_written_as_the_collector_reads_one`]).
fn expanded(value: &str) -> String {
    value.replace("$$", "$")
}

/// Whether `line` holds a `$` that is not one of a pair (`$$`).
fn has_lone_dollar(line: &str) -> bool {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            if b.get(i + 1) != Some(&b'$') {
                return true;
            }
            i += 1;
        }
        i += 1;
    }
    false
}

/// An RE2 pattern, compiled as [`rust_syntax`] writes it.
fn re2(pattern: &str) -> Regex {
    RegexBuilder::new(&rust_syntax(pattern))
        .size_limit(256 << 20)
        .build()
        .unwrap_or_else(|e| panic!("{pattern}: {e}"))
}

/// An RE2 pattern as the `regex` crate reads it the way Go does: Go's `\b`, `\w`, `\d` and `\s`
/// are ASCII; a brace that starts no repetition, and a bracket or a doubled `&`, `~` or `-` inside
/// a class, are themselves; `\x{…}` is one character.
fn rust_syntax(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut in_class = false;
    let mut in_repetition = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            let next = chars.get(i + 1).copied().unwrap_or('\\');
            if matches!(next, 'x' | 'p' | 'P') && chars.get(i + 2) == Some(&'{') {
                let end = (i..chars.len())
                    .find(|&j| chars[j] == '}')
                    .expect("a closed \\x{…} or \\p{…}");
                out.extend(&chars[i..=end]);
                i = end + 1;
                continue;
            }
            let ascii = match (in_class, next) {
                (false, 'w') => Some("[0-9A-Za-z_]"),
                (false, 'W') => Some("[^0-9A-Za-z_]"),
                (false, 'd') => Some("[0-9]"),
                (false, 'D') => Some("[^0-9]"),
                (false, 's') => Some(r"[\t\n\x0C\r ]"),
                (false, 'S') => Some(r"[^\t\n\x0C\r ]"),
                (false, 'b') => Some(r"(?-u:\b)"),
                (false, 'B') => Some(r"(?-u:\B)"),
                (true, 'w') => Some("0-9A-Za-z_"),
                (true, 'd') => Some("0-9"),
                (true, 's') => Some(r"\t\n\x0C\r "),
                // a negated class inside a class (`[\S]`) stays as it is: it differs from Go's
                // only on spaces and digits outside ASCII
                _ => None,
            };
            match ascii {
                Some(a) => out.push_str(a),
                None => {
                    out.push(c);
                    out.push(next);
                }
            }
            i += 2;
            continue;
        }
        let next = chars.get(i + 1).copied();
        if in_class {
            if c == '[' && next == Some(':') {
                // a POSIX class, `[:alnum:]`, is ASCII in both
                let rest: String = chars[i..].iter().collect();
                let end = rest.find(":]").expect("a closed POSIX class") + 2;
                out.push_str(&rest[..end]);
                i += rest[..end].chars().count();
                continue;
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
                let repetition = digits(&mut j);
                if repetition && chars.get(j) == Some(&',') {
                    j += 1;
                    digits(&mut j);
                }
                if repetition && chars.get(j) == Some(&'}') {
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

/// The processors of the traces pipeline that change a value, in its order: the redaction
/// processors with their value patterns (a list anchored with `&name` and reused with `*name` is
/// read once), and the transforms that replace a pattern in a span attribute's value (their
/// other contexts hold the same statement).
fn processors() -> Vec<Processor> {
    let text = std::fs::read_to_string(CONFIG).expect("the collector's configuration");
    let mut section = "";
    let mut found: Vec<(String, String, Vec<String>, Vec<String>)> = Vec::new();
    let mut replaces: std::collections::HashMap<String, Vec<(String, String)>> = Default::default();
    let mut anchors: std::collections::HashMap<String, Vec<String>> = Default::default();
    // the list being read: blocked (true) or allowed (false), and its anchor
    let mut list: Option<(bool, Option<String>)> = None;
    let mut pipeline: Vec<String> = Vec::new();
    let mut in_traces = false;
    let mut in_pipeline_list = false;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - trimmed.len();
        if indent == 0 {
            section = match trimmed.trim_end_matches(':') {
                "processors" => "processors",
                "service" => "service",
                _ => "",
            };
            continue;
        }
        if section == "service" {
            if indent == 4 {
                in_traces = trimmed == "traces:";
                in_pipeline_list = false;
            } else if in_traces && indent == 6 {
                in_pipeline_list = trimmed.starts_with("processors:");
            } else if in_traces && in_pipeline_list && indent == 8 {
                if let Some(name) = trimmed.strip_prefix("- ") {
                    pipeline.push(name.trim().to_string());
                }
            }
            continue;
        }
        if section != "processors" {
            continue;
        }
        if indent == 2 {
            list = None;
            let name = trimmed.trim_end_matches(':').to_string();
            found.push((name, String::new(), Vec::new(), Vec::new()));
            continue;
        }
        let Some(current) = found.last_mut() else {
            continue;
        };
        if current.0.starts_with("transform/") {
            const SPAN_VALUES: &str = r#"replace_all_patterns(span.attributes, "value", "#;
            if let Some(item) = trimmed.strip_prefix("- ") {
                let statement = expanded(&scalar(item));
                if statement.starts_with(SPAN_VALUES) {
                    let args = ottl_strings(&statement);
                    assert_eq!(args.len(), 3, "{statement}");
                    replaces
                        .entry(current.0.clone())
                        .or_default()
                        .push((args[1].clone(), args[2].clone()));
                }
            }
            continue;
        }
        if indent == 4 {
            list = None;
            let (key, value) = trimmed.split_once(':').unwrap_or((trimmed, ""));
            let value = value.trim();
            match key {
                "masking_string" => current.1 = scalar(value),
                "blocked_values" | "allowed_values" => {
                    let blocked = key == "blocked_values";
                    if let Some(alias) = value.strip_prefix('*') {
                        let items = anchors.get(alias).cloned().expect("an anchored list");
                        if blocked {
                            current.2.extend(items);
                        } else {
                            current.3.extend(items);
                        }
                    } else {
                        let anchor = value.strip_prefix('&').map(str::to_string);
                        list = Some((blocked, anchor));
                    }
                }
                _ => {}
            }
            continue;
        }
        if let (Some((blocked, anchor)), Some(item)) = (&list, trimmed.strip_prefix("- ")) {
            let item = expanded(&scalar(item));
            if let Some(name) = anchor {
                anchors.entry(name.clone()).or_default().push(item.clone());
            }
            if *blocked {
                current.2.push(item);
            } else {
                current.3.push(item);
            }
        }
    }
    assert!(
        !pipeline.is_empty(),
        "the traces pipeline lists its processors"
    );
    pipeline
        .iter()
        .filter(|name| name.starts_with("redaction/") || replaces.contains_key(*name))
        .map(|name| {
            let (_, masking, blocked, allowed) = found
                .iter()
                .find(|(n, ..)| n == name)
                .unwrap_or_else(|| panic!("the pipeline names {name}, which is not defined"));
            Processor {
                name: name.clone(),
                masking: masking.clone(),
                blocked: blocked.iter().map(|p| re2(p)).collect(),
                allowed: allowed.iter().map(|p| re2(p)).collect(),
                replaces: replaces
                    .get(name)
                    .into_iter()
                    .flatten()
                    .map(|(p, with)| (re2(p), with.clone()))
                    .collect(),
            }
        })
        .collect()
}

/// `value` as the collector writes it: each transform in turn replaces what it replaces, and each
/// redaction processor masks every match of its patterns, unless one of its allowed patterns
/// matches the value.
fn redacted(value: &str, processors: &[Processor]) -> String {
    let mut out = value.to_string();
    for p in processors {
        if !p.replaces.is_empty() {
            for (re, with) in &p.replaces {
                out = re.replace_all(&out, with.as_str()).into_owned();
            }
            continue;
        }
        if p.allowed.iter().any(|a| a.is_match(&out)) {
            continue;
        }
        for re in &p.blocked {
            out = re.replace_all(&out, NoExpand(&p.masking)).into_owned();
        }
    }
    out
}

/// What the collector leaves of `secret` in `text`, each with where: alone, as an attribute holds
/// it, and inside a message, as `gen_ai.input.messages` holds it (which must stay JSON).
fn kept(rule: &str, text: &str, secret: &str, processors: &[Processor]) -> Vec<String> {
    let mut out = Vec::new();
    let alone = redacted(text, processors);
    if alone.contains(secret) {
        out.push(format!("{rule} (alone): {alone}"));
    }
    // inside a message, and inside one where the text ends at the string's closing quote
    for (place, content) in [
        ("in a message", text),
        ("at a message's end", text.trim_end()),
    ] {
        let messages =
            json!([{"role": "user", "parts": [{"type": "text", "content": content}]}]).to_string();
        let masked = redacted(&messages, processors);
        match serde_json::from_str::<Value>(&masked) {
            Err(e) => out.push(format!("{rule} ({place}): no longer JSON ({e}): {masked}")),
            Ok(v) => {
                let content = v[0]["parts"][0]["content"].as_str().unwrap_or_default();
                if content.contains(secret) || masked.contains(secret) {
                    out.push(format!("{rule} ({place}): {content}"));
                }
            }
        }
    }
    out
}

/// What the collector leaves of a key in `text`, each with where: any run of eight characters of
/// it, alone, inside a message, and inside one where the text ends at the string's closing quote.
fn pieces_left(rule: &str, text: &str, secret: &str, processors: &[Processor]) -> Vec<String> {
    let mut out = Vec::new();
    let alone = redacted(text, processors);
    if let Some(piece) = samples::piece_left(secret, &alone) {
        out.push(format!("{rule} (alone) leaves {piece}: {alone}"));
    }
    for (place, content) in [
        ("in a message", text),
        ("at a message's end", text.trim_end()),
    ] {
        let messages =
            json!([{"role": "user", "parts": [{"type": "text", "content": content}]}]).to_string();
        let masked = redacted(&messages, processors);
        match serde_json::from_str::<Value>(&masked) {
            Err(e) => out.push(format!("{rule} ({place}): no longer JSON ({e}): {masked}")),
            Ok(v) => {
                let content = v[0]["parts"][0]["content"].as_str().unwrap_or_default();
                if let Some(piece) = samples::piece_left(secret, content)
                    .or_else(|| samples::piece_left(secret, &masked))
                {
                    out.push(format!("{rule} ({place}) leaves {piece}: {content}"));
                }
            }
        }
    }
    out
}

/// A shorter or earlier rule that takes the start of a longer key leaves none of its end: no run
/// of eight characters of a key is left, for the shapes a test campaign found cut in two and for
/// every rule's sample at its longest.
#[test]
fn no_part_of_a_key_is_left_by_the_collector() {
    let processors = processors();
    let mut left = Vec::new();
    for s in samples::long_keys()
        .iter()
        .chain(samples::longest_samples().iter())
    {
        left.extend(pieces_left(&s.rule, &s.text, &s.secret, &processors));
    }
    assert!(
        left.is_empty(),
        "{} cut by the collector, a part of the key left:\n{}",
        left.len(),
        left.join("\n")
    );
}

#[test]
fn the_check_reads_every_redaction_processor_of_the_pipeline() {
    let processors = processors();
    assert!(processors.len() >= 15, "{}", processors.len());
    for p in processors.iter().filter(|p| p.replaces.is_empty()) {
        assert!(!p.masking.is_empty(), "{} has no masking string", p.name);
    }
    // the check runs the patterns as the collector does
    let masked = redacted("card 4111 1111 1111 1111 ok", &processors);
    assert_eq!(masked, "card [CARD] ok");
}

/// The rules of the kit's own that no sample shows: none takes a sample's secret where it stands.
fn rules_without_a_sample(samples: &[samples::Sample]) -> Vec<&'static str> {
    let shown: std::collections::BTreeSet<&'static str> = samples
        .iter()
        .flat_map(|s| {
            let at = s.text.find(&s.secret).expect("a sample holds its secret");
            let end = at + s.secret.len();
            cledion_redact::vocabulary::rule_spans(&s.text)
                .into_iter()
                .filter(move |&(start, stop, _)| start < end && at < stop)
                .map(|(_, _, rule)| rule)
        })
        .collect();
    cledion_redact::vocabulary::rule_names()
        .into_iter()
        .filter(|rule| !shown.contains(rule))
        .collect()
}

/// Every rule of the kit's own has a sample, and the collector masks every rule's sample: a rule
/// added with no sample fails here, as one the collector has no counterpart for does.
#[test]
fn every_rule_of_the_kit_has_a_counterpart_in_the_collector() {
    let processors = processors();
    let all = samples::all_samples();
    let unshown = rules_without_a_sample(&all);
    assert!(
        unshown.is_empty(),
        "{} of the kit's rules have no sample (tests/support/samples.rs), so nothing checks that \
         the collector masks what they find: {}",
        unshown.len(),
        unshown.join(", ")
    );
    let mut left = Vec::new();
    for sample in all {
        left.extend(kept(
            &sample.rule,
            &sample.text,
            &sample.secret,
            &processors,
        ));
    }
    assert!(
        left.is_empty(),
        "{} of the kit's rules have no counterpart in the collector:\n{}",
        left.len(),
        left.join("\n")
    );
}

/// What the kit keeps, and the look-alikes the collector's Docker tests expect it to keep, come
/// out of the collector as they went in.
#[test]
fn ordinary_text_and_look_alikes_pass_the_collector_unchanged() {
    let processors = processors();
    let texts = [
        "The bearer instrument is payable to whoever holds it.",
        "It needs a basic understanding of the ledger.",
        "Sent at 1764500000123 ms.",
        "at least twelve characters",
        "The second passage.",
        "The model gpt-4o-mini-2024-07-18 answered in 1,240 ms on 2026-11-30T10:15:30Z.",
        "model = \"claude-3-5-sonnet-20241022\"  # the key point: keep it short",
        "token_count = 4096; max_tokens = 1200; secret_name = \"prod/db\"",
        "See https://docs.example.com/v1/guides/keys?lang=en&page=2#section-3 for more.",
        "def get_user_by_id_v2_handler(session_store, key_name): return None",
        "trace 4bf92f3577b34da6a3ce929d0e0e4736 span 00f067aa0ba902b7",
        // a value after a password or token word and a joining word is masked, a state word
        // the kit keeps ("the password is incorrect") among them: RE2 cannot leave one out
        "Passwort vergessen? Dann hier klicken.",
        "password_min_length = 8",
        "token_type = \"bearer\"",
        "Passport: on file",
        "{\"pass\": true, \"score\": 0.83}",
        "{\"max_tokens\": 64, \"tokens\": \"812\", \"api_keys\": 3}",
        // a map whose values the keys' rules masked already, as its JSON form is matched
        "{\"db.passwd\":\"[PASSWORD]\",\"user_passphrase\":\"[PASSWORD]\",\"pages\":2}",
        "{\\\"db_pass\\\":\\\"[PASSWORD]\\\"}",
        "the API returned request id req_011CUgxyz123ABCdef456GHI",
        "region = os.getenv(\"AWS_REGION\", \"eu-central-1\")",
    ];
    let changed: Vec<String> = texts
        .iter()
        .map(|t| (t, redacted(t, &processors)))
        .filter(|(t, out)| *t != out)
        .map(|(t, out)| format!("{t}\n  -> {out}"))
        .collect();
    assert!(
        changed.is_empty(),
        "the collector changed:\n{}",
        changed.join("\n")
    );
}

/// Names, paths and calls that hold a key's prefix inside a word, and prompt phrases near the
/// words the rules key on, come out of the collector as they went in: alone, inside a message,
/// and at a message's closing quote.
#[test]
fn ordinary_words_holding_a_key_prefix_pass_the_collector_unchanged() {
    let processors = processors();
    let mut changed = Vec::new();
    for text in samples::ORDINARY_WORDS {
        let alone = redacted(text, &processors);
        if alone != text {
            changed.push(format!("{text}\n  (alone) -> {alone}"));
        }
        for (place, content) in [
            ("in a message", text),
            ("at a message's end", text.trim_end()),
        ] {
            let messages =
                json!([{"role": "user", "parts": [{"type": "text", "content": content}]}])
                    .to_string();
            let masked = redacted(&messages, &processors);
            if masked != messages {
                changed.push(format!("{text}\n  ({place}) -> {masked}"));
            }
        }
    }
    assert!(
        changed.is_empty(),
        "the collector changed:\n{}",
        changed.join("\n")
    );
}

/// Text that looks like a key whose prefix its rule reads in lower case only, written in upper
/// case or capitalised, and a password word before a value with no capital: the collector keeps
/// it, as the kit does, alone and inside a message. A flag one joined pattern sets for itself
/// would read the patterns after it in either case.
#[test]
fn look_alikes_of_a_lower_case_prefix_pass_the_collector_unchanged() {
    let processors = processors();
    let texts = [
        "le mot de passe a3 lettres",
        "mot de passe abc1def",
        "SK_PROD_DEPLOYMENTWINDOW2026",
        "RK_LIVE_ENDPOINTCONFIG01",
        "HF_HUBCACHEDIRECTORYFORMODELS2026",
        "<S.DashboardHeaderContainerWrapper>",
        "U.S.DepartmentOfLaborStatistics2026",
        "Eyewitness2026ReportForTheBoard.eyeTrackingStudyResults2026.v2",
    ];
    let mut changed = Vec::new();
    for text in texts {
        let alone = redacted(text, &processors);
        if alone != text {
            changed.push(format!("{text}\n  (alone) -> {alone}"));
        }
        let messages =
            json!([{"role": "user", "parts": [{"type": "text", "content": text}]}]).to_string();
        let masked = redacted(&messages, &processors);
        if masked != messages {
            changed.push(format!("{text}\n  (in a message) -> {masked}"));
        }
    }
    assert!(
        changed.is_empty(),
        "the collector changed:\n{}",
        changed.join("\n")
    );
}

/// The offsets of `text`'s bare flags (`(?i)`, `(?-i)`) outside its groups and classes.
fn bare_flags(text: &str) -> Vec<usize> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let (mut depth, mut in_class, mut i) = (0i32, false, 0);
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class => {
                let flags = match b.get(i + 1) {
                    Some(b'?') => b[i + 2..]
                        .iter()
                        .take_while(|c| c.is_ascii_alphabetic() || **c == b'-')
                        .count(),
                    _ => 0,
                };
                if flags > 0 && b.get(i + 2 + flags) == Some(&b')') {
                    if depth == 0 {
                        out.push(i);
                    }
                    i += 2 + flags;
                } else {
                    depth += 1;
                }
            }
            b')' if !in_class => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    out
}

/// Every bare flag of `pattern` that one branch of an alternation sets and the branches after it
/// in the same group then read too: RE2 keeps a flag on to the end of its group, past a `|`. A
/// flag that starts the whole pattern is the pattern's own.
fn leaking_flags(pattern: &str) -> Vec<String> {
    fn walk(text: &str, whole: bool, out: &mut Vec<String>) {
        let parts = branches(text);
        let last = parts.len() - 1;
        for (n, branch) in parts.iter().enumerate() {
            for at in bare_flags(branch) {
                if n < last && !(whole && n == 0 && at == 0) {
                    out.push(branch[at..].chars().take(60).collect());
                }
            }
            let b = branch.as_bytes();
            let (mut i, mut in_class) = (0, false);
            while i < b.len() {
                match b[i] {
                    b'\\' => i += 1,
                    b'[' if !in_class => in_class = true,
                    b']' if in_class => in_class = false,
                    b'(' if !in_class => {
                        if let Some((_, close)) = top_group(&branch[i..]) {
                            let inner = &branch[i + 1..i + close];
                            // the group's body, past `?:`, `?i:` or `?P<name>`
                            let body = match inner.strip_prefix('?') {
                                None => inner,
                                Some(rest) if rest.starts_with("P<") || rest.starts_with('<') => {
                                    rest.find('>').map_or(rest, |at| &rest[at + 1..])
                                }
                                Some(rest) => rest.find(':').map_or("", |at| &rest[at + 1..]),
                            };
                            walk(body, false, out);
                            i += close;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
        }
    }
    let mut out = Vec::new();
    walk(pattern, true, &mut out);
    out
}

/// No pattern of the collector holds a flag that one alternative sets and a later one then
/// reads: the generator joins several rules' patterns into one alternation, and each keeps the
/// flags its rule gave it.
#[test]
fn no_alternative_of_a_joined_pattern_sets_a_flag_for_the_ones_after_it() {
    assert_eq!(leaking_flags(r"\b(?:(?i)ab|cd)"), vec!["(?i)ab"]);
    assert_eq!(leaking_flags(r"\b(?:x(?i)ab|cd)"), vec!["(?i)ab"]);
    assert!(leaking_flags(r"(?i)ab|cd").is_empty());
    assert!(leaking_flags(r"\b(?:(?:(?i)ab)|cd|e(?i)f)").is_empty());
    assert!(leaking_flags(r"\b(?:(?i:ab)|[(?i)]|\(?i\)|cd)").is_empty());
    let mut leaks = Vec::new();
    for p in processors() {
        for re in p.blocked.iter().chain(&p.allowed) {
            for leak in leaking_flags(re.as_str()) {
                leaks.push(format!("{}: {leak}", p.name));
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "{} flags read by later alternatives:\n{}",
        leaks.len(),
        leaks.join("\n")
    );
}

/// `value` as JSON the way Python's `json.dumps` writes it by default: every character outside
/// ASCII as a `\uXXXX` escape (a pair of them past U+FFFF), as an app's messages attribute holds it.
fn ascii_json(value: &Value) -> String {
    let mut out = String::new();
    for c in value.to_string().chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// What a JSON writer puts right before a value it writes after a line break, a tab, a backspace,
/// a form feed, or a character outside ASCII (a line separator, a typographic quote, a no-break
/// space, a full-width colon): an escape that ends in a letter or a digit, so Go's `\b` sees no word's start there.
const ESCAPES: [&str; 9] = [
    "\n", "\r\n", "\t", "\u{8}", "\u{c}", "\u{2028}", "\u{201c}", "\u{a0}", "\u{ff1a}",
];

/// Made-up values of the kinds a test campaign found cut or kept after an escape, each named: a
/// Doppler token, a Stripe key at a short length and at the longest its rule takes, and a French
/// password name with a long quoted value.
fn named_kinds() -> Vec<samples::Sample> {
    let mut rng = samples::Seeded(0x0e5c_a9e0_0018);
    let mut v = |n: usize| samples::random_value(&mut rng, n);
    let doppler = format!("dp.pt.{}", v(43));
    let stripe = format!("sk_live_{}", v(24));
    let stripe_longest = format!("sk_live_{}", v(99));
    let password = v(60);
    vec![
        ("doppler", format!("{doppler} thanks"), doppler),
        ("stripe", format!("{stripe} thanks"), stripe),
        (
            "stripe-access-token-longest",
            format!("{stripe_longest} thanks"),
            stripe_longest,
        ),
        (
            "mot-de-passe",
            format!("mot_de_passe = '{password}'"),
            password,
        ),
    ]
    .into_iter()
    .map(|(rule, text, secret)| samples::Sample {
        rule: format!("named:{rule}"),
        text,
        secret,
    })
    .collect()
}

/// Made-up values of the recipe's own kinds that need a word's start: a card, an IBAN, a Bearer
/// credential, a connection string's password and a key's name with its value.
fn recipe_kinds() -> Vec<samples::Sample> {
    let mut rng = samples::Seeded(0x0e5c_a9e0_0017);
    let mut v = |n: usize| samples::random_value(&mut rng, n);
    let bearer = v(40);
    let pg = v(16);
    let named = v(32);
    vec![
        (
            "card",
            "4111 1111 1111 1111".to_string(),
            "4111 1111 1111 1111".to_string(),
        ),
        (
            "iban",
            "DE89 3704 0044 0532 0130 00".to_string(),
            "3704 0044 0532 0130".to_string(),
        ),
        ("bearer", format!("Bearer {bearer}"), bearer),
        (
            "connection",
            format!("postgres://app:{pg}@db.internal:5432/app"),
            pg,
        ),
        ("key-name", format!("api_key={named}"), named),
    ]
    .into_iter()
    .map(|(rule, text, secret)| samples::Sample {
        rule: format!("recipe:{rule}"),
        text,
        secret,
    })
    .collect()
}

/// A key at the start of a line in a message, or right after a character outside ASCII, is masked
/// as anywhere else, and the escape before it is written back as it was: inside a messages
/// attribute that a JSON writer wrote, Go's `\b` reads the letter or digit an escape ends with as
/// part of the key's word.
#[test]
fn a_key_after_a_json_escape_is_masked_and_the_escape_written_back() {
    let processors = processors();
    let mut left = Vec::new();
    let all: Vec<samples::Sample> = samples::long_keys()
        .into_iter()
        .chain(samples::longest_samples())
        .chain(recipe_kinds())
        .chain(named_kinds())
        .collect();
    for s in &all {
        for escape in ESCAPES {
            let before = format!("Here:{escape}");
            let content = format!("{before}{}", s.text);
            let messages =
                json!([{"role": "user", "parts": [{"type": "text", "content": content}]}]);
            let masked = redacted(&ascii_json(&messages), &processors);
            let place = format!("{} after {}", s.rule, escape.escape_unicode());
            if masked.contains('\u{fdd0}') {
                left.push(format!("{place}: a mark is left: {masked}"));
            }
            match serde_json::from_str::<Value>(&masked) {
                Err(e) => left.push(format!("{place}: no longer JSON ({e}): {masked}")),
                Ok(v) => {
                    let out = v[0]["parts"][0]["content"].as_str().unwrap_or_default();
                    if let Some(piece) = samples::piece_left(&s.secret, out) {
                        left.push(format!("{place} leaves {piece}: {}", out.escape_debug()));
                    } else if !out.starts_with(&before) {
                        left.push(format!(
                            "{place}: the escape is lost: {}",
                            out.escape_debug()
                        ));
                    }
                }
            }
        }
    }
    assert!(
        left.is_empty(),
        "{} kept or changed by the collector after an escape:\n{}",
        left.len(),
        left.join("\n")
    );
}

/// The character the collector marks escapes with, U+FDD0 (a noncharacter, which no text should
/// hold), is never in what it writes: a value that holds one loses it, and is otherwise unchanged.
#[test]
fn a_noncharacter_in_a_value_is_deleted_and_no_mark_is_left() {
    let processors = processors();
    let mut changed = Vec::new();
    let plain = "an ordinary line\u{fdd0} with the noncharacter in it";
    let messages = json!([{"role": "user", "parts": [{"type": "text",
        "content": "line one\nline\u{fdd0} two\tand a tab"}]}])
    .to_string();
    let escaped = ascii_json(&json!(["caf\u{e9} \u{201c}quoted\u{201d}\nnext line"]));
    for text in [plain.to_string(), messages, escaped] {
        let out = redacted(&text, &processors);
        if out != text.replace('\u{fdd0}', "") {
            changed.push(format!(
                "{}\n  -> {}",
                text.escape_debug(),
                out.escape_debug()
            ));
        }
    }
    assert!(changed.is_empty(), "{}", changed.join("\n"));
}

/// An escaped backslash (`\\` in JSON) followed by a letter is no escape of that letter: a value
/// holding a path or a literal `\n` comes out byte for byte, with no word's start made inside the
/// word after it.
#[test]
fn an_escaped_backslash_before_a_letter_comes_out_as_it_went_in() {
    let processors = processors();
    let mut rng = samples::Seeded(0x0bac_5a5e_0017);
    let key = samples::random_value(&mut rng, 48);
    let run = samples::random_value(&mut rng, 20);
    let contents = [
        r"Open C:\new\temp\report.txt".to_string(),
        format!(r"the text \nkey {run} is a sample"),
        format!(r"literal \tsk-proj-{key} in a string"),
        format!(r"literal \bsk_live_{run} in a string"),
    ];
    let mut changed = Vec::new();
    for content in contents {
        let messages =
            json!([{"role": "user", "parts": [{"type": "text", "content": content}]}]).to_string();
        let out = redacted(&messages, &processors);
        if out != messages {
            changed.push(format!("{messages}\n  -> {out}"));
        }
    }
    assert!(changed.is_empty(), "{}", changed.join("\n"));
}

/// The lines of one processor's block of the configuration.
fn processor_block(text: &str, name: &str) -> String {
    let header = format!("  {name}:");
    let Some(at) = text.lines().position(|l| l == header) else {
        return String::new();
    };
    text.lines()
        .skip(at + 1)
        .take_while(|l| {
            let t = l.trim_start();
            t.is_empty() || l.len() - t.len() > 2
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The escape mark is put first and taken out last, in the traces and the logs pipelines, in
/// every place a redaction processor reads a value; and every transform goes on past a statement
/// that fails (`error_mode: ignore`), so the unmark always runs and no batch is dropped.
#[test]
fn the_escape_mark_is_put_first_and_taken_out_last_wherever_a_value_is_read() {
    let text = std::fs::read_to_string(CONFIG).expect("the collector's configuration");
    let names: Vec<String> = processors().into_iter().map(|p| p.name).collect();
    let pipeline: Vec<&str> = text
        .lines()
        .skip_while(|l| !l.contains("processors: &redaction"))
        .skip(1)
        .take_while(|l| l.trim_start().starts_with("- ") || l.trim_start().starts_with('#'))
        .filter_map(|l| l.trim_start().strip_prefix("- "))
        .collect();
    assert_eq!(
        pipeline.get(..2),
        Some(&["memory_limiter", "transform/escape-mark"][..]),
        "{pipeline:?}"
    );
    assert_eq!(
        pipeline.last(),
        Some(&"transform/escape-unmark"),
        "{pipeline:?}"
    );
    assert!(
        text.contains("      processors: *redaction"),
        "the logs pipeline runs the same list"
    );
    assert_eq!(
        names.first().map(String::as_str),
        Some("transform/escape-mark")
    );
    assert_eq!(
        names.last().map(String::as_str),
        Some("transform/escape-unmark")
    );
    for name in ["transform/escape-mark", "transform/escape-unmark"] {
        let block = processor_block(&text, name);
        for (target, times) in [
            ("resource.attributes", 2),
            ("scope.attributes", 2),
            ("span.attributes", 1),
            ("spanevent.attributes", 1),
            ("log.attributes", 1),
            ("log.body", 1),
        ] {
            let call = format!(r#"replace_all_patterns({target}, "value", "#);
            assert_eq!(block.matches(&call).count(), times, "{name}: {call}");
        }
        assert!(
            block.contains("replace_pattern(log.body, ")
                && block.contains("where IsString(log.body)"),
            "{name}: a log body that is a string"
        );
        assert!(
            block.contains("where IsMap(log.body)"),
            "{name}: a log body that is a map"
        );
    }
    for line in text.lines().filter(|l| l.starts_with("  transform/")) {
        let name = line.trim().trim_end_matches(':');
        assert!(
            processor_block(&text, name).contains("    error_mode: ignore"),
            "{name} must go on past a failing statement"
        );
    }
}

/// Whether Go's regexp can search for `pattern`'s start as a literal: its first character is a
/// case-sensitive literal (not a letter read case-insensitively, a class, a boundary or an
/// optional part). Go skips to such a start with a fast string search; for any other it steps its
/// matcher at every byte of every value.
fn starts_with_literal(pattern: &str) -> bool {
    fn first(hir: &regex_syntax::hir::Hir) -> bool {
        use regex_syntax::hir::HirKind;
        match hir.kind() {
            HirKind::Literal(_) => true,
            HirKind::Capture(c) => first(&c.sub),
            HirKind::Concat(parts) => parts.first().is_some_and(first),
            HirKind::Alternation(branches) => {
                // Go's parser factors a common first character out of an alternation
                let firsts: Vec<Option<char>> = branches.iter().map(first_char).collect();
                firsts.iter().all(Option::is_some) && firsts.windows(2).all(|w| w[0] == w[1])
            }
            HirKind::Repetition(r) => r.min > 0 && first(&r.sub),
            _ => false,
        }
    }
    fn first_char(hir: &regex_syntax::hir::Hir) -> Option<char> {
        use regex_syntax::hir::HirKind;
        match hir.kind() {
            HirKind::Literal(l) => std::str::from_utf8(&l.0).ok()?.chars().next(),
            HirKind::Capture(c) => first_char(&c.sub),
            HirKind::Concat(parts) => parts.first().and_then(first_char),
            _ => None,
        }
    }
    let hir = regex_syntax::ParserBuilder::new()
        .build()
        .parse(&rust_syntax(pattern))
        .unwrap_or_else(|e| panic!("{pattern}: {e}"));
    first(&hir)
}

/// Each processor made from the kit's rules costs the collector little: a pattern Go cannot
/// search for by a literal start steps its matcher at every byte of every value, and a few hundred
/// of them cost ten times the CPU of the rest of the configuration. At most one pattern of each
/// processor starts with anything else: the one alternation of its rules that need a word's start.
#[test]
fn every_processor_made_from_the_kits_rules_has_at_most_one_pattern_without_a_literal_start() {
    let mut slow = Vec::new();
    for (name, _) in KIT_PROCESSORS {
        let text = std::fs::read_to_string(CONFIG).expect("the collector's configuration");
        let patterns = blocked_patterns_of(&text, &format!("redaction/kit-{name}"));
        let without: Vec<&String> = patterns
            .iter()
            .filter(|p| !starts_with_literal(p))
            .collect();
        if without.len() > 1 {
            slow.push(format!(
                "redaction/kit-{name}: {} of {} patterns start with no literal, among them:\n  {}",
                without.len(),
                patterns.len(),
                without
                    .iter()
                    .take(5)
                    .map(|p| p.chars().take(100).collect::<String>())
                    .collect::<Vec<_>>()
                    .join("\n  ")
            ));
        }
    }
    assert!(slow.is_empty(), "{}", slow.join("\n"));
}

/// The recipe's own processors (the hand-written ones before the patterns made from the kit's
/// rules) cost the collector little too: at most one pattern of each starts with no literal Go
/// can search for.
#[test]
fn the_recipes_own_processors_each_have_at_most_one_pattern_without_a_literal_start() {
    let text = std::fs::read_to_string(CONFIG).expect("the collector's configuration");
    let mut slow = Vec::new();
    for p in processors() {
        if p.name.starts_with("redaction/kit-") {
            continue;
        }
        let patterns = blocked_patterns_of(&text, &p.name);
        let without = patterns.iter().filter(|p| !starts_with_literal(p)).count();
        if without > 1 {
            slow.push(format!(
                "{}: {without} of {} patterns start with no literal",
                p.name,
                patterns.len()
            ));
        }
    }
    assert!(slow.is_empty(), "{}", slow.join("\n"));
}

/// The value patterns of one processor of the configuration, as Go reads them.
fn blocked_patterns_of(text: &str, processor: &str) -> Vec<String> {
    let header = format!("  {processor}:");
    let Some(at) = text.lines().position(|l| l == header) else {
        panic!("no processor {processor}")
    };
    let mut out = Vec::new();
    let mut blocked = false;
    for line in text.lines().skip(at + 1) {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if indent <= 2 && !trimmed.is_empty() {
            break;
        }
        if indent == 4 {
            blocked = trimmed.starts_with("blocked_values:");
        } else if let (true, Some(item)) = (blocked, trimmed.strip_prefix("- ")) {
            out.push(expanded(&scalar(item)));
        }
    }
    out
}

/// The collector reads `${…}` anywhere in its configuration as a variable before any pattern
/// reaches Go (`${}` stops it from starting), and `$$` as one `$`: every `$` is written `$$`, so a
/// pattern's end or a class's `$` is never read as one.
#[test]
fn every_dollar_of_the_configuration_is_written_as_the_collector_reads_one() {
    let text = std::fs::read_to_string(CONFIG).expect("the collector's configuration");
    let lone: Vec<String> = text
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim_start().starts_with('#') && has_lone_dollar(line))
        .map(|(n, line)| {
            let line: String = line.trim().chars().take(120).collect();
            format!("{}: {line}", n + 1)
        })
        .collect();
    assert!(
        lone.is_empty(),
        "{} lines hold a `$` not written `$$`, which the collector reads as a variable's start or \
         leaves as it is:\n{}",
        lone.len(),
        lone.join("\n")
    );
}

/// The repository's secret scan reads the configuration: no line of it may read as a secret to the
/// kit's rules, gitleaks' default rules among them.
#[test]
fn no_line_of_the_configuration_reads_as_a_secret() {
    let text = std::fs::read_to_string(CONFIG).expect("the collector's configuration");
    let flagged: Vec<String> = text
        .lines()
        .enumerate()
        .filter(|(_, line)| !cledion_redact::find_secrets(line).is_empty())
        .map(|(n, line)| format!("{}: {line}", n + 1))
        .collect();
    assert!(flagged.is_empty(), "{}", flagged.join("\n"));
}

/// The capture docs a person reads beside the configuration: the README and every guide.
fn capture_docs() -> Vec<std::path::PathBuf> {
    let capture = std::path::Path::new(CONFIG)
        .parent()
        .and_then(std::path::Path::parent)
        .expect("the capture folder");
    let mut guides: Vec<std::path::PathBuf> = std::fs::read_dir(capture.join("guides"))
        .expect("the capture guides")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "md"))
        .collect();
    guides.sort();
    let mut out = vec![capture.join("README.md")];
    out.extend(guides);
    out
}

/// The release check runs gitleaks' default rules over the exported tree, the capture docs among
/// it: no line of them may read as a secret to those rules, an example value included.
#[test]
fn no_line_of_the_capture_docs_reads_as_a_secret_to_gitleaks() {
    let docs = capture_docs();
    assert!(docs.len() >= 2, "{docs:?}");
    let mut flagged = Vec::new();
    for doc in &docs {
        let text = std::fs::read_to_string(doc).expect("a capture doc");
        for (n, line) in text.lines().enumerate() {
            let rules = cledion_redact::vocabulary::gitleaks_rules_in(line);
            if !rules.is_empty() {
                let name = doc.file_name().unwrap_or_default().to_string_lossy();
                flagged.push(format!("{name}:{} ({}): {line}", n + 1, rules.join(", ")));
            }
        }
    }
    assert!(flagged.is_empty(), "{}", flagged.join("\n"));
}

/// The shapes a test campaign found the collector writing in clear: thirteen kinds of provider
/// key, labelled and bare, a URL's `?token=`, a Redis URL's password with no user, and a whole
/// `Passwort:` line (every value made up, as the campaign's were).
#[test]
fn the_keys_a_campaign_found_in_the_collectors_file_are_masked() {
    let processors = processors();
    let mut rng = samples::Seeded(0x0c01_1ec7_0013);
    let mut value = |n: usize| samples::random_value(&mut rng, n);
    let hex = |rng: &mut samples::Seeded, n: usize| samples::random_hex(rng, n);
    let keys = vec![
        ("stripe_key", format!("sk_live_{}", value(24))),
        ("stripe_rk_live", format!("rk_live_{}", value(24))),
        ("stripe_sk_test", format!("sk_test_{}", value(24))),
        ("stripe_whsec", format!("whsec_{}", value(32))),
        ("hf_token", format!("hf_{}", value(34))),
        ("groq_key", format!("gsk_{}", value(52))),
        ("xai_key", format!("xai-{}", value(80))),
        ("replicate_key", format!("r8_{}", value(37))),
        ("gitlab_token", format!("glpat-{}", value(20))),
        ("npm_token", format!("npm_{}", value(36))),
        ("sendgrid_key", format!("SG.{}.{}", value(22), value(43))),
    ];
    let mut rng = samples::Seeded(0x0c01_1ec7_0014);
    let langsmith = format!("lsv2_pt_{}_{}", hex(&mut rng, 32), hex(&mut rng, 10));
    let azure = format!("{}==", samples::random_value(&mut rng, 86));
    let url_token = samples::random_value(&mut rng, 32);
    let redis = format!("Rd{}", samples::random_value(&mut rng, 14));
    let passwort = format!("Hx{}", samples::random_value(&mut rng, 12));
    let mut cases: Vec<(String, String)> = Vec::new();
    for (name, key) in keys
        .iter()
        .chain([("langsmith_key", langsmith.clone())].iter())
    {
        cases.push((format!("{name}: {key}"), key.clone()));
        cases.push((format!("{name} = {key}"), key.clone()));
        cases.push((
            format!("Please check item 3: {key} and tell me"),
            key.clone(),
        ));
    }
    cases.push((
        format!("azure_storage_conn: DefaultEndpointsProtocol=https;AccountName=acmestore01;AccountKey={azure};EndpointSuffix=core.windows.net"),
        azure.clone(),
    ));
    cases.push((format!("azure_storage_key: {azure}"), azure));
    cases.push((
        format!("url_with_token: https://files.example.net/export/report.csv?token={url_token}"),
        url_token.clone(),
    ));
    cases.push((format!("url_token: {url_token}"), url_token));
    cases.push((
        format!("redis_conn: redis://:{redis}@cache.example:6379/0"),
        redis.clone(),
    ));
    cases.push((
        format!("passwort_line: Passwort: {passwort}"),
        passwort.clone(),
    ));
    cases.push((format!("passwort_de: {passwort}"), passwort));
    let mut left = Vec::new();
    for (text, secret) in &cases {
        left.extend(kept("a campaign's shape", text, secret, &processors));
    }
    assert!(
        left.is_empty(),
        "{} kept by the collector:\n{}",
        left.len(),
        left.join("\n")
    );
}

/// Go's `\b` is ASCII: it never falls after a letter outside ASCII, so a pattern whose word ends in
/// one ("é", "clé") never matches there. Sentences in Portuguese, Spanish, German and French, with
/// letters outside ASCII beside the words the patterns key on, are masked by the collector as the
/// kit masks them.
#[test]
fn sentences_with_letters_outside_ascii_are_masked_as_go_reads_them() {
    let processors = processors();
    let mut rng = samples::Seeded(0x0c01_1ec7_0015);
    let joined = |a: &str, b: &str| [a, b].concat();
    let schluessel = samples::random_value(&mut rng, 24);
    let cle = samples::random_value(&mut rng, 24);
    let cases = [
        ("a senha é {}", joined("Xy12", "abcd9")),
        ("A senha do usuário é {}", joined("gira", "ssol")),
        ("La contraseña del niño es {}", joined("mari", "posa")),
        ("la contraseña es {}", joined("Ñandú", "2024")),
        ("contraseña: {}", joined("Ñandú", "2024")),
        ("Das Kennwort für Jürgen lautet {}", joined("Grüße", "2024")),
        ("Das Passwort ist {}", joined("Übermut", "77")),
        ("Schlüssel: {}", schluessel),
        ("clé : {}", cle),
    ];
    let mut left = Vec::new();
    for (template, secret) in &cases {
        let text = template.replace("{}", secret);
        let kit = cledion_redact::redact_text(&text, cledion_redact::PrivacyLevel::Standard);
        assert!(
            !kit.text.contains(secret.as_str()),
            "the kit keeps it: {text}"
        );
        left.extend(kept("outside ASCII", &text, secret, &processors));
        // and in a messages attribute written as Python's json.dumps writes it, every letter
        // outside ASCII as an escape
        let messages = json!([{"role": "user", "parts": [{"type": "text", "content": text}]}]);
        let masked = redacted(&ascii_json(&messages), &processors);
        let content = serde_json::from_str::<Value>(&masked)
            .map(|v| {
                v[0]["parts"][0]["content"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            })
            .unwrap_or_else(|e| format!("no longer JSON ({e}): {masked}"));
        if content.contains(secret.as_str()) || content.starts_with("no longer JSON") {
            left.push(format!("outside ASCII, escaped: {content}"));
        }
    }
    assert!(
        left.is_empty(),
        "{} kept by the collector:\n{}",
        left.len(),
        left.join("\n")
    );
}

// ---- the collector's patterns, made from the kit's rules --------------------------------------

/// The lines around the part of the collector's configuration made from the kit's rules.
const BEGIN: &str = "  # BEGIN the patterns made from the kit's rules";
const END: &str = "  # END the patterns made from the kit's rules";

/// The gap gitleaks' keyword rules allow before and after a key's sign, and what the collector
/// runs instead: a pattern there may not take a quote that ends a JSON string, so only an escaped
/// quote stands for a quote.
const GITLEAKS_BEFORE_SIGN: &str = r#"[\s'"]{0,3}"#;
const GITLEAKS_AFTER_SIGN: &str = r#"[\x60'"\s=]{0,5}"#;
const GITLEAKS_SIGNS: &str = r"(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)";
const BEFORE_SIGN: &str = r#"(?:[\t\n\r ']|\\")"#;
const AFTER_SIGN: &str = r#"(?:[\x60\t\n\r '=]|\\")"#;
/// The signs a key's name and its value are joined by in text: a comma or a `>` alone is prose.
const SIGNS: &str = r"(?:=|:{1,3}=|\|\||:|=>|\?=)";

/// The characters of a bare value: up to a space, a quote, a bracket, a backslash, a comma or a
/// semicolon; and a whole `\uXXXX` escape, the form a JSON writer gives a letter outside ASCII
/// (`Grüße2024` written as `Gr\u00fc\u00dfe2024`), which a mask replaces whole.
const BARE: &str = r#"(?:[^\s"'\x60\\<>(){}\[\],;&]|\\u[0-9a-fA-F]{4})"#;

/// A quoted value in text: escaped (inside a JSON string), single-quoted, or double-quoted with no
/// `,` `:` `{` `}` `[` `]` in it, so it never starts at a JSON string's own closing quote. Each
/// also takes whole `\uXXXX` escapes.
const QUOTED: &str = r#"\\"(?:[^"\\\n]|\\u[0-9a-fA-F]{4})+\\"|"(?:[^"\\\n,:{}\[\]]|\\u[0-9a-fA-F]{4})+"|'(?:[^'\\\n]|\\u[0-9a-fA-F]{4})+'"#;

/// The escape a JSON writer puts in place of a Latin letter outside ASCII (U+00C0 to U+024F), the
/// letters the escape mark does not follow: `usuário` is read as a word written as `usu\u00e1rio`.
const LETTER_ESCAPE: &str = r"\\u(?:00[c-fC-F][0-9a-fA-F]|01[0-9a-fA-F]{2}|02[0-4][0-9a-fA-F])";

/// The span of capture group `index` (counted as RE2 counts them) in a Go pattern: the byte
/// offsets of its `(` and its `)`.
fn group_span(pattern: &str, index: usize) -> Option<(usize, usize)> {
    let b = pattern.as_bytes();
    let mut stack: Vec<(usize, Option<usize>)> = Vec::new();
    let mut count = 0;
    let mut in_class = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                i += 2;
                continue;
            }
            b'[' if in_class && b.get(i + 1) == Some(&b':') => {
                i = pattern[i..].find(":]").map_or(b.len(), |e| i + e + 2);
                continue;
            }
            b'[' if !in_class => {
                in_class = true;
                if b.get(i + 1) == Some(&b'^') {
                    i += 1;
                }
                if b.get(i + 1) == Some(&b']') {
                    i += 1;
                }
            }
            b']' if in_class => in_class = false,
            b'(' if !in_class => {
                let rest = &pattern[i..];
                let named = rest.starts_with("(?P<")
                    || (rest.starts_with("(?<")
                        && !rest.starts_with("(?<=")
                        && !rest.starts_with("(?<!"));
                if b.get(i + 1) != Some(&b'?') || named {
                    count += 1;
                    stack.push((i, Some(count)));
                } else {
                    stack.push((i, None));
                }
            }
            b')' if !in_class => {
                if let Some((open, Some(n))) = stack.pop() {
                    if n == index {
                        return Some((open, i));
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The index of a rule's secret group: its `secretGroup`, else its first unnamed group that is not
/// repeated; `None` when the whole match is the secret.
fn secret_group(pattern: &str, group: Option<usize>) -> Option<usize> {
    if group.is_some() {
        return group;
    }
    let re = re2(pattern);
    let repeated = samples::repeated_groups(re.as_str());
    re.capture_names()
        .enumerate()
        .skip(1)
        .find(|(i, name)| name.is_none() && !repeated.contains(i))
        .map(|(i, _)| i)
}

/// What a pattern shows of a secret it finds alone: the shortest fixed text it starts with (every
/// branch counted), its shortest match, and its longest fixed text anywhere.
struct Shape {
    prefix: usize,
    shortest: usize,
    inner: String,
}

fn shape(pattern: &str) -> Shape {
    let hir = regex_syntax::ParserBuilder::new()
        .build()
        .parse(&rust_syntax(pattern))
        .unwrap_or_else(|e| panic!("{pattern}: {e}"));
    let prefix = regex_syntax::hir::literal::Extractor::new()
        .extract(&hir)
        .min_literal_len()
        .unwrap_or(0);
    Shape {
        prefix,
        shortest: hir.properties().minimum_len().unwrap_or(0),
        inner: longest_literal(pattern),
    }
}

/// The longest fixed text of a Go pattern, outside classes, groups' marks and flags read through,
/// a character a quantifier follows left out.
fn longest_literal(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut best = String::new();
    let mut run = String::new();
    let quantified = |at: usize| matches!(chars.get(at), Some('*' | '+' | '?' | '{'));
    let mut close = |run: &mut String| {
        if run.chars().count() > best.chars().count() {
            best = run.clone();
        }
        run.clear();
    };
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '[' => {
                close(&mut run);
                i += 1;
                if chars.get(i) == Some(&'^') {
                    i += 1;
                }
                if chars.get(i) == Some(&']') {
                    i += 1;
                }
                while i < chars.len() && chars[i] != ']' {
                    i += if chars[i] == '\\' { 2 } else { 1 };
                }
                i += 1;
                if quantified(i) {
                    close(&mut run);
                }
            }
            '\\' => {
                let e = chars.get(i + 1).copied().unwrap_or('\\');
                if !e.is_ascii_alphanumeric() && !quantified(i + 2) {
                    run.push(e);
                } else {
                    close(&mut run);
                }
                i += 2;
            }
            '(' => {
                // a group's mark, or a flag group `(?i)` / `(?-i:`, is read through
                i += 1;
                if chars.get(i) == Some(&'?') {
                    while i < chars.len() && chars[i] != ':' && chars[i] != ')' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            ')' => {
                if quantified(i + 1) {
                    close(&mut run);
                }
                i += 1;
            }
            '|' | '.' | '^' | '$' | '*' | '+' | '?' | '{' | '}' => {
                close(&mut run);
                i += 1;
            }
            c => {
                if quantified(i + 1) {
                    close(&mut run);
                } else {
                    run.push(c);
                }
                i += 1;
            }
        }
    }
    close(&mut run);
    best
}

/// Whether a pattern finds a secret the collector can mask with no word beside it: one that starts
/// with a fixed text of three characters or more in every branch, or of two before twenty
/// characters or more; or one with a fixed text of five characters or more inside it, or of two
/// with a sign in it (`Q~`), and twenty characters or more.
fn alone(pattern: &str) -> bool {
    let s = shape(pattern);
    let inner = s.inner.chars().count();
    let signed = s.inner.chars().any(|c| !c.is_ascii_alphanumeric());
    s.prefix >= 3
        || (s.prefix >= 2 && s.shortest >= 20)
        || (inner >= 5 && s.shortest >= 20)
        || (inner >= 2 && signed && s.shortest >= 20)
}

/// `text` without the plain group, and the `\b`s around it, that encloses all of it; a group with
/// flags or a name is kept.
fn unwrapped(mut text: &str) -> &str {
    loop {
        let inner = text
            .strip_prefix(r"\b")
            .and_then(|t| t.strip_suffix(r"\b"))
            .unwrap_or(text);
        match top_group(inner) {
            Some((_, close)) if close == inner.len() - 1 => {
                let body = &inner[1..close];
                if body.starts_with('?') && !body.starts_with("?:") {
                    return text;
                }
                text = body.strip_prefix("?:").unwrap_or(body);
            }
            _ => return text,
        }
    }
}

/// The span of the group `text` starts with: the offsets of its `(` and its `)`.
fn top_group(text: &str) -> Option<(usize, usize)> {
    let b = text.as_bytes();
    if b.first() != Some(&b'(') {
        return None;
    }
    let mut depth = 0;
    let mut in_class = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class => depth += 1,
            b')' if !in_class => {
                depth -= 1;
                if depth == 0 {
                    return Some((0, i));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The branches of `text`'s top-level alternation (one when it has none).
fn branches(text: &str) -> Vec<&str> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let (mut depth, mut in_class, mut from) = (0i32, false, 0);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class => depth += 1,
            b')' if !in_class => depth -= 1,
            b'|' if !in_class && depth == 0 => {
                out.push(&text[from..i]);
                from = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(&text[from..]);
    out
}

/// A Go pattern that can take no quote ending a JSON string and no backslash of an escape: `.`, a
/// negated class and `\S`-like classes leave out `"` and `\`, a class drops them, and a fixed `"`
/// is written `\\?"`, an escaped quote or a quote in plain text.
fn json_safe(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '[' => {
                let mut j = i + 1;
                let negated = chars.get(j) == Some(&'^');
                if negated {
                    j += 1;
                }
                let mut items: Vec<String> = Vec::new();
                if chars.get(j) == Some(&']') {
                    items.push("\\]".into());
                    j += 1;
                }
                while j < chars.len() && chars[j] != ']' {
                    if chars[j] == '[' && chars.get(j + 1) == Some(&':') {
                        let rest: String = chars[j..].iter().collect();
                        let end = rest.find(":]").map_or(rest.len(), |e| e + 2);
                        items.push(rest[..end].to_string());
                        j += rest[..end].chars().count();
                    } else if chars[j] == '\\' {
                        items.push(chars[j..(j + 2).min(chars.len())].iter().collect());
                        j += 2;
                    } else {
                        items.push(chars[j].to_string());
                        j += 1;
                    }
                }
                let unsafe_item = |s: &str| matches!(s, "\"" | "\\\"" | "\\\\");
                // a negated class inside a positive one (`[\s\S]`) can take a quote: written
                // apart, as a class that leaves out the quote and the backslash
                let wide = |s: &str| match s {
                    "\\S" if !negated => Some(r#"[^\s"\\]"#),
                    "\\W" if !negated => Some(r#"[^\w"\\]"#),
                    "\\D" if !negated => Some(r#"[^0-9"\\]"#),
                    _ => None,
                };
                let wides: Vec<&str> = items.iter().filter_map(|s| wide(s)).collect();
                let mut kept: Vec<String> = items
                    .into_iter()
                    .filter(|s| !unsafe_item(s) && wide(s).is_none())
                    .collect();
                if negated {
                    kept.push("\"\\\\".into());
                }
                let class = (!kept.is_empty())
                    .then(|| format!("[{}{}]", if negated { "^" } else { "" }, kept.concat()));
                match (class, wides.is_empty()) {
                    (Some(class), true) => out.push_str(&class),
                    (class, false) => {
                        let parts: Vec<String> = class
                            .into_iter()
                            .chain(wides.iter().map(|w| w.to_string()))
                            .collect();
                        out.push_str(&format!("(?:{})", parts.join("|")));
                    }
                    (None, true) => {
                        panic!("a class with nothing but a quote or a backslash: {pattern}")
                    }
                }
                i = j + 1;
            }
            '\\' => {
                let e = chars.get(i + 1).copied().unwrap_or('\\');
                match e {
                    'S' => out.push_str(r#"[^\s"\\]"#),
                    'W' => out.push_str(r#"[^\w"\\]"#),
                    'D' => out.push_str(r#"[^0-9"\\]"#),
                    '"' => out.push_str(r#"\\?""#),
                    _ => {
                        out.push('\\');
                        out.push(e);
                    }
                }
                i += 2;
            }
            '.' => {
                out.push_str(r#"[^"\\\n]"#);
                i += 1;
            }
            '"' => {
                out.push_str(r#"\\?""#);
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// What the collector masks for one of gitleaks' rules, as a pattern it can run, made safe for JSON
/// ([`json_safe`]): for a rule that needs a key's name before its secret (`adafruit = …`), the
/// name, the sign and the secret (the generic rule's secret holding a digit); for a secret it can
/// mask alone ([`alone`]), the branches of it that it can; else the whole rule but for the
/// boundary it checks after the secret, when that can be masked alone. `None` otherwise.
fn collector_pattern(id: &str, pattern: &str, group: Option<usize>) -> Option<String> {
    const SEMI_GENERIC: &str = r"[\w.-]{0,50}?";
    const AFTER: &str = r#"(?:[\x60'"\s;]|\\[nr]|$)"#;
    const GAPS: [(&str, &str); 2] = [
        (GITLEAKS_BEFORE_SIGN, "\u{1}before\u{1}"),
        (GITLEAKS_AFTER_SIGN, "\u{1}after\u{1}"),
    ];
    let flags = if pattern.starts_with("(?i)") {
        "(?i)"
    } else {
        ""
    };
    let span = secret_group(pattern, group).and_then(|g| group_span(pattern, g));
    if let Some((open, close)) = span {
        if let Some(at) = pattern.find(SEMI_GENERIC) {
            let mut named = pattern[at + SEMI_GENERIC.len()..=close]
                .replace(SEMI_GENERIC, "")
                .replace(GITLEAKS_SIGNS, SIGNS);
            for (gap, mark) in GAPS {
                named = named.replace(gap, mark);
            }
            let mut named = json_safe(&named)
                .replace("\u{1}before\u{1}", &format!("{BEFORE_SIGN}{{0,3}}"))
                .replace("\u{1}after\u{1}", &format!("{AFTER_SIGN}{{0,5}}"));
            if id.starts_with("generic") {
                // without gitleaks' entropy, a generic secret is one that holds a digit
                let secret_at = named.rfind('(').unwrap_or(0);
                named.replace_range(
                    secret_at..,
                    &format!(
                        "({})",
                        digit_run(10, r"[0-9A-Za-z_.=+/-]", r"[A-Za-z_.=+/-]")
                    ),
                );
            }
            return Some(format!("{flags}{named}"));
        }
        let case = if pattern[..open].contains("(?i)") {
            "(?i)"
        } else {
            ""
        };
        let inner = unwrapped(&pattern[open + 1..close]);
        let kept: Vec<&str> = branches(inner)
            .into_iter()
            .filter(|b| alone(&format!("{case}{b}")))
            .collect();
        if !kept.is_empty() {
            let body = match kept.as_slice() {
                [one] => one.to_string(),
                many => format!("(?:{})", many.join("|")),
            };
            // a fixed start an ordinary word can end with is held to a word's start
            let short = kept.iter().any(|b| word_end(&format!("{case}{b}")));
            let boundary = if pattern[..open].ends_with(r"\b") || short {
                r"\b"
            } else {
                ""
            };
            return Some(json_safe(&format!("{case}{boundary}{body}")));
        }
    }
    let whole = pattern.strip_suffix(AFTER).unwrap_or(pattern);
    alone(whole).then(|| {
        let boundary = if !after_flags(whole).starts_with(r"\b") && word_end(whole) {
            r"\b"
        } else {
            ""
        };
        json_safe(&format!("{boundary}{whole}"))
    })
}

/// Whether an ordinary word can end with the fixed start of `pattern`, so that the pattern needs
/// a word's start before it: a fixed start shorter than three characters, or one whose first part
/// has one or two letters or digits (`sk_`, `rk_`, `hf_`, `r8_`, `SG.`: `ask_`, `work_`).
fn word_end(pattern: &str) -> bool {
    let p = after_flags(pattern);
    let p = p.strip_prefix(r"\b").map_or(p, after_flags);
    // a fixed start of punctuation (`_gitlab_session=`) ends no word
    if p.starts_with(|c: char| c.is_ascii_punctuation() && !"([\\.^$|?*+{".contains(c)) {
        return false;
    }
    shape(pattern).prefix < 3 || first_part(pattern) <= 2
}

/// `pattern` without the case flags it starts with.
fn after_flags(mut pattern: &str) -> &str {
    while let Some(rest) = pattern
        .strip_prefix("(?i)")
        .or_else(|| pattern.strip_prefix("(?-i)"))
    {
        pattern = rest;
    }
    pattern
}

/// The length of the first part of `pattern`'s fixed start: its letters and digits before the
/// first other character, the shortest over the branches it starts with; 0 when it starts with no
/// letter or digit. Case flags, a leading `\b` and a group's mark are read through.
fn first_part(pattern: &str) -> usize {
    let p = after_flags(pattern);
    let p = p.strip_prefix(r"\b").map_or(p, after_flags);
    let alnum = |s: &str| s.bytes().take_while(u8::is_ascii_alphanumeric).count();
    let Some((_, close)) = p.starts_with('(').then(|| top_group(p)).flatten() else {
        return alnum(p);
    };
    let head = ["(?:", "(?i:", "(?-i:"]
        .iter()
        .find(|h| p.starts_with(**h))
        .map_or(if p.starts_with("(?") { usize::MAX } else { 1 }, |h| {
            h.len()
        });
    if head == usize::MAX || matches!(p.as_bytes().get(close + 1), Some(b'?' | b'*' | b'{')) {
        return 0;
    }
    let after = &p[close + 1..];
    branches(&p[head..close])
        .into_iter()
        .map(|b| {
            let n = first_part(b);
            if n == b.len() {
                n + alnum(after)
            } else {
                n
            }
        })
        .min()
        .unwrap_or(0)
}

/// `pattern` with the last long run of its secret left open: the last `{n}` or `{n,m}` with `n` of
/// eight or more after a class, `\w` or `.` becomes `{n,}`. The rule then takes the whole run of
/// its characters and never stops inside a longer key: a fixed-length rule that ran first would
/// mask the key's start and leave its end, which no later rule finds without its prefix.
fn open_tail(pattern: &str) -> String {
    let b = pattern.as_bytes();
    let mut last: Option<(usize, usize, usize)> = None;
    let (mut i, mut in_class) = (0, false);
    while i < b.len() {
        match b[i] {
            b'\\' if in_class => i += 1,
            b'\\' => {
                // an escape that stands for a class of characters ends a run, as `]` does
                if b.get(i + 1)
                    .is_some_and(|c| matches!(c, b'w' | b'S' | b'd'))
                {
                    if let Some(rep) = repetition_at(pattern, i + 2) {
                        last = Some(rep);
                    }
                }
                i += 1;
            }
            b'[' if !in_class => {
                in_class = true;
                if b.get(i + 1) == Some(&b'^') {
                    i += 1;
                }
                if b.get(i + 1) == Some(&b']') {
                    i += 1;
                }
            }
            b'[' if in_class && b.get(i + 1) == Some(&b':') => {
                i = pattern[i..].find(":]").map_or(b.len(), |e| i + e + 1);
            }
            b']' if in_class => {
                in_class = false;
                if let Some(rep) = repetition_at(pattern, i + 1) {
                    last = Some(rep);
                }
            }
            b'.' if !in_class => {
                if let Some(rep) = repetition_at(pattern, i + 1) {
                    last = Some(rep);
                }
            }
            _ => {}
        }
        i += 1;
    }
    match last {
        Some((from, to, n)) => format!("{}{{{n},}}{}", &pattern[..from], &pattern[to..]),
        None => pattern.to_string(),
    }
}

/// The repetition `{n}` or `{n,m}` that starts at `at`, with `n` of eight or more: its byte span
/// and `n`.
fn repetition_at(pattern: &str, at: usize) -> Option<(usize, usize, usize)> {
    let rest = pattern.get(at..)?.strip_prefix('{')?;
    let close = rest.find('}')?;
    let body = &rest[..close];
    let (n, m) = body.split_once(',').unwrap_or((body, body));
    let n: usize = n.parse().ok()?;
    if m.is_empty() || n < 8 || !m.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((at, at + close + 2, n))
}

/// A processor's patterns in the order it runs them: a rule that can take a longer match from the
/// same start before a shorter one, by the length of their fixed start, then of their shortest
/// match, longest first; others keep their order.
fn specific_first(patterns: &mut [(String, String)]) {
    patterns.sort_by_key(|(_, p)| {
        let s = shape(p);
        (std::cmp::Reverse(s.prefix), std::cmp::Reverse(s.shortest))
    });
}

/// gitleaks' rules whose shape the reading above cannot carry into a pattern the collector can run
/// (a secret known by the key around it, over quotes), written for RE2 here; each still masks its
/// rule's sample, which [`every_rule_of_the_kit_has_a_counterpart_in_the_collector`] checks.
const BY_HAND: [(&str, &str); 4] = [
    (
        // `sk_` and any 29 characters alone would take them out of ordinary words (`ask_…`,
        // `TASK_…`, `disk_…`): masked only in the PHP line gitleaks reads it in, from the key's
        // name on (its opening quote is left, so the pattern starts with a literal)
        "freemius-secret-key",
        r#"(?i)secret_key(?:\\?"|')\s*=>\s*(?:\\?"|')sk_[^\s"\\]{29,}(?:\\?"|')"#,
    ),
    (
        "kubernetes-secret-yaml",
        r#"(?i)\bdata:[^"\\\n]{0,100}?[\s:][\w.-]+:[ \t]*'?[a-z0-9+/]{10,}={0,3}'?[^"\\\n]{0,200}?\bkind:[ \t]*(?:\\?["'])?secret\b"#,
    ),
    (
        "kubernetes-secret-yaml",
        r#"(?i)\bkind:[ \t]*(?:\\?["'])?secret\b(?:\\?["'])?[^"\\\n]{0,200}?\bdata:[^"\\\n]{0,100}?[\s:][\w.-]+:[ \t]*'?[a-z0-9+/]{10,}={0,3}"#,
    ),
    (
        "nuget-config-password",
        r#"(?i)<add[ \t]+key=\\?"(?:cleartext)?password\\?"[ \t]*value=\\?"[^"\\\n]{8,}"#,
    ),
];

/// gitleaks' rules as the collector runs them: each rule's id, the placeholder of its kind as the
/// kit's reader names it, and its pattern.
fn gitleaks_patterns() -> Vec<(String, &'static str, String)> {
    let doc: toml::Table = samples::GITLEAKS.parse().expect("the rules file");
    let mut out = Vec::new();
    for rule in doc["rules"].as_array().expect("rules") {
        let (Some(id), Some(pattern)) = (
            rule.get("id").and_then(|i| i.as_str()),
            rule.get("regex").and_then(|r| r.as_str()),
        ) else {
            continue;
        };
        let group = rule
            .get("secretGroup")
            .and_then(|g| g.as_integer())
            .and_then(|g| usize::try_from(g).ok())
            .filter(|&g| g > 0);
        let placeholder = if id.contains("private-key") {
            "[PRIVATE_KEY]"
        } else if id.contains("password") {
            "[PASSWORD]"
        } else if id.contains("jwt") || id.contains("token") {
            "[TOKEN]"
        } else {
            "[API_KEY]"
        };
        let by_hand: Vec<&str> = BY_HAND
            .iter()
            .filter(|(rule, _)| *rule == id)
            .map(|(_, p)| *p)
            .collect();
        if !by_hand.is_empty() {
            for p in by_hand {
                out.push((id.to_string(), placeholder, p.to_string()));
            }
        } else if let Some(p) = collector_pattern(id, pattern, group) {
            out.push((id.to_string(), placeholder, open_tail(&p)));
        }
    }
    out
}

/// A run of `n` characters of `class` or more that holds a digit (`letters`: the class without its
/// digits). RE2 cannot count and look ahead at once, so each place of the first digit is spelled
/// out.
fn digit_run(n: usize, class: &str, letters: &str) -> String {
    let mut alternatives: Vec<String> = (0..n)
        .map(|k| {
            let lead = if k > 0 {
                format!("{letters}{{{k}}}")
            } else {
                String::new()
            };
            let rest = n - 1 - k;
            let tail = if rest > 0 {
                format!("{class}{{{rest},}}")
            } else {
                format!("{class}*")
            };
            format!("{lead}[0-9]{tail}")
        })
        .collect();
    alternatives.push(format!("{letters}{{{n},}}[0-9]{class}*"));
    format!("(?:{})", alternatives.join("|"))
}

/// The characters of a random-looking value after a label, and the same without digits.
const VALUE_CHARS: &str = "A-Za-z0-9+/_-";
const VALUE_LETTERS: &str = "A-Za-z+/_-";

/// A random-looking value after a label: sixteen of [`VALUE_CHARS`] or more, a digit among them.
fn random_run() -> String {
    digit_run(
        16,
        &format!("[{VALUE_CHARS}]"),
        &format!("[{VALUE_LETTERS}]"),
    )
}

/// A whole value in which no run of [`VALUE_CHARS`] has sixteen characters or more and a digit:
/// each run is shorter, or is letters alone. Every match of the label rule holds such a run, so
/// its processor leaves a value this matches alone (as `allowed_values`) and runs its patterns
/// only on the others. Exact, and cheap: Go reads it once from the value's start.
fn no_random_run() -> String {
    let (c, l) = (VALUE_CHARS, VALUE_LETTERS);
    format!(r"^(?:[^{c}]|[{c}]{{1,15}}(?:[^{c}]|$)|[{l}]{{16,}}(?:[^{c}]|$))*$")
}

/// The values each processor made from the kit's rules leaves alone, by its name.
fn allowed_of(processor: &str) -> Vec<String> {
    match processor {
        "labelled" => vec![no_random_run()],
        _ => Vec::new(),
    }
}

/// A value of `chars` that reads as a password right after its word: a digit and a capital.
fn strong(chars: &str) -> String {
    format!("{chars}*(?:[A-Z]{chars}*[0-9]|[0-9]{chars}*[A-Z]){chars}*")
}

/// `words` as one alternation, each written as RE2 reads it.
fn alternation(words: &[&str]) -> String {
    words
        .iter()
        .map(|w| regex::escape(w))
        .collect::<Vec<_>>()
        .join("|")
}

/// `words` as one alternation, each between word boundaries as Go reads them: `\b` or `_` where a
/// word starts or ends with an ASCII letter or digit. Go's `\b` is ASCII and never falls after a
/// letter outside it, so after a word that ends in one (`clé`) the boundary is written out: the
/// next character, when it is no letter or digit (nor a quote, a backslash, a bracket or a line's
/// end, which the patterns after it keep for themselves), or an escaped quote.
fn bounded_words(words: &[&str]) -> String {
    let (ascii, other): (Vec<&str>, Vec<&str>) = words
        .iter()
        .copied()
        .partition(|w| w.chars().last().is_some_and(|c| c.is_ascii_alphanumeric()));
    assert!(
        words
            .iter()
            .all(|w| w.starts_with(|c: char| c.is_ascii_alphanumeric())),
        "a word that starts outside ASCII needs its own boundary: {words:?}"
    );
    let plain = format!(r"(?i:{})(?:\b|_)", alternation(&ascii));
    if other.is_empty() {
        return plain;
    }
    format!(
        r#"(?:{plain}|(?i:{})(?:[^\p{{L}}\p{{N}}"\\\[\]\n]|\\"))"#,
        alternation(&other)
    )
}

/// `pattern` with every letter outside ASCII (written as itself or as `\x{…}`) also read as the
/// `\uXXXX` escape a JSON writer such as Python's `json.dumps` puts in its place, its hex digits in
/// either case: `contraseña` is found in a messages attribute written as `contrase\u00f1a` too. A
/// letter `\p{L}` (outside a class) also reads a Latin letter's escape.
fn with_escapes(pattern: &str) -> String {
    fn escape_of(code: u32) -> String {
        let digits: String = format!("{code:04x}")
            .chars()
            .map(|d| {
                if d.is_ascii_alphabetic() {
                    format!("[{d}{}]", d.to_ascii_uppercase())
                } else {
                    d.to_string()
                }
            })
            .collect();
        format!(r"\\u{digits}")
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len());
    let (mut i, mut in_class) = (0, false);
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            if !in_class && chars.get(i + 1) == Some(&'x') && chars.get(i + 2) == Some(&'{') {
                let end = (i..chars.len())
                    .find(|&j| chars[j] == '}')
                    .expect("a closed \\x{…}");
                let hex: String = chars[i + 3..end].iter().collect();
                let code = u32::from_str_radix(&hex, 16).expect("hex digits");
                out.push_str(&format!(r"(?:\x{{{hex}}}|{})", escape_of(code)));
                i = end + 1;
                continue;
            }
            if !in_class && chars[i..].starts_with(&['\\', 'p', '{', 'L', '}']) {
                out.push_str(&format!(r"(?:\p{{L}}|{LETTER_ESCAPE})"));
                i += 5;
                continue;
            }
            out.push(c);
            if let Some(next) = chars.get(i + 1) {
                out.push(*next);
            }
            i += 2;
            continue;
        }
        match c {
            '[' if !in_class => in_class = true,
            ']' if in_class => in_class = false,
            _ => {}
        }
        if !c.is_ascii() && !in_class {
            out.push_str(&format!("(?:{c}|{})", escape_of(u32::from(c))));
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

/// The words of an alternation (as text) that need no word's start before them, as one
/// alternation, and the others: a word of five letters or more (`password`, `secret`, `kennwort`)
/// ends no ordinary word but the name it is part of (`mypassword`), and is masked there too; a
/// shorter one (`pw`, `pass`, `mot de passe`) ends many (`bypass`).
fn long_and_short(words: &str) -> (String, String) {
    let (long, short): (Vec<&str>, Vec<&str>) = branches(words)
        .into_iter()
        .partition(|w| first_part(w) >= 5);
    (long.join("|"), short.join("|"))
}

/// A pattern for each part of `words` ([`long_and_short`]): `make` gets the alternation, and the
/// boundary to put before it (none for the long words, `\b` for the short ones).
fn by_length(words: &str, make: impl Fn(&str, &str) -> String) -> Vec<String> {
    let (long, short) = long_and_short(words);
    [(long, ""), (short, r"\b")]
        .into_iter()
        .filter(|(w, _)| !w.is_empty())
        .map(|(w, boundary)| make(&w, boundary))
        .collect()
}

/// A name that holds a password, token or secret word as one of its parts, as the kit's rule reads
/// one: its parts before the word, the word, and a part after it that names a language, a system,
/// a role or a copy, never one that describes the value (`password_min_length`, `token_type`).
fn secret_name() -> String {
    let words = format!(
        r"{}|mot[_.\-]?de[_.\-]?passe|token|secret",
        alternation(cledion_redact::vocabulary::password_parts())
    );
    let after = "de|en|fr|es|it|nl|pt|db|admin|user|root|app|api|prod|dev|test|staging|live|old\
                 |new|value|val|plain|raw|current|hash";
    format!(r"(?i:(?:[A-Za-z0-9$]+[_.\-])*(?:{words})(?:[_.\-](?:{after}))?[0-9]*)")
}

/// The patterns of the kit's own rules that find a secret by where it stands, each with its rule,
/// and the processor (by its name) and the text a match becomes.
fn kit_rules() -> Vec<(&'static str, &'static str, String)> {
    use cledion_redact::vocabulary as v;
    let run16 = random_run();
    let labels = alternation(v::labels());
    let bounded_labels = bounded_words(v::labels());
    let words = v::sentence_words();
    // Go's `\b` never falls after "é": a joining word ends where a space or a colon follows it
    let joins = format!(r"(?i:{})(?:[ \t]|:)", v::joining_words());
    let name = secret_name();
    // a bare value with a character no number holds
    let not_a_number =
        format!(r#"{BARE}*(?:[^\s"'\x60\\<>(){{}}\[\],;&0-9.+\-]|\\u[0-9a-fA-F]{{4}}){BARE}*"#);
    let escaped_string = r#"\\"(?:[^"\\]|\\[^"\\]|\\\\(?:[^"\\]|\\.))+\\""#;
    let secret_words = r"(?i:pass|pwd|secret|token|key|auth|cred)";
    // a JSON key is short: the run of a key's characters a quote starts ends within 100, so the
    // pattern does not run on through a long string after every quote
    let label_in_key = |q: &str| {
        format!(
            r#"{q}(?:[^"\\]{{0,100}}[^A-Za-z"\\])?(?i:{labels})(?:[^A-Za-z"\\][^"\\]{{0,100}})?{q}"#
        )
    };
    let name_words = format!(
        r"{}|mot[_.\-]?de[_.\-]?passe|token|secret",
        alternation(v::password_parts())
    );
    let name_after = "de|en|fr|es|it|nl|pt|db|admin|user|root|app|api|prod|dev|test|staging|\
                      live|old|new|value|val|plain|raw|current|hash";
    // a name's last part, from its password word on: masked from there, the parts before it kept
    let named = |words: &str| {
        format!(
            r"(?i:(?:{words})(?:[_.\-](?:{name_after}))?[0-9]*)[ \t]*(?::=|=|:)[ \t]*(?:{QUOTED}|{not_a_number})"
        )
    };
    let mut rules: Vec<(&'static str, &'static str, String)> = service_key_patterns()
        .into_iter()
        .map(|p| ("cledion:service-key", "api-key", p))
        .collect();
    rules.extend(vec![
        (
            "cledion:split-key",
            "api-key",
            r#"\bsk-(?:proj-|ant-|svcacct-|admin-)?\\?"\s*\+\s*\\?"[A-Za-z0-9_-]{16,}"#.to_string(),
        ),
        (
            "cledion:url-query-secret",
            "api-key",
            format!(
                r#"(?i)[?&;](?:[A-Za-z0-9_.\-\[\]]*[_.\-\[])?(?:{})(?:[_.\-\]][A-Za-z0-9_.\-\[\]]*)?=[^&#\s"'\\<>;]+"#,
                alternation(v::query_names())
            ),
        ),
        (
            "cledion:environment-default",
            "api-key",
            // a call's name and its bracket need no word's start before them
            format!(
                r#"(?i)(?:getenv|environ\.get|env\.get|get_env)\s*\(\s*\\?["'][A-Za-z0-9_.\-]*{secret_words}[A-Za-z0-9_.\-]*\\?["']\s*,\s*\\?["'][^"'\\\n]+\\?["']"#
            ),
        ),
        (
            "cledion:environment-default",
            "api-key",
            format!(
                r#"process\.env\.[A-Za-z0-9_]*{secret_words}[A-Za-z0-9_]*\s*(?:\|\||\?\?)\s*(?:\\?"[^"\\\n]+\\?"|'[^'\\\n]+'|\x60[^\x60\n]+\x60)"#
            ),
        ),
        (
            "cledion:url-user-information",
            "url-password",
            r#"://[^\s/?#@:"'<>\\\[\]]*:[^\s/?#@"'<>\\\[\]]+@"#.to_string(),
        ),
        (
            "cledion:url-user-information",
            "url-token",
            format!(r"://{}@", digit_run(16, "[A-Za-z0-9._~-]", "[A-Za-z._~-]")),
        ),
        (
            "cledion:secret-name-assignment",
            "password-json-escaped",
            // a value that is a placeholder already (`"[PASSWORD]"`) is left as it is
            format!(
                r#"\\"{name}\\"\s*:\s*\\"(?:[^"\\\[]|\\[^"\\]|\\\\(?:[^"\\]|\\.))(?:[^"\\]|\\[^"\\]|\\\\(?:[^"\\]|\\.))*\\""#
            ),
        ),
        (
            "cledion:secret-name-assignment",
            "password-json",
            format!(r#""{name}"\s*:\s*"(?:[^"\\\[]|\\.)(?:[^"\\]|\\.)*""#),
        ),
        (
            "cledion:random-value-after-a-label",
            "secret-json-escaped",
            format!(r#"{}\s*:\s*\\"{run16}={{0,2}}\\""#, label_in_key(r#"\\""#)),
        ),
        (
            "cledion:random-value-after-a-label",
            "secret-json",
            format!(r#"{}\s*:\s*"{run16}={{0,2}}""#, label_in_key("\"")),
        ),
        (
            "cledion:command-line-password",
            "password",
            // a command's name needs no word's start before it
            r#"(?i)curl\b[^\n|;&"\\]*?\s(?:-u|--user)(?:\s+|=)(?:\\?["'])?[^\s'"\\]*:[^\s'"\\]+"#
                .to_string(),
        ),
        (
            "cledion:command-line-password",
            "password",
            r#"(?i)(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n|;&"\\]*?\s-p[^\s'"\\]+"#
                .to_string(),
        ),
        (
            "cledion:command-line-password",
            "password",
            r#"(?i)--password[ \t]+'?[^\s'"\\\-][^\s'"\\]*"#.to_string(),
        ),
    ]);
    let password = |rule: &'static str, patterns: Vec<String>| {
        patterns
            .into_iter()
            .map(move |p| (rule, "password", p))
            .collect::<Vec<_>>()
    };
    rules.extend(password(
        "cledion:password-colon",
        by_length(v::password_labels(), |w, b| {
            format!(
                r#"(?i){b}(?:{w})\s*:\s*(?:{escaped_string}|"(?:[^"\\\n,:{{}}\[\]]|\\u[0-9a-fA-F]{{4}})+"|'(?:[^'\\\n]|\\u[0-9a-fA-F]{{4}})+'|(?:[^\s\[\\"']|\\u[0-9a-fA-F]{{4}})(?:[^\s\\"']|\\u[0-9a-fA-F]{{4}})*)"#
            )
        }),
    ));
    // every value after a password word and a joining word: RE2 has no look-ahead to leave the
    // kit's state words ("the password is incorrect"), so this masks them too; and after a colon
    // that follows up to four words after the password word
    rules.extend(password(
        "cledion:password-in-a-sentence",
        by_length(words, |w, b| {
            format!(
                r"(?i:{b}(?:{w})\b)(?:[ \t]+\p{{L}}+){{0,4}}?[ \t]+{joins}[ \t]*:?[ \t]*(?:{QUOTED}|{BARE}+)"
            )
        }),
    ));
    rules.extend(password(
        "cledion:password-in-a-sentence",
        by_length(words, |w, b| {
            format!(r"(?i:{b}(?:{w})\b)(?:[ \t]+\p{{L}}+){{1,4}}?[ \t]*:[ \t]*(?:{QUOTED}|{BARE}+)")
        }),
    ));
    rules.extend(password(
        "cledion:password-in-a-sentence",
        by_length(words, |w, b| {
            format!(r"(?i:{b}(?:{w}))[ \t]+{}", strong(BARE))
        }),
    ));
    // any value but a number: RE2 cannot leave `None`, a boolean or a call out. The name's
    // password word starts it or follows a `_`, `.` or `-`
    let mut names = vec![format!(r"[_.\-]{}", named(&name_words))];
    names.extend(by_length(&name_words, |w, b| format!("{b}{}", named(w))));
    rules.extend(password("cledion:secret-name-assignment", names));
    // the gap never crosses a placeholder, so a `[CARD]` keeps its own
    for lead in ["_", r"\b"] {
        rules.push((
            "cledion:random-value-after-a-label",
            "labelled",
            format!(
                r#"{lead}{bounded_labels}(?:[^\n"\\\[\]]|\\"){{0,40}}?(?:\\?")?{run16}={{0,2}}"#
            ),
        ));
    }
    // a word outside ASCII is read as itself and as the escape a JSON writer puts in its place
    rules
        .into_iter()
        .map(|(rule, processor, pattern)| (rule, processor, with_escapes(&pattern)))
        .collect()
}

// ---- the patterns written for Go's regexp: a literal first ----------------------------------

/// One way a pattern can start: the character it starts with, the rest (which carries its own
/// case flags, so it reads alike wherever it is put), and whether a word boundary stood before it.
struct Start {
    lit: char,
    rest: String,
    boundary: bool,
}

impl Start {
    /// The start and the rest as one pattern.
    fn text(&self) -> String {
        format!("{}{}", regex::escape(&self.lit.to_string()), self.rest)
    }
}

/// `text` read case-insensitively when `ci`, as a pattern that says so itself.
fn cased(text: &str, ci: bool) -> String {
    let b = text.as_bytes();
    let mut i = 0;
    let mut letter = false;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        letter |= b[i].is_ascii_alphabetic();
        i += 1;
    }
    if ci && letter {
        format!("(?i:{text})")
    } else {
        text.to_string()
    }
}

/// `c` and, read case-insensitively, its other case.
fn cases(c: char, ci: bool) -> Vec<char> {
    if ci && c.is_ascii_alphabetic() {
        vec![c.to_ascii_lowercase(), c.to_ascii_uppercase()]
    } else {
        vec![c]
    }
}

/// Whether a quantifier follows at the start of `text`.
fn quantified(text: &str) -> bool {
    text.starts_with(['?', '*', '+', '{'])
}

/// The single characters a class body lists (`Aa`, `_.\-`, `?&;`), or `None` for a negated class,
/// a range or a named class.
fn class_chars(body: &str) -> Option<Vec<char>> {
    if body.starts_with('^') || body.contains("[:") {
        return None;
    }
    let chars: Vec<char> = body.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                let e = *chars.get(i + 1)?;
                if e.is_ascii_alphanumeric() {
                    return None;
                }
                out.push(e);
                i += 2;
            }
            '-' if i > 0 && i + 1 < chars.len() => return None,
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    (!out.is_empty() && out.len() <= 12).then_some(out)
}

/// Every character `seq` (a pattern, read case-insensitively when `ci`) can start with, each with
/// the rest of the pattern after it. `None` when it can start with something else: a class of a
/// range or of many characters, an escape that stands for a class, `.`, an anchor, or a part that
/// may be repeated or skipped (but for one that may be skipped once, `(?:…)?`).
fn starts(seq: &str, ci: bool) -> Option<Vec<Start>> {
    if let Some(rest) = seq.strip_prefix("(?i)") {
        return starts(rest, true);
    }
    if let Some(rest) = seq.strip_prefix("(?-i)") {
        return starts(rest, false);
    }
    if let Some(rest) = seq.strip_prefix(r"\b") {
        let mut found = starts(rest, ci)?;
        for s in &mut found {
            s.boundary = true;
        }
        return Some(found);
    }
    let first = seq.chars().next()?;
    match first {
        '(' => {
            let (_, close) = top_group(seq)?;
            let (inner, inner_ci) = if seq.starts_with("(?:") {
                (&seq[3..close], ci)
            } else if seq.starts_with("(?i:") {
                (&seq[4..close], true)
            } else if seq.starts_with("(?-i:") {
                (&seq[5..close], false)
            } else if seq.starts_with("(?P<") || seq.starts_with("(?<") {
                (&seq[seq.find('>')? + 1..close], ci)
            } else if seq.starts_with("(?") {
                return None;
            } else {
                (&seq[1..close], ci)
            };
            let after = &seq[close + 1..];
            let (skippable, after) = match after.strip_prefix('?') {
                Some(rest) if !quantified(rest) => (true, rest),
                _ if quantified(after) => return None,
                _ => (false, after),
            };
            let rest_after = cased(after, ci);
            let mut out = Vec::new();
            for branch in branches(inner) {
                for s in starts(branch, inner_ci)? {
                    out.push(Start {
                        lit: s.lit,
                        rest: format!("{}{rest_after}", s.rest),
                        boundary: s.boundary,
                    });
                }
            }
            if skippable {
                out.extend(starts(after, ci)?);
            }
            Some(out)
        }
        '[' => {
            let end = seq.char_indices().skip(1).find(|&(i, c)| {
                c == ']' && !seq[..i].ends_with('\\') && i > 1 && !seq[1..i].is_empty()
            })?;
            let chars = class_chars(&seq[1..end.0])?;
            let after = &seq[end.0 + 1..];
            if quantified(after) {
                return None;
            }
            let rest = cased(after, ci);
            let mut out: Vec<Start> = Vec::new();
            for c in chars {
                for lit in cases(c, ci) {
                    if !out.iter().any(|s| s.lit == lit) {
                        out.push(Start {
                            lit,
                            rest: rest.clone(),
                            boundary: false,
                        });
                    }
                }
            }
            Some(out)
        }
        '\\' => {
            let e = seq[1..].chars().next()?;
            if e.is_ascii_alphanumeric() {
                return None;
            }
            let after = &seq[1 + e.len_utf8()..];
            if quantified(after) {
                return None;
            }
            Some(vec![Start {
                lit: e,
                rest: cased(after, ci),
                boundary: false,
            }])
        }
        '.' | '^' | '$' | '|' | ')' | '*' | '+' | '?' | '{' | '}' => None,
        c => {
            let after = &seq[c.len_utf8()..];
            if quantified(after) || !c.is_ascii() {
                return None;
            }
            let rest = cased(after, ci);
            Some(
                cases(c, ci)
                    .into_iter()
                    .map(|lit| Start {
                        lit,
                        rest: rest.clone(),
                        boundary: false,
                    })
                    .collect(),
            )
        }
    }
}

/// `pattern` without the word boundary it starts with (read through its case flags and through
/// groups of one branch), or `None` when it starts with none.
fn after_boundary(pattern: &str) -> Option<String> {
    let mut at = 0;
    loop {
        let rest = &pattern[at..];
        if rest.starts_with(r"\b") {
            return Some(format!("{}{}", &pattern[..at], &pattern[at + 2..]));
        }
        if let Some(flag) = ["(?i)", "(?-i)"].iter().find(|f| rest.starts_with(**f)) {
            at += flag.len();
            continue;
        }
        let head = ["(?:", "(?i:", "(?-i:"]
            .iter()
            .find(|h| rest.starts_with(**h))?;
        let (_, close) = top_group(rest)?;
        if branches(&rest[head.len()..close]).len() > 1 {
            return None;
        }
        at += head.len();
    }
}

/// A processor's patterns written so that Go's regexp can skip to each one's start (see
/// [`starts_with_literal`]), keeping what each finds:
///
/// - a pattern that starts with a literal already stays as it is;
/// - a pattern that can start with a few characters is written once per character
///   (`(?i)npm_…` as `n(?i:pm_…)` and `N(?i:pm_…)`); those of the processor that start with the
///   same character are one alternation, in the order the processor runs them;
/// - the word boundary before a gitleaks rule's or a service key's fixed start is left out when
///   no ordinary word ends with it (its first part has three characters or more: `glpat-`,
///   `xoxb-`, `npm_`): such a start needs letters and digits after it that no word has;
/// - what still needs a word's start, or starts with a class, is one alternation after one `\b`.
///
/// `may_drop_boundary` says, by rule, whether its boundary may be left out: the kit's own rules
/// are written with or without one in [`kit_rules`].
fn literal_first(
    patterns: Vec<(String, String)>,
    may_drop_boundary: impl Fn(&str) -> bool,
) -> Vec<(String, String)> {
    enum Out {
        One(String, String),
        Group(usize),
        Bounded,
    }
    let mut out: Vec<Out> = Vec::new();
    let mut groups: Vec<(String, Vec<String>, Vec<String>)> = Vec::new();
    let mut bounded: Vec<(char, String, String)> = Vec::new();
    let mut add_bounded = |out: &mut Vec<Out>, key: char, rule: &str, text: String| {
        if bounded.is_empty() {
            out.push(Out::Bounded);
        }
        bounded.push((key, rule.to_string(), text));
    };
    for (rule, pattern) in patterns {
        let Some(found) = starts(&pattern, false) else {
            match after_boundary(&pattern) {
                Some(text) => add_bounded(&mut out, char::MAX, &rule, text),
                None => out.push(Out::One(rule, pattern)),
            }
            continue;
        };
        let drop = may_drop_boundary(&rule);
        let keeps = |s: &Start| s.boundary && !(drop && first_part(&s.text()) >= 3);
        if found.iter().all(keeps) {
            if let Some(text) = after_boundary(&pattern) {
                let key = found.iter().map(|s| s.lit).min().unwrap_or(char::MAX);
                add_bounded(&mut out, key, &rule, text);
                continue;
            }
        }
        if let [one] = found.as_slice() {
            if !keeps(one) {
                let text = one.text();
                // a pattern already led by its literal is kept as it was written
                out.push(Out::One(rule, if one.boundary { text } else { pattern }));
                continue;
            }
        }
        for s in found {
            if keeps(&s) {
                add_bounded(&mut out, s.lit, &rule, s.text());
                continue;
            }
            // two characters where the second is a literal too: Go then stops only where both
            // stand, not at every letter the first one is
            let pairs: Vec<(String, String)> = match starts(&s.rest, false) {
                Some(next) if next.iter().all(|n| !n.boundary) => next
                    .into_iter()
                    .map(|n| (format!("{}{}", s.lit, n.lit), n.rest))
                    .collect(),
                _ => vec![(s.lit.to_string(), s.rest)],
            };
            for (lit, rest) in pairs {
                let at = match groups.iter().position(|(c, ..)| *c == lit) {
                    Some(at) => at,
                    None => {
                        groups.push((lit, Vec::new(), Vec::new()));
                        out.push(Out::Group(groups.len() - 1));
                        groups.len() - 1
                    }
                };
                let (_, rules, rests) = &mut groups[at];
                if !rules.contains(&rule) {
                    rules.push(rule.clone());
                }
                if !rests.contains(&rest) {
                    rests.push(rest);
                }
            }
        }
    }
    // alternatives that start alike side by side, each kind in the order it runs, so Go's parser
    // factors their starts
    bounded.sort_by_key(|(key, ..)| (key.to_ascii_lowercase(), *key));
    out.into_iter()
        .map(|o| match o {
            Out::One(rule, p) => (rule, p),
            Out::Group(at) => {
                let (lit, rules, rests) = &groups[at];
                let lit = regex::escape(lit);
                let body = match rests.as_slice() {
                    [one] => one.clone(),
                    many => format!("(?:{})", own_flags(many)),
                };
                (rules.join(", "), format!("{lit}{body}"))
            }
            Out::Bounded => {
                let mut rules: Vec<&str> = Vec::new();
                for (_, rule, _) in &bounded {
                    if !rules.contains(&rule.as_str()) {
                        rules.push(rule);
                    }
                }
                let texts: Vec<&str> = bounded.iter().map(|(_, _, t)| t.as_str()).collect();
                let body = match texts.as_slice() {
                    [one] => one.to_string(),
                    many => format!("(?:{})", own_flags(many)),
                };
                (rules.join(", "), format!(r"\b{body}"))
            }
        })
        .collect()
}

/// `alternatives` joined into one alternation, each that sets a flag for itself (`(?i)dor_v1_…`,
/// `dp\.pt\.(?i)…`) in a group of its own: RE2 keeps a bare flag on to the end of its group, so
/// the alternatives after it would read it too.
fn own_flags<S: AsRef<str>>(alternatives: &[S]) -> String {
    alternatives
        .iter()
        .map(|a| {
            let a = a.as_ref();
            if bare_flags(a).is_empty() {
                a.to_string()
            } else {
                format!("(?:{a})")
            }
        })
        .collect::<Vec<_>>()
        .join("|")
}

/// The kit's service keys, one pattern a prefix, each with the boundary before it: a processor
/// runs its patterns one after another, so a longer prefix (`gsk_`) can run before a shorter one
/// another rule has (`sk_`).
fn service_key_patterns() -> Vec<String> {
    let pattern = cledion_redact::vocabulary::service_keys();
    let body = pattern
        .strip_prefix(r"\b")
        .expect("the service keys start at a word's start");
    let (open, close) = top_group(body).expect("the service keys are one group");
    assert_eq!(close, body.len() - 1, "{pattern}");
    branches(&body[open + 3..close])
        .into_iter()
        .map(|b| format!(r"\b{b}"))
        .collect()
}

/// The processors made from the kit's rules, in the order the pipeline runs them, each with the
/// text a match becomes.
const KIT_PROCESSORS: [(&str, &str); 11] = [
    ("private-key", "\"[PRIVATE_KEY]\""),
    ("token", "\"[TOKEN]\""),
    ("api-key", "\"[API_KEY]\""),
    ("url-password", "\"://[PASSWORD]@\""),
    ("url-token", "\"://[TOKEN]@\""),
    ("password-json-escaped", r#"'\"password\":\"[PASSWORD]\"'"#),
    ("password-json", r#"'"password":"[PASSWORD]"'"#),
    ("secret-json-escaped", r#"'\"secret\":\"[API_KEY]\"'"#),
    ("secret-json", r#"'"secret":"[API_KEY]"'"#),
    ("password", "\"[PASSWORD]\""),
    ("labelled", "\"[API_KEY]\""),
];

/// A pattern as a YAML single-quoted scalar, each `$` written `$$` as the collector reads one.
fn yaml_quoted(pattern: &str) -> String {
    format!("'{}'", pattern.replace('\'', "''").replace('$', "$$"))
}

/// The byte offsets of `pattern`'s characters that stand for themselves: not escaped, not in a
/// class, not a group's mark or flag, not in a repetition's count.
fn plain_characters(pattern: &str) -> Vec<usize> {
    let b = pattern.as_bytes();
    let mut out = Vec::new();
    let (mut i, mut in_class) = (0, false);
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' if !in_class => in_class = true,
            b']' if in_class => in_class = false,
            b'(' if !in_class && b.get(i + 1) == Some(&b'?') => {
                // a name (`(?P<alg>`) ends at `>`; flags (`(?i)`, `(?-i:`) at `)` or `:`
                let named = pattern[i..].starts_with("(?P<")
                    || (pattern[i..].starts_with("(?<")
                        && !pattern[i..].starts_with("(?<=")
                        && !pattern[i..].starts_with("(?<!"));
                let end: &[u8] = if named { b">" } else { b":)" };
                while i < b.len() && !end.contains(&b[i]) {
                    i += 1;
                }
            }
            b'{' if !in_class => {
                while i < b.len() && b[i] != b'}' {
                    i += 1;
                }
            }
            c if !in_class && c.is_ascii_alphanumeric() => out.push(i),
            _ => {}
        }
        i += 1;
    }
    out
}

/// `pattern` written so that no rule of the kit's, gitleaks' among them, takes its own text for a
/// secret, as the repository's secret scan reads this file: the last fixed character of each span
/// found is written as a class of one (`t` as `[t]`); a span inside a class has the class's
/// characters written in order. Either matches the same. `None` when it cannot be written so: the
/// pattern is left out, and [`every_rule_of_the_kit_has_a_counterpart_in_the_collector`] shows
/// whether another pattern masks its rule's secret.
fn unflagged(pattern: &str) -> Option<String> {
    let mut p = pattern.to_string();
    for _ in 0..64 {
        let Some(span) = cledion_redact::find_secrets(&p).into_iter().next() else {
            return Some(p);
        };
        if let Some(at) = plain_characters(&p)
            .into_iter()
            .rev()
            .find(|&i| span.start <= i && i < span.end)
        {
            let c = p[at..=at].to_string();
            p.replace_range(at..=at, &format!("[{c}]"));
            continue;
        }
        // the class the span starts in: its characters, when each stands alone, sorted
        let open = p[..=span.start].rfind('[')?;
        let close = open + p[open..].find(']')?;
        let body = &p[open + 1..close];
        if !body.chars().all(|c| c.is_ascii_alphanumeric()) {
            return None;
        }
        let mut sorted: Vec<char> = body.chars().collect();
        sorted.sort_unstable();
        sorted.dedup();
        let sorted: String = sorted.into_iter().collect();
        if sorted == body {
            return None;
        }
        p.replace_range(open + 1..close, &sorted);
    }
    None
}

/// The collector's processors made from the kit's rules, as the configuration holds them between
/// [`BEGIN`] and [`END`].
fn generated() -> String {
    let mut lists: Vec<(&str, Vec<(String, String)>)> = KIT_PROCESSORS
        .iter()
        .map(|(name, _)| (*name, Vec::new()))
        .collect();
    let mut add = |processor: &str, rule: &str, pattern: String| {
        let list = &mut lists
            .iter_mut()
            .find(|(n, _)| *n == processor)
            .expect("a kit processor")
            .1;
        if !list.iter().any(|(_, p)| *p == pattern) {
            list.push((rule.to_string(), pattern));
        }
    };
    for (id, placeholder, pattern) in gitleaks_patterns() {
        let processor = match placeholder {
            "[PRIVATE_KEY]" => "private-key",
            "[TOKEN]" => "token",
            "[PASSWORD]" => "password",
            _ => "api-key",
        };
        add(processor, &id, pattern);
    }
    for (rule, processor, pattern) in kit_rules() {
        add(processor, rule, pattern);
    }
    let mut out = String::from(
        "  # Made by `CLEDION_WRITE_COLLECTOR_RULES=1 cargo test -p cledion-redact --test collector`\n  \
         # from the kit's rules (kit/crates/cledion-redact): gitleaks' default rules, each read for\n  \
         # what the collector can mask without gitleaks' keyword, entropy and allow-list checks, and\n  \
         # the kit's own rules, written for RE2. Change the kit's rules, not these lines.\n",
    );
    for ((name, masking), (_, mut patterns)) in KIT_PROCESSORS.iter().zip(lists) {
        specific_first(&mut patterns);
        let patterns = literal_first(patterns, |rule| {
            !rule.starts_with("cledion:") || rule == "cledion:service-key"
        });
        out.push_str(&format!(
            "  redaction/kit-{name}:\n    allow_all_keys: true\n    redact_all_types: true\n    \
             summary: silent\n    masking_string: {masking}\n"
        ));
        let allowed = allowed_of(name);
        if !allowed.is_empty() {
            out.push_str("    allowed_values:\n");
            for pattern in allowed {
                out.push_str(&format!("      - {}\n", yaml_quoted(&pattern)));
            }
        }
        out.push_str("    blocked_values:\n");
        for (rule, pattern) in patterns {
            if let Some(pattern) = unflagged(&pattern) {
                out.push_str(&format!(
                    "      # {rule}\n      - {}\n",
                    yaml_quoted(&pattern)
                ));
            }
        }
    }
    out
}

#[test]
fn the_patterns_made_from_the_kits_rules_are_current() {
    let text = std::fs::read_to_string(CONFIG).expect("the collector's configuration");
    let begin = text
        .find(BEGIN)
        .expect("the line before the generated part");
    let from = begin + text[begin..].find('\n').expect("a line") + 1;
    let to = text.find(END).expect("the line after the generated part");
    let want = generated();
    if std::env::var("CLEDION_WRITE_COLLECTOR_RULES").as_deref() == Ok("1") {
        std::fs::write(CONFIG, format!("{}{want}{}", &text[..from], &text[to..]))
            .expect("write the configuration");
        return;
    }
    assert!(
        text[from..to] == want,
        "the patterns made from the kit's rules are not the kit's current ones: run \
         CLEDION_WRITE_COLLECTOR_RULES=1 cargo test -p cledion-redact --test collector"
    );
    // the pipelines run each of them
    for (name, _) in KIT_PROCESSORS {
        assert!(
            processors()
                .iter()
                .any(|p| p.name == format!("redaction/kit-{name}")),
            "the traces pipeline does not run redaction/kit-{name}"
        );
    }
}
