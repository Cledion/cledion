//! Spans in text: run the detectors, trim what a validator rejects to a valid sub-span, fuse
//! overlaps, replace with placeholders. Ported from an earlier Python redaction.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::code::{names_a_call, names_code, Mode};
use crate::finders::extra_secrets;
use crate::patterns::{next_char, Assigned, Detector, PERSONAL, SECRETS};
use crate::{Kind, PrivacyLevel, Redacted, Span};

/// A run of ASCII letters and digits: the unit a rejected match is trimmed by.
static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    // A literal pattern; `patterns::tests::every_pattern_compiles` exercises this module too.
    Regex::new(r"[A-Za-z0-9]+").unwrap_or_else(|e| panic!("token pattern: {e}"))
});

/// `(start, end)` of every token in `text[from..to]`.
pub(crate) fn tokens(text: &str, from: usize, to: usize) -> Vec<(usize, usize)> {
    TOKEN
        .find_iter(&text[from..to])
        .map(|m| (from + m.start(), from + m.end()))
        .collect()
}

/// Longest token-aligned sub-span of `text[start..end]` the validator accepts.
///
/// Greedy regexes can swallow a neighbouring token ("DE89 ... 00 BIC"); trimming whole
/// tokens keeps a real IBAN or card detectable instead of failing open.
fn valid_subspan(
    detector: &Detector,
    text: &str,
    start: usize,
    end: usize,
    validator: fn(&str) -> bool,
) -> Option<(usize, usize)> {
    if validator(&text[start..end]) {
        return Some((start, end));
    }
    let tokens = tokens(text, start, end);
    match detector.longest_window {
        Some(longest_window) => longest_window(text, &tokens),
        None => every_window(text, &tokens, validator),
    }
}

/// The longest window of `tokens`, short of all of them, that the validator accepts, the
/// leftmost of equal length. It validates O(n²) windows, which stays cheap for a match whose
/// regex bounds its tokens and bytes.
pub(crate) fn every_window(
    text: &str,
    tokens: &[(usize, usize)],
    validator: fn(&str) -> bool,
) -> Option<(usize, usize)> {
    for length in (1..tokens.len()).rev() {
        for window in tokens.windows(length) {
            let (s, e) = (window[0].0, window[length - 1].1);
            if validator(&text[s..e]) {
                return Some((s, e));
            }
        }
    }
    None
}

/// Every span `detector` finds in `text`. A match its validator rejects, or accepts only in
/// part, is searched again from its next token: a code that looks like a number ("USt-IdNr
/// DE123456789", "Ref 1234") must not hide the real one right after it. New here: so is a
/// match it accepts, as a card can overlap the one before it ("4000 0000 0000 4111 1111 1111
/// 1111"); the overlapping spans fuse.
fn spans(detector: &Detector, text: &str) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut pos = 0;
    while pos < text.len() {
        let Some((start, end, match_end)) = detector.find_at(text, pos) else {
            break;
        };
        let Some(validator) = detector.validator else {
            if start != end {
                found.push((start, end));
            }
            pos = if end > pos { end } else { next_char(text, pos) };
            continue;
        };
        let span = if start != end {
            valid_subspan(detector, text, start, end, validator)
        } else {
            None
        };
        if let Some((s, e)) = span {
            found.push((s, e));
            let following = tokens(text, s, e).get(1).map(|t| t.0);
            pos = following.unwrap_or(e).max(next_char(text, pos));
            continue;
        }
        let following = tokens(text, start, end.max(match_end)).get(1).map(|t| t.0);
        pos = following.unwrap_or_else(|| match_end.max(next_char(text, start)));
    }
    found
}

/// The kinds a span stands for, a bit each.
#[derive(Clone, Copy, Default)]
struct Kinds(u16);

impl Kinds {
    fn of(kind: Kind) -> Self {
        Kinds(1 << kind as u16)
    }

    fn with(self, other: Kinds) -> Self {
        Kinds(self.0 | other.0)
    }

    /// Every kind in the set, in declaration order.
    fn iter(self) -> impl Iterator<Item = Kind> {
        crate::KINDS
            .into_iter()
            .filter(move |&kind| self.0 & Kinds::of(kind).0 != 0)
    }
}

/// A span found so far: where it ends, its kind, its rank in the order spans were added, every
/// kind fused into it, and whether it is `wide`: it may hold another secret whole, as a
/// [`Detector::adjacent`] span may, or an IBAN the regex found not of its country's length.
#[derive(Clone, Copy)]
struct Hit {
    end: usize,
    kind: Kind,
    order: u64,
    kinds: Kinds,
    wide: bool,
}

/// The spans found so far, pairwise apart, by start; a fuse or a cut touches only the spans it
/// overlaps, so n spans cost O(n log n).
#[derive(Default)]
struct Hits {
    by_start: BTreeMap<usize, Hit>,
    next_order: u64,
}

impl Hits {
    /// The spans that overlap `start..end`, by start. Spans apart and sorted by start are
    /// sorted by end too, so the walk back from `end` stops at the first that ends before
    /// `start`.
    fn overlapping(&self, start: usize, end: usize) -> Vec<(usize, Hit)> {
        let mut found: Vec<(usize, Hit)> = self
            .by_start
            .range(..end)
            .rev()
            .take_while(|(_, hit)| hit.end > start)
            .map(|(&s, &hit)| (s, hit))
            .collect();
        found.reverse();
        found
    }

    /// [`Hits::fuse`] for a span that stands for its own kind, found by a regex.
    #[cfg(test)]
    fn merge(&mut self, new: Span) {
        self.fuse(new, Kinds::of(new.kind), false);
    }

    /// Add `new`, which stands for `kinds` and is `wide` when it may hold another secret whole,
    /// fused with the spans it overlaps. The fused span takes the kind of the one added first
    /// (the higher priority), a fused span counting as added when it fused, and stands for every
    /// kind fused into it, but for a span's that lies inside one span that is not wide: that is a
    /// piece of it (a phone number inside a card number, a card's digits inside an IBAN), not a
    /// secret of its own. An empty span is dropped: kept, it could replace a span with the same
    /// start.
    fn fuse(&mut self, new: Span, kinds: Kinds, wide: bool) {
        if new.start >= new.end {
            return;
        }
        let overlapping = self.overlapping(new.start, new.end);
        let piece = matches!(
            overlapping.as_slice(),
            [(start, hit)] if *start <= new.start && new.end <= hit.end && !hit.wide
        );
        let (mut kinds, mut wide) = if piece {
            (Kinds::default(), false)
        } else {
            (kinds, wide)
        };
        let mut fused = new;
        let mut earliest = u64::MAX;
        for (start, hit) in overlapping {
            self.by_start.remove(&start);
            if hit.order < earliest {
                earliest = hit.order;
                fused.kind = hit.kind;
            }
            fused.start = fused.start.min(start);
            fused.end = fused.end.max(hit.end);
            kinds = kinds.with(hit.kinds);
            wide |= hit.wide;
        }
        debug_assert!(fused.start < fused.end);
        let hit = Hit {
            end: fused.end,
            kind: fused.kind,
            order: self.next_order,
            kinds,
            wide,
        };
        self.next_order += 1;
        let replaced = self.by_start.insert(fused.start, hit);
        debug_assert!(replaced.is_none(), "a kept span was replaced");
    }

    /// New here: numbers written one after another ("030 23125017 030 23125018") can match as
    /// overlapping phone spans; the earlier then ends at its last token before the later starts,
    /// so each stays a number of its own instead of fusing into a run no fake can stand for. The
    /// phone spans `new` overlaps are cut in the order they were added.
    fn part_numbers(&mut self, text: &str, new: &mut Span) {
        let last_token_end =
            |from: usize, to: usize| tokens(text, from, to).last().map_or(from, |t| t.1);
        let mut phones: Vec<(usize, Hit)> = self
            .overlapping(new.start, new.end)
            .into_iter()
            .filter(|(_, hit)| hit.kind == Kind::Phone)
            .collect();
        phones.sort_unstable_by_key(|(_, hit)| hit.order);
        // each span is cut at most once, by its own turn, so the copy's end is current
        for (start, hit) in phones {
            if start < new.start && new.start < hit.end && hit.end < new.end {
                let end = last_token_end(start, new.start);
                if end == start {
                    self.by_start.remove(&start);
                } else {
                    self.by_start.insert(start, Hit { end, ..hit });
                }
            } else if new.start < start && start < new.end && new.end < hit.end {
                new.end = last_token_end(new.start, start);
            }
        }
    }

    /// Add `new`, a phone number first parted from the numbers it overlaps; `wide` when it may
    /// hold another secret whole.
    fn add(&mut self, text: &str, mut new: Span, wide: bool) {
        if new.kind == Kind::Phone {
            self.part_numbers(text, &mut new);
        }
        self.fuse(new, Kinds::of(new.kind), wide);
    }

    fn into_spans(self) -> Vec<Span> {
        self.by_start
            .into_iter()
            .map(|(start, hit)| Span {
                start,
                end: hit.end,
                kind: hit.kind,
            })
            .collect()
    }

    /// The spans, each with the kinds it stands for.
    fn into_counted(self) -> Vec<(Span, Kinds)> {
        self.by_start
            .into_iter()
            .map(|(start, hit)| {
                let span = Span {
                    start,
                    end: hit.end,
                    kind: hit.kind,
                };
                (span, hit.kinds)
            })
            .collect()
    }
}

/// Whether a regex's span may hold another secret whole: an IBAN not of its country's length may
/// have passed mod 97 by chance with characters that are not its own, a card among them.
fn is_wide(kind: Kind, found: &str) -> bool {
    kind == Kind::Iban && !crate::adjacent::iban_of_its_length(found)
}

/// Whether a [`Detector::adjacent`] span may hold another secret whole: a card's may (it takes
/// glued digits), an IBAN's only when digits are glued on. An IBAN alone holds no card of its own,
/// though its digits may pass Luhn by chance.
fn is_wide_adjacent(kind: Kind, found: &str) -> bool {
    kind != Kind::Iban || is_wide(kind, found)
}

/// The spans of `detectors` with their [`Detector::adjacent`] spans, fused.
fn hits_with(detectors: &[Detector], text: &str) -> Hits {
    let mut hits = Hits::default();
    for detector in detectors {
        let kind = detector.kind;
        for (start, end) in spans(detector, text) {
            let wide = is_wide(kind, &text[start..end]);
            hits.add(text, Span { start, end, kind }, wide);
        }
        if let Some(adjacent) = detector.adjacent {
            for (start, end) in adjacent(text) {
                let wide = is_wide_adjacent(kind, &text[start..end]);
                hits.add(text, Span { start, end, kind }, wide);
            }
        }
    }
    hits
}

fn find_with(detectors: &[Detector], text: &str) -> Vec<Span> {
    hits_with(detectors, text).into_spans()
}

/// The secrets in `text`: the detectors' spans, then those found by where they stand
/// ([`extra_secrets`]: gitleaks' rules, URLs, random values after a label, passwords in a sentence
/// or under a password-like name). In code, a value a key-named detector finds that only names a
/// value (a variable, an attribute, a call) is no secret ([`names_code`]); in text too, a call
/// (`pwd = os.getcwd()`) is none ([`names_a_call`]).
fn secret_hits(text: &str, mode: Mode) -> Hits {
    let (_, all) = secret_hits_both(text, mode);
    all
}

/// Whether a key-like rule's value at `start..end` is no secret: a name the code refers to, in
/// code, or a call, anywhere.
fn names_no_secret(
    text: &str,
    start: usize,
    end: usize,
    how: Option<Assigned>,
    mode: Mode,
) -> bool {
    how.is_some_and(|how| {
        names_a_call(text, start, end, how)
            || (mode == Mode::Code && names_code(text, start, end, how))
    })
}

/// [`secret_hits`] without the [`Detector::adjacent`] spans and with them; each regex runs once
/// for both.
fn secret_hits_both(text: &str, mode: Mode) -> (Hits, Hits) {
    let mut base = Hits::default();
    let mut all = Hits::default();
    for detector in SECRETS.iter() {
        let kind = detector.kind;
        for (start, end) in spans(detector, text) {
            if names_no_secret(text, start, end, detector.assigned, mode) {
                continue;
            }
            let wide = is_wide(kind, &text[start..end]);
            base.add(text, Span { start, end, kind }, wide);
            all.add(text, Span { start, end, kind }, wide);
        }
        if let Some(adjacent) = detector.adjacent {
            for (start, end) in adjacent(text) {
                let wide = is_wide_adjacent(kind, &text[start..end]);
                all.add(text, Span { start, end, kind }, wide);
            }
        }
    }
    for found in extra_secrets(text) {
        if names_no_secret(text, found.start, found.end, found.assigned, mode) {
            continue;
        }
        let span = Span {
            start: found.start,
            end: found.end,
            kind: found.kind,
        };
        base.add(text, span, false);
        all.add(text, span, false);
    }
    (base, all)
}

/// Every secret in `text`, non-overlapping, sorted by start.
pub fn find_secrets(text: &str) -> Vec<Span> {
    secret_hits(text, Mode::Text).into_spans()
}

/// The name of the rule that finds `value` a secret, when it is one: `value` read alone, or,
/// with `name`, as the value assigned to that name (`name = "value"`), so a rule that needs a
/// key-like name before its value (`api_key`, `aws_secret`) can take it. The rules are the ones
/// [`redact_text`] applies at every level: a gitleaks rule's id (`stripe-access-token`), or one
/// of this crate's, named `cledion:` and what it finds (`cledion:password-assignment`). When
/// several take it, the most specific is named: a key's own shape before a URL or a command
/// line, before a key-like name's value, before gitleaks' generic rules and a random value after
/// a label. `None` when no rule takes the value, and for a placeholder, a template or a lookup in
/// its place (`${OPENAI_API_KEY}`, `<your-key>`, `{{ key }}`, `os.environ['KEY']`).
pub fn secret_rule(name: Option<&str>, value: &str) -> Option<&'static str> {
    if stands_for_a_value(value) {
        return None;
    }
    let text = match name {
        Some(name) => format!("{name} = \"{value}\""),
        None => value.to_string(),
    };
    let from = text.len() - value.len() - usize::from(name.is_some());
    let to = from + value.len();
    let overlaps = |start: usize, end: usize| start < to && from < end && start < end;
    let mut best: Option<(u8, &'static str)> = None;
    let mut consider = |rule: &'static str| {
        let tier = specificity(rule);
        if best.is_none_or(|(t, _)| tier < t) {
            best = Some((tier, rule));
        }
    };
    for detector in SECRETS.iter() {
        if spans(detector, &text)
            .into_iter()
            .chain(detector.adjacent.map(|a| a(&text)).unwrap_or_default())
            .any(|(start, end)| overlaps(start, end))
        {
            consider(detector.rule);
        }
    }
    for found in extra_secrets(&text) {
        if overlaps(found.start, found.end) {
            consider(found.rule);
        }
    }
    best.map(|(_, rule)| rule)
}

/// Every span a rule takes in `text`, with the rule's name, before overlapping spans are resolved
/// and before code's names are let go: the detectors', then [`extra_secrets`]'.
pub(crate) fn rule_spans(text: &str) -> Vec<(usize, usize, &'static str)> {
    let mut out = Vec::new();
    for detector in SECRETS.iter() {
        let adjacent = detector.adjacent.map(|a| a(text)).unwrap_or_default();
        for (start, end) in spans(detector, text).into_iter().chain(adjacent) {
            out.push((start, end, detector.rule));
        }
    }
    for found in extra_secrets(text) {
        out.push((found.start, found.end, found.rule));
    }
    out
}

/// How specific a rule is, most specific first: a key's own shape (the crate's), a gitleaks
/// rule's, a URL's or a command line's, a key-like name's value, a connection string's, gitleaks'
/// generic rules and those it limits to some files, a random value after a label.
fn specificity(rule: &str) -> u8 {
    match rule {
        "cledion:random-value-after-a-label" => 6,
        "cledion:connection-string" => 4,
        "cledion:password-colon"
        | "cledion:password-assignment"
        | "cledion:pass-key"
        | "cledion:pass-colon"
        | "cledion:api-key-assignment"
        | "cledion:token-assignment"
        | "cledion:password-in-a-sentence"
        | "cledion:secret-name-assignment" => 3,
        "cledion:connection-url"
        | "cledion:url-user-information"
        | "cledion:url-query-secret"
        | "cledion:command-line-password"
        | "cledion:environment-default" => 2,
        r if r.starts_with("generic") || path_limited(r) => 5,
        r if r.starts_with("cledion:") => 0,
        _ => 1,
    }
}

/// Whether `rule` is a gitleaks rule gitleaks reads only in some files.
fn path_limited(rule: &str) -> bool {
    crate::gitleaks::RULES
        .rules
        .iter()
        .any(|r| r.id == rule && r.path_limited)
}

/// Whether a value stands for one rather than being one: a template, a placeholder, a variable
/// or an environment lookup.
fn stands_for_a_value(value: &str) -> bool {
    let v = value.trim().trim_matches(['"', '\'']).trim();
    let variable = v.len() > 1
        && v.starts_with('$')
        && v[1..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_');
    v.is_empty()
        || variable
        || (v.starts_with("${") && v.ends_with('}'))
        || (v.starts_with("{{") && v.ends_with("}}"))
        || (v.starts_with('<') && v.ends_with('>'))
        || v.starts_with("os.environ")
        || v.starts_with("process.env.")
        || v.contains("getenv(")
        || crate::is_placeholder(v)
}
/// Every email address and phone number in `text`, non-overlapping, sorted by start.
pub fn find_personal(text: &str) -> Vec<Span> {
    find_with(&PERSONAL, text)
}

/// All spans to redact at `level`: secrets always, personal data at [`PrivacyLevel::Strict`];
/// fused where they overlap (a secret's kind wins), sorted by start; each with the kinds it
/// stands for.
fn find_all_counted(text: &str, level: PrivacyLevel, mode: Mode) -> Vec<(Span, Kinds)> {
    let secrets = secret_hits(text, mode);
    let hits = if level == PrivacyLevel::Strict {
        with_personal(secrets, &hits_with(&PERSONAL, text))
    } else {
        secrets
    };
    hits.into_counted()
}

/// [`find_all_counted`]'s spans.
#[cfg(test)]
pub(crate) fn find_all(text: &str, level: PrivacyLevel) -> Vec<Span> {
    find_all_counted(text, level, Mode::Text)
        .into_iter()
        .map(|(span, _)| span)
        .collect()
}

/// [`find_all`] without the [`Detector::adjacent`] spans and with them.
pub(crate) fn find_all_both(text: &str, level: PrivacyLevel) -> (Vec<Span>, Vec<Span>) {
    let (base, all) = secret_hits_both(text, Mode::Text);
    if level != PrivacyLevel::Strict {
        return (base.into_spans(), all.into_spans());
    }
    let personal = hits_with(&PERSONAL, text);
    (
        with_personal(base, &personal).into_spans(),
        with_personal(all, &personal).into_spans(),
    )
}

/// `secrets` and `personal` fused where they overlap, a secret's kind winning.
fn with_personal(secrets: Hits, personal: &Hits) -> Hits {
    // the secrets are already apart and by start; a second map of them alone costs up to a tenth
    // of the run on a text dense with secrets
    if personal.by_start.is_empty() {
        return secrets;
    }
    let mut hits = Hits::default();
    let held = |(start, hit): (usize, Hit)| {
        let span = Span {
            start,
            end: hit.end,
            kind: hit.kind,
        };
        (span, hit.kinds, hit.wide)
    };
    let secrets = secrets.by_start.into_iter().map(held);
    let personal = personal
        .by_start
        .iter()
        .map(|(&start, &hit)| held((start, hit)));
    for (span, kinds, wide) in secrets.chain(personal) {
        hits.fuse(span, kinds, wide);
    }
    hits
}

/// Replace every detected span with its kind's placeholder: secrets at every level, email
/// addresses and phone numbers only at [`PrivacyLevel::Strict`]. Idempotent: redacting the
/// output again changes nothing.
pub fn redact_text(text: &str, level: PrivacyLevel) -> Redacted {
    redact(text, level, Mode::Text)
}

/// [`redact_text`] for source code a model reads: a value written as a literal is masked
/// whatever its shape, but a name the code refers to after a key-like name (`api_key=key`,
/// `password=get_password()`, `token: str`) is left as written, as it holds no secret. A comment
/// and a string are read as text.
pub fn redact_code(text: &str, level: PrivacyLevel) -> Redacted {
    redact(text, level, Mode::Code)
}

fn redact(text: &str, level: PrivacyLevel, mode: Mode) -> Redacted {
    let hits = find_all_counted(text, level, mode);
    let mut out = String::with_capacity(text.len());
    let mut counts: BTreeMap<Kind, u32> = BTreeMap::new();
    let mut cursor = 0;
    for (hit, kinds) in &hits {
        out.push_str(&text[cursor..hit.start]);
        out.push_str(hit.kind.placeholder());
        // a placeholder counts every kind it stands for (an IBAN and the card glued to it), as
        // the counts feed the report
        for kind in kinds.iter() {
            *counts.entry(kind).or_insert(0) += 1;
        }
        cursor = hit.end;
    }
    out.push_str(&text[cursor..]);
    Redacted { text: out, counts }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The span bookkeeping as it was before [`Hits`]: each new span scans every span so far.
    fn merge_by_scan(hits: &mut Vec<Span>, new: Span) {
        let overlapping: Vec<usize> = hits
            .iter()
            .enumerate()
            .filter(|(_, h)| h.start < new.end && new.start < h.end)
            .map(|(i, _)| i)
            .collect();
        let Some(&first) = overlapping.first() else {
            hits.push(new);
            return;
        };
        let kind = hits[first].kind;
        let mut start = new.start;
        let mut end = new.end;
        for &i in &overlapping {
            start = start.min(hits[i].start);
            end = end.max(hits[i].end);
        }
        let mut index = 0;
        hits.retain(|_| {
            let keep = !overlapping.contains(&index);
            index += 1;
            keep
        });
        hits.push(Span { start, end, kind });
    }

    fn part_numbers_by_scan(text: &str, hits: &mut Vec<Span>, new: &mut Span) {
        let cut = |earlier: &mut Span, later: usize| {
            earlier.end = tokens(text, earlier.start, later)
                .last()
                .map_or(earlier.start, |t| t.1);
        };
        for hit in hits.iter_mut().filter(|h| h.kind == Kind::Phone) {
            if hit.start < new.start && new.start < hit.end && hit.end < new.end {
                cut(hit, new.start);
            } else if new.start < hit.start && hit.start < new.end && new.end < hit.end {
                cut(new, hit.start);
            }
        }
        hits.retain(|h| h.start < h.end);
    }

    /// [`spans`], then the detector's [`Detector::adjacent`] spans.
    fn all_spans(detector: &Detector, text: &str) -> Vec<(usize, usize)> {
        let mut found = spans(detector, text);
        if let Some(adjacent) = detector.adjacent {
            found.extend(adjacent(text));
        }
        found
    }

    fn find_by_scan(detectors: &[Detector], text: &str) -> Vec<Span> {
        let mut hits: Vec<Span> = Vec::new();
        for detector in detectors {
            for (start, end) in all_spans(detector, text) {
                let mut new = Span {
                    start,
                    end,
                    kind: detector.kind,
                };
                if new.kind == Kind::Phone {
                    part_numbers_by_scan(text, &mut hits, &mut new);
                }
                if new.start < new.end {
                    merge_by_scan(&mut hits, new);
                }
            }
        }
        hits.sort_by_key(|h| (h.start, h.end));
        hits
    }

    /// [`find_by_scan`] over the secret detectors, then the secrets found by where they stand.
    fn secrets_by_scan(text: &str) -> Vec<Span> {
        let mut hits = find_by_scan(&SECRETS, text);
        for found in extra_secrets(text) {
            let span = Span {
                start: found.start,
                end: found.end,
                kind: found.kind,
            };
            if span.start < span.end {
                merge_by_scan(&mut hits, span);
            }
        }
        hits.sort_by_key(|h| (h.start, h.end));
        hits
    }

    fn find_all_by_scan(text: &str, level: PrivacyLevel) -> Vec<Span> {
        let mut hits = secrets_by_scan(text);
        if level == PrivacyLevel::Strict {
            for span in find_by_scan(&PERSONAL, text) {
                merge_by_scan(&mut hits, span);
            }
            hits.sort_by_key(|h| (h.start, h.end));
        }
        hits
    }

    #[test]
    fn the_sorted_bookkeeping_finds_the_same_spans_as_the_scan() {
        let dsn = ["postgres", "://", "svc:", "pw", "@db.example.com/app"].concat();
        let pieces = [
            "Call (202) 555-\u{200B}0147 or +1-202-555-\u{200B}0147 today.".to_string(),
            "Tel 030 23125017 030 23125018 bitte".to_string(),
            "refs 202-555-0147-202-555-0147-202-555-0147-".to_string(),
            "card 4000 0000 0000 4111 1111 1111 1111 end".to_string(),
            "DE89 3704 0044 0532 0130 00-jane@example.com".to_string(),
            "DE89 3704 0044 0532 0130 00 BIC COBADEFFXXX".to_string(),
            "Mail jane.roe@bücher.example\u{200D} or +44\u{200B} 20 7946 0123".to_string(),
            "Ref 1234 4111 1111 1111 1111, USt-IdNr DE123456789".to_string(),
            "Part 202-555-0147-12, due 2026-12-06, version 1.2.3".to_string(),
            format!("dsn {dsn} and 202555 0147"),
            "202-\u{200B}555-\u{200B}0147 ".repeat(50),
        ];
        let mut texts = vec![pieces.join(" "), pieces.concat()];
        for a in &pieces {
            for b in &pieces {
                texts.push(format!("{a}{b}"));
            }
        }
        for text in &texts {
            assert_eq!(find_secrets(text), secrets_by_scan(text), "{text:?}");
            assert_eq!(
                find_personal(text),
                find_by_scan(&PERSONAL, text),
                "{text:?}"
            );
            for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
                assert_eq!(
                    find_all(text, level),
                    find_all_by_scan(text, level),
                    "{text:?}"
                );
            }
        }
    }

    /// In JSON written as text, a line break inside a string is the two characters `\n`: a bare
    /// value ends there, and the next line stays.
    #[test]
    fn a_bare_value_in_json_text_stops_at_an_escaped_line_break() {
        for text in [
            r#"{"answer":"login with password=Vq5Po8Db6Qv7\nr2: next line"}"#, // gitleaks:allow
            r#"{"answer":"Passwort: Vq5Po8Db6Qv7\nr2: next line"}"#,
            r#"{"answer":"Server=db;Pwd=Vq5Po8Db6Qv7\nr2: next line"}"#,
        ] {
            for level in [PrivacyLevel::Standard, PrivacyLevel::Strict] {
                let out = redact_text(text, level).text;
                assert!(!out.contains("Vq5Po8Db6Qv7"), "{out}");
                assert!(out.contains(r"\nr2: next line"), "{out}");
            }
        }
    }
    #[test]
    fn secret_rule_names_the_rule_that_finds_a_value() {
        let stripe = ["sk_live_", &"Ab3Cd4".repeat(5)].concat();
        assert_eq!(secret_rule(None, &stripe), Some("cledion:service-key"));
        assert_eq!(
            secret_rule(Some("api_key"), "local-dev"),
            Some("cledion:api-key-assignment")
        );
        let hex = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6";
        assert_eq!(secret_rule(None, hex), None, "a bare hex value");
        assert_eq!(
            secret_rule(Some("signature"), hex),
            Some("cledion:random-value-after-a-label")
        );
        for (name, value) in [(None, "hello world"), (Some("model"), "gpt-4o-mini")] {
            assert_eq!(secret_rule(name, value), None, "{value}");
        }
    }
    #[test]
    fn strict_with_no_personal_span_keeps_the_secret_spans() {
        let text = "pwd=ab ".repeat(1_000);
        assert!(find_personal(&text).is_empty());
        let secrets = find_secrets(&text);
        assert_eq!(secrets.len(), 1_000);
        assert_eq!(find_all(&text, PrivacyLevel::Strict), secrets);
        assert_eq!(find_all_by_scan(&text, PrivacyLevel::Strict), secrets);
    }

    /// The spans `hits` holds, by start.
    fn held(hits: &Hits) -> Vec<Span> {
        hits.by_start
            .iter()
            .map(|(&start, hit)| Span {
                start,
                end: hit.end,
                kind: hit.kind,
            })
            .collect()
    }

    #[test]
    fn a_span_with_the_start_of_a_kept_one_never_replaces_it() {
        let card = Span {
            start: 0,
            end: 10,
            kind: Kind::Card,
        };
        let mut hits = Hits::default();
        hits.merge(card);
        hits.merge(Span {
            start: 0,
            end: 0,
            kind: Kind::Phone,
        });
        assert_eq!(held(&hits), [card]);
    }

    #[test]
    fn the_bookkeeping_matches_the_scan_step_by_step_on_random_spans() {
        const PIECES: [&str; 11] = [
            "0", "1", "7", " ", "-", "é", "\u{200B}", "a", "€", "\n", "𝄞",
        ];
        const KINDS: [Kind; 6] = [
            Kind::Card,
            Kind::Iban,
            Kind::Token,
            Kind::Email,
            Kind::Phone,
            Kind::Phone,
        ];
        let mut rng = crate::seeded::Seeded(0x5eed_0077);
        let mut steps = 0;
        for _ in 0..4_000 {
            let text: String = (0..rng.below(40))
                .map(|_| PIECES[rng.below(PIECES.len())])
                .collect();
            let bounds: Vec<usize> = text
                .char_indices()
                .map(|(i, _)| i)
                .chain([text.len()])
                .collect();
            let mut hits = Hits::default();
            let mut scan: Vec<Span> = Vec::new();
            let mut starts: Vec<usize> = Vec::new();
            if rng.below(3) == 0 {
                // disjoint spans first, as `find_all` adds the secrets
                let mut cuts: Vec<usize> = (0..2 * rng.below(4))
                    .map(|_| bounds[rng.below(bounds.len())])
                    .collect();
                cuts.sort_unstable();
                cuts.dedup();
                for &[start, end] in cuts.as_chunks::<2>().0 {
                    let span = Span {
                        start,
                        end,
                        kind: KINDS[rng.below(3)],
                    };
                    hits.merge(span);
                    merge_by_scan(&mut scan, span);
                    starts.push(span.start);
                }
            }
            for _ in 0..rng.below(30) {
                let start = match starts.len() {
                    n if n > 0 && rng.below(3) == 0 => starts[rng.below(n)],
                    _ => bounds[rng.below(bounds.len())],
                };
                let end = match rng.below(4) {
                    0 => start,
                    1 => bounds[(bounds.partition_point(|&b| b <= start)).min(bounds.len() - 1)],
                    _ => bounds[rng.below(bounds.len())],
                };
                let (start, end) = (start.min(end), start.max(end));
                let mut new = Span {
                    start,
                    end,
                    kind: KINDS[rng.below(KINDS.len())],
                };
                let mut by_scan = new;
                if new.kind == Kind::Phone {
                    hits.part_numbers(&text, &mut new);
                    part_numbers_by_scan(&text, &mut scan, &mut by_scan);
                    assert_eq!(new, by_scan, "{text:?}");
                }
                // the scan was never given an empty span, which `merge` drops
                hits.merge(new);
                if by_scan.start < by_scan.end {
                    merge_by_scan(&mut scan, by_scan);
                    starts.push(new.start);
                }
                let mut sorted = scan.clone();
                sorted.sort_by_key(|h| (h.start, h.end));
                assert_eq!(held(&hits), sorted, "{text:?}");
                steps += 1;
            }
        }
        assert!(steps > 40_000, "{steps}");
    }
}
