//! Secrets in OCR words: the words of a screen picture, grouped into lines, go through the
//! text detectors; every hit maps back to the words it covers, so the caller can blur their
//! boxes. Ported from an earlier Python redaction (Windows' lines only; the
//! box-row readings of a table layout are not ported).
//!
//! Fail closed: OCR misreads characters, so IBAN-shaped text whose check digits fail and
//! card-shaped digits that are no valid card number are reported as [`Kind::Unsure`] too, and
//! so is a low-confidence word that looks like a piece of a secret.

use std::collections::BTreeSet;

use crate::patterns::{iban_shape_body, iban_valid, is_card_number, CARD_SHAPE, IBAN_SHAPE};
use crate::text::{find_all_both, tokens};
use crate::{Kind, PrivacyLevel, Word, WordHit};

/// Below this OCR confidence, a word shaped like a piece of a secret is blurred unseen.
const UNSURE_CONFIDENCE: f32 = 0.5;
/// A word's digits (letters and digits counted) that make it "mostly digits".
const FRAGMENT_DIGITS: usize = 12;
/// A run of base64-ish characters this long is a piece of a key or token.
const FRAGMENT_BASE64: usize = 20;
/// The prefixes a key or token starts with (a wrapped one, cut after the prefix, too).
const KEY_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "AKIA",
    "ASIA",
    "AIza",
    "ya29.",
    "xoxa-",
    "xoxb-",
    "xoxo-",
    "xoxp-",
    "xoxs-",
    "xoxr-",
    "eyJ",
    "-----BEGIN",
];
const MASK: &str = "\0";

/// A joined text and, per word in it, `(start, end, index)`.
type Joined = (String, Vec<(usize, usize, usize)>);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Hit {
    indices: Vec<usize>,
    kind: Kind,
}

/// Every detector hit in the words' lines, in two and in three adjacent lines joined (by a
/// space: a secret wrapped onto the next line; and without: one cut mid-token) and, from
/// three lines on, in all lines (a key block); then IBAN- and card-shaped text that fails its
/// check where no sure hit settles it, and low-confidence words shaped like a secret's piece,
/// as [`Kind::Unsure`]. No duplicates; a hit's `indices` are sorted.
pub fn find_in_words(words: &[Word], level: PrivacyLevel) -> Vec<WordHit> {
    let lines = lines(words);
    let texts = texts(words, &lines);
    let mut hits: Vec<Hit> = Vec::new();
    // the hits of every span, the adjacent search's ([`crate::adjacent`]) included; only the
    // spans without it settle words for the shape scans, so the scans read the words they read
    // without it, and a word they blur beside a glued card or IBAN stays blurred
    let mut adjacent: Vec<Hit> = Vec::new();
    let mut unsure: Vec<Hit> = Vec::new();
    // per text: the IBAN hit words its shape runs on past, and the card a hit ran into
    let mut running_on: Vec<(BTreeSet<usize>, BTreeSet<usize>)> = Vec::new();
    for (text, spans) in &texts {
        let mut unsettled = BTreeSet::new();
        let mut card_unsettled = BTreeSet::new();
        let (base, all) = find_all_both(text, level);
        for found in all {
            if let Some(hit) = hit(spans, found.start, found.end, found.kind) {
                add(&mut adjacent, hit);
            }
        }
        for found in base {
            let Some(hit) = hit(spans, found.start, found.end, found.kind) else {
                continue;
            };
            let hit_indices = hit.indices.clone();
            add(&mut hits, hit);
            if found.kind != Kind::Iban {
                continue;
            }
            if runs_on(text, found.start, found.end) {
                unsettled.extend(hit_indices.iter().copied());
            }
            if let Some((kind, start, end)) = card_run_on(text, found.start, found.end) {
                // kept valid or not: the detector's hit took part of it
                card_unsettled.extend(
                    spans
                        .iter()
                        .filter(|(s, _, i)| hit_indices.contains(i) && *s >= start)
                        .map(|(_, _, i)| *i),
                );
                if let Some(card) = self::hit(spans, start, end, kind) {
                    if kind == Kind::Card {
                        add(&mut hits, card);
                    } else {
                        add(&mut unsure, card);
                    }
                }
            }
        }
        running_on.push((unsettled, card_unsettled));
    }
    // only an IBAN hit settles IBAN-shaped text, and only a card or an IBAN hit (its digits)
    // card-shaped text: any other hit inside a misread IBAN or card must not leave the rest of
    // it readable; nor may an IBAN hit that is only the first groups of a misread IBAN (they
    // passed the check by chance) hide the rest
    let iban_words: BTreeSet<usize> = hits
        .iter()
        .filter(|h| h.kind == Kind::Iban)
        .flat_map(|h| h.indices.iter().copied())
        .collect();
    let card_words: BTreeSet<usize> = hits
        .iter()
        .filter(|h| matches!(h.kind, Kind::Card | Kind::Iban))
        .flat_map(|h| h.indices.iter().copied())
        .collect();
    for ((text, spans), (unsettled, card_unsettled)) in texts.iter().zip(&running_on) {
        let iban_masked = masked(text, spans, &(&iban_words - unsettled));
        let card_masked = masked(text, spans, &(&card_words - card_unsettled));
        let mut shaped = shaped(&iban_masked, &IBAN_SHAPE, iban_fit);
        shaped.extend(shaped_cards(&card_masked));
        for (start, end) in shaped {
            if let Some(found) = hit(spans, start, end, Kind::Unsure) {
                add(&mut unsure, found);
            }
        }
    }
    let mut result: Vec<Hit> = hits;
    for hit in adjacent {
        add(&mut result, hit);
    }
    result.extend(outermost(unsure));
    let covered: BTreeSet<usize> = result
        .iter()
        .flat_map(|h| h.indices.iter().copied())
        .collect();
    for (index, word) in words.iter().enumerate() {
        if !covered.contains(&index)
            && word.confidence < UNSURE_CONFIDENCE
            && looks_like_fragment(&word.text)
        {
            result.push(Hit {
                indices: vec![index],
                kind: Kind::Unsure,
            });
        }
    }
    result
        .into_iter()
        .map(|h| WordHit {
            indices: h.indices,
            kind: h.kind,
        })
        .collect()
}

/// A word that may be a piece of a secret: mostly digits and long, a long base64-ish run, or
/// a known key prefix.
fn looks_like_fragment(text: &str) -> bool {
    let text = text.trim();
    if KEY_PREFIXES.iter().any(|p| text.starts_with(p)) {
        return true;
    }
    let alnum = text.chars().filter(|c| c.is_ascii_alphanumeric()).count();
    let digits = text.chars().filter(char::is_ascii_digit).count();
    if alnum >= FRAGMENT_DIGITS && digits * 3 >= alnum * 2 {
        return true;
    }
    text.chars().count() >= FRAGMENT_BASE64
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'))
}

/// The words grouped by line (vertical overlap of at least half the smaller height), lines top
/// to bottom, a line's words left to right.
fn lines(words: &[Word]) -> Vec<Vec<usize>> {
    let mut order: Vec<usize> = (0..words.len()).collect();
    order.sort_by(|&a, &b| {
        (words[a].y, words[a].x)
            .partial_cmp(&(words[b].y, words[b].x))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut lines: Vec<(f32, f32, Vec<usize>)> = Vec::new();
    for index in order {
        let word = &words[index];
        let (top, bottom) = (word.y, word.y + word.h);
        let mut best: Option<(f32, usize)> = None;
        for (n, (line_top, line_bottom, _)) in lines.iter().enumerate() {
            let overlap = bottom.min(*line_bottom) - top.max(*line_top);
            let smaller = word.h.min(line_bottom - line_top);
            if overlap > 0.0 && overlap * 2.0 >= smaller && best.is_none_or(|(o, _)| overlap > o) {
                best = Some((overlap, n));
            }
        }
        match best {
            Some((_, n)) => {
                lines[n].0 = lines[n].0.min(top);
                lines[n].1 = lines[n].1.max(bottom);
                lines[n].2.push(index);
            }
            None => lines.push((top, bottom, vec![index])),
        }
    }
    lines.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    lines
        .into_iter()
        .map(|(_, _, mut line)| {
            line.sort_by(|&a, &b| {
                words[a]
                    .x
                    .partial_cmp(&words[b].x)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            line
        })
        .collect()
}

fn texts(words: &[Word], lines: &[Vec<usize>]) -> Vec<Joined> {
    let mut texts: Vec<Joined> = lines.iter().map(|l| joined(words, &[l], " ")).collect();
    for pair in lines.windows(2) {
        texts.push(joined(words, &[&pair[0], &pair[1]], " ")); // wrapped onto the next line
        texts.push(joined(words, &[&pair[0], &pair[1]], "")); // ... or cut mid-token
    }
    for triple in lines.windows(3) {
        texts.push(joined(words, &[&triple[0], &triple[1], &triple[2]], " "));
        texts.push(joined(words, &[&triple[0], &triple[1], &triple[2]], ""));
    }
    if lines.len() > 2 {
        let all: Vec<&Vec<usize>> = lines.iter().collect();
        texts.push(joined(words, &all, "\n")); // a block over many lines (a private key)
    }
    texts
}

/// The lines' text and each word's span in it: a line's words joined by one space, lines by
/// `line_break`.
fn joined(words: &[Word], lines: &[&Vec<usize>], line_break: &str) -> Joined {
    let mut text = String::new();
    let mut spans = Vec::new();
    for (number, line) in lines.iter().enumerate() {
        for (position, &index) in line.iter().enumerate() {
            if !text.is_empty() {
                text.push_str(if position > 0 || number == 0 {
                    " "
                } else {
                    line_break
                });
            }
            let start = text.len();
            text.push_str(&words[index].text);
            spans.push((start, text.len(), index));
        }
    }
    (text, spans)
}

fn hit(spans: &[(usize, usize, usize)], start: usize, end: usize, kind: Kind) -> Option<Hit> {
    let mut indices: Vec<usize> = spans
        .iter()
        .filter(|(s, e, _)| *s < end && start < *e)
        .map(|(_, _, i)| *i)
        .collect();
    if indices.is_empty() {
        return None;
    }
    indices.sort_unstable();
    indices.dedup();
    Some(Hit { indices, kind })
}

/// `hit` unless one with its words and kind is in already (the first one found is kept).
fn add(hits: &mut Vec<Hit>, hit: Hit) {
    if !hits.contains(&hit) {
        hits.push(hit);
    }
}

/// `hits` without those whose words another one covers (the earlier one, when equal): a
/// misread IBAN is one region, not one more for the digits inside it.
fn outermost(hits: Vec<Hit>) -> Vec<Hit> {
    let sets: Vec<BTreeSet<usize>> = hits
        .iter()
        .map(|h| h.indices.iter().copied().collect())
        .collect();
    hits.iter()
        .enumerate()
        .filter(|(i, _)| {
            !sets.iter().enumerate().any(|(j, other)| {
                j != *i && sets[*i].is_subset(other) && (sets[*i] != *other || j < *i)
            })
        })
        .map(|(_, h)| h.clone())
        .collect()
}

/// `text` with the words a detector hit already covers masked out (byte offsets kept).
fn masked(text: &str, spans: &[(usize, usize, usize)], covered: &BTreeSet<usize>) -> String {
    let mut out = text.to_owned();
    for &(start, end, index) in spans {
        if covered.contains(&index) {
            out.replace_range(start..end, &MASK.repeat(end - start));
        }
    }
    out
}

/// The IBAN shape from an IBAN hit's `start` runs on past its `end` into more of an IBAN (a
/// digit): the hit is then only the first groups of a misread IBAN, which passed the check by
/// chance, and the IBAN scan must still see the rest.
fn runs_on(text: &str, start: usize, end: usize) -> bool {
    IBAN_SHAPE
        .match_at(text, start)
        .is_some_and(|(_, shape_end)| {
            shape_end > end && text[end..shape_end].chars().any(|c| c.is_ascii_digit())
        })
}

/// The card an IBAN hit (`start..end`) runs into, when there is one: the first card-shaped
/// span that starts at one of the hit's tokens and runs on past its `end` into more digits,
/// with its kind (`Card` when it is a valid card number, else `Unsure`).
fn card_run_on(text: &str, start: usize, end: usize) -> Option<(Kind, usize, usize)> {
    for (token_start, _) in tokens(text, start, end) {
        let Some((s, e)) = CARD_SHAPE.match_at(text, token_start) else {
            continue;
        };
        if e <= end || !text[end..e].chars().any(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Some(kind) = card_kind(&text[s..e]) {
            return Some((kind, s, e));
        }
    }
    None
}

/// The span `fit` keeps of every match of `shape`, but one inside the span kept before it;
/// every match, kept or not, is searched again from its second token, so each start is
/// checked: a misread IBAN right after an "FY24 results", or after another whose span reaches
/// into it.
fn shaped(
    text: &str,
    shape: &crate::patterns::Detector,
    fit: fn(&str, usize, usize) -> Option<(usize, usize)>,
) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut position = 0;
    let mut kept_end: Option<usize> = None;
    while let Some((start, end, _)) = shape.find_at(text, position) {
        if let Some(span) = fit(text, start, end) {
            if kept_end.is_none_or(|k| span.1 > k) {
                found.push(span);
                kept_end = Some(span.1);
            }
        }
        let next = tokens(text, start, end).get(1).map(|t| t.0);
        position = next
            .unwrap_or(end)
            .max(crate::patterns::next_char(text, position));
    }
    found
}

fn shaped_cards(text: &str) -> Vec<(usize, usize)> {
    shaped(text, &CARD_SHAPE, card_fit)
}

/// The longest span from the match's start, ending at one of its tokens, that is an unsure
/// IBAN: the shape is greedy and runs into the words after an IBAN, which must not hide it.
fn iban_fit(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let ends: Vec<usize> = tokens(text, start, end).iter().map(|t| t.1).collect();
    ends.into_iter()
        .rev()
        .find(|&candidate_end| {
            let candidate = &text[start..candidate_end];
            iban_shape_body(candidate).is_some_and(|body| iban_unsure(body, candidate))
        })
        .map(|e| (start, e))
}

/// IBAN-shaped, at least half digits after the country code (as in every IBAN; ordinary
/// words after "KW45" are not), and no valid IBAN.
fn iban_unsure(body: &str, whole: &str) -> bool {
    let alnum = body.chars().filter(|c| c.is_ascii_alphanumeric()).count();
    let digits = body.chars().filter(char::is_ascii_digit).count();
    digits * 2 >= alnum && !iban_valid(whole)
}

/// The match, when card-shaped and no valid card.
fn card_fit(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    (card_kind(&text[start..end]) == Some(Kind::Unsure)).then_some((start, end))
}

/// What card-shaped text is: `Card` (a valid card number), `Unsure` (13 to 30 digits, no valid
/// card), or `None` (another digit count, or a row of years).
fn card_kind(printed: &str) -> Option<Kind> {
    let groups: Vec<&str> = printed.split([' ', '-']).collect();
    let years = groups.len() > 1
        && groups
            .iter()
            .all(|g| g.len() == 4 && g.parse::<u32>().is_ok_and(|y| (1900..2100).contains(&y)));
    let digits = printed.chars().filter(char::is_ascii_digit).count();
    if !(13..=30).contains(&digits) || years {
        return None;
    }
    Some(if is_card_number(printed) {
        Kind::Card
    } else {
        Kind::Unsure
    })
}
