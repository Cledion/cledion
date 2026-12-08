//! Card numbers and IBANs that the detectors' regexes cannot see whole ([`crate::patterns`]): a
//! digit or a `-` right beside them, which the card detector's look-arounds and the IBAN
//! detector's `\b` refuse; a letter right beside an IBAN, which its `\b` refuses too; a digit of
//! another script beside them, which their `\d` and `\b` read as a digit; or a short number a
//! space before a card, which the card regex takes into its match. Each is found by its own print
//! and its own check (Luhn, mod 97), its digits counted by value in any script. Where digits are
//! glued on so that the print cannot tell where the card or IBAN ends, the span takes them too: it
//! fails closed.

use std::collections::VecDeque;
use std::ops::RangeInclusive;
use std::sync::LazyLock;

use regex::Regex;

use crate::patterns::{compile, iban_valid};

/// The separators of a card's groups, as the card detector reads them.
const CARD_SEPARATORS: [char; 5] = [' ', '.', '\u{a0}', '\u{202f}', '-'];

/// The separators inside an IBAN, as the IBAN detector reads them.
const IBAN_SEPARATORS: [char; 3] = [' ', '\u{a0}', '\u{202f}'];

/// The most digits a card number has.
const MOST_CARD_DIGITS: usize = 19;

/// The digits a card number has.
const CARD_DIGITS: RangeInclusive<usize> = 13..=MOST_CARD_DIGITS;

/// A card's first group in every print (4-4-4-4, 4-6-5, 4-6-4, 4-4-4-4-3, 4-4-5): its size
/// when digits are glued straight before it, and the size of the groups between first and last.
const GROUP: usize = 4;

/// Amex's and Diners' second group (4-6-5, 4-6-4).
const SIX_GROUP: usize = 6;

/// The size of a card's last group when digits are glued straight after it: 3 (4-4-4-4-3) to 6
/// (4-4-4-6).
const LAST_GROUP: RangeInclusive<usize> = 3..=6;

/// The size of each country's IBAN (the ISO 13616 registry): where an IBAN ends when digits
/// follow it with no separator.
const IBAN_LENGTHS: &[(&str, usize)] = &[
    ("AD", 24),
    ("AE", 23),
    ("AL", 28),
    ("AT", 20),
    ("AZ", 28),
    ("BA", 20),
    ("BE", 16),
    ("BG", 22),
    ("BH", 22),
    ("BI", 27),
    ("BR", 29),
    ("BY", 28),
    ("CH", 21),
    ("CR", 22),
    ("CY", 28),
    ("CZ", 24),
    ("DE", 22),
    ("DJ", 27),
    ("DK", 18),
    ("DO", 28),
    ("EE", 20),
    ("EG", 29),
    ("ES", 24),
    ("FI", 18),
    ("FK", 18),
    ("FO", 18),
    ("FR", 27),
    ("GB", 22),
    ("GE", 22),
    ("GI", 23),
    ("GL", 18),
    ("GR", 27),
    ("GT", 28),
    ("HN", 28),
    ("HR", 21),
    ("HU", 28),
    ("IE", 22),
    ("IL", 23),
    ("IQ", 23),
    ("IS", 26),
    ("IT", 27),
    ("JO", 30),
    ("KW", 30),
    ("KZ", 20),
    ("LB", 28),
    ("LC", 32),
    ("LI", 21),
    ("LT", 20),
    ("LU", 20),
    ("LV", 21),
    ("LY", 25),
    ("MC", 27),
    ("MD", 24),
    ("ME", 22),
    ("MK", 19),
    ("MN", 20),
    ("MR", 27),
    ("MT", 31),
    ("MU", 30),
    ("NI", 28),
    ("NL", 18),
    ("NO", 15),
    ("OM", 23),
    ("PK", 24),
    ("PL", 28),
    ("PS", 29),
    ("PT", 25),
    ("QA", 29),
    ("RO", 24),
    ("RS", 22),
    ("RU", 33),
    ("SA", 24),
    ("SC", 31),
    ("SD", 18),
    ("SE", 24),
    ("SI", 19),
    ("SK", 24),
    ("SM", 27),
    ("SO", 23),
    ("ST", 25),
    ("SV", 28),
    ("TL", 23),
    ("TN", 24),
    ("TR", 26),
    ("UA", 29),
    ("VA", 22),
    ("VG", 24),
    ("XK", 20),
    ("YE", 30),
];

/// A run of decimal digits of any script (the `regex` crate's `\d` is Unicode's).
static DIGITS: LazyLock<Regex> = LazyLock::new(|| compile(r"\d+"));

/// One decimal digit of any script.
static DIGIT: LazyLock<Regex> = LazyLock::new(|| compile(r"^\d$"));

/// Where an IBAN can start: a country code and two check digits.
static IBAN_START: LazyLock<Regex> = LazyLock::new(|| compile(r"[A-Za-z]{2}\d{2}"));

/// One word character, as the `regex` crate's `\b` reads it.
static WORD: LazyLock<Regex> = LazyLock::new(|| compile(r"^\w$"));

/// Whether `c` is a decimal digit of any script.
fn is_digit(c: char) -> bool {
    c.is_ascii_digit() || (c.is_numeric() && DIGIT.is_match(c.encode_utf8(&mut [0; 4])))
}

/// Whether `c` is a word character, so the IBAN detector's `\b` finds no edge beside it.
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || c == '_'
        || (!c.is_ascii() && WORD.is_match(c.encode_utf8(&mut [0; 4])))
}

/// Digit values in any script. Unicode encodes each script's digits 0 to 9 as ten code points in
/// a row (rows of one script side by side), so a digit's value is the count of digits right
/// before it, modulo 10. `zero` keeps the last row's 0, as a text's digits are mostly of one
/// script.
#[derive(Default)]
struct Values {
    zero: Option<u32>,
}

impl Values {
    fn of(&mut self, c: char) -> u8 {
        if let Some(d) = c.to_digit(10) {
            return d as u8;
        }
        let code = u32::from(c);
        if let Some(zero) = self.zero.filter(|&z| (z..z + 10).contains(&code)) {
            return (code - zero) as u8;
        }
        let mut first = code;
        while let Some(before) = first
            .checked_sub(1)
            .and_then(char::from_u32)
            .filter(|&b| is_digit(b))
        {
            first = u32::from(before);
        }
        let value = (code - first) % 10;
        self.zero = Some(code - value);
        value as u8
    }
}

/// Luhn's check over digits added one at a time, left to right: the sums of the digits at even
/// and at odd places, plain and doubled, so each digit costs O(1) whatever the length.
#[derive(Clone, Copy, Default)]
struct Luhn {
    len: usize,
    plain: [u32; 2],
    doubled: [u32; 2],
    first: Option<u8>,
    mixed: bool,
}

impl Luhn {
    fn push(&mut self, digit: u8) {
        let place = self.len % 2;
        let d = u32::from(digit);
        self.plain[place] += d;
        self.doubled[place] += if d * 2 > 9 { d * 2 - 9 } else { d * 2 };
        self.mixed |= self.first.is_some_and(|f| f != digit);
        self.first.get_or_insert(digit);
        self.len += 1;
    }

    /// [`crate::patterns::is_card_number`] over the digits so far: 13 to 19 of them, not one
    /// digit repeated, Luhn-valid (every second digit from the right doubled).
    fn card(&self) -> bool {
        let n = self.len;
        CARD_DIGITS.contains(&n)
            && self.mixed
            && (self.doubled[n % 2] + self.plain[(n + 1) % 2]).is_multiple_of(10)
    }
}

/// Whether some 13 to 19 digits in a row of a run could be a card ([`Luhn::card`]), checked as
/// each digit is added. It keeps Luhn's sums (mod 10) at even and at odd places, plain and
/// doubled, after each of the last 20 digits, so a window's sums are two differences and each
/// digit costs at most seven O(1) checks.
#[derive(Clone, Copy, Default)]
struct CardInside {
    len: usize,
    /// After `n` digits, at `n % (MOST_CARD_DIGITS + 1)`: per place, the plain and doubled sums.
    sums: [[[u8; 2]; 2]; MOST_CARD_DIGITS + 1],
    last: Option<u8>,
    /// The place of the last digit unlike the one before it (0 while there is none).
    changed: usize,
    found: bool,
}

impl CardInside {
    fn push(&mut self, digit: u8) {
        const RING: usize = MOST_CARD_DIGITS + 1;
        let at = self.len;
        let place = at % 2;
        let mut sums = self.sums[at % RING];
        let doubled = if digit * 2 > 9 {
            digit * 2 - 9
        } else {
            digit * 2
        };
        sums[place][0] = (sums[place][0] + digit) % 10;
        sums[place][1] = (sums[place][1] + doubled) % 10;
        if self.last.is_some_and(|l| l != digit) {
            self.changed = at;
        }
        self.last = Some(digit);
        self.len = at + 1;
        self.sums[self.len % RING] = sums;
        if self.found {
            return;
        }
        // the window's last digit is at `place` and counts plain; the other place counts doubled
        let other = 1 - place;
        self.found = CARD_DIGITS.clone().any(|n| {
            let Some(from) = self.len.checked_sub(n) else {
                return false;
            };
            let before = self.sums[from % RING];
            let plain = (sums[place][0] + 10 - before[place][0]) % 10;
            let doubled = (sums[other][1] + 10 - before[other][1]) % 10;
            self.changed > from && (plain + doubled).is_multiple_of(10)
        });
    }
}

/// A run of digits as the card search reads it: its bytes and its digit count, the values of its
/// first 19 digits and of its last 4, whether 13 to 19 of its digits in a row could be a card, the
/// card separator before it when that separator is all that parts it from the run before, and
/// where the runs that `-` alone joins on its left start.
#[derive(Clone, Copy)]
struct Run {
    start: usize,
    end: usize,
    len: usize,
    head: [u8; MOST_CARD_DIGITS],
    tail: [u8; GROUP],
    holds_card: bool,
    joined: Option<char>,
    dash_from: usize,
}

impl Run {
    /// Its digits' values, the first 19 of them.
    fn digits(&self) -> &[u8] {
        &self.head[..self.len.min(MOST_CARD_DIGITS)]
    }
}

/// The card separator that is all of `text[end..start]`, if it is one.
fn separator(text: &str, end: usize, start: usize) -> Option<char> {
    let mut gap = text[end..start].chars();
    match (gap.next(), gap.next()) {
        (Some(c), None) if CARD_SEPARATORS.contains(&c) => Some(c),
        _ => None,
    }
}

/// The digit runs of `text`, in order.
fn runs(text: &str) -> impl Iterator<Item = Run> + '_ {
    let mut values = Values::default();
    let mut before: Option<(usize, usize)> = None;
    DIGITS.find_iter(text).map(move |m| {
        let mut run = Run {
            start: m.start(),
            end: m.end(),
            len: 0,
            head: [0; MOST_CARD_DIGITS],
            tail: [0; GROUP],
            holds_card: false,
            joined: None,
            dash_from: m.start(),
        };
        let mut inside = CardInside::default();
        for c in m.as_str().chars() {
            let d = values.of(c);
            if run.len < MOST_CARD_DIGITS {
                run.head[run.len] = d;
            }
            run.tail.rotate_left(1);
            run.tail[GROUP - 1] = d;
            run.len += 1;
            inside.push(d);
        }
        run.holds_card = inside.found;
        if let Some((end, dash_from)) = before {
            run.joined = separator(text, end, run.start);
            if run.joined == Some('-') {
                run.dash_from = dash_from;
            }
        }
        before = Some((run.end, run.dash_from));
        run
    })
}

/// Every valid card number as printed: one run of 13 to 19 digits, or groups that are whole runs,
/// each two parted by one of [`CARD_SEPARATORS`] in any mix. Where digits are glued straight on
/// an edge group, that group is cut from its run at a print's size ([`GROUP`] first,
/// [`LAST_GROUP`] last, the groups between of 4, or Amex's and Diners' one of 6), and the span
/// takes the whole run. A card that parts a group of its own with a `-` also takes the runs that
/// `-` alone joins on either side. A run of digits with no separator in it is taken whole when
/// any 13 to 19 of its digits in a row could be a card: no print tells which digits are the card
/// and which are glued to it, so it fails closed, and most long runs that hold no card are taken
/// too.
pub(crate) fn cards(text: &str) -> Vec<(usize, usize)> {
    let mut runs = runs(text);
    // the run a card starts in and the runs after it that a card can reach
    let mut window: VecDeque<Run> = VecDeque::with_capacity(MOST_CARD_DIGITS);
    let mut found: Vec<(usize, usize, bool)> = Vec::new();
    loop {
        window.extend(runs.by_ref().take(MOST_CARD_DIGITS - window.len()));
        let ahead: &[Run] = window.make_contiguous();
        let Some(first) = ahead.first() else {
            break;
        };
        if first.holds_card {
            found.push((first.start, first.end, false));
        }
        if first.len < MOST_CARD_DIGITS {
            grouped(ahead, first.digits(), false, &mut found);
        }
        if first.len > GROUP {
            grouped(ahead, &first.tail, true, &mut found);
        }
        window.pop_front();
    }
    found.dedup();
    dashed_ends(text, found)
}

/// Every card whose first group is `first` (all of `ahead[0]`'s digits, or their last [`GROUP`]
/// when `cut`) and whose other groups are the runs joined after it, the last whole or cut from
/// its run. Each is found as `ahead[0]` to its last run, the runs `-` joins on its left
/// included, and flagged when the card parts a group with a `-` ([`dashed_ends`]).
fn grouped(ahead: &[Run], first: &[u8], cut: bool, found: &mut Vec<(usize, usize, bool)>) {
    let mut luhn = Luhn::default();
    first.iter().for_each(|&d| luhn.push(d));
    let (mut dash, mut fours, mut six) = (false, true, false);
    for (j, run) in ahead.iter().enumerate().skip(1) {
        let Some(separator) = run.joined else {
            break;
        };
        dash |= separator == '-';
        // a group cut from a run needs a print to give its size
        let print = first.len() == GROUP && (fours || (j == 2 && six));
        let mut valid = false;
        for (k, &d) in run.digits().iter().enumerate() {
            luhn.push(d);
            if luhn.len > MOST_CARD_DIGITS {
                break;
            }
            let size = k + 1;
            let fits = if size == run.len {
                !cut || (print && size <= *LAST_GROUP.end())
            } else {
                print && LAST_GROUP.contains(&size)
            };
            valid |= fits && luhn.card();
        }
        if valid {
            let start = if dash {
                ahead[0].dash_from
            } else {
                ahead[0].start
            };
            found.push((start, run.end, dash));
        }
        if luhn.len >= MOST_CARD_DIGITS {
            break;
        }
        fours &= run.len == GROUP;
        six |= j == 1 && run.len == SIX_GROUP;
    }
}

/// The spans of `found`, each flagged end moved to the end of the runs that `-` alone joins after
/// it (a second pass over the runs, as those can reach past the card search's window).
fn dashed_ends(text: &str, found: Vec<(usize, usize, bool)>) -> Vec<(usize, usize)> {
    let mut flagged: Vec<usize> = found.iter().filter(|f| f.2).map(|f| f.1).collect();
    if flagged.is_empty() {
        return found.into_iter().map(|(s, e, _)| (s, e)).collect();
    }
    flagged.sort_unstable();
    flagged.dedup();
    let mut moved: Vec<(usize, usize)> = Vec::with_capacity(flagged.len());
    let (mut waiting, mut seen) = (0, 0);
    let mut before: Option<usize> = None;
    for m in DIGITS.find_iter(text) {
        if let Some(end) = before {
            if separator(text, end, m.start()) != Some('-') {
                moved.extend(flagged[waiting..seen].iter().map(|&e| (e, end)));
                waiting = seen;
            }
        }
        while seen < flagged.len() && flagged[seen] <= m.end() {
            seen += 1;
        }
        before = Some(m.end());
    }
    if let Some(end) = before {
        moved.extend(flagged[waiting..seen].iter().map(|&e| (e, end)));
    }
    found
        .into_iter()
        .map(|(start, end, dash)| {
            let end = if dash {
                moved
                    .binary_search_by_key(&end, |m| m.0)
                    .map_or(end, |i| moved[i].1)
            } else {
                end
            };
            (start, end)
        })
        .collect()
}

/// Every valid IBAN that a word character (a letter, a digit of any script, `_`) touches, right
/// before or after it with no separator, which the IBAN detector's `\b` refuses. It ends where
/// its country's size says ([`IBAN_LENGTHS`]); the digits glued after its last digit go with it,
/// as its print cannot tell where it ends, while its country code's letters fix its start. Letters
/// glued to either end keep out of it: the country code and the size tell where it starts and
/// ends.
pub(crate) fn ibans(text: &str) -> Vec<(usize, usize)> {
    let mut values = Values::default();
    let mut found = Vec::new();
    let mut pos = 0;
    while let Some(m) = IBAN_START.find_at(text, pos) {
        let start = m.start();
        pos = start + 1;
        let country = &text[start..start + 2];
        let Some(&(_, length)) = IBAN_LENGTHS
            .iter()
            .find(|(code, _)| code.eq_ignore_ascii_case(country))
        else {
            continue;
        };
        let Some((end, iban)) = iban_at(text, start, length, &mut values) else {
            continue;
        };
        let before = text[..start].chars().next_back().is_some_and(is_word);
        let after = text[end..].chars().next();
        if !(before || after.is_some_and(is_word)) || !iban_valid(&iban) {
            continue;
        }
        let digits_after = after.is_some_and(is_digit);
        let glued_end = if digits_after && iban.ends_with(|c: char| c.is_ascii_digit()) {
            DIGITS.find_at(text, end).map_or(end, |d| d.end())
        } else {
            end
        };
        found.push((start, glued_end));
    }
    found
}

/// Whether `candidate`, an IBAN as the IBAN detector's regex or [`ibans`] found it, has its
/// country's length ([`IBAN_LENGTHS`]), its digits of any script counted. One of another length,
/// or of no listed country, may have passed mod 97 by chance with characters that are not its own,
/// or have digits glued on, and may hold a card whole.
pub(crate) fn iban_of_its_length(candidate: &str) -> bool {
    let compact: Vec<char> = candidate
        .chars()
        .filter(|&c| c.is_ascii_alphabetic() || is_digit(c))
        .collect();
    let country: String = compact.iter().take(2).collect();
    IBAN_LENGTHS
        .iter()
        .any(|&(code, length)| code.eq_ignore_ascii_case(&country) && length == compact.len())
}

/// The end of the `length` letters and digits from `start` and the IBAN they spell (its digits
/// by value), one of [`IBAN_SEPARATORS`] allowed between two of them after the first four.
fn iban_at(
    text: &str,
    start: usize,
    length: usize,
    values: &mut Values,
) -> Option<(usize, String)> {
    let mut iban = String::with_capacity(length);
    let mut spaced = false;
    for (i, c) in text[start..].char_indices() {
        if c.is_ascii_alphabetic() {
            iban.push(c.to_ascii_uppercase());
        } else if is_digit(c) {
            iban.push(char::from(b'0' + values.of(c)));
        } else if IBAN_SEPARATORS.contains(&c) && iban.len() >= 4 && !spaced {
            spaced = true;
            continue;
        } else {
            return None;
        }
        spaced = false;
        if iban.len() == length {
            return Some((start + i + c.len_utf8(), iban));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::Value;

    use crate::seeded::Seeded;
    use crate::text::find_all;
    use crate::{find_in_words, redact_json, redact_text, Kind, PrivacyLevel, Word};

    /// The separators between a secret and the number beside it, from none to a word: the
    /// spacing and punctuation that text puts between two numbers.
    const SEPARATORS: [&str; 17] = [
        "", " ", "/", "-", ", ", "; ", "\n", " / ", " - ", " or ", "\t", ": ", " (", ") ", ".",
        ",", ";",
    ];

    const LEVELS: [PrivacyLevel; 2] = [PrivacyLevel::Standard, PrivacyLevel::Strict];

    /// The zeros of the other scripts the tests write numbers in: Arabic-Indic, Extended
    /// Arabic-Indic, Devanagari, full width.
    const ZEROS: [char; 4] = ['\u{660}', '\u{6f0}', '\u{966}', '\u{ff10}'];

    /// The text's words, a line per `\n`, as an OCR engine gives them.
    fn words(text: &str, confidence: f32) -> (Vec<Word>, Vec<(usize, usize)>) {
        let mut words = Vec::new();
        let mut at = Vec::new();
        let (mut line, mut x, mut start) = (0.0, 0.0, None);
        for (i, c) in text.char_indices().chain([(text.len(), '\n')]) {
            if !c.is_whitespace() {
                start.get_or_insert(i);
                continue;
            }
            if let Some(s) = start.take() {
                let w = (i - s) as f32 * 7.0;
                words.push(Word {
                    text: text[s..i].to_string(),
                    x,
                    y: line * 20.0,
                    w,
                    h: 12.0,
                    confidence,
                });
                at.push((s, i));
                x += w + 5.0;
            }
            if c == '\n' {
                line += 1.0;
                x = 0.0;
            }
        }
        (words, at)
    }

    /// The words of `text` that `find_in_words` leaves unblurred at `level` and `confidence`.
    fn unblurred(text: &str, level: PrivacyLevel, confidence: f32) -> Vec<usize> {
        let (words, _) = words(text, confidence);
        let hits = find_in_words(&words, level);
        (0..words.len())
            .filter(|i| !hits.iter().any(|h| h.indices.contains(i)))
            .collect()
    }

    /// Each function that leaves a letter or a digit of the secret at `start..end` in clear at
    /// `level`: `redact_text` and `redact_json` (which must agree), and `find_in_words` at a high
    /// and a low confidence.
    fn in_clear(text: &str, start: usize, end: usize, level: PrivacyLevel) -> Vec<String> {
        let spans = find_all(text, level);
        let mut left = Vec::new();
        let mut rendered = String::new();
        let mut cursor = 0;
        for span in &spans {
            rendered.push_str(&text[cursor..span.start]);
            rendered.push_str(span.kind.placeholder());
            cursor = span.end;
        }
        rendered.push_str(&text[cursor..]);
        let redacted = redact_text(text, level);
        assert_eq!(redacted.text, rendered, "{text:?}");
        let mut json = serde_json::json!({ "note": text, "nested": [text] });
        redact_json(&mut json, level);
        assert_eq!(json["note"], Value::String(rendered.clone()), "{text:?}");
        assert_eq!(json["nested"][0], Value::String(rendered), "{text:?}");
        let clear = text[start..end]
            .char_indices()
            .filter(|&(i, c)| {
                c.is_alphanumeric()
                    && !spans
                        .iter()
                        .any(|s| s.start <= start + i && start + i < s.end)
            })
            .count();
        if clear > 0 {
            left.push(format!("redact_text and redact_json: {clear} in clear"));
        }
        for confidence in [0.95, 0.4] {
            let (words, at) = words(text, confidence);
            let hits = find_in_words(&words, level);
            let clear = at
                .iter()
                .enumerate()
                .filter(|&(index, &(s, e))| {
                    let (from, to) = (s.max(start), e.min(end));
                    from < to
                        && text[from..to].chars().any(char::is_alphanumeric)
                        && !hits.iter().any(|h| h.indices.contains(&index))
                })
                .count();
            if clear > 0 {
                left.push(format!(
                    "find_in_words ({confidence}): {clear} words unblurred"
                ));
            }
        }
        left
    }

    /// A secret as printed.
    struct Secret {
        text: String,
    }

    /// A number to put beside a secret, as it is written before it and after it (a letter, if
    /// any, on the side away from the secret).
    struct Neighbour {
        before: String,
        after: String,
    }

    /// The texts holding `secret` beside `neighbour` (both orders, inside `x ... y`) that leave
    /// some of it in clear, each with its level and what leaves it; and how many texts and levels
    /// were checked.
    fn leaks(secret: &Secret, neighbour: &Neighbour, separator: &str) -> (Vec<String>, usize) {
        let mut found = Vec::new();
        let mut checked = 0;
        for secret_first in [true, false] {
            let (text, start) = if secret_first {
                (
                    format!("x {}{separator}{} y", secret.text, neighbour.after),
                    2,
                )
            } else {
                let start = 2 + neighbour.before.len() + separator.len();
                (
                    format!("x {}{separator}{} y", neighbour.before, secret.text),
                    start,
                )
            };
            let end = start + secret.text.len();
            for level in LEVELS {
                checked += 1;
                let left = in_clear(&text, start, end, level);
                if !left.is_empty() {
                    found.push(format!("{text:?} at {level:?}: {}", left.join("; ")));
                }
            }
        }
        (found, checked)
    }

    /// Fails with how many of `checked` texts leak, per separator, and the first of them.
    fn assert_none_leak(leaking: &[(&str, String)], checked: usize) {
        let mut per_separator: Vec<(&str, usize)> = SEPARATORS.iter().map(|s| (*s, 0)).collect();
        for (separator, _) in leaking {
            if let Some(count) = per_separator.iter_mut().find(|(s, _)| s == separator) {
                count.1 += 1;
            }
        }
        let first: Vec<&String> = SEPARATORS
            .iter()
            .flat_map(|s| leaking.iter().filter(move |(l, _)| l == s).take(3))
            .map(|(_, case)| case)
            .collect();
        assert!(
            leaking.is_empty(),
            "{} of {checked} texts and levels leak; per separator {per_separator:?}; first {first:#?}",
            leaking.len()
        );
    }

    /// A valid card number from `body` (its digits but the last) with its Luhn digit.
    fn card(body: &[u8]) -> String {
        let mut sum = 0;
        for (i, &d) in body.iter().rev().enumerate() {
            let d = u32::from(d);
            sum += if i % 2 == 0 {
                if d * 2 > 9 {
                    d * 2 - 9
                } else {
                    d * 2
                }
            } else {
                d
            };
        }
        let check = (10 - sum % 10) % 10;
        body.iter()
            .map(|d| char::from(b'0' + d))
            .chain([char::from_digit(check, 10).unwrap_or('0')])
            .collect()
    }

    /// `digits` in groups of `sizes`, each two parted by the next of `separators` (the last one
    /// repeated).
    fn grouped(digits: &str, sizes: &[usize], separators: &[&str]) -> String {
        let mut out = String::new();
        let mut at = 0;
        for (n, &size) in sizes.iter().enumerate() {
            if n > 0 {
                out.push_str(separators[(n - 1).min(separators.len() - 1)]);
            }
            out.push_str(&digits[at..at + size]);
            at += size;
        }
        out
    }

    /// A valid IBAN of `country` (two letters) from `bban`.
    fn iban(country: &str, bban: &str) -> String {
        let rearranged: String = format!("{bban}{country}00")
            .chars()
            .map(|c| {
                if c.is_ascii_digit() {
                    c.to_string()
                } else {
                    (u32::from(c) - u32::from('A') + 10).to_string()
                }
            })
            .collect();
        let remainder = rearranged
            .bytes()
            .fold(0u32, |r, b| (r * 10 + u32::from(b - b'0')) % 97);
        format!("{country}{:02}{bban}", 98 - remainder)
    }

    /// `text` with its ASCII digits written in the script whose zero is `zero`.
    fn script(text: &str, zero: char) -> String {
        text.chars()
            .map(|c| {
                c.to_digit(10)
                    .and_then(|d| char::from_u32(u32::from(zero) + d))
                    .unwrap_or(c)
            })
            .collect()
    }

    /// From `least` to `least + extra` random digits.
    fn digits(rng: &mut Seeded, least: usize, extra: usize) -> Vec<u8> {
        let n = least + rng.below(extra + 1);
        (0..n).map(|_| rng.below(10) as u8).collect()
    }

    fn digit_string(rng: &mut Seeded, least: usize, extra: usize) -> String {
        digits(rng, least, extra)
            .iter()
            .map(|d| char::from(b'0' + d))
            .collect()
    }

    /// The card prints the tests write: 4-4-4-4, 4-4-4-4-3, Amex 4-6-5, Diners 4-6-4, and the
    /// 13-, 17- and 18-digit groupings 4-4-5, 4-4-4-5 and 4-4-4-6.
    const PRINTS: [&[usize]; 7] = [
        &[4, 4, 4, 4],
        &[4, 4, 4, 4, 3],
        &[4, 6, 5],
        &[4, 6, 4],
        &[4, 4, 5],
        &[4, 4, 4, 5],
        &[4, 4, 4, 6],
    ];

    /// The card separators, as the card detector reads them.
    const CARD_SEPARATORS: [&str; 5] = [" ", "-", ".", "\u{a0}", "\u{202f}"];

    fn printed_cards() -> Vec<Secret> {
        let mut rng = Seeded(0x5ec0_0a0d_cade_00f1);
        let mut cards: Vec<Secret> = Vec::new();
        for (n, sizes) in PRINTS.iter().enumerate() {
            let mut body = vec![[4, 5, 3, 6][n % 4]];
            body.extend(digits(&mut rng, sizes.iter().sum::<usize>() - 2, 0));
            let number = card(&body);
            cards.push(Secret {
                text: grouped(&number, sizes, &[" "]),
            });
            cards.push(Secret {
                text: grouped(&number, sizes, &["-", ".", "\u{a0}", " "]),
            });
        }
        for separator in CARD_SEPARATORS {
            cards.push(Secret {
                text: grouped("4111111111111111", &[4, 4, 4, 4], &[separator]),
            });
        }
        for solid in ["4111111111111111", "378282246310005"] {
            cards.push(Secret {
                text: solid.to_string(),
            });
        }
        cards
    }

    fn fixed_ibans() -> Vec<Secret> {
        [
            "DE89 3704 0044 0532 0130 00".to_string(),
            "DE89370400440532013000".to_string(),
            "GB82 WEST 1234 5698 7654 32".to_string(),
            "FR14 2004 1010 0505 0001 3M02 606".to_string(),
            iban("NL", "ABNA0417164300"),
            iban("NO", "86011117947"),
        ]
        .into_iter()
        .map(|text| Secret { text })
        .collect()
    }

    fn fixed_neighbours() -> Vec<Neighbour> {
        let both = |n: &str| Neighbour {
            before: n.to_string(),
            after: n.to_string(),
        };
        vec![
            both("202-555-0147"),
            both("0049397969"),
            both("030 23125017"),
            both("12345"),
            both("7"),
            both(&script("202-555-0147", ZEROS[0])),
            both(&script("12345", ZEROS[1])),
            both(&script("7", ZEROS[3])),
            both(&script("12", ZEROS[2])),
            Neighbour {
                before: "Ref12".to_string(),
                after: "12Ref".to_string(),
            },
        ]
    }

    #[test]
    fn a_card_or_an_iban_beside_a_number_is_redacted_whole_at_every_separator() {
        let secrets: Vec<Secret> = printed_cards().into_iter().chain(fixed_ibans()).collect();
        for secret in &secrets {
            assert!(
                crate::patterns::is_card_number(&secret.text)
                    || crate::patterns::iban_valid(&secret.text),
                "{}",
                secret.text
            );
        }
        let mut leaking = Vec::new();
        let mut checked = 0;
        for separator in SEPARATORS {
            for neighbour in &fixed_neighbours() {
                for secret in &secrets {
                    let (found, count) = leaks(secret, neighbour, separator);
                    leaking.extend(found.into_iter().map(|case| (separator, case)));
                    checked += count;
                }
            }
        }
        assert!(checked > 18_000, "{checked}");
        assert_none_leak(&leaking, checked);
    }

    #[test]
    fn a_printed_card_or_iban_takes_the_digits_glued_to_its_edge() {
        let cases = [
            // glued with nothing, or with a `-` the card parts its own groups with: the print
            // cannot tell where the card ends, so the span takes the glued digits
            ("x 6987.4523.5158.6310.39559439 y", "x [CARD] y"),
            ("x 00493979684111 1111 1111 1111 y", "x [CARD] y"),
            ("x 3782 822463 1000512345 y", "x [CARD] y"),
            ("x 3056 930902 590412345 y", "x [CARD] y"),
            ("x 5555-5555-5555-4444-202-555-0147 y", "x [CARD] y"),
            ("x 411-555-7643-5589 0560 9128-5494 y", "x [CARD] y"),
            // a card across the `-` passes Luhn by chance (0147-4111 1111 1111) and parts a group
            // with it, so it takes the number before it
            ("x 202-555-0147-4111 1111 1111 1111 y", "x [CARD] y"),
            (
                "x DE89370400440532013000202-555-0147 y",
                "x [IBAN]-555-0147 y",
            ),
            // the print fixes the edge: a separator the card does not use, a letter, a space
            // before a short number; the neighbour keeps its digits
            (
                "x 4222 2222 22222-202-555-0147 y",
                "x [CARD]-202-555-0147 y",
            ),
            (
                "x 4111 1111 1111 1111-202-555-0147 y",
                "x [CARD]-202-555-0147 y",
            ),
            (
                "x 202-555-0147-5555 5555 5555 4444 y",
                "x 202-555-0147-[CARD] y",
            ),
            ("x 4111111111111111-12345 y", "x [CARD]-12345 y"),
            ("x 7 6744 4790 4089 9423 557 y", "x 7 [CARD] y"),
            ("x 1 6425 4778 8827 5165 947 y", "x 1 [CARD] y"),
            ("x 1\t6425 4778 8827 5165 947 y", "x 1\t[CARD] y"),
            (
                "x 0049397969DE89370400440532013000 y",
                "x 0049397969[IBAN] y",
            ),
            ("x Ref12DE89370400440532013000 y", "x Ref12[IBAN] y"),
        ];
        let mut wrong = Vec::new();
        for (text, want) in cases {
            let got = redact_text(text, PrivacyLevel::Standard).text;
            if got != want {
                wrong.push(format!("{text:?}: got {got:?}, want {want:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn the_number_beside_a_card_is_still_searched_on_its_own() {
        let cases = [
            (
                "x 4111 1111 1111 1111-+49 30 23125016 y",
                "x [CARD]-[PHONE] y",
            ),
            (
                "x DE89 3704 0044 0532 0130 00-+49 30 23125016 y",
                "x [IBAN]-[PHONE] y",
            ),
            (
                // no 13 to 19 digits from 5016 on are a valid card (5017 would be: the phone's
                // last group and the card's first 11 digits pass Luhn, and are taken whole)
                "x +49 30 23125016-4111 1111 1111 1111 y",
                "x +[PHONE]-[CARD] y",
            ),
        ];
        for (text, want) in cases {
            assert_eq!(
                redact_text(text, PrivacyLevel::Strict).text,
                want,
                "{text:?}"
            );
        }
    }

    #[test]
    fn the_words_beside_a_new_card_hit_stay_blurred() {
        let cases = [
            // a valid card with mixed separators, then a glued Amex
            (
                "x \u{ff16}\u{ff10}\u{ff10}\u{ff16} (5105 0110-5566-8628-3766\u{a0}270856\u{a0}40924 y",
                2..=5,
            ),
            ("x 4111 1111 1111 1111-1234 5678 9012 3456 y", 1..=7),
        ];
        for (text, want) in cases {
            for level in LEVELS {
                for confidence in [0.95, 0.4] {
                    let left = unblurred(text, level, confidence);
                    assert!(
                        want.clone().all(|i| !left.contains(&i)),
                        "{text:?} at {level:?} and {confidence}: words {left:?} unblurred"
                    );
                }
            }
        }
    }

    #[test]
    fn digits_of_another_script_count_by_their_value() {
        let other = "\u{660}\u{661}\u{662}\u{663}\u{664}\u{665}\u{666}\u{667}";
        let cases = [
            (
                format!("x 4111 1111 1111 1111{other} y"),
                "x [CARD] y".to_string(),
            ),
            (
                format!("x {other}4111 1111 1111 1111 y"),
                "x [CARD] y".to_string(),
            ),
            (
                format!("x DE89 3704 0044 0532 0130 00{other} y"),
                "x [IBAN] y".to_string(),
            ),
            (
                format!("x {other}DE89 3704 0044 0532 0130 00 y"),
                format!("x {other}[IBAN] y"),
            ),
        ];
        for (text, want) in &cases {
            for level in LEVELS {
                assert_eq!(&redact_text(text, level).text, want, "{text:?}");
                let start = text.find(&['4', 'D'][..]).unwrap_or(0);
                let end = start + if text.contains("DE89") { 27 } else { 19 };
                let left = in_clear(text, start, end, level);
                assert!(left.is_empty(), "{text:?} at {level:?}: {left:?}");
            }
        }
    }

    #[test]
    fn a_span_that_joins_secrets_of_two_kinds_counts_both() {
        let mut cases = vec![
            (
                "Note AT67 2731 2318 0546 5516 3638\u{a0}885954\u{a0}6324-987314224 or y end"
                    .to_string(),
                PrivacyLevel::Standard,
                [(Kind::Card, 1), (Kind::Iban, 1)],
                None,
            ),
            // the phone number glued to the card is redacted with it and still counted
            (
                "x 202-555-0147-4111 1111 1111 1111 y".to_string(),
                PrivacyLevel::Strict,
                [(Kind::Card, 1), (Kind::Phone, 1)],
                None,
            ),
        ];
        // a card glued after an IBAN is found only by the card search here, and the IBAN's label
        // stands for both; a card glued before an IBAN keeps a label of its own
        for zero in ['0'].into_iter().chain(ZEROS) {
            let iban = script("DE89370400440532013000", zero);
            let card = script("4111 1111 1111 1111", zero);
            for level in LEVELS {
                cases.push((
                    format!("x {iban}{card} y"),
                    level,
                    [(Kind::Card, 1), (Kind::Iban, 1)],
                    Some("x [IBAN] y"),
                ));
                cases.push((
                    format!("x {card}{iban} y"),
                    level,
                    [(Kind::Card, 1), (Kind::Iban, 1)],
                    Some("x [CARD][IBAN] y"),
                ));
            }
        }
        let mut wrong = Vec::new();
        for (text, level, want, redacted) in cases {
            let want: BTreeMap<Kind, u32> = want.into_iter().collect();
            let got = redact_text(&text, level);
            let mut json = Value::String(text.clone());
            let json_counts = redact_json(&mut json, level);
            let as_wanted = redacted.is_none_or(|r| got.text == r && json == r);
            if !as_wanted || got.counts != want || json_counts != want {
                wrong.push(format!(
                    "{text:?} at {level:?}: {:?} counting {:?}; as JSON {json} counting \
                     {json_counts:?}",
                    got.text, got.counts
                ));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn an_iban_touched_by_letters_or_a_digit_counts_as_one_iban() {
        // its digits pass Luhn somewhere (a card could hide in them), yet they are the IBAN's own
        let mut wrong = Vec::new();
        for zero in ['0'].into_iter().chain(ZEROS) {
            let iban = script("DE89370400440532013000", zero);
            let digit = script("7", zero);
            for (text, want) in [
                (format!("x Ref{iban} y"), "x Ref[IBAN] y".to_string()),
                (format!("x {iban}EUR y"), "x [IBAN]EUR y".to_string()),
                (format!("x _{iban}_ y"), "x _[IBAN]_ y".to_string()),
                (format!("x {digit}{iban} y"), format!("x {digit}[IBAN] y")),
            ] {
                for level in LEVELS {
                    let got = redact_text(&text, level);
                    let mut json = Value::String(text.clone());
                    let json_counts = redact_json(&mut json, level);
                    let counts = BTreeMap::from([(Kind::Iban, 1)]);
                    if got.text != want || got.counts != counts || json_counts != counts {
                        wrong.push(format!(
                            "{text:?} at {level:?}: {:?} counting {:?}; as JSON {json_counts:?}",
                            got.text, got.counts
                        ));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn an_iban_glued_to_the_one_before_it_leaves_that_one_blurred_in_words() {
        // the first is IBAN-shaped and fails its check (unsure); its last group and the second
        // IBAN, found by its glued digits, share a word
        let second = grouped(&iban("AT", "4765585202987260"), &[4, 4, 4, 4, 4], &[" "]);
        let text = format!("x BE38 9031 5529 5395{second} y");
        for level in LEVELS {
            for confidence in [0.95, 0.4] {
                let (words, _) = words(&text, confidence);
                let hits = find_in_words(&words, level);
                for index in 1..=4 {
                    assert!(
                        hits.iter().any(|h| h.indices.contains(&index)),
                        "{text:?} at {level:?}: word {index} unblurred in {hits:?}"
                    );
                }
            }
        }
    }

    /// A number to put beside a secret: a phone number in one of the detector's shapes or a plain
    /// number, in ASCII or another script, or digits with letters on their far side.
    fn neighbour(rng: &mut Seeded) -> Neighbour {
        let number = match rng.below(7) {
            0 => format!(
                "{}{}-555-{}",
                2 + rng.below(8),
                digit_string(rng, 2, 0),
                digit_string(rng, 4, 0)
            ),
            1 => format!("0049{}", digit_string(rng, 6, 3)),
            2 => format!("0{} {}", digit_string(rng, 2, 2), digit_string(rng, 6, 2)),
            3 => format!(
                "+49 {} {}",
                digit_string(rng, 2, 0),
                digit_string(rng, 7, 1)
            ),
            4 => format!(
                "({}) {}-{}",
                digit_string(rng, 3, 0),
                digit_string(rng, 3, 0),
                digit_string(rng, 4, 0)
            ),
            5 => digit_string(rng, 1, 1),
            _ => digit_string(rng, 1, 11),
        };
        match rng.below(6) {
            0 | 1 => {
                let number = script(&number, ZEROS[rng.below(ZEROS.len())]);
                Neighbour {
                    before: number.clone(),
                    after: number,
                }
            }
            2 => {
                let digits = digit_string(rng, 1, 5);
                Neighbour {
                    before: format!("Nr{digits}"),
                    after: format!("{digits}Nr"),
                }
            }
            _ => Neighbour {
                before: number.clone(),
                after: number,
            },
        }
    }

    /// A valid synthetic card number or IBAN as it is printed.
    fn secret(rng: &mut Seeded) -> Secret {
        const COUNTRIES: [(&str, usize); 8] = [
            ("DE", 22),
            ("GB", 22),
            ("FR", 27),
            ("NL", 18),
            ("AT", 20),
            ("IT", 27),
            ("NO", 15),
            ("MT", 31),
        ];
        const IBAN_SEPARATORS: [&str; 3] = [" ", "\u{a0}", "\u{202f}"];
        match rng.below(12) {
            n @ 0..=6 => {
                let sizes = PRINTS[n];
                let mut body = vec![[3, 4, 5, 6][rng.below(4)]];
                body.extend(digits(rng, sizes.iter().sum::<usize>() - 2, 0));
                let separators: Vec<&str> = if rng.below(3) == 0 {
                    (1..sizes.len())
                        .map(|_| CARD_SEPARATORS[rng.below(CARD_SEPARATORS.len())])
                        .collect()
                } else {
                    vec![CARD_SEPARATORS[rng.below(CARD_SEPARATORS.len())]]
                };
                Secret {
                    text: grouped(&card(&body), sizes, &separators),
                }
            }
            7 => {
                let mut body = vec![5];
                body.extend(digits(rng, 11, 6));
                Secret { text: card(&body) }
            }
            _ => {
                let (country, length) = COUNTRIES[rng.below(COUNTRIES.len())];
                let letters = if matches!(country, "GB" | "NL" | "MT") {
                    4
                } else {
                    0
                };
                let bban: String = (0..length - 4)
                    .map(|i| {
                        if i < letters {
                            char::from(b'A' + rng.below(26) as u8)
                        } else {
                            char::from(b'0' + rng.below(10) as u8)
                        }
                    })
                    .collect();
                let iban = iban(country, &bban);
                let text = if rng.below(2) == 0 {
                    let sizes: Vec<usize> = (0..iban.len().div_ceil(4))
                        .map(|g| 4.min(iban.len() - g * 4))
                        .collect();
                    grouped(
                        &iban,
                        &sizes,
                        &[IBAN_SEPARATORS[rng.below(IBAN_SEPARATORS.len())]],
                    )
                } else {
                    iban
                };
                Secret { text }
            }
        }
    }

    #[test]
    fn generated_cards_and_ibans_beside_numbers_are_redacted_whole() {
        let mut rng = Seeded(0x5ec0_0a0d_cade_0002);
        let mut leaking = Vec::new();
        let mut checked = 0;
        // 200 secrets per separator, each in both orders and at both levels
        for draw in 0..200 * SEPARATORS.len() {
            let separator = SEPARATORS[draw % SEPARATORS.len()];
            let secret = secret(&mut rng);
            assert!(
                crate::patterns::is_card_number(&secret.text)
                    || crate::patterns::iban_valid(&secret.text),
                "{}",
                secret.text
            );
            let neighbour = neighbour(&mut rng);
            let (found, count) = leaks(&secret, &neighbour, separator);
            leaking.extend(found.into_iter().map(|case| (separator, case)));
            checked += count;
        }
        assert!(checked > 12_000, "{checked}");
        assert_none_leak(&leaking, checked);
    }

    /// Words glued to a secret: a reference, a currency, a word, two capitals that could start an
    /// IBAN, accented letters, an underscore.
    const LETTERS: [&str; 8] = ["Ref", "EUR", "x", "AB", "IBAN", "été", "_", "Nr"];

    /// Letters to glue to a secret: one of [`LETTERS`], capitals or small letters.
    fn letters(rng: &mut Seeded) -> String {
        match rng.below(3) {
            0 => LETTERS[rng.below(LETTERS.len())].to_string(),
            1 => (0..=rng.below(3))
                .map(|_| char::from(b'A' + rng.below(26) as u8))
                .collect(),
            _ => (0..=rng.below(5))
                .map(|_| char::from(b'a' + rng.below(26) as u8))
                .collect(),
        }
    }

    /// The texts holding `secret` with `word` glued before it, after it, or on both sides (inside
    /// `x ... y`) that leave some of it in clear, each with its level and what leaves it; and how
    /// many texts and levels were checked.
    fn leaks_beside_letters(secret: &str, word: &str) -> (Vec<String>, usize) {
        let mut found = Vec::new();
        let mut checked = 0;
        for (before, after) in [(word, ""), ("", word), (word, word)] {
            let text = format!("x {before}{secret}{after} y");
            let start = 2 + before.len();
            for level in LEVELS {
                checked += 1;
                let left = in_clear(&text, start, start + secret.len(), level);
                if !left.is_empty() {
                    found.push(format!("{text:?} at {level:?}: {}", left.join("; ")));
                }
            }
        }
        (found, checked)
    }

    fn assert_none_leak_beside_letters(leaking: &[String], checked: usize) {
        assert!(
            leaking.is_empty(),
            "{} of {checked} texts and levels leak; first {:#?}",
            leaking.len(),
            &leaking[..leaking.len().min(8)]
        );
    }

    #[test]
    fn a_card_or_an_iban_touched_only_by_letters_is_redacted_whole() {
        let secrets: Vec<Secret> = printed_cards().into_iter().chain(fixed_ibans()).collect();
        let mut leaking = Vec::new();
        let mut checked = 0;
        for word in LETTERS {
            for secret in &secrets {
                let (found, count) = leaks_beside_letters(&secret.text, word);
                leaking.extend(found);
                checked += count;
            }
        }
        assert!(checked > 1_200, "{checked}");
        assert_none_leak_beside_letters(&leaking, checked);
    }

    #[test]
    fn generated_cards_and_ibans_touched_by_letters_are_redacted_whole() {
        let mut rng = Seeded(0x5ec0_0a0d_1e77_0001);
        let mut leaking = Vec::new();
        let mut checked = 0;
        for _ in 0..3_000 {
            let secret = secret(&mut rng);
            let word = letters(&mut rng);
            let (found, count) = leaks_beside_letters(&secret.text, &word);
            leaking.extend(found);
            checked += count;
        }
        assert!(checked >= 18_000, "{checked}");
        assert_none_leak_beside_letters(&leaking, checked);
    }

    #[test]
    fn a_solid_card_glued_to_digits_is_redacted_with_its_run() {
        let cards = [
            "4111111111111111".to_string(),
            "378282246310005".to_string(),
            card(&[4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 7]),
            card(&[6, 0, 1, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4]),
        ];
        let other = script("12345", ZEROS[0]);
        // the last makes a run longer than any card-shaped word the pictures' fallback blurs
        let glued = [
            "7",
            "12345",
            "20260412",
            other.as_str(),
            "93847561029384756102",
        ];
        let mut wrong = Vec::new();
        for card in &cards {
            assert!(crate::patterns::is_card_number(card), "{card}");
            for digits in glued {
                for (before, after) in [(digits, ""), ("", digits), (digits, digits)] {
                    let text = format!("x {before}{card}{after} y");
                    let start = 2 + before.len();
                    for level in LEVELS {
                        let redacted = redact_text(&text, level).text;
                        let left = in_clear(&text, start, start + card.len(), level);
                        if redacted != "x [CARD] y" || !left.is_empty() {
                            wrong.push(format!("{text:?} at {level:?}: {redacted:?}; {left:?}"));
                        }
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{} wrong; {wrong:#?}", wrong.len());
        // one digit repeated is no card, however long the run
        let text = "x 0000000000000000000000 y";
        for level in LEVELS {
            assert_eq!(redact_text(text, level).text, text);
        }
    }

    fn is_iban(secret: &Secret) -> bool {
        secret.text.starts_with(|c: char| c.is_ascii_alphabetic())
    }

    /// A secret drawn by [`secret`]: an IBAN when `iban`, else a card.
    fn secret_of_kind(rng: &mut Seeded, iban: bool) -> Secret {
        loop {
            let drawn = secret(rng);
            if is_iban(&drawn) == iban {
                return drawn;
            }
        }
    }

    #[test]
    fn a_planted_card_or_iban_whose_digits_are_covered_is_counted() {
        let mut rng = Seeded(0x5ec0_0a0d_cade_0003);
        let mut missing = Vec::new();
        let (mut texts, mut checked, mut shared) = (0, 0, 0);
        // 600 secrets per separator, each beside a secret of the other kind or beside a number,
        // in both orders and at both levels
        for draw in 0..600 * SEPARATORS.len() {
            let separator = SEPARATORS[draw % SEPARATORS.len()];
            let secret = secret(&mut rng);
            let other = (rng.below(2) == 0).then(|| secret_of_kind(&mut rng, !is_iban(&secret)));
            let neighbour = neighbour(&mut rng);
            let planted = |s: &Secret| {
                let kind = if is_iban(s) { Kind::Iban } else { Kind::Card };
                (s.text.clone(), Some(kind))
            };
            for secret_first in [true, false] {
                let pieces = match (&other, secret_first) {
                    (Some(other), true) => [planted(&secret), planted(other)],
                    (Some(other), false) => [planted(other), planted(&secret)],
                    (None, true) => [planted(&secret), (neighbour.after.clone(), None)],
                    (None, false) => [(neighbour.before.clone(), None), planted(&secret)],
                };
                let text = format!("x {}{separator}{} y", pieces[0].0, pieces[1].0);
                let starts = [2, 2 + pieces[0].0.len() + separator.len()];
                texts += 1;
                for level in LEVELS {
                    let spans = find_all(&text, level);
                    let counts = redact_text(&text, level).counts;
                    let mut json = Value::String(text.clone());
                    let json_counts = redact_json(&mut json, level);
                    // the spans over each planted secret's digits, with its kind
                    let mut over: Vec<(usize, Kind)> = Vec::new();
                    for (n, (piece, kind)) in pieces.iter().enumerate() {
                        let Some(kind) = *kind else {
                            continue;
                        };
                        let (start, end) = (starts[n], starts[n] + piece.len());
                        let covering: Vec<usize> = text[start..end]
                            .char_indices()
                            .filter(|&(_, c)| c.is_ascii_digit())
                            .filter_map(|(i, _)| {
                                spans
                                    .iter()
                                    .position(|s| s.start <= start + i && start + i < s.end)
                            })
                            .collect();
                        if covering.is_empty() {
                            continue;
                        }
                        checked += 1;
                        over.extend(covering.into_iter().map(|s| (s, kind)));
                        if !counts.contains_key(&kind) || !json_counts.contains_key(&kind) {
                            missing.push(format!(
                                "{text:?} at {level:?}: {kind:?} covered, counts {counts:?}, as \
                                 JSON {json_counts:?}"
                            ));
                        }
                    }
                    if over
                        .iter()
                        .any(|&(s, k)| over.iter().any(|&(t, l)| s == t && k != l))
                    {
                        shared += 1;
                    }
                }
            }
        }
        assert!(
            texts >= 20_000 && shared > 100,
            "{texts} texts, {shared} with one span over a card and an IBAN"
        );
        assert!(
            missing.is_empty(),
            "{} of {checked} covered secrets and levels miss their kind in the counts; first {:#?}",
            missing.len(),
            &missing[..missing.len().min(5)]
        );
    }
}
